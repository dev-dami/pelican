//! Event bus: bounded MPSC queue of owned events, batched dispatch to
//! awaiters (one-shot topic-pattern waits with timeouts) and subscribers
//! (e.g. the actions dispatcher). `emit` is safe from any thread when `gpa`
//! is thread-safe; `dispatch`, `awaitTopic`, `cancelAwait` and `expire` run on
//! the loop thread only.
const std = @import("std");
const linux = std.os.linux;
const root = @import("root.zig");
const queue = @import("queue.zig");
const loop_mod = @import("loop.zig");

const Event = root.Event;
const Loop = loop_mod.Loop;

pub const max_topic_len = 255;
pub const max_source_len = 255;

pub const EmitError = error{ QueueFull, PayloadTooLarge, InvalidTopic, InvalidSource, OutOfMemory };
pub const AwaitError = error{ InvalidPattern, TooManyAwaiters, OutOfMemory, SyscallFailed, NotWatched };

pub const Options = struct {
    /// runtime.max_pending_events.
    max_pending: u32 = 100_000,
    /// Payload cap in bytes.
    max_payload: usize = 64 * 1024,
    max_awaiters: u32 = 4096,
    /// Events per dispatch batch when driven by the loop.
    batch: u32 = 256,
};

/// Filled by the daemon. `on_wake` runs before an evicted instance's awaiter
/// is delivered, so the daemon can resume it first.
pub const Hooks = struct {
    ctx: ?*anyopaque = null,
    on_wake: ?*const fn (ctx: ?*anyopaque, instance_id: []const u8) void = null,
};

/// Receives every dispatched event. `ev` and its slices are valid only for
/// the duration of the call.
pub const Subscriber = struct {
    ctx: ?*anyopaque,
    on_event: *const fn (ctx: ?*anyopaque, ev: *const Event) void,
};

pub const Waiter = union(enum) {
    instance: []const u8,
    client: u64,
};

pub const AwaitResult = union(enum) {
    /// Valid only during the callback.
    event: *const Event,
    timeout,
    cancelled,
};

pub const AwaitFn = *const fn (ctx: ?*anyopaque, await_id: u64, waiter: Waiter, result: AwaitResult) void;

pub const Stats = struct {
    emitted: u64 = 0,
    dispatched: u64 = 0,
    dropped_full: u64 = 0,
    dropped_too_large: u64 = 0,
    rejected_invalid: u64 = 0,
};

const Awaiter = struct {
    id: u64,
    /// Owned: pattern bytes, then instance id bytes if any.
    buf: []u8,
    pattern: []const u8,
    waiter: Waiter,
    deadline: u64, // monotonic ns, maxInt = none
    timer: loop_mod.TimerId = 0,
    ctx: ?*anyopaque,
    cb: AwaitFn,
};

pub const Input = struct {
    topic: []const u8,
    payload: []const u8 = "",
    source: []const u8 = "cli",
};

/// Dotted topic: 1..255 bytes, segments non-empty of [A-Za-z0-9_-].
pub fn validTopic(t: []const u8) bool {
    if (t.len == 0 or t.len > max_topic_len) return false;
    var seg: usize = 0;
    for (t) |c| {
        if (c == '.') {
            if (seg == 0) return false;
            seg = 0;
        } else if (std.ascii.isAlphanumeric(c) or c == '_' or c == '-') {
            seg += 1;
        } else return false;
    }
    return seg > 0;
}

/// Pattern: `*`, exact topic, or `<topic>.*` (prefix; matches deeper topics
/// only, not the bare prefix).
pub fn validPattern(p: []const u8) bool {
    if (std.mem.eql(u8, p, "*")) return true;
    if (std.mem.endsWith(u8, p, ".*")) return validTopic(p[0 .. p.len - 2]);
    return validTopic(p);
}

pub fn topicMatches(pattern: []const u8, topic: []const u8) bool {
    if (pattern.len == 1 and pattern[0] == '*') return true;
    if (pattern.len >= 2 and pattern[pattern.len - 2] == '.' and pattern[pattern.len - 1] == '*') {
        const pre = pattern[0 .. pattern.len - 1]; // keeps the dot
        return topic.len > pre.len and std.mem.startsWith(u8, topic, pre);
    }
    return std.mem.eql(u8, pattern, topic);
}

/// Source: http | socket | cli | schedule | extension | instance:<id>.
pub fn validSource(s: []const u8) bool {
    const fixed = [_][]const u8{ "http", "socket", "cli", "schedule", "extension" };
    for (fixed) |f| if (std.mem.eql(u8, s, f)) return true;
    if (std.mem.startsWith(u8, s, "instance:")) {
        const id = s["instance:".len..];
        return id.len > 0 and s.len <= max_source_len and validTopic(id) and std.mem.indexOfScalar(u8, id, '.') == null;
    }
    return false;
}

fn realtimeNs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(i64, @intCast(ts.sec)) * std.time.ns_per_s + @as(i64, @intCast(ts.nsec));
}

pub const Bus = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    q: queue.MpscQueue(Event),
    /// Live count, enforces max_pending exactly (ring capacity is a power of 2).
    pending: std.atomic.Value(u32) = .init(0),
    next_id: std.atomic.Value(u64) = .init(1),
    awaiters: std.ArrayList(Awaiter) = .empty,
    next_await: u64 = 1,
    subscribers: std.ArrayList(Subscriber) = .empty,
    hooks: Hooks = .{},
    // Counters (atomics: emit can race).
    emitted: std.atomic.Value(u64) = .init(0),
    dropped_full: std.atomic.Value(u64) = .init(0),
    dropped_too_large: std.atomic.Value(u64) = .init(0),
    rejected_invalid: std.atomic.Value(u64) = .init(0),
    dispatched: u64 = 0,
    // Loop attachment.
    loop: ?*Loop = null,
    wakefd: linux.fd_t = -1,
    watch_id: loop_mod.WatchId = 0,
    wake_pending: std.atomic.Value(bool) = .init(false),

    pub fn init(gpa: std.mem.Allocator, opts: Options) error{OutOfMemory}!Bus {
        return .{
            .gpa = gpa,
            .opts = opts,
            .q = try queue.MpscQueue(Event).init(gpa, @max(opts.max_pending, 1)),
        };
    }

    /// Frees queued events; cancels awaiters (callbacks get `.cancelled`).
    pub fn deinit(self: *Bus) void {
        self.detach();
        while (self.q.tryPop()) |ev| freeEvent(self.gpa, ev);
        while (self.awaiters.items.len > 0) {
            const a = self.awaiters.pop().?;
            a.cb(a.ctx, a.id, a.waiter, .cancelled);
            self.gpa.free(a.buf);
        }
        self.awaiters.deinit(self.gpa);
        self.subscribers.deinit(self.gpa);
        self.q.deinit(self.gpa);
    }

    pub fn subscribe(self: *Bus, s: Subscriber) error{OutOfMemory}!void {
        try self.subscribers.append(self.gpa, s);
    }

    pub fn stats(self: *const Bus) Stats {
        return .{
            .emitted = self.emitted.load(.monotonic),
            .dispatched = self.dispatched,
            .dropped_full = self.dropped_full.load(.monotonic),
            .dropped_too_large = self.dropped_too_large.load(.monotonic),
            .rejected_invalid = self.rejected_invalid.load(.monotonic),
        };
    }

    pub fn pendingCount(self: *const Bus) u32 {
        return self.pending.load(.acquire);
    }

    /// Copy the event into one owned allocation and enqueue it. Returns its id.
    /// Never blocks: a full queue fails with QueueFull and counts a drop.
    pub fn emit(self: *Bus, in: Input) EmitError!u64 {
        if (!validTopic(in.topic)) {
            _ = self.rejected_invalid.fetchAdd(1, .monotonic);
            return error.InvalidTopic;
        }
        if (!validSource(in.source)) {
            _ = self.rejected_invalid.fetchAdd(1, .monotonic);
            return error.InvalidSource;
        }
        if (in.payload.len > self.opts.max_payload) {
            _ = self.dropped_too_large.fetchAdd(1, .monotonic);
            return error.PayloadTooLarge;
        }
        // Reserve a slot first so the cap is exact.
        const prev = self.pending.fetchAdd(1, .acq_rel);
        if (prev >= self.opts.max_pending) {
            _ = self.pending.fetchSub(1, .acq_rel);
            _ = self.dropped_full.fetchAdd(1, .monotonic);
            return error.QueueFull;
        }
        errdefer _ = self.pending.fetchSub(1, .acq_rel);
        const total = in.topic.len + in.source.len + in.payload.len;
        const buf = try self.gpa.alloc(u8, @max(total, 1));
        errdefer self.gpa.free(buf);
        @memcpy(buf[0..in.topic.len], in.topic);
        @memcpy(buf[in.topic.len..][0..in.source.len], in.source);
        @memcpy(buf[in.topic.len + in.source.len ..][0..in.payload.len], in.payload);
        const id = self.next_id.fetchAdd(1, .monotonic);
        const ev: Event = .{
            .topic = buf[0..in.topic.len],
            .source = buf[in.topic.len..][0..in.source.len],
            .payload = buf[in.topic.len + in.source.len ..][0..in.payload.len],
            .id = id,
            .timestamp_ns = realtimeNs(),
        };
        if (!self.q.tryPush(ev)) {
            // Only reachable if pending and ring disagree; treat as full.
            _ = self.dropped_full.fetchAdd(1, .monotonic);
            return error.QueueFull;
        }
        _ = self.emitted.fetchAdd(1, .monotonic);
        self.signal();
        return id;
    }

    fn signal(self: *Bus) void {
        if (self.wakefd < 0) return;
        if (self.wake_pending.swap(true, .acq_rel)) return;
        const one: u64 = 1;
        _ = linux.write(self.wakefd, std.mem.asBytes(&one), 8);
    }

    /// Deliver up to `max` queued events. Returns how many were delivered.
    pub fn dispatch(self: *Bus, max: usize) usize {
        var n: usize = 0;
        while (n < max) : (n += 1) {
            const ev = self.q.tryPop() orelse break;
            self.deliver(&ev);
            freeEvent(self.gpa, ev);
            _ = self.pending.fetchSub(1, .acq_rel);
        }
        self.dispatched += n;
        return n;
    }

    fn deliver(self: *Bus, ev: *const Event) void {
        // Awaiters registered from inside a callback wait for the next event.
        const limit = self.next_await;
        var i: usize = 0;
        while (i < self.awaiters.items.len) {
            const a = self.awaiters.items[i];
            if (a.id >= limit or !topicMatches(a.pattern, ev.topic)) {
                i += 1;
                continue;
            }
            _ = self.awaiters.swapRemove(i);
            if (a.timer != 0) if (self.loop) |l| {
                _ = l.cancelTimer(a.timer);
            };
            if (a.waiter == .instance) if (self.hooks.on_wake) |w| w(self.hooks.ctx, a.waiter.instance);
            a.cb(a.ctx, a.id, a.waiter, .{ .event = ev });
            self.gpa.free(a.buf);
        }
        for (self.subscribers.items) |s| s.on_event(s.ctx, ev);
    }

    /// One-shot wait for the next event matching `pattern`. `timeout_ms` 0 =
    /// no timeout. The waiter's instance id is copied.
    pub fn awaitTopic(self: *Bus, pattern: []const u8, waiter: Waiter, timeout_ms: u64, ctx: ?*anyopaque, cb: AwaitFn) AwaitError!u64 {
        if (!validPattern(pattern)) return error.InvalidPattern;
        if (self.awaiters.items.len >= self.opts.max_awaiters) return error.TooManyAwaiters;
        const extra = if (waiter == .instance) waiter.instance.len else 0;
        const buf = try self.gpa.alloc(u8, pattern.len + extra);
        errdefer self.gpa.free(buf);
        @memcpy(buf[0..pattern.len], pattern);
        var w = waiter;
        if (waiter == .instance) {
            @memcpy(buf[pattern.len..], waiter.instance);
            w = .{ .instance = buf[pattern.len..] };
        }
        const id = self.next_await;
        self.next_await += 1;
        var a: Awaiter = .{
            .id = id,
            .buf = buf,
            .pattern = buf[0..pattern.len],
            .waiter = w,
            .deadline = if (timeout_ms == 0) std.math.maxInt(u64) else loop_mod.nowNs() +| timeout_ms * std.time.ns_per_ms,
            .ctx = ctx,
            .cb = cb,
        };
        if (timeout_ms != 0) if (self.loop) |l| {
            a.timer = try l.addTimer(timeout_ms * std.time.ns_per_ms, 0, self, onAwaitTimer);
        };
        errdefer if (a.timer != 0) {
            _ = self.loop.?.cancelTimer(a.timer);
        };
        try self.awaiters.append(self.gpa, a);
        return id;
    }

    /// Returns true if it was pending; its callback gets `.cancelled`.
    pub fn cancelAwait(self: *Bus, id: u64) bool {
        for (self.awaiters.items, 0..) |a, i| if (a.id == id) {
            _ = self.awaiters.swapRemove(i);
            if (a.timer != 0) if (self.loop) |l| {
                _ = l.cancelTimer(a.timer);
            };
            a.cb(a.ctx, a.id, a.waiter, .cancelled);
            self.gpa.free(a.buf);
            return true;
        };
        return false;
    }

    /// Time out every awaiter whose deadline is <= `now_ns`. Returns count.
    pub fn expire(self: *Bus, now_ns: u64) usize {
        var n: usize = 0;
        var i: usize = 0;
        while (i < self.awaiters.items.len) {
            const a = self.awaiters.items[i];
            if (a.deadline > now_ns) {
                i += 1;
                continue;
            }
            _ = self.awaiters.swapRemove(i);
            if (a.timer != 0) if (self.loop) |l| {
                _ = l.cancelTimer(a.timer);
            };
            a.cb(a.ctx, a.id, a.waiter, .timeout);
            self.gpa.free(a.buf);
            n += 1;
        }
        return n;
    }

    pub fn awaiterCount(self: *const Bus) usize {
        return self.awaiters.items.len;
    }

    fn onAwaitTimer(ctx: ?*anyopaque, _: *Loop, _: loop_mod.TimerId) void {
        const self: *Bus = @ptrCast(@alignCast(ctx.?));
        _ = self.expire(loop_mod.nowNs());
    }

    /// Drive dispatch and awaiter timeouts from `loop`: emits wake an eventfd
    /// (at most one write per batch), and the loop drains in `opts.batch` chunks.
    pub fn attach(self: *Bus, loop: *Loop) loop_mod.Error!void {
        const fd: linux.fd_t = @intCast(try loop_mod.check(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC)));
        errdefer _ = linux.close(fd);
        self.watch_id = try loop.watch(fd, linux.EPOLL.IN, self, onWake, 0);
        self.wakefd = fd;
        self.loop = loop;
        if (self.q.len() > 0) {
            self.wake_pending.store(false, .release);
            self.signal();
        }
    }

    pub fn detach(self: *Bus) void {
        if (self.loop) |l| {
            l.unwatch(self.watch_id) catch {};
            for (self.awaiters.items) |*a| if (a.timer != 0) {
                _ = l.cancelTimer(a.timer);
                a.timer = 0;
            };
        }
        if (self.wakefd >= 0) _ = linux.close(self.wakefd);
        self.wakefd = -1;
        self.loop = null;
    }

    fn onWake(ctx: ?*anyopaque, _: *Loop, fd: linux.fd_t, _: u32) void {
        const self: *Bus = @ptrCast(@alignCast(ctx.?));
        var b: u64 = 0;
        _ = linux.read(fd, std.mem.asBytes(&b), 8);
        self.wake_pending.store(false, .release);
        const n = self.dispatch(self.opts.batch);
        // More left: re-signal so other fds get a turn between batches.
        if (n == self.opts.batch and self.q.len() > 0) self.signal();
    }
};

pub fn freeEvent(gpa: std.mem.Allocator, ev: Event) void {
    const total = ev.topic.len + ev.source.len + ev.payload.len;
    gpa.free(@constCast(ev.topic.ptr)[0..@max(total, 1)]);
}

// ---- tests ----

const testing = std.testing;

test "topic and pattern validation" {
    try testing.expect(validTopic("github.pull_request.opened"));
    try testing.expect(validTopic("review-1.failed"));
    try testing.expect(!validTopic(""));
    try testing.expect(!validTopic("a..b"));
    try testing.expect(!validTopic(".a"));
    try testing.expect(!validTopic("a."));
    try testing.expect(!validTopic("a b"));
    try testing.expect(!validTopic("a.*"));
    try testing.expect(validPattern("*"));
    try testing.expect(validPattern("a.b.*"));
    try testing.expect(!validPattern("a*"));
    try testing.expect(!validPattern("*.b"));
    try testing.expect(!validPattern(".*"));
    try testing.expect(validSource("instance:rev1"));
    try testing.expect(!validSource("instance:"));
    try testing.expect(!validSource("instance:a.b"));
    try testing.expect(!validSource("smtp"));
}

test "pattern matching: exact, prefix, star" {
    try testing.expect(topicMatches("a.b", "a.b"));
    try testing.expect(!topicMatches("a.b", "a.bc"));
    try testing.expect(topicMatches("a.b.*", "a.b.c"));
    try testing.expect(topicMatches("a.b.*", "a.b.c.d"));
    try testing.expect(!topicMatches("a.b.*", "a.b"));
    try testing.expect(!topicMatches("a.b.*", "a.bc.d"));
    try testing.expect(topicMatches("*", "x"));
}

test "backpressure: QueueFull at max_pending, drops counted, recovers after dispatch" {
    var bus = try Bus.init(testing.allocator, .{ .max_pending = 3, .max_payload = 8 });
    defer bus.deinit();
    _ = try bus.emit(.{ .topic = "a.b" });
    _ = try bus.emit(.{ .topic = "a.b" });
    _ = try bus.emit(.{ .topic = "a.b", .payload = "{}" });
    try testing.expectError(error.QueueFull, bus.emit(.{ .topic = "a.b" }));
    try testing.expectError(error.QueueFull, bus.emit(.{ .topic = "a.b" }));
    try testing.expectError(error.PayloadTooLarge, bus.emit(.{ .topic = "a.b", .payload = "123456789" }));
    try testing.expectError(error.InvalidTopic, bus.emit(.{ .topic = "a..b" }));
    try testing.expectError(error.InvalidSource, bus.emit(.{ .topic = "a.b", .source = "nope" }));
    const s = bus.stats();
    try testing.expectEqual(@as(u64, 3), s.emitted);
    try testing.expectEqual(@as(u64, 2), s.dropped_full);
    try testing.expectEqual(@as(u64, 1), s.dropped_too_large);
    try testing.expectEqual(@as(u64, 2), s.rejected_invalid);
    try testing.expectEqual(@as(usize, 2), bus.dispatch(2));
    try testing.expectEqual(@as(u32, 1), bus.pendingCount());
    _ = try bus.emit(.{ .topic = "a.b" });
    _ = try bus.emit(.{ .topic = "a.b" });
    try testing.expectError(error.QueueFull, bus.emit(.{ .topic = "a.b" }));
    try testing.expectEqual(@as(usize, 3), bus.dispatch(100));
}

const Rec = struct {
    events: usize = 0,
    timeouts: usize = 0,
    cancelled: usize = 0,
    last_topic: [64]u8 = undefined,
    last_len: usize = 0,
    last_id: u64 = 0,
    woke: usize = 0,
    fn cb(ctx: ?*anyopaque, _: u64, _: Waiter, r: AwaitResult) void {
        const s: *Rec = @ptrCast(@alignCast(ctx.?));
        switch (r) {
            .event => |ev| {
                s.events += 1;
                @memcpy(s.last_topic[0..ev.topic.len], ev.topic);
                s.last_len = ev.topic.len;
                s.last_id = ev.id;
            },
            .timeout => s.timeouts += 1,
            .cancelled => s.cancelled += 1,
        }
    }
    fn wake(ctx: ?*anyopaque, id: []const u8) void {
        const s: *Rec = @ptrCast(@alignCast(ctx.?));
        if (std.mem.eql(u8, id, "inst1")) s.woke += 1;
    }
    fn sub(ctx: ?*anyopaque, _: *const Event) void {
        const s: *Rec = @ptrCast(@alignCast(ctx.?));
        s.events += 1;
    }
};

test "await: prefix match delivers once, wakes instance, other topics ignored" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var rec: Rec = .{};
    bus.hooks = .{ .ctx = &rec, .on_wake = Rec.wake };
    _ = try bus.awaitTopic("github.pull_request.*", .{ .instance = "inst1" }, 0, &rec, Rec.cb);
    _ = try bus.emit(.{ .topic = "github.push", .source = "http" });
    const id = try bus.emit(.{ .topic = "github.pull_request.opened", .source = "http", .payload = "{\"n\":1}" });
    _ = try bus.emit(.{ .topic = "github.pull_request.closed", .source = "http" });
    _ = bus.dispatch(10);
    try testing.expectEqual(@as(usize, 1), rec.events);
    try testing.expectEqual(@as(usize, 1), rec.woke);
    try testing.expectEqual(id, rec.last_id);
    try testing.expectEqualStrings("github.pull_request.opened", rec.last_topic[0..rec.last_len]);
    try testing.expectEqual(@as(usize, 0), bus.awaiterCount());
    try testing.expectError(error.InvalidPattern, bus.awaitTopic("a*", .{ .client = 1 }, 0, &rec, Rec.cb));
}

test "await: timeout via expire, cancel, deinit cancels the rest" {
    var rec: Rec = .{};
    {
        var bus = try Bus.init(testing.allocator, .{ .max_awaiters = 3 });
        defer bus.deinit();
        _ = try bus.awaitTopic("x", .{ .client = 1 }, 60_000, &rec, Rec.cb);
        const c = try bus.awaitTopic("y", .{ .client = 2 }, 0, &rec, Rec.cb);
        _ = try bus.awaitTopic("*", .{ .client = 3 }, 0, &rec, Rec.cb);
        try testing.expectError(error.TooManyAwaiters, bus.awaitTopic("z", .{ .client = 4 }, 0, &rec, Rec.cb));
        try testing.expectEqual(@as(usize, 0), bus.expire(loop_mod.nowNs()));
        try testing.expectEqual(@as(usize, 1), bus.expire(loop_mod.nowNs() + 61 * std.time.ns_per_s));
        try testing.expect(bus.cancelAwait(c));
        try testing.expect(!bus.cancelAwait(c));
    }
    try testing.expectEqual(@as(usize, 1), rec.timeouts);
    try testing.expectEqual(@as(usize, 2), rec.cancelled);
}

test "loop-driven: emit wakes dispatch, await timeout fires from loop timer" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try Bus.init(testing.allocator, .{ .batch = 4 });
    defer bus.deinit();
    try bus.attach(&loop);
    var rec: Rec = .{};
    var subrec: Rec = .{};
    try bus.subscribe(.{ .ctx = &subrec, .on_event = Rec.sub });
    const t0 = loop_mod.nowNs();
    _ = try bus.awaitTopic("never.happens", .{ .client = 9 }, 20, &rec, Rec.cb);
    for (0..10) |_| _ = try bus.emit(.{ .topic = "t.x" });
    while ((rec.timeouts == 0 or subrec.events < 10) and loop_mod.nowNs() - t0 < 10 * std.time.ns_per_s) _ = try loop.poll({}, 100);
    try testing.expectEqual(@as(usize, 10), subrec.events);
    try testing.expectEqual(@as(usize, 1), rec.timeouts);
    try testing.expect(loop_mod.nowNs() - t0 >= 19 * std.time.ns_per_ms);
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
}
