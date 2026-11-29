//! Single-threaded epoll loop with fd callbacks and a min-heap of timers
//! driven by one timerfd (CLOCK_MONOTONIC, absolute, ns precision).
//! The loop never closes fds it did not create; callers unwatch then close.
const std = @import("std");
const linux = std.os.linux;

pub const fd_t = linux.fd_t;
/// Reentrant: `poll`/`run` called from a callback of the same loop.
pub const SysError = error{ OutOfMemory, SyscallFailed };
pub const TimerError = SysError || error{TimerOverflow};
pub const Error = TimerError || error{ NotWatched, Reentrant };

/// Called on readiness. `revents` is the epoll mask (EPOLL.IN, .PRI, .HUP...).
pub const Callback = *const fn (ctx: ?*anyopaque, loop: *Loop, fd: fd_t, revents: u32) void;
pub const TimerCallback = *const fn (ctx: ?*anyopaque, loop: *Loop, id: TimerId) void;
pub const TimerId = u64;
/// slot index in the low 32 bits, generation in the high 32.
pub const WatchId = u64;

const timer_key: u64 = std.math.maxInt(u64);
const wake_key: u64 = std.math.maxInt(u64) - 1;

const Watch = struct {
    fd: fd_t = -1,
    ctx: ?*anyopaque = null,
    cb: ?Callback = null,
    tag: u64 = 0,
    gen: u32 = 0,
    used: bool = false,
};

const Timer = struct {
    deadline: u64,
    interval: u64,
    id: TimerId,
    ctx: ?*anyopaque,
    cb: TimerCallback,
};

pub const Backend = enum { epoll };

pub fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn check(r: usize) SysError!usize {
    return switch (linux.errno(r)) {
        .SUCCESS => r,
        .NOMEM => error.OutOfMemory,
        else => error.SyscallFailed,
    };
}

pub const Loop = struct {
    gpa: std.mem.Allocator,
    epfd: fd_t,
    timerfd: fd_t,
    wakefd: fd_t,
    /// Set by `stop` from any thread; read by `run`.
    stopping: std.atomic.Value(bool) = .init(false),
    /// Repeating timers stopped because their next deadline overflowed u64.
    timer_overflows: u64 = 0,
    backend: Backend = .epoll,
    watches: std.ArrayList(Watch) = .empty,
    free_slots: std.ArrayList(u32) = .empty,
    heap: std.ArrayList(Timer) = .empty,
    live: std.AutoHashMapUnmanaged(TimerId, void) = .empty,
    next_timer: TimerId = 1,
    armed_deadline: u64 = 0,
    /// Inside `poll`: a nested `poll`/`run` from a callback is refused.
    polling: bool = false,

    pub fn initAlloc(gpa: std.mem.Allocator) Error!Loop {
        const epfd: fd_t = @intCast(try check(linux.epoll_create1(linux.EPOLL.CLOEXEC)));
        errdefer _ = linux.close(epfd);
        const tfd: fd_t = @intCast(try check(linux.timerfd_create(.MONOTONIC, .{ .NONBLOCK = true, .CLOEXEC = true })));
        errdefer _ = linux.close(tfd);
        const wfd: fd_t = @intCast(try check(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC)));
        errdefer _ = linux.close(wfd);
        try ctlAdd(epfd, tfd, linux.EPOLL.IN, timer_key);
        try ctlAdd(epfd, wfd, linux.EPOLL.IN, wake_key);
        return .{ .gpa = gpa, .epfd = epfd, .timerfd = tfd, .wakefd = wfd };
    }

    pub fn deinit(self: *Loop) void {
        _ = linux.close(self.epfd);
        _ = linux.close(self.timerfd);
        _ = linux.close(self.wakefd);
        self.watches.deinit(self.gpa);
        self.free_slots.deinit(self.gpa);
        self.heap.deinit(self.gpa);
        self.live.deinit(self.gpa);
        self.epfd = -1;
    }

    fn ctlAdd(epfd: fd_t, fd: fd_t, mask: u32, key: u64) SysError!void {
        var ev: linux.epoll_event = .{ .events = mask, .data = .{ .u64 = key } };
        _ = try check(linux.epoll_ctl(epfd, linux.EPOLL.CTL_ADD, fd, &ev));
    }

    /// Watch `fd` for `mask` (e.g. EPOLL.IN, or EPOLL.PRI for PSI triggers).
    /// `cb` runs on the loop thread. Level-triggered.
    pub fn watch(self: *Loop, fd: fd_t, mask: u32, ctx: ?*anyopaque, cb: ?Callback, tag: u64) Error!WatchId {
        const slot: u32 = if (self.free_slots.pop()) |s| s else blk: {
            try self.watches.append(self.gpa, .{});
            break :blk @intCast(self.watches.items.len - 1);
        };
        const w = &self.watches.items[slot];
        w.gen +%= 1;
        w.* = .{ .fd = fd, .ctx = ctx, .cb = cb, .tag = tag, .gen = w.gen, .used = true };
        const id: WatchId = (@as(u64, w.gen) << 32) | slot;
        ctlAdd(self.epfd, fd, mask, id) catch |e| {
            w.used = false;
            self.free_slots.append(self.gpa, slot) catch {};
            return e;
        };
        return id;
    }

    pub fn unwatch(self: *Loop, id: WatchId) Error!void {
        const w = self.lookup(id) orelse return error.NotWatched;
        _ = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, w.fd, null);
        w.used = false;
        try self.free_slots.append(self.gpa, @truncate(id));
    }

    fn lookup(self: *Loop, id: WatchId) ?*Watch {
        const slot: u32 = @truncate(id);
        if (slot >= self.watches.items.len) return null;
        const w = &self.watches.items[slot];
        if (!w.used or w.gen != @as(u32, @truncate(id >> 32))) return null;
        return w;
    }

    /// Cross-thread safe: makes a blocked `run` return after this round.
    pub fn stop(self: *Loop) void {
        self.stopping.store(true, .release);
        self.wake();
    }

    pub fn isStopping(self: *const Loop) bool {
        return self.stopping.load(.acquire);
    }

    pub fn wake(self: *Loop) void {
        const one: u64 = 1;
        _ = linux.write(self.wakefd, std.mem.asBytes(&one), 8);
    }

    // ---- timers ----

    /// Fire `cb` after `delay_ns`, then every `interval_ns` if non-zero.
    /// error.TimerOverflow if the first deadline does not fit in u64 ns. A
    /// repeating timer whose next deadline overflows is stopped (logged,
    /// counted in `timer_overflows`) after its last tick.
    pub fn addTimer(self: *Loop, delay_ns: u64, interval_ns: u64, ctx: ?*anyopaque, cb: TimerCallback) TimerError!TimerId {
        const deadline = std.math.add(u64, nowNs(), delay_ns) catch return error.TimerOverflow;
        return self.addTimerAt(deadline, interval_ns, ctx, cb);
    }

    /// Fire `cb` at absolute CLOCK_MONOTONIC `deadline` (`nowNs` scale;
    /// already passed = next round), then every `interval_ns` if non-zero.
    pub fn addTimerAt(self: *Loop, deadline: u64, interval_ns: u64, ctx: ?*anyopaque, cb: TimerCallback) TimerError!TimerId {
        const id = self.next_timer;
        self.next_timer += 1;
        try self.live.put(self.gpa, id, {});
        errdefer _ = self.live.remove(id);
        try self.heapPush(.{ .deadline = deadline, .interval = interval_ns, .id = id, .ctx = ctx, .cb = cb });
        try self.rearm();
        return id;
    }

    /// Returns true if the timer was live.
    pub fn cancelTimer(self: *Loop, id: TimerId) bool {
        const was = self.live.remove(id);
        // Lazy deletion; compact when dead entries dominate.
        if (self.heap.items.len > 64 and self.heap.items.len > 2 * self.live.count()) self.compact();
        return was;
    }

    pub fn timerCount(self: *const Loop) usize {
        return self.live.count();
    }

    fn compact(self: *Loop) void {
        var i: usize = 0;
        while (i < self.heap.items.len) {
            if (!self.live.contains(self.heap.items[i].id)) {
                _ = self.heap.swapRemove(i);
            } else i += 1;
        }
        var k = self.heap.items.len / 2;
        while (k > 0) {
            k -= 1;
            self.siftDown(k);
        }
    }

    fn heapPush(self: *Loop, t: Timer) TimerError!void {
        try self.heap.append(self.gpa, t);
        var i = self.heap.items.len - 1;
        const h = self.heap.items;
        while (i > 0) {
            const p = (i - 1) / 2;
            if (h[p].deadline <= h[i].deadline) break;
            std.mem.swap(Timer, &h[p], &h[i]);
            i = p;
        }
    }

    fn heapPop(self: *Loop) Timer {
        const h = self.heap.items;
        const top = h[0];
        h[0] = h[h.len - 1];
        self.heap.items.len -= 1;
        if (self.heap.items.len > 0) self.siftDown(0);
        return top;
    }

    fn siftDown(self: *Loop, start: usize) void {
        const h = self.heap.items;
        var i = start;
        while (true) {
            const l = 2 * i + 1;
            if (l >= h.len) break;
            var m = l;
            if (l + 1 < h.len and h[l + 1].deadline < h[l].deadline) m = l + 1;
            if (h[i].deadline <= h[m].deadline) break;
            std.mem.swap(Timer, &h[i], &h[m]);
            i = m;
        }
    }

    fn rearm(self: *Loop) TimerError!void {
        const want: u64 = if (self.heap.items.len == 0) 0 else @max(self.heap.items[0].deadline, 1);
        if (want == self.armed_deadline) return;
        self.armed_deadline = want;
        const spec: linux.itimerspec = .{
            .it_interval = .{ .sec = 0, .nsec = 0 },
            .it_value = .{ .sec = @intCast(want / std.time.ns_per_s), .nsec = @intCast(want % std.time.ns_per_s) },
        };
        _ = try check(linux.timerfd_settime(self.timerfd, .{ .ABSTIME = true }, &spec, null));
    }

    fn fireTimers(self: *Loop) void {
        var buf: u64 = 0;
        _ = linux.read(self.timerfd, std.mem.asBytes(&buf), 8);
        self.armed_deadline = 0;
        const now = nowNs();
        while (self.heap.items.len > 0 and self.heap.items[0].deadline <= now) {
            const t = self.heapPop();
            if (!self.live.contains(t.id)) continue;
            if (t.interval == 0) {
                _ = self.live.remove(t.id);
            } else {
                var next = t;
                // Fixed-rate; if we fell behind, skip missed ticks.
                if (nextDeadline(t.deadline, t.interval, now)) |d| {
                    next.deadline = d;
                    self.heapPush(next) catch {
                        _ = self.live.remove(t.id);
                    };
                } else {
                    _ = self.live.remove(t.id);
                    self.timer_overflows += 1;
                    std.log.warn("events: repeating timer {d} stopped: next deadline overflows", .{t.id});
                }
            }
            t.cb(t.ctx, self, t.id);
        }
        self.rearm() catch |e| std.log.err("events: timerfd rearm failed: {s}", .{@errorName(e)});
    }

    // ---- running ----

    /// One epoll round. `timeout_ms` -1 blocks. Returns ready count.
    /// error.Reentrant, before any readiness is consumed, when called (or
    /// via `run`) from inside a callback of this loop: nested pumping would
    /// run other callbacks mid-dispatch and strand the outer round's work.
    pub fn poll(self: *Loop, handler: anytype, timeout_ms: i32) Error!usize {
        if (self.polling) return error.Reentrant;
        self.polling = true;
        defer self.polling = false;
        var evs: [64]linux.epoll_event = undefined;
        const r = linux.epoll_wait(self.epfd, &evs, evs.len, timeout_ms);
        if (linux.errno(r) == .INTR) return 0;
        const n = try check(r);
        for (evs[0..n]) |ev| {
            const key = ev.data.u64;
            if (key == timer_key) {
                self.fireTimers();
            } else if (key == wake_key) {
                var buf: u64 = 0;
                _ = linux.read(self.wakefd, std.mem.asBytes(&buf), 8);
            } else if (self.lookup(key)) |w| {
                if (w.cb) |cb| cb(w.ctx, self, w.fd, ev.events) else callReady(handler, w.tag);
            }
        }
        return n;
    }

    /// Run until `stop` (sticky: a stopped loop returns at once).
    pub fn run(self: *Loop, handler: anytype) Error!void {
        while (!self.isStopping()) _ = try self.poll(handler, -1);
    }
};

/// Next fixed-rate deadline after `prev`, skipping ticks already behind
/// `now`. null when it cannot be represented.
fn nextDeadline(prev: u64, interval: u64, now: u64) ?u64 {
    const d = std.math.add(u64, prev, interval) catch return null;
    if (d > now) return d;
    return std.math.add(u64, now, interval) catch null;
}

fn callReady(handler: anytype, tag: u64) void {
    const H = @TypeOf(handler);
    if (H == void or H == @TypeOf(null)) return;
    const R = @TypeOf(handler.onReady(tag));
    if (@typeInfo(R) == .error_union) {
        handler.onReady(tag) catch |e| std.log.warn("events: onReady({d}) failed: {s}", .{ tag, @errorName(e) });
    } else {
        _ = handler.onReady(tag);
    }
}

// ---- tests (real kernel objects) ----

const testing = std.testing;

test "timers fire in deadline order; cancel and repeat work" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    const Rec = struct {
        order: [64]u64 = undefined,
        n: usize = 0,
        stop_on: u64 = 0,
        fn cb(ctx: ?*anyopaque, l: *Loop, id: TimerId) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            // Timers already due in the same round still fire after stop.
            if (l.isStopping()) return;
            s.order[s.n] = id;
            s.n += 1;
            if (id == s.stop_on or s.n == s.order.len) l.stop();
        }
    };
    var rec: Rec = .{};
    const ms = std.time.ns_per_ms;
    // Absolute deadlines from one base: a preemption between the adds (host
    // load) cannot reorder them or shorten `took`, so the asserts below do
    // not depend on scheduling.
    const t0 = nowNs();
    const t_last = try loop.addTimerAt(t0 + 100 * ms, 0, &rec, Rec.cb);
    rec.stop_on = t_last;
    const t10 = try loop.addTimerAt(t0 + 10 * ms, 0, &rec, Rec.cb);
    const dead = try loop.addTimerAt(t0 + 5 * ms, 0, &rec, Rec.cb);
    const rep = try loop.addTimerAt(t0 + 15 * ms, 7 * ms, &rec, Rec.cb);
    try testing.expect(loop.cancelTimer(dead));
    try testing.expect(!loop.cancelTimer(dead));
    try loop.run({});
    const took = nowNs() - t0;
    try testing.expectEqual(t10, rec.order[0]);
    try testing.expectEqual(t_last, rec.order[rec.n - 1]);
    var reps: usize = 0;
    for (rec.order[1 .. rec.n - 1]) |id| {
        try testing.expectEqual(rep, id);
        reps += 1;
    }
    // At most 13 ticks fit in [15ms, 100ms]; missed ticks are skipped under
    // host load, but the first (deadline 15 < 100) always precedes t_last.
    try testing.expect(reps >= 1 and reps <= 13);
    try testing.expect(took >= 100 * ms);
    try testing.expect(loop.cancelTimer(rep));
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
}

test "timer deadlines use checked arithmetic" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    const C = struct {
        n: usize = 0,
        fn cb(ctx: ?*anyopaque, _: *Loop, _: TimerId) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.n += 1;
        }
    };
    var c: C = .{};
    const max = std.math.maxInt(u64);
    try testing.expectError(error.TimerOverflow, loop.addTimer(max, 0, &c, C.cb));
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
    // First tick fits; the repeat deadline does not: fires once, then stops.
    _ = try loop.addTimer(1, max - 10, &c, C.cb);
    const t0 = nowNs();
    while (c.n == 0 and nowNs() - t0 < 5 * std.time.ns_per_s) _ = try loop.poll({}, 50);
    try testing.expectEqual(@as(usize, 1), c.n);
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
    try testing.expectEqual(@as(u64, 1), loop.timer_overflows);
    try testing.expectEqual(@as(?u64, null), nextDeadline(max - 1, 5, 0));
    try testing.expectEqual(@as(?u64, 35), nextDeadline(10, 10, 25));
    try testing.expectEqual(@as(?u64, 20), nextDeadline(10, 10, 15));
}

test "cancel churn keeps the heap bounded" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    const noop = struct {
        fn cb(_: ?*anyopaque, _: *Loop, _: TimerId) void {}
    }.cb;
    var i: usize = 0;
    while (i < 10_000) : (i += 1) {
        const id = try loop.addTimer(std.time.ns_per_s * 60, 0, null, noop);
        _ = loop.cancelTimer(id);
    }
    try testing.expect(loop.heap.items.len <= 130);
}

test "fd callback and tag handler both dispatch; unwatch stops delivery" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var fds: [2]i32 = undefined;
    _ = try check(linux.pipe2(&fds, .{ .NONBLOCK = true, .CLOEXEC = true }));
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var efd: fd_t = @intCast(try check(linux.eventfd(0, linux.EFD.NONBLOCK)));
    defer _ = linux.close(efd);

    const Cb = struct {
        hits: usize = 0,
        fn cb(ctx: ?*anyopaque, _: *Loop, fd: fd_t, revents: u32) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            var b: [16]u8 = undefined;
            _ = linux.read(fd, &b, b.len);
            if (revents & linux.EPOLL.IN != 0) s.hits += 1;
        }
    };
    const H = struct {
        tags: usize = 0,
        fd: fd_t,
        pub fn onReady(self: *@This(), tag: u64) !void {
            var b: u64 = 0;
            _ = linux.read(self.fd, std.mem.asBytes(&b), 8);
            if (tag == 42) self.tags += 1;
        }
    };
    var c: Cb = .{};
    var h: H = .{ .fd = efd };
    const wid = try loop.watch(fds[0], linux.EPOLL.IN, &c, Cb.cb, 0);
    _ = try loop.watch(efd, linux.EPOLL.IN, null, null, 42);
    _ = linux.write(fds[1], "x", 1);
    const one: u64 = 1;
    _ = linux.write(efd, std.mem.asBytes(&one), 8);
    _ = try loop.poll(&h, 1000);
    try testing.expectEqual(@as(usize, 1), c.hits);
    try testing.expectEqual(@as(usize, 1), h.tags);
    try loop.unwatch(wid);
    try testing.expectError(error.NotWatched, loop.unwatch(wid));
    _ = linux.write(fds[1], "y", 1);
    _ = try loop.poll(&h, 10);
    try testing.expectEqual(@as(usize, 1), c.hits);
    efd = efd;
}

test "stop from another thread unblocks run" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    const T = struct {
        fn go(l: *Loop) void {
            var ts: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
            l.stop();
        }
    };
    const th = try std.Thread.spawn(.{}, T.go, .{&loop});
    try loop.run({});
    th.join();
    try testing.expect(loop.isStopping());
}
