//! Event bus: bounded MPSC queue of owned events, batched dispatch to
//! awaiters (one-shot topic-pattern waits with timeouts) and subscribers
//! (e.g. the actions dispatcher). `emit` is safe from any thread when `gpa`
//! is thread-safe; everything else runs on the loop thread (see `Bus`).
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
pub const AwaitError = error{ InvalidPattern, InvalidInstance, InvalidTimeout, TooManyAwaiters, OutOfMemory, SyscallFailed, NotWatched, TimerOverflow };

/// Longest await timeout: 365 days.
pub const max_await_timeout_ms: u64 = 365 * std.time.ms_per_day;
const no_deadline = std.math.maxInt(u64);

pub const Options = struct {
    /// runtime.max_pending_events.
    max_pending: u32 = 100_000,
    /// Aggregate topic+source+payload bytes of queued events.
    max_pending_bytes: usize = 64 * 1024 * 1024,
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
    /// eventfd writes that failed (not EINTR/EAGAIN); the flag was cleared.
    wake_errors: u64 = 0,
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

/// Instance id: [a-z0-9-], 1..63 bytes (instance.max_id_len).
pub fn validInstanceId(id: []const u8) bool {
    if (id.len == 0 or id.len > 63) return false;
    for (id) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    return true;
}

/// Source: http | socket | cli | schedule | extension | instance:<id>.
pub fn validSource(s: []const u8) bool {
    const fixed = [_][]const u8{ "http", "socket", "cli", "schedule", "extension" };
    for (fixed) |f| if (std.mem.eql(u8, s, f)) return true;
    if (std.mem.startsWith(u8, s, "instance:")) {
        return validInstanceId(s["instance:".len..]);
    }
    return false;
}

fn realtimeNs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(i64, @intCast(ts.sec)) * std.time.ns_per_s + @as(i64, @intCast(ts.nsec));
}

/// Rules for threads and re-entrancy:
/// - `emit` may run on any thread, concurrently with everything else, once
///   `init` has returned and until `deinit` starts. `deinit` requires every
///   producer to be quiesced (joined); nothing else does.
/// - Everything else runs on the loop thread. `attach`/`detach` may run while
///   producers emit: the wake eventfd is created on the first `attach` and
///   lives until `deinit`, so a producer never writes to a closed fd.
/// - Callbacks (awaiters, subscribers) may call `emit` (it only enqueues),
///   `awaitTopic`, `cancelAwait`, `subscribe` and `unsubscribe`. A nested
///   `dispatch` or `expire` from a callback returns 0; the refused work is
///   owed, not dropped: the outer round pays it in a bounded iterative
///   drain when it ends (`endRound`; never recursion). A nested `Loop.poll`/`run` from
///   a callback fails with error.Reentrant before consuming any readiness.
///   Awaiters registered from a callback wait for the next event;
///   subscribers added from a callback receive the next event, even inside
///   the same batch (so subscribe-then-emit never loses the trigger); an
///   unsubscribed subscriber gets no further callbacks, even in this round.
pub const Bus = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    q: queue.MpscQueue(Event),
    /// Live count, enforces max_pending exactly (ring capacity is a power of 2).
    pending: std.atomic.Value(u32) = .init(0),
    /// Bytes held by queued events, enforces max_pending_bytes.
    pending_bytes: std.atomic.Value(usize) = .init(0),
    next_id: std.atomic.Value(u64) = .init(1),
    awaiters: std.ArrayList(Awaiter) = .empty,
    next_await: u64 = 1,
    /// Ids picked for one delivery round; capacity kept >= awaiters.len.
    snap: std.ArrayList(u64) = .empty,
    subscribers: std.ArrayList(SubEntry) = .empty,
    subs_dirty: bool = false,
    /// Inside dispatch/expire: guards against recursive delivery.
    busy: bool = false,
    /// A nested `dispatch` was refused while busy: re-signal when done.
    dispatch_owed: bool = false,
    /// A nested `expire` was refused while busy: run it when done.
    expire_owed: bool = false,
    hooks: Hooks = .{},
    // Counters (atomics: emit can race).
    emitted: std.atomic.Value(u64) = .init(0),
    dropped_full: std.atomic.Value(u64) = .init(0),
    dropped_too_large: std.atomic.Value(u64) = .init(0),
    rejected_invalid: std.atomic.Value(u64) = .init(0),
    wake_errors: std.atomic.Value(u64) = .init(0),
    dispatched: u64 = 0,
    // Loop attachment.
    loop: ?*Loop = null,
    /// Created on first attach, closed in deinit. -1 = never attached.
    wakefd: std.atomic.Value(linux.fd_t) = .init(-1),
    watch_id: loop_mod.WatchId = 0,
    /// True while an eventfd wakeup is outstanding (coalesces writes).
    wake_pending: std.atomic.Value(bool) = .init(false),

    const SubEntry = struct {
        sub: Subscriber,
        state: enum { live, pending, dead } = .live,
    };

    pub fn init(gpa: std.mem.Allocator, opts: Options) error{OutOfMemory}!Bus {
        return .{
            .gpa = gpa,
            .opts = opts,
            .q = try queue.MpscQueue(Event).init(gpa, @max(opts.max_pending, 1)),
        };
    }

    /// Frees queued events; cancels awaiters (callbacks get `.cancelled`).
    /// Producers must be quiesced first.
    pub fn deinit(self: *Bus) void {
        self.detach();
        const fd = self.wakefd.swap(-1, .seq_cst);
        if (fd >= 0) _ = linux.close(fd);
        while (self.q.tryPop()) |ev| freeEvent(self.gpa, ev);
        while (self.awaiters.items.len > 0) {
            const a = self.awaiters.pop().?;
            a.cb(a.ctx, a.id, a.waiter, .cancelled);
            self.gpa.free(a.buf);
        }
        self.awaiters.deinit(self.gpa);
        self.snap.deinit(self.gpa);
        self.subscribers.deinit(self.gpa);
        self.q.deinit(self.gpa);
    }

    /// Add a subscriber. From inside a callback it is activated before the
    /// next event is delivered (it never sees the current one).
    pub fn subscribe(self: *Bus, s: Subscriber) error{OutOfMemory}!void {
        try self.subscribers.append(self.gpa, .{ .sub = s, .state = if (self.busy) .pending else .live });
        if (self.busy) self.subs_dirty = true;
    }

    /// Remove the subscriber with the same ctx and callback. It gets no
    /// further callbacks; from inside a callback the list is compacted when
    /// the current dispatch ends. Returns false if not subscribed.
    pub fn unsubscribe(self: *Bus, s: Subscriber) bool {
        for (self.subscribers.items, 0..) |*e, i| {
            if (e.state == .dead or e.sub.ctx != s.ctx or e.sub.on_event != s.on_event) continue;
            if (self.busy) {
                e.state = .dead;
                self.subs_dirty = true;
            } else _ = self.subscribers.orderedRemove(i);
            return true;
        }
        return false;
    }

    pub fn subscriberCount(self: *const Bus) usize {
        var n: usize = 0;
        for (self.subscribers.items) |e| n += @intFromBool(e.state != .dead);
        return n;
    }

    fn settleSubscribers(self: *Bus) void {
        var i: usize = 0;
        while (i < self.subscribers.items.len) {
            const e = &self.subscribers.items[i];
            if (e.state == .dead) {
                _ = self.subscribers.orderedRemove(i);
                continue;
            }
            e.state = .live;
            i += 1;
        }
        self.subs_dirty = false;
    }

    pub fn stats(self: *const Bus) Stats {
        return .{
            .emitted = self.emitted.load(.monotonic),
            .dispatched = self.dispatched,
            .dropped_full = self.dropped_full.load(.monotonic),
            .dropped_too_large = self.dropped_too_large.load(.monotonic),
            .rejected_invalid = self.rejected_invalid.load(.monotonic),
            .wake_errors = self.wake_errors.load(.monotonic),
        };
    }

    pub fn pendingCount(self: *const Bus) u32 {
        return self.pending.load(.acquire);
    }

    pub fn pendingBytes(self: *const Bus) usize {
        return self.pending_bytes.load(.acquire);
    }

    /// Copy the event into one owned allocation and enqueue it. Returns its id.
    /// Never blocks: past max_pending events or max_pending_bytes it fails
    /// with QueueFull and counts a drop.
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
        const total = in.topic.len + in.source.len + in.payload.len;
        // Reserve count and bytes first so both caps are exact.
        const prev = self.pending.fetchAdd(1, .acq_rel);
        if (prev >= self.opts.max_pending) {
            _ = self.pending.fetchSub(1, .acq_rel);
            _ = self.dropped_full.fetchAdd(1, .monotonic);
            return error.QueueFull;
        }
        errdefer _ = self.pending.fetchSub(1, .acq_rel);
        const prev_bytes = self.pending_bytes.fetchAdd(total, .acq_rel);
        if (prev_bytes +| total > self.opts.max_pending_bytes) {
            _ = self.pending_bytes.fetchSub(total, .acq_rel);
            _ = self.dropped_full.fetchAdd(1, .monotonic);
            return error.QueueFull;
        }
        errdefer _ = self.pending_bytes.fetchSub(total, .acq_rel);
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

    /// Producer side of the wakeup. `wake_pending` true means one wake write
    /// is owed or already made, by whichever thread flipped it false->true,
    /// and the consumer has not yet answered it with its clearing exchange.
    /// - Our swap returns false: this thread now owes the write and makes it
    ///   below (on failure it clears the flag so the next emit owes it).
    /// - Our swap returns true: another thread owes the write or has already
    ///   made it; either way the eventfd becomes readable, and onWake clears
    ///   the flag before it dispatches, so it sees this event.
    /// Invariant: after an event is published, a wake write is made after
    /// the last clearing exchange that precedes the publish.
    fn signal(self: *Bus) void {
        const fd = self.wakefd.load(.seq_cst);
        if (fd < 0) return; // never attached: attach wakes for queued events
        if (self.wake_pending.swap(true, .seq_cst)) return;
        writeWake(fd) catch {
            self.wake_pending.store(false, .seq_cst);
            _ = self.wake_errors.fetchAdd(1, .monotonic);
        };
    }

    fn writeWake(fd: linux.fd_t) error{WakeFailed}!void {
        const one: u64 = 1;
        while (true) {
            const r = linux.write(fd, std.mem.asBytes(&one), 8);
            switch (linux.errno(r)) {
                .SUCCESS => return,
                .INTR => continue,
                // Counter at its maximum: it is nonzero, so a wakeup is due.
                .AGAIN => return,
                else => return error.WakeFailed,
            }
        }
    }

    /// Deliver up to `max` queued events, then pay work owed from callbacks
    /// (see `endRound`). Returns how many events were delivered, owed ones
    /// included. Returns 0 when called from inside a callback: the call is
    /// owed, never dropped.
    pub fn dispatch(self: *Bus, max: usize) usize {
        if (self.busy) {
            self.dispatch_owed = true;
            return 0;
        }
        self.busy = true;
        const n = self.dispatchRound(max);
        return n + self.endRound();
    }

    /// One batch with `busy` held. Callbacks may owe more work; they never
    /// recurse into delivery.
    fn dispatchRound(self: *Bus, max: usize) usize {
        var n: usize = 0;
        while (n < max) : (n += 1) {
            const ev = self.q.tryPop() orelse break;
            self.deliver(&ev);
            freeEvent(self.gpa, ev);
            _ = self.pending_bytes.fetchSub(ev.topic.len + ev.source.len + ev.payload.len, .acq_rel);
            _ = self.pending.fetchSub(1, .acq_rel);
            // Membership changed in a callback: apply it before the next
            // event, so a subscribe-then-emit in one batch is not lost.
            if (self.subs_dirty) self.settleSubscribers();
        }
        self.dispatched += n;
        return n;
    }

    /// Upper bound on owed rounds paid when one dispatch/expire ends.
    pub const max_owed_rounds = 64;

    /// Leave a dispatch/expire round and pay work refused during it, as a
    /// bounded iterative drain: `busy` stays held, so a callback that owes
    /// more work (a nested expire, a short wait re-registered on timeout, a
    /// nested dispatch) only sets a flag; the stack never grows with it.
    /// - Owed expiry runs inline with a fresh clock.
    /// - Owed dispatch: attached, the wake is re-signalled (the loop drains);
    ///   unattached there is no wake, so up to `opts.batch` events per round
    ///   are delivered inline.
    /// After `max_owed_rounds`, leftover work is handed back: attached, to the
    /// loop (wake / an immediate timer); unattached, the flags stay set and
    /// the next `dispatch` or `expire` pays them first.
    /// Returns events delivered by owed dispatch rounds.
    fn endRound(self: *Bus) usize {
        var delivered: usize = 0;
        var rounds: usize = 0;
        while (rounds < max_owed_rounds) : (rounds += 1) {
            self.settleSubscribers();
            if (self.expire_owed) {
                self.expire_owed = false;
                _ = self.expireRound(loop_mod.nowNs());
            } else if (self.dispatch_owed and self.loop == null) {
                self.dispatch_owed = false;
                delivered += self.dispatchRound(self.opts.batch);
            } else break;
        }
        self.settleSubscribers();
        self.busy = false;
        if (self.loop) |l| {
            if (self.dispatch_owed) {
                self.dispatch_owed = false;
                if (self.pendingCount() > 0) self.signal();
            }
            if (self.expire_owed) {
                // Next loop iteration, not this stack. On failure the flag
                // stays; each timed awaiter also has its own timer.
                if (l.addTimerAt(loop_mod.nowNs(), 0, self, onAwaitTimer)) |_| {
                    self.expire_owed = false;
                } else |_| {}
            }
        }
        return delivered;
    }

    /// Work refused from callbacks and not yet paid (unattached bus past
    /// `max_owed_rounds`). The next `dispatch` or `expire` pays it.
    pub fn owedWork(self: *const Bus) bool {
        return self.expire_owed or self.dispatch_owed;
    }

    fn findAwaiter(self: *const Bus, id: u64) ?usize {
        for (self.awaiters.items, 0..) |a, i| if (a.id == id) return i;
        return null;
    }

    /// Remove awaiter `idx`, cancel its timer, call back, free it.
    fn finish(self: *Bus, idx: usize, result: AwaitResult) void {
        const a = self.awaiters.swapRemove(idx);
        if (a.timer != 0) if (self.loop) |l| {
            _ = l.cancelTimer(a.timer);
        };
        if (result == .event and a.waiter == .instance) if (self.hooks.on_wake) |w| w(self.hooks.ctx, a.waiter.instance);
        a.cb(a.ctx, a.id, a.waiter, result);
        self.gpa.free(a.buf);
    }

    /// Awaiters first, then subscribers. Eligible awaiters are fixed before
    /// any callback runs (a stable id snapshot), and each is looked up again
    /// before delivery, so a callback that cancels or adds awaiters cannot
    /// make this round skip or double-deliver one.
    ///
    /// Precedence: an awaiter whose deadline has passed when its turn comes
    /// gets `.timeout`, never the event (deadline <= now counts as passed).
    fn deliver(self: *Bus, ev: *const Event) void {
        const limit = self.next_await;
        self.snap.clearRetainingCapacity();
        for (self.awaiters.items) |a| {
            if (a.id < limit and topicMatches(a.pattern, ev.topic)) self.snap.appendAssumeCapacity(a.id);
        }
        var k: usize = 0;
        // Index loop: awaitTopic from a callback may grow `snap`'s buffer.
        while (k < self.snap.items.len) : (k += 1) {
            const idx = self.findAwaiter(self.snap.items[k]) orelse continue;
            const deadline = self.awaiters.items[idx].deadline;
            // Clock read per waiter at its delivery: an earlier slow callback
            // must not let a since-expired waiter take the event.
            const expired = deadline != no_deadline and deadline <= loop_mod.nowNs();
            self.finish(idx, if (expired) .timeout else .{ .event = ev });
        }
        // Entries appended during this loop are .pending; none are removed.
        var i: usize = 0;
        while (i < self.subscribers.items.len) : (i += 1) {
            const e = self.subscribers.items[i];
            if (e.state == .live) e.sub.on_event(e.sub.ctx, ev);
        }
    }

    /// One-shot wait for the next event matching `pattern`. `timeout_ms` 0 =
    /// no timeout, at most `max_await_timeout_ms`. The waiter's instance id
    /// is copied and must be a valid instance id ([a-z0-9-]{1,63}). Without
    /// an attached loop the deadline still counts: `attach` arms it, and
    /// delivery after it has passed is a timeout.
    pub fn awaitTopic(self: *Bus, pattern: []const u8, waiter: Waiter, timeout_ms: u64, ctx: ?*anyopaque, cb: AwaitFn) AwaitError!u64 {
        if (!validPattern(pattern)) return error.InvalidPattern;
        if (waiter == .instance and !validInstanceId(waiter.instance)) return error.InvalidInstance;
        if (timeout_ms > max_await_timeout_ms) return error.InvalidTimeout;
        if (self.awaiters.items.len >= self.opts.max_awaiters) return error.TooManyAwaiters;
        const timeout_ns = std.math.mul(u64, timeout_ms, std.time.ns_per_ms) catch return error.InvalidTimeout;
        const deadline = if (timeout_ms == 0) no_deadline else std.math.add(u64, loop_mod.nowNs(), timeout_ns) catch return error.InvalidTimeout;
        if (deadline == no_deadline and timeout_ms != 0) return error.InvalidTimeout;
        try self.snap.ensureTotalCapacity(self.gpa, self.awaiters.items.len + 1);
        try self.awaiters.ensureUnusedCapacity(self.gpa, 1);
        const extra = if (waiter == .instance) waiter.instance.len else 0;
        const buf = try self.gpa.alloc(u8, pattern.len + extra);
        errdefer self.gpa.free(buf);
        @memcpy(buf[0..pattern.len], pattern);
        var w = waiter;
        if (waiter == .instance) {
            @memcpy(buf[pattern.len..], waiter.instance);
            w = .{ .instance = buf[pattern.len..] };
        }
        var a: Awaiter = .{
            .id = self.next_await,
            .buf = buf,
            .pattern = buf[0..pattern.len],
            .waiter = w,
            .deadline = deadline,
            .ctx = ctx,
            .cb = cb,
        };
        if (timeout_ms != 0) if (self.loop) |l| {
            a.timer = try l.addTimerAt(deadline, 0, self, onAwaitTimer);
        };
        self.next_await += 1;
        self.awaiters.appendAssumeCapacity(a);
        return a.id;
    }

    /// Returns true if it was pending; its callback gets `.cancelled`.
    pub fn cancelAwait(self: *Bus, id: u64) bool {
        const idx = self.findAwaiter(id) orelse return false;
        self.finish(idx, .cancelled);
        return true;
    }

    /// Time out every awaiter whose deadline is <= `now_ns`. Returns count.
    /// Returns 0 when called from inside a callback (owed: the outer round
    /// runs an expiry with a fresh clock when it ends).
    pub fn expire(self: *Bus, now_ns: u64) usize {
        if (self.busy) {
            self.expire_owed = true;
            return 0;
        }
        self.busy = true;
        const n = self.expireRound(now_ns);
        _ = self.endRound();
        return n;
    }

    /// One expiry pass with `busy` held.
    fn expireRound(self: *Bus, now_ns: u64) usize {
        self.snap.clearRetainingCapacity();
        for (self.awaiters.items) |a| if (a.deadline <= now_ns) self.snap.appendAssumeCapacity(a.id);
        var n: usize = 0;
        var k: usize = 0;
        while (k < self.snap.items.len) : (k += 1) {
            const idx = self.findAwaiter(self.snap.items[k]) orelse continue;
            self.finish(idx, .timeout);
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
    /// (at most one write per batch), and the loop drains in `opts.batch`
    /// chunks. Arms timers for timed waits registered while detached, with
    /// their original deadlines (already passed = fires at once). Attaching
    /// again first detaches. Safe while producers emit.
    pub fn attach(self: *Bus, loop: *Loop) loop_mod.Error!void {
        if (self.loop != null) self.detach();
        var fd = self.wakefd.load(.seq_cst);
        if (fd < 0) {
            fd = @intCast(try loop_mod.check(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC)));
            self.wakefd.store(fd, .seq_cst);
        }
        self.watch_id = try loop.watch(fd, linux.EPOLL.IN, self, onWake, 0);
        errdefer {
            loop.unwatch(self.watch_id) catch {};
            for (self.awaiters.items) |*a| if (a.timer != 0) {
                _ = loop.cancelTimer(a.timer);
                a.timer = 0;
            };
        }
        for (self.awaiters.items) |*a| if (a.deadline != no_deadline) {
            a.timer = try loop.addTimerAt(a.deadline, 0, self, onAwaitTimer);
        };
        self.loop = loop;
        // Wake once unconditionally: covers events queued before the fd
        // existed or while detached. A spurious wake costs one empty batch.
        self.wake_pending.store(true, .seq_cst);
        writeWake(fd) catch {
            self.wake_pending.store(false, .seq_cst);
            _ = self.wake_errors.fetchAdd(1, .monotonic);
        };
    }

    /// Stop driving from the loop. Timed waits keep their deadlines (re-armed
    /// by the next `attach`); the wake state is reset; the eventfd stays open
    /// for producers until `deinit`.
    pub fn detach(self: *Bus) void {
        const l = self.loop orelse return;
        l.unwatch(self.watch_id) catch {};
        for (self.awaiters.items) |*a| if (a.timer != 0) {
            _ = l.cancelTimer(a.timer);
            a.timer = 0;
        };
        self.loop = null;
        self.watch_id = 0;
        const fd = self.wakefd.load(.seq_cst);
        var b: u64 = 0;
        if (fd >= 0) _ = linux.read(fd, std.mem.asBytes(&b), 8);
        self.wake_pending.store(false, .seq_cst);
    }

    fn onWake(ctx: ?*anyopaque, _: *Loop, fd: linux.fd_t, _: u32) void {
        const self: *Bus = @ptrCast(@alignCast(ctx.?));
        var b: u64 = 0;
        _ = linux.read(fd, std.mem.asBytes(&b), 8);
        // Clear with an RMW, then drain: any producer whose swap saw `true`
        // published before this exchange, so the dispatch below sees it; any
        // later producer sees `false` and writes again.
        _ = self.wake_pending.swap(false, .seq_cst);
        const n = self.dispatch(self.opts.batch);
        // Batch full: more may be ready. Re-signal so other fds get a turn
        // between batches. (n < batch with a non-empty ring means a producer
        // is mid-publish; its own signal wakes us, so no spin here.)
        if (n == self.opts.batch) self.signal();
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

// ---- c5-fix regression tests ----

test "stress: producers + loop consumer, nothing stranded after producers stop" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    // Small ring and batch so QueueFull, coalescing and re-signal all happen.
    var bus = try Bus.init(std.heap.smp_allocator, .{ .max_pending = 64, .batch = 8 });
    defer bus.deinit();
    const Count = struct {
        n: usize = 0,
        fn sub(ctx: ?*anyopaque, _: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.n += 1;
        }
    };
    var count: Count = .{};
    try bus.subscribe(.{ .ctx = &count, .on_event = Count.sub });
    const producers = 4;
    const per = 5_000;
    var finished: std.atomic.Value(u32) = .init(0);
    var cancel: std.atomic.Value(bool) = .init(false);
    var failed: std.atomic.Value(bool) = .init(false);
    const P = struct {
        fn run(b: *Bus, done: *std.atomic.Value(u32), stop: *std.atomic.Value(bool), bad: *std.atomic.Value(bool)) void {
            defer _ = done.fetchAdd(1, .release);
            var i: usize = 0;
            while (i < per and !stop.load(.acquire)) {
                if (b.emit(.{ .topic = "s.t", .payload = "{}" })) |_| {
                    i += 1;
                } else |e| switch (e) {
                    error.QueueFull => _ = linux.sched_yield(),
                    else => {
                        bad.store(true, .release);
                        return;
                    },
                }
            }
        }
    };
    // Producers start before attach: the first attach must pick up their events.
    var threads: [producers]std.Thread = undefined;
    var spawned: usize = 0;
    // Every exit path (including a failed `try` below) cancels, then joins.
    defer {
        cancel.store(true, .release);
        for (threads[0..spawned]) |t| t.join();
    }
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, P.run, .{ &bus, &finished, &cancel, &failed });
        spawned += 1;
    }
    try bus.attach(&loop);
    const total = producers * per;
    const t0 = loop_mod.nowNs();
    var churn: usize = 0;
    var stranded = false;
    while (count.n < total and loop_mod.nowNs() - t0 < 60 * std.time.ns_per_s) {
        if (failed.load(.acquire)) return error.ProducerFailed;
        const all_done = finished.load(.acquire) == producers;
        const ready = try loop.poll({}, if (all_done) 1000 else 50);
        if (all_done and ready == 0 and count.n < total) {
            // A full second with work queued and no wakeup: stranded.
            stranded = true;
            break;
        }
        // Detach/attach churn while producers run (fd stays valid).
        if (count.n / 2000 > churn) {
            churn += 1;
            bus.detach();
            try bus.attach(&loop);
        }
    }
    try testing.expect(!stranded);
    try testing.expectEqual(@as(usize, total), count.n);
    try testing.expectEqual(@as(u32, 0), bus.pendingCount());
    try testing.expectEqual(@as(usize, 0), bus.pendingBytes());
    try testing.expectEqual(@as(u64, 0), bus.stats().wake_errors);
    try testing.expect(churn > 0);
}

test "re-entrancy: nested dispatch is a no-op, emit enqueues, sub changes deferred" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    const S = struct {
        bus: *Bus,
        nested: usize = 99,
        seen: usize = 0,
        late_seen: usize = 0,
        victim_seen: usize = 0,
        late: Subscriber = undefined,
        victim: Subscriber = undefined,
        fn main(ctx: ?*anyopaque, ev: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.seen += 1;
            if (std.mem.eql(u8, ev.topic, "first")) {
                s.nested = s.bus.dispatch(100);
                _ = s.bus.emit(.{ .topic = "second" }) catch unreachable;
                s.bus.subscribe(s.late) catch unreachable;
                _ = s.bus.unsubscribe(s.victim);
            }
        }
        fn lateCb(ctx: ?*anyopaque, _: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.late_seen += 1;
        }
        fn victimCb(ctx: ?*anyopaque, _: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.victim_seen += 1;
        }
    };
    var s: S = .{ .bus = &bus };
    s.late = .{ .ctx = &s, .on_event = S.lateCb };
    s.victim = .{ .ctx = &s, .on_event = S.victimCb };
    try bus.subscribe(.{ .ctx = &s, .on_event = S.main });
    try bus.subscribe(s.victim);
    _ = try bus.emit(.{ .topic = "first" });
    // One call delivers "first" and the "second" it enqueued.
    try testing.expectEqual(@as(usize, 2), bus.dispatch(100));
    try testing.expectEqual(@as(usize, 0), s.nested);
    try testing.expectEqual(@as(usize, 2), s.seen);
    // Victim was unsubscribed before its turn on "first": no callbacks at all.
    try testing.expectEqual(@as(usize, 0), s.victim_seen);
    // Late subscriber missed "first" (added during it) but got "second",
    // the next event of the same batch.
    try testing.expectEqual(@as(usize, 1), s.late_seen);
    try testing.expectEqual(@as(usize, 2), bus.subscriberCount());
    _ = try bus.emit(.{ .topic = "third" });
    _ = bus.dispatch(100);
    try testing.expectEqual(@as(usize, 2), s.late_seen);
    try testing.expect(bus.unsubscribe(s.late));
    try testing.expect(!bus.unsubscribe(s.late));
}

test "awaiter removal during delivery: [A unmatched, B match, C match], B cancels A" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    const Tag = std.meta.Tag(AwaitResult);
    const S = struct {
        bus: *Bus,
        a: u64 = 0,
        a_res: ?Tag = null,
        b_res: ?Tag = null,
        c_res: ?Tag = null,
        fn cb(ctx: ?*anyopaque, _: u64, w: Waiter, r: AwaitResult) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (w.client) {
                1 => s.a_res = r,
                2 => {
                    s.b_res = r;
                    _ = s.bus.cancelAwait(s.a);
                },
                3 => s.c_res = r,
                else => unreachable,
            }
        }
    };
    var s: S = .{ .bus = &bus };
    s.a = try bus.awaitTopic("other", .{ .client = 1 }, 0, &s, S.cb);
    _ = try bus.awaitTopic("hit", .{ .client = 2 }, 0, &s, S.cb);
    _ = try bus.awaitTopic("hit", .{ .client = 3 }, 0, &s, S.cb);
    _ = try bus.emit(.{ .topic = "hit" });
    _ = bus.dispatch(10);
    try testing.expectEqual(@as(?Tag, .cancelled), s.a_res);
    try testing.expectEqual(@as(?Tag, .event), s.b_res);
    try testing.expectEqual(@as(?Tag, .event), s.c_res);
    try testing.expectEqual(@as(usize, 0), bus.awaiterCount());
}

test "await validation: instance ids, timeout bounds, checked deadline" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var rec: Rec = .{};
    try testing.expectError(error.InvalidInstance, bus.awaitTopic("a", .{ .instance = "" }, 0, &rec, Rec.cb));
    try testing.expectError(error.InvalidInstance, bus.awaitTopic("a", .{ .instance = "Bad_Id" }, 0, &rec, Rec.cb));
    try testing.expectError(error.InvalidInstance, bus.awaitTopic("a", .{ .instance = "a" ** 64 }, 0, &rec, Rec.cb));
    try testing.expectError(error.InvalidTimeout, bus.awaitTopic("a", .{ .client = 1 }, std.math.maxInt(u64), &rec, Rec.cb));
    try testing.expectError(error.InvalidTimeout, bus.awaitTopic("a", .{ .client = 1 }, max_await_timeout_ms + 1, &rec, Rec.cb));
    _ = try bus.awaitTopic("a", .{ .instance = "ok-" ** 21 }, max_await_timeout_ms, &rec, Rec.cb);
    try testing.expectEqual(@as(usize, 1), bus.awaiterCount());
    try testing.expect(validInstanceId("a" ** 63));
}

test "timed waits: deadline passed before delivery is a timeout, never the event" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var rec: Rec = .{};
    // No loop: deadline recorded, not armed.
    _ = try bus.awaitTopic("x", .{ .client = 1 }, 1, &rec, Rec.cb);
    _ = try bus.awaitTopic("x", .{ .client = 2 }, 0, &rec, Rec.cb);
    var ts: linux.timespec = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    _ = try bus.emit(.{ .topic = "x" });
    _ = bus.dispatch(10);
    try testing.expectEqual(@as(usize, 1), rec.timeouts);
    try testing.expectEqual(@as(usize, 1), rec.events);
}

test "timed waits registered before attach or across detach fire from the loop" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var rec: Rec = .{};
    const t0 = loop_mod.nowNs();
    _ = try bus.awaitTopic("never", .{ .client = 1 }, 20, &rec, Rec.cb);
    try bus.attach(&loop);
    try testing.expectEqual(@as(usize, 1), loop.timerCount());
    _ = try bus.awaitTopic("never", .{ .client = 2 }, 40, &rec, Rec.cb);
    bus.detach();
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
    try bus.attach(&loop);
    try testing.expectEqual(@as(usize, 2), loop.timerCount());
    while (rec.timeouts < 2 and loop_mod.nowNs() - t0 < 10 * std.time.ns_per_s) _ = try loop.poll({}, 100);
    try testing.expectEqual(@as(usize, 2), rec.timeouts);
    try testing.expect(loop_mod.nowNs() - t0 >= 39 * std.time.ns_per_ms);
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
}

test "max_pending_bytes: aggregate admission returns QueueFull and recovers" {
    var bus = try Bus.init(testing.allocator, .{ .max_pending_bytes = 20 });
    defer bus.deinit();
    _ = try bus.emit(.{ .topic = "a.b", .payload = "1234567" }); // 3+3+7 = 13
    try testing.expectError(error.QueueFull, bus.emit(.{ .topic = "a.b", .payload = "12" })); // 13+8 > 20
    _ = try bus.emit(.{ .topic = "a.b", .payload = "1" }); // 13+7 = 20
    try testing.expectEqual(@as(usize, 20), bus.pendingBytes());
    try testing.expectEqual(@as(u64, 1), bus.stats().dropped_full);
    _ = bus.dispatch(10);
    try testing.expectEqual(@as(usize, 0), bus.pendingBytes());
    _ = try bus.emit(.{ .topic = "a.b", .payload = "12" });
}

// ---- c5-fix2 regression tests ----

test "fix2: loop.poll/run from a dispatching callback is Reentrant; nothing stranded" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    try bus.attach(&loop);
    const S = struct {
        bus: *Bus,
        loop: *Loop,
        poll_err: ?anyerror = null,
        run_err: ?anyerror = null,
        seen: usize = 0,
        fn on(ctx: ?*anyopaque, ev: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.seen += 1;
            if (!std.mem.eql(u8, ev.topic, "first")) return;
            // Queue more work (wakefd readable), then try to pump.
            _ = s.bus.emit(.{ .topic = "second" }) catch unreachable;
            if (s.loop.poll({}, 0)) |_| {} else |e| s.poll_err = e;
            if (s.loop.run({})) |_| {} else |e| s.run_err = e;
        }
    };
    var s: S = .{ .bus = &bus, .loop = &loop };
    try bus.subscribe(.{ .ctx = &s, .on_event = S.on });
    _ = try bus.emit(.{ .topic = "first" });
    const t0 = loop_mod.nowNs();
    while (s.seen < 2 and loop_mod.nowNs() - t0 < 5 * std.time.ns_per_s) _ = try loop.poll({}, 100);
    try testing.expectEqual(@as(?anyerror, error.Reentrant), s.poll_err);
    try testing.expectEqual(@as(?anyerror, error.Reentrant), s.run_err);
    try testing.expectEqual(@as(usize, 2), s.seen);
    try testing.expectEqual(@as(u32, 0), bus.pendingCount());
}

test "fix2: subscribe then emit the trigger in one batch: trigger not lost" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try Bus.init(testing.allocator, .{ .batch = 256 });
    defer bus.deinit();
    try bus.attach(&loop);
    const S = struct {
        bus: *Bus,
        late: Subscriber = undefined,
        triggers: usize = 0,
        fn first(ctx: ?*anyopaque, ev: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!std.mem.eql(u8, ev.topic, "setup")) return;
            s.bus.subscribe(s.late) catch unreachable;
            _ = s.bus.emit(.{ .topic = "trigger" }) catch unreachable;
        }
        fn lateCb(ctx: ?*anyopaque, ev: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.eql(u8, ev.topic, "trigger")) s.triggers += 1;
        }
    };
    var s: S = .{ .bus = &bus };
    s.late = .{ .ctx = &s, .on_event = S.lateCb };
    try bus.subscribe(.{ .ctx = &s, .on_event = S.first });
    _ = try bus.emit(.{ .topic = "setup" });
    // Direct: one dispatch call covers "setup" and the "trigger" it queued.
    try testing.expectEqual(@as(usize, 2), bus.dispatch(100));
    try testing.expectEqual(@as(usize, 1), s.triggers);
    // Loop-driven, with the setup in the middle of a batch.
    try testing.expect(bus.unsubscribe(s.late));
    _ = try bus.emit(.{ .topic = "noise" });
    _ = try bus.emit(.{ .topic = "setup" });
    _ = try bus.emit(.{ .topic = "noise" });
    const t0 = loop_mod.nowNs();
    while (s.triggers < 2 and loop_mod.nowNs() - t0 < 5 * std.time.ns_per_s) _ = try loop.poll({}, 100);
    try testing.expectEqual(@as(usize, 2), s.triggers);
}

test "fix2: slow first callback: second waiter past its deadline gets timeout" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    const Tag = std.meta.Tag(AwaitResult);
    const S = struct {
        r1: ?Tag = null,
        r2: ?Tag = null,
        fn cb(ctx: ?*anyopaque, _: u64, w: Waiter, r: AwaitResult) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (w.client == 1) {
                s.r1 = r;
                // Sleep well past waiter 2's 30 ms deadline.
                var ts: linux.timespec = .{ .sec = 0, .nsec = 80 * std.time.ns_per_ms };
                _ = linux.nanosleep(&ts, null);
            } else s.r2 = r;
        }
    };
    var s: S = .{};
    _ = try bus.awaitTopic("x", .{ .client = 1 }, 60_000, &s, S.cb);
    _ = try bus.awaitTopic("x", .{ .client = 2 }, 30, &s, S.cb);
    _ = try bus.emit(.{ .topic = "x" });
    _ = bus.dispatch(10);
    try testing.expectEqual(@as(?Tag, .event), s.r1);
    try testing.expectEqual(@as(?Tag, .timeout), s.r2);
}

test "fix2: timers armed at absolute deadlines; expire refused in a callback is owed" {
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    try bus.attach(&loop);
    var rec: Rec = .{};
    _ = try bus.awaitTopic("never", .{ .client = 1 }, 25, &rec, Rec.cb);
    // The loop's heap holds exactly the awaiter's absolute deadline.
    try testing.expectEqual(bus.awaiters.items[0].deadline, loop.heap.items[0].deadline);
    // A callback that calls expire after the deadline: refused (busy), then
    // paid when the round ends.
    const S = struct {
        bus: *Bus,
        got: usize = 99,
        fn on(ctx: ?*anyopaque, _: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            var ts: linux.timespec = .{ .sec = 0, .nsec = 40 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
            s.got = s.bus.expire(loop_mod.nowNs());
        }
    };
    var s: S = .{ .bus = &bus };
    try bus.subscribe(.{ .ctx = &s, .on_event = S.on });
    _ = try bus.emit(.{ .topic = "go" });
    try testing.expectEqual(@as(usize, 1), bus.dispatch(1));
    try testing.expectEqual(@as(usize, 0), s.got);
    try testing.expectEqual(@as(usize, 1), rec.timeouts);
    try testing.expectEqual(@as(usize, 0), bus.awaiterCount());
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
}

test "fix2: instance sources follow instance id rules" {
    try testing.expect(validSource("instance:rev-1"));
    try testing.expect(!validSource("instance:Rev1"));
    try testing.expect(!validSource("instance:a_b"));
    try testing.expect(!validSource("instance:" ++ "a" ** 64));
    try testing.expect(validSource("instance:" ++ "a" ** 63));
}

test "h-c5c9: unattached nested dispatch is paid inline, not lost" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    const S = struct {
        bus: *Bus,
        seen: usize = 0,
        fn on(ctx: ?*anyopaque, _: *const Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.seen += 1;
            if (s.seen < 5) {
                _ = s.bus.emit(.{ .topic = "next" }) catch unreachable;
                _ = s.bus.dispatch(1); // refused: owed
            }
        }
    };
    var s: S = .{ .bus = &bus };
    try bus.subscribe(.{ .ctx = &s, .on_event = S.on });
    _ = try bus.emit(.{ .topic = "first" });
    // No loop, no wakefd: before the fix the owed dispatch only tried to
    // signal a wake that does not exist, stranding "next" until some later
    // caller happened to dispatch.
    try testing.expectEqual(@as(usize, 5), bus.dispatch(1));
    try testing.expectEqual(@as(usize, 5), s.seen);
    try testing.expectEqual(@as(u32, 0), bus.pendingCount());
    try testing.expect(!bus.owedWork());
}

test "h-c5c9: expiry callback re-registering short waits does not grow the stack" {
    var bus = try Bus.init(testing.allocator, .{});
    defer bus.deinit();
    const S = struct {
        bus: *Bus,
        fires: usize = 0,
        min_sp: usize = std.math.maxInt(usize),
        max_sp: usize = 0,
        limit: usize,
        fn cb(ctx: ?*anyopaque, _: u64, _: Waiter, r: AwaitResult) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (r != .timeout) return;
            var marker: u8 = 0;
            const sp = @intFromPtr(&marker);
            std.mem.doNotOptimizeAway(&marker);
            s.fires += 1;
            // Fire 1 runs from expire itself; owed fires from its drain.
            if (s.fires > 1) {
                s.min_sp = @min(s.min_sp, sp);
                s.max_sp = @max(s.max_sp, sp);
            }
            if (s.fires >= s.limit) return;
            // Re-register a short wait, let it pass, and ask for expiry from
            // inside the callback (refused: owed).
            _ = s.bus.awaitTopic("never", .{ .client = 1 }, 1, s, cb) catch unreachable;
            var ts: linux.timespec = .{ .sec = 0, .nsec = 2 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
            _ = s.bus.expire(loop_mod.nowNs());
        }
    };
    // limit > max_owed_rounds: the drain must stop and hand work back.
    var s: S = .{ .bus = &bus, .limit = Bus.max_owed_rounds + 10 };
    _ = try bus.awaitTopic("never", .{ .client = 1 }, 1, &s, S.cb);
    var ts: linux.timespec = .{ .sec = 0, .nsec = 2 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    try testing.expectEqual(@as(usize, 1), bus.expire(loop_mod.nowNs()));
    // Bounded: first round + max_owed_rounds owed rounds, rest handed back.
    try testing.expectEqual(@as(usize, 1 + Bus.max_owed_rounds), s.fires);
    try testing.expect(bus.owedWork());
    // Every owed callback ran at the same depth: iteration, not recursion.
    try testing.expectEqual(s.min_sp, s.max_sp);
    // The next call pays the rest.
    while (s.fires < s.limit) _ = bus.expire(loop_mod.nowNs());
    try testing.expectEqual(s.limit, s.fires);
    try testing.expect(!bus.owedWork());
    try testing.expectEqual(@as(usize, 0), bus.awaiterCount());
}
