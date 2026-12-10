//! Single-threaded fiber runtime: spawn, yield, sleep, park/wake, cancel,
//! join, fd readiness. No worker threads. A fiber is a lazily committed
//! mmap stack (an idle fiber costs one or two touched pages) plus a small
//! recycled header; spawn arguments live at the top of the fiber's stack,
//! so spawning does no heap allocation once the stack cache is warm.
const std = @import("std");
const linux = std.os.linux;
const sw = @import("switch.zig");

pub const Error = error{ Cancelled, Timeout, SystemResources, OutOfMemory };

/// What `join` and `Group.wait` can fail with: `Error` plus a task that
/// finished so long ago its result left the bounded finish ring.
pub const JoinError = Error || error{ResultEvicted};

/// What `spawn` can fail with: `Error` plus a stack too small for the
/// argument tuple.
pub const SpawnError = Error || error{StackTooSmall};

/// Stack space kept below the spawn argument tuple for the entry shim and the
/// first frame of the spawned function.
const min_frame_headroom: usize = 512;

/// Task results are remembered for this many recent finishes (about 96 KiB of
/// runtime state), so joining a task whose fiber has already been recycled
/// still reports its error. A join older than that fails with
/// `error.ResultEvicted` instead of guessing that the task succeeded.
const done_ring_len = 4096;

pub const Options = struct {
    /// Reserved per fiber; only touched pages cost memory.
    stack_size: usize = 256 * 1024,
    /// PROT_NONE page under each stack so an overflow faults instead of
    /// corrupting a neighbour. Costs one extra kernel mapping per fiber.
    guard: bool = true,
    /// Freed stacks kept for reuse before they are unmapped.
    stack_cache: usize = 256,
};

pub const State = enum(u8) { free, ready, running, parked, done };
pub const Wake = enum(u8) { none, signal, timer, io, cancel };

pub const Fiber = struct {
    sp: usize = 0,
    stack: []align(std.heap.page_size_min) u8 = &.{},
    next: ?*Fiber = null,
    state: State = .free,
    wake: Wake = .none,
    cancelled: bool = false,
    gen: u64 = 0,
    park_seq: u32 = 0,
    id: u64 = 0,
    err: ?anyerror = null,
    joiners: ?*JoinWaiter = null,
    start: *const fn (*Fiber) void = undefined,
    args: *anyopaque = undefined,
    name: []const u8 = "",
};

/// A handle to a spawned fiber. Stays valid after the fiber ends: joining a
/// finished task returns at once. A handle is only trusted while both the
/// generation and the id still match the fiber it points at, so a recycled
/// header can never be mistaken for the task the handle names.
pub const Task = struct {
    f: *Fiber,
    gen: u64,
    id: u64,

    pub fn alive(t: Task) bool {
        return t.f.gen == t.gen and t.f.id == t.id and t.f.state != .done and t.f.state != .free;
    }
};

/// One remembered finish: enough to answer a late `join`.
const Done = struct { id: u64 = 0, gen: u64 = 0, err: ?anyerror = null };

const JoinWaiter = struct {
    next: ?*JoinWaiter,
    f: *Fiber,
    seq: u32,
    err: ?anyerror = null,
    done: bool = false,
};

const Timer = struct { deadline: u64, f: *Fiber, seq: u32, gen: u64 };

pub const PollItem = struct {
    fd: i32,
    events: u32,
    revents: u32 = 0,
    // internal
    _f: *Fiber = undefined,
    _seq: u32 = 0,
    _dup: i32 = -1,
};

threadlocal var current_rt: ?*Runtime = null;

/// The runtime driving the calling fiber.
pub fn get() *Runtime {
    return current_rt orelse @panic("flock: not inside a runtime");
}

pub fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub const Runtime = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    sched_sp: usize = 0,
    current: ?*Fiber = null,
    run_head: ?*Fiber = null,
    run_tail: ?*Fiber = null,
    run_len: usize = 0,
    free_fibers: ?*Fiber = null,
    all_fibers: std.ArrayList(*Fiber) = .empty,
    stack_cache: std.ArrayList([]align(std.heap.page_size_min) u8) = .empty,
    timers: std.ArrayList(Timer) = .empty,
    epfd: i32,
    io_waiting: usize = 0,
    live: usize = 0,
    next_id: u64 = 1,
    rotor: u32 = 0,
    /// Epoll registrations owned by `waitFds`: each is a dup of a caller's fd,
    /// tracked here so `deinit` can close whatever a dead fiber left behind.
    dups: std.ArrayList(i32) = .empty,
    /// Bounded ring of recent finishes (see `done_ring_len`).
    done: [done_ring_len]Done = [_]Done{.{}} ** done_ring_len,
    done_next: usize = 0,
    // counters for `flock top` and benches
    spawned_total: u64 = 0,
    switches: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, opts: Options) !Runtime {
        const r = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(r) != .SUCCESS) return error.SystemResources;
        return .{ .gpa = gpa, .opts = opts, .epfd = @intCast(r) };
    }

    pub fn deinit(rt: *Runtime) void {
        for (rt.stack_cache.items) |s| _ = linux.munmap(s.ptr, s.len);
        rt.stack_cache.deinit(rt.gpa);
        for (rt.all_fibers.items) |f| {
            if (f.stack.len != 0) _ = linux.munmap(f.stack.ptr, f.stack.len);
            rt.gpa.destroy(f);
        }
        rt.all_fibers.deinit(rt.gpa);
        rt.timers.deinit(rt.gpa);
        // Registrations still open here belong to fibers that never returned
        // from waitFds (deadlock or a runtime torn down mid-flight).
        for (rt.dups.items) |d| _ = linux.close(d);
        rt.dups.deinit(rt.gpa);
        _ = linux.close(rt.epfd);
    }

    // ---------------------------------------------------------------- stacks

    fn takeStack(rt: *Runtime) Error![]align(std.heap.page_size_min) u8 {
        if (rt.stack_cache.pop()) |s| return s;
        const page = std.heap.pageSize();
        const size = std.mem.alignForward(usize, rt.opts.stack_size, page) + (if (rt.opts.guard) page else 0);
        const r = linux.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .NORESERVE = true }, -1, 0);
        if (linux.errno(r) != .SUCCESS) return error.OutOfMemory;
        const p: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(r);
        if (rt.opts.guard and linux.errno(linux.mprotect(p, page, .{})) != .SUCCESS) {
            _ = linux.munmap(p, size);
            return error.OutOfMemory;
        }
        return p[0..size];
    }

    fn releaseStack(rt: *Runtime, s: []align(std.heap.page_size_min) u8) void {
        if (rt.stack_cache.items.len < rt.opts.stack_cache) {
            rt.stack_cache.append(rt.gpa, s) catch {
                _ = linux.munmap(s.ptr, s.len);
            };
        } else _ = linux.munmap(s.ptr, s.len);
    }

    fn takeFiber(rt: *Runtime) Error!*Fiber {
        if (rt.free_fibers) |f| {
            rt.free_fibers = f.next;
            return f;
        }
        const f = try rt.gpa.create(Fiber);
        f.* = .{};
        errdefer rt.gpa.destroy(f);
        try rt.all_fibers.append(rt.gpa, f);
        return f;
    }

    // ----------------------------------------------------------------- spawn

    /// Start `func(args...)` as a new fiber. `func` may return an error
    /// union; the error is kept for `join`.
    pub fn spawn(rt: *Runtime, comptime func: anytype, args: anytype) SpawnError!Task {
        return rt.spawnNamed("", func, args);
    }

    pub fn spawnNamed(rt: *Runtime, name: []const u8, comptime func: anytype, args: anytype) SpawnError!Task {
        const Args = @TypeOf(args);
        const Thunk = struct {
            fn start(f: *Fiber) void {
                const a: *Args = @ptrCast(@alignCast(f.args));
                const R = @typeInfo(@TypeOf(func)).@"fn".return_type.?;
                switch (@typeInfo(R)) {
                    .error_union => {
                        if (@call(.auto, func, a.*)) |v| {
                            _ = v;
                        } else |e| f.err = e;
                    },
                    else => _ = @call(.auto, func, a.*),
                }
            }
        };
        const f = try rt.takeFiber();
        errdefer {
            f.next = rt.free_fibers;
            rt.free_fibers = f;
        }
        const stack = try rt.takeStack();
        errdefer rt.releaseStack(stack);
        const top = @intFromPtr(stack.ptr) + stack.len;
        // The guard page is the lowest page of the mapping; nothing below it
        // is writable. Everything from `arg_at` downwards is the spawned
        // function's own stack, so leave it headroom on top of the guard.
        const guard_bytes: usize = if (rt.opts.guard) std.heap.pageSize() else 0;
        const frame_lo = @intFromPtr(stack.ptr) + guard_bytes + min_frame_headroom;
        const arg_align = @max(@alignOf(Args), 16);
        if (top < frame_lo + @sizeOf(Args) + arg_align) return error.StackTooSmall;
        const arg_at = std.mem.alignBackward(usize, top - @sizeOf(Args), arg_align);
        if (arg_at < frame_lo) return error.StackTooSmall;
        const a: *Args = @ptrFromInt(arg_at);
        a.* = args;
        const frame_top = std.mem.alignBackward(usize, arg_at, 16);

        const gen = f.gen;
        const seq = f.park_seq;
        f.* = .{
            .stack = stack,
            .gen = gen,
            .park_seq = seq,
            .id = rt.next_id,
            .start = Thunk.start,
            .args = @ptrCast(a),
            .name = name,
            .sp = sw.initFrame(frame_top, &entry),
            .state = .ready,
        };
        rt.next_id += 1;
        rt.live += 1;
        rt.spawned_total += 1;
        rt.pushRun(f);
        return .{ .f = f, .gen = f.gen, .id = f.id };
    }

    fn entry() callconv(.c) noreturn {
        const rt = get();
        const f = rt.current.?;
        f.start(f);
        rt.finish(f);
    }

    fn finish(rt: *Runtime, f: *Fiber) noreturn {
        f.state = .done;
        // Remember the result before the header is recycled: a join that
        // arrives after this still has to see the error.
        rt.done[rt.done_next] = .{ .id = f.id, .gen = f.gen, .err = f.err };
        rt.done_next = (rt.done_next + 1) % done_ring_len;
        var j = f.joiners;
        while (j) |w| {
            j = w.next;
            w.err = f.err;
            w.done = true;
            rt.wake(w.f, w.seq, .signal);
        }
        f.joiners = null;
        sw.flock_swap(&f.sp, rt.sched_sp);
        unreachable;
    }

    fn recycle(rt: *Runtime, f: *Fiber) void {
        rt.releaseStack(f.stack);
        const gen = f.gen +% 1;
        const seq = f.park_seq +% 1;
        f.* = .{ .gen = gen, .park_seq = seq, .state = .free, .next = rt.free_fibers };
        rt.free_fibers = f;
        rt.live -= 1;
    }

    // ------------------------------------------------------------- run queue

    fn pushRun(rt: *Runtime, f: *Fiber) void {
        f.next = null;
        if (rt.run_tail) |t| t.next = f else rt.run_head = f;
        rt.run_tail = f;
        rt.run_len += 1;
    }

    fn popRun(rt: *Runtime) ?*Fiber {
        const f = rt.run_head orelse return null;
        rt.run_head = f.next;
        if (rt.run_head == null) rt.run_tail = null;
        f.next = null;
        rt.run_len -= 1;
        return f;
    }

    // ------------------------------------------------------------ scheduling

    /// Run until every fiber has finished. Returns error.Deadlock when all
    /// remaining fibers are parked with nothing left that could wake them.
    pub fn run(rt: *Runtime) !void {
        const prev = current_rt;
        current_rt = rt;
        defer current_rt = prev;
        var deadlocked = false;
        while (true) {
            rt.fireTimers(nowNs());
            var n = rt.run_len;
            while (n > 0) : (n -= 1) {
                const f = rt.popRun() orelse break;
                rt.current = f;
                f.state = .running;
                rt.switches += 1;
                sw.flock_swap(&rt.sched_sp, f.sp);
                rt.current = null;
                if (f.state == .done) rt.recycle(f);
            }
            if (rt.live == 0) return if (deadlocked) error.Deadlock else {};
            if (rt.run_len > 0) {
                rt.pollIo(0);
                continue;
            }
            const t = rt.nextTimeoutMs();
            if (t < 0 and rt.io_waiting == 0) {
                if (deadlocked) return error.Deadlock;
                // Parked fibers may have waiters linked into channel queues
                // that live on their stacks. Cancel them so they unwind and
                // unlink before any stack is unmapped, then report Deadlock
                // once they are gone.
                deadlocked = true;
                for (rt.all_fibers.items) |pf| {
                    if (pf.state == .parked) {
                        pf.cancelled = true;
                        rt.wake(pf, pf.park_seq, .cancel);
                    }
                }
                continue;
            }
            rt.pollIo(t);
        }
    }

    /// The fiber now running. Panics on the scheduler stack.
    pub fn self(rt: *Runtime) *Fiber {
        return rt.current orelse @panic("flock: blocking call outside a fiber");
    }

    /// Give other ready fibers a turn.
    pub fn yield(rt: *Runtime) void {
        const f = rt.self();
        f.state = .ready;
        rt.pushRun(f);
        sw.flock_swap(&f.sp, rt.sched_sp);
    }

    /// Sequence number a waker must quote to wake the current park.
    pub fn parkSeq(rt: *Runtime) u32 {
        return rt.self().park_seq;
    }

    /// Suspend the current fiber until `wake` is called with its park seq.
    /// Returns why it woke.
    pub fn park(rt: *Runtime) Wake {
        if (rt.self().cancelled) return .cancel;
        return rt.parkForced();
    }

    /// Like `park` but parks even when the fiber is cancelled, for cleanup
    /// that must not be cut short.
    fn parkForced(rt: *Runtime) Wake {
        const f = rt.self();
        f.state = .parked;
        f.wake = .none;
        sw.flock_swap(&f.sp, rt.sched_sp);
        return f.wake;
    }

    /// Wake `f` if it is still in the park identified by `seq`. Stale or
    /// duplicate wakes are ignored, so timers and channels can race safely.
    pub fn wake(rt: *Runtime, f: *Fiber, seq: u32, why: Wake) void {
        if (f.state != .parked or f.park_seq != seq) return;
        f.park_seq +%= 1;
        f.wake = why;
        f.state = .ready;
        rt.pushRun(f);
    }

    /// True when `f` is still parked in the park `seq` (a waiter is live).
    pub fn isParkedIn(f: *Fiber, seq: u32) bool {
        return f.state == .parked and f.park_seq == seq;
    }

    pub fn checkCancel(rt: *Runtime) Error!void {
        if (rt.self().cancelled) return error.Cancelled;
    }

    /// Ask a fiber to stop. Its current or next blocking call returns
    /// error.Cancelled. Cooperative: a fiber in a busy loop must yield.
    pub fn cancel(rt: *Runtime, t: Task) void {
        if (!t.alive()) return;
        t.f.cancelled = true;
        rt.wake(t.f, t.f.park_seq, .cancel);
    }

    /// Wait for `t` to finish and return its error, if any.
    pub fn join(rt: *Runtime, t: Task) JoinError!?anyerror {
        if (!t.alive()) return rt.doneResult(t);
        const f = rt.self();
        var w: JoinWaiter = .{ .next = t.f.joiners, .f = f, .seq = f.park_seq };
        t.f.joiners = &w;
        while (!w.done) {
            if (rt.park() == .cancel) {
                unlinkJoiner(t.f, &w);
                return error.Cancelled;
            }
            if (!w.done) w.seq = f.park_seq;
        }
        return w.err;
    }

    /// Join that cannot be cancelled: waits until `t` is over even if the
    /// calling fiber is (or becomes) cancelled. For teardown paths only.
    fn joinForced(rt: *Runtime, t: Task) JoinError!?anyerror {
        if (!t.alive()) return rt.doneResult(t);
        const f = rt.self();
        var w: JoinWaiter = .{ .next = t.f.joiners, .f = f, .seq = f.park_seq };
        t.f.joiners = &w;
        while (!w.done) {
            _ = rt.parkForced();
            if (!w.done) w.seq = f.park_seq;
        }
        return w.err;
    }

    /// Result of a task that is already over, from the bounded finish ring.
    /// A task older than `done_ring_len` finishes is `error.ResultEvicted`.
    fn doneResult(rt: *Runtime, t: Task) error{ResultEvicted}!?anyerror {
        for (rt.done) |d| {
            if (d.id == t.id and d.gen == t.gen) return d.err;
        }
        return error.ResultEvicted;
    }

    fn unlinkJoiner(target: *Fiber, w: *JoinWaiter) void {
        var p: *?*JoinWaiter = &target.joiners;
        while (p.*) |cur| : (p = &cur.next) {
            if (cur == w) {
                p.* = cur.next;
                return;
            }
        }
    }

    // ----------------------------------------------------------------- timers

    pub fn addTimer(rt: *Runtime, deadline: u64, f: *Fiber, seq: u32) Error!void {
        if (rt.timers.items.len > 2 * rt.live + 64) rt.compactTimers();
        try rt.timers.append(rt.gpa, .{ .deadline = deadline, .f = f, .seq = seq, .gen = f.gen });
        var i = rt.timers.items.len - 1;
        const h = rt.timers.items;
        while (i > 0) {
            const p = (i - 1) / 2;
            if (h[p].deadline <= h[i].deadline) break;
            std.mem.swap(Timer, &h[p], &h[i]);
            i = p;
        }
    }

    /// Drop timers whose fiber is gone or no longer in that park, then
    /// rebuild the heap.
    fn compactTimers(rt: *Runtime) void {
        var w: usize = 0;
        for (rt.timers.items) |t| {
            if (t.f.gen == t.gen and isParkedIn(t.f, t.seq)) {
                rt.timers.items[w] = t;
                w += 1;
            }
        }
        rt.timers.items.len = w;
        const h = rt.timers.items;
        var i: usize = w / 2;
        while (i > 0) {
            i -= 1;
            var k = i;
            while (true) {
                const l = 2 * k + 1;
                if (l >= h.len) break;
                var m = l;
                if (l + 1 < h.len and h[l + 1].deadline < h[l].deadline) m = l + 1;
                if (h[k].deadline <= h[m].deadline) break;
                std.mem.swap(Timer, &h[k], &h[m]);
                k = m;
            }
        }
    }

    fn popTimer(rt: *Runtime) Timer {
        const h = rt.timers.items;
        const top = h[0];
        const last = rt.timers.pop().?;
        if (rt.timers.items.len > 0) {
            const hh = rt.timers.items;
            hh[0] = last;
            var i: usize = 0;
            while (true) {
                const l = 2 * i + 1;
                if (l >= hh.len) break;
                var m = l;
                if (l + 1 < hh.len and hh[l + 1].deadline < hh[l].deadline) m = l + 1;
                if (hh[i].deadline <= hh[m].deadline) break;
                std.mem.swap(Timer, &hh[i], &hh[m]);
                i = m;
            }
        }
        return top;
    }

    fn fireTimers(rt: *Runtime, now: u64) void {
        while (rt.timers.items.len > 0 and rt.timers.items[0].deadline <= now) {
            const t = rt.popTimer();
            if (t.f.gen == t.gen) rt.wake(t.f, t.seq, .timer);
        }
    }

    fn nextTimeoutMs(rt: *Runtime) i32 {
        // Drop stale timers at the head so they do not cause idle wakeups.
        while (rt.timers.items.len > 0) {
            const t = rt.timers.items[0];
            if (t.f.gen == t.gen and isParkedIn(t.f, t.seq)) break;
            _ = rt.popTimer();
        }
        if (rt.timers.items.len == 0) return -1;
        const now = nowNs();
        const d = rt.timers.items[0].deadline;
        if (d <= now) return 0;
        const ms = (d - now + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        return @intCast(@min(ms, std.math.maxInt(i32)));
    }

    /// Sleep the current fiber. Returns error.Cancelled if cancelled.
    pub fn sleep(rt: *Runtime, ns: u64) Error!void {
        const f = rt.self();
        try rt.checkCancel();
        const deadline = nowNs() +| ns;
        while (true) {
            try rt.addTimer(deadline, f, f.park_seq);
            switch (rt.park()) {
                .cancel => return error.Cancelled,
                .timer => return,
                else => if (nowNs() >= deadline) return,
            }
        }
    }

    // --------------------------------------------------------------------- io

    /// Wait until any item is ready (revents set on each), or the timeout.
    pub fn waitFds(rt: *Runtime, items: []PollItem, timeout_ns: ?u64) Error!void {
        const f = rt.self();
        try rt.checkCancel();
        const seq = f.park_seq;
        var added: usize = 0;
        defer {
            // Each waiter registers its own dup of the fd, so two fibers (or
            // two items) on one fd never collide with EEXIST. Closing the
            // dup removes the registration.
            for (items[0..added]) |*it| {
                _ = linux.epoll_ctl(rt.epfd, linux.EPOLL.CTL_DEL, it._dup, null);
                _ = linux.close(it._dup);
                rt.dropDup(it._dup);
                it._dup = -1;
            }
            rt.io_waiting -= added;
        }
        for (items) |*it| it.revents = 0;
        for (items) |*it| {
            it._f = f;
            it._seq = seq;
            const d = linux.fcntl(it.fd, linux.F.DUPFD_CLOEXEC, 0);
            if (linux.errno(d) != .SUCCESS) return error.SystemResources;
            it._dup = @intCast(d);
            var ev: linux.epoll_event = .{ .events = it.events | linux.EPOLL.ONESHOT, .data = .{ .ptr = @intFromPtr(it) } };
            const r = linux.epoll_ctl(rt.epfd, linux.EPOLL.CTL_ADD, it._dup, &ev);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                // Regular files are always ready.
                .PERM => {
                    _ = linux.close(it._dup);
                    it._dup = -1;
                    it.revents = it.events;
                    return;
                },
                else => {
                    _ = linux.close(it._dup);
                    it._dup = -1;
                    return error.SystemResources;
                },
            }
            added += 1;
            rt.io_waiting += 1;
            rt.dups.append(rt.gpa, it._dup) catch |e| {
                _ = linux.epoll_ctl(rt.epfd, linux.EPOLL.CTL_DEL, it._dup, null);
                _ = linux.close(it._dup);
                it._dup = -1;
                added -= 1;
                rt.io_waiting -= 1;
                return e;
            };
        }
        if (timeout_ns) |ns| try rt.addTimer(nowNs() +| ns, f, seq);
        switch (rt.park()) {
            .cancel => return error.Cancelled,
            .timer => return error.Timeout,
            else => {},
        }
    }

    pub fn waitFd(rt: *Runtime, fd: i32, events: u32, timeout_ns: ?u64) Error!u32 {
        var it = [1]PollItem{.{ .fd = fd, .events = events }};
        try rt.waitFds(&it, timeout_ns);
        return it[0].revents;
    }

    /// Forget a registration this runtime owns (the fd itself is closed by
    /// the caller).
    fn dropDup(rt: *Runtime, fd: i32) void {
        for (rt.dups.items, 0..) |d, i| {
            if (d == fd) {
                _ = rt.dups.swapRemove(i);
                return;
            }
        }
    }

    fn pollIo(rt: *Runtime, timeout_ms: i32) void {
        var evs: [128]linux.epoll_event = undefined;
        const r = linux.epoll_wait(rt.epfd, &evs, evs.len, timeout_ms);
        if (linux.errno(r) != .SUCCESS) return; // EINTR: loop again
        for (evs[0..r]) |ev| {
            const it: *PollItem = @ptrFromInt(ev.data.ptr);
            it.revents = ev.events;
            rt.wake(it._f, it._seq, .io);
        }
    }
};

/// Structured concurrency: spawn into a group, then wait for all or cancel all.
pub const Group = struct {
    rt: *Runtime,
    tasks: std.ArrayList(Task) = .empty,

    pub fn init(rt: *Runtime) Group {
        return .{ .rt = rt };
    }

    pub fn deinit(g: *Group) void {
        g.tasks.deinit(g.rt.gpa);
    }

    pub fn spawn(g: *Group, comptime func: anytype, args: anytype) SpawnError!void {
        try g.tasks.ensureUnusedCapacity(g.rt.gpa, 1);
        const t = try g.rt.spawn(func, args);
        g.tasks.appendAssumeCapacity(t);
    }

    /// Join every task. Returns the first task error seen, if any. Never
    /// returns while a child is still live: if the caller is cancelled, the
    /// children are cancelled and joined first, then `error.Cancelled` is
    /// returned.
    pub fn wait(g: *Group) JoinError!?anyerror {
        var first: ?anyerror = null;
        var failure: ?JoinError = null;
        for (g.tasks.items) |t| {
            if (failure != null) {
                _ = g.rt.joinForced(t) catch {};
                continue;
            }
            if (g.rt.join(t)) |e| {
                if (first == null) first = e;
            } else |err| {
                failure = err;
                if (err == error.Cancelled) {
                    g.cancelAll();
                    _ = g.rt.joinForced(t) catch {};
                }
            }
        }
        g.tasks.clearRetainingCapacity();
        if (failure) |e| return e;
        return first;
    }

    /// Cancel every child and wait until all are over. Teardown after a
    /// failed spawn: the caller may free whatever the children use afterwards.
    pub fn cancelAndJoin(g: *Group) void {
        g.cancelAll();
        for (g.tasks.items) |t| _ = g.rt.joinForced(t) catch {};
        g.tasks.clearRetainingCapacity();
    }

    pub fn cancelAll(g: *Group) void {
        for (g.tasks.items) |t| g.rt.cancel(t);
    }
};
