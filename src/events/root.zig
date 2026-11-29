//! events: the daemon's event loop (epoll; io_uring probed only) and the
//! bounded in-memory event bus. Dispatch target < 100 µs p99 (§8).
//!
//! - `Loop` (loop.zig): single-threaded epoll, fd callbacks, timer min-heap on
//!   one timerfd, cross-thread `stop`.
//! - `fds` (fds.zig): signalfd, pidfd (+reap), PSI triggers, inotify, io_uring probe.
//!   Daemon startup order: `fds.blockManagedSignals()` first thing in main,
//!   before any thread exists (it calls `fds.assertSingleThreaded()` and
//!   fails with error.ThreadsAlreadyRunning otherwise; the daemon must call
//!   it before spawning anything); `fds.sigchldReapable()` must hold (SIGCHLD at
//!   default, children reaped only via their pidfd, never waitpid(-1)).
//! - `Bus` (bus.zig): bounded MPSC queue with QueueFull backpressure, batched
//!   dispatch to awaiters (topic patterns + timeout + on_wake hook) and subscribers.
const std = @import("std");

pub const loop = @import("loop.zig");
pub const fds = @import("fds.zig");
pub const bus = @import("bus.zig");
pub const queue = @import("queue.zig");

pub const Bus = bus.Bus;
pub const Hooks = bus.Hooks;
pub const Subscriber = bus.Subscriber;
pub const Waiter = bus.Waiter;
pub const AwaitResult = bus.AwaitResult;
pub const topicMatches = bus.topicMatches;
pub const validTopic = bus.validTopic;
pub const validPattern = bus.validPattern;
pub const MpscQueue = queue.MpscQueue;

pub const Event = struct {
    /// Dotted topic, e.g. "github.pull_request.opened".
    topic: []const u8,
    /// Origin: "http", "socket", "cli", "schedule", "extension", or
    /// "instance:<id>". Empty only for events built outside the bus.
    source: []const u8 = "",
    /// Assigned by the journal when durable; 0 = in-memory only.
    seq: u64 = 0,
    /// JSON text, size-capped by the bus (`Options.max_payload`).
    payload: []const u8 = "",
    /// Bus-assigned, unique per daemon run; 0 = not emitted yet.
    id: u64 = 0,
    /// Wall clock at emit, ns since the Unix epoch.
    timestamp_ns: i64 = 0,
};

pub const Error = error{ NotImplemented, QueueFull, OutOfMemory, SyscallFailed, NotWatched, TimerOverflow, Reentrant };

/// Fixed-capacity single-threaded FIFO. Push fails with QueueFull, never
/// blocks or grows. (The bus uses the thread-safe `MpscQueue`.)
pub fn BoundedQueue(comptime T: type) type {
    return struct {
        const Self = @This();
        buf: []T,
        head: usize = 0,
        len: usize = 0,

        pub fn init(gpa: std.mem.Allocator, capacity: usize) error{OutOfMemory}!Self {
            return .{ .buf = try gpa.alloc(T, capacity) };
        }

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            gpa.free(self.buf);
        }

        pub fn push(self: *Self, item: T) Error!void {
            if (self.len == self.buf.len) return error.QueueFull;
            self.buf[(self.head + self.len) % self.buf.len] = item;
            self.len += 1;
        }

        pub fn pop(self: *Self) Error!?T {
            if (self.len == 0) return null;
            const v = self.buf[self.head];
            self.head = (self.head + 1) % self.buf.len;
            self.len -= 1;
            return v;
        }
    };
}

/// Readiness source registered with the loop.
pub const Source = struct {
    fd: std.posix.fd_t,
    /// Opaque cookie handed back on readiness.
    tag: u64,
};

pub const Loop = struct {
    inner: *loop.Loop = undefined,
    gpa: std.mem.Allocator = std.heap.page_allocator,

    /// Loop on the page allocator. Use `initAlloc` to choose one.
    pub fn init() Error!Loop {
        return initAlloc(std.heap.page_allocator);
    }

    pub fn initAlloc(gpa: std.mem.Allocator) Error!Loop {
        const p = try gpa.create(loop.Loop);
        errdefer gpa.destroy(p);
        p.* = try loop.Loop.initAlloc(gpa);
        return .{ .inner = p, .gpa = gpa };
    }

    /// Readable `src.fd` calls `handler.onReady(src.tag)` from `run`.
    pub fn add(self: *Loop, src: Source) Error!void {
        _ = try self.inner.watch(src.fd, std.os.linux.EPOLL.IN, null, null, src.tag);
    }

    /// Run until `stop`; calls `handler.onReady(tag)` per ready source.
    /// Callback watches, timers and attached buses run here too.
    /// Sticky: once stopped, `run` returns at once.
    pub fn run(self: *Loop, handler: anytype) Error!void {
        try self.inner.run(handler);
        self.inner.stop();
    }

    /// Cross-thread safe (the flag is atomic, the wakeup is an eventfd).
    pub fn stop(self: *Loop) void {
        self.inner.stop();
    }

    pub fn isStopping(self: *const Loop) bool {
        return self.inner.isStopping();
    }

    pub fn deinit(self: *Loop) void {
        self.inner.deinit();
        self.gpa.destroy(self.inner);
    }
};

/// Instance-exit event for chains: `<id>.completed` (code 0) or `<id>.failed`,
/// payload `{"instance":"<id>","exit_code":N}`, source `instance:<id>`.
/// Slices point into `buf`. Fails with error.NoSpaceLeft if `buf` is short.
pub fn exitEvent(buf: []u8, instance_id: []const u8, exit_code: u8) error{ NoSpaceLeft, InvalidId }!Event {
    if (!validTopic(instance_id) or std.mem.indexOfScalar(u8, instance_id, '.') != null) return error.InvalidId;
    var w: std.Io.Writer = .fixed(buf);
    const suffix: []const u8 = if (exit_code == 0) "completed" else "failed";
    w.print("{s}.{s}", .{ instance_id, suffix }) catch return error.NoSpaceLeft;
    const t_end = w.end;
    w.print("instance:{s}", .{instance_id}) catch return error.NoSpaceLeft;
    const s_end = w.end;
    w.print("{{\"instance\":\"{s}\",\"exit_code\":{d}}}", .{ instance_id, exit_code }) catch return error.NoSpaceLeft;
    return .{ .topic = buf[0..t_end], .source = buf[t_end..s_end], .payload = buf[s_end..w.end] };
}

test "bounded queue: fifo, QueueFull, wraps" {
    var q = try BoundedQueue(Event).init(std.testing.allocator, 2);
    defer q.deinit(std.testing.allocator);
    try q.push(.{ .topic = "a" });
    try q.push(.{ .topic = "b" });
    try std.testing.expectError(error.QueueFull, q.push(.{ .topic = "c" }));
    try std.testing.expectEqualStrings("a", (try q.pop()).?.topic);
    try q.push(.{ .topic = "c" });
    try std.testing.expectEqualStrings("b", (try q.pop()).?.topic);
    try std.testing.expectEqualStrings("c", (try q.pop()).?.topic);
    try std.testing.expectEqual(@as(?Event, null), try q.pop());
}

test "public Loop: tag source and stop" {
    var l = try Loop.initAlloc(std.testing.allocator);
    defer l.deinit();
    const linux = std.os.linux;
    const efd: i32 = @intCast(linux.eventfd(1, linux.EFD.NONBLOCK));
    defer _ = linux.close(efd);
    try l.add(.{ .fd = efd, .tag = 5 });
    const H = struct {
        l: *Loop,
        seen: u64 = 0,
        pub fn onReady(self: *@This(), tag: u64) void {
            self.seen = tag;
            self.l.stop();
        }
    };
    var h: H = .{ .l = &l };
    try l.run(&h);
    try std.testing.expectEqual(@as(u64, 5), h.seen);
}

test "exitEvent builds chain topics" {
    var buf: [128]u8 = undefined;
    const ok = try exitEvent(&buf, "review", 0);
    try std.testing.expectEqualStrings("review.completed", ok.topic);
    var buf2: [128]u8 = undefined;
    const bad = try exitEvent(&buf2, "review", 3);
    try std.testing.expectEqualStrings("review.failed", bad.topic);
    try std.testing.expectEqualStrings("instance:review", bad.source);
    try std.testing.expectEqualStrings("{\"instance\":\"review\",\"exit_code\":3}", bad.payload);
    try std.testing.expectError(error.InvalidId, exitEvent(&buf, "a.b", 0));
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, exitEvent(&tiny, "review", 0));
}

test {
    std.testing.refAllDecls(@This());
}
