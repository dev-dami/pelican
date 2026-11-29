//! events: the daemon's event loop (epoll, io_uring later) and the bounded
//! in-memory event queue. Dispatch target < 100 µs (§8).
const std = @import("std");

pub const Event = struct {
    /// Dotted topic, e.g. "review.failed".
    topic: []const u8,
    /// Instance id that emitted it, empty if external.
    source: []const u8 = "",
    /// Assigned by the journal when durable; 0 = in-memory only.
    seq: u64 = 0,
    /// JSON text, opaque here.
    payload: []const u8 = "",
};

pub const Error = error{ NotImplemented, QueueFull, OutOfMemory };

/// Fixed-capacity FIFO. Push fails with QueueFull, never blocks or grows.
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

        /// Stub.
        pub fn push(self: *Self, item: T) Error!void {
            _ = self;
            _ = item;
            return error.NotImplemented;
        }

        /// Stub.
        pub fn pop(self: *Self) Error!?T {
            _ = self;
            return error.NotImplemented;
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
    stopping: bool = false,

    /// Stub.
    pub fn init() Error!Loop {
        return error.NotImplemented;
    }

    pub fn add(self: *Loop, src: Source) Error!void {
        _ = self;
        _ = src;
        return error.NotImplemented;
    }

    /// Run until `stop`; calls `handler.onReady(tag)` per ready source. Stub.
    pub fn run(self: *Loop, handler: anytype) Error!void {
        _ = self;
        _ = handler;
        return error.NotImplemented;
    }

    pub fn stop(self: *Loop) void {
        self.stopping = true;
    }

    pub fn deinit(self: *Loop) void {
        _ = self;
    }
};

test "queue allocates capacity; push is a stub" {
    var q = try BoundedQueue(Event).init(std.testing.allocator, 4);
    defer q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 4), q.buf.len);
    try std.testing.expectError(error.NotImplemented, q.push(.{ .topic = "t" }));
}

test {
    std.testing.refAllDecls(@This());
}
