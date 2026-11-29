//! Bounded multi-producer single-consumer ring (Vyukov's bounded queue with
//! per-cell sequence numbers). Producers on any thread call `tryPush`; one
//! consumer thread calls `tryPop`. Never blocks a caller, never grows.
//!
//! Progress: this is NOT lock-free in the strict sense. A producer reserves a
//! slot (CAS on `tail`) and then publishes it; if it is preempted between the
//! two, the consumer stalls at that slot (`tryPop` returns null) until it
//! publishes, even when later slots are already filled. Callers must treat
//! "null" as "nothing ready now", not "empty", and rely on the producer's
//! wakeup after publishing. Cursors wrap modulo 2^usize (`+%`).
const std = @import("std");

pub fn MpscQueue(comptime T: type) type {
    return struct {
        const Self = @This();
        const Cell = struct {
            seq: std.atomic.Value(usize),
            value: T,
        };

        cells: []Cell,
        mask: usize,
        /// Producer cursor (shared).
        tail: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),
        /// Consumer cursor (consumer thread only, but read by `len`).
        head: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),

        /// `capacity` is rounded up to a power of two (minimum 2).
        pub fn init(gpa: std.mem.Allocator, cap_hint: usize) error{OutOfMemory}!Self {
            const cap = std.math.ceilPowerOfTwo(usize, @max(cap_hint, 2)) catch return error.OutOfMemory;
            const cells = try gpa.alloc(Cell, cap);
            for (cells, 0..) |*c, i| c.* = .{ .seq = .init(i), .value = undefined };
            return .{ .cells = cells, .mask = cap - 1 };
        }

        /// Test hook: start both cursors at `start` (e.g. near rollover).
        pub fn initAt(gpa: std.mem.Allocator, cap_hint: usize, start: usize) error{OutOfMemory}!Self {
            var self = try init(gpa, cap_hint);
            var k: usize = 0;
            while (k < self.cells.len) : (k += 1) {
                const pos = start +% k;
                self.cells[pos & self.mask].seq = .init(pos);
            }
            self.tail = .init(start);
            self.head = .init(start);
            return self;
        }

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            gpa.free(self.cells);
            self.* = undefined;
        }

        pub fn capacity(self: *const Self) usize {
            return self.cells.len;
        }

        /// Approximate number of queued items.
        pub fn len(self: *const Self) usize {
            const t = self.tail.load(.acquire);
            const h = self.head.load(.acquire);
            return t -% h;
        }

        /// Returns false when full.
        pub fn tryPush(self: *Self, value: T) bool {
            var pos = self.tail.load(.monotonic);
            while (true) {
                const cell = &self.cells[pos & self.mask];
                const seq = cell.seq.load(.acquire);
                const dif = @as(isize, @bitCast(seq -% pos));
                if (dif == 0) {
                    if (self.tail.cmpxchgWeak(pos, pos +% 1, .monotonic, .monotonic)) |cur| {
                        pos = cur;
                        continue;
                    }
                    cell.value = value;
                    cell.seq.store(pos +% 1, .release);
                    return true;
                } else if (dif < 0) {
                    return false;
                } else {
                    pos = self.tail.load(.monotonic);
                }
            }
        }

        /// Consumer only.
        pub fn tryPop(self: *Self) ?T {
            const pos = self.head.load(.monotonic);
            const cell = &self.cells[pos & self.mask];
            const seq = cell.seq.load(.acquire);
            const dif = @as(isize, @bitCast(seq -% (pos +% 1)));
            if (dif < 0) return null;
            const v = cell.value;
            cell.seq.store(pos +% self.mask +% 1, .release);
            self.head.store(pos +% 1, .release);
            return v;
        }
    };
}

test "mpsc: fifo, full, wraparound" {
    var q = try MpscQueue(u32).init(std.testing.allocator, 3);
    defer q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 4), q.capacity());
    var round: u32 = 0;
    while (round < 5) : (round += 1) {
        for (0..4) |i| try std.testing.expect(q.tryPush(round * 10 + @as(u32, @intCast(i))));
        try std.testing.expect(!q.tryPush(99));
        try std.testing.expectEqual(@as(usize, 4), q.len());
        for (0..4) |i| try std.testing.expectEqual(round * 10 + @as(u32, @intCast(i)), q.tryPop().?);
        try std.testing.expectEqual(@as(?u32, null), q.tryPop());
    }
}

test "mpsc: cursors wrap past maxInt(usize)" {
    const start = std.math.maxInt(usize) - 5;
    var q = try MpscQueue(u32).initAt(std.testing.allocator, 4, start);
    defer q.deinit(std.testing.allocator);
    var next: u32 = 0;
    var expect: u32 = 0;
    for (0..8) |_| {
        for (0..3) |_| {
            try std.testing.expect(q.tryPush(next));
            next += 1;
        }
        try std.testing.expectEqual(@as(usize, 3), q.len());
        for (0..3) |_| {
            try std.testing.expectEqual(expect, q.tryPop().?);
            expect += 1;
        }
        try std.testing.expectEqual(@as(?u32, null), q.tryPop());
    }
    // Full detection still works across the wrap.
    for (0..4) |_| try std.testing.expect(q.tryPush(1));
    try std.testing.expect(!q.tryPush(1));
    try std.testing.expect(q.head.load(.monotonic) < start);
}

test "mpsc: concurrent producers lose nothing" {
    const Q = MpscQueue(u64);
    var q = try Q.init(std.testing.allocator, 1024);
    defer q.deinit(std.testing.allocator);
    const per = 20_000;
    const P = struct {
        fn run(qq: *Q, base: u64) void {
            var i: u64 = 0;
            while (i < per) {
                if (qq.tryPush(base + i)) i += 1 else std.atomic.spinLoopHint();
            }
        }
    };
    var threads: [3]std.Thread = undefined;
    for (&threads, 0..) |*t, k| t.* = try std.Thread.spawn(.{}, P.run, .{ &q, @as(u64, k) << 32 });
    var got: [3]u64 = .{ 0, 0, 0 };
    var total: usize = 0;
    while (total < 3 * per) {
        if (q.tryPop()) |v| {
            const k: usize = @intCast(v >> 32);
            // Per-producer order is preserved.
            try std.testing.expectEqual(got[k], v & 0xffff_ffff);
            got[k] += 1;
            total += 1;
        } else std.atomic.spinLoopHint();
    }
    for (threads) |t| t.join();
}
