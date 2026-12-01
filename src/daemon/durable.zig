//! Durable exec handles (card dx-limits, ADR 0002 §7): a thin adapter over
//! the v0.2 exec path until dx-env's `proc.zig` (`Procs.start/attach`)
//! lands. A durable process is an exec whose output also goes to a bounded
//! ring (`limits.proc_ring`), so it survives its client's disconnect and
//! `proc.attach {instance, proc, since}` replays from a byte offset. Not
//! re-adopted across a daemon restart. When proc.zig lands, server.zig's
//! durable paths switch to it and this file goes.
const std = @import("std");

pub const Stream = enum(u8) { stdout = 1, stderr = 2 };

/// Output records `[stream u8][len u32 le][data]`, oldest dropped past `cap`.
/// Offsets count data bytes since the process started.
pub const Ring = struct {
    bytes: std.ArrayList(u8) = .empty,
    cap: usize,
    /// Offset of the first data byte still held; of the next byte.
    base: u64 = 0,
    total: u64 = 0,

    pub fn deinit(r: *Ring, gpa: std.mem.Allocator) void {
        r.bytes.deinit(gpa);
    }

    pub fn append(r: *Ring, gpa: std.mem.Allocator, s: Stream, data: []const u8) !void {
        if (data.len == 0) return;
        var hdr: [5]u8 = undefined;
        hdr[0] = @intFromEnum(s);
        std.mem.writeInt(u32, hdr[1..5], @intCast(data.len), .little);
        try r.bytes.appendSlice(gpa, &hdr);
        try r.bytes.appendSlice(gpa, data);
        r.total += data.len;
        // Drop whole records from the front until within the cap (the
        // newest record always stays).
        var cut: usize = 0;
        while (r.bytes.items.len - cut > r.cap) {
            const len = std.mem.readInt(u32, r.bytes.items[cut + 1 ..][0..4], .little);
            if (cut + 5 + len >= r.bytes.items.len) break;
            cut += 5 + len;
            r.base += len;
        }
        if (cut > 0) r.bytes.replaceRangeAssumeCapacity(0, cut, &.{});
    }

    pub const Piece = struct { stream: Stream, data: []const u8 };

    /// Iterator over what is held from offset `since` on (clamped to `base`).
    pub fn from(r: *const Ring, since: u64) Iter {
        return .{ .r = r, .since = @max(since, r.base), .pos = 0, .off = r.base };
    }

    pub const Iter = struct {
        r: *const Ring,
        since: u64,
        pos: usize,
        off: u64,

        pub fn next(it: *Iter) ?Piece {
            const b = it.r.bytes.items;
            while (it.pos < b.len) {
                const s: Stream = @enumFromInt(b[it.pos]);
                const len = std.mem.readInt(u32, b[it.pos + 1 ..][0..4], .little);
                const data = b[it.pos + 5 ..][0..len];
                const start = it.off;
                it.pos += 5 + len;
                it.off += len;
                if (it.off <= it.since) continue;
                const skip: usize = @intCast(if (it.since > start) it.since - start else 0);
                return .{ .stream = s, .data = data[skip..] };
            }
            return null;
        }
    };
};

/// How long a finished durable process nobody re-attached is kept.
pub const keep_done_ms: i64 = 10 * 60_000;

const testing = std.testing;

test "ring: replay from an offset, oldest records dropped past the cap" {
    var r: Ring = .{ .cap = 32 };
    defer r.deinit(testing.allocator);
    try r.append(testing.allocator, .stdout, "hello ");
    try r.append(testing.allocator, .stderr, "warn ");
    try r.append(testing.allocator, .stdout, "world");
    try testing.expectEqual(@as(u64, 16), r.total);
    var it = r.from(3);
    try testing.expectEqualStrings("lo ", it.next().?.data);
    const p = it.next().?;
    try testing.expectEqual(Stream.stderr, p.stream);
    try testing.expectEqualStrings("world", it.next().?.data);
    try testing.expect(it.next() == null);
    // 3 records = 15 header bytes + 16 data > 32? no: 31. One more drops the first.
    try r.append(testing.allocator, .stdout, "!!!!");
    try testing.expectEqual(@as(u64, 6), r.base);
    var it2 = r.from(0);
    try testing.expectEqualStrings("warn ", it2.next().?.data);
    // A single record larger than the cap is kept whole.
    var r2: Ring = .{ .cap = 4 };
    defer r2.deinit(testing.allocator);
    try r2.append(testing.allocator, .stdout, "abcdefgh");
    try r2.append(testing.allocator, .stdout, "ij");
    try testing.expectEqual(@as(u64, 8), r2.base);
    var it3 = r2.from(0);
    try testing.expectEqualStrings("ij", it3.next().?.data);
}
