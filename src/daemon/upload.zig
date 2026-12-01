//! Streamed uploads (card dx-limits, ADR 0002 §7): a prompt larger than an
//! argv element, or a workspace file larger than one `write`, sent in
//! chunks (`upload.data` base64 or `upload.raw` raw bodies) and finished by
//! `upload.commit`. Every chunk names the offset it starts at; a dropped
//! connection parks the upload for `limits.upload_resume`, and
//! `upload.begin {resume}` from a new connection of the same user continues
//! at the offset the daemon reports. File chunks are appended to a temp file
//! beside the target through the backend's `write` (path checks, storage
//! quota per chunk), and the commit renames it into place.
//!
//! This file holds the table (pure bookkeeping, no I/O); server.zig runs the
//! methods against the backend.
const std = @import("std");

pub const Purpose = enum { prompt, file };

pub const Upload = struct {
    id: u32,
    /// Wire id, "u<id>".
    key_buf: [16]u8 = undefined,
    key_len: u8 = 0,
    owner: u32,
    /// 0 = parked (its connection dropped) since `parked_ms`.
    conn_id: u32,
    parked_ms: i64 = 0,
    purpose: Purpose,
    /// file: the instance, the final path and the temp path beside it (gpa).
    inst: []u8 = &.{},
    path: []u8 = &.{},
    tmp: []u8 = &.{},
    /// Declared size; bytes received so far.
    size: u64,
    offset: u64 = 0,
    /// prompt: the bytes (gpa, at most `size`).
    buf: std.ArrayList(u8) = .empty,
    committed: bool = false,

    pub fn key(u: *const Upload) []const u8 {
        return u.key_buf[0..u.key_len];
    }
};

pub const Table = struct {
    items: std.ArrayList(*Upload) = .empty,
    next_id: u32 = 1,
    /// Bytes reserved by prompt uploads (their declared sizes).
    prompt_bytes: u64 = 0,

    pub fn deinit(t: *Table, gpa: std.mem.Allocator) void {
        for (t.items.items) |u| free(gpa, u);
        t.items.deinit(gpa);
    }

    pub fn create(t: *Table, gpa: std.mem.Allocator, owner: u32, conn_id: u32, purpose: Purpose, size: u64) !*Upload {
        const u = try gpa.create(Upload);
        errdefer gpa.destroy(u);
        u.* = .{ .id = t.next_id, .owner = owner, .conn_id = conn_id, .purpose = purpose, .size = size };
        t.next_id +%= 1;
        if (t.next_id == 0) t.next_id = 1;
        u.key_len = @intCast((std.fmt.bufPrint(&u.key_buf, "u{d}", .{u.id}) catch unreachable).len);
        try t.items.append(gpa, u);
        if (purpose == .prompt) t.prompt_bytes += size;
        return u;
    }

    /// The upload `key` of `owner` (any connection), or null.
    pub fn find(t: *const Table, key_s: []const u8, owner: u32) ?*Upload {
        for (t.items.items) |u| if (u.owner == owner and std.mem.eql(u8, u.key(), key_s)) return u;
        return null;
    }

    pub fn countFor(t: *const Table, conn_id: u32) usize {
        var n: usize = 0;
        for (t.items.items) |u| n += @intFromBool(u.conn_id == conn_id);
        return n;
    }

    /// Remove `u` from the table and free it (the caller removed any temp file).
    pub fn remove(t: *Table, gpa: std.mem.Allocator, u: *Upload) void {
        for (t.items.items, 0..) |x, i| if (x == u) {
            _ = t.items.swapRemove(i);
            break;
        };
        if (u.purpose == .prompt) t.prompt_bytes -|= u.size;
        free(gpa, u);
    }

    /// Park every upload of `conn_id` (its connection dropped).
    pub fn park(t: *Table, conn_id: u32, now: i64) void {
        for (t.items.items) |u| if (u.conn_id == conn_id) {
            u.conn_id = 0;
            u.parked_ms = now;
        };
    }

    /// The next parked upload older than `keep_ms`, or null.
    pub fn expired(t: *const Table, now: i64, keep_ms: u64) ?*Upload {
        for (t.items.items) |u| if (u.conn_id == 0 and now - u.parked_ms >= @as(i64, @intCast(@min(keep_ms, std.math.maxInt(i32))))) return u;
        return null;
    }
};

fn free(gpa: std.mem.Allocator, u: *Upload) void {
    gpa.free(u.inst);
    gpa.free(u.path);
    gpa.free(u.tmp);
    u.buf.deinit(gpa);
    gpa.destroy(u);
}

/// The temp path beside `path` for upload `id`: same directory, so the
/// commit is one rename(2).
pub fn tmpPath(a: std.mem.Allocator, path: []const u8, id: u32) ![]u8 {
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    if (slash) |s| return std.fmt.allocPrint(a, "{s}/.pelican-upload-{d}.part", .{ path[0..s], id });
    return std.fmt.allocPrint(a, ".pelican-upload-{d}.part", .{id});
}

/// Why a chunk at `offset` of `len` bytes is refused, or null.
pub fn chunkRefusal(u: *const Upload, offset: ?u64, len: u64) ?ChunkRefusal {
    if (u.committed) return .committed;
    if (offset) |o| if (o != u.offset) return .wrong_offset;
    if (u.offset + len > u.size) return .past_size;
    return null;
}

pub const ChunkRefusal = enum { committed, wrong_offset, past_size };

/// `min(asked, ceiling)`, with `default` (itself capped) when not asked.
pub fn clamp(asked: ?u64, default: u64, ceiling: u64) u64 {
    return @min(asked orelse default, ceiling);
}

const testing = std.testing;

test "upload table: create, find by owner, park, expire, remove" {
    var t: Table = .{};
    defer t.deinit(testing.allocator);
    const u = try t.create(testing.allocator, 1000, 7, .prompt, 100);
    try testing.expectEqualStrings("u1", u.key());
    try testing.expectEqual(@as(u64, 100), t.prompt_bytes);
    try testing.expect(t.find("u1", 1000) == u);
    try testing.expect(t.find("u1", 1001) == null);
    try testing.expectEqual(@as(usize, 1), t.countFor(7));
    t.park(7, 5000);
    try testing.expectEqual(@as(usize, 0), t.countFor(7));
    try testing.expect(t.expired(5999, 1000) == null);
    try testing.expect(t.expired(6000, 1000) == u);
    t.remove(testing.allocator, u);
    try testing.expectEqual(@as(u64, 0), t.prompt_bytes);
    try testing.expect(t.find("u1", 1000) == null);
}

test "upload chunks: offsets must follow, size is a ceiling" {
    var u: Upload = .{ .id = 1, .owner = 0, .conn_id = 1, .purpose = .file, .size = 10 };
    try testing.expect(chunkRefusal(&u, 0, 4) == null);
    u.offset = 4;
    try testing.expectEqual(ChunkRefusal.wrong_offset, chunkRefusal(&u, 0, 4).?);
    try testing.expect(chunkRefusal(&u, null, 6) == null);
    try testing.expectEqual(ChunkRefusal.past_size, chunkRefusal(&u, 4, 7).?);
    u.committed = true;
    try testing.expectEqual(ChunkRefusal.committed, chunkRefusal(&u, 4, 1).?);
}

test "tmpPath stays in the target's directory" {
    const a = testing.allocator;
    const p1 = try tmpPath(a, "a/b/c.bin", 3);
    defer a.free(p1);
    try testing.expectEqualStrings("a/b/.pelican-upload-3.part", p1);
    const p2 = try tmpPath(a, "c.bin", 4);
    defer a.free(p2);
    try testing.expectEqualStrings(".pelican-upload-4.part", p2);
}

test "clamp: asks are capped by the ceiling, the default too" {
    try testing.expectEqual(@as(u64, 16), clamp(null, 16, 64));
    try testing.expectEqual(@as(u64, 64), clamp(100, 16, 64));
    try testing.expectEqual(@as(u64, 8), clamp(null, 16, 8));
}
