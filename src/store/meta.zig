//! JSON form of instance metadata, used for meta.json and journal records.
const std = @import("std");
const instance = @import("../instance/root.zig");
const Metadata = instance.Metadata;

pub const MetaJson = struct {
    v: u32 = 1,
    id: []const u8,
    name: []const u8 = "",
    image: []const u8 = "",
    state: instance.State = .created,
    memory_max: u64 = 0,
    cpu_weight: u32 = 100,
    cpu_max_pct: u32 = 0,
    storage_max: u64 = 0,
    pids_max: u32 = 0,
    priority: i8 = 0,
    created_ms: i64 = 0,
    last_active_ms: i64 = 0,
    state_changed_ms: i64 = 0,
    awaiting_topic: []const u8 = "",
    checkpoint_gen: u64 = 0,
    event_cursor: u64 = 0,
    /// null = absent (legacy records, or no checkpoint).
    ckpt_keep_cursor: ?u64 = null,
};

pub fn toJsonStruct(m: *const Metadata) MetaJson {
    return .{
        .id = m.idSlice(),
        .name = m.nameSlice(),
        .image = m.imageSlice(),
        .state = m.state,
        .memory_max = m.memory_max,
        .cpu_weight = m.cpu_weight,
        .cpu_max_pct = m.cpu_max_pct,
        .storage_max = m.storage_max,
        .pids_max = m.pids_max,
        .priority = m.priority,
        .created_ms = m.created_ms,
        .last_active_ms = m.last_active_ms,
        .state_changed_ms = m.state_changed_ms,
        .awaiting_topic = m.awaitingSlice(),
        .checkpoint_gen = m.checkpoint_gen,
        .event_cursor = m.event_cursor,
        .ckpt_keep_cursor = m.ckpt_keep_cursor,
    };
}

/// Caller frees with the same allocator.
pub fn encode(gpa: std.mem.Allocator, m: *const Metadata) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try std.json.Stringify.value(toJsonStruct(m), .{}, &aw.writer);
    return aw.toOwnedSlice();
}

pub fn decode(gpa: std.mem.Allocator, bytes: []const u8) !Metadata {
    // Out of memory is not damage: it must never make a record look absent.
    const p = std.json.parseFromSlice(MetaJson, gpa, bytes, .{ .ignore_unknown_fields = true }) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Corrupt,
    };
    defer p.deinit();
    const j = p.value;
    var m = Metadata.init(j.id, j.image, j.name) catch return error.Corrupt;
    if (j.state == .destroyed) return error.Corrupt;
    m.state = j.state;
    m.memory_max = j.memory_max;
    m.cpu_weight = j.cpu_weight;
    m.cpu_max_pct = j.cpu_max_pct;
    m.storage_max = j.storage_max;
    m.pids_max = j.pids_max;
    m.priority = j.priority;
    m.created_ms = j.created_ms;
    m.last_active_ms = j.last_active_ms;
    m.state_changed_ms = j.state_changed_ms;
    m.setAwaiting(j.awaiting_topic) catch return error.Corrupt;
    m.checkpoint_gen = j.checkpoint_gen;
    m.event_cursor = j.event_cursor;
    // No checkpoint: no keep cursor, whatever an old encoder wrote (it
    // emitted 0 for "none"). A checkpoint with no recorded keep cursor
    // (written before the field existed) keeps every event: 0.
    m.ckpt_keep_cursor = if (j.checkpoint_gen == 0) null else (j.ckpt_keep_cursor orelse 0);
    return m;
}

test "meta json roundtrip" {
    var m = try Metadata.init("rev-1", "ubuntu", "Review agent");
    m.state = .evicted;
    m.memory_max = 1 << 30;
    m.priority = -3;
    m.checkpoint_gen = 4;
    try m.setAwaiting("pr.opened");
    const s = try encode(std.testing.allocator, &m);
    defer std.testing.allocator.free(s);
    try std.testing.expect(s.len < 16 * 1024);
    const back = try decode(std.testing.allocator, s);
    try std.testing.expectEqualStrings("Review agent", back.nameSlice());
    try std.testing.expectEqual(instance.State.evicted, back.state);
    try std.testing.expectEqual(@as(i8, -3), back.priority);
    try std.testing.expectEqualStrings("pr.opened", back.awaitingSlice());
    try std.testing.expectError(error.Corrupt, decode(std.testing.allocator, "{\"id\":\"../x\"}"));
    try std.testing.expectError(error.Corrupt, decode(std.testing.allocator, "not json"));
}

test "h-c4: keep cursor absence is distinct from cursor 0" {
    const gpa = std.testing.allocator;
    // Legacy: a checkpoint but no keep field -> keep everything (0).
    const legacy = try decode(gpa, "{\"id\":\"a\",\"checkpoint_gen\":3,\"event_cursor\":40}");
    try std.testing.expectEqual(@as(?u64, 0), legacy.ckpt_keep_cursor);
    // Old encoder's "none" (0 with no checkpoint) -> absent.
    const none = try decode(gpa, "{\"id\":\"a\",\"checkpoint_gen\":0,\"ckpt_keep_cursor\":0}");
    try std.testing.expectEqual(@as(?u64, null), none.ckpt_keep_cursor);
    // A real cursor 0 round-trips.
    var m = try Metadata.init("b", "img", "");
    m.checkpoint_gen = 1;
    m.ckpt_keep_cursor = 0;
    const s = try encode(gpa, &m);
    defer gpa.free(s);
    try std.testing.expectEqual(@as(?u64, 0), (try decode(gpa, s)).ckpt_keep_cursor);
}

test "h2-c4: out of memory while decoding is OutOfMemory, never Corrupt" {
    const gpa = std.testing.allocator;
    var m = try Metadata.init("oom", "ubuntu-24.04", "n");
    m.checkpoint_gen = 2;
    m.ckpt_keep_cursor = 3;
    const s = try encode(gpa, &m);
    defer gpa.free(s);
    var hit_oom = false;
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = i });
        if (decode(fa.allocator(), s)) |d| {
            try std.testing.expectEqual(@as(?u64, 3), d.ckpt_keep_cursor);
            break;
        } else |e| {
            try std.testing.expectEqual(error.OutOfMemory, e);
            hit_oom = true;
        }
    }
    try std.testing.expect(hit_oom);
}
