//! pelican-jsonl v1 (ADR 0002 §2): the stdout schema Pelican defines for
//! any harness. One JSON object per line, field `t` the type.
const std = @import("std");
const root = @import("root.zig");
const json = root.json;

pub const version: i64 = 1;
/// Largest serialised `progress.data`.
pub const max_progress: usize = 64 * 1024;

/// Maps one parsed line to events. Unknown `t` or a missing required
/// field is `.unknown` (the raw line), as for the v0.2 parsers.
pub fn mapLine(a: std.mem.Allocator, o: std.json.ObjectMap, line: []const u8, sink: anytype) !void {
    const t = json.str(o, "t") orelse return sink.event(.{ .unknown = line });
    if (std.mem.eql(u8, t, "hello")) {
        const v = o.get("pelican") orelse return sink.event(.{ .unknown = line });
        if (v == .integer and v.integer == version) return;
        return sink.event(.{ .result = .{ .ok = false, .message = "the harness speaks a pelican-jsonl version other than 1 (its hello line); this daemon speaks pelican-jsonl v1" } });
    }
    if (std.mem.eql(u8, t, "session")) {
        const id = json.str(o, "id") orelse return sink.event(.{ .unknown = line });
        return sink.event(.{ .session = id });
    }
    if (std.mem.eql(u8, t, "text")) {
        const s = json.str(o, "text") orelse return sink.event(.{ .unknown = line });
        return sink.event(if (json.boolean(o, "delta") orelse false) .{ .text_delta = s } else .{ .text = s });
    }
    if (std.mem.eql(u8, t, "tool_use")) {
        const id = json.str(o, "id") orelse return sink.event(.{ .unknown = line });
        const name = json.str(o, "name") orelse return sink.event(.{ .unknown = line });
        const input = o.get("input") orelse std.json.Value{ .object = .empty };
        const obj: std.json.Value = if (input == .object) input else blk: {
            var w: std.json.ObjectMap = .empty;
            try w.put(a, "value", input);
            break :blk .{ .object = w };
        };
        return sink.event(.{ .tool_use = .{ .id = id, .name = name, .input = try json.stringify(a, obj) } });
    }
    if (std.mem.eql(u8, t, "tool_result")) {
        const id = json.str(o, "id") orelse return sink.event(.{ .unknown = line });
        const out = o.get("output") orelse return sink.event(.{ .unknown = line });
        const s = if (out == .string) out.string else try json.stringify(a, out);
        return sink.event(.{ .tool_result = .{ .id = id, .output = s, .is_error = json.boolean(o, "is_error") orelse false } });
    }
    if (std.mem.eql(u8, t, "usage")) {
        return sink.event(.{ .usage = .{
            .input_tokens = json.count(o, "input_tokens"),
            .output_tokens = json.count(o, "output_tokens"),
            .cache_read_tokens = json.count(o, "cache_read"),
            .cache_write_tokens = json.count(o, "cache_write"),
            .cost_usd = json.float(o, "cost_usd"),
        } });
    }
    if (std.mem.eql(u8, t, "notice")) {
        const s = json.str(o, "message") orelse return sink.event(.{ .unknown = line });
        return sink.event(.{ .notice = s });
    }
    if (std.mem.eql(u8, t, "progress")) {
        const d = o.get("data") orelse return sink.event(.{ .unknown = line });
        const s = try json.stringify(a, d);
        if (s.len > max_progress) return sink.event(.{ .notice = "a progress event over 64 KiB was dropped" });
        return sink.event(.{ .progress = s });
    }
    if (std.mem.eql(u8, t, "result")) {
        const ok = json.boolean(o, "ok") orelse return sink.event(.{ .unknown = line });
        return sink.event(.{ .result = .{ .ok = ok, .message = json.str(o, "message") orelse "" } });
    }
    return sink.event(.{ .unknown = line });
}
