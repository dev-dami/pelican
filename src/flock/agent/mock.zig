//! Scripted Model for tests and demos: a queue of Responses, optional
//! repeat response once the queue is empty, and a record of every request.
const std = @import("std");
const rtp = @import("../rt/root.zig");
const m = @import("model.zig");
const Allocator = std.mem.Allocator;

pub const Mock = struct {
    gpa: Allocator,
    script: []const m.Response,
    next: usize = 0,
    /// Returned forever after the script runs out; null means error.ScriptExhausted.
    repeat: ?m.Response = null,
    /// Simulated latency per call (needs `rt`).
    latency_ns: u64 = 0,
    rt: ?*rtp.Runtime = null,
    /// Keep a neutral-JSON copy of every request's messages.
    record: bool = true,
    requests: std.ArrayList([]u8) = .empty,
    calls: u64 = 0,

    pub fn deinit(self: *Mock) void {
        for (self.requests.items) |r| self.gpa.free(r);
        self.requests.deinit(self.gpa);
    }

    pub fn model(self: *Mock) m.Model {
        return m.Model.init(Mock, self);
    }

    pub fn complete(self: *Mock, arena: Allocator, req: m.Request) anyerror!m.Response {
        _ = arena;
        self.calls += 1;
        if (self.record) {
            const j = try m.messagesToJson(self.gpa, req.messages);
            try self.requests.append(self.gpa, j);
        }
        if (self.latency_ns > 0) if (self.rt) |rt| try rt.sleep(self.latency_ns);
        if (self.next < self.script.len) {
            defer self.next += 1;
            return self.script[self.next];
        }
        return self.repeat orelse error.ScriptExhausted;
    }
};

/// Parse a script file: a JSON list of responses. Each element is
/// `{"text": "...", "tools": [{"name": "shell", "input": {...}}]}`; both keys
/// are optional. An element with tools stops with tool_use, one without ends
/// the turn. Everything is allocated from `arena`.
pub fn parseScript(arena: Allocator, json_text: []const u8) ![]m.Response {
    const root = try std.json.parseFromSliceLeaky(std.json.Value, arena, json_text, .{});
    if (root != .array) return error.BadScript;
    const out = try arena.alloc(m.Response, root.array.items.len);
    for (root.array.items, out, 0..) |item, *r, i| {
        const o = m.getObj(item) orelse return error.BadScript;
        var blocks: std.ArrayList(m.Block) = .empty;
        if (m.getStr(o, "text")) |t| try blocks.append(arena, .{ .text = t });
        var uses: usize = 0;
        if (o.get("tools")) |tv| {
            if (tv != .array) return error.BadScript;
            for (tv.array.items, 0..) |tu, j| {
                const to = m.getObj(tu) orelse return error.BadScript;
                const name = m.getStr(to, "name") orelse return error.BadScript;
                const input = to.get("input") orelse std.json.Value{ .object = .empty };
                try blocks.append(arena, .{ .tool_use = .{
                    .id = try std.fmt.allocPrint(arena, "s{d}_{d}", .{ i, j }),
                    .name = name,
                    .input_json = try std.json.Stringify.valueAlloc(arena, input, .{}),
                } });
                uses += 1;
            }
        }
        r.* = .{ .blocks = try blocks.toOwnedSlice(arena), .stop_reason = if (uses > 0) .tool_use else .end_turn };
    }
    return out;
}
