//! Provider-neutral conversation types and the Model interface, plus the
//! neutral JSON form used for checkpoints and request recording.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Stringify = std.json.Stringify;
const Value = std.json.Value;

pub const Role = enum { user, assistant };

pub const ToolUse = struct { id: []const u8, name: []const u8, input_json: []const u8 };

pub const ToolResult = struct {
    tool_use_id: []const u8,
    content: []const u8,
    /// Optional PNG, base64, shown to the model next to `content`.
    image: ?[]const u8 = null,
    is_error: bool = false,
};

pub const Block = union(enum) {
    text: []const u8,
    /// PNG, base64.
    image: []const u8,
    tool_use: ToolUse,
    tool_result: ToolResult,
};

pub const Message = struct { role: Role, blocks: []const Block };

pub const ToolDef = struct { name: []const u8, description: []const u8, input_schema_json: []const u8 };

pub const Request = struct {
    system: []const u8 = "",
    messages: []const Message,
    tools: []const ToolDef = &.{},
    max_tokens: u32 = 16000,
};

pub const StopReason = enum { end_turn, tool_use, max_tokens, refusal };

pub const Usage = struct {
    input: u64 = 0,
    output: u64 = 0,
    pub fn add(u: *Usage, o: Usage) void {
        u.input += o.input;
        u.output += o.output;
    }
};

pub const Response = struct { blocks: []const Block, stop_reason: StopReason = .end_turn, usage: Usage = .{} };

pub const Error = error{ Refused, ApiError, BadResponse, OutOfMemory };

/// ptr + vtable. Results are allocated from `arena` (the caller's scratch).
pub const Model = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        complete: *const fn (ptr: *anyopaque, arena: Allocator, req: Request) anyerror!Response,
    };

    pub fn complete(m: Model, arena: Allocator, req: Request) anyerror!Response {
        return m.vtable.complete(m.ptr, arena, req);
    }

    /// Wrap any `*T` that has `fn complete(*T, Allocator, Request) !Response`.
    pub fn init(comptime T: type, ptr: *T) Model {
        const G = struct {
            fn thunk(p: *anyopaque, arena: Allocator, req: Request) anyerror!Response {
                const self: *T = @ptrCast(@alignCast(p));
                return self.complete(arena, req);
            }
            const vt: VTable = .{ .complete = thunk };
        };
        return .{ .ptr = ptr, .vtable = &G.vt };
    }
};

// ------------------------------------------------------------ json helpers

pub const JsonOut = struct {
    aw: std.Io.Writer.Allocating,
    jw: Stringify,

    pub fn init(gpa: Allocator) JsonOut {
        return .{ .aw = .init(gpa), .jw = undefined };
    }
    /// Must be called once the struct has its final address.
    pub fn start(o: *JsonOut) void {
        o.jw = .{ .writer = &o.aw.writer };
    }
    pub fn finish(o: *JsonOut) ![]u8 {
        return o.aw.toOwnedSlice();
    }
};

/// Embed `raw` (a model-supplied JSON text) as a value. Malformed JSON must
/// never reach a request body or a checkpoint, so it is wrapped as
/// `{"_invalid_input": "<raw>"}` instead.
pub fn writeRaw(jw: *Stringify, raw: []const u8) !void {
    const valid = raw.len == 0 or (std.json.Scanner.validate(std.heap.page_allocator, raw) catch false);
    if (!valid) {
        try jw.beginObject();
        try field(jw, "_invalid_input", raw);
        try jw.endObject();
        return;
    }
    try jw.beginWriteRaw();
    try jw.writer.writeAll(if (raw.len == 0) "{}" else raw);
    jw.endWriteRaw();
}

pub fn field(jw: *Stringify, key: []const u8, v: anytype) !void {
    try jw.objectField(key);
    try jw.write(v);
}

pub fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

pub fn getObj(v: Value) ?std.json.ObjectMap {
    return if (v == .object) v.object else null;
}

pub fn getInt(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .integer => |i| i,
        // Only floats that are whole-number representable in an i64; NaN,
        // infinities and 1e100 would otherwise trip @intFromFloat's safety
        // check.
        .float => |f| if (std.math.isFinite(f) and f >= -9.2e18 and f <= 9.2e18) @as(i64, @intFromFloat(f)) else null,
        else => null,
    };
}

/// Concatenated text blocks.
pub fn textOf(arena: Allocator, blocks: []const Block) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    for (blocks) |b| if (b == .text) try list.appendSlice(arena, b.text);
    return list.toOwnedSlice(arena);
}

// ------------------------------------------------------------ neutral json

fn writeBlock(jw: *Stringify, b: Block) !void {
    try jw.beginObject();
    switch (b) {
        .text => |t| {
            try field(jw, "type", "text");
            try field(jw, "text", t);
        },
        .image => |d| {
            try field(jw, "type", "image");
            try field(jw, "data", d);
        },
        .tool_use => |u| {
            try field(jw, "type", "tool_use");
            try field(jw, "id", u.id);
            try field(jw, "name", u.name);
            try jw.objectField("input");
            try writeRaw(jw, u.input_json);
        },
        .tool_result => |r| {
            try field(jw, "type", "tool_result");
            try field(jw, "tool_use_id", r.tool_use_id);
            try field(jw, "content", r.content);
            if (r.image) |im| try field(jw, "image", im);
            try field(jw, "is_error", r.is_error);
        },
    }
    try jw.endObject();
}

pub fn writeMessages(jw: *Stringify, messages: []const Message) !void {
    try jw.beginArray();
    for (messages) |m| {
        try jw.beginObject();
        try field(jw, "role", @tagName(m.role));
        try jw.objectField("blocks");
        try jw.beginArray();
        for (m.blocks) |b| try writeBlock(jw, b);
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();
}

pub fn messagesToJson(arena: Allocator, messages: []const Message) ![]u8 {
    var o = JsonOut.init(arena);
    o.start();
    try writeMessages(&o.jw, messages);
    return o.finish();
}

pub const ParseError = error{ BadMessages, OutOfMemory };

/// Inverse of writeMessages. Strings point into `arena` (the parse arena).
pub fn parseMessages(arena: Allocator, v: Value) ParseError![]Message {
    if (v != .array) return error.BadMessages;
    const out = try arena.alloc(Message, v.array.items.len);
    for (v.array.items, out) |mv, *m| {
        const mo = getObj(mv) orelse return error.BadMessages;
        const role_s = getStr(mo, "role") orelse return error.BadMessages;
        const role = std.meta.stringToEnum(Role, role_s) orelse return error.BadMessages;
        const bl = mo.get("blocks") orelse return error.BadMessages;
        if (bl != .array) return error.BadMessages;
        const blocks = try arena.alloc(Block, bl.array.items.len);
        for (bl.array.items, blocks) |bv, *b| {
            const bo = getObj(bv) orelse return error.BadMessages;
            const ty = getStr(bo, "type") orelse return error.BadMessages;
            if (std.mem.eql(u8, ty, "text")) {
                b.* = .{ .text = getStr(bo, "text") orelse return error.BadMessages };
            } else if (std.mem.eql(u8, ty, "image")) {
                b.* = .{ .image = getStr(bo, "data") orelse return error.BadMessages };
            } else if (std.mem.eql(u8, ty, "tool_use")) {
                const input = bo.get("input") orelse return error.BadMessages;
                b.* = .{ .tool_use = .{
                    .id = getStr(bo, "id") orelse return error.BadMessages,
                    .name = getStr(bo, "name") orelse return error.BadMessages,
                    .input_json = Stringify.valueAlloc(arena, input, .{}) catch return error.OutOfMemory,
                } };
            } else if (std.mem.eql(u8, ty, "tool_result")) {
                const err_v = bo.get("is_error");
                b.* = .{ .tool_result = .{
                    .tool_use_id = getStr(bo, "tool_use_id") orelse return error.BadMessages,
                    .content = getStr(bo, "content") orelse return error.BadMessages,
                    .image = getStr(bo, "image"),
                    .is_error = if (err_v) |e| e == .bool and e.bool else false,
                } };
            } else return error.BadMessages;
        }
        m.* = .{ .role = role, .blocks = blocks };
    }
    return out;
}

/// Deep copy of blocks into `to` (e.g. from a step arena into the
/// conversation arena).
pub fn cloneBlocks(to: Allocator, blocks: []const Block) ![]Block {
    const out = try to.alloc(Block, blocks.len);
    for (blocks, out) |b, *o| o.* = switch (b) {
        .text => |t| .{ .text = try to.dupe(u8, t) },
        .image => |d| .{ .image = try to.dupe(u8, d) },
        .tool_use => |u| .{ .tool_use = .{
            .id = try to.dupe(u8, u.id),
            .name = try to.dupe(u8, u.name),
            .input_json = try to.dupe(u8, u.input_json),
        } },
        .tool_result => |r| .{ .tool_result = .{
            .tool_use_id = try to.dupe(u8, r.tool_use_id),
            .content = try to.dupe(u8, r.content),
            .image = if (r.image) |im| try to.dupe(u8, im) else null,
            .is_error = r.is_error,
        } },
    };
    return out;
}
