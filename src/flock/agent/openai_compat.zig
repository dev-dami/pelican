//! OpenAI-compatible /chat/completions (DeepSeek and friends) over curl.
const std = @import("std");
const rtp = @import("../rt/root.zig");
const m = @import("model.zig");
const http = @import("http.zig");
const Allocator = std.mem.Allocator;
const Stringify = std.json.Stringify;

pub const Config = struct {
    api_key: []const u8,
    base_url: []const u8 = "https://api.deepseek.com/v1",
    model: []const u8 = "deepseek-chat",
    max_time_s: u32 = 600,
};

pub const OpenAi = struct {
    rt: *rtp.Runtime,
    cfg: Config,

    pub fn model(self: *OpenAi) m.Model {
        return m.Model.init(OpenAi, self);
    }

    pub fn complete(self: *OpenAi, arena: Allocator, req: m.Request) anyerror!m.Response {
        const body = try buildBody(arena, self.cfg, req);
        const headers = try std.fmt.allocPrint(arena, "authorization: Bearer {s}\ncontent-type: application/json\n", .{self.cfg.api_key});
        const url = try std.fmt.allocPrint(arena, "{s}/chat/completions", .{self.cfg.base_url});
        const out = try http.post(self.rt, arena, url, headers, body, self.cfg.max_time_s);
        const resp = try parseResponse(arena, out);
        if (resp.stop_reason == .refusal) return error.Refused;
        return resp;
    }
};

fn writeText(jw: *Stringify, role: []const u8, text: []const u8) !void {
    try jw.beginObject();
    try m.field(jw, "role", role);
    try m.field(jw, "content", text);
    try jw.endObject();
}

fn writeImageMsg(jw: *Stringify, arena: Allocator, data: []const u8, caption: []const u8) !void {
    try jw.beginObject();
    try m.field(jw, "role", "user");
    try jw.objectField("content");
    try jw.beginArray();
    try jw.beginObject();
    try m.field(jw, "type", "text");
    try m.field(jw, "text", caption);
    try jw.endObject();
    try jw.beginObject();
    try m.field(jw, "type", "image_url");
    try jw.objectField("image_url");
    try jw.beginObject();
    try m.field(jw, "url", try std.fmt.allocPrint(arena, "data:image/png;base64,{s}", .{data}));
    try jw.endObject();
    try jw.endObject();
    try jw.endArray();
    try jw.endObject();
}

pub fn buildBody(arena: Allocator, cfg: Config, req: m.Request) ![]u8 {
    var o = m.JsonOut.init(arena);
    o.start();
    const jw = &o.jw;
    try jw.beginObject();
    try m.field(jw, "model", cfg.model);
    try m.field(jw, "max_tokens", req.max_tokens);
    try jw.objectField("messages");
    try jw.beginArray();
    if (req.system.len > 0) try writeText(jw, "system", req.system);
    for (req.messages) |msg| {
        // tool results become their own "tool" messages; images follow as a
        // user message because tool messages carry text only.
        var text: std.ArrayList(u8) = .empty;
        var images: std.ArrayList([]const u8) = .empty;
        var uses: std.ArrayList(m.ToolUse) = .empty;
        for (msg.blocks) |b| switch (b) {
            .text => |t| try text.appendSlice(arena, t),
            .image => |d| try images.append(arena, d),
            .tool_use => |u| try uses.append(arena, u),
            .tool_result => |r| {
                try jw.beginObject();
                try m.field(jw, "role", "tool");
                try m.field(jw, "tool_call_id", r.tool_use_id);
                try m.field(jw, "content", if (r.content.len == 0) "(no output)" else r.content);
                try jw.endObject();
                if (r.image) |d| try images.append(arena, d);
            },
        };
        if (msg.role == .assistant) {
            try jw.beginObject();
            try m.field(jw, "role", "assistant");
            try jw.objectField("content");
            if (text.items.len > 0) try jw.write(text.items) else try jw.write(null);
            if (uses.items.len > 0) {
                try jw.objectField("tool_calls");
                try jw.beginArray();
                for (uses.items) |u| {
                    try jw.beginObject();
                    try m.field(jw, "id", u.id);
                    try m.field(jw, "type", "function");
                    try jw.objectField("function");
                    try jw.beginObject();
                    try m.field(jw, "name", u.name);
                    try m.field(jw, "arguments", if (u.input_json.len == 0) "{}" else u.input_json);
                    try jw.endObject();
                    try jw.endObject();
                }
                try jw.endArray();
            }
            try jw.endObject();
        } else {
            if (text.items.len > 0) try writeText(jw, "user", text.items);
            for (images.items) |d| try writeImageMsg(jw, arena, d, "(image)");
        }
    }
    try jw.endArray();
    if (req.tools.len > 0) {
        try jw.objectField("tools");
        try jw.beginArray();
        for (req.tools) |t| {
            try jw.beginObject();
            try m.field(jw, "type", "function");
            try jw.objectField("function");
            try jw.beginObject();
            try m.field(jw, "name", t.name);
            try m.field(jw, "description", t.description);
            try jw.objectField("parameters");
            try m.writeRaw(jw, t.input_schema_json);
            try jw.endObject();
            try jw.endObject();
        }
        try jw.endArray();
    }
    try jw.endObject();
    return o.finish();
}

pub fn parseResponse(arena: Allocator, body: []const u8) m.Error!m.Response {
    const root = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch return error.BadResponse;
    const obj = m.getObj(root) orelse return error.BadResponse;
    if (obj.get("error") != null) return error.ApiError;
    const choices = obj.get("choices") orelse return error.BadResponse;
    if (choices != .array or choices.array.items.len == 0) return error.BadResponse;
    const c0 = m.getObj(choices.array.items[0]) orelse return error.BadResponse;
    const msg = m.getObj(c0.get("message") orelse return error.BadResponse) orelse return error.BadResponse;
    var blocks: std.ArrayList(m.Block) = .empty;
    if (m.getStr(msg, "content")) |t| if (t.len > 0) try blocks.append(arena, .{ .text = t });
    if (msg.get("tool_calls")) |tc| if (tc == .array) for (tc.array.items) |cv| {
        const co = m.getObj(cv) orelse return error.BadResponse;
        const f = m.getObj(co.get("function") orelse return error.BadResponse) orelse return error.BadResponse;
        try blocks.append(arena, .{ .tool_use = .{
            .id = m.getStr(co, "id") orelse return error.BadResponse,
            .name = m.getStr(f, "name") orelse return error.BadResponse,
            .input_json = m.getStr(f, "arguments") orelse "{}",
        } });
    };
    const fr = m.getStr(c0, "finish_reason") orelse "stop";
    const refused = if (m.getStr(msg, "refusal")) |rf| rf.len > 0 else false;
    var stop: m.StopReason = if (refused) .refusal else if (std.mem.eql(u8, fr, "tool_calls")) .tool_use else if (std.mem.eql(u8, fr, "length")) .max_tokens else if (std.mem.eql(u8, fr, "content_filter")) .refusal else .end_turn;
    for (blocks.items) |b| if (b == .tool_use and stop == .end_turn) {
        stop = .tool_use; // some servers say "stop" with tool calls
    };
    var usage: m.Usage = .{};
    if (obj.get("usage")) |u| if (m.getObj(u)) |uo| {
        usage.input = @intCast(m.getInt(uo, "prompt_tokens") orelse 0);
        usage.output = @intCast(m.getInt(uo, "completion_tokens") orelse 0);
    };
    return .{ .blocks = try blocks.toOwnedSlice(arena), .stop_reason = stop, .usage = usage };
}
