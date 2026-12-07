//! Anthropic Messages API over curl. No temperature, no assistant prefill.
const std = @import("std");
const rtp = @import("../rt/root.zig");
const m = @import("model.zig");
const http = @import("http.zig");
const Allocator = std.mem.Allocator;
const Stringify = std.json.Stringify;

pub const Config = struct {
    api_key: []const u8,
    model: []const u8 = "claude-opus-5-5",
    base_url: []const u8 = "https://api.anthropic.com",
    version: []const u8 = "2026-10-21",
    beta: []const u8 = "server-side-fallback-2026-07-01",
    fallbacks: bool = true,
    max_time_s: u32 = 600,
};

pub const Anthropic = struct {
    rt: *rtp.Runtime,
    cfg: Config,

    pub fn model(self: *Anthropic) m.Model {
        return m.Model.init(Anthropic, self);
    }

    pub fn complete(self: *Anthropic, arena: Allocator, req: m.Request) anyerror!m.Response {
        const body = try buildBody(arena, self.cfg, req);
        const headers = try std.fmt.allocPrint(
            arena,
            "x-api-key: {s}\nanthropic-version: {s}\nanthropic-beta: {s}\ncontent-type: application/json\n",
            .{ self.cfg.api_key, self.cfg.version, self.cfg.beta },
        );
        const url = try std.fmt.allocPrint(arena, "{s}/v1/messages", .{self.cfg.base_url});
        const out = try http.post(self.rt, arena, url, headers, body, self.cfg.max_time_s);
        const resp = try parseResponse(arena, out);
        if (resp.stop_reason == .refusal) return error.Refused;
        return resp;
    }
};

fn writeBlock(jw: *Stringify, b: m.Block) !void {
    try jw.beginObject();
    switch (b) {
        .text => |t| {
            try m.field(jw, "type", "text");
            try m.field(jw, "text", t);
        },
        .image => |d| try writeImage(jw, d),
        .tool_use => |u| {
            try m.field(jw, "type", "tool_use");
            try m.field(jw, "id", u.id);
            try m.field(jw, "name", u.name);
            try jw.objectField("input");
            try m.writeRaw(jw, u.input_json);
        },
        .tool_result => |r| {
            try m.field(jw, "type", "tool_result");
            try m.field(jw, "tool_use_id", r.tool_use_id);
            try jw.objectField("content");
            try jw.beginArray();
            try jw.beginObject();
            try m.field(jw, "type", "text");
            try m.field(jw, "text", if (r.content.len == 0) "(no output)" else r.content);
            try jw.endObject();
            if (r.image) |im| {
                try jw.beginObject();
                try writeImageFields(jw, im);
                try jw.endObject();
            }
            try jw.endArray();
            if (r.is_error) try m.field(jw, "is_error", true);
        },
    }
    try jw.endObject();
}

fn writeImageFields(jw: *Stringify, data: []const u8) !void {
    try m.field(jw, "type", "image");
    try jw.objectField("source");
    try jw.beginObject();
    try m.field(jw, "type", "base64");
    try m.field(jw, "media_type", "image/png");
    try m.field(jw, "data", data);
    try jw.endObject();
}

fn writeImage(jw: *Stringify, data: []const u8) !void {
    try writeImageFields(jw, data);
}

pub fn buildBody(arena: Allocator, cfg: Config, req: m.Request) ![]u8 {
    var o = m.JsonOut.init(arena);
    o.start();
    const jw = &o.jw;
    try jw.beginObject();
    try m.field(jw, "model", cfg.model);
    try m.field(jw, "max_tokens", req.max_tokens);
    if (req.system.len > 0) try m.field(jw, "system", req.system);
    try jw.objectField("messages");
    try jw.beginArray();
    for (req.messages) |msg| {
        try jw.beginObject();
        try m.field(jw, "role", @tagName(msg.role));
        try jw.objectField("content");
        try jw.beginArray();
        for (msg.blocks) |b| try writeBlock(jw, b);
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();
    if (req.tools.len > 0) {
        try jw.objectField("tools");
        try jw.beginArray();
        for (req.tools) |t| {
            try jw.beginObject();
            try m.field(jw, "name", t.name);
            try m.field(jw, "description", t.description);
            try jw.objectField("input_schema");
            try m.writeRaw(jw, t.input_schema_json);
            try jw.endObject();
        }
        try jw.endArray();
    }
    if (cfg.fallbacks) try m.field(jw, "fallbacks", "default");
    try jw.endObject();
    return o.finish();
}

pub fn parseResponse(arena: Allocator, body: []const u8) m.Error!m.Response {
    const root = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch return error.BadResponse;
    const obj = m.getObj(root) orelse return error.BadResponse;
    if (obj.get("error") != null) return error.ApiError;
    const content = obj.get("content") orelse return error.BadResponse;
    if (content != .array) return error.BadResponse;
    var blocks: std.ArrayList(m.Block) = .empty;
    for (content.array.items) |cv| {
        const co = m.getObj(cv) orelse return error.BadResponse;
        const ty = m.getStr(co, "type") orelse return error.BadResponse;
        if (std.mem.eql(u8, ty, "text")) {
            try blocks.append(arena, .{ .text = m.getStr(co, "text") orelse "" });
        } else if (std.mem.eql(u8, ty, "tool_use")) {
            const input = co.get("input") orelse std.json.Value{ .object = .empty };
            try blocks.append(arena, .{ .tool_use = .{
                .id = m.getStr(co, "id") orelse return error.BadResponse,
                .name = m.getStr(co, "name") orelse return error.BadResponse,
                .input_json = Stringify.valueAlloc(arena, input, .{}) catch return error.OutOfMemory,
            } });
        } // other block types (thinking, server tools) are not replayed
    }
    const sr = m.getStr(obj, "stop_reason") orelse "end_turn";
    const stop: m.StopReason = if (std.mem.eql(u8, sr, "tool_use")) .tool_use else if (std.mem.eql(u8, sr, "max_tokens")) .max_tokens else if (std.mem.eql(u8, sr, "refusal")) .refusal else .end_turn;
    var usage: m.Usage = .{};
    if (obj.get("usage")) |u| if (m.getObj(u)) |uo| {
        usage.input = @intCast(m.getInt(uo, "input_tokens") orelse 0);
        usage.output = @intCast(m.getInt(uo, "output_tokens") orelse 0);
    };
    return .{ .blocks = try blocks.toOwnedSlice(arena), .stop_reason = stop, .usage = usage };
}
