//! The agent loop: model call, run every tool_use concurrently (one fiber
//! each), send all results back in ONE user message, repeat until end_turn.
//! The conversation is checkpointed atomically after every step, and a
//! per-step scratch arena is reset so a weeks-long loop only grows by the
//! conversation itself (old screenshots are dropped from it).
const std = @import("std");
const rtp = @import("../rt/root.zig");
const m = @import("model.zig");
const tools_mod = @import("tools.zig");
const sandbox_mod = @import("sandbox.zig");
const util = @import("util.zig");
const Allocator = std.mem.Allocator;

pub const Spec = struct {
    model: m.Model,
    sandbox: sandbox_mod.Sandbox,
    tools: []const tools_mod.Tool,
    system: []const u8 = "",
    task: []const u8,
    max_steps: u32 = 50,
    max_tokens: u32 = 16000,
    checkpoint_path: ?[]const u8 = null,
    desktop_bin: []const u8 = "flock-desktop",
    desktop_name: ?[]const u8 = null,
    /// Images older than this many tool-result messages are dropped from the
    /// conversation (tokens, memory, checkpoint size).
    keep_images: u32 = 3,
};

pub const Outcome = struct {
    /// Owned by the gpa given to runAgent.
    final_text: []u8,
    steps: u32,
    usage: m.Usage,

    pub fn deinit(o: Outcome, gpa: Allocator) void {
        gpa.free(o.final_text);
    }
};

const Slot = struct {
    ctx: tools_mod.ToolCtx,
    tool: ?*const tools_mod.Tool,
    use: m.ToolUse,
    out: tools_mod.Output = .{},
};

fn runSlot(slot: *Slot) void {
    const tool = slot.tool orelse {
        slot.out = .{ .text = "unknown tool", .is_error = true };
        return;
    };
    const input = std.json.parseFromSliceLeaky(std.json.Value, slot.ctx.arena, if (slot.use.input_json.len == 0) "{}" else slot.use.input_json, .{}) catch {
        slot.out = .{ .text = "tool input is not valid JSON", .is_error = true };
        return;
    };
    slot.out = tool.run(&slot.ctx, input) catch |e| .{ .text = @errorName(e), .is_error = true };
}

/// Returns the bytes of image data it unlinked from the conversation (they
/// stay allocated in the conversation arena until it is compacted).
fn dropOldImages(messages: []m.Message, keep: u32) usize {
    var dropped: usize = 0;
    var seen: u32 = 0;
    var i = messages.len;
    while (i > 0) {
        i -= 1;
        var has = false;
        for (messages[i].blocks) |b| if (b == .tool_result and b.tool_result.image != null) {
            has = true;
        };
        if (!has) continue;
        seen += 1;
        if (seen <= keep) continue;
        for (@constCast(messages[i].blocks)) |*b| if (b.* == .tool_result) {
            if (b.tool_result.image) |im| dropped += im.len;
            b.tool_result.image = null;
        };
    }
    return dropped;
}

/// Counter field of a checkpoint: absent is 0, anything else must be a
/// non-negative integer that fits `T`.
fn counter(comptime T: type, obj: std.json.ObjectMap, key: []const u8) !T {
    if (obj.get(key) == null) return 0;
    const v = m.getInt(obj, key) orelse return error.BadCheckpoint;
    return std.math.cast(T, v) orelse error.BadCheckpoint;
}

/// Copy the whole conversation into a fresh arena and free the old one, so
/// dropped screenshots give their memory back.
fn compactConv(gpa: Allocator, conv_arena: *std.heap.ArenaAllocator, messages: []m.Message) !void {
    var fresh = std.heap.ArenaAllocator.init(gpa);
    errdefer fresh.deinit();
    const fa = fresh.allocator();
    const blocks = try fa.alloc([]m.Block, messages.len);
    for (messages, blocks) |msg, *b| b.* = try m.cloneBlocks(fa, msg.blocks);
    for (messages, blocks) |*msg, b| msg.blocks = b;
    var old = conv_arena.*;
    conv_arena.* = fresh;
    old.deinit();
}

fn writeCheckpoint(sa: Allocator, gpa: Allocator, path: []const u8, messages: []const m.Message, steps: u32, usage: m.Usage) !void {
    var o = m.JsonOut.init(sa);
    o.start();
    const jw = &o.jw;
    try jw.beginObject();
    try m.field(jw, "version", 1);
    try m.field(jw, "steps", steps);
    try m.field(jw, "input_tokens", usage.input);
    try m.field(jw, "output_tokens", usage.output);
    try jw.objectField("messages");
    try m.writeMessages(jw, messages);
    try jw.endObject();
    try util.writeFileAtomic(gpa, path, try o.finish());
}

pub fn runAgent(rt: *rtp.Runtime, gpa: Allocator, spec: Spec) anyerror!Outcome {
    var conv_arena = std.heap.ArenaAllocator.init(gpa);
    defer conv_arena.deinit();
    const conv = conv_arena.allocator();
    var step_arena = std.heap.ArenaAllocator.init(gpa);
    defer step_arena.deinit();

    var messages: std.ArrayList(m.Message) = .empty;
    defer messages.deinit(gpa);
    var steps: u32 = 0;
    var usage: m.Usage = .{};
    var dropped_bytes: usize = 0;
    const compact_after: usize = 8 * 1024 * 1024;

    // resume
    var resumed = false;
    if (spec.checkpoint_path) |p| if (try util.readFile(gpa, p, 1 << 30)) |raw| {
        defer gpa.free(raw);
        const v = std.json.parseFromSliceLeaky(std.json.Value, conv, raw, .{}) catch return error.BadCheckpoint;
        const obj = m.getObj(v) orelse return error.BadCheckpoint;
        const ms = m.parseMessages(conv, obj.get("messages") orelse return error.BadCheckpoint) catch return error.BadCheckpoint;
        try messages.appendSlice(gpa, ms);
        steps = try counter(u32, obj, "steps");
        usage.input = try counter(@TypeOf(usage.input), obj, "input_tokens");
        usage.output = try counter(@TypeOf(usage.output), obj, "output_tokens");
        resumed = messages.items.len > 0;
    };
    if (!resumed) {
        const blocks = try conv.alloc(m.Block, 1);
        blocks[0] = .{ .text = try conv.dupe(u8, spec.task) };
        try messages.append(gpa, .{ .role = .user, .blocks = blocks });
    }

    const defs = try gpa.alloc(m.ToolDef, spec.tools.len);
    defer gpa.free(defs);
    for (spec.tools, defs) |t, *d| d.* = t.def;

    // A checkpoint can end on a finished assistant turn.
    const last = messages.items[messages.items.len - 1];
    if (last.role == .assistant and !hasToolUse(last.blocks)) return finish(gpa, last.blocks, steps, usage);

    while (steps < spec.max_steps) {
        _ = step_arena.reset(.{ .retain_with_limit = 32 * 1024 * 1024 });
        const sa = step_arena.allocator();

        const resp = try spec.model.complete(sa, .{
            .system = spec.system,
            .messages = messages.items,
            .tools = defs,
            .max_tokens = spec.max_tokens,
        });
        usage.add(resp.usage);
        steps += 1;
        if (resp.stop_reason == .refusal) return error.Refused;
        // A reply cut off at the token limit is not a finished answer, and
        // its tool input may be truncated JSON.
        if (resp.stop_reason == .max_tokens) return error.MaxTokens;
        try messages.append(gpa, .{ .role = .assistant, .blocks = try m.cloneBlocks(conv, resp.blocks) });

        if (resp.stop_reason != .tool_use or !hasToolUse(resp.blocks)) {
            if (spec.checkpoint_path) |p| try writeCheckpoint(sa, gpa, p, messages.items, steps, usage);
            return finish(gpa, resp.blocks, steps, usage);
        }

        // Every tool_use runs in its own fiber; results keep request order.
        var n: usize = 0;
        for (resp.blocks) |b| n += @intFromBool(b == .tool_use);
        const slots = try sa.alloc(Slot, n);
        var i: usize = 0;
        for (resp.blocks) |b| if (b == .tool_use) {
            slots[i] = .{
                .ctx = .{
                    .rt = rt,
                    .arena = sa,
                    .sandbox = spec.sandbox,
                    .desktop_bin = spec.desktop_bin,
                    .desktop_name = spec.desktop_name,
                },
                .tool = findTool(spec.tools, b.tool_use.name),
                .use = b.tool_use,
            };
            i += 1;
        };
        var g = rtp.Group.init(rt);
        defer g.deinit();
        // On any error the fibers must be over before `slots` and the step
        // arena are freed.
        errdefer g.cancelAndJoin();
        for (slots) |*s| try g.spawn(runSlot, .{s});
        _ = try g.wait();

        const results = try conv.alloc(m.Block, n);
        for (slots, results) |s, *r| r.* = .{ .tool_result = .{
            .tool_use_id = try conv.dupe(u8, s.use.id),
            .content = try conv.dupe(u8, s.out.text),
            .image = if (s.out.image) |im| try conv.dupe(u8, im) else null,
            .is_error = s.out.is_error,
        } };
        try messages.append(gpa, .{ .role = .user, .blocks = results });
        dropped_bytes += dropOldImages(messages.items, spec.keep_images);
        if (dropped_bytes >= compact_after) {
            try compactConv(gpa, &conv_arena, messages.items);
            dropped_bytes = 0;
        }
        if (spec.checkpoint_path) |p| try writeCheckpoint(sa, gpa, p, messages.items, steps, usage);
    }
    return error.MaxSteps;
}

fn hasToolUse(blocks: []const m.Block) bool {
    for (blocks) |b| if (b == .tool_use) return true;
    return false;
}

fn findTool(tools: []const tools_mod.Tool, name: []const u8) ?*const tools_mod.Tool {
    for (tools) |*t| if (std.mem.eql(u8, t.def.name, name)) return t;
    return null;
}

fn finish(gpa: Allocator, blocks: []const m.Block, steps: u32, usage: m.Usage) !Outcome {
    return .{ .final_text = try m.textOf(gpa, blocks), .steps = steps, .usage = usage };
}
