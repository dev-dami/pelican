//! Tools the loop can call. Shell and file tools go through the Sandbox;
//! computer-use tools call a host script (default `flock-desktop`).
const std = @import("std");
const rtp = @import("../rt/root.zig");
const m = @import("model.zig");
const sandbox_mod = @import("sandbox.zig");
const util = @import("util.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// Per-call context. `arena` is scratch owned by the loop; results may point
/// into it (the loop copies them out).
pub const ToolCtx = struct {
    rt: *rtp.Runtime,
    arena: Allocator,
    sandbox: sandbox_mod.Sandbox,
    desktop_bin: []const u8 = "flock-desktop",
    desktop_name: ?[]const u8 = null,
};

pub const Output = struct {
    text: []const u8 = "",
    /// PNG, base64.
    image: ?[]const u8 = null,
    is_error: bool = false,
};

pub const Tool = struct {
    def: m.ToolDef,
    run: *const fn (ctx: *ToolCtx, input: Value) anyerror!Output,
};

pub const max_output = 30_000;

/// Cut `s` to at most `limit` bytes, backing up to a UTF-8 boundary so a
/// multi-byte character is never split.
fn clipTo(arena: Allocator, s: []const u8, limit: usize) ![]const u8 {
    if (s.len <= limit) return s;
    var end = limit;
    while (end > 0 and (s[end] & 0xC0) == 0x80) end -= 1;
    return std.fmt.allocPrint(arena, "{s}\n[truncated {d} bytes]", .{ s[0..end], s.len - end });
}

fn clip(arena: Allocator, s: []const u8) ![]const u8 {
    return clipTo(arena, s, max_output);
}

fn strArg(input: Value, key: []const u8) ![]const u8 {
    const o = m.getObj(input) orelse return error.BadToolInput;
    return m.getStr(o, key) orelse error.BadToolInput;
}

fn intArg(input: Value, key: []const u8) !i64 {
    const o = m.getObj(input) orelse return error.BadToolInput;
    return m.getInt(o, key) orelse error.BadToolInput;
}

fn fmtResult(arena: Allocator, r: rtp.proc.Result) !Output {
    var list: std.ArrayList(u8) = .empty;
    try list.appendSlice(arena, r.stdout);
    if (r.stderr.len > 0) {
        if (list.items.len > 0 and list.items[list.items.len - 1] != '\n') try list.append(arena, '\n');
        try list.appendSlice(arena, r.stderr);
    }
    // Clip the output first: the exit code is the one thing the model must
    // always see, so it is appended after the cut.
    var text = try clip(arena, list.items);
    if (r.code != 0) text = try std.fmt.allocPrint(arena, "{s}\n[exit code {d}]", .{ text, r.code });
    return .{ .text = text, .is_error = r.code != 0 };
}

// ------------------------------------------------------------------ sandbox

fn shell(ctx: *ToolCtx, input: Value) anyerror!Output {
    const cmd = try strArg(input, "command");
    const r = try ctx.sandbox.exec(ctx.arena, &.{ "sh", "-c", cmd }, null);
    return fmtResult(ctx.arena, r);
}

fn readFile(ctx: *ToolCtx, input: Value) anyerror!Output {
    const path = try strArg(input, "path");
    const r = try ctx.sandbox.exec(ctx.arena, &.{ "cat", "--", path }, null);
    return fmtResult(ctx.arena, r);
}

fn writeFile(ctx: *ToolCtx, input: Value) anyerror!Output {
    const path = try strArg(input, "path");
    const content = try strArg(input, "content");
    // Content travels as base64 in argv, never on stdin: through
    // `pelican exec` on the daemon the remote command's stdin is /dev/null,
    // so a stdin-fed `cat` would silently write an empty file. Large content
    // goes in chunks (a single argv string is capped at 128 KiB) appended to
    // a part file that is renamed into place at the end.
    const enc = std.base64.standard.Encoder;
    const chunk_raw = 48 * 1024;
    if (content.len <= chunk_raw) {
        const b64 = try ctx.arena.alloc(u8, enc.calcSize(content.len));
        const r = try ctx.sandbox.exec(ctx.arena, &.{ "sh", "-c", "mkdir -p -- \"$(dirname -- \"$1\")\" && printf %s \"$2\" | base64 -d > \"$1\"", "sh", path, enc.encode(b64, content) }, null);
        if (r.code != 0) return fmtResult(ctx.arena, r);
    } else {
        var off: usize = 0;
        while (off < content.len) : (off += chunk_raw) {
            const part = content[off..@min(off + chunk_raw, content.len)];
            const b64 = try ctx.arena.alloc(u8, enc.calcSize(part.len));
            const script = if (off == 0)
                "mkdir -p -- \"$(dirname -- \"$1\")\" && printf %s \"$2\" | base64 -d > \"$1.flock-part\""
            else
                "printf %s \"$2\" | base64 -d >> \"$1.flock-part\"";
            const r = try ctx.sandbox.exec(ctx.arena, &.{ "sh", "-c", script, "sh", path, enc.encode(b64, part) }, null);
            if (r.code != 0) {
                _ = ctx.sandbox.exec(ctx.arena, &.{ "rm", "-f", "--", try std.fmt.allocPrint(ctx.arena, "{s}.flock-part", .{path}) }, null) catch {};
                return fmtResult(ctx.arena, r);
            }
        }
        const r = try ctx.sandbox.exec(ctx.arena, &.{ "sh", "-c", "mv -f -- \"$1.flock-part\" \"$1\"", "sh", path }, null);
        if (r.code != 0) return fmtResult(ctx.arena, r);
    }
    return .{ .text = try std.fmt.allocPrint(ctx.arena, "wrote {d} bytes to {s}", .{ content.len, path }) };
}

// ------------------------------------------------------------------ desktop

pub const screen_w = 1280;
pub const screen_h = 800;

/// Run `flock-desktop VERB NAME ARGS...` on the host. Always argv, never a shell.
fn desktop(ctx: *ToolCtx, verb: []const u8, args: []const []const u8) !rtp.proc.Result {
    const name = ctx.desktop_name orelse return error.NoDesktop;
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(ctx.arena, ctx.desktop_bin);
    try argv.append(ctx.arena, verb);
    try argv.append(ctx.arena, name);
    try argv.appendSlice(ctx.arena, args);
    return rtp.proc.exec(ctx.rt, ctx.arena, argv.items, .{ .timeout_ns = 60 * std.time.ns_per_s });
}

var shot_counter = std.atomic.Value(u32).init(0);

fn unlinkPath(arena: Allocator, p: []const u8) void {
    const z = arena.dupeZ(u8, p) catch return;
    _ = std.os.linux.unlink(z.ptr);
}

fn screenshot(ctx: *ToolCtx, input: Value) anyerror!Output {
    _ = input;
    const tmp = try std.fmt.allocPrint(ctx.arena, "/tmp/flock-shot-{d}-{d}-{d}.png", .{
        std.os.linux.getpid(), rtp.nowNs(), shot_counter.fetchAdd(1, .monotonic),
    });
    defer unlinkPath(ctx.arena, tmp);
    const r = try desktop(ctx, "shot", &.{tmp});
    if (r.code != 0) return fmtResult(ctx.arena, r);
    const png = (try util.readFile(ctx.arena, tmp, 32 * 1024 * 1024)) orelse return .{ .text = "screenshot file missing", .is_error = true };
    const enc = std.base64.standard.Encoder;
    const buf = try ctx.arena.alloc(u8, enc.calcSize(png.len));
    return .{ .text = "screenshot", .image = enc.encode(buf, png) };
}

/// A coordinate in 0..limit-1, or a tool error the model can read.
fn coord(ctx: *ToolCtx, input: Value, key: []const u8, limit: i64) !union(enum) { ok: []const u8, bad: Output } {
    const v = try intArg(input, key);
    if (v < 0 or v >= limit) return .{ .bad = .{
        .text = try std.fmt.allocPrint(ctx.arena, "{s}={d} is outside the {d}x{d} screen", .{ key, v, screen_w, screen_h }),
        .is_error = true,
    } };
    return .{ .ok = try std.fmt.allocPrint(ctx.arena, "{d}", .{v}) };
}

fn click(ctx: *ToolCtx, input: Value) anyerror!Output {
    const x = switch (try coord(ctx, input, "x", screen_w)) { .ok => |s| s, .bad => |o| return o };
    const y = switch (try coord(ctx, input, "y", screen_h)) { .ok => |s| s, .bad => |o| return o };
    const button = (if (m.getObj(input)) |o| m.getStr(o, "button") else null) orelse "left";
    return fmtResult(ctx.arena, try desktop(ctx, "click", &.{ x, y, button }));
}

fn move(ctx: *ToolCtx, input: Value) anyerror!Output {
    const x = switch (try coord(ctx, input, "x", screen_w)) { .ok => |s| s, .bad => |o| return o };
    const y = switch (try coord(ctx, input, "y", screen_h)) { .ok => |s| s, .bad => |o| return o };
    return fmtResult(ctx.arena, try desktop(ctx, "move", &.{ x, y }));
}

fn typeText(ctx: *ToolCtx, input: Value) anyerror!Output {
    return fmtResult(ctx.arena, try desktop(ctx, "type", &.{try strArg(input, "text")}));
}

fn pressKey(ctx: *ToolCtx, input: Value) anyerror!Output {
    return fmtResult(ctx.arena, try desktop(ctx, "key", &.{try strArg(input, "key")}));
}

fn openApp(ctx: *ToolCtx, input: Value) anyerror!Output {
    const cmd = try strArg(input, "command");
    // Split on whitespace into argv; the launcher quotes each word itself.
    var args: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, cmd, " \t\r\n");
    while (it.next()) |w| try args.append(ctx.arena, w);
    if (args.items.len == 0) return error.BadToolInput;
    return fmtResult(ctx.arena, try desktop(ctx, "run", args.items));
}

// ----------------------------------------------------------------- registry

pub const shell_tool: Tool = .{ .def = .{
    .name = "shell",
    .description = "Run a shell command (sh -c) in the sandbox. Returns stdout, stderr and a non-zero exit code.",
    .input_schema_json = "{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\"}},\"required\":[\"command\"]}",
}, .run = shell };

pub const read_file_tool: Tool = .{ .def = .{
    .name = "read_file",
    .description = "Read a file in the sandbox.",
    .input_schema_json = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}",
}, .run = readFile };

pub const write_file_tool: Tool = .{ .def = .{
    .name = "write_file",
    .description = "Write (create or overwrite) a file in the sandbox; parent directories are created.",
    .input_schema_json = "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"}},\"required\":[\"path\",\"content\"]}",
}, .run = writeFile };

pub const builtin = [_]Tool{ shell_tool, read_file_tool, write_file_tool };

pub const computer = [_]Tool{
    .{ .def = .{
        .name = "screenshot",
        .description = "Take a screenshot of the desktop.",
        .input_schema_json = "{\"type\":\"object\",\"properties\":{}}",
    }, .run = screenshot },
    .{ .def = .{
        .name = "click",
        .description = "Click at screen coordinates (1280x800).",
        .input_schema_json = "{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"integer\"},\"y\":{\"type\":\"integer\"},\"button\":{\"type\":\"string\",\"enum\":[\"left\",\"right\"]}},\"required\":[\"x\",\"y\"]}",
    }, .run = click },
    .{ .def = .{
        .name = "move",
        .description = "Move the pointer to screen coordinates.",
        .input_schema_json = "{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"integer\"},\"y\":{\"type\":\"integer\"}},\"required\":[\"x\",\"y\"]}",
    }, .run = move },
    .{ .def = .{
        .name = "type_text",
        .description = "Type text into the focused window. The text is typed literally.",
        .input_schema_json = "{\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}},\"required\":[\"text\"]}",
    }, .run = typeText },
    .{ .def = .{
        .name = "key",
        .description = "Press one key by name, e.g. Return, Tab, Escape.",
        .input_schema_json = "{\"type\":\"object\",\"properties\":{\"key\":{\"type\":\"string\"}},\"required\":[\"key\"]}",
    }, .run = pressKey },
    .{ .def = .{
        .name = "open_app",
        .description = "Launch a program on the desktop (detached), e.g. foot for a terminal. Whitespace-separated words become argv.",
        .input_schema_json = "{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\"}},\"required\":[\"command\"]}",
    }, .run = openApp },
};
