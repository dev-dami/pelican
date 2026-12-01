//! Claude Code (`claude` 2.1.x) headless turn: `claude -p --output-format stream-json`.
//!
//! Permissions: claude refuses `--dangerously-skip-permissions` /
//! `bypassPermissions` as root, and instances may run as root or as the
//! sandbox uid. So every turn uses `--permission-mode dontAsk` (anything not
//! pre-approved is denied, nothing waits for a prompt) plus an explicit
//! `--allowedTools` list. This works the same for both uids. The instance's
//! own sandbox (namespaces, Landlock, seccomp) is the security boundary.
const std = @import("std");
const root = @import("root.zig");
const json = root.json;

/// Tools allowed when `TurnSpec.allowed_tools` is null: a coding agent's working set.
/// Names as listed in the 2.1.332 `system/init` event.
pub const default_tools = [_][]const u8{ "Bash", "Edit", "Write", "Read", "NotebookEdit", "WebFetch", "WebSearch" };

/// `CLAUDE_CONFIG_DIR`, relative to the agent's home.
pub const config_dir = ".claude";

/// d5-mcp: the `--mcp-config` file (relative to the home), written only
/// when the turn has MCP servers. Not `.mcp.json` in the workspace: the
/// instance can write that file, so claude never reads it (see `argv`).
pub const mcp_file = config_dir ++ "/pelican-mcp.json";

/// d5-mcp r1: flags on every turn so a turn cannot plant configuration for
/// the next one. The workspace is instance-writable, and claude would load
/// its `.claude/settings.json`, `.claude/settings.local.json` (allow rules,
/// hooks, apiKeyHelper, enableAllProjectMcpServers) and `.mcp.json`.
/// `--setting-sources user` loads only `$CLAUDE_CONFIG_DIR/settings.json`,
/// which pelican rewrites before every turn (managed policy still applies);
/// `--strict-mcp-config` loads MCP servers from `--mcp-config` only (not
/// `.mcp.json`, not `.claude.json` user/local scopes). Both verified in
/// 2.1.333 `--help`, and by a probe: without them a workspace
/// settings.local.json hook fired, its Bash allow rule applied and a
/// `.mcp.json` server started; with them none did.
/// `--setting-sources user` also drops the project CLAUDE.md (probed), so
/// the workspace (the cwd) is added back as an extra directory whose
/// CLAUDE.md loads (`--add-dir .` plus `claude_md_env`): probed, CLAUDE.md
/// reaches the request while a planted `.claude/settings.json`,
/// `settings.local.json` and `.mcp.json` still do nothing.
pub const isolation_flags = [_][]const u8{ "--setting-sources", "user", "--strict-mcp-config", "--add-dir", "." };
pub const claude_md_env: root.EnvVar = .{ .name = "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD", .value = "1" };

/// `{"value": v}` for a tool input that is not an object.
fn wrapValue(a: std.mem.Allocator, v: std.json.Value) error{OutOfMemory}![]const u8 {
    var o: std.json.ObjectMap = .empty;
    try o.put(a, "value", v);
    return json.stringify(a, .{ .object = o });
}

pub fn argv(a: std.mem.Allocator, spec: root.TurnSpec, paths: root.Paths) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, &.{ paths.bin, "-p", "--output-format", "stream-json", "--verbose" });
    if (spec.partial) try out.append(a, "--include-partial-messages");
    try out.appendSlice(a, &isolation_flags);
    // `=`: --mcp-config is variadic; one attached value swallows nothing.
    if (spec.mcp.len > 0) try out.append(a, try std.fmt.allocPrint(a, "--mcp-config={s}/{s}", .{ paths.home, mcp_file }));
    try out.appendSlice(a, &.{ "--permission-mode", "dontAsk" });
    var tools = spec.allowed_tools orelse &default_tools;
    if (spec.mcp.len > 0) {
        // The operator configured these servers: their tools are allowed
        // (`mcp__<server>` covers every tool of that server). Claude 2.1.333
        // defers MCP tools behind ToolSearch (observed: the first request
        // offers ToolSearch, not mcp__*), so that read-only tool is allowed too.
        const has_ts = for (tools) |x| {
            if (std.mem.eql(u8, x, "ToolSearch")) break true;
        } else false;
        const extra: usize = spec.mcp.len + @intFromBool(!has_ts);
        const all = try a.alloc([]const u8, tools.len + extra);
        @memcpy(all[0..tools.len], tools);
        for (spec.mcp, 0..) |m, i| all[tools.len + i] = try std.fmt.allocPrint(a, "mcp__{s}", .{m.name});
        if (!has_ts) all[all.len - 1] = "ToolSearch";
        tools = all;
    }
    if (tools.len > 0) {
        // One comma-joined value: a variadic flag must not swallow the next args.
        try out.appendSlice(a, &.{ "--allowedTools", try std.mem.join(a, ",", tools) });
    }
    if (spec.session) |id| {
        try out.appendSlice(a, &.{ "--resume", id });
        if (spec.fork_session) try out.append(a, "--fork-session");
    }
    if (spec.model) |m| try out.appendSlice(a, &.{ "--model", m });
    if (spec.max_turns) |n| try out.appendSlice(a, &.{ "--max-turns", try std.fmt.allocPrint(a, "{d}", .{n}) });
    try out.appendSlice(a, spec.extra_args);
    if (!spec.prompt_stdin) try out.appendSlice(a, &.{ "--", root.argPrompt(spec.prompt) });
    return out.toOwnedSlice(a);
}

/// Variables that stop background traffic. Verified in the 2.1.332 binary.
pub const quiet_env = [_]root.EnvVar{
    .{ .name = "DISABLE_AUTOUPDATER", .value = "1" },
    .{ .name = "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", .value = "1" },
    .{ .name = "DISABLE_TELEMETRY", .value = "1" },
    .{ .name = "DISABLE_ERROR_REPORTING", .value = "1" },
};

pub fn env(a: std.mem.Allocator, spec: root.TurnSpec, home: []const u8, creds: root.Creds) root.Error![]const root.EnvVar {
    var out: std.ArrayList(root.EnvVar) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, &.{
        .{ .name = "HOME", .value = home },
        .{ .name = "CLAUDE_CONFIG_DIR", .value = try std.fs.path.join(a, &.{ home, config_dir }) },
        .{ .name = "TERM", .value = "dumb" },
        .{ .name = "NO_COLOR", .value = "1" },
    });
    try out.appendSlice(a, &quiet_env);
    try out.append(a, claude_md_env);
    if (spec.base_url) |u| try out.append(a, .{ .name = "ANTHROPIC_BASE_URL", .value = u });
    switch (creds) {
        .none => {},
        .api_key => |k| try out.append(a, .{ .name = "ANTHROPIC_API_KEY", .value = k, .secret = true }),
        .oauth_token => |t| try out.append(a, .{ .name = "CLAUDE_CODE_OAUTH_TOKEN", .value = t, .secret = true }),
        .codex_auth_json => return error.CredsMismatch,
    }
    return out.toOwnedSlice(a);
}

/// `.claude/settings.json`: keep transcripts ~10 years (the default cleanup
/// after 30 days would break `--resume` for idle agents) and repeat the quiet
/// env so a manual `claude` inside the instance behaves the same. Only known
/// keys: `-p` silently ignores a settings file that fails validation.
/// d5-mcp: an operator settings fragment is merged in (deep, objects merge;
/// `native.checkSettings` refuses the security keys first), then `"hooks"`.
/// A fragment claude rejects makes `-p` ignore the whole file.
/// With MCP servers, `pelican-mcp.json` (see `mcp_file`).
pub fn homeFiles(a: std.mem.Allocator, spec: root.TurnSpec, creds: root.Creds) root.Error![]const root.File {
    if (creds == .codex_auth_json) return error.CredsMismatch;
    var s: std.json.ObjectMap = .empty;
    try s.put(a, "cleanupPeriodDays", .{ .integer = 3650 });
    var env_o: std.json.ObjectMap = .empty;
    for (quiet_env) |e| try env_o.put(a, e.name, .{ .string = e.value });
    try s.put(a, "env", .{ .object = env_o });
    if (spec.settings) |text| {
        var why: []const u8 = "";
        const frag = try root.native.checkSettings(a, .claude, text, &why) orelse return error.InvalidSpec;
        try root.native.mergeInto(a, &s, frag);
    }
    if (spec.hooks) |h| {
        const v = std.json.parseFromSliceLeaky(std.json.Value, a, h, .{}) catch return error.InvalidSpec;
        if (v != .object) return error.InvalidSpec;
        try s.put(a, "hooks", v);
    }
    var files: std.ArrayList(root.File) = .empty;
    const settings = try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = s }, .{ .whitespace = .indent_2 });
    try files.append(a, .{ .path = config_dir ++ "/settings.json", .contents = try std.mem.concat(a, u8, &.{ settings, "\n" }) });
    if (spec.mcp.len > 0) try files.append(a, .{ .path = mcp_file, .contents = try root.native.claudeMcpJson(a, spec.mcp) });
    return files.toOwnedSlice(a);
}

/// Maps one stream-json line (already parsed) to events.
pub fn mapLine(a: std.mem.Allocator, o: std.json.ObjectMap, line: []const u8, sink: anytype) !void {
    const t = json.str(o, "type") orelse return sink.event(.{ .unknown = line });
    if (std.mem.eql(u8, t, "system")) {
        const sub = json.str(o, "subtype") orelse "";
        if (std.mem.eql(u8, sub, "init")) {
            if (json.str(o, "session_id")) |id| return sink.event(.{ .session = id });
        } else if (std.mem.eql(u8, sub, "api_retry")) {
            return sink.event(.{ .notice = try std.fmt.allocPrint(a, "api_retry {d}/{d}: {s}", .{
                json.count(o, "attempt"), json.count(o, "max_retries"), json.str(o, "error") orelse "unknown",
            }) });
        } else if (std.mem.eql(u8, sub, "status")) return;
        return sink.event(.{ .unknown = line });
    }
    if (std.mem.eql(u8, t, "stream_event")) {
        const ev = json.obj(o, "event") orelse return sink.event(.{ .unknown = line });
        const et = json.str(ev, "type") orelse "";
        if (std.mem.eql(u8, et, "content_block_delta")) {
            const d = json.obj(ev, "delta") orelse return;
            if (std.mem.eql(u8, json.str(d, "type") orelse "", "text_delta")) {
                if (json.str(d, "text")) |s| return sink.event(.{ .text_delta = s });
            }
        }
        // Other stream events (message_start, input_json_delta, ...) repeat in
        // the whole `assistant` message that follows: nothing to report.
        return;
    }
    if (std.mem.eql(u8, t, "assistant")) {
        const msg = json.obj(o, "message") orelse return sink.event(.{ .unknown = line });
        for (json.arr(msg, "content") orelse &.{}) |c| {
            if (c != .object) continue;
            const ct = json.str(c.object, "type") orelse continue;
            if (std.mem.eql(u8, ct, "text")) {
                if (json.str(c.object, "text")) |s| try sink.event(.{ .text = s });
            } else if (std.mem.eql(u8, ct, "tool_use")) {
                try sink.event(.{ .tool_use = .{
                    .id = json.str(c.object, "id") orelse "",
                    .name = json.str(c.object, "name") orelse "",
                    // Always a JSON object (PROTOCOL); anything else is wrapped.
                    .input = if (c.object.get("input")) |in| (if (in == .object) try json.stringify(a, in) else try wrapValue(a, in)) else "{}",
                } });
            }
        }
        return;
    }
    if (std.mem.eql(u8, t, "user")) {
        const msg = json.obj(o, "message") orelse return sink.event(.{ .unknown = line });
        for (json.arr(msg, "content") orelse &.{}) |c| {
            if (c != .object) continue;
            if (!std.mem.eql(u8, json.str(c.object, "type") orelse "", "tool_result")) continue;
            try sink.event(.{ .tool_result = .{
                .id = json.str(c.object, "tool_use_id") orelse "",
                .output = try resultText(a, c.object),
                .is_error = json.boolean(c.object, "is_error") orelse false,
            } });
        }
        return;
    }
    if (std.mem.eql(u8, t, "result")) {
        var u: root.Usage = .{ .cost_usd = json.float(o, "total_cost_usd") };
        if (json.obj(o, "usage")) |uo| {
            u.input_tokens = json.count(uo, "input_tokens");
            u.output_tokens = json.count(uo, "output_tokens");
            u.cache_read_tokens = json.count(uo, "cache_read_input_tokens");
            u.cache_write_tokens = json.count(uo, "cache_creation_input_tokens");
        }
        try sink.event(.{ .usage = u });
        const sub = json.str(o, "subtype") orelse "";
        const ok = std.mem.eql(u8, sub, "success") and !(json.boolean(o, "is_error") orelse false);
        var message: []const u8 = json.str(o, "result") orelse "";
        if (!ok) {
            if (json.arr(o, "errors")) |errs| {
                if (errs.len > 0 and errs[0] == .string) message = errs[0].string;
            }
            if (message.len == 0) message = if (sub.len > 0) sub else "error";
        }
        return sink.event(.{ .result = .{ .ok = ok, .message = message } });
    }
    return sink.event(.{ .unknown = line });
}

/// tool_result content is a string or an array of blocks; joins the text blocks.
fn resultText(a: std.mem.Allocator, o: std.json.ObjectMap) error{OutOfMemory}![]const u8 {
    const v = o.get("content") orelse return "";
    switch (v) {
        .string => |s| return s,
        .array => |items| {
            var out: std.ArrayList(u8) = .empty;
            for (items.items) |b| {
                if (b != .object) continue;
                if (json.str(b.object, "text")) |s| {
                    if (out.items.len > 0) try out.append(a, '\n');
                    try out.appendSlice(a, s);
                }
            }
            return out.items;
        },
        else => return json.stringify(a, v),
    }
}
