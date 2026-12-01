//! Codex (`codex-cli` 0.171) headless turn: `codex exec --json`, resumed with
//! `codex exec resume --json <id>`; a forked instance's first turn uses
//! `codex exec fork --json <id>` (same flags; a new thread id).
//!
//! Sandbox: with `TurnSpec.sandboxed` (instance on the full or light rung:
//! namespaces, Landlock, seccomp) codex's own Linux sandbox would only nest
//! inside the instance's, so the turn passes
//! `--dangerously-bypass-approvals-and-sandbox`. Without it (default; the
//! `limits_only` rung is no boundary) codex keeps its own sandbox:
//! `-c sandbox_mode="workspace-write" -c approval_policy="never"`. Both forms
//! work on `exec` and `exec resume` (`-s/--sandbox` exists on `exec` only).
//! Nothing ever waits for an approval. `--skip-git-repo-check` lets a
//! workspace that is not a git repo run.
const std = @import("std");
const root = @import("root.zig");
const json = root.json;

/// `CODEX_HOME`, relative to the agent's home.
pub const config_dir = ".codex";

/// Provider id written to config.toml when a base URL or API key is used.
pub const provider_id = "pelican";
pub const default_base_url = "https://api.openai.com/v1";
/// d5-mcp: codex reads lifecycle hooks from `$CODEX_HOME/hooks.json`.
pub const hooks_file = config_dir ++ "/hooks.json";

pub fn argv(a: std.mem.Allocator, spec: root.TurnSpec, bin: []const u8) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, &.{ bin, "exec" });
    if (spec.session != null) try out.append(a, if (spec.fork_session) "fork" else "resume");
    try out.append(a, "--json");
    if (spec.sandboxed) {
        try out.append(a, "--dangerously-bypass-approvals-and-sandbox");
    } else {
        try out.appendSlice(a, &.{ "-c", "sandbox_mode=\"workspace-write\"", "-c", "approval_policy=\"never\"" });
    }
    // d5-mcp: operator hooks ($CODEX_HOME/hooks.json) run only with
    // persisted trust, which a fresh agent home never has; the operator
    // vetted them. The flag cannot reach a workspace's own hooks: codex
    // 0.171 reads `<cwd>/.codex/config.toml` and `.codex/hooks.json` only
    // for a project marked `trust_level = "trusted"` under `[projects]`
    // in config.toml (probed: untrusted, neither the project's hooks, MCP
    // servers nor shell env applied even with this flag; trusted, all
    // did). Pelican rewrites config.toml every turn with no `projects`, and
    // a settings fragment may not set it (native.codex_denied). Hooks are
    // passed only on a sandboxed rung (root.validate): codex runs hooks
    // outside its own sandbox. The daemon removes hooks.json when the turn
    // has none (root.optionalFiles), so a file a turn wrote never runs.
    if (spec.hooks != null) try out.append(a, "--dangerously-bypass-hook-trust");
    try out.append(a, "--skip-git-repo-check");
    if (spec.model) |m| try out.appendSlice(a, &.{ "-m", m });
    try out.appendSlice(a, spec.extra_args);
    if (spec.session) |id| try out.append(a, id);
    try out.appendSlice(a, &.{ "--", if (spec.prompt_stdin) "-" else root.argPrompt(spec.prompt) });
    return out.toOwnedSlice(a);
}

pub fn env(a: std.mem.Allocator, spec: root.TurnSpec, home: []const u8, creds: root.Creds) root.Error![]const root.EnvVar {
    _ = spec;
    var out: std.ArrayList(root.EnvVar) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, &.{
        .{ .name = "HOME", .value = home },
        .{ .name = "CODEX_HOME", .value = try std.fs.path.join(a, &.{ home, config_dir }) },
        .{ .name = "TERM", .value = "dumb" },
        .{ .name = "NO_COLOR", .value = "1" },
    });
    switch (creds) {
        .none, .codex_auth_json => {},
        .api_key => |k| try out.append(a, .{ .name = "OPENAI_API_KEY", .value = k, .secret = true }),
        .oauth_token => return error.CredsMismatch,
    }
    return out.toOwnedSlice(a);
}

/// `.codex/config.toml` (always) and `.codex/auth.json` (ChatGPT login only).
/// `[features] plugins = false` stops a ~105 MB plugin-marketplace git clone
/// per agent home (spike-wave). An API key or base URL gets an explicit
/// provider whose `env_key` is OPENAI_API_KEY, so auth never depends on CLI
/// defaults. A base URL with a ChatGPT login is refused (CredsMismatch).
pub fn homeFiles(a: std.mem.Allocator, spec: root.TurnSpec, creds: root.Creds) root.Error![]const root.File {
    if (creds == .oauth_token) return error.CredsMismatch;
    if (creds == .codex_auth_json and spec.base_url != null) return error.CredsMismatch;
    // d5-mcp: the file is built as a tree (pelican's keys, the operator's
    // settings fragment merged in, mcp_servers) and rendered once, so a
    // fragment's table never collides with ours (codex refuses duplicates).
    var cfg: std.json.ObjectMap = .empty;
    try cfg.put(a, "check_for_update_on_startup", .{ .bool = false });
    const custom = creds == .api_key or spec.base_url != null;
    if (custom) {
        try cfg.put(a, "model_provider", .{ .string = provider_id });
        var p: std.json.ObjectMap = .empty;
        try p.put(a, "name", .{ .string = provider_id });
        try p.put(a, "base_url", .{ .string = spec.base_url orelse default_base_url });
        try p.put(a, "env_key", .{ .string = "OPENAI_API_KEY" });
        try p.put(a, "wire_api", .{ .string = "responses" });
        var ps: std.json.ObjectMap = .empty;
        try ps.put(a, provider_id, .{ .object = p });
        try cfg.put(a, "model_providers", .{ .object = ps });
    }
    var feat: std.json.ObjectMap = .empty;
    try feat.put(a, "plugins", .{ .bool = false });
    try feat.put(a, "apps", .{ .bool = false });
    try cfg.put(a, "features", .{ .object = feat });
    if (spec.settings) |text| {
        var why: []const u8 = "";
        const frag = try root.native.checkSettings(a, .codex, text, &why) orelse return error.InvalidSpec;
        try root.native.mergeInto(a, &cfg, frag);
    }
    try root.native.codexMcpTree(a, &cfg, spec.mcp);

    var t: std.ArrayList(u8) = .empty;
    try t.appendSlice(a, "# Written by pelican before every turn; edits are overwritten.\n");
    try root.native.renderToml(a, &t, cfg);

    var files: std.ArrayList(root.File) = .empty;
    errdefer files.deinit(a);
    try files.append(a, .{ .path = config_dir ++ "/config.toml", .contents = try t.toOwnedSlice(a) });
    if (creds == .codex_auth_json) {
        try files.append(a, .{ .path = config_dir ++ "/auth.json", .contents = creds.codex_auth_json, .secret = true });
    }
    if (spec.hooks) |h| {
        try files.append(a, .{ .path = hooks_file, .contents = try std.mem.concat(a, u8, &.{ "{\"hooks\":", h, "}\n" }) });
    }
    return files.toOwnedSlice(a);
}

/// Maps one `exec --json` line (already parsed) to events.
pub fn mapLine(a: std.mem.Allocator, o: std.json.ObjectMap, line: []const u8, sink: anytype) !void {
    const t = json.str(o, "type") orelse return sink.event(.{ .unknown = line });
    if (std.mem.eql(u8, t, "thread.started")) {
        if (json.str(o, "thread_id")) |id| return sink.event(.{ .session = id });
        return sink.event(.{ .unknown = line });
    }
    if (std.mem.eql(u8, t, "turn.started") or std.mem.eql(u8, t, "item.updated")) return;
    if (std.mem.eql(u8, t, "error")) return sink.event(.{ .notice = json.str(o, "message") orelse "error" });
    if (std.mem.eql(u8, t, "turn.completed")) {
        var u: root.Usage = .{};
        if (json.obj(o, "usage")) |uo| {
            u.input_tokens = json.count(uo, "input_tokens");
            u.output_tokens = json.count(uo, "output_tokens");
            u.cache_read_tokens = json.count(uo, "cached_input_tokens");
            u.cache_write_tokens = json.count(uo, "cache_write_input_tokens");
        }
        try sink.event(.{ .usage = u });
        return sink.event(.{ .result = .{ .ok = true, .message = "" } });
    }
    if (std.mem.eql(u8, t, "turn.failed")) {
        const msg = if (json.obj(o, "error")) |e| json.str(e, "message") else null;
        return sink.event(.{ .result = .{ .ok = false, .message = msg orelse "turn failed" } });
    }
    const started = std.mem.eql(u8, t, "item.started");
    if (!started and !std.mem.eql(u8, t, "item.completed")) return sink.event(.{ .unknown = line });
    const item = json.obj(o, "item") orelse return sink.event(.{ .unknown = line });
    const it = json.str(item, "type") orelse return sink.event(.{ .unknown = line });
    if (std.mem.eql(u8, it, "agent_message")) {
        if (!started) if (json.str(item, "text")) |s| return sink.event(.{ .text = s });
        return;
    }
    if (std.mem.eql(u8, it, "error")) {
        if (!started) return sink.event(.{ .notice = json.str(item, "message") orelse "error" });
        return;
    }
    if (std.mem.eql(u8, it, "reasoning") or std.mem.eql(u8, it, "todo_list")) return;
    // A tool-like item: command_execution, file_change, mcp_tool_call, web_search, ...
    const id = json.str(item, "id") orelse "";
    const is_cmd = std.mem.eql(u8, it, "command_execution");
    if (started) {
        // Always a JSON object (PROTOCOL): a shell command is {"command": ...}.
        const input = if (is_cmd) try std.json.Stringify.valueAlloc(a, .{ .command = json.str(item, "command") orelse "" }, .{}) else try json.stringify(a, .{ .object = item });
        return sink.event(.{ .tool_use = .{ .id = id, .name = it, .input = input } });
    }
    const status = json.str(item, "status") orelse "";
    const exit_bad = if (item.get("exit_code")) |ec| (ec == .integer and ec.integer != 0) else false;
    const output = if (is_cmd) (json.str(item, "aggregated_output") orelse "") else try json.stringify(a, .{ .object = item });
    return sink.event(.{ .tool_result = .{
        .id = id,
        .output = output,
        .is_error = exit_bad or std.mem.eql(u8, status, "failed") or std.mem.eql(u8, status, "declined"),
    } });
}
