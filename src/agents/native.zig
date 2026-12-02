//! Native CLI features per instance (card d5-mcp): MCP servers, hooks and
//! operator settings fragments, rendered into each CLI's own config format.
//!
//! Formats (verified with the installed CLIs, not guessed):
//! - Claude Code 2.1.333: `claude mcp add -s project` writes
//!   `{"mcpServers":{"<n>":{"type":"stdio","command":..,"args":[..],"env":{..}}}}`
//!   and `{"type":"http","url":..,"headers":{..}}` for a remote server; the
//!   same JSON loads with `--mcp-config <file>`. Hooks are the settings.json
//!   `"hooks"` object (`{"<Event>":[{"matcher":..,"hooks":[{"type":"command",
//!   "command":..}]}]}`).
//! - Codex 0.171: `codex mcp add` writes `[mcp_servers.<n>]` with `command`,
//!   `args`, a `[mcp_servers.<n>.env]` table, or `url` (streamable HTTP),
//!   `http_headers`, `bearer_token_env_var`. Hooks: `$CODEX_HOME/hooks.json`,
//!   `{"hooks":{..}}` in the Claude schema (same event names), run only with
//!   persisted trust or `--dangerously-bypass-hook-trust` (exec and resume).
//!
//! Everything here is pure: it validates and renders, it runs nothing.
const std = @import("std");
const root = @import("root.zig");

/// One MCP server for an instance. Exactly one of `command` (stdio, runs
/// inside the instance with the CLI's cwd = the workspace) or `url`
/// (remote streamable HTTP, reached through the instance's network policy).
pub const McpServer = struct {
    name: []const u8,
    command: []const u8 = "",
    args: []const []const u8 = &.{},
    /// "KEY=value" entries for a stdio server's environment.
    env: []const []const u8 = &.{},
    url: []const u8 = "",
    /// "Name: value" HTTP headers for a remote server.
    headers: []const []const u8 = &.{},
};

pub const max_mcp = 32;
pub const max_json_fragment = 16 * 1024;

/// Server names become config keys and tool-name prefixes
/// (`mcp__<name>__<tool>`): 1..64 of [A-Za-z0-9_-].
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) return false;
    return true;
}

fn validEnvName(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or std.ascii.isDigit(s[0])) return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    return true;
}

fn validHeaderName(s: []const u8) bool {
    if (s.len == 0 or s.len > 128) return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return false;
    return true;
}

fn noCtl(s: []const u8) bool {
    for (s) |c| if (c < 0x20 or c == 0x7f) return false;
    return true;
}

/// Why `s` is not a usable server, or null.
pub fn checkMcp(s: McpServer) ?[]const u8 {
    if (!validName(s.name)) return "MCP server name must be 1..64 characters of A-Z a-z 0-9 _ -";
    const stdio = s.command.len > 0;
    const remote = s.url.len > 0;
    if (stdio == remote) return "an MCP server needs exactly one of command (stdio, runs in the instance) or url (remote, streamable HTTP)";
    if (stdio) {
        if (s.headers.len > 0) return "headers apply to a url server only";
        if (s.command.len > 4096 or !noCtl(s.command)) return "MCP command must be 1..4096 printable characters";
        if (s.args.len > 64) return "at most 64 MCP args";
        for (s.args) |x| if (x.len > 4096 or std.mem.indexOfScalar(u8, x, 0) != null) return "each MCP arg: at most 4096 bytes, no NUL";
        if (s.env.len > 64) return "at most 64 MCP env entries";
        for (s.env, 0..) |e, i| {
            const eq = std.mem.indexOfScalar(u8, e, '=') orelse return "MCP env entries are KEY=value";
            if (!validEnvName(e[0..eq])) return "MCP env name must be [A-Za-z_][A-Za-z0-9_]*";
            if (e.len > 4096 or std.mem.indexOfScalar(u8, e, 0) != null) return "each MCP env entry: at most 4096 bytes, no NUL";
            for (s.env[0..i]) |o| if (std.mem.eql(u8, o[0 .. std.mem.indexOfScalar(u8, o, '=') orelse o.len], e[0..eq]))
                return "MCP env: the same variable twice";
        }
    } else {
        if (s.env.len > 0 or s.args.len > 0) return "args and env apply to a stdio (command) server only";
        if (!(std.mem.startsWith(u8, s.url, "https://") or std.mem.startsWith(u8, s.url, "http://")))
            return "MCP url must start with https:// or http://";
        if (s.url.len > 2048 or !noCtl(s.url) or std.mem.indexOfAny(u8, s.url, " \"\\") != null) return "MCP url: at most 2048 printable characters, no space, quote or backslash";
        if (urlHost(s.url).len == 0) return "MCP url has no host";
        if (s.headers.len > 32) return "at most 32 MCP headers";
        for (s.headers, 0..) |h, i| {
            const c = std.mem.indexOfScalar(u8, h, ':') orelse return "MCP headers are \"Name: value\"";
            if (!validHeaderName(h[0..c])) return "MCP header name must be [A-Za-z0-9_-]+";
            if (h.len > 4096 or !noCtl(h)) return "each MCP header: at most 4096 printable characters";
            for (s.headers[0..i]) |o| if (std.ascii.eqlIgnoreCase(o[0 .. std.mem.indexOfScalar(u8, o, ':') orelse o.len], h[0..c]))
                return "MCP headers: the same header twice";
        }
    }
    return null;
}

/// The host of an http(s) URL ("" if none): for egress policy checks.
pub fn urlHost(url: []const u8) []const u8 {
    const s = std.mem.indexOf(u8, url, "://") orelse return "";
    var rest = url[s + 3 ..];
    if (std.mem.indexOfAny(u8, rest, "/?#")) |e| rest = rest[0..e];
    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| rest = rest[at + 1 ..];
    if (rest.len > 0 and rest[0] == '[') {
        const close = std.mem.indexOfScalar(u8, rest, ']') orelse return "";
        return rest[1..close];
    }
    if (std.mem.lastIndexOfScalar(u8, rest, ':')) |c| rest = rest[0..c];
    return rest;
}

/// `--mcp <name>=<spec>`: spec is a JSON object (`{"command":..,"args":[..],
/// "env":{"K":"v"}}` or `{"url":..,"headers":{"N":"v"}}`), an http(s) URL,
/// or a command line split on whitespace (no quoting: use JSON for args
/// with spaces). `why` gets the reason on error.InvalidSpec.
pub fn parseMcpSpec(a: std.mem.Allocator, arg: []const u8, why: *[]const u8) error{ OutOfMemory, InvalidSpec }!McpServer {
    const eq = std.mem.indexOfScalar(u8, arg, '=') orelse {
        why.* = "--mcp takes <name>=<spec>: a command line, an http(s) URL, or a JSON object";
        return error.InvalidSpec;
    };
    const name = arg[0..eq];
    const spec = std.mem.trim(u8, arg[eq + 1 ..], " \t");
    var s: McpServer = .{ .name = name };
    if (spec.len == 0) {
        why.* = "--mcp <name>=<spec>: the spec is empty";
        return error.InvalidSpec;
    }
    if (spec[0] == '{') {
        const v = std.json.parseFromSliceLeaky(std.json.Value, a, spec, .{}) catch {
            why.* = "--mcp JSON spec does not parse";
            return error.InvalidSpec;
        };
        s = fromJson(a, name, v, why) catch |e| return e;
    } else if (std.mem.startsWith(u8, spec, "https://") or std.mem.startsWith(u8, spec, "http://")) {
        s.url = spec;
    } else {
        var parts: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeAny(u8, spec, " \t");
        while (it.next()) |p| try parts.append(a, p);
        s.command = parts.items[0];
        s.args = parts.items[1..];
    }
    if (checkMcp(s)) |m| {
        why.* = m;
        return error.InvalidSpec;
    }
    return s;
}

fn fromJson(a: std.mem.Allocator, name: []const u8, v: std.json.Value, why: *[]const u8) error{ OutOfMemory, InvalidSpec }!McpServer {
    var s: McpServer = .{ .name = name };
    if (v != .object) {
        why.* = "--mcp JSON spec must be an object";
        return error.InvalidSpec;
    }
    var it = v.object.iterator();
    while (it.next()) |e| {
        const k = e.key_ptr.*;
        const val = e.value_ptr.*;
        if (std.mem.eql(u8, k, "command") or std.mem.eql(u8, k, "url")) {
            if (val != .string) {
                why.* = "--mcp JSON: command and url are strings";
                return error.InvalidSpec;
            }
            if (k[0] == 'c') s.command = val.string else s.url = val.string;
        } else if (std.mem.eql(u8, k, "args")) {
            if (val != .array) {
                why.* = "--mcp JSON: args is an array of strings";
                return error.InvalidSpec;
            }
            const out = try a.alloc([]const u8, val.array.items.len);
            for (val.array.items, 0..) |x, i| {
                if (x != .string) {
                    why.* = "--mcp JSON: args is an array of strings";
                    return error.InvalidSpec;
                }
                out[i] = x.string;
            }
            s.args = out;
        } else if (std.mem.eql(u8, k, "env") or std.mem.eql(u8, k, "headers")) {
            if (val != .object) {
                why.* = "--mcp JSON: env and headers are objects of strings";
                return error.InvalidSpec;
            }
            const out = try a.alloc([]const u8, val.object.count());
            var j: usize = 0;
            var vi = val.object.iterator();
            while (vi.next()) |x| : (j += 1) {
                if (x.value_ptr.* != .string) {
                    why.* = "--mcp JSON: env and headers are objects of strings";
                    return error.InvalidSpec;
                }
                // A name holding the separator would split differently
                // when read back ("A=B": "x" is A with value "B=x").
                const name_bad = if (k[0] == 'e') "=" else ":";
                if (std.mem.indexOf(u8, x.key_ptr.*, name_bad) != null) {
                    why.* = if (k[0] == 'e') "--mcp JSON: an env name may not contain '='" else "--mcp JSON: a header name may not contain ':'";
                    return error.InvalidSpec;
                }
                const sep = if (k[0] == 'e') "=" else ": ";
                out[j] = try std.mem.concat(a, u8, &.{ x.key_ptr.*, sep, x.value_ptr.string });
            }
            if (k[0] == 'e') s.env = out else s.headers = out;
        } else if (std.mem.eql(u8, k, "type")) {
            // Accepted for copy-paste from .mcp.json; the kind follows command/url.
        } else {
            why.* = "--mcp JSON: known keys are command, args, env, url, headers";
            return error.InvalidSpec;
        }
    }
    return s;
}

/// Config servers first, then the instance's (same name: the instance's wins).
pub fn mergeServers(a: std.mem.Allocator, base: []const McpServer, over: []const McpServer) error{OutOfMemory}![]const McpServer {
    var out: std.ArrayList(McpServer) = .empty;
    outer: for (base) |b| {
        for (over) |o| if (std.mem.eql(u8, o.name, b.name)) continue :outer;
        try out.append(a, b);
    }
    try out.appendSlice(a, over);
    return out.items;
}

// ---- hooks ---------------------------------------------------------------

/// Parses a hooks file: either the bare hooks object (`{"PostToolUse":[..]}`)
/// or a settings-shaped `{"hooks":{..}}`. Returns the inner object as
/// compact JSON, or null with `why` set.
pub fn normalizeHooks(a: std.mem.Allocator, text: []const u8, why: *[]const u8) error{OutOfMemory}!?[]const u8 {
    if (text.len > max_json_fragment) {
        why.* = "hooks: at most 16 KiB";
        return null;
    }
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch {
        why.* = "hooks: not valid JSON";
        return null;
    };
    if (v != .object) {
        why.* = "hooks: must be a JSON object ({\"PostToolUse\":[...]} or {\"hooks\":{...}})";
        return null;
    }
    var h = v;
    if (v.object.get("hooks")) |inner| {
        if (v.object.count() != 1 or inner != .object) {
            why.* = "hooks: {\"hooks\": {...}} must hold only the hooks object";
            return null;
        }
        h = inner;
    }
    var it = h.object.iterator();
    while (it.next()) |e| {
        if (!validName(e.key_ptr.*)) {
            why.* = "hooks: event names are like PreToolUse, PostToolUse, SessionStart, Stop";
            return null;
        }
        if (e.value_ptr.* != .array) {
            why.* = "hooks: each event maps to an array of {\"matcher\":..,\"hooks\":[{\"type\":\"command\",\"command\":..}]}";
            return null;
        }
        for (e.value_ptr.array.items) |group| if (checkHookGroup(group)) |m| {
            why.* = try std.fmt.allocPrint(a, "hooks: {s}: {s}", .{ e.key_ptr.*, m });
            return null;
        };
    }
    return try root.json.stringify(a, h);
}

/// Why one `{"matcher":..,"hooks":[..]}` entry is malformed, or null. The
/// shape both CLIs accept: `matcher` an optional string, `hooks` a non-empty
/// array of `{"type":"command","command":"<non-empty>"}` with optional
/// `timeout` (seconds, 1..86400), `statusMessage` (string), `async` (bool).
fn checkHookGroup(g: std.json.Value) ?[]const u8 {
    const shape = "each entry is {\"matcher\": \"...\" (optional), \"hooks\": [{\"type\": \"command\", \"command\": \"...\"}]}";
    if (g != .object) return shape;
    var it = g.object.iterator();
    var handlers: ?std.json.Array = null;
    while (it.next()) |e| {
        const k = e.key_ptr.*;
        if (std.mem.eql(u8, k, "matcher")) {
            if (e.value_ptr.* != .string) return "matcher must be a string";
        } else if (std.mem.eql(u8, k, "hooks")) {
            if (e.value_ptr.* != .array) return shape;
            handlers = e.value_ptr.array;
        } else return shape;
    }
    const hs = handlers orelse return shape;
    if (hs.items.len == 0 or hs.items.len > 64) return "an entry holds 1..64 hook handlers";
    for (hs.items) |hv| {
        if (hv != .object) return "each hook handler is {\"type\": \"command\", \"command\": \"...\"}";
        var hi = hv.object.iterator();
        var typ: ?[]const u8 = null;
        var cmd: ?[]const u8 = null;
        while (hi.next()) |x| {
            const k = x.key_ptr.*;
            const v = x.value_ptr.*;
            if (std.mem.eql(u8, k, "type")) {
                if (v != .string) return "a hook handler's type must be \"command\"";
                typ = v.string;
            } else if (std.mem.eql(u8, k, "command")) {
                if (v != .string) return "a hook handler's command must be a string";
                cmd = v.string;
            } else if (std.mem.eql(u8, k, "timeout")) {
                if (v != .integer or v.integer < 1 or v.integer > 86400) return "a hook handler's timeout is whole seconds, 1..86400";
            } else if (std.mem.eql(u8, k, "statusMessage")) {
                if (v != .string) return "a hook handler's statusMessage must be a string";
            } else if (std.mem.eql(u8, k, "async")) {
                if (v != .bool) return "a hook handler's async must be true or false";
            } else return "a hook handler's keys are type, command, timeout, statusMessage, async";
        }
        if (typ == null or !std.mem.eql(u8, typ.?, "command")) return "a hook handler's type must be \"command\"";
        if (cmd == null or cmd.?.len == 0 or std.mem.indexOfScalar(u8, cmd.?, 0) != null) return "a hook handler needs a non-empty command (no NUL)";
    }
    return null;
}

// ---- settings fragments -----------------------------------------------------
//
// Policy (d5-mcp r1): an ALLOWLIST of known-safe keys per CLI. Both CLIs
// grow security-relevant keys every release (claude: hooks toggles,
// project MCP approval, *Helper commands, plugins; codex: notify,
// permissions profiles, project trust, providers), so a denylist always
// lags. The allowlist holds only presentation/model keys verified in the
// installed CLIs (claude 2.1.333, codex 0.171). The denied lists below are
// kept for a precise message on the keys operators reach for most.

/// Claude settings keys an operator fragment may set. `env` is checked
/// name by name (`envDenied`).
pub const claude_allowed = [_][]const u8{
    "env",                    "model",                  "alwaysThinkingEnabled", "effortLevel",
    "includeCoAuthoredBy",    "includeGitInstructions", "attribution",           "outputStyle",
    "language",               "respectGitignore",       "spinnerTipsEnabled",
};

/// Claude keys refused with "set by pelican" (permissions, credentials and
/// helpers, updater, sandbox, retention, hooks and their switches, MCP
/// approval, plugins, status line command). Any key ending in "Helper"
/// (a command claude runs) is refused the same way.
pub const claude_denied = [_][]const u8{
    "permissions",          "apiKeyHelper",            "awsAuthRefresh",               "awsCredentialExport",
    "gcpAuthRefresh",       "otelHeadersHelper",       "autoUpdates",                  "autoUpdatesChannel",
    "sandbox",              "cleanupPeriodDays",       "hooks",                        "forceLoginMethod",
    "forceLoginOrgUUID",    "disableBypassPermissionsMode", "mcpServers",              "enableAllProjectMcpServers",
    "enabledMcpjsonServers", "disabledMcpjsonServers", "disableAllHooks",              "allowManagedHooksOnly",
    "enabledPlugins",       "extraKnownMarketplaces",  "statusLine",                   "fileSuggestion",
};

/// Codex config.toml top-level keys an operator fragment may set.
/// `shell_environment_policy` is checked key by key; `features` entries may
/// only be `false` (turning a feature off).
pub const codex_allowed = [_][]const u8{
    "model",                          "model_reasoning_effort", "model_reasoning_summary", "model_verbosity",
    "model_context_window",           "model_auto_compact_token_limit", "hide_agent_reasoning", "show_raw_agent_reasoning",
    "project_doc_max_bytes",          "project_doc_fallback_filenames", "tool_output_token_limit", "personality",
    "web_search",                     "shell_environment_policy", "features",
    // A model catalog file (inside the instance): a model newer than the
    // CLI's bundled list keeps its tools (0.171 offers none otherwise).
    "model_catalog_json",
};

/// Codex keys (dotted paths) refused with "set by pelican": provider and
/// base URL, sandbox and approvals, permission profiles, project trust
/// (it would load a workspace's own .codex/config.toml and hooks), notify
/// (a program run outside the sandbox), updater, MCP, login, profiles,
/// hooks, plugins/apps.
pub const codex_denied = [_][]const u8{
    "model_provider",     "model_providers",       "sandbox_mode",     "sandbox_workspace_write",
    "approval_policy",    "approvals_reviewer",    "check_for_update_on_startup", "mcp_servers",
    "profile",            "profiles",              "chatgpt_base_url", "openai_base_url",
    "forced_login_method", "forced_chatgpt_workspace_id", "cli_auth_credentials_store", "hooks",
    "features.plugins",   "features.apps",         "features.hooks",   "experimental_use_rmcp_client",
    "notify",             "permissions",           "default_permissions", "projects",
};

/// Keys of `shell_environment_policy` a fragment may set (codex 0.171).
const codex_shell_env_allowed = [_][]const u8{ "inherit", "exclude", "include_only", "set", "ignore_default_excludes" };

/// Environment names a fragment may not set (claude settings `env`, codex
/// `shell_environment_policy.set`): base URLs, credentials, provider
/// switches, updater/telemetry, proxy and TLS, loader and shell startup.
pub fn envDenied(name: []const u8) bool {
    const prefixes = [_][]const u8{ "ANTHROPIC_", "CLAUDE_CODE_USE_", "CLAUDE_CODE_SKIP_", "AWS_", "GOOGLE_", "VERTEX_", "CLOUD_ML_", "OPENAI_", "CODEX_", "AZURE_", "LD_" };
    for (prefixes) |p| if (std.ascii.startsWithIgnoreCase(name, p)) return true;
    const exact = [_][]const u8{
        "CLAUDE_CODE_OAUTH_TOKEN",                  "CLAUDE_CONFIG_DIR",      "DISABLE_AUTOUPDATER",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY",      "DISABLE_ERROR_REPORTING",
        "HTTP_PROXY",                               "HTTPS_PROXY",            "NO_PROXY",
        "ALL_PROXY",                                "NODE_EXTRA_CA_CERTS",    "NODE_TLS_REJECT_UNAUTHORIZED",
        "SSL_CERT_FILE",                            "SSL_CERT_DIR",           "NODE_OPTIONS",
        "HOME",                                     "PATH",                   "CLAUDE_CODE_API_KEY_HELPER_TTL_MS",
        "BASH_ENV",                                 "ENV",                    "SHELL",
        "PELICAN_INSTANCE",
    };
    for (exact) |e| if (std.ascii.eqlIgnoreCase(name, e)) return true;
    return false;
}

/// Kept for callers of the r0 name.
pub const claudeEnvDenied = envDenied;

fn listed(list: []const []const u8, k: []const u8) bool {
    for (list) |d| if (std.mem.eql(u8, k, d)) return true;
    return false;
}

fn deniedMsg(a: std.mem.Allocator, kind: root.Kind, k: []const u8) error{OutOfMemory}![]const u8 {
    return switch (kind) {
        .claude => std.fmt.allocPrint(a, "settings: '{s}' is set by pelican and cannot be overridden (security-relevant: permission mode, credentials and helpers, updater, sandbox, retention, hook and MCP switches, plugins; hooks go in --hooks, MCP servers in --mcp)", .{k}),
        .codex => std.fmt.allocPrint(a, "settings: '{s}' is set by pelican and cannot be overridden (security-relevant: provider/base URL, sandbox, approvals, permissions, project trust, notify, updater, login, profiles; hooks go in --hooks, MCP servers in --mcp)", .{k}),
    };
}

fn notAllowedMsg(a: std.mem.Allocator, kind: root.Kind, k: []const u8) error{OutOfMemory}![]const u8 {
    const list = switch (kind) {
        .claude => &claude_allowed,
        .codex => &codex_allowed,
    };
    return std.fmt.allocPrint(a, "settings: '{s}' is not on the {s} allowlist (allowed: {s})", .{ k, @tagName(kind), try std.mem.join(a, ", ", list) });
}

fn checkEnvObject(a: std.mem.Allocator, v: std.json.Value, what: []const u8, why: *[]const u8) error{OutOfMemory}!bool {
    if (v != .object) {
        why.* = try std.fmt.allocPrint(a, "settings: {s} must be an object of strings", .{what});
        return false;
    }
    var ei = v.object.iterator();
    while (ei.next()) |x| {
        if (x.value_ptr.* != .string) {
            why.* = try std.fmt.allocPrint(a, "settings: {s} must be an object of strings", .{what});
            return false;
        }
        const n = x.key_ptr.*;
        if (n.len == 0 or std.mem.indexOfAny(u8, n, "=\x00") != null) {
            why.* = try std.fmt.allocPrint(a, "settings: {s}: a variable name may not be empty or hold '=' or NUL", .{what});
            return false;
        }
        if (envDenied(n)) {
            why.* = try std.fmt.allocPrint(a, "settings: {s}.{s} is set by pelican and cannot be overridden (base URL, credentials, provider, updater, telemetry, proxy, TLS, loader or shell startup)", .{ what, n });
            return false;
        }
    }
    return true;
}

/// Parses and checks an operator settings fragment (a JSON object; for
/// codex the object is rendered into config.toml). Returns the parsed
/// object, or null with `why` naming the refused key.
pub fn checkSettings(a: std.mem.Allocator, kind: root.Kind, text: []const u8, why: *[]const u8) error{OutOfMemory}!?std.json.ObjectMap {
    if (text.len > max_json_fragment) {
        why.* = "settings: at most 16 KiB";
        return null;
    }
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch {
        why.* = "settings: not valid JSON";
        return null;
    };
    if (v != .object) {
        why.* = "settings: must be a JSON object";
        return null;
    }
    if (root.json.deeper(v, 16)) {
        why.* = "settings: nested deeper than 16 levels";
        return null;
    }
    switch (kind) {
        .claude => {
            var it = v.object.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                if (listed(&claude_denied, k) or std.mem.endsWith(u8, k, "Helper")) {
                    why.* = try deniedMsg(a, kind, k);
                    return null;
                }
                if (!listed(&claude_allowed, k)) {
                    why.* = try notAllowedMsg(a, kind, k);
                    return null;
                }
                if (std.mem.eql(u8, k, "env") and !try checkEnvObject(a, e.value_ptr.*, "env", why)) return null;
            }
        },
        .codex => {
            if (try codexDeniedPath(a, v.object, "")) |p| {
                why.* = try deniedMsg(a, kind, p);
                return null;
            }
            var it = v.object.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                if (!listed(&codex_allowed, k)) {
                    why.* = try notAllowedMsg(a, kind, k);
                    return null;
                }
                const val = e.value_ptr.*;
                if (std.mem.eql(u8, k, "features")) {
                    if (val != .object) {
                        why.* = "settings: features must be a table";
                        return null;
                    }
                    var fi = val.object.iterator();
                    while (fi.next()) |f| if (!(f.value_ptr.* == .bool and !f.value_ptr.bool)) {
                        why.* = try std.fmt.allocPrint(a, "settings: features.{s}: a fragment may only turn a feature off (false); enabling one is not on the allowlist", .{f.key_ptr.*});
                        return null;
                    };
                } else if (std.mem.eql(u8, k, "shell_environment_policy")) {
                    if (val != .object) {
                        why.* = "settings: shell_environment_policy must be a table";
                        return null;
                    }
                    var si = val.object.iterator();
                    while (si.next()) |s| {
                        const sk = s.key_ptr.*;
                        if (!listed(&codex_shell_env_allowed, sk)) {
                            why.* = try std.fmt.allocPrint(a, "settings: shell_environment_policy.{s} is not on the allowlist (allowed: {s})", .{ sk, try std.mem.join(a, ", ", &codex_shell_env_allowed) });
                            return null;
                        }
                        if (std.mem.eql(u8, sk, "set") and !try checkEnvObject(a, s.value_ptr.*, "shell_environment_policy.set", why)) return null;
                        // true would hand *KEY*/*TOKEN* variables to every shell command.
                        if (std.mem.eql(u8, sk, "ignore_default_excludes") and !(s.value_ptr.* == .bool and !s.value_ptr.bool)) {
                            why.* = "settings: shell_environment_policy.ignore_default_excludes may only be false (true passes *KEY*/*SECRET*/*TOKEN* variables to shell commands)";
                            return null;
                        }
                    }
                }
            }
            if (try tomlUnsupported(v)) |m| {
                why.* = m;
                return null;
            }
        },
    }
    return v.object;
}

fn codexDeniedPath(a: std.mem.Allocator, o: std.json.ObjectMap, prefix: []const u8) error{OutOfMemory}!?[]const u8 {
    var it = o.iterator();
    while (it.next()) |e| {
        const p = if (prefix.len == 0) e.key_ptr.* else try std.mem.concat(a, u8, &.{ prefix, ".", e.key_ptr.* });
        for (codex_denied) |d| if (std.mem.eql(u8, p, d)) return p;
        if (e.value_ptr.* == .object) if (try codexDeniedPath(a, e.value_ptr.object, p)) |q| return q;
    }
    return null;
}

/// TOML has no null; a key may not be empty.
fn tomlUnsupported(v: std.json.Value) error{OutOfMemory}!?[]const u8 {
    switch (v) {
        .null => return "settings: null has no TOML form (codex): leave the key out",
        .float => |f| if (!std.math.isFinite(f)) return "settings: a number is not finite",
        .array => |arr| for (arr.items) |x| if (try tomlUnsupported(x)) |m| return m,
        .object => |o| {
            var it = o.iterator();
            while (it.next()) |e| {
                if (e.key_ptr.len == 0) return "settings: empty key";
                if (try tomlUnsupported(e.value_ptr.*)) |m| return m;
            }
        },
        else => {},
    }
    return null;
}

/// Deep merge `src` into `dst` (objects merge, everything else replaces).
pub fn mergeInto(a: std.mem.Allocator, dst: *std.json.ObjectMap, src: std.json.ObjectMap) error{OutOfMemory}!void {
    var it = src.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.* == .object) if (dst.getPtr(e.key_ptr.*)) |d| if (d.* == .object) {
            try mergeInto(a, &d.object, e.value_ptr.object);
            continue;
        };
        try dst.put(a, e.key_ptr.*, e.value_ptr.*);
    }
}

// ---- rendering -------------------------------------------------------------

/// Claude `--mcp-config` file: `{"mcpServers":{...}}`.
pub fn claudeMcpJson(a: std.mem.Allocator, servers: []const McpServer) error{OutOfMemory}![]const u8 {
    var all: std.json.ObjectMap = .empty;
    for (servers) |s| {
        var o: std.json.ObjectMap = .empty;
        if (s.command.len > 0) {
            try o.put(a, "type", .{ .string = "stdio" });
            try o.put(a, "command", .{ .string = s.command });
            var args = std.json.Array.init(a);
            for (s.args) |x| try args.append(.{ .string = x });
            try o.put(a, "args", .{ .array = args });
            try o.put(a, "env", .{ .object = try pairs(a, s.env, "=") });
        } else {
            try o.put(a, "type", .{ .string = "http" });
            try o.put(a, "url", .{ .string = s.url });
            if (s.headers.len > 0) try o.put(a, "headers", .{ .object = try pairs(a, s.headers, ":") });
        }
        try all.put(a, s.name, .{ .object = o });
    }
    var top: std.json.ObjectMap = .empty;
    try top.put(a, "mcpServers", .{ .object = all });
    return std.json.Stringify.valueAlloc(a, std.json.Value{ .object = top }, .{ .whitespace = .indent_2 });
}

/// "K=v" / "N: v" entries as a JSON object of strings (value trimmed for headers).
fn pairs(a: std.mem.Allocator, items: []const []const u8, sep: []const u8) error{OutOfMemory}!std.json.ObjectMap {
    var o: std.json.ObjectMap = .empty;
    for (items) |x| {
        const i = std.mem.indexOf(u8, x, sep) orelse continue;
        const val = if (sep[0] == ':') std.mem.trim(u8, x[i + 1 ..], " \t") else x[i + 1 ..];
        try o.put(a, x[0..i], .{ .string = val });
    }
    return o;
}

/// Adds `mcp_servers` (codex shape) to a config tree.
pub fn codexMcpTree(a: std.mem.Allocator, cfg: *std.json.ObjectMap, servers: []const McpServer) error{OutOfMemory}!void {
    if (servers.len == 0) return;
    var all: std.json.ObjectMap = .empty;
    for (servers) |s| {
        var o: std.json.ObjectMap = .empty;
        if (s.command.len > 0) {
            try o.put(a, "command", .{ .string = s.command });
            var args = std.json.Array.init(a);
            for (s.args) |x| try args.append(.{ .string = x });
            try o.put(a, "args", .{ .array = args });
            if (s.env.len > 0) try o.put(a, "env", .{ .object = try pairs(a, s.env, "=") });
        } else {
            try o.put(a, "url", .{ .string = s.url });
            if (s.headers.len > 0) try o.put(a, "http_headers", .{ .object = try pairs(a, s.headers, ":") });
        }
        try all.put(a, s.name, .{ .object = o });
    }
    try cfg.put(a, "mcp_servers", .{ .object = all });
}

/// Renders a JSON object tree as a TOML document: each table's plain keys
/// first, then its sub-tables as `[a.b]` headers (a table holding only
/// sub-tables gets no header of its own). Arrays of scalars or objects
/// (inline tables). Keys are bare when [A-Za-z0-9_-]+, else quoted.
pub fn renderToml(a: std.mem.Allocator, out: *std.ArrayList(u8), o: std.json.ObjectMap) error{OutOfMemory}!void {
    try renderTable(a, out, o, &.{});
}

fn renderTable(a: std.mem.Allocator, out: *std.ArrayList(u8), o: std.json.ObjectMap, path: []const []const u8) error{OutOfMemory}!void {
    var plain: usize = 0;
    var it = o.iterator();
    while (it.next()) |e| if (e.value_ptr.* != .object) {
        plain += 1;
    };
    if (path.len > 0 and (plain > 0 or o.count() == 0)) {
        if (out.items.len > 0) try out.append(a, '\n');
        try out.append(a, '[');
        for (path, 0..) |p, i| {
            if (i > 0) try out.append(a, '.');
            try key(a, out, p);
        }
        try out.appendSlice(a, "]\n");
    }
    it = o.iterator();
    while (it.next()) |e| if (e.value_ptr.* != .object) {
        try key(a, out, e.key_ptr.*);
        try out.appendSlice(a, " = ");
        try value(a, out, e.value_ptr.*);
        try out.append(a, '\n');
    };
    it = o.iterator();
    while (it.next()) |e| if (e.value_ptr.* == .object) {
        const sub = try a.alloc([]const u8, path.len + 1);
        @memcpy(sub[0..path.len], path);
        sub[path.len] = e.key_ptr.*;
        try renderTable(a, out, e.value_ptr.object, sub);
    };
}

fn key(a: std.mem.Allocator, out: *std.ArrayList(u8), k: []const u8) error{OutOfMemory}!void {
    const bare = k.len > 0 and for (k) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) break false;
    } else true;
    if (bare) return out.appendSlice(a, k);
    try out.appendSlice(a, try root.tomlString(a, k));
}

fn value(a: std.mem.Allocator, out: *std.ArrayList(u8), v: std.json.Value) error{OutOfMemory}!void {
    switch (v) {
        .null => try out.appendSlice(a, "\"\""), // refused by checkSettings; never rendered
        .bool => |b| try out.appendSlice(a, if (b) "true" else "false"),
        .integer => |i| try out.print(a, "{d}", .{i}),
        .float => |f| {
            const s = try std.fmt.allocPrint(a, "{d}", .{f});
            try out.appendSlice(a, s);
            if (std.mem.indexOfAny(u8, s, ".eE") == null) try out.appendSlice(a, ".0");
        },
        // Big numbers stay as written if they look like TOML numbers, else a string.
        .number_string => |s| if (std.fmt.parseFloat(f64, s)) |_| try out.appendSlice(a, s) else |_| try out.appendSlice(a, try root.tomlString(a, s)),
        .string => |s| try out.appendSlice(a, try root.tomlString(a, s)),
        .array => |arr| {
            try out.append(a, '[');
            for (arr.items, 0..) |x, i| {
                if (i > 0) try out.appendSlice(a, ", ");
                try value(a, out, x);
            }
            try out.append(a, ']');
        },
        .object => |o| {
            try out.append(a, '{');
            var it = o.iterator();
            var i: usize = 0;
            while (it.next()) |e| : (i += 1) {
                try out.appendSlice(a, if (i > 0) ", " else " ");
                try key(a, out, e.key_ptr.*);
                try out.appendSlice(a, " = ");
                try value(a, out, e.value_ptr.*);
            }
            try out.appendSlice(a, if (i > 0) " }" else "}");
        },
    }
}
