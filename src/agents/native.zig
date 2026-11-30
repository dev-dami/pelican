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
        for (s.env) |e| {
            const eq = std.mem.indexOfScalar(u8, e, '=') orelse return "MCP env entries are KEY=value";
            if (!validEnvName(e[0..eq])) return "MCP env name must be [A-Za-z_][A-Za-z0-9_]*";
            if (e.len > 4096 or std.mem.indexOfScalar(u8, e, 0) != null) return "each MCP env entry: at most 4096 bytes, no NUL";
        }
    } else {
        if (s.env.len > 0 or s.args.len > 0) return "args and env apply to a stdio (command) server only";
        if (!(std.mem.startsWith(u8, s.url, "https://") or std.mem.startsWith(u8, s.url, "http://")))
            return "MCP url must start with https:// or http://";
        if (s.url.len > 2048 or !noCtl(s.url) or std.mem.indexOfAny(u8, s.url, " \"\\") != null) return "MCP url: at most 2048 printable characters, no space, quote or backslash";
        if (urlHost(s.url).len == 0) return "MCP url has no host";
        if (s.headers.len > 32) return "at most 32 MCP headers";
        for (s.headers) |h| {
            const c = std.mem.indexOfScalar(u8, h, ':') orelse return "MCP headers are \"Name: value\"";
            if (!validHeaderName(h[0..c])) return "MCP header name must be [A-Za-z0-9_-]+";
            if (h.len > 4096 or !noCtl(h)) return "each MCP header: at most 4096 printable characters";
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
    }
    return try root.json.stringify(a, h);
}

// ---- settings fragments -----------------------------------------------------

/// Claude settings keys an operator fragment may not set: permissions
/// (permission mode, allow/deny), credentials and helpers, updater,
/// sandbox, transcript retention (resume), and hooks (use the hooks file).
pub const claude_denied = [_][]const u8{
    "permissions",      "apiKeyHelper",       "awsAuthRefresh",    "awsCredentialExport",
    "gcpAuthRefresh",   "otelHeadersHelper",  "autoUpdates",       "autoUpdatesChannel",
    "sandbox",          "cleanupPeriodDays",  "hooks",             "forceLoginMethod",
    "forceLoginOrgUUID", "disableBypassPermissionsMode", "mcpServers", "enableAllProjectMcpServers",
};

/// Environment names a claude fragment's `env` may not set (base URL,
/// credentials, provider switches, updater/telemetry, proxy and TLS).
pub fn claudeEnvDenied(name: []const u8) bool {
    const prefixes = [_][]const u8{ "ANTHROPIC_", "CLAUDE_CODE_USE_", "CLAUDE_CODE_SKIP_", "AWS_", "GOOGLE_", "VERTEX_", "CLOUD_ML_" };
    for (prefixes) |p| if (std.ascii.startsWithIgnoreCase(name, p)) return true;
    const exact = [_][]const u8{
        "CLAUDE_CODE_OAUTH_TOKEN",                  "CLAUDE_CONFIG_DIR",      "DISABLE_AUTOUPDATER",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY",      "DISABLE_ERROR_REPORTING",
        "HTTP_PROXY",                               "HTTPS_PROXY",            "NO_PROXY",
        "ALL_PROXY",                                "NODE_EXTRA_CA_CERTS",    "NODE_TLS_REJECT_UNAUTHORIZED",
        "SSL_CERT_FILE",                            "SSL_CERT_DIR",           "NODE_OPTIONS",
        "HOME",                                     "PATH",                   "CLAUDE_CODE_API_KEY_HELPER_TTL_MS",
    };
    for (exact) |e| if (std.ascii.eqlIgnoreCase(name, e)) return true;
    return false;
}

/// Codex config.toml keys (dotted paths) a fragment may not set: provider
/// and base URL, sandbox and approvals, updater, MCP (use --mcp), login,
/// profiles (they can switch all of these), hooks, plugins/apps.
pub const codex_denied = [_][]const u8{
    "model_provider",     "model_providers",       "sandbox_mode",     "sandbox_workspace_write",
    "approval_policy",    "approvals_reviewer",    "check_for_update_on_startup", "mcp_servers",
    "profile",            "profiles",              "chatgpt_base_url", "openai_base_url",
    "forced_login_method", "forced_chatgpt_workspace_id", "cli_auth_credentials_store", "hooks",
    "features.plugins",   "features.apps",         "features.hooks",   "experimental_use_rmcp_client",
};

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
                for (claude_denied) |d| if (std.mem.eql(u8, k, d)) {
                    why.* = try std.fmt.allocPrint(a, "settings: '{s}' is set by pelican and cannot be overridden (security-relevant: permission mode, credentials, updater, sandbox, retention; hooks go in --hooks, MCP servers in --mcp)", .{k});
                    return null;
                };
                if (std.mem.eql(u8, k, "env")) {
                    if (e.value_ptr.* != .object) {
                        why.* = "settings: env must be an object of strings";
                        return null;
                    }
                    var ei = e.value_ptr.object.iterator();
                    while (ei.next()) |x| {
                        if (x.value_ptr.* != .string) {
                            why.* = "settings: env must be an object of strings";
                            return null;
                        }
                        if (claudeEnvDenied(x.key_ptr.*)) {
                            why.* = try std.fmt.allocPrint(a, "settings: env.{s} is set by pelican and cannot be overridden (base URL, credentials, provider, updater, telemetry, proxy or TLS)", .{x.key_ptr.*});
                            return null;
                        }
                    }
                }
            }
        },
        .codex => {
            if (try codexDeniedPath(a, v.object, "")) |p| {
                why.* = try std.fmt.allocPrint(a, "settings: '{s}' is set by pelican and cannot be overridden (security-relevant: provider/base URL, sandbox, approvals, updater, login, profiles; hooks go in --hooks, MCP servers in --mcp)", .{p});
                return null;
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
