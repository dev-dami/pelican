//! Settings that are gone but used to choose isolation, network, limits or
//! lifecycle. Ignoring one would run things less restricted than asked, so
//! each is refused, with what to do instead. This is the one list, for config
//! keys and request parameters; other unknown keys are warned about as before.

const std = @import("std");
const toml = @import("toml.zig");
const protocol = @import("../protocol/root.zig");

const Setting = struct {
    /// A dotted key, or, with `table`, a table and everything under it.
    path: []const u8,
    table: bool = false,
    /// String values that mean what pelican does anyway; still accepted.
    same: []const []const u8 = &.{},
    /// The same for a boolean.
    same_bool: ?bool = null,
    /// Our own template wrote that value: accepted without a warning.
    silent: bool = false,
    advice: []const u8,
    /// Refused even when it defines nothing (`x = {}`, `x.y = {}`).
    empty_too: bool = false,
};

/// These tables chose who may use which credential: ignoring one would give
/// the Anthropic key to everyone, so none of them loads.
const old_grants = "This config uses old provider grants or secrets. This Pelican serves Claude only. Review those permissions before removing them.";

const settings = [_]Setting{
    .{ .path = "isolation.backend", .same = &.{"namespaces"}, .advice = "pelican isolates with namespaces only; remove the line only if that is enough here" },
    .{ .path = "instance.profile", .same = &.{""}, .advice = "profiles were removed; delete the line and set its limits under [instance] and its network under [security] or [instance.network]" },
    .{ .path = "profiles", .table = true, .advice = "profiles were removed; delete the table and set its limits under [instance] and its network under [security] or [instance.network]" },
    .{ .path = "instance.lifecycle", .same = &.{ "", "persistent" }, .advice = "lifecycle policies were removed; delete the line (idle time is [hibernation] idle_timeout)" },
    .{ .path = "lifecycle", .table = true, .advice = "lifecycle policies were removed; delete the table (idle time is [hibernation] idle_timeout)" },
    .{ .path = "scheduler", .table = true, .advice = "the scheduler was removed: every peck holds a hard memory cap and a full server refuses the next one; delete the table" },
    .{ .path = "governor", .table = true, .advice = "the governor was removed, so no turn is queued or limited in number and nothing is parked; delete the table" },
    .{ .path = "instance.memory_elastic", .advice = "memory is no longer shared out between instances: each has its own hard cap (instance.memory_default, memory_max); delete the line" },
    .{ .path = "hibernation.compression", .same = &.{"lz4"}, .silent = true, .advice = "nothing compresses a hibernated peck; delete the line" },
    .{ .path = "hibernation.lazy_restore", .same_bool = true, .silent = true, .advice = "nothing restores lazily, so there is nothing to turn off; delete the line" },
    .{ .path = "gc", .table = true, .advice = "transcript GC was removed, so no transcript is deleted for you and they count against instance.storage_max; delete the table" },
    .{ .path = "agents.codex", .same = &.{""}, .advice = "Codex was removed and Claude Code is the only agent; delete the line" },
    .{ .path = "agents.codex_base_url", .same = &.{""}, .advice = "Codex was removed; delete the line" },
    .{ .path = "agents.creds.openai_api_key_file", .same = &.{""}, .advice = "Codex was removed, so no OpenAI key is used; delete the line" },
    .{ .path = "agents.creds.codex_auth_json_file", .same = &.{""}, .advice = "Codex was removed, so its login is not used; delete the line" },
    .{ .path = "agents.gateway.openai_upstream", .same = &.{""}, .advice = "Codex was removed; delete the line" },
    .{ .path = "agents.hooks_file", .same = &.{""}, .advice = "your own hooks were removed, so nothing runs them; delete the line" },
    .{ .path = "agents.mcp", .table = true, .advice = "your own MCP servers were removed, so none is started; delete the table" },
    .{ .path = "providers", .table = true, .empty_too = true, .advice = old_grants },
    .{ .path = "secrets", .table = true, .empty_too = true, .advice = old_grants },
    .{ .path = "projects", .table = true, .empty_too = true, .advice = old_grants },
    .{ .path = "metrics", .table = true, .advice = "the metrics endpoint was removed, so nothing serves it; delete the table" },
};

/// `[agents.<name>]`, dotted forms included: an agent adapter of one's own.
fn customAgent(path: []const u8, is_entry: bool) bool {
    if (!std.mem.startsWith(u8, path, "agents.")) return false;
    const rest = path["agents.".len..];
    const dot = std.mem.indexOfScalar(u8, rest, '.');
    // An entry `agents.<key>` with no further dot is a plain key, not a table.
    if (is_entry and dot == null) return false;
    const name = rest[0 .. dot orelse rest.len];
    for ([_][]const u8{ "claude", "creds", "gateway" }) |k| if (std.mem.eql(u8, name, k)) return false;
    return true;
}

const custom_agent_advice = "custom agents were removed and Claude Code is the only agent; delete the table";

const Param = struct { method: protocol.Method, key: []const u8, advice: []const u8 };

const request_params = [_]Param{
    .{ .method = .spawn, .key = "profile", .advice = "profiles were removed; leave it out and pass memory_max, cpu_weight and network instead" },
    .{ .method = .spawn, .key = "project", .advice = "credential projects were removed and this Pelican serves Claude only; leave it out" },
    .{ .method = .spawn, .key = "lifecycle", .advice = "lifecycle policies were removed; leave it out" },
    .{ .method = .spawn, .key = "mcp", .advice = "your own MCP servers were removed; leave it out" },
    .{ .method = .spawn, .key = "hooks", .advice = "your own hooks were removed; leave it out" },
    .{ .method = .spawn, .key = "settings", .advice = "your own settings fragment was removed; leave it out" },
    .{ .method = .session_open, .key = "mcp", .advice = "your own MCP servers were removed; leave it out" },
    .{ .method = .session_open, .key = "hooks", .advice = "your own hooks were removed; leave it out" },
    .{ .method = .session_open, .key = "settings", .advice = "your own settings fragment was removed; leave it out" },
};

pub const Found = struct { path: []const u8, line: u32, col: u32, advice: []const u8 };

fn under(path: []const u8, table: []const u8) bool {
    return path.len > table.len and path[table.len] == '.' and std.mem.startsWith(u8, path, table);
}

/// The first refused setting in `doc`, or null.
pub fn inDoc(doc: toml.Doc) ?Found {
    for (settings) |s| {
        for (doc.entries) |e| {
            if (!(std.mem.eql(u8, e.path, s.path) or (s.table and under(e.path, s.path)))) continue;
            const same = (e.value == .boolean and s.same_bool != null and e.value.boolean == s.same_bool.?) or
                (e.value == .string and for (s.same) |v| {
                    if (std.mem.eql(u8, e.value.string, v)) break true;
                } else false);
            if (!same) return .{ .path = e.path, .line = e.line, .col = e.col, .advice = s.advice };
        }
        if (s.empty_too) {
            var it = doc.kinds.keyIterator();
            while (it.next()) |k| {
                if (std.mem.eql(u8, k.*, s.path) or under(k.*, s.path)) {
                    const line: u32 = for (doc.tables) |t| {
                        if (std.mem.eql(u8, t.path, k.*)) break t.line;
                    } else 0;
                    return .{ .path = k.*, .line = line, .col = 1, .advice = s.advice };
                }
            }
        }
        // A table header alone (no keys) still names a definition.
        if (s.table) for (doc.tables) |t| {
            if (std.mem.eql(u8, t.path, s.path) or under(t.path, s.path)) return .{ .path = t.path, .line = t.line, .col = 1, .advice = s.advice };
        };
    }
    for (doc.entries) |e| if (customAgent(e.path, true)) return .{ .path = e.path, .line = e.line, .col = e.col, .advice = custom_agent_advice };
    for (doc.tables) |t| if (customAgent(t.path, false)) return .{ .path = t.path, .line = t.line, .col = 1, .advice = custom_agent_advice };
    return null;
}

/// An accepted (`inDoc` found nothing) old value that warrants no warning.
pub fn silent(path: []const u8) bool {
    for (settings) |s| if (s.silent and std.mem.eql(u8, path, s.path)) return true;
    return false;
}

/// Why a request with `params` is refused, or null.
pub fn inParams(arena: std.mem.Allocator, method: protocol.Method, params: ?std.json.Value) error{OutOfMemory}!?[]const u8 {
    const p = params orelse return null;
    if (p != .object) return null;
    for (request_params) |r| {
        if (r.method != method) continue;
        const v = p.object.get(r.key) orelse continue;
        if (v != .null) return try std.fmt.allocPrint(arena, "params.{s}: {s}", .{ r.key, r.advice });
    }
    return null;
}

test "removed settings are refused by name; today's values and other unknown keys are not" {
    const config = @import("root.zig");
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const refused = [_][2][]const u8{
        .{ "[isolation]\nbackend = \"extension:fc-vm\"\n", "isolation.backend" },
        .{ "isolation.backend = \"vm\"\n", "isolation.backend" },
        .{ "[instance]\nprofile = \"restricted\"\n", "instance.profile" },
        .{ "[gc]\nenabled = false\n", "gc.enabled" },
        .{ "[gc]\n", "gc" },
        .{ "[metrics]\n", "metrics" },
        .{ "instance.profile = \"restricted\"\n", "instance.profile" },
        .{ "instance = { profile = \"restricted\" }\n", "instance.profile" },
        .{ "[instance]\nlifecycle = \"manual\"\n", "instance.lifecycle" },
        .{ "[profiles.restricted]\nnetwork = \"none\"\n", "profiles.restricted.network" },
        .{ "profiles.restricted.pids_max = 64\n", "profiles.restricted.pids_max" },
        .{ "[profiles.restricted]\n", "profiles.restricted" },
        .{ "[lifecycle.manual]\nauto_resume = false\n", "lifecycle.manual.auto_resume" },
        .{ "lifecycle.job.max_lifetime = \"1h\"\n", "lifecycle.job.max_lifetime" },
        .{ "[scheduler]\npolicy = \"reserved\"\n", "scheduler.policy" },
        .{ "[scheduler]\ncooldown = \"1s\"\n", "scheduler.cooldown" },
        .{ "[governor]\nmax_live_turns = 2\n", "governor.max_live_turns" },
        .{ "[instance]\nmemory_elastic = false\n", "instance.memory_elastic" },
        .{ "[scheduler.reserved.ci]\nmemory = \"1GiB\"\n", "scheduler.reserved.ci.memory" },
        .{ "[agents]\ncodex = \"/usr/bin/codex\"\n", "agents.codex" },
        .{ "agents.creds.openai_api_key_file = \"/k\"\n", "agents.creds.openai_api_key_file" },
        .{ "[agents]\ncreds.codex_auth_json_file = \"/k\"\n", "agents.creds.codex_auth_json_file" },
        .{ "[agents]\ngateway.openai_upstream = \"https://x\"\n", "agents.gateway.openai_upstream" },
        .{ "[agents]\nhooks_file = \"/h\"\n", "agents.hooks_file" },
        .{ "[agents.mcp.docs]\ncommand = \"x\"\n", "agents.mcp.docs.command" },
        .{ "agents.mcp.docs.url = \"https://x\"\n", "agents.mcp.docs.url" },
        .{ "[agents.aider]\ncommand = \"/x\"\n", "agents.aider.command" },
        .{ "[agents.aider]\n", "agents.aider" },
        .{ "agents.aider.command = \"/x\"\n", "agents.aider.command" },
        .{ "[agents.codex]\ncommand = \"/x\"\n", "agents.codex.command" },
        .{ "[hibernation]\ncompression = \"none\"\n", "hibernation.compression" },
        .{ "[hibernation]\nlazy_restore = false\n", "hibernation.lazy_restore" },
        .{ "hibernation.lazy_restore = \"true\"\n", "hibernation.lazy_restore" },
    };
    for (refused) |c| {
        var d: config.Diag = .{};
        try std.testing.expectError(error.InvalidConfig, config.parseDiag(a, c[0], &d));
        try std.testing.expect(std.mem.startsWith(u8, d.msg, c[1]));
        try std.testing.expect(std.mem.indexOf(u8, d.msg, "delete") != null or std.mem.indexOf(u8, d.msg, "remove") != null);
        try std.testing.expect(d.line > 0);
    }
    const accepted = [_][]const u8{
        "[isolation]\nbackend = \"namespaces\"\n",
        "[instance]\nprofile = \"\"\nlifecycle = \"persistent\"\n",
        // Removed, but they restricted nothing that still runs.
        "[api]\nlisten = \"127.0.0.1:7070\"\n",
        "[storage]\noffload_after = \"1h\"\n",
        "[actions.a]\non = \"x\"\n",
        "[instance]\nprofiles_typo = 1\n",
        "[agents]\ncodex = \"\"\nclaude = \"/c\"\ncreds.claude_api_key_file = \"/k\"\n",
        "[agents.claude]\ncommand = \"/c\"\n",
    };
    for (accepted) |text| _ = try config.parse(a, text);
    // What our own template wrote: accepted without a word.
    var d: config.Diag = .{};
    _ = try config.parseDiag(a, "[hibernation]\ncompression = \"lz4\"\nlazy_restore = true\n", &d);
    try std.testing.expectEqual(@as(usize, 0), d.warnings.len);
    for ([_][]const u8{ "compression", "lazy_restore" }) |key|
        try std.testing.expect(std.mem.indexOf(u8, config.default_template, key) == null);
}
