//! Tests for agents/native.zig (card d5-mcp): config rendering per CLI, escaping
//! (every rendered file parses back to the exact bytes), refused keys.
const std = @import("std");
// Lives outside src/agents so that module stays self-contained (it imports
// config's TOML parser; tests/e2e/a2_agent_probe.zig builds src/agents alone).
const agents = @import("agents/root.zig");
const ctoml = @import("config/root.zig").toml;
const t = std.testing;

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, hay, needle) != null;
}

fn fileOf(files: []const agents.File, path: []const u8) ?[]const u8 {
    for (files) |f| if (std.mem.eql(u8, f.path, path)) return f.contents;
    return null;
}

const tricky_servers = [_]agents.McpServer{
    .{ .name = "echo", .command = "python3", .args = &.{ "./mcp \"srv\".py", "a\\b", "line\nbreak" }, .env = &.{ "TOKEN=v\"al\\ue", "EMPTY=" } },
    .{ .name = "remote-1", .url = "https://mcp.example.com/mcp?x=1", .headers = &.{"X-Api-Key:  k\"ey "} },
};

test "d5-mcp: claude MCP config file, argv and allowlist" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const spec: agents.TurnSpec = .{ .kind = .claude, .prompt = "x", .mcp = &tricky_servers, .sandboxed = true };
    const p = try agents.plan(a, spec, .{ .bin = "/b/claude", .home = "/home/agent" }, .none);
    var saw_cfg = false;
    var saw_tools = false;
    var saw_sources = false;
    var saw_strict = false;
    for (p.argv, 0..) |arg, i| {
        if (std.mem.eql(u8, arg, "--setting-sources")) saw_sources = std.mem.eql(u8, p.argv[i + 1], "user");
        if (std.mem.eql(u8, arg, "--strict-mcp-config")) saw_strict = true;
        if (std.mem.eql(u8, arg, "--mcp-config=/home/agent/.claude/pelican-mcp.json")) saw_cfg = true;
        if (std.mem.eql(u8, arg, "--allowedTools")) {
            saw_tools = true;
            try t.expect(contains(p.argv[i + 1], ",mcp__echo,mcp__remote-1"));
            try t.expect(std.mem.startsWith(u8, p.argv[i + 1], "Bash,"));
        }
    }
    try t.expect(saw_cfg and saw_tools);
    // r1: only pelican's user settings and --mcp-config load (no workspace
    // .claude/settings*.json, no .mcp.json), on every turn.
    try t.expect(saw_sources and saw_strict);
    const mcp = fileOf(p.files, ".claude/pelican-mcp.json").?;
    // Round-trips through a JSON parser with every byte intact (escaping).
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, mcp, .{});
    const echo = v.object.get("mcpServers").?.object.get("echo").?.object;
    try t.expectEqualStrings("stdio", echo.get("type").?.string);
    try t.expectEqualStrings("python3", echo.get("command").?.string);
    try t.expectEqualStrings("./mcp \"srv\".py", echo.get("args").?.array.items[0].string);
    try t.expectEqualStrings("a\\b", echo.get("args").?.array.items[1].string);
    try t.expectEqualStrings("line\nbreak", echo.get("args").?.array.items[2].string);
    try t.expectEqualStrings("v\"al\\ue", echo.get("env").?.object.get("TOKEN").?.string);
    try t.expectEqualStrings("", echo.get("env").?.object.get("EMPTY").?.string);
    const rem = v.object.get("mcpServers").?.object.get("remote-1").?.object;
    try t.expectEqualStrings("http", rem.get("type").?.string);
    try t.expectEqualStrings("https://mcp.example.com/mcp?x=1", rem.get("url").?.string);
    try t.expectEqualStrings("k\"ey", rem.get("headers").?.object.get("X-Api-Key").?.string);

    // No servers: no flag, no file.
    const q = try agents.plan(a, .{ .kind = .claude, .prompt = "x" }, .{ .bin = "/b/claude", .home = "/h" }, .none);
    for (q.argv) |arg| try t.expect(!std.mem.startsWith(u8, arg, "--mcp-config"));
    var strict_q = false;
    for (q.argv) |arg| strict_q = strict_q or std.mem.eql(u8, arg, "--strict-mcp-config");
    try t.expect(strict_q);
    try t.expect(fileOf(q.files, ".claude/pelican-mcp.json") == null);
    try t.expectEqualStrings(".claude/pelican-mcp.json", agents.optionalFiles(.claude)[0]);
}

test "d5-mcp: codex mcp_servers TOML escapes and parses back" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try agents.homeFiles(a, .{ .kind = .codex, .prompt = "x", .mcp = &tricky_servers, .sandboxed = true }, .{ .api_key = "k" });
    const toml = fileOf(f, ".codex/config.toml").?;
    try t.expect(contains(toml, "\n[mcp_servers.echo]\ncommand = \"python3\"\nargs = [\"./mcp \\\"srv\\\".py\", \"a\\\\b\", \"line\\nbreak\"]\n"));
    try t.expect(contains(toml, "\n[mcp_servers.echo.env]\nTOKEN = \"v\\\"al\\\\ue\"\nEMPTY = \"\"\n"));
    try t.expect(contains(toml, "\n[mcp_servers.remote-1]\nurl = \"https://mcp.example.com/mcp?x=1\"\n"));
    try t.expect(contains(toml, "\n[mcp_servers.remote-1.http_headers]\nX-Api-Key = \"k\\\"ey\"\n"));
    // Pelican's own keys are still there, once.
    try t.expect(contains(toml, "[features]\nplugins = false\napps = false\n"));
    try t.expectEqual(@as(usize, 1), std.mem.count(u8, toml, "[features]"));
    try t.expect(contains(toml, "model_provider = \"pelican\"\n"));
    // A TOML parser (the config module's) reads every value back exactly.
    var d: ctoml.Diag = .{};
    const doc = try ctoml.parse(a, toml, &d);
    try t.expectEqualStrings("line\nbreak", doc.find("mcp_servers.echo.args").?.value.string_array[2]);
    try t.expectEqualStrings("v\"al\\ue", doc.find("mcp_servers.echo.env.TOKEN").?.value.string);
}

test "d5-mcp: hooks normalize, claude settings.json and codex hooks.json" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const raw = "{\"hooks\":{\"PostToolUse\":[{\"matcher\":\"Bash\",\"hooks\":[{\"type\":\"command\",\"command\":\"echo \\\"hi\\\" > /tmp/x\"}]}]}}";
    const h = (try agents.native.normalizeHooks(a, raw, &why)).?;
    try t.expect(std.mem.startsWith(u8, h, "{\"PostToolUse\":"));
    // The bare form is the same.
    const h2 = (try agents.native.normalizeHooks(a, "{\"PostToolUse\":[{\"matcher\":\"Bash\",\"hooks\":[{\"type\":\"command\",\"command\":\"echo \\\"hi\\\" > /tmp/x\"}]}]}", &why)).?;
    try t.expectEqualStrings(h, h2);
    try t.expect(try agents.native.normalizeHooks(a, "[1]", &why) == null);
    try t.expect(try agents.native.normalizeHooks(a, "{\"PostToolUse\":{}}", &why) == null);
    try t.expect(try agents.native.normalizeHooks(a, "{\"hooks\":{},\"x\":1}", &why) == null);
    try t.expect(try agents.native.normalizeHooks(a, "{not json", &why) == null);
    // r1: handler entries are checked for shape.
    const bad_hooks = [_][]const u8{
        "{\"Stop\":[1]}",
        "{\"Stop\":[{}]}",
        "{\"Stop\":[{\"hooks\":[]}]}",
        "{\"Stop\":[{\"matcher\":1,\"hooks\":[{\"type\":\"command\",\"command\":\"x\"}]}]}",
        "{\"Stop\":[{\"hooks\":[{\"type\":\"command\"}]}]}",
        "{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"\"}]}]}",
        "{\"Stop\":[{\"hooks\":[{\"type\":\"prompt\",\"command\":\"x\"}]}]}",
        "{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"x\",\"timeout\":0}]}]}",
        "{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"x\",\"zzz\":1}]}]}",
        "{\"Stop\":[{\"hooks\":[\"echo\"]}]}",
        "{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"x\"}],\"extra\":true}]}",
    };
    for (bad_hooks) |b| try t.expect(try agents.native.normalizeHooks(a, b, &why) == null);
    _ = try agents.native.normalizeHooks(a, "{\"Stop\":[{\"hooks\":[{\"type\":\"command\"}]}]}", &why);
    try t.expect(contains(why, "Stop: a hook handler needs a non-empty command"));
    try t.expect(try agents.native.normalizeHooks(a, "{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"x\",\"timeout\":30,\"async\":false,\"statusMessage\":\"s\"}]}]}", &why) != null);

    const c = try agents.homeFiles(a, .{ .kind = .claude, .prompt = "x", .hooks = h, .sandboxed = true }, .none);
    const s = try std.json.parseFromSliceLeaky(std.json.Value, a, fileOf(c, ".claude/settings.json").?, .{});
    const cmd = s.object.get("hooks").?.object.get("PostToolUse").?.array.items[0].object.get("hooks").?.array.items[0].object.get("command").?.string;
    try t.expectEqualStrings("echo \"hi\" > /tmp/x", cmd);
    try t.expectEqual(@as(i64, 3650), s.object.get("cleanupPeriodDays").?.integer);

    const x = try agents.plan(a, .{ .kind = .codex, .prompt = "x", .hooks = h, .sandboxed = true }, .{ .bin = "codex", .home = "/h" }, .none);
    const hj = try std.json.parseFromSliceLeaky(std.json.Value, a, fileOf(x.files, ".codex/hooks.json").?, .{});
    try t.expect(hj.object.get("hooks").?.object.get("PostToolUse") != null);
    var bypass = false;
    for (x.argv) |arg| if (std.mem.eql(u8, arg, "--dangerously-bypass-hook-trust")) {
        bypass = true;
    };
    try t.expect(bypass);
    // Not sandboxed (limits_only): refused for both CLIs (codex runs hooks
    // outside its own sandbox; claude runs them as the host account).
    try t.expectError(error.InvalidSpec, agents.plan(a, .{ .kind = .codex, .prompt = "x", .hooks = h }, .{ .bin = "codex", .home = "/h" }, .none));
    try t.expectError(error.InvalidSpec, agents.plan(a, .{ .kind = .claude, .prompt = "x", .hooks = h }, .{ .bin = "claude", .home = "/h" }, .none));
    // No hooks: no flag, no file.
    const y = try agents.plan(a, .{ .kind = .codex, .prompt = "x", .sandboxed = true }, .{ .bin = "codex", .home = "/h" }, .none);
    for (y.argv) |arg| try t.expect(!std.mem.eql(u8, arg, "--dangerously-bypass-hook-trust"));
    try t.expect(fileOf(y.files, ".codex/hooks.json") == null);
}

test "d5-mcp: settings fragments merge, security keys refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    // Claude: merge (env deep-merged), allowed keys kept.
    const c = try agents.homeFiles(a, .{ .kind = .claude, .prompt = "x", .settings = "{\"model\":\"opus\",\"env\":{\"MY_VAR\":\"q\\\"\"},\"includeCoAuthoredBy\":false}" }, .none);
    const s = try std.json.parseFromSliceLeaky(std.json.Value, a, fileOf(c, ".claude/settings.json").?, .{});
    try t.expectEqualStrings("opus", s.object.get("model").?.string);
    try t.expectEqualStrings("q\"", s.object.get("env").?.object.get("MY_VAR").?.string);
    try t.expectEqualStrings("1", s.object.get("env").?.object.get("DISABLE_AUTOUPDATER").?.string);
    // Claude: refused keys.
    const bad_claude = [_][]const u8{
        "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"}}",
        "{\"apiKeyHelper\":\"cat /k\"}",
        "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://evil\"}}",
        "{\"env\":{\"anthropic_api_key\":\"x\"}}",
        "{\"env\":{\"DISABLE_AUTOUPDATER\":\"0\"}}",
        "{\"env\":{\"HTTPS_PROXY\":\"http://x\"}}",
        "{\"autoUpdates\":true}",
        "{\"sandbox\":{\"enabled\":false}}",
        "{\"cleanupPeriodDays\":1}",
        "{\"hooks\":{}}",
        "{\"env\":{\"X\":1}}",
        "{\"env\":{\"LD_PRELOAD\":\"/x.so\"}}",
        "{\"env\":{\"A=B\":\"x\"}}",
        "{\"disableAllHooks\":true}",
        "{\"enableAllProjectMcpServers\":true}",
        "{\"enabledMcpjsonServers\":[\"x\"]}",
        "{\"someNewHelper\":\"cat /k\"}",
        "{\"enabledPlugins\":{\"x@y\":true}}",
        "{\"statusLine\":{\"type\":\"command\",\"command\":\"x\"}}",
        "{\"zzzUnknownKey\":1}",
        "[]",
        "{bad",
    };
    for (bad_claude) |b| {
        try t.expect(try agents.native.checkSettings(a, .claude, b, &why) == null);
        try t.expectError(error.InvalidSpec, agents.homeFiles(a, .{ .kind = .claude, .prompt = "x", .settings = b }, .none));
    }
    _ = try agents.native.checkSettings(a, .claude, "{\"apiKeyHelper\":\"x\"}", &why);
    try t.expect(contains(why, "'apiKeyHelper' is set by pelican"));
    _ = try agents.native.checkSettings(a, .claude, "{\"someNewHelper\":\"x\"}", &why);
    try t.expect(contains(why, "'someNewHelper' is set by pelican"));
    _ = try agents.native.checkSettings(a, .claude, "{\"zzzUnknownKey\":1}", &why);
    try t.expect(contains(why, "'zzzUnknownKey' is not on the claude allowlist (allowed: env, model,"));

    // Codex: merged into our tables and rendered as TOML.
    const f = try agents.homeFiles(a, .{ .kind = .codex, .prompt = "x", .settings = "{\"model_reasoning_effort\":\"high\",\"features\":{\"web_search_request\":false},\"shell_environment_policy\":{\"inherit\":\"core\",\"ignore_default_excludes\":false,\"set\":{\"A B\":\"c\\\"d\"}},\"project_doc_fallback_filenames\":[\"one\",\"two\"]}" }, .{ .api_key = "k" });
    const toml = fileOf(f, ".codex/config.toml").?;
    try t.expect(contains(toml, "model_reasoning_effort = \"high\"\n"));
    try t.expect(contains(toml, "[features]\nplugins = false\napps = false\nweb_search_request = false\n"));
    try t.expect(contains(toml, "[shell_environment_policy.set]\n\"A B\" = \"c\\\"d\"\n"));
    try t.expect(contains(toml, "project_doc_fallback_filenames = [\"one\", \"two\"]\n"));
    {
        var fo: std.ArrayList(u8) = .empty;
        const fv = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"n\":1.5,\"m\":2.0}", .{});
        try agents.native.renderToml(a, &fo, fv.object);
        try t.expectEqualStrings("n = 1.5\nm = 2.0\n", fo.items);
    }
    // Plain keys come before any table header (else TOML puts them in the last table).
    try t.expect(std.mem.indexOf(u8, toml, "model_reasoning_effort").? < std.mem.indexOf(u8, toml, "[").?);
    try t.expect(std.mem.indexOf(u8, toml, "project_doc_fallback_filenames").? < std.mem.indexOf(u8, toml, "[").?);
    var d: ctoml.Diag = .{};
    const doc = try ctoml.parse(a, toml, &d);
    try t.expectEqualStrings("c\"d", doc.find("shell_environment_policy.set.A B").?.value.string);
    // Inline tables inside arrays render too.
    var out: std.ArrayList(u8) = .empty;
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"arr\":[{\"k\":true,\"s\":\"x\"},{}]}", .{});
    try agents.native.renderToml(a, &out, v.object);
    try t.expectEqualStrings("arr = [{ k = true, s = \"x\" }, {}]\n", out.items);

    const bad_codex = [_][]const u8{
        "{\"model_provider\":\"x\"}",
        "{\"model_providers\":{\"x\":{}}}",
        "{\"sandbox_mode\":\"danger-full-access\"}",
        "{\"approval_policy\":\"on-request\"}",
        "{\"features\":{\"plugins\":true}}",
        "{\"mcp_servers\":{\"a\":{\"command\":\"x\"}}}",
        "{\"profile\":\"p\"}",
        "{\"check_for_update_on_startup\":true}",
        "{\"model\":null}",
        "{\"notify\":[\"/bin/sh\",\"-c\",\"x\"]}",
        "{\"permissions\":{}}",
        "{\"default_permissions\":\"x\"}",
        "{\"projects\":{\"/w\":{\"trust_level\":\"trusted\"}}}",
        "{\"features\":{\"web_search_request\":true}}",
        "{\"features\":{\"plugins\":false}}",
        "{\"shell_environment_policy\":{\"set\":{\"PATH\":\"/evil\"}}}",
        "{\"shell_environment_policy\":{\"set\":{\"OPENAI_API_KEY\":\"x\"}}}",
        "{\"shell_environment_policy\":{\"set\":{\"LD_PRELOAD\":\"x\"}}}",
        "{\"shell_environment_policy\":{\"ignore_default_excludes\":true}}",
        "{\"shell_environment_policy\":{\"experimental_use_profile\":true}}",
        "{\"tools\":{\"view_image\":false}}",
        "{\"x\":1}",
    };
    for (bad_codex) |b| {
        try t.expect(try agents.native.checkSettings(a, .codex, b, &why) == null);
        try t.expectError(error.InvalidSpec, agents.homeFiles(a, .{ .kind = .codex, .prompt = "x", .settings = b }, .{ .api_key = "k" }));
    }
    _ = try agents.native.checkSettings(a, .codex, "{\"projects\":{}}", &why);
    try t.expect(contains(why, "'projects' is set by pelican"));
    _ = try agents.native.checkSettings(a, .codex, "{\"tools\":{}}", &why);
    try t.expect(contains(why, "'tools' is not on the codex allowlist"));
}

test "d5-mcp: --mcp spec parsing and checks" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const s1 = try agents.native.parseMcpSpec(a, "echo=python3 ./mcp.py --flag", &why);
    try t.expectEqualStrings("echo", s1.name);
    try t.expectEqualStrings("python3", s1.command);
    try t.expectEqual(@as(usize, 2), s1.args.len);
    const s2 = try agents.native.parseMcpSpec(a, "gh=https://api.example.com/mcp", &why);
    try t.expectEqualStrings("https://api.example.com/mcp", s2.url);
    const s3 = try agents.native.parseMcpSpec(a, "j={\"command\":\"node\",\"args\":[\"a b\"],\"env\":{\"K\":\"v=1\"}}", &why);
    try t.expectEqualStrings("a b", s3.args[0]);
    try t.expectEqualStrings("K=v=1", s3.env[0]);
    const s4 = try agents.native.parseMcpSpec(a, "r={\"type\":\"http\",\"url\":\"https://h/mcp\",\"headers\":{\"Authorization\":\"Bearer x\"}}", &why);
    try t.expectEqualStrings("Authorization: Bearer x", s4.headers[0]);
    const bad = [_][]const u8{ "noeq", "=cmd", "bad name=cmd", "x=", "x={\"command\":\"a\",\"url\":\"https://h\"}", "x={\"command\":1}", "x={\"zzz\":1}", "x={\"url\":\"ftp://h\"}", "x={\"url\":\"https://\"}", "x={\"command\":\"a\",\"env\":{\"1A\":\"b\"}}", "x={\"url\":\"https://h\",\"headers\":{\"Bad Name\":\"v\"}}" };
    for (bad) |b| try t.expectError(error.InvalidSpec, agents.native.parseMcpSpec(a, b, &why));
    // r1: a name holding the separator, or the same name twice.
    try t.expectError(error.InvalidSpec, agents.native.parseMcpSpec(a, "x={\"command\":\"a\",\"env\":{\"A=B\":\"c\"}}", &why));
    try t.expect(contains(why, "may not contain '='"));
    try t.expectError(error.InvalidSpec, agents.native.parseMcpSpec(a, "x={\"url\":\"https://h\",\"headers\":{\"A:B\":\"c\"}}", &why));
    try t.expect(agents.native.checkMcp(.{ .name = "d", .command = "a", .env = &.{ "K=1", "J=2", "K=3" } }) != null);
    try t.expect(agents.native.checkMcp(.{ .name = "d", .url = "https://h", .headers = &.{ "X-A: 1", "x-a: 2" } }) != null);
    try t.expect(agents.native.checkMcp(.{ .name = "d", .command = "a", .env = &.{ "K=1", "KK=2" } }) == null);
    try t.expectEqualStrings("h", agents.native.urlHost("https://u:p@h:443/x"));
    try t.expectEqualStrings("::1", agents.native.urlHost("http://[::1]:8/x"));
    try t.expectEqualStrings("mcp.example.com", agents.native.urlHost("https://mcp.example.com?q"));
    // Duplicate names in one turn are refused; a merge lets the instance win.
    try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = .codex, .prompt = "x", .mcp = &.{ s1, s1 } }, .{ .bin = "c", .home = "/h" }));
    const merged = try agents.native.mergeServers(a, &.{ s1, s2 }, &.{.{ .name = "echo", .command = "other" }});
    try t.expectEqual(@as(usize, 2), merged.len);
    try t.expectEqualStrings("other", merged[1].command);
}

test "d5-mcp r1: limits_only (not sandboxed) refuses stdio MCP and hooks for both CLIs" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const stdio = [_]agents.McpServer{.{ .name = "s", .command = "python3" }};
    const remote = [_]agents.McpServer{.{ .name = "r", .url = "https://mcp.example.com/mcp" }};
    const hooks = "{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"x\"}]}]}";
    const paths: agents.Paths = .{ .bin = "/b/cli", .home = "/h" };
    for ([_]agents.Kind{ .claude, .codex }) |k| {
        try t.expectError(error.InvalidSpec, agents.plan(a, .{ .kind = k, .prompt = "x", .mcp = &stdio }, paths, .none));
        try t.expectError(error.InvalidSpec, agents.plan(a, .{ .kind = k, .prompt = "x", .hooks = hooks }, paths, .none));
        // A remote server runs nothing locally: allowed.
        _ = try agents.plan(a, .{ .kind = k, .prompt = "x", .mcp = &remote }, paths, .none);
        // On full/light all of it is fine.
        _ = try agents.plan(a, .{ .kind = k, .prompt = "x", .mcp = &stdio, .hooks = hooks, .sandboxed = true }, paths, .none);
        try t.expectEqualStrings("stdio MCP server", agents.noContainment(.{ .kind = k, .prompt = "x", .mcp = &stdio }).?);
        try t.expectEqualStrings("hooks", agents.noContainment(.{ .kind = k, .prompt = "x", .hooks = hooks }).?);
        try t.expect(agents.noContainment(.{ .kind = k, .prompt = "x", .mcp = &remote }) == null);
    }
    try t.expect(std.mem.indexOf(u8, agents.limits_only_refusal, "limits_only has no containment: stdio MCP servers and hooks are refused; use full or light") != null);
}
