//! Tests for src/agents. Fixtures in testdata/ are real stdout recorded from
//! claude 2.1.332 and codex-cli 0.171.0 against the spike-wave mock LLM
//! (temp HOME, fake keys; see docs/ARCHITECTURE.md "Agents").
const std = @import("std");
const agents = @import("root.zig");
const t = std.testing;

/// Sink that copies every event as a one-line summary into an arena.
const Rec = struct {
    arena: std.heap.ArenaAllocator,
    lines: std.ArrayList([]const u8) = .empty,

    fn init() Rec {
        return .{ .arena = std.heap.ArenaAllocator.init(t.allocator) };
    }
    fn deinit(self: *Rec) void {
        self.arena.deinit();
    }
    pub fn event(self: *Rec, e: agents.Event) !void {
        const a = self.arena.allocator();
        const s = switch (e) {
            .session => |v| try std.fmt.allocPrint(a, "session {s}", .{v}),
            .text_delta => |v| try std.fmt.allocPrint(a, "delta {s}", .{v}),
            .text => |v| try std.fmt.allocPrint(a, "text {s}", .{v}),
            .tool_use => |v| try std.fmt.allocPrint(a, "tool_use {s} {s} {s}", .{ v.id, v.name, v.input }),
            .tool_result => |v| try std.fmt.allocPrint(a, "tool_result {s} err={} {d}B", .{ v.id, v.is_error, v.output.len }),
            .usage => |v| try std.fmt.allocPrint(a, "usage in={d} out={d} cr={d} cw={d} cost={?d}", .{ v.input_tokens, v.output_tokens, v.cache_read_tokens, v.cache_write_tokens, v.cost_usd }),
            .result => |v| try std.fmt.allocPrint(a, "result ok={} {s}", .{ v.ok, v.message }),
            .notice => |v| try std.fmt.allocPrint(a, "notice {s}", .{v}),
            .progress => |v| try std.fmt.allocPrint(a, "progress {s}", .{v}),
            .unknown => |v| try std.fmt.allocPrint(a, "unknown {d}B", .{v.len}),
            .overlong => |v| try std.fmt.allocPrint(a, "overlong {d}", .{v}),
        };
        try self.lines.append(a, s);
    }
    fn count(self: *const Rec, prefix: []const u8) usize {
        var n: usize = 0;
        for (self.lines.items) |l| if (std.mem.startsWith(u8, l, prefix)) {
            n += 1;
        };
        return n;
    }
    fn has(self: *const Rec, want: []const u8) bool {
        for (self.lines.items) |l| if (std.mem.eql(u8, l, want)) return true;
        return false;
    }
};

fn parseAll(kind: agents.Kind, bytes: []const u8, chunk: usize, max_line: usize) !Rec {
    var rec = Rec.init();
    errdefer rec.deinit();
    var p = try agents.Parser.init(t.allocator, agents.protocolOf(kind), max_line);
    defer p.deinit();
    var i: usize = 0;
    while (i < bytes.len) : (i += chunk) try p.feed(bytes[i..@min(bytes.len, i + chunk)], &rec);
    try p.finish(&rec);
    return rec;
}

// ---- argv / env / home files ------------------------------------------------

fn expectArgv(want: []const []const u8, got: []const []const u8) !void {
    try t.expectEqual(want.len, got.len);
    for (want, got) |w, g| try t.expectEqualStrings(w, g);
}

test "claude argv: first turn and resume" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const paths: agents.Paths = .{ .bin = "/opt/claude", .home = "/home/agent" };
    try expectArgv(&.{
        "/opt/claude",       "-p",   "--output-format", "stream-json", "--verbose",
        "--setting-sources", "user", "--strict-mcp-config", "--add-dir", ".",
        "--permission-mode", "dontAsk", "--allowedTools", "Bash,Edit,Write,Read,NotebookEdit,WebFetch,WebSearch",
        "--",                "-fix the tests",
    }, try agents.argv(a, .{ .kind = .claude, .prompt = "-fix the tests" }, paths));
    try expectArgv(&.{
        "/opt/claude",       "-p",      "--output-format",  "stream-json", "--verbose", "--include-partial-messages",
        "--setting-sources", "user",    "--strict-mcp-config", "--add-dir", ".",
        "--permission-mode", "dontAsk", "--allowedTools",   "Bash",        "--resume",  "3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa",
        "--model",           "sonnet",  "--max-turns",      "8",           "--effort",  "low",
        "--",                "continue",
    }, try agents.argv(a, .{
        .kind = .claude,
        .prompt = "continue",
        .session = "3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa",
        .model = "sonnet",
        .allowed_tools = &.{"Bash"},
        .max_turns = 8,
        .partial = true,
        .extra_args = &.{ "--effort", "low" },
    }, paths));
    // An empty allowlist passes no --allowedTools (dontAsk then denies every prompting tool).
    const none = try agents.argv(a, .{ .kind = .claude, .prompt = "x", .allowed_tools = &.{} }, paths);
    for (none) |s| try t.expect(!std.mem.eql(u8, s, "--allowedTools"));
    // Never the root-refused bypass flags.
    for (none) |s| {
        try t.expect(std.mem.indexOf(u8, s, "dangerously") == null);
        try t.expect(!std.mem.eql(u8, s, "bypassPermissions"));
    }
}

test "codex argv: exec and exec resume" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const paths: agents.Paths = .{ .bin = "/opt/codex", .home = "/home/agent" };
    try expectArgv(&.{
        "/opt/codex", "exec", "--json", "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check", "--", "look around",
    }, try agents.argv(a, .{ .kind = .codex, .prompt = "look around", .sandboxed = true, .max_turns = 3, .allowed_tools = &.{"Bash"} }, paths));
    try expectArgv(&.{
        "/opt/codex",   "exec", "resume", "--json", "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check",
        "-m",           "gpt-5", "-c",    "x=1",    "01a22db4-bbd3-7e61-a243-337582b0bb19",          "--",
        "-continue",
    }, try agents.argv(a, .{
        .kind = .codex,
        .prompt = "-continue",
        .sandboxed = true,
        .session = "01a22db4-bbd3-7e61-a243-337582b0bb19",
        .model = "gpt-5",
        .extra_args = &.{ "-c", "x=1" },
    }, paths));
}

test "codex argv: not sandboxed keeps codex's own sandbox, on exec and resume" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const paths: agents.Paths = .{ .bin = "/opt/codex", .home = "/h" };
    try expectArgv(&.{
        "/opt/codex", "exec", "--json", "-c", "sandbox_mode=\"workspace-write\"", "-c", "approval_policy=\"never\"", "--skip-git-repo-check", "--", "hi",
    }, try agents.argv(a, .{ .kind = .codex, .prompt = "hi" }, paths));
    const r = try agents.argv(a, .{ .kind = .codex, .prompt = "hi", .session = "abc" }, paths);
    try t.expectEqualStrings("resume", r[2]);
    for (r) |s| try t.expect(std.mem.indexOf(u8, s, "dangerously") == null);
    try t.expectEqualStrings("sandbox_mode=\"workspace-write\"", r[5]);
}

test "a prompt of exactly '-' is never read from stdin" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]agents.Kind{ .claude, .codex }) |k| {
        for ([_]?[]const u8{ null, "abc" }) |sess| {
            const v = try agents.argv(a, .{ .kind = k, .prompt = "-", .session = sess }, .{ .bin = "b", .home = "/h" });
            try t.expectEqualStrings("--", v[v.len - 2]);
            try t.expectEqualStrings(" -", v[v.len - 1]);
            for (v) |s| try t.expect(!std.mem.eql(u8, s, "-"));
        }
        const w = try agents.argv(a, .{ .kind = k, .prompt = "--" }, .{ .bin = "b", .home = "/h" });
        try t.expectEqualStrings("--", w[w.len - 1]); // only the lone "-" is special
    }
}

test "prompt_stdin: claude drops the prompt argument, codex reads '-'" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/h" };
    const big = "secret prompt text";
    for ([_]?[]const u8{ null, "abc" }) |sess| {
        const c = try agents.argv(a, .{ .kind = .claude, .prompt = big, .session = sess, .prompt_stdin = true }, p);
        for (c) |s| {
            try t.expect(!std.mem.eql(u8, s, big));
            try t.expect(!std.mem.eql(u8, s, "--"));
        }
        try t.expectEqualStrings("-p", c[1]);
        const x = try agents.argv(a, .{ .kind = .codex, .prompt = big, .session = sess, .prompt_stdin = true }, p);
        try t.expectEqualStrings("--", x[x.len - 2]);
        try t.expectEqualStrings("-", x[x.len - 1]);
        for (x) |s| try t.expect(!std.mem.eql(u8, s, big));
    }
}

test "extra_args may not disable session persistence" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/h" };
    for ([_][]const u8{ "--ephemeral", "--no-session-persistence", "--ephemeral=true" }) |bad| {
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = .codex, .prompt = "x", .extra_args = &.{bad} }, p));
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = .claude, .prompt = "x", .extra_args = &.{ "--effort", bad } }, p));
    }
    _ = try agents.argv(a, .{ .kind = .codex, .prompt = "x", .extra_args = &.{"--ephemeralx"} }, p);
}

test "credential env vars are marked secret, others are not" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/h" };
    const cases = [_]struct { k: agents.Kind, c: agents.Creds, name: []const u8 }{
        .{ .k = .claude, .c = .{ .api_key = "s1" }, .name = "ANTHROPIC_API_KEY" },
        .{ .k = .claude, .c = .{ .oauth_token = "s2" }, .name = "CLAUDE_CODE_OAUTH_TOKEN" },
        .{ .k = .codex, .c = .{ .api_key = "s3" }, .name = "OPENAI_API_KEY" },
    };
    for (cases) |cs| {
        const vars = try agents.env(a, .{ .kind = cs.k, .prompt = "x", .base_url = "http://u" }, p, cs.c);
        var found = false;
        for (vars) |v| {
            if (std.mem.eql(u8, v.name, cs.name)) {
                found = true;
                try t.expect(v.secret);
            } else try t.expect(!v.secret);
        }
        try t.expect(found);
    }
}

fn nested(a: std.mem.Allocator, depth: usize) ![]const u8 {
    var s: std.ArrayList(u8) = .empty;
    for (0..depth) |_| try s.appendSlice(a, "{\"a\":");
    try s.append(a, '1');
    for (0..depth) |_| try s.append(a, '}');
    return s.items;
}

test "deeply nested tool input is truncated, never re-serialised past the limit" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]usize{ 63, 300, 10_000 }) |depth| {
        const deep = try nested(a, depth);
        // claude: tool_use input, and a tool_result whose content is an object.
        const cl = try std.fmt.allocPrint(a,
            \\{{"type":"assistant","message":{{"content":[{{"type":"tool_use","id":"t1","name":"Bash","input":{s}}}]}}}}
            \\{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"t1","content":{s}}}]}}}}
            \\
        , .{ deep, deep });
        var r = try parseAll(.claude, cl, 977, agents.default_max_line);
        defer r.deinit();
        try t.expectEqual(@as(usize, 2), r.lines.items.len);
        if (depth > agents.json.max_depth) {
            try t.expectEqualStrings("tool_use t1 Bash " ++ agents.json.too_deep, r.lines.items[0]);
            try t.expectEqualStrings(std.fmt.comptimePrint("tool_result t1 err=false {d}B", .{agents.json.too_deep.len}), r.lines.items[1]);
        } else {
            try t.expect(std.mem.endsWith(u8, r.lines.items[0], deep));
        }
        // codex: a non-command item is re-serialised on start and on completion.
        const cx = try std.fmt.allocPrint(a,
            \\{{"type":"item.started","item":{{"id":"i1","type":"mcp_tool_call","arguments":{s}}}}}
            \\{{"type":"item.completed","item":{{"id":"i1","type":"mcp_tool_call","result":{s},"status":"completed"}}}}
            \\
        , .{ deep, deep });
        var x = try parseAll(.codex, cx, 977, agents.default_max_line);
        defer x.deinit();
        try t.expectEqual(@as(usize, 2), x.lines.items.len);
        if (depth > agents.json.max_depth) {
            try t.expectEqualStrings("tool_use i1 mcp_tool_call " ++ agents.json.too_deep, x.lines.items[0]);
            try t.expectEqualStrings(std.fmt.comptimePrint("tool_result i1 err=false {d}B", .{agents.json.too_deep.len}), x.lines.items[1]);
        }
    }
    // Deep arrays too, through the shared helper.
    const arr = "[" ** 300 ++ "]" ** 300;
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, arr, .{});
    try t.expectEqualStrings(agents.json.too_deep, try agents.json.stringify(a, v));
}

test "argv rejects bad specs" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/h" };
    for ([_]agents.Kind{ .claude, .codex }) |k| {
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = k, .prompt = "" }, p));
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = k, .prompt = "a\x00b" }, p));
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = k, .prompt = "x", .session = "--last" }, p));
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = k, .prompt = "x", .session = "" }, p));
        try t.expectError(error.InvalidSpec, agents.argv(a, .{ .kind = k, .prompt = "x", .extra_args = &.{"a\x00"} }, p));
    }
}

fn envGet(vars: []const agents.EnvVar, name: []const u8) ?[]const u8 {
    for (vars) |v| if (std.mem.eql(u8, v.name, name)) return v.value;
    return null;
}

test "env: credentials and quiet flags per CLI" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/home/ag" };
    const c = try agents.env(a, .{ .kind = .claude, .prompt = "x", .base_url = "http://127.0.0.1:9" }, p, .{ .api_key = "sk-ant-x" });
    try t.expectEqualStrings("/home/ag", envGet(c, "HOME").?);
    try t.expectEqualStrings("/home/ag/.claude", envGet(c, "CLAUDE_CONFIG_DIR").?);
    try t.expectEqualStrings("sk-ant-x", envGet(c, "ANTHROPIC_API_KEY").?);
    try t.expectEqualStrings("http://127.0.0.1:9", envGet(c, "ANTHROPIC_BASE_URL").?);
    try t.expectEqualStrings("1", envGet(c, "DISABLE_AUTOUPDATER").?);
    try t.expectEqualStrings("1", envGet(c, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").?);
    // d5-mcp r1: the workspace CLAUDE.md loads under --setting-sources user.
    try t.expectEqualStrings("1", envGet(c, "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD").?);
    try t.expect(envGet(c, "PATH") == null);
    const o = try agents.env(a, .{ .kind = .claude, .prompt = "x" }, p, .{ .oauth_token = "tok" });
    try t.expectEqualStrings("tok", envGet(o, "CLAUDE_CODE_OAUTH_TOKEN").?);
    try t.expect(envGet(o, "ANTHROPIC_API_KEY") == null);
    try t.expect(envGet(o, "ANTHROPIC_BASE_URL") == null);
    try t.expectError(error.CredsMismatch, agents.env(a, .{ .kind = .claude, .prompt = "x" }, p, .{ .codex_auth_json = "{}" }));

    const x = try agents.env(a, .{ .kind = .codex, .prompt = "x" }, p, .{ .api_key = "sk-x" });
    try t.expectEqualStrings("/home/ag/.codex", envGet(x, "CODEX_HOME").?);
    try t.expectEqualStrings("sk-x", envGet(x, "OPENAI_API_KEY").?);
    try t.expectError(error.CredsMismatch, agents.env(a, .{ .kind = .codex, .prompt = "x" }, p, .{ .oauth_token = "t" }));
    const n = try agents.env(a, .{ .kind = .codex, .prompt = "x" }, p, .none);
    try t.expect(envGet(n, "OPENAI_API_KEY") == null);
}

test "homeFiles: codex config.toml disables plugins, escapes values, auth.json is secret" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try agents.homeFiles(a, .{ .kind = .codex, .prompt = "x", .base_url = "http://h:1/v1\"\n[x]" }, .{ .api_key = "sk-SECRET" });
    try t.expectEqual(@as(usize, 1), f.len);
    try t.expectEqualStrings(".codex/config.toml", f[0].path);
    try t.expect(!f[0].secret);
    const toml = f[0].contents;
    try t.expect(std.mem.indexOf(u8, toml, "[features]\nplugins = false\n") != null);
    try t.expect(std.mem.indexOf(u8, toml, "model_provider = \"pelican\"\n") != null);
    try t.expect(std.mem.indexOf(u8, toml, "base_url = \"http://h:1/v1\\\"\\n[x]\"\n") != null);
    try t.expect(std.mem.indexOf(u8, toml, "env_key = \"OPENAI_API_KEY\"") != null);
    try t.expect(std.mem.indexOf(u8, toml, "sk-SECRET") == null); // the key stays in env only

    const g = try agents.homeFiles(a, .{ .kind = .codex, .prompt = "x" }, .{ .codex_auth_json = "{\"tokens\":{}}" });
    try t.expectEqual(@as(usize, 2), g.len);
    try t.expect(std.mem.indexOf(u8, g[0].contents, "model_provider") == null);
    try t.expectEqualStrings(".codex/auth.json", g[1].path);
    try t.expect(g[1].secret);
    try t.expectError(error.CredsMismatch, agents.homeFiles(a, .{ .kind = .codex, .prompt = "x", .base_url = "http://h" }, .{ .codex_auth_json = "{}" }));

    const c = try agents.homeFiles(a, .{ .kind = .claude, .prompt = "x" }, .{ .api_key = "sk-secret" });
    try t.expectEqual(@as(usize, 1), c.len);
    try t.expectEqualStrings(".claude/settings.json", c[0].path);
    try t.expect(std.mem.indexOf(u8, c[0].contents, "sk-secret") == null);
    const parsed = try std.json.parseFromSlice(std.json.Value, t.allocator, c[0].contents, .{});
    defer parsed.deinit();
    try t.expectEqual(@as(i64, 3650), parsed.value.object.get("cleanupPeriodDays").?.integer);
}

test "plan bundles argv, env and files" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const pl = try agents.plan(arena.allocator(), .{ .kind = .codex, .prompt = "hi", .session = "abc" }, .{ .bin = "/c", .home = "/h" }, .{ .api_key = "k" });
    try t.expectEqualStrings("resume", pl.argv[2]);
    try t.expectEqualStrings("k", envGet(pl.env, "OPENAI_API_KEY").?);
    try t.expectEqual(@as(usize, 1), pl.files.len);
}

test "tomlString escapes control characters" {
    const s = try agents.tomlString(t.allocator, "a\x01\x7f\\b");
    defer t.allocator.free(s);
    try t.expectEqualStrings("\"a\\u0001\\u007f\\\\b\"", s);
}

// ---- parser on recorded fixtures ---------------------------------------------

test "claude fixture: turn with a Bash tool call" {
    var r = try parseAll(.claude, @embedFile("testdata/claude_turn.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("session 3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa", r.lines.items[0]);
    try t.expect(r.has("tool_use toolu_1796063081251 Bash {\"command\":\"ls -la && git status --short 2>&1 | head -5\",\"description\":\"List files\"}"));
    try t.expectEqual(@as(usize, 1), r.count("tool_result toolu_1796063081251 err=false"));
    try t.expectEqual(@as(usize, 2), r.count("text Looking at the repository layout"));
    try t.expect(r.has("usage in=200 out=100 cr=0 cw=0 cost=0.0028"));
    try t.expectEqualStrings("result ok=true Looking at the repository layout ", r.lines.items[r.lines.items.len - 1]);
    try t.expectEqual(@as(usize, 0), r.count("unknown"));
}

test "claude fixture: resume keeps the session id" {
    var r = try parseAll(.claude, @embedFile("testdata/claude_resume.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("session 3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa", r.lines.items[0]);
    try t.expectEqual(@as(usize, 1), r.count("result ok=true"));
}

test "claude fixture: partial messages stream text deltas" {
    var r = try parseAll(.claude, @embedFile("testdata/claude_partial.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expect(r.count("delta ") >= 5);
    try t.expect(r.has("delta Looking "));
    try t.expectEqual(@as(usize, 1), r.count("tool_use "));
    try t.expectEqual(@as(usize, 1), r.count("result ok=true"));
    try t.expectEqual(@as(usize, 0), r.count("unknown"));
}

test "claude fixture: max turns is an error result" {
    var r = try parseAll(.claude, @embedFile("testdata/claude_max_turns.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("result ok=false Reached maximum number of turns (1)", r.lines.items[r.lines.items.len - 1]);
}

test "claude fixture: auth failure retries are notices, no result" {
    var r = try parseAll(.claude, @embedFile("testdata/claude_auth_retry.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expect(r.has("notice api_retry 1/10: authentication_failed"));
    try t.expectEqual(@as(usize, 0), r.count("result"));
}

test "codex fixture: turn with a command" {
    var r = try parseAll(.codex, @embedFile("testdata/codex_turn.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("session 01a22db4-bbd3-7e61-a243-337582b0bb19", r.lines.items[0]);
    try t.expectEqual(@as(usize, 1), r.count("notice Model metadata"));
    try t.expect(r.has("tool_use item_2 command_execution {\"command\":\"/usr/bin/bash -lc 'ls -la && git status --short 2>&1 | head -5'\"}"));
    try t.expectEqual(@as(usize, 1), r.count("tool_result item_2 err=false"));
    try t.expectEqual(@as(usize, 2), r.count("text Looking"));
    try t.expect(r.has("usage in=200 out=100 cr=0 cw=0 cost=null"));
    // codex's turn.completed has no text: the result carries the last message.
    try t.expectEqualStrings("result ok=true Looking at the repository layout ", r.lines.items[r.lines.items.len - 1]);
    try t.expectEqual(@as(usize, 0), r.count("unknown"));
}

test "result message: an empty successful result takes the last text; errors and claude's text stay" {
    var r = try parseAll(.codex, "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"first\"}}\n" ++
        "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"final answer\"}}\n" ++
        "{\"type\":\"turn.completed\"}\n", 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("result ok=true final answer", r.lines.items[r.lines.items.len - 1]);
    var f = try parseAll(.codex, "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"x\"}}\n" ++
        "{\"type\":\"turn.failed\",\"error\":{\"message\":\"boom\"}}\n", 1 << 20, agents.default_max_line);
    defer f.deinit();
    try t.expectEqualStrings("result ok=false boom", f.lines.items[f.lines.items.len - 1]);
    var n = try parseAll(.codex, "{\"type\":\"turn.completed\"}\n", 1 << 20, agents.default_max_line);
    defer n.deinit();
    try t.expectEqualStrings("result ok=true ", n.lines.items[n.lines.items.len - 1]);
}

test "jf2-author r1: codex's result fallback is cut at a UTF-8 boundary" {
    const a = t.allocator;
    const fill = try a.alloc(u8, agents.max_last_text - 1);
    defer a.free(fill);
    @memset(fill, 'a');
    // 'a' x (max-1) then "é" (2 bytes): a byte cut would split it.
    const input = try std.fmt.allocPrint(a, "{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"{s}\\u00e9\"}}}}\n{{\"type\":\"turn.completed\"}}\n", .{fill});
    defer a.free(input);
    var r = try parseAll(.codex, input, 4 << 20, agents.default_max_line);
    defer r.deinit();
    const last = r.lines.items[r.lines.items.len - 1];
    try t.expect(std.mem.startsWith(u8, last, "result ok=true aaa"));
    try t.expect(std.unicode.utf8ValidateSlice(last));
    try t.expectEqual("result ok=true ".len + agents.max_last_text - 1, last.len);
}

test "tool_use input is always a JSON object" {
    var r = try parseAll(.claude, "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"X\",\"input\":\"s\"}]}}\n", 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expect(r.has("tool_use t X {\"value\":\"s\"}"));
}

test "codex fixture: resume and auth failure" {
    var r = try parseAll(.codex, @embedFile("testdata/codex_resume.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("session 01a22db4-bbd3-7e61-a243-337582b0bb19", r.lines.items[0]);
    try t.expect(r.has("usage in=300 out=150 cr=0 cw=0 cost=null"));
    var f = try parseAll(.codex, @embedFile("testdata/codex_auth_failed.jsonl"), 1 << 20, agents.default_max_line);
    defer f.deinit();
    try t.expectEqual(@as(usize, 3), f.count("notice ")); // model-metadata item + 2 error lines
    try t.expectEqualStrings(
        "result ok=false unexpected status 401 Unauthorized: invalid x-api-key, url: http://127.0.0.1:18798/v1/responses",
        f.lines.items[f.lines.items.len - 1],
    );
}

test "parser: every chunk size gives the same events" {
    const fixtures = [_]struct { k: agents.Kind, b: []const u8 }{
        .{ .k = .claude, .b = @embedFile("testdata/claude_turn.jsonl") },
        .{ .k = .codex, .b = @embedFile("testdata/codex_turn.jsonl") },
    };
    for (fixtures) |fx| {
        var whole = try parseAll(fx.k, fx.b, fx.b.len, agents.default_max_line);
        defer whole.deinit();
        for ([_]usize{ 1, 2, 3, 7, 64, 333, 4096 }) |n| {
            var r = try parseAll(fx.k, fx.b, n, agents.default_max_line);
            defer r.deinit();
            try t.expectEqual(whole.lines.items.len, r.lines.items.len);
            for (whole.lines.items, r.lines.items) |x, y| try t.expectEqualStrings(x, y);
        }
    }
}

// ---- parser robustness ---------------------------------------------------------

test "parser: overlong lines are dropped and reported, the next line still parses" {
    const big = "{\"type\":\"thread.started\",\"thread_id\":\"" ++ ("x" ** 200) ++ "\"}\n";
    const input = big ++ "{\"type\":\"thread.started\",\"thread_id\":\"t1\"}\n" ++ big[0..100];
    for ([_]usize{ 1, 5, 1000 }) |chunk| {
        var r = try parseAll(.codex, input, chunk, 64);
        defer r.deinit();
        try t.expectEqual(@as(usize, 3), r.lines.items.len);
        try t.expectEqualStrings("overlong 240", r.lines.items[0]);
        try t.expectEqualStrings("session t1", r.lines.items[1]);
        try t.expectEqualStrings("overlong 100", r.lines.items[2]);
    }
}

test "parser: malformed and odd lines become unknown, blank lines nothing" {
    const input =
        "not json\n" ++
        "\n   \r\n" ++
        "[1,2,3]\n" ++
        "{\"type\":5}\n" ++
        "{\"no_type\":true}\n" ++
        "{\"type\":\"assistant\",\"message\":7}\n" ++
        "{\"type\":\"assistant\",\"message\":{\"content\":[1,null,{\"type\":\"tool_use\"}]}}\n" ++
        "{\"type\":\"result\",\"usage\":{\"input_tokens\":-5,\"output_tokens\":1.5},\"total_cost_usd\":\"x\"}\n" ++
        "{\"type\":\"user\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"content\":[{\"type\":\"text\",\"text\":\"a\"},{\"type\":\"text\",\"text\":\"b\"}],\"is_error\":true}]}}\n" ++
        "{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"s\",\"session_id\":\"s2\"}\r\n" ++
        "{\"type\":\"x\"" ++ "\xff\xfe\n" ++
        "{\"type\":\"stream_event\"}";
    var r = try parseAll(.claude, input, 3, 1024);
    defer r.deinit();
    const want = [_][]const u8{
        "unknown 8B",
        "unknown 7B",
        "unknown 10B",
        "unknown 16B",
        "unknown 32B",
        "tool_use   {}",
        "usage in=0 out=0 cr=0 cw=0 cost=null",
        "result ok=false error",
        "tool_result  err=true 3B",
        "session s2",
        "unknown 13B",
        "unknown 23B",
    };
    try t.expectEqual(want.len, r.lines.items.len);
    for (want, r.lines.items) |w, g| try t.expectEqualStrings(w, g);
}

test "parser: deep nesting and random bytes never panic, memory stays bounded" {
    var p = try agents.Parser.init(t.allocator, .claude_stream_json, 64 * 1024);
    defer p.deinit();
    var rec = Rec.init();
    defer rec.deinit();
    const deep = "[" ** 30000 ++ "]" ** 30000 ++ "\n";
    try p.feed(deep, &rec);
    const deep_obj = "{\"a\":" ** 5000 ++ "1" ++ "}" ** 5000 ++ "\n";
    try p.feed(deep_obj, &rec);
    var prng = std.Random.DefaultPrng.init(0xa2);
    const rnd = prng.random();
    var buf: [4096]u8 = undefined;
    const alphabet = "{}[]\":,\\ntrufalse0123456789.-eE \n\"type\"\"result\"\"item\"";
    for (0..400) |_| {
        const n = rnd.uintLessThan(usize, buf.len);
        for (buf[0..n]) |*c| c.* = if (rnd.boolean()) alphabet[rnd.uintLessThan(usize, alphabet.len)] else rnd.int(u8);
        try p.feed(buf[0..n], &rec);
    }
    // Same for codex, with valid-looking prefixes.
    var q = try agents.Parser.init(t.allocator, .codex_jsonl, 512);
    defer q.deinit();
    const pre = [_][]const u8{ "{\"type\":\"item.completed\",\"item\":", "{\"type\":\"turn.completed\",\"usage\":", "{\"type\":\"turn.failed\",\"error\":", "{\"type\":\"item.started\",\"item\":{\"type\":\"command_execution\",\"command\":" };
    for (0..400) |i| {
        try q.feed(pre[i % pre.len], &rec);
        const n = rnd.uintLessThan(usize, 600);
        for (buf[0..n]) |*c| c.* = alphabet[rnd.uintLessThan(usize, alphabet.len)];
        try q.feed(buf[0..n], &rec);
        try q.feed("\n", &rec);
    }
    try p.finish(&rec);
    try q.finish(&rec);
    try t.expect(rec.lines.items.len > 0);
    try t.expect(p.buf.len == 64 * 1024 and q.buf.len == 512);
}

test "parser: a sink error stops feeding and is returned" {
    const Stop = struct {
        n: usize = 0,
        pub fn event(self: *@This(), e: agents.Event) !void {
            _ = e;
            self.n += 1;
            return error.Stop;
        }
    };
    var p = try agents.Parser.init(t.allocator, .codex_jsonl, 1024);
    defer p.deinit();
    var s: Stop = .{};
    try t.expectError(error.Stop, p.feed("{\"type\":\"error\",\"message\":\"a\"}\n{\"type\":\"error\",\"message\":\"b\"}\n", &s));
    try t.expectEqual(@as(usize, 1), s.n);
}

// ---- dx-harness: adapters, placeholders, pelican-jsonl, text ---------------

test "adapter: placeholders expand whole-token and inside a token; unset session drops the token" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const A = agents.adapter;
    const v: A.Vars = .{ .prompt = "fix it", .model = "m1", .home = "/home/agent" };
    const got = try A.expand(a, &.{ "--prompt", "{prompt}", "--resume={session}", "--model={model}", "{home}/x", "{{lit}", "{workspace}" }, v);
    try t.expectEqual(@as(usize, 6), got.len);
    try t.expectEqualStrings("fix it", got[1]);
    try t.expectEqualStrings("--model=m1", got[2]);
    try t.expectEqualStrings("/home/agent/x", got[3]);
    try t.expectEqualStrings("{lit}", got[4]);
    try t.expectEqualStrings("/workspace", got[5]);
    try t.expectError(error.InvalidSpec, A.expand(a, &.{"{prompt_file}"}, v));
    try t.expectError(error.InvalidSpec, A.expand(a, &.{"{nope}"}, v));
    try t.expectError(error.InvalidSpec, A.expand(a, &.{"{prompt"}, v));
    try t.expect(A.badPlaceholder("{prompt}", .stdin) != null);
    try t.expect(A.badPlaceholder("x{prompt_file}", .file) == null);
    try t.expect(A.badPlaceholder("{{prompt}", .stdin) == null);
    try t.expect(A.validName("aider-2") and !A.validName("creds") and !A.validName("2x") and !A.validName("A"));
    try t.expectEqual(A.Protocol.pelican_jsonl, A.Protocol.parse("pelican-jsonl").?);
    try t.expect(A.Protocol.parse("pelican_jsonl") == null);
    try t.expectEqualStrings("s/id", A.SessionIdFrom.parse("file:s/id").?.file);
    try t.expect(A.SessionIdFrom.parse("file:../x") == null);
}

test "adapter: planFor a generic adapter; built-ins are byte-identical to plan" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ad: agents.Adapter = .{
        .name = "aider",
        .command = "/opt/aider",
        .args = &.{ "--message-file", "{prompt_file}" },
        .resume_args = &.{ "--resume", "{session}", "--message-file", "{prompt_file}" },
        .env = &.{"AIDER_ANALYTICS=false"},
        .prompt = .file,
        .key_env = "OPENAI_API_KEY",
        .base_url_env = "OPENAI_API_BASE",
    };
    const paths: agents.Paths = .{ .bin = "/opt/pelican/agents/aider/aider", .home = "/home/agent" };
    const p1 = try agents.planFor(a, &ad, .{ .kind = .claude, .prompt = "hi" }, paths, .none);
    try t.expectEqual(@as(usize, 3), p1.argv.len);
    try t.expectEqualStrings(paths.bin, p1.argv[0]);
    try t.expectEqualStrings("/home/agent/.pelican/prompt", p1.argv[2]);
    try t.expectEqualStrings("HOME", p1.env[0].name);
    try t.expectEqualStrings("AIDER_ANALYTICS", p1.env[1].name);
    try t.expectEqual(@as(usize, 0), p1.files.len);
    const p2 = try agents.planFor(a, &ad, .{ .kind = .claude, .prompt = "hi", .session = "s-1", .base_url = "http://127.0.0.1:3129/openai/v1" }, paths, .{ .api_key = "tok" });
    try t.expectEqualStrings("s-1", p2.argv[2]);
    try t.expect(p2.env[2].secret and std.mem.eql(u8, p2.env[2].value, "tok"));
    try t.expectEqualStrings("OPENAI_API_BASE", p2.env[3].name);
    try t.expectError(error.InvalidSpec, agents.planFor(a, &ad, .{ .kind = .claude, .prompt = "hi", .session = "-x" }, paths, .none));
    // argv mode: "-" is sent as " -", like the built-ins.
    const ad2: agents.Adapter = .{ .name = "s", .args = &.{"{prompt}"} };
    try t.expectEqualStrings(" -", (try agents.planFor(a, &ad2, .{ .kind = .claude, .prompt = "-" }, paths, .none)).argv[1]);
    // Built-ins: the same argv/env/files as v0.2's plan.
    inline for (.{ agents.Kind.claude, agents.Kind.codex }) |k| {
        const spec: agents.TurnSpec = .{ .kind = k, .prompt = "p", .session = "abc", .model = "m", .partial = true, .base_url = "http://x" };
        const want = try agents.plan(a, spec, paths, .{ .api_key = "k" });
        const b = agents.adapter.builtinAdapter(k);
        const got = try agents.planFor(a, &b, spec, paths, .{ .api_key = "k" });
        try t.expectEqual(want.argv.len, got.argv.len);
        for (want.argv, got.argv) |x, y| try t.expectEqualStrings(x, y);
        try t.expectEqual(want.env.len, got.env.len);
        for (want.env, got.env) |x, y| try t.expectEqualStrings(x.value, y.value);
        try t.expectEqual(want.files.len, got.files.len);
    }
}

fn parseProto(proto: agents.Protocol, bytes: []const u8, chunk: usize, max_line: usize) !Rec {
    var rec = Rec.init();
    errdefer rec.deinit();
    var p = try agents.Parser.init(t.allocator, proto, max_line);
    defer p.deinit();
    var i: usize = 0;
    while (i < bytes.len) : (i += chunk) try p.feed(bytes[i..@min(bytes.len, i + chunk)], &rec);
    try p.finish(&rec);
    return rec;
}

test "pelican-jsonl v1: every type maps; unknown and malformed lines are .unknown" {
    const in =
        \\{"t":"hello","pelican":1,"harness":{"name":"x"}}
        \\{"t":"session","id":"s-1"}
        \\{"t":"text","text":"he","delta":true}
        \\{"t":"text","text":"hello"}
        \\{"t":"tool_use","id":"u1","name":"Bash","input":{"command":"ls"}}
        \\{"t":"tool_use","id":"u2","name":"x","input":"bare"}
        \\{"t":"tool_result","id":"u1","output":"a\nb","is_error":true}
        \\{"t":"tool_result","id":"u2","output":{"k":1}}
        \\{"t":"usage","input_tokens":10,"output_tokens":3,"cache_read":2,"cost_usd":0.5}
        \\{"t":"notice","message":"retrying"}
        \\{"t":"progress","data":{"pct":50}}
        \\{"t":"what"}
        \\not json
        \\{"t":"session"}
        \\{"t":"result","ok":true,"message":"done"}
        \\
    ;
    inline for (.{ 1, 7, in.len }) |chunk| {
        var r = try parseProto(.pelican_jsonl, in, chunk, 4096);
        defer r.deinit();
        try t.expect(r.has("session s-1"));
        try t.expect(r.has("delta he"));
        try t.expect(r.has("text hello"));
        try t.expect(r.has("tool_use u1 Bash {\"command\":\"ls\"}"));
        try t.expect(r.has("tool_use u2 x {\"value\":\"bare\"}"));
        try t.expect(r.has("tool_result u1 err=true 3B"));
        try t.expect(r.has("tool_result u2 err=false 7B"));
        try t.expect(r.has("usage in=10 out=3 cr=2 cw=0 cost=0.5"));
        try t.expect(r.has("notice retrying"));
        try t.expect(r.has("progress {\"pct\":50}"));
        try t.expectEqual(@as(usize, 3), r.count("unknown"));
        try t.expect(r.has("result ok=true done"));
    }
    var v2 = try parseProto(.pelican_jsonl, "{\"t\":\"hello\",\"pelican\":2}\n", 64, 4096);
    defer v2.deinit();
    try t.expectEqual(@as(usize, 1), v2.count("result ok=false"));
    // An empty successful result carries the last text, as for the built-ins.
    var e = try parseProto(.pelican_jsonl, "{\"t\":\"text\",\"text\":\"final\"}\n{\"t\":\"result\",\"ok\":true}\n", 64, 4096);
    defer e.deinit();
    try t.expect(e.has("result ok=true final"));
}

test "text protocol: lines are deltas; the exit result holds the stdout tail" {
    var r = Rec.init();
    defer r.deinit();
    var p = try agents.Parser.init(t.allocator, .text, 64);
    defer p.deinit();
    try p.feed("line one\n\nline", &r);
    try p.feed(" two", &r);
    try p.finish(&r);
    try t.expect(r.has("delta line one\n"));
    try t.expect(r.has("delta \n"));
    try t.expect(r.has("delta line two\n"));
    const ok = p.exitResult(0);
    try t.expect(ok.ok);
    try t.expectEqualStrings("line one\n\nline two", ok.message);
    try t.expect(!p.exitResult(3).ok);
    // Bounded: only the last 64 KiB stay; overlong lines are dropped.
    var big = Rec.init();
    defer big.deinit();
    var q = try agents.Parser.init(t.allocator, .text, 256 * 1024);
    defer q.deinit();
    const chunk = try t.allocator.alloc(u8, 40 * 1024);
    defer t.allocator.free(chunk);
    @memset(chunk, 'a');
    try q.feed(chunk, &big);
    try q.feed("\n", &big);
    try q.feed(chunk, &big);
    try q.feed("\nEND\n", &big);
    const m = q.exitResult(0).message;
    try t.expect(m.len <= agents.max_last_text);
    try t.expect(std.mem.endsWith(u8, m, "END"));
    var ol = try parseProto(.text, "0123456789abcdef-too-long\nok\n", 64, 8);
    defer ol.deinit();
    try t.expect(ol.has("overlong 25"));
    try t.expect(ol.has("delta ok\n"));
}

test "Kind.parse" {
    try t.expectEqual(agents.Kind.codex, agents.Kind.parse("codex").?);
    try t.expect(agents.Kind.parse("gemini") == null);
}

test "fork_session (d5-fork): claude --resume <id> --fork-session, codex exec fork <id>" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const paths: agents.Paths = .{ .bin = "/opt/x", .home = "/home/agent" };
    const cl = try agents.argv(a, .{ .kind = .claude, .prompt = "go", .session = "s-1", .fork_session = true }, paths);
    var at: ?usize = null;
    for (cl, 0..) |x, i| if (std.mem.eql(u8, x, "--resume")) {
        at = i;
    };
    try t.expectEqualStrings("s-1", cl[at.? + 1]);
    try t.expectEqualStrings("--fork-session", cl[at.? + 2]);
    try expectArgv(&.{ "/opt/x", "exec", "fork", "--json", "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check", "t-1", "--", "go" }, try agents.argv(a, .{ .kind = .codex, .prompt = "go", .sandboxed = true, .session = "t-1", .fork_session = true }, paths));
    // Without a session there is nothing to fork: a fresh first turn.
    const fresh = try agents.argv(a, .{ .kind = .claude, .prompt = "go", .fork_session = true }, paths);
    for (fresh) |x| try t.expect(!std.mem.eql(u8, x, "--fork-session"));
}
