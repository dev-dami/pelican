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

fn parseAll(bytes: []const u8, chunk: usize, max_line: usize) !Rec {
    var rec = Rec.init();
    errdefer rec.deinit();
    var p = try agents.Parser.init(t.allocator, max_line);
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
    }, try agents.argv(a, .{ .prompt = "-fix the tests" }, paths));
    try expectArgv(&.{
        "/opt/claude",       "-p",      "--output-format",  "stream-json", "--verbose", "--include-partial-messages",
        "--setting-sources", "user",    "--strict-mcp-config", "--add-dir", ".",
        "--permission-mode", "dontAsk", "--allowedTools",   "Bash",        "--resume",  "3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa",
        "--model",           "sonnet",  "--max-turns",      "8",
        "--",                "continue",
    }, try agents.argv(a, .{
        .prompt = "continue",
        .session = "3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa",
        .model = "sonnet",
        .allowed_tools = &.{"Bash"},
        .max_turns = 8,
        .partial = true,
    }, paths));
    // An empty allowlist passes no --allowedTools (dontAsk then denies every prompting tool).
    const none = try agents.argv(a, .{ .prompt = "x", .allowed_tools = &.{} }, paths);
    for (none) |s| try t.expect(!std.mem.eql(u8, s, "--allowedTools"));
    // Never the root-refused bypass flags.
    for (none) |s| {
        try t.expect(std.mem.indexOf(u8, s, "dangerously") == null);
        try t.expect(!std.mem.eql(u8, s, "bypassPermissions"));
    }
}

test "a prompt of exactly '-' is never read from stdin" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]?[]const u8{ null, "abc" }) |sess| {
        const v = try agents.argv(a, .{ .prompt = "-", .session = sess }, .{ .bin = "b", .home = "/h" });
        try t.expectEqualStrings("--", v[v.len - 2]);
        try t.expectEqualStrings(" -", v[v.len - 1]);
        for (v) |s| try t.expect(!std.mem.eql(u8, s, "-"));
    }
    const w = try agents.argv(a, .{ .prompt = "--" }, .{ .bin = "b", .home = "/h" });
    try t.expectEqualStrings("--", w[w.len - 1]); // only the lone "-" is special
}

test "prompt_stdin drops the prompt argument" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/h" };
    const big = "secret prompt text";
    for ([_]?[]const u8{ null, "abc" }) |sess| {
        const c = try agents.argv(a, .{ .prompt = big, .session = sess, .prompt_stdin = true }, p);
        for (c) |s| {
            try t.expect(!std.mem.eql(u8, s, big));
            try t.expect(!std.mem.eql(u8, s, "--"));
        }
        try t.expectEqualStrings("-p", c[1]);
    }
}

test "credential env vars are marked secret, others are not" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/h" };
    const cases = [_]struct { c: agents.Creds, name: []const u8 }{
        .{ .c = .{ .api_key = "s1" }, .name = "ANTHROPIC_API_KEY" },
        .{ .c = .{ .oauth_token = "s2" }, .name = "CLAUDE_CODE_OAUTH_TOKEN" },
    };
    for (cases) |cs| {
        const vars = try agents.env(a, .{ .prompt = "x", .base_url = "http://u" }, p, cs.c);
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
        var r = try parseAll(cl, 977, agents.default_max_line);
        defer r.deinit();
        try t.expectEqual(@as(usize, 2), r.lines.items.len);
        if (depth > agents.json.max_depth) {
            try t.expectEqualStrings("tool_use t1 Bash " ++ agents.json.too_deep, r.lines.items[0]);
            try t.expectEqualStrings(std.fmt.comptimePrint("tool_result t1 err=false {d}B", .{agents.json.too_deep.len}), r.lines.items[1]);
        } else {
            try t.expect(std.mem.endsWith(u8, r.lines.items[0], deep));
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
    try t.expectError(error.InvalidSpec, agents.argv(a, .{ .prompt = "" }, p));
    try t.expectError(error.InvalidSpec, agents.argv(a, .{ .prompt = "a\x00b" }, p));
    try t.expectError(error.InvalidSpec, agents.argv(a, .{ .prompt = "x", .session = "--last" }, p));
    try t.expectError(error.InvalidSpec, agents.argv(a, .{ .prompt = "x", .session = "" }, p));
    try t.expectError(error.InvalidSpec, agents.argv(a, .{ .prompt = "x", .model = "a\x00" }, p));
}

fn envGet(vars: []const agents.EnvVar, name: []const u8) ?[]const u8 {
    for (vars) |v| if (std.mem.eql(u8, v.name, name)) return v.value;
    return null;
}

test "env: credentials and quiet flags" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p: agents.Paths = .{ .bin = "b", .home = "/home/ag" };
    const c = try agents.env(a, .{ .prompt = "x", .base_url = "http://127.0.0.1:9" }, p, .{ .api_key = "sk-ant-x" });
    try t.expectEqualStrings("/home/ag", envGet(c, "HOME").?);
    try t.expectEqualStrings("/home/ag/.claude", envGet(c, "CLAUDE_CONFIG_DIR").?);
    try t.expectEqualStrings("sk-ant-x", envGet(c, "ANTHROPIC_API_KEY").?);
    try t.expectEqualStrings("http://127.0.0.1:9", envGet(c, "ANTHROPIC_BASE_URL").?);
    try t.expectEqualStrings("1", envGet(c, "DISABLE_AUTOUPDATER").?);
    try t.expectEqualStrings("1", envGet(c, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").?);
    // d5-mcp r1: the workspace CLAUDE.md loads under --setting-sources user.
    try t.expectEqualStrings("1", envGet(c, "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD").?);
    try t.expect(envGet(c, "PATH") == null);
    const o = try agents.env(a, .{ .prompt = "x" }, p, .{ .oauth_token = "tok" });
    try t.expectEqualStrings("tok", envGet(o, "CLAUDE_CODE_OAUTH_TOKEN").?);
    try t.expect(envGet(o, "ANTHROPIC_API_KEY") == null);
    try t.expect(envGet(o, "ANTHROPIC_BASE_URL") == null);
}

test "homeFiles: settings.json keeps transcripts and holds no key" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const c = try agents.claude.homeFiles(arena.allocator());
    try t.expectEqual(@as(usize, 1), c.len);
    try t.expectEqualStrings(".claude/settings.json", c[0].path);
    const parsed = try std.json.parseFromSlice(std.json.Value, t.allocator, c[0].contents, .{});
    defer parsed.deinit();
    try t.expectEqual(@as(i64, 3650), parsed.value.object.get("cleanupPeriodDays").?.integer);
}

test "plan bundles argv, env and files" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const pl = try agents.plan(arena.allocator(), .{ .prompt = "hi", .session = "abc" }, .{ .bin = "/c", .home = "/h" }, .{ .api_key = "k" });
    try t.expectEqualStrings("/c", pl.argv[0]);
    try t.expectEqualStrings("k", envGet(pl.env, "ANTHROPIC_API_KEY").?);
    try t.expectEqual(@as(usize, 1), pl.files.len);
}

// ---- parser on recorded fixtures ---------------------------------------------

test "claude fixture: turn with a Bash tool call" {
    var r = try parseAll(@embedFile("testdata/claude_turn.jsonl"), 1 << 20, agents.default_max_line);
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
    var r = try parseAll(@embedFile("testdata/claude_resume.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("session 3f7a0f1f-9d06-4a2c-a1e0-46ee61418cfa", r.lines.items[0]);
    try t.expectEqual(@as(usize, 1), r.count("result ok=true"));
}

test "claude fixture: partial messages stream text deltas" {
    var r = try parseAll(@embedFile("testdata/claude_partial.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expect(r.count("delta ") >= 5);
    try t.expect(r.has("delta Looking "));
    try t.expectEqual(@as(usize, 1), r.count("tool_use "));
    try t.expectEqual(@as(usize, 1), r.count("result ok=true"));
    try t.expectEqual(@as(usize, 0), r.count("unknown"));
}

test "claude fixture: max turns is an error result" {
    var r = try parseAll(@embedFile("testdata/claude_max_turns.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expectEqualStrings("result ok=false Reached maximum number of turns (1)", r.lines.items[r.lines.items.len - 1]);
}

test "claude fixture: auth failure retries are notices, no result" {
    var r = try parseAll(@embedFile("testdata/claude_auth_retry.jsonl"), 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expect(r.has("notice api_retry 1/10: authentication_failed"));
    try t.expectEqual(@as(usize, 0), r.count("result"));
}

test "tool_use input is always a JSON object" {
    var r = try parseAll("{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"X\",\"input\":\"s\"}]}}\n", 1 << 20, agents.default_max_line);
    defer r.deinit();
    try t.expect(r.has("tool_use t X {\"value\":\"s\"}"));
}

test "parser: every chunk size gives the same events" {
    const fixtures = [_][]const u8{
        @embedFile("testdata/claude_turn.jsonl"),
        @embedFile("testdata/claude_partial.jsonl"),
    };
    for (fixtures) |fx| {
        var whole = try parseAll(fx, fx.len, agents.default_max_line);
        defer whole.deinit();
        for ([_]usize{ 1, 2, 3, 7, 64, 333, 4096 }) |n| {
            var r = try parseAll(fx, n, agents.default_max_line);
            defer r.deinit();
            try t.expectEqual(whole.lines.items.len, r.lines.items.len);
            for (whole.lines.items, r.lines.items) |x, y| try t.expectEqualStrings(x, y);
        }
    }
}

// ---- parser robustness ---------------------------------------------------------

test "parser: overlong lines are dropped and reported, the next line still parses" {
    const big = "{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"" ++ ("x" ** 200) ++ "\"}\n";
    const input = big ++ "{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"t1\"}\n" ++ big[0..100];
    for ([_]usize{ 1, 5, 1000 }) |chunk| {
        var r = try parseAll(input, chunk, 90);
        defer r.deinit();
        try t.expectEqual(@as(usize, 3), r.lines.items.len);
        try t.expectEqualStrings(std.fmt.comptimePrint("overlong {d}", .{big.len - 1}), r.lines.items[0]);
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
    var r = try parseAll(input, 3, 1024);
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
    var p = try agents.Parser.init(t.allocator, 64 * 1024);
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
    // Again with valid-looking prefixes.
    var q = try agents.Parser.init(t.allocator, 512);
    defer q.deinit();
    const pre = [_][]const u8{ "{\"type\":\"assistant\",\"message\":", "{\"type\":\"user\",\"message\":", "{\"type\":\"result\",\"usage\":", "{\"type\":\"stream_event\",\"event\":" };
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
    var p = try agents.Parser.init(t.allocator, 1024);
    defer p.deinit();
    var s: Stop = .{};
    try t.expectError(error.Stop, p.feed("a\nb\n", &s));
    try t.expectEqual(@as(usize, 1), s.n);
}
