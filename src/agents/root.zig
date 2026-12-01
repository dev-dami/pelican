//! Coding-agent CLIs run one headless process per turn (Claude Code, Codex).
//!
//! Pure module: it builds what a turn needs (argv, env, home files) and parses
//! what the CLI prints. It spawns nothing and stores nothing; credentials are
//! passed in per call and only copied into the returned slices. The daemon
//! (card a2-turn) spawns the process with cwd = the workspace, stdin = /dev/null
//! (codex otherwise waits to read stdin) or the prompt file when
//! `TurnSpec.prompt_stdin` is set, the returned env plus PATH, and feeds
//! stdout to a `Parser`.
//!
//! Ownership: every builder takes an allocator `a` and returns slices that are
//! either borrowed from the inputs or allocated in `a`. Pass an arena and free
//! it after the spawn.
const std = @import("std");
pub const claude = @import("claude.zig");
pub const codex = @import("codex.zig");
pub const adapter = @import("adapter.zig");
pub const pelican_jsonl = @import("pelican_jsonl.zig");
pub const Adapter = adapter.Adapter;
pub const Protocol = adapter.Protocol;
pub const SessionMode = adapter.SessionMode;
pub const PromptMode = adapter.PromptMode;
pub const SessionIdFrom = adapter.SessionIdFrom;
pub const ResultFrom = adapter.ResultFrom;
pub const planFor = adapter.planFor;

/// A turn's prompt: in memory, or a file the daemon already holds (dx-limits
/// uploads). Built-ins and argv mode need `bytes`.
pub const PromptSource = union(enum) { bytes: []const u8, file: []const u8 };
/// d5-mcp: MCP servers, hooks and settings fragments in each CLI's format.
pub const native = @import("native.zig");
pub const McpServer = native.McpServer;

pub const Kind = enum {
    claude,
    codex,

    pub fn parse(s: []const u8) ?Kind {
        return std.meta.stringToEnum(Kind, s);
    }
};

/// One headless turn.
pub const TurnSpec = struct {
    kind: Kind,
    /// The user message. Passed after `--`, so it may start with `-`. A prompt of
    /// exactly "-" is sent as " -": codex reads its prompt from stdin for "-",
    /// even after `--`.
    prompt: []const u8,
    /// True only when the instance runs on the `full` or `light` isolation rung.
    /// Codex then skips its own sandbox (`--dangerously-bypass-approvals-and-sandbox`);
    /// false (default, and required on `limits_only`) keeps codex's own
    /// `workspace-write` sandbox with approvals `never`. Claude: no effect
    /// (always `dontAsk` + allowlist).
    sandboxed: bool = false,
    /// Session id from a previous turn's `.session` event; null starts a new session.
    session: ?[]const u8 = null,
    /// d5-fork: resume `session` as a fork (a new session id with the old
    /// one's history): claude `--fork-session`, codex `exec fork`.
    fork_session: bool = false,
    /// Model name or alias; null keeps the CLI default.
    model: ?[]const u8 = null,
    /// Claude: tools allowed without a prompt (`--allowedTools`); null = `claude.default_tools`.
    /// Codex has no per-tool allowlist: ignored.
    allowed_tools: ?[]const []const u8 = null,
    /// Claude: `--max-turns` (agentic round trips). Codex has no such flag: ignored.
    max_turns: ?u32 = null,
    /// Claude: `--include-partial-messages`, so the parser yields `.text_delta`
    /// (the daemon turns it on for every turn). Codex `exec --json` (0.171)
    /// prints whole agent messages only (item.completed), never deltas: ignored.
    partial: bool = false,
    /// API base URL override (proxy, tests). Claude: ANTHROPIC_BASE_URL. Codex: a
    /// custom model provider in config.toml. The CLI sends the API key to this
    /// URL: trusted operator config only, never from an instance or a user message.
    base_url: ?[]const u8 = null,
    /// Appended before `--` and the prompt, verbatim. Trusted operator config only
    /// (it can change permissions). Flags that disable session persistence
    /// (`--ephemeral`, `--no-session-persistence`) break resume: InvalidSpec.
    extra_args: []const []const u8 = &.{},
    /// dx-limits: the prompt is on the CLI's stdin, not argv (a prompt over
    /// the 124 KiB argv limit). Claude: no prompt argument (`claude -p`
    /// reads stdin); codex: `-- -` (`codex exec -` reads stdin; verified on
    /// 0.171.0). The daemon gives the prompt file as stdin.
    prompt_stdin: bool = false,
    /// d5-mcp: MCP servers (config + instance, merged). Claude: a
    /// `--mcp-config` file in its config dir and `mcp__<name>` added to the
    /// allowlist. Codex: `[mcp_servers.<name>]` in config.toml. stdio
    /// servers run inside the instance; url servers go through its network.
    /// stdio servers need `sandboxed` (`limits_only_refusal`), else InvalidSpec.
    mcp: []const McpServer = &.{},
    /// d5-mcp: the hooks object as JSON (`native.normalizeHooks`). Claude:
    /// settings.json `"hooks"`. Codex: `hooks.json` plus
    /// `--dangerously-bypass-hook-trust` (trust only for this file: codex
    /// loads a workspace's own .codex/ only for a trusted project, and
    /// pelican's config.toml trusts none). Both CLIs: only when `sandboxed`
    /// (`limits_only_refusal`), otherwise InvalidSpec.
    hooks: ?[]const u8 = null,
    /// d5-mcp: an operator settings fragment (JSON object) merged into the
    /// generated settings.json / config.toml; `native.checkSettings` must
    /// accept it (security keys are refused), else InvalidSpec.
    settings: ?[]const u8 = null,
};

/// The prompt as passed on argv (see `TurnSpec.prompt`).
pub fn argPrompt(prompt: []const u8) []const u8 {
    return if (std.mem.eql(u8, prompt, "-")) " -" else prompt;
}

/// Where the turn runs. `home` is the agent's HOME (inside the instance).
pub const Paths = struct {
    /// The CLI executable.
    bin: []const u8,
    home: []const u8,
    /// The workspace as the harness sees it (`{workspace}`): /workspace on
    /// the full rung, the host path on light / limits_only.
    workspace: []const u8 = "/workspace",
};

/// Credentials for one turn. Never stored by this module.
pub const Creds = union(enum) {
    none,
    /// Claude: ANTHROPIC_API_KEY. Codex: OPENAI_API_KEY (via a custom provider's env_key).
    api_key: []const u8,
    /// Claude subscription token: CLAUDE_CODE_OAUTH_TOKEN (`claude setup-token`).
    oauth_token: []const u8,
    /// Codex ChatGPT login: the contents of `$CODEX_HOME/auth.json`.
    codex_auth_json: []const u8,
};

pub const EnvVar = struct {
    name: []const u8,
    value: []const u8,
    /// Holds a credential: redact in logs, errors and `ps`-like views.
    secret: bool = false,
};

/// A file to write under the agent's home before the turn.
pub const File = struct {
    /// Relative to `Paths.home`, '/' separated, no "..".
    path: []const u8,
    contents: []const u8,
    /// Write 0600 and never log: holds a credential.
    secret: bool = false,
};

pub const Error = error{
    OutOfMemory,
    /// The credential kind does not apply to this CLI (e.g. codex auth.json for claude).
    CredsMismatch,
    /// Empty prompt, or a value holding a NUL byte.
    InvalidSpec,
};

/// Everything a turn needs, in one call.
pub const Plan = struct {
    argv: []const []const u8,
    env: []const EnvVar,
    files: []const File,
};

pub fn plan(a: std.mem.Allocator, spec: TurnSpec, paths: Paths, creds: Creds) Error!Plan {
    return .{
        .argv = try argv(a, spec, paths),
        .env = try env(a, spec, paths, creds),
        .files = try homeFiles(a, spec, creds),
    };
}

/// argv for one headless turn: argv[0] is `paths.bin`.
pub fn argv(a: std.mem.Allocator, spec: TurnSpec, paths: Paths) Error![]const []const u8 {
    try validate(spec);
    return switch (spec.kind) {
        .claude => claude.argv(a, spec, paths),
        .codex => codex.argv(a, spec, paths.bin),
    };
}

/// Environment for the turn, without PATH (the caller owns PATH).
pub fn env(a: std.mem.Allocator, spec: TurnSpec, paths: Paths, creds: Creds) Error![]const EnvVar {
    try validate(spec);
    return switch (spec.kind) {
        .claude => claude.env(a, spec, paths.home, creds),
        .codex => codex.env(a, spec, paths.home, creds),
    };
}

/// Config files to materialise under the agent's home before the turn.
/// Rewriting them every turn is safe: the CLIs keep sessions elsewhere.
pub fn homeFiles(a: std.mem.Allocator, spec: TurnSpec, creds: Creds) Error![]const File {
    try validate(spec);
    return switch (spec.kind) {
        .claude => claude.homeFiles(a, spec, creds),
        .codex => codex.homeFiles(a, spec, creds),
    };
}

fn validate(spec: TurnSpec) Error!void {
    if (spec.prompt.len == 0) return error.InvalidSpec;
    const singles = [_]?[]const u8{ spec.prompt, spec.session, spec.model, spec.base_url };
    for (singles) |o| if (o) |s| if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidSpec;
    for (spec.extra_args) |s| {
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidSpec;
        for ([_][]const u8{ "--ephemeral", "--no-session-persistence" }) |bad| {
            if (std.mem.eql(u8, s, bad) or (std.mem.startsWith(u8, s, bad) and s[bad.len] == '=')) return error.InvalidSpec;
        }
    }
    if (spec.allowed_tools) |ts| for (ts) |s| if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidSpec;
    if (spec.session) |s| if (s.len == 0 or s[0] == '-') return error.InvalidSpec;
    if (spec.mcp.len > native.max_mcp) return error.InvalidSpec;
    for (spec.mcp, 0..) |m, i| {
        if (native.checkMcp(m) != null) return error.InvalidSpec;
        for (spec.mcp[0..i]) |o| if (std.mem.eql(u8, o.name, m.name)) return error.InvalidSpec;
    }
    if (!spec.sandboxed and noContainment(spec) != null) return error.InvalidSpec;
}

/// limits_only (`sandboxed` false) has no containment: codex launches MCP
/// servers and hooks outside its own sandbox, and claude runs them as the
/// host account. So stdio MCP servers and hooks are refused there, for both
/// CLIs; a remote (url) server runs nothing locally and stays allowed.
pub const limits_only_refusal = "limits_only has no containment: stdio MCP servers and hooks are refused; use full or light";

/// What `spec` asks for that needs containment ("stdio MCP server '<n>'"
/// or "hooks"), or null. Checked only when not sandboxed.
pub fn noContainment(spec: TurnSpec) ?[]const u8 {
    if (spec.hooks != null) return "hooks";
    for (spec.mcp) |m| if (m.command.len > 0) return "stdio MCP server";
    return null;
}

/// Files under the agent home an adapter writes only for some turns
/// (d5-mcp). The daemon removes the ones a plan does not include, so a
/// server or hook dropped from the config stops applying.
pub fn optionalFiles(kind: Kind) []const []const u8 {
    return switch (kind) {
        .claude => &.{claude.mcp_file},
        .codex => &.{codex.hooks_file},
    };
}

// ---- stream parsing -------------------------------------------------------

pub const Usage = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    cache_read_tokens: u64 = 0,
    cache_write_tokens: u64 = 0,
    /// Claude reports cost; codex does not.
    cost_usd: ?f64 = null,
};

pub const ToolUse = struct {
    id: []const u8,
    /// Claude: the tool name (`Bash`, `Edit`, ...). Codex: the item type
    /// (`command_execution`, `file_change`, `mcp_tool_call`, `web_search`).
    name: []const u8,
    /// Always a JSON object, as text. Claude: the tool's input object (a
    /// non-object is wrapped as {"value": ...}). Codex: {"command": "..."}
    /// for a shell command, else the whole item.
    input: []const u8,
};

pub const ToolResult = struct {
    id: []const u8,
    output: []const u8,
    is_error: bool,
};

pub const Result = struct {
    ok: bool,
    /// Final text on success; the error on failure. A successful result the
    /// CLI printed without text (codex's turn.completed) carries the turn's
    /// last assistant message instead (at most `max_last_text` bytes).
    message: []const u8,
};

/// Bytes of the last assistant message kept for an empty result message.
pub const max_last_text: usize = 64 * 1024;

/// One parsed stdout event. Slices are valid only inside the sink callback.
pub const Event = union(enum) {
    /// The CLI's session id: pass it as `TurnSpec.session` to resume.
    session: []const u8,
    /// A streamed fragment (claude with `partial`).
    text_delta: []const u8,
    /// A complete assistant text block / codex agent message.
    text: []const u8,
    tool_use: ToolUse,
    tool_result: ToolResult,
    usage: Usage,
    /// End of turn. A turn whose process exits without one failed.
    result: Result,
    /// Non-fatal error or retry note (api_retry, "Reconnecting...").
    notice: []const u8,
    /// pelican-jsonl `progress`: its `data`, re-serialised JSON (<= 64 KiB).
    progress: []const u8,
    /// A line this parser does not map (or malformed JSON): the raw line.
    unknown: []const u8,
    /// A line longer than the cap was dropped; the number of bytes dropped.
    overlong: usize,
};

pub const default_max_line: usize = 256 * 1024;

/// Incremental parser for a harness's stdout: JSON lines of
/// `claude -p --output-format stream-json`, `codex exec --json` or
/// pelican-jsonl v1, or plain text (`.text`: each line a `.text_delta`). Memory is bounded: one line buffer of `max_line`
/// bytes plus a per-line arena (retained up to 1 MiB between lines). Longer
/// lines are skipped to their newline and reported as `.overlong`. Never panics
/// on any input.
pub const Parser = struct {
    protocol: Protocol,
    gpa: std.mem.Allocator,
    buf: []u8,
    len: usize = 0,
    /// Bytes dropped from the current overlong line; > 0 while skipping.
    dropping: usize = 0,
    arena: std.heap.ArenaAllocator,
    /// The last `.text` (cut at `max_last_text`), for a result without text.
    last_text: []u8,
    last_len: usize = 0,
    /// Text protocol: the last `max_last_text` bytes of stdout (in
    /// `last_text`), for a result taken from the exit code.
    tail_full: bool = false,

    pub fn init(gpa: std.mem.Allocator, protocol: Protocol, max_line: usize) error{OutOfMemory}!Parser {
        const buf = try gpa.alloc(u8, @max(max_line, 1));
        errdefer gpa.free(buf);
        return .{
            .protocol = protocol,
            .gpa = gpa,
            .buf = buf,
            .arena = std.heap.ArenaAllocator.init(gpa),
            .last_text = try gpa.alloc(u8, max_last_text),
        };
    }

    pub fn deinit(self: *Parser) void {
        self.gpa.free(self.last_text);
        self.gpa.free(self.buf);
        self.arena.deinit();
        self.* = undefined;
    }

    /// Feeds stdout bytes. Calls `sink.event(Event)` for each event; a sink
    /// error stops parsing and is returned (the rest of `bytes` is dropped).
    pub fn feed(self: *Parser, bytes: []const u8, sink: anytype) !void {
        var rest = bytes;
        while (rest.len > 0) {
            const nl = std.mem.indexOfScalar(u8, rest, '\n');
            const chunk = rest[0 .. nl orelse rest.len];
            rest = if (nl) |i| rest[i + 1 ..] else rest[rest.len..];
            if (self.dropping > 0 or self.len + chunk.len > self.buf.len) {
                self.dropping += self.len + chunk.len;
                self.len = 0;
            } else {
                @memcpy(self.buf[self.len..][0..chunk.len], chunk);
                self.len += chunk.len;
            }
            if (nl != null) try self.endLine(sink);
        }
    }

    /// Flushes a final line that has no trailing newline (call at EOF).
    pub fn finish(self: *Parser, sink: anytype) !void {
        if (self.len > 0 or self.dropping > 0) try self.endLine(sink);
    }

    fn endLine(self: *Parser, sink: anytype) !void {
        defer {
            self.len = 0;
            self.dropping = 0;
            _ = self.arena.reset(.{ .retain_with_limit = 1024 * 1024 });
        }
        if (self.dropping > 0) return sink.event(.{ .overlong = self.dropping });
        var line = self.buf[0..self.len];
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        const a = self.arena.allocator();
        if (self.protocol == .text) return self.textLine(a, line, sink);
        if (std.mem.trim(u8, line, " \t").len == 0) return;
        const v = std.json.parseFromSliceLeaky(std.json.Value, a, line, .{
            .duplicate_field_behavior = .use_last,
        }) catch return sink.event(.{ .unknown = line });
        if (v != .object) return sink.event(.{ .unknown = line });
        const w: LastText(@TypeOf(sink)) = .{ .p = self, .inner = sink };
        switch (self.protocol) {
            .claude_stream_json => try claude.mapLine(a, v.object, line, w),
            .codex_jsonl => try codex.mapLine(a, v.object, line, w),
            .pelican_jsonl => try pelican_jsonl.mapLine(a, v.object, line, w),
            .text => unreachable,
        }
    }

    /// Text protocol: the line (with its newline) is a `.text_delta`, and
    /// joins the stdout tail.
    fn textLine(self: *Parser, a: std.mem.Allocator, line: []const u8, sink: anytype) !void {
        const l = try std.mem.concat(a, u8, &.{ line, "\n" });
        self.keepTail(l);
        return sink.event(.{ .text_delta = l });
    }

    fn keepTail(self: *Parser, s: []const u8) void {
        const cap = self.last_text.len;
        if (s.len >= cap) {
            @memcpy(self.last_text, s[s.len - cap ..]);
            self.last_len = cap;
            return;
        }
        if (self.last_len + s.len > cap) {
            const drop = self.last_len + s.len - cap;
            std.mem.copyForwards(u8, self.last_text[0 .. self.last_len - drop], self.last_text[drop..self.last_len]);
            self.last_len -= drop;
        }
        @memcpy(self.last_text[self.last_len..][0..s.len], s);
        self.last_len += s.len;
    }

    /// `result = "exit-code"`: the turn's result from the harness's exit
    /// (0 = ok). Text: the message is the last 64 KiB of stdout (whole
    /// UTF-8 characters); JSON protocols: the last `.text`.
    pub fn exitResult(self: *const Parser, exit_code: i64) Result {
        var m = self.last_text[0..self.last_len];
        var i: usize = 0;
        while (i < m.len and i < 4 and (m[i] & 0xC0) == 0x80) i += 1;
        m = m[i..];
        return .{ .ok = exit_code == 0, .message = std.mem.trimEnd(u8, m, "\n") };
    }

    /// Passes events on; remembers the last `.text` and puts it into a
    /// successful `.result` whose message is empty.
    fn LastText(comptime S: type) type {
        return struct {
            p: *Parser,
            inner: S,
            pub fn event(w: @This(), ev: Event) !void {
                switch (ev) {
                    .text => |s| {
                        // Cut at a UTF-8 boundary: the message is JSON text.
                        var n = @min(s.len, w.p.last_text.len);
                        if (n < s.len) while (n > 0 and (s[n] & 0xC0) == 0x80) {
                            n -= 1;
                        };
                        @memcpy(w.p.last_text[0..n], s[0..n]);
                        w.p.last_len = n;
                    },
                    .result => |r| if (r.ok and r.message.len == 0 and w.p.last_len > 0)
                        return w.inner.event(.{ .result = .{ .ok = true, .message = w.p.last_text[0..w.p.last_len] } }),
                    else => {},
                }
                return w.inner.event(ev);
            }
        };
    }
};

/// The parser a built-in kind uses (v0.2).
pub fn protocolOf(k: Kind) Protocol {
    return switch (k) {
        .claude => .claude_stream_json,
        .codex => .codex_jsonl,
    };
}

// ---- JSON helpers shared by claude.zig and codex.zig -----------------------

pub const json = struct {
    pub fn str(o: std.json.ObjectMap, key: []const u8) ?[]const u8 {
        const v = o.get(key) orelse return null;
        return if (v == .string) v.string else null;
    }
    pub fn obj(o: std.json.ObjectMap, key: []const u8) ?std.json.ObjectMap {
        const v = o.get(key) orelse return null;
        return if (v == .object) v.object else null;
    }
    pub fn arr(o: std.json.ObjectMap, key: []const u8) ?[]const std.json.Value {
        const v = o.get(key) orelse return null;
        return if (v == .array) v.array.items else null;
    }
    pub fn boolean(o: std.json.ObjectMap, key: []const u8) ?bool {
        const v = o.get(key) orelse return null;
        return if (v == .bool) v.bool else null;
    }
    /// Non-negative integer field; anything else (missing, negative, float) is 0.
    pub fn count(o: std.json.ObjectMap, key: []const u8) u64 {
        const v = o.get(key) orelse return 0;
        return switch (v) {
            .integer => |i| if (i > 0) @intCast(i) else 0,
            else => 0,
        };
    }
    pub fn float(o: std.json.ObjectMap, key: []const u8) ?f64 {
        const v = o.get(key) orelse return null;
        return switch (v) {
            .float => |f| f,
            .integer => |i| @floatFromInt(i),
            else => null,
        };
    }
    /// Deepest nesting `stringify` re-serialises. std.json.Stringify asserts
    /// depth <= 256 (a panic), while the parser accepts any depth.
    pub const max_depth = 64;
    pub const too_deep = "{\"pelican_truncated\":\"nested deeper than 64 levels\"}";

    /// Re-serialises `v`, or returns `too_deep` past `max_depth` levels.
    pub fn stringify(a: std.mem.Allocator, v: std.json.Value) error{OutOfMemory}![]const u8 {
        if (deeper(v, max_depth)) return too_deep;
        return std.json.Stringify.valueAlloc(a, v, .{});
    }

    /// True when `v` nests more than `budget` containers. Recursion stops at
    /// `budget` frames, so it is bounded however deep `v` is.
    pub fn deeper(v: std.json.Value, budget: usize) bool {
        switch (v) {
            .array => |items| {
                if (budget == 0) return true;
                for (items.items) |c| if (deeper(c, budget - 1)) return true;
            },
            .object => |o| {
                if (budget == 0) return true;
                for (o.values()) |c| if (deeper(c, budget - 1)) return true;
            },
            else => {},
        }
        return false;
    }
};

/// TOML basic string with escapes (for config.toml values from user config).
pub fn tomlString(a: std.mem.Allocator, s: []const u8) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.append(a, '"');
    for (s) |c| switch (c) {
        '"' => try out.appendSlice(a, "\\\""),
        '\\' => try out.appendSlice(a, "\\\\"),
        '\n' => try out.appendSlice(a, "\\n"),
        '\r' => try out.appendSlice(a, "\\r"),
        '\t' => try out.appendSlice(a, "\\t"),
        0...8, 11, 12, 14...31, 127 => {
            var b: [6]u8 = undefined;
            _ = std.fmt.bufPrint(&b, "\\u{x:0>4}", .{c}) catch unreachable;
            try out.appendSlice(a, &b);
        },
        else => try out.append(a, c),
    };
    try out.append(a, '"');
    return out.toOwnedSlice(a);
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
    _ = @import("native_test.zig");
}
