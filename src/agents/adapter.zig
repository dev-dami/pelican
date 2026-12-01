//! Harness adapters (card dx-harness, ADR 0002 §2): any executable can be
//! an agent. claude and codex are built-in adapters (`builtin`), whose
//! argv/env/home files stay in claude.zig / codex.zig; a configured
//! adapter (`[agents.<name>]`) is a command, its args with placeholders, an
//! env list and a stdout protocol. Pure: nothing here spawns or reads files.
const std = @import("std");
const root = @import("root.zig");

pub const Protocol = enum {
    pelican_jsonl,
    claude_stream_json,
    codex_jsonl,
    text,

    pub fn parse(s: []const u8) ?Protocol {
        return wire(Protocol, s);
    }
};
pub const SessionMode = enum {
    per_turn,
    persistent,

    pub fn parse(s: []const u8) ?SessionMode {
        return wire(SessionMode, s);
    }
};
pub const PromptMode = enum {
    argv,
    stdin,
    file,

    pub fn parse(s: []const u8) ?PromptMode {
        return wire(PromptMode, s);
    }
};
pub const SessionIdFrom = union(enum) {
    event,
    none,
    /// Relative to the agent home: the file's first line is the session id.
    file: []const u8,

    pub fn parse(s: []const u8) ?SessionIdFrom {
        if (std.mem.eql(u8, s, "event")) return .event;
        if (std.mem.eql(u8, s, "none")) return .none;
        if (std.mem.startsWith(u8, s, "file:")) {
            const p = s["file:".len..];
            if (!relPath(p)) return null;
            return .{ .file = p };
        }
        return null;
    }
};
pub const ResultFrom = enum {
    event,
    exit_code,

    pub fn parse(s: []const u8) ?ResultFrom {
        return wire(ResultFrom, s);
    }
};

/// Config spelling: '-' for '_' ("pelican-jsonl", "per-turn", "exit-code").
fn wire(comptime E: type, s: []const u8) ?E {
    var buf: [32]u8 = undefined;
    if (s.len > buf.len) return null;
    for (s, 0..) |c, i| buf[i] = if (c == '-') '_' else if (c == '_') 0 else c;
    return std.meta.stringToEnum(E, buf[0..s.len]);
}

/// Names `[a-z][a-z0-9-]{0,31}`; `creds`, `gateway`, `mcp` are `[agents]`
/// subtables, not adapters.
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or s[0] < 'a' or s[0] > 'z') return false;
    for (s) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return !reserved(s);
}

pub fn reserved(s: []const u8) bool {
    for ([_][]const u8{ "creds", "gateway", "mcp" }) |r| if (std.mem.eql(u8, s, r)) return true;
    return false;
}

/// '/'-separated, relative, no "." / ".." / empty segment, no NUL.
fn relPath(p: []const u8) bool {
    if (p.len == 0 or p.len > 255 or p[0] == '/') return false;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        if (std.mem.indexOfScalar(u8, seg, 0) != null) return false;
    }
    return true;
}

pub const Adapter = struct {
    name: []const u8,
    /// claude | codex: their argv/env/homeFiles code. null = generic.
    builtin: ?root.Kind = null,
    /// Absolute path, or a name looked up in the daemon's PATH. Built-ins:
    /// "" = `[agents] <kind>` / PATH as in v0.2.
    command: []const u8 = "",
    args: []const []const u8 = &.{},
    /// Turns that resume a session; empty = `args`.
    resume_args: []const []const u8 = &.{},
    /// "K=V" entries added to the harness environment.
    env: []const []const u8 = &.{},
    protocol: Protocol = .pelican_jsonl,
    session: SessionMode = .per_turn,
    prompt: PromptMode = .argv,
    session_id: SessionIdFrom = .event,
    result: ResultFrom = .event,
    provider: []const u8 = "none",
    key_env: []const u8 = "",
    base_url_env: []const u8 = "",
    max_line: usize = root.default_max_line,
    idle_exit_ms: u64 = 600_000,
};

pub fn builtinAdapter(k: root.Kind) Adapter {
    return .{
        .name = @tagName(k),
        .builtin = k,
        .protocol = switch (k) {
            .claude => .claude_stream_json,
            .codex => .codex_jsonl,
        },
        .provider = switch (k) {
            .claude => "anthropic",
            .codex => "openai",
        },
    };
}

/// Values the placeholders expand to. `prompt` only in argv mode,
/// `prompt_file` only in file mode; `session` null drops a token holding it.
pub const Vars = struct {
    prompt: ?[]const u8 = null,
    prompt_file: ?[]const u8 = null,
    session: ?[]const u8 = null,
    model: ?[]const u8 = null,
    workspace: []const u8 = "/workspace",
    home: []const u8 = "",
};

pub const ExpandError = error{ OutOfMemory, InvalidSpec };

/// Expands `{prompt}`, `{prompt_file}`, `{session}`, `{model}`,
/// `{workspace}`, `{home}` in each token (whole token or inside one). A
/// token naming an unset `{session}` or `{model}` is dropped; an unset
/// `{prompt}` / `{prompt_file}` or an unknown `{name}` is InvalidSpec
/// (config validation refuses unknown names first). "{{" is a literal '{'.
/// No shell, no other expansion.
pub fn expand(a: std.mem.Allocator, args: []const []const u8, v: Vars) ExpandError![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(a);
    next: for (args) |tok| {
        var b: std.ArrayList(u8) = .empty;
        var i: usize = 0;
        while (i < tok.len) {
            if (tok[i] == '{' and i + 1 < tok.len and tok[i + 1] == '{') {
                try b.append(a, '{');
                i += 2;
                continue;
            }
            if (tok[i] != '{') {
                try b.append(a, tok[i]);
                i += 1;
                continue;
            }
            const end = std.mem.indexOfScalarPos(u8, tok, i, '}') orelse return error.InvalidSpec;
            const name = tok[i + 1 .. end];
            const val: ?[]const u8 = if (std.mem.eql(u8, name, "prompt"))
                v.prompt orelse return error.InvalidSpec
            else if (std.mem.eql(u8, name, "prompt_file"))
                v.prompt_file orelse return error.InvalidSpec
            else if (std.mem.eql(u8, name, "session"))
                v.session
            else if (std.mem.eql(u8, name, "model"))
                v.model
            else if (std.mem.eql(u8, name, "workspace"))
                v.workspace
            else if (std.mem.eql(u8, name, "home"))
                v.home
            else
                return error.InvalidSpec;
            const s = val orelse {
                b.deinit(a);
                continue :next;
            };
            try b.appendSlice(a, s);
            i = end + 1;
        }
        try out.append(a, try b.toOwnedSlice(a));
    }
    return out.toOwnedSlice(a);
}

/// The placeholder names a token uses that `expand` does not know (config
/// validation), or that the prompt mode cannot fill. null = fine.
pub fn badPlaceholder(tok: []const u8, mode: PromptMode) ?[]const u8 {
    var i: usize = 0;
    while (i < tok.len) : (i += 1) {
        if (tok[i] != '{') continue;
        if (i + 1 < tok.len and tok[i + 1] == '{') {
            i += 1;
            continue;
        }
        const end = std.mem.indexOfScalarPos(u8, tok, i, '}') orelse return tok[i..];
        const name = tok[i + 1 .. end];
        const known = for ([_][]const u8{ "prompt", "prompt_file", "session", "model", "workspace", "home" }) |k| {
            if (std.mem.eql(u8, name, k)) break true;
        } else false;
        if (!known) return tok[i .. end + 1];
        if (std.mem.eql(u8, name, "prompt") and mode != .argv) return tok[i .. end + 1];
        if (std.mem.eql(u8, name, "prompt_file") and mode != .file) return tok[i .. end + 1];
        i = end;
    }
    return null;
}

/// Where a prompt file lives, relative to the agent home (file and stdin
/// modes; mode 0600, owned by the instance, rewritten every turn).
pub const prompt_file_rel = ".pelican/prompt";

/// The launch of one turn of `ad`. Built-ins go through their v0.2
/// builders unchanged (byte-identical argv/env/files); a generic adapter
/// gets `[command] ++ expand(args or resume_args)`, its `env` and the
/// gateway variables, and no home files.
pub fn planFor(a: std.mem.Allocator, ad: *const Adapter, spec: root.TurnSpec, paths: root.Paths, creds: root.Creds) root.Error!root.Plan {
    if (ad.builtin) |k| {
        var s = spec;
        s.kind = k;
        return root.plan(a, s, paths, creds);
    }
    if (spec.prompt.len == 0 or std.mem.indexOfScalar(u8, spec.prompt, 0) != null) return error.InvalidSpec;
    if (spec.session) |s| if (s.len == 0 or s[0] == '-' or std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidSpec;
    const tmpl = if (spec.session != null and ad.resume_args.len > 0) ad.resume_args else ad.args;
    const prompt_file = if (ad.prompt == .file) try std.fmt.allocPrint(a, "{s}/" ++ prompt_file_rel, .{paths.home}) else null;
    const expanded = expand(a, tmpl, .{
        .prompt = if (ad.prompt == .argv) root.argPrompt(spec.prompt) else null,
        .prompt_file = prompt_file,
        .session = spec.session,
        .model = spec.model,
        .workspace = paths.workspace,
        .home = paths.home,
    }) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidSpec => error.InvalidSpec,
    };
    const argv = try a.alloc([]const u8, expanded.len + 1);
    argv[0] = paths.bin;
    @memcpy(argv[1..], expanded);
    var env: std.ArrayList(root.EnvVar) = .empty;
    try env.append(a, .{ .name = "HOME", .value = paths.home });
    for (ad.env) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse return error.InvalidSpec;
        try env.append(a, .{ .name = kv[0..eq], .value = kv[eq + 1 ..] });
    }
    switch (creds) {
        .none => {},
        .api_key, .oauth_token => |k| if (ad.key_env.len > 0) try env.append(a, .{ .name = ad.key_env, .value = k, .secret = true }),
        .codex_auth_json => return error.CredsMismatch,
    }
    if (spec.base_url) |u| if (ad.base_url_env.len > 0) try env.append(a, .{ .name = ad.base_url_env, .value = u });
    return .{ .argv = argv, .env = env.items, .files = &.{} };
}
