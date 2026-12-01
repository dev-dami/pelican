//! Harness adapters (card dx-harness): what a turn runs and with which
//! credential. Moved out of turn.zig unchanged (ADR 0002 §2): the CLI
//! binary lookup (`resolveBin`, `packageRoot`), the `[agents.creds]`
//! credential (`readCreds`, `credsConfigured`), the gateway upstream
//! (`upstreamUrl`) and the launch plan (`plan`). turn.zig keeps the
//! process, the sink and the markers.

const std = @import("std");
const linux = std.os.linux;
const agents = @import("../agents/root.zig");
const platform_agents = @import("../platform/agents.zig");
const fsx = @import("fsx.zig");
const modules = @import("modules.zig");
const Modules = modules.Modules;

// ---- credentials (card a2-creds) -------------------------------------------


pub const CredsError = error{ OutOfMemory, CredsUnreadable, CredsUnsafe, CredsEmpty };

/// Which `[agents.creds]` key a credential came from, its file, and the
/// errno of a failed open/read (for the error message).
pub const CredsWhy = struct {
    key: []const u8 = "",
    path: []const u8 = "",
    errno: linux.E = .SUCCESS,
};

/// The credential for a turn of `kind`, read now from the file named in
/// `[agents.creds]` (regular file owned by the daemon user, no group/other
/// bits, at most 16 KiB). Never logged, journaled or stored in meta.
pub fn readCreds(m: *Modules, a: std.mem.Allocator, kind: agents.Kind, why: *CredsWhy) CredsError!agents.Creds {
    const ag = m.cfg.agents;
    const pick = struct {
        fn f(w: *CredsWhy, key: []const u8, path: []const u8) []const u8 {
            w.* = .{ .key = key, .path = path };
            return path;
        }
    }.f;
    switch (kind) {
        .claude => {
            if (ag.@"creds.claude_api_key_file".len > 0)
                return .{ .api_key = try readSecretFile(a, pick(why, "agents.creds.claude_api_key_file", ag.@"creds.claude_api_key_file"), true, &why.errno) };
            if (ag.@"creds.claude_oauth_token_file".len > 0)
                return .{ .oauth_token = try readSecretFile(a, pick(why, "agents.creds.claude_oauth_token_file", ag.@"creds.claude_oauth_token_file"), true, &why.errno) };
        },
        .codex => {
            if (ag.@"creds.openai_api_key_file".len > 0)
                return .{ .api_key = try readSecretFile(a, pick(why, "agents.creds.openai_api_key_file", ag.@"creds.openai_api_key_file"), true, &why.errno) };
            if (ag.@"creds.codex_auth_json_file".len > 0)
                return .{ .codex_auth_json = try readSecretFile(a, pick(why, "agents.creds.codex_auth_json_file", ag.@"creds.codex_auth_json_file"), false, &why.errno) };
        },
    }
    return .none;
}

/// Up-front refusal of a turn with no credential configured for `kind`
/// (the CLI would only say "Not logged in"). A legacy `<kind>_base_url`
/// (an operator proxy that may hold the key itself) is allowed.
pub fn noCredsMessage(kind: agents.Kind) []const u8 {
    return switch (kind) {
        .claude => "no API key configured for claude: set [agents.creds] claude_api_key_file (or claude_oauth_token_file) in pelican.toml to a 0600 file owned by the daemon user, then run pelican config reload",
        .codex => "no API key configured for codex: set [agents.creds] openai_api_key_file (or codex_auth_json_file) in pelican.toml to a 0600 file owned by the daemon user, then run pelican config reload",
    };
}

/// What a turn's caller is told when the configured key file cannot be
/// used: no path or errno (the daemon log has them).
pub fn credsFailMessage(kind: agents.Kind) []const u8 {
    return switch (kind) {
        .claude => "the daemon's API key for claude is unreadable or unsafe; ask the operator (the daemon log and `pelican doctor` run as root or as the daemon's user say why)",
        .codex => "the daemon's API key for codex is unreadable or unsafe; ask the operator (the daemon log and `pelican doctor` run as root or as the daemon's user say why)",
    };
}

/// True when `kind` has a credential key or a legacy base URL configured.
pub fn credsConfigured(m: *Modules, kind: agents.Kind) bool {
    const ag = m.cfg.agents;
    return switch (kind) {
        .claude => ag.@"creds.claude_api_key_file".len > 0 or ag.@"creds.claude_oauth_token_file".len > 0 or ag.claude_base_url.len > 0,
        .codex => ag.@"creds.openai_api_key_file".len > 0 or ag.@"creds.codex_auth_json_file".len > 0 or ag.codex_base_url.len > 0,
    };
}

/// A credential file: regular, owned by the daemon user, no group/other
/// bits, at most 16 KiB; `one_line`: trimmed, a single line. A failed
/// open or read leaves its errno in `err`.
fn readSecretFile(a: std.mem.Allocator, path: []const u8, one_line: bool, err: *linux.E) CredsError![]const u8 {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch {
        err.* = .NAMETOOLONG;
        return error.CredsUnreadable;
    };
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) {
        err.* = linux.errno(r);
        return if (err.* == .LOOP) error.CredsUnsafe else error.CredsUnreadable;
    }
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return error.CredsUnreadable;
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o077 != 0) return error.CredsUnsafe;
    if (st.size > 16 * 1024) return error.CredsUnsafe;
    const buf = try a.alloc(u8, @intCast(st.size));
    // A failure leaves no copy of a partial secret in the arena.
    errdefer std.crypto.secureZero(u8, buf);
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            err.* = linux.errno(rc);
            return error.CredsUnreadable;
        }
        if (rc == 0) break;
        n += rc;
    }
    const k = std.mem.trim(u8, buf[0..n], " \t\r\n");
    if (k.len == 0 or std.mem.indexOfScalar(u8, k, 0) != null) return error.CredsEmpty;
    if (one_line and std.mem.indexOfAny(u8, k, "\r\n") != null) return error.CredsEmpty;
    return k;
}

/// The gateway upstream for `kind`: `[agents.gateway]`, else the legacy
/// `<kind>_base_url`, else the public API (base-URL form, as the CLIs use).
pub fn upstreamUrl(m: *Modules, kind: agents.Kind) []const u8 {
    const ag = m.cfg.agents;
    return switch (kind) {
        .claude => if (ag.@"gateway.anthropic_upstream".len > 0) ag.@"gateway.anthropic_upstream" else if (ag.claude_base_url.len > 0) ag.claude_base_url else "https://api.anthropic.com",
        .codex => if (ag.@"gateway.openai_upstream".len > 0) ag.@"gateway.openai_upstream" else if (ag.codex_base_url.len > 0) ag.codex_base_url else "https://api.openai.com/v1",
    };
}

// ---- CLI binaries -----------------------------------------------------------

/// The CLI binary for `kind`, resolved exactly as `pelican doctor` reports
/// it (platform/agents.zig resolveDaemonCli): config `[agents] <kind>`,
/// else the daemon's own PATH; symlinks resolved; codex's npm wrapper
/// resolved to the vendored native binary; as root, owned by root.
pub fn resolveBin(m: *Modules, a: std.mem.Allocator, kind: agents.Kind) ![]const u8 {
    const configured = switch (kind) {
        .claude => m.cfg.agents.claude,
        .codex => m.cfg.agents.codex,
    };
    const path = procEnv(a, "PATH") orelse platform_agents.daemon_default_path;
    return switch (try platform_agents.resolveDaemonCli(a, m.io, kind == .codex, configured, path, linux.geteuid() == 0)) {
        .ok => |t| t.real,
        .not_found => error.BinaryNotFound,
        .wrapper => error.WrapperNotResolved,
    };
}

/// A variable of the daemon's own environment (/proc/self/environ).
pub fn procEnv(a: std.mem.Allocator, key: []const u8) ?[]const u8 {
    const r = linux.open("/proc/self/environ", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const buf = a.alloc(u8, 128 * 1024) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    var it = std.mem.splitScalar(u8, buf[0..n], 0);
    while (it.next()) |kv| {
        if (kv.len > key.len and std.mem.startsWith(u8, kv, key) and kv[key.len] == '=') return kv[key.len + 1 ..];
    }
    return null;
}

/// The dir bound read-only at /opt/pelican/agents/<kind> on the full rung.
/// Claude: the binary's own dir (`~/.local/share/claude/versions`; the
/// binary is one self-contained ELF, exec'd as .../claude/<version>).
/// Codex: its vendored package dir (`<triple>/` holding `bin/codex`,
/// `bin/codex-code-mode-host`, `codex-path/rg`, `codex-resources/`), since
/// codex finds its helpers relative to its own path. null = bind the
/// binary's dir (a codex binary outside the npm layout).
pub fn packageRoot(a: std.mem.Allocator, kind: agents.Kind, real_bin: []const u8) ?[]const u8 {
    if (kind != .codex) return std.fs.path.dirname(real_bin);
    const bin_dir = std.fs.path.dirname(real_bin) orelse return null;
    if (!std.mem.eql(u8, std.fs.path.basename(bin_dir), "bin")) return null;
    const root = std.fs.path.dirname(bin_dir) orelse return null;
    if (root.len <= 1) return null;
    const marker = std.fmt.allocPrintSentinel(a, "{s}/codex-package.json", .{root}, 0) catch return null;
    if (linux.errno(linux.faccessat(linux.AT.FDCWD, marker, linux.R_OK, 0)) != .SUCCESS) return null;
    return root;
}


// ---- the launch plan ----------------------------------------------------------

pub const PlanError = agents.Error;

/// argv, env and home files for one turn (src/agents `plan`).
pub fn plan(a: std.mem.Allocator, spec: agents.TurnSpec, paths: agents.Paths, creds: agents.Creds) PlanError!agents.Plan {
    return agents.plan(a, spec, paths, creds);
}

/// The launch of one turn of `ad` (src/agents `planFor`): built-ins go
/// through `plan` unchanged.
pub fn planFor(a: std.mem.Allocator, ad: *const agents.Adapter, spec: agents.TurnSpec, paths: agents.Paths, creds: agents.Creds) PlanError!agents.Plan {
    return agents.planFor(a, ad, spec, paths, creds);
}

// ---- adapters (dx-harness) ----------------------------------------------------

const config = @import("../config/root.zig");

/// The adapter called `name`: a built-in (claude, codex), else an
/// `[agents.<name>]` table. Strings borrow from the config.
pub fn adapterFor(m: *Modules, name: []const u8) ?agents.Adapter {
    if (agents.Kind.parse(name)) |k| return agents.adapter.builtinAdapter(k);
    for (m.cfg.agent_adapters) |*c| if (std.mem.eql(u8, c.name, name)) return fromConfig(c);
    return null;
}

/// A validated `[agents.<name>]` table as an Adapter (config validation
/// already refused every value the parses below could reject).
pub fn fromConfig(c: *const config.AgentAdapter) agents.Adapter {
    const A = agents.adapter;
    return .{
        .name = c.name,
        .command = c.command,
        .args = c.args,
        .resume_args = c.resume_args,
        .env = c.env,
        .protocol = A.Protocol.parse(c.protocol) orelse .pelican_jsonl,
        .session = A.SessionMode.parse(c.session) orelse .per_turn,
        .prompt = A.PromptMode.parse(c.prompt) orelse .argv,
        .session_id = A.SessionIdFrom.parse(c.session_id) orelse .event,
        .result = A.ResultFrom.parse(c.result) orelse .event,
        .provider = c.provider,
        .key_env = c.key_env,
        .base_url_env = c.base_url_env,
        .max_line = @intCast(c.max_line),
        .idle_exit_ms = c.idle_exit_ms,
    };
}

/// Spawn-time check of `agent`: null = an adapter exists; else the
/// bad_params message naming the configured ones.
pub fn checkAgent(m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    if (adapterFor(m, name) != null) return null;
    var names: std.ArrayList(u8) = .empty;
    names.appendSlice(a, "claude, codex") catch return "unknown agent";
    for (m.cfg.agent_adapters) |c| {
        names.appendSlice(a, ", ") catch break;
        names.appendSlice(a, c.name) catch break;
    }
    return std.fmt.allocPrint(a, "unknown agent '{s}': the adapters configured are {s} (add an [agents.<name>] table to pelican.toml and run pelican config reload)", .{ name, names.items }) catch "unknown agent";
}

/// The binary a turn of `ad` runs (host path, symlinks resolved).
/// Built-ins: `resolveBin` (v0.2 rules); generic: `command` as an
/// absolute path or a name on the daemon's PATH, a regular executable,
/// as root owned by root.
pub fn resolveCommand(m: *Modules, a: std.mem.Allocator, ad: *const agents.Adapter) ![]const u8 {
    if (ad.builtin) |k| return resolveBin(m, a, k);
    const path = procEnv(a, "PATH") orelse platform_agents.daemon_default_path;
    const t = try platform_agents.resolveCommand(a, m.io, ad.command, path, linux.geteuid() == 0) orelse return error.BinaryNotFound;
    return t.real;
}

/// The dir bound read-only into the instance for `ad`'s binary: the
/// built-ins' `packageRoot`, else the binary's own dir.
pub fn bindRoot(a: std.mem.Allocator, ad: *const agents.Adapter, real_bin: []const u8) ?[]const u8 {
    if (ad.builtin) |k| return packageRoot(a, k, real_bin);
    return std.fs.path.dirname(real_bin);
}

test "adapterFor: configured tables become adapters; built-ins keep their parsers" {
    const c: config.AgentAdapter = .{ .name = "aider", .command = "/opt/aider", .args = &.{"{prompt}"}, .protocol = "text", .result = "exit-code" };
    const ad = fromConfig(&c);
    try std.testing.expectEqual(agents.Protocol.text, ad.protocol);
    try std.testing.expectEqual(agents.ResultFrom.exit_code, ad.result);
    try std.testing.expect(ad.builtin == null);
    const b = agents.adapter.builtinAdapter(.codex);
    try std.testing.expectEqual(agents.Protocol.codex_jsonl, b.protocol);
    try std.testing.expectEqualStrings("codex", b.name);
}
