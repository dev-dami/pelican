//! Agent turns (card a2-turn): Claude Code / Codex run one headless CLI
//! process per turn inside an instance, resuming the CLI's own session.
//! Between turns the instance has no process; its agent config and the CLI
//! session id live in `<data>/instances/<n>/agent.json` (daemon-owned), the
//! CLI's home (sessions, settings) in `<data>/instances/<n>/agent/` (owned by
//! the instance uid; bound at /home/agent on the full rung).
//!
//! One turn at a time per instance. Admission (card a2-admit) lives in the
//! server's queue: a second `turn` on a busy instance waits there (FIFO per
//! instance); `start` still refuses `busy` as a safety net. `start` and
//! `Turn.destroy` / `stopFor` report each turn to admission.zig.
//!
//! The server owns the process (pidfd, pipes, deadline); this file builds
//! the launch (src/agents `plan`), and is the `TurnSink` that turns stdout
//! into `<inst>.agent.*` events and answers when the process ends.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const agents = @import("../agents/root.zig");
const protocol = @import("../protocol/root.zig");
const config = @import("../config/root.zig");
const cgroup = @import("../cgroup/root.zig");
const isolation = @import("../isolation/root.zig");
const iso_backend = isolation.backend;
const net_mod = @import("net.zig");
const images = @import("../images/root.zig");
const be = @import("backend.zig");
const fsx = @import("fsx.zig");
const hostexec = @import("hostexec.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const park_mod = @import("park.zig");
const egress = @import("../egress/root.zig");
const admission = @import("admission.zig");
const storage = @import("storage.zig");
const harness = @import("harness.zig");
const session_mod = @import("session.zig");
const interactive = @import("interactive.zig");
const store = @import("../store/root.zig");
const Modules = modules.Modules;

/// Instances with a turn running now (names owned by their Turn).
/// `list` row `turn` of an agent instance: "running" until its result is
/// out, "finishing" while the tree exits after it, "idle" with no turn.
pub fn turnState(m: *Modules, name: []const u8) []const u8 {
    const t = m.turns.map.get(name) orelse return "idle";
    return if (t.result_pushed) "finishing" else "running";
}

pub const Registry = struct {
    map: std.StringHashMapUnmanaged(*Turn) = .empty,
    /// a2-creds: each instance's gateway placeholder token (keys owned).
    /// Minted by the first turn after spawn/resume, dropped when the
    /// instance stops (hibernate, destroy, storage stop) or the daemon
    /// exits, so a resume rotates it and a destroyed instance's is dead.
    tokens: std.StringHashMapUnmanaged(gateway.Token) = .empty,
};

const gateway = egress.gateway;

/// The instance's current gateway token, minted on first use.
pub fn gatewayToken(m: *Modules, name: []const u8) !gateway.Token {
    if (m.turns.tokens.get(name)) |t| return t;
    const t = try gateway.mint();
    const k = try m.gpa.dupe(u8, name);
    errdefer m.gpa.free(k);
    try m.turns.tokens.put(m.gpa, k, t);
    return t;
}

/// Revoke the instance's token (and the gateway of its running turn or
/// live Claude, if any).
pub fn revokeToken(m: *Modules, name: []const u8) void {
    if (m.turns.map.get(name)) |t| if (t.gw) |g| g.revoke();
    interactive.revoke(m, name);
    if (m.turns.tokens.fetchRemove(name)) |kv| {
        var v = kv.value;
        std.crypto.secureZero(u8, &v);
        m.gpa.free(kv.key);
    }
}

pub fn deinitRegistry(m: *Modules) void {
    var it = m.turns.tokens.iterator();
    while (it.next()) |e| {
        std.crypto.secureZero(u8, e.value_ptr);
        m.gpa.free(e.key_ptr.*);
    }
    m.turns.tokens.deinit(m.gpa);
    // Emptied by the turns themselves; its table is still allocated.
    m.turns.map.deinit(m.gpa);
    egress.secrets.deinitLedger();
    gateway.deinitCa();
}

/// Largest string carried in one event or result (bytes); longer ones are cut.
pub const max_event_str: usize = 64 * 1024;
/// The prompt is one argv element: under MAX_ARG_STRLEN (128 KiB) with a
/// margin. Longer prompts go on stdin (built-ins) or the adapter's mode.
pub const max_prompt: usize = 128 * 1024 - 4096;
/// A CLI session id: [A-Za-z0-9._:-], no leading '-', at most this long.
pub const max_session: usize = 128;
/// How long stopFor waits for a killed turn's tree to be gone.
const stop_wait_ms: u32 = 3000;
/// Stderr kept for a failed turn's message.
pub const stderr_tail: usize = 4096;
/// Where the CLI binary and the agent home appear on the full rung.
pub const full_bin_dir = "opt/pelican/agents";
pub const full_home = "home/agent";
const no_core = [_]isolation.Rlimit{.{ .resource = .CORE, .soft = 0, .hard = 0 }};
/// Every turn's env besides the adapter's (a2-image `builder.agent_env`).
/// SHELL: claude runs its Bash tool only through a bash or zsh it finds
/// via $SHELL or in /bin, /usr/bin (else "No suitable shell found").
pub const agent_env = [_][]const u8{
    "LANG=C.UTF-8",
    "LC_ALL=C.UTF-8",
    "SHELL=/bin/bash",
    "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
    "SSL_CERT_DIR=/etc/ssl/certs",
    "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt",
};

// ---- agent meta (instance meta) --------------------------------------------

/// `agent.json`: what `spawn --agent` recorded, plus the last CLI session.
pub const Meta = struct {
    pelican_agent: u32 = 1,
    kind: []const u8,
    model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null,
    /// d5-mcp: the instance's own MCP servers, hooks object (normalized
    /// JSON) and settings fragment (JSON), from `spawn`. Config-wide ones
    /// ([agents.mcp.*], agents.hooks_file) are added at turn time.
    mcp: ?[]const agents.McpServer = null,
    hooks: ?[]const u8 = null,
    settings: ?[]const u8 = null,
    session: ?[]const u8 = null,
    /// d5-fork: the next turn resumes `session` as a fork (a new session
    /// id: claude --fork-session, codex exec fork); cleared once it has one.
    fork_session: bool = false,
    /// a2-creds: usage counted at the credential gateway, all turns of
    /// this instance (requests, input/output tokens), and the tokens of
    /// UTC day `usage_day` (days since the epoch) for max_tokens_per_day.
    usage_requests: u64 = 0,
    usage_input_tokens: u64 = 0,
    usage_output_tokens: u64 = 0,
    usage_day: u64 = 0,
    usage_day_tokens: u64 = 0,
};

/// Days since the epoch (UTC), now.
pub fn utcDay() u64 {
    return @intCast(@divTrunc(@max(loop_mod.wallMs(), 0), std.time.ms_per_day));
}

/// Tokens of today already spent by the instance (0 on a new day).
pub fn dayTokens(meta: Meta, today: u64) u64 {
    return if (meta.usage_day == today) meta.usage_day_tokens else 0;
}

const max_meta_bytes = 64 * 1024;

/// Why a `spawn --agent` request is invalid, or null.
pub fn checkSpawn(a: std.mem.Allocator, ag: be.AgentSpec, has_argv: bool) ?[]const u8 {
    // dx-harness: any adapter name; whether it is configured is
    // harness.checkAgent (the spawn path asks it first).
    if (!agents.adapter.validName(ag.kind))
        return std.fmt.allocPrint(a, "unknown agent '{s}': an agent is claude, codex or an [agents.<name>] adapter", .{ag.kind}) catch "unknown agent";
    // dx-env: argv and agent together are allowed (argv is the program,
    // the agent its session `default`).
    _ = has_argv;
    if (ag.model) |m| if (m.len == 0 or m.len > 128 or !printable(m)) return "model must be 1..128 printable characters";
    if (ag.tools) |ts| {
        if (ts.len > 64) return "at most 64 tools";
        for (ts) |t| if (t.len == 0 or t.len > 256 or !printable(t) or std.mem.indexOfScalar(u8, t, ',') != null)
            return "each tool must be 1..256 printable characters without ','";
    }
    var why: []const u8 = "";
    _ = metaFor(a, ag, &why) catch return why;
    return null;
}

/// The `agent.json` a valid `spawn --agent` records (d5-mcp: MCP specs
/// parsed, hooks normalized, the settings fragment checked against the
/// denylist). error.InvalidSpec with `why` set otherwise.
pub fn metaFor(a: std.mem.Allocator, ag: be.AgentSpec, why: *[]const u8) error{ OutOfMemory, InvalidSpec }!Meta {
    var meta: Meta = .{ .kind = ag.kind, .model = ag.model, .tools = ag.tools };
    // dx-harness: any adapter name (harness.checkAgent checks it exists);
    // --mcp, --hooks and --settings are in the built-in CLIs' formats.
    const kind = agents.Kind.parse(ag.kind) orelse {
        if (!agents.adapter.validName(ag.kind)) {
            why.* = "unknown agent: an agent is claude, codex or an [agents.<name>] adapter";
            return error.InvalidSpec;
        }
        if (ag.mcp != null or ag.hooks != null or ag.settings != null) {
            why.* = "--mcp, --hooks and --settings apply to claude and codex only, not to a custom adapter";
            return error.InvalidSpec;
        }
        return meta;
    };
    if (ag.mcp) |specs| {
        if (specs.len > agents.native.max_mcp) {
            why.* = "at most 32 --mcp servers";
            return error.InvalidSpec;
        }
        const out = try a.alloc(agents.McpServer, specs.len);
        for (specs, 0..) |s, i| {
            out[i] = agents.native.parseMcpSpec(a, s, why) catch |e| {
                if (e == error.InvalidSpec) why.* = std.fmt.allocPrint(a, "--mcp {s}: {s}", .{ s[0 .. std.mem.indexOfScalar(u8, s, '=') orelse s.len], why.* }) catch why.*;
                return e;
            };
            for (out[0..i]) |o| if (std.mem.eql(u8, o.name, out[i].name)) {
                why.* = "--mcp: the same server name twice";
                return error.InvalidSpec;
            };
        }
        meta.mcp = out;
    }
    if (ag.hooks) |h| meta.hooks = try agents.native.normalizeHooks(a, h, why) orelse return error.InvalidSpec;
    if (ag.settings) |s| {
        _ = try agents.native.checkSettings(a, kind, s, why) orelse return error.InvalidSpec;
        meta.settings = s;
    }
    // agent.json is read back capped at max_meta_bytes; keep room for the
    // session id and usage counters written later.
    const blob = try std.json.Stringify.valueAlloc(a, meta, .{ .emit_null_optional_fields = false });
    if (blob.len > max_meta_bytes - 4096) {
        why.* = "the agent config (--mcp, --hooks, --settings together) is over 60 KiB";
        return error.InvalidSpec;
    }
    return meta;
}

/// d5-mcp r1: the instance's own option that needs a contained rung
/// ("hooks" or "mcp" for a stdio server), or null.
pub fn containmentNeed(am: Meta) ?[]const u8 {
    if (am.hooks != null) return "hooks";
    for (am.mcp orelse &.{}) |s| if (s.command.len > 0) return "mcp";
    return null;
}

fn printable(s: []const u8) bool {
    for (s) |c| if (c < 0x20 or c == 0x7f) return false;
    return true;
}

/// Save the instance's `default` session (sessions/default.json; a v0.2
/// agent.json is retired once it is written).
pub fn writeMeta(m: *Modules, a: std.mem.Allocator, name: []const u8, meta: Meta) !void {
    return session_mod.write(m, a, name, session_mod.default_name, meta);
}

/// Write `blob` to `fin` atomically (tmp + fsync + rename) beneath the
/// data dir, never following a symlink.
pub fn writeFileAtomic(m: *Modules, tmp: [:0]const u8, fin: [:0]const u8, blob: []const u8) !void {
    _ = linux.unlinkat(m.data_fd, tmp, 0);
    const r = fsx.openat2(m.data_fd, tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return ioErr(linux.errno(r), error.OpenFailed);
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    try writeAllFd(fd, blob);
    const fs = linux.fsync(fd);
    if (linux.errno(fs) != .SUCCESS) return ioErr(linux.errno(fs), error.IoFailed);
    const rn = linux.renameat(m.data_fd, tmp, m.data_fd, fin);
    if (linux.errno(rn) != .SUCCESS) return ioErr(linux.errno(rn), error.IoFailed);
}

pub fn ioErrPub(e: linux.E, other: anyerror) anyerror {
    return ioErr(e, other);
}

/// Remove a v0.2 `agent.json` (its content now lives in
/// sessions/default.json). true = one was removed.
pub fn retireLegacyMeta(m: *Modules, name: []const u8) bool {
    var fb: [160]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/agent.json", .{name}) catch return false;
    return linux.errno(linux.unlinkat(m.data_fd, fin, 0)) == .SUCCESS;
}

/// `retireLegacyMeta` for a caller that must know: true = removed, false =
/// there was none (ENOENT); any other failure is returned (the session it
/// belongs to is then not closed).
pub fn retireLegacyMetaStrict(m: *Modules, name: []const u8) !bool {
    var fb: [160]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/agent.json", .{name}) catch return error.BadPath;
    const e = linux.errno(linux.unlinkat(m.data_fd, fin, 0));
    return switch (e) {
        .SUCCESS => true,
        .NOENT => false,
        else => ioErr(e, error.IoFailed),
    };
}

/// Test hooks (unit tests only): the next `test_dir_fsync_fail` calls of
/// fsyncDirRel fail; every call is counted.
pub var test_dir_fsync_fail: u32 = 0;
pub var test_dir_fsync_calls: u32 = 0;

/// Retire agent.json durably: unlink (ENOENT is fine), then ALWAYS fsync
/// the instance dir, so a retry after a failed fsync (the file already
/// gone, its removal maybe not on disk) redoes the sync. Any error returned.
/// true = an agent.json was unlinked now.
pub fn retireLegacyMetaDurable(m: *Modules, name: []const u8) !bool {
    const gone = try retireLegacyMetaStrict(m, name);
    var ib: [200]u8 = undefined;
    const idir = std.fmt.bufPrintZ(&ib, "instances/{s}", .{name}) catch return error.BadPath;
    try fsyncDirRel(m, idir);
    return gone;
}

/// fsync the directory `rel` (relative to the data dir, no symlinks on the
/// way) so an unlink or rename in it is durable.
pub fn fsyncDirRel(m: *Modules, rel: [:0]const u8) !void {
    if (builtin.is_test) {
        test_dir_fsync_calls += 1;
        if (test_dir_fsync_fail > 0) {
            test_dir_fsync_fail -= 1;
            return error.IoFailed;
        }
    }
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    const oe = linux.errno(r);
    if (oe != .SUCCESS) return ioErr(oe, error.IoFailed);
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const fe = linux.errno(linux.fsync(fd));
    if (fe != .SUCCESS) return ioErr(fe, error.IoFailed);
}

/// v0.2 `agent.json`'s bytes for `meta` (spawn is born with it; it is read
/// as session `default`).
pub fn metaJson(a: std.mem.Allocator, meta: Meta) ![]u8 {
    return std.json.Stringify.valueAlloc(a, meta, .{ .emit_null_optional_fields = false });
}

/// The instance's primary session (`default`, else its first one); null
/// = not an agent instance (no session at all).
pub fn readMeta(m: *Modules, a: std.mem.Allocator, name: []const u8) ?Meta {
    if (session_mod.read(m, a, name, session_mod.default_name)) |x| return x;
    const names = session_mod.list(m, a, name);
    for (names) |s| if (session_mod.read(m, a, name, s)) |x| return x;
    return null;
}

/// Read a v0.2 `agent.json`; null = none.
pub fn readLegacyMeta(m: *Modules, a: std.mem.Allocator, name: []const u8) ?Meta {
    var fb: [160]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/agent.json", .{name}) catch return null;
    const r = fsx.openat2(m.data_fd, fin.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    // Sized by the file (status reads it per agent instance), capped.
    const st = fsx.fstat(fd) catch return null;
    const buf = a.alloc(u8, @min(@as(usize, @intCast(@max(st.size, 0))), max_meta_bytes)) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    const meta = std.json.parseFromSliceLeaky(Meta, a, buf[0..n], .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    if (meta.pelican_agent != 1 or !agents.adapter.validName(meta.kind)) return null;
    return meta;
}

fn writeAllFd(fd: i32, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data[off..].ptr, data.len - off);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return ioErr(linux.errno(rc), error.IoFailed);
        off += rc;
    }
}

// ---- credentials and CLI binaries: src/daemon/harness.zig (dx-harness) ---

pub const CredsError = harness.CredsError;
pub const CredsWhy = harness.CredsWhy;
pub const readCreds = harness.readCreds;
pub const noCredsMessage = harness.noCredsMessage;
pub const credsFailMessage = harness.credsFailMessage;
pub const credsConfigured = harness.credsConfigured;
pub const upstreamUrl = harness.upstreamUrl;
pub const resolveBin = harness.resolveBin;
pub const procEnv = harness.procEnv;
pub const packageRoot = harness.packageRoot;

/// d5-mcp: an operator file (agents.hooks_file): regular, owned by root or
/// the daemon user, not group/other-writable, at most 16 KiB. Its hooks run
/// inside every agent instance, so nobody else may edit it. Opened
/// O_NONBLOCK|O_NOFOLLOW: a FIFO at the path cannot block the daemon (the
/// open returns at once and the type check refuses it), a symlink fails.
fn readOperatorFile(a: std.mem.Allocator, path: []const u8, why: *[]const u8) ?[]const u8 {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch {
        why.* = "path too long";
        return null;
    };
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true, .NOCTTY = true }, 0);
    if (linux.errno(r) != .SUCCESS) {
        why.* = "cannot open it (missing, a symlink, or not readable)";
        return null;
    }
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch {
        why.* = "cannot stat it";
        return null;
    };
    if (!linux.S.ISREG(st.mode) or (st.uid != 0 and st.uid != linux.geteuid()) or st.mode & 0o022 != 0 or st.size > agents.native.max_json_fragment) {
        why.* = "it must be a regular file owned by root or the daemon user, not group/other-writable, at most 16 KiB";
        return null;
    }
    const buf = a.alloc(u8, @intCast(st.size)) catch {
        why.* = "out of memory";
        return null;
    };
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            why.* = "read failed";
            return null;
        }
        if (rc == 0) break;
        n += rc;
    }
    return buf[0..n];
}

/// d5-mcp r1: agents.hooks_file as a turn would read it (file checks, then
/// the hooks shape). Config load and reload call it, so a bad file is
/// refused up front with the reason instead of failing every turn.
/// null = usable (or unset); else the reason, allocated in `a`.
pub fn checkHooksFile(a: std.mem.Allocator, path: []const u8) ?[]const u8 {
    if (path.len == 0) return null;
    var why: []const u8 = "";
    const text = readOperatorFile(a, path, &why) orelse
        return std.fmt.allocPrint(a, "agents.hooks_file {s}: {s}", .{ path, why }) catch "agents.hooks_file: unusable";
    _ = (agents.native.normalizeHooks(a, text, &why) catch return "out of memory") orelse
        return std.fmt.allocPrint(a, "agents.hooks_file {s}: {s}", .{ path, why }) catch "agents.hooks_file: unusable";
    return null;
}

/// d5-mcp: what a turn gets besides the CLI basics: MCP servers (config
/// [agents.mcp.*] plus the instance's, the instance's winning a name),
/// hooks (the instance's, else agents.hooks_file) and the settings fragment.
pub const Native = struct {
    mcp: []const agents.McpServer = &.{},
    hooks: ?[]const u8 = null,
    settings: ?[]const u8 = null,
};

pub fn nativeFor(m: *Modules, a: std.mem.Allocator, kind: agents.Kind, am: Meta, sandboxed: bool, why: *[]const u8) error{ OutOfMemory, InvalidSpec }!Native {
    const cfg_mcp = try a.alloc(agents.McpServer, m.cfg.agent_mcp.len);
    for (m.cfg.agent_mcp, cfg_mcp) |s, *o| o.* = .{ .name = s.name, .command = s.command, .args = s.args, .env = s.env, .url = s.url, .headers = s.headers };
    var n: Native = .{
        .mcp = try agents.native.mergeServers(a, cfg_mcp, am.mcp orelse &.{}),
        .hooks = am.hooks,
        .settings = am.settings,
    };
    if (n.mcp.len > agents.native.max_mcp) {
        why.* = "more than 32 MCP servers ([agents.mcp.*] plus the instance's --mcp)";
        return error.InvalidSpec;
    }
    if (n.hooks == null and m.cfg.agents.hooks_file.len > 0) {
        var fwhy: []const u8 = "";
        const text = readOperatorFile(a, m.cfg.agents.hooks_file, &fwhy) orelse {
            why.* = try std.fmt.allocPrint(a, "agents.hooks_file {s}: {s}", .{ m.cfg.agents.hooks_file, fwhy });
            return error.InvalidSpec;
        };
        n.hooks = try agents.native.normalizeHooks(a, text, &fwhy) orelse {
            why.* = try std.fmt.allocPrint(a, "agents.hooks_file {s}: {s}", .{ m.cfg.agents.hooks_file, fwhy });
            return error.InvalidSpec;
        };
    }
    if (!sandboxed) if (agents.noContainment(.{ .kind = kind, .prompt = "-", .mcp = n.mcp, .hooks = n.hooks })) |what| {
        why.* = try std.fmt.allocPrint(a, "{s} (this turn has {s})", .{ agents.limits_only_refusal, what });
        return error.InvalidSpec;
    };
    if (n.settings) |s| _ = try agents.native.checkSettings(a, kind, s, why) orelse return error.InvalidSpec;
    return n;
}

/// d5-mcp: remote MCP servers the instance's network policy will block,
/// as a note for status and doctor ("" = none). network = "deny" blocks
/// every one; "allow" needs the host in security.egress_allow; "host"
/// shares the host network.
pub fn remoteMcpWarning(m: *Modules, a: std.mem.Allocator, servers: []const agents.McpServer) []const u8 {
    var out: std.ArrayList(u8) = .empty;
    var bad: []const u8 = "";
    const pol: egress.policy.Policy = .{ .allow = egress.policy.normalize(a, m.cfg.security.egress_allow, &bad) catch &.{} };
    for (servers) |s| {
        if (s.url.len == 0) continue;
        const host = agents.native.urlHost(s.url);
        const blocked = switch (m.cfg.security.network) {
            .deny => true,
            .allow => pol.match(host) == .none,
            .host => false,
        };
        if (!blocked) continue;
        if (out.items.len > 0) out.appendSlice(a, "; ") catch return "";
        out.print(a, "MCP server '{s}' ({s}) is unreachable: {s}", .{ s.name, host, if (m.cfg.security.network == .deny) "security.network = \"deny\"" else "its host is not in security.egress_allow" }) catch return "";
    }
    return out.items;
}

/// Replace every occurrence of `secret` in `s` (no-op when empty).
pub fn redact(a: std.mem.Allocator, s: []const u8, secret: []const u8) []const u8 {
    if (secret.len < 4 or std.mem.indexOf(u8, s, secret) == null) return s;
    return std.mem.replaceOwned(u8, a, s, secret, "[REDACTED]") catch "[REDACTED]";
}

/// Add one turn's gateway counts to the instance's totals. The day
/// counter takes the gateway's own account (tokens charged on UTC day
/// `u.day`: measured usage, or the reservation of a request cut off or
/// answered without usage); a new day restarts it.
pub fn addUsage(meta: *Meta, u: gateway.Gateway.Snapshot) void {
    meta.usage_requests +|= u.requests;
    meta.usage_input_tokens +|= u.input_tokens;
    meta.usage_output_tokens +|= u.output_tokens;
    if (u.day < meta.usage_day) return;
    if (meta.usage_day != u.day) {
        meta.usage_day = u.day;
        meta.usage_day_tokens = 0;
    }
    meta.usage_day_tokens +|= u.day_tokens;
}

// ---- markers (jf2-turn) -----------------------------------------------------

/// `instances/<n>/agent.hibernated`: the user hibernated this agent
/// instance (`pelican hibernate`). Without it, an evicted agent instance
/// (governor: idle or memory pressure) is resumed by its next turn.
pub const user_hold_file = "agent.hibernated";
/// `instances/<n>/turn.running`: written (empty) before a turn's CLI can
/// run; `result <seq>` once its `<n>.agent.result` is journaled; removed
/// once that seq is durable (settlePending). Found empty at startup: the
/// daemon died mid-turn, and the turn is recorded as failed.
pub const turn_running_file = "turn.running";

fn markerPath(buf: []u8, name: []const u8, file: []const u8) ?[:0]const u8 {
    return std.fmt.bufPrintZ(buf, "instances/{s}/{s}", .{ name, file }) catch null;
}

/// Create (empty) or remove a marker beneath the data dir. Best effort:
/// false = it could not be changed.
pub fn setMarker(m: *Modules, name: []const u8, file: []const u8, on: bool) bool {
    if (on) return writeMarker(m, name, file, "", false);
    var b: [192]u8 = undefined;
    const p = markerPath(&b, name, file) orelse return false;
    return switch (linux.errno(linux.unlinkat(m.data_fd, p, 0))) {
        .SUCCESS, .NOENT => true,
        else => false,
    };
}

/// `setMarker`, durably: after the create/unlink the instance dir is
/// fsynced, so a crash right after cannot bring the old state back.
pub fn setMarkerDurable(m: *Modules, name: []const u8, file: []const u8, on: bool) bool {
    if (on) return writeMarker(m, name, file, "", true);
    if (!setMarker(m, name, file, false)) return false;
    var db: [160]u8 = undefined;
    const dir = std.fmt.bufPrint(&db, "instances/{s}", .{name}) catch return false;
    const dfd = openSubdir(m.data_fd, dir) orelse return false;
    defer fsx.closeFd(dfd);
    return linux.errno(linux.fsync(dfd)) == .SUCCESS;
}

/// Write a marker's content (truncating). `durable`: the file and its
/// instance dir are fsynced before this returns true.
pub fn writeMarker(m: *Modules, name: []const u8, file: []const u8, content: []const u8, durable: bool) bool {
    var b: [192]u8 = undefined;
    const p = markerPath(&b, name, file) orelse return false;
    const r = fsx.openat2(m.data_fd, p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return false;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    writeAllFd(fd, content) catch return false;
    if (!durable) return true;
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return false;
    var db: [160]u8 = undefined;
    const dir = std.fmt.bufPrint(&db, "instances/{s}", .{name}) catch return false;
    const dfd = openSubdir(m.data_fd, dir) orelse return false;
    defer fsx.closeFd(dfd);
    return linux.errno(linux.fsync(dfd)) == .SUCCESS;
}

/// A marker's content (at most buf.len bytes); null = absent/unreadable.
pub fn readMarker(m: *Modules, name: []const u8, file: []const u8, buf: []u8) ?[]const u8 {
    var b: [192]u8 = undefined;
    const p = markerPath(&b, name, file) orelse return null;
    const r = fsx.openat2(m.data_fd, p.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return null;
        if (rc == 0) break;
        n += rc;
    }
    return buf[0..n];
}

/// `result <seq>` of a turn marker, null = none recorded.
pub fn markerResultSeq(content: []const u8) ?u64 {
    const t = std.mem.trim(u8, content, " \n");
    if (!std.mem.startsWith(u8, t, "result ")) return null;
    return std.fmt.parseInt(u64, t["result ".len..], 10) catch null;
}

/// What a turn marker found at startup says.
pub const MarkerState = enum { none, running, recorded };

pub fn turnMarkerState(m: *Modules, name: []const u8) MarkerState {
    var buf: [64]u8 = undefined;
    const c = readMarker(m, name, turn_running_file, &buf) orelse return .none;
    return if (markerResultSeq(c) != null) .recorded else .running;
}

/// `<name>.agent.result` was journaled at `seq`: the marker says so (a
/// restart never contradicts it), and goes once `seq` is durable.
pub fn resultRecorded(m: *Modules, name: []const u8, seq: u64) void {
    // Only the instance's current (or just ended) turn emits it: no newer
    // turn starts before an ended turn's events are journaled.
    if (seq == 0 or !hasMarker(m, name, turn_running_file)) return;
    var cb: [48]u8 = undefined;
    const c = std.fmt.bufPrint(&cb, "result {d}\n", .{seq}) catch return;
    if (!writeMarker(m, name, turn_running_file, c, false)) return;
    const k = m.gpa.dupe(u8, name) catch return;
    m.turn_markers.append(m.gpa, .{ .name = k, .seq = seq }) catch m.gpa.free(k);
}

/// The instance's last turn result, kept beside agent.json so `await
/// --until result`, `status` and `list` still show it after a restart
/// (jf2-chaos2). One small JSON object, replaced (tmp + rename) per result.
pub const last_result_file = "last_result";
const max_last_result_bytes = 4096;

/// Save `<inst>.agent.result`'s ok/error/message as the instance's last
/// result. Best effort (the journal holds the event either way).
pub fn saveLastResult(m: *Modules, name: []const u8, payload: ?std.json.Value, ended_ms: i64) void {
    const pl = payload orelse return;
    var buf: [max_last_result_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const a = fba.allocator();
    const Rec = struct { ok: bool, @"error": []const u8, message: []const u8, ended_ms: i64 };
    const msg = protocol.getStr(pl, "message") orelse "";
    const rec: Rec = .{
        .ok = protocol.getBool(pl, "ok") orelse false,
        .@"error" = utf8Prefix(protocol.getStr(pl, "error") orelse "", 256),
        .message = utf8Prefix(msg, 1024),
        .ended_ms = ended_ms,
    };
    const blob = std.json.Stringify.valueAlloc(a, rec, .{}) catch return;
    var tb: [192]u8 = undefined;
    var fb: [192]u8 = undefined;
    const tmp = markerPath(&tb, name, last_result_file ++ ".tmp") orelse return;
    const fin = markerPath(&fb, name, last_result_file) orelse return;
    // Durable (file + dir fsync) before the rename: it is written before
    // turn.running records the result's seq (resultRecorded), so a
    // restart that finds the seq recorded also finds this result.
    if (!writeMarker(m, name, last_result_file ++ ".tmp", blob, true)) return;
    if (linux.errno(linux.renameat(m.data_fd, tmp, m.data_fd, fin)) != .SUCCESS) _ = linux.unlinkat(m.data_fd, tmp, 0);
}

/// A saved last result (saveLastResult), allocated in `a`; null = none or
/// unreadable.
pub const SavedResult = struct { payload: std.json.Value, ended_ms: i64 };
pub fn loadLastResult(m: *Modules, a: std.mem.Allocator, name: []const u8) ?SavedResult {
    var fb: [192]u8 = undefined;
    const fin = markerPath(&fb, name, last_result_file) orelse return null;
    // NONBLOCK: a FIFO planted there never stalls the daemon's start.
    const r = fsx.openat2(m.data_fd, fin.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    // A regular file of the daemon's own, within the cap; anything else
    // is not one the daemon wrote and is ignored.
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .UID = true, .SIZE = true }, &st)) != .SUCCESS) return null;
    if (!lastResultFileOk(st.mode, st.uid, st.size, linux.geteuid())) return null;
    // One byte over the cap is read to catch a file that grew since.
    const buf = a.alloc(u8, max_last_result_bytes + 1) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    if (n > max_last_result_bytes) return null;
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, buf[0..n], .{ .allocate = .alloc_always }) catch return null;
    if (v != .object) return null;
    const ended: i64 = if (v.object.get("ended_ms")) |e| (if (e == .integer) e.integer else 0) else 0;
    return .{ .payload = v, .ended_ms = ended };
}

/// At most `n` bytes of `s`, never cutting a UTF-8 sequence.
fn utf8Prefix(s: []const u8, n: usize) []const u8 {
    if (s.len <= n) return s;
    var k = n;
    while (k > 0 and (s[k] & 0xC0) == 0x80) k -= 1;
    return s[0..k];
}

/// A last_result file the daemon may trust: regular, its own, at most
/// max_last_result_bytes.
fn lastResultFileOk(mode: u16, uid: u32, size: u64, euid: u32) bool {
    return linux.S.ISREG(mode) and uid == euid and size <= max_last_result_bytes;
}

test "lastResultFileOk: regular, the daemon's own, within the 4 KiB cap" {
    try std.testing.expect(lastResultFileOk(linux.S.IFREG | 0o600, 0, 120, 0));
    try std.testing.expect(lastResultFileOk(linux.S.IFREG | 0o600, 0, max_last_result_bytes, 0));
    try std.testing.expect(!lastResultFileOk(linux.S.IFREG | 0o600, 0, max_last_result_bytes + 1, 0));
    try std.testing.expect(!lastResultFileOk(linux.S.IFREG | 0o600, 1000, 120, 0));
    try std.testing.expect(!lastResultFileOk(linux.S.IFIFO | 0o600, 0, 0, 0));
    try std.testing.expect(!lastResultFileOk(linux.S.IFDIR | 0o700, 0, 0, 0));
}

/// Remove turn markers whose recorded result is durable now (tick).
pub fn settlePending(m: *Modules) void {
    const durable = m.st.j.durable_seq;
    var i: usize = 0;
    while (i < m.turn_markers.items.len) {
        const e = m.turn_markers.items[i];
        // Not durable yet, or its turn still runs (a mid-turn CLI result).
        if (e.seq > durable or m.turns.map.contains(e.name)) {
            i += 1;
            continue;
        }
        var buf: [64]u8 = undefined;
        if (readMarker(m, e.name, turn_running_file, &buf)) |c| if (markerResultSeq(c) == e.seq) {
            _ = setMarker(m, e.name, turn_running_file, false);
        };
        m.gpa.free(e.name);
        _ = m.turn_markers.swapRemove(i);
    }
}

pub fn deinitPending(m: *Modules) void {
    for (m.turn_markers.items) |e| m.gpa.free(e.name);
    m.turn_markers.deinit(m.gpa);
}

/// What a marker lookup found. `unknown`: it could not be looked for (EIO,
/// ENOMEM, a path that cannot be used), which is not the same as absent.
pub const MarkerLook = enum { absent, present, unknown };

/// `hasMarker`, keeping "there is none" apart from "it could not be looked
/// for". A caller that must not read a failed lookup as "not a peck" uses
/// this one.
pub fn lookMarker(m: *Modules, name: []const u8, file: []const u8) MarkerLook {
    var b: [192]u8 = undefined;
    const p = markerPath(&b, name, file) orelse return .unknown;
    const st = fsx.lstatAt(m.data_fd, p.ptr) catch return .unknown;
    return if (st != null) .present else .absent;
}

pub fn hasMarker(m: *Modules, name: []const u8, file: []const u8) bool {
    return lookMarker(m, name, file) == .present;
}

pub fn userHibernated(m: *Modules, name: []const u8) bool {
    return hasMarker(m, name, user_hold_file);
}

// ---- CLI session files (jf2-turn) --------------------------------------------

/// Directory entries scanned at most per session lookup.
const max_scan_entries: u32 = 50_000;

/// The result of a session lookup. `unknown`: the scan could not finish
/// (I/O error, entry budget spent); a stored id is kept then.
pub const Presence = enum { present, missing, unknown };

/// A definite "not there" (missing, not a dir, a symlink) is not unsure;
/// any other failure is.
fn definiteMiss(e: linux.E) bool {
    return switch (e) {
        .NOENT, .NOTDIR, .LOOP, .XDEV => true,
        else => false,
    };
}

fn openSubdirU(dfd: i32, rel: []const u8, unsure: *bool) ?i32 {
    var b: [256]u8 = undefined;
    const z = std.fmt.bufPrintZ(&b, "{s}", .{rel}) catch {
        unsure.* = true;
        return null;
    };
    const r = fsx.openat2(dfd, z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) {
        if (!definiteMiss(linux.errno(r))) unsure.* = true;
        return null;
    }
    return @intCast(r);
}

fn openSubdir(dfd: i32, rel: []const u8) ?i32 {
    var unsure = false;
    return openSubdirU(dfd, rel, &unsure);
}

/// Calls `f(ctx, dfd, name)` for each entry of `dfd` but . and ..; stops
/// (true) when f returns true. A read error or the scan budget running out
/// sets `unsure`.
fn scanDir(dfd: i32, budget: *u32, unsure: *bool, ctx: anytype, comptime f: fn (@TypeOf(ctx), i32, []const u8, *u32, *bool) bool) bool {
    var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
    while (true) {
        const n = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) {
            unsure.* = true;
            return false;
        }
        if (n == 0) return false;
        var off: usize = 0;
        while (off < n) {
            const ent: *align(1) const linux.dirent64 = @ptrCast(&buf[off]);
            const nm = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
            off += ent.reclen;
            if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) continue;
            if (budget.* == 0) {
                unsure.* = true;
                return false;
            }
            budget.* -= 1;
            if (f(ctx, dfd, nm, budget, unsure)) return true;
        }
    }
}

fn isRegularAt(dfd: i32, rel: []const u8, unsure: *bool) bool {
    var b: [320]u8 = undefined;
    const z = std.fmt.bufPrintZ(&b, "{s}", .{rel}) catch return false;
    const r = fsx.openat2(dfd, z.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .PATH = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) {
        if (!definiteMiss(linux.errno(r))) unsure.* = true;
        return false;
    }
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch {
        unsure.* = true;
        return false;
    };
    return linux.S.ISREG(st.mode);
}

/// Whether the CLI's own record of session `id` exists in the agent home
/// (bound at its HOME): claude `.claude/projects/<cwd-key>/<id>.jsonl`,
/// codex `.codex/sessions/<Y>/<M>/<D>/rollout-<time>-<id>.jsonl`. A
/// session the CLI printed but never wrote cannot be resumed ("No
/// conversation found"). `unknown` when the scan could not finish.
pub fn sessionPresence(home_fd: i32, kind: agents.Kind, id: []const u8) Presence {
    return sessionPresenceBudget(home_fd, kind, id, max_scan_entries);
}

fn sessionPresenceBudget(home_fd: i32, kind: agents.Kind, id: []const u8, budget0: u32) Presence {
    if (id.len == 0 or id.len > max_session) return .missing;
    var budget: u32 = budget0;
    var unsure = false;
    const found = switch (kind) {
        .claude => blk: {
            const pd = openSubdirU(home_fd, ".claude/projects", &unsure) orelse break :blk false;
            defer fsx.closeFd(pd);
            const C = struct {
                id: []const u8,
                fn f(c: @This(), dfd: i32, nm: []const u8, _: *u32, u: *bool) bool {
                    var b: [320]u8 = undefined;
                    const rel = std.fmt.bufPrint(&b, "{s}/{s}.jsonl", .{ nm, c.id }) catch return false;
                    return isRegularAt(dfd, rel, u);
                }
            };
            break :blk scanDir(pd, &budget, &unsure, C{ .id = id }, C.f);
        },
        .codex => blk: {
            const sd = openSubdirU(home_fd, agents.codex.config_dir ++ "/sessions", &unsure) orelse break :blk false;
            defer fsx.closeFd(sd);
            const C = struct {
                id: []const u8,
                depth: u8,
                fn f(c: @This(), dfd: i32, nm: []const u8, budget2: *u32, u: *bool) bool {
                    if (c.depth == 4) {
                        if (!std.mem.startsWith(u8, nm, "rollout-") or !std.mem.endsWith(u8, nm, ".jsonl")) return false;
                        const stem = nm[0 .. nm.len - ".jsonl".len];
                        if (stem.len <= c.id.len or !std.mem.endsWith(u8, stem, c.id) or stem[stem.len - c.id.len - 1] != '-') return false;
                        return isRegularAt(dfd, nm, u);
                    }
                    const sub = openSubdirU(dfd, nm, u) orelse return false;
                    defer fsx.closeFd(sub);
                    return scanDir(sub, budget2, u, @This(){ .id = c.id, .depth = c.depth + 1 }, @This().f);
                }
            };
            break :blk scanDir(sd, &budget, &unsure, C{ .id = id, .depth = 1 }, C.f);
        },
    };
    if (found) return .present;
    return if (unsure) .unknown else .missing;
}

/// Known to be present (tests).
pub fn sessionFileExists(home_fd: i32, kind: agents.Kind, id: []const u8) bool {
    return sessionPresence(home_fd, kind, id) == .present;
}

/// The agent home, read-only (null: missing or not a plain dir).
pub fn openHomeRo(m: *Modules, name: []const u8) ?i32 {
    var b: [160]u8 = undefined;
    const rel = std.fmt.bufPrint(&b, "instances/{s}/agent", .{name}) catch return null;
    return openSubdir(m.data_fd, rel);
}

/// What a CLI prints when asked to resume a session it has no record of.
const lost_session_markers = [_][]const u8{
    "No conversation found", // claude --resume
    "No saved session found", // codex exec resume
    "Session not found",
    "No cached session",
    "thread not found",
};

pub fn lostSession(text: []const u8) bool {
    for (lost_session_markers) |k| if (std.mem.indexOf(u8, text, k) != null) return true;
    return false;
}

/// errno → error, ENOSPC/EDQUOT kept apart (they get their own message).
fn ioErr(e: linux.E, other: anyerror) anyerror {
    return switch (e) {
        .NOSPC => error.NoSpaceLeft,
        .DQUOT => error.DiskQuota,
        else => other,
    };
}

fn isDiskFull(e: anyerror) bool {
    return e == error.NoSpaceLeft or e == error.DiskQuota;
}

/// The message for a full disk (or quota) during instance `name`'s turn.
fn diskFullMsg(m: *Modules, a: std.mem.Allocator, name: []const u8, what: []const u8, e: anyerror) be.Outcome(be.TurnHandle) {
    return failMsg(a, protocol.code.limit_reached, "turn: {s}: {s}", .{ what, diskFullWhy(m, a, name, e) });
}

/// EDQUOT, or ENOSPC from an instance under a project quota at its limit
/// (XFS says ENOSPC there): the instance's own storage limit, not a full
/// disk (jf2-root2: the turn said "no space left on device" with 432M
/// free). The project's live usage against its limit tells them apart.
pub fn diskFullWhy(m: *Modules, a: std.mem.Allocator, name: []const u8, e: anyerror) []const u8 {
    // Live kernel usage of the instance's project against the limits its
    // quota holds (what the kernel enforces), bytes and inodes.
    var live: ?Live = null;
    if (m.stor.get(name)) |i| if (i.projid != 0) {
        const kl = storage.effective(i, m.storageLimitsPub());
        if (store.quota.usage(m.data_fd, i.projid)) |u| {
            live = .{ .bytes = u.bytes, .inodes = u.inodes, .limit = kl };
        } else |_| {}
    };
    return switch (fullKind(e, live)) {
        .bytes => std.fmt.allocPrint(a, "instance storage limit reached ({f} of storage_max {f}); free space in the instance (`pelican status {s}` lists the ways) or raise instance.storage_max and run `pelican config reload`", .{ storage.Human{ .b = live.?.bytes }, storage.Human{ .b = live.?.limit.bytes }, name }) catch "instance storage limit reached (storage_max)",
        .inodes => std.fmt.allocPrint(a, "instance file count limit reached ({d} of inodes_max {d} files and dirs; space is not the problem); delete files in the instance (`pelican status {s}` lists the ways) or raise instance.inodes_max and run `pelican config reload`", .{ live.?.inodes, live.?.limit.inodes, name }) catch "instance file count limit reached (inodes_max)",
        .host_quota => std.fmt.allocPrint(a, "disk quota exceeded on the data dir {s}: a host quota, not instance '{s}''s own storage limit; free space or raise that quota", .{ m.st.abs_dir, name }) catch "disk quota exceeded (host quota)",
        .disk => std.fmt.allocPrint(a, "no space left on device (data dir {s}); free space there and retry", .{m.st.abs_dir}) catch "no space left on device",
    };
}

/// A project's live kernel usage and the limits its quota holds.
pub const Live = struct { bytes: u64, inodes: u64, limit: storage.Limits };

pub const FullKind = enum { bytes, inodes, host_quota, disk };

/// ENOSPC / EDQUOT: the instance's limit only when its live kernel usage
/// is at an applied limit (bytes within XFS's slack of the cap, or inodes
/// at the cap); otherwise EDQUOT is some other quota and ENOSPC a full
/// filesystem. Never inferred from the error code alone.
pub fn fullKind(e: anyerror, live: ?Live) FullKind {
    if (live) |l| {
        if (l.limit.bytes != 0 and l.bytes +| storage.hardSlack(l.limit.bytes) >= l.limit.bytes) return .bytes;
        if (l.limit.inodes != 0 and l.inodes >= l.limit.inodes) return .inodes;
    }
    return if (e == error.DiskQuota) .host_quota else .disk;
}

test "jf2-root2: ENOSPC / EDQUOT name the instance limit only from live usage vs applied limits, inodes apart" {
    const M: u64 = 1 << 20;
    const lim: storage.Limits = .{ .bytes = 64 * M, .inodes = 100 };
    try std.testing.expectEqual(FullKind.bytes, fullKind(error.NoSpaceLeft, .{ .bytes = 64 * M, .inodes = 3, .limit = lim }));
    try std.testing.expectEqual(FullKind.bytes, fullKind(error.DiskQuota, .{ .bytes = 63 * M, .inodes = 3, .limit = lim }));
    try std.testing.expectEqual(FullKind.inodes, fullKind(error.DiskQuota, .{ .bytes = 1 * M, .inodes = 100, .limit = lim }));
    try std.testing.expectEqual(FullKind.inodes, fullKind(error.NoSpaceLeft, .{ .bytes = 1 * M, .inodes = 100, .limit = lim }));
    // EDQUOT far from both limits (or no project): someone else's quota.
    try std.testing.expectEqual(FullKind.host_quota, fullKind(error.DiskQuota, .{ .bytes = 1 * M, .inodes = 3, .limit = lim }));
    try std.testing.expectEqual(FullKind.host_quota, fullKind(error.DiskQuota, null));
    try std.testing.expectEqual(FullKind.disk, fullKind(error.NoSpaceLeft, .{ .bytes = 1 * M, .inodes = 3, .limit = lim }));
    try std.testing.expectEqual(FullKind.disk, fullKind(error.NoSpaceLeft, null));
    // Unlimited inodes never match.
    try std.testing.expectEqual(FullKind.disk, fullKind(error.NoSpaceLeft, .{ .bytes = 1 * M, .inodes = 1 << 30, .limit = .{ .bytes = 64 * M, .inodes = 0 } }));
}

// ---- agent home -------------------------------------------------------------

/// `instances/<n>/agent`, created if missing, pinned (no symlinks) and
/// handed to the instance uid. Caller closes the fd.
pub fn openHome(m: *Modules, name: []const u8, uid: u32, gid: u32) !i32 {
    var b: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&b, "instances/{s}/agent", .{name}) catch return error.BadPath;
    const mk = linux.mkdirat(m.data_fd, rel, 0o700);
    if (linux.errno(mk) != .SUCCESS and linux.errno(mk) != .EXIST) return ioErr(linux.errno(mk), error.IoFailed);
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return error.PathEscapes;
    const fd: i32 = @intCast(r);
    errdefer fsx.closeFd(fd);
    if (linux.geteuid() == 0 and linux.errno(linux.fchown(fd, uid, gid)) != .SUCCESS) return error.ChownFailed;
    // Hard storage mode: the home is charged to the instance's project
    // (setupHard tags it at admission; this covers a home made since).
    m.stor.tagNew(name, fd) catch return error.QuotaTagFailed;
    return fd;
}

/// Remove `path` beneath the home fd if it is there (no symlink followed,
/// nothing outside the home touched).
pub fn unlinkHomeFile(home_fd: i32, path: []const u8) !void {
    const dir_part = std.fs.path.dirname(path) orelse "";
    const base = std.fs.path.basename(path);
    var nb: [256]u8 = undefined;
    var dir = home_fd;
    defer if (dir != home_fd) fsx.closeFd(dir);
    if (dir_part.len > 0) {
        const dz = std.fmt.bufPrintZ(&nb, "{s}", .{dir_part}) catch return error.BadPath;
        const r = fsx.openat2(home_fd, dz.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
        switch (linux.errno(r)) {
            .SUCCESS => dir = @intCast(r),
            .NOENT => return,
            else => return error.PathEscapes,
        }
    }
    var bb: [256]u8 = undefined;
    const bz = std.fmt.bufPrintZ(&bb, "{s}", .{base}) catch return error.BadPath;
    switch (linux.errno(linux.unlinkat(dir, bz, 0))) {
        .SUCCESS, .NOENT => {},
        else => return error.IoFailed,
    }
}

/// Write `f` beneath the home fd. The home is writable by the instance, so
/// every step stays beneath it and follows no symlink (openat2), the file
/// is written to a fresh temp name and renamed over (never through) what
/// is there, and new entries go to the instance uid. Secret files are 0600.
pub fn writeHomeFile(home_fd: i32, f: agents.File, uid: u32, gid: u32) !void {
    const root_daemon = linux.geteuid() == 0;
    var dir = home_fd;
    defer if (dir != home_fd) fsx.closeFd(dir);
    var it = std.mem.splitScalar(u8, f.path, '/');
    var comp = it.next() orelse return error.BadPath;
    var nb: [256]u8 = undefined;
    while (it.next()) |next| {
        if (comp.len == 0 or std.mem.eql(u8, comp, "..") or std.mem.eql(u8, comp, ".")) return error.BadPath;
        const cz = std.fmt.bufPrintZ(&nb, "{s}", .{comp}) catch return error.BadPath;
        _ = linux.mkdirat(dir, cz, 0o700);
        const r = fsx.openat2(dir, cz.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
        if (linux.errno(r) != .SUCCESS) return error.PathEscapes;
        const nd: i32 = @intCast(r);
        if (root_daemon) _ = linux.fchown(nd, uid, gid);
        if (dir != home_fd) fsx.closeFd(dir);
        dir = nd;
        comp = next;
    }
    if (comp.len == 0 or std.mem.eql(u8, comp, "..") or std.mem.eql(u8, comp, ".")) return error.BadPath;
    var tb: [300]u8 = undefined;
    var fb: [256]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, ".{s}.pelican-tmp", .{comp}) catch return error.BadPath;
    const fin = std.fmt.bufPrintZ(&fb, "{s}", .{comp}) catch return error.BadPath;
    _ = linux.unlinkat(dir, tmp, 0);
    const mode: u32 = if (f.secret) 0o600 else 0o644;
    const r = fsx.openat2(dir, tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, mode, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return ioErr(linux.errno(r), error.OpenFailed);
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    _ = linux.fchmod(fd, mode);
    if (root_daemon and linux.errno(linux.fchown(fd, uid, gid)) != .SUCCESS) return error.ChownFailed;
    writeAllFd(fd, f.contents) catch |e| {
        _ = linux.unlinkat(dir, tmp, 0);
        return e;
    };
    const rn = linux.renameat(dir, tmp, dir, fin);
    if (linux.errno(rn) != .SUCCESS) return ioErr(linux.errno(rn), error.IoFailed);
}

// ---- start -------------------------------------------------------------------

fn failMsg(a: std.mem.Allocator, c: []const u8, comptime fmt: []const u8, args: anytype) be.Outcome(be.TurnHandle) {
    return be.fail(be.TurnHandle, c, std.fmt.allocPrint(a, fmt, args) catch "turn refused");
}

/// Start one turn on `req.name`: checks, plan, home files, launch with
/// stdout/stderr pipes. The server takes the handle and calls the sink.
pub fn start(m: *Modules, a: std.mem.Allocator, caller: be.Caller, req: be.TurnRequest) be.Outcome(be.TurnHandle) {
    const H = be.TurnHandle;
    const name = req.name;
    if (req.prompt.len == 0 or std.mem.indexOfScalar(u8, req.prompt, 0) != null)
        return be.fail(H, protocol.code.bad_params, "prompt must be 1 byte or more with no NUL");
    // dx-limits: up to max_prompt on argv; longer (an uploaded prompt, up to
    // limits.max_prompt_upload) goes to the CLI on stdin.
    if (req.prompt.len > m.cfg.limits.max_prompt_upload)
        return failMsg(a, protocol.code.bad_params, "prompt is {d} bytes; at most {d} (limits.max_prompt_upload)", .{ req.prompt.len, m.cfg.limits.max_prompt_upload });
    var meta = m.st.get(name) catch |e| return be.lookupError(H, a, name, e);
    // Refused here too: before the turn takes any listener.
    if (net_mod.peckRefusal(m, name)) |why| return be.fail(H, protocol.code.invalid_state, why);
    // dx-env: the session this turn runs in (default: `default`, or the
    // instance's only session).
    if (req.session) |s| if (!session_mod.validName(s))
        return be.fail(H, protocol.code.bad_params, "session must be 1..32 chars of [a-z0-9-]");
    const sess = req.session orelse session_mod.implicit(m, a, name) orelse session_mod.default_name;
    var am = session_mod.read(m, a, name, sess) orelse {
        if (session_mod.any(m, a, name))
            return failMsg(a, protocol.code.not_found, "instance '{s}' has no session '{s}'; open it with: pelican session open {s} {s} --agent claude|codex (pelican session ls {s})", .{ name, sess, name, sess, name });
        return failMsg(a, protocol.code.invalid_state, "instance '{s}' is not an agent instance; spawn one with: pelican spawn <name> --agent claude|codex", .{name});
    };
    // dx-harness: the adapter (built-in claude/codex, or [agents.<name>]).
    const ad = harness.adapterFor(m, am.kind) orelse
        return failMsg(a, protocol.code.bad_params, "instance '{s}' runs agent '{s}', which is no longer configured; add [agents.{s}] back to pelican.toml (pelican config reload)", .{ name, am.kind, am.kind });
    if (ad.session == .persistent)
        return failMsg(a, protocol.code.unsupported, "agent '{s}': session = \"persistent\" is not supported yet; use session = \"per-turn\"", .{ad.name});
    // Built-in-only steps (credentials, gateway, session files) are keyed
    // on `builtin`; `kind` names a generic adapter's admission class.
    const is_builtin = ad.builtin != null;
    const kind = ad.builtin orelse .claude;
    // dx-limits + dx-harness: how the prompt (inline, or an uploaded prompt
    // up to limits.max_prompt_upload) reaches the agent. A built-in takes it
    // on argv up to max_prompt (one argv element) and on stdin past that; a
    // configured adapter uses its `prompt` mode, and argv cannot carry more.
    const delivery: agents.PromptMode = if (is_builtin)
        (if (req.prompt.len > max_prompt) .stdin else .argv)
    else
        ad.prompt;
    if (delivery == .argv and req.prompt.len > max_prompt)
        return failMsg(a, protocol.code.too_large, "prompt is {d} bytes; agent '{s}' takes its prompt on argv, at most {d} bytes (one command-line argument); set prompt = \"stdin\" or \"file\" in [agents.{s}] for larger prompts", .{ req.prompt.len, ad.name, max_prompt, ad.name });
    // One agent per instance: a live Claude holds it.
    if (interactive.isLive(m, name)) return be.fail(H, protocol.code.busy, interactive.busy_msg);
    // Notices for the turn's client, sent before the CLI's first event.
    var notices: std.ArrayList([]const u8) = .empty;
    if (meta.state == .evicted) {
        // Hibernated by the user: stays so until `pelican resume`. Evicted
        // by the daemon (idle, memory pressure): this turn resumes it.
        if (userHibernated(m, name))
            return failMsg(a, protocol.code.invalid_state, "instance '{s}' was hibernated with `pelican hibernate`; resume it first: pelican resume {s}", .{ name, name });
        if (m.turns.map.contains(name))
            return failMsg(a, protocol.code.busy, "a turn is already running on '{s}' (one turn at a time per instance); retry when it ends", .{name});
        switch (m.resumeForTurn(a, name)) {
            .fail => |f| return be.fail(H, f.code, std.fmt.allocPrint(a, "instance '{s}' was evicted by the daemon and could not be resumed for this turn: {s}", .{ name, f.message }) catch f.message),
            .ok => {},
        }
        meta = m.st.get(name) catch |e| return be.lookupError(H, a, name, e);
        if (meta.state == .evicted) return failMsg(a, protocol.code.busy, "instance '{s}' was evicted by the daemon and its resume is queued (no capacity yet); retry shortly", .{name});
        notices.append(a, "the instance had been evicted by the daemon (idle or memory pressure); it was resumed for this turn") catch {};
        m.say("turn on {s}: resumed the evicted instance for this turn", .{name});
    }
    if (m.turns.map.get(name)) |cur|
        return failMsg(a, protocol.code.busy, "a turn is already running on '{s}' (session {s}; one turn at a time per instance); retry when it ends", .{ name, cur.sess });
    if (m.storageRefusal(a, name, "turn")) |msg| return be.fail(H, protocol.code.limit_reached, msg);
    switch (hostexec.decide(m.rung, m.allowHostExec(), caller.uid, linux.geteuid())) {
        .refuse_unknown_rung => |d| return be.fail(H, protocol.code.unsupported, d.message()),
        .refuse_not_opted_in, .refuse_caller => |d| return be.fail(H, protocol.code.permission_denied, d.message()),
        .host, .isolated => {},
    }
    const rung = m.rung.?;
    if (rung == .full) if (images.agentImageProblem(a, m.io, m.paths.data_dir, meta.imageSlice())) |why|
        return be.fail(H, protocol.code.unsupported, why);
    var g = m.ensureGroup(name) catch |e| return be.fromError(H, a, "cgroup", "instance group", e);
    // Never a turn into a frozen group: a parked one is woken first; a
    // failed wake, an eviction during it or a freeze by another owner
    // refuses the turn.
    if (g != null) {
        if (park_mod.ensureLaunchable(m, a, name, "turn")) |msg| return be.fail(H, protocol.code.invalid_state, msg);
        // The wake may have moved the group table.
        g = m.groupFor(name);
    }
    // dx-env: the instance's namespace holder (its program or anchor), if
    // one runs: the turn joins it (one filesystem view, loopback and pid
    // space with the instance's other processes). None: the turn runs in
    // its own sandbox, which goes with it (0 processes between turns).
    const holder: ?isolation.Child = if (m.holderInfo(name) != null) (m.ensureHolder(a, name) catch null) else null;
    var leaf_fd: i32 = -1;
    defer fsx.closeFd(leaf_fd);
    if (g) |grp| if (holder != null) {
        // Leftovers of an earlier turn (one turn at a time per instance).
        cgroup.killLeaves(grp.fd, cgroup.turn_prefix);
        cgroup.sweepLeaves(grp.fd, cgroup.turn_prefix);
        if (cgroup.leavesPopulated(grp.fd, cgroup.turn_prefix))
            return failMsg(a, protocol.code.busy, "instance '{s}' still has processes from an earlier turn exiting; retry shortly", .{name});
    } else if (m.adopted.contains(name)) {
        // Services re-adopted after a daemon restart run on: the turn
        // runs in its own sandbox beside them (their anchor cannot be
        // joined), in its own leaf.
        cgroup.killLeaves(grp.fd, cgroup.turn_prefix);
        cgroup.sweepLeaves(grp.fd, cgroup.turn_prefix);
        notices.append(a, "this instance's services were re-adopted after a daemon restart: this turn runs in its own sandbox beside them, not in their namespaces (pelican proc ls)") catch {};
    } else if (cgroup.isPopulated(grp.*) catch false) {
        // Between turns (no holder) the cgroup is ours and must be empty.
        {
            cgroup.killAll(grp.*) catch {};
            var waited: u32 = 0;
            while (waited < 1000 and (cgroup.isPopulated(grp.*) catch false)) : (waited += 20) {
                const ts: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
                _ = linux.nanosleep(&ts, null);
            }
            if (cgroup.isPopulated(grp.*) catch true)
                return failMsg(a, protocol.code.busy, "instance '{s}' still has processes from an earlier turn exiting; retry shortly", .{name});
        }
    };
    if (g) |grp| {
        cgroup.sweepLeaves(grp.fd, cgroup.turn_prefix);
        if (holder == null and !m.adopted.contains(name)) cgroup.setLimits(m.io, grp.*, m.withInstanceCaps(grp.*, .{ .memory_max = meta.memory_max, .cpu_weight = meta.cpu_weight })) catch |e|
            return be.fromError(H, a, "cgroup", "set instance limits", e);
        // The turn's own leaf t-<session>-<seq>.
        var pb: [48]u8 = undefined;
        const prefix = std.fmt.bufPrint(&pb, cgroup.turn_prefix ++ "{s}-", .{sess}) catch unreachable;
        if (m.exec_seq == 0) m.exec_seq = @intCast(@max(1, loop_mod.wallMs()));
        leaf_fd = cgroup.createSeqLeaf(grp.fd, prefix, &m.exec_seq) catch |e| return be.fromError(H, a, "cgroup", "create the turn's cgroup leaf", e);
    } else if (rung == .limits_only) return be.fail(H, protocol.code.unsupported, "turn needs an instance cgroup on the limits_only rung");

    const real_bin = (if (is_builtin) resolveBin(m, a, kind) else harness.resolveCommand(m, a, &ad)) catch |e| return if (!is_builtin)
        failMsg(a, protocol.code.not_found, "agent '{s}': command '{s}' not found or not usable ({s}): it must be an executable regular file (as root, owned by root), an absolute path or a name on the daemon's PATH", .{ ad.name, ad.command, @errorName(e) })
    else switch (e) {
        error.WrapperNotResolved => failMsg(a, protocol.code.unsupported, "{s}: found a wrapper script, not the native binary; set [agents] {s} = \"/path/to/native/{s}\"", .{ @tagName(kind), @tagName(kind), @tagName(kind) }),
        else => failMsg(a, protocol.code.not_found, "{s} binary not found ({s}) on the daemon's PATH or at [agents] {s} (as root it must be owned by root); install it or set [agents] {s} = \"/path/to/{s}\" and run pelican config reload (`pelican doctor` shows what the daemon finds)", .{ @tagName(kind), @errorName(e), @tagName(kind), @tagName(kind), @tagName(kind) }),
    };
    if (is_builtin and !credsConfigured(m, kind)) return be.fail(H, protocol.code.bad_params, noCredsMessage(kind));
    var cw: CredsWhy = .{};
    // Generic adapters: provider = "none" (config refuses others for now).
    const creds: agents.Creds = if (!is_builtin) .none else readCreds(m, a, kind, &cw) catch |e| {
        // The details (key, path, errno) go to the daemon log only: the
        // caller may be any instance owner, not the operator.
        switch (e) {
            error.CredsUnsafe => m.say("turn on {s}: {s} = \"{s}\": the key file must be a regular file (not a symlink) owned by the daemon user with mode 0600", .{ name, cw.key, cw.path }),
            error.CredsEmpty => m.say("turn on {s}: {s} = \"{s}\": the key file is empty or holds more than one line", .{ name, cw.key, cw.path }),
            error.CredsUnreadable => m.say("turn on {s}: {s} = \"{s}\": the daemon cannot read the key file ({s}, errno {d})", .{ name, cw.key, cw.path, @tagName(cw.errno), @intFromEnum(cw.errno) }),
            error.OutOfMemory => return be.fail(H, protocol.code.internal, "out of memory reading the key file"),
        }
        return be.fail(H, protocol.code.permission_denied, credsFailMessage(kind));
    };
    // The arena copy of the credential, wiped however start ends (the
    // gateway keeps its own copy; auth.json is written before this runs).
    defer switch (creds) {
        .none => {},
        inline else => |v| std.crypto.secureZero(u8, @constCast(v)),
    };
    // a2-creds: an API key or OAuth token never enters the instance. The
    // CLI gets the instance's placeholder token and the gateway's URL; the
    // gateway (daemon side) swaps in the real credential.
    var token: gateway.Token = undefined;
    var gw_route: ?gateway.Route = null;
    var cli_creds = creds;
    var gw_base: ?[]const u8 = null;
    var gw_port: u16 = gateway.default_port;
    var host_lfd: i32 = -1;
    defer if (host_lfd >= 0) fsx.closeFd(host_lfd);
    // Own net namespace: the listener is 127.0.0.1:3129 inside it; shared
    // host network (network = "host", limits_only): an ephemeral port on
    // the host's loopback.
    const gw_in_ns = rung != .limits_only and m.wantNetnsFor(name);
    switch (creds) {
        .api_key, .oauth_token => |real| {
            const which = switch (kind) {
                .claude => "agents.gateway.anthropic_upstream",
                .codex => "agents.gateway.openai_upstream",
            };
            const url = upstreamUrl(m, kind);
            const up = gateway.parseUpstream(url, m.cfg.agents.@"gateway.allow_http_loopback") catch |e|
                return failMsg(a, protocol.code.bad_params, "{s}: '{s}' is not usable ({s}): https://host[:port][/path]; http:// only to a loopback host with agents.gateway.allow_http_loopback = true", .{ which, url, @errorName(e) });
            if (up.tls) gateway.loadCa(m.gpa, m.io) catch |e|
                return failMsg(a, protocol.code.internal, "credential gateway: cannot load the system CA bundle ({s}); install ca-certificates", .{@errorName(e)});
            token = gatewayToken(m, name) catch return be.fail(H, protocol.code.internal, "credential gateway: cannot mint a token");
            gw_route = .{ .upstream = up, .key = real, .style = if (kind == .codex or creds == .oauth_token) .bearer else .x_api_key };
            cli_creds = if (creds == .api_key) .{ .api_key = &token } else .{ .oauth_token = &token };
            if (!gw_in_ns) {
                const l = gateway.listenHostLoopback() catch return be.fail(H, protocol.code.internal, "credential gateway: cannot listen on host loopback");
                host_lfd = l.fd;
                gw_port = l.port;
            }
            gw_base = std.fmt.allocPrint(a, "http://127.0.0.1:{d}{s}", .{ gw_port, if (kind == .claude) gateway.anthropic_prefix else gateway.openai_prefix }) catch return be.fail(H, protocol.code.internal, "out of memory");
        },
        .none, .codex_auth_json => {},
    }
    // dx-secrets: the configured providers and git / header secrets granted
    // to this instance join the gateway; a custom adapter's provider gets
    // the placeholder token and its /p/<provider> URL (never the key).
    // Grants match daemon records only: the spawner uid, the project and
    // unique id in the launch record (never the instance's name).
    const idn = m.idents.get(name);
    const who: egress.secrets.Who = .{ .owner = m.owners.get(name), .instance = name, .iid = if (idn) |d| d.iid else "", .project = if (idn) |d| d.project else "", .agent = ad.name };
    const led = egress.secrets.ledgerAt(m.gpa, m.data_fd);
    var sx = egress.secrets.forTurn(a, &m.cfg, led, who) catch return be.fail(H, protocol.code.internal, "out of memory");
    defer sx.wipe();
    for (sx.skipped.items) |why| m.say("turn on {s}: {s}", .{ name, why });
    var gw_routes: std.ArrayList(gateway.ProviderRoute) = .empty;
    if (gw_route) |r| {
        const bname: []const u8 = if (kind == .claude) "anthropic" else "openai";
        const bg = egress.secrets.builtinGrant(&m.cfg, bname, who);
        if (!bg.ok) return failMsg(a, protocol.code.permission_denied, "provider '{s}' is not granted to instance '{s}' ([providers.{s}] grant)", .{ bname, name, bname });
        var pr = gateway.Gateway.builtinRoute(if (kind == .claude) .anthropic else .openai, r);
        pr.models = bg.models;
        pr.route.upstream.allow_private = bg.allow_private;
        pr.scopes = egress.secrets.scopes(a, led, &m.cfg, bname, who) catch return be.fail(H, protocol.code.internal, "out of memory");
        gw_routes.append(a, pr) catch return be.fail(H, protocol.code.internal, "out of memory");
    }
    gw_routes.appendSlice(a, sx.routes.items) catch return be.fail(H, protocol.code.internal, "out of memory");
    const ad_provider = !is_builtin and !std.mem.eql(u8, ad.provider, "none");
    if (ad_provider and !sx.has(ad.provider))
        return failMsg(a, protocol.code.permission_denied, "agent '{s}': provider '{s}' is not granted to instance '{s}' or its key cannot be read (the daemon log says which)", .{ ad.name, ad.provider, name });
    const need_gw = gw_routes.items.len > 0;
    if (need_gw and gw_route == null) {
        for (sx.routes.items) |r| if (r.route.upstream.tls) {
            gateway.loadCa(m.gpa, m.io) catch |e|
                return failMsg(a, protocol.code.internal, "credential gateway: cannot load the system CA bundle ({s}); install ca-certificates", .{@errorName(e)});
            break;
        };
        token = gatewayToken(m, name) catch return be.fail(H, protocol.code.internal, "credential gateway: cannot mint a token");
        if (!gw_in_ns) {
            const l = gateway.listenHostLoopback() catch return be.fail(H, protocol.code.internal, "credential gateway: cannot listen on host loopback");
            host_lfd = l.fd;
            gw_port = l.port;
        }
    }
    if (ad_provider) {
        cli_creds = .{ .api_key = &token };
        gw_base = std.fmt.allocPrint(a, "http://127.0.0.1:{d}/p/{s}", .{ gw_port, ad.provider }) catch return be.fail(H, protocol.code.internal, "out of memory");
    }
    const git_env = if (need_gw) egress.secrets.gitEnv(a, std.fmt.allocPrint(a, "http://127.0.0.1:{d}", .{gw_port}) catch return be.fail(H, protocol.code.internal, "out of memory"), &token, sx.gits.items) catch
        return be.fail(H, protocol.code.internal, "out of memory") else &.{};
    // Redacted from events: the placeholder (the real key is not there).
    const secret: []const u8 = if (need_gw) &token else "";

    // The ids this instance runs as (root + full: its own pool uid), on
    // record before anything is handed to them, as a launch does.
    m.refreshLaunchRecord(a, name, m.specs.get(name) orelse .{}) catch |e| return be.fromError(H, a, "store", "launch record", e);
    const ids = m.instanceIds(name) catch |e| return be.fromError(H, a, "isolation", "instance ids", e);
    const home_fd = openHome(m, name, ids.uid, ids.gid) catch |e|
        return if (isDiskFull(e)) diskFullMsg(m, a, name, "prepare the agent home", e) else be.fromError(H, a, "agent", "prepare agent home", e);
    defer fsx.closeFd(home_fd);
    // A stored session the CLI has no record of (an earlier turn killed
    // after printing its id, before writing it) cannot be resumed: drop it
    // and start fresh instead of failing every turn from now on.
    if (am.session) |sid| if (is_builtin and sessionPresence(home_fd, kind, sid) == .missing) {
        m.say("turn on {s}: stored session {s} has no session file in the agent home; starting a fresh session", .{ name, sid });
        notices.append(a, std.fmt.allocPrint(a, "stored session {s} cannot be resumed ({s} has no record of it: an earlier turn ended before it was written); this turn starts a fresh session", .{ sid, @tagName(kind) }) catch "stored session cannot be resumed; starting a fresh one") catch {};
        am.session = null;
        session_mod.write(m, a, name, sess, am) catch |e| m.say("turn on {s}: cannot clear the stale session in session {s}: {s}", .{ name, sess, @errorName(e) });
    };
    const inst_dir = std.fmt.allocPrint(a, "{s}/instances/{s}", .{ m.st.abs_dir, name }) catch return be.fail(H, protocol.code.internal, "out of memory");
    const host_home = std.fmt.allocPrint(a, "{s}/agent", .{inst_dir}) catch return be.fail(H, protocol.code.internal, "out of memory");

    const pkg = harness.bindRoot(a, &ad, real_bin);
    // Full rung: what is bound at /opt/pelican/agents/<kind> (the binary,
    // or codex's package dir) and the binary's path inside.
    const full_dst = std.fmt.allocPrint(a, "/" ++ full_bin_dir ++ "/{s}", .{ad.name}) catch return be.fail(H, protocol.code.internal, "out of memory");
    const root_dir = pkg orelse (std.fs.path.dirname(real_bin) orelse "/");
    const full_bin = std.fmt.allocPrint(a, "{s}{s}", .{ full_dst, real_bin[root_dir.len..] }) catch return be.fail(H, protocol.code.internal, "out of memory");
    const host_ws = std.fmt.allocPrint(a, "{s}/workspace", .{inst_dir}) catch return be.fail(H, protocol.code.internal, "out of memory");
    const paths: agents.Paths = if (rung == .full) .{ .bin = full_bin, .home = "/" ++ full_home } else .{ .bin = real_bin, .home = host_home, .workspace = host_ws };
    const base_url = if (!is_builtin) "" else switch (kind) {
        .claude => m.cfg.agents.claude_base_url,
        .codex => m.cfg.agents.codex_base_url,
    };
    const sandboxed = rung == .full or rung == .light;
    var nwhy: []const u8 = "";
    // d5-mcp MCP servers, hooks and settings are the built-in CLIs' formats.
    const nat: Native = if (!is_builtin) .{} else nativeFor(m, a, kind, am, sandboxed, &nwhy) catch |e| return switch (e) {
        error.OutOfMemory => be.fail(H, protocol.code.internal, "out of memory"),
        error.InvalidSpec => be.fail(H, protocol.code.bad_params, nwhy),
    };
    const spec: agents.TurnSpec = .{
        .kind = kind,
        .prompt = req.prompt,
        .sandboxed = sandboxed,
        .session = am.session,
        .fork_session = am.fork_session and am.session != null,
        .model = am.model,
        .allowed_tools = am.tools,
        // text_delta events (claude); codex prints whole messages only.
        .partial = true,
        .base_url = gw_base orelse if (base_url.len > 0) base_url else null,
        .mcp = nat.mcp,
        .hooks = nat.hooks,
        .settings = nat.settings,
        .prompt_stdin = delivery == .stdin,
    };
    // file / stdin prompts: a 0600 file in the agent home, rewritten every
    // turn (stdin: opened before the launch as the harness's stdin).
    if (delivery != .argv) writeHomeFile(home_fd, .{ .path = agents.adapter.prompt_file_rel, .contents = req.prompt, .secret = true }, ids.uid, ids.gid) catch |e|
        return if (isDiskFull(e)) diskFullMsg(m, a, name, "agent home: write the prompt file", e) else failMsg(a, protocol.code.internal, "agent home: cannot write the prompt file ({s})", .{@errorName(e)});
    var stdin: isolation.Stdio = .devnull;
    var stdin_fd: i32 = -1;
    defer if (stdin_fd >= 0) fsx.closeFd(stdin_fd);
    if (delivery == .stdin) {
        const r = fsx.openat2(home_fd, agents.adapter.prompt_file_rel, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
        if (linux.errno(r) != .SUCCESS) return failMsg(a, protocol.code.internal, "agent home: cannot open the prompt file ({s})", .{@tagName(linux.errno(r))});
        stdin_fd = @intCast(r);
        stdin = .{ .fd = stdin_fd };
        // The open fd is all the CLI needs: the prompt does not stay on disk.
        unlinkHomeFile(home_fd, agents.adapter.prompt_file_rel) catch {};
    }
    const plan = harness.planFor(a, &ad, spec, paths, cli_creds) catch |e| return switch (e) {
        error.OutOfMemory => be.fail(H, protocol.code.internal, "out of memory"),
        error.CredsMismatch => be.fail(H, protocol.code.bad_params, "the configured credential does not fit this agent"),
        error.InvalidSpec => be.fail(H, protocol.code.bad_params, "invalid turn (prompt, model, tools, session id, MCP servers, hooks or settings)"),
    };
    for (plan.files) |f| writeHomeFile(home_fd, f, ids.uid, ids.gid) catch |e|
        return if (isDiskFull(e)) diskFullMsg(m, a, name, std.fmt.allocPrint(a, "agent home: write {s}", .{f.path}) catch "agent home", e) else failMsg(a, protocol.code.internal, "agent home: cannot write {s} ({s})", .{ f.path, @errorName(e) });
    // d5-mcp: an MCP config or hooks file from an earlier turn that this
    // plan no longer has (server or hooks removed) must stop applying.
    if (is_builtin) for (agents.optionalFiles(kind)) |opt| {
        const planned = for (plan.files) |f| {
            if (std.mem.eql(u8, f.path, opt)) break true;
        } else false;
        if (!planned) unlinkHomeFile(home_fd, opt) catch |e|
            return failMsg(a, protocol.code.internal, "agent home: cannot remove a stale {s} ({s})", .{ opt, @errorName(e) });
    };
    // API-key (gateway) mode: an auth.json left from codex_auth_json mode
    // would hold a live credential the gateway no longer stands in for.
    if (is_builtin and kind == .codex and creds != .codex_auth_json) unlinkHomeFile(home_fd, agents.codex.config_dir ++ "/auth.json") catch |e|
        return failMsg(a, protocol.code.internal, "agent home: cannot remove a stale {s}/auth.json ({s})", .{ agents.codex.config_dir, @errorName(e) });

    var env: std.ArrayList([]const u8) = .empty;
    // codex's bundled tools (rg) come first on PATH, as its npm wrapper does.
    const path_env = if (is_builtin and kind == .codex and pkg != null) blk: {
        const r = pkg.?;
        break :blk
        std.fmt.allocPrint(a, "PATH={s}/codex-path:{s}", .{ if (rung == .full) full_dst else r, modules.default_path["PATH=".len..] }) catch return be.fail(H, protocol.code.internal, "out of memory");
    } else modules.default_path;
    env.append(a, path_env) catch return be.fail(H, protocol.code.internal, "out of memory");
    for (plan.env) |e| env.append(a, std.fmt.allocPrint(a, "{s}={s}", .{ e.name, e.value }) catch return be.fail(H, protocol.code.internal, "out of memory")) catch return be.fail(H, protocol.code.internal, "out of memory");
    for (git_env) |e| env.append(a, std.fmt.allocPrint(a, "{s}={s}", .{ e[0], e[1] }) catch return be.fail(H, protocol.code.internal, "out of memory")) catch return be.fail(H, protocol.code.internal, "out of memory");
    env.append(a, std.fmt.allocPrint(a, "PELICAN_INSTANCE={s}", .{name}) catch "PELICAN_INSTANCE=") catch {};
    // /etc/profile is not read (no login shell): locale and CA bundle here.
    env.appendSlice(a, &agent_env) catch {};
    if (rung != .full) env.append(a, std.fmt.allocPrint(a, "TMPDIR={s}/tmp", .{inst_dir}) catch "TMPDIR=/tmp") catch {};

    // No core dump of a process holding the key in its env.
    var extra: modules.LaunchExtra = .{ .stdout = .pipe, .stderr = .pipe, .rlimits = &no_core, .private_net = need_gw and gw_in_ns };
    var bin_binds: []images.OpenBind = &.{};
    defer images.closeBinds(bin_binds);
    if (rung == .full) {
        var failed: []const u8 = "";
        const src = root_dir;
        bin_binds = images.store.openBinds(a, &.{.{ .src = src, .dst = full_dst }}, &failed) catch |e|
            return failMsg(a, protocol.code.permission_denied, "{s} binary {s}: cannot bind it read-only into the instance ({s}); every directory on its path must be root-owned and not group/other-writable", .{ ad.name, src, @errorName(e) });
        const binds = a.alloc(isolation.Bind, 2) catch return be.fail(H, protocol.code.internal, "out of memory");
        binds[0] = .{ .src = src, .src_fd = bin_binds[0].src_fd, .dst = full_dst[1..] };
        binds[1] = .{ .src = host_home, .src_fd = home_fd, .dst = full_home, .writable = true };
        extra.binds = binds;
    } else if (rung == .light) {
        extra.ro_paths = a.dupe([]const u8, &.{pkg orelse real_bin}) catch return be.fail(H, protocol.code.internal, "out of memory");
        extra.rw_paths = a.dupe([]const u8, &.{host_home}) catch return be.fail(H, protocol.code.internal, "out of memory");
    }
    if (holder != null and m.wantEgressFor(name, rung)) env.appendSlice(a, &egress.proxy_env) catch {};
    const ls: modules.LaunchSpec = .{ .argv = plan.argv, .env = env.items, .cwd = "/workspace" };
    const oom_base = m.oomBase(name);
    // Full + network allow: the egress proxy listens in the turn's net
    // namespace before the CLI runs (as for a program launch).
    // a2-creds: the gateway's listener too (own netns only).
    var pg: modules.PreGoCtx = .{ .m = m, .name = name, .pid_record = g == null and holder == null, .egress = m.wantEgressFor(name, rung) and holder == null, .gateway = need_gw and gw_in_ns and holder == null };
    // Cgroup-less: the crash-recovery pid record is committed before the
    // CLI runs, whatever else the hook does (egress, gateway).
    if (pg.needed()) isolation.test_hooks.pre_go = .{ .ctx = &pg, .run = modules.PreGoCtx.run };
    defer isolation.test_hooks.pre_go = null;
    defer if (pg.gw_fd >= 0) fsx.closeFd(pg.gw_fd);
    // The turn marker exists before the CLI can run; a turn that never
    // gets going removes it (and its pid record) again.
    if (!setMarker(m, name, turn_running_file, true))
        return failMsg(a, protocol.code.internal, "turn: cannot write instances/{s}/{s} (crash recovery needs it)", .{ name, turn_running_file });
    var going = false;
    defer if (!going) {
        _ = setMarker(m, name, turn_running_file, false);
        if (g == null and holder == null) m.dropPidRecord(name);
    };
    const child = if (holder) |hc| blk: {
        // Joining the holder: the gateway listens in its net namespace.
        // Only in the namespace the holder was launched in: a pid that now
        // names another process (holder gone, pid reused) is refused.
        if (need_gw and gw_in_ns) {
            const want = m.holderNetId(name) orelse
                return failMsg(a, protocol.code.internal, "turn on '{s}': the namespace holder's net namespace was not recorded at launch; cannot place the credential gateway safely (hibernate and resume the instance)", .{name});
            pg.gw_fd = m.listenInChildNs(name, hc.pid, want, gateway.default_port) catch |e|
                return modules.launchFail(H, a, "turn (gateway listener)", e, m.launchDiag());
        }
        var diag: isolation.Diag = .{};
        const rl = std.mem.concat(a, isolation.Rlimit, &.{ m.fsizeRlimitFor(a, name) orelse &.{}, &no_core }) catch return be.fail(H, protocol.code.internal, "out of memory");
        break :blk m.joinHolder(a, name, hc, .{ .argv = ls.argv, .env = ls.env, .cwd = ls.cwd, .stdin = stdin, .stdout = .pipe, .stderr = .pipe, .diag = &diag, .rlimits = rl, .cgroup_fd = if (leaf_fd >= 0) leaf_fd else null }) catch |e| {
            if (diag.len > 0) m.setLaunchDiag("{s}", .{diag.message()});
            return modules.launchFail(H, a, "turn (join)", e, m.launchDiag());
        };
    } else m.launchWith(a, name, meta.image[0..meta.image_len], if (g != null) leaf_fd else null, ls, stdin, extra) catch |e| {
        if (pg.listen_fd >= 0) fsx.closeFd(pg.listen_fd);
        if (pg.refused) |why| return modules.launchFail(H, a, "turn", why, m.launchDiag());
        return modules.launchFail(H, a, "turn", e, m.launchDiag());
    };
    var proxy: ?*egress.Proxy = null;
    if (pg.listen_fd >= 0) {
        proxy = m.egressServe(name, pg.listen_fd) catch {
            m.killTransient(child, name);
            return failMsg(a, protocol.code.internal, "turn: egress proxy: {s}", .{m.launchDiag()});
        };
    }
    var gw: ?*gateway.Gateway = null;
    // The daily budget is the instance's, over all its sessions (not the
    // session's own count: switching sessions must not reset it).
    const inst_day = utcDay();
    const inst_day_base = session_mod.instDayTokens(m, a, name, inst_day);
    if (need_gw) {
        const lfd = if (gw_in_ns) pg.gw_fd else host_lfd;
        if (gw_in_ns) pg.gw_fd = -1 else host_lfd = -1;
        gw = gateway.Gateway.startOn(m.gpa, lfd, .{
            .token = token,
            .providers = gw_routes.items,
            .ledger = led,
            .global_max = m.cfg.security.egress_max_connections,
            .extra_paths = m.cfg.agents.@"gateway.extra_paths",
            .max_request_body = m.cfg.agents.@"gateway.max_request_body",
            .max_tokens_per_day = m.cfg.agents.max_tokens_per_day,
            .instance = name,
            .day_base = inst_day_base,
            .day = utcDay(),
            // Unauthenticated connections: a short head deadline and a small
            // cap of their own (on host loopback any local process can connect).
            .header_timeout_ms = 5000,
            .preauth_max = if (gw_in_ns) 16 else 8,
            .io = m.io,
        }) catch {
            if (proxy) |px| px.stop();
            m.killTransient(child, name);
            return be.fail(H, protocol.code.internal, "turn: credential gateway: cannot start (out of memory or threads)");
        };
    }
    if (g == null and !modules.hasPidNs(child)) {
        if (gw) |x| x.stop();
        if (proxy) |px| px.stop();
        m.killTransient(child, name);
        return be.fail(H, protocol.code.unsupported, "no instance cgroup and no pid namespace: the daemon could not stop what the agent starts");
    }
    var owned = child;
    var h: be.TurnHandle = .{
        .exec = modules.takeExec(a, &owned),
        .sink = undefined,
        .timeout_ms = if (req.timeout_s) |s| @min(s, 7 * 24 * 3600) * 1000 else config.effectiveTurnTimeoutMs(&m.cfg),
        .kill_fd = if (leaf_fd >= 0) modules.dupFd(leaf_fd) else if (g) |grp| modules.dupFd(grp.fd) else -1,
    };
    m.oomWatch(name, &h.exec, oom_base);
    iso_backend.destroy(owned);
    meta.last_active_ms = loop_mod.wallMs();

    const t = Turn.create(m, name, sess, &ad, am, secret, proxy, gw, meta.created_ms, h.exec.pidfd, if (g) |grp| grp.fd else -1, leaf_fd) catch {
        if (gw) |x| x.stop();
        if (proxy) |px| px.stop();
        _ = linux.pidfd_send_signal(h.exec.pidfd, .KILL, null, 0);
        if (h.kill_fd >= 0) cgroup.killAll(.{ .path = "", .fd = h.kill_fd }) catch {};
        for ([_]i32{ h.exec.stdout_fd, h.exec.stderr_fd, h.exec.oom_fd, h.kill_fd }) |fd| fsx.closeFd(fd);
        // The pidfd's zombie is reaped by the kernel once closed (we are
        // not its parent waiter of record after the kill): best effort.
        fsx.closeFd(h.exec.pidfd);
        return be.fail(H, protocol.code.internal, "out of memory; turn killed");
    };
    h.sink = .{ .ptr = t, .vt = &Turn.vtable };
    t.inst_day = inst_day;
    t.inst_day_base = inst_day_base;
    going = true;
    t.notices = t.dupeAll(notices.items);
    t.pid_record = g == null and holder == null;
    admission.started(m, name, kind, t.cg_fd, @intFromPtr(t), admission.reservation(m, name, switch (kind) {
        .claude => .claude,
        .codex => .codex,
    }));
    m.say("turn on {s}: {s} started (session {s}, harness session {s}{s})", .{ name, ad.name, sess, am.session orelse "new", if (holder != null) ", joined the instance's namespaces" else "" });
    return .{ .ok = h };
}

/// What the namespace anchor of an agent instance is launched with so a
/// turn can join it: every session's agent binary (full: bound read-only
/// at /opt/pelican/agents/<kind>; light: a Landlock read path), the agent
/// home (writable), and its own loopback for the credential gateway.
pub const AnchorBinds = struct {
    binds: std.ArrayList(images.OpenBind) = .empty,
    home_fd: i32 = -1,
    pub fn deinit(b: *AnchorBinds) void {
        images.closeBinds(b.binds.items);
        fsx.closeFd(b.home_fd);
    }
};

pub fn anchorExtra(m: *Modules, a: std.mem.Allocator, name: []const u8, x: *modules.LaunchExtra) !AnchorBinds {
    var out: AnchorBinds = .{};
    errdefer out.deinit();
    const names = session_mod.list(m, a, name);
    if (names.len == 0) return out;
    const rung = m.rung orelse return out;
    if (rung == .limits_only) return out;
    x.private_net = m.wantNetns();
    var binds: std.ArrayList(isolation.Bind) = .empty;
    var ro: std.ArrayList([]const u8) = .empty;
    var seen = [_]bool{false} ** @typeInfo(agents.Kind).@"enum".fields.len;
    for (names) |s| {
        const sm = session_mod.read(m, a, name, s) orelse continue;
        const kind = agents.Kind.parse(sm.kind) orelse continue;
        if (seen[@intFromEnum(kind)]) continue;
        seen[@intFromEnum(kind)] = true;
        // Not resolvable now: the turn reports it with the full message.
        const real_bin = resolveBin(m, a, kind) catch continue;
        const pkg = packageRoot(a, kind, real_bin);
        const root_dir = pkg orelse (std.fs.path.dirname(real_bin) orelse "/");
        if (rung == .full) {
            const dst = try std.fmt.allocPrint(a, "/" ++ full_bin_dir ++ "/{s}", .{@tagName(kind)});
            var failed: []const u8 = "";
            const ob = images.store.openBinds(a, &.{.{ .src = root_dir, .dst = dst }}, &failed) catch continue;
            try out.binds.append(a, ob[0]);
            try binds.append(a, .{ .src = root_dir, .src_fd = ob[0].src_fd, .dst = dst[1..] });
        } else try ro.append(a, pkg orelse real_bin);
    }
    const ids = try m.instanceIds(name);
    out.home_fd = try openHome(m, name, ids.uid, ids.gid);
    const host_home = try std.fmt.allocPrint(a, "{s}/instances/{s}/agent", .{ m.st.abs_dir, name });
    if (rung == .full) {
        try binds.append(a, .{ .src = host_home, .src_fd = out.home_fd, .dst = full_home, .writable = true });
        x.binds = binds.items;
    } else {
        x.ro_paths = ro.items;
        x.rw_paths = try a.dupe([]const u8, &.{host_home});
    }
    return out;
}

// ---- the sink ------------------------------------------------------------------

pub const Turn = struct {
    m: *Modules,
    /// Holds name, meta copy, session, result message.
    arena: std.heap.ArenaAllocator,
    name: []const u8,
    /// The admission class (a generic adapter counts as claude).
    kind: agents.Kind,
    /// The adapter name (`agent` in events; the v0.2 kind for built-ins).
    agent: []const u8 = "",
    /// A built-in (claude/codex): session files are checked in the home.
    builtin: bool = true,
    /// `result = "exit-code"`: no result event needed; the exit decides.
    exit_result: bool = false,
    /// `session_id = "none"`: session events are ignored.
    no_session: bool = false,
    meta: Meta,
    parser: agents.Parser,
    secret: []const u8,
    owner: ?u32,
    started_ms: i64,
    /// The instance this turn belongs to: its created_ms when the turn
    /// started. A destroyed-then-respawned same-name instance differs.
    created_ms: i64,
    /// Own dups: the leader's pidfd and the instance cgroup (-1: none), so
    /// stopFor can kill and wait without the server, and the end of the
    /// turn never resolves the cgroup by name.
    pidfd: i32 = -1,
    cg_fd: i32 = -1,
    /// dx-env: the turn's own cgroup leaf `t-<session>-<seq>` (dir fd, -1 =
    /// none): kills and the end-of-tree check use it, so processes of the
    /// environment outside the turn are never touched.
    leaf_fd: i32 = -1,
    /// The agent session this turn runs in (arena).
    sess: []const u8 = session_mod.default_name,
    /// Stopped by its instance (hibernate, destroy, storage): no longer in
    /// the registry; its end touches neither cgroup nor agent.json.
    detached: bool = false,
    /// Killed by the storage stop (stopStart): the turn says so instead of
    /// "exited on signal 9 without a result event" (jf2-root2).
    storage_stop: bool = false,
    /// A stream session id that failed validation: the turn fails.
    bad_session: bool = false,
    /// Latest session id only (bounded, no arena growth).
    session_buf: [max_session]u8 = undefined,
    session_len: usize = 0,
    /// Latest result only; message in gpa, at most max_event_str bytes.
    result: ?CliResult = null,
    /// The turn ended with an ok result (admission learns only from these).
    succeeded: bool = false,
    /// Its journaled `<inst>.agent.result` was handed out.
    result_pushed: bool = false,
    usage: ?agents.Usage = null,
    tools: u32 = 0,
    tail: [stderr_tail]u8 = undefined,
    tail_len: usize = 0,
    /// The turn's egress proxy (full rung, network allow); stopped at the end.
    proxy: ?*egress.Proxy = null,
    /// The turn's credential gateway (a2-creds); stopped at the end, its
    /// usage added to agent.json.
    gw: ?*gateway.Gateway = null,
    /// The turn-time settings it started with (reload.turnHashes): a
    /// reload changing one lists this turn as drifted until it ends.
    cfg_h: @import("reload.zig").TurnHashes = @splat(0),
    /// Notices from start (stale session dropped, instance resumed), sent
    /// before the CLI's first event (arena).
    notices: []const []const u8 = &.{},
    notices_sent: bool = false,
    /// No cgroup: the launch committed a crash-recovery pid record.
    pid_record: bool = false,
    /// Monotonic ms of the last incremental usage save (persistUsage).
    usage_saved_ms: i64 = 0,
    usage_saved: gateway.Gateway.Snapshot = .{},
    /// The instance-wide day count (session.DayUsage) when the turn
    /// started: the gateway's budget base, and what saveInstUsage adds to.
    inst_day: u64 = 0,
    inst_day_base: u64 = 0,
    /// Set by admission's stall detection (jf2-mem) before it kills the
    /// tree: the turn fails with this message, not its exit status.
    stall_buf: [256]u8 = undefined,
    stall_len: usize = 0,
    /// Why the daemon stopped this turn's instance (noteStop: a governor
    /// eviction, an OOM kill it saw first); empty = unknown.
    stop_why_buf: [stop_why_max]u8 = undefined,
    stop_why_len: usize = 0,

    const vtable: be.TurnSink.VTable = .{ .stdout = onStdout, .stderr = onStderr, .finish = onFinish };

    /// Fail this turn now with `msg` (stall detection, jf2-mem): its whole
    /// tree is killed; the server then reports the exit through onFinish,
    /// which answers with the message.
    pub fn failStalled(t: *Turn, msg: []const u8) void {
        if (t.stall_len > 0) return;
        const n = @min(msg.len, t.stall_buf.len);
        @memcpy(t.stall_buf[0..n], msg[0..n]);
        t.stall_len = n;
        t.killTree();
    }

    fn create(m: *Modules, name: []const u8, sess: []const u8, ad: *const agents.Adapter, am: Meta, secret: []const u8, proxy: ?*egress.Proxy, gw: ?*gateway.Gateway, created_ms: i64, pidfd: i32, cg_fd: i32, leaf_fd: i32) !*Turn {
        const t = try m.gpa.create(Turn);
        errdefer m.gpa.destroy(t);
        t.* = .{
            .m = m,
            .arena = .init(m.gpa),
            .name = undefined,
            .kind = ad.builtin orelse .claude,
            .builtin = ad.builtin != null,
            .exit_result = ad.result == .exit_code,
            .no_session = ad.session_id != .event,
            .meta = undefined,
            .parser = undefined,
            .secret = undefined,
            .owner = m.owners.get(name),
            .started_ms = loop_mod.wallMs(),
            .created_ms = created_ms,
            .proxy = proxy,
            .cfg_h = @import("reload.zig").turnHashes(&m.cfg),
        };
        errdefer t.arena.deinit();
        t.pidfd = modules.dupFd(pidfd);
        errdefer fsx.closeFd(t.pidfd);
        if (cg_fd >= 0) t.cg_fd = modules.dupFd(cg_fd);
        errdefer fsx.closeFd(t.cg_fd);
        if (leaf_fd >= 0) t.leaf_fd = modules.dupFd(leaf_fd);
        errdefer fsx.closeFd(t.leaf_fd);
        if (t.pidfd < 0 or (cg_fd >= 0 and t.cg_fd < 0) or (leaf_fd >= 0 and t.leaf_fd < 0)) return error.OutOfMemory;
        const a = t.arena.allocator();
        t.name = try a.dupe(u8, name);
        t.sess = try a.dupe(u8, sess);
        t.agent = try a.dupe(u8, ad.name);
        t.secret = try a.dupe(u8, secret);
        // A deep copy of every field (d5-mcp added nested ones): the end of
        // the turn rewrites agent.json from it.
        const blob = try std.json.Stringify.valueAlloc(m.gpa, am, .{ .emit_null_optional_fields = false });
        defer m.gpa.free(blob);
        t.meta = std.json.parseFromSliceLeaky(Meta, a, blob, .{ .allocate = .alloc_always }) catch return error.OutOfMemory;
        t.parser = try agents.Parser.init(m.gpa, ad.protocol, ad.max_line);
        errdefer t.parser.deinit();
        try m.turns.map.put(m.gpa, t.name, t);
        // Owned from here on (stopped by destroy); not on the error paths.
        t.gw = gw;
        return t;
    }

    fn dupeAll(t: *Turn, xs: []const []const u8) []const []const u8 {
        const a = t.arena.allocator();
        const out = a.alloc([]const u8, xs.len) catch return &.{};
        for (xs, out) |x, *o| o.* = a.dupe(u8, x) catch "";
        return out;
    }

    fn pushNotices(t: *Turn, a: std.mem.Allocator, out: *std.ArrayList(be.Event)) void {
        if (t.notices_sent) return;
        t.notices_sent = true;
        for (t.notices) |n| {
            var o = protocol.Obj.init(a);
            o.str(a, "message", n) catch continue;
            t.push(a, out, "notice", o) catch {};
        }
    }

    fn session(t: *const Turn) ?[]const u8 {
        return if (t.session_len > 0) t.session_buf[0..t.session_len] else null;
    }

    /// Kill the whole tree: cgroup.kill on its own cgroup fd, then the
    /// leader's pidfd (cgroup-less: the leader is its pid namespace's
    /// init, so the namespace dies with it).
    fn killTree(t: *Turn) void {
        const fd = t.treeFd();
        if (fd >= 0) cgroup.killAll(.{ .path = "", .fd = fd }) catch {};
        if (t.pidfd >= 0) _ = linux.pidfd_send_signal(t.pidfd, .KILL, null, 0);
    }

    /// Whether the tree is gone: the leader exited and the cgroup is empty.
    fn treeGone(t: *Turn) bool {
        var pfd = [1]linux.pollfd{.{ .fd = t.pidfd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 0);
        if (!(linux.errno(rc) == .SUCCESS and rc > 0)) return false;
        const fd = t.treeFd();
        if (fd >= 0) return !(cgroup.isPopulated(.{ .path = "", .fd = fd }) catch false);
        return true;
    }

    /// The cgroup holding exactly this turn's tree: its leaf, else (an
    /// instance without leaves) the instance group.
    fn treeFd(t: *const Turn) i32 {
        return if (t.leaf_fd >= 0) t.leaf_fd else t.cg_fd;
    }

    fn destroy(t: *Turn) void {
        if (t.gw) |g| g.stop();
        if (t.proxy) |px| px.stop();
        if (!t.detached) if (t.m.turns.map.get(t.name)) |cur| if (cur == t) {
            _ = t.m.turns.map.remove(t.name);
        };
        if (t.result) |r| t.m.gpa.free(r.message);
        // The turn is over (tree killed): its pid record goes, unless a
        // newer turn of a same-name instance owns it now. The turn marker
        // stays until its agent.result is journaled and durable.
        if (t.m.turns.map.get(t.name) == null and t.pid_record) t.m.dropPidRecord(t.name);
        admission.finished(t.m, t.name, @intFromPtr(t), t.cg_fd, t.succeeded and !t.detached);
        // Its writes are measured on the next storage tick, not at the idle
        // interval (30 s): on XFS the hard wall is a stall seen within
        // wall_window_ms of the last growth (storage.noteHardRead), and a
        // turn whose writer the kernel refused usually ends right after.
        t.m.stor.markDirty(t.name);
        fsx.closeFd(t.leaf_fd);
        t.leaf_fd = -1;
        fsx.closeFd(t.pidfd);
        fsx.closeFd(t.cg_fd);
        t.parser.deinit();
        t.arena.deinit();
        t.m.gpa.destroy(t);
    }

    fn me(p: *anyopaque) *Turn {
        return @ptrCast(@alignCast(p));
    }

    const Collect = struct {
        t: *Turn,
        a: std.mem.Allocator,
        out: *std.ArrayList(be.Event),

        pub fn event(self: *Collect, ev: agents.Event) error{OutOfMemory}!void {
            try self.t.map(self.a, self.out, ev);
        }
    };

    fn cut(t: *Turn, a: std.mem.Allocator, s: []const u8) error{OutOfMemory}![]const u8 {
        const r = redact(a, s, t.secret);
        const c = if (r.len > max_event_str) r[0..max_event_str] else r;
        return a.dupe(u8, c);
    }

    fn push(t: *Turn, a: std.mem.Allocator, out: *std.ArrayList(be.Event), what: []const u8, o: protocol.Obj) error{OutOfMemory}!void {
        return t.pushAs(a, out, what, o, false);
    }

    /// `<inst>.agent.result`: journaled by the server (one per turn), so
    /// the turn marker can go once it is durable.
    fn pushResult(t: *Turn, a: std.mem.Allocator, out: *std.ArrayList(be.Event), o: protocol.Obj) error{OutOfMemory}!void {
        t.result_pushed = true;
        return t.pushAs(a, out, "result", o, true);
    }

    fn pushAs(t: *Turn, a: std.mem.Allocator, out: *std.ArrayList(be.Event), what: []const u8, o: protocol.Obj, durable: bool) error{OutOfMemory}!void {
        var obj = o;
        try obj.str(a, "instance", try a.dupe(u8, t.name));
        try obj.str(a, "agent", t.agent);
        try out.append(a, .{
            .topic = try std.fmt.allocPrint(a, "{s}.agent.{s}", .{ t.name, what }),
            .source = "pelican",
            .payload = obj.value(),
            .owner = t.owner,
            .durable = durable,
        });
    }

    /// `<inst>.agent.usage` with `"source":"gateway"`: this turn's counts
    /// at the credential gateway plus the instance's totals.
    fn gatewayUsageObj(a: std.mem.Allocator, u: gateway.Gateway.Snapshot, meta: Meta, max_day: u64, inst_day_tokens: u64) error{OutOfMemory}!protocol.Obj {
        var o = protocol.Obj.init(a);
        try o.str(a, "source", "gateway");
        try o.int(a, "requests", u.requests);
        try o.int(a, "input_tokens", u.input_tokens);
        try o.int(a, "output_tokens", u.output_tokens);
        try o.int(a, "refused", u.refused);
        try o.int(a, "total_requests", meta.usage_requests);
        try o.int(a, "total_input_tokens", meta.usage_input_tokens);
        try o.int(a, "total_output_tokens", meta.usage_output_tokens);
        try o.int(a, "day_tokens", inst_day_tokens);
        try o.int(a, "session_day_tokens", dayTokens(meta, utcDay()));
        if (max_day > 0) try o.int(a, "max_tokens_per_day", max_day);
        return o;
    }

    fn usageObj(a: std.mem.Allocator, u: agents.Usage) error{OutOfMemory}!protocol.Obj {
        var o = protocol.Obj.init(a);
        try o.int(a, "input_tokens", u.input_tokens);
        try o.int(a, "output_tokens", u.output_tokens);
        try o.int(a, "cache_read_tokens", u.cache_read_tokens);
        try o.int(a, "cache_write_tokens", u.cache_write_tokens);
        if (u.cost_usd) |c| try o.put(a, "cost_usd", .{ .float = c });
        return o;
    }

    fn map(t: *Turn, a: std.mem.Allocator, out: *std.ArrayList(be.Event), ev: agents.Event) error{OutOfMemory}!void {
        var o = protocol.Obj.init(a);
        switch (ev) {
            .session => |id| {
                if (t.no_session) return;
                if (!validSession(id, t.secret)) {
                    // Never persisted nor resumed: the turn fails.
                    t.bad_session = true;
                    try o.str(a, "message", try std.fmt.allocPrint(a, "the agent printed an invalid session id ({d} bytes); it is not saved and the turn fails", .{id.len}));
                    try t.push(a, out, "notice", o);
                    return;
                }
                @memcpy(t.session_buf[0..id.len], id);
                t.session_len = id.len;
                // id points into the parser's line buffer, which the next
                // line in this chunk may reuse or move: copy it.
                try o.str(a, "session", try a.dupe(u8, id));
                try o.boolean(a, "resumed", if (t.meta.session) |s| std.mem.eql(u8, s, id) else false);
                try t.push(a, out, "session", o);
            },
            .text_delta => |s| {
                try o.str(a, "text", try t.cut(a, s));
                try t.push(a, out, "text_delta", o);
            },
            .text => |s| {
                try o.str(a, "text", try t.cut(a, s));
                try t.push(a, out, "text", o);
            },
            .tool_use => |u| {
                t.tools += 1;
                try o.str(a, "id", try t.cut(a, u.id));
                try o.str(a, "name", try t.cut(a, u.name));
                try o.put(a, "input", try inputObject(a, u.input, t.secret));
                try t.push(a, out, "tool_use", o);
            },
            .tool_result => |r| {
                try o.str(a, "id", try t.cut(a, r.id));
                try o.str(a, "output", try t.cut(a, r.output));
                try o.boolean(a, "is_error", r.is_error);
                try t.push(a, out, "tool_result", o);
            },
            .usage => |u| {
                t.usage = u;
                try t.push(a, out, "usage", try usageObj(a, u));
            },
            .result => |r_cli| {
                // A turn the gateway refused for the daily budget fails
                // with pelican's reason, not the CLI's generic 429 text.
                var r = r_cli;
                if (!r.ok) if (t.gw) |g| if (g.budgetHit()) {
                    var bb: [384]u8 = undefined;
                    r.message = try std.fmt.allocPrint(a, "pelican: {s} (the agent said: {s})", .{ gateway.budgetMessage(&bb, t.name, t.m.cfg.agents.max_tokens_per_day), r.message });
                };
                const msg = try t.cut(a, r.message);
                const keep = try t.m.gpa.dupe(u8, msg);
                if (t.result) |old| t.m.gpa.free(old.message);
                t.result = .{ .ok = r.ok, .message = keep };
                try o.boolean(a, "ok", r.ok);
                try o.str(a, "message", try t.cut(a, r.message));
                // One journaled result per turn: a second CLI result is
                // an ordinary event.
                if (t.result_pushed) try t.push(a, out, "result", o) else try t.pushResult(a, out, o);
            },
            .notice => |s| {
                try o.str(a, "message", try t.cut(a, s));
                try t.push(a, out, "notice", o);
            },
            .progress => |s| {
                // Already JSON (pelican-jsonl progress.data, <= 64 KiB).
                const v = std.json.parseFromSliceLeaky(std.json.Value, a, try a.dupe(u8, s), .{}) catch return;
                try o.put(a, "data", v);
                try t.push(a, out, "progress", o);
            },
            .overlong => |n| {
                try o.str(a, "message", try std.fmt.allocPrint(a, "an output line over {d} bytes was dropped ({d} bytes)", .{ agents.default_max_line, n }));
                try t.push(a, out, "notice", o);
            },
            .unknown => {},
        }
    }

    /// tool_use `input` as a JSON object (agents.ToolUse.input is object
    /// text), redacted. Over max_event_str, or not an object after
    /// redaction: {"pelican_truncated": <first bytes as a string>}.
    fn inputObject(a: std.mem.Allocator, text: []const u8, secret: []const u8) error{OutOfMemory}!std.json.Value {
        const r = redact(a, text, secret);
        if (r.len <= max_event_str) {
            if (std.json.parseFromSliceLeaky(std.json.Value, a, r, .{ .duplicate_field_behavior = .use_last, .allocate = .alloc_always })) |v| {
                if (v == .object) return v;
            } else |_| {}
        }
        var o = protocol.Obj.init(a);
        try o.str(a, "pelican_truncated", try a.dupe(u8, r[0..@min(r.len, max_event_str)]));
        return o.value();
    }

    fn onStdout(p: *anyopaque, a: std.mem.Allocator, bytes: []const u8) []const be.Event {
        const t = me(p);
        var out: std.ArrayList(be.Event) = .empty;
        var c: Collect = .{ .t = t, .a = a, .out = &out };
        t.pushNotices(a, &out);
        t.parser.feed(bytes, &c) catch {};
        return out.items;
    }

    fn onStderr(p: *anyopaque, bytes: []const u8) void {
        const t = me(p);
        if (bytes.len >= t.tail.len) {
            @memcpy(&t.tail, bytes[bytes.len - t.tail.len ..]);
            t.tail_len = t.tail.len;
            return;
        }
        const keep = @min(t.tail_len, t.tail.len - bytes.len);
        std.mem.copyForwards(u8, t.tail[0..keep], t.tail[t.tail_len - keep .. t.tail_len]);
        @memcpy(t.tail[keep..][0..bytes.len], bytes);
        t.tail_len = keep + bytes.len;
    }

    fn onFinish(p: *anyopaque, a: std.mem.Allocator, end: be.TurnEnd) be.TurnFinish {
        const t = me(p);
        defer t.destroy();
        const m = t.m;
        var out: std.ArrayList(be.Event) = .empty;
        var c: Collect = .{ .t = t, .a = a, .out = &out };
        t.pushNotices(a, &out);
        t.parser.finish(&c) catch {};
        // Nothing of the turn outlives it: tool children left behind die
        // (its own cgroup fd, never a lookup by name).
        t.killTree();
        // The gateway's final counts (every request thread joined).
        const gu: ?gateway.Gateway.Snapshot = if (t.gw) |g| blk: {
            t.gw = null;
            break :blk g.stopWithUsage();
        } else null;
        // dx-secrets r1: provider / project / instance day counters on disk.
        if (gu != null) egress.secrets.saveLedger(m.gpa, m.data_fd) catch |e| m.say("turn on {s}: cannot save the gateway ledger: {s}", .{ t.name, @errorName(e) });
        const fail = struct {
            fn f(tt: *Turn, aa: std.mem.Allocator, o: *std.ArrayList(be.Event), code: []const u8, msg: []const u8) be.TurnFinish {
                // Every turn ends with one journaled result.
                if (!tt.result_pushed) {
                    var ro = protocol.Obj.init(aa);
                    ro.boolean(aa, "ok", false) catch {};
                    ro.str(aa, "error", code) catch {};
                    ro.str(aa, "message", msg) catch {};
                    tt.pushResult(aa, o, ro) catch {};
                }
                var ob = protocol.Obj.init(aa);
                ob.str(aa, "reason", code) catch {};
                ob.str(aa, "message", msg) catch {};
                tt.push(aa, o, "error", ob) catch {};
                return .{ .events = o.items, .result = .{ .fail = .{ .code = code, .message = msg } } };
            }
        }.f;
        // Same instance (not stopped, not destroyed and respawned)?
        const same = !t.detached and if (m.st.get(t.name)) |im| im.created_ms == t.created_ms else |_| false;
        if (!same) {
            const alive = if (m.st.get(t.name)) |im| im.created_ms == t.created_ms else |_| false;
            // The CLI already reported success (journaled as the turn's
            // result) before the instance was stopped: the agent's work is
            // done and the stop only killed what was left of its process
            // tree. The turn succeeds, so the reply agrees with the
            // journaled result, last_result and `await` (jf2-chaos2).
            if (doneBeforeStop(t.result_pushed, t.result)) {
                const r = t.result.?;
                var meta = t.meta;
                if (gu) |u| if (u.requests > 0) {
                    addUsage(&meta, u);
                    saveInstUsage(t, a, u);
                };
                const s = t.session();
                var saved = false;
                if (alive) {
                    if (s) |sid| meta.session = sid;
                    saved = s != null;
                    session_mod.write(m, a, t.name, t.sess, meta) catch {
                        saved = false;
                    };
                }
                const why = stopMessage(a, t.stop_why_buf[0..t.stop_why_len], end);
                m.say("turn on {s}: done ok=true; its instance was stopped right after the result ({s})", .{ t.name, why.msg });
                var o = protocol.Obj.init(a);
                o.str(a, "instance", a.dupe(u8, t.name) catch "") catch {};
                o.str(a, "agent", t.agent) catch {};
                o.boolean(a, "ok", true) catch {};
                o.str(a, "message", a.dupe(u8, r.message) catch "") catch {};
                if (s) |sid| o.str(a, "session", a.dupe(u8, sid) catch "") catch {};
                o.boolean(a, "session_saved", saved) catch {};
                o.int(a, "duration_ms", loop_mod.wallMs() - t.started_ms) catch {};
                o.int(a, "tool_calls", t.tools) catch {};
                o.str(a, "stopped_after_result", why.msg) catch {};
                if (t.usage) |u| if (usageObj(a, u)) |uo| o.put(a, "usage", uo.value()) catch {} else |_| {};
                if (gu) |u| if (gatewayUsageObj(a, u, meta, t.m.cfg.agents.max_tokens_per_day, instDayNow(t, u))) |uo| o.put(a, "gateway", uo.value()) catch {} else |_| {};
                // (t.succeeded stays false: admission learns nothing from a
                // process tree the governor killed.)
                return .{ .events = out.items, .result = .{ .ok = o.value() } };
            }
            // Hibernated or stopped (not destroyed): the tokens it spent still count.
            if (gu) |u| if (u.requests > 0) {
                if (alive) {
                    var meta = t.meta;
                    addUsage(&meta, u);
                    session_mod.write(m, a, t.name, t.sess, meta) catch {};
                    saveInstUsage(t, a, u);
                }
            };
            // The storage stop finished (detached) the turn before its end
            // was read: it still says why, not just "instance stopped".
            if (t.storage_stop and t.result == null and t.stop_why_len == 0) {
                const msg = storageStopMsg(m, a, t.name);
                m.say("turn on {s}: {s}", .{ t.name, msg });
                return fail(t, a, &out, protocol.code.limit_reached, msg);
            }
            const why = stopMessage(a, t.stop_why_buf[0..t.stop_why_len], end);
            m.say("turn on {s}: ended after its instance was stopped or destroyed ({s}); nothing saved", .{ t.name, why.msg });
            return fail(t, a, &out, why.code, why.msg);
        }
        // The next turn resumes this session only if the CLI can: it
        // reached a result (the session is written by then), or its
        // session file exists (a failed or killed turn that got far
        // enough). A session id printed but never written would fail
        // every later turn ("No conversation found").
        var persisted = true;
        const resumable = if (t.session()) |s| t.result != null or blk: {
            const hfd = openHomeRo(m, t.name) orelse break :blk false;
            defer fsx.closeFd(hfd);
            break :blk !t.builtin or sessionPresence(hfd, t.kind, s) != .missing;
        } else false;
        if (t.session() != null and !resumable) {
            m.say("turn on {s}: session {s} not saved: the turn ended before {s} wrote it", .{ t.name, t.session().?, t.agent });
            var no = protocol.Obj.init(a);
            no.str(a, "message", std.fmt.allocPrint(a, "session {s} was not saved: the turn ended before {s} wrote it; the next turn resumes the previous session (or starts fresh)", .{ t.session().?, t.agent }) catch "session not saved") catch {};
            t.push(a, &out, "notice", no) catch {};
        }
        // The stored session is gone on the CLI's side (it says so): clear
        // it and have the server retry once with a fresh session.
        const lost = t.meta.session != null and !(t.result != null and t.result.?.ok) and
            (lostSession(t.tail[0..t.tail_len]) or (if (t.result) |rr| lostSession(rr.message) else false));
        if (lost and !end.cancelled and !end.timed_out) {
            var cm = t.meta;
            if (gu) |u| {
                addUsage(&cm, u);
                saveInstUsage(t, a, u);
            }
            cm.session = null;
            const sid = t.meta.session.?;
            session_mod.write(m, a, t.name, t.sess, cm) catch |e| {
                // Not cleared: a retry would fail the same way. Reported.
                m.say("turn on {s}: cannot clear the lost session {s}: {s}; not retried", .{ t.name, sid, @errorName(e) });
                const why = if (isDiskFull(e)) diskFullWhy(m, a, t.name, e) else @errorName(e);
                return fail(t, a, &out, protocol.code.turn_failed, std.fmt.allocPrint(a, "{s} has no record of the stored session {s}, and clearing it failed ({s}); the turn was not retried", .{ t.agent, sid, why }) catch "stored session lost; clearing it failed");
            };
            m.say("turn on {s}: {s} has no record of session {s}; cleared it, retrying once with a fresh session", .{ t.name, t.agent, sid });
            var no = protocol.Obj.init(a);
            no.str(a, "message", std.fmt.allocPrint(a, "{s} has no record of the stored session {s}; it was cleared and the turn is retried once with a fresh session (through the admission queue)", .{ t.agent, sid }) catch "stored session lost; retrying fresh") catch {};
            t.push(a, &out, "notice", no) catch {};
            // No error event and no journaled result: the retry's are the
            // turn's. `result` answers only if the retry cannot be queued.
            return .{ .events = out.items, .retry = true, .result = .{ .fail = .{ .code = protocol.code.turn_failed, .message = std.fmt.allocPrint(a, "{s} has no record of the stored session {s}; it was cleared but the retry could not be queued; send the turn again", .{ t.agent, sid }) catch "stored session lost" } } };
        }
        const new_session = if (t.session()) |s| resumable and (t.meta.session == null or !std.mem.eql(u8, t.meta.session.?, s)) else false;
        const counted = if (gu) |u| u.requests > 0 else false;
        var meta = t.meta;
        if (counted) {
            addUsage(&meta, gu.?);
            saveInstUsage(t, a, gu.?);
        }
        if (new_session or counted) {
            if (m.st.get(t.name)) |_| {
                if (new_session) {
                    meta.session = t.session();
                    meta.fork_session = false;
                }
                session_mod.write(m, a, t.name, t.sess, meta) catch |e| {
                    if (new_session) persisted = false;
                    m.say("turn on {s}: cannot save agent.json (session, usage): {s}", .{ t.name, @errorName(e) });
                    var no = protocol.Obj.init(a);
                    const why = if (isDiskFull(e)) diskFullWhy(m, a, t.name, e) else @errorName(e);
                    no.str(a, "message", std.fmt.allocPrint(a, "the session and usage of this turn were not saved: {s}; the next turn resumes the previous session", .{why}) catch "the session and usage of this turn were not saved") catch {};
                    t.push(a, &out, "notice", no) catch {};
                };
            } else |_| {}
        }
        if (gu) |u| if (gatewayUsageObj(a, u, meta, t.m.cfg.agents.max_tokens_per_day, instDayNow(t, u))) |uo| {
            t.push(a, &out, "usage", uo) catch {};
        } else |_| {};
        const dur = loop_mod.wallMs() - t.started_ms;
        const tail = std.mem.trim(u8, redact(a, t.tail[0..t.tail_len], t.secret), " \t\r\n");
        const tail_msg = if (tail.len > 0) std.fmt.allocPrint(a, "; stderr: {s}", .{tail}) catch "" else "";
        if (end.cancelled) {
            m.say("turn on {s}: cancelled (client gone or daemon stopping); process tree killed", .{t.name});
            return fail(t, a, &out, protocol.code.shutting_down, "turn cancelled; its process tree was killed");
        }
        if (end.timed_out) {
            m.say("turn on {s}: timed out after {d} ms", .{ t.name, dur });
            return fail(t, a, &out, protocol.code.timeout, std.fmt.allocPrint(a, "turn timed out after {d}s; its whole process tree was killed{s}", .{ @divTrunc(dur, 1000), tail_msg }) catch "turn timed out");
        }
        if (t.stall_len > 0) {
            const msg = t.stall_buf[0..t.stall_len];
            m.say("turn on {s}: {s}", .{ t.name, msg });
            return fail(t, a, &out, protocol.code.turn_failed, a.dupe(u8, msg) catch "turn stalled: out of memory headroom");
        }
        if (t.bad_session) {
            m.say("turn on {s}: invalid session id from {s}; not saved", .{ t.name, t.agent });
            return fail(t, a, &out, protocol.code.turn_failed, std.fmt.allocPrint(a, "{s} printed an invalid session id (allowed: [A-Za-z0-9._:-], no leading '-', at most {d} bytes); it was not saved", .{ t.agent, max_session }) catch "invalid session id");
        }
        if (end.oom and t.result == null) {
            const lim = if (end.memory_max) |mx| std.fmt.allocPrint(a, "memory_max {d} MiB", .{mx >> 20}) catch "memory_max" else "memory_max unlimited";
            m.say("turn on {s}: killed: out of memory ({s})", .{ t.name, lim });
            return fail(t, a, &out, protocol.code.turn_failed, std.fmt.allocPrint(a, "{s} was killed: out of memory ({s}); give the instance more memory (spawn --memory, instance.memory_max){s}", .{ t.agent, lim, tail_msg }) catch "killed: out of memory");
        }
        if (t.storage_stop and t.result == null) {
            const msg = storageStopMsg(m, a, t.name);
            m.say("turn on {s}: {s}", .{ t.name, msg });
            return fail(t, a, &out, protocol.code.limit_reached, msg);
        }
        const exit_r: ?CliResult = if (t.result == null and t.exit_result and end.exited and end.signal == 0) blk: {
            const er = t.parser.exitResult(end.exit_code);
            break :blk .{ .ok = er.ok, .message = t.cut(a, er.message) catch "" };
        } else null;
        const r = t.result orelse exit_r orelse {
            const how = if (!end.exited) "with an unknown status" else if (end.signal != 0) std.fmt.allocPrint(a, "on signal {d}", .{end.signal}) catch "on a signal" else std.fmt.allocPrint(a, "with code {d}", .{end.exit_code}) catch "";
            m.say("turn on {s}: {s} exited {s} without a result", .{ t.name, t.agent, how });
            return fail(t, a, &out, protocol.code.turn_failed, std.fmt.allocPrint(a, "{s} exited {s} without a result event{s}", .{ t.agent, how, tail_msg }) catch "turn failed");
        };
        var o = protocol.Obj.init(a);
        o.str(a, "instance", a.dupe(u8, t.name) catch "") catch {};
        o.str(a, "agent", t.agent) catch {};
        o.boolean(a, "ok", r.ok) catch {};
        // Copied into `a`: the turn (and its buffers) is freed on return.
        o.str(a, "message", a.dupe(u8, r.message) catch "") catch {};
        if (t.session()) |s| o.str(a, "session", a.dupe(u8, s) catch "") catch {};
        o.boolean(a, "session_saved", persisted and t.session() != null) catch {};
        o.int(a, "exit_code", end.exit_code) catch {};
        o.int(a, "duration_ms", dur) catch {};
        o.int(a, "tool_calls", t.tools) catch {};
        if (t.usage) |u| if (usageObj(a, u)) |uo| o.put(a, "usage", uo.value()) catch {} else |_| {};
        if (gu) |u| if (gatewayUsageObj(a, u, meta, t.m.cfg.agents.max_tokens_per_day, instDayNow(t, u))) |uo| o.put(a, "gateway", uo.value()) catch {} else |_| {};
        m.say("turn on {s}: done ok={} in {d} ms", .{ t.name, r.ok, dur });
        t.succeeded = r.ok and end.exited and end.exit_code == 0;
        return .{ .events = out.items, .result = .{ .ok = o.value() } };
    }
};

/// A session id from the CLI's stream is used as an argv element of the
/// next turn and stored in agent.json: [A-Za-z0-9._:-], no leading '-',
/// 1..max_session bytes, and never the credential.
pub fn validSession(id: []const u8, secret: []const u8) bool {
    if (id.len == 0 or id.len > max_session or id[0] == '-') return false;
    for (id) |ch| switch (ch) {
        'A'...'Z', 'a'...'z', '0'...'9', '.', '_', ':', '-' => {},
        else => return false,
    };
    if (secret.len > 0 and std.mem.indexOf(u8, id, secret) != null) return false;
    return true;
}

/// The instance `name` is stopping (hibernate, destroy, storage stop): kill
/// its running turn's whole tree and wait for it to be gone. The turn
/// leaves the registry at once (a new one may start after the stop); the
/// server still reaps and answers it ("instance stopped"). false = the
/// tree was not gone within stop_wait_ms (the stop is refused, retried).
pub fn stopFor(m: *Modules, name: []const u8) bool {
    const t = m.turns.map.get(name) orelse return true;
    // Its gateway refuses every request from now on (stopped at the end).
    if (t.gw) |g| g.revoke();
    t.killTree();
    var waited: u32 = 0;
    while (!t.treeGone()) : (waited += 20) {
        if (waited >= stop_wait_ms) {
            m.say("turn on {s}: killed but not gone after {d} ms", .{ name, stop_wait_ms });
            return false;
        }
        const ts: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
        t.killTree();
    }
    _ = m.turns.map.remove(name);
    admission.finished(m, name, @intFromPtr(t), t.cg_fd, false);
    t.detached = true;
    m.say("turn on {s}: stopped with its instance; process tree killed", .{name});
    return true;
}

/// Why a turn the storage stop killed ended: the instance's usage and limit.
pub fn storageStopMsg(m: *Modules, a: std.mem.Allocator, name: []const u8) []const u8 {
    const i = m.stor.get(name) orelse return "turn stopped: instance over its storage limit";
    if (!i.exceeded and i.host_over)
        return std.fmt.allocPrint(a, "turn stopped: host.storage exceeded (instances use {f} of {f}); see `pelican status {s}`", .{ storage.Human{ .b = m.stor.hostUsed() }, storage.Human{ .b = m.cfg.host.storage }, name }) catch "turn stopped: host.storage exceeded";
    return std.fmt.allocPrint(a, "turn stopped: instance over its storage limit ({f} of {f}); see `pelican status {s}` for how to free space", .{ storage.Human{ .b = i.used }, storage.Human{ .b = m.cfg.instance.storage_max }, name }) catch "turn stopped: instance over its storage limit";
}

/// `stopFor` without waiting (the daemon loop's storage stop): revoke the
/// gateway, SIGKILL the tree, and if it is already gone finish the turn.
/// false = not gone yet; the caller calls again on a later tick (each call
/// kills again, so a fork in flight is caught).
pub fn stopStart(m: *Modules, name: []const u8) bool {
    const t = m.turns.map.get(name) orelse return true;
    t.storage_stop = true;
    if (t.gw) |g| g.revoke();
    t.killTree();
    if (!t.treeGone()) return false;
    _ = m.turns.map.remove(name);
    admission.finished(m, name, @intFromPtr(t), t.cg_fd, false);
    t.detached = true;
    m.say("turn on {s}: stopped with its instance; process tree killed", .{name});
    return true;
}

/// The CLI's own result event of a turn (message gpa-owned).
pub const CliResult = struct { ok: bool, message: []const u8 };

/// A turn whose instance was stopped under it still succeeded when its
/// CLI had already reported success as the turn's journaled result.
fn doneBeforeStop(result_pushed: bool, result: ?CliResult) bool {
    const r = result orelse return false;
    return result_pushed and r.ok;
}

test "doneBeforeStop: a journaled success before the stop wins; anything else fails" {
    try std.testing.expect(doneBeforeStop(true, .{ .ok = true, .message = "done" }));
    try std.testing.expect(!doneBeforeStop(true, .{ .ok = false, .message = "x" }));
    try std.testing.expect(!doneBeforeStop(false, null));
    try std.testing.expect(!doneBeforeStop(false, .{ .ok = true, .message = "done" }));
}

/// Longest stop reason a turn keeps (noteStop).
pub const stop_why_max = 256;

/// Record why the daemon is stopping `name`'s running turn (a governor
/// eviction; `why` is the reason text after "turn stopped: "), so its
/// result names the real cause, not just "instance stopped". No turn = no-op.
pub fn noteStop(m: *Modules, name: []const u8, why: []const u8) void {
    const t = m.turns.map.get(name) orelse return;
    const n = @min(why.len, stop_why_max);
    @memcpy(t.stop_why_buf[0..n], why[0..n]);
    t.stop_why_len = n;
}

/// The result of a turn whose instance was stopped under it: the recorded
/// cause (noteStop), else an OOM kill the server saw at its end, else the
/// generic "instance stopped".
pub fn stopMessage(a: std.mem.Allocator, why: []const u8, end: be.TurnEnd) struct { code: []const u8, msg: []const u8 } {
    if (why.len > 0) return .{
        .code = if (std.mem.indexOf(u8, why, "out of memory") != null) protocol.code.turn_failed else protocol.code.invalid_state,
        .msg = std.fmt.allocPrint(a, "turn stopped: {s}; its process tree was killed and nothing was saved", .{why}) catch "turn stopped",
    };
    if (end.oom) {
        const lim = if (end.memory_max) |mx| std.fmt.allocPrint(a, "memory_max {d} MiB", .{mx >> 20}) catch "memory_max" else "memory_max unlimited";
        return .{ .code = protocol.code.turn_failed, .msg = std.fmt.allocPrint(a, "turn stopped: instance killed for running out of memory ({s}); give the instance more memory (spawn --memory, instance.memory_max)", .{lim}) catch "turn stopped: out of memory" };
    }
    return .{ .code = protocol.code.invalid_state, .msg = "turn stopped: instance stopped (hibernated, destroyed or evicted) during the turn; its process tree was killed and nothing was saved" };
}

test "stopMessage names the recorded cause, then an OOM, then the generic stop" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const oom = stopMessage(a, "instance killed for running out of memory (memory_max 64 MiB)", .{});
    try std.testing.expectEqualStrings(protocol.code.turn_failed, oom.code);
    try std.testing.expect(std.mem.startsWith(u8, oom.msg, "turn stopped: instance killed for running out of memory (memory_max 64 MiB)"));
    const ev = stopMessage(a, "evicted by the governor: pressure (host memory pressure)", .{});
    try std.testing.expectEqualStrings(protocol.code.invalid_state, ev.code);
    try std.testing.expect(std.mem.indexOf(u8, ev.msg, "evicted by the governor: pressure") != null);
    const seen = stopMessage(a, "", .{ .oom = true, .memory_max = 128 << 20 });
    try std.testing.expect(std.mem.indexOf(u8, seen.msg, "out of memory (memory_max 128 MiB)") != null);
    try std.testing.expect(std.mem.indexOf(u8, stopMessage(a, "", .{}).msg, "hibernated, destroyed or evicted") != null);
}

/// How often a running turn's gateway usage is saved to agent.json.
pub const usage_save_ms: i64 = 5000;

/// Save each running turn's gateway usage so far (agent.json = the meta
/// the turn started from + its counts so far, so saving again or at the
/// end never counts twice). Called from the daemon tick: a daemon crash
/// mid-turn loses at most usage_save_ms of spend from the daily budget.
pub fn persistUsage(m: *Modules, a: std.mem.Allocator, now_ms: i64) void {
    interactive.persistUsage(m, now_ms);
    var it = m.turns.map.valueIterator();
    while (it.next()) |tp| {
        const t = tp.*;
        const g = t.gw orelse continue;
        if (now_ms - t.usage_saved_ms < usage_save_ms) continue;
        t.usage_saved_ms = now_ms;
        const snap = g.snapshot();
        if (std.meta.eql(snap, t.usage_saved)) continue;
        egress.secrets.saveLedger(m.gpa, m.data_fd) catch |e| m.say("turn on {s}: cannot save the gateway ledger: {s}", .{ t.name, @errorName(e) });
        var meta = t.meta;
        addUsage(&meta, snap);
        saveInstUsage(t, a, snap);
        session_mod.write(m, a, t.name, t.sess, meta) catch |e| {
            m.say("turn on {s}: cannot save usage so far: {s}", .{ t.name, @errorName(e) });
            continue;
        };
        t.usage_saved = snap;
    }
}

/// The instance-wide day count = its value when the turn started + this
/// turn's gateway count so far (idempotent, like the session file; one
/// turn at a time per instance).
fn instDayNow(t: *const Turn, u: gateway.Gateway.Snapshot) u64 {
    if (u.day < t.inst_day) return t.inst_day_base;
    return if (u.day == t.inst_day) t.inst_day_base +| u.day_tokens else u.day_tokens;
}

fn saveInstUsage(t: *const Turn, a: std.mem.Allocator, u: gateway.Gateway.Snapshot) void {
    if (u.day < t.inst_day or u.day_tokens == 0) return;
    const tokens = instDayNow(t, u);
    session_mod.writeInstDay(t.m, a, t.name, .{ .day = u.day, .day_tokens = tokens }) catch |e|
        t.m.say("turn on {s}: cannot save the instance's token count: {s}", .{ t.name, @errorName(e) });
}

/// Restart (jf2-turn): an agent instance whose turn was running when the
/// daemon died. Its leftover tree is killed by the caller (cgroup.kill, or
/// the pid record); here the turn is recorded as failed: marker removed and
/// `<inst>.agent.result {ok:false, error:"daemon restarted"}` returned for
/// the caller to publish (journaled).
pub fn orphanedTurn(m: *Modules, name: []const u8) bool {
    const had = hasMarker(m, name, turn_running_file);
    _ = setMarker(m, name, turn_running_file, false);
    return had;
}

// ---- tests -------------------------------------------------------------------

test "validSession" {
    const ok = [_][]const u8{ "d392f1e4-5b0a-4c8e-9f21-0a1b2c3d4e5f", "01a22df6-a876-7010-9fda-9cb81740005b", "a.b_c:d" };
    for (ok) |s| try std.testing.expect(validSession(s, "sk-secret"));
    const bad = [_][]const u8{ "", "-rf", "a b", "a/b", "x\ny", "--resume", "sk-secret", "pre-sk-secret-post", "a\x00b" };
    for (bad) |s| try std.testing.expect(!validSession(s, "sk-secret"));
    try std.testing.expect(!validSession("a" ** (max_session + 1), ""));
    try std.testing.expect(validSession("a" ** max_session, ""));
}

test "jf2-turn: sessionFileExists finds only a written session file (claude and codex layouts)" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, ".claude/projects/-workspace");
    try tmp.dir.writeFile(io, .{ .sub_path = ".claude/projects/-workspace/abc-123.jsonl", .data = "{}\n" });
    try tmp.dir.createDirPath(io, ".claude/projects/-other/dir-not-file.jsonl");
    try tmp.dir.createDirPath(io, ".codex/sessions/2026/12/01");
    try tmp.dir.writeFile(io, .{ .sub_path = ".codex/sessions/2026/12/01/rollout-2026-12-01T00-30-21-01a22ecb-8a61.jsonl", .data = "{}\n" });
    const fd = tmp.dir.handle;
    try std.testing.expect(sessionFileExists(fd, .claude, "abc-123"));
    try std.testing.expect(!sessionFileExists(fd, .claude, "abc-12"));
    try std.testing.expect(!sessionFileExists(fd, .claude, "dir-not-file"));
    try std.testing.expect(sessionFileExists(fd, .codex, "01a22ecb-8a61"));
    try std.testing.expect(!sessionFileExists(fd, .codex, "a22ecb-8a61"));
    try std.testing.expect(!sessionFileExists(fd, .codex, "abc-123"));
    try std.testing.expect(!sessionFileExists(fd, .claude, ""));
    // Inconclusive: the entry budget runs out before the scan ends.
    try std.testing.expectEqual(Presence.unknown, sessionPresenceBudget(fd, .codex, "nope", 2));
    try std.testing.expectEqual(Presence.missing, sessionPresenceBudget(fd, .codex, "nope", 1000));
    try std.testing.expectEqual(Presence.unknown, sessionPresenceBudget(fd, .claude, "nope", 1));
}

test "jf2-turn: lostSession recognises the CLIs' missing-session messages" {
    try std.testing.expect(lostSession("Error: No conversation found with session ID: 1234"));
    try std.testing.expect(lostSession("No saved session found with ID 0199"));
    try std.testing.expect(!lostSession("API Error: 500"));
}

test "max_prompt fits one argv element" {
    try std.testing.expect(max_prompt < 128 * 1024);
}

test "checkSpawn" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expect(checkSpawn(a, .{ .kind = "claude" }, false) == null);
    try std.testing.expect(checkSpawn(a, .{ .kind = "codex", .model = "gpt-5" }, false) == null);
    try std.testing.expect(checkSpawn(a, .{ .kind = "Gemini!" }, false) != null);
    // dx-env: agent and argv together are allowed.
    try std.testing.expect(checkSpawn(a, .{ .kind = "claude" }, true) == null);
    try std.testing.expect(checkSpawn(a, .{ .kind = "claude", .model = "a\nb" }, false) != null);
    try std.testing.expect(checkSpawn(a, .{ .kind = "claude", .tools = &.{"Bash,Edit"} }, false) != null);
}

test "addUsage: totals and the UTC day counter" {
    var meta: Meta = .{ .kind = "claude", .usage_day = 10, .usage_day_tokens = 500 };
    addUsage(&meta, .{ .requests = 2, .input_tokens = 100, .output_tokens = 50, .day = 10, .day_tokens = 150 });
    try std.testing.expectEqual(@as(u64, 650), meta.usage_day_tokens);
    try std.testing.expectEqual(@as(u64, 2), meta.usage_requests);
    // A cut-off request's reservation counts toward the day, not the totals.
    addUsage(&meta, .{ .day = 10, .day_tokens = 4000 });
    try std.testing.expectEqual(@as(u64, 4650), meta.usage_day_tokens);
    try std.testing.expectEqual(@as(u64, 100), meta.usage_input_tokens);
    addUsage(&meta, .{ .requests = 1, .input_tokens = 1, .output_tokens = 2, .day = 11, .day_tokens = 3 });
    try std.testing.expectEqual(@as(u64, 3), meta.usage_day_tokens);
    try std.testing.expectEqual(@as(u64, 11), meta.usage_day);
    try std.testing.expectEqual(@as(u64, 101), meta.usage_input_tokens);
    try std.testing.expectEqual(@as(u64, 0), dayTokens(meta, 12));
    try std.testing.expectEqual(@as(u64, 3), dayTokens(meta, 11));
}

test "redact" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("key=[REDACTED] again [REDACTED]", redact(a, "key=sk-secret-1 again sk-secret-1", "sk-secret-1"));
    try std.testing.expectEqualStrings("nothing", redact(a, "nothing", "sk-secret-1"));
    try std.testing.expectEqualStrings("abc", redact(a, "abc", ""));
}

test "pecks turn: a wake whose plan evicts the instance is a refusal; one that admits others looks the group up again" {
    const Plan = struct {
        fn evicts(m: *Modules, instance: []const u8) void {
            var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
            defer ar.deinit();
            _ = m.hibernate(ar.allocator(), instance);
        }
        // Enough new groups that the table holding them moves.
        fn admits(m: *Modules, _: []const u8) void {
            for (0..64) |i| {
                var b: [16]u8 = undefined;
                const other = std.fmt.bufPrint(&b, "other{d}", .{i}) catch unreachable;
                m.trackGroup(other, .{ .path = "", .fd = -1, .leaf = "", .ctl = .{ .memory = false, .cpu = false, .pids = false } }) catch @panic("trackGroup");
            }
        }
    };
    for ([_]bool{ true, false }) |evicted| {
        var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer ar.deinit();
        const a = ar.allocator();
        const m = try modules.testModules(a, "[governor]\npark_after = \"2s\"\n", .{ .probe_rung = false, .use_cgroup = false });
        defer modules.dropTestModules(m);
        m.rung = .light;
        try std.testing.expect(m.backend().spawn(a, .{ .name = "w" }) == .ok);
        try session_mod.write(m, a, "w", "default", .{ .kind = "claude" });
        const root = std.fs.path.dirname(m.paths.data_dir).?;
        var g = try modules.fakeGroup(a, root, "cg-turn", 0);
        g.ctl.cpu = true; // the turn sets a CPU weight
        const cwd = std.Io.Dir.cwd();
        try cwd.writeFile(std.testing.io, .{ .sub_path = try std.fs.path.join(a, &.{ g.path, "cgroup.freeze" }), .data = "0\n" });
        try cwd.writeFile(std.testing.io, .{ .sub_path = try std.fs.path.join(a, &.{ g.path, "cgroup.events" }), .data = "populated 0\nfrozen 0\n" });
        for ([_][]const u8{ "memory.low", "cpu.max", "cpu.weight" }) |file|
            try cwd.writeFile(std.testing.io, .{ .sub_path = try std.fs.path.join(a, &.{ g.path, file }), .data = "0\n" });
        try m.trackGroup("w", g);
        try m.park.recs.put(m.gpa, try m.gpa.dupe(u8, "w"), .{ .stage = .parked });
        m.park.after_plan = if (evicted) Plan.evicts else Plan.admits;

        const r = start(m, a, .{ .uid = linux.geteuid(), .gid = linux.getegid() }, .{ .name = "w", .prompt = "hi" });
        try std.testing.expect(r == .fail);
        if (evicted) {
            try std.testing.expectEqualStrings(protocol.code.invalid_state, r.fail.code);
            try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "stopped for memory") != null);
        } else {
            // It got past the group: the turn's leaf is in the right one, and
            // what refuses it afterwards (no key here) is not about cgroups.
            try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "cgroup") == null);
            var dir = try cwd.openDir(std.testing.io, g.path, .{ .iterate = true });
            defer dir.close(std.testing.io);
            var it = dir.iterate();
            var leaf = false;
            while (try it.next(std.testing.io)) |e| leaf = leaf or std.mem.startsWith(u8, e.name, cgroup.turn_prefix);
            try std.testing.expect(leaf);
        }
    }
}
