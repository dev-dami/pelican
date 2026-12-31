//! The live Claude screen of a peck: interactive Claude Code as the named
//! terminal process `claude` (`proc.start` with `agent: true`), with a
//! credential gateway that lives as long as that process does.
//!
//! The daemon builds everything Claude is started with: binary, argv,
//! environment and home files. The peck gets a placeholder token and the
//! gateway's URL, never a real credential. The terminal, the cgroup and the
//! namespaces are proc.zig's ordinary ones.
//!
//! `Live` holds what must outlive the request that started Claude (the
//! gateway and the usage it is added to). `Live.finalize` runs once however
//! Claude ends: exit, a failed launch, a token revoke, the instance's
//! processes being stopped, or the daemon's teardown.
//!
//! One agent per instance: a live Claude and a headless turn never run
//! together (turn.start, turnCheckVt and `start` here refuse each other).
//! Everything in the agent home is instance-writable, so it is only read
//! and written beneath the home fd, following no link.
const std = @import("std");
const linux = std.os.linux;
const agents = @import("../agents/root.zig");
const claude = agents.claude;
const protocol = @import("../protocol/root.zig");
const cgroup = @import("../cgroup/root.zig");
const egress = @import("../egress/root.zig");
const gateway = egress.gateway;
const images = @import("../images/root.zig");
const be = @import("backend.zig");
const fsx = @import("fsx.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const park_mod = @import("park.zig");
const proc_mod = @import("proc.zig");
const session_mod = @import("session.zig");
const turn_mod = @import("turn.zig");
const isolation = @import("../isolation/root.zig");
const Modules = modules.Modules;

pub const proc_name = "claude";
/// The one answer that means "attach to it": the client keys on it.
pub const exists_msg = "Claude is already live in this peck";
pub const busy_msg = "another agent is running in this peck";

const Snapshot = gateway.Gateway.Snapshot;

/// The gateway and accounting of one live Claude (held by its proc entry).
pub const Live = struct {
    arena: std.heap.ArenaAllocator,
    instance: []const u8,
    /// The instance it was started on: a destroyed and re-created one of the
    /// same name is never written to.
    created_ms: i64,
    session: []const u8,
    /// The session's usage counts when Claude started.
    base: turn_mod.Meta,
    inst_day: u64,
    inst_day_base: u64,
    /// null once finalized.
    gw: ?*gateway.Gateway,
    saved: Snapshot = .{},
    saved_ms: i64 = 0,

    /// Takes over `gw` on success only.
    pub fn create(gpa: std.mem.Allocator, instance: []const u8, created_ms: i64, session: []const u8, am: turn_mod.Meta, inst_day: u64, inst_day_base: u64, gw: *gateway.Gateway) error{OutOfMemory}!*Live {
        const l = try gpa.create(Live);
        errdefer gpa.destroy(l);
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        const name = try a.dupe(u8, instance);
        const sess = try a.dupe(u8, session);
        l.* = .{ .arena = arena, .instance = name, .created_ms = created_ms, .session = sess, .base = .{
            .kind = proc_name,
            .usage_requests = am.usage_requests,
            .usage_input_tokens = am.usage_input_tokens,
            .usage_output_tokens = am.usage_output_tokens,
            .usage_day = am.usage_day,
            .usage_day_tokens = am.usage_day_tokens,
        }, .inst_day = inst_day, .inst_day_base = inst_day_base, .gw = gw, .saved = gw.snapshot() };
        return l;
    }

    /// Cut the gateway off, join it, save what it counted. Once.
    pub fn finalize(l: *Live, m: *Modules) void {
        const g = l.gw orelse return;
        l.gw = null;
        l.record(m, g.stopWithUsage());
    }

    /// Free. `finalize` has run; a gateway still held is stopped uncounted.
    pub fn destroy(l: *Live, gpa: std.mem.Allocator) void {
        if (l.gw) |g| g.stop();
        l.arena.deinit();
        gpa.destroy(l);
    }

    /// Save counts `u` (since the start): the provider ledger, the session's
    /// totals and the instance's day count. Each is "count at start + u", so
    /// saving again never counts twice.
    fn record(l: *Live, m: *Modules, u: Snapshot) void {
        egress.secrets.saveLedger(m.gpa, m.data_fd) catch |e| m.say("peck live {s}: cannot save the gateway ledger: {s}", .{ l.instance, @errorName(e) });
        const im = m.st.get(l.instance) catch return;
        if (im.created_ms != l.created_ms) return;
        var ar = std.heap.ArenaAllocator.init(m.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        if (u.day >= l.inst_day and u.day_tokens != 0) {
            const tokens = if (u.day == l.inst_day) l.inst_day_base +| u.day_tokens else u.day_tokens;
            session_mod.writeInstDay(m, a, l.instance, .{ .day = u.day, .day_tokens = tokens }) catch |e|
                m.say("peck live {s}: cannot save the instance's token count: {s}", .{ l.instance, @errorName(e) });
        }
        var meta = session_mod.read(m, a, l.instance, l.session) orelse return;
        meta.usage_requests = l.base.usage_requests;
        meta.usage_input_tokens = l.base.usage_input_tokens;
        meta.usage_output_tokens = l.base.usage_output_tokens;
        meta.usage_day = l.base.usage_day;
        meta.usage_day_tokens = l.base.usage_day_tokens;
        turn_mod.addUsage(&meta, u);
        session_mod.write(m, a, l.instance, l.session, meta) catch |e|
            m.say("peck live {s}: cannot save usage: {s}", .{ l.instance, @errorName(e) });
    }
};

// ---- the live process ----------------------------------------------------------

/// The instance's live Claude: running, with its gateway. Not an ordinary
/// process that happens to be named `claude`.
pub fn liveEntry(m: *Modules, instance: []const u8) ?*proc_mod.Entry {
    const e = proc_mod.find(m, instance, proc_name) orelse return null;
    const l = e.live orelse return null;
    proc_mod.pumpEntry(m, e);
    return if (!e.exited and l.gw != null) e else null;
}

pub fn isLive(m: *Modules, instance: []const u8) bool {
    return liveEntry(m, instance) != null;
}

/// The session a live Claude is using, if one is live.
pub fn liveSession(m: *Modules, instance: []const u8) ?[]const u8 {
    const e = liveEntry(m, instance) orelse return null;
    return e.live.?.session;
}

fn kill(e: *proc_mod.Entry) void {
    e.stopped = true;
    if (e.cg_fd >= 0) cgroup.killGroupFd(e.cg_fd) catch {};
    if (e.pidfd >= 0) _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
}

/// The instance's token is revoked: its live Claude loses the gateway at
/// once and is killed (it could do nothing more).
pub fn revoke(m: *Modules, instance: []const u8) void {
    const e = proc_mod.find(m, instance, proc_name) orelse return;
    const l = e.live orelse return;
    if (l.gw == null) return;
    l.gw.?.revoke();
    if (!e.exited) kill(e);
    l.finalize(m);
}

/// Daemon teardown (before the store and the CA bundle go): a live Claude
/// cannot work without this daemon's gateway, so it ends with it.
pub fn shutdownAll(m: *Modules) void {
    var it = m.env_procs.map.valueIterator();
    while (it.next()) |inst| for (inst.*.list.items) |e| if (e.live) |l| {
        if (!e.exited) kill(e);
        l.finalize(m);
    };
}

/// Save each live Claude's usage so far (the daemon tick, like a turn's): a
/// daemon crash loses at most `turn.usage_save_ms` of spend. API traffic
/// also counts as activity, so a Claude waiting on the model is not idle.
pub fn persistUsage(m: *Modules, now_ms: i64) void {
    var it = m.env_procs.map.iterator();
    while (it.next()) |kv| for (kv.value_ptr.*.list.items) |e| {
        const l = e.live orelse continue;
        const g = l.gw orelse continue;
        if (now_ms - l.saved_ms < turn_mod.usage_save_ms) continue;
        l.saved_ms = now_ms;
        const snap = g.snapshot();
        if (std.meta.eql(snap, l.saved)) continue;
        m.touch(kv.key_ptr.*);
        l.record(m, snap);
        l.saved = snap;
    };
}

/// Input, resize or attach on a live Claude: a parked (frozen) instance is
/// woken first, or the screen would hang. Null, or why it could not be.
pub fn wake(m: *Modules, a: std.mem.Allocator, instance: []const u8) ?[]const u8 {
    if (!isLive(m, instance) or m.groupFor(instance) == null) return null;
    return park_mod.ensureLaunchable(m, a, instance, "peck live");
}

/// `peck.allow`'s argument: one DNS name (no wildcard, port, scheme or IP).
pub fn validDomain(d: []const u8) bool {
    if (d.len == 0 or d.len > 253) return false;
    var it = std.mem.splitScalar(u8, d, '.');
    var labels: usize = 0;
    var last: []const u8 = "";
    while (it.next()) |l| {
        if (l.len == 0 or l.len > 63 or l[0] == '-' or l[l.len - 1] == '-') return false;
        for (l) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-')) return false;
        labels += 1;
        last = l;
    }
    // A numeric last label would be an address.
    return labels >= 2 and std.ascii.isAlphabetic(last[0]);
}

// ---- start ---------------------------------------------------------------------

/// Why an `agent: true` start is malformed, or null. `argv` holds extra CLI
/// arguments only and may be empty.
pub fn shapeRefusal(spec: proc_mod.ProcSpec) ?[]const u8 {
    if (!std.mem.eql(u8, spec.name, proc_name)) return "an agent process is named 'claude'";
    const pt = spec.pty orelse return "an agent process needs params.pty {rows, cols}";
    if (pt.rows == 0 or pt.cols == 0 or pt.rows > 1000 or pt.cols > 1000) return "pty rows and cols must be 1..1000";
    if (spec.env.len != 0) return "env cannot be set for an agent process";
    if (spec.cwd != null) return "cwd cannot be set for an agent process";
    if (spec.restart != .never) return "an agent process is never restarted: drop restart";
    for (spec.argv) |x| if (std.mem.indexOfScalar(u8, x, 0) != null) return "argv must not contain NUL";
    return null;
}

const R = proc_mod.ProcRef;

fn refuse(a: std.mem.Allocator, c: []const u8, comptime fmt: []const u8, args: anytype) be.Outcome(R) {
    return be.fail(R, c, std.fmt.allocPrint(a, fmt, args) catch "live Claude refused");
}

/// `proc.start` with `agent: true`.
pub fn start(m: *Modules, a: std.mem.Allocator, instance: []const u8, spec: proc_mod.ProcSpec) be.Outcome(R) {
    if (shapeRefusal(spec)) |why| return be.fail(R, protocol.code.bad_params, why);
    if (proc_mod.find(m, instance, proc_name)) |e| {
        proc_mod.pumpEntry(m, e);
        if (!e.exited or e.restart_at != 0) {
            // Anything else under this name is not ours to reconnect to.
            if (e.exited or e.live == null or e.live.?.gw == null) return be.fail(R, protocol.code.busy, busy_msg);
            if (wake(m, a, instance)) |why| return be.fail(R, protocol.code.invalid_state, why);
            return be.fail(R, protocol.code.exists, exists_msg);
        }
    }
    // Before envRefusal, which words a running turn differently.
    if (m.turns.map.contains(instance)) return be.fail(R, protocol.code.busy, busy_msg);
    if (m.envRefusal(a, instance, "proc.start")) |f| return .{ .fail = f };

    const meta = m.st.get(instance) catch |e| return be.lookupError(R, a, instance, e);
    const created_ms = meta.created_ms;
    const sess = session_mod.implicit(m, a, instance) orelse session_mod.default_name;
    const am = session_mod.read(m, a, instance, sess) orelse
        return refuse(a, protocol.code.invalid_state, "instance '{s}' has no Claude session; it must be spawned with --agent claude", .{instance});
    if (!std.mem.eql(u8, am.kind, proc_name))
        return refuse(a, protocol.code.invalid_state, "instance '{s}' runs agent '{s}', not claude", .{ instance, am.kind });

    const rung = m.rung orelse return be.fail(R, protocol.code.unsupported, "isolation rung unknown; see pelican doctor");
    if (rung == .limits_only or !m.wantNetnsFor(instance))
        return be.fail(R, protocol.code.unsupported, "live Claude needs the instance's own network namespace (not network mode \"host\")");
    if (rung == .full) if (images.agentImageProblem(a, m.io, m.paths.data_dir, meta.imageSlice())) |why|
        return be.fail(R, protocol.code.unsupported, why);

    // ---- binary, credential and grants (as turn.start) ----
    const real_bin = turn_mod.resolveBin(m, a, .claude) catch |e| return switch (e) {
        error.WrapperNotResolved => be.fail(R, protocol.code.unsupported, "claude: found a wrapper script, not the native binary; set [agents] claude = \"/path/to/native/claude\""),
        else => refuse(a, protocol.code.not_found, "claude binary not found ({s}) on the daemon's PATH or at [agents] claude; see pelican doctor", .{@errorName(e)}),
    };
    if (!turn_mod.credsConfigured(m, .claude)) return be.fail(R, protocol.code.bad_params, turn_mod.noCredsMessage(.claude));
    var cw: turn_mod.CredsWhy = .{};
    const creds = turn_mod.readCreds(m, a, .claude, &cw) catch |e| {
        // Path and errno are for the operator's log, not the caller.
        m.say("peck live {s}: {s} = \"{s}\": key file not usable ({s})", .{ instance, cw.key, cw.path, @errorName(e) });
        return be.fail(R, protocol.code.permission_denied, turn_mod.credsFailMessage(.claude));
    };
    // The arena copy, wiped however this ends (the gateway keeps its own).
    defer switch (creds) {
        .none => {},
        inline else => |v| std.crypto.secureZero(u8, @constCast(v)),
    };
    const real_key, const style: gateway.AuthStyle, const token_env = switch (creds) {
        .api_key => |k| .{ k, .x_api_key, "ANTHROPIC_AUTH_TOKEN" },
        .oauth_token => |k| .{ k, .bearer, "CLAUDE_CODE_OAUTH_TOKEN" },
        .none, .codex_auth_json => return be.fail(R, protocol.code.bad_params, turn_mod.noCredsMessage(.claude)),
    };
    const url = turn_mod.upstreamUrl(m, .claude);
    const up = gateway.parseUpstream(url, m.cfg.agents.@"gateway.allow_http_loopback") catch |e|
        return refuse(a, protocol.code.bad_params, "agents.gateway.anthropic_upstream: '{s}' is not usable ({s})", .{ url, @errorName(e) });
    if (up.tls) gateway.loadCa(m.gpa, m.io) catch |e|
        return refuse(a, protocol.code.internal, "credential gateway: cannot load the system CA bundle ({s}); install ca-certificates", .{@errorName(e)});

    const idn = m.idents.get(instance);
    const who: egress.secrets.Who = .{ .owner = m.owners.get(instance), .instance = instance, .iid = if (idn) |d| d.iid else "", .project = if (idn) |d| d.project else "", .agent = proc_name };
    const led = egress.secrets.ledgerAt(m.gpa, m.data_fd);
    var sx = egress.secrets.forTurn(a, &m.cfg, led, who) catch return be.fail(R, protocol.code.internal, "out of memory");
    defer sx.wipe();
    for (sx.skipped.items) |why| m.say("peck live {s}: {s}", .{ instance, why });
    const bg = egress.secrets.builtinGrant(&m.cfg, "anthropic", who);
    if (!bg.ok) return refuse(a, protocol.code.permission_denied, "provider 'anthropic' is not granted to instance '{s}' ([providers.anthropic] grant)", .{instance});
    var builtin_route = gateway.Gateway.builtinRoute(.anthropic, .{ .upstream = up, .key = real_key, .style = style });
    builtin_route.models = bg.models;
    builtin_route.route.upstream.allow_private = bg.allow_private;
    builtin_route.scopes = egress.secrets.scopes(a, led, &m.cfg, "anthropic", who) catch return be.fail(R, protocol.code.internal, "out of memory");
    var routes: std.ArrayList(gateway.ProviderRoute) = .empty;
    routes.append(a, builtin_route) catch return be.fail(R, protocol.code.internal, "out of memory");
    routes.appendSlice(a, sx.routes.items) catch return be.fail(R, protocol.code.internal, "out of memory");
    for (sx.routes.items) |r| if (r.route.upstream.tls) {
        gateway.loadCa(m.gpa, m.io) catch |e|
            return refuse(a, protocol.code.internal, "credential gateway: cannot load the system CA bundle ({s}); install ca-certificates", .{@errorName(e)});
        break;
    };

    // ---- the namespaces it joins ----
    const holder = m.ensureHolder(a, instance) catch |e| return modules.launchFail(R, a, "peck live", e, m.launchDiag());
    var going = false;
    defer if (!going) m.anchorCheck(instance);
    const want = m.holderNetId(instance) orelse
        return be.fail(R, protocol.code.internal, "the instance's net namespace was not recorded at launch; hibernate and resume it");
    const own = egress.proxy.NsId.ofPath("/proc/self/ns/net") orelse return be.fail(R, protocol.code.internal, "cannot stat the daemon's net namespace");
    if (want.eql(own)) return be.fail(R, protocol.code.unsupported, "live Claude needs the instance's own network namespace; this one shares the host's (hibernate and resume it)");
    const token = turn_mod.gatewayToken(m, instance) catch return be.fail(R, protocol.code.internal, "credential gateway: cannot mint a token");

    // ---- home, argv, environment ----
    m.refreshLaunchRecord(a, instance, m.specs.get(instance) orelse .{}) catch |e| return be.fromError(R, a, "store", "launch record", e);
    const ids = m.instanceIds(instance) catch |e| return be.fromError(R, a, "isolation", "instance ids", e);
    const home_fd = turn_mod.openHome(m, instance, ids.uid, ids.gid) catch |e| return be.fromError(R, a, "agent", "prepare agent home", e);
    defer fsx.closeFd(home_fd);

    const inst_dir = std.fmt.allocPrint(a, "{s}/instances/{s}", .{ m.st.abs_dir, instance }) catch return be.fail(R, protocol.code.internal, "out of memory");
    const home = if (rung == .full) "/" ++ turn_mod.full_home else std.fmt.allocPrint(a, "{s}/agent", .{inst_dir}) catch return be.fail(R, protocol.code.internal, "out of memory");
    // What Claude sees as its cwd: the trust record and transcripts key on it.
    const cwd: []const u8 = if (rung == .full) "/workspace" else realWorkspace(m, a, instance) orelse return be.fail(R, protocol.code.internal, "cannot resolve the workspace");
    var bin: []const u8 = real_bin;
    if (rung == .full) {
        const root_dir = turn_mod.packageRoot(a, .claude, real_bin) orelse (std.fs.path.dirname(real_bin) orelse "/");
        bin = std.fmt.allocPrint(a, "/" ++ turn_mod.full_bin_dir ++ "/" ++ proc_name ++ "{s}", .{real_bin[root_dir.len..]}) catch return be.fail(R, protocol.code.internal, "out of memory");
    }

    var nwhy: []const u8 = "";
    const nat = turn_mod.nativeFor(m, a, .claude, am, true, &nwhy) catch |e| return switch (e) {
        error.OutOfMemory => be.fail(R, protocol.code.internal, "out of memory"),
        error.InvalidSpec => be.fail(R, protocol.code.bad_params, nwhy),
    };
    prepareHome(a, home_fd, ids.uid, ids.gid, nat, cwd) catch |e|
        return refuse(a, protocol.code.internal, "agent home: cannot write Claude's settings ({s})", .{@errorName(e)});
    const argv = buildArgv(a, bin, home, am.model, nat.mcp.len > 0, hasTranscript(a, home_fd, cwd), spec.argv) catch return be.fail(R, protocol.code.internal, "out of memory");

    const base_url = std.fmt.allocPrint(a, "http://127.0.0.1:{d}{s}", .{ gateway.default_port, gateway.anthropic_prefix }) catch return be.fail(R, protocol.code.internal, "out of memory");
    const git_env = egress.secrets.gitEnv(a, std.fmt.allocPrint(a, "http://127.0.0.1:{d}", .{gateway.default_port}) catch return be.fail(R, protocol.code.internal, "out of memory"), &token, sx.gits.items) catch
        return be.fail(R, protocol.code.internal, "out of memory");
    const tmpdir: ?[]const u8 = if (rung == .full) null else std.fmt.allocPrint(a, "{s}/tmp", .{inst_dir}) catch return be.fail(R, protocol.code.internal, "out of memory");
    const env = buildEnv(a, instance, home, base_url, token_env, &token, git_env, tmpdir) catch return be.fail(R, protocol.code.internal, "out of memory");

    // ---- the gateway, then the process ----
    // Listening in the holder's namespace, verified by its identity, before
    // Claude exists. startOn takes the fd even when it fails.
    const lfd = m.listenInChildNs(instance, holder.pid, want, gateway.default_port) catch |e|
        return modules.launchFail(R, a, "peck live (gateway listener)", e, m.launchDiag());
    const inst_day = turn_mod.utcDay();
    const inst_day_base = session_mod.instDayTokens(m, a, instance, inst_day);
    const gw = gateway.Gateway.startOn(m.gpa, lfd, .{
        .token = token,
        .providers = routes.items,
        .ledger = led,
        .global_max = m.cfg.security.egress_max_connections,
        .extra_paths = m.cfg.agents.@"gateway.extra_paths",
        .max_request_body = m.cfg.agents.@"gateway.max_request_body",
        .max_tokens_per_day = m.cfg.agents.max_tokens_per_day,
        .instance = instance,
        .day_base = inst_day_base,
        .day = inst_day,
        .header_timeout_ms = 5000,
        .preauth_max = 16,
        .io = m.io,
    }) catch return be.fail(R, protocol.code.internal, "credential gateway: cannot start (out of memory or threads)");
    const live = Live.create(m.gpa, instance, created_ms, sess, am, inst_day, inst_day_base, gw) catch {
        gw.stop();
        return be.fail(R, protocol.code.internal, "out of memory");
    };
    var ps = spec;
    ps.argv = argv;
    ps.env = env;
    switch (proc_mod.insert(m, a, instance, ps, "/workspace", live)) {
        .fail => |f| {
            live.finalize(m);
            live.destroy(m.gpa);
            return .{ .fail = f };
        },
        .ok => |ref| {
            going = true;
            m.say("peck live {s}: claude started (session {s})", .{ instance, sess });
            return .{ .ok = ref };
        },
    }
}

/// The interactive command line. `extra` (e.g. `--`, prompt) comes last.
fn buildArgv(a: std.mem.Allocator, bin: []const u8, home: []const u8, model: ?[]const u8, mcp: bool, resume_last: bool, extra: []const []const u8) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    try out.append(a, bin);
    // `--add-dir` is variadic: a flag must follow it.
    try out.appendSlice(a, &claude.isolation_flags);
    try out.append(a, "--dangerously-skip-permissions");
    if (mcp) try out.append(a, try std.fmt.allocPrint(a, "--mcp-config={s}/{s}", .{ home, claude.mcp_file }));
    if (model) |x| try out.appendSlice(a, &.{ "--model", x });
    if (resume_last) try out.append(a, "--continue");
    try out.appendSlice(a, extra);
    return out.items;
}

fn envKey(kv: []const u8) []const u8 {
    return kv[0 .. std.mem.indexOfScalar(u8, kv, '=') orelse kv.len];
}

/// `base` then `over`, every name once (the later value wins).
pub fn mergeEnv(a: std.mem.Allocator, base: []const []const u8, over: []const []const u8) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for ([_][]const []const u8{ base, over }) |list| for (list) |kv| {
        for (out.items) |*o| {
            if (std.mem.eql(u8, envKey(o.*), envKey(kv))) {
                o.* = kv;
                break;
            }
        } else try out.append(a, kv);
    };
    return out.items;
}

fn buildEnv(a: std.mem.Allocator, instance: []const u8, home: []const u8, base_url: []const u8, token_env: []const u8, token: []const u8, git_env: anytype, tmpdir: ?[]const u8) error{OutOfMemory}![]const []const u8 {
    var env: std.ArrayList([]const u8) = .empty;
    try env.appendSlice(a, &.{
        modules.default_path,
        try std.fmt.allocPrint(a, "HOME={s}", .{home}),
        try std.fmt.allocPrint(a, "CLAUDE_CONFIG_DIR={s}/{s}", .{ home, claude.config_dir }),
        "TERM=xterm-256color",
        "IS_SANDBOX=1",
    });
    for (claude.quiet_env ++ [_]agents.EnvVar{claude.claude_md_env}) |v| try env.append(a, try std.fmt.allocPrint(a, "{s}={s}", .{ v.name, v.value }));
    try env.append(a, try std.fmt.allocPrint(a, "ANTHROPIC_BASE_URL={s}", .{base_url}));
    // The placeholder token: the gateway swaps in the real credential.
    try env.append(a, try std.fmt.allocPrint(a, "{s}={s}", .{ token_env, token }));
    for (git_env) |e| try env.append(a, try std.fmt.allocPrint(a, "{s}={s}", .{ e[0], e[1] }));
    try env.append(a, try std.fmt.allocPrint(a, "PELICAN_INSTANCE={s}", .{instance}));
    try env.appendSlice(a, &turn_mod.agent_env);
    if (tmpdir) |d| try env.append(a, try std.fmt.allocPrint(a, "TMPDIR={s}", .{d}));
    // Set even while nothing may be reached: tools started before
    // `peck allow` keep working after it.
    try env.appendSlice(a, &egress.proxy_env);
    return mergeEnv(a, &.{}, env.items);
}

// ---- the agent home (instance-writable: beneath its fd, no links) --------------

const config_file = claude.config_dir ++ "/.claude.json";
const config_max: usize = 8 << 20;
const json_depth_max = 64;
const scan_max: u32 = 4096;
const transcript_head: usize = 256 * 1024;

/// The workspace's host path with no link in it (light rung: Claude's cwd).
fn realWorkspace(m: *Modules, a: std.mem.Allocator, instance: []const u8) ?[]const u8 {
    const fd = fsx.openWorkspace(m.data_fd, instance, false) catch return null;
    defer fsx.closeFd(fd);
    var pb: [48]u8 = undefined;
    const link = std.fmt.bufPrintZ(&pb, "/proc/self/fd/{d}", .{fd}) catch return null;
    const buf = a.alloc(u8, std.fs.max_path_bytes) catch return null;
    const n = linux.readlink(link, buf.ptr, buf.len);
    if (linux.errno(n) != .SUCCESS or n == 0 or n >= buf.len) return null;
    return buf[0..n];
}

fn openBeneath(dfd: i32, rel: []const u8, directory: bool) ?i32 {
    var b: [1024]u8 = undefined;
    const z = std.fmt.bufPrintZ(&b, "{s}", .{rel}) catch return null;
    // NONBLOCK: a FIFO planted at the path cannot hold the daemon.
    const r = fsx.openat2(dfd, z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = directory, .NOFOLLOW = true, .NONBLOCK = true, .NOCTTY = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    return @intCast(r);
}

/// The first `max` bytes of a regular file with one link owned by `uid`;
/// null otherwise (with `whole`, also when it is longer).
fn readHome(a: std.mem.Allocator, dfd: i32, rel: []const u8, uid: ?u32, max: usize, whole: bool) ?[]const u8 {
    const fd = openBeneath(dfd, rel, false) orelse return null;
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return null;
    if (!linux.S.ISREG(st.mode)) return null;
    // A hard link to somebody else's file is never read into the home.
    if (uid) |u| if (st.nlink != 1 or (st.uid != u and st.uid != linux.geteuid())) return null;
    if (whole and st.size > max) return null;
    const buf = a.alloc(u8, @intCast(@min(st.size, max))) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    return buf[0..n];
}

/// Nesting depth of JSON text is at most `json_depth_max` (writing a parsed
/// value back recurses once per level).
fn shallow(text: []const u8) bool {
    var depth: usize = 0;
    var in_str = false;
    var esc = false;
    for (text) |c| {
        if (in_str) {
            if (esc) esc = false else if (c == '\\') esc = true else if (c == '"') in_str = false;
            continue;
        }
        switch (c) {
            '"' => in_str = true,
            '{', '[' => {
                depth += 1;
                if (depth > json_depth_max) return false;
            },
            '}', ']' => depth -|= 1,
            else => {},
        }
    }
    return true;
}

fn jsonObject(a: std.mem.Allocator, text: ?[]const u8) std.json.ObjectMap {
    const t = text orelse return .empty;
    if (!shallow(t)) return .empty;
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, t, .{ .duplicate_field_behavior = .use_last, .allocate = .alloc_always }) catch return .empty;
    return if (v == .object) v.object else .empty;
}

fn child(map: std.json.ObjectMap, key: []const u8) std.json.ObjectMap {
    const v = map.get(key) orelse return .empty;
    return if (v == .object) v.object else .empty;
}

/// `.claude.json` with onboarding done and `workspace` trusted; whatever
/// else `old` holds is kept.
fn seedConfig(a: std.mem.Allocator, old: ?[]const u8, workspace: []const u8) error{OutOfMemory}![]const u8 {
    var root = jsonObject(a, old);
    var projects = child(root, "projects");
    var project = child(projects, workspace);
    try project.put(a, "hasTrustDialogAccepted", .{ .bool = true });
    try projects.put(a, workspace, .{ .object = project });
    try root.put(a, "hasCompletedOnboarding", .{ .bool = true });
    try root.put(a, "projects", .{ .object = projects });
    return std.json.Stringify.valueAlloc(a, std.json.Value{ .object = root }, .{ .whitespace = .indent_2 });
}

/// The files a turn writes (settings.json, MCP config), rewritten so nothing
/// planted in them applies, plus `.claude.json`.
fn prepareHome(a: std.mem.Allocator, home_fd: i32, uid: u32, gid: u32, nat: turn_mod.Native, cwd: []const u8) !void {
    const files = try claude.homeFiles(a, .{ .kind = .claude, .prompt = "-", .sandboxed = true, .mcp = nat.mcp, .hooks = nat.hooks, .settings = nat.settings }, .none);
    for (files) |f| {
        var out = f;
        if (std.mem.eql(u8, f.path, claude.config_dir ++ "/settings.json")) {
            // Bypass mode was chosen for the user: no acceptance dialog.
            var s = jsonObject(a, f.contents);
            try s.put(a, "skipDangerousModePermissionPrompt", .{ .bool = true });
            out.contents = try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = s }, .{ .whitespace = .indent_2 });
        }
        try turn_mod.writeHomeFile(home_fd, out, uid, gid);
    }
    if (nat.mcp.len == 0) try turn_mod.unlinkHomeFile(home_fd, claude.mcp_file);
    const old = readHome(a, home_fd, config_file, uid, config_max, true);
    try turn_mod.writeHomeFile(home_fd, .{ .path = config_file, .contents = try seedConfig(a, old, cwd), .secret = true }, uid, gid);
}

/// Claude's name for the project directory of `cwd`.
fn projectKey(a: std.mem.Allocator, cwd: []const u8) error{OutOfMemory}![]const u8 {
    const k = try a.dupe(u8, cwd);
    for (k) |*c| if (!std.ascii.isAlphanumeric(c.*)) {
        c.* = '-';
    };
    return k;
}

/// The next entry name of a directory being read (skips . and ..).
const Dir = struct {
    fd: i32,
    buf: [4096]u8 align(@alignOf(linux.dirent64)) = undefined,
    len: usize = 0,
    off: usize = 0,
    budget: u32 = scan_max,

    fn next(d: *Dir) ?[]const u8 {
        while (d.budget > 0) {
            if (d.off >= d.len) {
                const n = linux.getdents64(d.fd, &d.buf, d.buf.len);
                if (linux.errno(n) != .SUCCESS or n == 0) return null;
                d.len = n;
                d.off = 0;
            }
            const ent: *align(1) const linux.dirent64 = @ptrCast(&d.buf[d.off]);
            const nm = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&d.buf[d.off + @offsetOf(linux.dirent64, "name")])), 0);
            d.off += ent.reclen;
            d.budget -= 1;
            if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) continue;
            return nm;
        }
        return null;
    }
};

/// Whether `--continue` has something to continue: a plain transcript file
/// with a message in it, in the project directory of `cwd`.
fn hasTranscript(a: std.mem.Allocator, home_fd: i32, cwd: []const u8) bool {
    const projects = openBeneath(home_fd, claude.config_dir ++ "/projects", true) orelse return false;
    defer fsx.closeFd(projects);
    const key = projectKey(a, cwd) catch return false;
    var dir: ?i32 = null;
    if (key.len <= 200) {
        dir = openBeneath(projects, key, true);
    } else {
        // Claude cuts a long name at 200 and appends a hash.
        var it: Dir = .{ .fd = projects };
        while (it.next()) |nm| if (nm.len > 201 and std.mem.startsWith(u8, nm, key[0..200]) and nm[200] == '-') {
            dir = openBeneath(projects, nm, true);
            break;
        };
    }
    const pd = dir orelse return false;
    defer fsx.closeFd(pd);
    var it: Dir = .{ .fd = pd };
    var tried: u32 = 0;
    var ar = std.heap.ArenaAllocator.init(a);
    defer ar.deinit();
    while (it.next()) |nm| {
        if (!std.mem.endsWith(u8, nm, ".jsonl") or std.mem.startsWith(u8, nm, "agent-")) continue;
        _ = ar.reset(.retain_capacity);
        const head = readHome(ar.allocator(), pd, nm, null, transcript_head, false) orelse continue;
        if (std.mem.indexOf(u8, head, "\"type\":\"user\"") != null or std.mem.indexOf(u8, head, "\"type\":\"assistant\"") != null) return true;
        tried += 1;
        if (tried >= 64) break;
    }
    return false;
}

// ---- tests ---------------------------------------------------------------------

const testing = std.testing;

const test_pty: @FieldType(proc_mod.ProcSpec, "pty") = .{ .rows = 24, .cols = 80 };

fn testSpec() proc_mod.ProcSpec {
    return .{ .name = proc_name, .argv = &.{}, .pty = test_pty, .agent = true };
}

const Fixture = struct {
    ar: std.heap.ArenaAllocator,
    m: *Modules,

    const name = "peck-live1";

    fn init() !Fixture {
        var ar = std.heap.ArenaAllocator.init(testing.allocator);
        errdefer ar.deinit();
        const a = ar.allocator();
        const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
        errdefer modules.dropTestModules(m);
        try testing.expect(m.backend().spawn(a, .{ .name = name }) == .ok);
        try session_mod.write(m, a, name, "default", .{ .kind = "claude", .usage_requests = 1, .usage_input_tokens = 100, .usage_output_tokens = 10, .usage_day = turn_mod.utcDay(), .usage_day_tokens = 110 });
        return .{ .ar = ar, .m = m };
    }

    fn deinit(f: *Fixture) void {
        modules.dropTestModules(f.m);
        f.ar.deinit();
    }

    fn newLive(f: *Fixture) !*Live {
        const m = f.m;
        const a = f.ar.allocator();
        const l = try gateway.listenHostLoopback();
        const gw = try gateway.Gateway.startOn(m.gpa, l.fd, .{ .token = try gateway.mint(), .instance = name });
        errdefer gw.stop();
        const meta = try m.st.get(name);
        const am = session_mod.read(m, a, name, "default").?;
        return Live.create(m.gpa, name, meta.created_ms, "default", am, turn_mod.utcDay(), 500, gw);
    }

    /// A running `claude` entry with no real process; `live` null = an
    /// ordinary process of that name.
    fn addEntry(f: *Fixture, live: ?*Live) !*proc_mod.Entry {
        const m = f.m;
        const inst = proc_mod.instFor(m, name) orelse return error.OutOfMemory;
        const e = try m.gpa.create(proc_mod.Entry);
        e.* = .{ .name = undefined, .kind = .terminal, .argv = &.{}, .env = &.{}, .cwd = "/workspace", .restart = .never, .arena = .init(m.gpa), .live = live };
        e.name = try e.arena.allocator().dupe(u8, proc_name);
        try inst.list.append(m.gpa, e);
        return e;
    }

    fn startVt(f: *Fixture, instance: []const u8, spec: be.ProcStart) be.Outcome([]const u8) {
        const b = f.m.backend();
        return b.vt.proc_start.?(b.ptr, f.ar.allocator(), .{ .uid = linux.geteuid(), .gid = linux.getegid() }, instance, spec);
    }

    fn expectStart(f: *Fixture, c: []const u8, msg: []const u8) !void {
        const r = f.startVt(name, .{ .name = proc_name, .argv = &.{}, .pty = .{ .rows = 24, .cols = 80 }, .agent = true });
        try testing.expectEqualStrings(c, r.fail.code);
        try testing.expectEqualStrings(msg, r.fail.message);
    }
};

test "pecks interactive: empty argv is allowed only for an agent start; malformed params are refused" {
    var f = try Fixture.init();
    defer f.deinit();
    const pty: @FieldType(be.ProcStart, "pty") = .{ .rows = 24, .cols = 80 };
    // Empty argv passes the agent checks (the next refusal is the instance's).
    try testing.expectEqualStrings(protocol.code.not_found, f.startVt("peck-none", .{ .name = proc_name, .argv = &.{}, .pty = pty, .agent = true }).fail.code);
    try testing.expectEqualStrings(protocol.code.bad_params, f.startVt(Fixture.name, .{ .name = proc_name, .argv = &.{}, .pty = pty }).fail.code);
    const bad = [_]be.ProcStart{
        .{ .name = "web", .argv = &.{}, .pty = pty, .agent = true },
        .{ .name = proc_name, .argv = &.{}, .agent = true },
        .{ .name = proc_name, .argv = &.{}, .pty = .{ .rows = 0, .cols = 80 }, .agent = true },
        .{ .name = proc_name, .argv = &.{}, .pty = .{ .rows = 24, .cols = 1001 }, .agent = true },
        .{ .name = proc_name, .argv = &.{}, .pty = pty, .env = &.{"ANTHROPIC_BASE_URL=x"}, .agent = true },
        .{ .name = proc_name, .argv = &.{}, .pty = pty, .cwd = "app", .agent = true },
        .{ .name = proc_name, .argv = &.{}, .pty = pty, .restart = "always", .agent = true },
        .{ .name = proc_name, .argv = &.{ "--", "a\x00b" }, .pty = pty, .agent = true },
    };
    for (bad) |spec| try testing.expectEqualStrings(protocol.code.bad_params, f.startVt(Fixture.name, spec).fail.code);
    const a = f.ar.allocator();
    var o = protocol.Obj.init(a);
    try o.str(a, "agent", "yes");
    try testing.expectEqualStrings("params.agent must be true or false", (try protocol.checkParams(a, .proc_start, o.value())).?);
    var p = protocol.Obj.init(a);
    try p.int(a, "domain", 1);
    try testing.expect(try protocol.checkParams(a, .peck_allow, p.value()) != null);
    try testing.expectEqual(protocol.Method.peck_allow, protocol.Method.fromWire("peck.allow").?);
}

test "pecks interactive: one DNS domain for peck.allow" {
    for ([_][]const u8{ "example.com", "a.b.example.co.uk", "xn--bcher-kva.example", "Registry.NPMJS.org" }) |d| try testing.expect(validDomain(d));
    for ([_][]const u8{ "", "localhost", "example.com.", ".example.com", "*.example.com", "example.com:443", "https://example.com", "a b.com", "-a.com", "a-.com", "1.2.3.4", "0x7f.1", "::1", "a..com", "a_b.com", ("a" ** 64) ++ ".com" }) |d|
        try testing.expect(!validDomain(d));
}

test "pecks interactive: ordinary processes are unchanged, also one named claude" {
    var f = try Fixture.init();
    defer f.deinit();
    const a = f.ar.allocator();
    // Without the agent flag a `claude` process is refused or started by the
    // ordinary rules (here: no isolation rung in the test daemon).
    const r = f.startVt(Fixture.name, .{ .name = proc_name, .argv = &.{"/bin/true"} });
    try testing.expectEqualStrings(protocol.code.unsupported, r.fail.code);
    // Its env still gets the terminal's own variables only; a live one is
    // merged with every name once.
    const env = try mergeEnv(a, &.{ "PATH=/a", "HOME=/workspace", "HTTP_PROXY=http://127.0.0.1:3128" }, &.{ "HOME=/home/agent", "HTTP_PROXY=http://127.0.0.1:3128" });
    try testing.expectEqual(@as(usize, 3), env.len);
    try testing.expectEqualStrings("HOME=/home/agent", env[1]);
}

test "pecks interactive: collisions answer exists only for the live Claude" {
    var f = try Fixture.init();
    defer f.deinit();
    // An ordinary process named claude: never reconnected to.
    const e = try f.addEntry(null);
    try f.expectStart(protocol.code.busy, busy_msg);
    try testing.expect(!isLive(f.m, Fixture.name));
    e.live = try f.newLive();
    try f.expectStart(protocol.code.exists, exists_msg);
    // An ordinary start of the same name does not replace it.
    try testing.expectEqualStrings(protocol.code.unsupported, f.startVt(Fixture.name, .{ .name = proc_name, .argv = &.{"/bin/true"} }).fail.code);
    try testing.expect(isLive(f.m, Fixture.name));
    // Gone: neither answer.
    e.exited = true;
    const r = f.startVt(Fixture.name, .{ .name = proc_name, .argv = &.{}, .pty = .{ .rows = 24, .cols = 80 }, .agent = true });
    try testing.expectEqualStrings(protocol.code.unsupported, r.fail.code);
}

test "pecks interactive: a live screen and a headless turn exclude each other" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const b = m.backend();
    const name = Fixture.name;
    // A turn first: refused before envRefusal words it differently.
    try m.turns.map.put(m.gpa, name, @ptrFromInt(@alignOf(turn_mod.Turn)));
    try f.expectStart(protocol.code.busy, busy_msg);
    m.turns.map.clearAndFree(m.gpa);
    // The screen first: turns are refused at admission and at start.
    _ = try f.addEntry(try f.newLive());
    const ck = b.vt.turn_check.?(b.ptr, a, name);
    try testing.expectEqualStrings(protocol.code.busy, ck.err.?.code);
    try testing.expectEqualStrings(busy_msg, ck.err.?.message);
    const tr = turn_mod.start(m, a, .{ .uid = linux.geteuid(), .gid = linux.getegid() }, .{ .name = name, .prompt = "hi" });
    try testing.expectEqualStrings(busy_msg, tr.fail.message);
    const sc = b.vt.session_close.?(b.ptr, a, name, "default");
    try testing.expectEqualStrings(protocol.code.busy, sc.fail.code);
    try testing.expect(b.vt.proc_agent_live.?(b.ptr, name));
}

test "pecks interactive: finalize counts once; revoke, stop and teardown all finalize" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    const day = turn_mod.utcDay();
    // Counts are "at start + gateway", however often they are saved.
    const l = try f.newLive();
    const e = try f.addEntry(l);
    const u: Snapshot = .{ .requests = 2, .input_tokens = 30, .output_tokens = 7, .day = day, .day_tokens = 37 };
    l.record(m, u);
    l.record(m, u);
    var got = session_mod.read(m, a, name, "default").?;
    try testing.expectEqual(@as(u64, 3), got.usage_requests);
    try testing.expectEqual(@as(u64, 130), got.usage_input_tokens);
    try testing.expectEqual(@as(u64, 17), got.usage_output_tokens);
    try testing.expectEqual(@as(u64, 147), got.usage_day_tokens);
    try testing.expectEqual(@as(u64, 537), session_mod.instDayTokens(m, a, name, day));
    // Revoke: the gateway is gone at once, and only once.
    turn_mod.revokeToken(m, name);
    try testing.expect(l.gw == null and e.stopped);
    try testing.expect(!isLive(m, name));
    l.finalize(m);
    // The final (zero) counts replaced the synthetic ones: baseline again.
    got = session_mod.read(m, a, name, "default").?;
    try testing.expectEqual(@as(u64, 1), got.usage_requests);
    // Stopping the instance's processes finalizes and frees.
    proc_mod.stopInstance(m, name);
    const l2 = try f.newLive();
    _ = try f.addEntry(l2);
    proc_mod.stopInstance(m, name);
    try testing.expect(proc_mod.find(m, name, proc_name) == null);
    // Teardown: a live one left in the table is finalized by deinit (the
    // test allocator reports a leaked gateway).
    _ = try f.addEntry(try f.newLive());
}

test "pecks interactive: exit finalizes; a failed launch leaves cleanup to the caller" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    // Launch rollback: insert fails and does not take `live`.
    const l = try f.newLive();
    const r = proc_mod.insert(m, a, name, testSpec(), "/workspace", l);
    try testing.expect(r == .fail);
    try testing.expect(l.gw != null);
    l.finalize(m);
    l.destroy(m.gpa);
    // Exit: a real child that ends is collected and finalized by the pump.
    const l2 = try f.newLive();
    const e = try f.addEntry(l2);
    const c = try isolation.launch(a, .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    e.pidfd = modules.dupFd(c.pidfd);
    e.pid = c.pid;
    isolation.backend.destroy(c);
    var i: usize = 0;
    while (!e.exited and i < 500) : (i += 1) {
        proc_mod.pumpEntry(m, e);
        var ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try testing.expect(e.exited);
    try testing.expect(l2.gw == null);
}

test "pecks interactive: nothing in the agent home is followed or can block the daemon" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const top: i32 = tmp.dir.handle;
    const uid = linux.geteuid();
    const msg = "{\"type\":\"user\",\"message\":{}}\n";
    try tmp.dir.createDirPath(testing.io, "home/.claude/projects");
    try tmp.dir.createDirPath(testing.io, "outside");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "outside/s.jsonl", .data = msg });
    const home = openBeneath(top, "home", true).?;
    defer fsx.closeFd(home);
    try testing.expect(!hasTranscript(a, home, "/workspace"));
    // A linked project directory, then a linked transcript: not followed.
    try testing.expectEqual(.SUCCESS, linux.errno(linux.symlinkat("../../../outside", home, ".claude/projects/-workspace")));
    try testing.expect(!hasTranscript(a, home, "/workspace"));
    try testing.expectEqual(.SUCCESS, linux.errno(linux.unlinkat(home, ".claude/projects/-workspace", 0)));
    try tmp.dir.createDirPath(testing.io, "home/.claude/projects/-workspace");
    try testing.expectEqual(.SUCCESS, linux.errno(linux.symlinkat("../../../../outside/s.jsonl", home, ".claude/projects/-workspace/a.jsonl")));
    // A FIFO neither counts nor blocks; a file with no message does not count.
    try testing.expectEqual(.SUCCESS, linux.errno(linux.mknodat(home, ".claude/projects/-workspace/b.jsonl", linux.S.IFIFO | 0o600, 0)));
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "home/.claude/projects/-workspace/c.jsonl", .data = "{\"type\":\"summary\"}\n" });
    try testing.expect(!hasTranscript(a, home, "/workspace"));
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "home/.claude/projects/-workspace/d.jsonl", .data = msg });
    try testing.expect(hasTranscript(a, home, "/workspace"));
    try testing.expect(!hasTranscript(a, home, "/elsewhere"));

    // .claude.json: a link or a hard link to another file is not read.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "outside/secret.json", .data = "{\"secret\":\"x\"}" });
    try testing.expectEqual(.SUCCESS, linux.errno(linux.symlinkat("../../outside/secret.json", home, config_file)));
    try testing.expect(readHome(a, home, config_file, uid, config_max, true) == null);
    try testing.expectEqual(.SUCCESS, linux.errno(linux.unlinkat(home, config_file, 0)));
    try testing.expectEqual(.SUCCESS, linux.errno(linux.linkat(top, "outside/secret.json", home, config_file, 0)));
    try testing.expect(readHome(a, home, config_file, uid, config_max, true) == null);
    try testing.expectEqual(.SUCCESS, linux.errno(linux.unlinkat(home, config_file, 0)));
    // Writing the home replaces a planted link instead of writing through it.
    try testing.expectEqual(.SUCCESS, linux.errno(linux.symlinkat("../../outside/secret.json", home, config_file)));
    try prepareHome(a, home, uid, linux.getegid(), .{}, "/workspace");
    try testing.expectEqualStrings("{\"secret\":\"x\"}", readHome(a, top, "outside/secret.json", null, 100, true).?);
    const cfg = readHome(a, home, config_file, uid, config_max, true).?;
    try testing.expect(std.mem.indexOf(u8, cfg, "hasTrustDialogAccepted") != null);
}

test "pecks interactive: .claude.json keeps its fields; hostile JSON starts over" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const out = try seedConfig(a, "{\"numStartups\":3,\"projects\":{\"/workspace\":{\"x\":1},\"/o\":{}}}", "/workspace");
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, out, .{});
    try testing.expectEqual(@as(i64, 3), v.object.get("numStartups").?.integer);
    try testing.expect(v.object.get("hasCompletedOnboarding").?.bool);
    const p = v.object.get("projects").?.object;
    try testing.expect(p.get("/o") != null);
    try testing.expectEqual(@as(i64, 1), p.get("/workspace").?.object.get("x").?.integer);
    try testing.expect(p.get("/workspace").?.object.get("hasTrustDialogAccepted").?.bool);
    const deep = "{\"a\":" ++ ("[" ** 5000) ++ ("]" ** 5000) ++ "}";
    for ([_]?[]const u8{ deep, "not json", "[1]", null }) |old| {
        const fresh = try seedConfig(a, old, "/workspace");
        try testing.expect(std.mem.indexOf(u8, fresh, "hasCompletedOnboarding") != null);
        try testing.expect(fresh.len < 200);
    }
}

test "pecks interactive: argv and environment" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const argv = try buildArgv(a, "/bin/claude", "/home/agent", "m1", false, true, &.{ "--", "do it" });
    const line = try std.mem.join(a, " ", argv);
    try testing.expectEqualStrings("/bin/claude --setting-sources user --strict-mcp-config --add-dir . --dangerously-skip-permissions --model m1 --continue -- do it", line);
    const git_env: []const [2][]const u8 = &.{};
    const env = try buildEnv(a, "peck-live1", "/home/agent", "http://127.0.0.1:3129/anthropic", "ANTHROPIC_AUTH_TOKEN", "sk-pelican-gw-x", git_env, null);
    var home: usize = 0;
    var proxy: usize = 0;
    for (try mergeEnv(a, &.{ "HOME=/workspace", "HTTP_PROXY=http://127.0.0.1:3128" }, env)) |kv| {
        if (std.mem.startsWith(u8, kv, "HOME=")) home += 1;
        if (std.mem.startsWith(u8, kv, "HTTP_PROXY=")) proxy += 1;
        try testing.expect(!std.mem.startsWith(u8, kv, "NO_COLOR=") and !std.mem.eql(u8, kv, "TERM=dumb") and !std.mem.startsWith(u8, kv, "ANTHROPIC_API_KEY="));
    }
    try testing.expectEqual(@as(usize, 1), home);
    try testing.expectEqual(@as(usize, 1), proxy);
}
