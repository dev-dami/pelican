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
const net_mod = @import("net.zig");
const park_mod = @import("park.zig");
const peck_idle = @import("peck_idle.zig");
const builtin = @import("builtin");
const test_hooks = @import("build_options").test_hooks;
const proc_mod = @import("proc.zig");
const session_mod = @import("session.zig");
const turn_mod = @import("turn.zig");
const isolation = @import("../isolation/root.zig");
const Modules = modules.Modules;

pub const proc_name = "claude";
/// The one answer that means "attach to it": the client keys on it.
pub const exists_msg = "Claude is already live in this peck";
pub const busy_msg = "another agent is running in this peck";
/// `instances/<n>/claude.live`: Claude is live. Still there when the daemon
/// starts, so the daemon stopped under it, and Claude is started again.
pub const live_marker = "claude.live";
/// Beside it from before an idle Claude is asked to freeze until that is
/// given up or undone: a daemon that starts then does not bring it back (the
/// next `run` continues the conversation). Only a Claude that met every idle
/// condition has it, never one that is working.
pub const idle_marker = "claude.idle";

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
    /// What the gateway was started with: the placeholder token, the login
    /// kind Claude's environment names, and `Grants.hash`.
    token: gateway.Token = undefined,
    token_env: []const u8 = "",
    grants_h: u64 = 0,
    idle: peck_idle.State = .{},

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

    /// Claude is over: cut the gateway off, join it, save what it counted.
    /// Unless the daemon itself is stopping, it does not come back.
    pub fn finalize(l: *Live, m: *Modules) void {
        if (!m.stopping) {
            _ = turn_mod.setMarker(m, l.instance, live_marker, false);
            _ = turn_mod.setMarker(m, l.instance, idle_marker, false);
        }
        const g = l.gw orelse return;
        l.gw = null;
        _ = l.record(m, g.stopWithUsage());
    }

    /// A gateway is gone with the final counts `u`: save them, and count on
    /// from there for the next one, which starts at zero. The new base comes
    /// from memory, not from disk: a save that failed loses nothing, and the
    /// next tick writes it. A record is always "base + counts", so nothing
    /// is counted twice.
    fn handOver(l: *Live, m: *Modules, u: Snapshot) void {
        _ = l.record(m, u);
        const today = turn_mod.utcDay();
        const day = @max(u.day, l.inst_day);
        var tokens = if (day == l.inst_day) l.inst_day_base else 0;
        if (u.day == day) tokens +|= u.day_tokens;
        l.inst_day_base = if (day == today) tokens else 0;
        l.inst_day = today;
        turn_mod.addUsage(&l.base, u);
        l.saved = .{};
    }

    /// Free. `finalize` has run; a gateway still held is stopped uncounted.
    pub fn destroy(l: *Live, gpa: std.mem.Allocator) void {
        if (l.gw) |g| g.stop();
        l.arena.deinit();
        gpa.destroy(l);
    }

    /// Save counts `u` (since the start): the session's totals and the
    /// instance's day count. Each is "count at start + u", so
    /// saving again never counts twice.
    /// False: something was not written, so `saved` must not move on.
    fn record(l: *Live, m: *Modules, u: Snapshot) bool {
        var ok = true;
        const im = m.st.get(l.instance) catch return ok;
        if (im.created_ms != l.created_ms) return ok;
        var ar = std.heap.ArenaAllocator.init(m.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        // Also when nothing is counted: a reservation saved while in flight
        // may have settled to zero, and must not stay on disk.
        if (u.day >= l.inst_day) {
            const tokens = if (u.day == l.inst_day) l.inst_day_base +| u.day_tokens else u.day_tokens;
            session_mod.writeInstDay(m, a, l.instance, .{ .day = u.day, .day_tokens = tokens }) catch |e| {
                m.say("peck live {s}: cannot save the instance's token count: {s}", .{ l.instance, @errorName(e) });
                ok = false;
            };
        }
        var meta = session_mod.read(m, a, l.instance, l.session) orelse return ok;
        meta.usage_requests = l.base.usage_requests;
        meta.usage_input_tokens = l.base.usage_input_tokens;
        meta.usage_output_tokens = l.base.usage_output_tokens;
        meta.usage_day = l.base.usage_day;
        meta.usage_day_tokens = l.base.usage_day_tokens;
        turn_mod.addUsage(&meta, u);
        session_mod.write(m, a, l.instance, l.session, meta) catch |e| {
            m.say("peck live {s}: cannot save usage: {s}", .{ l.instance, @errorName(e) });
            ok = false;
        };
        return ok;
    }
};

// ---- the live process ----------------------------------------------------------

/// The instance's live Claude: running, with its gateway. Not an ordinary
/// process that happens to be named `claude`.
pub fn liveEntry(m: *Modules, instance: []const u8) ?*proc_mod.Entry {
    const e = proc_mod.find(m, instance, proc_name) orelse return null;
    const l = e.live orelse return null;
    proc_mod.pumpEntry(m, e);
    return if (!e.exited and l.gw != null and l.idle.stage != .expired) e else null;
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
        if (l.gw == null) continue;
        if (now_ms - l.saved_ms < turn_mod.usage_save_ms) continue;
        l.saved_ms = now_ms;
        // A replaced key file: turns read it each time.
        if (!e.exited) revalidate(m, kv.key_ptr.*, e);
        const snap = (l.gw orelse continue).snapshot();
        if (std.meta.eql(snap, l.saved)) continue;
        m.touch(kv.key_ptr.*);
        if (l.record(m, snap)) l.saved = snap;
    };
}

const gone_msg = "Claude was stopped while its peck was waking up (the server may have needed the memory); run `pelican run` again";

/// Input, resize or attach on a live Claude: one frozen for being idle, or
/// a parked (frozen) instance, is woken first, or the screen would hang.
/// Null, or why it could not be.
pub fn wake(m: *Modules, a: std.mem.Allocator, instance: []const u8) ?[]const u8 {
    var e = liveEntry(m, instance) orelse return null;
    // The instance first: while it is frozen its leaf cannot thaw.
    if (m.groupFor(instance) != null) {
        // Waking plans memory again, and that plan may evict this instance,
        // which frees `e`: only the serial is kept across the call.
        const serial = e.serial;
        if (park_mod.ensureLaunchable(m, a, instance, "peck live")) |why| return why;
        e = proc_mod.find(m, instance, proc_name) orelse return gone_msg;
        if (e.serial != serial) return gone_msg;
    }
    const l = e.live orelse return gone_msg;
    if (l.idle.stage != .awake) {
        // Waited for, unlike `rouse`: on failure the freeze stays ours, with
        // its marker and its clock.
        const failed: ?anyerror = if (leafOf(m, e)) |leaf| (if (cgroup.thaw(leaf, 1000)) |_| null else |err| err) else error.NoCgroup;
        if (failed) |err| {
            m.say("peck live {s}: cannot thaw idle Claude: {s}", .{ instance, @errorName(err) });
            return std.fmt.allocPrint(a, "Claude could not be woken: it is still frozen ({s}); try `pelican run` again", .{@errorName(err)}) catch "Claude could not be woken: it is still frozen";
        }
        // Durable, as `thawIdle` does it: a crash right after the removal must
        // not bring the marker back and leave this awake Claude reading as
        // frozen. Claude is awake either way, so the attach goes on.
        if (!turn_mod.setMarkerDurable(m, instance, idle_marker, false))
            m.say("peck live {s}: cannot remove {s} (Claude is awake, so the attach goes on)", .{ instance, idle_marker });
    }
    l.idle.touch(loop_mod.nowMs());
    return null;
}

// ---- idle: freeze, then let go --------------------------------------------------

/// Something is about to reach Claude: undo our freeze and count it as busy.
pub fn rouse(m: *Modules, e: *proc_mod.Entry) void {
    const l = e.live orelse return;
    if (l.idle.stage == .expired) return;
    const was = l.idle.stage;
    l.idle.touch(loop_mod.nowMs());
    if (was != .awake) thawIdle(m, e);
}

/// Only the leaf's own freeze: a parked or storage-frozen instance stays so.
fn thawIdle(m: *Modules, e: *proc_mod.Entry) void {
    const l = e.live.?;
    const leaf = leafOf(m, e) orelse return;
    cgroup.thawStart(leaf) catch |err| {
        // Still ours: the next tick tries again.
        l.idle.stage = .freezing;
        m.say("peck live {s}: cannot thaw idle Claude: {s}", .{ l.instance, @errorName(err) });
        return;
    };
    _ = turn_mod.setMarkerDurable(m, l.instance, idle_marker, false);
}

/// Claude's own leaf, as the freezer takes it: the instance group's view of
/// the mount (its self-check needs that) with the leaf's directory.
fn leafOf(m: *Modules, e: *const proc_mod.Entry) ?cgroup.Group {
    if (e.cg_fd < 0) return null;
    var g = (m.groupFor(e.live.?.instance) orelse return null).*;
    g.fd = e.cg_fd;
    return g;
}

/// Unit tests: run as soon as the idle marker has been written.
var on_marked: ?*const fn (*gateway.Gateway) void = null;

/// Each fast tick, after the entry was pumped.
pub fn idleTick(m: *Modules, e: *proc_mod.Entry) void {
    const l = e.live orelse return;
    const gw = l.gw orelse return;
    if (e.exited or !l.idle.seen_client) return;
    const leaf = leafOf(m, e) orelse return;
    var seen: peck_idle.Seen = .{ .attached = e.attached, .output = e.ring.total };
    if (e.attached == 0) {
        var pids: [2]linux.pid_t = undefined;
        const in = cgroup.procs(leaf, &pids) catch &.{};
        var sb: [512]u8 = undefined;
        const stat = cgroup.fs.read(e.cg_fd, "cpu.stat", &sb) catch "";
        const cpu = cgroup.parse.keyed(stat, "usage_usec");
        seen.sole = in.len == 1 and in[0] == e.pid and cpu != null;
        seen.cpu_usec = cpu orelse 0;
        seen.frozen = cgroup.isFrozen(leaf) catch false;
    }
    // The gateway last: a freeze is confirmed only if no request had come in
    // by the time the kernel said it was frozen.
    seen.requests = gw.usage.requests.load(.acquire);
    seen.busy = gw.busy() or e.inq.items.len > 0;
    const now = loop_mod.nowMs();
    switch (l.idle.step(now, seen)) {
        .nothing => {},
        .freeze => {
            // A freeze somebody else put there is not claimed.
            var fb: [8]u8 = undefined;
            const bit = cgroup.fs.read(e.cg_fd, "cgroup.freeze", &fb) catch "";
            if (!std.mem.startsWith(u8, bit, "0")) return l.idle.touch(now);
            // On disk before the kernel has the request: the freeze outlives
            // a daemon that dies before confirming it.
            const marked = turn_mod.setMarkerDurable(m, l.instance, idle_marker, true);
            if (builtin.is_test) if (on_marked) |run| run(gw);
            // The gateway accepts on its own thread. A request that came in
            // since the look above must not be left marked as idle.
            if (marked and (gw.busy() or gw.usage.requests.load(.acquire) != seen.requests)) {
                _ = turn_mod.setMarkerDurable(m, l.instance, idle_marker, false);
                return l.idle.touch(now);
            }
            const why: []const u8 = if (!marked)
                "cannot record it"
            else if (cgroup.freezeStart(leaf)) |_| {
                if (test_hooks) crashAt(m, "claude-freeze");
                return;
            } else |err| @errorName(err);
            _ = turn_mod.setMarkerDurable(m, l.instance, idle_marker, false);
            m.say("peck live {s}: cannot freeze idle Claude: {s}", .{ l.instance, why });
            l.idle.touch(now);
        },
        .confirmed => m.say("peck live {s}: claude is idle with no client; frozen", .{l.instance}),
        .thaw => thawIdle(m, e),
        .expire => {
            m.say("peck live {s}: claude stayed idle; stopped (`pelican run` continues the conversation)", .{l.instance});
            // The pump collects it and finalizes the gateway and usage.
            kill(e);
        },
    }
}

/// Test hook (env PELICAN_TEST_CRASH_AT): SIGKILL the daemon here.
fn crashAt(m: *Modules, point: []const u8) void {
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const v = turn_mod.procEnv(ar.allocator(), "PELICAN_TEST_CRASH_AT") orelse return;
    if (std.mem.eql(u8, v, point)) _ = linux.kill(linux.getpid(), linux.SIG.KILL);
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

/// The credential a live Claude's gateway serves now. The strings are the
/// arena's; `wipe` them once the gateway has its copies.
const Grants = struct {
    route: gateway.Route,
    /// The variable that carries the placeholder: it names the login kind.
    token_env: []const u8,

    fn wipe(g: *Grants) void {
        std.crypto.secureZero(u8, @constCast(g.route.key));
    }

    /// Changes when a running gateway's copy is out of date.
    fn hash(g: *const Grants, m: *Modules) u64 {
        var h = std.hash.Wyhash.init(0);
        std.hash.autoHashStrat(&h, .{ g.route.upstream, g.route.key, g.route.style }, .Deep);
        const ag = m.cfg.agents;
        std.hash.autoHashStrat(&h, .{ ag.@"gateway.extra_paths", ag.@"gateway.max_request_body", ag.max_tokens_per_day }, .Deep);
        return h.final();
    }
};

/// `log`: say why a key file is unusable (not on the periodic check).
fn resolveGrants(m: *Modules, a: std.mem.Allocator, instance: []const u8, log: bool) union(enum) { ok: Grants, fail: protocol.ErrorBody } {
    const no = struct {
        fn no(al: std.mem.Allocator, c: []const u8, comptime fmt: []const u8, args: anytype) protocol.ErrorBody {
            return .{ .code = c, .message = std.fmt.allocPrint(al, fmt, args) catch "live Claude refused" };
        }
    }.no;
    if (!turn_mod.credsConfigured(m)) return .{ .fail = .{ .code = protocol.code.bad_params, .message = turn_mod.noCredsMessage() } };
    var cw: turn_mod.CredsWhy = .{};
    const creds = turn_mod.readCreds(m, a, &cw) catch |e| {
        // Path and errno are for the operator's log, not the caller.
        if (log) m.say("peck live {s}: {s} = \"{s}\": key file not usable ({s})", .{ instance, cw.key, cw.path, @errorName(e) });
        return .{ .fail = .{ .code = protocol.code.permission_denied, .message = turn_mod.credsFailMessage() } };
    };
    const real_key, const style: gateway.AuthStyle, const token_env = switch (creds) {
        .api_key => |k| .{ k, .x_api_key, "ANTHROPIC_AUTH_TOKEN" },
        .oauth_token => |k| .{ k, .bearer, "CLAUDE_CODE_OAUTH_TOKEN" },
        .none => return .{ .fail = .{ .code = protocol.code.bad_params, .message = turn_mod.noCredsMessage() } },
    };
    // The arena copy, wiped however this ends (the gateway keeps its own).
    var keep = false;
    defer if (!keep) std.crypto.secureZero(u8, @constCast(real_key));
    const url = turn_mod.upstreamUrl(m);
    const up = gateway.parseUpstream(url, m.cfg.agents.@"gateway.allow_http_loopback") catch |e|
        return .{ .fail = no(a, protocol.code.bad_params, "agents.gateway.anthropic_upstream: '{s}' is not usable ({s})", .{ url, @errorName(e) }) };
    if (up.tls) gateway.loadCa(m.gpa, m.io) catch |e|
        return .{ .fail = no(a, protocol.code.internal, "credential gateway: cannot load the system CA bundle ({s}); install ca-certificates", .{@errorName(e)}) };

    keep = true;
    return .{ .ok = .{ .route = .{ .upstream = up, .key = real_key, .style = style }, .token_env = token_env } };
}

/// Takes `lfd`, also when it fails.
fn startGateway(m: *Modules, instance: []const u8, lfd: i32, token: gateway.Token, route: gateway.Route, day: u64, day_base: u64) !*gateway.Gateway {
    return gateway.Gateway.startOn(m.gpa, lfd, .{
        .token = token,
        .anthropic = route,
        .global_max = m.cfg.security.egress_max_connections,
        .extra_paths = m.cfg.agents.@"gateway.extra_paths",
        .max_request_body = m.cfg.agents.@"gateway.max_request_body",
        .max_tokens_per_day = m.cfg.agents.max_tokens_per_day,
        .instance = instance,
        .day_base = day_base,
        .day = day,
        .header_timeout_ms = 5000,
        .preauth_max = 16,
        .io = m.io,
    });
}

// ---- the key changed under a live Claude ---------------------------------

/// The gateway holds copies of what it started with. When that has changed it
/// is replaced under the running Claude (same token and port). Claude is ended
/// when it cannot be: its conversation and files stay for the next start.
/// A key file caught mid-edit changes nothing.
fn revalidate(m: *Modules, instance: []const u8, e: *proc_mod.Entry) void {
    const l = e.live.?;
    if (l.gw == null) return;
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const a = ar.allocator();
    if (!turn_mod.credsConfigured(m)) return;
    var got = switch (resolveGrants(m, a, instance, false)) {
        .ok => |g| g,
        .fail => return,
    };
    defer got.wipe();
    const h = got.hash(m);
    if (h == l.grants_h) return;
    if (!std.mem.eql(u8, got.token_env, l.token_env)) return end(m, e, "the server now logs in to Claude another way");
    const holder = m.procs.get(instance) orelse return end(m, e, "its credential gateway cannot be replaced");
    const g = l.gw.?;
    l.gw = null;
    l.handOver(m, g.stopWithUsage());
    const lfd = m.listenInChildNs(instance, holder.child.pid, holder.net_id, gateway.default_port) catch
        return end(m, e, "its credential gateway cannot be replaced");
    l.gw = startGateway(m, instance, lfd, l.token, got.route, l.inst_day, l.inst_day_base) catch
        return end(m, e, "its credential gateway cannot be replaced");
    l.grants_h = h;
    m.say("peck live {s}: the key or grants changed; Claude now uses the new ones", .{instance});
}

fn end(m: *Modules, e: *proc_mod.Entry, why: []const u8) void {
    const l = e.live.?;
    var buf: [512]u8 = undefined;
    e.ring.write(m.gpa, std.fmt.bufPrint(&buf, "\r\npelican: Claude was ended: {s}\r\n", .{why}) catch "\r\npelican: Claude was ended\r\n");
    m.say("peck live {s}: claude ended: {s}", .{ l.instance, why });
    if (l.gw) |g| g.revoke();
    kill(e);
    l.finalize(m);
}

/// `proc.start` with `agent: true`.
pub fn start(m: *Modules, a: std.mem.Allocator, instance: []const u8, spec: proc_mod.ProcSpec) be.Outcome(R) {
    if (shapeRefusal(spec)) |why| return be.fail(R, protocol.code.bad_params, why);
    if (net_mod.peckRefusal(m, instance)) |why| return be.fail(R, protocol.code.invalid_state, why);
    if (proc_mod.find(m, instance, proc_name)) |e| {
        // Stopped for being idle, not yet collected: SIGKILL is quick.
        if (e.live != null and e.live.?.idle.stage == .expired and e.pidfd >= 0) {
            var pfd = [1]linux.pollfd{.{ .fd = e.pidfd, .events = linux.POLL.IN, .revents = 0 }};
            _ = linux.poll(&pfd, 1, 1000);
        }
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
    // An old peck's record is refused before anything is woken or launched.
    const sess = session_mod.implicit(m, a, instance) orelse session_mod.default_name;
    if (session_mod.read(m, a, instance, sess)) |x| if (x.refused) |why| return be.fail(R, protocol.code.invalid_state, why);
    if (m.envRefusal(a, instance, "proc.start")) |f| return .{ .fail = f };

    const meta = m.st.get(instance) catch |e| return be.lookupError(R, a, instance, e);
    const created_ms = meta.created_ms;
    const am = session_mod.read(m, a, instance, sess) orelse
        return refuse(a, protocol.code.invalid_state, "instance '{s}' has no Claude session; it must be spawned with --agent claude", .{instance});

    const rung = m.rung orelse return be.fail(R, protocol.code.unsupported, "isolation rung unknown; see pelican doctor");
    if (rung == .limits_only or !m.wantNetnsFor(instance))
        return be.fail(R, protocol.code.unsupported, "live Claude needs the instance's own network namespace (not network mode \"host\")");
    if (rung == .full) if (images.agentImageProblem(a, m.io, m.paths.data_dir, meta.imageSlice())) |why|
        return be.fail(R, protocol.code.unsupported, why);

    // ---- binary and credential (as turn.start) ----
    const real_bin = turn_mod.resolveBin(m, a) catch |e| return switch (e) {
        error.WrapperNotResolved => be.fail(R, protocol.code.unsupported, "claude: found a wrapper script, not the native binary; set [agents] claude = \"/path/to/native/claude\""),
        else => refuse(a, protocol.code.not_found, "Claude Code was not found on the server ({s}). There, run `curl -fsSL https://claude.ai/install.sh | bash`, then `pelican setup`", .{@errorName(e)}),
    };
    var got = switch (resolveGrants(m, a, instance, true)) {
        .ok => |g| g,
        .fail => |f| return .{ .fail = f },
    };
    defer got.wipe();
    const token_env = got.token_env;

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
        const root_dir = turn_mod.packageRoot(real_bin) orelse (std.fs.path.dirname(real_bin) orelse "/");
        bin = std.fmt.allocPrint(a, "/" ++ turn_mod.full_bin_dir ++ "/" ++ proc_name ++ "{s}", .{real_bin[root_dir.len..]}) catch return be.fail(R, protocol.code.internal, "out of memory");
    }

    prepareHome(a, home_fd, ids.uid, ids.gid, cwd) catch |e|
        return refuse(a, protocol.code.internal, "agent home: cannot write Claude's settings ({s})", .{@errorName(e)});
    const argv = buildArgv(a, bin, am.model, hasTranscript(a, home_fd, cwd), spec.argv) catch return be.fail(R, protocol.code.internal, "out of memory");

    const base_url = std.fmt.allocPrint(a, "http://127.0.0.1:{d}{s}", .{ gateway.default_port, gateway.anthropic_prefix }) catch return be.fail(R, protocol.code.internal, "out of memory");
    const tmpdir: ?[]const u8 = if (rung == .full) null else std.fmt.allocPrint(a, "{s}/tmp", .{inst_dir}) catch return be.fail(R, protocol.code.internal, "out of memory");
    const env = buildEnv(a, instance, home, base_url, token_env, &token, tmpdir) catch return be.fail(R, protocol.code.internal, "out of memory");

    // ---- the gateway, then the process ----
    // Listening in the holder's namespace, verified by its identity, before
    // Claude exists. startOn takes the fd even when it fails.
    const lfd = m.listenInChildNs(instance, holder.pid, want, gateway.default_port) catch |e|
        return modules.launchFail(R, a, "peck live (gateway listener)", e, m.launchDiag());
    const inst_day = turn_mod.utcDay();
    const inst_day_base = session_mod.instDayTokens(m, a, instance, inst_day);
    const gw = startGateway(m, instance, lfd, token, got.route, inst_day, inst_day_base) catch
        return be.fail(R, protocol.code.internal, "credential gateway: cannot start (out of memory or threads)");
    const live = Live.create(m.gpa, instance, created_ms, sess, am, inst_day, inst_day_base, gw) catch {
        gw.stop();
        return be.fail(R, protocol.code.internal, "out of memory");
    };
    live.token = token;
    live.token_env = token_env;
    live.grants_h = got.hash(m);
    // Debug builds only: tests cannot wait five minutes.
    if (test_hooks) if (turn_mod.procEnv(a, "PELICAN_TEST_CLAUDE_IDLE_MS")) |v| {
        live.idle.expire_ms = std.fmt.parseInt(i64, v, 10) catch peck_idle.default_expire_ms;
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
            _ = turn_mod.setMarker(m, instance, idle_marker, false);
            if (!turn_mod.setMarker(m, instance, live_marker, true))
                m.say("peck live {s}: cannot write {s}: Claude will not come back after a daemon restart", .{ instance, live_marker });
            m.say("peck live {s}: claude started (session {s})", .{ instance, sess });
            return .{ .ok = ref };
        },
    }
}

/// At daemon start: every Claude that was live when the last daemon stopped
/// is started again, with `--continue` and no prompt. The marker goes before
/// the try, so a Claude that cannot run is tried once per daemon start.
pub fn restartLive(m: *Modules) void {
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const ids = m.st.reg.list(a) catch return;
    for (ids) |id| {
        if (!turn_mod.hasMarker(m, id, live_marker)) continue;
        // Before its markers go and anything resumes it.
        if (turn_mod.oldPeck(m, a, id)) |why| {
            m.say("peck live: claude was not restarted: {s}", .{why});
            continue;
        }
        if (!turn_mod.setMarkerDurable(m, id, live_marker, false)) continue;
        // It was idle with nobody there, frozen or about to be: it stays gone.
        if (turn_mod.hasMarker(m, id, idle_marker)) {
            _ = turn_mod.setMarker(m, id, idle_marker, false);
            continue;
        }
        if (turn_mod.userHibernated(m, id)) continue;
        if (restartOne(m, a, id)) |why|
            m.say("peck live {s}: claude was not restarted ({s}); `pelican run` starts it", .{ id, why });
    }
}

fn restartOne(m: *Modules, a: std.mem.Allocator, instance: []const u8) ?[]const u8 {
    const meta = m.st.get(instance) catch |e| return @errorName(e);
    // A clean stop put the peck to sleep.
    if (meta.state == .evicted) switch (m.resumeForTurn(a, instance)) {
        .fail => |f| return f.message,
        .ok => {},
    };
    // The next client to attach sets its own size.
    const spec: proc_mod.ProcSpec = .{ .name = proc_name, .argv = &.{}, .pty = .{ .rows = 24, .cols = 80 }, .agent = true };
    return switch (start(m, a, instance, spec)) {
        .fail => |f| f.message,
        .ok => null,
    };
}

/// The interactive command line. `extra` (e.g. `--`, prompt) comes last.
fn buildArgv(a: std.mem.Allocator, bin: []const u8, model: ?[]const u8, resume_last: bool, extra: []const []const u8) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    try out.append(a, bin);
    // `--add-dir` is variadic: a flag must follow it.
    try out.appendSlice(a, &claude.isolation_flags);
    try out.append(a, "--dangerously-skip-permissions");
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

fn buildEnv(a: std.mem.Allocator, instance: []const u8, home: []const u8, base_url: []const u8, token_env: []const u8, token: []const u8, tmpdir: ?[]const u8) error{OutOfMemory}![]const []const u8 {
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

/// The files a turn writes (settings.json), rewritten so nothing planted in
/// them applies, plus `.claude.json`.
fn prepareHome(a: std.mem.Allocator, home_fd: i32, uid: u32, gid: u32, cwd: []const u8) !void {
    const files = try claude.homeFiles(a);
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
    try turn_mod.unlinkHomeFile(home_fd, claude.stale_mcp_file);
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
    const ck = b.vt.turn_check.?(b.ptr, a, name, null);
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
    _ = l.record(m, u);
    _ = l.record(m, u);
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
    try prepareHome(a, home, uid, linux.getegid(), "/workspace");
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
    const argv = try buildArgv(a, "/bin/claude", "m1", true, &.{ "--", "do it" });
    const line = try std.mem.join(a, " ", argv);
    try testing.expectEqualStrings("/bin/claude --setting-sources user --strict-mcp-config --add-dir . --dangerously-skip-permissions --model m1 --continue -- do it", line);
    const env = try buildEnv(a, "peck-live1", "/home/agent", "http://127.0.0.1:3129/anthropic", "ANTHROPIC_AUTH_TOKEN", "sk-pelican-gw-x", null);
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

test "pecks interactive: the live marker goes when Claude ends, and stays when the daemon stops" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const name = Fixture.name;
    try testing.expect(turn_mod.setMarker(m, name, live_marker, true));
    const stopped = try f.newLive();
    defer stopped.destroy(m.gpa);
    m.stopping = true;
    stopped.finalize(m);
    try testing.expect(turn_mod.hasMarker(m, name, live_marker));
    m.stopping = false;
    const ended = try f.newLive();
    defer ended.destroy(m.gpa);
    ended.finalize(m);
    try testing.expect(!turn_mod.hasMarker(m, name, live_marker));
}

test "pecks interactive: a Claude that cannot start again is tried once" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    // No credentials here, so the start is refused.
    try testing.expect(turn_mod.setMarker(m, Fixture.name, live_marker, true));
    restartLive(m);
    try testing.expect(!turn_mod.hasMarker(m, Fixture.name, live_marker));
    try testing.expect(!isLive(m, Fixture.name));
}

test "pecks interactive: a reservation that settled to zero is saved, and only a save moves on" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    const l = try f.newLive();
    defer l.destroy(m.gpa);
    const day = l.inst_day;
    try testing.expect(l.record(m, .{ .day = day, .day_tokens = 300 }));
    try testing.expectEqual(@as(u64, 800), session_mod.instDayTokens(m, a, name, day));
    try testing.expect(l.record(m, .{ .day = day, .day_tokens = 0 }));
    try testing.expectEqual(@as(u64, 500), session_mod.instDayTokens(m, a, name, day));
    // A directory where the count goes: the write fails and is reported.
    const path = "instances/" ++ name ++ "/usage.json";
    try testing.expectEqual(.SUCCESS, linux.errno(linux.unlinkat(m.data_fd, path, 0)));
    try testing.expectEqual(.SUCCESS, linux.errno(linux.mkdirat(m.data_fd, path, 0o700)));
    try testing.expect(!l.record(m, .{ .day = day, .day_tokens = 10 }));
}

/// A real server over the fixture's modules, stepped by the test itself, so
/// what happens between two requests is what the test did.
const Wire = struct {
    const rundir = @import("rundir.zig");
    const server_mod = @import("server.zig");

    dir: []const u8,
    dfd: i32,
    lock_fd: i32,
    listen_fd: i32,
    srv: server_mod.Server,
    fd: i32,
    lb: protocol.LineBuffer = .{},
    next: u64 = 1,

    fn init(w: *Wire, f: *Fixture) !void {
        const a = f.ar.allocator();
        w.dir = try std.fmt.allocPrint(a, "/tmp/pelican-pecks-wire-{d}-{d}", .{ linux.getpid(), loop_mod.nowMs() });
        w.dfd = try rundir.openRunDir(testing.io, w.dir, 0o700, null);
        w.lock_fd = try rundir.lock(w.dfd);
        w.listen_fd = (try rundir.bindSocket(w.dfd, 0o600, null)).listen_fd;
        const sock = try std.fs.path.join(a, &.{ w.dir, rundir.sock_name });
        w.srv = try server_mod.Server.init(testing.allocator, f.m.backend(), .{ .listen_fd = w.listen_fd, .socket_path = sock, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 60_000 });
        w.fd = try @import("root.zig").connectUnix(sock);
        w.lb = .{};
        w.next = 1;
        var o = protocol.Obj.init(a);
        try o.int(a, "version", protocol.version);
        const hello = try w.call(a, .hello, o.value()) orelse return error.TestUnexpectedResult;
        try testing.expect(hello.@"error" == null);
    }

    fn deinit(w: *Wire) void {
        _ = linux.close(w.fd);
        w.lb.deinit(testing.allocator);
        w.srv.deinit();
        _ = linux.close(w.listen_fd);
        _ = linux.close(w.lock_fd);
        _ = linux.close(w.dfd);
        std.Io.Dir.cwd().deleteTree(testing.io, w.dir) catch {};
    }

    /// The response, or null when the request is answered by a stream that
    /// has not ended.
    fn call(w: *Wire, a: std.mem.Allocator, method: protocol.Method, params: std.json.Value) !?protocol.Response {
        const id = w.next;
        w.next += 1;
        const line = try protocol.encodeAlloc(a, .{ .request = .{ .id = id, .method = method, .params = params } });
        try testing.expectEqual(line.len, linux.write(w.fd, line.ptr, line.len));
        for (0..50) |_| {
            try w.srv.step(5);
            var pfd = [1]linux.pollfd{.{ .fd = w.fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&pfd, 1, 0) != 1) continue;
            const room = try w.lb.writable(testing.allocator, 4096);
            const r = linux.read(w.fd, room.ptr, room.len);
            if (linux.errno(r) != .SUCCESS or r == 0) return error.Closed;
            w.lb.commit(r);
            while (try w.lb.nextLine()) |got| {
                const msg = try protocol.decode(a, try a.dupe(u8, got));
                if (msg == .response and msg.response.id == id) return msg.response;
            }
        }
        return null;
    }

    fn start(w: *Wire, a: std.mem.Allocator) !protocol.Response {
        var pty = protocol.Obj.init(a);
        try pty.int(a, "rows", 24);
        try pty.int(a, "cols", 80);
        var o = protocol.Obj.init(a);
        try o.str(a, "instance", Fixture.name);
        try o.str(a, "name", proc_name);
        try o.boolean(a, "agent", true);
        try o.put(a, "argv", .{ .array = .init(a) });
        try o.put(a, "pty", pty.value());
        return try w.call(a, .proc_start, o.value()) orelse error.TestUnexpectedResult;
    }

    fn attach(w: *Wire, a: std.mem.Allocator, serial: u64) !?protocol.Response {
        var o = protocol.Obj.init(a);
        try o.str(a, "instance", Fixture.name);
        try o.str(a, "proc", proc_name);
        try o.int(a, "serial", serial);
        return w.call(a, .proc_attach, o.value());
    }
};

test "pecks interactive: a reconnect's answer names the Claude it found, not what takes the name later" {
    var f = try Fixture.init();
    defer f.deinit();
    const a = f.ar.allocator();
    const e = try f.addEntry(try f.newLive());
    e.serial = 7;
    var w: Wire = undefined;
    try w.init(&f);
    defer w.deinit();

    const first = try w.start(a);
    if (first.@"error") |err| {
        std.debug.print("reconnect answered {s}: {s}\n", .{ err.code, err.message });
        return error.TestUnexpectedResult;
    }
    try testing.expectEqual(@as(?u64, 7), protocol.getU64(first.result.?, "serial"));
    try testing.expectEqual(@as(?bool, true), protocol.getBool(first.result.?, "reconnected"));

    // Claude is replaced before the attach: the old serial reaches nothing.
    e.serial = 8;
    const stale = (try w.attach(a, 7)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(protocol.code.not_found, stale.@"error".?.code);
    try testing.expectEqual(@as(u32, 0), e.attached);
}

test "pecks interactive: an attach that cannot wake Claude is refused and not counted" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    const e = try f.addEntry(try f.newLive());
    e.serial = 7;
    const l = e.live.?;

    // The instance's group and Claude's leaf under it, both as directories.
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    const g = try modules.fakeGroup(a, root, "cg-live", 0);
    const leaf = try modules.fakeGroup(a, root, "cg-live-leaf", 0);
    const Set = struct {
        fn frozen(al: std.mem.Allocator, dir: []const u8, bit: bool, events: bool) !void {
            const io = testing.io;
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fs.path.join(al, &.{ dir, "cgroup.freeze" }), .data = if (bit) "1\n" else "0\n" });
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fs.path.join(al, &.{ dir, "cgroup.events" }), .data = if (events) "populated 1\nfrozen 1\n" else "populated 1\nfrozen 0\n" });
        }
    };
    try Set.frozen(a, g.path, true, true);
    try Set.frozen(a, leaf.path, true, true);
    try m.trackGroup(name, g);
    e.cg_fd = leaf.fd;
    try m.park.recs.put(m.gpa, try m.gpa.dupe(u8, name), .{ .stage = .parked });
    l.idle.stage = .frozen;
    try testing.expect(turn_mod.setMarker(m, name, idle_marker, true));

    var w: Wire = undefined;
    try w.init(&f);
    defer w.deinit();

    // The parked instance does not thaw.
    m.park.fail_thaw = true;
    const parked = (try w.attach(a, 7)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(protocol.code.invalid_state, parked.@"error".?.code);
    try testing.expect(std.mem.indexOf(u8, parked.@"error".?.message, "could not be woken") != null);
    try testing.expectEqual(@as(u32, 0), e.attached);
    try testing.expectEqual(@as(usize, 0), w.srv.attaches.items.len);
    // Nothing of Claude's own freeze was touched.
    try testing.expectEqual(peck_idle.Stage.frozen, l.idle.stage);

    // It thaws, but Claude's own leaf stays frozen.
    m.park.fail_thaw = false;
    try Set.frozen(a, g.path, false, false);
    const idle = (try w.attach(a, 7)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(protocol.code.invalid_state, idle.@"error".?.code);
    try testing.expect(std.mem.indexOf(u8, idle.@"error".?.message, "Claude could not be woken") != null);
    try testing.expectEqual(@as(u32, 0), e.attached);
    try testing.expectEqual(@as(usize, 0), w.srv.attaches.items.len);
    try testing.expectEqual(peck_idle.Stage.frozen, l.idle.stage);
    try testing.expect(turn_mod.hasMarker(m, name, idle_marker));

    // The leaf thaws: the same Claude is attached.
    try Set.frozen(a, leaf.path, true, false);
    try testing.expect((try w.attach(a, 7)) == null);
    try testing.expectEqual(@as(u32, 1), e.attached);
    try testing.expectEqual(@as(usize, 1), w.srv.attaches.items.len);
    try testing.expectEqual(peck_idle.Stage.awake, l.idle.stage);
    try testing.expect(!turn_mod.hasMarker(m, name, idle_marker));
}

test "pecks x4: a request that arrives as Claude is being frozen keeps it awake" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    const l = try f.newLive();
    const e = try f.addEntry(l);

    const root = std.fs.path.dirname(m.paths.data_dir).?;
    var g = try modules.fakeGroup(a, root, "cg-x4", 0);
    // A freeze (unlike a thaw) first checks that the daemon is not inside the
    // group, by reading its own cgroup under the real mount. Nothing is written
    // there: the freeze itself goes to the leaf's directory.
    const mount = linux.open("/sys/fs/cgroup", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(mount) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.close(@intCast(mount));
    g.mount_fd = @intCast(mount);
    const leaf = try modules.fakeGroup(a, root, "cg-x4-leaf", 0);
    const Leaf = struct {
        fn set(al: std.mem.Allocator, dir: []const u8, file: []const u8, data: []const u8) !void {
            try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = try std.fs.path.join(al, &.{ dir, file }), .data = data });
        }
        fn asked(al: std.mem.Allocator, dir: []const u8) !u8 {
            const path = try std.fs.path.join(al, &.{ dir, "cgroup.freeze" });
            return (try std.Io.Dir.cwd().readFileAlloc(testing.io, path, al, .limited(8)))[0];
        }
    };
    try Leaf.set(a, leaf.path, "cgroup.freeze", "0\n");
    try Leaf.set(a, leaf.path, "cgroup.events", "populated 1\nfrozen 0\n");
    try Leaf.set(a, leaf.path, "cgroup.procs", "4242\n");
    try m.trackGroup(name, g);
    e.cg_fd = leaf.fd;
    e.pid = 4242;
    l.idle.seen_client = true;
    const requests = &l.gw.?.usage.requests;
    l.idle.requests = requests.load(.acquire);

    // Accepted after the look that found Claude idle, before the freeze.
    const Arrive = struct {
        fn request(gw: *gateway.Gateway) void {
            _ = gw.usage.requests.fetchAdd(1, .release);
        }
    };
    on_marked = Arrive.request;
    defer on_marked = null;
    idleTick(m, e);
    try testing.expect(!turn_mod.hasMarker(m, name, idle_marker));
    try testing.expectEqual(@as(u8, '0'), try Leaf.asked(a, leaf.path));
    try testing.expectEqual(peck_idle.Stage.awake, l.idle.stage);

    // Nothing arrives: the freeze is asked for, with its marker.
    on_marked = null;
    l.idle.since_ms = 0;
    l.idle.requests = requests.load(.acquire);
    idleTick(m, e);
    try testing.expect(turn_mod.hasMarker(m, name, idle_marker));
    try testing.expectEqual(@as(u8, '1'), try Leaf.asked(a, leaf.path));

    // One accepted before the kernel confirms the freeze: thawed, marker gone.
    try Leaf.set(a, leaf.path, "cgroup.events", "populated 1\nfrozen 1\n");
    _ = requests.fetchAdd(1, .release);
    idleTick(m, e);
    try testing.expect(!turn_mod.hasMarker(m, name, idle_marker));
    try testing.expectEqual(@as(u8, '0'), try Leaf.asked(a, leaf.path));
    try testing.expectEqual(peck_idle.Stage.awake, l.idle.stage);
}

test "pecks interactive: counts a failed save could not write carry over to the next gateway" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    const l = try f.newLive();
    defer l.destroy(m.gpa);
    const day = l.inst_day;
    // On disk: the instance at 500, the session at 1/100/10 and 110 today.
    try testing.expect(l.record(m, .{ .day = day }));
    // A directory where each temporary file goes: the writes fail, and the
    // old files stay readable.
    const blocks = [_][*:0]const u8{ "instances/" ++ name ++ "/usage.json.tmp", "instances/" ++ name ++ "/sessions/default.json.tmp" };
    for (blocks) |p| try testing.expectEqual(.SUCCESS, linux.errno(linux.mkdirat(m.data_fd, p, 0o700)));
    const u: Snapshot = .{ .requests = 2, .input_tokens = 30, .output_tokens = 7, .day = day, .day_tokens = 37 };
    l.handOver(m, u);
    for (blocks) |p| try testing.expectEqual(.SUCCESS, linux.errno(linux.unlinkat(m.data_fd, p, linux.AT.REMOVEDIR)));
    // The next gateway has counted nothing; the tick saves what was kept.
    try testing.expect(!std.meta.eql(l.saved, Snapshot{ .day = day }));
    try testing.expect(l.record(m, .{ .day = day }));
    var got = session_mod.read(m, a, name, "default").?;
    try testing.expectEqual(@as(u64, 3), got.usage_requests);
    try testing.expectEqual(@as(u64, 130), got.usage_input_tokens);
    try testing.expectEqual(@as(u64, 17), got.usage_output_tokens);
    try testing.expectEqual(@as(u64, 147), got.usage_day_tokens);
    try testing.expectEqual(@as(u64, 537), session_mod.instDayTokens(m, a, name, day));
    // A second replacement, this one saved at once: nothing counts twice.
    l.handOver(m, u);
    try testing.expect(l.record(m, .{ .day = day }));
    got = session_mod.read(m, a, name, "default").?;
    try testing.expectEqual(@as(u64, 5), got.usage_requests);
    try testing.expectEqual(@as(u64, 184), got.usage_day_tokens);
    try testing.expectEqual(@as(u64, 574), session_mod.instDayTokens(m, a, name, day));
    // The day changed before the replacement: yesterday's tokens are not
    // today's, the totals keep them.
    l.inst_day = day - 1;
    l.base.usage_day = day - 1;
    l.handOver(m, .{ .requests = 1, .input_tokens = 5, .day = day - 1, .day_tokens = 5 });
    try testing.expectEqual(day, l.inst_day);
    try testing.expectEqual(@as(u64, 0), l.inst_day_base);
    try testing.expect(l.record(m, .{ .day = day }));
    got = session_mod.read(m, a, name, "default").?;
    try testing.expectEqual(@as(u64, 6), got.usage_requests);
    try testing.expectEqual(@as(u64, 165), got.usage_input_tokens);
    try testing.expectEqual(@as(u64, 24), got.usage_output_tokens);
    try testing.expectEqual(@as(u64, 0), got.usage_day_tokens);
}

test "round2-claude: removed agents and settings are refused by request, and a claude session keeps the fixed isolation flags" {
    var f = try Fixture.init();
    defer f.deinit();
    const a = f.ar.allocator();
    const removed = @import("../config/removed.zig");
    for ([_][]const u8{ "codex", "aider", "Claude", "" }) |kind| {
        try testing.expect(turn_mod.checkSpawn(a, .{ .kind = kind }) != null);
        try testing.expect(f.m.backend().spawn(a, .{ .name = "web", .agent = .{ .kind = kind } }) == .fail);
        try testing.expectError(error.NotFound, f.m.st.get("web"));
    }
    for ([_]protocol.Method{ .spawn, .session_open }) |method| for ([_][]const u8{ "{\"mcp\":[\"a=b\"]}", "{\"hooks\":\"{}\"}", "{\"settings\":{}}", "{\"mcp\":7}" }) |raw| {
        const v = try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{});
        try testing.expect(try removed.inParams(a, method, v) != null);
    };
    try testing.expect(session_mod.read(f.m, a, Fixture.name, "default").?.refused == null);
    const flags = [_][]const u8{ "--setting-sources", "user", "--strict-mcp-config", "--add-dir", "." };
    try testing.expectEqual(flags.len, claude.isolation_flags.len);
    for (flags, claude.isolation_flags) |want, got| try testing.expectEqualStrings(want, got);
}

test "round2-claude: an old peck's record in either version is refused, not run and not rewritten" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const name = Fixture.name;
    const io = testing.io;
    const data: std.Io.Dir = .{ .handle = m.data_fd };
    const v2 = "instances/" ++ name ++ "/sessions/default.json";
    const v1 = "instances/" ++ name ++ "/agent.json";
    const old = [_][]const u8{
        "\"agent\":\"codex\"",
        "\"agent\":\"aider\"",
        "\"agent\":\"claude\",\"mcp\":[{\"name\":\"d\",\"command\":\"x\"}]",
        "\"agent\":\"claude\",\"hooks\":\"{}\"",
        "\"agent\":\"claude\",\"settings\":\"{}\"",
        "\"agent\":\"claude\",\"harness_session\":\"abc\",\"fork_session\":true",
    };
    for ([_]bool{ false, true }) |legacy| for (old) |fields| {
        const path: []const u8 = if (legacy) v1 else v2;
        const bytes = if (legacy)
            try std.fmt.allocPrint(a, "{{\"pelican_agent\":1,{s}}}", .{try std.mem.replaceOwned(u8, a, fields, "\"agent\"", "\"kind\"")})
        else
            try std.fmt.allocPrint(a, "{{\"v\":2,\"session\":\"default\",{s}}}", .{fields});
        data.deleteFile(io, v2) catch {};
        data.deleteFile(io, v1) catch {};
        try data.writeFile(io, .{ .sub_path = path, .data = bytes });
        // A second, good session is not a way around a refused `default`.
        const am = turn_mod.readMeta(m, a, name).?;
        const why = am.refused.?;
        const turn = turn_mod.start(m, a, .{ .uid = linux.geteuid(), .gid = linux.getegid() }, .{ .name = name, .prompt = "hi" });
        try testing.expectEqualStrings(why, turn.fail.message);
        const live = f.startVt(name, .{ .name = proc_name, .argv = &.{}, .pty = .{ .rows = 24, .cols = 80 }, .agent = true });
        try testing.expectEqualStrings(why, live.fail.message);
        try testing.expect(!isLive(m, name));
        try testing.expectError(error.RemovedSession, session_mod.write(m, a, name, "default", am));
        try testing.expectEqualStrings(bytes, try data.readFileAlloc(io, path, a, .limited(4096)));
    };
    // The only session, under another name: the implicit one is refused too.
    data.deleteFile(io, v1) catch {};
    try data.writeFile(io, .{ .sub_path = "instances/" ++ name ++ "/sessions/review.json", .data = "{\"v\":2,\"session\":\"review\",\"agent\":\"codex\"}" });
    const turn = turn_mod.start(m, a, .{ .uid = linux.geteuid(), .gid = linux.getegid() }, .{ .name = name, .prompt = "hi" });
    try testing.expect(std.mem.indexOf(u8, turn.fail.message, "removed") != null);
}

// ---- pecks late: refusals that come before anything is touched -------------

const old_session = "{\"v\":2,\"session\":\"default\",\"agent\":\"claude\",\"hooks\":\"{}\"}";
/// Not how this daemon writes it, so a rewrite shows.
const saved_file = "{ \"procs\": [ {\"name\":\"web\",\"restart\":\"always\",\"argv\":[\"/bin/true\"],\"env\":[],\"cwd\":\"\"} ] }";
const saved_path = "instances/" ++ Fixture.name ++ "/procs/_resume.json";

/// Put the fixture's peck to sleep as `pelican hibernate` does, with one
/// saved service.
fn sleepWithSaved(f: *Fixture) !void {
    const m = f.m;
    try testing.expect(m.backend().lifecycle(f.ar.allocator(), Fixture.name, .hibernate) == .ok);
    try testing.expect(turn_mod.hasMarker(m, Fixture.name, turn_mod.user_hold_file));
    const data: std.Io.Dir = .{ .handle = m.data_fd };
    try data.createDirPath(testing.io, "instances/" ++ Fixture.name ++ "/procs");
    try data.writeFile(testing.io, .{ .sub_path = saved_path, .data = saved_file });
}

fn expectAsleepAndSaved(f: *Fixture) !void {
    const m = f.m;
    const data: std.Io.Dir = .{ .handle = m.data_fd };
    try testing.expectEqual(.evicted, (try m.st.get(Fixture.name)).state);
    try testing.expect(turn_mod.hasMarker(m, Fixture.name, turn_mod.user_hold_file));
    try testing.expectEqualStrings(saved_file, try data.readFileAlloc(testing.io, saved_path, f.ar.allocator(), .limited(4096)));
}

test "pecks late: a daemon start leaves an old peck's live marker and says why" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const data: std.Io.Dir = .{ .handle = m.data_fd };
    try data.writeFile(testing.io, .{ .sub_path = "instances/" ++ Fixture.name ++ "/sessions/default.json", .data = old_session });
    const why = session_mod.read(m, f.ar.allocator(), Fixture.name, "default").?.refused.?;
    try testing.expect(std.mem.indexOf(u8, why, "peck '" ++ Fixture.name ++ "'") != null);
    try testing.expect(std.mem.indexOf(u8, why, "pelican rm") != null);
    for ([_]bool{ false, true }) |idle| {
        try testing.expect(turn_mod.setMarker(m, Fixture.name, live_marker, true));
        try testing.expect(turn_mod.setMarker(m, Fixture.name, idle_marker, idle));
        restartLive(m);
        try testing.expect(turn_mod.hasMarker(m, Fixture.name, live_marker));
        try testing.expectEqual(idle, turn_mod.hasMarker(m, Fixture.name, idle_marker));
    }
}

test "pecks late: an old peck wakes for its work to be copied out, but its saved services and hold stay" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const data: std.Io.Dir = .{ .handle = m.data_fd };
    try data.writeFile(testing.io, .{ .sub_path = "instances/" ++ Fixture.name ++ "/sessions/default.json", .data = old_session });
    try sleepWithSaved(&f);
    try testing.expect(m.backend().lifecycle(a, Fixture.name, .@"resume") == .ok);
    try testing.expect(turn_mod.hasMarker(m, Fixture.name, turn_mod.user_hold_file));
    try testing.expectEqualStrings(saved_file, try data.readFileAlloc(testing.io, saved_path, a, .limited(4096)));
    // A second sleep does not forget them either.
    try testing.expect(m.backend().lifecycle(a, Fixture.name, .hibernate) == .ok);
    try expectAsleepAndSaved(&f);
    const ck = m.backend().turnCheck(a, Fixture.name, null).?;
    try testing.expect(ck.removed);
}

test "pecks late: resume on a full server fails and leaves the peck as it was" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    try sleepWithSaved(&f);
    m.cfg.runtime.max_active_instances = 0;
    const r = m.backend().lifecycle(a, Fixture.name, .@"resume");
    try testing.expect(r == .fail);
    try testing.expectEqualStrings(protocol.code.limit_reached, r.fail.code);
    try expectAsleepAndSaved(&f);
}

test "pecks late: a resume whose saved services cannot get a first process is undone" {
    var f = try Fixture.init();
    defer f.deinit();
    // No isolation rung in this fixture, so no first process can start.
    try sleepWithSaved(&f);
    const r = f.m.backend().lifecycle(f.ar.allocator(), Fixture.name, .@"resume");
    try testing.expect(r == .fail);
    try expectAsleepAndSaved(&f);
}

test "pecks turns: one removed session among several makes the whole peck old" {
    var f = try Fixture.init();
    defer f.deinit();
    const m = f.m;
    const a = f.ar.allocator();
    const data: std.Io.Dir = .{ .handle = m.data_fd };
    try data.writeFile(testing.io, .{ .sub_path = "instances/" ++ Fixture.name ++ "/sessions/review.json", .data = "{\"v\":2,\"session\":\"review\",\"agent\":\"claude\",\"hooks\":\"{}\"}" });
    // The default session is fine.
    try testing.expect(session_mod.read(m, a, Fixture.name, "default").?.refused == null);
    try testing.expect(turn_mod.setMarker(m, Fixture.name, live_marker, true));
    restartLive(m);
    try testing.expect(turn_mod.hasMarker(m, Fixture.name, live_marker));
    try sleepWithSaved(&f);
    try testing.expect(m.backend().lifecycle(a, Fixture.name, .@"resume") == .ok);
    try testing.expect(turn_mod.hasMarker(m, Fixture.name, turn_mod.user_hold_file));
    try testing.expectEqualStrings(saved_file, try data.readFileAlloc(testing.io, saved_path, a, .limited(4096)));
}
