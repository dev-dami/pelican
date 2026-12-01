//! Turn admission, daemon side (card a2-admit): the measurements behind
//! governor.admit. Reads the Pelican cgroup (PSI, memory.current, cpu.max)
//! for each decision, and each turn's cgroup (cpu.stat usage_usec,
//! cpu.pressure full total, memory.peak / memory.current) at its start and
//! end to learn c_turn, m_live and T_turn. The queue itself lives in the
//! server; turn.zig calls `started` and `finished` around each turn.
const std = @import("std");
const linux = std.os.linux;
const governor = @import("../governor/root.zig");
const admit = governor.admit;
const cgroup = @import("../cgroup/root.zig");
const agents = @import("../agents/root.zig");
const protocol = @import("../protocol/root.zig");
const be = @import("backend.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const turn_mod = @import("turn.zig");
const Modules = modules.Modules;

/// A running turn as admission tracks it.
pub const Live = struct {
    kind: admit.Kind,
    /// Identity of the Turn (its address): a stale end never removes a newer turn.
    token: usize,
    /// The reservation fixed at admission (m_live of its kind then, capped
    /// at the instance's memory_max): the governor floor and outstanding
    /// growth use it, so a learner update never reprices a running turn.
    reserve: u64 = 0,
    started_ms: i64,
    cpu0: u64 = 0,
    stall0: u64 = 0,
    peak0: u64 = 0,
    /// Committed memory (memory.current less reclaimable cache, see
    /// cgroup.parse.committed), sampled each tick: what the turn already
    /// uses of its reservation.
    cur: u64 = 0,
    /// memory.current max sampled (the learner's fallback peak).
    max_cur: u64 = 0,
};

pub const State = struct {
    learner: admit.Learner = .{},
    gate: admit.Gate = .{},
    /// Keyed by instance name (gpa-owned keys).
    live: std.StringHashMapUnmanaged(Live) = .empty,
    /// Last measurement (status).
    last_in: ?admit.Inputs = null,

    pub fn deinit(s: *State, gpa: std.mem.Allocator) void {
        var it = s.live.keyIterator();
        while (it.next()) |k| gpa.free(k.*);
        s.live.deinit(gpa);
    }
};

pub fn config(m: *const Modules) admit.Config {
    const g = m.cfg.governor;
    return .{
        .max_live_turns = g.max_live_turns,
        .turn_memory_estimate = g.turn_memory_estimate,
        .cpu_pressure_max = @floatCast(g.cpu_pressure_max),
        .memory_pressure_max = @floatCast(g.memory_pressure_max),
        .max_queued_turns = g.max_queued_turns,
        .queue_timeout_ms = g.queue_timeout_ms,
    };
}

fn kindOf(k: agents.Kind) admit.Kind {
    return switch (k) {
        .claude => .claude,
        .codex => .codex,
    };
}

fn group(fd: i32) cgroup.Group {
    return .{ .path = "", .fd = fd };
}

/// The reservation a turn of `kind` on `name` gets if admitted now: the
/// kind's m_live, at least instance.memory_min (the governor never
/// guarantees less) and at most the instance's memory_max. It is also the
/// turn's governor floor.
pub fn reservation(m: *Modules, name: []const u8, kind: admit.Kind) u64 {
    const r = @max(m.adm.learner.mLive(config(m), kind), m.cfg.instance.memory_min);
    const meta = m.st.get(name) catch return r;
    return if (meta.memory_max > 0) @min(r, meta.memory_max) else r;
}

/// A turn started on `name` (its instance cgroup fd, -1 = none) with the
/// reservation it was admitted with (`reservation`).
pub fn started(m: *Modules, name: []const u8, kind: agents.Kind, cg_fd: i32, token: usize, reserve: u64) void {
    var lv: Live = .{ .kind = kindOf(kind), .token = token, .started_ms = loop_mod.nowMs(), .reserve = reserve };
    if (cg_fd >= 0) if (cgroup.stats(group(cg_fd))) |s| {
        lv.cpu0 = s.cpu_usage_usec;
        lv.stall0 = s.cpu_pressure.full.total_us;
        lv.peak0 = s.memory_peak orelse 0;
        lv.cur = s.committed;
        lv.max_cur = s.memory_current;
    } else |_| {};
    const gop = m.adm.live.getOrPut(m.gpa, name) catch return;
    if (!gop.found_existing) {
        gop.key_ptr.* = m.gpa.dupe(u8, name) catch {
            m.adm.live.removeByPtr(gop.key_ptr);
            return;
        };
    }
    gop.value_ptr.* = lv;
}

/// The turn `token` on `name` ended. learn = it succeeded (a result
/// event with ok); failed, cancelled, timed-out and stopped turns teach
/// nothing. Reads its cgroup before
/// the caller closes `cg_fd`.
pub fn finished(m: *Modules, name: []const u8, token: usize, cg_fd: i32, learn: bool) void {
    const kv = m.adm.live.getEntry(name) orelse return;
    if (kv.value_ptr.token != token) return;
    const lv = kv.value_ptr.*;
    const key = kv.key_ptr.*;
    m.adm.live.removeByPtr(kv.key_ptr);
    m.gpa.free(key);
    releaseFloor(m, name);
    if (!learn or cg_fd < 0) return;
    const s = cgroup.stats(group(cg_fd)) catch return;
    // memory.peak is the cgroup's lifetime peak (kernel 6.8 cannot reset
    // it): above its value at the start, it is this turn's; else the turn
    // stayed under an earlier one and the sampled max is the best we have.
    const pk = s.memory_peak orelse 0;
    const peak = if (pk > lv.peak0) pk else @max(lv.max_cur, s.memory_current);
    const wall: u64 = @intCast(@max(0, loop_mod.nowMs() - lv.started_ms));
    m.adm.learner.observe(config(m), .{
        .kind = lv.kind,
        .cpu_usec = s.cpu_usage_usec -| lv.cpu0,
        .peak = peak,
        .wall_ms = wall,
        .stall_ms = (s.cpu_pressure.full.total_us -| lv.stall0) / 1000,
        .inst = std.hash.Wyhash.hash(0, name) | 1,
    });
}

/// The turn's floor is gone. An agent-only instance (still `created`)
/// leaves the governor snapshot with it, so nothing would ever lower the
/// memory.high the split gave it for the turn: reset it to "max" (the
/// value a turn start writes) so no stale knob outlives the turn.
fn releaseFloor(m: *Modules, name: []const u8) void {
    const meta = m.st.get(name) catch return;
    if (meta.state != .created) return; // still a resident: the governor owns its limits
    const g = m.groupFor(name) orelse return;
    cgroup.fs.write(g.fd, "memory.high", "max") catch |e|
        m.say("turn on {s}: reset memory.high after the turn: {s}", .{ name, @errorName(e) });
}

/// Sum of reservations of live turns (their governor floors).
pub fn reserved(m: *const Modules) u64 {
    var sum: u64 = 0;
    var it = m.adm.live.valueIterator();
    while (it.next()) |lv| sum +|= lv.reserve;
    return sum;
}

/// Each governor tick: sample live turns' memory.current.
pub fn sample(m: *Modules) void {
    var it = m.adm.live.iterator();
    while (it.next()) |kv| {
        const g = m.groupFor(kv.key_ptr.*) orelse continue;
        const cur = cgroup.memoryCurrent(m.io, g.*) catch continue;
        kv.value_ptr.cur = cgroup.memoryCommitted(g.*) catch cur;
        kv.value_ptr.max_cur = @max(kv.value_ptr.max_cur, cur);
    }
}

/// CPU budget: min(host.cpu, cpu.max of the Pelican cgroup, online CPUs).
fn cpuBudget(m: *Modules) f64 {
    var c: f64 = if (m.cfg.host.cpu > 0) m.cfg.host.cpu else 1;
    if (std.Thread.getCpuCount()) |n| c = @min(c, @as(f64, @floatFromInt(n))) else |_| {}
    if (m.tree) |t| {
        var b: [64]u8 = undefined;
        if (cgroup.fs.read(t.base.fd, "cpu.max", &b)) |txt| {
            var it = std.mem.tokenizeAny(u8, txt, " \n");
            const q = it.next() orelse "max";
            const p = it.next() orelse "100000";
            if (!std.mem.eql(u8, q, "max")) {
                const qn = std.fmt.parseInt(u64, q, 10) catch 0;
                const pn = std.fmt.parseInt(u64, p, 10) catch 0;
                if (qn > 0 and pn > 0) c = @min(c, @as(f64, @floatFromInt(qn)) / @as(f64, @floatFromInt(pn)));
            }
        } else |_| {}
    }
    return @max(c, 0.01);
}

/// What the Pelican cgroup can still take: min(memory.max - committed)
/// over it and its ancestors (a delegated parent's limit binds too);
/// maxInt when no level sets a limit or none can be read. Committed
/// memory (cgroup.parse.committed) leaves out reclaimable page cache: the
/// kernel drops it before it OOM-kills anything under memory.max, so
/// counting it refused turns that would have fit (jf2-admit2).
fn headroom(base_fd: i32) u64 {
    var h: u64 = std.math.maxInt(u64);
    var fd = base_fd;
    var level: u32 = 0;
    while (fd >= 0 and level < 32) : (level += 1) {
        var b: [64]u8 = undefined;
        const txt = cgroup.fs.read(fd, "memory.max", &b) catch break; // the root has none
        if (cgroup.parse.maxOrNum(txt) catch null) |max| {
            var cb: [64]u8 = undefined;
            const cur = if (cgroup.fs.read(fd, "memory.current", &cb)) |ct|
                std.fmt.parseInt(u64, std.mem.trim(u8, ct, " \n"), 10) catch max
            else |_| max;
            var sb: [8192]u8 = undefined;
            const used = if (cgroup.fs.read(fd, "memory.stat", &sb)) |st| cgroup.parse.committed(cur, st) else |_| cur;
            h = @min(h, max -| used);
        }
        const r = linux.openat(fd, "..", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) break;
        const up: i32 = @intCast(r);
        if (fd != base_fd) cgroup.fs.close(fd);
        fd = up;
    }
    if (fd != base_fd) cgroup.fs.close(fd);
    return h;
}

/// Measure now. PSI that cannot be read (cgroup tree present) is NaN,
/// which the gate treats as pressure; with no cgroup tree there is no PSI
/// source and the gate stays open.
pub fn inputs(m: *Modules) admit.Inputs {
    const b = m.budget();
    var in: admit.Inputs = .{ .pool = b.pool(), .high = b.highBytes(), .cpus = cpuBudget(m), .live = @intCast(m.adm.live.count()) };
    if (m.tree) |t| {
        // The daemon's own share (runtime/) is not for turns.
        in.pool -|= cgroup.memoryCommitted(t.runtime) catch 0;
        in.used = cgroup.memoryCommitted(t.base) catch 0;
        in.headroom = headroom(t.base.fd);
        const nan = std.math.nan(f32);
        // "full", not "some" (jf2-admit2, see governor/admit.zig): the
        // pelican cgroup as a whole stalled, not one of its tasks waiting
        // behind a neighbour.
        // One read: full (starvation gate) and some (oversubscription
        // guard, governor/admit.zig 5.).
        if (cgroup.readPsi(t.base, .cpu)) |p| {
            in.cpu_psi = p.stallAvg10();
            in.cpu_some = p.some.avg10;
        } else |_| {
            in.cpu_psi = nan;
            in.cpu_some = nan;
        }
        in.mem_psi = if (cgroup.readPsi(t.base, .memory)) |p| p.stallAvg10() else |_| nan;
    }
    var it = m.adm.live.valueIterator();
    while (it.next()) |lv| in.outstanding +|= lv.reserve -| lv.cur;
    in.floor_pool = m.floorPool();
    return in;
}

/// May a turn on `name` start now (Backend.turn_slots)?
pub fn slots(m: *Modules, a: std.mem.Allocator, name: []const u8) be.TurnSlots {
    const cfg = config(m);
    const in = inputs(m);
    m.adm.gate.update(cfg, in);
    m.adm.last_in = in;
    const lim = admit.limit(cfg, &m.adm.learner, in);
    const kind: admit.Kind = if (turn_mod.readMeta(m, a, name)) |am|
        (if (agents.Kind.parse(am.kind)) |k| kindOf(k) else .claude)
    else
        .claude;
    var din = in;
    din.reserve = reservation(m, name, kind);
    const load = m.governorLoad(a, name);
    din.floors = load.floors;
    din.active = load.active;
    din.max_active = m.budget().max_active;
    din.adds_active = !load.resident;
    din.victim_idle_ms = load.victim_idle_ms;
    const v = m.adm.gate.decide(cfg, &m.adm.learner, lim, din, kind);
    return .{ .limit = lim.k, .live = in.live, .open = v == .admit, .why = v.text(), .max_queued = cfg.max_queued_turns, .queue_timeout_ms = cfg.queue_timeout_ms, .kind_bound = v.kindBound() };
}

/// Refusals known before a turn is queued, and the instance identity
/// (Backend.turn_check). The server asks again before each queued turn
/// starts; turn.start checks the same once more.
pub fn check(m: *Modules, a: std.mem.Allocator, name: []const u8) be.TurnCheck {
    const tmo = config(m).queue_timeout_ms;
    const meta = m.st.get(name) catch |e| return .{ .queue_timeout_ms = tmo, .err = switch (be.lookupError(void, a, name, e)) {
        .fail => |f| f,
        .ok => .{ .code = protocol.code.not_found, .message = "instance not found" },
    } };
    var out: be.TurnCheck = .{ .created_ms = meta.created_ms, .queue_timeout_ms = tmo };
    const am = turn_mod.readMeta(m, a, name);
    const kind: ?agents.Kind = if (am) |x| agents.Kind.parse(x.kind) else null;
    if (am == null)
        out.err = .{ .code = protocol.code.invalid_state, .message = std.fmt.allocPrint(a, "instance '{s}' is not an agent instance; spawn one with: pelican spawn <name> --agent claude|codex", .{name}) catch "not an agent instance" }
    else if (kind != null and !turn_mod.credsConfigured(m, kind.?))
        // Before queueing: the CLI would only say "Not logged in".
        out.err = .{ .code = protocol.code.bad_params, .message = turn_mod.noCredsMessage(kind.?) }
    else if (meta.state == .evicted and turn_mod.userHibernated(m, name))
        out.err = .{ .code = protocol.code.invalid_state, .message = std.fmt.allocPrint(a, "instance '{s}' was hibernated with `pelican hibernate`; resume it first: pelican resume {s}", .{ name, name }) catch "instance is hibernated" }
    else if (m.storageRefusal(a, name, "turn")) |msg|
        out.err = .{ .code = protocol.code.limit_reached, .message = msg };
    return out;
}

/// `pelican status` numbers.
pub fn status(m: *Modules) be.Status.Turns {
    const cfg = config(m);
    const in = m.adm.last_in orelse inputs(m);
    const lim = admit.limit(cfg, &m.adm.learner, in);
    const l = &m.adm.learner;
    var gin = in;
    gin.live = @intCast(m.adm.live.count());
    return .{
        .live = gin.live,
        .limit = lim.k,
        .k_mem = lim.k_mem,
        .k_cpu = lim.k_cpu,
        .binding = @tagName(lim.binding),
        .m_live = lim.m_live,
        .c_turn_ms = lim.c_turn_us / 1000,
        .t_turn_ms = lim.t_turn_ms,
        .learned = l.turns[0] + l.turns[1],
        .cpus = in.cpus,
        .cpu_psi = in.cpu_psi,
        .mem_psi = in.mem_psi,
        .cpu_pressure_max = cfg.cpu_pressure_max,
        .memory_pressure_max = cfg.memory_pressure_max,
        .gate = if (gin.live >= lim.k) admit.Verdict.full.text() else if (m.adm.gate.cpu_held) admit.Verdict.cpu_pressure.text() else if (m.adm.gate.mem_held) admit.Verdict.memory_pressure.text() else if (m.adm.gate.oversub_held and gin.live >= lim.k_cpu) admit.Verdict.cpu_oversubscribed.text() else "open",
        .max_queued = cfg.max_queued_turns,
    };
}
