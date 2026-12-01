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
const fsx = @import("fsx.zig");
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
    /// The instance's memory_max (0 = none): the cap a growing reservation
    /// stops at (jf2-mem).
    memory_max: u64 = 0,
    /// The reservation it was admitted with: its governor floor
    /// (memory_min), fixed. `reserve` grows past it (jf2-mem) and counts
    /// for admission; the growth itself comes from the split's live-turn
    /// step (oldest first), not from raising the floor, so floors never
    /// outgrow the pool and force a proportional squeeze of every turn.
    floor: u64 = 0,
    /// Committed memory max sampled: the turn's need so far (jf2-mem).
    max_committed: u64 = 0,
    stall: admit.Stall = .{},
};

pub const State = struct {
    learner: admit.Learner = .{},
    gate: admit.Gate = .{},
    /// Keyed by instance name (gpa-owned keys).
    live: std.StringHashMapUnmanaged(Live) = .empty,
    /// Last measurement (status).
    last_in: ?admit.Inputs = null,
    /// The learner changed since it was last saved (state_file).
    dirty: bool = false,
    saved_ms: i64 = 0,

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
/// guarantees less) and at most the instance's memory_max, then held to
/// what is achievable with no turn live (admit.clampReserve, never below
/// the prior). It is also the turn's governor floor.
pub fn reservation(m: *Modules, name: []const u8, kind: admit.Kind) u64 {
    var arena: std.heap.ArenaAllocator = .init(m.gpa);
    defer arena.deinit();
    const load = m.governorLoad(arena.allocator(), name);
    return reservationIn(m, name, kind, zeroLiveRoom(m, load));
}

/// admit.zeroLiveRoom from the daemon's measurements: the floor pool less
/// the floors of residents that are not live turns, and the parent's
/// headroom plus what live turns commit now.
pub fn zeroLiveRoom(m: *Modules, load: Modules.GovernorLoad) u64 {
    var live_used: u64 = 0;
    var it = m.adm.live.valueIterator();
    while (it.next()) |lv| live_used +|= lv.cur;
    const hr = if (m.tree) |t| headroom(t.base.fd) else std.math.maxInt(u64);
    const gs = m.govSettings();
    const fp = m.floorPool();
    const lend: u64 = if (gs.memory_elastic) @intFromFloat(@as(f64, @floatFromInt(fp)) * std.math.clamp(gs.lend_reserve, 0, 1)) else 0;
    return admit.zeroLiveRoom(fp, load.floors_other, hr, live_used, lend);
}

pub fn reservationIn(m: *Modules, name: []const u8, kind: admit.Kind, room: u64) u64 {
    const cfg = config(m);
    const prior = @max(cfg.prior(kind), m.cfg.instance.memory_min);
    const meta = m.st.get(name) catch return admit.clampReserve(@max(m.adm.learner.mLive(cfg, kind), m.cfg.instance.memory_min), prior, room);
    // Cold start (jf2-mem): a kind with too few finished turns reserves
    // the instance's memory_max (Learner.reserveFor).
    const r0 = @max(m.adm.learner.reserveFor(cfg, kind, meta.memory_max), m.cfg.instance.memory_min);
    const r = if (meta.memory_max > 0) @min(r0, meta.memory_max) else r0;
    // r181: a cold memory_max (or a learned m_live) over what the pool can
    // ever hold would block the kind's first turn for ever.
    return admit.clampReserve(r, prior, room);
}

/// dx-sched: a queued turn's expected reservation for turn-order policies
/// (bin-packing), without the room clamp (no snapshot: cheap per push).
pub fn estimate(m: *Modules, a: std.mem.Allocator, name: []const u8) u64 {
    const kind: admit.Kind = if (turn_mod.readMeta(m, a, name)) |am|
        (if (agents.Kind.parse(am.kind)) |k| kindOf(k) else .claude)
    else
        .claude;
    return reservationIn(m, name, kind, std.math.maxInt(u64));
}

/// A turn started on `name` (its instance cgroup fd, -1 = none) with the
/// reservation it was admitted with (`reservation`).
pub fn started(m: *Modules, name: []const u8, kind: agents.Kind, cg_fd: i32, token: usize, reserve: u64) void {
    var lv: Live = .{ .kind = kindOf(kind), .token = token, .started_ms = loop_mod.nowMs(), .reserve = reserve, .floor = reserve };
    if (m.st.get(name)) |meta| {
        lv.memory_max = meta.memory_max;
    } else |_| {}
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
    const now_wall = loop_mod.wallMs();
    if (!learn) {
        // r181: a turn that did not succeed teaches memory once, with its
        // final peak (committed max sampled): never one step per growth.
        const final_peak = if (cg_fd >= 0) (if (cgroup.stats(group(cg_fd))) |s| @max(lv.max_committed, s.committed) else |_| lv.max_committed) else lv.max_committed;
        if (final_peak > m.adm.learner.mLive(config(m), lv.kind)) {
            m.adm.learner.observeLive(config(m), lv.kind, final_peak, std.hash.Wyhash.hash(0, name) | 1, now_wall);
            m.adm.dirty = true;
        }
        return;
    }
    if (cg_fd < 0) return;
    const s = cgroup.stats(group(cg_fd)) catch return;
    // memory.peak is the cgroup's lifetime peak (kernel 6.8 cannot reset
    // it): above its value at the start, it is this turn's; else the turn
    // stayed under an earlier one and the sampled max is the best we have.
    const pk = s.memory_peak orelse 0;
    const peak = if (pk > lv.peak0) pk else @max(lv.max_cur, s.memory_current);
    const wall: u64 = @intCast(@max(0, loop_mod.nowMs() - lv.started_ms));
    m.adm.dirty = true;
    m.adm.learner.observe(config(m), .{
        .kind = lv.kind,
        .cpu_usec = s.cpu_usage_usec -| lv.cpu0,
        .peak = peak,
        .wall_ms = wall,
        .stall_ms = (s.cpu_pressure.full.total_us -| lv.stall0) / 1000,
        .inst = std.hash.Wyhash.hash(0, name) | 1,
        .now_ms = now_wall,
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

/// Each governor tick, per live turn (jf2-mem): sample its memory; past
/// its reservation, grow the reservation in place (admission counts it at
/// once, so new turns hold); run stall detection. The learner hears of
/// the turn once, when it ends (`finished`). Then save the learner if due.
pub fn sample(m: *Modules) void {
    const now = loop_mod.nowMs();
    var it = m.adm.live.iterator();
    while (it.next()) |kv| {
        const name = kv.key_ptr.*;
        const lv = kv.value_ptr;
        const g = m.groupFor(name) orelse continue;
        const s = cgroup.stats(g.*) catch continue;
        lv.cur = s.committed;
        lv.max_cur = @max(lv.max_cur, s.memory_current);
        // What the turn has needed so far: the sampled max of committed
        // memory (memory.peak counts clean page cache, which reclaim drops
        // before it stalls anything, and is the instance's lifetime peak).
        lv.max_committed = @max(lv.max_committed, s.committed);
        const peak = lv.max_committed;
        const grown = admit.grownReserve(lv.reserve, peak, lv.memory_max);
        if (grown > lv.reserve) {
            m.say("turn on {s}: memory peak {d} MiB over its reservation {d} MiB; reservation grown to {d} MiB (new turns hold while it is in use)", .{ name, peak >> 20, lv.reserve >> 20, grown >> 20 });
            lv.reserve = grown;
        }
        stallCheck(m, name, lv, g.*, s, now);
    }
    if (m.adm.dirty and now - m.adm.saved_ms >= save_every_ms) saveLearner(m);
}

/// The learner is saved at most this often (and when the daemon stops).
const save_every_ms: i64 = 5_000;
/// The learned estimates, beneath the data dir (jf2-mem): a restart keeps
/// what was learned instead of dropping back to the priors.
pub const state_file = "admission.json";

/// Stall thresholds (admit defaults; unit tests shorten them).
pub var stall_limits: admit.Stall.Limits = .{};

/// Stall detection (admit.Stall, r181): a live turn the POOL blocks (its
/// memory.high under both its memory_max and its applied memory.max) that
/// presses on memory.high with almost no CPU progress is reported after
/// 20 s (`<instance>.turn.stalled`) and failed after 120 s, but only once
/// no idle resident is left to evict and no older live turn holds room it
/// does not use (the governor's split hands that room over first).
fn stallCheck(m: *Modules, name: []const u8, lv: *Live, g: cgroup.Group, s: cgroup.Stats, now: i64) void {
    const high = readHigh(g.fd);
    const hard = readMaxKnob(g.fd);
    const blocked = (lv.memory_max == 0 or high < lv.memory_max) and high < hard;
    const due = if (lv.stall.since_ms) |since| now - since >= stall_limits.fail_ms else false;
    const may_fail = !due or !othersCanYield(m, name, lv);
    const v = lv.stall.stepWith(.{ .now_ms = now, .high_events = s.events_high, .psi_full = s.memory_pressure.full.avg10, .cpu_usec = s.cpu_user_usec, .pool_blocked = blocked, .may_fail = may_fail }, stall_limits);
    if (v != .report and v != .fail) return;
    const oa = m.out_arena.allocator();
    const reason = std.fmt.allocPrint(oa, "out of memory headroom (pool {d} MiB, instance {s} at {d} MiB of memory.high {d} MiB, memory_max {d} MiB; memory.pressure full {d:.0}%)", .{ m.floorPool() >> 20, name, s.memory_current >> 20, high >> 20, lv.memory_max >> 20, s.memory_pressure.full.avg10 }) catch "out of memory headroom";
    if (v == .report) {
        m.say("turn on {s}: stalled for {d} s: {s}; it fails after {d} s more", .{ name, @divTrunc(stall_limits.report_ms, 1000), reason, @divTrunc(stall_limits.fail_ms - stall_limits.report_ms, 1000) });
        var o = protocol.Obj.init(oa);
        o.str(oa, "instance", name) catch {};
        o.str(oa, "reason", reason) catch {};
        o.int(oa, "stalled_ms", stall_limits.report_ms) catch {};
        o.int(oa, "fails_in_ms", stall_limits.fail_ms - stall_limits.report_ms) catch {};
        const topic = std.fmt.allocPrint(oa, "{s}.turn.stalled", .{name}) catch return;
        m.publish(topic, "pelican", o.value(), name);
        return;
    }
    const t = m.turns.map.get(name) orelse return;
    var b: [256]u8 = undefined;
    const msg = std.fmt.bufPrint(&b, "turn stalled: {s}", .{reason}) catch "turn stalled: out of memory headroom";
    t.failStalled(msg);
}

/// memory.high in bytes; maxInt for "max" or unreadable.
fn readHigh(fd: i32) u64 {
    var b: [64]u8 = undefined;
    const txt = cgroup.fs.read(fd, "memory.high", &b) catch return std.math.maxInt(u64);
    return (cgroup.parse.maxOrNum(txt) catch null) orelse std.math.maxInt(u64);
}

/// memory.max in bytes; maxInt for "max" or unreadable.
fn readMaxKnob(fd: i32) u64 {
    var b: [64]u8 = undefined;
    const txt = cgroup.fs.read(fd, "memory.max", &b) catch return std.math.maxInt(u64);
    return (cgroup.parse.maxOrNum(txt) catch null) orelse std.math.maxInt(u64);
}

/// Before a stalled turn fails: could the pool still give it room without
/// killing it? Yes while a resident with no running exec could be evicted
/// (the governor's idle and pressure steps do it), or an older live turn's
/// memory.high is over both its floor and its usage plus live_grow_min
/// (room it holds but does not use; the split hands it over next plan).
fn othersCanYield(m: *Modules, name: []const u8, lv: *const Live) bool {
    var arena: std.heap.ArenaAllocator = .init(m.gpa);
    defer arena.deinit();
    if (m.governorLoad(arena.allocator(), name).victim_idle_ms != null) return true;
    var it = m.adm.live.iterator();
    while (it.next()) |kv| {
        const o = kv.value_ptr;
        if (o.started_ms >= lv.started_ms or std.mem.eql(u8, kv.key_ptr.*, name)) continue;
        const g = m.groupFor(kv.key_ptr.*) orelse continue;
        const h = readHigh(g.fd);
        if (h != std.math.maxInt(u64) and h > @max(o.floor, o.cur +| governor.live_grow_min)) return true;
    }
    return false;
}

/// Load the saved learner (state_file) at start. A missing file is a
/// fresh install (the priors); a bad one is ignored, said once. Opened
/// O_NONBLOCK | O_NOFOLLOW beneath the data dir, and read only if it is a
/// regular file owned by the daemon's user and not group/other-writable
/// (r181): a FIFO cannot hang the start, nobody else can plant estimates.
pub fn loadLearner(m: *Modules) void {
    if (m.data_fd < 0) return;
    const r = fsx.openat2(m.data_fd, state_file, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return m.say("turn admission: cannot stat {s}; starting from the priors", .{state_file});
    if (!learnerFileOk(st, linux.geteuid()))
        return m.say("turn admission: {s} is not a regular file owned by uid {d} with mode 0600-like (got mode {o}, uid {d}); ignored, starting from the priors", .{ state_file, linux.geteuid(), st.mode, st.uid });
    var buf: [4096]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    if (admit.Learner.decode(config(m), m.gpa, buf[0..n], loop_mod.wallMs())) |l| {
        m.adm.learner = l;
        m.say("turn admission: learned estimates loaded from {s} ({d} turns; m_live claude {d} MiB, codex {d} MiB)", .{ state_file, l.turns[0] +| l.turns[1], l.mLive(config(m), .claude) >> 20, l.mLive(config(m), .codex) >> 20 });
    } else m.say("turn admission: {s} is not a learner state file; starting from the priors", .{state_file});
}

/// The learner file may be read: a regular file, owned by `euid`, not
/// writable by group or others.
pub fn learnerFileOk(st: fsx.Stat, euid: u32) bool {
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    return st.mode & S_IFMT == S_IFREG and st.uid == euid and st.mode & 0o022 == 0;
}

test "r181: the learner file must be a regular file of the daemon's user, not group/other-writable" {
    const reg: fsx.Stat = .{ .mode = 0o100600, .uid = 7, .nlink = 1, .ino = 1, .dev_major = 0, .dev_minor = 0, .size = 10 };
    try std.testing.expect(learnerFileOk(reg, 7));
    var x = reg;
    x.uid = 0;
    try std.testing.expect(!learnerFileOk(x, 7)); // someone else's
    x = reg;
    x.mode = 0o100666;
    try std.testing.expect(!learnerFileOk(x, 7)); // world-writable
    x.mode = 0o010600;
    try std.testing.expect(!learnerFileOk(x, 7)); // a FIFO
    x.mode = 0o040700;
    try std.testing.expect(!learnerFileOk(x, 7)); // a directory
}

/// Save the learner (tmp + fsync + rename). A failure is said and retried
/// at the next save; admission never depends on it.
pub fn saveLearner(m: *Modules) void {
    m.adm.saved_ms = loop_mod.nowMs();
    if (m.data_fd < 0) return;
    var b: [1024]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&b);
    const blob = m.adm.learner.encode(fba.allocator()) catch return;
    const tmp = state_file ++ ".tmp";
    _ = linux.unlinkat(m.data_fd, tmp, 0);
    const r = fsx.openat2(m.data_fd, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return m.say("turn admission: cannot save {s}: {s}", .{ state_file, @tagName(linux.errno(r)) });
    const fd: i32 = @intCast(r);
    var off: usize = 0;
    var ok = true;
    while (off < blob.len) {
        const rc = linux.write(fd, blob[off..].ptr, blob.len - off);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            ok = false;
            break;
        }
        off += rc;
    }
    ok = ok and linux.errno(linux.fsync(fd)) == .SUCCESS;
    fsx.closeFd(fd);
    if (!ok or linux.errno(linux.renameat(m.data_fd, tmp, m.data_fd, state_file)) != .SUCCESS) {
        _ = linux.unlinkat(m.data_fd, tmp, 0);
        return m.say("turn admission: cannot save {s}; retried later", .{state_file});
    }
    m.adm.dirty = false;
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
    const load = m.governorLoad(a, name);
    din.reserve = reservationIn(m, name, kind, zeroLiveRoom(m, load));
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
        .learned = l.turns[0] +| l.turns[1],
        .cpus = in.cpus,
        .cpu_psi = in.cpu_psi,
        .mem_psi = in.mem_psi,
        .cpu_pressure_max = cfg.cpu_pressure_max,
        .memory_pressure_max = cfg.memory_pressure_max,
        .gate = if (gin.live >= lim.k) admit.Verdict.full.text() else if (m.adm.gate.cpu_held) admit.Verdict.cpu_pressure.text() else if (m.adm.gate.mem_held) admit.Verdict.memory_pressure.text() else if (m.adm.gate.oversub_held and gin.live >= lim.k_cpu) admit.Verdict.cpu_oversubscribed.text() else "open",
        .max_queued = cfg.max_queued_turns,
    };
}
