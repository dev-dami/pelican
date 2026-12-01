//! Turn admission (card a2-admit, ADR 0001): thousands of logical agents,
//! only K turns live at once, the rest wait in a bounded, fair queue.
//! Pure decisions: no kernel, no I/O. The daemon measures (cgroup PSI,
//! cpu.max, memory.current, each finished turn's cpu.stat and memory peak)
//! and the server owns the queue.
//!
//!   K = min( pool / m_live , CPUs x T_turn / c_turn )        (auto)
//!   K = [governor] max_live_turns                             (when > 0)
//!
//! pool is host.memory minus the runtime reserve (the daemon). m_live,
//! c_turn and T_turn start at the spike's numbers (per agent kind) and are
//! learned online from finished turns: clamped to a band around the prior
//! and smoothed (EWMA 1/4), so one odd turn cannot swing K. T_turn is the
//! wall time minus the turn's CPU stall (cpu.pressure full), so contention
//! does not inflate K.
//!
//! A turn may start only when all of these hold (`Gate.decide`):
//!   1. live < K;
//!   2. cpu.pressure and memory.pressure "full avg10" of the Pelican parent
//!      cgroup are under cpu_pressure_max / memory_pressure_max. Hysteresis:
//!      once over, the gate stays shut until both are under 3/4 of their
//!      max. Unknown (NaN) PSI counts as pressure;
//!   3. the memory reservation fits the governor budget: parent committed
//!      memory + what live turns may still grow into (their reservation
//!      minus what they commit now) + this turn's reservation <= the high
//!      watermark of host.memory, and fits the parent's headroom
//!      (memory.max - committed, up its ancestors) and the governor's floor
//!      pool;
//!   4. a turn that makes its instance a resident (an agent-only instance
//!      with no program, or an evicted one) finds a free max_active slot:
//!      else the governor would evict an idle resident to fit it
//!      (`active_cap`). The first turn (no turn live) may take the slot,
//!      but only from a resident idle for first_turn_evict_idle_ms (60 s)
//!      or more (`active_cap_recent`): turns run one at a time on
//!      non-resident instances would otherwise each evict the resident the
//!      previous one just made (churn);
//!   5. oversubscription guard: cpu.pressure "some" avg10 of the Pelican
//!      cgroup under oversub_some (80%, 3/4 to resume), or live turns under
//!      the learned CPU bound k_cpu (`cpu_oversubscribed`). "full" is the
//!      starvation signal and can stay near 0 while Pelican's own tasks
//!      occupy every CPU (some of them always run); this catches that case
//!      for an explicit max_live_turns set over k_cpu. Auto K never exceeds
//!      k_cpu, so there it never binds. Off with the PSI gate
//!      (cpu_pressure_max = 0).
//! Progress guarantee: with no turn live, one turn may always start past
//! PSI (else a host loaded by something else would park the queue until
//! every turn timed out); past the active cap only as in 4. That single
//! turn is still bounded by its instance limits.
//!
//! Why "full", not "some" (jf2-admit2; kernel Documentation/accounting/
//! psi.rst): "some" is the share of time at least one task of the group
//! waited, "full" the share during which all its non-idle tasks were
//! stalled at once. On a shared VPS "some" of the Pelican cgroup is mostly
//! the neighbours' load: one of its tasks queues behind them, and the 200-
//! agent density test held live turns at 1 with 95 queued. For memory,
//! "full" is real thrashing: every task stalled in reclaim or refaults.
//! For CPU, "full" at the cgroup level is reported since 5.13 (it is
//! undefined, and reads 0, only at the system level): the whole pool got
//! no CPU while it wanted some, i.e. it is starved, and more turns would
//! only queue. "full" is a starvation signal, not literally "the whole
//! pool waited": as long as one Pelican task runs, full stays 0, so a pool
//! massively oversubscribed by its own turns can read full near 0. CPU
//! over-commit by Pelican itself is what K bounds (its CPU term), plus the
//! oversubscription guard (5.) for an explicit max_live_turns: 8 busy threads on 4 CPUs of this busy host read
//! some 56% / full 17% [observed]. The alternative "Pelican some minus
//! host some (/proc/pressure/cpu)" was rejected: the host figure includes
//! Pelican's own waiting tasks, so contention Pelican makes raises both
//! and the difference stays near zero (4 busy threads: Pelican some 31%,
//! host 52% [observed]); it cannot tell the two causes apart. A cgroup
//! cpu.pressure without a "full" line (kernel < 5.13) falls back to
//! "some" (cgroup.parse.Psi.stallAvg10).
//!
//! Committed memory (cgroup.parse.committed): memory.current less the clean
//! part of the file LRUs (active_file + inactive_file - file_dirty -
//! file_writeback, floored at 0). Clean page cache is dropped by the kernel
//! before anything is OOM-killed, so counting it refused claude turns under
//! load that would have fit; dirty and writeback cache, shmem, kernel
//! stacks, page tables and all slab (reclaimable slab only shrinks at the
//! shrinkers' pace) stay counted. The governor's snapshot uses the same
//! definition for its accounting; its parent memory.max shrink waits on raw
//! memory.current (Snapshot.parent_memory_raw).
//!
//! Queue: FIFO per instance (an instance runs one turn at a time), fair
//! across instances by round-robin over instance names, bounded
//! (max_queued_turns). The server times entries out (queue_timeout).
const std = @import("std");
const policy = @import("policy.zig");

const MiB: u64 = 1 << 20;
const GiB: u64 = 1 << 30;

/// Agent kinds the learner keeps apart (index = @intFromEnum).
pub const Kind = enum(u1) { claude, codex };

/// Priors: live memory per turn, CPU-s per turn, turn wall. The memory
/// priors (jf2-mem) are the real CLIs' turn peak (memory.peak of the
/// turn's cgroup, mock LLM turn with one tool call, this agent image):
/// claude 120-121 MiB, codex 29-34 MiB [observed], plus 40 MiB for the
/// tools a turn runs. The spike's 128 / 40 MiB let a cold learner admit
/// turns that then sat at memory.high (jf2-chaos judge).
pub const default_m_live = [2]u64{ 160 * MiB, 72 * MiB };
pub const default_c_turn_us = [2]u64{ 2_800_000, 1_500_000 };
pub const default_t_turn_ms: u64 = 14_000;
/// Hard cap on K whatever the inputs say.
pub const k_cap: u32 = 4096;

/// `[governor]` turn admission settings.
pub const Config = struct {
    /// 0 = auto (K from memory and CPU).
    max_live_turns: u32 = 0,
    /// Live memory per turn; 0 = per agent (claude 160 MiB, codex 72 MiB).
    /// Also the learner's prior.
    turn_memory_estimate: u64 = 0,
    /// PSI full avg10 (%) of the parent cgroup at or above which no turn
    /// starts (see the header for why full); 0 = this gate off.
    cpu_pressure_max: f32 = 40,
    memory_pressure_max: f32 = 20,
    max_queued_turns: u32 = 10_000,
    /// A queued turn that waited this long fails (0 = never).
    queue_timeout_ms: u64 = 600_000,

    pub fn prior(c: Config, k: Kind) u64 {
        return if (c.turn_memory_estimate > 0) c.turn_memory_estimate else default_m_live[@intFromEnum(k)];
    }
};

/// Online estimates from finished turns.
pub const Learner = struct {
    /// Learned live memory per turn (bytes); 0 = none yet (prior used).
    m_live: [2]u64 = .{ 0, 0 },
    c_turn_us: [2]u64 = default_c_turn_us,
    t_turn_ms: u64 = default_t_turn_ms,
    /// Turns observed per kind.
    turns: [2]u64 = .{ 0, 0 },
    /// Share of recent turns that were claude (EWMA 1/16), for the K mix.
    claude_share: f64 = 0.5,
    /// Instances of the last 8 samples (ring; 0 = empty slot).
    recent: [8]u64 = .{0} ** 8,
    recent_at: usize = 0,
    /// Wall clock (ms) of the last update or decay; 0 = unknown (the next
    /// decay only stamps it). Estimates decay toward the priors from it.
    at_ms: i64 = 0,

    pub const Sample = struct {
        kind: Kind,
        cpu_usec: u64,
        /// Memory peak of the turn's cgroup during the turn; 0 = unknown.
        peak: u64,
        wall_ms: u64,
        /// Time the turn's cgroup was stalled on CPU (cpu.pressure "full"
        /// total delta). Taken off the wall time: T_turn is the turn's
        /// uncontended length, else contention would lengthen turns, raise
        /// T_turn and so K, and feed itself.
        stall_ms: u64 = 0,
        /// Instance identity (nonzero hash), for the per-instance cap.
        inst: u64 = 0,
        /// Wall clock (ms) now, for the decay toward the priors (0 = no
        /// decay step).
        now_ms: i64 = 0,
    };

    /// Fold one successful finished turn in (the caller drops failed,
    /// cancelled and timed-out turns). Robust by construction:
    ///   - each value is clamped to a band around its prior (memory /4..x8,
    ///     CPU 10 ms..10 min, wall 0.5 s..1 h),
    ///   - then to /4..x4 of the current estimate,
    ///   - then folded in as an EWMA of log values (weight 1/4), so one
    ///     outlier moves an estimate by at most 4^(1/4) = 1.41x;
    ///   - an instance that already gave some of the last 8 samples weighs
    ///     1/(1 + those), so one busy instance cannot drag the estimates
    ///     alone (inst 0 = anonymous, no cap).
    pub fn observe(l: *Learner, cfg: Config, s: Sample) void {
        if (s.now_ms > 0) l.decay(cfg, s.now_ms);
        const i = @intFromEnum(s.kind);
        const pm = cfg.prior(s.kind);
        var same: u32 = 0;
        if (s.inst != 0) for (l.recent) |r| {
            same += @intFromBool(r == s.inst);
        };
        const w = 0.25 / @as(f64, @floatFromInt(1 + same));
        if (s.peak > 0) {
            const x = memBand(pm, s.peak);
            const cur = if (l.m_live[i] == 0) pm else l.m_live[i];
            l.m_live[i] = logStep(cur, x, w);
        }
        const c = std.math.clamp(s.cpu_usec, 10_000, 600_000_000);
        l.c_turn_us[i] = logStep(l.c_turn_us[i], c, w);
        const wall = std.math.clamp(s.wall_ms -| s.stall_ms, 500, 3_600_000);
        l.t_turn_ms = logStep(l.t_turn_ms, wall, w);
        l.turns[i] +|= 1;
        if (s.inst != 0) {
            l.recent[l.recent_at] = s.inst;
            l.recent_at = (l.recent_at + 1) % l.recent.len;
        }
        const one: f64 = if (s.kind == .claude) 1 else 0;
        l.claude_share += (one - l.claude_share) / 16;
    }

    pub fn mLive(l: *const Learner, cfg: Config, k: Kind) u64 {
        const v = l.m_live[@intFromEnum(k)];
        return if (v == 0) cfg.prior(k) else v;
    }

    /// The reservation a new turn of kind `k` takes on an instance whose
    /// memory_max is `memory_max` (0 = none), before the memory_min floor
    /// and the memory_max cap. Normally m_live. Cold start (jf2-mem): until
    /// `cold_turns` turns of the kind have finished, the workload's real
    /// size is unknown and a whole first wave would be admitted on the
    /// priors before any of it reaches its peak (the judge's 120 MiB tool:
    /// 8 turns admitted on ~116 MiB each needed ~1.6 GiB of 1 GiB, and the
    /// ones that could not grow were OOM-killed). So a cold kind reserves
    /// its memory_max: few turns start, their live peaks teach m_live
    /// (observeLive) and the next ones are priced on what was seen. An
    /// explicit turn_memory_estimate is trusted as is.
    pub fn reserveFor(l: *const Learner, cfg: Config, k: Kind, memory_max: u64) u64 {
        const m = l.mLive(cfg, k);
        if (cfg.turn_memory_estimate == 0 and memory_max > 0 and l.turns[@intFromEnum(k)] < cold_turns) return @max(m, memory_max);
        return m;
    }

    /// Mixed per-turn memory and CPU, weighted by the recent kind share.
    pub fn mixMem(l: *const Learner, cfg: Config) u64 {
        return mix(l.claude_share, l.mLive(cfg, .claude), l.mLive(cfg, .codex));
    }
    pub fn mixCpu(l: *const Learner) u64 {
        return mix(l.claude_share, l.c_turn_us[0], l.c_turn_us[1]);
    }

    /// The memory peak of a turn that ended without a successful result
    /// (failed, stalled, timed out, cancelled): such a turn still teaches
    /// m_live, so a kind whose turns never succeed still prices them on
    /// what they used. Exactly once per turn, with its final peak (r181: a
    /// feed on every growth ratcheted m_live up several steps per turn).
    /// Memory only, raise only, with the same bounds as `observe`: clamped
    /// to the prior's band, one EWMA step of 1/4 (at most 1.41x), weighed
    /// down for an instance that gave some of the last 8 samples.
    pub fn observeLive(l: *Learner, cfg: Config, kind: Kind, peak: u64, inst: u64, now_ms: i64) void {
        if (now_ms > 0) l.decay(cfg, now_ms);
        const i = @intFromEnum(kind);
        const cur = l.mLive(cfg, kind);
        if (peak <= cur) return;
        const pm = cfg.prior(kind);
        var same: u32 = 0;
        if (inst != 0) for (l.recent) |r| {
            same += @intFromBool(r == inst);
        };
        const w = 0.25 / @as(f64, @floatFromInt(1 + same));
        const x = memBand(pm, peak);
        l.m_live[i] = @max(cur, logStep(cur, x, w));
    }

    /// Estimates decay toward the priors with half-life decay_half_life_ms
    /// of wall time (log space), applied at load and before every update:
    /// what was learned from a workload that has since changed fades
    /// instead of pricing every later turn. A clock that went back only
    /// restamps.
    pub fn decay(l: *Learner, cfg: Config, now_ms: i64) void {
        if (l.at_ms <= 0 or now_ms <= l.at_ms) {
            if (now_ms > 0) l.at_ms = now_ms;
            return;
        }
        const dt: f64 = @floatFromInt(now_ms - l.at_ms);
        l.at_ms = now_ms;
        const f = std.math.pow(f64, 0.5, dt / @as(f64, @floatFromInt(decay_half_life_ms)));
        for (0..2) |i| {
            if (l.m_live[i] > 0) l.m_live[i] = toward(l.m_live[i], cfg.prior(@enumFromInt(i)), f);
            l.c_turn_us[i] = toward(l.c_turn_us[i], default_c_turn_us[i], f);
        }
        l.t_turn_ms = toward(l.t_turn_ms, default_t_turn_ms, f);
    }

    /// The persisted form (`encode` / `decode`): the learned estimates, so a
    /// daemon restart does not drop back to the priors (jf2-mem).
    pub const Saved = struct {
        v: u32 = 1,
        m_live: [2]u64 = .{ 0, 0 },
        c_turn_us: [2]u64 = default_c_turn_us,
        t_turn_ms: u64 = default_t_turn_ms,
        turns: [2]u64 = .{ 0, 0 },
        claude_share: f64 = 0.5,
        /// Wall clock (ms) of the last update; 0 = unknown (no decay at load).
        at_ms: i64 = 0,
    };

    pub fn encode(l: *const Learner, a: std.mem.Allocator) error{OutOfMemory}![]u8 {
        const sv: Saved = .{ .m_live = l.m_live, .c_turn_us = l.c_turn_us, .t_turn_ms = l.t_turn_ms, .turns = l.turns, .claude_share = l.claude_share, .at_ms = l.at_ms };
        return std.json.Stringify.valueAlloc(a, sv, .{});
    }

    /// A learner from a saved file, or null if it is not one (unknown
    /// version, bad JSON). Every value is clamped to the band `observe`
    /// allows around the current priors, so a hand-edited or stale file
    /// (priors changed since) cannot set K to anything `observe` could not;
    /// the turn counters are held to max_saved_turns and a stamp in the
    /// future to now. Then the estimates decay for the time since the stamp.
    pub fn decode(cfg: Config, a: std.mem.Allocator, bytes: []const u8, now_ms: i64) ?Learner {
        const p = std.json.parseFromSlice(Saved, a, bytes, .{ .ignore_unknown_fields = true }) catch return null;
        defer p.deinit();
        const sv = p.value;
        if (sv.v != 1) return null;
        var l: Learner = .{};
        for (0..2) |i| {
            const pm = cfg.prior(@enumFromInt(i));
            if (sv.m_live[i] > 0) l.m_live[i] = memBand(pm, sv.m_live[i]);
            l.c_turn_us[i] = std.math.clamp(sv.c_turn_us[i], 10_000, 600_000_000);
            l.turns[i] = @min(sv.turns[i], max_saved_turns);
        }
        l.t_turn_ms = std.math.clamp(sv.t_turn_ms, 500, 3_600_000);
        l.claude_share = if (std.math.isFinite(sv.claude_share)) std.math.clamp(sv.claude_share, 0, 1) else 0.5;
        l.at_ms = if (sv.at_ms <= 0) now_ms else @min(sv.at_ms, now_ms);
        if (now_ms > 0) l.decay(cfg, now_ms);
        return l;
    }
};

/// Finished turns of a kind before its reservation is m_live rather than
/// the instance's memory_max (Learner.reserveFor, cold start).
pub const cold_turns: u64 = 4;

/// Half-life of the learned estimates' decay toward the priors (wall time).
pub const decay_half_life_ms: i64 = 6 * 3600 * 1000;

/// Turn counters read from a saved file are held to this (a corrupt file
/// cannot make later saturating sums meaningless).
pub const max_saved_turns: u64 = 1 << 40;

/// `x` held to the memory band around prior `pm` (/4 .. x8, at least
/// 4 MiB); safe for any pm (the band never inverts).
fn memBand(pm: u64, x: u64) u64 {
    const lo = @max(pm / 4, 4 * MiB);
    return std.math.clamp(x, lo, @max(lo, pm *| 8));
}

/// `v` moved toward `p` in log space, keeping fraction `f` of the distance.
fn toward(v: u64, p: u64, f: f64) u64 {
    const lv = @log(@as(f64, @floatFromInt(@max(v, 1))));
    const lp = @log(@as(f64, @floatFromInt(@max(p, 1))));
    const r = @exp(lp + (lv - lp) * f);
    return @max(1, @as(u64, @intFromFloat(@min(r, 1.0e18))));
}

/// The most a turn's reservation could be granted with no turn live: the
/// floor pool less the floors of residents that are not live turns, and
/// the parent's headroom plus what the live turns now commit (they would
/// give it back), less the governor's lend_reserve cushion (its live-turn
/// invariant keeps that free, so a floor in it would only be squeezed). A
/// reservation over it could never be admitted, not even as the only turn.
pub fn zeroLiveRoom(floor_pool: u64, floors_other: u64, headroom: u64, live_used: u64, lend: u64) u64 {
    return @min(floor_pool -| floors_other, headroom +| live_used) -| lend;
}

/// A reservation `r` held to what is achievable with no turn live
/// (`zeroLiveRoom`), never below the kind's prior (nor above `r`, as under
/// a memory_max smaller than the prior). r181: a cold kind reserving its
/// memory_max, or a learned m_live, over the usable pool blocked its own
/// first turn for ever; clamped, the first turn starts once its prior fits.
pub fn clampReserve(r: u64, prior: u64, room: u64) u64 {
    return @max(@min(r, room), @min(prior, r));
}

/// Margin a live turn's reservation keeps over its peak when it grows.
pub fn growMargin(peak: u64) u64 {
    return @max(peak / 8, 16 * MiB);
}

/// A live turn's reservation after a sample (jf2-mem: the reservation is a
/// floor, never a ceiling). Past its reservation, a turn's reservation
/// grows in place to its peak plus a margin, capped at the instance's
/// memory_max (0 = none); it never shrinks while the turn runs. Admission
/// counts it (outstanding growth, governor floors), so new turns hold
/// while live ones grow.
pub fn grownReserve(reserve: u64, peak: u64, memory_max: u64) u64 {
    if (peak <= reserve) return reserve;
    const want = peak +| growMargin(peak);
    const capped = if (memory_max > 0) @min(want, memory_max) else want;
    return @max(reserve, capped);
}

/// Stall detection for a live turn (jf2-mem; r181). A turn whose growth the
/// POOL blocks makes no progress and would only run to turn_timeout. Each
/// tick the daemon feeds the instance cgroup's memory.events `high` count,
/// its memory.pressure full avg10, its cpu.stat usage_usec, and whether the
/// pool blocks it: its memory.high is under both its memory_max and its
/// applied memory.max (else its own limit binds, not the pool). A tick
/// counts as stalling while the pool blocks it, its user CPU since the
/// last tick is under stall_cpu_permille of one CPU (user time: a task
/// throttled at memory.high burns system time in reclaim, ~30% of a CPU on
/// this host [observed], which is no progress), and it presses on
/// memory.high (`high` events rose since the last tick, or memory PSI full
/// avg10 is at or over stall_psi_full). A turn waiting on the model uses
/// little CPU too, but raises no `high` events and no memory PSI.
/// Stalling for stall_report_ms reports it (`turn.stalled`); for
/// stall_fail_ms the turn fails ("turn stalled: ..."), but only while
/// `may_fail` holds (the daemon clears it while an idle resident could be
/// evicted or an older live turn holds room it does not use). One tick
/// that does not stall resets the clock.
pub const stall_psi_full: f32 = 40;
pub const stall_cpu_permille: u64 = 100;
pub const stall_report_ms: i64 = 20_000;
pub const stall_fail_ms: i64 = 120_000;

pub const Stall = struct {
    since_ms: ?i64 = null,
    last_ms: ?i64 = null,
    last_high: u64 = 0,
    last_cpu: u64 = 0,
    reported: bool = false,

    pub const Sample = struct {
        now_ms: i64,
        /// memory.events `high` (cumulative).
        high_events: u64,
        /// memory.pressure full avg10 (%) of the instance; NaN = unknown.
        psi_full: f32 = 0,
        /// cpu.stat user_usec of the instance (cumulative).
        cpu_usec: u64 = 0,
        /// The pool blocks this turn's growth: memory.high < memory_max and
        /// memory.high < its applied memory.max.
        pool_blocked: bool,
        /// Failing is allowed now (no idle resident to evict, no older turn
        /// to shrink); false holds a due fail as `stalling`.
        may_fail: bool = true,
    };
    pub const Step = enum { ok, stalling, report, fail };

    /// Stall thresholds (the daemon passes the defaults above; tests may
    /// pass shorter ones).
    pub const Limits = struct { report_ms: i64 = stall_report_ms, fail_ms: i64 = stall_fail_ms };

    pub fn step(s: *Stall, x: Sample) Step {
        return s.stepWith(x, .{});
    }

    pub fn stepWith(s: *Stall, x: Sample, lim: Limits) Step {
        const prev_ms = s.last_ms;
        const prev_high = s.last_high;
        const prev_cpu = s.last_cpu;
        s.last_ms = x.now_ms;
        s.last_high = x.high_events;
        s.last_cpu = x.cpu_usec;
        const p = prev_ms orelse return .ok; // first sample: no deltas yet
        const dt = x.now_ms -| p;
        if (dt <= 0) return if (s.since_ms != null) .stalling else .ok;
        const dtu: u64 = @intCast(dt);
        const rising = x.high_events > prev_high;
        // Unknown PSI is no evidence: failing a turn needs proof.
        const psi = x.psi_full >= stall_psi_full;
        // usage_usec over dt ms is permille of one CPU.
        const cpu_low = x.cpu_usec -| prev_cpu < stall_cpu_permille *| dtu;
        if (!(x.pool_blocked and cpu_low and (rising or psi))) {
            s.since_ms = null;
            s.reported = false;
            return .ok;
        }
        const since = s.since_ms orelse blk: {
            s.since_ms = p;
            break :blk p;
        };
        const held = x.now_ms -| since;
        if (held >= lim.fail_ms and x.may_fail) return .fail;
        if (held >= lim.report_ms and !s.reported) {
            s.reported = true;
            return .report;
        }
        return .stalling;
    }
};

/// One EWMA step of weight `w` on log values, `x` first held to
/// cur/4..cur*4.
fn logStep(cur: u64, x: u64, w: f64) u64 {
    const c: f64 = @floatFromInt(@max(cur, 1));
    const xv = std.math.clamp(@as(f64, @floatFromInt(@max(x, 1))), c / 4, c * 4);
    const v = @exp(@log(c) + w * (@log(xv) - @log(c)));
    return @max(1, @as(u64, @intFromFloat(@min(v, 1.0e18))));
}

fn mix(share: f64, a: u64, b: u64) u64 {
    const s = std.math.clamp(share, 0, 1);
    const v = s * @as(f64, @floatFromInt(a)) + (1 - s) * @as(f64, @floatFromInt(b));
    return @max(1, @as(u64, @intFromFloat(@min(v, 1.0e18))));
}

/// Live measurements for one decision.
pub const Inputs = struct {
    /// host.memory minus the runtime reserve (the daemon).
    pool: u64,
    /// High watermark of host.memory (bytes); 0 = no reservation check.
    high: u64 = 0,
    /// Committed memory of the Pelican parent cgroup (memory.current less
    /// reclaimable cache, cgroup.parse.committed); 0 = unknown.
    used: u64 = 0,
    /// What the Pelican parent cgroup can still take before its memory.max
    /// (min of memory.max - committed up its ancestors); maxInt =
    /// no limit set or unknown.
    headroom: u64 = std.math.maxInt(u64),
    /// Bytes live turns may still grow into (sum of m_live - current).
    outstanding: u64 = 0,
    /// CPU budget: min(host.cpu, cpu.max of the parent, online CPUs).
    cpus: f64,
    /// PSI full avg10 (%), parent cgroup; NaN = unknown.
    cpu_psi: f32 = 0,
    mem_psi: f32 = 0,
    /// Turns running now.
    live: u32 = 0,
    /// This turn's reservation (its kind's m_live capped at the instance's
    /// memory_max), fixed at admission; 0 = use the kind's current m_live.
    reserve: u64 = 0,
    /// Sum of the governor's memory floors in use: every resident's
    /// memory_min, live turns at their stored reservation (a2-e2e).
    floors: u64 = 0,
    /// What those floors must fit: the governor's pool for minimums (the
    /// pool, minus parent_reserve in strict mode); maxInt = no check.
    floor_pool: u64 = std.math.maxInt(u64),
    /// Residents the governor counts against max_active now (every
    /// non-evicted instance in its snapshot, in-turn agent instances
    /// included) and the cap (runtime.max_active_instances; 0 = no check).
    active: u32 = 0,
    max_active: u32 = 0,
    /// Starting this turn makes its instance a resident it is not yet (an
    /// agent-only instance with no program, or an evicted one): it would
    /// count against max_active while the turn is live.
    adds_active: bool = false,
    /// How long the resident the governor would evict first for a slot
    /// (its policy's order over residents with no running exec) has been
    /// idle, in ms; null = no such resident. The first turn's active-cap
    /// exemption needs it at or over first_turn_evict_idle_ms.
    victim_idle_ms: ?u64 = null,
    /// cpu.pressure "some" avg10 (%) of the parent cgroup, the
    /// oversubscription guard's signal; NaN = unknown.
    cpu_some: f32 = 0,
};

/// cpu.pressure "some" avg10 (%) of the Pelican cgroup at or over which
/// the pool counts as CPU-saturated by its own tasks: with live turns at
/// or over the learned CPU bound (Limit.k_cpu), new turns wait
/// (`cpu_oversubscribed`); resume under 3/4 of it. On only while the PSI
/// gate is (cpu_pressure_max > 0).
pub const oversub_some: f32 = 80;

/// The first turn (no turn live) may push residents over max_active only
/// by evicting a resident idle at least this long; else it waits
/// (`active_cap_recent`). Damps churn when turns run one at a time on
/// non-resident instances: each would otherwise evict the resident the
/// previous turn just made.
pub const first_turn_evict_idle_ms: u64 = 60_000;

pub const Binding = enum { config, memory, cpu };

pub const Limit = struct {
    k: u32,
    k_mem: u32,
    k_cpu: u32,
    binding: Binding,
    m_live: u64,
    c_turn_us: u64,
    t_turn_ms: u64,
};

fn toK(v: f64) u32 {
    if (!(v >= 1)) return 1;
    if (v >= @as(f64, @floatFromInt(k_cap))) return k_cap;
    return @intFromFloat(v);
}

/// K from config, measurements and what was learned.
pub fn limit(cfg: Config, l: *const Learner, in: Inputs) Limit {
    const m = l.mixMem(cfg);
    const c = l.mixCpu();
    const k_mem = toK(@as(f64, @floatFromInt(in.pool)) / @as(f64, @floatFromInt(m)));
    const cpus = if (std.math.isFinite(in.cpus) and in.cpus > 0) in.cpus else 1;
    const k_cpu = toK(cpus * @as(f64, @floatFromInt(l.t_turn_ms)) * 1000 / @as(f64, @floatFromInt(c)));
    var out: Limit = .{ .k = @min(k_mem, k_cpu), .k_mem = k_mem, .k_cpu = k_cpu, .binding = if (k_cpu <= k_mem) .cpu else .memory, .m_live = m, .c_turn_us = c, .t_turn_ms = l.t_turn_ms };
    if (cfg.max_live_turns > 0) {
        out.k = @min(cfg.max_live_turns, k_cap);
        out.binding = .config;
    }
    return out;
}

pub const Verdict = enum {
    admit,
    /// live >= K.
    full,
    cpu_pressure,
    memory_pressure,
    /// The memory reservation does not fit under the high watermark.
    memory,
    /// Not even this turn's reservation fits the parent cgroup's headroom
    /// (memory.max - memory.current); holds the first turn too.
    headroom,
    /// The governor's floors in use plus this turn's reservation exceed
    /// its pool for minimums: starting it would squeeze residents below
    /// their memory_min. Holds the first turn too.
    floors,
    /// The turn would make its instance a resident while max_active
    /// residents already exist: the governor would evict an idle resident
    /// to make room (jf2-admit2). Held instead; the first turn (no turn
    /// live) still starts (progress guarantee).
    active_cap,
    /// active_cap for the first turn (no turn live): it may evict a
    /// resident for its slot only if that resident has been idle at least
    /// first_turn_evict_idle_ms; none has.
    active_cap_recent,
    /// The pool is CPU-saturated by its own tasks (cpu.pressure some avg10
    /// at or over oversub_some) while live turns are at or over the learned
    /// CPU bound k_cpu: one more turn would only slow every turn. Binds
    /// only an explicit max_live_turns over k_cpu (auto K never exceeds it).
    cpu_oversubscribed,

    pub fn text(v: Verdict) []const u8 {
        return switch (v) {
            .admit => "open",
            .full => "all slots busy",
            .cpu_pressure => "held: cpu.pressure full avg10 over cpu_pressure_max",
            .memory_pressure => "held: memory.pressure full avg10 over memory_pressure_max",
            .memory => "held: memory reservation over the high watermark",
            .headroom => "held: not enough memory headroom in the pelican cgroup (memory.max - memory.current) for this turn's reservation",
            .floors => "held: the governor's memory floors in use plus this turn's reservation exceed its pool (residents would drop below memory_min)",
            .active_cap => "held: runtime.max_active_instances residents already active; this turn would make one more (an idle resident would be evicted)",
            .active_cap_recent => "held: runtime.max_active_instances residents already active and none idle for 60 s; the first turn evicts only a resident idle that long",
            .cpu_oversubscribed => "held: cpu.pressure some avg10 over 80% with live turns at the learned CPU bound (k_cpu)",
        };
    }

    /// Whether a refusal depends on the head itself (its kind for the
    /// memory checks, whether its instance is already resident for
    /// active_cap): another instance's head may still fit.
    pub fn kindBound(v: Verdict) bool {
        return v == .memory or v == .headroom or v == .floors or v == .active_cap or v == .active_cap_recent;
    }
};

/// PSI hysteresis state plus the decision.
pub const Gate = struct {
    cpu_held: bool = false,
    mem_held: bool = false,
    /// cpu some over oversub_some (hysteresis like the others).
    oversub_held: bool = false,

    fn over(v: f32, max: f32, held: bool) bool {
        if (max <= 0) return false;
        if (std.math.isNan(v)) return true;
        return if (held) v >= max * 0.75 else v >= max;
    }

    /// Update the hysteresis from `in` (call once per measurement).
    pub fn update(g: *Gate, cfg: Config, in: Inputs) void {
        g.cpu_held = over(in.cpu_psi, cfg.cpu_pressure_max, g.cpu_held);
        g.mem_held = over(in.mem_psi, cfg.memory_pressure_max, g.mem_held);
        g.oversub_held = over(in.cpu_some, if (cfg.cpu_pressure_max > 0) oversub_some else 0, g.oversub_held);
    }

    /// May one more turn of `kind` start now? Does not change state.
    pub fn decide(g: *const Gate, cfg: Config, l: *const Learner, lim: Limit, in: Inputs, kind: Kind) Verdict {
        if (in.live >= lim.k) return .full;
        const need_turn: u64 = if (in.reserve > 0) in.reserve else l.mLive(cfg, kind);
        // The parent's real headroom binds every turn, the first included:
        // a turn that cannot fit would only be OOM-killed.
        if (@as(u128, in.outstanding) + need_turn > in.headroom) return .headroom;
        // So do the governor's floors: its split never goes below them.
        if (@as(u128, in.floors) + need_turn > in.floor_pool) return .floors;
        if (in.adds_active and in.max_active > 0 and in.active >= in.max_active) {
            if (in.live > 0) return .active_cap;
            // The first turn may take a slot only from a resident idle long
            // enough (churn damper, first_turn_evict_idle_ms).
            const idle = in.victim_idle_ms orelse return .active_cap_recent;
            if (idle < first_turn_evict_idle_ms) return .active_cap_recent;
        }
        if (in.live == 0) return .admit; // progress guarantee (PSI)
        if (g.cpu_held) return .cpu_pressure;
        if (g.mem_held) return .memory_pressure;
        if (g.oversub_held and in.live >= lim.k_cpu) return .cpu_oversubscribed;
        if (in.used > 0 and in.high > 0) {
            const need = @as(u128, in.used) + in.outstanding + need_turn;
            if (need > in.high) return .memory;
        }
        return .admit;
    }
};

/// The turn queue: arrival order, FIFO per instance, round-robin across
/// instances. `T` is the caller's payload; `inst` must live as long as the
/// entry (the payload usually owns it).
pub fn Queue(comptime T: type) type {
    return struct {
        const Self = @This();
        pub const Entry = struct {
            ticket: u64,
            inst: []const u8,
            arrived_ms: i64,
            payload: T,
            /// dx-sched: what a turn-order hook sees (priority, deadline,
            /// expected memory, owner, profile).
            meta: policy.TurnMeta = .{},

            pub fn req(e: *const Entry, now_ms: i64) policy.TurnReq {
                return .{ .inst = e.inst, .ticket = e.ticket, .arrived_ms = e.arrived_ms, .now_ms = now_ms, .priority = e.meta.priority, .deadline_ms = e.meta.deadline_ms, .memory = e.meta.memory, .owner = e.meta.owner, .profile = e.meta.profile() };
            }
        };

        items: std.ArrayList(Entry) = .empty,
        next_ticket: u64 = 1,
        /// Name of the instance last dispatched (round-robin cursor).
        cursor: [256]u8 = undefined,
        cursor_len: usize = 0,

        pub fn deinit(q: *Self, gpa: std.mem.Allocator) void {
            q.items.deinit(gpa);
        }

        pub fn count(q: *const Self) usize {
            return q.items.items.len;
        }

        /// Append; error.Full at `cap` entries.
        pub fn push(q: *Self, gpa: std.mem.Allocator, cap: u32, inst: []const u8, now_ms: i64, payload: T) error{ Full, OutOfMemory }!u64 {
            return q.pushMeta(gpa, cap, inst, now_ms, payload, .{});
        }

        /// `push` with the turn's scheduling metadata (dx-sched).
        pub fn pushMeta(q: *Self, gpa: std.mem.Allocator, cap: u32, inst: []const u8, now_ms: i64, payload: T, meta: policy.TurnMeta) error{ Full, OutOfMemory }!u64 {
            if (q.items.items.len >= cap) return error.Full;
            const t = q.next_ticket;
            try q.items.append(gpa, .{ .ticket = t, .inst = inst, .arrived_ms = now_ms, .payload = payload, .meta = meta });
            q.next_ticket += 1;
            return t;
        }

        fn indexOf(q: *const Self, ticket: u64) ?usize {
            for (q.items.items, 0..) |e, i| if (e.ticket == ticket) return i;
            return null;
        }

        /// 1-based place in arrival order; null = not queued.
        pub fn position(q: *const Self, ticket: u64) ?u32 {
            const i = q.indexOf(ticket) orelse return null;
            return @intCast(i + 1);
        }

        pub fn remove(q: *Self, ticket: u64) ?Entry {
            const i = q.indexOf(ticket) orelse return null;
            return q.items.orderedRemove(i);
        }

        /// Remove and return the entry at `i` (no cursor change).
        pub fn removeAt(q: *Self, i: usize) Entry {
            return q.items.orderedRemove(i);
        }

        fn after(q: *const Self, name: []const u8) bool {
            return std.mem.order(u8, name, q.cursor[0..q.cursor_len]) == .gt;
        }

        /// Index of the next entry to start: the head of each instance's
        /// FIFO whose instance is not busy, round-robin by instance name
        /// after the last one dispatched. `busy(ctx, inst)`: a turn is
        /// running on it.
        pub fn pick(q: *const Self, arena: std.mem.Allocator, ctx: anytype, comptime busy: fn (@TypeOf(ctx), []const u8) bool) error{OutOfMemory}!?usize {
            const hs = try q.heads(arena, ctx, busy, 1);
            return if (hs.len > 0) hs[0] else null;
        }

        /// Up to `max` candidate heads in dispatch order (`pick` first,
        /// then the next instances round-robin): when the first does not
        /// fit (a memory check that depends on its kind), the caller tries
        /// the next, so one instance cannot block the others.
        pub fn heads(q: *const Self, arena: std.mem.Allocator, ctx: anytype, comptime busy: fn (@TypeOf(ctx), []const u8) bool, max: usize) error{OutOfMemory}![]usize {
            return q.headsOrdered(arena, ctx, busy, max, null, 0);
        }

        /// `heads` in the order of a policy's turn hook (dx-sched,
        /// Policy.turnBefore): heads it ranks first go first; ties (the
        /// hook says false both ways) keep the round-robin order. null =
        /// exactly `heads`. Still FIFO inside an instance.
        pub fn headsOrdered(q: *const Self, arena: std.mem.Allocator, ctx: anytype, comptime busy: fn (@TypeOf(ctx), []const u8) bool, max: usize, order: ?policy.TurnOrder, now_ms: i64) error{OutOfMemory}![]usize {
            var seen: std.StringHashMapUnmanaged(void) = .empty;
            defer seen.deinit(arena);
            var out: std.ArrayList(usize) = .empty;
            for (q.items.items, 0..) |e, i| {
                const gop = try seen.getOrPut(arena, e.inst);
                if (gop.found_existing) continue; // not this instance's head
                if (busy(ctx, e.inst)) continue;
                try out.append(arena, i);
            }
            const Ctx = struct {
                q: *const Self,
                order: ?policy.TurnOrder,
                now: i64,
                fn lt(c: @This(), a: usize, b: usize) bool {
                    if (c.order) |o| {
                        const ra = c.q.items.items[a].req(c.now);
                        const rb = c.q.items.items[b].req(c.now);
                        if (o.before(o.ctx, &ra, &rb)) return true;
                        if (o.before(o.ctx, &rb, &ra)) return false;
                    }
                    const an = c.q.items.items[a].inst;
                    const bn = c.q.items.items[b].inst;
                    const aa = c.q.after(an);
                    // Names after the cursor first, then by name.
                    if (aa != c.q.after(bn)) return aa;
                    return std.mem.order(u8, an, bn) == .lt;
                }
            };
            std.mem.sort(usize, out.items, Ctx{ .q = q, .order = order, .now = now_ms }, Ctx.lt);
            return out.items[0..@min(max, out.items.len)];
        }

        /// Remove the entry at `i` as dispatched: advances the cursor.
        pub fn take(q: *Self, i: usize) Entry {
            const e = q.items.orderedRemove(i);
            const n = @min(e.inst.len, q.cursor.len);
            @memcpy(q.cursor[0..n], e.inst[0..n]);
            q.cursor_len = n;
            return e;
        }

        /// Remove the entry at `i` as dispatched past a head that was
        /// skipped (its kind did not fit memory): the cursor stays, so the
        /// skipped head is still first in round-robin order next time,
        /// instead of waiting a whole cycle behind the one dispatched
        /// (a2-e2e: one memory refusal cost a claude turn ~60 s at N=200).
        pub fn takeKeepCursor(q: *Self, i: usize) Entry {
            return q.items.orderedRemove(i);
        }

        /// Each entry's 1-based place in dispatch order (out[i] for
        /// items[i]): round k starts every instance's k-th entry, in
        /// round-robin name order after the cursor, as `heads`/`take`
        /// dispatch them. An estimate: a busy instance's head and a head
        /// skipped for memory go later than this says. O(n log n).
        pub fn ranks(q: *const Self, arena: std.mem.Allocator) error{OutOfMemory}![]u32 {
            return q.ranksOrdered(arena, null, 0);
        }

        /// `ranks` under a policy's turn hook (as `headsOrdered`): inside
        /// one round, the hook's order first, then round-robin.
        pub fn ranksOrdered(q: *const Self, arena: std.mem.Allocator, order: ?policy.TurnOrder, now_ms: i64) error{OutOfMemory}![]u32 {
            const n = q.items.items.len;
            const depth = try arena.alloc(u32, n);
            var seen: std.StringHashMapUnmanaged(u32) = .empty;
            defer seen.deinit(arena);
            for (q.items.items, 0..) |e, i| {
                const gop = try seen.getOrPut(arena, e.inst);
                if (!gop.found_existing) gop.value_ptr.* = 0;
                depth[i] = gop.value_ptr.*;
                gop.value_ptr.* += 1;
            }
            const order_ix = try arena.alloc(usize, n);
            for (order_ix, 0..) |*o, i| o.* = i;
            const Ctx = struct {
                q: *const Self,
                depth: []const u32,
                order: ?policy.TurnOrder,
                now: i64,
                fn lt(c: @This(), a: usize, b: usize) bool {
                    if (c.depth[a] != c.depth[b]) return c.depth[a] < c.depth[b];
                    if (c.order) |o| {
                        const ra = c.q.items.items[a].req(c.now);
                        const rb = c.q.items.items[b].req(c.now);
                        if (o.before(o.ctx, &ra, &rb)) return true;
                        if (o.before(o.ctx, &rb, &ra)) return false;
                    }
                    const an = c.q.items.items[a].inst;
                    const bn = c.q.items.items[b].inst;
                    const aa = c.q.after(an);
                    if (aa != c.q.after(bn)) return aa;
                    return std.mem.order(u8, an, bn) == .lt;
                }
            };
            std.mem.sort(usize, order_ix, Ctx{ .q = q, .depth = depth, .order = order, .now = now_ms }, Ctx.lt);
            const out = try arena.alloc(u32, n);
            for (order_ix, 0..) |idx, r| out[idx] = @intCast(r + 1);
            return out;
        }

        /// Index of the oldest entry that arrived at or before `cutoff_ms`.
        pub fn expired(q: *const Self, cutoff_ms: i64) ?usize {
            for (q.items.items, 0..) |e, i| if (e.arrived_ms <= cutoff_ms) return i;
            return null;
        }
    };
}

// ---- tests ------------------------------------------------------------------

const testing = std.testing;

test "K from RAM vs CPU: the spike cgroup is CPU bound, a small-RAM box memory bound" {
    const l: Learner = .{ .claude_share = 0.5 };
    // Spike cgroup: 1536 MiB, 2 CPUs. Mixed m = 84 MiB, c = 2.15 s, T = 14 s.
    const spike = limit(.{}, &l, .{ .pool = 1536 * MiB, .cpus = 2 });
    try testing.expectEqual(Binding.cpu, spike.binding);
    try testing.expectEqual(@as(u32, 13), spike.k_cpu);
    try testing.expectEqual(@as(u32, 13), spike.k_mem);
    try testing.expectEqual(@as(u32, 13), spike.k);
    // 512 MiB, 8 CPUs: memory binds.
    const small = limit(.{}, &l, .{ .pool = 512 * MiB, .cpus = 8 });
    try testing.expectEqual(Binding.memory, small.binding);
    try testing.expectEqual(@as(u32, 4), small.k);
    // All-claude: 160 MiB each.
    const cl: Learner = .{ .claude_share = 1 };
    try testing.expectEqual(@as(u32, 9), limit(.{}, &cl, .{ .pool = 1536 * MiB, .cpus = 64 }).k_mem);
    // Config wins; estimate override changes k_mem.
    try testing.expectEqual(@as(u32, 2), limit(.{ .max_live_turns = 2 }, &l, .{ .pool = 64 * GiB, .cpus = 64 }).k);
    try testing.expectEqual(Binding.config, limit(.{ .max_live_turns = 2 }, &l, .{ .pool = 64 * GiB, .cpus = 64 }).binding);
    try testing.expectEqual(@as(u32, 6), limit(.{ .turn_memory_estimate = 256 * MiB }, &l, .{ .pool = 1536 * MiB, .cpus = 64 }).k_mem);
    // Degenerate inputs never give 0 or overflow.
    try testing.expectEqual(@as(u32, 1), limit(.{}, &l, .{ .pool = 0, .cpus = 0 }).k);
    // Unknown CPU count counts as 1 CPU: 14 s / 2.15 s.
    try testing.expectEqual(@as(u32, 6), limit(.{}, &l, .{ .pool = 1 << 40, .cpus = std.math.nan(f64) }).k_cpu);
    try testing.expectEqual(k_cap, limit(.{}, &l, .{ .pool = std.math.maxInt(u64), .cpus = 1e9 }).k);
}

test "gate: PSI hysteresis on cpu and memory, unknown PSI holds, progress guarantee" {
    const cfg: Config = .{ .cpu_pressure_max = 40, .memory_pressure_max = 30 };
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 10 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    var g: Gate = .{};
    var in: Inputs = .{ .pool = 8 * GiB, .cpus = 4, .live = 3, .cpu_psi = 39 };
    g.update(cfg, in);
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    in.cpu_psi = 41;
    g.update(cfg, in);
    try testing.expectEqual(Verdict.cpu_pressure, g.decide(cfg, &l, lim, in, .claude));
    in.cpu_psi = 35; // under max, above 3/4 of it: still held
    g.update(cfg, in);
    try testing.expectEqual(Verdict.cpu_pressure, g.decide(cfg, &l, lim, in, .claude));
    in.cpu_psi = 29;
    g.update(cfg, in);
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    in.mem_psi = 30;
    g.update(cfg, in);
    try testing.expectEqual(Verdict.memory_pressure, g.decide(cfg, &l, lim, in, .codex));
    // No turn live: one may start whatever the pressure.
    in.live = 0;
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .codex));
    in.live = 3;
    in.mem_psi = std.math.nan(f32);
    in.cpu_psi = 0;
    g.update(cfg, in);
    try testing.expectEqual(Verdict.memory_pressure, g.decide(cfg, &l, lim, in, .codex));
    // 0 = gate off.
    const off: Config = .{ .cpu_pressure_max = 0, .memory_pressure_max = 0 };
    var g2: Gate = .{};
    in.cpu_psi = 99;
    g2.update(off, in);
    try testing.expectEqual(Verdict.admit, g2.decide(off, &l, lim, in, .codex));
    // Full beats everything.
    in.live = 10;
    try testing.expectEqual(Verdict.full, g2.decide(off, &l, lim, in, .codex));
}

test "gate: oversubscription guard holds an explicit max_live_turns over k_cpu while cpu some is high, full near 0" {
    const cfg: Config = .{ .max_live_turns = 40 };
    const l: Learner = .{};
    const lim = limit(cfg, &l, .{ .pool = 64 * GiB, .cpus = 4 });
    try testing.expect(lim.k_cpu < 40 and lim.binding == .config);
    var g: Gate = .{};
    // Pelican occupies every CPU: some 95%, full 0 (one of its tasks
    // always runs), live well over k_cpu.
    var in: Inputs = .{ .pool = 64 * GiB, .cpus = 4, .live = lim.k_cpu + 4, .cpu_psi = 0.5, .cpu_some = 95 };
    g.update(cfg, in);
    try testing.expectEqual(Verdict.cpu_oversubscribed, g.decide(cfg, &l, lim, in, .codex));
    try testing.expect(!Verdict.cpu_oversubscribed.kindBound());
    // Under k_cpu the same pressure does not hold (auto K never exceeds it).
    in.live = lim.k_cpu - 1;
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .codex));
    in.live = lim.k_cpu;
    try testing.expectEqual(Verdict.cpu_oversubscribed, g.decide(cfg, &l, lim, in, .codex));
    // Hysteresis: 70 (over 3/4 of 80) still held, 59 resumes.
    in.cpu_some = 70;
    g.update(cfg, in);
    try testing.expectEqual(Verdict.cpu_oversubscribed, g.decide(cfg, &l, lim, in, .codex));
    in.cpu_some = 59;
    g.update(cfg, in);
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .codex));
    // Off with the PSI gate.
    const off: Config = .{ .max_live_turns = 40, .cpu_pressure_max = 0 };
    var g2: Gate = .{};
    in.cpu_some = 99;
    g2.update(off, in);
    try testing.expectEqual(Verdict.admit, g2.decide(off, &l, lim, in, .codex));
    // Auto K: K <= k_cpu, so live < K never reaches the guard.
    const auto: Config = .{};
    const alim = limit(auto, &l, .{ .pool = 64 * GiB, .cpus = 4 });
    var g3: Gate = .{};
    in.live = alim.k - 1;
    g3.update(auto, in);
    try testing.expectEqual(Verdict.admit, g3.decide(auto, &l, alim, in, .codex));
}

test "gate: a fake PSI source drives a hold on full and a recovery, sample by sample" {
    // What admission.inputs reads each tick, in order: a memory thrash
    // spike (full), then recovery; a cpu "some"-only spike (neighbours)
    // never holds.
    const Sample = struct { cpu_full: f32, cpu_some: f32, mem_full: f32, want: Verdict };
    const src = [_]Sample{
        .{ .cpu_full = 1, .cpu_some = 60, .mem_full = 0, .want = .admit }, // neighbours: some only
        .{ .cpu_full = 2, .cpu_some = 70, .mem_full = 25, .want = .memory_pressure }, // thrash
        .{ .cpu_full = 2, .cpu_some = 50, .mem_full = 18, .want = .memory_pressure }, // > 3/4 of 20
        .{ .cpu_full = 45, .cpu_some = 50, .mem_full = 10, .want = .cpu_pressure }, // starved
        .{ .cpu_full = 31, .cpu_some = 40, .mem_full = 10, .want = .cpu_pressure }, // > 3/4 of 40
        .{ .cpu_full = 29, .cpu_some = 40, .mem_full = 14, .want = .admit }, // both under 3/4
        .{ .cpu_full = 0, .cpu_some = 10, .mem_full = 0, .want = .admit },
    };
    const cfg: Config = .{};
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 20 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    var g: Gate = .{};
    for (src) |s| {
        const in: Inputs = .{ .pool = 8 * GiB, .cpus = 4, .live = 2, .cpu_psi = s.cpu_full, .cpu_some = s.cpu_some, .mem_psi = s.mem_full };
        g.update(cfg, in);
        try testing.expectEqual(s.want, g.decide(cfg, &l, lim, in, .claude));
    }
}

test "gate: the memory reservation counts what live turns may still grow into" {
    const cfg: Config = .{};
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 100 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    const g: Gate = .{};
    var in: Inputs = .{ .pool = 1 * GiB, .high = 1000 * MiB, .used = 700 * MiB, .cpus = 4, .live = 2 };
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude)); // 700 + 160
    in.outstanding = 200 * MiB; // 700 + 200 + 160 > 1000
    try testing.expectEqual(Verdict.memory, g.decide(cfg, &l, lim, in, .claude));
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .codex)); // 700 + 200 + 72
    in.used = 0; // unknown: no check
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
}

test "gate: a turn that would add a resident over max_active is held (active_cap); residents and the first turn are not" {
    const cfg: Config = .{};
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 100 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    const g: Gate = .{};
    // 16 residents counted (idle programs plus in-turn agent instances).
    var in: Inputs = .{ .pool = 8 * GiB, .cpus = 4, .live = 5, .active = 16, .max_active = 16, .adds_active = true };
    try testing.expectEqual(Verdict.active_cap, g.decide(cfg, &l, lim, in, .claude));
    try testing.expect(Verdict.active_cap.kindBound()); // a resident head may still go
    // An instance already resident (it has a program) adds no slot.
    in.adds_active = false;
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    // Under the cap, or the check off (0), it starts.
    in.adds_active = true;
    in.active = 15;
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    in.active = 40;
    in.max_active = 0;
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    // With no turn live, the first turn may take a slot, but only from a
    // resident idle for 60 s or more (churn damper).
    in.max_active = 16;
    in.live = 0;
    in.victim_idle_ms = first_turn_evict_idle_ms;
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    in.victim_idle_ms = first_turn_evict_idle_ms - 1;
    try testing.expectEqual(Verdict.active_cap_recent, g.decide(cfg, &l, lim, in, .claude));
    try testing.expect(Verdict.active_cap_recent.kindBound()); // a resident head may still go
    in.victim_idle_ms = null; // no resident without a running exec to evict
    try testing.expectEqual(Verdict.active_cap_recent, g.decide(cfg, &l, lim, in, .claude));
    in.adds_active = false; // already resident: no slot needed
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    in.adds_active = true;
    // Full still reported first.
    in.live = 100;
    try testing.expectEqual(Verdict.full, g.decide(cfg, &l, lim, in, .claude));
}

test "gate: governor floors in use plus the stored reservation must fit the floor pool, first turn too" {
    const cfg: Config = .{};
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 100 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    const g: Gate = .{};
    var in: Inputs = .{ .pool = 1200 * MiB, .cpus = 4, .live = 0, .floors = 904 * MiB, .floor_pool = 976 * MiB };
    try testing.expectEqual(Verdict.floors, g.decide(cfg, &l, lim, in, .claude)); // 904 + 160
    try testing.expect(Verdict.floors.kindBound());
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .codex)); // 904 + 72 = 976
    in.reserve = 73 * MiB; // a stored reservation wins over the kind's estimate
    try testing.expectEqual(Verdict.floors, g.decide(cfg, &l, lim, in, .codex));
    in.floor_pool = std.math.maxInt(u64); // unknown: no check
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
}

test "learning: clamped, smoothed, converges; K follows" {
    const cfg: Config = .{};
    var l: Learner = .{};
    // One absurd turn moves the estimate only within the clamp band.
    l.observe(cfg, .{ .kind = .claude, .cpu_usec = 1 << 60, .peak = 1 << 60, .wall_ms = 1 << 40 });
    try testing.expect(l.mLive(cfg, .claude) <= 160 * MiB * 2);
    try testing.expect(l.c_turn_us[0] <= 600_000_000);
    try testing.expect(l.t_turn_ms <= 3_600_000);
    // Then steady 200 MiB / 4 CPU-s / 20 s turns: converges.
    for (0..60) |_| l.observe(cfg, .{ .kind = .claude, .cpu_usec = 4_000_000, .peak = 200 * MiB, .wall_ms = 20_000 });
    try testing.expect(l.mLive(cfg, .claude) > 195 * MiB and l.mLive(cfg, .claude) < 205 * MiB);
    try testing.expect(l.c_turn_us[0] > 3_900_000 and l.c_turn_us[0] < 4_100_000);
    try testing.expect(l.t_turn_ms > 19_500 and l.t_turn_ms < 20_500);
    try testing.expect(l.claude_share > 0.95);
    // K: 2 CPUs x 20 s / 4 s = 10.
    try testing.expectEqual(@as(u32, 10), limit(cfg, &l, .{ .pool = 64 * GiB, .cpus = 2 }).k_cpu);
    // CPU stall is not turn length: 40 s wall with 20 s stalled is 20 s.
    for (0..20) |_| l.observe(cfg, .{ .kind = .claude, .cpu_usec = 4_000_000, .peak = 200 * MiB, .wall_ms = 40_000, .stall_ms = 20_000 });
    try testing.expect(l.t_turn_ms > 19_500 and l.t_turn_ms < 20_500);
    // Unknown peak leaves memory alone; codex untouched by claude turns.
    const before = l.mLive(cfg, .claude);
    l.observe(cfg, .{ .kind = .claude, .cpu_usec = 4_000_000, .peak = 0, .wall_ms = 20_000 });
    try testing.expectEqual(before, l.mLive(cfg, .claude));
    try testing.expectEqual(@as(u64, 72 * MiB), l.mLive(cfg, .codex));
    // Tiny peaks are clamped up (prior / 4).
    var l2: Learner = .{};
    for (0..60) |_| l2.observe(cfg, .{ .kind = .codex, .cpu_usec = 1, .peak = 1, .wall_ms = 1 });
    try testing.expect(l2.mLive(cfg, .codex) >= 10 * MiB - 1 * MiB);
    try testing.expect(l2.c_turn_us[1] >= 10_000);
}

test "gate: the first turn bypasses PSI, never the parent's memory headroom" {
    const cfg: Config = .{};
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 4 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    var g: Gate = .{};
    var in: Inputs = .{ .pool = 8 * GiB, .cpus = 4, .live = 0, .cpu_psi = 99, .mem_psi = 99 };
    g.update(cfg, in);
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude)); // PSI bypassed
    in.headroom = 100 * MiB; // claude needs 160 MiB, codex 72 MiB
    try testing.expectEqual(Verdict.headroom, g.decide(cfg, &l, lim, in, .claude));
    try testing.expect(Verdict.headroom.kindBound());
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .codex));
    // With turns live, what they may still grow into counts too.
    in.live = 1;
    in.cpu_psi = 0;
    in.mem_psi = 0;
    g.update(cfg, in);
    in.outstanding = 70 * MiB; // 70 + 72 > 100
    try testing.expectEqual(Verdict.headroom, g.decide(cfg, &l, lim, in, .codex));
    in.headroom = std.math.maxInt(u64); // unknown / no memory.max
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
}

test "learning: a 600 CPU-s outlier moves K by a small factor; one instance's influence is capped" {
    const cfg: Config = .{};
    const in: Inputs = .{ .pool = 64 * GiB, .cpus = 2 };
    var l: Learner = .{ .claude_share = 1 };
    const k0 = limit(cfg, &l, in).k_cpu;
    l.observe(cfg, .{ .kind = .claude, .cpu_usec = 600_000_000, .peak = 8 * GiB, .wall_ms = 14_000, .inst = 7 });
    const k1 = limit(cfg, &l, in).k_cpu;
    try testing.expect(k1 * 3 >= k0 * 2); // under 1.5x
    try testing.expect(l.mLive(cfg, .claude) <= 160 * MiB * 3 / 2);
    // Eight more from the same instance move far less than eight from
    // eight different instances.
    var one: Learner = .{ .claude_share = 1 };
    var many: Learner = .{ .claude_share = 1 };
    for (0..8) |j| {
        one.observe(cfg, .{ .kind = .claude, .cpu_usec = 600_000_000, .peak = 0, .wall_ms = 14_000, .inst = 7 });
        many.observe(cfg, .{ .kind = .claude, .cpu_usec = 600_000_000, .peak = 0, .wall_ms = 14_000, .inst = 100 + j });
    }
    try testing.expect(one.c_turn_us[0] * 2 < many.c_turn_us[0]);
    try testing.expect(limit(cfg, &one, in).k_cpu * 4 >= k0); // within 4x after 8 outliers
}

test "jf2-mem: a live turn past its reservation grows it in place (peak + margin, capped at memory_max, never down)" {
    try testing.expectEqual(@as(u64, 72 * MiB), grownReserve(72 * MiB, 60 * MiB, 256 * MiB)); // under: unchanged
    try testing.expectEqual(@as(u64, 160 * MiB + 20 * MiB), grownReserve(72 * MiB, 160 * MiB, 256 * MiB)); // + 1/8
    try testing.expectEqual(@as(u64, 40 * MiB + 16 * MiB), grownReserve(32 * MiB, 40 * MiB, 0)); // margin floor 16 MiB
    try testing.expectEqual(@as(u64, 256 * MiB), grownReserve(160 * MiB, 250 * MiB, 256 * MiB)); // capped
    try testing.expectEqual(@as(u64, 300 * MiB), grownReserve(300 * MiB, 290 * MiB, 256 * MiB)); // never down
    // The grown reservation holds new turns: outstanding is reserve - cur.
    const cfg: Config = .{};
    const l: Learner = .{};
    const lim = limit(.{ .max_live_turns = 100 }, &l, .{ .pool = 8 * GiB, .cpus = 4 });
    const g: Gate = .{};
    const r = grownReserve(72 * MiB, 200 * MiB, 256 * MiB);
    var in: Inputs = .{ .pool = 1 * GiB, .headroom = 400 * MiB, .cpus = 4, .live = 1, .outstanding = 72 * MiB - 60 * MiB };
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude)); // 12 + 160 <= 400
    in.outstanding = r - 60 * MiB; // the live turn grew: 165 + 160 <= 400 still
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    in.headroom = 300 * MiB; // 165 + 160 > 300
    try testing.expectEqual(Verdict.headroom, g.decide(cfg, &l, lim, in, .claude));
}

test "jf2-mem: a cold kind reserves memory_max until cold_turns of it finished; an explicit estimate is trusted" {
    const cfg: Config = .{};
    var l: Learner = .{};
    try testing.expectEqual(@as(u64, 256 * MiB), l.reserveFor(cfg, .codex, 256 * MiB));
    try testing.expectEqual(@as(u64, 72 * MiB), l.reserveFor(cfg, .codex, 0)); // no cap known
    try testing.expectEqual(@as(u64, 72 * MiB), l.reserveFor(.{ .turn_memory_estimate = 72 * MiB }, .codex, 256 * MiB));
    for (0..cold_turns) |_| l.observe(cfg, .{ .kind = .codex, .cpu_usec = 1_000_000, .peak = 0, .wall_ms = 9000 });
    try testing.expectEqual(@as(u64, 72 * MiB), l.reserveFor(cfg, .codex, 256 * MiB)); // warm: m_live
    try testing.expectEqual(@as(u64, 256 * MiB), l.reserveFor(cfg, .claude, 256 * MiB)); // per kind
    // In 1 GiB with an 870 MiB watermark a cold wave starts 3 turns, not 7.
    const g: Gate = .{};
    const lim = limit(.{ .max_live_turns = 100 }, &l, .{ .pool = 1 * GiB, .cpus = 4 });
    var in: Inputs = .{ .pool = 1 * GiB, .high = 870 * MiB, .used = 20 * MiB, .cpus = 4, .live = 1 };
    var started: u32 = 0;
    while (started < 24) : (started += 1) {
        in.reserve = (Learner{}).reserveFor(cfg, .claude, 256 * MiB);
        if (g.decide(cfg, &l, lim, in, .claude) != .admit) break;
        in.outstanding += in.reserve;
    }
    try testing.expectEqual(@as(u32, 3), started);
}

test "jf2-mem: a failed turn's final peak raises m_live with bounded influence, never lowers it" {
    const cfg: Config = .{};
    var l: Learner = .{};
    l.observeLive(cfg, .codex, 30 * MiB, 1, 0); // under the estimate: nothing
    try testing.expectEqual(@as(u64, 72 * MiB), l.mLive(cfg, .codex));
    l.observeLive(cfg, .codex, 8 * GiB, 1, 0); // one huge sample: at most 1.41x
    const one = l.mLive(cfg, .codex);
    try testing.expect(one > 72 * MiB and one <= 72 * MiB * 142 / 100);
    // Many instances at ~190 MiB: converges toward it within a wave.
    for (0..24) |i| l.observeLive(cfg, .codex, 190 * MiB, 100 + i, 0);
    try testing.expect(l.mLive(cfg, .codex) > 170 * MiB and l.mLive(cfg, .codex) <= 190 * MiB);
    // One busy instance alone moves it less than many.
    var a: Learner = .{};
    var b: Learner = .{};
    for (0..8) |i| {
        a.observe(cfg, .{ .kind = .codex, .cpu_usec = 1_000_000, .peak = 0, .wall_ms = 9000, .inst = 7 });
        b.observe(cfg, .{ .kind = .codex, .cpu_usec = 1_000_000, .peak = 0, .wall_ms = 9000, .inst = 200 + i });
    }
    a.observeLive(cfg, .codex, 190 * MiB, 7, 0);
    b.observeLive(cfg, .codex, 190 * MiB, 7, 0);
    try testing.expect(a.mLive(cfg, .codex) < b.mLive(cfg, .codex));
}

test "r181: estimates decay toward the priors with a 6 h half-life, at load and on every update" {
    const gpa = testing.allocator;
    const cfg: Config = .{};
    var l: Learner = .{};
    const t0: i64 = 1_700_000_000_000;
    for (0..40) |_| l.observe(cfg, .{ .kind = .codex, .cpu_usec = 6_000_000, .peak = 288 * MiB, .wall_ms = 9_000, .now_ms = t0 });
    const hot = l.mLive(cfg, .codex);
    try testing.expect(hot > 250 * MiB);
    try testing.expectEqual(t0, l.at_ms);
    // Saved, loaded 6 h later: halfway (log space) back to the 72 MiB prior.
    const blob = try l.encode(gpa);
    defer gpa.free(blob);
    const back = Learner.decode(cfg, gpa, blob, t0 + decay_half_life_ms).?;
    const want = std.math.sqrt(@as(f64, @floatFromInt(hot)) * @as(f64, @floatFromInt(72 * MiB)));
    const got: f64 = @floatFromInt(back.mLive(cfg, .codex));
    try testing.expect(@abs(got - want) / want < 0.01);
    try testing.expect(back.c_turn_us[1] < l.c_turn_us[1] and back.c_turn_us[1] > default_c_turn_us[1]);
    // An update after 60 h decays first: the old estimate is almost gone.
    var u = back;
    u.observeLive(cfg, .codex, 10 * MiB, 0, t0 + 60 * 3600 * 1000);
    try testing.expect(u.mLive(cfg, .codex) < 73 * MiB);
    // A stamp in the future (clock went back) is held to now: no decay, no growth.
    var fut = l;
    fut.at_ms = t0 + 100_000_000;
    const blob2 = try fut.encode(gpa);
    defer gpa.free(blob2);
    const f2 = Learner.decode(cfg, gpa, blob2, t0).?;
    try testing.expectEqual(hot, f2.mLive(cfg, .codex));
    try testing.expectEqual(t0, f2.at_ms);
}

test "r181: a cold or learned reservation is held to what is achievable with zero live turns, never below the prior" {
    const cfg: Config = .{};
    const l: Learner = .{};
    // host.memory 1 GiB, memory_max = host.memory, strict: floor pool
    // 1 GiB - 256 MiB parent_reserve = 768 MiB, one idle resident at 32 MiB.
    const fp: u64 = 768 * MiB;
    const cold = l.reserveFor(cfg, .claude, 1 * GiB);
    try testing.expectEqual(@as(u64, 1 * GiB), cold); // unclamped: over the pool
    const room = zeroLiveRoom(fp, 32 * MiB, 900 * MiB, 0, 76 * MiB);
    try testing.expectEqual(@as(u64, 660 * MiB), room);
    const r = clampReserve(cold, l.mLive(cfg, .claude), room);
    try testing.expectEqual(@as(u64, 660 * MiB), r);
    // As the only turn it is admitted (floors and headroom both hold) ...
    const g: Gate = .{};
    const lim = limit(cfg, &l, .{ .pool = 1 * GiB, .cpus = 4 });
    var in: Inputs = .{ .pool = 1 * GiB, .cpus = 4, .live = 0, .reserve = r, .floors = 32 * MiB, .floor_pool = fp, .headroom = 900 * MiB };
    try testing.expectEqual(Verdict.admit, g.decide(cfg, &l, lim, in, .claude));
    // ... where the unclamped reservation would block it for ever.
    in.reserve = cold;
    try testing.expectEqual(Verdict.headroom, g.decide(cfg, &l, lim, in, .claude));
    // Never below the prior, even when nothing is free (it then waits).
    try testing.expectEqual(@as(u64, 160 * MiB), clampReserve(1 * GiB, 160 * MiB, 10 * MiB));
    // Nor above r itself (memory_max under the prior).
    try testing.expectEqual(@as(u64, 64 * MiB), clampReserve(64 * MiB, 160 * MiB, 10 * MiB));
    // Live turns give back what they commit: room counts it.
    try testing.expectEqual(@as(u64, 500 * MiB), zeroLiveRoom(fp, 0, 300 * MiB, 200 * MiB, 0));
    // A learned m_live at the band's top (8x prior) is clamped the same way.
    var hot: Learner = .{};
    hot.m_live[0] = 1280 * MiB;
    hot.turns[0] = 100;
    try testing.expectEqual(@as(u64, 660 * MiB), clampReserve(hot.reserveFor(cfg, .claude, 1 * GiB), 160 * MiB, room));
}

test "jf2-mem: learned estimates survive a restart (encode / decode), clamped; a bad file is ignored" {
    const gpa = testing.allocator;
    const cfg: Config = .{};
    var l: Learner = .{};
    for (0..30) |_| l.observe(cfg, .{ .kind = .claude, .cpu_usec = 3_000_000, .peak = 230 * MiB, .wall_ms = 11_000 });
    for (0..30) |_| l.observe(cfg, .{ .kind = .codex, .cpu_usec = 1_000_000, .peak = 170 * MiB, .wall_ms = 9_000 });
    const blob = try l.encode(gpa);
    defer gpa.free(blob);
    const back = Learner.decode(cfg, gpa, blob, 0).?;
    try testing.expectEqual(l.m_live, back.m_live);
    try testing.expectEqual(l.c_turn_us, back.c_turn_us);
    try testing.expectEqual(l.t_turn_ms, back.t_turn_ms);
    try testing.expectEqual(l.turns, back.turns);
    const in: Inputs = .{ .pool = 1000 * MiB, .cpus = 4 };
    try testing.expectEqual(limit(cfg, &l, in).k, limit(cfg, &back, in).k);
    try testing.expect(limit(cfg, &back, in).k < limit(cfg, &Learner{}, in).k); // not the priors
    // Out-of-band values are clamped to what observe allows.
    const wild = Learner.decode(cfg, gpa, "{\"v\":1,\"m_live\":[1,99999999999999],\"c_turn_us\":[0,0],\"t_turn_ms\":0,\"turns\":[3,18446744073709551615],\"claude_share\":7}", 0).?;
    try testing.expectEqual(@as(u64, 40 * MiB), wild.m_live[0]);
    try testing.expectEqual(@as(u64, 72 * MiB * 8), wild.m_live[1]);
    try testing.expectEqual(@as(u64, 10_000), wild.c_turn_us[0]);
    try testing.expectEqual(@as(u64, 500), wild.t_turn_ms);
    try testing.expectEqual(@as(f64, 1), wild.claude_share);
    try testing.expectEqual(max_saved_turns, wild.turns[1]); // counters clamped
    var w2 = wild;
    w2.observe(cfg, .{ .kind = .codex, .cpu_usec = 1, .peak = 1, .wall_ms = 1 }); // saturating, no trap
    try testing.expect(Learner.decode(cfg, gpa, "{\"v\":2}", 0) == null);
    try testing.expect(Learner.decode(cfg, gpa, "not json", 0) == null);
    try testing.expect(Learner.decode(cfg, gpa, "{\"v\":1,\"turns\":[-1,0]}", 0) == null);
    try testing.expectEqual(@as(u64, 0), Learner.decode(cfg, gpa, "{\"v\":1}", 0).?.m_live[0]); // none learned
}

test "r181: stall needs the pool to block growth AND low CPU AND pressure on memory.high; report at 20 s, fail at 120 s, held while may_fail is false" {
    var st: Stall = .{};
    var t: i64 = 0;
    var high: u64 = 0;
    var cpu: u64 = 0;
    // Throttled: high events rise, 1% CPU, the pool blocks it. 1 s ticks.
    var reported_at: ?i64 = null;
    var failed_at: ?i64 = null;
    while (t <= 130_000) : (t += 1000) {
        const v = st.step(.{ .now_ms = t, .high_events = high, .cpu_usec = cpu, .pool_blocked = true });
        if (v == .report) reported_at = t;
        if (v == .fail and failed_at == null) failed_at = t;
        high += 3;
        cpu += 10_000;
    }
    try testing.expectEqual(@as(?i64, stall_report_ms), reported_at);
    try testing.expectEqual(@as(?i64, stall_fail_ms), failed_at);
    // Any one condition missing is not a stall.
    const Case = struct { rate: u64, psi: f32, cpu: u64, blocked: bool };
    for ([_]Case{
        .{ .rate = 0, .psi = 0, .cpu = 10_000, .blocked = true }, // waiting on the model: no pressure
        .{ .rate = 0, .psi = std.math.nan(f32), .cpu = 10_000, .blocked = true }, // unknown PSI: no proof
        .{ .rate = 5, .psi = 90, .cpu = 600_000, .blocked = true }, // 60% CPU: it progresses
        .{ .rate = 5, .psi = 90, .cpu = 10_000, .blocked = false }, // its own limit binds, not the pool
    }) |c| {
        var s2: Stall = .{};
        var h: u64 = 0;
        var cu: u64 = 0;
        var tt: i64 = 0;
        while (tt <= 130_000) : (tt += 1000) {
            try testing.expectEqual(Stall.Step.ok, s2.step(.{ .now_ms = tt, .high_events = h, .psi_full = c.psi, .cpu_usec = cu, .pool_blocked = c.blocked }));
            h += c.rate;
            cu += c.cpu;
        }
    }
    // PSI alone (no new high events) is enough evidence of pressing.
    var s4: Stall = .{};
    var t4: i64 = 0;
    var r4 = false;
    while (t4 <= 25_000) : (t4 += 1000) r4 = r4 or s4.step(.{ .now_ms = t4, .high_events = 9, .psi_full = 80, .pool_blocked = true }) == .report;
    try testing.expect(r4);
    // A due fail is held while may_fail is false, and fires when it clears.
    var s5: Stall = .{};
    var t5: i64 = 0;
    var h5: u64 = 0;
    while (t5 <= 200_000) : (t5 += 1000) {
        const v = s5.step(.{ .now_ms = t5, .high_events = h5, .pool_blocked = true, .may_fail = t5 >= 180_000 });
        if (t5 < 180_000) try testing.expect(v != .fail);
        if (t5 == 180_000) try testing.expectEqual(Stall.Step.fail, v);
        h5 += 1;
    }
    // One tick of progress resets the clock.
    var s3: Stall = .{};
    var h3: u64 = 0;
    var t3: i64 = 0;
    while (t3 <= 50_000) : (t3 += 1000) {
        const blocked = t3 != 30_000;
        const v = s3.step(.{ .now_ms = t3, .high_events = h3, .pool_blocked = blocked });
        if (t3 == 30_000) try testing.expectEqual(Stall.Step.ok, v);
        if (t3 == 50_000) try testing.expectEqual(Stall.Step.report, v); // clock restarted at 30 s
        h3 += 2;
    }
}


fn notBusy(_: void, _: []const u8) bool {
    return false;
}

const BusySet = struct {
    names: []const []const u8,
    fn f(s: *const BusySet, n: []const u8) bool {
        for (s.names) |x| if (std.mem.eql(u8, x, n)) return true;
        return false;
    }
};

test "queue: FIFO per instance, round-robin across instances, bound, positions" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var q: Queue(u32) = .{};
    defer q.deinit(gpa);
    // a1 a2 b1 b2 c1 c2 d1 d2 in arrival order (instance-major, the worst
    // case for plain FIFO).
    const insts = [_][]const u8{ "a", "a", "b", "b", "c", "c", "d", "d" };
    for (insts, 0..) |n, i| _ = try q.push(gpa, 8, n, @intCast(i), @intCast(i));
    try testing.expectError(error.Full, q.push(gpa, 8, "e", 9, 9));
    try testing.expectEqual(@as(?u32, 3), q.position(3));
    // Simulate K = 2 with one turn per instance: running set.
    var running: std.ArrayList([]const u8) = .empty;
    defer running.deinit(gpa);
    var order: std.ArrayList(u32) = .empty;
    defer order.deinit(gpa);
    while (q.count() > 0) {
        while (running.items.len < 2) {
            const bs: BusySet = .{ .names = running.items };
            const i = (try q.pick(arena.allocator(), &bs, BusySet.f)) orelse break;
            const e = q.take(i);
            try order.append(gpa, e.payload);
            try running.append(gpa, e.inst);
        }
        _ = running.orderedRemove(0); // oldest finishes first
    }
    // Every instance's first turn before any second turn; FIFO inside.
    try testing.expectEqualSlices(u32, &.{ 0, 2, 4, 6, 1, 3, 5, 7 }, order.items);
}

test "jf2-author r1: ranks give the dispatch order, not the arrival index" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var q: Queue(u32) = .{};
    defer q.deinit(gpa);
    const insts = [_][]const u8{ "a", "a", "b", "b", "c", "c", "d", "d" };
    for (insts, 0..) |n, i| _ = try q.push(gpa, 8, n, @intCast(i), @intCast(i));
    // Dispatch order is a1 b1 c1 d1 a2 b2 c2 d2 (the FIFO test above).
    try testing.expectEqualSlices(u32, &.{ 1, 5, 2, 6, 3, 7, 4, 8 }, try q.ranks(arena.allocator()));
    // After "b" was dispatched: c, d, a first.
    _ = q.take(2);
    const r = try q.ranks(arena.allocator());
    // items: a a b c c d d -> c1 d1 a1 b2 c2 d2 a2
    try testing.expectEqualSlices(u32, &.{ 3, 7, 4, 1, 5, 2, 6 }, r);
    // Simulated dispatch agrees with the ranks.
    var rank_of_first: u32 = 0;
    const hs = try q.heads(arena.allocator(), {}, notBusy, 1);
    rank_of_first = r[hs[0]];
    try testing.expectEqual(@as(u32, 1), rank_of_first);
}

test "queue: busy instance's later entries never jump its head; remove and expiry" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var q: Queue(u8) = .{};
    defer q.deinit(gpa);
    const t1 = try q.push(gpa, 10, "x", 0, 1);
    _ = try q.push(gpa, 10, "x", 5, 2);
    const t3 = try q.push(gpa, 10, "y", 10, 3);
    const bs: BusySet = .{ .names = &.{"x"} };
    try testing.expectEqual(@as(?usize, 2), try q.pick(arena.allocator(), &bs, BusySet.f));
    const all: BusySet = .{ .names = &.{ "x", "y" } };
    try testing.expectEqual(@as(?usize, null), try q.pick(arena.allocator(), &all, BusySet.f));
    try testing.expectEqual(@as(?usize, 0), q.expired(0));
    try testing.expectEqual(@as(?usize, null), q.expired(-1));
    try testing.expectEqual(@as(u8, 1), q.remove(t1).?.payload);
    try testing.expectEqual(@as(?u32, 2), q.position(t3));
    try testing.expectEqual(@as(?usize, 0), try q.pick(arena.allocator(), {}, notBusy));
    try testing.expect(q.remove(999) == null);
}

test "queue: a head skipped for memory keeps its round-robin turn (takeKeepCursor)" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var q: Queue(u8) = .{};
    defer q.deinit(gpa);
    for ([_][]const u8{ "a", "m", "x", "m", "x", "a" }, 0..) |n, i| _ = try q.push(gpa, 10, n, @intCast(i), 0);
    _ = q.take(0); // "a" dispatched: cursor at "a"
    // Heads after "a": m, x. "m" does not fit; "x" is dispatched past it.
    const hs = try q.heads(arena.allocator(), {}, notBusy, 16);
    try testing.expectEqualStrings("m", q.items.items[hs[0]].inst);
    _ = q.takeKeepCursor(hs[1]); // x
    // Next round "m" is still first (with take() it would wrap behind "a").
    const hs2 = try q.heads(arena.allocator(), {}, notBusy, 16);
    try testing.expectEqualStrings("m", q.items.items[hs2[0]].inst);
    _ = q.take(hs2[0]);
    const hs3 = try q.heads(arena.allocator(), {}, notBusy, 16);
    try testing.expectEqualStrings("x", q.items.items[hs3[0]].inst); // after "m"
}

test "queue: heads lists every instance's head in round-robin order (no head-of-line blocking)" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var q: Queue(u8) = .{};
    defer q.deinit(gpa);
    _ = try q.push(gpa, 10, "big", 0, 0);
    _ = try q.push(gpa, 10, "big", 1, 1);
    _ = try q.push(gpa, 10, "a", 2, 2);
    _ = try q.push(gpa, 10, "c", 3, 3);
    const hs = try q.heads(arena.allocator(), {}, notBusy, 16);
    // a, big, c by name (cursor empty); big's second entry is no head.
    try testing.expectEqualSlices(usize, &.{ 2, 0, 3 }, hs);
    // "big" does not fit: the caller dispatches the next head, "c" after
    // "a" -> cursor at "c"; next round starts after it ("big" wraps last).
    _ = q.take(2); // a
    const hs2 = try q.heads(arena.allocator(), {}, notBusy, 16);
    try testing.expectEqual(@as(usize, 0), hs2[0]); // "big" is after "a"
    _ = q.take(2); // c (index shifted: big, big, c)
    const hs3 = try q.heads(arena.allocator(), {}, notBusy, 2);
    try testing.expectEqualSlices(usize, &.{0}, hs3);
}

test "queue: headsOrdered follows the policy's turn hook, ties stay round-robin (dx-sched)" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var q: Queue(u8) = .{};
    defer q.deinit(gpa);
    _ = try q.pushMeta(gpa, 10, "a", 0, 0, .{});
    _ = try q.pushMeta(gpa, 10, "b", 1, 0, .{});
    _ = try q.pushMeta(gpa, 10, "c", 2, 0, .{ .priority = 9 });
    _ = try q.pushMeta(gpa, 10, "c", 3, 0, .{ .priority = 9 });
    _ = try q.pushMeta(gpa, 10, "d", 4, 0, .{ .priority = 9 });
    // No hook: exactly heads (a b c d).
    const h0 = try q.headsOrdered(arena.allocator(), {}, notBusy, 16, null, 0);
    try testing.expectEqualSlices(usize, try q.heads(arena.allocator(), {}, notBusy, 16), h0);
    // priority: c and d (priority 9) first, round-robin between them; FIFO inside c.
    const pr = policy.priority.turnOrder().?;
    const h1 = try q.headsOrdered(arena.allocator(), {}, notBusy, 16, pr, 10);
    try testing.expectEqualStrings("c", q.items.items[h1[0]].inst);
    try testing.expectEqual(@as(u64, 3), q.items.items[h1[0]].ticket);
    try testing.expectEqualStrings("d", q.items.items[h1[1]].inst);
    try testing.expectEqualStrings("a", q.items.items[h1[2]].inst);
    const r = try q.ranksOrdered(arena.allocator(), pr, 10);
    // round 1: c d a b, round 2: c
    try testing.expectEqualSlices(u32, &.{ 3, 4, 1, 5, 2 }, r);
}
