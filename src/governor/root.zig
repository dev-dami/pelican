//! governor: global elastic memory policy and admission scheduler (§3,
//! [scheduler], [hibernation]). Pure decisions over a `Snapshot`: no kernel,
//! no I/O. The daemon gathers the snapshot from cgroup/instance/config and
//! applies the returned `Plan` through cgroup and store.
//!
//! Per tick, in order:
//!   1. idle detection: idle_timeout / hibernate_on_await -> evict
//!   2. pressure: above the high watermark (or global PSI full spike, or
//!      guarantees > pool) evict until the low watermark
//!   3. admission: spawn/resume requests by policy order (with aging);
//!      never-fitting ones rejected; gated while global PSI is high; may
//!      evict idle instances (or preempt lower-priority running ones) only
//!      when that admits the request. Reclaim is credited only as known
//!      anon; the rest counts once a later snapshot shows it. A blocked
//!      head may be passed by smaller requests for a bounded window.
//!   4. suspend: freeze candidates, when configured
//!   5. elastic split: min guaranteed, weighted fair share of demand,
//!      leftover lent to busy instances; sum(memory.high) <= pool always
//!   6. hysteresis: deadband plus a per-instance cooldown on decreases
//!
//! Safety rules the core enforces whatever the Policy says: every memory.high
//! is in [min, max]; sum(min) <= pool and sum(high) <= pool for the resident
//! set; resident count <= max_active; a running exec is never evicted unless
//! preemption is on and its priority is lower than the beneficiary's.
//!
//! Limit model (two knobs, two jobs):
//!   - memory.high is the elastic soft control. The split keeps
//!     sum(memory.high) <= pool, so throttling and reclaim keep the tree
//!     inside its budget without killing anything.
//!   - memory.max is a per-instance safety ceiling, not a share:
//!       max = min(instance max, pool - sum(other residents' memory_min))
//!     (never below its own memory.high). The sum of maxes may exceed the
//!     pool, but no single child can grow far enough to push any other below
//!     its guarantee, and every max follows the pool down when it shrinks.
//!     A max-only change (high unchanged) is still emitted.
const std = @import("std");

pub const policy = @import("policy.zig");
pub const sim = @import("sim.zig");
pub const Policy = policy.Policy;

const MiB: u64 = 1 << 20;
const GiB: u64 = 1 << 30;

pub const Error = error{ NotImplemented, OutOfMemory };

pub const Budget = struct {
    /// Memory for the whole pelican tree: the parent cgroup limit
    /// ([host].memory). Watermarks are fractions of this.
    memory: u64,
    high_watermark: f64 = 0.85,
    low_watermark: f64 = 0.65,
    max_active: u32 = 64,
    /// Kept out of the instance pool for the runtime itself. 0 means
    /// `memory` already excludes it.
    runtime_reserve: u64 = 0,
    /// Host CPU cores ([host].cpu). Informational for policies; 0 = unknown.
    cpu: f64 = 0,

    /// Bytes instances may be guaranteed or given as memory.high.
    pub fn pool(self: Budget) u64 {
        return self.memory -| self.runtime_reserve;
    }
    /// Integer math (memory * permille / 1000): no f64 rounding of bytes.
    pub fn highBytes(self: Budget) u64 {
        return mulPermille(self.memory, permille(self.high_watermark));
    }
    pub fn lowBytes(self: Budget) u64 {
        return mulPermille(self.memory, @min(permille(self.low_watermark), permille(self.high_watermark)));
    }
};

/// [scheduler] + [hibernation] + [instance].memory_elastic, in governor terms.
pub const Settings = struct {
    preemption: bool = true,
    memory_elastic: bool = true,
    /// [hibernation].enabled: idle/await evictions on.
    hibernation: bool = true,
    idle_timeout_ms: u64 = 15_000,
    hibernate_on_await: bool = true,
    /// Freeze idle instances (Suspend level). Off in v0.1.
    suspend_enabled: bool = false,
    suspend_after_ms: u64 = 5_000,
    /// Per instance: no limit decrease within this long of the last change,
    /// and no pressure/slot eviction within this long of admission.
    cooldown_ms: u64 = 10_000,
    /// Instance PSI some avg10 (%) at or above which it counts as busy.
    busy_psi_some: f32 = 10,
    /// Global PSI full avg10 (%) at or above which the host counts as over
    /// the high watermark.
    evict_psi_full: f32 = 20,
    /// Ignore limit changes smaller than max(deadband * old, deadband_min).
    deadband: f64 = 0.05,
    deadband_min: u64 = 4 * MiB,
    /// Fraction of the pool the elastic split leaves unallocated, so
    /// arrivals and growth fit without forcing other limits down inside
    /// their cooldown. Ignored when memory_elastic is off.
    lend_reserve: f64 = 0.10,
    /// Aging: a waiting request gains one priority step (for ordering only,
    /// never for preemption) per this much wait. 0 = off.
    aging_ms: u64 = 30_000,
    /// Backfill: while the head request is blocked, smaller later requests
    /// may pass it (without preempting anything) until the head has waited
    /// this long; then nothing passes it.
    backfill_window_ms: u64 = 60_000,
    /// Global PSI some avg10 (%) at or above which admission stops, and
    /// below which it starts again (hysteresis). Unknown (NaN) = pressure.
    admit_psi_some: f32 = 50,
    admit_psi_resume: f32 = 25,
    /// Anti-thrash: an instance evicted for pressure may not resume within
    /// this long (doubling per repeated cycle, up to 8x) unless pressure has
    /// cleared (admission open and usage under the low watermark).
    resume_backoff_ms: u64 = 30_000,
};

pub const Pressure = struct { some_avg10: f32 = 0, full_avg10: f32 = 0 };

pub const State = enum {
    /// Has a running exec.
    running,
    /// Resident, no exec.
    idle,
    /// Resident, blocked in `await`.
    awaiting,
    /// Resident but frozen (cgroup.freeze).
    frozen,
    /// Not resident: session and workspace on disk.
    evicted,
};

/// One instance as the governor sees it each tick.
pub const Instance = struct {
    id: []const u8,
    state: State = .idle,
    memory_current: u64 = 0,
    memory_peak: u64 = 0,
    memory_min: u64 = 32 * MiB,
    memory_default: u64 = 1 * GiB,
    memory_max: u64 = 4 * GiB,
    /// memory.high currently applied; 0 = unknown (the governor then uses
    /// what it last decided).
    memory_high: u64 = 0,
    /// memory.max currently applied; 0 = unknown (the governor then uses
    /// what it last decided).
    limit_max: u64 = 0,
    /// memory.stat anon: freed as soon as the process dies, so admission may
    /// count it on eviction. 0 = unknown; then reclaim counts only once a
    /// later snapshot shows it (file cache can stay charged for a while).
    memory_anon: u64 = 0,
    cpu_weight: u32 = 100,
    priority: i8 = 0,
    last_active_ms: i64 = 0,
    /// Waiting on an event (same as state == .awaiting unless running).
    awaiting: bool = false,
    psi: Pressure = .{},

    pub fn resident(self: *const Instance) bool {
        return self.state != .evicted;
    }
    pub fn isAwaiting(self: *const Instance) bool {
        return self.state == .awaiting or (self.awaiting and self.state != .running and self.state != .evicted);
    }
    /// Wants more memory than it has.
    pub fn isBusy(self: *const Instance, s: *const Settings) bool {
        if (self.state != .running) return false;
        // Unknown (NaN) pressure counts as pressure.
        if (!(self.psi.some_avg10 < s.busy_psi_some)) return true;
        return self.memory_high > 0 and self.memory_current >= self.memory_high - self.memory_high / 10;
    }
};

pub const RequestKind = enum { spawn, @"resume" };

/// A spawn or resume waiting to become resident.
pub const Request = struct {
    id: []const u8,
    kind: RequestKind = .spawn,
    memory_min: u64 = 32 * MiB,
    memory_default: u64 = 1 * GiB,
    memory_max: u64 = 4 * GiB,
    cpu_weight: u32 = 100,
    priority: i8 = 0,
    arrived_ms: i64 = 0,
};

pub const Snapshot = struct {
    now_ms: i64,
    budget: Budget,
    settings: Settings = .{},
    instances: []const Instance,
    requests: []const Request = &.{},
    /// Global (base cgroup) PSI.
    psi: Pressure = .{},
    /// memory.current of the pelican base cgroup; 0 = unknown (then the sum
    /// of instance memory.current plus the runtime reserve is used).
    base_memory_current: u64 = 0,
};

pub const Limit = struct {
    id: []const u8,
    high: u64,
    max: u64,
    /// Lowered inside its cooldown because the pool required it (lent
    /// memory reclaimed for an arrival); never set for ordinary changes.
    forced: bool = false,
};
pub const EvictReason = enum { idle_timeout, awaiting, pressure, budget, slot, preempted };
pub const Evict = struct { id: []const u8, reason: EvictReason, freed: u64 };
pub const Admit = struct { id: []const u8, kind: RequestKind, high: u64, max: u64 };
pub const QueueReason = enum {
    max_active,
    memory,
    /// Blocked behind an older request past its backfill window.
    behind,
    /// Evictions for it were issued; admitted once a snapshot shows the
    /// memory actually came back.
    reclaiming,
    /// Admission is gated by global memory pressure (PSI).
    pressure,
    /// Evicted for pressure recently; waiting out its resume backoff.
    backoff,
};
pub const Queued = struct { id: []const u8, kind: RequestKind, reason: QueueReason };
pub const RejectReason = enum {
    /// Default above the instance max (or min above max), or more than the
    /// high watermark / pool could ever hold.
    never_fits,
};
pub const Rejected = struct { id: []const u8, kind: RequestKind, reason: RejectReason };

pub const Plan = struct {
    limits: []const Limit = &.{},
    admit: []const Admit = &.{},
    queue: []const Queued = &.{},
    reject: []const Rejected = &.{},
    evict: []const Evict = &.{},
    freeze: []const []const u8 = &.{},
    /// Projected numbers after the plan is applied.
    pool: u64 = 0,
    used_before: u64 = 0,
    used_after: u64 = 0,
    /// sum(memory_min) of the resulting resident set.
    guaranteed: u64 = 0,
    /// sum(memory.high) of the resulting resident set.
    allocated: u64 = 0,
    active: u32 = 0,
    /// Running execs that may not be evicted hold guarantees above the pool;
    /// their memory.high was scaled below memory_min to keep the budget.
    overcommitted: bool = false,
    /// Unscaled sum(memory_min) minus the pool when overcommitted (0
    /// otherwise): how far guarantees could not be honoured.
    shortfall_bytes: u64 = 0,
    /// Limits lowered inside their cooldown because the pool required it.
    forced_decreases: u32 = 0,

    pub fn decisionCount(self: Plan) usize {
        return self.limits.len + self.admit.len + self.queue.len + self.reject.len + self.evict.len + self.freeze.len;
    }
};

/// Instances that can be active at once (§3): (budget - reserve) / avg.
/// capacity(6 GiB, 256 MiB, 128 MiB) == 23.
pub fn capacity(budget: u64, avg_active_mem: u64, runtime_reserve: u64) u64 {
    if (avg_active_mem == 0) return 0;
    return (budget -| runtime_reserve) / avg_active_mem;
}

/// Legacy flat view of a plan (kept for the original `tick` signature).
pub const Decision = union(enum) {
    set_memory_high: struct { id: []const u8, bytes: u64 },
    set_memory_max: struct { id: []const u8, bytes: u64 },
    evict: []const u8,
    admit: []const u8,
    queue: []const u8,
    freeze: []const u8,
};

/// Legacy per-instance input for `tick`. Prefer `Instance` + `plan`.
pub const Sample = struct {
    id: []const u8,
    memory_current: u64,
    memory_max: u64,
    psi_some_avg10: f32 = 0,
    priority: i8 = 0,
    idle_ms: u64 = 0,
};

const Memo = struct {
    gen: u64 = 0,
    high: u64 = 0,
    max: u64 = 0,
    limit_ms: ?i64 = null,
    admit_ms: ?i64 = null,
    /// Last eviction for pressure/budget/preemption, and how many such
    /// evictions came in close succession (anti-thrash backoff).
    pevict_ms: ?i64 = null,
    pcycles: u8 = 0,
};
const MemoMap = std.StringHashMapUnmanaged(Memo);

pub const Governor = struct {
    budget: Budget,
    settings: Settings = .{},
    policy: Policy = policy.fair_share,
    /// Owns the hysteresis memo. null = stateless (no cooldowns).
    gpa: ?std.mem.Allocator = null,
    memo: MemoMap = .empty,
    gen: u64 = 0,
    /// Admission gated by global PSI (hysteresis state).
    psi_gated: bool = false,

    /// Stateless governor: deadband only, no cooldown memory.
    pub fn init(budget: Budget) Governor {
        return .{ .budget = budget };
    }

    /// Stateful governor with hysteresis. Memory is bounded by the number of
    /// instances seen in the latest tick. Call `deinit`.
    pub fn initAlloc(gpa: std.mem.Allocator, budget: Budget, settings: Settings, pol: Policy) Governor {
        return .{ .budget = budget, .settings = settings, .policy = pol, .gpa = gpa };
    }

    pub fn deinit(self: *Governor) void {
        if (self.gpa) |gpa| {
            var it = self.memo.keyIterator();
            while (it.next()) |k| gpa.free(k.*);
            self.memo.deinit(gpa);
        }
        self.memo = .empty;
    }

    /// Decisions for `snap`, allocated in `arena`. Uses snap.budget and
    /// snap.settings (so a config change takes effect on the next tick) and
    /// updates `self.budget`/`self.settings` to match.
    pub fn plan(self: *Governor, arena: std.mem.Allocator, snap: Snapshot) Error!Plan {
        self.budget = snap.budget;
        self.settings = snap.settings;
        self.gen +%= 1;
        const memo: ?*MemoMap = if (self.gpa != null) &self.memo else null;
        const p = try planImpl(arena, snap, &self.policy, memo, &self.psi_gated);
        if (self.gpa) |gpa| try self.remember(gpa, snap, p);
        return p;
    }

    fn remember(self: *Governor, gpa: std.mem.Allocator, snap: Snapshot, p: Plan) Error!void {
        for (snap.instances) |*inst| (try self.memoFor(gpa, inst.id)).gen = self.gen;
        for (snap.requests) |*r| (try self.memoFor(gpa, r.id)).gen = self.gen;
        for (p.limits) |l| {
            const m = try self.memoFor(gpa, l.id);
            m.high = l.high;
            m.max = l.max;
            m.limit_ms = snap.now_ms;
            m.gen = self.gen;
        }
        for (p.admit) |a| {
            const m = try self.memoFor(gpa, a.id);
            m.admit_ms = snap.now_ms;
            m.limit_ms = snap.now_ms; // admission sets the first limit
            m.high = a.high;
            m.max = a.max;
            m.gen = self.gen;
        }
        for (p.evict) |e| {
            const m = try self.memoFor(gpa, e.id);
            switch (e.reason) {
                .pressure, .budget, .preempted => {
                    const close = if (m.pevict_ms) |t| elapsed(t, snap.now_ms) < snap.settings.resume_backoff_ms *| 16 else false;
                    m.pcycles = if (close) m.pcycles +| 1 else 1;
                    m.pevict_ms = snap.now_ms;
                },
                else => {},
            }
            m.high = 0;
            m.max = 0;
            m.limit_ms = null;
        }
        // Prune ids not seen this tick: memory stays bounded.
        var stale: std.ArrayList([]const u8) = .empty;
        defer stale.deinit(gpa);
        var it = self.memo.iterator();
        while (it.next()) |e| if (e.value_ptr.gen != self.gen) try stale.append(gpa, e.key_ptr.*);
        for (stale.items) |k| {
            _ = self.memo.remove(k);
            gpa.free(k);
        }
    }

    fn memoFor(self: *Governor, gpa: std.mem.Allocator, id: []const u8) Error!*Memo {
        const gop = try self.memo.getOrPut(gpa, id);
        if (!gop.found_existing) {
            gop.key_ptr.* = gpa.dupe(u8, id) catch |err| {
                self.memo.removeByPtr(gop.key_ptr);
                return err;
            };
            gop.value_ptr.* = .{};
        }
        return gop.value_ptr;
    }

    /// Legacy: decisions for `samples` (no requests) as a flat list.
    /// idle_ms == 0 means running.
    pub fn tick(self: *Governor, arena: std.mem.Allocator, samples: []const Sample) Error![]const Decision {
        const insts = try arena.alloc(Instance, samples.len);
        for (samples, insts) |s, *i| i.* = .{
            .id = s.id,
            .state = if (s.idle_ms == 0) .running else .idle,
            .memory_current = s.memory_current,
            .memory_peak = s.memory_current,
            .memory_default = @min(s.memory_max, 1 * GiB),
            .memory_min = @min(s.memory_max, 32 * MiB),
            .memory_max = s.memory_max,
            .priority = s.priority,
            .last_active_ms = -@as(i64, @intCast(@min(s.idle_ms, std.math.maxInt(i63)))),
            .psi = .{ .some_avg10 = s.psi_some_avg10 },
        };
        const p = try self.plan(arena, .{ .now_ms = 0, .budget = self.budget, .settings = self.settings, .instances = insts });
        var out: std.ArrayList(Decision) = .empty;
        for (p.evict) |e| try out.append(arena, .{ .evict = e.id });
        for (p.freeze) |id| try out.append(arena, .{ .freeze = id });
        for (p.limits) |l| {
            try out.append(arena, .{ .set_memory_high = .{ .id = l.id, .bytes = l.high } });
            try out.append(arena, .{ .set_memory_max = .{ .id = l.id, .bytes = l.max } });
        }
        return out.items;
    }

    /// Legacy: may a new instance of `want` bytes start now without evicting
    /// anything? (Below max_active, and usage + want under the high watermark.)
    pub fn canAdmit(self: *const Governor, want: u64, samples: []const Sample) Error!bool {
        if (samples.len >= self.budget.max_active) return false;
        var used: u64 = self.budget.runtime_reserve;
        for (samples) |s| used +|= s.memory_current;
        return used +| want <= self.budget.highBytes();
    }
};

// ---------------------------------------------------------------- core

/// A config fraction as an integer permille in [0, 1000]; NaN/negative = 0.
fn permille(f: f64) u64 {
    if (!(f > 0)) return 0;
    if (f >= 1) return 1000;
    return @intFromFloat(@round(f * 1000));
}

fn mulPermille(x: u64, pm: u64) u64 {
    return @intCast(@as(u128, x) * @min(pm, 1000) / 1000);
}

fn fracOf(x: u64, f: f64) u64 {
    return mulPermille(x, permille(f));
}

/// Sanitized [min, default, max].
const Bounds = struct {
    min: u64,
    def: u64,
    max: u64,
    fn of(min: u64, def: u64, max: u64) Bounds {
        const mx = @max(max, min);
        return .{ .min = min, .def = std.math.clamp(def, min, mx), .max = mx };
    }
};

const Work = struct {
    inst: *const Instance,
    b: Bounds,
    evict: ?EvictReason = null,
    protected: bool = false,
    prev_high: u64 = 0,
    prev_max: u64 = 0,
    limit_ms: ?i64 = null,
};

const Ctx = struct {
    snap: *const Snapshot,
    pol: *const Policy,
};

fn evictLess(c: Ctx, a: *Work, b: *Work) bool {
    return c.pol.evictBefore(c.pol.ctx, a.inst, b.inst, c.snap.now_ms);
}
fn runLess(c: Ctx, a: *Work, b: *Work) bool {
    if (a.inst.priority != b.inst.priority) return a.inst.priority < b.inst.priority;
    return c.pol.evictBefore(c.pol.ctx, a.inst, b.inst, c.snap.now_ms);
}
/// A request with its aged priority in `key` (ordering only).
const Ranked = struct { r: *const Request, key: Request };
fn admitLess(c: Ctx, a: Ranked, b: Ranked) bool {
    return c.pol.admitBefore(c.pol.ctx, &a.key, &b.key);
}

/// Priority plus one step per `aging_ms` waited, capped at maxInt(i8).
fn agedPriority(p: i8, arrived_ms: i64, now: i64, aging_ms: u64) i8 {
    if (aging_ms == 0) return p;
    const steps = @min(elapsed(arrived_ms, now) / aging_ms, 255);
    return @intCast(@min(@as(i64, p) + @as(i64, @intCast(steps)), std.math.maxInt(i8)));
}

/// Bytes an eviction frees that admission may not count yet: everything but
/// known anon (file cache can stay charged after the process is gone).
fn unverified(inst: *const Instance) u64 {
    return inst.memory_current -| @min(inst.memory_anon, inst.memory_current);
}

/// True if no amount of eviction could ever admit `r` under this budget.
fn neverFits(r: *const Request, bud: Budget, pool: u64, high_b: u64) bool {
    if (r.memory_min > r.memory_max or r.memory_default > r.memory_max) return true;
    const rb = Bounds.of(r.memory_min, r.memory_default, r.memory_max);
    return rb.min > pool or bud.runtime_reserve +| rb.def > high_b;
}

/// Eviction candidates in order, consumed by cursors.
const Cands = struct {
    passive: []*Work,
    running: []*Work,
    pi: usize = 0,
    ri: usize = 0,
};

/// Running-tier gate: preemption on and strictly lower priority.
fn mayPreempt(s: *const Settings, w: *const Work, beneficiary: i32) bool {
    return s.preemption and @as(i32, w.inst.priority) < beneficiary;
}

const Acct = struct {
    used: u64,
    /// Evicted bytes not yet seen to come back (all but known anon).
    /// Projections may count them, admission may not.
    pending: u64 = 0,
    guaranteed: u64,
    active: u32,
};

fn planImpl(arena: std.mem.Allocator, snap: Snapshot, pol: *const Policy, memo: ?*MemoMap, psi_gated: *bool) Error!Plan {
    const s = &snap.settings;
    const bud = snap.budget;
    const pool = bud.pool();
    const high_b = bud.highBytes();
    const low_b = bud.lowBytes();
    const now = snap.now_ms;
    const c: Ctx = .{ .snap = &snap, .pol = pol };

    var evicts: std.ArrayList(Evict) = .empty;
    var admits: std.ArrayList(Admit) = .empty;
    var queued: std.ArrayList(Queued) = .empty;
    var freezes: std.ArrayList([]const u8) = .empty;

    // Resident set and accounting.
    var works: std.ArrayList(Work) = .empty;
    try works.ensureTotalCapacity(arena, snap.instances.len);
    var acct: Acct = .{ .used = bud.runtime_reserve, .guaranteed = 0, .active = 0 };
    var top_running: i32 = std.math.minInt(i32);
    for (snap.instances) |*inst| {
        if (!inst.resident()) continue;
        var w: Work = .{ .inst = inst, .b = Bounds.of(inst.memory_min, inst.memory_default, inst.memory_max), .prev_high = inst.memory_high, .prev_max = inst.limit_max };
        if (memo) |m| if (m.get(inst.id)) |mm| {
            if (w.prev_high == 0) w.prev_high = mm.high;
            if (w.prev_max == 0) w.prev_max = mm.max;
            w.limit_ms = mm.limit_ms;
            if (mm.admit_ms) |t| w.protected = inCooldown(t, now, s.cooldown_ms);
        };
        acct.used +|= inst.memory_current;
        acct.guaranteed +|= w.b.min;
        acct.active += 1;
        if (inst.state == .running) top_running = @max(top_running, inst.priority);
        works.appendAssumeCapacity(w);
    }
    acct.used = @max(acct.used, snap.base_memory_current);
    const used_before = acct.used;

    const doEvict = struct {
        fn f(a: std.mem.Allocator, list: *std.ArrayList(Evict), ac: *Acct, w: *Work, why: EvictReason) Error!void {
            w.evict = why;
            ac.used -|= w.inst.memory_current;
            ac.pending +|= unverified(w.inst);
            ac.guaranteed -|= w.b.min;
            ac.active -|= 1;
            try list.append(a, .{ .id = w.inst.id, .reason = why, .freed = w.inst.memory_current });
        }
    }.f;

    // 1. Idle detection.
    if (s.hibernation) for (works.items) |*w| {
        if (w.protected or w.inst.state == .running) continue;
        if (w.inst.isAwaiting()) {
            if (s.hibernate_on_await) try doEvict(arena, &evicts, &acct, w, .awaiting);
        } else if (elapsed(w.inst.last_active_ms, now) >= s.idle_timeout_ms) {
            try doEvict(arena, &evicts, &acct, w, .idle_timeout);
        }
    };

    // Candidate lists.
    var passive: std.ArrayList(*Work) = .empty;
    var running: std.ArrayList(*Work) = .empty;
    for (works.items) |*w| {
        if (w.evict != null) continue;
        if (w.inst.state == .running) try running.append(arena, w) else try passive.append(arena, w);
    }
    std.mem.sort(*Work, passive.items, c, evictLess);
    std.mem.sort(*Work, running.items, c, runLess);
    var cands: Cands = .{ .passive = passive.items, .running = running.items };

    // Residents over max_active (the cap was lowered, or state drifted):
    // evict the excess, idle first, running only with preemption on.
    if (acct.active > bud.max_active) {
        var pass: u8 = 0;
        while (pass < 2 and acct.active > bud.max_active) : (pass += 1) {
            for (cands.passive) |w| {
                if (acct.active <= bud.max_active) break;
                if (w.evict != null or (pass == 0 and w.protected)) continue;
                try doEvict(arena, &evicts, &acct, w, .slot);
            }
            if (s.preemption) for (cands.running) |w| {
                if (acct.active <= bud.max_active) break;
                if (w.evict != null or (pass == 0 and w.protected)) continue;
                try doEvict(arena, &evicts, &acct, w, .slot);
            };
        }
    }

    // 2. Pressure / budget.
    // Pressure preempts only on behalf of a higher-priority running exec.
    // Requests get room through admission, which simulates first and only
    // evicts when the request is then admitted.
    const beneficiary = top_running;
    {
        // Unknown (NaN) pressure is treated as a spike: conservative.
        const psi_spike = !(snap.psi.full_avg10 < s.evict_psi_full);
        var target = low_b;
        if (psi_spike and acct.used <= low_b) target = acct.used -| 1; // shed one
        if (acct.used > high_b or psi_spike or acct.guaranteed > pool) {
            // Pass 0 honours cooldown protection; pass 1 only for hard limits.
            var pass: u8 = 0;
            while (pass < 2) : (pass += 1) {
                var i: usize = 0;
                while (i < cands.passive.len and (acct.used > target or acct.guaranteed > pool)) : (i += 1) {
                    const w = cands.passive[i];
                    if (w.evict != null or (pass == 0 and w.protected)) continue;
                    try doEvict(arena, &evicts, &acct, w, if (acct.guaranteed > pool) .budget else .pressure);
                }
                i = 0;
                while (i < cands.running.len and (acct.used > target or acct.guaranteed > pool)) : (i += 1) {
                    const w = cands.running[i];
                    if (w.evict != null or (pass == 0 and w.protected)) continue;
                    // Sorted by priority. Guarantees above the pool are a hard
                    // limit: with preemption on, running execs go in policy
                    // order rather than being squeezed toward an OOM kill.
                    const hard_g = acct.guaranteed > pool;
                    if (!(mayPreempt(s, w, beneficiary) or (s.preemption and hard_g))) break;
                    try doEvict(arena, &evicts, &acct, w, if (hard_g) .budget else .preempted);
                }
                const hard = acct.guaranteed > pool or acct.used > bud.memory;
                if (!hard) break;
            }
        }
    }

    // 3. Admission.
    var rejects: std.ArrayList(Rejected) = .empty;
    var ranked: std.ArrayList(Ranked) = .empty;
    try ranked.ensureTotalCapacity(arena, snap.requests.len);
    for (snap.requests) |*r| {
        if (neverFits(r, bud, pool, high_b)) {
            try rejects.append(arena, .{ .id = r.id, .kind = r.kind, .reason = .never_fits });
            continue;
        }
        var key = r.*;
        key.priority = agedPriority(r.priority, r.arrived_ms, now, s.aging_ms);
        ranked.appendAssumeCapacity(.{ .r = r, .key = key });
    }
    std.mem.sort(Ranked, ranked.items, c, admitLess);
    // PSI gate with hysteresis; unknown (NaN) counts as pressure.
    const some = snap.psi.some_avg10;
    const gated = !(some < (if (psi_gated.*) s.admit_psi_resume else s.admit_psi_some));
    psi_gated.* = gated;
    const pressure_cleared = !gated and used_before <= low_b;
    var admit_bounds: std.ArrayList(struct { r: *const Request, b: Bounds }) = .empty;
    // Wait of the first blocked request. While set and under the backfill
    // window, later requests may pass it but preempt nothing; past the
    // window nothing passes it (bounded bypass, no starvation of big ones).
    var head_wait: ?u64 = null;
    var picks: std.ArrayList(*Work) = .empty;
    for (ranked.items) |rk| {
        const r = rk.r;
        if (gated) {
            try queued.append(arena, .{ .id = r.id, .kind = r.kind, .reason = .pressure });
            continue;
        }
        if (!pressure_cleared) if (memo) |m| if (m.get(r.id)) |mm| if (mm.pevict_ms) |t| {
            const shift: u6 = @intCast(@min(mm.pcycles -| 1, 3));
            if (elapsed(t, now) < s.resume_backoff_ms *| (@as(u64, 1) << shift)) {
                try queued.append(arena, .{ .id = r.id, .kind = r.kind, .reason = .backoff });
                continue;
            }
        };
        const backfill = head_wait != null;
        if (head_wait) |hw| if (hw >= s.backfill_window_ms) {
            try queued.append(arena, .{ .id = r.id, .kind = r.kind, .reason = .behind });
            continue;
        };
        const rb = Bounds.of(r.memory_min, r.memory_default, r.memory_max);
        const want = rb.def;
        // Plan the evictions needed, commit only if they suffice.
        picks.clearRetainingCapacity();
        var sim_used = acct.used;
        var sim_pending = acct.pending;
        var sim_g = acct.guaranteed;
        var sim_active = acct.active;
        var pi = cands.pi;
        var ri = cands.ri;
        const fits = struct {
            fn f(u: u64, g: u64, a: u32, wnt: u64, rmin: u64, hb: u64, pl: u64, ma: u32) bool {
                return a < ma and u +| wnt <= hb and g +| rmin <= pl;
            }
        }.f;
        while (!fits(sim_used, sim_g, sim_active, want, rb.min, high_b, pool, bud.max_active)) {
            var pick: ?*Work = null;
            while (pi < cands.passive.len) : (pi += 1) {
                const w = cands.passive[pi];
                if (w.evict == null and !w.protected) {
                    pick = w;
                    pi += 1;
                    break;
                }
            }
            if (pick == null) while (ri < cands.running.len) : (ri += 1) {
                const w = cands.running[ri];
                if (w.evict != null or w.protected) continue;
                if (!backfill and mayPreempt(s, w, r.priority)) {
                    pick = w;
                    ri += 1;
                }
                break;
            };
            const w = pick orelse break;
            try picks.append(arena, w);
            sim_used -|= w.inst.memory_current;
            sim_pending +|= unverified(w.inst);
            sim_g -|= w.b.min;
            sim_active -|= 1;
        }
        if (fits(sim_used, sim_g, sim_active, want, rb.min, high_b, pool, bud.max_active)) {
            const slot_short = acct.active >= bud.max_active;
            for (picks.items) |w| {
                const why: EvictReason = if (w.inst.state == .running) .preempted else if (slot_short) .slot else .pressure;
                try doEvict(arena, &evicts, &acct, w, why);
            }
            cands.pi = pi;
            cands.ri = ri;
            if (fits(sim_used +| sim_pending, sim_g, sim_active, want, rb.min, high_b, pool, bud.max_active)) {
                acct.used +|= want;
                acct.guaranteed +|= rb.min;
                acct.active += 1;
                try admit_bounds.append(arena, .{ .r = r, .b = rb });
            } else {
                // Fits once the reclaim lands: hold its room this tick and
                // admit when a snapshot shows the memory back.
                acct.used +|= want;
                try queued.append(arena, .{ .id = r.id, .kind = r.kind, .reason = .reclaiming });
            }
        } else {
            const reason: QueueReason = if (sim_active >= bud.max_active) .max_active else .memory;
            try queued.append(arena, .{ .id = r.id, .kind = r.kind, .reason = reason });
            if (head_wait == null) head_wait = elapsed(r.arrived_ms, now);
        }
    }

    // 4. Suspend.
    if (s.suspend_enabled) for (works.items) |*w| {
        if (w.evict != null or w.inst.state != .idle or w.inst.isAwaiting()) continue;
        if (elapsed(w.inst.last_active_ms, now) >= s.suspend_after_ms) try freezes.append(arena, w.inst.id);
    };

    // 5. Elastic split over survivors + admitted.
    var n: usize = admit_bounds.items.len;
    for (works.items) |*w| {
        if (w.evict == null) n += 1;
    }
    const A = struct { id: []const u8, b: Bounds, cur: u64 = 0, want: u64, weight: u64, busy: bool, alloc: u64 = 0, prev: u64 = 0, prev_max: u64 = 0, limit_ms: ?i64 = null, admitted: bool = false };
    const items = try arena.alloc(A, n);
    {
        var k: usize = 0;
        for (works.items) |*w| {
            if (w.evict != null) continue;
            const d = if (s.memory_elastic) pol.demand(pol.ctx, w.inst, s) else w.b.def;
            items[k] = .{ .id = w.inst.id, .b = w.b, .cur = w.inst.memory_current, .want = std.math.clamp(d, w.b.min, w.b.max), .weight = @max(1, pol.weight(pol.ctx, w.inst)), .busy = s.memory_elastic and w.inst.isBusy(s), .prev = w.prev_high, .prev_max = w.prev_max, .limit_ms = w.limit_ms };
            k += 1;
        }
        for (admit_bounds.items) |ab| {
            const as_inst: Instance = .{ .id = ab.r.id, .state = .running, .memory_min = ab.b.min, .memory_default = ab.b.def, .memory_max = ab.b.max, .cpu_weight = ab.r.cpu_weight, .priority = ab.r.priority };
            items[k] = .{ .id = ab.r.id, .b = ab.b, .want = ab.b.def, .weight = @max(1, pol.weight(pol.ctx, &as_inst)), .busy = false, .admitted = true };
            k += 1;
        }
    }
    var guaranteed: u64 = 0;
    for (items) |*it| guaranteed +|= it.b.min;
    // Only possible when running execs that may not be evicted (preemption
    // off, or protected) alone exceed the pool: memory.high is scaled below
    // the guarantees so the kernel throttles and reclaims, memory.max stays
    // at or above current usage (no OOM kill), and the plan reports the
    // unscaled total plus the shortfall.
    const unscaled_guaranteed = guaranteed;
    const overcommitted = guaranteed > pool;
    for (items) |*it| {
        it.alloc = if (overcommitted) @intCast(@as(u128, it.b.min) * pool / guaranteed) else it.b.min;
    }
    if (overcommitted) for (items) |*it| {
        it.b.min = it.alloc;
        it.want = @max(it.want, it.alloc);
    };
    guaranteed = 0;
    for (items) |it| guaranteed +|= it.b.min;
    var remaining = pool -| guaranteed;
    {
        const caps = try arena.alloc(u64, n);
        const ws = try arena.alloc(u64, n);
        const got = try arena.alloc(u64, n);
        for (items, caps, ws) |it, *cp, *wt| {
            cp.* = it.want - it.b.min;
            wt.* = it.weight;
        }
        // Hold back a slice of the pool (elastic only): arrivals and growth
        // take it first, so kept limits rarely have to be forced down.
        const keep = if (s.memory_elastic) @min(remaining, fracOf(pool, std.math.clamp(s.lend_reserve, 0, 1))) else 0;
        remaining -= try waterFill(arena, remaining - keep, caps, ws, got);
        for (items, got) |*it, g| it.alloc +|= g;
        if (s.memory_elastic and remaining > keep) {
            // Lend leftover headroom to busy instances, up to their max.
            for (items, caps) |it, *cp| cp.* = if (it.busy) it.b.max - it.alloc else 0;
            remaining -= try waterFill(arena, remaining - keep, caps, ws, got);
            for (items, got) |*it, g| it.alloc +|= g;
        }
    }

    // 6. Hysteresis. Keep the old value inside the deadband, keep old values
    // during the cooldown (busy instances may still grow), then make the
    // total fit the pool: first trim increases back toward their old value,
    // and only then release kept decreases. Kept values win over growth, so
    // limits do not bounce back down within the cooldown.
    var limits: std.ArrayList(Limit) = .empty;
    {
        const final = try arena.alloc(u64, n);
        const kept_dec = try arena.alloc(bool, n);
        const floor = try arena.alloc(u64, n);
        const was_forced = try arena.alloc(bool, n);
        @memset(was_forced, false);
        var total: u64 = 0;
        var forced: u32 = 0;
        for (items, final, kept_dec, floor) |it, *f, *kd, *fl| {
            f.* = it.alloc;
            kd.* = false;
            const prev = it.prev;
            const valid = prev != 0 and prev >= it.b.min and prev <= it.b.max;
            fl.* = if (valid) @min(it.alloc, prev) else it.alloc;
            if (valid) {
                const band = @max(fracOf(prev, s.deadband), s.deadband_min);
                const cooling = inCooldown(it.limit_ms, now, s.cooldown_ms);
                if (it.alloc >= prev) {
                    if (it.alloc - prev <= band or (cooling and !it.busy)) f.* = prev;
                    // An increase may be trimmed back down to prev.
                    fl.* = @max(it.b.min, prev);
                } else if (prev - it.alloc <= band or cooling) {
                    f.* = prev;
                    kd.* = true;
                }
            } else if (it.admitted or prev == 0) {
                fl.* = it.b.min;
            }
            fl.* = @min(fl.*, f.*);
            total +|= f.*;
        }
        if (total > pool) {
            var over = total - pool;
            // Trim growth (and new arrivals down to their min).
            var trimmable: u64 = 0;
            for (final, floor, kept_dec) |f, fl, kd| {
                if (!kd) trimmable +|= f - fl;
            }
            if (trimmable > 0) {
                const need = @min(over, trimmable);
                var cut_total: u64 = 0;
                for (final, floor, kept_dec) |*f, fl, kd| {
                    if (kd or f.* == fl) continue;
                    const room = f.* - fl;
                    const cut = @min(room, @as(u64, @intCast((@as(u128, need) * room + trimmable - 1) / trimmable)));
                    f.* -= cut;
                    cut_total +|= cut;
                }
                over -|= cut_total;
            }
            // Still over: give up kept decreases.
            for (items, final, kept_dec, was_forced) |it, *f, kd, *wf| {
                if (over == 0) break;
                if (!kd) continue;
                const back = @min(over, f.* - it.alloc);
                f.* -= back;
                over -= back;
                if (back > 0) {
                    forced += 1;
                    wf.* = true;
                }
            }
            std.debug.assert(over == 0);
        }
        var allocated: u64 = 0;
        for (items, final, was_forced) |it, f, wf| {
            allocated +|= f;
            if (it.admitted) continue;
            const mx = @max(it.cur, ceiling(it.b, f, guaranteed, pool));
            if (f != it.prev or mx != it.prev_max) try limits.append(arena, .{ .id = it.id, .high = f, .max = mx, .forced = wf });
        }
        for (admit_bounds.items) |ab| {
            for (items, final) |it, f| if (it.admitted and it.id.ptr == ab.r.id.ptr) {
                try admits.append(arena, .{ .id = ab.r.id, .kind = ab.r.kind, .high = f, .max = ceiling(it.b, f, guaranteed, pool) });
                break;
            };
        }
        return .{
            .limits = limits.items,
            .admit = admits.items,
            .queue = queued.items,
            .reject = rejects.items,
            .evict = evicts.items,
            .freeze = freezes.items,
            .pool = pool,
            .used_before = used_before,
            .used_after = acct.used,
            .guaranteed = unscaled_guaranteed,
            .shortfall_bytes = unscaled_guaranteed -| pool,
            .allocated = allocated,
            .active = acct.active,
            .overcommitted = overcommitted,
            .forced_decreases = forced,
        };
    }
}

/// memory.max for one resident: its own max, but never so high that it could
/// eat into the other residents' guarantees (sum_min includes its own min),
/// and never below the memory.high it is given. Callers also keep it at or
/// above current usage: lowering max under usage is an OOM kill, which only
/// eviction (preemption) may cause.
fn ceiling(b: Bounds, high: u64, sum_min: u64, pool: u64) u64 {
    const others = sum_min -| b.min;
    return @max(high, @min(b.max, pool -| others));
}

fn inCooldown(t: ?i64, now: i64, cooldown_ms: u64) bool {
    const last = t orelse return false;
    return elapsed(last, now) < cooldown_ms;
}

/// Milliseconds from `then` to `now`, saturating; 0 if `then` is in the future.
fn elapsed(then: i64, now: i64) u64 {
    const d = now -| then;
    return if (d <= 0) 0 else @intCast(d);
}

/// Weighted max-min fair split of `total` with per-item caps. Writes each
/// share to `out`; returns bytes handed out (<= total, <= sum(caps)).
fn waterFill(arena: std.mem.Allocator, total: u64, caps: []const u64, weights: []const u64, out: []u64) Error!u64 {
    @memset(out, 0);
    const idx = try arena.alloc(u32, caps.len);
    var m: usize = 0;
    var wsum: u128 = 0;
    for (caps, 0..) |cp, i| if (cp > 0) {
        idx[m] = @intCast(i);
        m += 1;
        wsum += weights[i];
    };
    const order = idx[0..m];
    const Cmp = struct {
        caps: []const u64,
        ws: []const u64,
        fn less(self: @This(), a: u32, b: u32) bool {
            // caps[a]/ws[a] < caps[b]/ws[b]
            return @as(u128, self.caps[a]) * self.ws[b] < @as(u128, self.caps[b]) * self.ws[a];
        }
    };
    std.mem.sort(u32, order, Cmp{ .caps = caps, .ws = weights }, Cmp.less);
    var rem: u64 = total;
    var given: u64 = 0;
    for (order, 0..) |i, pos| {
        if (wsum == 0 or rem == 0) break;
        const share: u64 = @intCast(@as(u128, rem) * weights[i] / wsum);
        if (caps[i] <= share) {
            out[i] = caps[i];
            rem -= caps[i];
            given += caps[i];
            wsum -= weights[i];
        } else {
            // Nobody left is capped: split proportionally and stop.
            const ws_left = wsum;
            const rem_left = rem;
            for (order[pos..]) |j| {
                const sh: u64 = @intCast(@as(u128, rem_left) * weights[j] / ws_left);
                out[j] = @min(sh, caps[j]);
                rem -= out[j];
                given += out[j];
            }
            break;
        }
    }
    return given;
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("governor_test.zig");
    _ = @import("bench.zig");
}

test "capacity reproduces the §3 worked example" {
    try std.testing.expectEqual(@as(u64, 23), capacity(6 * GiB, 256 * MiB, 128 * MiB));
    try std.testing.expectEqual(@as(u64, 0), capacity(6 * GiB, 0, 0));
    try std.testing.expectEqual(@as(u64, 0), capacity(64 * MiB, 256 * MiB, 128 * MiB));
}

test "waterFill: weighted, capped, never over total" {
    const a = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    var out: [3]u64 = undefined;
    // caps 10, 100, 100; weights 1,1,2; total 100 -> 10, 30, 60
    const g = try waterFill(arena.allocator(), 100, &.{ 10, 100, 100 }, &.{ 1, 1, 2 }, &out);
    try std.testing.expectEqual(@as(u64, 10), out[0]);
    try std.testing.expectEqual(@as(u64, 30), out[1]);
    try std.testing.expectEqual(@as(u64, 60), out[2]);
    try std.testing.expectEqual(@as(u64, 100), g);
    // total more than caps -> exactly caps
    const g2 = try waterFill(arena.allocator(), 1000, &.{ 10, 0, 20 }, &.{ 1, 1, 1 }, &out);
    try std.testing.expectEqual(@as(u64, 30), g2);
    try std.testing.expectEqual(@as(u64, 0), out[1]);
}
