//! Simulated workload for the governor: N instances that wake, run, grow,
//! await and go idle, with periodic pressure spikes and concurrent bursts.
//! The world applies each Plan the way the daemon would (evict, limits in
//! order, admits, parent limits) and models the kernel:
//!   - usage = anon + charged file cache (both count toward memory.current);
//!   - memory.high throttles: usage overshoots it by a seeded random amount
//!     (exponential, mean overshoot_mean, capped at 1/4), and a lowered high
//!     is reclaimed over several ticks, not at once;
//!   - at memory.max the instance reclaims down to it; scripted "leaky"
//!     instances grow unreclaimable anon, and once that exceeds memory.max
//!     the instance is OOM-killed (oom.group: the whole instance, alone);
//!   - the parent (Plan.parent.max) reclaims evicted file cache, then
//!     instance file cache, then OOM-kills one whole instance;
//!   - every OOM kill bumps that instance's memory.events oom_kill; the
//!     governor must account each one (Stats.oom_accounted);
//!   - an eviction frees anon at once but leaves file cache charged, which
//!     drains over a few ticks (seen only through the parent reading);
//!   - every request's wait is tracked; waiting starve_ticks is starvation;
//!   - evict(pressure/budget/slot/preempted/shrink) -> resume cycles are
//!     counted per instance;
//!   - every admit creates a new cgroup: a new generation (Instance.
//!     cgroup_gen) whose memory.events oom_kill restarts at 0;
//!   - teardown can be asynchronous (teardown_ticks): a victim stays
//!     resident, charged and capped (its memory.max counts toward the strict
//!     total) until the teardown completes;
//!   - the parent charge can be read only every parent_every ticks;
//!   - each admitted request's wait (resume latency) is recorded.
//! It checks the safety invariants every tick. Used by tests and bench.zig.
const std = @import("std");
const gov = @import("root.zig");

pub const QueueReason = gov.QueueReason;
const MiB: u64 = 1 << 20;
const GiB: u64 = 1 << 30;

pub const Options = struct {
    instances: u32 = 1000,
    seed: u64 = 0x5a11,
    tick_ms: i64 = 1000,
    budget: gov.Budget = .{ .memory = 6 * GiB, .runtime_reserve = 128 * MiB, .max_active = 64 },
    settings: gov.Settings = .{},
    /// Per tick, chance an evicted instance asks to resume.
    p_wake: f64 = 0.01,
    /// Per tick, chance an idle resident instance starts an exec.
    p_exec: f64 = 0.05,
    /// Per tick, chance a running exec finishes (then idle or awaiting).
    p_finish: f64 = 0.15,
    p_await: f64 = 0.3,
    /// Spike every N ticks for `spike_len` ticks (0 = never): running
    /// targets grow 4x faster, and `burst_wake` of the evicted instances ask
    /// to resume at the same tick (a concurrent burst).
    spike_every: u32 = 50,
    spike_len: u32 = 5,
    burst_wake: f64 = 0.05,
    /// Mean memory.high overshoot as a fraction of high (exponential).
    overshoot_mean: f64 = 1.0 / 32.0,
    /// Fraction of instances whose running execs leak unreclaimable anon
    /// at `leak_per_tick` (scripted reclaim failure).
    p_leaky: f64 = 0,
    leak_per_tick: u64 = 48 * MiB,
    /// Fraction of instances whose default is `big_default` (large requests).
    p_big: f64 = 0,
    big_default: u64 = 1536 * MiB,
    /// A request waiting this many ticks counts as starved.
    starve_ticks: u64 = 300,
    /// Report memory.stat anon in the snapshot (else 0 = unknown).
    report_anon: bool = true,
    /// Report Instance.cgroup_gen (else 0 = unknown).
    report_gens: bool = true,
    /// Snapshots after an eviction in which the victim still shows resident
    /// (teardown in progress); 0 = gone by the next snapshot.
    teardown_ticks: u32 = 0,
    /// Read the parent charge every N ticks (1 = every tick, 0 = never).
    parent_every: u32 = 1,
    /// When above burst_wake, each burst wakes a fraction drawn uniformly
    /// from [burst_wake, burst_wake_max].
    burst_wake_max: f64 = 0,
};

pub const Stats = struct {
    ticks: u64 = 0,
    decisions: u64 = 0,
    limits: u64 = 0,
    evictions: u64 = 0,
    admits: u64 = 0,
    queued: u64 = 0,
    /// Queue entries by QueueReason.
    queued_by: [std.meta.fields(gov.QueueReason).len]u64 = @splat(0),
    preempted: u64 = 0,
    /// Invariant violations; tests require 0.
    over_budget: u64 = 0,
    out_of_bounds: u64 = 0,
    over_active: u64 = 0,
    running_evicted_without_preemption: u64 = 0,
    /// strict: ticks where sum(memory.max) of the applied world exceeded
    /// pool - parent_reserve (checked after every limit, in plan order).
    strict_over: u64 = 0,
    max_active_seen: u32 = 0,
    max_allocated: u128 = 0,
    /// Unforced limit decreases that reversed an increase within the
    /// cooldown. Tests require 0.
    flaps: u64 = 0,
    /// Lent memory reclaimed inside a cooldown for arrivals (by design).
    forced_decreases: u64 = 0,
    /// Kernel OOM kills: an instance at its own memory.max, or the parent.
    child_ooms: u64 = 0,
    parent_ooms: u64 = 0,
    /// Instances killed per OOM event (oom.group): must always be 1.
    multi_kill_events: u64 = 0,
    /// OOM kills the governor reported (Plan.oom_kills). Must equal
    /// child_ooms + parent_ooms.
    oom_accounted: u64 = 0,
    /// Requests that waited starve_ticks or more.
    starved: u64 = 0,
    max_wait_ticks: u64 = 0,
    rejected: u64 = 0,
    rejected_starved: u64 = 0,
    /// Ticks with a staged parent shrink pending / blocked.
    shrink_pending_ticks: u64 = 0,
    shrink_blocked_ticks: u64 = 0,
    /// evict -> resume cycles: most for one instance, and in total.
    max_cycles: u32 = 0,
    cycles: u64 = 0,
    /// Peak real usage of the tree (reserve + instances + evicted residue).
    peak_usage: u64 = 0,
    /// Wake requests made (bursts included).
    requests: u64 = 0,

    pub fn ooms(self: Stats) u64 {
        return self.child_ooms + self.parent_ooms;
    }
    pub fn unaccountedOoms(self: Stats) u64 {
        return self.ooms() - @min(self.ooms(), self.oom_accounted) + (self.oom_accounted -| self.ooms());
    }
    /// starved_timeout rejections per thousand settled requests (admitted
    /// or rejected).
    pub fn starvedPermille(self: Stats) u64 {
        const settled = self.admits + self.rejected;
        if (settled == 0) return 0;
        return self.rejected_starved * 1000 / settled;
    }
};

const Sim = struct {
    inst: gov.Instance,
    id_buf: [16]u8 = undefined,
    /// What the workload would use if unconstrained.
    target: u64 = 0,
    pending: bool = false,
    arrived_ms: i64 = 0,
    last_dir: i2 = 0,
    last_change_ms: i64 = std.math.minInt(i64) / 2,
    /// File cache still charged after an eviction.
    residue: u64 = 0,
    starved: bool = false,
    leaky: bool = false,
    /// Unreclaimable anon of a leaky exec.
    pinned: u64 = 0,
    /// OOM-killed, waiting for the governor to evict it.
    dead: bool = false,
    /// Last eviction was for pressure/budget/slot/preempted/shrink.
    pevicted: bool = false,
    cycles: u32 = 0,
    /// Cgroup generation: bumped by every (re)creation (admit).
    gen: u64 = 0,
    /// Ticks until an issued eviction completes (0 = none in progress).
    teardown_left: u32 = 0,
};

/// Usage after one tick of a workload that wants `want` under memory.high
/// `high` (0 = none) with this tick's overshoot `over`: growth stops a
/// little above high (throttling), and a high lowered under usage is
/// reclaimed over several ticks.
fn kernelUsage(cur: u64, want: u64, high: u64, over: u64) u64 {
    const cap = if (high > 0) high +| over else std.math.maxInt(u64);
    if (want <= cap) return want;
    if (cur <= cap) return cap;
    return @max(cap, cur - (cur - cap) / 2);
}

pub const World = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    prng: std.Random.DefaultPrng,
    sims: []Sim,
    governor: gov.Governor,
    now_ms: i64 = 0,
    stats: Stats = .{},
    /// The parent cgroup's memory.max as last applied from Plan.parent
    /// (0 = not yet).
    parent_limit: u64 = 0,
    spike_left: u32 = 0,
    /// Scratch, reused per tick.
    insts: std.ArrayList(gov.Instance) = .empty,
    reqs: std.ArrayList(gov.Request) = .empty,
    index: std.StringHashMapUnmanaged(u32) = .empty,
    /// Wait in ticks of every admitted request (resume latency).
    latencies: std.ArrayList(u32) = .empty,

    pub fn init(gpa: std.mem.Allocator, opts: Options) !World {
        const sims = try gpa.alloc(Sim, opts.instances);
        errdefer gpa.free(sims);
        var w: World = .{
            .gpa = gpa,
            .opts = opts,
            .prng = .init(opts.seed),
            .sims = sims,
            .governor = .initAlloc(gpa, opts.budget, opts.settings, gov.policy.fair_share),
        };
        const r = w.prng.random();
        for (sims, 0..) |*s, i| {
            s.* = .{ .inst = undefined };
            const id = std.fmt.bufPrint(&s.id_buf, "i{d:0>5}", .{i}) catch unreachable;
            const big = r.float(f64) < opts.p_big;
            s.inst = .{
                .id = id,
                .state = .evicted,
                .memory_min = 32 * MiB,
                .memory_default = if (big) opts.big_default else 256 * MiB,
                .memory_max = 4 * GiB,
                .cpu_weight = if (i % 10 == 0) 300 else 100,
                .priority = @intCast(@as(i32, @intCast(i % 7)) - 3),
            };
            s.leaky = r.float(f64) < opts.p_leaky;
            s.target = (64 + r.uintLessThan(u64, 256)) * MiB;
        }
        errdefer w.governor.deinit();
        for (sims, 0..) |*s, i| try w.index.put(gpa, s.inst.id, @intCast(i));
        return w;
    }

    pub fn deinit(self: *World) void {
        self.governor.deinit();
        self.insts.deinit(self.gpa);
        self.reqs.deinit(self.gpa);
        self.index.deinit(self.gpa);
        self.latencies.deinit(self.gpa);
        self.gpa.free(self.sims);
    }

    fn overshoot(self: *World, high: u64) u64 {
        const e = self.prng.random().floatExp(f64) * self.opts.overshoot_mean;
        const f = std.math.clamp(e, 0, 0.25);
        return @intFromFloat(@as(f64, @floatFromInt(high)) * f);
    }

    fn workload(self: *World) void {
        const r = self.prng.random();
        const o = &self.opts;
        const spike_start = o.spike_every > 0 and self.stats.ticks % o.spike_every == 0 and self.stats.ticks > 0;
        if (spike_start) self.spike_left = o.spike_len;
        const spiking = self.spike_left > 0;
        const burst = if (o.burst_wake_max > o.burst_wake) o.burst_wake + r.float(f64) * (o.burst_wake_max - o.burst_wake) else o.burst_wake;
        for (self.sims) |*s| {
            const i = &s.inst;
            if (s.teardown_left > 0) {
                // Being torn down: no workload; charged and capped until done.
                s.teardown_left -= 1;
                if (s.teardown_left == 0) self.finishEvict(s);
                continue;
            }
            if (s.dead) continue;
            switch (i.state) {
                .evicted => if (!s.pending and (r.float(f64) < o.p_wake or (spike_start and r.float(f64) < burst))) {
                    s.pending = true;
                    s.arrived_ms = self.now_ms;
                    self.stats.requests += 1;
                },
                .idle, .frozen => if (r.float(f64) < o.p_exec) {
                    i.state = .running;
                    i.last_active_ms = self.now_ms;
                },
                .awaiting => if (r.float(f64) < o.p_exec) {
                    i.state = .running;
                    i.awaiting = false;
                    i.last_active_ms = self.now_ms;
                },
                .running => {
                    i.last_active_ms = self.now_ms;
                    if (r.float(f64) < o.p_finish) {
                        s.pinned = 0; // the exec ends, its leak with it
                        if (r.float(f64) < o.p_await) {
                            i.state = .awaiting;
                            i.awaiting = true;
                        } else i.state = .idle;
                    } else {
                        // Random walk, bigger during spikes.
                        const inc = (r.uintLessThan(u64, 64) + 1) * MiB;
                        if (spiking) s.target +|= inc * 4 else if (r.boolean()) {
                            s.target +|= inc;
                        } else s.target = @max(32 * MiB, s.target -| inc);
                        s.target = @min(s.target, i.memory_max / 10 * 9);
                        if (s.leaky) s.pinned +|= o.leak_per_tick;
                    }
                },
            }
            // File cache left by an eviction drains over a few ticks.
            s.residue -|= @max(s.residue / 2, 8 * MiB);
            if (i.state == .evicted) {
                i.memory_current = 0;
                continue;
            }
            const want = if (i.state == .running) s.target else s.target / 4;
            var cur = kernelUsage(i.memory_current, want, i.memory_high, self.overshoot(i.memory_high));
            cur = @max(cur, s.pinned); // unreclaimable: throttling cannot shrink it
            const max = if (i.limit_max > 0) i.limit_max else i.memory_max;
            if (cur > max) {
                if (s.pinned > max) {
                    // Reclaim failed at memory.max: memcg OOM, whole group.
                    self.stats.child_ooms += 1;
                    self.kill(s);
                    continue;
                }
                cur = max; // reclaimed at the hard cap
            }
            i.memory_current = cur;
            // Anon = the unreclaimable part plus 3/4 of the rest; the rest is
            // charged file cache (counts toward usage, reclaimable).
            const anon = @max(s.pinned, cur / 4 * 3);
            i.memory_anon = if (o.report_anon) anon else 0;
            i.memory_peak = @max(i.memory_peak, cur);
            i.psi = if (i.state == .running and want > cur) .{ .some_avg10 = 40, .full_avg10 = 5 } else .{};
        }
        if (self.spike_left > 0) self.spike_left -= 1;
        self.parentLimit();
    }

    fn charged(self: *const World) u64 {
        var total: u64 = 0;
        for (self.sims) |*s| total +|= s.inst.memory_current +| s.residue;
        return total;
    }

    /// The parent cgroup at Plan.parent.max: reclaim evicted file cache,
    /// then instance file cache, then OOM-kill one whole instance (the
    /// largest) per event while still over.
    fn parentLimit(self: *World) void {
        while (true) {
            var total = self.charged();
            const lim = if (self.parent_limit > 0) self.parent_limit else std.math.maxInt(u64);
            if (total <= lim) {
                self.stats.peak_usage = @max(self.stats.peak_usage, total +| self.opts.budget.runtime_reserve);
                return;
            }
            var over = total - lim;
            for (self.sims) |*s| {
                const take = @min(over, s.residue);
                s.residue -= take;
                over -= take;
            }
            for (self.sims) |*s| {
                if (over == 0) break;
                const file = s.inst.memory_current -| @max(s.pinned, s.inst.memory_current / 4 * 3);
                const take = @min(over, file);
                s.inst.memory_current -= take;
                over -= take;
            }
            if (over == 0) return;
            total = self.charged();
            var big: ?*Sim = null;
            for (self.sims) |*s| if (s.inst.state != .evicted and !s.dead and (big == null or s.inst.memory_current > big.?.inst.memory_current)) {
                big = s;
            };
            const victim = big orelse return;
            self.stats.parent_ooms += 1;
            self.kill(victim); // exactly one instance per event (oom.group)
        }
    }

    /// OOM kill with memory.oom.group = 1: every process of the instance
    /// dies, its anon is freed, file cache stays charged; memory.events
    /// oom_kill rises. The governor must notice and evict it.
    fn kill(self: *World, s: *Sim) void {
        _ = self;
        s.residue +|= s.inst.memory_current -| @max(s.pinned, s.inst.memory_current / 4 * 3);
        s.inst.oom_kill += 1;
        s.dead = true;
        s.pinned = 0;
        s.inst.state = .idle;
        s.inst.awaiting = false;
        s.inst.memory_current = 0;
        s.inst.memory_anon = 0;
        s.inst.memory_peak = 0;
        s.inst.psi = .{};
    }

    /// One tick: workload, snapshot, plan, apply, check.
    pub fn step(self: *World, arena: std.mem.Allocator) !gov.Plan {
        self.workload();
        self.insts.clearRetainingCapacity();
        self.reqs.clearRetainingCapacity();
        const parent_cur = self.charged();
        for (self.sims) |*s| {
            var gi = s.inst;
            gi.cgroup_gen = if (self.opts.report_gens) s.gen else 0;
            try self.insts.append(self.gpa, gi);
            if (s.pending) {
                const waited: u64 = @intCast(@divTrunc(self.now_ms - s.arrived_ms, self.opts.tick_ms));
                self.stats.max_wait_ticks = @max(self.stats.max_wait_ticks, waited);
                if (waited >= self.opts.starve_ticks and !s.starved) {
                    s.starved = true;
                    self.stats.starved += 1;
                }
            }
            if (s.pending) try self.reqs.append(self.gpa, .{
                .id = s.inst.id,
                .kind = .@"resume",
                .memory_min = s.inst.memory_min,
                .memory_default = s.inst.memory_default,
                .memory_max = s.inst.memory_max,
                .cpu_weight = s.inst.cpu_weight,
                .priority = s.inst.priority,
                .arrived_ms = s.arrived_ms,
            });
        }
        const snap: gov.Snapshot = .{
            .now_ms = self.now_ms,
            .budget = self.opts.budget,
            .settings = self.opts.settings,
            .instances = self.insts.items,
            .requests = self.reqs.items,
            .psi = if (self.spike_left > 0) .{ .some_avg10 = 60, .full_avg10 = 30 } else .{},
            .base_memory_current = self.opts.budget.runtime_reserve +| parent_cur,
            .parent_memory_current = if (self.opts.parent_every > 0 and self.stats.ticks % self.opts.parent_every == 0) parent_cur else null,
            .parent_memory_max = self.parent_limit,
        };
        const p = try self.governor.plan(arena, snap);
        try self.apply(p);
        self.now_ms += self.opts.tick_ms;
        return p;
    }

    fn sim(self: *World, id: []const u8) *Sim {
        return &self.sims[self.index.get(id).?];
    }

    fn strictCap(self: *const World) u64 {
        return self.opts.budget.pool() -| self.opts.settings.parent_reserve;
    }

    fn sumMax(self: *const World) u128 {
        var sum: u128 = 0;
        for (self.sims) |*s| if (s.inst.state != .evicted) {
            sum += s.inst.limit_max;
        };
        return sum;
    }

    /// The teardown completes: anon dies with the process, file cache stays
    /// charged a while, the cgroup (and its memory.max) is gone.
    fn finishEvict(self: *World, s: *Sim) void {
        _ = self;
        s.residue +|= s.inst.memory_current -| s.inst.memory_anon;
        s.dead = false;
        s.pinned = 0;
        s.inst.memory_anon = 0;
        s.inst.state = .evicted;
        s.inst.awaiting = false;
        s.inst.memory_current = 0;
        s.inst.memory_high = 0;
        s.inst.limit_max = 0;
        s.inst.memory_peak = 0;
        s.last_dir = 0;
    }

    fn apply(self: *World, p: gov.Plan) !void {
        const st = &self.stats;
        const strict = self.opts.settings.hard_limit_mode == .strict;
        st.ticks += 1;
        st.decisions += p.decisionCount();
        st.limits += p.limits.len;
        st.evictions += p.evict.len;
        st.admits += p.admit.len;
        st.queued += p.queue.len;
        for (p.queue) |q| st.queued_by[@intFromEnum(q.reason)] += 1;
        st.forced_decreases += p.forced_decreases;
        st.oom_accounted += p.oom_kills.len;
        if (p.pending_parent_max > 0) st.shrink_pending_ticks += 1;
        if (p.shrink_blocked) st.shrink_blocked_ticks += 1;
        for (p.evict) |e| {
            const s = self.sim(e.id);
            switch (e.reason) {
                .preempted => st.preempted += 1,
                else => {},
            }
            switch (e.reason) {
                .pressure, .budget, .slot, .preempted, .shrink => s.pevicted = true,
                else => s.pevicted = false,
            }
            if (s.teardown_left > 0 or s.inst.state == .evicted) continue; // already going
            if (s.inst.state == .running and !self.opts.settings.preemption) st.running_evicted_without_preemption += 1;
            if (self.opts.teardown_ticks > 0) {
                s.teardown_left = self.opts.teardown_ticks + 1; // resident in that many snapshots
            } else self.finishEvict(s);
        }
        for (p.freeze) |id| self.sim(id).inst.state = .frozen;
        var strict_bad = false;
        for (p.limits) |l| {
            const s = self.sim(l.id);
            s.inst.limit_max = l.max;
            if (strict and self.sumMax() > self.strictCap()) strict_bad = true;
            if (l.high == s.inst.memory_high) continue; // max-only change
            const dir: i2 = if (l.high > s.inst.memory_high) 1 else -1;
            if (!l.forced and s.inst.memory_high != 0 and s.last_dir != 0 and dir != s.last_dir and
                self.now_ms - s.last_change_ms < @as(i64, @intCast(self.opts.settings.cooldown_ms)) and dir == -1)
                st.flaps += 1;
            s.last_dir = dir;
            s.last_change_ms = self.now_ms;
            s.inst.memory_high = l.high;
        }
        for (p.reject) |r| {
            const s = self.sim(r.id);
            s.pending = false;
            s.starved = false;
            st.rejected += 1;
            if (r.reason == .starved_timeout) st.rejected_starved += 1;
        }
        for (p.admit) |a| {
            const s = self.sim(a.id);
            try self.latencies.append(self.gpa, @intCast(@min(@divTrunc(self.now_ms - s.arrived_ms, self.opts.tick_ms), std.math.maxInt(u32))));
            s.pending = false;
            s.starved = false;
            // A new cgroup: new generation, memory.events counters at 0.
            s.gen += 1;
            s.inst.oom_kill = 0;
            if (s.pevicted) {
                s.cycles += 1;
                st.cycles += 1;
                st.max_cycles = @max(st.max_cycles, s.cycles);
                s.pevicted = false;
            }
            s.inst.state = .running;
            s.inst.memory_high = a.high;
            s.inst.limit_max = a.max;
            s.inst.last_active_ms = self.now_ms;
            s.last_dir = 1;
            s.last_change_ms = self.now_ms;
            s.target = (64 + self.prng.random().uintLessThan(u64, 192)) * MiB;
            if (strict and self.sumMax() > self.strictCap()) strict_bad = true;
        }
        if (strict_bad) st.strict_over += 1;
        self.parent_limit = p.parent.max;
        // Invariants over the applied world.
        var sum_high: u128 = 0;
        var active: u32 = 0;
        for (self.sims) |*s| {
            if (s.inst.state == .evicted) continue;
            // A slot (and, strict, a memory.max) stays taken through the
            // teardown; its memory.high no longer matters (its processes
            // are being killed), so it is out of the split.
            active += 1;
            if (s.teardown_left > 0) continue;
            sum_high += s.inst.memory_high;
            const lo = if (p.overcommitted) 0 else s.inst.memory_min;
            if (!s.dead and (s.inst.memory_high < lo or s.inst.memory_high > s.inst.memory_max)) st.out_of_bounds += 1;
        }
        if (sum_high > self.opts.budget.pool()) st.over_budget += 1;
        if (active > self.opts.budget.max_active and p.slot_shortfall == 0) st.over_active += 1;
        st.max_active_seen = @max(st.max_active_seen, active);
        st.max_allocated = @max(st.max_allocated, sum_high);
    }

    pub fn run(self: *World, ticks: u64) !void {
        var arena: std.heap.ArenaAllocator = .init(self.gpa);
        defer arena.deinit();
        var i: u64 = 0;
        while (i < ticks) : (i += 1) {
            _ = try self.step(arena.allocator());
            _ = arena.reset(.retain_capacity);
        }
    }

    /// p-th percentile (0..100) of the recorded resume latencies, in ticks.
    pub fn latencyPercentile(self: *const World, p: u32) !u32 {
        if (self.latencies.items.len == 0) return 0;
        const tmp = try self.gpa.dupe(u32, self.latencies.items);
        defer self.gpa.free(tmp);
        std.mem.sort(u32, tmp, {}, std.sort.asc(u32));
        const idx = @min(tmp.len - 1, (tmp.len * @min(p, 100)) / 100);
        return tmp[idx];
    }

    pub fn residentCount(self: *const World) u32 {
        var n: u32 = 0;
        for (self.sims) |*s| n += @intFromBool(s.inst.state != .evicted);
        return n;
    }
};

/// Named scenarios shared by the tests, bench.zig and the e2e script.
pub const Scenario = enum {
    /// Overcommit hard limits, bursts, random overshoot, leaky execs.
    overcommit,
    /// Same workload, strict hard limits.
    strict,
    /// Execs never finish, preemption off, no head timeout: requests starve.
    starve,
    /// The starving workload with a head timeout: rejected, never starved.
    starve_timeout,
    /// VPS-shaped: 8 GiB pool, 20 active slots, ~2,000 hibernated agents,
    /// wake bursts of 5-10% every 5 minutes, config defaults (backfill 60 s,
    /// head timeout 180 s, preemption off, 30 s backoff, 3 calm ticks),
    /// teardown taking a tick and the parent read every other tick.
    vps,
};

pub fn scenario(sc: Scenario, instances: u32, starve_ticks: u64) Options {
    var o: Options = .{ .instances = instances, .starve_ticks = starve_ticks };
    o.settings.head_timeout_ms = 40_000;
    switch (sc) {
        .overcommit, .strict => {
            o.p_leaky = 0.02;
            o.leak_per_tick = 512 * MiB; // hits a 4 GiB max within ~8 ticks of running
            o.p_big = 0.05;
            o.burst_wake = 0.1;
            o.overshoot_mean = 1.0 / 16.0;
            if (sc == .strict) o.settings.hard_limit_mode = .strict;
        },
        .starve, .starve_timeout => {
            o.p_finish = 0;
            o.p_big = 0.2;
            o.settings.preemption = false;
            o.settings.head_timeout_ms = if (sc == .starve) 0 else 20_000;
        },
        .vps => {
            o.budget = .{ .memory = 8 * GiB + 256 * MiB, .runtime_reserve = 256 * MiB, .max_active = 20 };
            o.settings = .{
                .preemption = false,
                .backfill_window_ms = 60_000,
                .head_timeout_ms = 180_000,
                .resume_backoff_ms = 30_000,
                .resume_calm_ticks = 3,
            };
            o.p_wake = 0.0002; // ~0.4 wakes/s between bursts
            o.spike_every = 300;
            o.spike_len = 5;
            o.burst_wake = 0.05;
            o.burst_wake_max = 0.10;
            o.p_big = 0.05;
            o.teardown_ticks = 1;
            o.parent_every = 2;
        },
    }
    return o;
}

pub fn expectSafe(st: Stats) !void {
    const t = std.testing;
    try t.expectEqual(@as(u64, 0), st.over_budget);
    try t.expectEqual(@as(u64, 0), st.out_of_bounds);
    try t.expectEqual(@as(u64, 0), st.over_active);
    try t.expectEqual(@as(u64, 0), st.running_evicted_without_preemption);
    try t.expectEqual(@as(u64, 0), st.strict_over);
    try t.expectEqual(@as(u64, 0), st.multi_kill_events);
    try t.expectEqual(st.ooms(), st.oom_accounted);
}

fn expectClean(st: Stats) !void {
    try expectSafe(st);
    try std.testing.expectEqual(@as(u64, 0), st.ooms());
    try std.testing.expectEqual(@as(u64, 0), st.starved);
}

test "sim kernel model: throttled overshoot, gradual reclaim" {
    const t = std.testing;
    try t.expectEqual(@as(u64, 100 * MiB), kernelUsage(0, 100 * MiB, 0, 0));
    try t.expectEqual(@as(u64, 264 * MiB), kernelUsage(200 * MiB, 400 * MiB, 256 * MiB, 8 * MiB));
    // high lowered from 1 GiB to 256 MiB: halfway there after one tick.
    try t.expectEqual(@as(u64, 644 * MiB), kernelUsage(1024 * MiB, 1024 * MiB, 256 * MiB, 8 * MiB));
}

test "sim: overshoot is seeded and random, not a fixed fraction" {
    var w = try World.init(std.testing.allocator, .{ .instances = 1 });
    defer w.deinit();
    var lo: u64 = std.math.maxInt(u64);
    var hi: u64 = 0;
    for (0..200) |_| {
        const o = w.overshoot(1 * GiB);
        lo = @min(lo, o);
        hi = @max(hi, o);
        try std.testing.expect(o <= GiB / 4);
    }
    try std.testing.expect(hi > lo + 32 * MiB);
}

test "sim: 1,000 instances with pressure spikes and bursts never overrun the budget" {
    var w = try World.init(std.testing.allocator, .{});
    defer w.deinit();
    try w.run(600);
    const st = w.stats;
    try expectClean(st);
    try std.testing.expect(st.admits > 100);
    try std.testing.expect(st.evictions > 100);
    try std.testing.expect(st.max_active_seen <= 64);
    try std.testing.expect(st.max_allocated <= w.opts.budget.pool());
    try std.testing.expectEqual(@as(u64, 0), st.flaps);
    try std.testing.expect(st.forced_decreases * 20 < st.limits);
}

test "sim: preemption off never evicts a running exec" {
    var w = try World.init(std.testing.allocator, .{ .seed = 7, .settings = .{ .preemption = false } });
    defer w.deinit();
    try w.run(400);
    try expectClean(w.stats);
    try std.testing.expectEqual(@as(u64, 0), w.stats.preempted);
}

test "sim: steady workload settles (no limit churn)" {
    var w = try World.init(std.testing.allocator, .{ .seed = 3, .spike_every = 0, .overshoot_mean = 0 });
    defer w.deinit();
    try w.run(200);
    w.opts.p_wake = 0;
    w.opts.p_exec = 0;
    w.opts.p_finish = 0;
    for (w.sims) |*s| s.pending = false;
    for (w.sims) |*s| if (s.inst.state == .running) {
        s.inst.state = .idle;
    };
    w.opts.settings.hibernation = false;
    try w.run(30); // settle past the cooldown
    const before = w.stats.limits;
    try w.run(50);
    try expectClean(w.stats);
    try std.testing.expectEqual(before, w.stats.limits);
}

test "sim: budget shrink mid-run is staged and stays safe" {
    var w = try World.init(std.testing.allocator, .{ .seed = 11, .spike_every = 0 });
    defer w.deinit();
    try w.run(200);
    const was = w.residentCount();
    try std.testing.expect(was > 5);
    const old_parent = w.parent_limit;
    w.opts.budget.memory = 2 * GiB;
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const p = try w.step(arena.allocator());
    try expectClean(w.stats);
    try std.testing.expect(p.evict.len > 0);
    try std.testing.expect(p.allocated <= p.pool);
    // The parent max is not cut under the charge: staged.
    if (p.pending_parent_max > 0) try std.testing.expectEqual(old_parent, p.parent.max);
    try w.run(100);
    try expectClean(w.stats);
    try std.testing.expectEqual(w.opts.budget.pool(), w.parent_limit);
}

test "sim: budget shrink with preemption off throttles, never OOM-kills" {
    var w = try World.init(std.testing.allocator, .{ .seed = 13, .spike_every = 0, .settings = .{ .preemption = false } });
    defer w.deinit();
    try w.run(200);
    w.opts.budget.memory = 2 * GiB;
    try w.run(100);
    try expectClean(w.stats);
    try std.testing.expectEqual(@as(u64, 0), w.stats.preempted);
}

test "sim: overcommit with leaky execs: every OOM kill is one instance and accounted" {
    var w = try World.init(std.testing.allocator, scenario(.overcommit, 1000, 300));
    defer w.deinit();
    try w.run(600);
    try expectSafe(w.stats);
    try std.testing.expect(w.stats.ooms() > 0); // the scripted failures happened
    try std.testing.expect(w.stats.max_cycles <= 10);
}

test "sim: strict hard limits: zero parent OOMs, sum(max) never over the cap" {
    var w = try World.init(std.testing.allocator, scenario(.strict, 1000, 300));
    defer w.deinit();
    try w.run(600);
    try expectSafe(w.stats);
    try std.testing.expectEqual(@as(u64, 0), w.stats.parent_ooms);
    try std.testing.expectEqual(@as(u64, 0), w.stats.strict_over);
}

test "sim: starvation threshold is reached without a head timeout, never with one" {
    var a = try World.init(std.testing.allocator, scenario(.starve, 300, 60));
    defer a.deinit();
    try a.run(200);
    try expectSafe(a.stats);
    try std.testing.expect(a.stats.starved > 0);
    var b = try World.init(std.testing.allocator, scenario(.starve_timeout, 300, 60));
    defer b.deinit();
    try b.run(200);
    try expectSafe(b.stats);
    try std.testing.expectEqual(@as(u64, 0), b.stats.starved);
    try std.testing.expect(b.stats.rejected_starved > 0);
}

test "sim: strict caps hold through asynchronous teardown and sparse parent readings" {
    var o = scenario(.strict, 1000, 300);
    o.teardown_ticks = 2;
    o.parent_every = 3;
    var w = try World.init(std.testing.allocator, o);
    defer w.deinit();
    try w.run(600);
    try expectSafe(w.stats);
    try std.testing.expectEqual(@as(u64, 0), w.stats.parent_ooms);
    try std.testing.expect(w.stats.ooms() > 0); // kills in recreated cgroups, all accounted
}

test "sim: VPS shape (8 GiB, 20 slots, 2,000 hibernated, 5-10% wake bursts, config defaults)" {
    var w = try World.init(std.testing.allocator, scenario(.vps, 2000, 300));
    defer w.deinit();
    try w.run(1800); // 30 min, 5 bursts of 100-200 wakes
    const st = w.stats;
    try expectSafe(st);
    try std.testing.expect(st.requests > 500);
    try std.testing.expect(st.max_active_seen <= 20);
    // starved_timeout under 5% of settled requests, nobody past the
    // starvation threshold, resume latency bounded (1 tick = 1 s).
    try std.testing.expect(st.starvedPermille() < 50);
    try std.testing.expectEqual(@as(u64, 0), st.starved);
    try std.testing.expect(try w.latencyPercentile(50) <= 60);
    try std.testing.expect(try w.latencyPercentile(99) <= 240);
}

// ---- turn admission (card a2-admit) -----------------------------------------
//
// Per-turn exec agents (ADR 0001): N logical agents think, then ask for a
// turn. Turns are admitted through governor.admit (K, PSI gate, memory
// reservation, fair queue) as the daemon's server pumps them. The world
// models one box: a turn waits `stream_s` on the LLM, then burns `cpu_s`
// CPU-s; CPUs are shared, so with more CPU demand than CPUs every turn
// slows and cpu.pressure "some" rises (avg10 smoothed). Memory: m per live
// turn plus a base; over the pool, memory.pressure rises. Checks every
// step: live <= K, queue <= max_queued_turns.

const admit = gov.admit;

pub const TurnOptions = struct {
    agents: u32 = 1500,
    seed: u64 = 0xA2AD,
    /// Simulation step (ms).
    step_ms: u64 = 100,
    cpus: f64 = 2,
    pool: u64 = 1536 * MiB,
    /// Share of agents that are claude.
    claude_share: f64 = 0.5,
    /// Mean think time between an agent's turns (s, exponential).
    think_s: f64 = 40 * 60,
    /// What a turn really costs (the learner starts from the priors).
    cpu_s: [2]f64 = .{ 2.8, 1.5 },
    mem: [2]u64 = .{ 120 * MiB, 35 * MiB },
    /// LLM wait per turn before its CPU work (s): 8 + ~2-3 CPU-s gives the
    /// spike's ~11-14 s turns.
    stream_s: f64 = 8,
    cfg: admit.Config = .{},
    /// Memory used besides live turns (daemon, page cache).
    base_mem: u64 = 100 * MiB,
};

pub const TurnStats = struct {
    finished: u64 = 0,
    refused_full: u64 = 0,
    max_live: u32 = 0,
    max_queue: usize = 0,
    /// live > K seen (never allowed).
    over_k: u64 = 0,
    /// Steps with memory over the pool (thrash).
    over_pool_ticks: u64 = 0,
    /// Max cpu.pressure avg10 seen (%).
    max_cpu_psi: f32 = 0,
    wait_ms_max: u64 = 0,
    wait_ms_sum: u64 = 0,
    last_k: u32 = 0,
    learned_c_us: [2]u64 = .{ 0, 0 },
    learned_m: [2]u64 = .{ 0, 0 },
};

pub const TurnWorld = struct {
    const Agent = struct { kind: admit.Kind, next_ms: u64, live: bool = false, queued: bool = false };
    const Live = struct { agent: u32, cpu_left: f64, stream_left: f64, cpu_used: f64, started_ms: u64, stall_s: f64 = 0 };
    const Q = admit.Queue(u32);

    gpa: std.mem.Allocator,
    o: TurnOptions,
    prng: std.Random.DefaultPrng,
    agents: []Agent,
    names: [][]u8,
    live: std.ArrayList(Live) = .empty,
    q: Q = .{},
    learner: admit.Learner = .{},
    gate: admit.Gate = .{},
    now_ms: u64 = 0,
    cpu_psi: f32 = 0,
    mem_psi: f32 = 0,
    stats: TurnStats = .{},

    pub fn init(gpa: std.mem.Allocator, o: TurnOptions) !TurnWorld {
        var w: TurnWorld = .{ .gpa = gpa, .o = o, .prng = .init(o.seed), .agents = try gpa.alloc(Agent, o.agents), .names = try gpa.alloc([]u8, o.agents) };
        const r = w.prng.random();
        for (w.agents, w.names, 0..) |*a, *n, i| {
            a.* = .{ .kind = if (r.float(f64) < o.claude_share) .claude else .codex, .next_ms = w.think(r) };
            n.* = try std.fmt.allocPrint(gpa, "agent-{d:0>5}", .{i});
        }
        return w;
    }

    pub fn deinit(w: *TurnWorld) void {
        for (w.names) |n| w.gpa.free(n);
        w.gpa.free(w.names);
        w.gpa.free(w.agents);
        w.live.deinit(w.gpa);
        w.q.deinit(w.gpa);
    }

    fn think(w: *TurnWorld, r: std.Random) u64 {
        return w.now_ms + @as(u64, @intFromFloat(r.floatExp(f64) * w.o.think_s * 1000));
    }

    fn busy(w: *const TurnWorld, inst: []const u8) bool {
        const i = std.fmt.parseInt(usize, inst["agent-".len..], 10) catch return true;
        return w.agents[i].live;
    }

    fn memUsed(w: *const TurnWorld) u64 {
        var m = w.o.base_mem;
        for (w.live.items) |l| m += w.o.mem[@intFromEnum(w.agents[l.agent].kind)];
        return m;
    }

    pub fn step(w: *TurnWorld, arena: std.mem.Allocator) !void {
        const dt = @as(f64, @floatFromInt(w.o.step_ms)) / 1000;
        const r = w.prng.random();
        // 1. Arrivals.
        for (w.agents, 0..) |*a, i| if (!a.live and !a.queued and a.next_ms <= w.now_ms) {
            _ = w.q.push(w.gpa, w.o.cfg.max_queued_turns, w.names[i], @intCast(w.now_ms), @intCast(i)) catch |e| switch (e) {
                error.Full => {
                    w.stats.refused_full += 1;
                    a.next_ms = w.think(r);
                    continue;
                },
                else => return e,
            };
            a.queued = true;
        };
        // 2. Progress: CPU shared by the turns that still need it.
        var demand: f64 = 0;
        for (w.live.items) |l| demand += if (l.stream_left <= 0 and l.cpu_left > 0) 1 else 0;
        const share = if (demand > w.o.cpus) w.o.cpus / demand else 1;
        var i: usize = 0;
        while (i < w.live.items.len) {
            const l = &w.live.items[i];
            // Stream first, then the tool run and exit (CPU).
            if (l.stream_left > 0) {
                l.stream_left = @max(0, l.stream_left - dt);
            } else if (l.cpu_left > 0) {
                const d = @min(l.cpu_left, share * dt);
                l.cpu_left -= d;
                l.cpu_used += d;
                l.stall_s += dt * (1 - share);
            }
            if (l.cpu_left <= 0 and l.stream_left <= 0) {
                const a = &w.agents[l.agent];
                w.learner.observe(w.o.cfg, .{ .kind = a.kind, .cpu_usec = @intFromFloat(l.cpu_used * 1e6), .peak = w.o.mem[@intFromEnum(a.kind)], .wall_ms = w.now_ms - l.started_ms, .stall_ms = @intFromFloat(l.stall_s * 1000) });
                a.live = false;
                a.next_ms = w.think(r);
                w.stats.finished += 1;
                _ = w.live.swapRemove(i);
                continue;
            }
            i += 1;
        }
        // 3. PSI (avg10 ~ EWMA over 10 s of the instantaneous stall share).
        const inst_cpu: f32 = if (demand > w.o.cpus) @floatCast(100 * (1 - w.o.cpus / demand)) else 0;
        const used = w.memUsed();
        const inst_mem: f32 = if (used > w.o.pool) 100 else 0;
        if (used > w.o.pool) w.stats.over_pool_ticks += 1;
        const alpha: f32 = @floatCast(dt / 10);
        w.cpu_psi += (inst_cpu - w.cpu_psi) * alpha;
        w.mem_psi += (inst_mem - w.mem_psi) * alpha;
        w.stats.max_cpu_psi = @max(w.stats.max_cpu_psi, w.cpu_psi);
        // 4. Admission, as the server pumps it.
        var outstanding: u64 = 0;
        for (w.live.items) |l| {
            // A turn's memory arrives over its first 2 s.
            const k = w.agents[l.agent].kind;
            const age = w.now_ms - l.started_ms;
            if (age < 2000) outstanding += w.learner.mLive(w.o.cfg, k) * (2000 - age) / 2000;
        }
        var in: admit.Inputs = .{ .pool = w.o.pool, .high = w.o.pool / 100 * 85, .used = used, .outstanding = outstanding, .cpus = w.o.cpus, .cpu_psi = w.cpu_psi, .mem_psi = w.mem_psi, .live = @intCast(w.live.items.len) };
        w.gate.update(w.o.cfg, in);
        while (w.q.count() > 0) {
            const lim = admit.limit(w.o.cfg, &w.learner, in);
            w.stats.last_k = lim.k;
            const idx = (try w.q.pick(arena, w, busy)) orelse break;
            const ai = w.q.items.items[idx].payload;
            if (w.gate.decide(w.o.cfg, &w.learner, lim, in, w.agents[ai].kind) != .admit) break;
            const e = w.q.take(idx);
            const a = &w.agents[e.payload];
            a.queued = false;
            a.live = true;
            const wait = w.now_ms - @as(u64, @intCast(e.arrived_ms));
            w.stats.wait_ms_max = @max(w.stats.wait_ms_max, wait);
            w.stats.wait_ms_sum += wait;
            const k = @intFromEnum(a.kind);
            try w.live.append(w.gpa, .{ .agent = e.payload, .cpu_left = w.o.cpu_s[k], .stream_left = w.o.stream_s, .cpu_used = 0, .started_ms = w.now_ms });
            in.live += 1;
            in.outstanding += w.learner.mLive(w.o.cfg, a.kind);
            if (in.live > lim.k) w.stats.over_k += 1;
        }
        w.stats.max_live = @max(w.stats.max_live, @as(u32, @intCast(w.live.items.len)));
        w.stats.max_queue = @max(w.stats.max_queue, w.q.count());
        w.stats.learned_c_us = w.learner.c_turn_us;
        w.stats.learned_m = .{ w.learner.mLive(w.o.cfg, .claude), w.learner.mLive(w.o.cfg, .codex) };
        w.now_ms += w.o.step_ms;
    }

    pub fn run(w: *TurnWorld, seconds: u64) !void {
        var arena: std.heap.ArenaAllocator = .init(w.gpa);
        defer arena.deinit();
        const steps = seconds * 1000 / w.o.step_ms;
        for (0..steps) |_| {
            _ = arena.reset(.retain_capacity);
            try w.step(arena.allocator());
        }
    }
};

test "turn sim: 1,500 agents on the spike box (2 CPU, 1.5 GiB): CPU binds, no thrash, waits bounded" {
    var w = try TurnWorld.init(std.testing.allocator, .{});
    defer w.deinit();
    try w.run(15 * 60);
    const s = w.stats;
    try std.testing.expectEqual(@as(u64, 0), s.over_k);
    try std.testing.expectEqual(@as(u64, 0), s.over_pool_ticks);
    try std.testing.expect(s.finished > 400);
    // CPU-bound K near the ADR's 12-14, never the memory bound (~18).
    try std.testing.expect(s.max_live <= 16);
    try std.testing.expect(s.last_k >= 7 and s.last_k <= 16);
    // The PSI gate keeps the cpu stall near its threshold, not runaway.
    // (avg10 lags, so it overshoots the 40% gate a little.)
    try std.testing.expect(s.max_cpu_psi < 70);
    // Mean queue wait well under a turn's length at this load (ADR spike:
    // p50 0.05 s, p95 14.6 s); bursts bounded.
    try std.testing.expect(s.wait_ms_sum / s.finished < 30_000);
    try std.testing.expect(s.wait_ms_max < 180_000);
}

test "turn sim: learning converges to the real per-turn costs" {
    // Real turns cost more CPU than the priors (claude 4 s, codex 2 s).
    var w = try TurnWorld.init(std.testing.allocator, .{ .agents = 400, .think_s = 120, .cpus = 4, .pool = 4 * GiB, .cpu_s = .{ 4, 2 } });
    defer w.deinit();
    try w.run(10 * 60);
    const s = w.stats;
    try std.testing.expect(s.finished > 200);
    try std.testing.expect(s.learned_c_us[0] > 3_600_000 and s.learned_c_us[0] < 4_400_000);
    try std.testing.expect(s.learned_c_us[1] > 1_800_000 and s.learned_c_us[1] < 2_200_000);
    try std.testing.expect(s.learned_m[0] > 115 * MiB and s.learned_m[0] < 125 * MiB);
    try std.testing.expectEqual(@as(u64, 0), s.over_k);
}

test "turn sim: memory-bound box (8 CPU, 600 MiB) holds turns on memory, never over the pool" {
    var w = try TurnWorld.init(std.testing.allocator, .{ .agents = 600, .think_s = 60, .cpus = 8, .pool = 600 * MiB, .claude_share = 1 });
    defer w.deinit();
    try w.run(5 * 60);
    const s = w.stats;
    try std.testing.expectEqual(@as(u64, 0), s.over_pool_ticks);
    try std.testing.expect(s.max_live <= 4); // (600 - 100) MiB / 120 MiB
    try std.testing.expect(s.finished > 50);
}

test "turn sim: the queue is bounded; past it turns are refused" {
    var cfg: admit.Config = .{};
    cfg.max_queued_turns = 50;
    cfg.max_live_turns = 2;
    var w = try TurnWorld.init(std.testing.allocator, .{ .agents = 1000, .think_s = 30, .cfg = cfg });
    defer w.deinit();
    try w.run(120);
    const s = w.stats;
    try std.testing.expect(s.max_queue <= 50);
    try std.testing.expect(s.refused_full > 0);
    try std.testing.expect(s.max_live <= 2);
    try std.testing.expectEqual(@as(u64, 0), s.over_k);
}
