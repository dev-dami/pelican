//! Simulated workload for the governor: N instances that wake, run, grow,
//! await and go idle, with periodic pressure spikes. The world applies each
//! Plan the way the daemon would and models the kernel:
//!   - memory.high throttles: usage may overshoot it a little (1/32), and a
//!     lowered high is reclaimed over several ticks, not at once;
//!   - usage above memory.max is an OOM kill (a violation);
//!   - the parent (budget.memory) reclaims file cache, then OOM-kills;
//!   - an eviction frees anon at once but leaves file cache charged, which
//!     drains over a few ticks (seen only through base memory.current);
//!   - every request's wait is tracked; waiting starve_ticks is starvation.
//! It checks the safety invariants every tick. Used by tests and bench.zig.
const std = @import("std");
const gov = @import("root.zig");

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
    /// Spike every N ticks for `spike_len` ticks (0 = never).
    spike_every: u32 = 50,
    spike_len: u32 = 5,
    /// A request waiting this many ticks counts as starved (a violation).
    starve_ticks: u64 = 300,
    /// Report memory.stat anon in the snapshot (else 0 = unknown).
    report_anon: bool = true,
};

pub const Stats = struct {
    ticks: u64 = 0,
    decisions: u64 = 0,
    limits: u64 = 0,
    evictions: u64 = 0,
    admits: u64 = 0,
    queued: u64 = 0,
    preempted: u64 = 0,
    /// Invariant violations; tests require 0.
    over_budget: u64 = 0,
    out_of_bounds: u64 = 0,
    over_active: u64 = 0,
    running_evicted_without_preemption: u64 = 0,
    max_active_seen: u32 = 0,
    max_allocated: u64 = 0,
    /// Unforced limit decreases that reversed an increase within the
    /// cooldown. Tests require 0.
    flaps: u64 = 0,
    /// Lent memory reclaimed inside a cooldown for arrivals (by design).
    forced_decreases: u64 = 0,
    /// Kernel OOM kills (instance memory.max or the parent). Tests require 0.
    ooms: u64 = 0,
    /// Requests that waited starve_ticks or more. Tests require 0.
    starved: u64 = 0,
    max_wait_ticks: u64 = 0,
    rejected: u64 = 0,
    /// Peak real usage of the tree (reserve + instances + evicted residue).
    peak_usage: u64 = 0,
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
};

/// Usage after one tick of a workload that wants `want` under memory.high
/// `high` (0 = none): growth stops a little above high (throttling), and a
/// high lowered under usage is reclaimed over several ticks.
fn kernelUsage(cur: u64, want: u64, high: u64) u64 {
    const cap = if (high > 0) high +| high / 32 else std.math.maxInt(u64);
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
    /// The parent cgroup's memory.max as the daemon applies it: raised at
    /// once when the budget grows, lowered to a smaller budget only once the
    /// plan has brought usage under it (writing it below usage would OOM).
    parent_limit: u64 = 0,
    spike_left: u32 = 0,
    /// Scratch, reused per tick.
    insts: std.ArrayList(gov.Instance) = .empty,
    reqs: std.ArrayList(gov.Request) = .empty,
    index: std.StringHashMapUnmanaged(u32) = .empty,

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
            s.inst = .{
                .id = id,
                .state = .evicted,
                .memory_min = 32 * MiB,
                .memory_default = 256 * MiB,
                .memory_max = 4 * GiB,
                .cpu_weight = if (i % 10 == 0) 300 else 100,
                .priority = @intCast(@as(i32, @intCast(i % 7)) - 3),
            };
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
        self.gpa.free(self.sims);
    }

    fn workload(self: *World) void {
        const r = self.prng.random();
        const o = &self.opts;
        if (o.spike_every > 0 and self.stats.ticks % o.spike_every == 0 and self.stats.ticks > 0) self.spike_left = o.spike_len;
        const spiking = self.spike_left > 0;
        for (self.sims) |*s| {
            const i = &s.inst;
            switch (i.state) {
                .evicted => if (!s.pending and r.float(f64) < o.p_wake) {
                    s.pending = true;
                    s.arrived_ms = self.now_ms;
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
                    }
                },
            }
            // File cache left by an eviction drains over a few ticks.
            s.residue -|= @max(s.residue / 2, 8 * MiB);
            if (i.state == .evicted) {
                i.memory_current = 0;
            } else {
                const want = if (i.state == .running) s.target else s.target / 4;
                i.memory_current = kernelUsage(i.memory_current, want, i.memory_high);
                const max = if (i.limit_max > 0) i.limit_max else i.memory_max;
                if (i.memory_current > max) {
                    self.stats.ooms += 1;
                    self.kill(s);
                    continue;
                }
                i.memory_anon = if (o.report_anon) i.memory_current / 4 * 3 else 0;
                i.memory_peak = @max(i.memory_peak, i.memory_current);
                i.psi = if (i.state == .running and want > i.memory_current) .{ .some_avg10 = 40, .full_avg10 = 5 } else .{};
            }
        }
        if (self.spike_left > 0) self.spike_left -= 1;
        self.parentLimit();
    }

    /// The parent cgroup (budget.memory): reclaim evicted file cache first,
    /// then OOM-kill the largest instance while still over.
    fn parentLimit(self: *World) void {
        while (true) {
            var total: u64 = self.opts.budget.runtime_reserve;
            for (self.sims) |*s| total +|= s.inst.memory_current +| s.residue;
            self.stats.peak_usage = @max(self.stats.peak_usage, total);
            const lim = @max(self.opts.budget.memory, self.parent_limit);
            if (total <= lim) return;
            var over = total - lim;
            for (self.sims) |*s| {
                const take = @min(over, s.residue);
                s.residue -= take;
                over -= take;
            }
            if (over == 0) return;
            var big: ?*Sim = null;
            for (self.sims) |*s| if (s.inst.state != .evicted and (big == null or s.inst.memory_current > big.?.inst.memory_current)) {
                big = s;
            };
            self.stats.ooms += 1;
            self.kill(big orelse return);
        }
    }

    /// OOM kill: the exec dies, the instance drops out (its session is
    /// lost: that is why it is a violation).
    fn kill(self: *World, s: *Sim) void {
        _ = self;
        s.residue +|= s.inst.memory_current / 4;
        s.inst.state = .evicted;
        s.inst.awaiting = false;
        s.inst.memory_current = 0;
        s.inst.memory_anon = 0;
        s.inst.memory_high = 0;
        s.inst.limit_max = 0;
        s.inst.memory_peak = 0;
    }

    /// One tick: workload, snapshot, plan, apply, check.
    pub fn step(self: *World, arena: std.mem.Allocator) !gov.Plan {
        self.workload();
        self.insts.clearRetainingCapacity();
        self.reqs.clearRetainingCapacity();
        var base: u64 = self.opts.budget.runtime_reserve;
        for (self.sims) |*s| {
            try self.insts.append(self.gpa, s.inst);
            base += s.inst.memory_current + s.residue;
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
            .base_memory_current = base,
        };
        const p = try self.governor.plan(arena, snap);
        try self.apply(p);
        self.now_ms += self.opts.tick_ms;
        return p;
    }

    fn sim(self: *World, id: []const u8) *Sim {
        return &self.sims[self.index.get(id).?];
    }

    fn apply(self: *World, p: gov.Plan) !void {
        const st = &self.stats;
        st.ticks += 1;
        st.decisions += p.decisionCount();
        st.limits += p.limits.len;
        st.evictions += p.evict.len;
        st.admits += p.admit.len;
        st.queued += p.queue.len;
        st.forced_decreases += p.forced_decreases;
        for (p.evict) |e| {
            const s = self.sim(e.id);
            if (e.reason == .preempted) st.preempted += 1;
            if (s.inst.state == .running and !self.opts.settings.preemption) st.running_evicted_without_preemption += 1;
            // Anon dies with the process; file cache stays charged a while.
            s.residue +|= s.inst.memory_current -| s.inst.memory_anon;
            s.inst.memory_anon = 0;
            s.inst.state = .evicted;
            s.inst.awaiting = false;
            s.inst.memory_current = 0;
            s.inst.memory_high = 0;
            s.inst.limit_max = 0;
            s.inst.memory_peak = 0;
            s.last_dir = 0;
        }
        for (p.freeze) |id| self.sim(id).inst.state = .frozen;
        for (p.limits) |l| {
            const s = self.sim(l.id);
            s.inst.limit_max = l.max;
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
        }
        for (p.admit) |a| {
            const s = self.sim(a.id);
            s.pending = false;
            s.starved = false;
            s.inst.state = .running;
            s.inst.memory_high = a.high;
            s.inst.limit_max = a.max;
            s.inst.last_active_ms = self.now_ms;
            s.last_dir = 1;
            s.last_change_ms = self.now_ms;
            s.target = (64 + self.prng.random().uintLessThan(u64, 192)) * MiB;
        }
        // The daemon lowers the parent limit toward the budget, never below
        // what is still charged.
        var charged: u64 = self.opts.budget.runtime_reserve;
        for (self.sims) |*s| charged +|= s.inst.memory_current +| s.residue;
        if (charged <= self.opts.budget.memory) self.parent_limit = self.opts.budget.memory;
        // Invariants over the applied world.
        var sum_high: u64 = 0;
        var active: u32 = 0;
        for (self.sims) |*s| {
            if (s.inst.state == .evicted) continue;
            active += 1;
            sum_high += s.inst.memory_high;
            const lo = if (p.overcommitted) 0 else s.inst.memory_min;
            if (s.inst.memory_high < lo or s.inst.memory_high > s.inst.memory_max) st.out_of_bounds += 1;
        }
        if (sum_high > self.opts.budget.pool()) st.over_budget += 1;
        if (active > self.opts.budget.max_active) st.over_active += 1;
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

    pub fn residentCount(self: *const World) u32 {
        var n: u32 = 0;
        for (self.sims) |*s| n += @intFromBool(s.inst.state != .evicted);
        return n;
    }
};

fn expectClean(st: Stats) !void {
    const t = std.testing;
    errdefer std.log.err("stats: {any}", .{st});
    try t.expectEqual(@as(u64, 0), st.over_budget);
    try t.expectEqual(@as(u64, 0), st.out_of_bounds);
    try t.expectEqual(@as(u64, 0), st.over_active);
    try t.expectEqual(@as(u64, 0), st.running_evicted_without_preemption);
    try t.expectEqual(@as(u64, 0), st.ooms);
    try t.expectEqual(@as(u64, 0), st.starved);
}

test "sim kernel model: throttled overshoot, gradual reclaim" {
    const t = std.testing;
    try t.expectEqual(@as(u64, 100 * MiB), kernelUsage(0, 100 * MiB, 0));
    try t.expectEqual(@as(u64, 264 * MiB), kernelUsage(200 * MiB, 400 * MiB, 256 * MiB));
    // high lowered from 1 GiB to 256 MiB: halfway there after one tick.
    try t.expectEqual(@as(u64, 644 * MiB), kernelUsage(1024 * MiB, 1024 * MiB, 256 * MiB));
}

test "sim: 1,000 instances with pressure spikes never overrun the budget" {
    var w = try World.init(std.testing.allocator, .{});
    defer w.deinit();
    try w.run(600);
    const st = w.stats;
    try expectClean(st);
    try std.testing.expect(st.admits > 100);
    try std.testing.expect(st.evictions > 100);
    try std.testing.expect(st.max_active_seen <= 64);
    try std.testing.expect(st.max_allocated <= w.opts.budget.pool());
    // Hysteresis: no unforced reversal inside the cooldown, and forced
    // reclaims stay a small fraction of limit decisions.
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
    var w = try World.init(std.testing.allocator, .{ .seed = 3, .spike_every = 0 });
    defer w.deinit();
    try w.run(200);
    // Freeze the workload: nothing wakes, starts, finishes or grows.
    w.opts.p_wake = 0;
    w.opts.p_exec = 0;
    w.opts.p_finish = 0;
    for (w.sims) |*s| s.pending = false;
    // Running targets random-walk every tick; park them as idle residents
    // so usage is constant.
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

test "sim: budget shrink mid-run evicts down to the new watermark, safely" {
    var w = try World.init(std.testing.allocator, .{ .seed = 11, .spike_every = 0 });
    defer w.deinit();
    try w.run(200);
    const was = w.residentCount();
    try std.testing.expect(was > 5);
    w.opts.budget.memory = 2 * GiB;
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const p = try w.step(arena.allocator());
    try expectClean(w.stats);
    try std.testing.expect(p.evict.len > 0);
    try std.testing.expect(p.allocated <= p.pool);
    // Evictions are ordered: no passive instance comes after a preempted one.
    var seen_preempt = false;
    for (p.evict) |e| {
        if (e.reason == .preempted) seen_preempt = true else if (seen_preempt and e.reason != .slot) {
            // admission evictions (slot/pressure after admits) may follow
            try std.testing.expect(e.reason == .pressure or e.reason == .budget);
        }
    }
    try w.run(100);
    try expectClean(w.stats);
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
