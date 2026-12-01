//! Governor simulation bench: N instances, pressure spikes, concurrent
//! bursts, prints decisions/sec, ticks/sec and the safety counters.
//! Imports only std and this module, so it runs standalone:
//!
//!   zig run -OReleaseFast src/governor/bench.zig -- [ticks] [instances] [scenario] [starve_ticks]
//!
//! scenario: default | overcommit | strict | starve | starve_timeout | vps
//! (see sim.Scenario); starve_ticks is the starvation threshold.
const std = @import("std");
const sim = @import("sim.zig");

pub const Result = struct {
    ticks: u64,
    instances: u32,
    decisions: u64,
    ns: u64,
    starve_ticks: u64,
    stats: sim.Stats,
    /// Resume latency (wait of admitted requests), ticks.
    p50: u32 = 0,
    p99: u32 = 0,

    pub fn decisionsPerSec(self: Result) u64 {
        if (self.ns == 0) return 0;
        return @intCast(@as(u128, self.decisions) * std.time.ns_per_s / self.ns);
    }
    pub fn ticksPerSec(self: Result) u64 {
        if (self.ns == 0) return 0;
        return @intCast(@as(u128, self.ticks) * std.time.ns_per_s / self.ns);
    }

    pub fn print(self: Result, w: *std.Io.Writer) !void {
        const s = self.stats;
        try w.print(
            "governor bench: {d} instances, {d} ticks, {d} decisions in {d} ms\n" ++
                "  {d} decisions/sec, {d} ticks/sec ({d} us/tick)\n" ++
                "  admits {d}, evictions {d} (preempted {d}), limits {d}, forced reclaims {d}, peak active {d}\n",
            .{
                self.instances,         self.ticks,         self.decisions,                                                        self.ns / std.time.ns_per_ms,
                self.decisionsPerSec(), self.ticksPerSec(), if (self.ticks == 0) 0 else self.ns / self.ticks / std.time.ns_per_us, s.admits,
                s.evictions,            s.preempted,        s.limits,                                                              s.forced_decreases,
                s.max_active_seen,
            },
        );
        try w.print(
            "  invariant violations: budget {d}, bounds {d}, max_active {d}, flaps {d}, strict_max {d}, unaccounted_ooms {d}\n" ++
                "  oom kills: child {d}, parent {d}, accounted {d}, multi-instance {d}\n" ++
                "  starvation threshold {d} ticks: starved {d}, max wait {d} ticks, rejected {d} (starved_timeout {d})\n" ++
                "  evict-resume cycles: max {d} per instance, total {d}\n" ++
                "  parent shrink: pending ticks {d}, blocked ticks {d}, peak usage {d} MiB\n",
            .{
                s.over_budget,       s.out_of_bounds, s.over_active,          s.flaps,                s.strict_over,
                s.unaccountedOoms(), s.child_ooms,    s.parent_ooms,          s.oom_accounted,        s.multi_kill_events,
                self.starve_ticks,   s.starved,       s.max_wait_ticks,       s.rejected,             s.rejected_starved,
                s.max_cycles,        s.cycles,        s.shrink_pending_ticks, s.shrink_blocked_ticks, s.peak_usage >> 20,
            },
        );
        try w.print("  requests {d}, starved_timeout {d} permille, resume latency p50 {d} p99 {d} ticks\n", .{ s.requests, s.starvedPermille(), self.p50, self.p99 });
        try w.print("  queued by reason:", .{});
        inline for (std.meta.fields(sim.QueueReason), 0..) |f, k| try w.print(" {s} {d}", .{ f.name, s.queued_by[k] });
        try w.print("\n", .{});
    }

    pub fn violations(self: Result) u64 {
        const s = self.stats;
        return s.over_budget + s.out_of_bounds + s.over_active + s.flaps + s.strict_over + s.unaccountedOoms() + s.multi_kill_events + s.running_evicted_without_preemption;
    }
};

pub fn runOpts(gpa: std.mem.Allocator, io: std.Io, ticks: u64, opts: sim.Options) !Result {
    var w = try sim.World.init(gpa, opts);
    defer w.deinit();
    const t0 = std.Io.Clock.awake.now(io).toNanoseconds();
    try w.run(ticks);
    const t1 = std.Io.Clock.awake.now(io).toNanoseconds();
    return .{
        .ticks = ticks,
        .instances = opts.instances,
        .decisions = w.stats.decisions,
        .ns = @intCast(@max(0, t1 - t0)),
        .starve_ticks = opts.starve_ticks,
        .stats = w.stats,
        .p50 = try w.latencyPercentile(50),
        .p99 = try w.latencyPercentile(99),
    };
}

pub fn run(gpa: std.mem.Allocator, io: std.Io, ticks: u64, instances: u32) !Result {
    return runOpts(gpa, io, ticks, .{ .instances = instances });
}

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const ticks = if (args.len > 1) std.fmt.parseInt(u64, args[1], 10) catch return usage() else 2000;
    const n = if (args.len > 2) std.fmt.parseInt(u32, args[2], 10) catch return usage() else 1000;
    if (n == 0 or n > 1_000_000) return usage();
    const starve = if (args.len > 4) std.fmt.parseInt(u64, args[4], 10) catch return usage() else 300;
    var opts: sim.Options = .{ .instances = n, .starve_ticks = starve };
    if (args.len > 3 and !std.mem.eql(u8, args[3], "default")) {
        const sc = std.meta.stringToEnum(sim.Scenario, args[3]) orelse return usage();
        opts = sim.scenario(sc, n, starve);
    }
    const r = try runOpts(init.gpa, init.io, ticks, opts);
    var buf: [2048]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(init.io, &buf);
    try r.print(&fw.interface);
    try fw.interface.flush();
    return if (r.violations() == 0) 0 else 1;
}

fn usage() u8 {
    std.debug.print("usage: bench [ticks] [instances (1..1000000)] [default|overcommit|strict|starve|starve_timeout|vps] [starve_ticks]\n", .{});
    return 2;
}

test "bench: short run prints decisions/sec and stays clean" {
    const r = try run(std.testing.allocator, std.testing.io, 100, 1000);
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.print(&w);
    // No stderr here: `zig build test` fails a test step that writes to it.
    try std.testing.expect(std.mem.indexOf(u8, w.buffered(), "decisions/sec") != null);
    try std.testing.expect(r.decisions > 0);
    try std.testing.expectEqual(@as(u64, 0), r.violations());
    try std.testing.expectEqual(@as(u64, 0), r.stats.ooms());
}
