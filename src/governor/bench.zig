//! Governor simulation bench: 1,000 instances, pressure spikes, prints
//! decisions/sec and ticks/sec. Imports only std and this module, so it runs
//! standalone:
//!
//!   zig run -OReleaseFast src/governor/bench.zig -- [ticks] [instances]
const std = @import("std");
const sim = @import("sim.zig");

pub const Result = struct {
    ticks: u64,
    instances: u32,
    decisions: u64,
    ns: u64,
    stats: sim.Stats,

    pub fn decisionsPerSec(self: Result) u64 {
        if (self.ns == 0) return 0;
        return @intCast(@as(u128, self.decisions) * std.time.ns_per_s / self.ns);
    }
    pub fn ticksPerSec(self: Result) u64 {
        if (self.ns == 0) return 0;
        return @intCast(@as(u128, self.ticks) * std.time.ns_per_s / self.ns);
    }

    pub fn print(self: Result, w: *std.Io.Writer) !void {
        try w.print(
            "governor bench: {d} instances, {d} ticks, {d} decisions in {d} ms\n" ++
                "  {d} decisions/sec, {d} ticks/sec ({d} us/tick)\n" ++
                "  admits {d}, evictions {d} (preempted {d}), limits {d}, forced reclaims {d}, peak active {d}\n" ++
                "  invariant violations: budget {d}, bounds {d}, max_active {d}, flaps {d}, ooms {d}, starved {d}\n" ++
                "  max wait {d} ticks, rejected {d}, peak usage {d} MiB\n",
            .{
                self.instances,                  self.ticks,                    self.decisions,             self.ns / std.time.ns_per_ms,
                self.decisionsPerSec(),          self.ticksPerSec(),            if (self.ticks == 0) 0 else self.ns / self.ticks / std.time.ns_per_us,
                self.stats.admits,               self.stats.evictions,          self.stats.preempted,       self.stats.limits,
                self.stats.forced_decreases,     self.stats.max_active_seen,    self.stats.over_budget,     self.stats.out_of_bounds,
                self.stats.over_active,          self.stats.flaps,              self.stats.ooms,            self.stats.starved,
                self.stats.max_wait_ticks,       self.stats.rejected,           self.stats.peak_usage >> 20,
            },
        );
    }
};

pub fn run(gpa: std.mem.Allocator, io: std.Io, ticks: u64, instances: u32) !Result {
    var w = try sim.World.init(gpa, .{ .instances = instances });
    defer w.deinit();
    const t0 = std.Io.Clock.awake.now(io).toNanoseconds();
    try w.run(ticks);
    const t1 = std.Io.Clock.awake.now(io).toNanoseconds();
    return .{
        .ticks = ticks,
        .instances = instances,
        .decisions = w.stats.decisions,
        .ns = @intCast(@max(0, t1 - t0)),
        .stats = w.stats,
    };
}

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const ticks = if (args.len > 1) std.fmt.parseInt(u64, args[1], 10) catch return usage() else 2000;
    const n = if (args.len > 2) std.fmt.parseInt(u32, args[2], 10) catch return usage() else 1000;
    if (n == 0 or n > 1_000_000) return usage();
    const r = try run(init.gpa, init.io, ticks, n);
    var buf: [1024]u8 = undefined;
    var fw = std.Io.File.stdout().writer(init.io, &buf);
    try r.print(&fw.interface);
    try fw.interface.flush();
    const s = r.stats;
    return if (s.over_budget + s.out_of_bounds + s.over_active + s.flaps + s.ooms + s.starved == 0) 0 else 1;
}

fn usage() u8 {
    std.debug.print("usage: bench [ticks] [instances (1..1000000)]\n", .{});
    return 2;
}

test "bench: short run prints decisions/sec and stays clean" {
    const r = try run(std.testing.allocator, std.testing.io, 100, 1000);
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.print(&w);
    // No stderr here: `zig build test` fails a test step that writes to it.
    try std.testing.expect(std.mem.indexOf(u8, w.buffered(), "decisions/sec") != null);
    try std.testing.expect(r.decisions > 0);
    try std.testing.expectEqual(@as(u64, 0), r.stats.over_budget);
    try std.testing.expectEqual(@as(u64, 0), r.stats.ooms);
}
