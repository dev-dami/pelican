//! Pluggable scheduling policy. A Policy decides orderings and shares; the
//! governor core enforces the safety rules (bounds, budget, preemption gate)
//! whatever a Policy returns, so an extension can supply its own scheduler
//! without being able to overrun the budget.
const std = @import("std");
const gov = @import("root.zig");
const Instance = gov.Instance;
const Request = gov.Request;
const Settings = gov.Settings;

pub const Policy = struct {
    name: []const u8,
    /// Passed back to every callback (extension state).
    ctx: ?*anyopaque = null,
    /// Share weight for the elastic split. 0 is treated as 1.
    weight: *const fn (ctx: ?*anyopaque, inst: *const Instance) u64,
    /// Bytes the instance wants this tick. The core clamps to [min, max].
    demand: *const fn (ctx: ?*anyopaque, inst: *const Instance, s: *const Settings) u64,
    /// Eviction order: true if `a` should be evicted before `b`. Running
    /// instances are always ordered lowest priority first by the core, then
    /// by this.
    evictBefore: *const fn (ctx: ?*anyopaque, a: *const Instance, b: *const Instance, now_ms: i64) bool,
    /// Admission order: true if `a` should be admitted before `b`.
    admitBefore: *const fn (ctx: ?*anyopaque, a: *const Request, b: *const Request) bool,
};

/// Built-in `fair-share` policy ([scheduler].policy).
/// - weight: cpu_weight scaled by priority (x1 at 0, x1/128 at -128, ~x2 at 127)
/// - demand: running instances want max(default, 1.25 x current), busy ones
///   1.5 x peak; resident non-running ones shrink to current + 1/8, at most
///   default, which is the headroom lent to busy instances
/// - eviction: idle LRU, then awaiting (LRU), then frozen (parked: its heap
///   is mostly on swap already, so evicting it frees the least), priority
///   breaks ties
/// - admission: highest priority first, then FIFO
pub const fair_share: Policy = .{
    .name = "fair-share",
    .weight = fsWeight,
    .demand = fsDemand,
    .evictBefore = fsEvictBefore,
    .admitBefore = fsAdmitBefore,
};

fn fsWeight(_: ?*anyopaque, inst: *const Instance) u64 {
    const w: u64 = @max(1, inst.cpu_weight);
    const p: u64 = @max(1, @as(u64, @intCast(@as(i32, inst.priority) + 128))); // 1..255, 128 at priority 0
    return @max(1, w * p / 128);
}

fn fsDemand(_: ?*anyopaque, inst: *const Instance, s: *const Settings) u64 {
    const cur = inst.memory_current;
    switch (inst.state) {
        .running => {
            var d = @max(inst.memory_default, cur +| cur / 4);
            if (inst.isBusy(s)) {
                const pk = @max(inst.memory_peak, cur);
                d = @max(d, pk +| pk / 2);
            }
            return d;
        },
        .evicted => return 0,
        else => return @min(inst.memory_default, cur +| cur / 8),
    }
}

fn tier(inst: *const Instance) u8 {
    if (inst.state == .frozen) return 2;
    if (inst.isAwaiting()) return 1;
    return switch (inst.state) {
        .idle => 0,
        else => 3,
    };
}

fn fsEvictBefore(_: ?*anyopaque, a: *const Instance, b: *const Instance, _: i64) bool {
    const ta = tier(a);
    const tb = tier(b);
    if (ta != tb) return ta < tb;
    if (a.last_active_ms != b.last_active_ms) return a.last_active_ms < b.last_active_ms;
    if (a.priority != b.priority) return a.priority < b.priority;
    return std.mem.lessThan(u8, a.id, b.id);
}

fn fsAdmitBefore(_: ?*anyopaque, a: *const Request, b: *const Request) bool {
    if (a.priority != b.priority) return a.priority > b.priority;
    if (a.arrived_ms != b.arrived_ms) return a.arrived_ms < b.arrived_ms;
    return std.mem.lessThan(u8, a.id, b.id);
}

test "fair-share weight grows with priority" {
    const lo: Instance = .{ .id = "a", .priority = -128 };
    const mid: Instance = .{ .id = "b" };
    const hi: Instance = .{ .id = "c", .priority = 127 };
    try std.testing.expect(fsWeight(null, &lo) < fsWeight(null, &mid));
    try std.testing.expect(fsWeight(null, &mid) < fsWeight(null, &hi));
    try std.testing.expectEqual(@as(u64, 100), fsWeight(null, &mid));
}

test "fair-share eviction tiers: parked (frozen) after idle and awaiting" {
    const idle: Instance = .{ .id = "i", .state = .idle, .last_active_ms = 9 };
    const aw: Instance = .{ .id = "a", .state = .awaiting, .last_active_ms = 9 };
    const parked: Instance = .{ .id = "p", .state = .frozen, .last_active_ms = 0 };
    try std.testing.expect(fsEvictBefore(null, &idle, &parked, 0));
    try std.testing.expect(fsEvictBefore(null, &aw, &parked, 0));
    try std.testing.expect(!fsEvictBefore(null, &parked, &idle, 0));
}

test "fair-share eviction tiers: idle LRU, then awaiting" {
    const idle_old: Instance = .{ .id = "i1", .state = .idle, .last_active_ms = 1 };
    const idle_new: Instance = .{ .id = "i2", .state = .idle, .last_active_ms = 9 };
    const aw: Instance = .{ .id = "a", .state = .awaiting, .last_active_ms = 0 };
    try std.testing.expect(fsEvictBefore(null, &idle_old, &idle_new, 0));
    try std.testing.expect(fsEvictBefore(null, &idle_new, &aw, 0));
    try std.testing.expect(!fsEvictBefore(null, &aw, &idle_old, 0));
}
