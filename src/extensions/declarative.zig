//! Declarative extensions (§6): `[policies.*]` tables applied as hooks, and
//! the glue that runs `[actions]` plans (src/actions) through the policies.
const std = @import("std");
const glob = @import("glob.zig");
const extconfig = @import("extconfig.zig");
const actions = @import("../actions/root.zig");
const events = @import("../events/root.zig");

pub const Policy = extconfig.PolicyConfig;

/// Merged result of all hooks for one lifecycle step.
pub const Outcome = struct {
    allow: bool = true,
    /// First deny reason, or "".
    reason: []const u8 = "",
    /// Effective memory cap for the instance (min of request and policies).
    memory_max: ?u64 = null,
    /// Network allowlist entries from matching policies. Placeholder in
    /// v0.1: reported, not enforced.
    network: []const []const u8 = &.{},
};

fn minOpt(a: ?u64, b: ?u64) ?u64 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

/// Apply every policy whose `match` glob matches `instance_name` to a
/// spawn request. Allocations (network list, reason) go to `arena`.
pub fn onSpawn(arena: std.mem.Allocator, policies: []const Policy, instance_name: []const u8, requested_memory: ?u64) error{OutOfMemory}!Outcome {
    var out: Outcome = .{ .memory_max = requested_memory };
    var net: std.ArrayList([]const u8) = .empty;
    for (policies) |p| {
        if (!glob.match(p.match, instance_name)) continue;
        if (p.deny_spawn and out.allow) {
            out.allow = false;
            out.reason = try std.fmt.allocPrint(arena, "policy {s} denies spawn of {s}", .{ p.name, instance_name });
        }
        out.memory_max = minOpt(out.memory_max, p.memory_max);
        for (p.network) |n| try net.append(arena, n);
    }
    out.network = net.items;
    return out;
}

/// Merge a portable extension's verdict into `out`.
pub fn merge(out: *Outcome, allow: bool, reason: []const u8) void {
    if (!allow and out.allow) {
        out.allow = false;
        out.reason = reason;
    }
}

/// Glue with src/actions: match `ev` against the `[actions]` rules through
/// `dispatcher` (an `actions.Dispatcher`, or anything with the same `match`
/// signature), then apply the policies to each plan: plans for a denied
/// instance are dropped and `memory_max` is capped.
pub fn planEvent(dispatcher: anytype, policies: []const Policy, arena: std.mem.Allocator, ev: events.Event) ![]const actions.Plan {
    const plans = try dispatcher.match(arena, ev);
    var out: std.ArrayList(actions.Plan) = .empty;
    for (plans) |plan| {
        const o = try onSpawn(arena, policies, plan.instance, plan.memory_max);
        if (!o.allow) continue;
        var p = plan;
        p.memory_max = o.memory_max;
        try out.append(arena, p);
    }
    return out.items;
}

test "policies cap memory, deny and collect network" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const pols = [_]Policy{
        .{ .name = "reviewers", .match = "review-*", .memory_max = 2 << 30, .network = &.{"api.github.com"} },
        .{ .name = "all", .match = "*", .memory_max = 4 << 30 },
        .{ .name = "no-miners", .match = "miner*", .deny_spawn = true },
    };
    const r = try onSpawn(a, &pols, "review-agent", 3 << 30);
    try std.testing.expect(r.allow);
    try std.testing.expectEqual(@as(?u64, 2 << 30), r.memory_max);
    try std.testing.expectEqualStrings("api.github.com", r.network[0]);
    const c = try onSpawn(a, &pols, "coding-agent", null);
    try std.testing.expectEqual(@as(?u64, 4 << 30), c.memory_max);
    try std.testing.expectEqual(@as(usize, 0), c.network.len);
    const m = try onSpawn(a, &pols, "miner-1", null);
    try std.testing.expect(!m.allow);
    try std.testing.expect(std.mem.indexOf(u8, m.reason, "no-miners") != null);
}

const FakeDispatcher = struct {
    rules: []const @import("../config/root.zig").Action,
    pub fn match(self: *const FakeDispatcher, arena: std.mem.Allocator, ev: events.Event) ![]const actions.Plan {
        var out: std.ArrayList(actions.Plan) = .empty;
        for (self.rules) |*r| {
            if (!std.mem.eql(u8, r.on, ev.topic)) continue;
            try out.append(arena, .{ .action = r, .instance = r.instance, .command = r.command, .memory_max = r.memory_max, .hibernate_after = r.hibernate_after });
        }
        return out.items;
    }
};

test "planEvent applies policies to action plans (the review-fix-test chain)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const rules = [_]@import("../config/root.zig").Action{
        .{ .name = "review", .on = "github.pull_request.opened", .instance = "review-agent", .command = &.{ "agent", "review" }, .hibernate_after = true },
        .{ .name = "fix", .on = "review.failed", .instance = "coding-agent", .command = &.{ "agent", "fix" }, .memory_max = 3 << 30 },
        .{ .name = "test", .on = "coding.completed", .instance = "test-agent", .command = &.{ "make", "test" } },
    };
    const d: FakeDispatcher = .{ .rules = &rules };
    const pols = [_]Policy{
        .{ .name = "cap", .match = "*-agent", .memory_max = 2 << 30 },
        .{ .name = "no-tests", .match = "test-*", .deny_spawn = true },
    };
    const p1 = try planEvent(&d, &pols, a, .{ .topic = "github.pull_request.opened" });
    try std.testing.expectEqual(@as(usize, 1), p1.len);
    try std.testing.expectEqualStrings("review-agent", p1[0].instance);
    try std.testing.expectEqual(@as(?u64, 2 << 30), p1[0].memory_max);
    const p2 = try planEvent(&d, &pols, a, .{ .topic = "review.failed" });
    try std.testing.expectEqual(@as(?u64, 2 << 30), p2[0].memory_max);
    const p3 = try planEvent(&d, &pols, a, .{ .topic = "coding.completed" });
    try std.testing.expectEqual(@as(usize, 0), p3.len);
}

test "planEvent works against the real actions.Dispatcher interface" {
    var d = try actions.Dispatcher.init(std.testing.allocator, &.{});
    defer d.deinit(std.testing.allocator);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    // c5 may still stub match; the glue compiles against it and surfaces its error.
    if (planEvent(&d, &.{}, arena_state.allocator(), .{ .topic = "x" })) |plans| {
        try std.testing.expectEqual(@as(usize, 0), plans.len);
    } else |err| try std.testing.expectEqual(error.NotImplemented, err);
}
