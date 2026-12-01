//! Deterministic unit tests for the governor's plan().
const std = @import("std");
const gov = @import("root.zig");
const t = std.testing;

const MiB: u64 = 1 << 20;
const GiB: u64 = 1 << 30;

const Arena = std.heap.ArenaAllocator;

fn ids(arena: std.mem.Allocator, ev: []const gov.Evict) ![]const []const u8 {
    const out = try arena.alloc([]const u8, ev.len);
    for (ev, out) |e, *o| o.* = e.id;
    return out;
}

fn expectIds(want: []const []const u8, got: []const []const u8) !void {
    if (want.len != got.len) {
        std.debug.print("want {d} ids, got {d}:", .{ want.len, got.len });
        for (got) |g| std.debug.print(" {s}", .{g});
        std.debug.print("\n", .{});
        return error.TestExpectedEqual;
    }
    for (want, got) |w, g| try t.expectEqualStrings(w, g);
}

fn checkInvariants(snap: gov.Snapshot, p: gov.Plan) !void {
    try t.expect(p.allocated <= p.pool);
    try t.expect(p.guaranteed -| p.shortfall_bytes <= p.pool);
    try t.expect(p.active <= snap.budget.max_active);
    for (p.limits) |l| try t.expect(l.high <= l.max);
}

const budget6: gov.Budget = .{ .memory = 6 * GiB, .runtime_reserve = 128 * MiB, .max_active = 64 };

test "c4-park: a parked (frozen) instance is exempt from idle_timeout when parking is on" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const insts = [_]gov.Instance{
        .{ .id = "parked", .state = .frozen, .last_active_ms = 0, .memory_current = 64 * MiB },
        .{ .id = "idle", .state = .idle, .last_active_ms = 0, .memory_current = 64 * MiB },
    };
    var snap: gov.Snapshot = .{ .now_ms = 3_600_000, .budget = budget6, .settings = .{ .idle_timeout_ms = 60_000, .park_enabled = true }, .instances = &insts };
    var g = gov.Governor.init(budget6);
    const p = try g.plan(arena.allocator(), snap);
    try expectIds(&.{"idle"}, try ids(arena.allocator(), p.evict));
    // Parking off: a frozen instance idles out like any other.
    snap.settings.park_enabled = false;
    var g2 = gov.Governor.init(budget6);
    const p2 = try g2.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 2), p2.evict.len);
}

test "idle_timeout and hibernate_on_await produce evictions; running never" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "idle-old", .state = .idle, .last_active_ms = 0, .memory_current = 100 * MiB },
        .{ .id = "idle-new", .state = .idle, .last_active_ms = 50_000, .memory_current = 100 * MiB },
        .{ .id = "await", .state = .awaiting, .last_active_ms = 59_000, .memory_current = 50 * MiB },
        .{ .id = "await-flag", .state = .idle, .awaiting = true, .last_active_ms = 59_000 },
        .{ .id = "run-old", .state = .running, .last_active_ms = 0 },
    };
    const snap: gov.Snapshot = .{ .now_ms = 60_000, .budget = budget6, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{ "idle-old", "await", "await-flag" }, try ids(arena.allocator(), p.evict));
    try t.expectEqual(gov.EvictReason.idle_timeout, p.evict[0].reason);
    try t.expectEqual(gov.EvictReason.awaiting, p.evict[1].reason);

    // hibernate_on_await off: awaiting ones stay.
    var s2 = snap;
    s2.settings.hibernate_on_await = false;
    const p2 = try g.plan(arena.allocator(), s2);
    try expectIds(&.{"idle-old"}, try ids(arena.allocator(), p2.evict));

    // hibernation disabled: nothing.
    s2.settings.hibernation = false;
    const p3 = try g.plan(arena.allocator(), s2);
    try t.expectEqual(@as(usize, 0), p3.evict.len);
}

test "dx-lifecycle: per-instance idle_timeout and idle_evict = false" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    // settings.idle_timeout_ms is 15 s; now is 60 s.
    const insts = [_]gov.Instance{
        .{ .id = "short", .state = .idle, .last_active_ms = 55_000, .idle_timeout_ms = 3_000 },
        .{ .id = "long", .state = .idle, .last_active_ms = 0, .idle_timeout_ms = 120_000 },
        .{ .id = "noidle", .state = .idle, .last_active_ms = 0, .idle_evict = false },
        .{ .id = "noidle-await", .state = .awaiting, .last_active_ms = 0, .idle_evict = false },
        .{ .id = "plain", .state = .idle, .last_active_ms = 0 },
    };
    const snap: gov.Snapshot = .{ .now_ms = 60_000, .budget = budget6, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{ "short", "plain" }, try ids(arena.allocator(), p.evict));
}

/// A mixed population used by the shrink tests. Every instance holds 512 MiB.
fn mixed() [8]gov.Instance {
    const m = 512 * MiB;
    return .{
        .{ .id = "run-p5", .state = .running, .priority = 5, .memory_current = m, .memory_min = 64 * MiB, .last_active_ms = 90 },
        .{ .id = "idle-b", .state = .idle, .last_active_ms = 20, .memory_current = m, .memory_min = 64 * MiB },
        .{ .id = "await-a", .state = .awaiting, .last_active_ms = 10, .memory_current = m, .memory_min = 64 * MiB },
        .{ .id = "run-p1", .state = .running, .priority = 1, .memory_current = m, .memory_min = 64 * MiB, .last_active_ms = 90 },
        .{ .id = "idle-a", .state = .idle, .last_active_ms = 5, .memory_current = m, .memory_min = 64 * MiB },
        .{ .id = "frozen", .state = .frozen, .last_active_ms = 30, .memory_current = m, .memory_min = 64 * MiB },
        .{ .id = "run-p3", .state = .running, .priority = 3, .memory_current = m, .memory_min = 64 * MiB, .last_active_ms = 90 },
        .{ .id = "await-b", .state = .awaiting, .last_active_ms = 1, .memory_current = m, .memory_min = 64 * MiB },
    };
}

test "budget shrink mid-run evicts idle LRU, then awaiting, then lowest priority (preemption on)" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const insts = mixed();
    var settings: gov.Settings = .{ .hibernation = false };
    // 4 GiB used of 6 GiB: under the 85% watermark, nothing to do.
    var snap: gov.Snapshot = .{ .now_ms = 100, .budget = budget6, .settings = settings, .instances = &insts };
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p0.evict.len);
    try checkInvariants(snap, p0);

    // Shrink to 1.5 GiB: low watermark ~ 998 MiB -> keep at most one 512 MiB
    // instance. Order: idle-a, idle-b (idle, LRU), await-b, await-a
    // (awaiting, LRU), frozen (parked: after awaiting, c4-park), then
    // running lowest priority: run-p1, run-p3.
    // run-p5 is the beneficiary (top running priority) and stays.
    snap.budget.memory = 1536 * MiB;
    const p1 = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p1);
    try expectIds(&.{ "idle-a", "idle-b", "await-b", "await-a", "frozen", "run-p1", "run-p3" }, try ids(arena.allocator(), p1.evict));
    try t.expectEqual(gov.EvictReason.preempted, p1.evict[5].reason);
    try t.expect(p1.used_after <= snap.budget.lowBytes());

    // Preemption off: running execs are never evicted. (A fresh governor:
    // in g, p1's victims are now in flight and are not evicted twice.)
    settings.preemption = false;
    snap.settings = settings;
    var g2 = gov.Governor.init(budget6);
    const p2 = try g2.plan(arena.allocator(), snap);
    try checkInvariants(snap, p2);
    try expectIds(&.{ "idle-a", "idle-b", "await-b", "await-a", "frozen" }, try ids(arena.allocator(), p2.evict));
    for (p2.evict) |e| try t.expect(e.reason != .preempted);
}

test "equal-priority running instances are never preempted by pressure" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "r1", .state = .running, .memory_current = 3 * GiB },
        .{ .id = "r2", .state = .running, .memory_current = 3 * GiB },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = budget6, .instances = &insts });
    try t.expectEqual(@as(usize, 0), p.evict.len);
}

test "guarantees above pool force evictions (budget reason)" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB, .max_active = 64 };
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .idle, .last_active_ms = 1, .memory_min = 400 * MiB },
        .{ .id = "b", .state = .idle, .last_active_ms = 2, .memory_min = 400 * MiB },
        .{ .id = "c", .state = .idle, .last_active_ms = 3, .memory_min = 400 * MiB },
    };
    const snap: gov.Snapshot = .{ .now_ms = 4, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{"a"}, try ids(arena.allocator(), p.evict));
    try t.expectEqual(gov.EvictReason.budget, p.evict[0].reason);
}

test "admission: priority first, FIFO within a priority, max_active respected" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 3;
    const insts = [_]gov.Instance{.{ .id = "busy", .state = .running, .memory_current = 256 * MiB }};
    const reqs = [_]gov.Request{
        .{ .id = "low-early", .priority = 0, .arrived_ms = 1, .memory_default = 256 * MiB },
        .{ .id = "high", .priority = 9, .arrived_ms = 5, .memory_default = 256 * MiB, .kind = .@"resume" },
        .{ .id = "low-late", .priority = 0, .arrived_ms = 3, .memory_default = 256 * MiB },
    };
    const snap: gov.Snapshot = .{ .now_ms = 10, .budget = b, .settings = .{ .preemption = false }, .instances = &insts, .requests = &reqs };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try t.expectEqual(@as(usize, 2), p.admit.len);
    try t.expectEqualStrings("high", p.admit[0].id);
    try t.expectEqual(gov.RequestKind.@"resume", p.admit[0].kind);
    try t.expectEqualStrings("low-early", p.admit[1].id);
    try t.expectEqual(@as(usize, 1), p.queue.len);
    try t.expectEqualStrings("low-late", p.queue[0].id);
    try t.expectEqual(gov.QueueReason.max_active, p.queue[0].reason);
    for (p.admit) |a| try t.expect(a.high >= 32 * MiB and a.high <= a.max);
}

test "admission evicts LRU idle for a slot before queueing" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 2;
    const insts = [_]gov.Instance{
        .{ .id = "idle-new", .state = .idle, .last_active_ms = 9 },
        .{ .id = "idle-old", .state = .idle, .last_active_ms = 1 },
    };
    const reqs = [_]gov.Request{.{ .id = "new", .memory_default = 256 * MiB }};
    var snap: gov.Snapshot = .{ .now_ms = 10, .budget = b, .instances = &insts, .requests = &reqs };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{"idle-old"}, try ids(arena.allocator(), p.evict));
    try t.expectEqual(gov.EvictReason.slot, p.evict[0].reason);
    // Admitted once a snapshot shows the slot free, not in the same tick.
    try t.expectEqual(@as(usize, 0), p.admit.len);
    try t.expectEqual(gov.QueueReason.reclaiming, p.queue[0].reason);
    const after = [_]gov.Instance{ insts[0], .{ .id = "idle-old", .state = .evicted } };
    snap.instances = &after;
    snap.now_ms = 11;
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p1.evict.len);
    try t.expectEqual(@as(usize, 1), p1.admit.len);
}

test "preemption off/on for a higher-priority request" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 2;
    const insts = [_]gov.Instance{
        .{ .id = "r-p2", .state = .running, .priority = 2 },
        .{ .id = "r-p0", .state = .running, .priority = 0 },
    };
    const urgent = [_]gov.Request{.{ .id = "urgent", .priority = 5, .memory_default = 256 * MiB }};
    var snap: gov.Snapshot = .{ .now_ms = 10, .budget = b, .settings = .{ .preemption = false }, .instances = &insts, .requests = &urgent };
    const off = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), off.evict.len);
    try t.expectEqual(@as(usize, 0), off.admit.len);
    try t.expectEqual(gov.QueueReason.max_active, off.queue[0].reason);

    // Preemption on: running execs are never speculative reclaim victims;
    // the blocked head preempts the lowest-priority one only once it has
    // waited head_timeout_ms.
    snap.settings.preemption = true;
    const early = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), early.evict.len);
    try t.expectEqual(gov.QueueReason.max_active, early.queue[0].reason);
    snap.now_ms = @intCast(snap.settings.head_timeout_ms);
    const on = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, on);
    try expectIds(&.{"r-p0"}, try ids(arena.allocator(), on.evict));
    try t.expectEqual(gov.EvictReason.preempted, on.evict[0].reason);
    try t.expectEqual(gov.QueueReason.reclaiming, on.queue[0].reason);

    // Same priority as the lowest running: not lower, so no preemption;
    // rejected at the timeout instead of waiting forever.
    const peer = [_]gov.Request{.{ .id = "peer", .priority = 0 }};
    snap.requests = &peer;
    const eq = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), eq.evict.len);
    try t.expectEqual(gov.RejectReason.starved_timeout, eq.reject[0].reason);
}

test "memory fit: a blocked request is passed by smaller ones only within the backfill window" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB };
    const insts = [_]gov.Instance{.{ .id = "r", .state = .running, .memory_current = 600 * MiB }};
    const reqs = [_]gov.Request{
        .{ .id = "big", .memory_default = 512 * MiB, .arrived_ms = 1 },
        .{ .id = "small", .memory_default = 16 * MiB, .memory_min = 8 * MiB, .arrived_ms = 2 },
    };
    var snap: gov.Snapshot = .{ .now_ms = 3, .budget = b, .settings = .{ .backfill_window_ms = 60_000 }, .instances = &insts, .requests = &reqs };
    // big cannot fit; small backfills past it (no head-of-line blocking).
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p.admit.len);
    try t.expectEqualStrings("small", p.admit[0].id);
    try t.expectEqual(@as(usize, 1), p.queue.len);
    try t.expectEqual(gov.QueueReason.memory, p.queue[0].reason);
    // Once big has waited out the window, nothing passes it.
    snap.now_ms = 61_001;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p2.admit.len);
    try t.expectEqual(gov.QueueReason.memory, p2.queue[0].reason);
    try t.expectEqual(gov.QueueReason.behind, p2.queue[1].reason);
}

test "elastic: idle headroom is lent to a busy instance, bounded by max" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 4 * GiB };
    const insts = [_]gov.Instance{
        .{ .id = "busy", .state = .running, .memory_current = 900 * MiB, .memory_peak = 1 * GiB, .memory_default = 512 * MiB, .memory_max = 2 * GiB, .psi = .{ .some_avg10 = 40 } },
        .{ .id = "idle", .state = .idle, .memory_current = 100 * MiB, .memory_default = 1 * GiB, .last_active_ms = 0 },
        .{ .id = "busy-capped", .state = .running, .memory_current = 300 * MiB, .memory_default = 256 * MiB, .memory_max = 400 * MiB, .psi = .{ .some_avg10 = 40 } },
    };
    const snap: gov.Snapshot = .{ .now_ms = 1, .budget = b, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try t.expectEqual(@as(usize, 3), p.limits.len);
    var busy: u64 = 0;
    var idle: u64 = 0;
    var capped: u64 = 0;
    for (p.limits) |l| {
        if (std.mem.eql(u8, l.id, "busy")) busy = l.high;
        if (std.mem.eql(u8, l.id, "idle")) idle = l.high;
        if (std.mem.eql(u8, l.id, "busy-capped")) capped = l.high;
    }
    try t.expect(busy > 512 * MiB); // above its default: borrowed
    try t.expect(busy <= 2 * GiB);
    try t.expectEqual(@as(u64, 2 * GiB), busy); // pool is large enough to reach max
    try t.expect(idle < 1 * GiB); // shrunk below its default: lent
    try t.expect(idle >= 32 * MiB);
    try t.expectEqual(@as(u64, 400 * MiB), capped);
}

test "non-elastic: each instance gets its default" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_default = 256 * MiB, .psi = .{ .some_avg10 = 90 } },
        .{ .id = "b", .state = .idle, .memory_default = 512 * MiB },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = budget6, .settings = .{ .memory_elastic = false, .hibernation = false }, .instances = &insts });
    try t.expectEqual(@as(u64, 256 * MiB), p.limits[0].high);
    try t.expectEqual(@as(u64, 512 * MiB), p.limits[1].high);
}

test "fair share by weight when demand exceeds the pool" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB, .high_watermark = 1, .low_watermark = 1 };
    const insts = [_]gov.Instance{
        .{ .id = "w100", .state = .running, .memory_min = 0, .memory_default = 1 * GiB, .cpu_weight = 100 },
        .{ .id = "w300", .state = .running, .memory_min = 0, .memory_default = 1 * GiB, .cpu_weight = 300 },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .settings = .{ .lend_reserve = 0 }, .instances = &insts });
    try t.expectEqual(@as(usize, 2), p.limits.len);
    try t.expectEqual(@as(u64, 256 * MiB), p.limits[0].high);
    try t.expectEqual(@as(u64, 768 * MiB), p.limits[1].high);
    // Default lend_reserve keeps 10% of the pool unallocated.
    const p2 = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .instances = &insts });
    try t.expect(p2.allocated <= p2.pool - p2.pool / 10 + 1);
}

test "hysteresis: a repeated snapshot emits no limit changes; decreases wait out the cooldown" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 2 * GiB };
    var insts = [_]gov.Instance{
        .{ .id = "x", .state = .running, .memory_current = 600 * MiB, .memory_peak = 700 * MiB, .memory_default = 256 * MiB, .memory_max = 2 * GiB, .psi = .{ .some_avg10 = 50 } },
        .{ .id = "y", .state = .running, .memory_current = 100 * MiB, .memory_default = 256 * MiB },
    };
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = .{ .cooldown_ms = 10_000 }, .instances = &insts };
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 2), p0.limits.len);
    for (p0.limits) |l| {
        for (&insts) |*i| if (std.mem.eql(u8, i.id, l.id)) {
            i.memory_high = l.high;
        };
    }
    snap.now_ms = 1000;
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p1.limits.len);

    // x stops being busy: its demand drops, but within the cooldown its
    // limit is kept (the total still fits).
    insts[0].psi.some_avg10 = 0;
    insts[0].memory_current = 100 * MiB;
    snap.now_ms = 2000;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p2.limits.len);
    try t.expect(p2.allocated <= p2.pool);
    // After the cooldown, it shrinks.
    snap.now_ms = 20_000;
    const p3 = try g.plan(arena.allocator(), snap);
    try t.expect(p3.limits.len >= 1);
    try t.expectEqualStrings("x", p3.limits[0].id);
    try t.expect(p3.limits[0].high < insts[0].memory_high);
}

test "cooldown protects a freshly admitted instance from slot eviction" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    var b = budget6;
    b.max_active = 1;
    const first = [_]gov.Request{.{ .id = "a", .memory_default = 256 * MiB }};
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .instances = &.{}, .requests = &first });
    try t.expectEqual(@as(usize, 1), p0.admit.len);
    // a is now idle; b wants the only slot 1 s later: a is protected.
    const insts = [_]gov.Instance{.{ .id = "a", .state = .idle, .last_active_ms = 0, .memory_high = p0.admit[0].high }};
    const second = [_]gov.Request{.{ .id = "b", .memory_default = 256 * MiB }};
    const p1 = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = b, .instances = &insts, .requests = &second });
    try t.expectEqual(@as(usize, 0), p1.evict.len);
    try t.expectEqual(@as(usize, 1), p1.queue.len);
    // After the cooldown, a gives way; b is admitted once a is gone.
    const p2 = try g.plan(arena.allocator(), .{ .now_ms = 11_000, .budget = b, .instances = &insts, .requests = &second });
    try t.expectEqual(@as(usize, 1), p2.evict.len);
    try t.expectEqual(gov.QueueReason.reclaiming, p2.queue[0].reason);
    const gone = [_]gov.Instance{.{ .id = "a", .state = .evicted }};
    const p3 = try g.plan(arena.allocator(), .{ .now_ms = 12_000, .budget = b, .instances = &gone, .requests = &second, .parent_memory_current = 0 });
    try t.expectEqual(@as(usize, 1), p3.admit.len);
}

test "global PSI full spike sheds one idle instance even below the watermarks" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "i1", .state = .idle, .last_active_ms = 5, .memory_current = 64 * MiB },
        .{ .id = "i2", .state = .idle, .last_active_ms = 2, .memory_current = 64 * MiB },
        .{ .id = "r", .state = .running, .memory_current = 64 * MiB },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 6, .budget = budget6, .settings = .{ .hibernation = false }, .instances = &insts, .psi = .{ .full_avg10 = 35 } });
    try expectIds(&.{"i2"}, try ids(arena.allocator(), p.evict));
}

test "PSI-only spike never evicts an instance in park grace (park's own swap traffic)" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    // i2 (oldest, first victim) was just woken by park: skipped.
    const insts = [_]gov.Instance{
        .{ .id = "i1", .state = .idle, .last_active_ms = 5, .memory_current = 64 * MiB },
        .{ .id = "i2", .state = .idle, .last_active_ms = 2, .memory_current = 64 * MiB, .park_grace = true },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 6, .budget = budget6, .settings = .{ .hibernation = false, .park_enabled = true }, .instances = &insts, .psi = .{ .full_avg10 = 60 } });
    try expectIds(&.{"i1"}, try ids(arena.allocator(), p.evict));
    try t.expectEqual(@as(u32, 1), p.park_grace_skipped);
    try t.expectEqual(@as(f32, 60), p.psi_full_avg10);
    // Alone, it stays: nothing else is shed for park's own pressure.
    const solo = [_]gov.Instance{insts[1]};
    var g2 = gov.Governor.init(budget6);
    const p2 = try g2.plan(arena.allocator(), .{ .now_ms = 6, .budget = budget6, .settings = .{ .hibernation = false, .park_enabled = true }, .instances = &solo, .psi = .{ .full_avg10 = 60 } });
    try t.expectEqual(@as(usize, 0), p2.evict.len);
}

test "park grace does not shield an instance from real overcommit" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 256 * MiB };
    const insts = [_]gov.Instance{.{ .id = "p", .state = .frozen, .memory_current = 250 * MiB, .park_grace = true }};
    const p = try g.plan(arena.allocator(), .{ .now_ms = 6, .budget = b, .settings = .{ .hibernation = false, .park_enabled = true }, .instances = &insts, .psi = .{ .full_avg10 = 60 } });
    try expectIds(&.{"p"}, try ids(arena.allocator(), p.evict));
}

test "base cgroup memory.current counts unattributed usage" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB };
    const insts = [_]gov.Instance{.{ .id = "i", .state = .idle, .memory_current = 64 * MiB }};
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .base_memory_current = 950 * MiB });
    try t.expectEqual(@as(usize, 1), p.evict.len);
    try t.expectEqual(@as(u64, 950 * MiB), p.used_before);
}

test "suspend: idle instances become freeze candidates only when enabled" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "idle", .state = .idle, .last_active_ms = 0 },
        .{ .id = "fresh", .state = .idle, .last_active_ms = 9_000 },
        .{ .id = "run", .state = .running, .last_active_ms = 0 },
    };
    var snap: gov.Snapshot = .{ .now_ms = 10_000, .budget = budget6, .instances = &insts };
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).freeze.len);
    snap.settings.suspend_enabled = true;
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p.freeze.len);
    try t.expectEqualStrings("idle", p.freeze[0]);
}

test "bad input is sanitized, not a panic" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 64 * MiB, .runtime_reserve = 1 * GiB, .high_watermark = 7, .low_watermark = -3, .max_active = 0 };
    const insts = [_]gov.Instance{.{ .id = "x", .state = .running, .memory_min = 1 * GiB, .memory_max = 1, .memory_default = 0 }};
    const reqs = [_]gov.Request{.{ .id = "r", .memory_min = 5, .memory_max = 1 }};
    // Preemption off keeps x resident: guarantees overshoot a zero pool.
    const p = try g.plan(arena.allocator(), .{ .now_ms = -5, .budget = b, .settings = .{ .preemption = false }, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(u64, 0), p.pool);
    try t.expectEqual(@as(usize, 0), p.admit.len);
    try t.expect(p.overcommitted);
    try t.expectEqual(@as(u64, 1 * GiB), p.shortfall_bytes);
    try t.expect(p.allocated <= p.pool);
}

test "custom Policy via the vtable changes ordering, not safety" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const Mru = struct {
        fn weight(_: ?*anyopaque, _: *const gov.Instance) u64 {
            return 1;
        }
        fn demand(_: ?*anyopaque, _: *const gov.Instance, _: *const gov.Settings) u64 {
            return std.math.maxInt(u64); // greedy: the core still clamps
        }
        fn evictBefore(_: ?*anyopaque, a: *const gov.Instance, b: *const gov.Instance, _: i64) bool {
            return a.last_active_ms > b.last_active_ms; // most recent first
        }
        fn admitBefore(_: ?*anyopaque, a: *const gov.Request, b: *const gov.Request) bool {
            return a.arrived_ms > b.arrived_ms; // LIFO
        }
    };
    const pol: gov.Policy = .{ .name = "mru", .weight = Mru.weight, .demand = Mru.demand, .evictBefore = Mru.evictBefore, .admitBefore = Mru.admitBefore };
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, pol);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB, .max_active = 3 };
    const insts = [_]gov.Instance{
        .{ .id = "old", .state = .idle, .last_active_ms = 1 },
        .{ .id = "new", .state = .idle, .last_active_ms = 9 },
    };
    const reqs = [_]gov.Request{ .{ .id = "first", .arrived_ms = 1, .memory_default = 64 * MiB }, .{ .id = "second", .arrived_ms = 2, .memory_default = 64 * MiB } };
    const snap: gov.Snapshot = .{ .now_ms = 10, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .requests = &reqs };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try t.expectEqualStrings("second", p.admit[0].id);
    try expectIds(&.{"new"}, try ids(arena.allocator(), p.evict));
    for (p.limits) |l| try t.expect(l.high <= 4 * GiB and l.high <= p.pool);
}

test "legacy tick and canAdmit still work" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(.{ .memory = 1 * GiB, .max_active = 2 });
    const samples = [_]gov.Sample{.{ .id = "a", .memory_current = 100 * MiB, .memory_max = 512 * MiB }};
    const ds = try g.tick(arena.allocator(), &samples);
    try t.expect(ds.len >= 1);
    try t.expect(ds[0] == .set_memory_high);
    try t.expect(try g.canAdmit(256 * MiB, &samples));
    try t.expect(!try g.canAdmit(900 * MiB, &samples));
    const two = [_]gov.Sample{ samples[0], samples[0] };
    try t.expect(!try g.canAdmit(1, &two));
}

test "an arrival reclaims lent memory inside the cooldown, marked forced" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB };
    var insts = [_]gov.Instance{.{ .id = "a", .state = .running, .memory_current = 800 * MiB, .memory_peak = 800 * MiB, .memory_default = 256 * MiB, .memory_max = 1 * GiB, .psi = .{ .some_avg10 = 50 } }};
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .instances = &insts });
    try t.expectEqual(@as(usize, 1), p0.limits.len);
    insts[0].memory_high = p0.limits[0].high;
    try t.expect(insts[0].memory_high > 800 * MiB);
    // 1 s later a calms down and r arrives needing a 200 MiB guarantee.
    insts[0].psi = .{};
    insts[0].memory_current = 100 * MiB;
    const reqs = [_]gov.Request{.{ .id = "r", .memory_min = 200 * MiB, .memory_default = 256 * MiB }};
    const snap: gov.Snapshot = .{ .now_ms = 1000, .budget = b, .instances = &insts, .requests = &reqs };
    const p1 = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p1);
    try t.expectEqual(@as(usize, 1), p1.admit.len);
    try t.expectEqual(@as(u64, 200 * MiB), p1.admit[0].high);
    try t.expectEqual(@as(usize, 1), p1.limits.len);
    try t.expect(p1.limits[0].forced);
    try t.expect(p1.limits[0].high < insts[0].memory_high);
    try t.expectEqual(@as(u32, 1), p1.forced_decreases);
}

test "extreme times, NaN watermarks and huge cooldowns do not panic" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const nan = std.math.nan(f64);
    const b: gov.Budget = .{ .memory = 1 * GiB, .high_watermark = nan, .low_watermark = nan };
    const insts = [_]gov.Instance{
        .{ .id = "past", .state = .idle, .last_active_ms = std.math.minInt(i64) },
        .{ .id = "future", .state = .idle, .last_active_ms = std.math.maxInt(i64) },
    };
    const reqs = [_]gov.Request{.{ .id = "r", .arrived_ms = std.math.minInt(i64) }};
    const st: gov.Settings = .{ .cooldown_ms = std.math.maxInt(u64), .idle_timeout_ms = std.math.maxInt(u64), .lend_reserve = nan, .deadband = nan };
    _ = try g.plan(arena.allocator(), .{ .now_ms = std.math.maxInt(i64), .budget = b, .settings = st, .instances = &insts, .requests = &reqs });
    const p = try g.plan(arena.allocator(), .{ .now_ms = std.math.minInt(i64), .budget = b, .settings = st, .instances = &insts, .requests = &reqs });
    try t.expect(p.allocated <= p.pool);
}

fn findLimit(p: gov.Plan, id: []const u8) ?gov.Limit {
    for (p.limits) |l| if (std.mem.eql(u8, l.id, id)) return l;
    return null;
}

test "memory.max: no child's ceiling can push another below its guarantee" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 6 * GiB };
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 1 * GiB, .memory_min = 3 * GiB, .memory_default = 3 * GiB, .memory_max = 4 * GiB },
        .{ .id = "b", .state = .running, .memory_current = 1 * GiB, .memory_max = 4 * GiB },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .instances = &insts });
    const la = findLimit(p, "a").?;
    const lb = findLimit(p, "b").?;
    // b may never take more than pool - a.min.
    try t.expect(lb.max <= 6 * GiB - 3 * GiB);
    try t.expect(la.max <= 4 * GiB);
    try t.expect(la.max + 32 * MiB <= 6 * GiB);
    try t.expect(la.high <= la.max and lb.high <= lb.max);
}

test "memory.max: max-only changes are emitted and every max follows a pool shrink" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 6 * GiB };
    var insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 512 * MiB, .memory_default = 1 * GiB, .memory_max = 4 * GiB },
        .{ .id = "b", .state = .running, .memory_current = 512 * MiB, .memory_default = 1 * GiB, .memory_max = 4 * GiB },
    };
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts };
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 2), p0.limits.len);
    for (&insts) |*i| {
        const l = findLimit(p0, i.id).?;
        i.memory_high = l.high;
        i.limit_max = l.max;
    }
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).limits.len);
    // Someone raised a's memory.max behind our back: high is unchanged, the
    // max must still be put back.
    insts[0].limit_max = 8 * GiB;
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p1.limits.len);
    try t.expectEqual(insts[0].memory_high, p1.limits[0].high);
    try t.expect(p1.limits[0].max <= 4 * GiB);
    insts[0].limit_max = p1.limits[0].max;
    // Pool shrinks to 3 GiB: every max is clamped under it.
    snap.budget.memory = 3 * GiB;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 2), p2.limits.len);
    for (p2.limits) |l| try t.expect(l.max <= 3 * GiB - 32 * MiB);
}

test "budget shrink, preemption off: memory.max never drops under a running exec, shortfall reported" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 2560 * MiB, .memory_min = 2 * GiB, .memory_default = 2 * GiB, .memory_max = 4 * GiB, .memory_high = 3 * GiB, .limit_max = 4 * GiB },
        .{ .id = "b", .state = .running, .memory_current = 2560 * MiB, .memory_min = 2 * GiB, .memory_default = 2 * GiB, .memory_max = 4 * GiB, .memory_high = 3 * GiB, .limit_max = 4 * GiB },
    };
    const snap: gov.Snapshot = .{ .now_ms = 0, .budget = .{ .memory = 3 * GiB }, .settings = .{ .preemption = false }, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try t.expectEqual(@as(usize, 0), p.evict.len);
    try t.expect(p.overcommitted);
    try t.expectEqual(@as(u64, 4 * GiB), p.guaranteed);
    try t.expectEqual(@as(u64, 1 * GiB), p.shortfall_bytes);
    try t.expectEqual(@as(usize, 2), p.limits.len);
    for (p.limits) |l| {
        try t.expect(l.max >= 2560 * MiB); // no OOM kill
        try t.expect(l.high < 2560 * MiB); // throttle and reclaim instead
    }
}

test "budget shrink, preemption on: running execs are evicted per policy, not overcommitted" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .last_active_ms = 1, .memory_current = 2560 * MiB, .memory_min = 2 * GiB, .memory_default = 2 * GiB, .memory_max = 4 * GiB },
        .{ .id = "b", .state = .running, .last_active_ms = 2, .memory_current = 2560 * MiB, .memory_min = 2 * GiB, .memory_default = 2 * GiB, .memory_max = 4 * GiB },
    };
    const snap: gov.Snapshot = .{ .now_ms = 3, .budget = .{ .memory = 3 * GiB }, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{"a"}, try ids(arena.allocator(), p.evict));
    try t.expect(!p.overcommitted);
    try t.expectEqual(@as(u64, 0), p.shortfall_bytes);
    for (p.limits) |l| try t.expect(l.max >= 2560 * MiB);
}

test "a request that can never fit is rejected at once and blocks nobody" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const reqs = [_]gov.Request{
        .{ .id = "huge", .memory_default = 7 * GiB, .memory_max = 8 * GiB, .priority = 9, .arrived_ms = 0 },
        .{ .id = "inverted", .memory_default = 2 * GiB, .memory_max = 1 * GiB, .arrived_ms = 0 },
        .{ .id = "ok", .memory_default = 256 * MiB, .arrived_ms = 1 },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 2, .budget = budget6, .instances = &.{}, .requests = &reqs });
    try t.expectEqual(@as(usize, 2), p.reject.len);
    for (p.reject) |r| try t.expectEqual(gov.RejectReason.never_fits, r.reason);
    try t.expectEqual(@as(usize, 0), p.queue.len);
    try t.expectEqual(@as(usize, 1), p.admit.len);
    try t.expectEqualStrings("ok", p.admit[0].id);
}

test "no exec is preempted for a request that will not be admitted this tick" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const first = [_]gov.Request{.{ .id = "a", .memory_default = 3 * GiB }};
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = budget6, .instances = &.{}, .requests = &first });
    try t.expectEqual(@as(usize, 1), p0.admit.len);
    // a (fresh, so protected) and b run at priority 0, over the high
    // watermark. A priority-5 request could only fit by evicting a too.
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 3300 * MiB, .memory_default = 3 * GiB, .memory_high = p0.admit[0].high },
        .{ .id = "b", .state = .running, .memory_current = 1900 * MiB },
    };
    const reqs = [_]gov.Request{.{ .id = "r", .priority = 5, .memory_default = 3 * GiB, .arrived_ms = 500 }};
    const p1 = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = budget6, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(usize, 0), p1.evict.len);
    try t.expectEqual(@as(usize, 0), p1.admit.len);
    try t.expectEqual(@as(usize, 1), p1.queue.len);
}

test "aging: a long-waiting low-priority request is not starved by newer high-priority ones" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 1;
    const reqs = [_]gov.Request{
        .{ .id = "old-low", .priority = -5, .memory_default = 256 * MiB, .arrived_ms = 0 },
        .{ .id = "new-high", .priority = 5, .memory_default = 256 * MiB, .arrived_ms = 299_000 },
    };
    var snap: gov.Snapshot = .{ .now_ms = 300_000, .budget = b, .settings = .{ .aging_ms = 30_000, .head_timeout_ms = 0 }, .instances = &.{}, .requests = &reqs };
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p.admit.len);
    try t.expectEqualStrings("old-low", p.admit[0].id);
    snap.settings.aging_ms = 0; // aging off: strict priority
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqualStrings("new-high", p2.admit[0].id);
}

test "admission does not spend eviction reclaim before a snapshot shows it" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB };
    var insts = [_]gov.Instance{.{ .id = "i", .state = .idle, .last_active_ms = 0, .memory_current = 600 * MiB }};
    const reqs = [_]gov.Request{.{ .id = "r", .memory_min = 64 * MiB, .memory_default = 300 * MiB, .arrived_ms = 1 }};
    const snap: gov.Snapshot = .{ .now_ms = 2, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .requests = &reqs };
    // anon unknown: i is evicted, r waits for the reclaim to show.
    const p = try g.plan(arena.allocator(), snap);
    try expectIds(&.{"i"}, try ids(arena.allocator(), p.evict));
    try t.expectEqual(@as(usize, 0), p.admit.len);
    try t.expectEqual(gov.QueueReason.reclaiming, p.queue[0].reason);
    // Known anon is not credited either: nothing counts until the victim
    // is gone and a fresh charge reading shows the bytes back.
    insts[0].memory_anon = 500 * MiB;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p2.evict.len);
    try t.expectEqual(@as(usize, 0), p2.admit.len);
    // Gone, but the parent still holds 600 MiB of its file cache: no room.
    insts[0] = .{ .id = "i", .state = .evicted };
    var s3 = snap;
    s3.parent_memory_current = 600 * MiB;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), s3)).admit.len);
    s3.parent_memory_current = 100 * MiB;
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), s3)).admit.len);
}

test "admission is gated while global PSI some is high, with hysteresis; NaN counts as pressure" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const reqs = [_]gov.Request{.{ .id = "r", .memory_default = 256 * MiB }};
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = budget6, .settings = .{ .admit_psi_some = 50, .admit_psi_resume = 25 }, .instances = &.{}, .requests = &reqs };
    snap.psi.some_avg10 = 60;
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p0.admit.len);
    try t.expectEqual(gov.QueueReason.pressure, p0.queue[0].reason);
    snap.psi.some_avg10 = 30; // under the gate, above resume: still gated
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).admit.len);
    snap.psi.some_avg10 = 10;
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), snap)).admit.len);
    snap.psi.some_avg10 = 30; // ungated and under the gate: stays open
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), snap)).admit.len);
    snap.psi.some_avg10 = std.math.nan(f32);
    try t.expectEqual(gov.QueueReason.pressure, (try g.plan(arena.allocator(), snap)).queue[0].reason);
}

test "anti-thrash: a pressure-evicted instance backs off before resuming, longer each cycle" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB };
    const st: gov.Settings = .{ .hibernation = false, .resume_backoff_ms = 30_000 };
    // y runs at 700 MiB (between the watermarks); x idles at 300 MiB.
    var insts = [_]gov.Instance{
        .{ .id = "y", .state = .running, .memory_current = 700 * MiB },
        .{ .id = "x", .state = .idle, .last_active_ms = 0, .memory_current = 300 * MiB },
    };
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = b, .settings = st, .instances = &insts });
    try expectIds(&.{"x"}, try ids(arena.allocator(), p0.evict));
    try t.expectEqual(gov.EvictReason.pressure, p0.evict[0].reason);
    insts[1].state = .evicted;
    insts[1].memory_current = 0;
    const want = [_]gov.Request{.{ .id = "x", .kind = .@"resume", .memory_default = 128 * MiB, .arrived_ms = 2000 }};
    var snap: gov.Snapshot = .{ .now_ms = 2000, .budget = b, .settings = st, .instances = &insts, .requests = &want, .parent_memory_current = 700 * MiB };
    // Still above the low watermark: x must wait out its backoff.
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p1.admit.len);
    try t.expectEqual(gov.QueueReason.backoff, p1.queue[0].reason);
    snap.now_ms = 31_001;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p2.admit.len);
    // Evicted for pressure again: the next backoff is longer (2x).
    insts[1] = .{ .id = "x", .state = .idle, .last_active_ms = 0, .memory_current = 300 * MiB };
    const p3 = try g.plan(arena.allocator(), .{ .now_ms = 50_000, .budget = b, .settings = st, .instances = &insts });
    try expectIds(&.{"x"}, try ids(arena.allocator(), p3.evict));
    insts[1].state = .evicted;
    insts[1].memory_current = 0;
    snap.now_ms = 50_000 + 45_000; // past 1x, inside 2x
    try t.expectEqual(gov.QueueReason.backoff, (try g.plan(arena.allocator(), snap)).queue[0].reason);
    // Once pressure clears (under the low watermark, PSI calm) for
    // resume_calm_ticks consecutive ticks, the backoff is waived.
    insts[0].memory_current = 200 * MiB;
    snap.parent_memory_current = 200 * MiB;
    var k: u32 = 1;
    while (k < st.resume_calm_ticks) : (k += 1)
        try t.expectEqual(gov.QueueReason.backoff, (try g.plan(arena.allocator(), snap)).queue[0].reason);
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), snap)).admit.len);
}

test "max_active is enforced against residents already over the cap" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 1;
    const insts = [_]gov.Instance{
        .{ .id = "new", .state = .idle, .last_active_ms = 9 },
        .{ .id = "old", .state = .idle, .last_active_ms = 1 },
        .{ .id = "run", .state = .running, .last_active_ms = 9 },
    };
    const snap: gov.Snapshot = .{ .now_ms = 10, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{ "old", "new" }, try ids(arena.allocator(), p.evict));
    for (p.evict) |e| try t.expectEqual(gov.EvictReason.slot, e.reason);
    try t.expectEqual(@as(u32, 1), p.active);
}

test "byte sums saturate instead of overflowing" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const big = std.math.maxInt(u64) / 2 + 1;
    const b: gov.Budget = .{ .memory = std.math.maxInt(u64), .high_watermark = 1, .low_watermark = 1 };
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_min = big, .memory_default = big, .memory_max = big, .memory_high = big },
        .{ .id = "b", .state = .running, .memory_min = big, .memory_default = big, .memory_max = big, .memory_high = big },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .settings = .{ .preemption = false }, .instances = &insts });
    try t.expect(p.allocated <= p.pool);
}

test "NaN or infinite PSI is treated as pressure, not as calm" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const insts = [_]gov.Instance{
        .{ .id = "i1", .state = .idle, .last_active_ms = 5, .memory_current = 64 * MiB },
        .{ .id = "i2", .state = .idle, .last_active_ms = 2, .memory_current = 64 * MiB },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 6, .budget = budget6, .settings = .{ .hibernation = false }, .instances = &insts, .psi = .{ .full_avg10 = std.math.nan(f32) } });
    try expectIds(&.{"i2"}, try ids(arena.allocator(), p.evict));
    const busy: gov.Instance = .{ .id = "x", .state = .running, .psi = .{ .some_avg10 = std.math.nan(f32) } };
    try t.expect(busy.isBusy(&.{}));
}

test "watermarks use exact integer math" {
    const m: u64 = (1 << 53) + 1; // not representable as f64
    const b: gov.Budget = .{ .memory = m, .high_watermark = 1, .low_watermark = 0.5 };
    try t.expectEqual(m, b.highBytes());
    try t.expectEqual(m / 2, b.lowBytes());
    const nan: gov.Budget = .{ .memory = m, .high_watermark = std.math.nan(f64) };
    try t.expectEqual(@as(u64, 0), nan.highBytes());
}

// ------------------------------------------------ r43 regression tests

test "F1 overcommit: parent max = pool, high = pool - headroom, oom.group on every instance" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const reqs = [_]gov.Request{.{ .id = "n", .memory_default = 256 * MiB }};
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = budget6, .instances = &.{}, .requests = &reqs, .parent_memory_current = 0 });
    try t.expectEqual(budget6.pool(), p.parent.max);
    try t.expectEqual(budget6.pool() - (gov.Settings{}).parent_headroom, p.parent.high);
    try t.expect(p.oom_group);
    try t.expect(p.admit[0].oom_group);
}

test "F1 overcommit: a kernel OOM kill (memory.events) evicts that one instance and is counted" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{ .hibernation = false }, gov.policy.fair_share);
    defer g.deinit();
    var insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 512 * MiB, .oom_kill = 2 },
        .{ .id = "b", .state = .running, .memory_current = 512 * MiB },
    };
    const snap: gov.Snapshot = .{ .now_ms = 0, .budget = budget6, .settings = .{ .hibernation = false }, .instances = &insts };
    // First sight: the existing count is the baseline, not a new kill.
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).oom_kills.len);
    insts[0].oom_kill = 3;
    insts[0].memory_current = 0;
    const p = try g.plan(arena.allocator(), snap);
    try expectIds(&.{"a"}, p.oom_kills);
    try expectIds(&.{"a"}, try ids(arena.allocator(), p.evict));
    try t.expectEqual(gov.EvictReason.oom_killed, p.evict[0].reason);
    try t.expectEqual(@as(u64, 1), g.oom_kills_total);
    // Same count again: not counted twice.
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).oom_kills.len);
    try t.expectEqual(@as(u64, 1), g.oom_kills_total);
}

test "F1 strict: sum(memory.max) <= pool - parent_reserve across ticks, overshoot and arrivals" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hard_limit_mode = .strict, .hibernation = false };
    var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g.deinit();
    const cap = budget6.pool() - st.parent_reserve;
    var insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 900 * MiB, .memory_default = 1 * GiB, .psi = .{ .some_avg10 = 50 } },
        .{ .id = "b", .state = .running, .memory_current = 2 * GiB, .memory_default = 1 * GiB, .psi = .{ .some_avg10 = 50 } },
        .{ .id = "c", .state = .idle, .last_active_ms = 0, .memory_current = 100 * MiB },
    };
    const reqs = [_]gov.Request{.{ .id = "n", .memory_default = 1 * GiB }};
    var now: i64 = 0;
    var maxes = std.StringHashMap(u64).init(t.allocator);
    defer maxes.deinit();
    while (now < 60_000) : (now += 1000) {
        const p = try g.plan(arena.allocator(), .{ .now_ms = now, .budget = budget6, .settings = st, .instances = &insts, .requests = if (now == 5000) &reqs else &.{}, .parent_memory_current = 3 * GiB });
        try t.expect(p.hard_max_total <= cap);
        try t.expect(p.allocated <= cap);
        // Applying the plan in order (evictions, then limits in list order)
        // never exceeds the cap either.
        for (p.evict) |e| {
            _ = maxes.remove(e.id);
            for (&insts) |*i| if (std.mem.eql(u8, i.id, e.id)) {
                i.state = .evicted;
                i.memory_current = 0;
            };
        }
        for (p.limits) |l| {
            try maxes.put(l.id, l.max);
            var sum: u128 = 0;
            var it = maxes.valueIterator();
            while (it.next()) |v| sum += v.*;
            try t.expect(sum <= cap);
        }
        for (&insts) |*i| if (i.state != .evicted) if (maxes.get(i.id)) |m| {
            i.limit_max = m;
            i.memory_current = @min(i.memory_current + 64 * MiB, m); // keeps growing up to its cap
        };
    }
}

test "F2: a parent shrink is staged until a fresh charge reading fits, then applied" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const insts = [_]gov.Instance{.{ .id = "r", .state = .running, .memory_current = 1 * GiB, .memory_min = 64 * MiB, .memory_high = 3 * GiB, .limit_max = 4 * GiB }};
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = budget6, .instances = &insts, .parent_memory_current = 2 * GiB };
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(budget6.pool(), p0.parent.max);
    snap.parent_memory_max = p0.parent.max;
    // Shrink to 1.5 GiB while 2 GiB is charged: parent max stays, the target
    // is pending, the child's limits come down first.
    snap.budget = .{ .memory = 1536 * MiB };
    snap.now_ms = 1000;
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(p0.parent.max, p1.parent.max);
    try t.expectEqual(@as(u64, 1536 * MiB), p1.pending_parent_max);
    try t.expect(p1.parent.high < 1536 * MiB);
    try t.expectEqual(@as(usize, 1), p1.limits.len);
    try t.expect(p1.limits[0].high <= 1536 * MiB);
    try t.expect(p1.limits[0].max >= 1 * GiB); // never under usage (no OOM)
    // Fresh reading at the new budget: applied.
    snap.parent_memory_current = 1400 * MiB;
    snap.now_ms = 2000;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(u64, 1536 * MiB), p2.parent.max);
    try t.expectEqual(@as(u64, 0), p2.pending_parent_max);
}

test "jf2-admit2: a parent shrink lands on raw memory.current, never on committed (committed < target < raw)" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hibernation = false, .shrink_converge_ticks = 2 };
    var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g.deinit();
    // 600 MiB committed (anon), the rest of a 1.8 GiB charge dirty cache
    // and slab that reclaim cannot drop on demand.
    const insts = [_]gov.Instance{.{ .id = "w", .state = .running, .memory_current = 1800 * MiB, .memory_committed = 600 * MiB, .memory_min = 64 * MiB, .memory_high = 3 * GiB, .limit_max = 4 * GiB }};
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = budget6, .settings = st, .instances = &insts, .parent_memory_current = 600 * MiB, .parent_memory_raw = 1800 * MiB };
    const p0 = try g.plan(arena.allocator(), snap);
    snap.parent_memory_max = p0.parent.max;
    // Target 1 GiB: committed (600 MiB) is under it, raw (1.8 GiB) is not.
    snap.budget = .{ .memory = 1 * GiB };
    var tick: u32 = 0;
    while (tick < 5) : (tick += 1) {
        snap.now_ms += 1000;
        const p = try g.plan(arena.allocator(), snap);
        // Staged: the applied max stays, the target is pending.
        try t.expectEqual(p0.parent.max, p.parent.max);
        try t.expectEqual(@as(u64, 1 * GiB), p.pending_parent_max);
        // Past the converge ticks nothing is evicted for it either: the
        // committed charge already fits; the per-instance highs reclaim.
        try t.expectEqual(@as(usize, 0), p.evict.len);
    }
    // Raw falls under the target: the shrink lands.
    snap.parent_memory_raw = 900 * MiB;
    snap.now_ms += 1000;
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(u64, 1 * GiB), p.parent.max);
    try t.expectEqual(@as(u64, 0), p.pending_parent_max);
}

test "F2: a shrink that does not converge evicts by policy (preemption on) or reports shrink_blocked (off)" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    for ([_]bool{ true, false }) |preempt| {
        const st: gov.Settings = .{ .preemption = preempt, .hibernation = false, .shrink_converge_ticks = 3 };
        var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
        defer g.deinit();
        // Equal priorities (pressure never preempts a peer), and the charge
        // (file cache etc.) stays above the new pool.
        const insts = [_]gov.Instance{
            .{ .id = "lo", .state = .running, .last_active_ms = 1, .memory_current = 100 * MiB, .memory_min = 16 * MiB },
            .{ .id = "hi", .state = .running, .last_active_ms = 2, .memory_current = 100 * MiB, .memory_min = 16 * MiB },
        };
        const b: gov.Budget = .{ .memory = 1 * GiB };
        var snap: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = st, .instances = &insts, .parent_memory_current = 1100 * MiB, .parent_memory_max = 2 * GiB };
        var tick: u32 = 0;
        while (tick < 3) : (tick += 1) {
            snap.now_ms += 1000;
            const p = try g.plan(arena.allocator(), snap);
            try t.expectEqual(@as(u64, 1 * GiB), p.pending_parent_max);
            try t.expectEqual(@as(usize, 0), p.evict.len);
            try t.expect(!p.shrink_blocked);
        }
        snap.now_ms += 1000;
        const p = try g.plan(arena.allocator(), snap);
        if (preempt) {
            try t.expect(p.evict.len > 0);
            try t.expectEqualStrings("lo", p.evict[0].id);
            try t.expectEqual(gov.EvictReason.shrink, p.evict[0].reason);
            try t.expect(!p.shrink_blocked);
        } else {
            try t.expectEqual(@as(usize, 0), p.evict.len);
            try t.expect(p.shrink_blocked);
        }
    }
}

test "F3: max_active = 0 disables admission: rejected, not queued" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 0;
    const insts = [_]gov.Instance{.{ .id = "keep", .state = .running }};
    const reqs = [_]gov.Request{ .{ .id = "x" }, .{ .id = "y", .kind = .@"resume" } };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(usize, 0), p.queue.len);
    try t.expectEqual(@as(usize, 0), p.admit.len);
    try t.expectEqual(@as(usize, 2), p.reject.len);
    for (p.reject) |r| try t.expectEqual(gov.RejectReason.admission_disabled, r.reason);
    try t.expectEqual(@as(usize, 0), p.evict.len); // residents left alone
}

test "F4: running execs are never speculative reclaim victims" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB };
    const insts = [_]gov.Instance{.{ .id = "run", .state = .running, .priority = -5, .memory_current = 700 * MiB }};
    const reqs = [_]gov.Request{.{ .id = "vip", .priority = 9, .memory_default = 400 * MiB, .arrived_ms = 0 }};
    const p = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(usize, 0), p.evict.len);
    try t.expectEqual(gov.QueueReason.memory, p.queue[0].reason);
}

test "F4: victims are not committed unless their bytes would suffice" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB };
    const insts = [_]gov.Instance{
        .{ .id = "run", .state = .running, .memory_current = 600 * MiB },
        .{ .id = "i1", .state = .idle, .last_active_ms = 0, .memory_current = 50 * MiB },
        .{ .id = "i2", .state = .idle, .last_active_ms = 0, .memory_current = 50 * MiB },
    };
    // Needs ~430 MiB freed; the idle ones hold 100 MiB: evict nothing.
    const reqs = [_]gov.Request{.{ .id = "r", .memory_default = 600 * MiB, .arrived_ms = 0 }};
    const p = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(usize, 0), p.evict.len);
    try t.expectEqual(@as(usize, 1), p.queue.len);
}

test "F4: victims in flight are neither re-evicted nor credited before they are gone" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{ .hibernation = false }, gov.policy.fair_share);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB };
    var insts = [_]gov.Instance{.{ .id = "i", .state = .idle, .last_active_ms = 0, .memory_current = 600 * MiB }};
    const reqs = [_]gov.Request{.{ .id = "r", .memory_default = 300 * MiB, .arrived_ms = 0 }};
    var snap: gov.Snapshot = .{ .now_ms = 1000, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .requests = &reqs };
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 1), p0.evict.len);
    // Next snapshot still shows i resident (teardown in progress).
    snap.now_ms = 2000;
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p1.evict.len);
    try t.expectEqual(@as(usize, 0), p1.admit.len);
    try t.expectEqual(gov.QueueReason.reclaiming, p1.queue[0].reason);
    // Gone, but no fresh charge reading yet: still not credited.
    insts[0] = .{ .id = "i", .state = .evicted };
    snap.now_ms = 3000;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).admit.len);
    snap.parent_memory_current = 50 * MiB;
    snap.now_ms = 4000;
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), snap)).admit.len);
}

test "F5: max_active lowered below the running count, preemption off: slot_shortfall reported" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    var b = budget6;
    b.max_active = 1;
    const insts = [_]gov.Instance{
        .{ .id = "r1", .state = .running },
        .{ .id = "r2", .state = .running },
        .{ .id = "r3", .state = .running },
        .{ .id = "i", .state = .idle, .last_active_ms = 0 },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 1, .budget = b, .settings = .{ .preemption = false, .hibernation = false }, .instances = &insts });
    try expectIds(&.{"i"}, try ids(arena.allocator(), p.evict));
    try t.expectEqual(@as(u32, 3), p.active);
    try t.expectEqual(@as(u32, 2), p.slot_shortfall);
    // Preemption on: no shortfall.
    const p2 = try g.plan(arena.allocator(), .{ .now_ms = 1, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts });
    try t.expectEqual(@as(u32, 0), p2.slot_shortfall);
    try t.expectEqual(@as(u32, 1), p2.active);
}

test "F5: u64-max minima: exact u128 totals, no wrap, no saturation" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const M = std.math.maxInt(u64);
    const b: gov.Budget = .{ .memory = M, .high_watermark = 1, .low_watermark = 1 };
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_min = M, .memory_default = M, .memory_max = M, .memory_high = M, .memory_current = M },
        .{ .id = "b", .state = .running, .memory_min = M, .memory_default = M, .memory_max = M, .memory_high = M, .memory_current = M },
        .{ .id = "c", .state = .running, .memory_min = M, .memory_default = M, .memory_max = M, .memory_current = M },
    };
    const reqs = [_]gov.Request{.{ .id = "r", .memory_min = M, .memory_default = M, .memory_max = M }};
    for ([_]gov.HardLimitMode{ .overcommit, .strict }) |mode| {
        const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .settings = .{ .preemption = false, .hard_limit_mode = mode }, .instances = &insts, .requests = &reqs });
        try t.expectEqual(@as(u128, 3) * M, p.guaranteed);
        try t.expectEqual(@as(u128, 3) * M, p.used_before);
        const spool: u128 = if (mode == .strict) M - (gov.Settings{}).parent_reserve else M;
        try t.expectEqual(@as(u128, 3) * M - spool, p.shortfall_bytes);
        try t.expect(p.overcommitted);
        try t.expect(p.allocated <= spool);
        if (mode == .strict) try t.expect(p.hard_max_total <= spool);
        try t.expectEqual(@as(usize, 0), p.admit.len);
    }
}

test "HIGH: a large head gets reserved room after the backfill window, then preempts or is rejected at the timeout" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const b: gov.Budget = .{ .memory = 4 * GiB };
    const st: gov.Settings = .{ .hibernation = false, .backfill_window_ms = 10_000, .head_timeout_ms = 30_000, .aging_ms = 0 };
    var g = gov.Governor.init(b);
    var insts = [_]gov.Instance{
        .{ .id = "r1", .state = .running, .priority = -1, .memory_current = 1 * GiB, .memory_default = 1 * GiB },
        .{ .id = "r2", .state = .running, .priority = 0, .memory_current = 1 * GiB, .memory_default = 1 * GiB },
    };
    const reqs = [_]gov.Request{
        .{ .id = "big", .memory_default = 2 * GiB, .memory_max = 4 * GiB, .arrived_ms = 0 },
        .{ .id = "small", .priority = -2, .memory_default = 256 * MiB, .arrived_ms = 1 },
    };
    var snap: gov.Snapshot = .{ .now_ms = 1000, .budget = b, .settings = st, .instances = &insts, .requests = &reqs };
    // Inside the window: small backfills past big.
    const p0 = try g.plan(arena.allocator(), snap);
    try t.expectEqualStrings("small", p0.admit[0].id);
    // Past the window: nothing passes big, and the split leaves its room.
    snap.now_ms = 11_000;
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p1.admit.len);
    try t.expectEqual(gov.QueueReason.behind, p1.queue[1].reason);
    try t.expect(p1.allocated + 2 * GiB <= b.pool());
    // r1 finishes: its room goes to big, not to small.
    insts[0] = .{ .id = "r1", .state = .evicted };
    snap.now_ms = 12_000;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqualStrings("big", p2.admit[0].id);
    // Never-finishing residents: at the timeout big preempts the lowest
    // priority runner below its own priority...
    insts[0] = .{ .id = "r1", .state = .running, .priority = -1, .memory_current = 1 * GiB, .memory_default = 1 * GiB };
    snap.now_ms = 30_000;
    const p3 = try g.plan(arena.allocator(), snap);
    try expectIds(&.{"r1"}, try ids(arena.allocator(), p3.evict));
    try t.expectEqual(gov.EvictReason.preempted, p3.evict[0].reason);
    try t.expectEqual(gov.QueueReason.reclaiming, p3.queue[0].reason);
    // ...and with preemption off it is rejected instead of stalling the queue,
    // after which small proceeds.
    snap.settings.preemption = false;
    const p4 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(gov.RejectReason.starved_timeout, p4.reject[0].reason);
    try t.expectEqualStrings("small", p4.admit[0].id);
}

test "MEDIUM: never shed a passive resident and waive a backoff in the same tick" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hibernation = false, .resume_calm_ticks = 1, .resume_backoff_ms = 60_000 };
    var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB };
    // x is evicted for pressure.
    var insts = [_]gov.Instance{
        .{ .id = "x", .state = .idle, .last_active_ms = 0, .memory_current = 700 * MiB },
        .{ .id = "y", .state = .idle, .last_active_ms = 5, .memory_current = 300 * MiB },
    };
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = b, .settings = st, .instances = &insts });
    try expectIds(&.{"x"}, try ids(arena.allocator(), p0.evict));
    insts[0] = .{ .id = "x", .state = .evicted };
    // Calm (300 MiB used), but resuming x at 700 MiB needs y shed: the
    // waiver and the shed may not happen in the same tick.
    const want = [_]gov.Request{.{ .id = "x", .kind = .@"resume", .memory_default = 700 * MiB, .arrived_ms = 2000 }};
    const p1 = try g.plan(arena.allocator(), .{ .now_ms = 2000, .budget = b, .settings = st, .instances = &insts, .requests = &want, .parent_memory_current = 300 * MiB });
    try t.expectEqual(@as(usize, 0), p1.evict.len);
    try t.expectEqual(@as(usize, 0), p1.admit.len);
    // A smaller resume fits without shedding: waived and admitted.
    const small = [_]gov.Request{.{ .id = "x", .kind = .@"resume", .memory_default = 300 * MiB, .arrived_ms = 2000 }};
    const p2 = try g.plan(arena.allocator(), .{ .now_ms = 3000, .budget = b, .settings = st, .instances = &insts, .requests = &small, .parent_memory_current = 300 * MiB });
    try t.expectEqual(@as(usize, 0), p2.evict.len);
    try t.expectEqual(@as(usize, 1), p2.admit.len);
}

// ---------------------------------------------------------------- h-c8

fn findInst(insts: []gov.Instance, id: []const u8) ?*gov.Instance {
    for (insts) |*i| if (std.mem.eql(u8, i.id, id)) return i;
    return null;
}

fn appliedMax(insts: []const gov.Instance, admits: []const gov.Admit) u128 {
    var sum: u128 = 0;
    for (insts) |i| if (i.state != .evicted) {
        sum += i.limit_max;
    };
    for (admits) |ad| sum += ad.max;
    return sum;
}

test "h-c8 strict: caps of victims still being torn down count against the total" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hard_limit_mode = .strict, .idle_timeout_ms = 15_000 };
    var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g.deinit();
    const cap = budget6.pool() - st.parent_reserve;
    // Applied: a 2.5 GiB + v 3 GiB = 5.5 GiB <= cap. v idles out this tick;
    // its cgroup (and its 3 GiB memory.max) lives until teardown completes.
    var insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_current = 2 * GiB, .memory_high = 2 * GiB, .limit_max = 2560 * MiB, .memory_default = 1 * GiB, .memory_max = 4 * GiB, .psi = .{ .some_avg10 = 50 } },
        .{ .id = "v", .state = .idle, .last_active_ms = -100_000, .memory_current = 100 * MiB, .memory_high = 1 * GiB, .limit_max = 3 * GiB },
    };
    const reqs = [_]gov.Request{.{ .id = "n", .memory_default = 512 * MiB, .memory_max = 1 * GiB }};
    var now: i64 = 0;
    var tick: u32 = 0;
    while (tick < 4) : (tick += 1) {
        const p = try g.plan(arena.allocator(), .{ .now_ms = now, .budget = budget6, .settings = st, .instances = &insts, .requests = if (tick == 0) &reqs else &.{}, .parent_memory_current = 2 * GiB });
        if (tick == 0) try expectIds(&.{"v"}, try ids(arena.allocator(), p.evict));
        // Apply in order with v's cap still in force (teardown takes two
        // ticks): the sum of applied maxes never exceeds the cap.
        for (p.limits) |l| {
            findInst(&insts, l.id).?.limit_max = l.max;
            try t.expect(appliedMax(&insts, p.admit) <= cap);
        }
        try t.expect(appliedMax(&insts, p.admit) <= cap);
        if (tick == 1) {
            insts[1].state = .evicted; // teardown confirmed
            insts[1].memory_current = 0;
            insts[1].limit_max = 0;
        }
        now += 1000;
    }
}

test "h-c8: an OOM kill in a recreated cgroup (same id, counter restarted) is still counted" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hibernation = false };
    var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g.deinit();
    var insts = [_]gov.Instance{.{ .id = "a", .state = .running, .memory_current = 512 * MiB, .cgroup_gen = 1 }};
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = budget6, .settings = st, .instances = &insts };
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).oom_kills.len);
    insts[0].oom_kill = 1;
    snap.now_ms = 1000;
    try expectIds(&.{"a"}, (try g.plan(arena.allocator(), snap)).oom_kills);
    // Torn down; the final sample (same generation) is not a new kill.
    insts[0] = .{ .id = "a", .state = .evicted, .oom_kill = 1, .cgroup_gen = 1 };
    snap.now_ms = 2000;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).oom_kills.len);
    // Resumed in a new cgroup (generation 2) and OOM-killed before the
    // first sample: its counter reads 1 again, which is a new kill.
    insts[0] = .{ .id = "a", .state = .running, .oom_kill = 1, .cgroup_gen = 2 };
    snap.now_ms = 3000;
    try expectIds(&.{"a"}, (try g.plan(arena.allocator(), snap)).oom_kills);
    snap.now_ms = 4000;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).oom_kills.len);
    try t.expectEqual(@as(u64, 2), g.oom_kills_total);
    // Without generations (0): a counter that went down was reset, and the
    // next rise is a kill.
    var g2 = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g2.deinit();
    insts[0] = .{ .id = "a", .state = .running, .oom_kill = 3 };
    _ = try g2.plan(arena.allocator(), snap);
    insts[0].oom_kill = 0; // recreated
    _ = try g2.plan(arena.allocator(), snap);
    insts[0].oom_kill = 1;
    try expectIds(&.{"a"}, (try g2.plan(arena.allocator(), snap)).oom_kills);
}

test "h-c8: reclaim credit needs a direct parent sample taken after the teardown is confirmed" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{ .hibernation = false }, gov.policy.fair_share);
    defer g.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB };
    var insts = [_]gov.Instance{.{ .id = "i", .state = .idle, .last_active_ms = 0, .memory_current = 600 * MiB }};
    const reqs = [_]gov.Request{.{ .id = "r", .memory_default = 300 * MiB, .arrived_ms = 0 }};
    var snap: gov.Snapshot = .{ .now_ms = 1000, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts, .requests = &reqs };
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), snap)).evict.len);
    // Still resident (teardown in progress), with a direct reading: that
    // reading predates the teardown, so it cannot credit the victim.
    snap.now_ms = 2000;
    snap.parent_memory_current = 600 * MiB;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).admit.len);
    // Gone, no reading: not credited (its file cache may still be charged).
    insts[0] = .{ .id = "i", .state = .evicted };
    snap.parent_memory_current = null;
    snap.now_ms = 3000;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).admit.len);
    // An indirect estimate (base cgroup minus the runtime reserve) is not a
    // direct sample either.
    snap.base_memory_current = 100 * MiB;
    snap.now_ms = 4000;
    try t.expectEqual(@as(usize, 0), (try g.plan(arena.allocator(), snap)).admit.len);
    snap.base_memory_current = 0;
    snap.parent_memory_current = 50 * MiB;
    snap.now_ms = 5000;
    try t.expectEqual(@as(usize, 1), (try g.plan(arena.allocator(), snap)).admit.len);
}

test "h-c8: the parent max is lowered only on a direct parent sample, not the base estimate" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.initAlloc(t.allocator, budget6, .{}, gov.policy.fair_share);
    defer g.deinit();
    const insts = [_]gov.Instance{.{ .id = "r", .state = .running, .memory_current = 600 * MiB, .memory_min = 64 * MiB }};
    const b: gov.Budget = .{ .memory = 1536 * MiB, .runtime_reserve = 512 * MiB };
    // Applied parent max 6 GiB, shrinking to 1 GiB. The base reading minus
    // the reserve guess (1.4 - 0.5 GiB) looks converged, but the real
    // parent charge is unknown: stay staged.
    var snap: gov.Snapshot = .{ .now_ms = 1000, .budget = b, .instances = &insts, .base_memory_current = 1400 * MiB, .parent_memory_max = 6 * GiB };
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(u64, 6 * GiB), p.parent.max);
    try t.expectEqual(b.pool(), p.pending_parent_max);
    snap.parent_memory_current = 900 * MiB;
    snap.now_ms = 2000;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(b.pool(), p2.parent.max);
    try t.expectEqual(@as(u64, 0), p2.pending_parent_max);
}

test "h-c8: each timed-out head preempts only below its own priority" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB };
    const st: gov.Settings = .{ .hibernation = false, .backfill_window_ms = 10_000, .head_timeout_ms = 30_000, .aging_ms = 0 };
    var g = gov.Governor.init(b);
    const insts = [_]gov.Instance{
        .{ .id = "x", .state = .running, .priority = 2, .memory_current = 700 * MiB, .memory_min = 16 * MiB },
        .{ .id = "z", .state = .running, .priority = 9, .memory_current = 150 * MiB, .memory_min = 16 * MiB },
    };
    // r1 (priority 5) cannot fit even preempting x; r2 (priority 0) could,
    // but x outranks it.
    const reqs = [_]gov.Request{
        .{ .id = "r1", .priority = 5, .memory_min = 16 * MiB, .memory_default = 800 * MiB, .arrived_ms = 0 },
        .{ .id = "r2", .priority = 0, .memory_min = 16 * MiB, .memory_default = 300 * MiB, .arrived_ms = 0 },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 40_000, .budget = b, .settings = st, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(usize, 0), p.evict.len);
    try t.expectEqual(@as(usize, 2), p.reject.len);
    for (p.reject) |r| try t.expectEqual(gov.RejectReason.starved_timeout, r.reason);
}

test "h-c8: a reserved head's room survives hysteresis in the final allocation" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const b: gov.Budget = .{ .memory = 6 * GiB, .runtime_reserve = 128 * MiB, .max_active = 1 };
    const st: gov.Settings = .{ .hibernation = false, .backfill_window_ms = 10_000, .head_timeout_ms = 300_000, .aging_ms = 0 };
    var g = gov.Governor.initAlloc(t.allocator, b, st, gov.policy.fair_share);
    defer g.deinit();
    // a is busy and gets the pool lent to it.
    const insts = [_]gov.Instance{.{ .id = "a", .state = .running, .memory_current = 1 * GiB, .memory_default = 1 * GiB, .memory_max = 6 * GiB, .psi = .{ .some_avg10 = 50 } }};
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 100_000, .budget = b, .settings = st, .instances = &insts });
    try t.expect(p0.allocated > b.pool() - 2 * GiB);
    // Inside a's cooldown, a 2 GiB head blocked past its backfill window:
    // its room is reserved even though a's high would be kept.
    const reqs = [_]gov.Request{.{ .id = "h", .memory_default = 2 * GiB, .arrived_ms = 0 }};
    const p1 = try g.plan(arena.allocator(), .{ .now_ms = 101_000, .budget = b, .settings = st, .instances = &insts, .requests = &reqs });
    try t.expectEqual(@as(usize, 0), p1.admit.len);
    try t.expect(p1.allocated + 2 * GiB <= b.pool());
}

test "h-c8: calm does not accrue through ticks that shed residents for slots" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hibernation = false, .resume_calm_ticks = 3, .resume_backoff_ms = 60_000, .cooldown_ms = 0 };
    const b: gov.Budget = .{ .memory = 6 * GiB, .max_active = 2 };
    var g = gov.Governor.initAlloc(t.allocator, b, st, gov.policy.fair_share);
    defer g.deinit();
    const first = [_]gov.Instance{
        .{ .id = "y", .state = .running, .memory_current = 64 * MiB },
        .{ .id = "x", .state = .idle, .last_active_ms = 0, .memory_current = 64 * MiB },
        .{ .id = "s", .state = .idle, .last_active_ms = 500, .memory_current = 64 * MiB },
    };
    const p0 = try g.plan(arena.allocator(), .{ .now_ms = 1000, .budget = b, .settings = st, .instances = &first });
    try expectIds(&.{"x"}, try ids(arena.allocator(), p0.evict));
    try t.expectEqual(gov.EvictReason.slot, p0.evict[0].reason);
    const want = [_]gov.Request{.{ .id = "x", .kind = .@"resume", .memory_default = 64 * MiB, .arrived_ms = 1500 }};
    var now: i64 = 2000;
    // Three calm-looking ticks that each shed a passive resident for a slot.
    var k: u32 = 0;
    while (k < 3) : (k += 1) {
        var names: [2][8]u8 = undefined;
        const n0 = try std.fmt.bufPrint(&names[0], "s{d}a", .{k});
        const n1 = try std.fmt.bufPrint(&names[1], "s{d}b", .{k});
        const insts = [_]gov.Instance{
            .{ .id = "y", .state = .running, .memory_current = 64 * MiB },
            .{ .id = "x", .state = .evicted },
            .{ .id = n0, .state = .idle, .last_active_ms = now - 10, .memory_current = 64 * MiB },
            .{ .id = n1, .state = .idle, .last_active_ms = now - 5, .memory_current = 64 * MiB },
        };
        const p = try g.plan(arena.allocator(), .{ .now_ms = now, .budget = b, .settings = st, .instances = &insts, .requests = &want, .parent_memory_current = 256 * MiB });
        try t.expectEqual(@as(usize, 1), p.evict.len);
        try t.expectEqual(gov.QueueReason.backoff, p.queue[0].reason);
        now += 1000;
    }
    // Calm from here: it takes resume_calm_ticks clean ticks to waive.
    const quiet = [_]gov.Instance{ .{ .id = "y", .state = .running, .memory_current = 64 * MiB }, .{ .id = "x", .state = .evicted } };
    k = 1;
    while (k < st.resume_calm_ticks) : (k += 1) {
        const p = try g.plan(arena.allocator(), .{ .now_ms = now, .budget = b, .settings = st, .instances = &quiet, .requests = &want, .parent_memory_current = 128 * MiB });
        try t.expectEqual(gov.QueueReason.backoff, p.queue[0].reason);
        now += 1000;
    }
    const p = try g.plan(arena.allocator(), .{ .now_ms = now, .budget = b, .settings = st, .instances = &quiet, .requests = &want, .parent_memory_current = 128 * MiB });
    try t.expectEqual(@as(usize, 1), p.admit.len);
}

test "h-c8: time gated by pressure does not count toward the head timeout; an absolute deadline still ends the wait" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hibernation = false, .head_timeout_ms = 10_000, .backfill_window_ms = 5_000, .resume_backoff_ms = 1_000, .aging_ms = 0, .preemption = false };
    const b: gov.Budget = .{ .memory = 1 * GiB };
    var g = gov.Governor.initAlloc(t.allocator, b, st, gov.policy.fair_share);
    defer g.deinit();
    const insts = [_]gov.Instance{.{ .id = "hog", .state = .running, .memory_current = 700 * MiB }};
    const reqs = [_]gov.Request{.{ .id = "r", .memory_default = 300 * MiB, .arrived_ms = 0 }};
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = st, .instances = &insts, .requests = &reqs, .parent_memory_current = 700 * MiB, .psi = .{ .some_avg10 = 80 } };
    // 25 s gated: past 2 x head_timeout of plain waiting, still queued.
    while (snap.now_ms <= 25_000) : (snap.now_ms += 1000) {
        const p = try g.plan(arena.allocator(), snap);
        try t.expectEqual(@as(usize, 0), p.reject.len);
        try t.expectEqual(gov.QueueReason.pressure, p.queue[0].reason);
    }
    // Pressure clears; blocked by memory. The head timeout counts only the
    // eligible wait: not rejected right away...
    snap.psi = .{};
    const p1 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(usize, 0), p1.reject.len);
    try t.expectEqual(gov.QueueReason.memory, p1.queue[0].reason);
    // ...but the absolute deadline (2 x head_timeout + 8 x backoff = 28 s)
    // ends it.
    snap.now_ms = 28_000;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(gov.RejectReason.starved_timeout, p2.reject[0].reason);
}

const Load = struct { ns: u64, admits: usize, evicts: usize, queued: usize };

/// One plan over `n` residents and `n` requests built so that a quadratic
/// planner scans the whole victim list per request: n-1 small idle victims,
/// one hog; half the requests are too big to fit even after evicting every
/// victim (each one searches again), half are small and consume victims.
fn planLoad(n: usize) !Load {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const b: gov.Budget = .{ .memory = 64 * GiB, .max_active = @intCast(4 * n) };
    const insts = try a.alloc(gov.Instance, n);
    const reqs = try a.alloc(gov.Request, n);
    for (insts, 0..) |*i, k| i.* = .{ .id = try std.fmt.allocPrint(a, "i{d}", .{k}), .state = .idle, .last_active_ms = @intCast(k), .memory_current = 1 * MiB, .memory_min = 1 * MiB, .memory_default = 2 * MiB };
    insts[0] = .{ .id = "hog", .state = .running, .memory_current = 40 * GiB, .memory_min = 1 * GiB, .memory_default = 40 * GiB, .memory_max = 48 * GiB };
    for (reqs, 0..) |*r, k| {
        const big = k % 2 == 0;
        r.* = .{ .id = try std.fmt.allocPrint(a, "r{d}", .{k}), .arrived_ms = 1000, .memory_min = 1 * MiB, .memory_default = if (big) 20 * GiB else 2 * MiB, .memory_max = 32 * GiB };
    }
    var g = gov.Governor.init(b);
    const t0 = std.Io.Clock.cpu_thread.now(t.io).toNanoseconds();
    const p = try g.plan(a, .{ .now_ms = 2000, .budget = b, .settings = .{ .hibernation = false }, .instances = insts, .requests = reqs, .parent_memory_current = 40 * GiB });
    const t1 = std.Io.Clock.cpu_thread.now(t.io).toNanoseconds();
    return .{ .ns = @intCast(@max(0, t1 - t0)), .admits = p.admit.len, .evicts = p.evict.len, .queued = p.queue.len };
}

test "bench: 10k instances x 10k requests plan within a CPU-time bound" {
    const r = try planLoad(10_000);
    try t.expect(r.admits > 0);
    try t.expect(r.evicts > 0); // the cursor really moved
    try t.expect(r.queued >= 5_000); // every big request searched and failed
    // Measured on this host (Debug build, thread CPU time): ~40 ms; the
    // pre-fix planner (per-request rescan from the cursor) took ~2.66 s on
    // the same load. 500 ms leaves >10x headroom for slower machines and
    // stays 5x below the quadratic cost. CPU time, not wall time.
    try t.expect(r.ns < 500 * std.time.ns_per_ms);
}

/// jf-chaos C1: the daemon's loop over repeated evictions. Each cycle four
/// 40 MiB instances go idle and are evicted, then all four resume. `direct`
/// = the snapshot carries the base cgroup reading as the parent reading
/// (the fix); without it the evicted bytes pile up in the ghost and
/// admission queues `memory` for good (the chaos judge's wedge).
fn evictionCycles(direct: bool) !u32 {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const b: gov.Budget = .{ .memory = 640 * MiB, .max_active = 16 };
    const st: gov.Settings = .{ .idle_timeout_ms = 1000, .cooldown_ms = 0 };
    var g = gov.Governor.initAlloc(t.allocator, b, st, gov.policy.fair_share);
    defer g.deinit();
    const names = [_][]const u8{ "g1", "g2", "g3", "g4" };
    var now: i64 = 10_000;
    var admitted: u32 = 0;
    for (0..8) |_| {
        // Resident and idle past the timeout: all four are evicted.
        var res: [4]gov.Instance = undefined;
        for (&res, names) |*r, n| r.* = .{ .id = n, .state = .idle, .memory_current = 40 * MiB, .memory_default = 128 * MiB, .memory_max = 256 * MiB, .last_active_ms = now - 5000 };
        const base_full: u64 = 4 * 40 * MiB + 2 * MiB;
        var snap: gov.Snapshot = .{ .now_ms = now, .budget = b, .settings = st, .instances = &res, .base_memory_current = base_full, .parent_memory_current = if (direct) base_full else null };
        try t.expectEqual(@as(usize, 4), (try g.plan(a, snap)).evict.len);
        now += 1000;
        // Gone; each resumes in turn (the daemon plans once per request).
        var gone: [4]gov.Instance = undefined;
        for (&gone, names) |*r, n| r.* = .{ .id = n, .state = .evicted, .memory_default = 128 * MiB, .memory_max = 256 * MiB };
        for (names, 0..) |n, i| {
            const req = [_]gov.Request{.{ .id = n, .kind = .@"resume", .memory_default = 128 * MiB, .memory_max = 256 * MiB, .arrived_ms = now }};
            const base_now: u64 = @as(u64, i) * 40 * MiB + 2 * MiB;
            snap = .{ .now_ms = now, .budget = b, .settings = st, .instances = &gone, .requests = &req, .base_memory_current = base_now, .parent_memory_current = if (direct) base_now else null };
            const p = try g.plan(a, snap);
            if (p.admit.len == 1) {
                admitted += 1;
                gone[i] = .{ .id = n, .state = .idle, .memory_current = 40 * MiB, .memory_default = 128 * MiB, .memory_max = 256 * MiB, .last_active_ms = now };
            }
            now += 100;
        }
        now += 5000;
    }
    return admitted;
}

test "jf-chaos C1: repeated evictions never wedge admission when the parent is read directly" {
    // 8 cycles x 4 resumes, all admitted.
    try t.expectEqual(@as(u32, 32), try evictionCycles(true));
    // Without a direct reading the ghost of ~1.25 GiB of evictions wedges
    // admission (what the daemon did before it passed the base reading).
    try t.expect(try evictionCycles(false) < 32);
}

fn highOf(p: gov.Plan, id: []const u8) ?u64 {
    for (p.limits) |l| if (std.mem.eql(u8, l.id, id)) return l.high;
    return null;
}

fn maxOf(p: gov.Plan, id: []const u8) ?u64 {
    for (p.limits) |l| if (std.mem.eql(u8, l.id, id)) return l.max;
    return null;
}

/// The r181 live-turn invariant: sum(live highs) + sum(other residents'
/// max(min, used)) + overhead <= parent max - lend_reserve.
fn checkLiveInvariant(snap: gov.Snapshot, p: gov.Plan) !void {
    const s = snap.settings;
    const spool = if (s.hard_limit_mode == .strict) p.pool -| s.parent_reserve else p.pool;
    const lend: u64 = if (s.memory_elastic) @intFromFloat(@as(f64, @floatFromInt(spool)) * s.lend_reserve) else 0;
    const pmax = if (p.pending_parent_max > 0) p.pending_parent_max else p.parent.max;
    var sum: u128 = p.overhead;
    for (snap.instances) |i| {
        if (!i.resident()) continue;
        if (i.state == .running and i.live_since_ms != null) {
            sum += highOf(p, i.id) orelse i.memory_high;
        } else sum += @max(i.memory_min, i.memory_current);
    }
    // fracOf rounds through permille: allow 1 MiB.
    try t.expect(sum <= @as(u128, pmax) - lend + 1 * MiB);
}

test "jf2-mem: live turns are demanding: memory.high reaches memory_max while the pool has room; when short, they share by unmet need and idle residents keep only their minimum" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB, .runtime_reserve = 0, .high_watermark = 1, .low_watermark = 1 };
    const st: gov.Settings = .{ .hibernation = false };
    // Room: 3 live turns (codex reservation 72 MiB) and an idle resident.
    const roomy = [_]gov.Instance{
        .{ .id = "t1", .state = .running, .memory_min = 72 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB, .memory_current = 150 * MiB, .live_since_ms = 1 },
        .{ .id = "t2", .state = .running, .memory_min = 72 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB, .memory_current = 30 * MiB, .live_since_ms = 2 },
        .{ .id = "t3", .state = .running, .memory_min = 160 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB, .memory_current = 120 * MiB, .live_since_ms = 3 },
        .{ .id = "idle", .state = .idle, .memory_current = 40 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB },
    };
    const p = try g.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .settings = st, .instances = &roomy });
    try checkInvariants(.{ .now_ms = 0, .budget = b, .settings = st, .instances = &roomy }, p);
    try checkLiveInvariant(.{ .now_ms = 0, .budget = b, .settings = st, .instances = &roomy }, p);
    for (p.limits) |l| {
        if (l.id[0] == 't') try t.expectEqual(@as(u64, 256 * MiB), l.high); // the reservation is not the ceiling
    }
    // Short: 6 live turns at 150 MiB (a 120 MiB tool each) in 1 GiB.
    var short: [7]gov.Instance = undefined;
    const names = [_][]const u8{ "s1", "s2", "s3", "s4", "s5", "s6" };
    for (names, 0..) |n, i| short[i] = .{ .id = n, .state = .running, .memory_min = 72 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB, .memory_current = 150 * MiB, .live_since_ms = @intCast(10 + i) };
    short[6] = .{ .id = "idle", .state = .idle, .memory_current = 40 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB };
    var g2 = gov.Governor.init(budget6);
    const snap2: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = st, .instances = &short };
    const p2 = try g2.plan(arena.allocator(), snap2);
    try checkInvariants(snap2, p2);
    try checkLiveInvariant(snap2, p2);
    // Equal need, equal share: no turn waits at its floor (r181: oldest-first
    // starved the newest), each well above its 72 MiB floor ...
    var lo: u64 = std.math.maxInt(u64);
    var hi: u64 = 0;
    for (names) |n| {
        const h = highOf(p2, n).?;
        lo = @min(lo, h);
        hi = @max(hi, h);
    }
    try t.expect(hi - lo <= 1 * MiB);
    try t.expect(lo > 140 * MiB);
    // ... and the idle resident is not lent anything above its minimum.
    try t.expect(highOf(p2, "idle").? <= 40 * MiB);
    // Unequal need: every turn gets the same share of what it lacks (the
    // newest small one ~63% of its 12 MiB, like the others), and the room
    // it does not need goes to the big ones.
    var mixed2 = short;
    mixed2[5].memory_current = 20 * MiB; // newest, needs 84 - 72 = 12 MiB
    var g3 = gov.Governor.init(budget6);
    const p3 = try g3.plan(arena.allocator(), .{ .now_ms = 0, .budget = b, .settings = st, .instances = &mixed2 });
    try t.expect(highOf(p3, "s6").? > 78 * MiB);
    try t.expect(highOf(p3, "s1").? > highOf(p2, "s1").?);
}

test "r181 6b: live highs + other residents + measured overhead fit the parent max less lend_reserve" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB, .runtime_reserve = 0, .high_watermark = 1, .low_watermark = 1 };
    const st: gov.Settings = .{ .hibernation = false };
    var insts: [4]gov.Instance = undefined;
    for (0..3) |i| insts[i] = .{ .id = ([_][]const u8{ "a", "b", "c" })[i], .state = .running, .memory_min = 72 * MiB, .memory_default = 512 * MiB, .memory_max = 512 * MiB, .memory_current = 200 * MiB, .live_since_ms = @intCast(i) };
    insts[3] = .{ .id = "idle", .state = .idle, .memory_min = 32 * MiB, .memory_current = 60 * MiB, .memory_default = 256 * MiB, .memory_max = 256 * MiB };
    // Raw parent: the instances' 660 MiB plus a 150 MiB daemon/gateway/cache overhead.
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = st, .instances = &insts, .parent_memory_raw = 810 * MiB, .parent_memory_current = 700 * MiB };
    var g = gov.Governor.init(b);
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(u64, 150 * MiB), p.overhead);
    try checkLiveInvariant(snap, p);
    var sum: u64 = 0;
    for ([_][]const u8{ "a", "b", "c" }) |n| sum += highOf(p, n).?;
    // 1024 - 102 lend - 150 overhead - 60 idle used = ~712 MiB for live highs.
    try t.expect(sum <= 713 * MiB and sum >= 700 * MiB);
    try t.expectEqual(@as(u128, 0), p.live_short);
    // Without the overhead term the live highs would take ~860 MiB.
    snap.parent_memory_raw = 660 * MiB;
    var g0 = gov.Governor.init(b);
    const p0 = try g0.plan(arena.allocator(), snap);
    var sum0: u64 = 0;
    for ([_][]const u8{ "a", "b", "c" }) |n| sum0 += highOf(p0, n).?;
    try t.expect(sum0 > sum + 100 * MiB);
    // Floors alone over the room: never cut below them, the excess reported.
    snap.parent_memory_raw = 660 * MiB + 900 * MiB;
    var g1 = gov.Governor.init(b);
    const p1 = try g1.plan(arena.allocator(), snap);
    for ([_][]const u8{ "a", "b", "c" }) |n| try t.expectEqual(@as(u64, 72 * MiB), highOf(p1, n).?);
    try t.expect(p1.live_short > 0);
}

test "r181 6b: hysteresis may not spend the cushion: retained live highs drop first, even in cooldown" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB, .runtime_reserve = 0, .high_watermark = 1, .low_watermark = 1 };
    const st: gov.Settings = .{ .hibernation = false, .cooldown_ms = 60_000 };
    var g = gov.Governor.initAlloc(t.allocator, b, st, gov.policy.fair_share);
    defer g.deinit();
    var insts = [_]gov.Instance{
        .{ .id = "a", .state = .running, .memory_min = 72 * MiB, .memory_default = 512 * MiB, .memory_max = 512 * MiB, .memory_current = 300 * MiB, .live_since_ms = 1 },
        .{ .id = "b", .state = .running, .memory_min = 72 * MiB, .memory_default = 512 * MiB, .memory_max = 512 * MiB, .memory_current = 300 * MiB, .live_since_ms = 2 },
    };
    var snap: gov.Snapshot = .{ .now_ms = 1000, .budget = b, .settings = st, .instances = &insts, .parent_memory_raw = 620 * MiB };
    const p0 = try g.plan(arena.allocator(), snap);
    try checkLiveInvariant(snap, p0);
    // Applied; then a turn finishes its growth (usage drops: a lower split)
    // and the overhead grows by 200 MiB, inside the cooldown.
    for (&insts) |*i| {
        i.memory_high = highOf(p0, i.id).?;
        i.limit_max = maxOf(p0, i.id).?;
    }
    insts[0].memory_current = 100 * MiB;
    snap.parent_memory_raw = 400 * MiB + 220 * MiB;
    snap.now_ms = 3000;
    const p1 = try g.plan(arena.allocator(), snap);
    try checkLiveInvariant(snap, p1);
    // a's retained high was dropped (forced inside its cooldown).
    try t.expect(highOf(p1, "a").? < insts[0].memory_high);
    try t.expect(p1.forced_decreases >= 1);
}

test "r181: a failed raw parent read lands no shrink, whatever the committed figure says" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const st: gov.Settings = .{ .hibernation = false };
    var g = gov.Governor.initAlloc(t.allocator, budget6, st, gov.policy.fair_share);
    defer g.deinit();
    const insts = [_]gov.Instance{.{ .id = "w", .state = .running, .memory_current = 600 * MiB, .memory_min = 64 * MiB, .memory_high = 3 * GiB, .limit_max = 4 * GiB }};
    var snap: gov.Snapshot = .{ .now_ms = 0, .budget = budget6, .settings = st, .instances = &insts, .parent_memory_current = 600 * MiB, .parent_memory_raw = 700 * MiB };
    const p0 = try g.plan(arena.allocator(), snap);
    snap.parent_memory_max = p0.parent.max;
    snap.budget = .{ .memory = 1 * GiB };
    snap.parent_memory_raw = null;
    snap.parent_raw_failed = true;
    snap.now_ms = 1000;
    const p = try g.plan(arena.allocator(), snap);
    try t.expectEqual(p0.parent.max, p.parent.max); // not lowered
    try t.expectEqual(@as(u64, 1 * GiB), p.pending_parent_max);
    // The overhead of the last good reading stands.
    try t.expectEqual(p0.overhead, p.overhead);
    // The read works again: it lands.
    snap.parent_raw_failed = false;
    snap.parent_memory_raw = 600 * MiB;
    snap.now_ms = 2000;
    const p2 = try g.plan(arena.allocator(), snap);
    try t.expectEqual(@as(u64, 1 * GiB), p2.parent.max);
}

test "r181 overcommit: memory.max may exceed memory.high, but the highs alone fit the invariant" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    const b: gov.Budget = .{ .memory = 1 * GiB, .runtime_reserve = 0, .high_watermark = 1, .low_watermark = 1 };
    const st: gov.Settings = .{ .hibernation = false, .hard_limit_mode = .overcommit };
    var insts: [5]gov.Instance = undefined;
    for (0..5) |i| insts[i] = .{ .id = ([_][]const u8{ "a", "b", "c", "d", "e" })[i], .state = .running, .memory_min = 72 * MiB, .memory_default = 512 * MiB, .memory_max = 512 * MiB, .memory_current = 180 * MiB, .live_since_ms = @intCast(i) };
    const snap: gov.Snapshot = .{ .now_ms = 0, .budget = b, .settings = st, .instances = &insts, .parent_memory_raw = 900 * MiB + 80 * MiB };
    var g = gov.Governor.init(b);
    const p = try g.plan(arena.allocator(), snap);
    try checkLiveInvariant(snap, p);
    var over = false;
    for (p.limits) |l| over = over or l.max > l.high;
    try t.expect(over); // the residual: an instance may run past its high up to its max
}

test "dx-profiles: a pinned instance is never a victim (idle, budget, pressure); the next one is" {
    var arena: Arena = .init(t.allocator);
    defer arena.deinit();
    var g = gov.Governor.init(budget6);
    const b: gov.Budget = .{ .memory = 1 * GiB, .max_active = 64 };
    const insts = [_]gov.Instance{
        .{ .id = "a", .state = .idle, .last_active_ms = 1, .memory_min = 400 * MiB, .pinned = true },
        .{ .id = "b", .state = .idle, .last_active_ms = 2, .memory_min = 400 * MiB },
        .{ .id = "c", .state = .idle, .last_active_ms = 3, .memory_min = 400 * MiB },
    };
    const snap: gov.Snapshot = .{ .now_ms = 4, .budget = b, .settings = .{ .hibernation = false }, .instances = &insts };
    const p = try g.plan(arena.allocator(), snap);
    try checkInvariants(snap, p);
    try expectIds(&.{"b"}, try ids(arena.allocator(), p.evict));
    // Idle timeout: the pinned one stays.
    var g2 = gov.Governor.init(budget6);
    const idle = [_]gov.Instance{
        .{ .id = "p", .state = .idle, .last_active_ms = 0, .pinned = true },
        .{ .id = "q", .state = .idle, .last_active_ms = 0 },
    };
    const s2: gov.Snapshot = .{ .now_ms = 10_000_000, .budget = budget6, .instances = &idle };
    try expectIds(&.{"q"}, try ids(arena.allocator(), (try g2.plan(arena.allocator(), s2)).evict));
}
