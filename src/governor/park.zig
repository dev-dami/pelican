//! Park ladder policy (c4-park, ADR 0001 decisions 3-4). Pure: no kernel,
//! no I/O. The daemon (daemon/park.zig) feeds one `Input` per live instance
//! each tick and carries out the returned `Action`.
//!
//! Rungs, for an instance with a live program (a dev server, an interactive
//! session; never a per-turn agent mid-turn):
//!   live      -> parked     idle >= park_after: cgroup.freeze (ms to undo)
//!   parked    -> reclaimed  idle >= reclaim_after, swap usable:
//!                           memory.reclaim pushes the frozen heap to swap
//!   parked/reclaimed -> live  on wake (exec, turn, resume) or when parking
//!                           is no longer allowed (opt-out, turned off, a
//!                           turn holds the instance): prefetch first when
//!                           reclaimed (MADV_WILLNEED while still frozen),
//!                           then thaw.
//! Under memory pressure (pressure()), parking comes before eviction: an
//! instance idle for park_after is parked and reclaimed in the same tick
//! (reclaim_after is not waited for), and a parked one is reclaimed at once.
//! The daemon runs this before the governor plans, so the plan sees the
//! freed memory and evicts only what reclaim could not cover.
const std = @import("std");
const gov = @import("root.zig");

pub const Settings = struct {
    /// Idle this long -> parked (frozen). 0 = parking off.
    park_after_ms: u64 = 0,
    /// Idle this long -> reclaimed to swap. 0 = never reclaim. Must be 0 or
    /// at least park_after_ms (config validates).
    reclaim_after_ms: u64 = 0,

    pub fn enabled(s: Settings) bool {
        return s.park_after_ms > 0;
    }
};

pub const Stage = enum { live, parked, reclaimed };

pub const Input = struct {
    stage: Stage = .live,
    /// Since the last activity (CPU/IO, request) or the last wake.
    idle_ms: u64 = 0,
    /// An agent turn runs on the instance now: never parked.
    in_turn: bool = false,
    /// Per-instance opt-out ([governor] no_park).
    opt_out: bool = false,
    /// It has a live program and a cgroup the daemon can freeze.
    freezable: bool = true,
    /// Swap can take its pages: host swap free and memory.swap.max > 0.
    swap_ok: bool = false,
    /// Memory pressure on the pool (see pressure()).
    pressure: bool = false,
};

pub const Action = enum {
    none,
    park,
    /// Push a parked instance to swap.
    reclaim,
    /// Park and reclaim in one step (pressure).
    park_reclaim,
    wake,
};

pub fn decide(s: Settings, in: Input) Action {
    const allowed = s.enabled() and !in.in_turn and !in.opt_out and in.freezable;
    const may_reclaim = s.reclaim_after_ms > 0 and in.swap_ok;
    switch (in.stage) {
        .live => {
            if (!allowed or in.idle_ms < s.park_after_ms) return .none;
            if (may_reclaim and (in.pressure or in.idle_ms >= s.reclaim_after_ms)) return .park_reclaim;
            return .park;
        },
        .parked => {
            if (!allowed) return .wake;
            if (may_reclaim and (in.pressure or in.idle_ms >= s.reclaim_after_ms)) return .reclaim;
            return .none;
        },
        .reclaimed => return if (allowed) .none else .wake,
    }
}

/// The pool is under memory pressure: usage at or above the high watermark,
/// or global PSI full avg10 at or above evict_psi_full (unknown = pressure,
/// as the governor reads it).
pub fn pressure(b: gov.Budget, used: u64, psi: gov.Pressure, s: *const gov.Settings) bool {
    if (b.memory > 0 and used >= b.highBytes()) return true;
    return !(psi.full_avg10 < s.evict_psi_full);
}

const t = std.testing;
const on: Settings = .{ .park_after_ms = 30_000, .reclaim_after_ms = 600_000 };

test "park ladder: off by default" {
    try t.expectEqual(Action.none, decide(.{}, .{ .idle_ms = 1 << 40 }));
    // Turned off while parked: woken.
    try t.expectEqual(Action.wake, decide(.{}, .{ .stage = .parked }));
    try t.expectEqual(Action.wake, decide(.{}, .{ .stage = .reclaimed }));
}

test "park ladder: short idle parks (freeze only), long idle reclaims" {
    try t.expectEqual(Action.none, decide(on, .{ .idle_ms = 29_999, .swap_ok = true }));
    try t.expectEqual(Action.park, decide(on, .{ .idle_ms = 30_000, .swap_ok = true }));
    try t.expectEqual(Action.none, decide(on, .{ .stage = .parked, .idle_ms = 599_999, .swap_ok = true }));
    try t.expectEqual(Action.reclaim, decide(on, .{ .stage = .parked, .idle_ms = 600_000, .swap_ok = true }));
    try t.expectEqual(Action.none, decide(on, .{ .stage = .reclaimed, .idle_ms = 1 << 40, .swap_ok = true }));
    // A daemon that saw it first past both marks does both at once.
    try t.expectEqual(Action.park_reclaim, decide(on, .{ .idle_ms = 700_000, .swap_ok = true }));
}

test "park ladder: no swap, no reclaim (freeze stays)" {
    try t.expectEqual(Action.none, decide(on, .{ .stage = .parked, .idle_ms = 1 << 40, .swap_ok = false }));
    try t.expectEqual(Action.park, decide(on, .{ .idle_ms = 1 << 40, .swap_ok = false }));
    try t.expectEqual(Action.none, decide(on, .{ .stage = .parked, .idle_ms = 1 << 40, .swap_ok = false, .pressure = true }));
    // reclaim_after = 0: never reclaim, even with swap and pressure.
    const freeze_only: Settings = .{ .park_after_ms = 1000 };
    try t.expectEqual(Action.park, decide(freeze_only, .{ .idle_ms = 1 << 40, .swap_ok = true, .pressure = true }));
    try t.expectEqual(Action.none, decide(freeze_only, .{ .stage = .parked, .idle_ms = 1 << 40, .swap_ok = true, .pressure = true }));
}

test "park ladder: a turn is never parked, and a turn wakes a parked one" {
    try t.expectEqual(Action.none, decide(on, .{ .idle_ms = 1 << 40, .in_turn = true, .swap_ok = true, .pressure = true }));
    try t.expectEqual(Action.wake, decide(on, .{ .stage = .parked, .idle_ms = 1 << 40, .in_turn = true }));
    try t.expectEqual(Action.wake, decide(on, .{ .stage = .reclaimed, .in_turn = true }));
}

test "park ladder: per-instance opt-out and unfreezable" {
    try t.expectEqual(Action.none, decide(on, .{ .idle_ms = 1 << 40, .opt_out = true }));
    try t.expectEqual(Action.wake, decide(on, .{ .stage = .parked, .opt_out = true }));
    try t.expectEqual(Action.none, decide(on, .{ .idle_ms = 1 << 40, .freezable = false }));
}

test "park ladder: pressure parks and reclaims before eviction, never a busy one" {
    try t.expectEqual(Action.park_reclaim, decide(on, .{ .idle_ms = 30_000, .swap_ok = true, .pressure = true }));
    try t.expectEqual(Action.reclaim, decide(on, .{ .stage = .parked, .idle_ms = 30_000, .swap_ok = true, .pressure = true }));
    try t.expectEqual(Action.none, decide(on, .{ .idle_ms = 1_000, .swap_ok = true, .pressure = true }));
}

test "park pressure: watermark or PSI full" {
    const b: gov.Budget = .{ .memory = 1000 * (1 << 20) };
    const s: gov.Settings = .{};
    try t.expect(!pressure(b, 100 << 20, .{}, &s));
    try t.expect(pressure(b, b.highBytes(), .{}, &s));
    try t.expect(pressure(b, 0, .{ .full_avg10 = 25 }, &s));
    try t.expect(pressure(b, 0, .{ .full_avg10 = std.math.nan(f32) }, &s));
}
