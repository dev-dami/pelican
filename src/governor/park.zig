//! Park ladder policy (c4-park, ADR 0001 decisions 3-4). Pure: no kernel,
//! no I/O. The daemon (daemon/park.zig) feeds one `Input` per live instance
//! each tick and carries out the returned `Action`.
//!
//! Rungs, for an instance with a live program (a dev server, an interactive
//! session; never a per-turn agent mid-turn):
//!   live   -> parked   idle >= park_after: cgroup.freeze (ms to undo)
//!   parked -> live     on wake (exec, turn, resume) or when parking is no
//!                      longer allowed (opt-out, turned off, a turn holds
//!                      the instance): thaw.
const std = @import("std");

pub const Settings = struct {
    /// Idle this long -> parked (frozen). 0 = parking off.
    park_after_ms: u64 = 0,

    pub fn enabled(s: Settings) bool {
        return s.park_after_ms > 0;
    }
};

pub const Stage = enum { live, parked };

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
};

pub const Action = enum { none, park, wake };

pub fn decide(s: Settings, in: Input) Action {
    const allowed = s.enabled() and !in.in_turn and !in.opt_out and in.freezable;
    return switch (in.stage) {
        .live => if (allowed and in.idle_ms >= s.park_after_ms) .park else .none,
        .parked => if (allowed) .none else .wake,
    };
}

const t = std.testing;
const on: Settings = .{ .park_after_ms = 30_000 };

test "park ladder: off by default" {
    try t.expectEqual(Action.none, decide(.{}, .{ .idle_ms = 1 << 40 }));
    // Turned off while parked: woken.
    try t.expectEqual(Action.wake, decide(.{}, .{ .stage = .parked }));
}

test "park ladder: parks when idle, never a turn or an opt-out, wakes when no longer allowed" {
    try t.expectEqual(Action.none, decide(on, .{ .idle_ms = 29_999 }));
    try t.expectEqual(Action.park, decide(on, .{ .idle_ms = 30_000 }));
    for ([_]Input{ .{ .in_turn = true }, .{ .opt_out = true }, .{ .freezable = false } }) |c| {
        var in = c;
        in.idle_ms = 1 << 40;
        try t.expectEqual(Action.none, decide(on, in));
        in.stage = .parked;
        try t.expectEqual(Action.wake, decide(on, in));
    }
    try t.expectEqual(Action.none, decide(on, .{ .stage = .parked, .idle_ms = 1 << 40 }));
}
