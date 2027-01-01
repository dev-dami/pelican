//! When a live Claude with no client is frozen, and when it is let go. Pure:
//! interactive.zig looks at the process and does what `step` says.
//!
//! Frozen means a client has been and gone, and for `settle_ms` there was no
//! output, no gateway exchange, no second process in its leaf and next to no
//! CPU. Neither "nobody attached" nor "quiet" is enough on its own: a Claude
//! whose terminal closed while it works finishes first.
const std = @import("std");

pub const settle_ms: i64 = 2000;
/// A freeze the kernel has not confirmed by then is undone.
pub const confirm_ms: i64 = 5000;
pub const default_expire_ms: i64 = 5 * 60 * 1000;

/// `freezing`, `frozen` and `expired`: the daemon's own freeze is on the leaf.
pub const Stage = enum { awake, freezing, frozen, expired };

/// What the daemon sees now.
pub const Seen = struct {
    attached: u32 = 0,
    /// Output bytes so far.
    output: u64 = 0,
    /// Gateway requests so far: catches an exchange that began and ended
    /// between two looks.
    requests: u64 = 0,
    /// A gateway connection is being served, or input waits to be read.
    busy: bool = false,
    /// Claude is the only process in its leaf (false when that is unknown).
    sole: bool = true,
    /// CPU its leaf has used.
    cpu_usec: u64 = 0,
    /// The kernel says the leaf is frozen.
    frozen: bool = false,
};

pub const Do = enum {
    nothing,
    /// Ask for the freeze.
    freeze,
    /// The freeze took effect.
    confirmed,
    /// Undo the freeze.
    thaw,
    /// Frozen for long enough: end Claude.
    expire,
};

pub const State = struct {
    stage: Stage = .awake,
    /// A client has attached at least once.
    seen_client: bool = false,
    expire_ms: i64 = default_expire_ms,
    /// Monotonic ms the quiet window (awake) or this stage began.
    since_ms: i64 = 0,
    /// CPU used when the quiet window began.
    cpu_base: u64 = 0,
    output: u64 = 0,
    requests: u64 = 0,

    /// Something happened: awake, and the quiet window starts again. The
    /// caller undoes a freeze. An expired one stays expired.
    pub fn touch(s: *State, now: i64) void {
        if (s.stage == .expired) return;
        s.stage = .awake;
        s.since_ms = now;
    }

    pub fn step(s: *State, now: i64, x: Seen) Do {
        const moved = x.output != s.output or x.requests != s.requests;
        s.output = x.output;
        s.requests = x.requests;
        const idle = s.seen_client and x.attached == 0 and !x.busy and x.sole and !moved;
        switch (s.stage) {
            .awake => {
                if (idle and now - s.since_ms < settle_ms) return .nothing;
                // More than a tenth of one CPU over the window is work.
                const window: u64 = @intCast(@max(0, now - s.since_ms));
                if (!idle or x.cpu_usec -| s.cpu_base > window * 100) {
                    s.since_ms = now;
                    s.cpu_base = x.cpu_usec;
                    return .nothing;
                }
                s.stage = .freezing;
                s.since_ms = now;
                return .freeze;
            },
            .freezing => {
                if (!idle or (!x.frozen and now - s.since_ms >= confirm_ms)) return s.undo(now, x);
                if (!x.frozen) return .nothing;
                s.stage = .frozen;
                s.since_ms = now;
                return .confirmed;
            },
            .frozen => {
                if (!idle or !x.frozen) return s.undo(now, x);
                if (now - s.since_ms < s.expire_ms) return .nothing;
                s.stage = .expired;
                return .expire;
            },
            .expired => return .nothing,
        }
    }

    fn undo(s: *State, now: i64, x: Seen) Do {
        s.touch(now);
        s.cpu_base = x.cpu_usec;
        return .thaw;
    }
};

const testing = std.testing;

test "peck idle: freeze, confirm and expire, by table" {
    const Row = struct { at: i64, seen: Seen = .{}, want: Do = .nothing, stage: Stage };
    const rows = [_]Row{
        .{ .at = 0, .seen = .{ .attached = 1 }, .stage = .awake },
        .{ .at = 9000, .seen = .{ .attached = 1 }, .stage = .awake },
        // Detached: the settle window runs from the last busy look.
        .{ .at = 9100, .stage = .awake },
        .{ .at = 10999, .stage = .awake },
        .{ .at = 11000, .want = .freeze, .stage = .freezing },
        .{ .at = 11050, .stage = .freezing },
        .{ .at = 11100, .seen = .{ .frozen = true }, .want = .confirmed, .stage = .frozen },
        .{ .at = 11100 + 299_999, .seen = .{ .frozen = true }, .stage = .frozen },
        .{ .at = 11100 + 300_000, .seen = .{ .frozen = true }, .want = .expire, .stage = .expired },
        .{ .at = 11100 + 300_100, .seen = .{ .attached = 1 }, .stage = .expired },
    };
    var s: State = .{ .seen_client = true };
    for (rows) |r| {
        try testing.expectEqual(r.want, s.step(r.at, r.seen));
        try testing.expectEqual(r.stage, s.stage);
    }
    s.touch(999_999);
    try testing.expectEqual(Stage.expired, s.stage);
}

test "peck idle: nothing that is working, attached or never attached is frozen" {
    const busy = [_]Seen{
        .{ .attached = 1 },
        .{ .busy = true },
        .{ .sole = false },
    };
    for (busy) |x| {
        var s: State = .{ .seen_client = true };
        var t: i64 = 0;
        while (t < 20_000) : (t += 100) try testing.expectEqual(Do.nothing, s.step(t, x));
    }
    // No client has been there: a Claude starting up is left alone.
    var fresh: State = .{};
    var t: i64 = 0;
    while (t < 20_000) : (t += 100) try testing.expectEqual(Do.nothing, fresh.step(t, .{}));
    // Output, requests and CPU each restart the window.
    var s: State = .{ .seen_client = true };
    t = 0;
    while (t < 20_000) : (t += 100) try testing.expectEqual(Do.nothing, s.step(t, .{ .output = @intCast(t) }));
    while (t < 40_000) : (t += 100) try testing.expectEqual(Do.nothing, s.step(t, .{ .output = s.output, .requests = @intCast(t) }));
    while (t < 60_000) : (t += 100) try testing.expectEqual(Do.nothing, s.step(t, .{ .output = s.output, .requests = s.requests, .cpu_usec = @intCast(t * 200) }));
}

test "peck idle: a race or an unconfirmed freeze is undone" {
    const races = [_]Seen{
        .{ .attached = 1, .frozen = true },
        .{ .busy = true, .frozen = true },
        .{ .sole = false, .frozen = true },
        .{ .output = 1, .frozen = true },
        .{ .requests = 1, .frozen = true },
    };
    for ([_]Stage{ .freezing, .frozen }) |stage| for (races) |x| {
        var s: State = .{ .seen_client = true, .stage = stage };
        try testing.expectEqual(Do.thaw, s.step(100, x));
        try testing.expectEqual(Stage.awake, s.stage);
    };
    var s: State = .{ .seen_client = true, .stage = .freezing };
    try testing.expectEqual(Do.nothing, s.step(confirm_ms - 1, .{}));
    try testing.expectEqual(Do.thaw, s.step(confirm_ms, .{}));
    // Thawed by somebody else: no longer counted as frozen.
    var g: State = .{ .seen_client = true, .stage = .frozen };
    try testing.expectEqual(Do.thaw, g.step(100, .{}));
}
