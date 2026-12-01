//! Pluggable scheduling policy ([scheduler] policy, card dx-sched, ADR 0002
//! §5). A Policy decides two things: (a) orderings (which queued spawn,
//! resume or turn goes next; which resident is evicted first) and (b) the
//! weights the elastic split shares discretionary memory by, plus optional
//! extra floors (`reserved`). The governor core enforces the safety rules
//! (bounds, aggregate budget, floors, pinned/resident, preemption gate,
//! admission memory checks) whatever a Policy returns: a Policy can only
//! reorder and reweight, never overrun the budget.
//!
//! Built-ins: `fair-share` (default; v0.2 behaviour, byte for byte),
//! `priority`, `deadline`, `bin-packing`, `reserved`, and `external` (the
//! last accepted proposal of an operator process, governor/external.zig,
//! falling back to fair-share when none is fresh).
const std = @import("std");
const gov = @import("root.zig");
const external = @import("external.zig");
const Instance = gov.Instance;
const Request = gov.Request;
const Settings = gov.Settings;

/// One queued turn as a turn-order hook sees it (admit.Queue entry plus
/// what the server knew when it was queued). No prompt, no env, no paths.
pub const TurnReq = struct {
    inst: []const u8,
    ticket: u64 = 0,
    /// Monotonic ms it was queued.
    arrived_ms: i64 = 0,
    /// Monotonic ms of this ordering pass (aging, starvation guard).
    now_ms: i64 = 0,
    /// The instance's priority (profile or instance), -128..127.
    priority: i8 = 0,
    /// Monotonic ms the turn should start by; null = none.
    deadline_ms: ?i64 = null,
    /// Memory the turn is expected to reserve (bytes; 0 = unknown).
    memory: u64 = 0,
    owner: ?u32 = null,
    profile: []const u8 = "",
};

/// Per-turn metadata the turn queue stores with each entry (fixed size: no
/// allocation per queued turn). `profile` holds a profile name (≤ 32
/// bytes, config.validProfileName).
pub const TurnMeta = struct {
    priority: i8 = 0,
    deadline_ms: ?i64 = null,
    memory: u64 = 0,
    owner: ?u32 = null,
    profile_buf: [32]u8 = undefined,
    profile_len: u8 = 0,

    pub fn profile(m: *const TurnMeta) []const u8 {
        return m.profile_buf[0..m.profile_len];
    }
    pub fn setProfile(m: *TurnMeta, p: []const u8) void {
        const n: u8 = @intCast(@min(p.len, m.profile_buf.len));
        @memcpy(m.profile_buf[0..n], p[0..n]);
        m.profile_len = n;
    }
};

/// The turn-order hook bound to its policy context, as the server passes
/// it to admit.Queue.heads/ranks. `before` returns false both ways for a
/// tie; the queue then keeps its v0.2 round-robin order.
pub const TurnOrder = struct {
    ctx: ?*anyopaque = null,
    before: *const fn (ctx: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool,
};

pub const Policy = struct {
    name: []const u8,
    /// Passed back to every callback (policy state).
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
    /// Turn queue order (admit.Queue.heads); null = v0.2 round-robin
    /// across instances, FIFO inside.
    turnBefore: ?*const fn (ctx: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool = null,
    /// Extra guaranteed floors: out[i] for instances[i] (0 = none; out is
    /// zeroed by the caller). The core raises each resident's memory_min to
    /// at most its memory_max, and drops every raise when the raised floors
    /// would not fit the floor pool (governor.applyFloors).
    floors: ?*const fn (ctx: ?*anyopaque, instances: []const Instance, out: []u64) void = null,

    pub fn turnOrder(p: *const Policy) ?TurnOrder {
        const f = p.turnBefore orelse return null;
        return .{ .ctx = p.ctx, .before = f };
    }
};

pub const Kind = enum { @"fair-share", priority, deadline, @"bin-packing", reserved, external };

/// A turn with no deadline counts as due this long after it was queued,
/// and a deadline never counts as later than that (`deadline` policy's
/// starvation guard): nothing waits behind far-off deadlines forever.
pub const deadline_starve_ms: i64 = 300_000;
/// `priority` turn order: one priority step per this much wait (aging).
pub const priority_aging_ms: i64 = 30_000;

// ---- fair-share (v0.2) -------------------------------------------------------

/// Built-in `fair-share` policy ([scheduler].policy).
/// - weight: cpu_weight scaled by priority (x1 at 0, x1/128 at -128, ~x2 at 127)
/// - demand: running instances want max(default, 1.25 x current), busy ones
///   1.5 x peak; resident non-running ones shrink to current + 1/8, at most
///   default, which is the headroom lent to busy instances
/// - eviction: idle LRU, then awaiting (LRU), then frozen (parked: its heap
///   is mostly on swap already, so evicting it frees the least), priority
///   breaks ties
/// - admission: highest priority first, then FIFO
/// - turns: round-robin across instances, FIFO inside (no hook)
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

// ---- priority ----------------------------------------------------------------

/// `priority`: strict priority. Weights grow 4x per 64 priority steps (a
/// steeper curve than fair-share's), lowest priority is evicted first
/// whatever its tier, admission and turns go highest priority first, FIFO
/// inside; a waiting turn gains one step per priority_aging_ms (the turn
/// queue's starvation guard; spawns age through the core's aging_ms).
pub const priority: Policy = .{
    .name = "priority",
    .weight = prWeight,
    .demand = fsDemand,
    .evictBefore = prEvictBefore,
    .admitBefore = fsAdmitBefore,
    .turnBefore = prTurnBefore,
};

fn prWeight(_: ?*anyopaque, inst: *const Instance) u64 {
    const w: u64 = @max(1, inst.cpu_weight);
    // 2^((p + 128) / 32): 1 at -128, 16 at 0, 256 at 127; scaled so 0 = x1.
    const e: u6 = @intCast(@divTrunc(@as(i32, inst.priority) + 128, 32));
    return @max(1, w * (@as(u64, 1) << e) / 16);
}

fn prEvictBefore(c: ?*anyopaque, a: *const Instance, b: *const Instance, now: i64) bool {
    if (a.priority != b.priority) return a.priority < b.priority;
    return fsEvictBefore(c, a, b, now);
}

fn agedTurn(t: *const TurnReq) i32 {
    const waited = @max(0, t.now_ms - t.arrived_ms);
    return @min(@as(i32, 127), @as(i32, t.priority) + @as(i32, @intCast(@min(255, @divTrunc(waited, priority_aging_ms)))));
}

fn prTurnBefore(_: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool {
    const pa = agedTurn(a);
    const pb = agedTurn(b);
    if (pa != pb) return pa > pb;
    if (a.arrived_ms != b.arrived_ms) return a.arrived_ms < b.arrived_ms;
    return false;
}

// ---- deadline ----------------------------------------------------------------

/// `deadline`: earliest deadline first for turns and spawns
/// (`deadline_ms`), with a starvation guard: no deadline counts as
/// arrival + deadline_starve_ms, and no deadline counts later than that.
/// Weights and eviction as fair-share.
pub const deadline: Policy = .{
    .name = "deadline",
    .weight = fsWeight,
    .demand = fsDemand,
    .evictBefore = fsEvictBefore,
    .admitBefore = dlAdmitBefore,
    .turnBefore = dlTurnBefore,
};

pub fn effectiveDeadline(arrived_ms: i64, d: ?i64) i64 {
    const guard = arrived_ms +| deadline_starve_ms;
    return if (d) |x| @min(x, guard) else guard;
}

fn dlTurnBefore(_: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool {
    const da = effectiveDeadline(a.arrived_ms, a.deadline_ms);
    const db = effectiveDeadline(b.arrived_ms, b.deadline_ms);
    if (da != db) return da < db;
    if (a.arrived_ms != b.arrived_ms) return a.arrived_ms < b.arrived_ms;
    return false;
}

fn dlAdmitBefore(c: ?*anyopaque, a: *const Request, b: *const Request) bool {
    const da = effectiveDeadline(a.arrived_ms, a.deadline_ms);
    const db = effectiveDeadline(b.arrived_ms, b.deadline_ms);
    if (da != db) return da < db;
    return fsAdmitBefore(c, a, b);
}

// ---- bin-packing -------------------------------------------------------------

/// `bin-packing`: admit the largest request first (spawns by memory
/// default, turns by their expected reservation); the turn pump tries the
/// next head when one does not fit, so the largest that fits starts first
/// and small work fills what is left. Eviction prefers, within a
/// fair-share tier, the instance that frees the most (largest committed
/// memory), keeping headroom for big turns. Weights as fair-share.
pub const bin_packing: Policy = .{
    .name = "bin-packing",
    .weight = fsWeight,
    .demand = fsDemand,
    .evictBefore = bpEvictBefore,
    .admitBefore = bpAdmitBefore,
    .turnBefore = bpTurnBefore,
};

fn bpEvictBefore(c: ?*anyopaque, a: *const Instance, b: *const Instance, now: i64) bool {
    const ta = tier(a);
    const tb = tier(b);
    if (ta != tb) return ta < tb;
    if (a.used() != b.used()) return a.used() > b.used();
    return fsEvictBefore(c, a, b, now);
}

fn bpAdmitBefore(c: ?*anyopaque, a: *const Request, b: *const Request) bool {
    if (a.memory_default != b.memory_default) return a.memory_default > b.memory_default;
    return fsAdmitBefore(c, a, b);
}

fn bpTurnBefore(_: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool {
    if (a.memory != b.memory) return a.memory > b.memory;
    if (a.arrived_ms != b.arrived_ms) return a.arrived_ms < b.arrived_ms;
    return false;
}

// ---- reserved ----------------------------------------------------------------

/// One `[scheduler.reserved.<name>]` entry in governor terms: `memory`
/// guaranteed to the matching instances together (split evenly over the
/// residents that match), `cpu_weight` their least split/CPU weight. An
/// instance matches by profile name or owner uid.
pub const Reservation = struct {
    name: []const u8,
    profile: []const u8 = "",
    owner: ?u32 = null,
    memory: u64 = 0,
    cpu_weight: u32 = 0,

    pub fn matches(r: *const Reservation, owner: ?u32, profile: []const u8) bool {
        if (r.owner) |o| if (owner != null and owner.? == o) return true;
        return r.profile.len > 0 and std.mem.eql(u8, r.profile, profile);
    }
};

pub const Reserved = struct {
    entries: []const Reservation = &.{},

    pub fn find(t: *const Reserved, owner: ?u32, profile: []const u8) ?*const Reservation {
        for (t.entries) |*e| if (e.matches(owner, profile)) return e;
        return null;
    }
};

/// `reserved`: ctx = *const Reserved. Matching residents share their
/// entry's memory as extra floors (the core clamps: each ≤ its own
/// memory_max, all of them within the floor pool), are evicted only after
/// every non-reserved instance, weigh at least the entry's cpu_weight, and
/// their queued turns go first. Everything else as fair-share.
pub fn reserved(table: *const Reserved) Policy {
    return .{
        .name = "reserved",
        .ctx = @constCast(table),
        .weight = rsWeight,
        .demand = fsDemand,
        .evictBefore = rsEvictBefore,
        .admitBefore = rsAdmitBefore,
        .turnBefore = rsTurnBefore,
        .floors = rsFloors,
    };
}

fn rsTable(c: ?*anyopaque) *const Reserved {
    return @ptrCast(@alignCast(c.?));
}

fn rsWeight(c: ?*anyopaque, inst: *const Instance) u64 {
    const base = fsWeight(null, inst);
    const e = rsTable(c).find(inst.owner, inst.profile) orelse return base;
    return @max(base, e.cpu_weight);
}

fn rsEvictBefore(c: ?*anyopaque, a: *const Instance, b: *const Instance, now: i64) bool {
    const t = rsTable(c);
    const ra = t.find(a.owner, a.profile) != null;
    const rb = t.find(b.owner, b.profile) != null;
    if (ra != rb) return rb; // the unreserved one goes first
    return fsEvictBefore(null, a, b, now);
}

fn rsAdmitBefore(c: ?*anyopaque, a: *const Request, b: *const Request) bool {
    const t = rsTable(c);
    const ra = t.find(a.owner, a.profile) != null;
    const rb = t.find(b.owner, b.profile) != null;
    if (ra != rb) return ra;
    return fsAdmitBefore(null, a, b);
}

fn rsTurnBefore(c: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool {
    const t = rsTable(c);
    const ra = t.find(a.owner, a.profile) != null;
    const rb = t.find(b.owner, b.profile) != null;
    if (ra != rb) return ra;
    return false;
}

fn rsFloors(c: ?*anyopaque, instances: []const Instance, out: []u64) void {
    const t = rsTable(c);
    for (t.entries) |*e| {
        if (e.memory == 0) continue;
        var n: u64 = 0;
        for (instances) |*i| if (i.resident() and t.find(i.owner, i.profile) == e) {
            n += 1;
        };
        if (n == 0) continue;
        const share = e.memory / n;
        for (instances, out) |*i, *o| if (i.resident() and t.find(i.owner, i.profile) == e) {
            o.* = @max(o.*, share);
        };
    }
}

// ---- external ----------------------------------------------------------------

/// `external`: ctx = *const external.Store, the last proposal Pelican
/// accepted (already clamped: weights 1..10000, orders only over ids that
/// existed). With no fresh proposal every decision is fair-share's; ids a
/// proposal does not rank go after the ranked ones, in fair-share order.
pub fn externalPolicy(store: *const external.Store) Policy {
    return .{
        .name = "external",
        .ctx = @constCast(store),
        .weight = exWeight,
        .demand = fsDemand,
        .evictBefore = exEvictBefore,
        .admitBefore = exAdmitBefore,
        .turnBefore = exTurnBefore,
    };
}

fn exStore(c: ?*anyopaque) *const external.Store {
    return @ptrCast(@alignCast(c.?));
}

fn exWeight(c: ?*anyopaque, inst: *const Instance) u64 {
    const s = exStore(c);
    if (s.active()) if (s.weight(inst.id)) |w| return w;
    return fsWeight(null, inst);
}

/// a before b by rank (lower first; unranked last); null = same rank.
fn byRank(r: std.StringHashMapUnmanaged(u32), a: []const u8, b: []const u8) ?bool {
    const ra = r.get(a);
    const rb = r.get(b);
    if (ra == null and rb == null) return null;
    if (ra == null) return false;
    if (rb == null) return true;
    if (ra.? == rb.?) return null;
    return ra.? < rb.?;
}

fn exEvictBefore(c: ?*anyopaque, a: *const Instance, b: *const Instance, now: i64) bool {
    const s = exStore(c);
    if (s.active()) if (byRank(s.evict_rank, a.id, b.id)) |x| return x;
    return fsEvictBefore(null, a, b, now);
}

fn exAdmitBefore(c: ?*anyopaque, a: *const Request, b: *const Request) bool {
    const s = exStore(c);
    if (s.active()) if (byRank(s.admit_rank, a.id, b.id)) |x| return x;
    return fsAdmitBefore(null, a, b);
}

fn exTurnBefore(c: ?*anyopaque, a: *const TurnReq, b: *const TurnReq) bool {
    const s = exStore(c);
    if (!s.active()) return false;
    // Turns are ranked by instance (one turn runs per instance at a time).
    return byRank(s.turn_rank, a.inst, b.inst) orelse false;
}

// ---- tests ------------------------------------------------------------------

const testing = std.testing;

test "fair-share weight grows with priority" {
    const lo: Instance = .{ .id = "a", .priority = -128 };
    const mid: Instance = .{ .id = "b" };
    const hi: Instance = .{ .id = "c", .priority = 127 };
    try testing.expect(fsWeight(null, &lo) < fsWeight(null, &mid));
    try testing.expect(fsWeight(null, &mid) < fsWeight(null, &hi));
    try testing.expectEqual(@as(u64, 100), fsWeight(null, &mid));
    try testing.expect(fair_share.turnBefore == null and fair_share.floors == null);
}

test "fair-share eviction tiers: parked (frozen) after idle and awaiting" {
    const idle: Instance = .{ .id = "i", .state = .idle, .last_active_ms = 9 };
    const aw: Instance = .{ .id = "a", .state = .awaiting, .last_active_ms = 9 };
    const parked: Instance = .{ .id = "p", .state = .frozen, .last_active_ms = 0 };
    try testing.expect(fsEvictBefore(null, &idle, &parked, 0));
    try testing.expect(fsEvictBefore(null, &aw, &parked, 0));
    try testing.expect(!fsEvictBefore(null, &parked, &idle, 0));
}

test "fair-share eviction tiers: idle LRU, then awaiting" {
    const idle_old: Instance = .{ .id = "i1", .state = .idle, .last_active_ms = 1 };
    const idle_new: Instance = .{ .id = "i2", .state = .idle, .last_active_ms = 9 };
    const aw: Instance = .{ .id = "a", .state = .awaiting, .last_active_ms = 0 };
    try testing.expect(fsEvictBefore(null, &idle_old, &idle_new, 0));
    try testing.expect(fsEvictBefore(null, &idle_new, &aw, 0));
    try testing.expect(!fsEvictBefore(null, &aw, &idle_old, 0));
}

test "priority: weights steeper than fair-share, low priority evicted first, turns by aged priority" {
    const lo: Instance = .{ .id = "lo", .priority = -64, .state = .frozen };
    const mid: Instance = .{ .id = "mid" };
    const hi: Instance = .{ .id = "hi", .priority = 64, .state = .idle, .last_active_ms = 0 };
    try testing.expectEqual(@as(u64, 100), prWeight(null, &mid));
    try testing.expectEqual(@as(u64, 400), prWeight(null, &hi));
    try testing.expectEqual(@as(u64, 25), prWeight(null, &lo));
    try testing.expect(prWeight(null, &hi) > fsWeight(null, &hi));
    // A frozen low-priority instance goes before an idle high one (fair-share would not).
    try testing.expect(prEvictBefore(null, &lo, &hi, 0));
    try testing.expect(!fsEvictBefore(null, &lo, &hi, 0));
    const t_lo: TurnReq = .{ .inst = "a", .priority = 0, .arrived_ms = 0, .now_ms = 1000 };
    const t_hi: TurnReq = .{ .inst = "b", .priority = 5, .arrived_ms = 900, .now_ms = 1000 };
    try testing.expect(prTurnBefore(null, &t_hi, &t_lo));
    try testing.expect(!prTurnBefore(null, &t_lo, &t_hi));
    // Aging: after 6 x aging_ms the old priority-0 turn overtakes priority 5.
    const old: TurnReq = .{ .inst = "a", .priority = 0, .arrived_ms = 0, .now_ms = 6 * priority_aging_ms };
    const young: TurnReq = .{ .inst = "b", .priority = 5, .arrived_ms = 6 * priority_aging_ms - 1, .now_ms = 6 * priority_aging_ms };
    try testing.expect(prTurnBefore(null, &old, &young));
}

test "deadline: earliest first, no deadline is due after the starvation guard" {
    const soon: TurnReq = .{ .inst = "a", .arrived_ms = 100, .deadline_ms = 5_000 };
    const later: TurnReq = .{ .inst = "b", .arrived_ms = 0, .deadline_ms = 60_000 };
    const none: TurnReq = .{ .inst = "c", .arrived_ms = 0 };
    const far: TurnReq = .{ .inst = "d", .arrived_ms = 1, .deadline_ms = 10 * deadline_starve_ms };
    try testing.expect(dlTurnBefore(null, &soon, &later));
    try testing.expect(dlTurnBefore(null, &later, &none));
    // The guard caps a far deadline: the older no-deadline turn goes first.
    try testing.expect(dlTurnBefore(null, &none, &far));
    try testing.expect(!dlTurnBefore(null, &far, &none));
    const ra: Request = .{ .id = "x", .arrived_ms = 50, .deadline_ms = 100 };
    const rb: Request = .{ .id = "y", .arrived_ms = 0, .priority = 100 };
    try testing.expect(dlAdmitBefore(null, &ra, &rb));
}

test "bin-packing: largest first, eviction frees the most inside a tier" {
    const big: TurnReq = .{ .inst = "a", .arrived_ms = 9, .memory = 512 << 20 };
    const small: TurnReq = .{ .inst = "b", .arrived_ms = 0, .memory = 64 << 20 };
    try testing.expect(bpTurnBefore(null, &big, &small));
    const rb: Request = .{ .id = "b", .memory_default = 2 << 30, .arrived_ms = 5 };
    const rs: Request = .{ .id = "s", .memory_default = 1 << 30, .arrived_ms = 0 };
    try testing.expect(bpAdmitBefore(null, &rb, &rs));
    const fat: Instance = .{ .id = "f", .state = .idle, .memory_current = 900 << 20, .last_active_ms = 9 };
    const thin: Instance = .{ .id = "t", .state = .idle, .memory_current = 100 << 20, .last_active_ms = 0 };
    const aw: Instance = .{ .id = "w", .state = .awaiting, .memory_current = 2 << 30 };
    try testing.expect(bpEvictBefore(null, &fat, &thin, 0));
    try testing.expect(bpEvictBefore(null, &thin, &aw, 0)); // tiers still first
}

test "reserved: floors split over matching residents, evicted last, weight floor" {
    const tab: Reserved = .{ .entries = &.{
        .{ .name = "team", .owner = 1001, .memory = 600 << 20, .cpu_weight = 500 },
        .{ .name = "big", .profile = "big", .memory = 1 << 30 },
    } };
    const p = reserved(&tab);
    const insts = [_]Instance{
        .{ .id = "a", .owner = 1001, .state = .idle },
        .{ .id = "b", .owner = 1001, .state = .idle },
        .{ .id = "c", .owner = 1002, .state = .idle },
        .{ .id = "d", .profile = "big", .state = .running },
        .{ .id = "e", .owner = 1001, .state = .evicted },
    };
    var out = [_]u64{0} ** insts.len;
    p.floors.?(p.ctx, &insts, &out);
    try testing.expectEqualSlices(u64, &.{ 300 << 20, 300 << 20, 0, 1 << 30, 0 }, &out);
    try testing.expect(p.evictBefore(p.ctx, &insts[2], &insts[0], 0));
    try testing.expect(!p.evictBefore(p.ctx, &insts[0], &insts[2], 0));
    try testing.expectEqual(@as(u64, 500), p.weight(p.ctx, &insts[0]));
    try testing.expectEqual(@as(u64, 100), p.weight(p.ctx, &insts[2]));
    const t_r: TurnReq = .{ .inst = "a", .owner = 1001, .arrived_ms = 9 };
    const t_o: TurnReq = .{ .inst = "c", .owner = 1002, .arrived_ms = 0 };
    try testing.expect(p.turnBefore.?(p.ctx, &t_r, &t_o));
}
