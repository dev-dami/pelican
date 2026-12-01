//! External scheduler proposals ([scheduler] policy = "external", card
//! dx-sched, ADR 0002 §5). Pure: building the snapshot message, parsing
//! and clamping a proposal, and the store the `external` Policy reads. The
//! socket exchange lives in daemon/sched.zig.
//!
//! Request (one JSON line, at most once per governor tick):
//!   {"t":"sched.snapshot","epoch":N,"budget":{...},"instances":[{id,owner,
//!    profile,state,tier,priority,memory_current,memory_min,memory_max,
//!    cpu_weight,last_active_ms}],"requests":[{id,kind,priority,memory,
//!    waited_ms,deadline_ms?}],"queue":[{id,instance,kind,waited_ms,
//!    priority,memory,deadline_ms?}]}
//! (no prompts, no env, no paths). Reply (one JSON line):
//!   {"t":"sched.propose","epoch":N,"weights":{id:w},"admit_order":[id],
//!    "turn_order":[instance],"evict_order":[id]}
//!
//! Clamping (whatever the proposer sends): weights to 1..10000; ids that
//! are not in the snapshot are dropped; duplicates keep their first place;
//! anything missing falls back to fair-share order after the ranked ids; a
//! stale epoch, oversized reply, wrong type or malformed JSON is refused
//! whole (fair-share for that tick). A proposal never sets memory limits,
//! the budget, K or max_active, and eviction stays among instances the core
//! already marks evictable.
const std = @import("std");
const gov = @import("root.zig");
const policy = @import("policy.zig");

/// Reply bytes accepted at most; a longer reply is refused (`oversized`).
pub const max_reply: usize = 256 << 10;
/// Ids per order / weights map at most (more: refused as `garbage`).
pub const max_ids: usize = 4096;
pub const weight_min: u32 = 1;
pub const weight_max: u32 = 10_000;

pub const Status = enum {
    /// No exchange yet.
    none,
    /// Last proposal accepted.
    ok,
    /// No answer within [scheduler.external] timeout.
    timeout,
    /// Could not connect or the connection broke.
    unreachable_,
    /// Not JSON, wrong shape or type, or too many ids.
    garbage,
    /// Larger than max_reply.
    oversized,
    /// Answered an older epoch.
    stale,

    pub fn text(s: Status) []const u8 {
        return switch (s) {
            .unreachable_ => "unreachable",
            else => @tagName(s),
        };
    }
};

/// The last accepted proposal plus exchange counters. Owns its keys.
pub const Store = struct {
    gpa: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    weights: std.StringHashMapUnmanaged(u32) = .empty,
    admit_rank: std.StringHashMapUnmanaged(u32) = .empty,
    turn_rank: std.StringHashMapUnmanaged(u32) = .empty,
    evict_rank: std.StringHashMapUnmanaged(u32) = .empty,
    /// A proposal is held (accepted and not yet expired).
    has: bool = false,
    epoch: u64 = 0,
    last: Status = .none,
    last_ms: i64 = 0,
    accepted_total: u64 = 0,
    refused_total: u64 = 0,
    /// Ids dropped (unknown) and weights clamped in the last accepted one.
    dropped: u32 = 0,
    clamped: u32 = 0,

    pub fn init(gpa: std.mem.Allocator) Store {
        return .{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    }

    pub fn deinit(s: *Store) void {
        s.clearMaps();
        s.arena.deinit();
    }

    fn clearMaps(s: *Store) void {
        s.weights.deinit(s.gpa);
        s.admit_rank.deinit(s.gpa);
        s.turn_rank.deinit(s.gpa);
        s.evict_rank.deinit(s.gpa);
        s.weights = .empty;
        s.admit_rank = .empty;
        s.turn_rank = .empty;
        s.evict_rank = .empty;
    }

    /// Policies read the proposal only while one is held.
    pub fn active(s: *const Store) bool {
        return s.has;
    }

    pub fn weight(s: *const Store, id: []const u8) ?u64 {
        return if (s.weights.get(id)) |w| w else null;
    }

    /// Drop the proposal: every decision falls back to fair-share.
    pub fn drop(s: *Store) void {
        s.clearMaps();
        _ = s.arena.reset(.retain_capacity);
        s.has = false;
    }

    /// A failed exchange: fair-share until the next accepted proposal.
    pub fn refuse(s: *Store, why: Status, now_ms: i64) void {
        s.drop();
        s.last = why;
        s.last_ms = now_ms;
        s.refused_total += 1;
    }

    /// Parse `bytes` as the reply to `epoch`, clamp it to `known` (the ids
    /// of the snapshot it answers: instances, requests, queued instances)
    /// and hold it. On any refusal the store drops what it held and falls
    /// back to fair-share; returns the status recorded.
    pub fn accept(s: *Store, bytes: []const u8, epoch: u64, known: *const Known, now_ms: i64) Status {
        if (bytes.len > max_reply) {
            s.refuse(.oversized, now_ms);
            return .oversized;
        }
        var scratch = std.heap.ArenaAllocator.init(s.gpa);
        defer scratch.deinit();
        const p = parse(scratch.allocator(), bytes) catch |e| {
            const st: Status = if (e == error.OutOfMemory) .garbage else .garbage;
            s.refuse(st, now_ms);
            return st;
        };
        if (p.epoch != epoch) {
            s.refuse(.stale, now_ms);
            return .stale;
        }
        s.drop();
        s.fill(p, known) catch {
            s.refuse(.garbage, now_ms);
            return .garbage;
        };
        s.has = true;
        s.epoch = epoch;
        s.last = .ok;
        s.last_ms = now_ms;
        s.accepted_total += 1;
        return .ok;
    }

    fn fill(s: *Store, p: Proposal, known: *const Known) error{OutOfMemory}!void {
        const a = s.arena.allocator();
        s.dropped = 0;
        s.clamped = 0;
        for (p.weights) |w| {
            if (!known.instances.contains(w.id)) {
                s.dropped += 1;
                continue;
            }
            const c = std.math.clamp(w.w, weight_min, weight_max);
            if (c != w.w) s.clamped += 1;
            const gop = try s.weights.getOrPut(s.gpa, w.id);
            if (gop.found_existing) continue;
            gop.key_ptr.* = try a.dupe(u8, w.id);
            gop.value_ptr.* = @intCast(c);
        }
        try s.rank(&s.admit_rank, p.admit_order, &known.requests);
        try s.rank(&s.turn_rank, p.turn_order, &known.queued);
        try s.rank(&s.evict_rank, p.evict_order, &known.instances);
    }

    fn rank(s: *Store, m: *std.StringHashMapUnmanaged(u32), ids: []const []const u8, set: *const std.StringHashMapUnmanaged(void)) error{OutOfMemory}!void {
        var n: u32 = 0;
        for (ids) |id| {
            if (!set.contains(id)) {
                s.dropped += 1;
                continue;
            }
            const gop = try m.getOrPut(s.gpa, id);
            if (gop.found_existing) continue;
            gop.key_ptr.* = try s.arena.allocator().dupe(u8, id);
            gop.value_ptr.* = n;
            n += 1;
        }
    }
};

/// Ids the snapshot carried (what a proposal may name).
pub const Known = struct {
    instances: std.StringHashMapUnmanaged(void) = .empty,
    requests: std.StringHashMapUnmanaged(void) = .empty,
    /// Instances with a queued turn.
    queued: std.StringHashMapUnmanaged(void) = .empty,

    pub fn deinit(k: *Known, a: std.mem.Allocator) void {
        k.instances.deinit(a);
        k.requests.deinit(a);
        k.queued.deinit(a);
    }
};

pub const Proposal = struct {
    epoch: u64,
    weights: []const struct { id: []const u8, w: u64 } = &.{},
    admit_order: []const []const u8 = &.{},
    turn_order: []const []const u8 = &.{},
    evict_order: []const []const u8 = &.{},
};

pub const ParseError = error{ Garbage, OutOfMemory };

/// Parse one reply (a trailing newline is fine). Strict on types: weights
/// are non-negative integers, orders arrays of strings, at most max_ids
/// each; unknown keys are ignored.
pub fn parse(a: std.mem.Allocator, bytes: []const u8) ParseError!Proposal {
    if (bytes.len > max_reply) return error.Garbage;
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, std.mem.trim(u8, bytes, " \t\r\n"), .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Garbage,
    };
    if (v != .object) return error.Garbage;
    const o = v.object;
    const t = o.get("t") orelse return error.Garbage;
    if (t != .string or !std.mem.eql(u8, t.string, "sched.propose")) return error.Garbage;
    const ep = o.get("epoch") orelse return error.Garbage;
    if (ep != .integer or ep.integer < 0) return error.Garbage;
    var p: Proposal = .{ .epoch = @intCast(ep.integer) };
    if (o.get("weights")) |wv| {
        if (wv != .object) return error.Garbage;
        if (wv.object.count() > max_ids) return error.Garbage;
        const W = @typeInfo(@TypeOf(p.weights)).pointer.child;
        const ws = try a.alloc(W, wv.object.count());
        var it = wv.object.iterator();
        var i: usize = 0;
        while (it.next()) |e| : (i += 1) {
            const x = e.value_ptr.*;
            if (x != .integer or x.integer < 0) return error.Garbage;
            ws[i] = .{ .id = e.key_ptr.*, .w = @intCast(x.integer) };
        }
        p.weights = ws;
    }
    inline for (.{ "admit_order", "turn_order", "evict_order" }) |k| {
        if (o.get(k)) |av| @field(p, k) = try strings(a, av);
    }
    return p;
}

fn strings(a: std.mem.Allocator, v: std.json.Value) ParseError![]const []const u8 {
    if (v != .array) return error.Garbage;
    if (v.array.items.len > max_ids) return error.Garbage;
    const out = try a.alloc([]const u8, v.array.items.len);
    for (v.array.items, out) |x, *o| {
        if (x != .string or x.string.len == 0 or x.string.len > 255) return error.Garbage;
        o.* = x.string;
    }
    return out;
}

/// One queued turn in the snapshot message.
pub const QueuedTurn = struct {
    id: u64,
    instance: []const u8,
    waited_ms: u64,
    priority: i8 = 0,
    memory: u64 = 0,
    deadline_in_ms: ?i64 = null,
};

fn stateName(s: gov.State) []const u8 {
    return @tagName(s);
}

/// The snapshot message (one line, newline-terminated), and the ids it
/// names in `known` (allocated in `a`).
pub fn encode(a: std.mem.Allocator, epoch: u64, snap: *const gov.Snapshot, queue: []const QueuedTurn, known: *Known) error{OutOfMemory}![]u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    const w = &aw.writer;
    encodeTo(w, epoch, snap, queue) catch return error.OutOfMemory;
    w.writeByte('\n') catch return error.OutOfMemory;
    for (snap.instances) |*i| try known.instances.put(a, i.id, {});
    for (snap.requests) |*r| try known.requests.put(a, r.id, {});
    for (queue) |*q| try known.queued.put(a, q.instance, {});
    return aw.written();
}

fn encodeTo(w: *std.Io.Writer, epoch: u64, snap: *const gov.Snapshot, queue: []const QueuedTurn) std.Io.Writer.Error!void {
    var js: std.json.Stringify = .{ .writer = w };
    try js.beginObject();
    try js.objectField("t");
    try js.write("sched.snapshot");
    try js.objectField("epoch");
    try js.write(epoch);
    try js.objectField("budget");
    try js.beginObject();
    try js.objectField("pool");
    try js.write(snap.budget.pool());
    try js.objectField("max_active");
    try js.write(snap.budget.max_active);
    try js.objectField("cpus");
    try js.write(snap.budget.cpu);
    try js.endObject();
    try js.objectField("instances");
    try js.beginArray();
    for (snap.instances) |*i| {
        try js.beginObject();
        try js.objectField("id");
        try js.write(i.id);
        try js.objectField("owner");
        try js.write(i.owner);
        try js.objectField("profile");
        try js.write(i.profile);
        try js.objectField("state");
        try js.write(stateName(i.state));
        try js.objectField("tier");
        try js.write(i.tier);
        try js.objectField("pinned");
        try js.write(i.pinned);
        try js.objectField("priority");
        try js.write(i.priority);
        try js.objectField("memory_current");
        try js.write(i.memory_current);
        try js.objectField("memory_min");
        try js.write(i.memory_min);
        try js.objectField("memory_max");
        try js.write(i.memory_max);
        try js.objectField("cpu_weight");
        try js.write(i.cpu_weight);
        try js.objectField("last_active_ms");
        try js.write(i.last_active_ms);
        try js.endObject();
    }
    try js.endArray();
    try js.objectField("requests");
    try js.beginArray();
    for (snap.requests) |*r| {
        try js.beginObject();
        try js.objectField("id");
        try js.write(r.id);
        try js.objectField("kind");
        try js.write(@tagName(r.kind));
        try js.objectField("priority");
        try js.write(r.priority);
        try js.objectField("memory");
        try js.write(r.memory_default);
        try js.objectField("waited_ms");
        try js.write(@max(0, snap.now_ms - r.arrived_ms));
        if (r.deadline_ms) |d| {
            try js.objectField("deadline_in_ms");
            try js.write(d - snap.now_ms);
        }
        try js.endObject();
    }
    try js.endArray();
    try js.objectField("queue");
    try js.beginArray();
    for (queue) |*q| {
        try js.beginObject();
        try js.objectField("id");
        try js.write(q.id);
        try js.objectField("instance");
        try js.write(q.instance);
        try js.objectField("kind");
        try js.write("turn");
        try js.objectField("waited_ms");
        try js.write(q.waited_ms);
        try js.objectField("priority");
        try js.write(q.priority);
        try js.objectField("memory");
        try js.write(q.memory);
        if (q.deadline_in_ms) |d| {
            try js.objectField("deadline_in_ms");
            try js.write(d);
        }
        try js.endObject();
    }
    try js.endArray();
    try js.endObject();
}

// ---- tests ------------------------------------------------------------------

const testing = std.testing;

fn knownOf(a: std.mem.Allocator, insts: []const []const u8, reqs: []const []const u8, q: []const []const u8) !Known {
    var k: Known = .{};
    for (insts) |i| try k.instances.put(a, i, {});
    for (reqs) |i| try k.requests.put(a, i, {});
    for (q) |i| try k.queued.put(a, i, {});
    return k;
}

test "accept clamps weights, drops unknown ids and duplicates" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    var k = try knownOf(ar.allocator(), &.{ "a", "b", "c" }, &.{"r1"}, &.{ "a", "b" });
    var s = Store.init(testing.allocator);
    defer s.deinit();
    const st = s.accept(
        \\{"t":"sched.propose","epoch":7,"weights":{"a":0,"b":99999,"c":50,"ghost":5},
        \\ "turn_order":["b","nope","a","b"],"evict_order":["c","a"],"admit_order":["r1","r9"]}
    , 7, &k, 1);
    try testing.expectEqual(Status.ok, st);
    try testing.expectEqual(@as(?u64, 1), s.weight("a"));
    try testing.expectEqual(@as(?u64, 10_000), s.weight("b"));
    try testing.expectEqual(@as(?u64, 50), s.weight("c"));
    try testing.expectEqual(@as(?u64, null), s.weight("ghost"));
    try testing.expectEqual(@as(u32, 2), s.clamped);
    try testing.expectEqual(@as(u32, 3), s.dropped); // ghost, nope, r9
    try testing.expectEqual(@as(?u32, 0), s.turn_rank.get("b"));
    try testing.expectEqual(@as(?u32, 1), s.turn_rank.get("a"));
    // The external policy follows it, and falls back once refused.
    const p = policy.externalPolicy(&s);
    const ta: policy.TurnReq = .{ .inst = "a" };
    const tb: policy.TurnReq = .{ .inst = "b" };
    try testing.expect(p.turnBefore.?(p.ctx, &tb, &ta));
    const ia: gov.Instance = .{ .id = "a", .state = .idle, .last_active_ms = 0 };
    const ic: gov.Instance = .{ .id = "c", .state = .idle, .last_active_ms = 9 };
    try testing.expect(p.evictBefore(p.ctx, &ic, &ia, 0)); // fair-share would pick a
    try testing.expectEqual(@as(u64, 10_000), p.weight(p.ctx, &gov.Instance{ .id = "b" }));
    try testing.expectEqual(Status.garbage, s.accept("{not json", 8, &k, 2));
    try testing.expect(!p.turnBefore.?(p.ctx, &tb, &ta));
    try testing.expect(!p.evictBefore(p.ctx, &ic, &ia, 0));
    try testing.expectEqual(@as(u64, 100), p.weight(p.ctx, &gov.Instance{ .id = "b" }));
    try testing.expectEqual(@as(u64, 1), s.refused_total);
}

test "refusals: stale epoch, wrong types, hostile sizes" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var k = try knownOf(a, &.{"a"}, &.{}, &.{});
    var s = Store.init(testing.allocator);
    defer s.deinit();
    try testing.expectEqual(Status.stale, s.accept("{\"t\":\"sched.propose\",\"epoch\":3}", 4, &k, 0));
    try testing.expectEqual(Status.garbage, s.accept("{\"t\":\"other\",\"epoch\":4}", 4, &k, 0));
    try testing.expectEqual(Status.garbage, s.accept("{\"t\":\"sched.propose\",\"epoch\":4,\"weights\":{\"a\":-1}}", 4, &k, 0));
    try testing.expectEqual(Status.garbage, s.accept("{\"t\":\"sched.propose\",\"epoch\":4,\"weights\":{\"a\":1.5}}", 4, &k, 0));
    try testing.expectEqual(Status.garbage, s.accept("{\"t\":\"sched.propose\",\"epoch\":4,\"turn_order\":[1,2]}", 4, &k, 0));
    try testing.expectEqual(Status.garbage, s.accept("[]", 4, &k, 0));
    // Oversized reply.
    const big = try a.alloc(u8, max_reply + 1);
    @memset(big, ' ');
    try testing.expectEqual(Status.oversized, s.accept(big, 4, &k, 0));
    // Too many ids (within the byte cap).
    var list: std.Io.Writer.Allocating = .init(a);
    try list.writer.writeAll("{\"t\":\"sched.propose\",\"epoch\":4,\"evict_order\":[");
    for (0..max_ids + 1) |i| try list.writer.print("{s}\"x{d}\"", .{ if (i == 0) "" else ",", i });
    try list.writer.writeAll("]}");
    try testing.expectEqual(Status.garbage, s.accept(list.written(), 4, &k, 0));
    // Deep nesting is just garbage, not a crash.
    const deep = try a.alloc(u8, 20_000);
    @memset(deep[0..10_000], '[');
    @memset(deep[10_000..], ']');
    try testing.expectEqual(Status.garbage, s.accept(deep, 4, &k, 0));
    try testing.expect(!s.active());
    try testing.expectEqual(Status.ok, s.accept("{\"t\":\"sched.propose\",\"epoch\":4}\n", 4, &k, 0));
    try testing.expect(s.active());
}

test "encode: snapshot names instances, requests and queued turns, nothing else" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const insts = [_]gov.Instance{.{ .id = "w1", .owner = 1000, .profile = "small", .state = .running, .priority = 3 }};
    const reqs = [_]gov.Request{.{ .id = "w2", .arrived_ms = 50, .deadline_ms = 500 }};
    const snap: gov.Snapshot = .{ .now_ms = 100, .budget = .{ .memory = 1 << 30 }, .instances = &insts, .requests = &reqs };
    var k: Known = .{};
    const msg = try encode(a, 9, &snap, &.{.{ .id = 4, .instance = "w1", .waited_ms = 20 }}, &k);
    try testing.expect(msg[msg.len - 1] == '\n');
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, msg, .{});
    try testing.expectEqualStrings("sched.snapshot", v.object.get("t").?.string);
    try testing.expectEqual(@as(i64, 9), v.object.get("epoch").?.integer);
    const inst0 = v.object.get("instances").?.array.items[0].object;
    try testing.expectEqualStrings("small", inst0.get("profile").?.string);
    try testing.expectEqualStrings("running", inst0.get("state").?.string);
    try testing.expectEqual(@as(i64, 400), v.object.get("requests").?.array.items[0].object.get("deadline_in_ms").?.integer);
    try testing.expect(k.instances.contains("w1") and k.requests.contains("w2") and k.queued.contains("w1"));
}
