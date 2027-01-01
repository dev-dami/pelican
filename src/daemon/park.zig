//! Park ladder wiring (c4-park). The policy is governor/park.zig (pure);
//! the kernel helpers are cgroup/park.zig. This file decides nothing on its
//! own: each tick it feeds the policy one Input per instance with a live
//! program and carries out the answer, before the governor plans.
//!
//! Freeze ownership: cgroup.freeze is one bit with two owners, storage
//! (over its quota, storage.zig) and park. Each records its own claim on
//! disk (`storage-frozen`, `park-frozen` in the instance dir); the bit is
//! written 0 only when neither holds it. Park never thaws a group storage
//! froze, and storage's release never thaws one park holds. Park writes its
//! marker durably (fsync) before it freezes, so a restarted daemon never
//! finds a park freeze it does not know about; at startup (`restore`) both
//! markers are read back before any settle or wake decision.
//!
//! Launch rule: nothing is started in a frozen group. exec, turn and resume
//! call `ensureLaunchable`: a parked instance is woken first,
//! and a failed wake, a storage freeze or a freeze by anyone else refuses
//! the launch with the reason.
//!
//! Events: `instance.parked` (stage "parked", resident and swap bytes) and
//! `instance.woken` (reason, wake_ms from the wake request to thawed,
//! resident bytes).
const std = @import("std");
const linux = std.os.linux;
const cgroup = @import("../cgroup/root.zig");
const governor = @import("../governor/root.zig");
const protocol = @import("../protocol/root.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const turn_mod = @import("turn.zig");
const storage = @import("storage.zig");
const Modules = modules.Modules;
const Stage = governor.park.Stage;
const cpark = cgroup.park;

const MiB: u64 = 1 << 20;
/// After a wake the governor plans the instance at its parked size (its memory.high
/// back at the live share, never the parked one) for this long.
pub const woke_grace_ms: i64 = 10_000;
/// The read-back after a wake stalls on swap-in, which raises the parent's
/// memory PSI. avg10 decays with a 10 s time constant (100% -> under the 20%
/// evict_psi_full in ~16 s), so for this long after a wake the instance is no
/// PSI-only pressure victim (governor.Instance.park_grace); real overcommit
/// still evicts it.
pub const activity_grace_ms: i64 = 20_000;
/// After a wake the program reads its memory back (swap-in faults: the
/// read-back of a plain wake took 5-17 s here). While its own memory PSI
/// shows that stall, the grace window keeps restarting, for at most this
/// long after the wake (a program that thrashes for ever is a real
/// pressure victim again).
pub const readback_max_ms: i64 = 60_000;
/// Own memory PSI some avg10 (%) at or above which it still reads back.
const readback_psi_some: f32 = 1;
/// Marker in the instance dir: a restarted daemon finds a group it froze.
pub const marker: [:0]const u8 = "park-frozen";

pub const Rec = struct {
    stage: Stage = .live,
    /// Wall ms it was parked (stage != live).
    since_ms: i64 = 0,
    /// Wall ms of the last wake (idle time restarts there).
    woke_ms: i64 = 0,
    /// Charge (resident + swap) when parked: the live size a wake restores.
    parked_resident: u64 = 0,
    /// Wall ms it was last seen reading back after a wake (own memory PSI;
    /// readback_max_ms).
    readback_ms: i64 = 0,
};

pub const Park = struct {
    /// Keys owned (gpa).
    recs: std.StringHashMapUnmanaged(Rec) = .empty,
    /// Test hooks.
    freeze_fn: *const fn (cgroup.Group, u32) cgroup.Error!void = cgroup.freeze,
    fail_thaw: bool = false,
    fail_marker: bool = false,
    /// Runs after a wake's memory plan, which may stop instances.
    after_plan: ?*const fn (*Modules, []const u8) void = null,

    pub fn deinit(self: *Park, gpa: std.mem.Allocator) void {
        var it = self.recs.keyIterator();
        while (it.next()) |k| gpa.free(k.*);
        self.recs.deinit(gpa);
    }

    pub fn stage(self: *const Park, name: []const u8) Stage {
        return if (self.recs.get(name)) |r| r.stage else .live;
    }

    /// Park holds a freeze on this instance.
    pub fn holds(self: *const Park, name: []const u8) bool {
        return self.stage(name) != .live;
    }

    fn put(self: *Park, gpa: std.mem.Allocator, name: []const u8) ?*Rec {
        const gop = self.recs.getOrPut(gpa, name) catch return null;
        if (!gop.found_existing) {
            gop.key_ptr.* = gpa.dupe(u8, name) catch {
                self.recs.removeByPtr(gop.key_ptr);
                return null;
            };
            gop.value_ptr.* = .{};
        }
        return gop.value_ptr;
    }

    fn remove(self: *Park, gpa: std.mem.Allocator, name: []const u8) void {
        if (self.recs.fetchRemove(name)) |kv| gpa.free(kv.key);
    }
};

pub fn settings(m: *Modules) governor.park.Settings {
    return .{
        .park_after_ms = m.cfg.governor.park_after_ms,
    };
}

/// [governor] no_park: exact names, or a prefix ending in '*' (config
/// validates the syntax: config.validNoPark).
pub fn optedOut(list: []const []const u8, name: []const u8) bool {
    for (list) |e| {
        if (e.len > 0 and e[e.len - 1] == '*') {
            if (std.mem.startsWith(u8, name, e[0 .. e.len - 1])) return true;
        } else if (std.mem.eql(u8, e, name)) return true;
    }
    return false;
}

/// Status word for `list`/`status`: "parked" or null. An
/// empty group (its program exited) is never shown parked.
pub fn stateWord(m: *Modules, name: []const u8) ?[]const u8 {
    const st = m.park.stage(name);
    if (st == .live) return null;
    const g = m.groupFor(name) orelse return null;
    if (!(cgroup.isPopulated(g.*) catch true)) return null;
    return "parked";
}

/// Woken less than woke_grace_ms ago: the governor plans it at its live size (liveView).
pub fn justWoken(m: *Modules, name: []const u8, now: i64) bool {
    const r = m.park.recs.get(name) orelse return false;
    return r.stage == .live and r.woke_ms > 0 and now - r.woke_ms < woke_grace_ms;
}

/// Park woke it less than activity_grace_ms ago: global memory PSI is (at
/// least partly) its own read-back, so it is no PSI-only pressure victim (governor.Instance.park_grace).
/// `own_some`: the instance's own memory PSI some avg10 (its read-back
/// after a wake extends the window, readback_max_ms).
pub fn inGrace(m: *Modules, name: []const u8, now: i64, own_some: f32) bool {
    const r = m.park.recs.getPtr(name) orelse return false;
    if (r.stage == .live and r.woke_ms > 0 and now - r.woke_ms < readback_max_ms and !(own_some < readback_psi_some)) r.readback_ms = now;
    const last = @max(r.woke_ms, r.readback_ms);
    return last > 0 and now - last < activity_grace_ms;
}

/// Snapshot view of a just-woken instance (woke_grace_ms): its memory as
/// it was when parked, peak no higher, and no pressure from the read-back
/// (swap-in faults are not growth), so its memory.high goes back to the
/// live share without a pressure eviction of the instance just woken.
pub fn liveView(m: *Modules, name: []const u8, gi: *governor.Instance) void {
    const r = m.park.recs.get(name) orelse return;
    gi.memory_current = @max(gi.memory_current, r.parked_resident);
    gi.memory_peak = @max(gi.memory_current, @min(gi.memory_peak, r.parked_resident));
    gi.psi = .{};
}

/// One pass of the ladder over every instance with a live program. Wakes
/// are carried out after the pass (a wake replans, which may stop other
/// instances).
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    const s = settings(m);
    if (!s.enabled() and m.park.recs.count() == 0) return;
    dropStale(m, a);
    var names: std.ArrayList([]const u8) = .empty;
    names.ensureTotalCapacity(a, m.procs.count() + m.adopted.count()) catch return;
    var it = m.procs.keyIterator();
    while (it.next()) |k| names.appendAssumeCapacity(a.dupe(u8, k.*) catch continue);
    var ait = m.adopted.keyIterator();
    while (ait.next()) |k| names.appendAssumeCapacity(a.dupe(u8, k.*) catch continue);
    if (names.items.len == 0) return;

    const now = loop_mod.wallMs();
    const Wake = struct { name: []const u8, why: []const u8 };
    var wakes: std.ArrayList(Wake) = .empty;
    for (names.items) |name| {
        const g = m.groupFor(name);
        const meta = m.st.get(name) catch continue;
        const rec = m.park.recs.get(name) orelse Rec{};
        const last = @max(meta.last_active_ms, rec.woke_ms);
        const in: governor.park.Input = .{
            .stage = rec.stage,
            .idle_ms = if (now > last) @intCast(now - last) else 0,
            .in_turn = m.turns.map.contains(name),
            .opt_out = optedOut(m.cfg.governor.no_park, name),
            .freezable = g != null,
        };
        switch (governor.park.decide(s, in)) {
            .none => {},
            .park => park(m, name),
            .wake => wakes.append(a, .{ .name = name, .why = if (in.in_turn) "turn" else if (in.opt_out) "opted out" else "parking off" }) catch {},
        }
    }
    for (wakes.items) |w| switch (wake(m, a, w.name, w.why)) {
        .failed => |why| m.say("park: {s}: stays parked: {s}; retried next tick", .{ w.name, why }),
        else => {},
    };
}

/// [governor] reload: parking turned off or an instance opted out wakes
/// every instance park holds now (their idle clocks restart), before the
/// governor plans with the new settings.
pub fn reloaded(m: *Modules, a: std.mem.Allocator) void {
    const s = settings(m);
    var names: std.ArrayList([]const u8) = .empty;
    var it = m.park.recs.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.stage == .live) continue;
        if (s.enabled() and !optedOut(m.cfg.governor.no_park, e.key_ptr.*)) continue;
        names.append(a, a.dupe(u8, e.key_ptr.*) catch continue) catch {};
    }
    for (names.items) |n| switch (wake(m, a, n, if (s.enabled()) "opted out" else "parking off")) {
        .failed => |why| m.say("park: {s}: stays parked after reload: {s}; retried next tick", .{ n, why }),
        else => {},
    };
}

/// Records of instances whose group is gone (stopped, evicted).
fn dropStale(m: *Modules, a: std.mem.Allocator) void {
    var stale: std.ArrayList([]const u8) = .empty;
    var it = m.park.recs.iterator();
    while (it.next()) |e| if (m.groupFor(e.key_ptr.*) == null) stale.append(a, a.dupe(u8, e.key_ptr.*) catch continue) catch {};
    for (stale.items) |n| drop(m, n);
}

/// What a restarted daemon does with a park marker it finds.
pub const Restore = enum {
    /// No group (no live program): the marker is stale.
    drop_marker,
    /// The group is not frozen (the daemon died between marker and freeze,
    /// or between thaw and unlink): not parked.
    not_frozen,
    /// Frozen with the marker: park holds it again.
    take_back,
};

pub fn restoreDecision(has_group: bool, state: Kernel) Restore {
    if (!has_group) return .drop_marker;
    if (state == .thawed) return .not_frozen;
    return .take_back;
}

/// Startup, right after storage restored its freezes and before any tick:
/// every park marker is read back. A frozen group with the marker is held
/// by park again, whatever the
/// settings: with parking off the first tick wakes it, and the thaw waits
/// for storage when storage holds the freeze too.
pub fn restore(m: *Modules) void {
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const ids = m.st.reg.list(ar.allocator()) catch return;
    for (ids) |id| {
        if (!hasMarker(m, id)) continue;
        const g = m.groupFor(id);
        switch (restoreDecision(g != null, if (g) |grp| kernelState(grp.*) else .unknown)) {
            .drop_marker, .not_frozen => |d| {
                _ = turn_mod.setMarker(m, id, marker, false);
                m.say("park: {s}: marker from the previous daemon dropped ({s})", .{ id, if (d == .drop_marker) "no live group" else "group not frozen" });
            },
            .take_back => {
                const r = m.park.put(m.gpa, id) orelse continue;
                r.stage = .parked;
                r.since_ms = loop_mod.wallMs();
                r.parked_resident = (cpark.memCurrent(g.?.*) catch 0) +| cpark.swapCurrent(g.?.*);
                m.say("park: {s}: parked before the restart; taken back ({s}{s})", .{ id, @tagName(r.stage), if (storageHolds(m, id)) "; storage holds the freeze too" else "" });
            },
        }
    }
}

/// What the kernel says about a group's freeze. `.thawed` needs both reads to
/// succeed and say 0 (cgroup.freeze and cgroup.events frozen); anything else
/// is never treated as running.
pub const Kernel = enum { thawed, frozen, unknown };

fn kernelState(g: cgroup.Group) Kernel {
    var b: [8]u8 = undefined;
    const bit = cgroup.fs.read(g.fd, "cgroup.freeze", &b) catch return .unknown;
    if (std.mem.startsWith(u8, bit, "1")) return .frozen;
    if (!std.mem.startsWith(u8, bit, "0")) return .unknown;
    const frozen = cgroup.isFrozen(g) catch return .unknown;
    return if (frozen) .frozen else .thawed;
}

fn storageHolds(m: *Modules, name: []const u8) bool {
    return if (m.stor.get(name)) |i| i.frozen else false;
}

fn park(m: *Modules, name: []const u8) void {
    const g = m.groupFor(name) orelse return;
    // Already frozen by storage: park co-owns the freeze and writes
    // nothing; whoever releases last thaws. Frozen by anyone else: not
    // ours, so park never claims (and never thaws) it.
    const by_storage = storageHolds(m, name);
    if (!by_storage and kernelState(g.*) != .thawed) return;
    // The claim is on disk before anything is frozen: a daemon that dies
    // right after the freeze finds it at restart.
    if (m.park.fail_marker or !turn_mod.writeMarker(m, name, marker, "", true)) {
        m.say("park: {s}: cannot record the park durably (instances/{s}/{s}); not parked", .{ name, name, marker });
        return;
    }
    // The record is reserved before the freeze, so whatever the freeze
    // leaves behind has an owner that can thaw it.
    const had = m.park.recs.get(name);
    const r = m.park.put(m.gpa, name) orelse {
        _ = turn_mod.setMarker(m, name, marker, false);
        return;
    };
    if (!by_storage) {
        m.park.freeze_fn(g.*, 500) catch |e| {
            if (kernelState(g.*) == .thawed) {
                if (had) |prev| r.* = prev else m.park.remove(m.gpa, name);
                _ = turn_mod.setMarker(m, name, marker, false);
                m.say("park: {s}: freeze failed: {s}; retried next tick", .{ name, @errorName(e) });
                return;
            }
            r.* = .{ .stage = .parked, .since_ms = loop_mod.wallMs(), .parked_resident = (cpark.memCurrent(g.*) catch 0) +| cpark.swapCurrent(g.*) };
            m.say("park: {s}: freeze failed: {s}, and the group is not confirmed thawed; held as parked until a thaw succeeds", .{ name, @errorName(e) });
            return;
        };
    }
    const res = cpark.memCurrent(g.*) catch 0;
    // The grace clocks carry over: PSI from the last read-back may still
    // be decaying when it parks again (activity_grace_ms).
    r.* = .{ .stage = .parked, .since_ms = loop_mod.wallMs(), .parked_resident = res +| cpark.swapCurrent(g.*), .woke_ms = r.woke_ms, .readback_ms = r.readback_ms };
    m.say("park: {s}: parked (frozen, {d} MiB resident)", .{ name, res / MiB });
    publish(m, name, res, cpark.swapCurrent(g.*));
}

fn publish(m: *Modules, name: []const u8, resident: u64, swap: u64) void {
    const oa = m.out_arena.allocator();
    var o = protocol.Obj.init(oa);
    o.str(oa, "instance", oa.dupe(u8, name) catch return) catch return;
    o.str(oa, "stage", "parked") catch return;
    o.int(oa, "resident", resident) catch return;
    o.int(oa, "swap", swap) catch return;
    m.publish("instance.parked", "pelican", o.value(), name);
}

fn monoNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub const Woke = union(enum) {
    /// Park did not hold it.
    not_parked,
    /// Thawed; wake latency in ms.
    woken: u64,
    /// Park released its claim, but storage still holds the freeze.
    storage_holds,
    /// The thaw failed: still parked (frozen). The reason.
    failed: []const u8,
};

/// Wake a parked instance: its memory.high back at the governor's live
/// share, then thaw unless storage holds the freeze too.
pub fn wake(m: *Modules, a: std.mem.Allocator, name: []const u8, why: []const u8) Woke {
    {
        const r0 = m.park.recs.getPtr(name) orelse return .not_parked;
        if (r0.stage == .live) return .not_parked;
    }
    const t0 = monoNs();
    if (m.groupFor(name) == null) {
        drop(m, name);
        return .not_parked;
    }
    // The governor plans it at its live size (justWoken, liveView): memory.high
    // goes back to its live share before anything is read back. The plan
    // may stop other instances; this one is re-read after it.
    const prev = m.park.recs.get(name).?;
    m.park.recs.getPtr(name).?.woke_ms = loop_mod.wallMs();
    const r_stage = prev.stage;
    m.park.recs.getPtr(name).?.stage = .live;
    const planned = m.replan(a);
    if (m.park.after_plan) |hook| hook(m, name);
    const r = m.park.recs.getPtr(name) orelse return .not_parked;
    r.stage = r_stage;
    const g = m.groupFor(name) orelse {
        drop(m, name);
        return .not_parked;
    };
    if (!planned) {
        // No plan: lift memory.high so the read-back is not reclaimed at
        // once; the next tick's plan sets it anew.
        cgroup.fs.write(g.fd, "memory.high", "max") catch {};
    }
    if (storageHolds(m, name)) {
        // Storage keeps it frozen: park lets go, storage's release thaws.
        r.* = .{ .stage = .live, .woke_ms = loop_mod.wallMs(), .parked_resident = r.parked_resident };
        _ = turn_mod.setMarker(m, name, marker, false);
        m.say("park: {s}: park released ({s}), but it is still frozen by its storage limit", .{ name, why });
        return .storage_holds;
    }
    const thaw_err: ?anyerror = if (m.park.fail_thaw) error.InjectedFailure else if (cgroup.thaw(g.*, 1000)) |_| null else |e| e;
    if (thaw_err) |e| {
        r.woke_ms = prev.woke_ms;
        const msg = std.fmt.allocPrint(a, "thaw failed ({s}); the instance stays frozen", .{@errorName(e)}) catch "thaw failed; the instance stays frozen";
        m.say("park: {s}: wake ({s}): {s}", .{ name, why, msg });
        return .{ .failed = msg };
    }
    const ms = (monoNs() - t0) / std.time.ns_per_ms;
    const now = loop_mod.wallMs();
    r.* = .{ .stage = .live, .woke_ms = now, .parked_resident = r.parked_resident };
    _ = turn_mod.setMarker(m, name, marker, false);
    if (m.st.get(name)) |meta| meta.last_active_ms = now else |_| {}
    m.say("park: {s}: woken ({s}) in {d} ms", .{ name, why, ms });
    const oa = m.out_arena.allocator();
    var o = protocol.Obj.init(oa);
    o.str(oa, "instance", oa.dupe(u8, name) catch return .{ .woken = ms }) catch return .{ .woken = ms };
    o.str(oa, "reason", why) catch return .{ .woken = ms };
    o.int(oa, "wake_ms", ms) catch return .{ .woken = ms };
    o.int(oa, "resident", cpark.memCurrent(g.*) catch 0) catch return .{ .woken = ms };
    m.publish("instance.woken", "pelican", o.value(), name);
    return .{ .woken = ms };
}

/// Before anything is launched in `name`'s group (exec, turn, resume): a parked instance is woken, and the group must then be
/// verifiably running (cgroup.freeze 0 and cgroup.events frozen 0).
/// Returns the refusal, or null when a launch may go ahead.
///
/// A wake plans memory again, and that plan may evict this instance or add
/// others. A `*cgroup.Group` taken before this call must be looked up again.
pub fn ensureLaunchable(m: *Modules, a: std.mem.Allocator, name: []const u8, why: []const u8) ?[]const u8 {
    const had_group = m.groupFor(name) != null;
    switch (wake(m, a, name, why)) {
        .failed => |reason| return std.fmt.allocPrint(a, "instance could not be woken: {s}; nothing was started. Retry, or see `pelican status {s}`", .{ reason, name }) catch "instance could not be woken",
        .storage_holds => return std.fmt.allocPrint(a, "instance '{s}' is still frozen by its storage limit; free space or raise instance.storage_max (see `pelican status {s}`)", .{ name, name }) catch "instance still frozen by its storage limit",
        .not_parked, .woken => {},
    }
    const g = m.groupFor(name) orelse {
        if (!had_group) return null;
        return std.fmt.allocPrint(a, "instance '{s}' was stopped for memory while it was waking; nothing was started, try again", .{name}) catch "instance was stopped for memory; try again";
    };
    if (kernelState(g.*) != .thawed)
        return std.fmt.allocPrint(a, "instance could not be woken: its cgroup is frozen ({s}); nothing was started", .{if (storageHolds(m, name)) "storage limit" else if (m.park.holds(name)) "parked" else "frozen by someone else; not ours to thaw"}) catch "instance could not be woken: its cgroup is frozen";
    return null;
}

/// The instance's program is gone (exited, OOM-killed) or its group is
/// (stopped, evicted, destroyed): park lets go. A group still there is
/// thawed unless storage holds it, so nothing launched in it later freezes.
/// Until the kernel confirms that thaw, the record and marker stay: the next
/// launch tries again, and a restart takes the group back.
pub fn drop(m: *Modules, name: []const u8) void {
    const had = m.park.recs.get(name) orelse return;
    const held: ?*cgroup.Group = if (had.stage == .live or storageHolds(m, name)) null else m.groupFor(name);
    if (held) |g| if (kernelState(g.*) != .thawed) {
        cgroup.thaw(g.*, 100) catch |e| {
            m.say("park: {s}: thaw of the emptied group failed: {s}; still parked", .{ name, @errorName(e) });
            return;
        };
        if (kernelState(g.*) != .thawed) return;
    };
    m.park.remove(m.gpa, name);
    _ = turn_mod.setMarker(m, name, marker, false);
    if (had.stage != .live) m.say("park: {s}: program gone; no longer parked", .{name});
}

fn hasMarker(m: *Modules, name: []const u8) bool {
    var b: [8]u8 = undefined;
    return turn_mod.readMarker(m, name, marker, &b) != null;
}

test "no_park: exact names and prefix*" {
    const l = [_][]const u8{ "db", "web-*" };
    try std.testing.expect(optedOut(&l, "db"));
    try std.testing.expect(!optedOut(&l, "db2"));
    try std.testing.expect(optedOut(&l, "web-1"));
    try std.testing.expect(optedOut(&l, "web-"));
    try std.testing.expect(!optedOut(&l, "web"));
    try std.testing.expect(!optedOut(&.{}, "x"));
}

test "park records: holds tracks the stage" {
    var p: Park = .{};
    defer p.deinit(std.testing.allocator);
    try std.testing.expect(!p.holds("a"));
    const r = p.put(std.testing.allocator, "a").?;
    try std.testing.expect(!p.holds("a"));
    r.stage = .parked;
    try std.testing.expect(p.holds("a"));
    p.remove(std.testing.allocator, "a");
    try std.testing.expect(!p.holds("a"));
}

test "restart: each gap between marker, freeze, thaw and unlink" {
    // Died after the marker, before the freeze (or after thaw, before
    // unlink): the group runs, the marker goes.
    try std.testing.expectEqual(Restore.not_frozen, restoreDecision(true, .thawed));
    // Died while parked: taken back. So is a group whose state cannot be read.
    try std.testing.expectEqual(Restore.take_back, restoreDecision(true, .frozen));
    try std.testing.expectEqual(Restore.take_back, restoreDecision(true, .unknown));
    // The program did not survive the restart: stale marker.
    try std.testing.expectEqual(Restore.drop_marker, restoreDecision(false, .thawed));
    try std.testing.expectEqual(Restore.drop_marker, restoreDecision(false, .frozen));
}

// ---- daemon-level tests on a cgroup-shaped temp dir (modules.fakeGroup)

const T = struct {
    ar: *std.heap.ArenaAllocator,
    m: *Modules,
    g: cgroup.Group,

    fn init(frozen: bool) !T {
        const ar = try std.testing.allocator.create(std.heap.ArenaAllocator);
        ar.* = std.heap.ArenaAllocator.init(std.testing.allocator);
        errdefer {
            ar.deinit();
            std.testing.allocator.destroy(ar);
        }
        const a = ar.allocator();
        const m = try modules.testModules(a, "[governor]\npark_after = \"2s\"\n", .{ .probe_rung = false, .use_cgroup = false });
        errdefer modules.dropTestModules(m);
        try std.testing.expect(m.backend().spawn(a, .{ .name = "w" }) == .ok);
        const root = std.fs.path.dirname(m.paths.data_dir).?;
        const g = try modules.fakeGroup(a, root, "cg-w", 0);
        var t: T = .{ .ar = ar, .m = m, .g = g };
        try t.set("cgroup.freeze", if (frozen) "1\n" else "0\n");
        try t.set("cgroup.events", if (frozen) "populated 1\nfrozen 1\n" else "populated 1\nfrozen 0\n");
        try m.trackGroup("w", g);
        return t;
    }
    fn deinit(t: *T) void {
        modules.dropTestModules(t.m);
        t.ar.deinit();
        std.testing.allocator.destroy(t.ar);
    }
    fn set(t: *T, file: []const u8, data: []const u8) !void {
        const p = try std.fs.path.join(t.ar.allocator(), &.{ t.g.path, file });
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = p, .data = data });
    }
    fn get(t: *T, file: []const u8) []const u8 {
        var b: [64]u8 = undefined;
        const v = cgroup.fs.read(t.g.fd, file, &b) catch return "";
        return t.ar.allocator().dupe(u8, std.mem.trim(u8, v, " \n")) catch "";
    }
    fn parked(t: *T, st: Stage) void {
        const r = t.m.park.put(t.m.gpa, "w").?;
        r.* = .{ .stage = st };
    }
};

test "wake: a failed thaw is an error; exec, resume and launches refuse; still parked" {
    var t = try T.init(true);
    defer t.deinit();
    const a = t.ar.allocator();
    t.parked(.parked);
    t.m.park.fail_thaw = true;
    const msg = ensureLaunchable(t.m, a, "w", "exec") orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, msg, "instance could not be woken") != null);
    try std.testing.expect(t.m.park.holds("w"));
    const r = t.m.backend().lifecycle(a, "w", .@"resume");
    try std.testing.expect(r == .fail);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "instance could not be woken") != null);
    try std.testing.expect(t.m.park.holds("w"));
    // The thaw works: woken, nothing refused, idle clock restarted.
    t.m.park.fail_thaw = false;
    try t.set("cgroup.events", "populated 1\nfrozen 0\n");
    try std.testing.expect(ensureLaunchable(t.m, a, "w", "exec") == null);
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expectEqualStrings("0", t.get("cgroup.freeze"));
    try std.testing.expect(justWoken(t.m, "w", loop_mod.wallMs()));
}

test "pecks park: an eviction inside a wake refuses what asked for it" {
    const Evict = struct {
        fn now(m: *Modules, instance: []const u8) void {
            var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
            defer ar.deinit();
            _ = m.hibernate(ar.allocator(), instance);
        }
    };
    // A launch (turn, exec) and a named process: the latter has its own checks.
    for ([_]bool{ false, true }) |named| {
        var t = try T.init(false);
        defer t.deinit();
        const a = t.ar.allocator();
        t.m.rung = .light;
        t.parked(.parked);
        t.m.park.after_plan = Evict.now;
        const msg = if (named)
            (t.m.envRefusal(a, "w", "proc.start") orelse return error.TestUnexpectedResult).message
        else
            ensureLaunchable(t.m, a, "w", "exec") orelse return error.TestUnexpectedResult;
        try std.testing.expect(std.mem.indexOf(u8, msg, "stopped for memory") != null);
        try std.testing.expect(t.m.groupFor("w") == null);
    }
}

test "launch: a group frozen by someone else is refused (cgroup.freeze or events frozen)" {
    var t = try T.init(true);
    defer t.deinit();
    const a = t.ar.allocator();
    const msg = ensureLaunchable(t.m, a, "w", "turn") orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, msg, "frozen by someone else") != null);
    try std.testing.expectEqualStrings("1", t.get("cgroup.freeze"));
    // Bit already 0 but the kernel still reports frozen (thaw in flight).
    try t.set("cgroup.freeze", "0\n");
    try std.testing.expect(ensureLaunchable(t.m, a, "w", "turn") != null);
    try t.set("cgroup.events", "populated 1\nfrozen 0\n");
    try std.testing.expect(ensureLaunchable(t.m, a, "w", "turn") == null);
}

test "park: the marker is durable before the freeze; no marker, no park" {
    var t = try T.init(false);
    defer t.deinit();
    t.m.park.fail_marker = true;
    park(t.m, "w");
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expectEqualStrings("0", t.get("cgroup.freeze"));
    try std.testing.expect(!hasMarker(t.m, "w"));
    // Frozen by someone else: never claimed.
    t.m.park.fail_marker = false;
    try t.set("cgroup.freeze", "1\n");
    park(t.m, "w");
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expect(!hasMarker(t.m, "w"));
    // Marker written: parked (here storage holds the freeze, so park
    // co-owns it without writing; the real freeze path is covered by e2e).
    (try t.m.stor.entry("w")).frozen = true;
    park(t.m, "w");
    try std.testing.expect(t.m.park.holds("w"));
    try std.testing.expect(hasMarker(t.m, "w"));
}

test "restart: markers read back at startup; a group that is not frozen loses its marker" {
    var t = try T.init(true);
    defer t.deinit();
    try std.testing.expect(turn_mod.writeMarker(t.m, "w", marker, "", true));
    restore(t.m);
    try std.testing.expect(t.m.park.holds("w"));
    try std.testing.expect(hasMarker(t.m, "w"));
    // Gap: marker written, daemon gone before the freeze.
    t.m.park.remove(t.m.gpa, "w");
    try t.set("cgroup.freeze", "0\n");
    try t.set("cgroup.events", "populated 1\nfrozen 0\n");
    restore(t.m);
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expect(!hasMarker(t.m, "w"));
}

test "wake with storage co-owner: park lets go, the group stays frozen" {
    var t = try T.init(true);
    defer t.deinit();
    const a = t.ar.allocator();
    t.parked(.parked);
    (try t.m.stor.entry("w")).frozen = true;
    try std.testing.expect(wake(t.m, a, "w", "resume") == .storage_holds);
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expectEqualStrings("1", t.get("cgroup.freeze"));
    t.parked(.parked);
    const r = t.m.backend().lifecycle(a, "w", .@"resume");
    try std.testing.expect(r == .fail);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "still frozen by storage limit") != null);
    try std.testing.expect(ensureLaunchable(t.m, a, "w", "exec") != null);
}

test "program gone while parked: park lets go, the empty group thaws, status not parked" {
    var t = try T.init(true);
    defer t.deinit();
    t.parked(.parked);
    try t.set("cgroup.events", "populated 0\nfrozen 1\n");
    try std.testing.expect(stateWord(t.m, "w") == null);
    try std.testing.expect(turn_mod.writeMarker(t.m, "w", marker, "", true));
    // Not confirmed yet: record and marker stay.
    drop(t.m, "w");
    try std.testing.expect(t.m.park.holds("w"));
    try std.testing.expect(hasMarker(t.m, "w"));
    try std.testing.expectEqualStrings("0", t.get("cgroup.freeze"));
    // The kernel confirms: gone.
    try t.set("cgroup.events", "populated 0\nfrozen 0\n");
    drop(t.m, "w");
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expect(!hasMarker(t.m, "w"));
}

fn rollbackFails(g: cgroup.Group, _: u32) cgroup.Error!void {
    cgroup.fs.write(g.fd, "cgroup.freeze", "1") catch return error.ThawFailed;
    return error.ThawFailed;
}

fn freezeTimesOut(_: cgroup.Group, _: u32) cgroup.Error!void {
    return error.Timeout;
}

test "park: a freeze whose rollback fails keeps the record and marker until a thaw is confirmed" {
    var t = try T.init(false);
    defer t.deinit();
    const a = t.ar.allocator();
    // An ordinary failed freeze leaves nothing behind.
    t.m.park.freeze_fn = freezeTimesOut;
    park(t.m, "w");
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expect(!hasMarker(t.m, "w"));
    t.m.park.freeze_fn = rollbackFails;
    park(t.m, "w");
    try std.testing.expect(t.m.park.holds("w"));
    try std.testing.expect(hasMarker(t.m, "w"));
    // The daemon restarts: the marker claims the frozen group.
    t.m.park.remove(t.m.gpa, "w");
    restore(t.m);
    try std.testing.expect(t.m.park.holds("w"));
    // A launch thaws it, and only then lets go.
    t.m.park.fail_thaw = true;
    try std.testing.expect(ensureLaunchable(t.m, a, "w", "exec") != null);
    try std.testing.expect(hasMarker(t.m, "w"));
    t.m.park.fail_thaw = false;
    try std.testing.expect(ensureLaunchable(t.m, a, "w", "exec") == null);
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expect(!hasMarker(t.m, "w"));
}

test "unreadable freeze state is never thawed: marker kept, launch refused, not parked anew" {
    var t = try T.init(false);
    defer t.deinit();
    const a = t.ar.allocator();
    const unreadable = [_][2][]const u8{ .{ "cgroup.freeze", "cgroup.events" }, .{ "cgroup.events", "cgroup.freeze" } };
    for (unreadable) |pair| {
        try t.set("cgroup.freeze", "0\n");
        try t.set("cgroup.events", "populated 1\nfrozen 0\n");
        // A directory in the file's place: every read of it fails.
        const p = try std.fs.path.join(a, &.{ t.g.path, pair[0] });
        try std.Io.Dir.cwd().deleteFile(std.testing.io, p);
        try std.Io.Dir.cwd().createDirPath(std.testing.io, p);

        try std.testing.expect(ensureLaunchable(t.m, a, "w", "turn") != null);
        park(t.m, "w");
        try std.testing.expect(!t.m.park.holds("w"));
        try std.testing.expect(turn_mod.writeMarker(t.m, "w", marker, "", true));
        restore(t.m);
        try std.testing.expect(t.m.park.holds("w"));
        try std.testing.expect(hasMarker(t.m, "w"));

        t.m.park.remove(t.m.gpa, "w");
        _ = turn_mod.setMarker(t.m, "w", marker, false);
        try std.Io.Dir.cwd().deleteDir(std.testing.io, p);
    }
}

test "reload: parking turned off wakes every parked instance first" {
    var t = try T.init(true);
    defer t.deinit();
    const a = t.ar.allocator();
    t.parked(.parked);
    try t.set("cgroup.events", "populated 1\nfrozen 0\n");
    t.m.cfg.governor.park_after_ms = 0;
    reloaded(t.m, a);
    try std.testing.expect(!t.m.park.holds("w"));
    try std.testing.expect(justWoken(t.m, "w", loop_mod.wallMs()));
    try std.testing.expectEqualStrings("0", t.get("cgroup.freeze"));
}
