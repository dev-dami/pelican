//! Park ladder wiring (c4-park). The policy is governor/park.zig (pure);
//! the kernel helpers are cgroup/park.zig. This file decides nothing on its
//! own: each tick it feeds the policy one Input per instance with a live
//! program and carries out the answer, before the governor plans (so a
//! reclaim under pressure frees memory the plan then sees, and eviction
//! covers only what reclaim could not).
//!
//! Freeze ownership: cgroup.freeze is one bit with two owners, storage
//! (over its quota, storage.zig) and park. Each records its own claim; the
//! bit is written 0 only when neither holds it. Park never thaws a group
//! storage froze, and storage's release never thaws one park holds.
//!
//! Events: `instance.parked` (stage "parked" or "reclaimed", resident and
//! swap bytes) and `instance.woken` (reason, wake_ms from the wake request
//! to thawed, whether it was reclaimed and prefetched, bytes read back).
const std = @import("std");
const linux = std.os.linux;
const cgroup = @import("../cgroup/root.zig");
const governor = @import("../governor/root.zig");
const protocol = @import("../protocol/root.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const Modules = modules.Modules;
const Stage = governor.park.Stage;
const cpark = cgroup.park;

const MiB: u64 = 1 << 20;
/// memory.reclaim asks per tick (each write blocks the loop while the
/// kernel writes pages out; ~0.5-1.5 s per 512 MiB measured in the spike).
const reclaim_chunk: u64 = 256 * MiB;
/// Wake: how long the prefetch may run before thaw.
const prefetch_wait_ms: i64 = 5000;
/// Marker in the instance dir: a restarted daemon finds a group it froze.
pub const marker: [:0]const u8 = "park-frozen";

pub const Rec = struct {
    stage: Stage = .live,
    /// Wall ms it was parked (stage != live).
    since_ms: i64 = 0,
    /// Wall ms of the last wake (idle time restarts there).
    woke_ms: i64 = 0,
};

pub const Park = struct {
    /// Keys owned (gpa).
    recs: std.StringHashMapUnmanaged(Rec) = .empty,
    prefetch_denied_said: bool = false,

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
    return .{ .park_after_ms = m.cfg.governor.park_after_ms, .reclaim_after_ms = m.cfg.governor.reclaim_after_ms };
}

/// [governor] no_park: exact names, or a prefix ending in '*'.
pub fn optedOut(list: []const []const u8, name: []const u8) bool {
    for (list) |e| {
        if (e.len > 0 and e[e.len - 1] == '*') {
            if (std.mem.startsWith(u8, name, e[0 .. e.len - 1])) return true;
        } else if (std.mem.eql(u8, e, name)) return true;
    }
    return false;
}

/// Status word for `list`/`status`: "parked", "reclaimed", or null.
pub fn stateWord(m: *Modules, name: []const u8) ?[]const u8 {
    return switch (m.park.stage(name)) {
        .live => null,
        .parked => "parked",
        .reclaimed => "reclaimed",
    };
}

/// One pass of the ladder over every instance with a live program.
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    const s = settings(m);
    if (!s.enabled() and m.park.recs.count() == 0) return;
    // Records of instances whose group is gone (stopped, evicted).
    {
        var stale: std.ArrayList([]const u8) = .empty;
        var it = m.park.recs.iterator();
        while (it.next()) |e| if (m.groupFor(e.key_ptr.*) == null) stale.append(a, e.key_ptr.*) catch {};
        for (stale.items) |n| m.park.remove(m.gpa, n);
    }
    var names: std.ArrayList([]const u8) = .empty;
    names.ensureTotalCapacity(a, m.procs.count() + m.adopted.count()) catch return;
    var it = m.procs.keyIterator();
    while (it.next()) |k| names.appendAssumeCapacity(k.*);
    var ait = m.adopted.keyIterator();
    while (ait.next()) |k| names.appendAssumeCapacity(k.*);
    if (names.items.len == 0) return;

    const now = loop_mod.wallMs();
    const gs: governor.Settings = .{};
    var press = false;
    if (m.tree) |t| {
        const used = cgroup.memoryCurrent(m.io, t.base) catch 0;
        var psi: governor.Pressure = .{};
        if (cgroup.readPressure(m.io, t.base)) |p| psi = .{ .some_avg10 = p.some_avg10, .full_avg10 = p.full_avg10 } else |_| {}
        press = governor.park.pressure(.{ .memory = m.cfg.host.memory, .high_watermark = m.cfg.scheduler.memory_high_watermark, .low_watermark = m.cfg.scheduler.memory_low_watermark }, used, psi, &gs);
    }
    var host_swap: ?u64 = null;
    for (names.items) |name| {
        const g = m.groupFor(name);
        restoreAfterRestart(m, name, g);
        const meta = m.st.get(name) catch continue;
        const rec = m.park.recs.get(name) orelse Rec{};
        const last = @max(meta.last_active_ms, rec.woke_ms);
        var in: governor.park.Input = .{
            .stage = rec.stage,
            .idle_ms = if (now > last) @intCast(now - last) else 0,
            .in_turn = m.turns.map.contains(name),
            .opt_out = optedOut(m.cfg.governor.no_park, name),
            .freezable = g != null,
            .pressure = press,
        };
        if (g) |grp| if (cpark.swapMax(grp.*) > 0) {
            if (host_swap == null) host_swap = cpark.hostSwapFree();
            in.swap_ok = host_swap.? > 0;
        };
        switch (governor.park.decide(s, in)) {
            .none => {},
            .park => park(m, a, name, false),
            .park_reclaim => park(m, a, name, true),
            .reclaim => reclaim(m, a, name),
            .wake => _ = wake(m, a, name, if (in.in_turn) "turn" else if (in.opt_out) "opted out" else "parking off"),
        }
    }
}

/// A daemon restarted while it held a park freeze: the group is still
/// frozen and the marker says why. Taken back as parked (reclaimed when
/// its memory is on swap), so a wake thaws it.
fn restoreAfterRestart(m: *Modules, name: []const u8, g: ?*cgroup.Group) void {
    if (m.park.recs.get(name) != null) return;
    const grp = g orelse return;
    if (!frozenBit(grp.*)) return;
    if (!hasMarker(m, name)) return;
    const r = m.park.put(m.gpa, name) orelse return;
    r.stage = if (cpark.swapCurrent(grp.*) > 0) .reclaimed else .parked;
    r.since_ms = loop_mod.wallMs();
    m.say("park: {s}: parked before the restart; taken back ({s})", .{ name, @tagName(r.stage) });
}

fn frozenBit(g: cgroup.Group) bool {
    var b: [8]u8 = undefined;
    const cur = cgroup.fs.read(g.fd, "cgroup.freeze", &b) catch return false;
    return std.mem.startsWith(u8, cur, "1");
}

fn storageHolds(m: *Modules, name: []const u8) bool {
    return if (m.stor.get(name)) |i| i.frozen else false;
}

fn park(m: *Modules, a: std.mem.Allocator, name: []const u8, then_reclaim: bool) void {
    const g = m.groupFor(name) orelse return;
    // Already frozen by storage (or someone else): park co-owns the freeze
    // and writes nothing; whoever releases last thaws.
    if (!storageHolds(m, name) and !frozenBit(g.*)) {
        cgroup.freeze(g.*, 500) catch |e| {
            m.say("park: {s}: freeze failed: {s}; retried next tick", .{ name, @errorName(e) });
            return;
        };
    }
    const r = m.park.put(m.gpa, name) orelse return;
    r.stage = .parked;
    r.since_ms = loop_mod.wallMs();
    setMarker(m, name, true);
    const res = cpark.memCurrent(g.*) catch 0;
    m.say("park: {s}: parked (frozen, {d} MiB resident)", .{ name, res / MiB });
    publish(m, a, name, "parked", res, cpark.swapCurrent(g.*));
    if (then_reclaim) reclaim(m, a, name);
}

fn reclaim(m: *Modules, a: std.mem.Allocator, name: []const u8) void {
    const g = m.groupFor(name) orelse return;
    const r = m.park.recs.getPtr(name) orelse return;
    if (r.stage != .parked) return;
    const before = cpark.memCurrent(g.*) catch return;
    const freed = cpark.reclaim(g.*, @min(before, reclaim_chunk)) catch |e| {
        m.say("park: {s}: memory.reclaim failed: {s}; stays frozen", .{ name, @errorName(e) });
        r.stage = .reclaimed; // not retried every tick
        return;
    };
    const left = before -| freed;
    // More to push and progress made: the next tick continues.
    if (freed > 0 and left > 64 * MiB and before > reclaim_chunk) return;
    r.stage = .reclaimed;
    const sw = cpark.swapCurrent(g.*);
    m.say("park: {s}: reclaimed ({d} MiB resident, {d} MiB in swap)", .{ name, left / MiB, sw / MiB });
    publish(m, a, name, "reclaimed", left, sw);
}

fn publish(m: *Modules, _: std.mem.Allocator, name: []const u8, stage_word: []const u8, resident: u64, swap: u64) void {
    const oa = m.out_arena.allocator();
    var o = protocol.Obj.init(oa);
    o.str(oa, "instance", oa.dupe(u8, name) catch return) catch return;
    o.str(oa, "stage", stage_word) catch return;
    o.int(oa, "resident", resident) catch return;
    o.int(oa, "swap", swap) catch return;
    m.publish("instance.parked", "pelican", o.value(), name);
}

fn monoNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Wake a parked instance: prefetch (when reclaimed and [governor].prefetch)
/// while still frozen, then thaw unless storage holds the freeze too.
/// Returns the wake latency in ms, or null when it was not parked.
pub fn wake(m: *Modules, a: std.mem.Allocator, name: []const u8, why: []const u8) ?u64 {
    _ = a;
    const r = m.park.recs.getPtr(name) orelse return null;
    if (r.stage == .live) return null;
    const t0 = monoNs();
    const was = r.stage;
    var prefetched: u64 = 0;
    var did_prefetch = false;
    const g = m.groupFor(name);
    if (g) |grp| {
        if (was == .reclaimed and m.cfg.governor.prefetch) {
            if (prefetchGroup(m, name, grp.*)) |n| {
                did_prefetch = true;
                prefetched = n;
            }
        }
        if (!storageHolds(m, name)) {
            cgroup.thaw(grp.*, 1000) catch |e| {
                m.say("park: {s}: thaw failed: {s}; retried on the next wake", .{ name, @errorName(e) });
                return null;
            };
        } else m.say("park: {s}: woken, but storage still holds its freeze (over its storage limit)", .{name});
    }
    const ms = (monoNs() - t0) / std.time.ns_per_ms;
    const now = loop_mod.wallMs();
    r.* = .{ .stage = .live, .woke_ms = now };
    setMarker(m, name, false);
    if (m.st.get(name)) |meta| meta.last_active_ms = now else |_| {}
    m.say("park: {s}: woken ({s}) in {d} ms{s}", .{ name, why, ms, if (did_prefetch) " with prefetch" else "" });
    const oa = m.out_arena.allocator();
    var o = protocol.Obj.init(oa);
    o.str(oa, "instance", oa.dupe(u8, name) catch return ms) catch return ms;
    o.str(oa, "reason", why) catch return ms;
    o.int(oa, "wake_ms", ms) catch return ms;
    o.boolean(oa, "reclaimed", was == .reclaimed) catch return ms;
    o.boolean(oa, "prefetch", did_prefetch) catch return ms;
    o.int(oa, "prefetched", prefetched) catch return ms;
    if (g) |grp| o.int(oa, "resident", cpark.memCurrent(grp.*) catch 0) catch return ms;
    m.publish("instance.woken", "pelican", o.value(), name);
    return ms;
}

/// MADV_WILLNEED over every process of the frozen group, then wait (at most
/// prefetch_wait_ms) until most of what was on swap is resident again or
/// the charge stops growing. Returns the bytes memory.current grew by, or
/// null when nothing could be advised (refused, no processes).
fn prefetchGroup(m: *Modules, name: []const u8, g: cgroup.Group) ?u64 {
    const res0 = cpark.memCurrent(g) catch 0;
    const sw0 = cpark.swapCurrent(g);
    if (sw0 == 0) return 0;
    // The governor shrank memory.high to the parked size: lift it so the
    // read-back is not reclaimed again (the next plan sets it anew).
    cgroup.fs.write(g.fd, "memory.high", "max") catch {};
    var buf: [512]linux.pid_t = undefined;
    const pids = cgroup.procs(g, &buf) catch return null;
    const pf = cpark.prefetch(pids);
    if (pf.first_err != .SUCCESS and pf.errors == pf.calls) {
        if (!m.park.prefetch_denied_said) m.say("park: {s}: prefetch refused ({s}; needs CAP_SYS_NICE): wake pays swap-in faults", .{ name, @tagName(pf.first_err) });
        m.park.prefetch_denied_said = true;
        return null;
    }
    const want = sw0 / 10 * 9;
    const deadline = loop_mod.nowMs() + prefetch_wait_ms;
    var last = res0;
    var still: u32 = 0;
    while (loop_mod.nowMs() < deadline) {
        const ts: linux.timespec = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
        const cur = cpark.memCurrent(g) catch break;
        if (cur -| res0 >= want) return cur -| res0;
        if (cur <= last) {
            still += 1;
            if (still >= 40) break; // 200 ms without growth: as far as it goes
        } else still = 0;
        last = cur;
    }
    return (cpark.memCurrent(g) catch res0) -| res0;
}

/// The instance's group is gone (stopped, evicted, destroyed).
pub fn drop(m: *Modules, name: []const u8) void {
    if (m.park.recs.get(name) == null) return;
    m.park.remove(m.gpa, name);
    setMarker(m, name, false);
}

fn setMarker(m: *Modules, name: []const u8, on: bool) void {
    var d = m.st.openInstance(name) catch return;
    defer d.close(m.io);
    if (on) {
        const rc = linux.openat(d.handle, marker, .{ .ACCMODE = .WRONLY, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) == .SUCCESS) _ = linux.close(@intCast(rc));
    } else _ = linux.unlinkat(d.handle, marker, 0);
}

fn hasMarker(m: *Modules, name: []const u8) bool {
    var d = m.st.openInstance(name) catch return false;
    defer d.close(m.io);
    const rc = linux.openat(d.handle, marker, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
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
    r.stage = .reclaimed;
    try std.testing.expect(p.holds("a"));
    p.remove(std.testing.allocator, "a");
    try std.testing.expect(!p.holds("a"));
}
