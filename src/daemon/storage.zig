//! Storage quota enforcement: `instance.storage_max` per instance and
//! `host.storage` across them. Modules wires it (scan on tick, refusals in
//! exec/write/spawn/resume, freeze/thaw, events); this file holds the state
//! and the decisions, so they are testable without a daemon.
//!
//! Mechanism, picked at startup by probing the data filesystem, never
//! assumed:
//!   hard  project quota (ext4/XFS prjquota, root only): the kernel caps
//!         workspace/ + upper/ + work/ and writes past it fail with EDQUOT;
//!         usage comes from quotactl (exact, no walk).
//!   soft  the daemon measures upper/ + workspace/ (store.quota: allocated
//!         blocks, hard links once, symlinks never followed, other mounts
//!         skipped, one bounded readdir budget) and on overrun freezes the
//!         instance cgroup, publishes `instance.storage_exceeded` and
//!         refuses exec, resume and growing writes until usage is back under
//!         the limit (`instance.storage_ok`). RLIMIT_FSIZE = storage_max on
//!         instance processes is a per-file backstop between scans.
//!
//! Scans are throttled: an instance with a running process at most every
//! `interval_running_ms`, others every `interval_idle_ms`, a dirty one
//! (after `write`, a reload, a resume) on the next tick, never-scanned ones
//! first; at most `max_per_tick` scans and `tick_budget_ms` per tick.
//!
//! host.storage reserve: an instance reserves what it uses now (last scan),
//! not its storage_max: 1,000 x 5GiB against a 60GiB host is the design
//! point (overcommit). Spawn is refused when the measured total is at or
//! over host.storage, resume when it is over.
const std = @import("std");
const store = @import("../store/root.zig");
const quota = store.quota;

pub const Mode = enum { soft, hard };

pub const Inst = struct {
    used: u64 = 0,
    files: u64 = 0,
    /// Wall ms of the last scan; 0 = never scanned.
    scanned_ms: i64 = 0,
    /// The last soft scan ran out of entry budget (usage is a lower bound).
    incomplete: bool = false,
    /// Over its limit now (soft: frozen and refused; hard: at the cap).
    exceeded: bool = false,
    /// Rescan on the next tick.
    dirty: bool = true,
    /// Hard mode: project id in force (0 = none; soft for this instance).
    projid: u32 = 0,
    /// Hard setup was tried (successfully or not).
    hard_tried: bool = false,
    /// Soft: the daemon froze its cgroup for this overrun.
    frozen: bool = false,
};

pub const Change = enum { none, exceeded, recovered };

pub const Storage = struct {
    gpa: std.mem.Allocator,
    mode: Mode,
    /// Why the mode is soft (probe result); empty in hard mode.
    why: []const u8,
    insts: std.StringHashMapUnmanaged(Inst) = .empty,
    interval_running_ms: i64 = 2000,
    interval_idle_ms: i64 = 30_000,
    max_per_tick: u32 = 8,
    tick_budget_ms: i64 = 100,

    pub fn init(gpa: std.mem.Allocator, data_fd: i32) Storage {
        const p = quota.probe(data_fd);
        return .{ .gpa = gpa, .mode = if (p.enforced) .hard else .soft, .why = p.why };
    }

    pub fn deinit(self: *Storage) void {
        var it = self.insts.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        self.insts.deinit(self.gpa);
    }

    pub fn get(self: *Storage, name: []const u8) ?*Inst {
        return self.insts.getPtr(name);
    }

    pub fn entry(self: *Storage, name: []const u8) !*Inst {
        const gop = try self.insts.getOrPut(self.gpa, name);
        if (!gop.found_existing) {
            gop.key_ptr.* = self.gpa.dupe(u8, name) catch |e| {
                self.insts.removeByPtr(gop.key_ptr);
                return e;
            };
            gop.value_ptr.* = .{};
        }
        return gop.value_ptr;
    }

    pub fn forget(self: *Storage, name: []const u8) void {
        const kv = self.insts.fetchRemove(name) orelse return;
        self.gpa.free(kv.key);
    }

    pub fn markDirty(self: *Storage, name: []const u8) void {
        if (self.insts.getPtr(name)) |i| i.dirty = true;
    }

    pub fn markAllDirty(self: *Storage) void {
        var it = self.insts.valueIterator();
        while (it.next()) |i| i.dirty = true;
    }

    /// Exec/resume must be refused (soft mode only: hard mode lets the
    /// instance run so it can delete files; the kernel refuses growth).
    pub fn blocks(self: *Storage, name: []const u8) ?*Inst {
        const i = self.insts.getPtr(name) orelse return null;
        return if (i.exceeded and i.projid == 0) i else null;
    }

    /// Sum of the last measured usage of every instance.
    pub fn hostUsed(self: *Storage) u64 {
        var t: u64 = 0;
        var it = self.insts.valueIterator();
        while (it.next()) |i| t +|= i.used;
        return t;
    }

    /// Record a scan result and say whether the verdict flipped.
    pub fn record(self: *Storage, name: []const u8, used: u64, files: u64, incomplete: bool, limit: u64, now: i64) !Change {
        const i = try self.entry(name);
        i.used = used;
        i.files = files;
        i.incomplete = incomplete;
        i.scanned_ms = now;
        i.dirty = false;
        return judge(i, limit);
    }

    /// Instances to scan this tick (at most `max_per_tick`): dirty and
    /// never-scanned first, then the most overdue. `live[k]` says whether
    /// `ids[k]` has a running process.
    pub fn pick(self: *Storage, a: std.mem.Allocator, ids: []const []const u8, live: []const bool, now: i64) ![]const []const u8 {
        const Cand = struct { id: []const u8, key: i64 };
        var c: std.ArrayList(Cand) = .empty;
        for (ids, live) |id, l| {
            const i = self.insts.getPtr(id);
            if (i == null or i.?.dirty or i.?.scanned_ms == 0) {
                try c.append(a, .{ .id = id, .key = std.math.minInt(i64) });
                continue;
            }
            const iv = if (l) self.interval_running_ms else self.interval_idle_ms;
            if (now - i.?.scanned_ms >= iv) try c.append(a, .{ .id = id, .key = i.?.scanned_ms });
        }
        std.mem.sort(Cand, c.items, {}, struct {
            fn lt(_: void, x: Cand, y: Cand) bool {
                return x.key < y.key;
            }
        }.lt);
        const n = @min(c.items.len, self.max_per_tick);
        const out = try a.alloc([]const u8, n);
        for (out, c.items[0..n]) |*o, x| o.* = x.id;
        return out;
    }

    /// Hard mode: give `name`'s trees a project id and cap it at `limit`.
    /// false = this instance stays soft (setup failed; logged by caller).
    pub fn setupHard(self: *Storage, io: std.Io, st: *store.Store, data_fd: i32, name: []const u8, limit: u64, max_entries: u64) !bool {
        const i = try self.entry(name);
        i.hard_tried = true;
        if (self.mode != .hard) return false;
        var d = st.openInstance(name) catch return false;
        defer d.close(io);
        // Reuse the id already on the workspace (survives restarts) if it is
        // ours and no other instance holds it; otherwise probe a free one.
        var id: u32 = 0;
        if (openSub(d, "workspace")) |fd| {
            defer _ = std.os.linux.close(fd);
            const cur = quota.getProjid(fd) catch 0;
            if (quota.inRange(cur) and !self.projidTaken(cur, name)) id = cur;
        }
        var attempt: u32 = 0;
        while (id == 0) : (attempt += 1) {
            if (attempt > 64) return false;
            const cand = quota.projidFor(name, attempt);
            if (!self.projidTaken(cand, name)) id = cand;
        }
        for ([_][]const u8{ "workspace", "upper", "work" }) |sub|
            quota.tagTree(io, self.gpa, d, sub, id, max_entries) catch return false;
        quota.setLimit(data_fd, id, limit) catch return false;
        i.projid = id;
        return true;
    }

    fn projidTaken(self: *Storage, id: u32, except: []const u8) bool {
        var it = self.insts.iterator();
        while (it.next()) |e| if (e.value_ptr.projid == id and !std.mem.eql(u8, e.key_ptr.*, except)) return true;
        return false;
    }
};

fn openSub(d: std.Io.Dir, sub: [:0]const u8) ?i32 {
    const linux = std.os.linux;
    const rc = linux.openat(d.handle, sub, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

/// The verdict for `i` against `limit` (0 = unlimited): over when usage
/// passes the limit, or (soft) when the scan was incomplete, since its
/// usage is only a lower bound. Hard mode: at the cap counts as exceeded
/// (the kernel stops it there).
pub fn judge(i: *Inst, limit: u64) Change {
    const over = limit != 0 and (if (i.projid != 0) i.used >= limit else (i.used > limit or i.incomplete));
    defer i.exceeded = over;
    if (over and !i.exceeded) return .exceeded;
    if (!over and i.exceeded) return .recovered;
    return .none;
}

/// Would writing `add` more bytes push `name` past `limit` (soft only;
/// the last scan is the base)?
pub fn writeWouldExceed(i: ?*const Inst, add: u64, limit: u64) bool {
    const x = i orelse return false;
    if (limit == 0 or x.projid != 0) return false;
    return x.used +| add > limit;
}

/// Bytes for people: "21.3MiB", "5GiB".
pub const Human = struct {
    b: u64,
    pub fn format(self: Human, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const units = [_][]const u8{ "B", "KiB", "MiB", "GiB", "TiB" };
        var v: f64 = @floatFromInt(self.b);
        var i: usize = 0;
        while (v >= 1024 and i + 1 < units.len) : (i += 1) v /= 1024;
        if (i == 0) return w.print("{d}B", .{self.b});
        if (v == @floor(v)) return w.print("{d}{s}", .{ @as(u64, @intFromFloat(v)), units[i] });
        return w.print("{d:.1}{s}", .{ v, units[i] });
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "judge: soft over/recover, incomplete counts as over, hard at cap" {
    var i: Inst = .{ .used = 10 };
    try testing.expectEqual(Change.none, judge(&i, 20));
    i.used = 21;
    try testing.expectEqual(Change.exceeded, judge(&i, 20));
    try testing.expect(i.exceeded);
    try testing.expectEqual(Change.none, judge(&i, 20));
    // Raising the limit recovers it.
    try testing.expectEqual(Change.recovered, judge(&i, 40));
    try testing.expect(!i.exceeded);
    // An incomplete scan is a lower bound: over.
    i.used = 1;
    i.incomplete = true;
    try testing.expectEqual(Change.exceeded, judge(&i, 40));
    i.incomplete = false;
    try testing.expectEqual(Change.recovered, judge(&i, 40));
    // 0 = unlimited.
    i.used = 1 << 40;
    try testing.expectEqual(Change.none, judge(&i, 0));
    // Hard: the kernel caps at the limit, so equal is exceeded.
    var h: Inst = .{ .used = 20, .projid = quota.projidFor("h", 0) };
    try testing.expectEqual(Change.exceeded, judge(&h, 20));
}

test "pick: dirty and new first, then overdue; running scanned more often; bounded" {
    var s: Storage = .{ .gpa = testing.allocator, .mode = .soft, .why = "" };
    defer s.deinit();
    s.max_per_tick = 2;
    _ = try s.record("a", 1, 1, false, 100, 1000);
    _ = try s.record("b", 1, 1, false, 100, 1000);
    _ = try s.record("c", 1, 1, false, 100, 500);
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ids = [_][]const u8{ "a", "b", "c", "new" };
    // 1.5 s later: nothing running is due except the never-scanned one.
    var p = try s.pick(a, &ids, &.{ false, false, false, false }, 2500);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqualStrings("new", p[0]);
    // Running ones are due after 2 s; the most overdue first, at most 2.
    p = try s.pick(a, &ids, &.{ true, true, true, false }, 3100);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqualStrings("new", p[0]);
    try testing.expectEqualStrings("c", p[1]);
    // Dirty jumps the queue.
    s.markDirty("b");
    p = try s.pick(a, &ids[0..3].*, &.{ false, false, false }, 1001);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqualStrings("b", p[0]);
}

test "host total, blocks, writeWouldExceed, forget" {
    var s: Storage = .{ .gpa = testing.allocator, .mode = .soft, .why = "" };
    defer s.deinit();
    try testing.expectEqual(Change.exceeded, try s.record("x", 30, 1, false, 20, 1));
    _ = try s.record("y", 5, 1, false, 20, 1);
    try testing.expectEqual(@as(u64, 35), s.hostUsed());
    try testing.expect(s.blocks("x") != null);
    try testing.expect(s.blocks("y") == null);
    try testing.expect(writeWouldExceed(s.get("y"), 16, 20));
    try testing.expect(!writeWouldExceed(s.get("y"), 15, 20));
    try testing.expect(!writeWouldExceed(s.get("y"), 1 << 40, 0));
    try testing.expect(!writeWouldExceed(null, 1 << 40, 20));
    s.forget("x");
    try testing.expectEqual(@as(u64, 5), s.hostUsed());
    try testing.expect(s.blocks("x") == null);
}
