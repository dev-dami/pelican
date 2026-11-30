//! uidpool: one host uid/gid per full-rung instance of a root daemon.
//!
//! The instance's user namespace is created as (owned by) that uid and its
//! root maps onto it, so no other host process shares the identity that
//! holds every capability in the namespace. Ids come from a reserved range
//! (security.uid_range, else the `pelican` entry of /etc/subuid and
//! /etc/subgid). Allocation is a pure function of the launch records the
//! daemon holds (rebuilt from the store at startup), so a crash can never
//! hand out an id a live or hibernated instance still holds.
//!
//! The account checks read /etc/passwd and /etc/group only: a static musl
//! binary has no NSS, so LDAP/SSSD accounts are not seen here. The root
//! installer, which picks the default range, also checks `getent` (see
//! INSTALL "Instance ids").

const std = @import("std");
const config = @import("../config/root.zig");

pub const Ids = struct { uid: u32, gid: u32 };

pub const Range = struct {
    uid: u32,
    gid: u32,
    count: u32,

    /// Ids handed to instances: every slot but the last.
    pub fn slots(r: Range) u32 {
        return r.count - 1;
    }

    pub fn at(r: Range, i: u32) Ids {
        return .{ .uid = r.uid + i, .gid = r.gid + i };
    }

    /// The last slot, never an instance's: the daemon's startup probe.
    pub fn probe(r: Range) Ids {
        return r.at(r.count - 1);
    }

    /// An instance slot (uid and the gid of the same index).
    pub fn holds(r: Range, ids: Ids) bool {
        if (ids.uid < r.uid or ids.uid - r.uid >= r.slots()) return false;
        return ids.gid == r.gid + (ids.uid - r.uid);
    }

    /// Any id of the range, probe slot included, as uid or gid.
    pub fn touchesUid(r: Range, uid: u32) bool {
        return uid >= r.uid and uid - r.uid < r.count;
    }
    pub fn touchesGid(r: Range, gid: u32) bool {
        return gid >= r.gid and gid - r.gid < r.count;
    }
};

/// The first free instance slot, given every id launch records hold.
pub fn alloc(r: Range, held: []const Ids) ?Ids {
    var i: u32 = 0;
    outer: while (i < r.slots()) : (i += 1) {
        const c = r.at(i);
        for (held) |h| if (h.uid == c.uid or h.gid == c.gid) continue :outer;
        return c;
    }
    return null;
}

/// The refusal when every instance slot is held: start, count, holders.
pub const full_fmt = "no free instance uid in range {d}:{d} ({d} instances hold them); widen security.uid_range";

/// `name:start:count` in an /etc/subuid or /etc/subgid text.
pub fn subidEntry(text: []const u8, name: []const u8) ?struct { start: u32, count: u32 } {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (!std.mem.eql(u8, line[0..colon], name)) continue;
        const r = config.parseIdRange(line[colon + 1 ..]) orelse return null;
        return .{ .start = r.start, .count = r.count };
    }
    return null;
}

pub const Source = enum { config, subid, none };

/// The range to use: security.uid_range (uid and gid alike), else the
/// `name` entries of subuid and subgid (the shorter count wins).
pub fn resolve(cfg_range: []const u8, subuid: ?[]const u8, subgid: ?[]const u8, name: []const u8) struct { range: ?Range, source: Source } {
    if (cfg_range.len > 0) {
        const r = config.parseIdRange(cfg_range) orelse return .{ .range = null, .source = .config };
        return .{ .range = .{ .uid = r.start, .gid = r.start, .count = r.count }, .source = .config };
    }
    const u = subidEntry(subuid orelse return .{ .range = null, .source = .none }, name) orelse return .{ .range = null, .source = .none };
    const g = subidEntry(subgid orelse return .{ .range = null, .source = .none }, name) orelse return .{ .range = null, .source = .none };
    return .{ .range = .{ .uid = u.start, .gid = g.start, .count = @min(u.count, g.count) }, .source = .subid };
}

/// A /etc/passwd or /etc/group line whose id (field 3) falls in the range:
/// that account would share an instance's identity. Returns its name.
pub fn accountInRange(text: []const u8, r: Range, comptime gid: bool) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var f = std.mem.splitScalar(u8, line, ':');
        const name = f.next() orelse continue;
        _ = f.next();
        const id = std.fmt.parseInt(u32, f.next() orelse continue, 10) catch continue;
        if (if (gid) r.touchesGid(id) else r.touchesUid(id)) return name;
    }
    return null;
}

const t = std.testing;

test "alloc: first free slot, never the probe slot, never a held uid or gid" {
    const r: Range = .{ .uid = 100000, .gid = 200000, .count = 4 };
    try t.expectEqual(Ids{ .uid = 100003, .gid = 200003 }, r.probe());
    try t.expectEqual(Ids{ .uid = 100000, .gid = 200000 }, alloc(r, &.{}).?);
    try t.expectEqual(Ids{ .uid = 100001, .gid = 200001 }, alloc(r, &.{.{ .uid = 100000, .gid = 200000 }}).?);
    // A legacy record (shared sandbox ids) holds nothing in the range.
    try t.expectEqual(Ids{ .uid = 100000, .gid = 200000 }, alloc(r, &.{.{ .uid = 998, .gid = 997 }}).?);
    // Freed in the middle: reused.
    try t.expectEqual(Ids{ .uid = 100001, .gid = 200001 }, alloc(r, &.{ .{ .uid = 100000, .gid = 200000 }, .{ .uid = 100002, .gid = 200002 } }).?);
    // Full: 3 slots held, the probe slot is not handed out.
    try t.expectEqual(@as(?Ids, null), alloc(r, &.{ r.at(0), r.at(1), r.at(2) }));
    try t.expect(r.holds(r.at(2)) and !r.holds(r.probe()) and !r.holds(.{ .uid = 100001, .gid = 200002 }));
}

test "resolve: config wins, else both subid entries, else none" {
    const su = "alice:100000:65536\npelican:300000:1000\n";
    const sg = "pelican:400000:500\n";
    const a = resolve("", su, sg, "pelican");
    try t.expectEqual(Source.subid, a.source);
    try t.expectEqual(Range{ .uid = 300000, .gid = 400000, .count = 500 }, a.range.?);
    try t.expectEqual(Range{ .uid = 50000, .gid = 50000, .count = 10 }, resolve("50000:10", su, sg, "pelican").range.?);
    try t.expectEqual(@as(?Range, null), resolve("", su, null, "pelican").range);
    try t.expectEqual(@as(?Range, null), resolve("", "pelican:1:5\n", sg, "pelican").range);
    try t.expectEqual(Source.none, resolve("", "bob:1:5\n", sg, "pelican").source);
}

test "accountInRange finds an account that would share an instance id" {
    const r: Range = .{ .uid = 1000, .gid = 1000, .count = 10 };
    try t.expectEqualStrings("bob", accountInRange("root:x:0:0::/:/bin/sh\nbob:x:1009:1009::/:/bin/sh\n", r, false).?);
    try t.expectEqual(@as(?[]const u8, null), accountInRange("root:x:0:0\nx:x:1010:1\n", r, false));
    try t.expectEqualStrings("g", accountInRange("g:x:1005:\n", r, true).?);
}

/// Another user's /etc/subuid or /etc/subgid range overlapping ours: that
/// user's rootless containers could run as an instance's ids. Returns the
/// owner of the first such entry (`ours`, the pool's own entry, is skipped).
pub fn subidOverlap(text: []const u8, start: u32, count: u32, ours: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        var f = std.mem.splitScalar(u8, line, ':');
        const name = f.next() orelse continue;
        if (name.len == 0 or name[0] == '#' or std.mem.eql(u8, name, ours)) continue;
        const s = std.fmt.parseInt(u64, f.next() orelse continue, 10) catch continue;
        const c = std.fmt.parseInt(u64, f.next() orelse continue, 10) catch continue;
        if (s < @as(u64, start) + count and @as(u64, start) < s + c) return name;
    }
    return null;
}

test "subidOverlap: another user's subordinate range may not overlap" {
    const su = "ubuntu:100000:65536\npelican:300000:1000\n";
    try t.expectEqualStrings("ubuntu", subidOverlap(su, 165535, 10, "pelican").?);
    try t.expectEqual(@as(?[]const u8, null), subidOverlap(su, 165536, 10, "pelican"));
    try t.expectEqual(@as(?[]const u8, null), subidOverlap(su, 300000, 1000, "pelican"));
}
