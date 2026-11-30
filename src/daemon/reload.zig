//! What a config reload could not make live, and how it is reported.
//!
//! A reload swaps in a valid config and applies what can change live
//! (modules.zig `reload`). Every setting it could not apply becomes an
//! `Item`: the config key and why. Items whose value changed in this reload
//! make the reload fail with `protocol.code.not_applied`; items that were
//! already not live before (unchanged) are kept as standing drift, shown by
//! `pelican status` and mentioned in the reload's note. "config reloaded" is
//! reported only when nothing that changed is missing.
const std = @import("std");
const config = @import("../config/root.zig");

pub const Item = struct {
    /// Config key, e.g. "host.cpu".
    key: []const u8,
    /// Why it is not live.
    reason: []const u8,
    /// Its value changed in the reload that found it.
    changed: bool,
};

/// Settings read once at daemon start: a reload records them as "needs a
/// daemon restart" until the running daemon is restarted. Hashes of their
/// values at startup (captured before the first reload swaps the config).
pub const Boot = struct {
    captured: bool = false,
    h: [restart_keys.len]u64 = @splat(0),

    pub fn of(c: *const config.Config) Boot {
        var b: Boot = .{ .captured = true };
        inline for (restart_keys, 0..) |_, i| b.h[i] = restartHash(c, i);
        return b;
    }
};

pub const restart_keys = [_][]const u8{
    "runtime.data_dir",
    "runtime.max_instances",
    "host.storage",
    "security.sandbox_user",
    "security.socket_group",
};

fn restartHash(c: *const config.Config, comptime i: usize) u64 {
    var h = std.hash.Wyhash.init(0);
    switch (i) {
        0 => h.update(c.runtime.data_dir),
        1 => h.update(std.mem.asBytes(&c.runtime.max_instances)),
        2 => h.update(std.mem.asBytes(&c.host.storage)),
        3 => h.update(c.security.sandbox_user),
        4 => if (c.security.socket_group) |g| {
            h.update("1");
            h.update(g);
        } else h.update("0"),
        else => @compileError("restart key index"),
    }
    return h.final();
}

/// Restart-only settings of `new` that differ from what the daemon started
/// with. `changed` = they also differ from `old` (this reload changed them).
pub fn restartItems(arena: std.mem.Allocator, boot: Boot, old: *const config.Config, new: *const config.Config) error{OutOfMemory}![]Item {
    var out: std.ArrayList(Item) = .empty;
    inline for (restart_keys, 0..) |k, i| {
        const nh = restartHash(new, i);
        if (nh != boot.h[i]) try out.append(arena, .{
            .key = k,
            .reason = if (comptime std.mem.eql(u8, k, "security.socket_group"))
                "needs a daemon restart (the socket keeps its mode and group until then)"
            else
                "needs a daemon restart (read once at startup)",
            .changed = nh != restartHash(old, i),
        });
    }
    return out.items;
}

/// Did `key` (one of the live-applied keys) change between the configs?
pub fn liveChanged(old: *const config.Config, new: *const config.Config, key: []const u8) bool {
    const eq = std.mem.eql;
    if (eq(u8, key, "host.cpu")) return old.host.cpu != new.host.cpu;
    if (eq(u8, key, "host.pids_max")) return old.host.pids_max != new.host.pids_max;
    if (eq(u8, key, "host.swap")) return old.host.swap != new.host.swap;
    if (eq(u8, key, "instance.pids_max")) return old.instance.pids_max != new.instance.pids_max;
    if (eq(u8, key, "instance.swap_max")) return old.instance.swap_max != new.instance.swap_max;
    return true;
}

pub fn anyChanged(items: []const Item) bool {
    for (items) |it| if (it.changed) return true;
    return false;
}

/// The not_applied error message: every item, changed ones first.
pub fn failMessage(arena: std.mem.Allocator, items: []const Item) error{OutOfMemory}![]const u8 {
    var w: std.Io.Writer.Allocating = .init(arena);
    const o = &w.writer;
    o.writeAll("config loaded, but these settings are not live:") catch return error.OutOfMemory;
    for ([_]bool{ true, false }) |pass| for (items) |it| if (it.changed == pass)
        o.print("\n  {s}: {s}{s}", .{ it.key, it.reason, if (pass) "" else " (unchanged by this reload)" }) catch return error.OutOfMemory;
    o.writeAll("\nevery other setting is live; `pelican status` lists what is not") catch return error.OutOfMemory;
    return w.written();
}

/// The success note for standing drift ("" when there is none).
pub fn standingNote(arena: std.mem.Allocator, items: []const Item) error{OutOfMemory}![]const u8 {
    if (items.len == 0) return "";
    var w: std.Io.Writer.Allocating = .init(arena);
    const o = &w.writer;
    o.writeAll("still not live (unchanged by this reload):") catch return error.OutOfMemory;
    for (items, 0..) |it, i| o.print("{s} {s}: {s}", .{ if (i > 0) ";" else "", it.key, it.reason }) catch return error.OutOfMemory;
    return w.written();
}

/// The recorded drift (what is configured but not live), owned here.
pub const Drift = struct {
    arena: ?std.heap.ArenaAllocator = null,
    items: []const Item = &.{},

    pub fn set(d: *Drift, gpa: std.mem.Allocator, items: []const Item) void {
        d.deinit();
        if (items.len == 0) return;
        var ar = std.heap.ArenaAllocator.init(gpa);
        const a = ar.allocator();
        const copy = a.alloc(Item, items.len) catch {
            ar.deinit();
            return;
        };
        for (items, copy) |it, *c| c.* = .{
            .key = a.dupe(u8, it.key) catch "?",
            .reason = a.dupe(u8, it.reason) catch "?",
            .changed = it.changed,
        };
        d.arena = ar;
        d.items = copy;
    }

    pub fn deinit(d: *Drift) void {
        if (d.arena) |*ar| ar.deinit();
        d.* = .{};
    }
};

const t = std.testing;

test "f-reload: restart-only settings are named against the startup values" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const boot_cfg: config.Config = .{};
    const boot = Boot.of(&boot_cfg);
    var c1 = boot_cfg;
    c1.security.socket_group = "pelican";
    // First reload changes socket_group: one changed item.
    const r1 = try restartItems(a, boot, &boot_cfg, &c1);
    try t.expectEqual(@as(usize, 1), r1.len);
    try t.expectEqualStrings("security.socket_group", r1[0].key);
    try t.expect(r1[0].changed);
    // A later reload that keeps it: still listed (needs restart), not changed.
    const r2 = try restartItems(a, boot, &c1, &c1);
    try t.expectEqual(@as(usize, 1), r2.len);
    try t.expect(!r2[0].changed);
    try t.expect(!anyChanged(r2));
    // Back to the startup value: nothing to restart for.
    try t.expectEqual(@as(usize, 0), (try restartItems(a, boot, &c1, &boot_cfg)).len);
}

test "f-reload: outcome text lists changed settings first and marks standing ones" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const items = [_]Item{
        .{ .key = "host.swap", .reason = "no swap accounting", .changed = false },
        .{ .key = "host.cpu", .reason = "cpu controller not delegated to /x", .changed = true },
    };
    try t.expect(anyChanged(&items));
    const msg = try failMessage(a, &items);
    const cpu_at = std.mem.indexOf(u8, msg, "host.cpu: cpu controller not delegated to /x").?;
    const swap_at = std.mem.indexOf(u8, msg, "host.swap: no swap accounting (unchanged by this reload)").?;
    try t.expect(cpu_at < swap_at);
    try t.expect(std.mem.indexOf(u8, msg, "config reloaded") == null);
    try t.expectEqualStrings("", try standingNote(a, &.{}));
    try t.expect(std.mem.indexOf(u8, try standingNote(a, items[0..1]), "host.swap: no swap accounting") != null);
}

test "f-reload: liveChanged compares the live-applied keys" {
    const a: config.Config = .{};
    var b = a;
    b.host.cpu = 1.5;
    try t.expect(liveChanged(&a, &b, "host.cpu"));
    try t.expect(!liveChanged(&a, &b, "host.pids_max"));
    b.instance.pids_max = 10;
    try t.expect(liveChanged(&a, &b, "instance.pids_max"));
}

test "f-reload: Drift owns copies of its items" {
    var d: Drift = .{};
    defer d.deinit();
    var key = "host.cpu".*;
    d.set(t.allocator, &.{.{ .key = &key, .reason = "r", .changed = true }});
    key[0] = 'X';
    try t.expectEqualStrings("host.cpu", d.items[0].key);
    d.set(t.allocator, &.{});
    try t.expectEqual(@as(usize, 0), d.items.len);
}
