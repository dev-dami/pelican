//! Resource profiles (card dx-profiles, ADR 0002 §4).
//!
//! `[profiles.<name>]` names per-instance values; `resolve` turns a profile
//! (or none: the [instance] values) plus a spawn's explicit overrides into
//! the `Resolved` limits the instance launches with. The operator ceilings
//! ([instance] memory_max / storage_max / pids_max / swap_max, the
//! [instance] memory_min floor and host.cpu) clamp every profile value.
//!
//! The resolved values are the instance's launch record (`profile` file in
//! its directory, `encode`/`decode`): a restart or re-adopt reads them back
//! instead of re-resolving against a config that may have changed. A
//! `config reload` re-resolves each recorded profile against the new config
//! and `diff` says which values changed (all of them live-appliable except
//! lifecycle and network, which take effect at the next launch).
const std = @import("std");
const linux = std.os.linux;
const config = @import("../config/root.zig");
const fsx = @import("fsx.zig");

/// The record file in the instance directory.
pub const record_file = "profile";

pub const Resolved = struct {
    /// Profile name; "" = no profile (the [instance] values).
    profile: []const u8 = "",
    memory_min: u64,
    /// The instance's memory size (meta.memory_max).
    memory_max: u64,
    storage_max: u64,
    cpu_weight: u32,
    /// cpu.max in CPUs; 0 = none ("max").
    cpu_max: f64 = 0,
    pids_max: u32,
    swap_max: u64,
    /// false: never evicted by the governor.
    hibernate: bool = true,
    lifecycle: []const u8 = "",
    network: []const u8 = "",
    /// The spawn passed --memory / --cpu-weight: kept (clamped into the
    /// profile's bounds) when a reload re-resolves.
    memory_explicit: ?u64 = null,
    cpu_weight_explicit: ?u32 = null,

    pub fn evictable(r: *const Resolved) bool {
        return r.hibernate;
    }
};

/// Explicit spawn values (v0.2 params) that override the profile within
/// its bounds.
pub const Overrides = struct {
    memory_max: ?u64 = null,
    cpu_weight: ?u32 = null,
};

pub const Error = error{ UnknownProfile, MemoryOutOfRange };

pub fn find(cfg: *const config.Config, name: []const u8) ?*const config.Profile {
    for (cfg.profiles) |*p| if (std.mem.eql(u8, p.name, name)) return p;
    return null;
}

/// The profile a spawn uses: the asked one, else `[instance] profile`
/// ("" = none).
pub fn pick(cfg: *const config.Config, asked: ?[]const u8) []const u8 {
    if (asked) |a| if (a.len > 0) return a;
    return cfg.instance.profile;
}

/// Profile `name` ("" = none) with `ov` applied, clamped to the ceilings.
/// An explicit memory outside the profile's [memory_min, memory_max] is
/// refused (MemoryOutOfRange; `bounds` says them).
pub fn resolve(cfg: *const config.Config, name: []const u8, ov: Overrides) Error!Resolved {
    const i = cfg.instance;
    const p: config.Profile = if (name.len == 0) .{ .name = "" } else (find(cfg, name) orelse return error.UnknownProfile).*;
    const b = bounds(cfg, p);
    const mem = if (ov.memory_max) |m| blk: {
        if (m < b.min or m > b.max) return error.MemoryOutOfRange;
        break :blk m;
    } else if (p.memory_max) |m| @min(m, i.memory_max) else std.math.clamp(i.memory_default, b.min, b.max);
    return .{
        .profile = p.name,
        .memory_min = @min(b.min, mem),
        .memory_max = mem,
        .storage_max = @min(p.storage_max orelse i.storage_max, i.storage_max),
        .cpu_weight = ov.cpu_weight orelse (p.cpu_weight orelse i.cpu_weight),
        .cpu_max = if (p.cpu_max) |c| (if (c > 0) @min(c, cfg.host.cpu) else 0) else 0,
        .pids_max = @min(p.pids_max orelse i.pids_max, i.pids_max),
        .swap_max = @min(p.swap_max orelse i.swap_max, i.swap_max),
        .hibernate = p.hibernate,
        .lifecycle = p.lifecycle,
        .network = p.network,
        .memory_explicit = ov.memory_max,
        .cpu_weight_explicit = ov.cpu_weight,
    };
}

pub const Bounds = struct { min: u64, max: u64 };

/// Memory a spawn with this profile may ask for, after the ceilings.
pub fn bounds(cfg: *const config.Config, p: config.Profile) Bounds {
    const i = cfg.instance;
    const max = @min(p.memory_max orelse i.memory_max, i.memory_max);
    const min = @min(@max(p.memory_min orelse i.memory_min, i.memory_min), max);
    return .{ .min = min, .max = max };
}

pub fn boundsOf(cfg: *const config.Config, name: []const u8) ?Bounds {
    if (name.len == 0) return bounds(cfg, .{ .name = "" });
    const p = find(cfg, name) orelse return null;
    return bounds(cfg, p.*);
}

/// Re-resolve a recorded instance against `cfg` (a reload): its explicit
/// overrides are kept, clamped into the new bounds. A profile no longer
/// defined keeps the old record (null).
pub fn reresolve(cfg: *const config.Config, old: Resolved) ?Resolved {
    if (old.profile.len > 0 and find(cfg, old.profile) == null) return null;
    const b = boundsOf(cfg, old.profile).?;
    const ov: Overrides = .{
        .memory_max = if (old.memory_explicit) |m| std.math.clamp(m, b.min, b.max) else null,
        .cpu_weight = old.cpu_weight_explicit,
    };
    var r = resolve(cfg, old.profile, ov) catch return null;
    // The explicit value stays as asked, so a later raise restores it.
    r.memory_explicit = old.memory_explicit;
    return r;
}

/// Ceiling warnings for `config check` / load: a profile value above an
/// operator ceiling is clamped, not refused.
pub fn warnings(arena: std.mem.Allocator, cfg: *const config.Config) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    const i = cfg.instance;
    for (cfg.profiles) |p| {
        const Chk = struct { key: []const u8, v: ?u64, cap: u64, ceil: []const u8 };
        const checks = [_]Chk{
            .{ .key = "memory_max", .v = p.memory_max, .cap = i.memory_max, .ceil = "instance.memory_max" },
            .{ .key = "storage_max", .v = p.storage_max, .cap = i.storage_max, .ceil = "instance.storage_max" },
            .{ .key = "pids_max", .v = if (p.pids_max) |x| x else null, .cap = i.pids_max, .ceil = "instance.pids_max" },
            .{ .key = "swap_max", .v = p.swap_max, .cap = i.swap_max, .ceil = "instance.swap_max" },
        };
        for (checks) |c| if (c.v) |v| if (v > c.cap)
            try out.append(arena, try std.fmt.allocPrint(arena, "profiles.{s}.{s} ({d}) is above {s} ({d}): clamped", .{ p.name, c.key, v, c.ceil, c.cap }));
        if (p.memory_min) |v| if (v < i.memory_min)
            try out.append(arena, try std.fmt.allocPrint(arena, "profiles.{s}.memory_min ({d}) is below instance.memory_min ({d}): raised", .{ p.name, v, i.memory_min }));
        if (p.cpu_max) |c| if (c > cfg.host.cpu)
            try out.append(arena, try std.fmt.allocPrint(arena, "profiles.{s}.cpu_max ({d}) is above host.cpu ({d}): clamped", .{ p.name, c, cfg.host.cpu }));
    }
    return out.items;
}

/// Field-wise changes between two resolutions (a reload).
pub const Diff = struct {
    memory_min: bool = false,
    memory_max: bool = false,
    storage_max: bool = false,
    cpu_weight: bool = false,
    cpu_max: bool = false,
    pids_max: bool = false,
    swap_max: bool = false,
    hibernate: bool = false,
    /// Not live: take effect at the next launch.
    lifecycle: bool = false,
    network: bool = false,

    pub fn any(d: Diff) bool {
        inline for (std.meta.fields(Diff)) |f| if (@field(d, f.name)) return true;
        return false;
    }
    pub fn live(d: Diff) bool {
        return d.memory_min or d.memory_max or d.storage_max or d.cpu_weight or d.cpu_max or d.pids_max or d.swap_max or d.hibernate;
    }
    pub fn needsRestart(d: Diff) bool {
        return d.lifecycle or d.network;
    }
    /// "memory_max, cpu_max" for a report.
    pub fn names(d: Diff, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var first = true;
        inline for (std.meta.fields(Diff)) |f| if (@field(d, f.name)) {
            if (!first) try w.writeAll(", ");
            try w.writeAll(f.name);
            first = false;
        };
    }
};

pub fn diff(a: Resolved, b: Resolved) Diff {
    return .{
        .memory_min = a.memory_min != b.memory_min,
        .memory_max = a.memory_max != b.memory_max,
        .storage_max = a.storage_max != b.storage_max,
        .cpu_weight = a.cpu_weight != b.cpu_weight,
        .cpu_max = a.cpu_max != b.cpu_max,
        .pids_max = a.pids_max != b.pids_max,
        .swap_max = a.swap_max != b.swap_max,
        .hibernate = a.hibernate != b.hibernate,
        .lifecycle = !std.mem.eql(u8, a.lifecycle, b.lifecycle),
        .network = !std.mem.eql(u8, a.network, b.network),
    };
}

/// The launch record: "key=value" lines.
pub fn encode(a: std.mem.Allocator, r: Resolved) error{OutOfMemory}![]u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    encodeTo(&w.writer, r) catch return error.OutOfMemory;
    return w.toOwnedSlice() catch error.OutOfMemory;
}

fn encodeTo(w: *std.Io.Writer, r: Resolved) std.Io.Writer.Error!void {
    try w.print("pelican_profile=1\nprofile={s}\nmemory_min={d}\nmemory_max={d}\nstorage_max={d}\ncpu_weight={d}\ncpu_max_milli={d}\npids_max={d}\nswap_max={d}\nhibernate={d}\nlifecycle={s}\nnetwork={s}\n", .{
        r.profile,                                             r.memory_min, r.memory_max, r.storage_max, r.cpu_weight,
        @as(u64, @intFromFloat(@round(r.cpu_max * 1000))),     r.pids_max,   r.swap_max,   @intFromBool(r.hibernate), r.lifecycle,
        r.network,
    });
    if (r.memory_explicit) |m| try w.print("memory_explicit={d}\n", .{m});
    if (r.cpu_weight_explicit) |c| try w.print("cpu_weight_explicit={d}\n", .{c});
}

/// Parse a record; strings are slices of `text` (copy it first if it is
/// freed). Null = not a profile record, or a required key missing/bad.
pub fn decode(text: []const u8) ?Resolved {
    var r: Resolved = .{ .memory_min = 0, .memory_max = 0, .storage_max = 0, .cpu_weight = 0, .pids_max = 0, .swap_max = 0 };
    var seen: u32 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = line[0..eq];
        const v = line[eq + 1 ..];
        const n = std.fmt.parseInt(u64, v, 10) catch null;
        if (std.mem.eql(u8, k, "pelican_profile")) {
            if (n != 1) return null;
            seen |= 1;
        } else if (std.mem.eql(u8, k, "profile")) {
            if (v.len > 0 and !config.validProfileName(v)) return null;
            r.profile = v;
        } else if (std.mem.eql(u8, k, "lifecycle")) {
            r.lifecycle = v;
        } else if (std.mem.eql(u8, k, "network")) {
            r.network = v;
        } else {
            const x = n orelse return null;
            if (std.mem.eql(u8, k, "memory_min")) {
                r.memory_min = x;
                seen |= 2;
            } else if (std.mem.eql(u8, k, "memory_max")) {
                r.memory_max = x;
                seen |= 4;
            } else if (std.mem.eql(u8, k, "storage_max")) {
                r.storage_max = x;
            } else if (std.mem.eql(u8, k, "cpu_weight")) {
                r.cpu_weight = std.math.cast(u32, x) orelse return null;
            } else if (std.mem.eql(u8, k, "cpu_max_milli")) {
                r.cpu_max = @as(f64, @floatFromInt(@min(x, 4096_000))) / 1000;
            } else if (std.mem.eql(u8, k, "pids_max")) {
                r.pids_max = std.math.cast(u32, x) orelse return null;
            } else if (std.mem.eql(u8, k, "swap_max")) {
                r.swap_max = x;
            } else if (std.mem.eql(u8, k, "hibernate")) {
                r.hibernate = x != 0;
            } else if (std.mem.eql(u8, k, "memory_explicit")) {
                r.memory_explicit = x;
            } else if (std.mem.eql(u8, k, "cpu_weight_explicit")) {
                r.cpu_weight_explicit = std.math.cast(u32, x) orelse return null;
            }
        }
    }
    if (seen != 7 or r.cpu_weight < 1 or r.cpu_weight > 10000 or r.memory_max == 0) return null;
    return r;
}

/// Read `instances/<name>/profile` beneath the data dir; null = none or
/// unreadable (the instance then uses the [instance] values, as in v0.2).
pub fn readRecord(a: std.mem.Allocator, data_fd: i32, name: []const u8) ?Resolved {
    var fb: [160]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/" ++ record_file, .{name}) catch return null;
    const r = fsx.openat2(data_fd, fin.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var buf: [1024]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    const rec = decode(buf[0..n]) orelse return null;
    return dupe(a, rec) catch null;
}

/// Replace the record atomically (tmp + fsync + rename) beneath the data dir.
pub fn writeRecord(a: std.mem.Allocator, data_fd: i32, name: []const u8, r: Resolved) !void {
    const blob = try encode(a, r);
    var tb: [160]u8 = undefined;
    var fb: [160]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/" ++ record_file ++ ".tmp", .{name}) catch return error.BadPath;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/" ++ record_file, .{name}) catch return error.BadPath;
    _ = linux.unlinkat(data_fd, tmp, 0);
    const rc = fsx.openat2(data_fd, tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600, fsx.resolve_strict);
    if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
    const fd: i32 = @intCast(rc);
    defer fsx.closeFd(fd);
    var off: usize = 0;
    while (off < blob.len) {
        const w = linux.write(fd, blob[off..].ptr, blob.len - off);
        if (linux.errno(w) == .INTR) continue;
        if (linux.errno(w) != .SUCCESS) return error.IoFailed;
        off += w;
    }
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.IoFailed;
    if (linux.errno(linux.renameat(data_fd, tmp, data_fd, fin)) != .SUCCESS) return error.IoFailed;
}

/// Copy the strings of `r` into `a`.
pub fn dupe(a: std.mem.Allocator, r: Resolved) error{OutOfMemory}!Resolved {
    var o = r;
    o.profile = try a.dupe(u8, r.profile);
    o.lifecycle = try a.dupe(u8, r.lifecycle);
    o.network = try a.dupe(u8, r.network);
    return o;
}

// ------------------------------------------------------------------ tests

const t = std.testing;
const MiB: u64 = 1 << 20;
const GiB: u64 = 1 << 30;

fn testCfg(arena: std.mem.Allocator, text: []const u8) !config.Config {
    return config.parse(arena, text);
}

test "parse: profiles, defaults inherit [instance], unknown key refused" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const c = try testCfg(ar.allocator(),
        \\[instance]
        \\profile = "small"
        \\[profiles.small]
        \\memory_min = "64MiB"
        \\memory_max = "512MiB"
        \\cpu_weight = 50
        \\cpu_max = 1.5
        \\pids_max = 256
        \\hibernate = false
        \\lifecycle = "reactive"
        \\network = "default"
        \\[profiles.big]
        \\memory_max = "2GiB"
        \\[networks.default]
        \\outbound = "public"
        \\
    );
    try t.expectEqual(@as(usize, 2), c.profiles.len);
    try t.expectEqualStrings("small", c.instance.profile);
    const s = find(&c, "small").?;
    try t.expectEqual(@as(?u64, 64 * MiB), s.memory_min);
    try t.expectEqual(@as(?f64, 1.5), s.cpu_max);
    try t.expect(!s.hibernate);
    try t.expectEqualStrings("reactive", s.lifecycle);
    try t.expectEqual(@as(?u32, null), find(&c, "big").?.cpu_weight);

    var d: config.Diag = .{};
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles.x]\nmemory = \"1GiB\"\n", &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "unknown profile key 'memory'") != null);
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles.x]\ncpu_weight = 0\n", &d));
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles.x]\nmemory_min = \"2GiB\"\nmemory_max = \"1GiB\"\n", &d));
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles.X]\ncpu_weight = 5\n", &d));
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles.x]\nnetwork = \"Bad Name\"\n", &d));
    // dx-net: a profile's network must name a [networks.<name>].
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles.x]\nnetwork = \"nope\"\n", &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "no [networks.nope]") != null);
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[instance]\nprofile = \"nope\"\n", &d));
    try t.expect(std.mem.indexOf(u8, d.msg, "names no [profiles.nope]") != null);
    try t.expectError(error.InvalidConfig, config.parseDiag(ar.allocator(), "[profiles]\nx = 1\n", &d));
}

test "parse: profiles survive writeToml round trip" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const c = try testCfg(ar.allocator(), "[profiles.small]\nmemory_max = \"512MiB\"\ncpu_max = 0.5\nhibernate = false\n");
    var w: std.Io.Writer.Allocating = .init(ar.allocator());
    try config.writeToml(&c, &w.writer);
    const c2 = try testCfg(ar.allocator(), w.written());
    try t.expectEqual(@as(usize, 1), c2.profiles.len);
    try t.expectEqual(@as(?u64, 512 * MiB), c2.profiles[0].memory_max);
    try t.expectEqual(@as(?f64, 0.5), c2.profiles[0].cpu_max);
    try t.expect(!c2.profiles[0].hibernate);
}

test "resolve: no profile = [instance] values; profile fills, ceilings clamp" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const c = try testCfg(ar.allocator(),
        \\[host]
        \\cpu = 2
        \\[instance]
        \\memory_max = "1GiB"
        \\memory_min = "32MiB"
        \\memory_default = "256MiB"
        \\pids_max = 1000
        \\storage_max = "1GiB"
        \\[profiles.huge]
        \\memory_min = "16MiB"
        \\memory_max = "8GiB"
        \\pids_max = 99999
        \\storage_max = "9GiB"
        \\cpu_max = 8
        \\swap_max = "1GiB"
        \\[profiles.tiny]
        \\memory_min = "64MiB"
        \\memory_max = "128MiB"
        \\cpu_weight = 20
        \\cpu_max = 0.5
        \\
    );
    const d = try resolve(&c, "", .{});
    try t.expectEqual(256 * MiB, d.memory_max);
    try t.expectEqual(32 * MiB, d.memory_min);
    try t.expectEqual(@as(u32, 100), d.cpu_weight);
    try t.expectEqual(@as(f64, 0), d.cpu_max);
    const h = try resolve(&c, "huge", .{});
    try t.expectEqual(1 * GiB, h.memory_max); // instance.memory_max
    try t.expectEqual(32 * MiB, h.memory_min); // raised to instance.memory_min
    try t.expectEqual(@as(u32, 1000), h.pids_max);
    try t.expectEqual(1 * GiB, h.storage_max);
    try t.expectEqual(@as(f64, 2), h.cpu_max); // host.cpu
    try t.expectEqual(@as(u64, 0), h.swap_max); // instance.swap_max 0
    const ti = try resolve(&c, "tiny", .{});
    try t.expectEqual(128 * MiB, ti.memory_max);
    try t.expectEqual(64 * MiB, ti.memory_min);
    try t.expectEqual(@as(u32, 20), ti.cpu_weight);
    try t.expectEqual(@as(f64, 0.5), ti.cpu_max);
    // Explicit overrides within the profile's bounds.
    const o = try resolve(&c, "tiny", .{ .memory_max = 100 * MiB, .cpu_weight = 300 });
    try t.expectEqual(100 * MiB, o.memory_max);
    try t.expectEqual(@as(u32, 300), o.cpu_weight);
    try t.expectError(error.MemoryOutOfRange, resolve(&c, "tiny", .{ .memory_max = 256 * MiB }));
    try t.expectError(error.MemoryOutOfRange, resolve(&c, "tiny", .{ .memory_max = 32 * MiB }));
    try t.expectError(error.UnknownProfile, resolve(&c, "nope", .{}));
    const w = try warnings(ar.allocator(), &c);
    try t.expectEqual(@as(usize, 6), w.len);
}

test "record: encode/decode round trip, junk refused" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const r: Resolved = .{ .profile = "small", .memory_min = 64 * MiB, .memory_max = 512 * MiB, .storage_max = GiB, .cpu_weight = 50, .cpu_max = 1.25, .pids_max = 256, .swap_max = 0, .hibernate = false, .lifecycle = "reactive", .network = "", .memory_explicit = 300 * MiB };
    const txt = try encode(ar.allocator(), r);
    const back = decode(txt).?;
    try t.expectEqualStrings("small", back.profile);
    try t.expectEqual(r.memory_max, back.memory_max);
    try t.expectEqual(r.cpu_max, back.cpu_max);
    try t.expect(!back.hibernate);
    try t.expectEqual(r.memory_explicit, back.memory_explicit);
    try t.expectEqual(@as(?u32, null), back.cpu_weight_explicit);
    try t.expect(!diff(r, back).any());
    try t.expect(decode("") == null);
    try t.expect(decode("pelican_profile=2\nmemory_min=1\nmemory_max=1\ncpu_weight=1\n") == null);
    try t.expect(decode("pelican_profile=1\nmemory_min=x\nmemory_max=1\ncpu_weight=1\n") == null);
    try t.expect(decode("pelican_profile=1\nprofile=Bad\nmemory_min=1\nmemory_max=1\ncpu_weight=1\n") == null);
}

test "reload diff: changed profile re-resolves, explicit memory kept and clamped" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const c1 = try testCfg(ar.allocator(), "[profiles.p]\nmemory_max = \"512MiB\"\ncpu_max = 1\nlifecycle = \"reactive\"\n");
    const c2 = try testCfg(ar.allocator(), "[profiles.p]\nmemory_max = \"256MiB\"\ncpu_max = 1\nlifecycle = \"resident\"\n");
    const r1 = try resolve(&c1, "p", .{});
    const r2 = reresolve(&c2, r1).?;
    const d = diff(r1, r2);
    try t.expect(d.memory_max and !d.cpu_max and d.lifecycle);
    try t.expect(d.live() and d.needsRestart());
    var w: std.Io.Writer.Allocating = .init(ar.allocator());
    try d.names(&w.writer);
    try t.expectEqualStrings("memory_max, lifecycle", w.written());
    // Explicit 400MiB under a 512MiB profile: clamped to 256MiB, then restored.
    const e1 = try resolve(&c1, "p", .{ .memory_max = 400 * MiB });
    const e2 = reresolve(&c2, e1).?;
    try t.expectEqual(256 * MiB, e2.memory_max);
    try t.expectEqual(@as(?u64, 400 * MiB), e2.memory_explicit);
    try t.expectEqual(400 * MiB, reresolve(&c1, e2).?.memory_max);
    // Profile removed: the old record stays.
    const c3 = try testCfg(ar.allocator(), "");
    try t.expect(reresolve(&c3, r1) == null);
    // Unchanged config: no diff.
    try t.expect(!diff(r1, reresolve(&c1, r1).?).any());
}
