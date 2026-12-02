//! Lifecycle policies (card dx-lifecycle, ADR 0002 §3).
//!
//! A policy picks which rungs of the hibernation ladder apply to one
//! instance and which timers drive it. Policies are `[lifecycle.<name>]`
//! tables; the six mode names are built-in policies with defaults (a table
//! of the same name overrides one). `spawn --lifecycle <name>`, the
//! profile's `lifecycle`, then `[instance] lifecycle` pick it; no name =
//! no record = persistent with the v0.2 behaviour.
//!
//! | mode       | park | idle → | wakes on (auto_resume)        | run ends        |
//! |------------|------|--------|-------------------------------|-----------------|
//! | ephemeral  | no   | destroy| -                             | destroy         |
//! | persistent | yes  | evict  | limits.auto_wake (v0.2)       | keep            |
//! | reactive   | no   | evict  | turn, exec (default on)       | keep            |
//! | resident   | no   | never  | -  (pinned: never a victim)   | keep            |
//! | scheduled  | no   | -      | its schedule tick             | hibernate       |
//! | manual     | no   | never  | explicit resume only          | keep            |
//!
//! The resolved policy is the instance's record (`lifecycle` file in its
//! directory, written at spawn): a restart reads it back and re-arms the
//! timers from absolute wall times (spawn time, last activity, the
//! schedule), so nothing is lost when the daemon restarts.
//!
//! Seam: this file is the only writer of governor.Instance.tier / park /
//! idle_evict / idle_timeout_ms (`annotate`, called from the snapshot
//! builder); the park ladder asks `mayPark`.
const std = @import("std");
const linux = std.os.linux;
const config = @import("../config/root.zig");
const governor = @import("../governor/root.zig");
const fsx = @import("fsx.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const turn_mod = @import("turn.zig");
const Modules = modules.Modules;

pub const record_file = "lifecycle";

pub const Mode = enum {
    ephemeral,
    persistent,
    reactive,
    resident,
    scheduled,
    manual,

    pub fn parse(s: []const u8) ?Mode {
        return std.meta.stringToEnum(Mode, s);
    }
};

pub const Eviction = enum { graceful, immediate };

/// A resolved policy: what an instance records and the daemon obeys.
pub const Policy = struct {
    /// The policy's name (a table or a built-in mode name).
    name: []const u8,
    mode: Mode,
    /// 0 = hibernation.idle_timeout.
    idle_timeout_ms: u64 = 0,
    /// null = the mode's default (see autoResume).
    auto_resume: ?bool = null,
    eviction: Eviction = .immediate,
    grace_ms: u64 = 10_000,
    schedule: []const u8 = "",
    max_lifetime_ms: u64 = 0,
    keep_workspace: bool = false,
    /// Wall ms of the spawn: anchors max_lifetime and `@every` ticks.
    created_ms: i64 = 0,

    /// Does a turn or exec on a hibernated instance resume it first?
    pub fn autoResume(p: Policy, limits_auto_wake: bool) bool {
        return switch (p.mode) {
            .manual => false,
            .reactive => p.auto_resume orelse true,
            else => p.auto_resume orelse limits_auto_wake,
        };
    }
};

pub const Error = error{UnknownPolicy};

/// Resolve policy `name` against the config: a `[lifecycle.<name>]` table,
/// else a built-in mode name. Unknown = error.UnknownPolicy.
pub fn resolve(cfg: *const config.Config, name: []const u8) Error!Policy {
    for (cfg.lifecycles) |lc| if (std.mem.eql(u8, lc.name, name)) {
        const mode = if (lc.mode.len > 0) Mode.parse(lc.mode) orelse return error.UnknownPolicy else Mode.parse(lc.name) orelse .persistent;
        return .{
            .name = lc.name,
            .mode = mode,
            .idle_timeout_ms = lc.idle_timeout_ms orelse 0,
            .auto_resume = lc.auto_resume,
            .eviction = if (lc.eviction.len > 0) std.meta.stringToEnum(Eviction, lc.eviction) orelse return error.UnknownPolicy else defaultEviction(mode),
            .grace_ms = lc.grace_ms orelse 10_000,
            .schedule = lc.schedule,
            .max_lifetime_ms = lc.max_lifetime_ms orelse 0,
            .keep_workspace = lc.keep_workspace,
        };
    };
    const mode = Mode.parse(name) orelse return error.UnknownPolicy;
    return .{ .name = @tagName(mode), .mode = mode, .eviction = defaultEviction(mode) };
}

/// v0.2 stopped an instance at once; the new modes stop it gracefully.
fn defaultEviction(m: Mode) Eviction {
    return if (m == .persistent) .immediate else .graceful;
}

/// The policy name a spawn uses: --lifecycle, else the profile's, else
/// `[instance] lifecycle`; "" = none (v0.2 persistent, no record).
pub fn pick(cfg: *const config.Config, asked: ?[]const u8, profile_lifecycle: []const u8) []const u8 {
    if (asked) |a| if (a.len > 0) return a;
    if (profile_lifecycle.len > 0) return profile_lifecycle;
    return cfg.instance.lifecycle;
}

/// Longest `turn` prompt in a [lifecycle.<name>] table.
pub const max_turn_prompt: usize = 64 * 1024;

pub const Problem = struct { key: []const u8, msg: []const u8 };

/// Config validation: modes, eviction, schedules, and every name a profile
/// or [instance] lifecycle refers to.
pub fn problem(arena: std.mem.Allocator, c: *const config.Config) error{OutOfMemory}!?Problem {
    if (c.lifecycles.len > 256) return .{ .key = "lifecycle", .msg = "at most 256 [lifecycle.<name>] tables" };
    for (c.lifecycles) |lc| {
        const key = struct {
            fn k(al: std.mem.Allocator, n: []const u8, comptime f: []const u8) error{OutOfMemory}![]const u8 {
                return std.fmt.allocPrint(al, "lifecycle.{s}." ++ f, .{n});
            }
        }.k;
        if (!config.validProfileName(lc.name))
            return .{ .key = try std.fmt.allocPrint(arena, "lifecycle.{s}", .{lc.name}), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}]: a lifecycle name is [a-z][a-z0-9-]{{0,31}}", .{lc.name}) };
        if (lc.mode.len > 0 and Mode.parse(lc.mode) == null)
            return .{ .key = try key(arena, lc.name, "mode"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] mode must be ephemeral, persistent, reactive, resident, scheduled or manual; got '{s}'", .{ lc.name, lc.mode }) };
        if (lc.eviction.len > 0 and std.meta.stringToEnum(Eviction, lc.eviction) == null)
            return .{ .key = try key(arena, lc.name, "eviction"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] eviction must be graceful or immediate; got '{s}'", .{ lc.name, lc.eviction }) };
        const p = resolve(c, lc.name) catch unreachable;
        if (p.mode == .scheduled) {
            if (lc.schedule.len == 0)
                return .{ .key = try key(arena, lc.name, "schedule"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] mode = \"scheduled\" needs schedule = \"@every 10m\" or a 5-field cron line (UTC)", .{lc.name}) };
            _ = Schedule.parse(lc.schedule) catch
                return .{ .key = try key(arena, lc.name, "schedule"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] schedule '{s}' is not \"@every <duration>\" (at least 1s) or a 5-field cron line (minute hour day-of-month month day-of-week; *, */n, a-b, a,b)", .{ lc.name, lc.schedule }) };
        } else if (lc.schedule.len > 0)
            return .{ .key = try key(arena, lc.name, "schedule"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] schedule applies only to mode = \"scheduled\"", .{lc.name}) };
        if (lc.turn.len > 0 and p.mode != .scheduled)
            return .{ .key = try key(arena, lc.name, "turn"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] turn applies only to mode = \"scheduled\"", .{lc.name}) };
        if (lc.turn.len > max_turn_prompt or std.mem.indexOfScalar(u8, lc.turn, 0) != null)
            return .{ .key = try key(arena, lc.name, "turn"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] turn must be 1 to {d} bytes with no NUL", .{ lc.name, max_turn_prompt }) };
        if (lc.max_lifetime_ms != null and p.mode != .ephemeral)
            return .{ .key = try key(arena, lc.name, "max_lifetime"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] max_lifetime applies only to mode = \"ephemeral\"", .{lc.name}) };
        if (lc.keep_workspace and p.mode != .ephemeral)
            return .{ .key = try key(arena, lc.name, "keep_workspace"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] keep_workspace applies only to mode = \"ephemeral\"", .{lc.name}) };
        if (p.mode == .manual and lc.auto_resume == true)
            return .{ .key = try key(arena, lc.name, "auto_resume"), .msg = try std.fmt.allocPrint(arena, "[lifecycle.{s}] mode = \"manual\" never auto-resumes; drop auto_resume or pick reactive", .{lc.name}) };
    }
    if (c.instance.lifecycle.len > 0) if (resolve(c, c.instance.lifecycle)) |_| {} else |_|
        return .{ .key = "instance.lifecycle", .msg = try std.fmt.allocPrint(arena, "instance.lifecycle = \"{s}\" names no [lifecycle.{s}] table and no built-in mode", .{ c.instance.lifecycle, c.instance.lifecycle }) };
    for (c.profiles) |pr| if (pr.lifecycle.len > 0) if (resolve(c, pr.lifecycle)) |_| {} else |_|
        return .{ .key = try std.fmt.allocPrint(arena, "profiles.{s}.lifecycle", .{pr.name}), .msg = try std.fmt.allocPrint(arena, "[profiles.{s}] lifecycle = \"{s}\" names no [lifecycle.{s}] table and no built-in mode (ephemeral, persistent, reactive, resident, scheduled, manual)", .{ pr.name, pr.lifecycle, pr.lifecycle }) };
    return null;
}

// ------------------------------------------------------------- schedule

/// `@every <duration>` or a 5-field cron line, UTC.
pub const Schedule = union(enum) {
    every_ms: u64,
    cron: Cron,

    pub const Cron = struct {
        minute: u64 = 0,
        hour: u32 = 0,
        dom: u32 = 0,
        month: u16 = 0,
        dow: u8 = 0,
        dom_any: bool = true,
        dow_any: bool = true,
    };

    pub fn parse(s: []const u8) error{BadSchedule}!Schedule {
        const tr = std.mem.trim(u8, s, " \t");
        if (std.mem.startsWith(u8, tr, "@every")) {
            const d = std.mem.trim(u8, tr["@every".len..], " \t");
            const ns = config.units.parseDuration(d) catch return error.BadSchedule;
            const ms = ns / std.time.ns_per_ms;
            if (ms < 1000) return error.BadSchedule;
            return .{ .every_ms = ms };
        }
        var c: Cron = .{};
        var it = std.mem.tokenizeAny(u8, tr, " \t");
        const f = [_][]const u8{ it.next() orelse return error.BadSchedule, it.next() orelse return error.BadSchedule, it.next() orelse return error.BadSchedule, it.next() orelse return error.BadSchedule, it.next() orelse return error.BadSchedule };
        if (it.next() != null) return error.BadSchedule;
        c.minute = try field(f[0], 0, 59);
        c.hour = @intCast(try field(f[1], 0, 23));
        c.dom = @intCast(try field(f[2], 1, 31));
        c.month = @intCast(try field(f[3], 1, 12));
        var dw = try field(f[4], 0, 7);
        if (dw & (1 << 7) != 0) dw = (dw | 1) & 0x7f; // 7 = Sunday
        c.dow = @intCast(dw);
        c.dom_any = std.mem.eql(u8, f[2], "*");
        c.dow_any = std.mem.eql(u8, f[4], "*");
        return .{ .cron = c };
    }

    fn field(s: []const u8, lo: u6, hi: u6) error{BadSchedule}!u64 {
        var bits: u64 = 0;
        var parts = std.mem.splitScalar(u8, s, ',');
        while (parts.next()) |p| {
            var stp: u64 = 1;
            var range = p;
            if (std.mem.indexOfScalar(u8, p, '/')) |sl| {
                stp = std.fmt.parseInt(u64, p[sl + 1 ..], 10) catch return error.BadSchedule;
                if (stp == 0) return error.BadSchedule;
                range = p[0..sl];
            }
            var a: u64 = lo;
            var b: u64 = hi;
            if (!std.mem.eql(u8, range, "*")) {
                if (std.mem.indexOfScalar(u8, range, '-')) |d| {
                    a = std.fmt.parseInt(u64, range[0..d], 10) catch return error.BadSchedule;
                    b = std.fmt.parseInt(u64, range[d + 1 ..], 10) catch return error.BadSchedule;
                } else {
                    a = std.fmt.parseInt(u64, range, 10) catch return error.BadSchedule;
                    b = if (stp > 1) hi else a;
                }
            }
            if (a < lo or b > hi or a > b) return error.BadSchedule;
            var v = a;
            while (v <= b) : (v += stp) bits |= @as(u64, 1) << @intCast(v);
        }
        if (bits == 0) return error.BadSchedule;
        return bits;
    }

    /// The first tick strictly after `now_ms`. `anchor_ms` anchors `@every`
    /// (the spawn), so ticks stay on the same grid across restarts.
    pub fn next(s: Schedule, anchor_ms: i64, now_ms: i64) ?i64 {
        switch (s) {
            .every_ms => |e| {
                const ei: i64 = @intCast(e);
                if (now_ms < anchor_ms) return anchor_ms + ei;
                const k = @divTrunc(now_ms - anchor_ms, ei) + 1;
                return anchor_ms + k * ei;
            },
            .cron => |c| {
                // Minute by minute, at most one year ahead.
                var m = @divFloor(now_ms, 60_000) + 1;
                const end = m + 366 * 24 * 60;
                while (m < end) : (m += 1) {
                    const minute: u6 = @intCast(@mod(m, 60));
                    const hour: u5 = @intCast(@mod(@divFloor(m, 60), 24));
                    if (c.minute & (@as(u64, 1) << minute) == 0) {
                        continue;
                    }
                    if (c.hour & (@as(u32, 1) << hour) == 0) {
                        m += 59 - @as(i64, minute); // skip to the next hour
                        continue;
                    }
                    const days = @divFloor(m, 24 * 60);
                    const d = civil(days);
                    const dow: u3 = @intCast(@mod(days + 4, 7)); // 1970-01-01 was a Thursday
                    const dom_ok = c.dom & (@as(u32, 1) << d.day) != 0;
                    const dow_ok = c.dow & (@as(u8, 1) << dow) != 0;
                    const day_ok = if (c.dom_any or c.dow_any) dom_ok and dow_ok else dom_ok or dow_ok;
                    if (c.month & (@as(u16, 1) << d.month) == 0 or !day_ok) {
                        m += 24 * 60 - 1 - (@as(i64, hour) * 60 + minute); // next day
                        continue;
                    }
                    return m * 60_000;
                }
                return null;
            },
        }
    }
};

/// Days since 1970-01-01 -> (month 1..12, day 1..31), proleptic Gregorian.
fn civil(days: i64) struct { month: u4, day: u5 } {
    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe = z - era * 146097;
    const yoe = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36524) - @divFloor(doe, 146096), 365);
    const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
    const mp = @divFloor(5 * doy + 2, 153);
    const d = doy - @divFloor(153 * mp + 2, 5) + 1;
    const mo = if (mp < 10) mp + 3 else mp - 9;
    return .{ .month = @intCast(mo), .day = @intCast(d) };
}

// --------------------------------------------------------- record file

pub fn encode(a: std.mem.Allocator, p: Policy) error{OutOfMemory}![]u8 {
    return std.fmt.allocPrint(a, "pelican_lifecycle=1\nname={s}\nmode={s}\nidle_timeout_ms={d}\nauto_resume={s}\neviction={s}\ngrace_ms={d}\nschedule={s}\nmax_lifetime_ms={d}\nkeep_workspace={d}\ncreated_ms={d}\n", .{
        p.name,                                                                       @tagName(p.mode), p.idle_timeout_ms,
        if (p.auto_resume) |b| (if (b) "1" else "0") else "",                         @tagName(p.eviction),
        p.grace_ms,                                                                   p.schedule,
        p.max_lifetime_ms,                                                            @intFromBool(p.keep_workspace),
        p.created_ms,
    });
}

/// Strings are slices of `text`. Null = not a lifecycle record.
pub fn decode(text: []const u8) ?Policy {
    var p: Policy = .{ .name = "", .mode = .persistent };
    var seen: u8 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = line[0..eq];
        const v = line[eq + 1 ..];
        if (std.mem.eql(u8, k, "pelican_lifecycle")) {
            if (!std.mem.eql(u8, v, "1")) return null;
            seen |= 1;
        } else if (std.mem.eql(u8, k, "name")) {
            p.name = v;
        } else if (std.mem.eql(u8, k, "mode")) {
            p.mode = Mode.parse(v) orelse return null;
            seen |= 2;
        } else if (std.mem.eql(u8, k, "auto_resume")) {
            p.auto_resume = if (v.len == 0) null else v[0] == '1';
        } else if (std.mem.eql(u8, k, "eviction")) {
            p.eviction = std.meta.stringToEnum(Eviction, v) orelse return null;
        } else if (std.mem.eql(u8, k, "schedule")) {
            if (v.len > 0) _ = Schedule.parse(v) catch return null;
            p.schedule = v;
        } else if (std.mem.eql(u8, k, "created_ms")) {
            p.created_ms = std.fmt.parseInt(i64, v, 10) catch return null;
        } else {
            const n = std.fmt.parseInt(u64, v, 10) catch continue;
            if (std.mem.eql(u8, k, "idle_timeout_ms")) p.idle_timeout_ms = n else if (std.mem.eql(u8, k, "grace_ms")) p.grace_ms = n else if (std.mem.eql(u8, k, "max_lifetime_ms")) p.max_lifetime_ms = n else if (std.mem.eql(u8, k, "keep_workspace")) p.keep_workspace = n != 0;
        }
    }
    if (seen != 3) return null;
    if (p.mode == .scheduled and p.schedule.len == 0) return null;
    return p;
}

fn readRecord(a: std.mem.Allocator, data_fd: i32, name: []const u8) ?Policy {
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
    const text = a.dupe(u8, buf[0..n]) catch return null;
    return decode(text);
}

// ----------------------------------------------------- per-instance state

const Entry = struct {
    /// null = no record (v0.2 persistent).
    pol: ?Policy,
    /// Backing memory of the policy strings (gpa).
    text: []u8 = &.{},
    sched: ?Schedule = null,
    next_tick_ms: i64 = 0,
    /// A turn was seen running (ephemeral agent: its end destroys).
    saw_turn: bool = false,
    /// graceful stop in progress: SIGTERM sent at this wall ms; 0 = none.
    term_ms: i64 = 0,
    term_then: Then = .hibernate,
    /// A stop failed: retried no sooner than this.
    retry_ms: i64 = 0,
};

const Then = enum { hibernate, destroy };

/// The daemon's lifecycle state (Modules.lc).
pub const State = struct {
    map: std.StringHashMapUnmanaged(Entry) = .empty,

    pub fn deinit(s: *State, gpa: std.mem.Allocator) void {
        var it = s.map.iterator();
        while (it.next()) |e| {
            gpa.free(e.key_ptr.*);
            gpa.free(e.value_ptr.text);
        }
        s.map.deinit(gpa);
    }
};

fn entry(m: *Modules, name: []const u8) ?*Entry {
    if (m.lc.map.getPtr(name)) |e| return e;
    _ = m.st.get(name) catch return null;
    var e: Entry = .{ .pol = null };
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    if (readRecord(ar.allocator(), m.data_fd, name)) |p| {
        const blob = encode(m.gpa, p) catch return null;
        e.text = blob;
        e.pol = decode(blob).?;
        if (e.pol.?.mode == .scheduled) e.sched = Schedule.parse(e.pol.?.schedule) catch null;
    }
    const key = m.gpa.dupe(u8, name) catch {
        m.gpa.free(e.text);
        return null;
    };
    m.lc.map.put(m.gpa, key, e) catch {
        m.gpa.free(key);
        m.gpa.free(e.text);
        return null;
    };
    return m.lc.map.getPtr(name);
}

/// The instance's recorded policy; null = none (v0.2 persistent).
pub fn policyOf(m: *Modules, name: []const u8) ?Policy {
    const e = entry(m, name) orelse return null;
    return e.pol;
}

/// Does a turn or exec on this hibernated instance resume it first?
/// null = no policy (the caller's v0.2 default applies).
pub fn autoResume(m: *Modules, name: []const u8) ?bool {
    const p = policyOf(m, name) orelse return null;
    return p.autoResume(m.cfg.limits.auto_wake);
}

/// May the park ladder freeze it? Only persistent (and no policy) parks.
pub fn mayPark(m: *Modules, name: []const u8) bool {
    const p = policyOf(m, name) orelse return true;
    return p.mode == .persistent;
}

/// Never a victim (the non-evictable floor check counts it).
pub fn isResident(m: *Modules, name: []const u8) bool {
    const p = policyOf(m, name) orelse return false;
    return p.mode == .resident;
}

/// The one writer of the governor's per-instance lifecycle fields.
pub fn annotate(m: *Modules, gi: *governor.Instance) void {
    if (policyOf(m, gi.id)) |p| applyTo(gi, p);
    // dx-env: a named process, an exec or a turn keeps any instance (a
    // policy or none) from idle eviction; the park ladder still applies.
    if (m.envBusy(gi.id)) gi.idle_evict = false;
}

/// The governor fields a policy implies (pure).
pub fn applyTo(gi: *governor.Instance, p: Policy) void {
    gi.idle_timeout_ms = p.idle_timeout_ms;
    switch (p.mode) {
        .persistent => {
            // graceful stops are carried out here (tick), not by the plan.
            gi.idle_evict = p.eviction == .immediate;
        },
        .resident => {
            gi.pinned = true;
            gi.park = false;
            gi.idle_evict = false;
            gi.tier = 3;
        },
        .manual => {
            gi.park = false;
            gi.idle_evict = false;
            gi.tier = 2;
        },
        .ephemeral, .reactive, .scheduled => {
            gi.park = false;
            gi.idle_evict = false;
            gi.tier = 1;
        },
    }
}

/// Write the record into a spawn's born files.
pub fn recordFor(a: std.mem.Allocator, p: Policy) error{OutOfMemory}![]u8 {
    return encode(a, p);
}

fn idleTimeout(m: *Modules, p: Policy) u64 {
    return if (p.idle_timeout_ms > 0) p.idle_timeout_ms else m.cfg.hibernation.idle_timeout_ms;
}

pub const Next = struct { what: []const u8, at_ms: i64 = 0 };

/// The next transition `status`/`list` show; null = no policy.
pub fn next(m: *Modules, name: []const u8) ?Next {
    const e = entry(m, name) orelse return null;
    const p = e.pol orelse return null;
    const meta = m.st.get(name) catch return null;
    const evicted = meta.state == .evicted;
    const live = m.programRunning(name) or m.envBusy(name);
    const idle_at = meta.last_active_ms + @as(i64, @intCast(idleTimeout(m, p)));
    if (e.term_ms > 0) return .{ .what = if (e.term_then == .destroy) "destroy (stopping)" else "hibernate (stopping)", .at_ms = e.term_ms + @as(i64, @intCast(p.grace_ms)) };
    return switch (p.mode) {
        .ephemeral => blk: {
            const life: ?i64 = if (p.max_lifetime_ms > 0) p.created_ms + @as(i64, @intCast(p.max_lifetime_ms)) else null;
            const end = if (p.keep_workspace) "hibernate" else "destroy";
            if (!live) break :blk .{ .what = end, .at_ms = life orelse 0 };
            const at = if (life) |l| @min(l, idle_at) else idle_at;
            break :blk .{ .what = end, .at_ms = at };
        },
        .persistent => if (evicted) .{ .what = "resume on request" } else if (live) .{ .what = "hibernate when idle", .at_ms = idle_at } else .{ .what = "none" },
        .reactive => if (evicted) .{ .what = "resume on request" } else .{ .what = "hibernate", .at_ms = idle_at },
        .resident => .{ .what = "none (resident)" },
        .scheduled => if (live) .{ .what = "hibernate when its run ends" } else .{ .what = "wake", .at_ms = e.next_tick_ms },
        .manual => .{ .what = "none (manual)" },
    };
}

/// One pass per daemon tick: timers, ends of runs, graceful stops.
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    const now = loop_mod.wallMs();
    // Prune entries of destroyed instances.
    var gone: std.ArrayList([]const u8) = .empty;
    var it = m.lc.map.iterator();
    while (it.next()) |kv| {
        if (m.st.get(kv.key_ptr.*)) |_| {} else |_| gone.append(a, kv.key_ptr.*) catch {};
    }
    for (gone.items) |k| if (m.lc.map.fetchRemove(k)) |kv| {
        m.gpa.free(kv.value.text);
        m.gpa.free(kv.key);
    };
    const ids = m.st.reg.list(a) catch return;
    for (ids) |id| step(m, a, id, now);
}

fn step(m: *Modules, a: std.mem.Allocator, name: []const u8, now: i64) void {
    const e = entry(m, name) orelse return;
    const p = e.pol orelse return;
    const meta = m.st.get(name) catch return;
    if (meta.state == .destroyed) return;
    if (now < e.retry_ms) return;
    const in_turn = m.turns.map.contains(name);
    if (in_turn) e.saw_turn = true;
    // The program (not the namespace anchor) runs; busy: a turn, a named
    // process or an exec runs (dx-env). Idle = neither.
    const prog = m.programRunning(name);
    const busy = m.envBusy(name);
    const evicted = meta.state == .evicted;
    const queued = m.pendingIndex(name) != null;
    const has_program = m.hasProgram(name);

    // A graceful stop in progress: done once the processes are gone or the
    // grace ran out.
    if (e.term_ms > 0) {
        // Every leaf counts (program, named processes, execs, anchor).
        const left = m.instancePids(a, name).len > 0;
        if (left and now - e.term_ms < @as(i64, @intCast(p.grace_ms))) return;
        const then = e.term_then;
        e.term_ms = 0;
        finish(m, a, e, name, then, if (left) "grace ran out" else "stopped");
        return;
    }

    // Arm the schedule (after a restart too: from the absolute grid).
    if (e.sched) |s| if (e.next_tick_ms == 0) {
        e.next_tick_ms = s.next(p.created_ms, now) orelse std.math.maxInt(i64);
    };

    switch (p.mode) {
        .ephemeral => {
            const end: Then = if (p.keep_workspace) .hibernate else .destroy;
            if (p.max_lifetime_ms > 0 and now >= p.created_ms + @as(i64, @intCast(p.max_lifetime_ms))) {
                if (evicted and end == .hibernate) return;
                return stop(m, a, e, name, p, end, "max_lifetime reached", prog or busy);
            }
            if (queued or in_turn) return;
            // Its run ended: the program exited, or the agent's turn did.
            // Evicted (a daemon stop, pressure) is not an end: max_lifetime
            // or idle_timeout still apply.
            // An agent instance's run is its turn, once nothing it started
            // (a named process, an exec) runs on.
            const ended = if (has_program) (!prog and meta.state == .idle) else (e.saw_turn and !busy);
            if (ended) return stop(m, a, e, name, p, end, "its run ended", busy);
            if (evicted and end == .hibernate) return;
            if (busy) return;
            if (now - meta.last_active_ms >= @as(i64, @intCast(idleTimeout(m, p))))
                return stop(m, a, e, name, p, end, "idle_timeout", prog or busy);
        },
        .reactive => {
            if (evicted or queued or in_turn or busy) return;
            if (now - meta.last_active_ms >= @as(i64, @intCast(idleTimeout(m, p))))
                return stop(m, a, e, name, p, .hibernate, "idle_timeout", prog);
        },
        .persistent => {
            if (p.eviction != .graceful or evicted or queued or in_turn or busy or !prog) return;
            if (!m.cfg.hibernation.enabled) return;
            if (now - meta.last_active_ms >= @as(i64, @intCast(idleTimeout(m, p))))
                return stop(m, a, e, name, p, .hibernate, "idle_timeout", prog);
        },
        .scheduled => {
            if (queued or in_turn) return;
            if (now >= e.next_tick_ms) {
                e.next_tick_ms = if (e.sched) |s| (s.next(p.created_ms, now) orelse std.math.maxInt(i64)) else std.math.maxInt(i64);
                fire(m, a, name, prog, p.name);
                return;
            }
            // Its run ended: sleep again until the next tick.
            if (!prog and !evicted and has_program) return stop(m, a, e, name, p, .hibernate, "its scheduled run ended", busy);
        },
        .resident, .manual => {},
    }
}

/// Stop gracefully (SIGTERM, wait `grace`) or at once, then hibernate or
/// destroy.
fn stop(m: *Modules, a: std.mem.Allocator, e: *Entry, name: []const u8, p: Policy, then: Then, why: []const u8, prog: bool) void {
    if (prog and p.eviction == .graceful and p.grace_ms > 0) {
        const pids = m.instancePids(a, name);
        var sent: usize = 0;
        for (pids) |pid| if (linux.errno(linux.kill(pid, linux.SIG.TERM)) == .SUCCESS) {
            sent += 1;
        };
        if (sent > 0) {
            m.say("lifecycle {s}: {s} ({s}): SIGTERM to {d} process(es), {s} after up to {d} ms", .{ name, why, @tagName(p.mode), sent, @tagName(then), p.grace_ms });
            e.term_ms = loop_mod.wallMs();
            e.term_then = then;
            return;
        }
    }
    m.say("lifecycle {s}: {s} ({s}) -> {s}", .{ name, why, @tagName(p.mode), @tagName(then) });
    finish(m, a, e, name, then, why);
}

fn finish(m: *Modules, a: std.mem.Allocator, e: *Entry, name: []const u8, then: Then, why: []const u8) void {
    const r = switch (then) {
        .hibernate => m.hibernate(a, name),
        .destroy => m.backend().lifecycle(a, name, .destroy),
    };
    switch (r) {
        .ok => {
            m.say("lifecycle {s}: {s} ({s})", .{ name, if (then == .destroy) "destroyed" else "hibernated", why });
            const topic = std.fmt.allocPrint(a, "{s}.lifecycle.{s}", .{ name, if (then == .destroy) "destroyed" else "hibernated" }) catch return;
            m.publish(topic, "pelican", null, name);
        },
        .fail => |f| {
            m.say("lifecycle {s}: {s} failed: {s}; retried in 5 s", .{ name, @tagName(then), f.message });
            e.retry_ms = loop_mod.wallMs() + 5000;
        },
    }
}

/// A schedule tick: `<instance>.schedule.tick` on the bus, then the
/// instance is woken (its program runs again through admission).
fn fire(m: *Modules, a: std.mem.Allocator, name: []const u8, prog: bool, policy_name: []const u8) void {
    const topic = std.fmt.allocPrint(a, "{s}.schedule.tick", .{name}) catch return;
    m.publish(topic, "pelican", null, name);
    // p6-fix: an agent instance's tick runs `turn` (read from the config now,
    // so a reload changes it) as a detached agent turn through the queue.
    if (!m.hasProgram(name) and m.isAgentInstance(name)) {
        const prompt = for (m.cfg.lifecycles) |lc| {
            if (std.mem.eql(u8, lc.name, policy_name)) break lc.turn;
        } else "";
        if (prompt.len == 0) return;
        if (m.turns.map.contains(name)) {
            m.say("lifecycle {s}: schedule tick while its last turn still runs; skipped", .{name});
            return;
        }
        m.queueScheduledTurn(name, prompt);
        m.say("lifecycle {s}: schedule tick: turn queued", .{name});
        return;
    }
    if (prog) {
        m.say("lifecycle {s}: schedule tick while its last run still runs; skipped", .{name});
        return;
    }
    if (!m.hasProgram(name)) return;
    // A program instance whose run ended but was not hibernated yet
    // (state idle) is relaunched by resume too: hibernate it first.
    const meta = m.st.get(name) catch return;
    if (meta.state != .evicted) _ = m.hibernate(a, name);
    switch (m.backend().lifecycle(a, name, .@"resume")) {
        .ok => |s| m.say("lifecycle {s}: schedule tick: woken ({s})", .{ name, s }),
        .fail => |f| m.say("lifecycle {s}: schedule tick: wake failed: {s}", .{ name, f.message }),
    }
}

// ------------------------------------------------------------------ tests

const t = std.testing;

fn testCfg(arena: std.mem.Allocator, text: []const u8) !config.Config {
    return config.parse(arena, text);
}

test "lifecycle: parse tables, built-in names, unknown refused" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const c = try testCfg(ar.allocator(),
        \\[instance]
        \\lifecycle = "quick"
        \\[lifecycle.quick]
        \\mode = "reactive"
        \\idle_timeout = "3s"
        \\eviction = "immediate"
        \\[lifecycle.nightly]
        \\mode = "scheduled"
        \\schedule = "0 3 * * *"
        \\[lifecycle.ephemeral]
        \\max_lifetime = "1h"
        \\keep_workspace = true
    );
    const q = try resolve(&c, "quick");
    try t.expectEqual(Mode.reactive, q.mode);
    try t.expectEqual(@as(u64, 3000), q.idle_timeout_ms);
    try t.expectEqual(Eviction.immediate, q.eviction);
    try t.expect(q.autoResume(false));
    const e = try resolve(&c, "ephemeral");
    try t.expectEqual(Mode.ephemeral, e.mode);
    try t.expectEqual(@as(u64, 3_600_000), e.max_lifetime_ms);
    try t.expect(e.keep_workspace);
    const r = try resolve(&c, "resident");
    try t.expectEqual(Mode.resident, r.mode);
    try t.expectEqual(Eviction.graceful, r.eviction);
    try t.expectEqual(Eviction.immediate, (try resolve(&c, "persistent")).eviction);
    try t.expectError(error.UnknownPolicy, resolve(&c, "nope"));
    try t.expectEqualStrings("quick", pick(&c, null, ""));
    try t.expectEqualStrings("resident", pick(&c, null, "resident"));
    try t.expectEqualStrings("manual", pick(&c, "manual", "resident"));
}

test "lifecycle: config problems are refused with a clear message" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const A = ar.allocator();
    const bad = [_]struct { toml: []const u8, frag: []const u8 }{
        .{ .toml = "[lifecycle.x]\nmode = \"sometimes\"\n", .frag = "mode must be" },
        .{ .toml = "[lifecycle.x]\nmode = \"scheduled\"\n", .frag = "needs schedule" },
        .{ .toml = "[lifecycle.x]\nmode = \"scheduled\"\nschedule = \"61 * * * *\"\n", .frag = "is not \"@every" },
        .{ .toml = "[lifecycle.x]\nmode = \"reactive\"\nschedule = \"@every 1m\"\n", .frag = "only to mode = \"scheduled\"" },
        .{ .toml = "[lifecycle.x]\neviction = \"soft\"\n", .frag = "graceful or immediate" },
        .{ .toml = "[lifecycle.x]\nmode = \"manual\"\nauto_resume = true\n", .frag = "never auto-resumes" },
        .{ .toml = "[lifecycle.x]\nmax_lifetime = \"1m\"\n", .frag = "max_lifetime applies" },
        .{ .toml = "[lifecycle.x]\nmode = \"reactive\"\nturn = \"hi\"\n", .frag = "turn applies only to mode = \"scheduled\"" },
        .{ .toml = "[instance]\nlifecycle = \"ghost\"\n", .frag = "instance.lifecycle = \"ghost\"" },
        .{ .toml = "[profiles.p]\nlifecycle = \"ghost\"\n", .frag = "[profiles.p] lifecycle = \"ghost\"" },
        .{ .toml = "[lifecycle.x]\nidle = \"1m\"\n", .frag = "unknown lifecycle key 'idle'" },
    };
    for (bad) |b| {
        var d: config.Diag = .{};
        try t.expectError(error.InvalidConfig, config.parseDiag(A, b.toml, &d));
        if (std.mem.indexOf(u8, d.msg, b.frag) == null) {
            std.debug.print("want '{s}' in '{s}'\n", .{ b.frag, d.msg });
            return error.TestUnexpectedMessage;
        }
    }
    // A profile naming a built-in mode is fine.
    _ = try testCfg(A, "[profiles.p]\nlifecycle = \"resident\"\n");
}

test "lifecycle: record round-trips" {
    const p: Policy = .{ .name = "nightly", .mode = .scheduled, .idle_timeout_ms = 5000, .auto_resume = false, .eviction = .graceful, .grace_ms = 2000, .schedule = "@every 30s", .created_ms = 1_700_000_000_000 };
    const blob = try encode(t.allocator, p);
    defer t.allocator.free(blob);
    const d = decode(blob).?;
    try t.expectEqualStrings("nightly", d.name);
    try t.expectEqual(Mode.scheduled, d.mode);
    try t.expectEqual(@as(?bool, false), d.auto_resume);
    try t.expectEqual(@as(u64, 2000), d.grace_ms);
    try t.expectEqualStrings("@every 30s", d.schedule);
    try t.expectEqual(p.created_ms, d.created_ms);
    try t.expect(decode("pelican_lifecycle=2\nmode=reactive\n") == null);
    try t.expect(decode("pelican_lifecycle=1\nmode=scheduled\n") == null);
    try t.expect(decode("garbage") == null);
}

test "lifecycle: auto_resume per mode" {
    const base: Policy = .{ .name = "x", .mode = .persistent };
    var p = base;
    try t.expect(!p.autoResume(false));
    try t.expect(p.autoResume(true));
    p.mode = .reactive;
    try t.expect(p.autoResume(false));
    p.auto_resume = false;
    try t.expect(!p.autoResume(true));
    p.mode = .manual;
    p.auto_resume = true;
    try t.expect(!p.autoResume(true));
}

test "schedule: @every keeps its grid across restarts" {
    const s = try Schedule.parse("@every 30s");
    try t.expectEqual(@as(i64, 1030_000), s.next(1000_000, 1000_000).?);
    try t.expectEqual(@as(i64, 1060_000), s.next(1000_000, 1030_000).?);
    try t.expectEqual(@as(i64, 1090_000), s.next(1000_000, 1075_123).?);
    try t.expectError(error.BadSchedule, Schedule.parse("@every 10ms"));
    try t.expectError(error.BadSchedule, Schedule.parse("@every"));
}

test "schedule: cron next match (UTC)" {
    // 2026-12-01T10:17:00Z = 1796120220000 (a Tuesday).
    const now: i64 = 1796120220000;
    const every5 = try Schedule.parse("*/5 * * * *");
    try t.expectEqual(now + 3 * 60_000, every5.next(0, now).?);
    const at3 = try Schedule.parse("0 3 * * *");
    // Next 03:00 is 2026-12-02T03:00Z.
    try t.expectEqual(@as(i64, 1796180400000), at3.next(0, now).?);
    // Sundays at 00:30 (dow 0 and 7 both Sunday): 2026-12-06T00:30Z.
    const sun = try Schedule.parse("30 0 * * 7");
    try t.expectEqual(@as(i64, 1796517000000), sun.next(0, now).?);
    // 1st of January at noon: 2027-01-01T12:00Z.
    const ny = try Schedule.parse("0 12 1 1 *");
    try t.expectEqual(@as(i64, 1798804800000), ny.next(0, now).?);
    try t.expectError(error.BadSchedule, Schedule.parse("* * * *"));
    try t.expectError(error.BadSchedule, Schedule.parse("* 24 * * *"));
    try t.expectError(error.BadSchedule, Schedule.parse("*/0 * * * *"));
    try t.expectError(error.BadSchedule, Schedule.parse("5-1 * * * *"));
}

test "lifecycle: annotate writes the governor fields per mode" {
    var gi: governor.Instance = .{ .id = "x" };
    applyTo(&gi, .{ .name = "r", .mode = .resident });
    try t.expect(gi.pinned and !gi.park and !gi.idle_evict and gi.tier == 3);
    gi = .{ .id = "x" };
    applyTo(&gi, .{ .name = "p", .mode = .persistent, .idle_timeout_ms = 7000 });
    try t.expect(!gi.pinned and gi.park and gi.idle_evict);
    try t.expectEqual(@as(u64, 7000), gi.idle_timeout_ms);
    gi = .{ .id = "x" };
    applyTo(&gi, .{ .name = "p", .mode = .persistent, .eviction = .graceful });
    try t.expect(gi.park and !gi.idle_evict);
    for ([_]Mode{ .ephemeral, .reactive, .scheduled, .manual }) |md| {
        gi = .{ .id = "x" };
        applyTo(&gi, .{ .name = "m", .mode = md });
        try t.expect(!gi.pinned and !gi.park and !gi.idle_evict);
    }
}

test "p6-fix: a scheduled lifecycle can carry a turn prompt" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const c = try testCfg(ar.allocator(),
        \\[lifecycle.nightly]
        \\mode = "scheduled"
        \\schedule = "@every 1h"
        \\turn = "summarise yesterday's changes"
        \\
    );
    try t.expectEqualStrings("summarise yesterday's changes", c.lifecycles[0].turn);
    try t.expect((try problem(ar.allocator(), &c)) == null);
}
