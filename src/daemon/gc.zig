//! Disk GC of agent session state (card c4-gc, v0.4).
//!
//! A long-running agent instance grows without bound: every session the CLI
//! ran leaves its transcript in the agent home (claude:
//! `.claude/projects/<cwd-key>/<id>.jsonl`, codex:
//! `.codex/sessions/<Y>/<M>/<D>/rollout-<time>-<id>.jsonl`), and the CLI
//! resumes from exactly those files. This module deletes the ones nothing
//! will resume, per instance, daemon-side:
//!
//!  1. a transcript of a session that was closed (`session close` leaves a
//!     `sessions/<name>.closed` note with its harness id) and older than
//!     `closed_session_keep_days` goes;
//!  2. a transcript of no live session older than `transcript_keep_days`
//!     goes;
//!  3. still above `transcript_max_bytes_per_instance`: the oldest
//!     non-live ones go until under it.
//!
//! Never deleted: the transcript of a live session (any `sessions/*.json`
//! names its harness id; a resume needs it), anything modified in the last
//! `grace_s`, the workspace, anything that is not a plain `*.jsonl`. Files
//! are only ever deleted whole: a gzipped transcript could not be resumed,
//! so there is no compaction. An instance with a running turn is skipped.
//!
//! The walk goes by fds (openat NOFOLLOW|DIRECTORY, statx NOFOLLOW): a
//! symlink is never followed, and only regular files with one link owned by
//! the instance uid are candidates (the instance controls this tree). Each
//! removal reopens the parent beneath the home (RESOLVE_NO_SYMLINKS), checks
//! the file again and unlinks by name.
//!
//! The governor tick runs a pass every `[gc] interval`, a few instances per
//! tick under an entry budget; `pelican gc` runs the same code on demand.
const std = @import("std");
const linux = std.os.linux;
const config = @import("../config/root.zig");
const fsx = @import("fsx.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const session_mod = @import("session.zig");
const turn_mod = @import("turn.zig");
const be = @import("backend.zig");
const Modules = modules.Modules;

/// Never remove a file modified this recently: a turn that just ended may
/// not have recorded its session id yet.
pub const grace_s: i64 = 300;
/// Directory entries one instance's walk reads at most (a bigger tree is
/// cut off: the byte cap is then not enforced, the age rules are).
pub const max_entries_run: u32 = 200_000;
/// Entries the periodic pass reads per governor tick over all instances.
pub const entries_per_tick: u32 = 20_000;
/// Closed-session notes read per instance.
const max_closed: usize = 256;
const day_s: i64 = 86_400;
/// Removed paths a report lists (the totals are exact).
pub const max_listed: usize = 64;

pub const closed_ext = ".closed";

pub const Kind = enum { claude, codex };

/// One candidate transcript.
pub const File = struct {
    /// Path beneath the agent home.
    rel: []const u8,
    /// Its file name (`<id>.jsonl`, `rollout-<time>-<id>.jsonl`).
    name: []const u8,
    kind: Kind,
    size: u64,
    /// Modification time, seconds.
    mtime: i64,
};

pub const Policy = struct {
    keep_days: u32 = 30,
    max_bytes: u64 = 256 * 1024 * 1024,
    closed_days: u32 = 7,

    pub fn fromConfig(c: config.Gc) Policy {
        return .{ .keep_days = c.transcript_keep_days, .max_bytes = c.transcript_max_bytes_per_instance, .closed_days = c.closed_session_keep_days };
    }
};

pub const Reason = enum {
    closed,
    old,
    cap,

    pub fn text(r: Reason) []const u8 {
        return switch (r) {
            .closed => "closed session past closed_session_keep_days",
            .old => "no live session, past transcript_keep_days",
            .cap => "over transcript_max_bytes_per_instance (oldest first)",
        };
    }
};

pub const Pick = struct { idx: usize, reason: Reason };

/// Whether transcript `name` of `kind` belongs to harness session `id`.
pub fn belongs(kind: Kind, name: []const u8, id: []const u8) bool {
    if (id.len == 0 or !std.mem.endsWith(u8, name, ".jsonl")) return false;
    const stem = name[0 .. name.len - ".jsonl".len];
    return switch (kind) {
        .claude => std.mem.eql(u8, stem, id),
        .codex => stem.len > id.len and std.mem.endsWith(u8, stem, id) and stem[stem.len - id.len - 1] == '-',
    };
}

fn matchesAny(f: File, ids: []const []const u8) bool {
    for (ids) |id| if (belongs(f.kind, f.name, id)) return true;
    return false;
}

fn olderThan(f: File, now_s: i64, secs: i64) bool {
    return now_s - f.mtime >= secs;
}

/// The files to remove, in file order. `apply_cap` is false when the walk
/// was cut off (the total is then unknown). Pure.
pub fn select(a: std.mem.Allocator, files: []const File, live: []const []const u8, closed: []const []const u8, p: Policy, now_s: i64, apply_cap: bool) error{OutOfMemory}![]Pick {
    const n = files.len;
    const is_live = try a.alloc(bool, n);
    const reason = try a.alloc(?Reason, n);
    var total: u64 = 0;
    for (files, 0..) |f, i| {
        is_live[i] = matchesAny(f, live);
        reason[i] = null;
        total +|= f.size;
        if (is_live[i] or !olderThan(f, now_s, grace_s)) continue;
        if (matchesAny(f, closed) and olderThan(f, now_s, @as(i64, p.closed_days) * day_s)) {
            reason[i] = .closed;
        } else if (olderThan(f, now_s, @as(i64, p.keep_days) * day_s)) {
            reason[i] = .old;
        }
        if (reason[i] != null) total -|= f.size;
    }
    if (apply_cap and p.max_bytes > 0 and total > p.max_bytes) {
        // Oldest non-live first; ties by path so the order is stable.
        var idx: std.ArrayList(usize) = .empty;
        for (files, 0..) |f, i| {
            if (!is_live[i] and reason[i] == null and olderThan(f, now_s, grace_s)) try idx.append(a, i);
        }
        const Ctx = struct {
            files: []const File,
            fn lt(c: @This(), x: usize, y: usize) bool {
                const fx = c.files[x];
                const fy = c.files[y];
                if (fx.mtime != fy.mtime) return fx.mtime < fy.mtime;
                return std.mem.order(u8, fx.rel, fy.rel) == .lt;
            }
        };
        std.mem.sort(usize, idx.items, Ctx{ .files = files }, Ctx.lt);
        for (idx.items) |i| {
            if (total <= p.max_bytes) break;
            reason[i] = .cap;
            total -|= files[i].size;
        }
    }
    var out: std.ArrayList(Pick) = .empty;
    for (reason, 0..) |r, i| if (r) |rr| try out.append(a, .{ .idx = i, .reason = rr });
    return out.items;
}

// ------------------------------------------------------------------ fs walk

const Meta = struct { reg: bool, uid: u32, nlink: u32, size: u64, mtime: i64 };

fn statNoFollow(dfd: i32, name: [*:0]const u8) ?Meta {
    var x: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .MODE = true, .NLINK = true, .UID = true, .SIZE = true, .MTIME = true };
    const rc = linux.statx(dfd, name, linux.AT.SYMLINK_NOFOLLOW, mask, &x);
    if (linux.errno(rc) != .SUCCESS) return null;
    return .{ .reg = x.mode & linux.S.IFMT == linux.S.IFREG, .uid = x.uid, .nlink = x.nlink, .size = x.size, .mtime = x.mtime.sec };
}

/// A subdirectory of `dfd` (never a symlink); null = not one.
fn openSub(dfd: i32, name: [*:0]const u8) ?i32 {
    const r = linux.openat(dfd, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    return @intCast(r);
}

/// The names in `dfd` except . and .., at most `budget` (counted down);
/// `cut` is set when the directory held more.
fn readNames(a: std.mem.Allocator, dfd: i32, budget: *u32, cut: *bool) []const [:0]const u8 {
    var out: std.ArrayList([:0]const u8) = .empty;
    var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
    while (true) {
        const n = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) {
            cut.* = true;
            break;
        }
        if (n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const ent: *align(1) const linux.dirent64 = @ptrCast(&buf[off]);
            const nm = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
            off += ent.reclen;
            if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) continue;
            if (budget.* == 0) {
                cut.* = true;
                return out.items;
            }
            budget.* -= 1;
            out.append(a, a.dupeZ(u8, nm) catch continue) catch continue;
        }
    }
    return out.items;
}

pub const Scan = struct {
    files: []File,
    /// Directory entries read.
    entries: u32,
    /// The walk stopped at the entry limit: the totals are partial.
    cut: bool,
    /// Candidates skipped for the wrong owner, a hard link or a type.
    foreign: u32,
};

const Walk = struct {
    a: std.mem.Allocator,
    uid: u32,
    budget: u32,
    cut: bool = false,
    foreign: u32 = 0,
    files: std.ArrayList(File) = .empty,

    /// Collect `*.jsonl` (codex: `rollout-*.jsonl`) regular files of the
    /// directory `depth` levels down, descending into real subdirectories.
    fn dir(w: *Walk, dfd: i32, rel: []const u8, kind: Kind, depth: u8) void {
        const names = readNames(w.a, dfd, &w.budget, &w.cut);
        for (names) |nm| {
            const isj = depth == 0 and std.mem.endsWith(u8, nm, ".jsonl") and (kind == .claude or std.mem.startsWith(u8, nm, "rollout-"));
            if (isj) {
                const st = statNoFollow(dfd, nm.ptr) orelse continue;
                if (!st.reg or st.uid != w.uid or st.nlink != 1) {
                    w.foreign += 1;
                    continue;
                }
                const path = std.fmt.allocPrint(w.a, "{s}/{s}", .{ rel, nm }) catch continue;
                w.files.append(w.a, .{ .rel = path, .name = path[rel.len + 1 ..], .kind = kind, .size = st.size, .mtime = st.mtime }) catch continue;
            } else if (depth > 0) {
                const sub = openSub(dfd, nm.ptr) orelse continue;
                defer fsx.closeFd(sub);
                const path = std.fmt.allocPrint(w.a, "{s}/{s}", .{ rel, nm }) catch continue;
                w.dir(sub, path, kind, depth - 1);
            }
        }
    }
};

/// The transcripts under agent home `home_fd` that `uid` owns. claude's are
/// two levels down (projects/<key>), codex's four (sessions/Y/M/D).
pub fn scan(a: std.mem.Allocator, home_fd: i32, uid: u32, max_entries: u32) Scan {
    var w: Walk = .{ .a = a, .uid = uid, .budget = max_entries };
    if (openSubPath(home_fd, ".claude/projects")) |fd| {
        defer fsx.closeFd(fd);
        w.dir(fd, ".claude/projects", .claude, 1);
    }
    if (openSubPath(home_fd, ".codex/sessions")) |fd| {
        defer fsx.closeFd(fd);
        w.dir(fd, ".codex/sessions", .codex, 3);
    }
    return .{ .files = w.files.items, .entries = max_entries - w.budget, .cut = w.cut, .foreign = w.foreign };
}

/// `rel` beneath `dfd`, no symlink on the way.
fn openSubPath(dfd: i32, rel: []const u8) ?i32 {
    var b: [512]u8 = undefined;
    const z = std.fmt.bufPrintZ(&b, "{s}", .{rel}) catch return null;
    const r = fsx.openat2(dfd, z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    return @intCast(r);
}

pub const Removal = enum { removed, gone, changed, failed };

/// Delete `f` if it is still the file the scan saw: a regular file with one
/// link owned by `uid`, same size and mtime. The parent is reopened
/// beneath the home with no symlink allowed.
pub fn removeFile(home_fd: i32, f: File, uid: u32) Removal {
    const slash = std.mem.lastIndexOfScalar(u8, f.rel, '/') orelse return .failed;
    const parent = openSubPath(home_fd, f.rel[0..slash]) orelse return .gone;
    defer fsx.closeFd(parent);
    var b: [256]u8 = undefined;
    const nz = std.fmt.bufPrintZ(&b, "{s}", .{f.rel[slash + 1 ..]}) catch return .failed;
    const st = statNoFollow(parent, nz.ptr) orelse return .gone;
    if (!st.reg or st.uid != uid or st.nlink != 1 or st.size != f.size or st.mtime != f.mtime) return .changed;
    const rc = linux.unlinkat(parent, nz.ptr, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => .removed,
        .NOENT => .gone,
        else => .failed,
    };
}

pub const Removed = struct { path: []const u8, bytes: u64, reason: Reason };

/// What one instance's sweep did (or would do).
pub const Report = struct {
    files: u64 = 0,
    bytes: u64 = 0,
    /// Live-session transcripts found (kept).
    live: u32 = 0,
    /// Transcripts found and their bytes (before removal).
    seen: u32 = 0,
    seen_bytes: u64 = 0,
    entries: u32 = 0,
    cut: bool = false,
    foreign: u32 = 0,
    /// Removals that failed or found the file changed.
    failed: u32 = 0,
    removed: []const Removed = &.{},
};

/// Select and (unless `dry_run`) delete under one agent home.
pub fn sweep(a: std.mem.Allocator, home_fd: i32, uid: u32, live: []const []const u8, closed: []const []const u8, p: Policy, now_s: i64, dry_run: bool, max_entries: u32) error{OutOfMemory}!Report {
    const sc = scan(a, home_fd, uid, max_entries);
    var r: Report = .{ .entries = sc.entries, .cut = sc.cut, .foreign = sc.foreign, .seen = @intCast(sc.files.len) };
    for (sc.files) |f| {
        r.seen_bytes +|= f.size;
        if (matchesAny(f, live)) r.live += 1;
    }
    const picks = try select(a, sc.files, live, closed, p, now_s, !sc.cut);
    var listed: std.ArrayList(Removed) = .empty;
    for (picks) |pk| {
        const f = sc.files[pk.idx];
        if (!dry_run) switch (removeFile(home_fd, f, uid)) {
            .removed => {},
            .gone => continue,
            .changed, .failed => {
                r.failed += 1;
                continue;
            },
        };
        r.files += 1;
        r.bytes +|= f.size;
        if (listed.items.len < max_listed) try listed.append(a, .{ .path = f.rel, .bytes = f.size, .reason = pk.reason });
    }
    r.removed = listed.items;
    return r;
}

// ------------------------------------------------------- closed-session notes

/// A harness id as the CLIs write them: uuid-like. Anything else is not
/// recorded (and so never matched).
pub fn validId(id: []const u8) bool {
    if (id.len == 0 or id.len > 128) return false;
    for (id) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_', '.' => {},
        else => return false,
    };
    return true;
}

/// `session close`: remember the session's harness id so its transcript is
/// recognised as a closed session's. Best effort.
pub fn noteClosed(m: *Modules, inst: []const u8, session: []const u8, harness_id: ?[]const u8) void {
    const id = harness_id orelse return;
    if (!validId(id) or !session_mod.validName(session)) return;
    var tb: [200]u8 = undefined;
    var fb: [200]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/sessions/{s}{s}.tmp", .{ inst, session, closed_ext }) catch return;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/sessions/{s}{s}", .{ inst, session, closed_ext }) catch return;
    turn_mod.writeFileAtomic(m, tmp, fin, id) catch {};
}

/// The harness ids of closed sessions noted in `sessions/` (`dfd`), and the
/// notes older than `drop_after_s` (to delete).
fn readClosed(a: std.mem.Allocator, sdir: i32, now_s: i64, drop_after_s: i64, stale: *std.ArrayList([:0]const u8)) []const []const u8 {
    var budget: u32 = 4096;
    var cut = false;
    var ids: std.ArrayList([]const u8) = .empty;
    for (readNames(a, sdir, &budget, &cut)) |nm| {
        if (!std.mem.endsWith(u8, nm, closed_ext)) continue;
        const st = statNoFollow(sdir, nm.ptr) orelse continue;
        if (!st.reg) continue;
        if (now_s - st.mtime >= drop_after_s) {
            stale.append(a, nm) catch {};
            continue;
        }
        if (ids.items.len >= max_closed) continue;
        const r = linux.openat(sdir, nm.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) continue;
        const fd: i32 = @intCast(r);
        defer fsx.closeFd(fd);
        var b: [160]u8 = undefined;
        const n = linux.read(fd, &b, b.len);
        if (linux.errno(n) != .SUCCESS or n == 0 or !validId(b[0..n])) continue;
        ids.append(a, a.dupe(u8, b[0..n]) catch continue) catch {};
    }
    return ids.items;
}

// ------------------------------------------------------------------ daemon

/// The last run, for `status` and the metrics.
pub const Last = struct {
    /// Wall ms the run ended; 0 = none yet.
    at_ms: i64 = 0,
    instances: u32 = 0,
    files: u64 = 0,
    bytes: u64 = 0,
    dry_run: bool = false,
    /// "periodic" or "pelican gc".
    by: []const u8 = "",
};

pub const Pass = struct {
    names: []const []u8,
    cursor: usize = 0,
    files: u64 = 0,
    bytes: u64 = 0,
    started_ms: i64,
};

pub const State = struct {
    /// Wall ms the next periodic pass starts; 0 = not set yet.
    next_ms: i64 = 0,
    pass: ?Pass = null,
    last: Last = .{},
    runs: u64 = 0,
    files_total: u64 = 0,
    bytes_total: u64 = 0,

    pub fn deinit(s: *State, gpa: std.mem.Allocator) void {
        s.dropPass(gpa);
    }

    fn dropPass(s: *State, gpa: std.mem.Allocator) void {
        if (s.pass) |p| {
            for (p.names) |n| gpa.free(n);
            gpa.free(p.names);
        }
        s.pass = null;
    }
};

/// First pass this long after the daemon starts (not at boot).
const first_delay_ms: i64 = 60_000;

/// What one instance's run found; `skipped` says why nothing was looked at.
pub const InstOut = struct { report: Report = .{}, skipped: []const u8 = "" };

/// Sweep instance `name`. Counts nothing: the callers add the totals.
fn runInstance(m: *Modules, a: std.mem.Allocator, name: []const u8, dry_run: bool, max_entries: u32) InstOut {
    const meta = m.st.get(name) catch return .{ .skipped = "no such instance" };
    if (meta.state == .destroyed) return .{ .skipped = "destroyed" };
    // A live Claude records no session id here, so nothing says which
    // transcript can still be resumed: a peck's are all kept.
    if (@import("net.zig").isPeck(m, name)) return .{ .skipped = "a peck keeps its conversations" };
    if (m.turns.map.contains(name) or !std.mem.eql(u8, turn_mod.turnState(m, name), "idle"))
        return .{ .skipped = "a turn is running" };
    // Live sessions: every record must be readable, else the live set is
    // unknown and nothing is removed.
    var live: std.ArrayList([]const u8) = .empty;
    for (session_mod.list(m, a, name)) |sn| {
        const sm = session_mod.read(m, a, name, sn) orelse return .{ .skipped = "a session record is unreadable" };
        if (sm.session) |id| live.append(a, id) catch return .{ .skipped = "out of memory" };
    }
    const ids = m.instanceIds(name) catch return .{ .skipped = "the instance's uid is unknown" };
    const home = openHome(m, name) orelse return .{ .skipped = "no agent home" };
    defer fsx.closeFd(home);
    const now_s = @divTrunc(loop_mod.wallMs(), 1000);
    const p = Policy.fromConfig(m.cfg.gc);
    // Closed-session notes: read, and the ones past every rule dropped.
    var closed: []const []const u8 = &.{};
    var stale: std.ArrayList([:0]const u8) = .empty;
    const sdir = openSubPath(m.data_fd, instSessionsRel(a, name) orelse "");
    if (sdir) |sd| {
        defer fsx.closeFd(sd);
        const keep_s = @as(i64, @max(p.keep_days, p.closed_days)) * day_s;
        closed = readClosed(a, sd, now_s, keep_s, &stale);
        if (!dry_run) for (stale.items) |nm| {
            _ = linux.unlinkat(sd, nm.ptr, 0);
        };
    }
    const r = sweep(a, home, ids.uid, live.items, closed, p, now_s, dry_run, max_entries) catch return .{ .skipped = "out of memory" };
    if (!dry_run and r.files > 0) m.stor.markDirty(name);
    return .{ .report = r };
}

fn instSessionsRel(a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    return std.fmt.allocPrintSentinel(a, "instances/{s}/sessions", .{name}, 0) catch null;
}

/// The agent home beneath the data dir, no symlink on the way.
fn openHome(m: *Modules, name: []const u8) ?i32 {
    var b: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&b, "instances/{s}/agent", .{name}) catch return null;
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    return @intCast(r);
}

fn note(m: *Modules, name: []const u8, o: InstOut, dry_run: bool) void {
    if (o.report.files > 0 or o.report.failed > 0)
        m.say("gc: {s}: {s} {d} transcript file(s), {d} bytes{s}", .{ name, if (dry_run) "would remove" else "removed", o.report.files, o.report.bytes, if (o.report.failed > 0) " (some could not be removed)" else "" });
}

fn finish(m: *Modules, files: u64, bytes: u64, instances: u32, dry_run: bool, by: []const u8) void {
    const s = &m.gc;
    s.last = .{ .at_ms = loop_mod.wallMs(), .instances = instances, .files = files, .bytes = bytes, .dry_run = dry_run, .by = by };
    if (!dry_run) {
        s.runs += 1;
        s.files_total +|= files;
        s.bytes_total +|= bytes;
    }
}

/// Governor tick: start a pass when due, and work through a few instances.
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    const s = &m.gc;
    if (!m.cfg.gc.enabled) {
        s.dropPass(m.gpa);
        s.next_ms = 0;
        return;
    }
    const now = loop_mod.wallMs();
    if (s.pass == null) {
        const interval: i64 = @intCast(@min(m.cfg.gc.interval_ms, 1 << 40));
        // First run soon after start (not at boot); a shorter interval
        // after a reload applies at once.
        if (s.next_ms == 0) s.next_ms = now + @min(first_delay_ms, interval);
        s.next_ms = @min(s.next_ms, now + interval);
        if (now < s.next_ms) return;
        s.next_ms = now + interval;
        const ids = m.st.reg.list(a) catch return;
        const names = m.gpa.alloc([]u8, ids.len) catch return;
        var n: usize = 0;
        for (ids) |id| {
            names[n] = m.gpa.dupe(u8, id) catch continue;
            n += 1;
        }
        if (n < names.len) {
            const shrunk = m.gpa.realloc(names, n) catch names[0..n];
            s.pass = .{ .names = shrunk, .started_ms = now };
        } else s.pass = .{ .names = names, .started_ms = now };
    }
    const p = &s.pass.?;
    var budget: u32 = entries_per_tick;
    while (p.cursor < p.names.len and budget > 0) {
        const name = p.names[p.cursor];
        p.cursor += 1;
        const o = runInstance(m, a, name, false, @min(budget, max_entries_run));
        budget -|= @max(o.report.entries, 1);
        p.files += o.report.files;
        p.bytes += o.report.bytes;
        note(m, name, o, false);
    }
    if (p.cursor >= p.names.len) {
        finish(m, p.files, p.bytes, @intCast(p.names.len), false, "periodic");
        s.dropPass(m.gpa);
    }
}

/// `gc` request: sweep `names` now. `dry_run` removes nothing.
pub fn runNow(m: *Modules, a: std.mem.Allocator, req: be.GcRequest) be.Outcome(be.GcResult) {
    const R = be.GcResult;
    var rows: std.ArrayList(be.GcInstance) = .empty;
    var files: u64 = 0;
    var bytes: u64 = 0;
    for (req.instances) |name| {
        _ = m.st.get(name) catch |e| return be.lookupError(R, a, name, e);
    }
    for (req.instances) |name| {
        const o = runInstance(m, a, name, req.dry_run, max_entries_run);
        note(m, name, o, req.dry_run);
        files += o.report.files;
        bytes += o.report.bytes;
        var removed: std.ArrayList(be.GcRemoved) = .empty;
        for (o.report.removed) |x| removed.append(a, .{ .path = x.path, .bytes = x.bytes, .reason = x.reason.text() }) catch {};
        rows.append(a, .{
            .instance = name,
            .files = o.report.files,
            .bytes = o.report.bytes,
            .live = o.report.live,
            .seen = o.report.seen,
            .seen_bytes = o.report.seen_bytes,
            .skipped = o.skipped,
            .truncated = o.report.cut,
            .failed = o.report.failed,
            .removed = removed.items,
        }) catch {};
    }
    finish(m, files, bytes, @intCast(rows.items.len), req.dry_run, "pelican gc");
    return .{ .ok = .{ .dry_run = req.dry_run, .instances = rows.items, .files = files, .bytes = bytes } };
}

/// The `gc: ...` status line.
pub fn statusLine(m: *Modules, a: std.mem.Allocator) []const u8 {
    const s = &m.gc;
    const c = m.cfg.gc;
    const head = if (c.enabled) std.fmt.allocPrint(a, "gc: every {d}s", .{c.interval_ms / 1000}) catch "gc" else "gc: periodic run off";
    if (s.last.at_ms == 0) return std.fmt.allocPrint(a, "{s}; no run yet", .{head}) catch head;
    const ago = @max(0, loop_mod.wallMs() - s.last.at_ms) / 1000;
    return std.fmt.allocPrint(a, "{s}; last run {d}s ago ({s}{s}): {d} file(s), {d} bytes {s} over {d} instance(s); total freed {d} bytes in {d} file(s)", .{
        head,                                         ago,
        s.last.by,                                    if (s.last.dry_run) ", dry run" else "",
        s.last.files,                                 s.last.bytes,
        if (s.last.dry_run) "would be freed" else "freed", s.last.instances,
        s.bytes_total,                                s.files_total,
    }) catch head;
}

// -------------------------------------------------------------------- tests

const testing = std.testing;

fn mk(rel: []const u8, name: []const u8, kind: Kind, size: u64, age_days: i64, now: i64) File {
    return .{ .rel = rel, .name = name, .kind = kind, .size = size, .mtime = now - age_days * day_s };
}

fn reasonFor(picks: []const Pick, idx: usize) ?Reason {
    for (picks) |p| if (p.idx == idx) return p.reason;
    return null;
}

test "belongs: claude by file name, codex by trailing id" {
    try testing.expect(belongs(.claude, "abc-123.jsonl", "abc-123"));
    try testing.expect(!belongs(.claude, "xabc-123.jsonl", "abc-123"));
    try testing.expect(!belongs(.claude, "abc-123.json", "abc-123"));
    try testing.expect(belongs(.codex, "rollout-2026-12-01T10-00-00-abc-123.jsonl", "abc-123"));
    try testing.expect(!belongs(.codex, "rollout-2026-12-01T10-00-00-zabc-123.jsonl", "abc-123"));
    try testing.expect(!belongs(.codex, "abc-123.jsonl", "abc-123"));
    try testing.expect(!belongs(.claude, "a.jsonl", ""));
}

test "select: a live session's transcript is kept however old or big" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    const files = [_]File{
        mk(".claude/projects/k/live-1.jsonl", "live-1.jsonl", .claude, 900, 400, now),
        mk(".claude/projects/k/dead-1.jsonl", "dead-1.jsonl", .claude, 100, 400, now),
    };
    const live = [_][]const u8{"live-1"};
    // Cap 10 bytes: only the non-live one can go.
    const p = try select(a, &files, &live, &.{}, .{ .keep_days = 30, .max_bytes = 10, .closed_days = 7 }, now, true);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqual(@as(usize, 1), p[0].idx);
    try testing.expectEqual(Reason.old, p[0].reason);
}

test "select: closed sessions follow closed_session_keep_days, others transcript_keep_days" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    const files = [_]File{
        mk("c/closed-old.jsonl", "closed-old.jsonl", .claude, 10, 8, now), // closed, 8 d > 7 d
        mk("c/closed-new.jsonl", "closed-new.jsonl", .claude, 10, 3, now), // closed, 3 d: kept
        mk("c/orphan-mid.jsonl", "orphan-mid.jsonl", .claude, 10, 20, now), // not closed, 20 d < 30 d: kept
        mk("c/orphan-old.jsonl", "orphan-old.jsonl", .claude, 10, 31, now), // 31 d > 30 d
        mk("c/closed-ancient.jsonl", "closed-ancient.jsonl", .claude, 10, 90, now),
        mk("c/fresh.jsonl", "fresh.jsonl", .claude, 10, 0, now),
    };
    const closed = [_][]const u8{ "closed-old", "closed-new", "closed-ancient" };
    const p = try select(a, &files, &.{}, &closed, .{ .keep_days = 30, .max_bytes = 0, .closed_days = 7 }, now, true);
    try testing.expectEqual(Reason.closed, reasonFor(p, 0).?);
    try testing.expect(reasonFor(p, 1) == null);
    try testing.expect(reasonFor(p, 2) == null);
    try testing.expectEqual(Reason.old, reasonFor(p, 3).?);
    try testing.expectEqual(Reason.closed, reasonFor(p, 4).?);
    try testing.expect(reasonFor(p, 5) == null);
}

test "select: the byte cap removes the oldest non-live first and stops once under" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    const files = [_]File{
        mk("c/live.jsonl", "live.jsonl", .claude, 400, 1, now),
        mk("c/a.jsonl", "a.jsonl", .claude, 300, 5, now), // newest non-live
        mk("c/b.jsonl", "b.jsonl", .claude, 300, 20, now),
        mk("c/c.jsonl", "c.jsonl", .claude, 300, 25, now), // oldest
    };
    const live = [_][]const u8{"live"};
    // total 1300, cap 800: c (-300 -> 1000), b (-300 -> 700): stop; a stays.
    const p = try select(a, &files, &live, &.{}, .{ .keep_days = 30, .max_bytes = 800, .closed_days = 7 }, now, true);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqual(Reason.cap, reasonFor(p, 3).?);
    try testing.expectEqual(Reason.cap, reasonFor(p, 2).?);
    try testing.expect(reasonFor(p, 1) == null);
    try testing.expect(reasonFor(p, 0) == null);
    // A cut-off walk does not know the total: no cap removals.
    const q = try select(a, &files, &live, &.{}, .{ .keep_days = 30, .max_bytes = 800, .closed_days = 7 }, now, false);
    try testing.expectEqual(@as(usize, 0), q.len);
    // Age removals count toward the cap: old ones leave first.
    const files2 = [_]File{
        mk("c/live.jsonl", "live.jsonl", .claude, 400, 1, now),
        mk("c/old.jsonl", "old.jsonl", .claude, 500, 40, now),
        mk("c/new.jsonl", "new.jsonl", .claude, 300, 2, now),
    };
    const r = try select(a, &files2, &live, &.{}, .{ .keep_days = 30, .max_bytes = 800, .closed_days = 7 }, now, true);
    try testing.expectEqual(@as(usize, 1), r.len);
    try testing.expectEqual(Reason.old, r[0].reason);
}

test "select: files inside the grace window are never picked" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    var f = mk("c/x.jsonl", "x.jsonl", .claude, 1000, 0, now);
    f.mtime = now - 60;
    const files = [_]File{f};
    const p = try select(a, &files, &.{}, &.{"x"}, .{ .keep_days = 0, .max_bytes = 1, .closed_days = 0 }, now, true);
    try testing.expectEqual(@as(usize, 0), p.len);
}

// -- on a real directory tree --

fn setMtime(dir: std.Io.Dir, rel: [:0]const u8, now: i64, age_days: i64) !void {
    const ts = [2]linux.timespec{
        .{ .sec = now - age_days * day_s, .nsec = 0 },
        .{ .sec = now - age_days * day_s, .nsec = 0 },
    };
    const rc = linux.utimensat(dir.handle, rel.ptr, &ts, 0);
    if (linux.errno(rc) != .SUCCESS) return error.UtimeFailed;
}

fn put(tmp: *testing.TmpDir, rel: []const u8, bytes: usize) !void {
    const io = testing.io;
    if (std.fs.path.dirname(rel)) |d| try tmp.dir.createDirPath(io, d);
    const buf = try testing.allocator.alloc(u8, bytes);
    defer testing.allocator.free(buf);
    @memset(buf, 'x');
    try tmp.dir.writeFile(io, .{ .sub_path = rel, .data = buf });
}

fn exists(tmp: *testing.TmpDir, rel: []const u8) bool {
    tmp.dir.access(testing.io, rel, .{}) catch return false;
    return true;
}

fn tree(tmp: *testing.TmpDir, now: i64) !void {
    try put(tmp, ".claude/projects/-w/live-1.jsonl", 100);
    try put(tmp, ".claude/projects/-w/closed-1.jsonl", 100);
    try put(tmp, ".claude/projects/-w/orphan-1.jsonl", 100);
    try put(tmp, ".claude/projects/-w/recent-1.jsonl", 100);
    try put(tmp, ".claude/projects/-w/notes.txt", 100);
    try put(tmp, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-live.jsonl", 100);
    try put(tmp, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-dead.jsonl", 100);
    try setMtime(tmp.dir, ".claude/projects/-w/live-1.jsonl", now, 100);
    try setMtime(tmp.dir, ".claude/projects/-w/closed-1.jsonl", now, 10);
    try setMtime(tmp.dir, ".claude/projects/-w/orphan-1.jsonl", now, 45);
    try setMtime(tmp.dir, ".claude/projects/-w/recent-1.jsonl", now, 2);
    try setMtime(tmp.dir, ".claude/projects/-w/notes.txt", now, 400);
    try setMtime(tmp.dir, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-live.jsonl", now, 90);
    try setMtime(tmp.dir, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-dead.jsonl", now, 90);
}

test "sweep: dry run removes nothing; a real run removes exactly the selected files" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    try tree(&tmp, now);
    const uid = linux.geteuid();
    const live = [_][]const u8{ "live-1", "cx-live" };
    const closed = [_][]const u8{"closed-1"};
    const pol: Policy = .{ .keep_days = 30, .max_bytes = 0, .closed_days = 7 };

    const dry = try sweep(a, tmp.dir.handle, uid, &live, &closed, pol, now, true, 1000);
    try testing.expectEqual(@as(u64, 3), dry.files); // closed-1, orphan-1, cx-dead
    try testing.expectEqual(@as(u64, 300), dry.bytes);
    try testing.expectEqual(@as(u32, 2), dry.live);
    try testing.expect(exists(&tmp, ".claude/projects/-w/closed-1.jsonl"));
    try testing.expect(exists(&tmp, ".claude/projects/-w/orphan-1.jsonl"));
    try testing.expect(exists(&tmp, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-dead.jsonl"));

    const real = try sweep(a, tmp.dir.handle, uid, &live, &closed, pol, now, false, 1000);
    try testing.expectEqual(@as(u64, 3), real.files);
    try testing.expectEqual(@as(u64, 300), real.bytes);
    try testing.expect(!exists(&tmp, ".claude/projects/-w/closed-1.jsonl"));
    try testing.expect(!exists(&tmp, ".claude/projects/-w/orphan-1.jsonl"));
    try testing.expect(!exists(&tmp, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-dead.jsonl"));
    // Kept: both live ones however old, the recent one, and a non-transcript.
    try testing.expect(exists(&tmp, ".claude/projects/-w/live-1.jsonl"));
    try testing.expect(exists(&tmp, ".claude/projects/-w/recent-1.jsonl"));
    try testing.expect(exists(&tmp, ".claude/projects/-w/notes.txt"));
    try testing.expect(exists(&tmp, ".codex/sessions/2026/11/01/rollout-2026-11-01T00-00-00-cx-live.jsonl"));
    // Nothing left to do.
    const again = try sweep(a, tmp.dir.handle, uid, &live, &closed, pol, now, false, 1000);
    try testing.expectEqual(@as(u64, 0), again.files);
}

test "sweep: symlinks are never followed and foreign-owned files are skipped" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    // A real old transcript outside the home, and links to it.
    try put(&tmp, "outside/victim.jsonl", 50);
    try setMtime(tmp.dir, "outside/victim.jsonl", now, 400);
    try tmp.dir.createDirPath(testing.io, "home/.claude/projects/-w");
    try tmp.dir.createDirPath(testing.io, "home/.codex");
    var home = try tmp.dir.openDir(testing.io, "home", .{ .iterate = true });
    defer home.close(testing.io);
    // A symlink with a transcript name, a symlinked project dir and a
    // symlinked .codex/sessions: none is followed.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("../../../../outside/victim.jsonl", home.handle, ".claude/projects/-w/link.jsonl")));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("../../outside", home.handle, ".claude/projects/-linked")));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("../../outside", home.handle, ".codex/sessions")));
    try put(&tmp, "home/.claude/projects/-w/own.jsonl", 10);
    try setMtime(home, ".claude/projects/-w/own.jsonl", now, 400);
    try setMtime(tmp.dir, "outside/victim.jsonl", now, 400);

    const uid = linux.geteuid();
    const r = try sweep(a, home.handle, uid, &.{}, &.{}, .{ .keep_days = 30, .max_bytes = 0, .closed_days = 7 }, now, false, 1000);
    try testing.expectEqual(@as(u64, 1), r.files); // only own.jsonl
    try testing.expect(exists(&tmp, "outside/victim.jsonl"));
    try testing.expect(!exists(&tmp, "home/.claude/projects/-w/own.jsonl"));
    // The link itself was not a candidate either.
    var lb: [64]u8 = undefined;
    try testing.expect(linux.errno(linux.readlinkat(home.handle, ".claude/projects/-w/link.jsonl", &lb, lb.len)) == .SUCCESS);

    // Foreign owner: with another uid every file is skipped, none removed.
    try put(&tmp, "home/.claude/projects/-w/theirs.jsonl", 10);
    try setMtime(home, ".claude/projects/-w/theirs.jsonl", now, 400);
    const f = try sweep(a, home.handle, uid +% 1, &.{}, &.{}, .{ .keep_days = 30, .max_bytes = 0, .closed_days = 7 }, now, false, 1000);
    try testing.expectEqual(@as(u64, 0), f.files);
    try testing.expect(f.foreign >= 1);
    try testing.expect(exists(&tmp, "home/.claude/projects/-w/theirs.jsonl"));
}

test "removeFile: a file changed since the scan is left alone" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const now: i64 = 2_000_000_000;
    try put(&tmp, ".claude/projects/-w/a.jsonl", 10);
    try setMtime(tmp.dir, ".claude/projects/-w/a.jsonl", now, 100);
    const f: File = .{ .rel = ".claude/projects/-w/a.jsonl", .name = "a.jsonl", .kind = .claude, .size = 10, .mtime = now - 100 * day_s };
    const uid = linux.geteuid();
    // Grew meanwhile.
    try put(&tmp, ".claude/projects/-w/a.jsonl", 20);
    try testing.expectEqual(Removal.changed, removeFile(tmp.dir.handle, f, uid));
    try testing.expect(exists(&tmp, ".claude/projects/-w/a.jsonl"));
    // Gone meanwhile.
    var g = f;
    g.rel = ".claude/projects/-w/none.jsonl";
    try testing.expectEqual(Removal.gone, removeFile(tmp.dir.handle, g, uid));
}

test "sweep: the entry limit cuts the walk and switches the byte cap off" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const now: i64 = 2_000_000_000;
    try put(&tmp, ".claude/projects/-w/a.jsonl", 100);
    try put(&tmp, ".claude/projects/-w/b.jsonl", 100);
    try put(&tmp, ".claude/projects/-w/c.jsonl", 100);
    for ([_][:0]const u8{ ".claude/projects/-w/a.jsonl", ".claude/projects/-w/b.jsonl", ".claude/projects/-w/c.jsonl" }) |p|
        try setMtime(tmp.dir, p, now, 10);
    const r = try sweep(a, tmp.dir.handle, linux.geteuid(), &.{}, &.{}, .{ .keep_days = 30, .max_bytes = 50, .closed_days = 7 }, now, true, 3);
    try testing.expect(r.cut);
    try testing.expectEqual(@as(u64, 0), r.files);
}

test "gc: a peck's transcripts are never looked at" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try @import("modules.zig").testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer @import("modules.zig").dropTestModules(m);
    try std.testing.expect(m.backend().spawn(a, .{ .name = "peck-gc1" }) == .ok);
    try std.testing.expect(turn_mod.setMarker(m, "peck-gc1", @import("net.zig").peck_file, true));
    try std.testing.expectEqualStrings("a peck keeps its conversations", runInstance(m, a, "peck-gc1", false, 100).skipped);
}
