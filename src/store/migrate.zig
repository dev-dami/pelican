//! d5-migrate: the versioned on-disk format of the data dir.
//!
//! `<data dir>/FORMAT` names the format the dir is in:
//!
//!     # pelican data dir format. Do not edit: see `pelican migrate --check`.
//!     format = 3
//!     written_by = pelican 0.2.0-alpha.1
//!
//! No FORMAT means format 0: a v0.1/v0.2 data dir (or a brand-new one).
//! At start, before anything opens the journal or an instance tree, the
//! daemon calls `run`: it takes `<data dir>/migrate.lock`, reads the format
//! and runs every registered step above it, in order. A step:
//!
//!   1. backs up every file it will rewrite to
//!      `<data dir>/migrate-backup/v<N>-<name>/` (copy, fsync, rename; an
//!      existing backup is never replaced, so a re-run after a crash keeps
//!      the original),
//!   2. stages the new bytes in `<file>.migrate-tmp` and fsyncs them,
//!   3. renames them over the file and fsyncs the directory (atomic swap),
//!   4. and only then FORMAT is rewritten (tmp + fsync + rename + fsync dir)
//!      with the step's version.
//!
//! Every step is idempotent (it looks at what is on disk, not at what it
//! meant to do), so a crash anywhere resumes cleanly: FORMAT still names the
//! old version and the step runs again; a file it already swapped is seen as
//! done, its first backup stays. A FORMAT newer than this binary knows is
//! refused: downgrades are not supported.
//!
//! Backups stay until the next start that comes up with nothing to migrate
//! (the daemon calls `pruneBackups` once it listens), or `pelican migrate
//! --prune`.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const linux = std.os.linux;
const config = @import("../config/root.zig");
const platform = @import("../platform/root.zig");
const fsutil = @import("fsutil.zig");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;

pub const format_file = "FORMAT";
pub const backup_dir = "migrate-backup";
pub const lock_file = "migrate.lock";
const stage_suffix = ".migrate-tmp";
const max_small: usize = 1 << 20;

/// dx-env (ADR 0002 §1, daemon/session.zig) keeps session state in
/// instances/<n>/sessions/. With it the sessions step is part of the
/// format (4); a build without it knows formats up to 3 and refuses a dir
/// a newer one moved on. The flag stays so a branch without dx-env can
/// turn the step off in one place.
pub const sessions_layout_landed = true;

/// Highest format this build writes.
pub fn targetVersion(sessions_layout: bool) u32 {
    return if (sessions_layout) 4 else 3;
}
pub const current_version = targetVersion(sessions_layout_landed);

/// Test hook: stop as a crash would, right after a step staged a file
/// (backup + fsynced tmp, before the swap), or after its swaps (before
/// FORMAT moves on).
/// format_full: the FORMAT write fails with ENOSPC (not a crash).
pub const Point = enum { staged, swapped, format_full };
pub const Crash = struct { step: u32, point: Point };

pub const Options = struct {
    /// pelican.toml to migrate ("" = none: the config step only notes it).
    config_path: []const u8 = "",
    /// Report what would change; write nothing (no lock, no FORMAT).
    dry_run: bool = false,
    sessions_layout: bool = sessions_layout_landed,
    /// Progress and every change, one line each.
    log: ?*Io.Writer = null,
    crash: ?Crash = null,
    /// Goes into FORMAT (`written_by`).
    written_by: []const u8 = "pelican",
};

pub const Report = struct {
    /// Format found (0 = no FORMAT file).
    from: u32 = 0,
    to: u32 = 0,
    steps_run: u32 = 0,
    /// Files rewritten or created (dry run: that would be).
    changes: u32 = 0,
    /// A backup dir from an earlier start exists and this start migrated
    /// nothing: the daemon removes it once it is up.
    prune_after_start: bool = false,
    /// A backup dir exists (after this run).
    backups: bool = false,
    /// Out of space: the steps from the one that hit it on run at the next
    /// start (the daemon starts anyway; every step is idempotent).
    deferred: bool = false,
};

pub const Error = error{ OutOfMemory, NewerFormat, BadFormat, Locked, MigrationFailed, InjectedCrash, NoSpace };

/// Why `run` failed, for the operator. Lives in the caller's arena.
pub const Fail = struct { msg: []const u8 = "" };

const Step = struct {
    to: u32,
    name: []const u8,
    about: []const u8,
    apply: *const fn (*StepCtx) Error!void,
};

/// Registered steps, in order. Each takes the dir from `to - 1` to `to`.
pub const steps = [_]Step{
    .{ .to = 1, .name = "layout-v02", .about = "v0.1/v0.2 data dir (no FORMAT): layout kept as is (instances/<n>/agent.json stays where v0.2 reads it)", .apply = stepLayout },
    .{ .to = 2, .name = "journal-alpha1", .about = "journal: a v0.1.0-alpha.1 single-slot COMMIT is read as is and resealed in place by the journal itself on open (b3); nothing to rewrite here", .apply = stepJournal },
    .{ .to = 3, .name = "config-keys", .about = "pelican.toml: deprecated keys rewritten (agents.turn_timeout -> limits.turn_timeout, scalar agents.claude/agents.codex -> [agents.<name>] command), with a backup", .apply = stepConfig },
    .{ .to = 4, .name = "sessions", .about = "instances/<n>/agent.json -> instances/<n>/sessions/default.json (ADR 0002 schema v2; agent.json kept readable)", .apply = stepSessions },
};

const StepCtx = struct {
    a: std.mem.Allocator,
    io: Io,
    data: Dir,
    data_path: []const u8,
    opts: *const Options,
    step: *const Step,
    changes: u32 = 0,
    fail: *Fail,

    fn say(c: *StepCtx, comptime fmt: []const u8, args: anytype) void {
        const w = c.opts.log orelse return;
        w.print("migrate: v{d} {s}: " ++ fmt ++ "\n", .{ c.step.to, c.step.name } ++ args) catch {};
        w.flush() catch {};
    }

    fn failf(c: *StepCtx, comptime fmt: []const u8, args: anytype) Error {
        c.fail.msg = std.fmt.allocPrint(c.a, "migration step v{d} {s}: " ++ fmt, .{ c.step.to, c.step.name } ++ args) catch "migration failed";
        return error.MigrationFailed;
    }

    /// A write failed. Out of space is not fatal: `run` defers the rest of
    /// the migration to the next start (every step is idempotent), so a
    /// full disk never keeps the daemon down (b3: it starts on a full disk).
    fn ioFail(c: *StepCtx, e: anyerror, comptime fmt: []const u8, args: anytype) Error {
        _ = @errorName(c.failf(fmt, args)); // sets c.fail.msg
        return if (e == error.NoSpaceLeft) error.NoSpace else error.MigrationFailed;
    }

    fn crashAt(c: *StepCtx, p: Point) Error!void {
        const cr = c.opts.crash orelse return;
        if (cr.step == c.step.to and cr.point == p) return error.InjectedCrash;
    }

    fn backupSub(c: *StepCtx) ![]const u8 {
        return std.fmt.allocPrint(c.a, "{s}/v{d}-{s}", .{ backup_dir, c.step.to, c.step.name });
    }

    /// Copy `bytes` (the original of `what`) to `<backup>/<rel>` unless a
    /// backup is already there (a re-run after a crash keeps the first).
    fn backup(c: *StepCtx, rel: []const u8, bytes: []const u8) Error!void {
        const sub = c.backupSub() catch return error.OutOfMemory;
        const full = std.fs.path.join(c.a, &.{ sub, rel }) catch return error.OutOfMemory;
        if (c.data.statFile(c.io, full, .{ .follow_symlinks = false })) |_| return else |_| {}
        const parent = std.fs.path.dirname(full).?;
        mkdirs(c.io, c.data, parent) catch |e| return c.ioFail(e, "backup dir {s}/{s}: {s}", .{ c.data_path, parent, @errorName(e) });
        writeDurable(c.io, c.data, full, bytes) catch |e| return c.ioFail(e, "backup {s}/{s}: {s}", .{ c.data_path, full, @errorName(e) });
    }

    /// Rewrite `rel` (under the data dir) to `bytes`: backup, stage, swap.
    fn rewriteData(c: *StepCtx, rel: []const u8, old: []const u8, bytes: []const u8) Error!void {
        c.changes += 1;
        if (c.opts.dry_run) {
            c.say("would rewrite {s}", .{rel});
            return;
        }
        try c.backup(std.fs.path.join(c.a, &.{ "data", rel }) catch return error.OutOfMemory, old);
        try c.swapData(rel, bytes);
        c.say("rewrote {s} (backup in {s}/{s})", .{ rel, c.data_path, c.backupSub() catch "" });
    }

    /// Create `rel`, which must not exist yet (an earlier interrupted run
    /// may have; then it is left alone).
    fn createData(c: *StepCtx, rel: []const u8, bytes: []const u8) Error!void {
        c.changes += 1;
        if (c.opts.dry_run) {
            c.say("would create {s}", .{rel});
            return;
        }
        try c.swapData(rel, bytes);
        c.say("created {s}", .{rel});
    }

    fn swapData(c: *StepCtx, rel: []const u8, bytes: []const u8) Error!void {
        const tmp = std.fmt.allocPrint(c.a, "{s}{s}", .{ rel, stage_suffix }) catch return error.OutOfMemory;
        writeFile(c.io, c.data, tmp, bytes) catch |e| {
            c.data.deleteFile(c.io, tmp) catch {};
            return c.ioFail(e, "stage {s}/{s}: {s}", .{ c.data_path, tmp, @errorName(e) });
        };
        try c.crashAt(.staged);
        Dir.rename(c.data, tmp, c.data, rel, c.io) catch |e| return c.failf("swap {s}/{s}: {s}", .{ c.data_path, rel, @errorName(e) });
        syncParent(c.io, c.data, rel) catch |e| return c.failf("fsync dir of {s}/{s}: {s}", .{ c.data_path, rel, @errorName(e) });
    }
};

// ------------------------------------------------------------ format file

pub const Found = struct { version: u32, written_by: []const u8 = "" };

/// Read FORMAT. null = absent (format 0). error.BadFormat = unreadable.
pub fn readFormat(a: std.mem.Allocator, io: Io, data: Dir) error{ OutOfMemory, BadFormat }!?Found {
    const st = data.statFile(io, format_file, .{ .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound => return null,
        else => return error.BadFormat,
    };
    if (st.kind != .file) return error.BadFormat;
    const text = data.readFileAlloc(io, format_file, a, .limited(4096)) catch return error.BadFormat;
    return parseFormat(text) orelse error.BadFormat;
}

pub fn parseFormat(text: []const u8) ?Found {
    var out: Found = .{ .version = 0 };
    var have = false;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const k = std.mem.trim(u8, line[0..eq], " \t");
        const v = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (std.mem.eql(u8, k, "format")) {
            out.version = std.fmt.parseInt(u32, v, 10) catch return null;
            have = true;
        } else if (std.mem.eql(u8, k, "written_by")) {
            out.written_by = v;
        } // other keys: from a newer pelican; the version decides.
    }
    return if (have) out else null;
}

fn formatText(a: std.mem.Allocator, v: u32, by: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "# pelican data dir format. Do not edit: see `pelican migrate --check`.\nformat = {d}\nwritten_by = {s}\n", .{ v, by });
}

fn newerMsg(a: std.mem.Allocator, data_path: []const u8, f: Found, target: u32, by: []const u8) []const u8 {
    return std.fmt.allocPrint(a, "data dir {s} is in format {d} (FORMAT, written by {s}); this binary ({s}) knows formats up to {d}. Downgrade is not supported: run the newer pelican again, or restore a copy of the data dir taken before the upgrade. Refusing to touch it", .{ data_path, f.version, if (f.written_by.len > 0) f.written_by else "an unknown pelican", by, target }) catch "data dir format is newer than this binary knows; downgrade is not supported";
}

// ------------------------------------------------------------ run

/// Bring the data dir at `data_path` (which must exist) to the current
/// format. All allocations go to `a` (an arena).
pub fn run(a: std.mem.Allocator, io: Io, data_path: []const u8, opts: Options, fail: *Fail) Error!Report {
    var data = Dir.cwd().openDir(io, data_path, .{ .iterate = true, .follow_symlinks = false }) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "data dir {s}: {s}", .{ data_path, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    defer data.close(io);
    var lock_fd: i32 = -1;
    defer if (lock_fd >= 0) {
        _ = linux.close(lock_fd);
    };
    if (!opts.dry_run) lock_fd = try takeLock(a, data, data_path, fail);

    const target = targetVersion(opts.sessions_layout);
    var rep: Report = .{ .to = target };
    const found = readFormat(a, io, data) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.BadFormat => {
            fail.msg = std.fmt.allocPrint(a, "data dir {s}: {s} is unreadable or not a pelican format file; refusing to guess the layout. Restore it (it holds one line `format = N`), or, if this dir was never touched by a pelican newer than v0.2, remove it to re-detect the dir as v0.1/v0.2", .{ data_path, format_file }) catch "";
            return error.BadFormat;
        },
    };
    rep.from = if (found) |f| f.version else 0;
    const had_backups = exists(io, data, backup_dir);
    if (rep.from > target) {
        fail.msg = newerMsg(a, data_path, found.?, target, opts.written_by);
        return error.NewerFormat;
    }
    if (rep.from == target) {
        rep.backups = had_backups;
        rep.prune_after_start = had_backups and !opts.dry_run;
        return rep;
    }
    if (opts.log) |w| {
        w.print("migrate: data dir {s}: format {d}{s} -> {d}{s}\n", .{ data_path, rep.from, if (found == null) " (no FORMAT: v0.1/v0.2 or new)" else "", target, if (opts.dry_run) " (dry run: nothing is written)" else "" }) catch {};
        w.flush() catch {};
    }
    for (&steps) |*s| {
        if (s.to <= rep.from or s.to > target) continue;
        var c: StepCtx = .{ .a = a, .io = io, .data = data, .data_path = data_path, .opts = &opts, .step = s, .fail = fail };
        c.say("{s}", .{s.about});
        runStep(&c) catch |e| {
            rep.changes += c.changes;
            if (e != error.NoSpace) return e;
            // FORMAT still names the last finished step: the next start
            // redoes this one and the rest.
            data.deleteFile(io, format_file ++ ".tmp") catch {};
            rep.deferred = true;
            c.say("{s}; no space left on device: the rest of the migration runs at the next start (nothing half-done: every step is redone whole)", .{fail.msg});
            fail.msg = "";
            break;
        };
        rep.changes += c.changes;
        rep.steps_run += 1;
    }
    rep.backups = exists(io, data, backup_dir) or had_backups;
    return rep;
}

/// One step: apply, then (unless a dry run) move FORMAT to its version.
fn runStep(c: *StepCtx) Error!void {
    try c.step.apply(c);
    if (c.opts.dry_run) return;
    try c.crashAt(.swapped);
    const text = formatText(c.a, c.step.to, c.opts.written_by) catch return error.OutOfMemory;
    if (c.opts.crash) |cr| if (cr.step == c.step.to and cr.point == .format_full)
        return c.ioFail(error.NoSpaceLeft, "write {s}/{s}: NoSpaceLeft", .{ c.data_path, format_file });
    fsutil.atomicWrite(c.io, c.data, format_file, text) catch |e| return c.ioFail(e, "write {s}/{s}: {s}", .{ c.data_path, format_file, @errorName(e) });
}

fn takeLock(a: std.mem.Allocator, data: Dir, data_path: []const u8, fail: *Fail) Error!i32 {
    const rc = linux.openat(data.handle, lock_file, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600);
    if (linux.errno(rc) != .SUCCESS) {
        fail.msg = std.fmt.allocPrint(a, "{s}/{s}: cannot open: {s}", .{ data_path, lock_file, @tagName(linux.errno(rc)) }) catch "";
        return error.MigrationFailed;
    }
    const fd: i32 = @intCast(rc);
    const lr = linux.flock(fd, 2 | 4); // LOCK_EX | LOCK_NB
    if (linux.errno(lr) != .SUCCESS) {
        _ = linux.close(fd);
        fail.msg = std.fmt.allocPrint(a, "{s}/{s} is held: another pelican is migrating or pruning this data dir", .{ data_path, lock_file }) catch "";
        return error.Locked;
    }
    return fd;
}

/// Remove `<data dir>/migrate-backup` (under the migrate lock).
pub fn pruneBackups(a: std.mem.Allocator, io: Io, data_path: []const u8, fail: *Fail) Error!bool {
    var data = Dir.cwd().openDir(io, data_path, .{ .iterate = true, .follow_symlinks = false }) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "data dir {s}: {s}", .{ data_path, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    defer data.close(io);
    const fd = try takeLock(a, data, data_path, fail);
    defer _ = linux.close(fd);
    if (!exists(io, data, backup_dir)) return false;
    // Renamed away first, so a crash mid-removal never leaves a half
    // backup that looks whole.
    const gone = backup_dir ++ ".pruning";
    data.deleteTree(io, gone) catch {};
    Dir.rename(data, backup_dir, data, gone, io) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}/{s}: {s}", .{ data_path, backup_dir, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    fsutil.fsyncDir(data) catch {};
    data.deleteTree(io, gone) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}/{s}: {s}", .{ data_path, gone, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    return true;
}

// ------------------------------------------------------------ steps

fn stepLayout(c: *StepCtx) Error!void {
    // Only checks: the v0.2 layout is the current one for everything this
    // build reads. A symlink or file where a v0.2 dir belongs is not a
    // layout any pelican wrote.
    for ([_][]const u8{ "instances", "journal", "images" }) |name| {
        const st = c.data.statFile(c.io, name, .{ .follow_symlinks = false }) catch continue;
        if (st.kind != .directory) return c.failf("{s}/{s} is not a directory (a {s}); no pelican wrote that. Move it aside and start again", .{ c.data_path, name, @tagName(st.kind) });
    }
    c.say("{d} instance dir(s) found", .{countInstances(c.io, c.data)});
}

fn countInstances(io: Io, data: Dir) u32 {
    var d = data.openDir(io, "instances", .{ .iterate = true, .follow_symlinks = false }) catch return 0;
    defer d.close(io);
    var n: u32 = 0;
    var it = d.iterate();
    while (it.next(io) catch null) |e| {
        if (e.kind == .directory and e.name.len > 0 and e.name[0] != '.') n += 1;
    }
    return n;
}

fn stepJournal(c: *StepCtx) Error!void {
    // No-op by design: journal.zig reads a v0.1.0-alpha.1 COMMIT (one
    // slot, all-zero peer) and reseals it on open, under the store lock and
    // with its own crash rules (ARCHITECTURE §13). Rewriting it here would
    // duplicate that logic outside the lock.
    const st = c.data.statFile(c.io, "journal/COMMIT", .{ .follow_symlinks = false }) catch {
        c.say("no journal yet", .{});
        return;
    };
    c.say("journal COMMIT present ({d} bytes): kept; the journal checks and reseals it on open", .{st.size});
}

fn stepConfig(c: *StepCtx) Error!void {
    if (c.opts.config_path.len == 0) {
        c.say("no config file given; nothing to rewrite", .{});
        return;
    }
    const path = c.opts.config_path;
    var f: config.safefile.Fail = .{};
    var tg = config.safefile.open(c.a, path, false, &f) catch |e| {
        c.say("{s}: {s} ({s}); left as is", .{ path, if (f.msg.len > 0) f.msg else "cannot open", @errorName(e) });
        return;
    };
    defer tg.close();
    if (!c.opts.dry_run) tg.lock(c.a, config.safefile.lock_timeout_ms, &f) catch |e| {
        c.say("{s}: {s} ({s}); left as is", .{ path, f.msg, @errorName(e) });
        return;
    };
    const text = (tg.read(c.a, config.max_file_bytes, &f) catch |e| {
        c.say("{s}: {s} ({s}); left as is", .{ path, f.msg, @errorName(e) });
        return;
    }) orelse {
        c.say("{s}: no file; nothing to rewrite", .{path});
        return;
    };
    var notes: std.ArrayList([]const u8) = .empty;
    const out = rewriteConfigText(c.a, text, &notes) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Unsafe => {
            for (notes.items) |n| c.say("{s}: {s}", .{ path, n });
            c.say("{s}: deprecated keys left as is (they still work); rewrite them by hand", .{path});
            return;
        },
    } orelse {
        c.say("{s}: no deprecated keys", .{path});
        return;
    };
    c.changes += 1;
    for (notes.items) |n| c.say("{s}: {s}{s}", .{ path, if (c.opts.dry_run) "would rewrite " else "", n });
    if (c.opts.dry_run) return;
    try c.backup(std.fs.path.join(c.a, &.{ "config", std.fs.path.basename(path) }) catch return error.OutOfMemory, text);
    try c.crashAt(.staged);
    tg.write(c.a, out, &f) catch |e| {
        // Not fatal: the old keys still work. The backup stays.
        c.say("{s}: cannot write ({s}: {s}); left as is", .{ path, @errorName(e), f.msg });
        return;
    };
    c.say("{s}: rewritten (backup in {s}/{s}/config/)", .{ path, c.data_path, c.backupSub() catch "" });
}

fn stepSessions(c: *StepCtx) Error!void {
    var inst = c.data.openDir(c.io, "instances", .{ .iterate = true, .follow_symlinks = false }) catch {
        c.say("no instances", .{});
        return;
    };
    defer inst.close(c.io);
    var it = inst.iterate();
    while (it.next(c.io) catch |e| return c.failf("list instances: {s}", .{@errorName(e)})) |e| {
        if (e.kind != .directory or e.name.len == 0 or e.name[0] == '.') continue;
        const aj = std.fmt.allocPrint(c.a, "instances/{s}/agent.json", .{e.name}) catch return error.OutOfMemory;
        const sj = std.fmt.allocPrint(c.a, "instances/{s}/sessions/default.json", .{e.name}) catch return error.OutOfMemory;
        const st = c.data.statFile(c.io, aj, .{ .follow_symlinks = false }) catch continue;
        if (st.kind != .file) continue;
        if (c.data.statFile(c.io, sj, .{ .follow_symlinks = false })) |_| continue else |_| {}
        const text = c.data.readFileAlloc(c.io, aj, c.a, .limited(64 * 1024)) catch |er| return c.failf("read {s}: {s}", .{ aj, @errorName(er) });
        const blob = sessionJson(c.a, text) catch |er| switch (er) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                c.say("{s}: not a v0.2 agent.json; left for the daemon to report", .{aj});
                continue;
            },
        };
        if (!c.opts.dry_run) {
            const sd = std.fmt.allocPrint(c.a, "instances/{s}/sessions", .{e.name}) catch return error.OutOfMemory;
            c.data.createDir(c.io, sd, .fromMode(0o700)) catch |er| switch (er) {
                error.PathAlreadyExists => {},
                else => return c.ioFail(er, "mkdir {s}: {s}", .{ sd, @errorName(er) }),
            };
            syncParent(c.io, c.data, sd) catch |er| return c.failf("fsync {s}: {s}", .{ sd, @errorName(er) });
        }
        try c.createData(sj, blob);
    }
}

/// v0.2 `agent.json` (daemon/turn.zig Meta): the fields a session keeps.
const LegacyAgent = struct {
    pelican_agent: u32 = 0,
    kind: []const u8 = "",
    model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null,
    /// MCP server objects, carried over as they are.
    mcp: ?std.json.Value = null,
    hooks: ?[]const u8 = null,
    settings: ?[]const u8 = null,
    session: ?[]const u8 = null,
    fork_session: bool = false,
    usage_requests: u64 = 0,
    usage_input_tokens: u64 = 0,
    usage_output_tokens: u64 = 0,
    usage_day: u64 = 0,
    usage_day_tokens: u64 = 0,
};

/// ADR 0002 session file v2 (daemon/session.zig `File`), session `default`.
const SessionFile = struct {
    v: u32 = 2,
    session: []const u8 = "default",
    agent: []const u8,
    model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null,
    mcp: ?std.json.Value = null,
    hooks: ?[]const u8 = null,
    settings: ?[]const u8 = null,
    harness_session: ?[]const u8 = null,
    fork_session: bool = false,
    usage_requests: u64 = 0,
    usage_input_tokens: u64 = 0,
    usage_output_tokens: u64 = 0,
    usage_day: u64 = 0,
    usage_day_tokens: u64 = 0,
};

/// `[a-z][a-z0-9-]{0,31}` (adapter names, as session.zig checks them).
fn validAgent(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or s[0] < 'a' or s[0] > 'z') return false;
    for (s) |ch| switch (ch) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

/// The session file for a v0.2 agent.json (session `default`).
/// error.NotAgentJson: not one the v0.2 daemon would have read either.
pub fn sessionJson(a: std.mem.Allocator, agent_json: []const u8) ![]u8 {
    const l = std.json.parseFromSliceLeaky(LegacyAgent, a, agent_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotAgentJson,
    };
    if (l.pelican_agent != 1 or !validAgent(l.kind)) return error.NotAgentJson;
    if (l.mcp) |m| if (m != .array) return error.NotAgentJson;
    const f: SessionFile = .{
        .agent = l.kind,
        .model = l.model,
        .tools = l.tools,
        .mcp = l.mcp,
        .hooks = l.hooks,
        .settings = l.settings,
        .harness_session = l.session,
        .fork_session = l.fork_session,
        .usage_requests = l.usage_requests,
        .usage_input_tokens = l.usage_input_tokens,
        .usage_output_tokens = l.usage_output_tokens,
        .usage_day = l.usage_day,
        .usage_day_tokens = l.usage_day_tokens,
    };
    return std.json.Stringify.valueAlloc(a, f, .{ .emit_null_optional_fields = false });
}

// ------------------------------------------------------------ config rewrite

/// The deprecated keys of `text` rewritten, or null if it has none. Each
/// change is described in `notes`. error.Unsafe: the file has deprecated
/// keys that cannot be rewritten with certainty (inline table, a file
/// that does not parse, a result that would not mean the same); `notes`
/// says why. Comments, order and every other line are kept byte for byte.
pub fn rewriteConfigText(a: std.mem.Allocator, text: []const u8, notes: *std.ArrayList([]const u8)) error{ OutOfMemory, Unsafe }!?[]const u8 {
    var td: config.toml.Diag = .{};
    var doc = config.toml.parse(a, text, &td) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null, // the daemon refuses such a file anyway
    };
    var out: []const u8 = text;
    var changed = false;

    if (doc.find("agents.turn_timeout")) |e| {
        const lit = try a.dupe(u8, out[e.value_start..e.value_end]);
        const cut = try removeLine(a, out, e.*, notes) orelse return error.Unsafe;
        const lim = doc.find("limits.turn_timeout");
        // The alias counts only while limits.turn_timeout is at its default.
        const before = config.parse(a, text) catch {
            try notes.append(a, "the current file does not load; not rewritten");
            return error.Unsafe;
        };
        if (before.limits.turn_timeout_ms == (config.Limits{}).turn_timeout_ms) {
            out = try setKey(a, cut, "limits.turn_timeout", lit, notes) orelse return error.Unsafe;
            try notes.append(a, try std.fmt.allocPrint(a, "agents.turn_timeout = {s} -> limits.turn_timeout = {s}", .{ lit, lit }));
        } else {
            out = cut;
            try notes.append(a, try std.fmt.allocPrint(a, "agents.turn_timeout = {s} removed (limits.turn_timeout = \"{s}\" already wins)", .{ lit, lim.?.value.string }));
        }
        changed = true;
        doc = config.toml.parse(a, out, &td) catch return error.Unsafe;
    }
    inline for (.{ "claude", "codex" }) |name| {
        if (doc.find("agents." ++ name)) |e| if (e.value == .string and e.value.string.len > 0) {
            const lit = try a.dupe(u8, out[e.value_start..e.value_end]);
            const cut = try removeLine(a, out, e.*, notes) orelse return error.Unsafe;
            out = try setKey(a, cut, "agents." ++ name ++ ".command", lit, notes) orelse return error.Unsafe;
            try notes.append(a, try std.fmt.allocPrint(a, "agents.{s} = {s} -> [agents.{s}] command = {s}", .{ name, lit, name, lit }));
            changed = true;
            doc = config.toml.parse(a, out, &td) catch return error.Unsafe;
        };
    }
    if (!changed) return null;
    // Same meaning, or nothing is written.
    var old = config.parse(a, text) catch {
        try notes.append(a, "the current file does not load; not rewritten");
        return error.Unsafe;
    };
    var new = config.parse(a, out) catch {
        try notes.append(a, "the rewritten file would not load; not rewritten");
        return error.Unsafe;
    };
    for ([_]*config.Config{ &old, &new }) |cfg| {
        const t = config.effectiveTurnTimeoutMs(cfg);
        cfg.agents.turn_timeout_ms = t;
        cfg.limits.turn_timeout_ms = t;
    }
    const ch = config.diff(&old, &new);
    inline for (std.meta.fields(config.Changes)) |f| {
        if (@field(ch, f.name)) {
            try notes.append(a, "internal check: the rewritten file would mean something else (" ++ f.name ++ "); not rewritten");
            return error.Unsafe;
        }
    }
    return out;
}

/// Byte offset where line `line` (1-based) starts.
fn lineStart(text: []const u8, line: u32) ?usize {
    var l: u32 = 1;
    var i: usize = 0;
    while (l < line) : (l += 1) {
        i = (std.mem.indexOfScalarPos(u8, text, i, '\n') orelse return null) + 1;
    }
    return i;
}

/// `text` without the line holding entry `e` (key, value, a trailing
/// comment). null if that line holds anything else.
fn removeLine(a: std.mem.Allocator, text: []const u8, e: config.toml.Entry, notes: *std.ArrayList([]const u8)) !?[]const u8 {
    const ls = lineStart(text, e.line) orelse return null;
    const eol = std.mem.indexOfScalarPos(u8, text, e.value_end, '\n') orelse text.len;
    const key_at = ls + (e.col -| 1);
    const before = text[ls..@min(key_at, text.len)];
    const after = std.mem.trim(u8, text[e.value_end..eol], " \t\r");
    if (key_at > e.value_start or std.mem.trim(u8, before, " \t").len != 0 or (after.len > 0 and after[0] != '#')) {
        try notes.append(a, try std.fmt.allocPrint(a, "line {d}: {s} shares its line with other TOML (inline table?)", .{ e.line, e.path }));
        return null;
    }
    const end = if (eol < text.len) eol + 1 else eol;
    return try std.mem.concat(a, u8, &.{ text[0..ls], text[end..] });
}

fn setKey(a: std.mem.Allocator, text: []const u8, key: []const u8, lit: []const u8, notes: *std.ArrayList([]const u8)) !?[]const u8 {
    var td: config.toml.Diag = .{};
    const doc = config.toml.parse(a, text, &td) catch {
        try notes.append(a, "intermediate file does not parse");
        return null;
    };
    return config.edit.setValue(a, text, doc, key, lit) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InlineTable => {
            try notes.append(a, try std.fmt.allocPrint(a, "cannot add {s}: its table is an inline table", .{key}));
            return null;
        },
    };
}

// ------------------------------------------------------------ fs helpers

fn exists(io: Io, d: Dir, name: []const u8) bool {
    _ = d.statFile(io, name, .{ .follow_symlinks = false }) catch return false;
    return true;
}

fn mkdirs(io: Io, d: Dir, rel: []const u8) !void {
    // Each new component is fsynced into its parent.
    var i: usize = 0;
    while (i <= rel.len) : (i += 1) {
        if (i < rel.len and rel[i] != '/') continue;
        const part = rel[0..i];
        if (part.len == 0) continue;
        d.createDir(io, part, .fromMode(0o700)) catch |e| switch (e) {
            error.PathAlreadyExists => continue,
            else => return e,
        };
        try syncParent(io, d, part);
    }
}

fn syncParent(io: Io, d: Dir, rel: []const u8) !void {
    const parent = std.fs.path.dirname(rel) orelse {
        try fsutil.fsyncDir(d);
        return;
    };
    var p = try d.openDir(io, parent, .{ .iterate = true, .follow_symlinks = false });
    defer p.close(io);
    try fsutil.fsyncDir(p);
}

/// Create (or truncate) `rel` 0600 with `bytes`, fsynced.
fn writeFile(io: Io, d: Dir, rel: []const u8, bytes: []const u8) !void {
    const f = try d.createFile(io, rel, .{ .truncate = true, .permissions = .fromMode(0o600) });
    defer f.close(io);
    try f.writeStreamingAll(io, bytes);
    try f.sync(io);
}

/// `rel` written whole or not at all: tmp + fsync + rename + fsync dir.
fn writeDurable(io: Io, d: Dir, rel: []const u8, bytes: []const u8) !void {
    var b: [Dir.max_path_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&b, "{s}.tmp", .{rel});
    try writeFile(io, d, tmp, bytes);
    try Dir.rename(d, tmp, d, rel, io);
    try syncParent(io, d, rel);
}

// ------------------------------------------------------------ CLI

const usage = "usage: pelican migrate [--check | --dry-run | --prune] [--data-dir DIR] [--config-dir DIR]";

/// `pelican migrate`: report (never apply) the data dir's format.
/// --check: exit 0 when current, 3 when a migration is pending, 1 when the
/// daemon would refuse the dir. --dry-run (the default): list what the next
/// start would change. --prune: remove the migration backups.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    const Mode = enum { check, dry_run, prune };
    var mode: Mode = .dry_run;
    var data_flag: ?[]const u8 = null;
    var cfg_flag: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--check")) mode = .check else if (std.mem.eql(u8, arg, "--dry-run")) mode = .dry_run else if (std.mem.eql(u8, arg, "--prune")) mode = .prune else if (std.mem.eql(u8, arg, "--data-dir") or std.mem.eql(u8, arg, "--config-dir")) {
            if (i + 1 >= args.len or args[i + 1].len == 0) {
                try ctx.err.print("pelican migrate: {s} needs a directory\n{s}\n", .{ arg, usage });
                return exit.usage;
            }
            i += 1;
            if (arg[2] == 'd') data_flag = args[i] else cfg_flag = args[i];
        } else {
            try ctx.err.print("pelican migrate: unknown argument '{s}'\n{s}\n", .{ arg, usage });
            return exit.usage;
        }
    }
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cfg_path = if (cfg_flag) |d| try std.fs.path.join(a, &.{ d, config.file_name }) else config.resolvePath(a, ctx.env, null) catch "";
    const data_path = if (data_flag) |d| d else blk: {
        if (ctx.env.get("PELICAN_DATA_DIR")) |d| if (d.len > 0) break :blk d;
        if (cfg_path.len > 0) {
            var d: config.Diag = .{};
            if (config.loadFile(a, ctx.io, cfg_path, &d)) |cfg| {
                if (cfg.runtime.data_dir.len > 0) break :blk cfg.runtime.data_dir;
            } else |_| {}
        }
        break :blk (try platform.resolvePaths(a, platform.detectMode(), ctx.env)).data_dir;
    };
    var fail: Fail = .{};
    if (mode == .prune) {
        const removed = pruneBackups(a, ctx.io, data_path, &fail) catch |e| {
            try ctx.err.print("pelican migrate: {s} ({s})\n", .{ fail.msg, @errorName(e) });
            return exit.failure;
        };
        try ctx.out.print("{s}\n", .{if (removed) "migration backups removed" else "no migration backups"});
        return exit.ok;
    }
    if (Dir.cwd().statFile(ctx.io, data_path, .{})) |_| {} else |_| {
        try ctx.out.print("data dir {s}: does not exist yet; the first start creates it in format {d}\n", .{ data_path, current_version });
        return exit.ok;
    }
    const rep = run(a, ctx.io, data_path, .{
        .config_path = cfg_path,
        .dry_run = true,
        .log = if (mode == .dry_run) ctx.out else null,
        .written_by = "pelican " ++ @import("../cli/root.zig").version,
    }, &fail) catch |e| {
        try ctx.err.print("pelican migrate: {s} ({s})\n", .{ fail.msg, @errorName(e) });
        return exit.failure;
    };
    if (rep.from == rep.to) {
        try ctx.out.print("data dir {s}: format {d} (current){s}\n", .{ data_path, rep.from, if (rep.backups) "; migration backups kept in " ++ backup_dir ++ "/ (pelican migrate --prune removes them)" else "" });
        return exit.ok;
    }
    try ctx.out.print("data dir {s}: format {d}, this pelican uses {d}: {d} step(s), {d} file(s) to change at the next daemon start\n", .{ data_path, rep.from, rep.to, rep.steps_run, rep.changes });
    return if (mode == .check) 3 else exit.ok;
}

// ------------------------------------------------------------ tests

const testing = std.testing;

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    tmp: testing.TmpDir,
    root: []const u8,
    data: []const u8,
    cfg: []const u8,

    fn init() !Fixture {
        var f: Fixture = .{ .arena = .init(testing.allocator), .tmp = testing.tmpDir(.{}), .root = "", .data = "", .cfg = "" };
        const a = f.arena.allocator();
        var b: [Dir.max_path_bytes]u8 = undefined;
        const n = try f.tmp.dir.realPath(testing.io, &b);
        f.root = try a.dupe(u8, b[0..n]);
        f.data = try std.fs.path.join(a, &.{ f.root, "data" });
        f.cfg = try std.fs.path.join(a, &.{ f.root, "etc", "pelican.toml" });
        try f.tmp.dir.createDirPath(testing.io, "data/instances/a1/workspace");
        try f.tmp.dir.createDirPath(testing.io, "data/instances/p1/workspace");
        try f.tmp.dir.createDirPath(testing.io, "data/journal");
        try f.tmp.dir.createDirPath(testing.io, "etc");
        try f.put("data/instances/a1/agent.json", "{\"pelican_agent\":1,\"kind\":\"claude\",\"model\":\"opus\",\"session\":\"s-123\",\"usage_requests\":4,\"usage_input_tokens\":10}");
        try f.put("data/journal/COMMIT", "PJC2");
        try f.put("etc/pelican.toml", legacy_cfg);
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.tmp.cleanup();
        f.arena.deinit();
    }

    fn put(f: *Fixture, rel: []const u8, data: []const u8) !void {
        try f.tmp.dir.writeFile(testing.io, .{ .sub_path = rel, .data = data, .flags = .{ .permissions = .fromMode(0o600) } });
    }

    fn get(f: *Fixture, rel: []const u8) ![]u8 {
        return f.tmp.dir.readFileAlloc(testing.io, rel, f.arena.allocator(), .limited(1 << 20));
    }

    fn has(f: *Fixture, rel: []const u8) bool {
        return exists(testing.io, f.tmp.dir, rel);
    }

    fn opts(f: *Fixture) Options {
        return .{ .config_path = f.cfg, .sessions_layout = true, .written_by = "pelican test" };
    }

    fn go(f: *Fixture, o: Options) Error!Report {
        var fail: Fail = .{};
        return run(f.arena.allocator(), testing.io, f.data, o, &fail);
    }
};

const legacy_cfg =
    \\# operator comment
    \\[security]
    \\network = "deny"
    \\
    \\[agents]
    \\claude = "/opt/claude/bin/claude"   # pinned
    \\codex = ""
    \\turn_timeout = "90s"   # long turns
    \\
    \\[limits]
    \\max_turn_timeout = "6h"
    \\
;

test "version detection: no FORMAT is 0, FORMAT parses, junk is refused" {
    try testing.expectEqual(@as(?Found, null), parseFormat("# nothing\n"));
    try testing.expectEqual(@as(u32, 3), parseFormat("format = 3\nwritten_by = pelican x\nfuture = 1\n").?.version);
    try testing.expectEqualStrings("pelican x", parseFormat("format=2\nwritten_by = pelican x").?.written_by);
    try testing.expectEqual(@as(?Found, null), parseFormat("format = three\n"));
    try testing.expectEqual(@as(?Found, null), parseFormat("garbage"));

    var f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    var d = try f.tmp.dir.openDir(testing.io, "data", .{});
    defer d.close(testing.io);
    try testing.expectEqual(@as(?Found, null), try readFormat(a, testing.io, d));
    try f.put("data/FORMAT", "format = 2\n");
    try testing.expectEqual(@as(u32, 2), (try readFormat(a, testing.io, d)).?.version);
    try f.put("data/FORMAT", "\x00\x01junk");
    try testing.expectError(error.BadFormat, readFormat(a, testing.io, d));
    var fail: Fail = .{};
    try testing.expectError(error.BadFormat, run(a, testing.io, f.data, f.opts(), &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "FORMAT") != null);
}

test "a v0.2 dir migrates to the current format: config rewritten with backup, sessions created, agent.json kept" {
    var f = try Fixture.init();
    defer f.deinit();
    var logb: [8192]u8 = undefined;
    var log: Io.Writer = .fixed(&logb);
    var o = f.opts();
    o.log = &log;
    const rep = try f.go(o);
    try testing.expectEqual(@as(u32, 0), rep.from);
    try testing.expectEqual(@as(u32, 4), rep.to);
    try testing.expectEqual(@as(u32, 4), rep.steps_run);
    try testing.expectEqual(@as(u32, 2), rep.changes); // config + one session
    try testing.expect(!rep.prune_after_start);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);

    const cfg = try f.get("etc/pelican.toml");
    try testing.expect(std.mem.indexOf(u8, cfg, "# operator comment") != null);
    try testing.expect(std.mem.indexOf(u8, cfg, "claude = \"/opt") == null);
    try testing.expect(std.mem.indexOf(u8, cfg, "[agents.claude]\ncommand = \"/opt/claude/bin/claude\"") != null);
    try testing.expect(std.mem.indexOf(u8, cfg, "codex = \"\"") != null); // empty: the default either way
    try testing.expect(std.mem.indexOf(u8, cfg, "[limits]\nmax_turn_timeout = \"6h\"\nturn_timeout = \"90s\"") != null);
    const c2 = try config.parse(f.arena.allocator(), cfg);
    try testing.expectEqual(@as(u64, 90_000), config.effectiveTurnTimeoutMs(&c2));
    try testing.expectEqualStrings("/opt/claude/bin/claude", c2.agents.claude);
    try testing.expectEqualStrings(legacy_cfg, try f.get("data/" ++ backup_dir ++ "/v3-config-keys/config/pelican.toml"));
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "agents.turn_timeout = \"90s\" -> limits.turn_timeout") != null);

    const s = try f.get("data/instances/a1/sessions/default.json");
    const v = try std.json.parseFromSliceLeaky(std.json.Value, f.arena.allocator(), s, .{});
    try testing.expectEqual(@as(i64, 2), v.object.get("v").?.integer);
    try testing.expectEqualStrings("claude", v.object.get("agent").?.string);
    try testing.expectEqualStrings("s-123", v.object.get("harness_session").?.string);
    try testing.expectEqual(@as(i64, 4), v.object.get("usage_requests").?.integer);
    try testing.expect(f.has("data/instances/a1/agent.json"));
    try testing.expect(!f.has("data/instances/p1/sessions"));
    try testing.expect(!f.has("data/instances/a1/sessions/default.json" ++ stage_suffix));
}

test "every step is idempotent: a second run changes nothing, then prunes" {
    var f = try Fixture.init();
    defer f.deinit();
    _ = try f.go(f.opts());
    const cfg1 = try f.get("etc/pelican.toml");
    const s1 = try f.get("data/instances/a1/sessions/default.json");
    const rep = try f.go(f.opts());
    try testing.expectEqual(@as(u32, 0), rep.steps_run);
    try testing.expect(rep.prune_after_start); // backups from the run before
    try testing.expectEqualStrings(cfg1, try f.get("etc/pelican.toml"));
    try testing.expectEqualStrings(s1, try f.get("data/instances/a1/sessions/default.json"));
    // Each step re-applied on its own (as after a crash before the bump).
    for (steps) |s| {
        try f.put("data/FORMAT", try std.fmt.allocPrint(f.arena.allocator(), "format = {d}\n", .{s.to - 1}));
        const r = try f.go(f.opts());
        try testing.expectEqual(@as(u32, 0), r.changes);
        try testing.expectEqualStrings(cfg1, try f.get("etc/pelican.toml"));
    }
    var fail: Fail = .{};
    try testing.expect(try pruneBackups(f.arena.allocator(), testing.io, f.data, &fail));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try testing.expect(!(try pruneBackups(f.arena.allocator(), testing.io, f.data, &fail)));
}

test "a crash after each step's stage or swap resumes to the same result, keeping the first backup" {
    var clean = try Fixture.init();
    defer clean.deinit();
    _ = try clean.go(clean.opts());
    const want_cfg = try clean.get("etc/pelican.toml");
    const want_s = try clean.get("data/instances/a1/sessions/default.json");
    for (steps) |s| for ([_]Point{ .staged, .swapped }) |p| {
        var f = try Fixture.init();
        defer f.deinit();
        var o = f.opts();
        o.crash = .{ .step = s.to, .point = p };
        const r = f.go(o);
        // Steps that stage nothing (layout, journal) never reach .staged.
        if (p == .swapped or s.to >= 3) try testing.expectError(error.InjectedCrash, r) else _ = try r;
        // FORMAT never names a step that did not finish.
        if (f.has("data/FORMAT")) try testing.expect(parseFormat(try f.get("data/FORMAT")).?.version < s.to or (p == .staged and s.to < 3));
        const rep = try f.go(f.opts());
        try testing.expectEqual(@as(u32, 4), rep.to);
        try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
        try testing.expectEqualStrings(want_cfg, try f.get("etc/pelican.toml"));
        try testing.expectEqualStrings(want_s, try f.get("data/instances/a1/sessions/default.json"));
        try testing.expect(!f.has("data/instances/a1/sessions/default.json" ++ stage_suffix));
        if (s.to == 3) try testing.expectEqualStrings(legacy_cfg, try f.get("data/" ++ backup_dir ++ "/v3-config-keys/config/pelican.toml"));
    };
}

test "a newer FORMAT is refused with a clear message and left untouched" {
    var f = try Fixture.init();
    defer f.deinit();
    try f.put("data/FORMAT", "format = 99\nwritten_by = pelican 9.0.0\n");
    var fail: Fail = .{};
    try testing.expectError(error.NewerFormat, run(f.arena.allocator(), testing.io, f.data, f.opts(), &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "Downgrade is not supported") != null);
    try testing.expect(std.mem.indexOf(u8, fail.msg, "pelican 9.0.0") != null);
    try testing.expectEqualStrings("format = 99\nwritten_by = pelican 9.0.0\n", try f.get("data/FORMAT"));
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    // A build without the sessions step refuses a dir that has it.
    try f.put("data/FORMAT", "format = 4\n");
    var o = f.opts();
    o.sessions_layout = false;
    try testing.expectError(error.NewerFormat, run(f.arena.allocator(), testing.io, f.data, o, &fail));
}

test "dry run reports every change and writes nothing" {
    var f = try Fixture.init();
    defer f.deinit();
    var logb: [8192]u8 = undefined;
    var log: Io.Writer = .fixed(&logb);
    var o = f.opts();
    o.dry_run = true;
    o.log = &log;
    const rep = try f.go(o);
    try testing.expectEqual(@as(u32, 2), rep.changes);
    try testing.expect(!f.has("data/FORMAT"));
    try testing.expect(!f.has("data/" ++ lock_file));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try testing.expect(!f.has("data/instances/a1/sessions"));
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "would create instances/a1/sessions/default.json") != null);
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "would rewrite agents.claude") != null);
}

test "dx-env landed: format 4; with the gate off the sessions step is not run" {
    try testing.expect(sessions_layout_landed);
    try testing.expectEqual(@as(u32, 4), current_version);
    var f = try Fixture.init();
    defer f.deinit();
    var o = f.opts();
    o.sessions_layout = false;
    const rep = try f.go(o);
    try testing.expectEqual(@as(u32, 3), rep.to);
    try testing.expect(!f.has("data/instances/a1/sessions"));
}

test "journal step: an alpha.1 journal is kept byte for byte (b3 opens it)" {
    var f = try Fixture.init();
    defer f.deinit();
    const before = try f.get("data/journal/COMMIT");
    var o = f.opts();
    o.crash = .{ .step = 3, .point = .staged }; // stop right after journal
    _ = f.go(o) catch {};
    try testing.expectEqual(@as(u32, 2), parseFormat(try f.get("data/FORMAT")).?.version);
    try testing.expectEqualStrings(before, try f.get("data/journal/COMMIT"));
}

test "config rewrite: limits.turn_timeout already set, inline tables, and same meaning" {
    const a = testing.allocator;
    var ar = std.heap.ArenaAllocator.init(a);
    defer ar.deinit();
    const aa = ar.allocator();
    var notes: std.ArrayList([]const u8) = .empty;
    // limits wins: the alias is only removed.
    const t1 = "[agents]\nturn_timeout = \"90s\"\n[limits]\nturn_timeout = \"30m\"\n";
    const o1 = (try rewriteConfigText(aa, t1, &notes)).?;
    try testing.expectEqualStrings("[agents]\n[limits]\nturn_timeout = \"30m\"\n", o1);
    // limits at its default: the alias's value moves there.
    const t2 = "[agents]\nturn_timeout = \"90s\"\n[limits]\nturn_timeout = \"10m\"\n";
    try testing.expectEqualStrings("[agents]\n[limits]\nturn_timeout = \"90s\"\n", (try rewriteConfigText(aa, t2, &notes)).?);
    // Nothing deprecated: null.
    try testing.expectEqual(@as(?[]const u8, null), try rewriteConfigText(aa, "[limits]\nturn_timeout = \"90s\"\n", &notes));
    // A deprecated key in an inline table is left for a human.
    try testing.expectError(error.Unsafe, rewriteConfigText(aa, "agents = { turn_timeout = \"90s\" }\n", &notes));
    // Root dotted keys work too.
    const t3 = "agents.codex = \"/usr/bin/codex\"\n";
    const o3 = (try rewriteConfigText(aa, t3, &notes)).?;
    const c3 = try config.parse(aa, o3);
    try testing.expectEqualStrings("/usr/bin/codex", c3.agents.codex);
}

test "sessionJson maps a v0.2 agent.json and rejects others" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const s = try sessionJson(ar.allocator(), "{\"pelican_agent\":1,\"kind\":\"codex\"}");
    try testing.expect(std.mem.indexOf(u8, s, "\"agent\":\"codex\"") != null);
    try testing.expect(std.mem.indexOf(u8, s, "\"usage_day_tokens\":0") != null);
    try testing.expectError(error.NotAgentJson, sessionJson(ar.allocator(), "[1]"));
}

test "out of space at a step defers the rest to the next start instead of refusing it" {
    var f = try Fixture.init();
    defer f.deinit();
    var o = f.opts();
    o.crash = .{ .step = 2, .point = .format_full };
    const rep = try f.go(o);
    try testing.expect(rep.deferred);
    try testing.expectEqual(@as(u32, 1), parseFormat(try f.get("data/FORMAT")).?.version);
    try testing.expect(!f.has("data/FORMAT.tmp"));
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    const r2 = try f.go(f.opts());
    try testing.expect(!r2.deferred);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
}
