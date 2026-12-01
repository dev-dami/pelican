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
//! daemon calls `run`. It reads FORMAT first (a newer or unreadable one is
//! refused before anything is created), then takes the data dir's
//! `store.lock` (the lock the Store holds while the daemon runs), re-reads
//! FORMAT under it and runs every registered step above it, in order. The
//! daemon hands that held lock to `Store.open`, so one owner holds the dir
//! from the first migration step on and a second daemon refuses before it
//! touches anything. A step:
//!
//!   1. backs up every file it will rewrite to
//!      `<data dir>/migrate-backup/v<N>-<name>/` (copy, fsync, rename; an
//!      existing backup is never replaced: when the live bytes differ from
//!      it, a numbered one `<file>.1`, `.2`, ... keeps them too),
//!   2. stages the new bytes (O_CREAT|O_EXCL, never through an existing
//!      file) and fsyncs them,
//!   3. renames them into place and fsyncs the directory (atomic swap),
//!   4. and only then FORMAT is rewritten (tmp + fsync + rename + fsync dir)
//!      with the step's version.
//!
//! A step that cannot finish for a reason that may pass (out of space, the
//! config edited meanwhile, a config write that failed) defers: FORMAT stays
//! at the last finished step, the daemon starts, the next start retries.
//!
//! Every step is idempotent (it looks at what is on disk, not at what it
//! meant to do), so a crash anywhere resumes cleanly: FORMAT still names the
//! old version and the step runs again; a file it already swapped is seen as
//! done, its first backup stays. A FORMAT newer than this binary knows is
//! refused: downgrades are not supported.
//!
//! Backups stay until the next start that comes up with nothing to migrate
//! (the daemon calls `pruneBackups` once it listens), or `pelican migrate
//! --prune` (daemon stopped, nothing pending).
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
/// The data dir's lock: the one `Store.open` takes (store/fsutil.zig).
pub const lock_file = fsutil.lock_name;
const stage_suffix = ".migrate-tmp";
const pruning_dir = backup_dir ++ ".pruning";
/// Largest v0.2 agent.json the sessions step reads (turn.zig's cap).
const max_legacy: usize = 64 * 1024;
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
    /// Not a dry run: the store lock `run` took is handed over here (the
    /// caller passes it to `Store.open`, which then owns it). null: `run`
    /// releases it when it returns.
    hold: ?*?fsutil.Lock = null,
    /// Largest session file the session reader takes (daemon/session.zig).
    session_max: usize = 64 * 1024,
    /// The session reader's own check of a converted file (the daemon
    /// passes session.zig's decode); false = not installed, agent.json
    /// stays authoritative.
    session_check: ?*const fn (std.mem.Allocator, []const u8) bool = null,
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
    /// A step deferred (out of space, config edited meanwhile, config write
    /// failed): it and the steps after it run at the next start (the daemon
    /// starts anyway; every step is idempotent).
    deferred: bool = false,
};

pub const Error = error{ OutOfMemory, NewerFormat, BadFormat, Locked, MigrationFailed, InjectedCrash, Deferred, Pending };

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
        return if (e == error.NoSpaceLeft or e == error.DiskQuota) error.Deferred else error.MigrationFailed;
    }

    fn errnoFail(c: *StepCtx, e: linux.E, comptime fmt: []const u8, args: anytype) Error {
        return c.ioFail(if (e == .NOSPC or e == .DQUOT) error.NoSpaceLeft else error.Unexpected, fmt, args);
    }

    /// Retry this step (and the ones after it) at the next start.
    fn deferf(c: *StepCtx, comptime fmt: []const u8, args: anytype) Error {
        _ = @errorName(c.failf(fmt, args));
        return error.Deferred;
    }

    fn crashAt(c: *StepCtx, p: Point) Error!void {
        const cr = c.opts.crash orelse return;
        if (cr.step == c.step.to and cr.point == p) return error.InjectedCrash;
    }

    fn backupSub(c: *StepCtx) ![]const u8 {
        return std.fmt.allocPrint(c.a, "{s}/v{d}-{s}", .{ backup_dir, c.step.to, c.step.name });
    }

    /// Copy `bytes` (the live original) to `<backup>/<rel>` with `mode`.
    /// An existing backup is never replaced (a re-run after a crash keeps
    /// the first); when it holds other bytes (the file was edited between
    /// attempts) they go to the first free `<rel>.N` instead, unless one
    /// already holds them. The backup dirs are fsynced on every attempt.
    fn backup(c: *StepCtx, rel: []const u8, bytes: []const u8, mode: u32) Error!void {
        const sub = c.backupSub() catch return error.OutOfMemory;
        const full = std.fs.path.join(c.a, &.{ sub, rel }) catch return error.OutOfMemory;
        const parent = std.fs.path.dirname(full).?;
        mkdirs(c.io, c.data, parent) catch |e| return c.ioFail(e, "backup dir {s}/{s}: {s}", .{ c.data_path, parent, @errorName(e) });
        syncChain(c.io, c.data, parent) catch |e| return c.ioFail(e, "fsync backup dir {s}/{s}: {s}", .{ c.data_path, parent, @errorName(e) });
        var n: u32 = 0;
        const name = while (n < 100) : (n += 1) {
            const cand = if (n == 0) full else std.fmt.allocPrint(c.a, "{s}.{d}", .{ full, n }) catch return error.OutOfMemory;
            const have = c.data.readFileAlloc(c.io, cand, c.a, .limited(max_small)) catch |e| switch (e) {
                error.FileNotFound => break cand,
                error.OutOfMemory => return error.OutOfMemory,
                error.StreamTooLong => continue,
                else => return c.ioFail(e, "read backup {s}/{s}: {s}", .{ c.data_path, cand, @errorName(e) }),
            };
            if (std.mem.eql(u8, have, bytes)) return;
        } else return c.failf("{s}/{s}: 100 backups of one file; remove old ones", .{ c.data_path, full });
        writeDurable(c.io, c.data, name, bytes, mode) catch |e| return c.ioFail(e, "backup {s}/{s}: {s}", .{ c.data_path, name, @errorName(e) });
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
            if (have) return null; // two versions: which one? refuse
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
    const target = targetVersion(opts.sessions_layout);
    // Refusals first: a dir this build will not touch gets nothing, not
    // even a lock file.
    _ = try checkFormat(a, io, data, data_path, target, opts.written_by, fail);
    var lock: ?fsutil.Lock = null;
    if (!opts.dry_run) lock = try takeLock(a, data, data_path, fail);
    const rep = runLocked(a, io, data, data_path, target, opts, fail) catch |e| {
        if (lock) |*l| l.release();
        return e;
    };
    if (lock) |l| {
        if (opts.hold) |h| h.* = l else {
            var x = l;
            x.release();
        }
    }
    return rep;
}

/// FORMAT, or the refusal of a newer / unreadable one.
fn checkFormat(a: std.mem.Allocator, io: Io, data: Dir, data_path: []const u8, target: u32, by: []const u8, fail: *Fail) Error!?Found {
    const found = readFormat(a, io, data) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.BadFormat => {
            fail.msg = std.fmt.allocPrint(a, "data dir {s}: {s} is unreadable or not a pelican format file; refusing to guess the layout. Restore it (it holds one line `format = N`), or, if this dir was never touched by a pelican newer than v0.2, remove it to re-detect the dir as v0.1/v0.2", .{ data_path, format_file }) catch "";
            return error.BadFormat;
        },
    };
    if (found) |f| if (f.version > target) {
        fail.msg = newerMsg(a, data_path, f, target, by);
        return error.NewerFormat;
    };
    return found;
}

fn runLocked(a: std.mem.Allocator, io: Io, data: Dir, data_path: []const u8, target: u32, opts: Options, fail: *Fail) Error!Report {
    var rep: Report = .{ .to = target };
    // Re-read under the lock: another pelican may have moved it on.
    const found = try checkFormat(a, io, data, data_path, target, opts.written_by, fail);
    rep.from = if (found) |f| f.version else 0;
    const had_backups = exists(io, data, backup_dir) or exists(io, data, pruning_dir);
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
            if (e != error.Deferred) return e;
            // FORMAT still names the last finished step: the next start
            // redoes this one and the rest.
            data.deleteFile(io, format_file ++ ".tmp") catch {};
            rep.deferred = true;
            c.say("{s}; the rest of the migration runs at the next start (FORMAT stays at {d}; nothing half-done: every step is redone whole)", .{ fail.msg, s.to - 1 });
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

/// The data dir's store lock (the one `Store.open` takes).
fn takeLock(a: std.mem.Allocator, data: Dir, data_path: []const u8, fail: *Fail) Error!fsutil.Lock {
    var d: fsutil.Diag = .{};
    return fsutil.Lock.acquire(data, &d) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "data dir {s}: {s}", .{ data_path, if (d.len > 0) d.message() else @errorName(e) }) catch "";
        return if (e == error.Locked) error.Locked else error.MigrationFailed;
    };
}

pub const PruneOptions = struct {
    /// The caller (the daemon, through its Store) holds the store lock.
    lock_held: bool = false,
    /// The format the dir must be in: backups go only once nothing is
    /// pending.
    target: u32 = current_version,
    written_by: []const u8 = "pelican",
};

/// Remove `<data dir>/migrate-backup` (under the store lock: refused while
/// a daemon holds the dir, unless it is the caller). Refused while FORMAT
/// is behind `target` (a step is pending or deferred: its backups may be
/// all that is left of the original). A `.pruning` tombstone a crash left
/// is finished first. false = nothing to remove.
pub fn pruneBackups(a: std.mem.Allocator, io: Io, data_path: []const u8, po: PruneOptions, fail: *Fail) Error!bool {
    var data = Dir.cwd().openDir(io, data_path, .{ .iterate = true, .follow_symlinks = false }) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "data dir {s}: {s}", .{ data_path, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    defer data.close(io);
    var lock: ?fsutil.Lock = null;
    defer if (lock) |*l| l.release();
    if (!po.lock_held) lock = takeLock(a, data, data_path, fail) catch |e| {
        if (e == error.Locked) fail.msg = std.fmt.allocPrint(a, "data dir {s} is held by a running pelican daemon ({s}); stop it first (a daemon prunes the backups itself at a start with nothing to migrate)", .{ data_path, lock_file }) catch "";
        return e;
    };
    const found = try checkFormat(a, io, data, data_path, po.target, po.written_by, fail);
    const v: u32 = if (found) |f| f.version else 0;
    if (v != po.target) {
        fail.msg = std.fmt.allocPrint(a, "data dir {s} is in format {d}, this pelican uses {d}: a migration step is pending; its backups are kept until the daemon finishes it (start the daemon, then prune)", .{ data_path, v, po.target }) catch "";
        return error.Pending;
    }
    var removed = false;
    if (exists(io, data, pruning_dir)) {
        // A crash mid-removal: the tombstone is already out of the way.
        data.deleteTree(io, pruning_dir) catch |e| {
            fail.msg = std.fmt.allocPrint(a, "{s}/{s}: {s}", .{ data_path, pruning_dir, @errorName(e) }) catch "";
            return error.MigrationFailed;
        };
        removed = true;
    }
    if (!exists(io, data, backup_dir)) {
        if (removed) fsutil.fsyncDir(data) catch {};
        return removed;
    }
    // Renamed away first, so a crash mid-removal never leaves a half
    // backup that looks whole.
    Dir.rename(data, backup_dir, data, pruning_dir, io) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}/{s}: {s}", .{ data_path, backup_dir, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    syncPrune(data) catch |e| {
        // Not durable: put the backups back rather than remove what a
        // crash could still need.
        Dir.rename(data, pruning_dir, data, backup_dir, io) catch {};
        fsutil.fsyncDir(data) catch {};
        fail.msg = std.fmt.allocPrint(a, "{s}: fsync failed ({s}); migration backups kept", .{ data_path, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    data.deleteTree(io, pruning_dir) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}/{s}: {s} (removed at the next prune)", .{ data_path, pruning_dir, @errorName(e) }) catch "";
        return error.MigrationFailed;
    };
    fsutil.fsyncDir(data) catch {};
    return true;
}

/// Test hook: the fsync after the prune rename fails.
var prune_fsync_fail: bool = false;

fn syncPrune(data: Dir) !void {
    if (prune_fsync_fail) return error.InputOutput;
    try fsutil.fsyncDir(data);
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
        // Another config writer holds it: try again at the next start.
        return c.deferf("{s}: {s} ({s})", .{ path, f.msg, @errorName(e) });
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
    var sx: linux.Statx = undefined;
    const mode: u32 = if (linux.errno(linux.statx(tg.dir, tg.name, linux.AT.SYMLINK_NOFOLLOW, .{ .MODE = true }, &sx)) == .SUCCESS) sx.mode & 0o777 else 0o600;
    try c.backup(std.fs.path.join(c.a, &.{ "config", std.fs.path.basename(path) }) catch return error.OutOfMemory, text, mode);
    try c.crashAt(.staged);
    if (config_edit_hook) |h| h(path);
    // Written only while the live file still holds the bytes migrated: an
    // operator's edit meanwhile wins and the step is retried next start.
    tg.writeExpect(c.a, out, text, &f) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        // The rename happened, the dir fsync did not: FORMAT stays, the
        // next start sees the keys already rewritten and moves on.
        else => return c.deferf("{s}: {s} ({s}); the deprecated keys still work", .{ path, if (f.msg.len > 0) f.msg else "cannot write", @errorName(e) }),
    };
    c.say("{s}: rewritten (backup in {s}/{s}/config/)", .{ path, c.data_path, c.backupSub() catch "" });
}

/// Test hook: runs between the backup and the config rewrite (an operator
/// editing the file at that moment).
var config_edit_hook: ?*const fn ([]const u8) void = null;

const dir_flags: linux.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };

fn statFd(fd: i32) ?linux.Statx {
    var x: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .NLINK = true, .SIZE = true }, &x)) != .SUCCESS) return null;
    return x;
}

fn isKind(x: linux.Statx, k: u32) bool {
    return (@as(u32, x.mode) & linux.S.IFMT) == k;
}

/// A dir of the metadata tree the daemon may write in: a real dir it owns.
fn ownedDir(fd: i32) bool {
    const x = statFd(fd) orelse return false;
    return isKind(x, linux.S.IFDIR) and x.uid == linux.geteuid();
}

fn closeFd(fd: i32) void {
    _ = linux.close(fd);
}

fn stepSessions(c: *StepCtx) Error!void {
    // Strictly by fds from the data dir: every component opened with
    // O_NOFOLLOW|O_DIRECTORY and checked to be a daemon-owned dir; an
    // instance whose metadata tree is anything else is skipped (agent.json
    // stays what the daemon reads).
    const ir = linux.openat(c.data.handle, "instances", dir_flags, 0);
    switch (linux.errno(ir)) {
        .SUCCESS => {},
        .NOENT => {
            c.say("no instances", .{});
            return;
        },
        else => |e| return c.failf("{s}/instances: {s}", .{ c.data_path, @tagName(e) }),
    }
    const ifd: i32 = @intCast(ir);
    defer closeFd(ifd);
    if (!ownedDir(ifd)) {
        c.say("{s}/instances is not a dir owned by uid {d}; sessions step skipped (agent.json files stay authoritative)", .{ c.data_path, linux.geteuid() });
        return;
    }
    var names: std.ArrayList([]const u8) = .empty;
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(ifd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS) return c.failf("list instances: {s}", .{@tagName(linux.errno(n))});
        if (n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            const np: [*:0]const u8 = @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")]);
            off += d.reclen;
            const name = std.mem.span(np);
            if (name.len == 0 or name[0] == '.') continue;
            names.append(c.a, c.a.dupe(u8, name) catch return error.OutOfMemory) catch return error.OutOfMemory;
        }
    }
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    for (names.items) |name| try sessionOne(c, ifd, name);
}

/// Read a regular, daemon-owned, single-link file `name` in `dirfd`
/// (O_NOFOLLOW). null + a log line: anything else, or larger than `max`.
fn readOwned(c: *StepCtx, dirfd: i32, name: [:0]const u8, what: []const u8, max: usize) ?[]u8 {
    const r = linux.openat(dirfd, name, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return null,
        else => |e| {
            c.say("{s}: {s}; skipped", .{ what, @tagName(e) });
            return null;
        },
    }
    const fd: i32 = @intCast(r);
    defer closeFd(fd);
    const x = statFd(fd) orelse return null;
    if (!isKind(x, linux.S.IFREG) or x.uid != linux.geteuid() or x.nlink != 1) {
        c.say("{s}: not a regular single-link file owned by uid {d} (uid {d}); skipped", .{ what, linux.geteuid(), x.uid });
        return null;
    }
    if (x.size > max) {
        c.say("{s}: {d} bytes, more than the {d} the daemon reads; skipped", .{ what, x.size, max });
        return null;
    }
    const out = c.a.alloc(u8, @intCast(x.size)) catch return null;
    var n: usize = 0;
    while (n < out.len) {
        const rc = linux.read(fd, out[n..].ptr, out.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            c.say("{s}: read: {s}; skipped", .{ what, @tagName(linux.errno(rc)) });
            return null;
        }
        if (rc == 0) break;
        n += rc;
    }
    return out[0..n];
}

fn sessionOne(c: *StepCtx, ifd: i32, name: []const u8) Error!void {
    const where = std.fmt.allocPrint(c.a, "instances/{s}", .{name}) catch return error.OutOfMemory;
    const zname = c.a.dupeZ(u8, name) catch return error.OutOfMemory;
    const dr = linux.openat(ifd, zname, dir_flags, 0);
    switch (linux.errno(dr)) {
        .SUCCESS => {},
        .NOTDIR => return, // a file: not an instance
        else => |e| {
            c.say("{s}: {s}; skipped", .{ where, @tagName(e) });
            return;
        },
    }
    const idir: i32 = @intCast(dr);
    defer closeFd(idir);
    if (!ownedDir(idir)) {
        c.say("{s}: not owned by uid {d}; skipped", .{ where, linux.geteuid() });
        return;
    }
    const aj = std.fmt.allocPrint(c.a, "{s}/agent.json", .{where}) catch return error.OutOfMemory;
    const sj = std.fmt.allocPrint(c.a, "{s}/sessions/default.json", .{where}) catch return error.OutOfMemory;
    // sessions/ first: a default.json already there means done.
    var sfd: i32 = -1;
    defer if (sfd >= 0) closeFd(sfd);
    const sr = linux.openat(idir, "sessions", dir_flags, 0);
    switch (linux.errno(sr)) {
        .SUCCESS => {
            sfd = @intCast(sr);
            if (!ownedDir(sfd)) {
                c.say("{s}/sessions: not a dir owned by uid {d}; skipped", .{ where, linux.geteuid() });
                return;
            }
            var x: linux.Statx = undefined;
            if (linux.errno(linux.statx(sfd, "default.json", linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &x)) != .NOENT) return;
        },
        .NOENT => {},
        else => |e| {
            c.say("{s}/sessions: {s}; skipped", .{ where, @tagName(e) });
            return;
        },
    }
    const text = readOwned(c, idir, "agent.json", aj, max_legacy) orelse return;
    const blob = sessionJson(c.a, text) catch |er| switch (er) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            c.say("{s}: not a v0.2 agent.json; left for the daemon to report", .{aj});
            return;
        },
    };
    // The session reader must take it as is, or agent.json stays.
    if (blob.len > c.opts.session_max) {
        c.say("{s}: converted file is {d} bytes, more than the session reader's {d}; agent.json kept authoritative", .{ sj, blob.len, c.opts.session_max });
        return;
    }
    if (c.opts.session_check) |check| if (!check(c.a, blob)) {
        c.say("{s}: the session reader does not accept the converted file; agent.json kept authoritative", .{sj});
        return;
    };
    c.changes += 1;
    if (c.opts.dry_run) {
        c.say("would create {s}", .{sj});
        return;
    }
    if (sfd < 0) {
        switch (linux.errno(linux.mkdirat(idir, "sessions", 0o700))) {
            .SUCCESS, .EXIST => {},
            else => |e| return c.errnoFail(e, "mkdir {s}/sessions: {s}", .{ where, @tagName(e) }),
        }
        fsutil.fsyncFd(idir) catch |e| return c.failf("fsync {s}: {s}", .{ where, @errorName(e) });
        const r2 = linux.openat(idir, "sessions", dir_flags, 0);
        if (linux.errno(r2) != .SUCCESS) {
            c.say("{s}/sessions: {s}; skipped", .{ where, @tagName(linux.errno(r2)) });
            return;
        }
        sfd = @intCast(r2);
        if (!ownedDir(sfd)) {
            c.say("{s}/sessions: not a dir owned by uid {d}; skipped", .{ where, linux.geteuid() });
            return;
        }
    }
    // Stage: a fresh file (O_EXCL), never written through anything there.
    const tmp = "default.json" ++ stage_suffix;
    switch (linux.errno(linux.unlinkat(sfd, tmp, 0))) {
        .SUCCESS, .NOENT => {},
        else => |e| {
            c.say("{s}/sessions/{s}: {s}; skipped", .{ where, tmp, @tagName(e) });
            return;
        },
    }
    const tr = linux.openat(sfd, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(tr) != .SUCCESS) return c.errnoFail(linux.errno(tr), "stage {s}: {s}", .{ sj, @tagName(linux.errno(tr)) });
    const tfd: i32 = @intCast(tr);
    var staged = true;
    defer if (staged) {
        _ = linux.unlinkat(sfd, tmp, 0);
    };
    {
        defer closeFd(tfd);
        var off: usize = 0;
        while (off < blob.len) {
            const w = linux.write(tfd, blob[off..].ptr, blob.len - off);
            switch (linux.errno(w)) {
                .SUCCESS => off += w,
                .INTR => {},
                else => |e| return c.errnoFail(e, "stage {s}: {s}", .{ sj, @tagName(e) }),
            }
        }
        const fr = linux.fsync(tfd);
        if (linux.errno(fr) != .SUCCESS) return c.errnoFail(linux.errno(fr), "fsync {s}: {s}", .{ sj, @tagName(linux.errno(fr)) });
    }
    if (c.opts.crash) |cr| if (cr.step == c.step.to and cr.point == .staged) {
        staged = false; // a crash leaves it behind
        return error.InjectedCrash;
    };
    // NOREPLACE: a default.json that appeared meanwhile (the daemon is not
    // up yet, but nothing is ever clobbered) wins.
    switch (linux.errno(linux.renameat2(sfd, tmp, sfd, "default.json", .{ .NOREPLACE = true }))) {
        .SUCCESS => staged = false,
        .EXIST => {
            c.say("{s}: appeared meanwhile; kept", .{sj});
            return;
        },
        else => |e| return c.failf("swap {s}: {s}", .{ sj, @tagName(e) }),
    }
    fsutil.fsyncFd(sfd) catch |e| return c.failf("fsync dir of {s}: {s}", .{ sj, @errorName(e) });
    c.say("created {s}", .{sj});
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
            out = try setKey(a, cut.text, "limits.turn_timeout", lit, cut.comment, notes) orelse return error.Unsafe;
            try notes.append(a, try std.fmt.allocPrint(a, "agents.turn_timeout = {s} -> limits.turn_timeout = {s}", .{ lit, lit }));
        } else {
            out = cut.text;
            try notes.append(a, try std.fmt.allocPrint(a, "agents.turn_timeout = {s} removed (limits.turn_timeout = \"{s}\" already wins)", .{ lit, lim.?.value.string }));
        }
        changed = true;
        doc = config.toml.parse(a, out, &td) catch return error.Unsafe;
    }
    inline for (.{ "claude", "codex" }) |name| {
        if (doc.find("agents." ++ name)) |e| if (e.value == .string and e.value.string.len > 0) {
            const lit = try a.dupe(u8, out[e.value_start..e.value_end]);
            const cut = try removeLine(a, out, e.*, notes) orelse return error.Unsafe;
            out = try setKey(a, cut.text, "agents." ++ name ++ ".command", lit, cut.comment, notes) orelse return error.Unsafe;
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

const Cut = struct { text: []const u8, comment: []const u8 };

/// `text` without the line holding entry `e` (key, value, a trailing
/// comment, returned so the new line keeps it). null if that line holds
/// anything else.
fn removeLine(a: std.mem.Allocator, text: []const u8, e: config.toml.Entry, notes: *std.ArrayList([]const u8)) !?Cut {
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
    return .{ .text = try std.mem.concat(a, u8, &.{ text[0..ls], text[end..] }), .comment = try a.dupe(u8, after) };
}

/// `key = lit` set in `text`; a new line carries `comment` (the removed
/// line's), an existing one keeps its own.
fn setKey(a: std.mem.Allocator, text: []const u8, key: []const u8, lit: []const u8, comment: []const u8, notes: *std.ArrayList([]const u8)) !?[]const u8 {
    var td: config.toml.Diag = .{};
    const doc = config.toml.parse(a, text, &td) catch {
        try notes.append(a, "intermediate file does not parse");
        return null;
    };
    const val = if (comment.len > 0 and doc.find(key) == null) try std.fmt.allocPrint(a, "{s}   {s}", .{ lit, comment }) else lit;
    return config.edit.setValue(a, text, doc, key, val) catch |e| switch (e) {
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

/// fsync `d` and every dir on `rel` (each entry durable in its parent).
fn syncChain(io: Io, d: Dir, rel: []const u8) !void {
    try fsutil.fsyncDir(d);
    var i: usize = 0;
    while (i <= rel.len) : (i += 1) {
        if (i < rel.len and rel[i] != '/') continue;
        const part = rel[0..i];
        if (part.len == 0) continue;
        var p = try d.openDir(io, part, .{ .iterate = true, .follow_symlinks = false });
        defer p.close(io);
        try fsutil.fsyncDir(p);
    }
}

/// `rel` written whole or not at all, with `mode`: a fresh tmp (an old
/// one from a crash is removed first, never written through) + fsync +
/// rename + fsync dir. Only for paths inside the daemon's own backup dir.
fn writeDurable(io: Io, d: Dir, rel: []const u8, bytes: []const u8, mode: u32) !void {
    var b: [Dir.max_path_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&b, "{s}.tmp", .{rel});
    d.deleteFile(io, tmp) catch |e| switch (e) {
        error.FileNotFound => {},
        else => return e,
    };
    {
        const f = try d.createFile(io, tmp, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer f.close(io);
        try f.writeStreamingAll(io, bytes);
        if (linux.errno(linux.fchmod(f.handle, mode & 0o777)) != .SUCCESS) return error.AccessDenied;
        try f.sync(io);
    }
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
    const by = "pelican " ++ @import("../cli/root.zig").version;
    if (Dir.cwd().statFile(ctx.io, data_path, .{})) |_| {} else |e| switch (e) {
        error.FileNotFound => {
            try ctx.out.print("data dir {s}: does not exist yet; the first start creates it in format {d}\n", .{ data_path, current_version });
            return exit.ok;
        },
        else => {
            try ctx.err.print("pelican migrate: data dir {s}: {s}\n", .{ data_path, @errorName(e) });
            return exit.failure;
        },
    }
    if (mode == .prune) {
        const removed = pruneBackups(a, ctx.io, data_path, .{ .written_by = by }, &fail) catch |e| {
            try ctx.err.print("pelican migrate: {s} ({s})\n", .{ fail.msg, @errorName(e) });
            return exit.failure;
        };
        try ctx.out.print("{s}\n", .{if (removed) "migration backups removed" else "no migration backups"});
        return exit.ok;
    }
    const rep = run(a, ctx.io, data_path, .{
        .config_path = cfg_path,
        .dry_run = true,
        .log = if (mode == .dry_run) ctx.out else null,
        .written_by = by,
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
    try testing.expect(try pruneBackups(f.arena.allocator(), testing.io, f.data, .{}, &fail));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try testing.expect(!(try pruneBackups(f.arena.allocator(), testing.io, f.data, .{}, &fail)));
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

// ------------------------------------------------------------ r1 tests

test "the store lock is taken before any step and handed over; a second owner refuses before touching anything" {
    var f = try Fixture.init();
    defer f.deinit();
    var held: ?fsutil.Lock = null;
    var o = f.opts();
    o.hold = &held;
    _ = try f.go(o);
    try testing.expect(held != null);
    defer if (held) |*l| l.release();
    // The handed-over lock is the Store's: a second migrating start, a
    // Store.open and a prune all refuse while it is held.
    try f.put("data/FORMAT", "format = 2\n");
    const cfg_before = try f.get("etc/pelican.toml");
    var fail: Fail = .{};
    try testing.expectError(error.Locked, run(f.arena.allocator(), testing.io, f.data, f.opts(), &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "another pelican daemon") != null);
    try testing.expectEqualStrings("format = 2\n", try f.get("data/FORMAT"));
    try testing.expectEqualStrings(cfg_before, try f.get("etc/pelican.toml"));
    try testing.expectError(error.Locked, pruneBackups(f.arena.allocator(), testing.io, f.data, .{}, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "running pelican daemon") != null);
    var d = try f.tmp.dir.openDir(testing.io, "data", .{});
    defer d.close(testing.io);
    try testing.expectError(error.Locked, fsutil.Lock.acquire(d, null));
    // Handed to the journal: it owns it, the Store opens under it.
    var st = try @import("store.zig").Store.open(testing.allocator, testing.io, f.data, .{ .journal = .{ .held_lock = held } });
    held = null;
    try testing.expectError(error.Locked, fsutil.Lock.acquire(d, null));
    st.close();
    var again = try fsutil.Lock.acquire(d, null);
    again.release();
}

test "a newer or unreadable FORMAT is refused before the lock file is created" {
    var f = try Fixture.init();
    defer f.deinit();
    var fail: Fail = .{};
    try f.put("data/FORMAT", "format = 99\n");
    try testing.expectError(error.NewerFormat, run(f.arena.allocator(), testing.io, f.data, f.opts(), &fail));
    try testing.expect(!f.has("data/" ++ lock_file));
    try f.put("data/FORMAT", "format = 2\nformat = 4\n");
    try testing.expectError(error.BadFormat, run(f.arena.allocator(), testing.io, f.data, f.opts(), &fail));
    try testing.expect(!f.has("data/" ++ lock_file));
    try testing.expectEqual(@as(?Found, null), parseFormat("format = 2\nformat = 2\n"));
}

test "sessions step walks by fds: symlinks anywhere in the tree are skipped, nothing outside is written" {
    var f = try Fixture.init();
    defer f.deinit();
    const aj = "{\"pelican_agent\":1,\"kind\":\"codex\"}";
    try f.tmp.dir.createDirPath(testing.io, "outside/sess");
    try f.put("outside/target.json", "keep");
    try f.put("outside/agent.json", aj);
    // s1: sessions/ is a symlink to a dir outside.
    try f.tmp.dir.createDirPath(testing.io, "data/instances/s1");
    try f.put("data/instances/s1/agent.json", aj);
    try f.tmp.dir.symLink(testing.io, "../../../outside/sess", "data/instances/s1/sessions", .{});
    // s2: agent.json is a symlink to a file outside.
    try f.tmp.dir.createDirPath(testing.io, "data/instances/s2");
    try f.tmp.dir.symLink(testing.io, "../../../outside/agent.json", "data/instances/s2/agent.json", .{});
    // s3: the instance dir itself is a symlink.
    try f.tmp.dir.symLink(testing.io, "../../outside", "data/instances/s3", .{});
    // s4: a planted stage file pointing outside is never written through.
    try f.tmp.dir.createDirPath(testing.io, "data/instances/s4/sessions");
    try f.put("data/instances/s4/agent.json", aj);
    try f.tmp.dir.symLink(testing.io, "../../../../outside/target.json", "data/instances/s4/sessions/default.json" ++ stage_suffix, .{});
    // s5: agent.json hard-linked (two links): not trusted as ours alone.
    try f.tmp.dir.createDirPath(testing.io, "data/instances/s5");
    try f.put("data/instances/s5/agent.json", aj);
    try Dir.hardLink(f.tmp.dir, "data/instances/s5/agent.json", f.tmp.dir, "outside/s5-link.json", testing.io, .{});

    var logb: [16384]u8 = undefined;
    var log: Io.Writer = .fixed(&logb);
    var o = f.opts();
    o.log = &log;
    const rep = try f.go(o);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
    try testing.expect(!rep.deferred);
    try testing.expect(!f.has("outside/sess/default.json"));
    try testing.expect(!f.has("data/instances/s2/sessions"));
    try testing.expect(!f.has("outside/sessions"));
    try testing.expect(!f.has("data/instances/s5/sessions/default.json"));
    try testing.expectEqualStrings("keep", try f.get("outside/target.json"));
    // s4 is migrated through a fresh file; the planted link is gone.
    try testing.expect(f.has("data/instances/s4/sessions/default.json"));
    try testing.expect(!f.has("data/instances/s4/sessions/default.json" ++ stage_suffix));
    try testing.expect(f.has("data/instances/a1/sessions/default.json"));
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "instances/s1/sessions: not a dir owned") != null or std.mem.indexOf(u8, log.buffered(), "instances/s1/sessions: LOOP") != null or std.mem.indexOf(u8, log.buffered(), "instances/s1/sessions: NOTDIR") != null);
}

test "sessions step skips an instance tree the daemon does not own (root only)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var f = try Fixture.init();
    defer f.deinit();
    try f.tmp.dir.createDirPath(testing.io, "data/instances/u1");
    try f.put("data/instances/u1/agent.json", "{\"pelican_agent\":1,\"kind\":\"codex\"}");
    try f.tmp.dir.createDirPath(testing.io, "data/instances/u2/sessions");
    try f.put("data/instances/u2/agent.json", "{\"pelican_agent\":1,\"kind\":\"codex\"}");
    const a = f.arena.allocator();
    const z1 = try std.fmt.allocPrintSentinel(a, "{s}/instances/u1", .{f.data}, 0);
    const z2 = try std.fmt.allocPrintSentinel(a, "{s}/instances/u2/sessions", .{f.data}, 0);
    _ = linux.chown(z1, 65534, 65534);
    _ = linux.chown(z2, 65534, 65534);
    _ = try f.go(f.opts());
    try testing.expect(!f.has("data/instances/u1/sessions"));
    try testing.expect(!f.has("data/instances/u2/sessions/default.json"));
    try testing.expect(f.has("data/instances/a1/sessions/default.json"));
}

fn rejectAll(_: std.mem.Allocator, _: []const u8) bool {
    return false;
}

test "a converted session the reader would not take is not installed; agent.json stays" {
    var f = try Fixture.init();
    defer f.deinit();
    var o = f.opts();
    o.session_check = rejectAll;
    _ = try f.go(o);
    try testing.expect(!f.has("data/instances/a1/sessions/default.json"));
    try testing.expect(f.has("data/instances/a1/agent.json"));
    var f2 = try Fixture.init();
    defer f2.deinit();
    var o2 = f2.opts();
    o2.session_max = 16;
    _ = try f2.go(o2);
    try testing.expect(!f2.has("data/instances/a1/sessions/default.json"));
}

var hook_edit: []const u8 = "";
fn operatorEdits(path: []const u8) void {
    var d = Dir.cwd();
    d.writeFile(testing.io, .{ .sub_path = path, .data = hook_edit }) catch {};
}

test "an operator's config edit during the rewrite wins: step deferred, retried next start with a new backup" {
    var f = try Fixture.init();
    defer f.deinit();
    const edited = legacy_cfg ++ "# edited by the operator\n";
    hook_edit = edited;
    config_edit_hook = operatorEdits;
    defer config_edit_hook = null;
    const rep = try f.go(f.opts());
    config_edit_hook = null;
    try testing.expect(rep.deferred);
    try testing.expectEqualStrings(edited, try f.get("etc/pelican.toml"));
    try testing.expectEqual(@as(u32, 2), parseFormat(try f.get("data/FORMAT")).?.version);
    try testing.expect(!f.has("data/instances/a1/sessions")); // later steps wait
    // Next start: the operator's version is migrated; its bytes get their
    // own numbered backup next to the first.
    const r2 = try f.go(f.opts());
    try testing.expect(!r2.deferred);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
    const cfg = try f.get("etc/pelican.toml");
    try testing.expect(std.mem.indexOf(u8, cfg, "# edited by the operator") != null);
    try testing.expect(std.mem.indexOf(u8, cfg, "[agents.claude]\ncommand = \"/opt/claude/bin/claude\"   # pinned") != null);
    try testing.expectEqualStrings(legacy_cfg, try f.get("data/" ++ backup_dir ++ "/v3-config-keys/config/pelican.toml"));
    try testing.expectEqualStrings(edited, try f.get("data/" ++ backup_dir ++ "/v3-config-keys/config/pelican.toml.1"));
}

test "config rewrite keeps trailing comments and the backup keeps the original mode" {
    var f = try Fixture.init();
    defer f.deinit();
    const z = try std.fmt.allocPrintSentinel(f.arena.allocator(), "{s}", .{f.cfg}, 0);
    _ = linux.chmod(z, 0o640);
    _ = try f.go(f.opts());
    const cfg = try f.get("etc/pelican.toml");
    try testing.expect(std.mem.indexOf(u8, cfg, "turn_timeout = \"90s\"   # long turns") != null);
    var bd = try f.tmp.dir.openDir(testing.io, "data/" ++ backup_dir ++ "/v3-config-keys/config", .{});
    defer bd.close(testing.io);
    const st = try bd.statFile(testing.io, "pelican.toml", .{});
    try testing.expectEqual(@as(u32, 0o640), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
}

test "prune: refused while a step is pending, finishes a leftover tombstone, keeps backups when fsync fails" {
    var f = try Fixture.init();
    defer f.deinit();
    var fail: Fail = .{};
    const a = f.arena.allocator();
    // Deferred at the config step: FORMAT behind, backups kept.
    var o = f.opts();
    o.crash = .{ .step = 3, .point = .format_full };
    _ = try f.go(o);
    try testing.expect(f.has("data/" ++ backup_dir));
    try testing.expectError(error.Pending, pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "pending") != null);
    try testing.expect(f.has("data/" ++ backup_dir));
    _ = try f.go(f.opts());
    // fsync failure after the rename: put back.
    prune_fsync_fail = true;
    try testing.expectError(error.MigrationFailed, pruneBackups(a, testing.io, f.data, .{}, &fail));
    prune_fsync_fail = false;
    try testing.expect(f.has("data/" ++ backup_dir));
    try testing.expect(!f.has("data/" ++ pruning_dir));
    // A crash mid-removal left a tombstone: the next prune finishes it.
    try f.tmp.dir.createDirPath(testing.io, "data/" ++ pruning_dir ++ "/v3-config-keys");
    try testing.expect(try pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(!f.has("data/" ++ pruning_dir));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try f.tmp.dir.createDirPath(testing.io, "data/" ++ pruning_dir);
    try testing.expect(try pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(!f.has("data/" ++ pruning_dir));
}

test "store lock: an existing lock file opens without O_CREAT" {
    var f = try Fixture.init();
    defer f.deinit();
    try f.put("data/" ++ lock_file, "");
    var d = try f.tmp.dir.openDir(testing.io, "data", .{});
    defer d.close(testing.io);
    var l = try fsutil.Lock.acquire(d, null);
    l.release();
}
