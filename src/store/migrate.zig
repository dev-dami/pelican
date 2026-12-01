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
//!   1. stages the new bytes (O_CREAT|O_EXCL, never through an existing
//!      file) and fsyncs them,
//!   2. installs them without replacing anything (renameat2 NOREPLACE, or
//!      linkat + unlinkat where that is not supported) and fsyncs the
//!      directory,
//!   3. and only then FORMAT is rewritten (tmp + fsync + rename + fsync dir)
//!      with the step's version.
//!
//! No step rewrites an existing file of the operator's, so none keeps a
//! backup now (a `migrate-backup/` an earlier alpha left is still pruned).
//!
//! A step that cannot finish for a reason that may pass (out of space, one
//! instance's session file that could not be installed) defers: FORMAT stays
//! at the last finished step, the daemon starts, the next start retries.
//!
//! The daemon never rewrites the operator's config file. Step 3 (which a
//! v0.3 alpha used for that) is kept as a no-op so a data dir already at
//! format 3 or 4 reads correctly; deprecated config keys keep working with a
//! warning, and `pelican migrate --config [--dry-run]` rewrites them on
//! request (config lock, backup beside the file, diff printed).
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
    /// A step deferred (out of space, a session file that could not be
    /// installed): it and the steps after it run at the next start (the
    /// daemon starts anyway; every step is idempotent).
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
    .{ .to = 3, .name = "config-keys", .about = "pelican.toml: not rewritten at start (the daemon never edits it); deprecated keys still work, `pelican migrate --config` rewrites them", .apply = stepConfig },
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
    /// An item of the step was skipped for an error that may pass (the
    /// daemon still starts): FORMAT must not move past this step.
    incomplete: bool = false,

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

    /// One item of the step failed for a reason that may pass: log it, leave
    /// the item as it was, and keep FORMAT behind this step (the daemon
    /// still starts; the next start retries).
    fn skip(c: *StepCtx, comptime fmt: []const u8, args: anytype) void {
        c.incomplete = true;
        c.say(fmt ++ "; skipped (agent.json stays authoritative; retried at the next start)", args);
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
    if (c.incomplete) return c.deferf("an item was skipped (see above); agent.json stays authoritative for it", .{});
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
    const have_tomb = existsStrict(io, data, pruning_dir) catch |e| return pruneFail(a, fail, "{s}/{s}: {s}", .{ data_path, pruning_dir, @errorName(e) });
    if (have_tomb) {
        // A crash mid-removal: the tombstone is already out of the way. Its
        // rename may never have been made durable (a crash does not say),
        // so it is fsynced now and nothing is deleted until that worked.
        syncPrune(data) catch |e| return pruneFail(a, fail, "{s}/{s} left by an earlier prune is not removed: fsync of {s} failed ({s}); it is retried at the next prune", .{ data_path, pruning_dir, data_path, @errorName(e) });
        data.deleteTree(io, pruning_dir) catch |e| return pruneFail(a, fail, "{s}/{s}: {s} (removed at the next prune)", .{ data_path, pruning_dir, @errorName(e) });
        removed = true;
    }
    const have = existsStrict(io, data, backup_dir) catch |e| return pruneFail(a, fail, "{s}/{s}: {s}", .{ data_path, backup_dir, @errorName(e) });
    if (!have) {
        if (removed) fsutil.fsyncDir(data) catch {};
        return removed;
    }
    // Renamed away first, so a crash mid-removal never leaves a half
    // backup that looks whole. Nothing under it is deleted until that
    // rename is known durable.
    Dir.rename(data, backup_dir, data, pruning_dir, io) catch |e| return pruneFail(a, fail, "{s}/{s}: {s}", .{ data_path, backup_dir, @errorName(e) });
    syncPrune(data) catch |e| {
        // Not durable: put the backups back rather than remove what a
        // crash could still need. "Kept" is said only when that worked.
        const back: ?anyerror = if (prune_rollback_fail) error.InputOutput else if (Dir.rename(data, pruning_dir, data, backup_dir, io)) |_| null else |re| re;
        if (back) |re| return pruneFail(a, fail, "{s}: fsync failed ({s}) and the backups could not be put back ({s}); they are in {s}/{s} and are removed by the next prune once its fsync works; rename the dir back to {s} to keep them", .{ data_path, @errorName(e), @errorName(re), data_path, pruning_dir, backup_dir });
        fsutil.fsyncDir(data) catch |fe| return pruneFail(a, fail, "{s}: fsync failed ({s}); the backups are back in {s} but putting them back may not be durable ({s})", .{ data_path, @errorName(e), backup_dir, @errorName(fe) });
        return pruneFail(a, fail, "{s}: fsync failed ({s}); migration backups kept", .{ data_path, @errorName(e) });
    };
    data.deleteTree(io, pruning_dir) catch |e| return pruneFail(a, fail, "{s}/{s}: {s} (removed at the next prune)", .{ data_path, pruning_dir, @errorName(e) });
    fsutil.fsyncDir(data) catch {};
    return true;
}

fn pruneFail(a: std.mem.Allocator, fail: *Fail, comptime fmt: []const u8, args: anytype) Error {
    fail.msg = std.fmt.allocPrint(a, fmt, args) catch "prune failed";
    return error.MigrationFailed;
}

/// Test hooks: the fsync after the prune rename fails; the rename back
/// after such a failure fails.
var prune_fsync_fail: bool = false;
var prune_rollback_fail: bool = false;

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
    // No-op by design (d5-migrate r2): the daemon never rewrites the
    // operator's config file. The step number stays so a dir already at
    // format 3 or 4 is read correctly.
    c.say("pelican.toml is not touched at start; deprecated keys still work (the daemon warns); `pelican migrate --config` rewrites them", .{});
}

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
        else => |e| return c.skip("{s}/instances: {s}", .{ c.data_path, @tagName(e) }),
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
        if (linux.errno(n) != .SUCCESS) return c.skip("list instances: {s}", .{@tagName(linux.errno(n))});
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
    // Rule for every retry: a visible file never proves the earlier attempt
    // was durable. An instance is done only after its sessions dir and the
    // instance dir were fsynced in THIS run; any error other than ENOENT
    // marks the step incomplete (FORMAT stays).
    var sfd: i32 = -1;
    defer if (sfd >= 0) closeFd(sfd);
    const sr = openSessionsDir(idir);
    switch (linux.errno(sr)) {
        .SUCCESS => {
            sfd = @intCast(sr);
            if (!ownedDir(sfd)) {
                c.say("{s}/sessions: not a dir owned by uid {d}; skipped", .{ where, linux.geteuid() });
                return;
            }
            if (!c.opts.dry_run) if (!cleanStage(c, sfd, where)) return;
            var x: linux.Statx = undefined;
            const xe = statxDefault(sfd, &x);
            switch (xe) {
                .NOENT => {},
                .SUCCESS => {
                    if (c.opts.dry_run) return;
                    _ = syncBoth(c, sfd, idir, where);
                    return;
                },
                else => return c.skip("{s}: {s}", .{ sj, @tagName(xe) }),
            }
        },
        .NOENT => {},
        // A symlink or non-directory where sessions/ belongs is refused for
        // good, like a foreign owner above: logged, never migrated, and it
        // does not hold FORMAT back. Anything else (EACCES, EIO) may pass.
        .LOOP, .NOTDIR => |e| {
            c.say("{s}/sessions: {s} (not a dir owned by uid {d}); skipped for good", .{ where, @tagName(e), linux.geteuid() });
            return;
        },
        else => |e| return c.skip("{s}/sessions: {s}", .{ where, @tagName(e) }),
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
            else => |e| return c.skip("mkdir {s}/sessions: {s}", .{ where, @tagName(e) }),
        }
        fsutil.fsyncFd(idir) catch |e| return c.skip("fsync {s}: {s}", .{ where, @errorName(e) });
        const r2 = linux.openat(idir, "sessions", dir_flags, 0);
        if (linux.errno(r2) != .SUCCESS) return c.skip("{s}/sessions: {s}", .{ where, @tagName(linux.errno(r2)) });
        sfd = @intCast(r2);
        if (!ownedDir(sfd)) {
            c.say("{s}/sessions: not a dir owned by uid {d}; skipped", .{ where, linux.geteuid() });
            return;
        }
    }
    // Stage: a fresh file (O_EXCL), never written through anything there.
    // Any staging, install or fsync error below skips this instance (the
    // stage file is removed, agent.json stays what the daemon reads) and
    // keeps FORMAT behind this step; the daemon still starts.
    const tmp = "default.json" ++ stage_suffix;
    switch (linux.errno(linux.unlinkat(sfd, tmp, 0))) {
        .SUCCESS, .NOENT => {},
        else => |e| return c.skip("{s}/sessions/{s}: {s}", .{ where, tmp, @tagName(e) }),
    }
    const tr = linux.openat(sfd, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(tr) != .SUCCESS) return c.skip("stage {s}: {s}", .{ sj, @tagName(linux.errno(tr)) });
    const tfd: i32 = @intCast(tr);
    var staged = true;
    defer if (staged) {
        _ = linux.unlinkat(sfd, tmp, 0);
    };
    {
        defer closeFd(tfd);
        if (inject.stage_fail) {
            inject.stage_fail = false;
            return c.skip("stage {s}: NOSPC", .{sj});
        }
        var off: usize = 0;
        while (off < blob.len) {
            const w = linux.write(tfd, blob[off..].ptr, blob.len - off);
            switch (linux.errno(w)) {
                .SUCCESS => off += w,
                .INTR => {},
                else => |e| return c.skip("stage {s}: {s}", .{ sj, @tagName(e) }),
            }
        }
        const fr = linux.fsync(tfd);
        if (linux.errno(fr) != .SUCCESS) return c.skip("fsync {s}: {s}", .{ sj, @tagName(linux.errno(fr)) });
    }
    if (c.opts.crash) |cr| if (cr.step == c.step.to and cr.point == .staged) {
        staged = false; // a crash leaves it behind
        return error.InjectedCrash;
    };
    // Never replaces: a default.json that appeared meanwhile (the daemon is
    // not up yet, but nothing is ever clobbered) wins.
    switch (installNoReplace(sfd, tmp, "default.json")) {
        .SUCCESS => staged = false,
        .EXIST => {
            c.say("{s}: appeared meanwhile; kept", .{sj});
            _ = syncBoth(c, sfd, idir, where);
            return;
        },
        else => |e| return c.skip("install {s}: {s}", .{ sj, @tagName(e) }),
    }
    if (!syncBoth(c, sfd, idir, where)) return;
    c.say("created {s}", .{sj});
}

fn openSessionsDir(idir: i32) usize {
    if (inject.open_errno) |ie| {
        inject.open_errno = null;
        return @bitCast(-@as(isize, @intFromEnum(ie)));
    }
    return linux.openat(idir, "sessions", dir_flags, 0);
}

fn statxDefault(sfd: i32, x: *linux.Statx) linux.E {
    if (inject.statx_errno) |ie| {
        inject.statx_errno = null;
        return ie;
    }
    return linux.errno(linux.statx(sfd, "default.json", linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, x));
}

fn syncDir(fd: i32) !void {
    inject.sync_calls += 1;
    if (inject.dir_fsync_fail) {
        inject.dir_fsync_fail = false;
        return error.InputOutput;
    }
    try fsutil.fsyncFd(fd);
}

/// The sessions dir, then the instance dir (it holds the sessions entry):
/// both fsynced, or the instance is incomplete. true = durable.
fn syncBoth(c: *StepCtx, sfd: i32, idir: i32, where: []const u8) bool {
    syncDir(sfd) catch |e| {
        c.skip("fsync {s}/sessions: {s} (default.json may not be durable)", .{ where, @errorName(e) });
        return false;
    };
    syncDir(idir) catch |e| {
        c.skip("fsync {s}: {s} (sessions/ may not be durable)", .{ where, @errorName(e) });
        return false;
    };
    return true;
}

/// A staging file left by an earlier run (it is ours: fixed name in a
/// daemon-owned dir; unlinkat never follows). Gone, and the unlink fsynced:
/// this covers a crash between linkat and unlinkat of the link fallback
/// (the stage and the target are one inode, nlink 2; the unlink makes it 1)
/// as much as a stage that never became the target. false = incomplete.
fn cleanStage(c: *StepCtx, sfd: i32, where: []const u8) bool {
    switch (linux.errno(linux.unlinkat(sfd, "default.json" ++ stage_suffix, 0))) {
        .NOENT => return true,
        .SUCCESS => {},
        else => |e| {
            c.skip("{s}/sessions/default.json{s}: {s}", .{ where, stage_suffix, @tagName(e) });
            return false;
        },
    }
    syncDir(sfd) catch |e| {
        c.skip("fsync {s}/sessions after removing a leftover stage: {s}", .{ where, @errorName(e) });
        return false;
    };
    return true;
}

/// Test hooks: one injected failure each, consumed when it fires.
const Inject = struct {
    /// openat of sessions/ returns this errno instead.
    open_errno: ?linux.E = null,
    /// statx of sessions/default.json returns this errno instead.
    statx_errno: ?linux.E = null,
    /// Every directory fsync of the sessions step (counted, not injected).
    sync_calls: u32 = 0,
    /// What renameat2(NOREPLACE) returns instead of its real result.
    rename_errno: ?linux.E = null,
    /// The dir fsync after the install fails.
    dir_fsync_fail: bool = false,
    /// Writing the stage file fails (no space).
    stage_fail: bool = false,
};
var inject: Inject = .{};

/// `dst` created from `tmp` in `sfd` without ever replacing an existing
/// file. renameat2(RENAME_NOREPLACE) first; a filesystem or kernel that
/// does not have it (EINVAL, EOPNOTSUPP, ENOSYS) gets linkat(tmp -> dst),
/// which fails with EEXIST when `dst` exists, then unlinkat(tmp). Returns
/// the errno (.EXIST: `dst` was there; nothing replaced). When the link
/// worked but the stage file could not be unlinked the unlink's errno is
/// returned: the install itself stands, the caller's cleanup retries.
fn installNoReplace(sfd: i32, tmp: [:0]const u8, dst: [:0]const u8) linux.E {
    var e: linux.E = undefined;
    if (inject.rename_errno) |ie| {
        // Injected: the syscall is not made at all.
        inject.rename_errno = null;
        e = ie;
    } else e = linux.errno(linux.renameat2(sfd, tmp, sfd, dst, .{ .NOREPLACE = true }));
    switch (e) {
        .INVAL, .OPNOTSUPP, .NOSYS => {},
        else => return e,
    }
    const lr = linux.errno(linux.linkat(sfd, tmp, sfd, dst, 0));
    if (lr != .SUCCESS) return lr;
    return linux.errno(linux.unlinkat(sfd, tmp, 0));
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
            out = try keepComment(a, cut.text, "limits.turn_timeout", cut.comment, notes) orelse return error.Unsafe;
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
/// line's), an existing one keeps its own and gets `comment` appended (the
/// destination that already exists takes precedence; the legacy line's
/// comment is not lost).
fn setKey(a: std.mem.Allocator, text: []const u8, key: []const u8, lit: []const u8, comment: []const u8, notes: *std.ArrayList([]const u8)) !?[]const u8 {
    var td: config.toml.Diag = .{};
    const doc = config.toml.parse(a, text, &td) catch {
        try notes.append(a, "intermediate file does not parse");
        return null;
    };
    const existing = doc.find(key) != null;
    const val = if (comment.len > 0 and !existing) try std.fmt.allocPrint(a, "{s}   {s}", .{ lit, comment }) else lit;
    const out = config.edit.setValue(a, text, doc, key, val) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InlineTable => {
            try notes.append(a, try std.fmt.allocPrint(a, "cannot add {s}: its table is an inline table", .{key}));
            return null;
        },
    };
    if (existing and comment.len > 0) return keepComment(a, out, key, comment, notes);
    return out;
}

/// `comment` appended to the line that holds `key` in `text`.
fn keepComment(a: std.mem.Allocator, text: []const u8, key: []const u8, comment: []const u8, notes: *std.ArrayList([]const u8)) !?[]const u8 {
    if (comment.len == 0) return text;
    var td: config.toml.Diag = .{};
    const doc = config.toml.parse(a, text, &td) catch {
        try notes.append(a, "intermediate file does not parse");
        return null;
    };
    const e = doc.find(key) orelse {
        try notes.append(a, try std.fmt.allocPrint(a, "internal: {s} not found to keep a comment on", .{key}));
        return null;
    };
    const eol = std.mem.indexOfScalarPos(u8, text, e.value_end, '\n') orelse text.len;
    var end = eol;
    while (end > e.value_end and (text[end - 1] == ' ' or text[end - 1] == '\t' or text[end - 1] == '\r')) end -= 1;
    return try std.mem.concat(a, u8, &.{ text[0..end], "   ", comment, text[end..] });
}

// ------------------------------------------------------------ fs helpers

/// false only when `name` is absent (ENOENT); any other stat error is an
/// error, not "absent": prune must not call a dir it cannot stat missing.
fn existsStrict(io: Io, d: Dir, name: []const u8) !bool {
    _ = d.statFile(io, name, .{ .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound => return false,
        else => return e,
    };
    return true;
}

/// Lenient form for reporting: an entry that cannot be stat'ed counts as
/// there.
fn exists(io: Io, d: Dir, name: []const u8) bool {
    return existsStrict(io, d, name) catch true;
}

// ------------------------------------------------------------ explicit config migration

pub const ConfigOutcome = enum { no_file, nothing_to_do, would_rewrite, rewritten };

/// Test hook: after a successful write, report this error instead (a
/// failed directory fsync cannot be provoked on a real fs).
var config_write_inject: ?config.safefile.Error = null;

/// Unified-diff-ish listing of the lines that differ (`- old`, `+ new`).
fn writeLineDiff(a: std.mem.Allocator, old: []const u8, new: []const u8, w: *Io.Writer) !void {
    var ol: std.ArrayList([]const u8) = .empty;
    var nl: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, old, '\n');
    while (it.next()) |l| try ol.append(a, l);
    it = std.mem.splitScalar(u8, new, '\n');
    while (it.next()) |l| try nl.append(a, l);
    var pre: usize = 0;
    while (pre < ol.items.len and pre < nl.items.len and std.mem.eql(u8, ol.items[pre], nl.items[pre])) pre += 1;
    var suf: usize = 0;
    while (suf < ol.items.len - pre and suf < nl.items.len - pre and std.mem.eql(u8, ol.items[ol.items.len - 1 - suf], nl.items[nl.items.len - 1 - suf])) suf += 1;
    const o = ol.items[pre .. ol.items.len - suf];
    const n = nl.items[pre .. nl.items.len - suf];
    // Longest common subsequence of the differing middle (bounded: a huge
    // middle is listed whole).
    const cells = (o.len + 1) * (n.len + 1);
    if (cells > (1 << 20)) {
        for (o) |l| try w.print("- {s}\n", .{l});
        for (n) |l| try w.print("+ {s}\n", .{l});
        return;
    }
    const lcs = try a.alloc(u32, cells);
    const cols = n.len + 1;
    @memset(lcs, 0);
    var i: usize = o.len;
    while (i > 0) {
        i -= 1;
        var j: usize = n.len;
        while (j > 0) {
            j -= 1;
            lcs[i * cols + j] = if (std.mem.eql(u8, o[i], n[j])) lcs[(i + 1) * cols + j + 1] + 1 else @max(lcs[(i + 1) * cols + j], lcs[i * cols + j + 1]);
        }
    }
    i = 0;
    var j: usize = 0;
    while (i < o.len or j < n.len) {
        if (i < o.len and j < n.len and std.mem.eql(u8, o[i], n[j])) {
            i += 1;
            j += 1;
        } else if (j >= n.len or (i < o.len and lcs[(i + 1) * cols + j] >= lcs[i * cols + j + 1])) {
            try w.print("- {s}\n", .{o[i]});
            i += 1;
        } else {
            try w.print("+ {s}\n", .{n[j]});
            j += 1;
        }
    }
}

/// A new file `<path>.pelican-bak[.N]` beside the config (first free name,
/// O_EXCL, never through anything there) holding `bytes` with the original
/// mode and, as root, owner. Returns its path.
fn writeConfigBackup(a: std.mem.Allocator, tg: *const config.safefile.Target, bytes: []const u8, f: *config.safefile.Fail) ![]const u8 {
    var sx: linux.Statx = undefined;
    const have = linux.errno(linux.statx(tg.dir, tg.name, linux.AT.SYMLINK_NOFOLLOW, .{ .MODE = true, .UID = true, .GID = true }, &sx)) == .SUCCESS;
    var n: u32 = 0;
    while (n < 100) : (n += 1) {
        const suffix = if (n == 0) "" else try std.fmt.allocPrint(a, ".{d}", .{n});
        const name = try std.fmt.allocPrintSentinel(a, "{s}.pelican-bak{s}", .{ tg.name, suffix }, 0);
        const r = linux.openat(tg.dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .EXIST => continue,
            else => |e| {
                f.msg = try std.fmt.allocPrint(a, "backup {s}.pelican-bak{s}: {s}; nothing was changed", .{ tg.path, suffix, @tagName(e) });
                return error.BackupFailed;
            },
        }
        const fd: i32 = @intCast(r);
        var ok = false;
        defer {
            closeFd(fd);
            if (!ok) _ = linux.unlinkat(tg.dir, name, 0);
        }
        var off: usize = 0;
        while (off < bytes.len) {
            const w = linux.write(fd, bytes[off..].ptr, bytes.len - off);
            switch (linux.errno(w)) {
                .SUCCESS => off += w,
                .INTR => {},
                else => |e| {
                    f.msg = try std.fmt.allocPrint(a, "backup {s}.pelican-bak{s}: write: {s}; nothing was changed", .{ tg.path, suffix, @tagName(e) });
                    return error.BackupFailed;
                },
            }
        }
        if (have) {
            if (linux.geteuid() == 0) _ = linux.fchown(fd, sx.uid, sx.gid);
            _ = linux.fchmod(fd, sx.mode & 0o777);
        }
        if (linux.errno(linux.fsync(fd)) != .SUCCESS or linux.errno(linux.fsync(tg.dir)) != .SUCCESS) {
            f.msg = try std.fmt.allocPrint(a, "backup {s}.pelican-bak{s}: fsync failed; nothing was changed", .{ tg.path, suffix });
            return error.BackupFailed;
        }
        ok = true;
        return std.fmt.allocPrint(a, "{s}.pelican-bak{s}", .{ tg.path, suffix });
    }
    f.msg = try std.fmt.allocPrint(a, "{s}: 100 backups beside the config already; remove old *.pelican-bak files", .{tg.path});
    return error.BackupFailed;
}

/// `pelican migrate --config [--dry-run]`: the deprecated keys of the
/// config file at `path` rewritten (agents.turn_timeout ->
/// limits.turn_timeout, scalar agents.claude / agents.codex ->
/// [agents.<name>] command), the one place a config file is rewritten for
/// the operator. It takes the config lock (writers cooperating through
/// safefile wait), keeps a copy of the original beside the file
/// (`pelican.toml.pelican-bak`), prints the diff and the backup path, and
/// replaces the file only while it still holds the bytes it read
/// (`writeExpect`). The residual race: an editor that does not take the
/// lock and saves in the few syscalls between that last re-read and the
/// rename is overwritten; its text is lost, the backup holds the bytes that
/// were migrated. Run it while nobody edits the file.
pub fn migrateConfig(a: std.mem.Allocator, path: []const u8, dry_run: bool, out: *Io.Writer, fail: *Fail) !ConfigOutcome {
    var f: config.safefile.Fail = .{};
    var tg = config.safefile.open(a, path, false, &f) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}: {s}", .{ path, if (f.msg.len > 0) f.msg else "cannot open" }) catch "cannot open the config file";
        return e;
    };
    defer tg.close();
    if (!dry_run) tg.lock(a, config.safefile.lock_timeout_ms, &f) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}: {s}; another config writer holds the lock, try again", .{ path, f.msg }) catch "config lock busy";
        return e;
    };
    const text = (tg.read(a, config.max_file_bytes, &f) catch |e| {
        fail.msg = std.fmt.allocPrint(a, "{s}: {s}", .{ path, f.msg }) catch "cannot read the config file";
        return e;
    }) orelse {
        try out.print("{s}: no such file; nothing to migrate\n", .{path});
        return .no_file;
    };
    var notes: std.ArrayList([]const u8) = .empty;
    const new = rewriteConfigText(a, text, &notes) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Unsafe => {
            for (notes.items) |n| try out.print("{s}: {s}\n", .{ path, n });
            fail.msg = std.fmt.allocPrint(a, "{s}: deprecated keys cannot be rewritten with certainty (they still work); edit them by hand", .{path}) catch "not rewritten";
            return error.Unsafe;
        },
    } orelse {
        try out.print("{s}: no deprecated keys; nothing to do\n", .{path});
        return .nothing_to_do;
    };
    for (notes.items) |n| try out.print("{s}: {s}{s}\n", .{ path, if (dry_run) "would rewrite " else "rewrite ", n });
    try writeLineDiff(a, text, new, out);
    if (dry_run) {
        try out.print("dry run: {s} not changed\n", .{path});
        return .would_rewrite;
    }
    const bak = writeConfigBackup(a, &tg, text, &f) catch |e| {
        fail.msg = if (f.msg.len > 0) f.msg else "backup failed; nothing was changed";
        return e;
    };
    try out.print("backup: {s}\n", .{bak});
    tg.writeExpect(a, new, text, &f) catch |e| {
        fail.msg = switch (e) {
            error.Changed => std.fmt.allocPrint(a, "{s} was edited while it was being rewritten; left as it is now (backup {s}); run the command again", .{ path, bak }) catch "config changed",
            error.WrittenNotDurable => std.fmt.allocPrint(a, "{s} was replaced but the change may not be durable: {s} (backup {s})", .{ path, f.msg, bak }) catch "written, not durable",
            else => std.fmt.allocPrint(a, "{s}: {s}; the file is unchanged (backup {s})", .{ path, if (f.msg.len > 0) f.msg else "cannot write", bak }) catch "cannot write",
        };
        return e;
    };
    if (config_write_inject) |ie| {
        fail.msg = std.fmt.allocPrint(a, "{s} was replaced but the change may not be durable: injected (backup {s})", .{ path, bak }) catch "written, not durable";
        return ie;
    }
    try out.print("{s}: rewritten (backup {s}); the settings mean what they did before\n", .{ path, bak });
    return .rewritten;
}

// ------------------------------------------------------------ CLI

const usage = "usage: pelican migrate [--check | --dry-run | --prune] [--data-dir DIR] [--config-dir DIR]\n       pelican migrate --config [--dry-run] [--config-dir DIR]";

/// `pelican migrate`: report (never apply) the data dir's format.
/// --check: exit 0 when current, 3 when a migration is pending, 1 when the
/// daemon would refuse the dir. --dry-run (the default): list what the next
/// start would change. --prune: remove the migration backups. --config
/// [--dry-run]: rewrite the deprecated keys of pelican.toml (the only way
/// they are ever rewritten: the daemon never edits the config file).
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    const Mode = enum { check, dry_run, prune };
    var mode: Mode = .dry_run;
    var data_flag: ?[]const u8 = null;
    var cfg_flag: ?[]const u8 = null;
    var config_mode = false;
    var dry_explicit = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--config")) config_mode = true else if (std.mem.eql(u8, arg, "--check")) mode = .check else if (std.mem.eql(u8, arg, "--dry-run")) {
            mode = .dry_run;
            dry_explicit = true;
        } else if (std.mem.eql(u8, arg, "--prune")) mode = .prune else if (std.mem.eql(u8, arg, "--data-dir") or std.mem.eql(u8, arg, "--config-dir")) {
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
    if (config_mode and (mode != .dry_run or data_flag != null)) {
        try ctx.err.print("pelican migrate: --config takes only --dry-run and --config-dir\n{s}\n", .{usage});
        return exit.usage;
    }
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cfg_path = if (cfg_flag) |d| try std.fs.path.join(a, &.{ d, config.file_name }) else config.resolvePath(a, ctx.env, null) catch "";
    if (config_mode) {
        if (cfg_path.len == 0) {
            try ctx.err.print("pelican migrate: no config file path (use --config-dir DIR or PELICAN_CONFIG)\n", .{});
            return exit.failure;
        }
        var cf: Fail = .{};
        const outcome = migrateConfig(a, cfg_path, dry_explicit, ctx.out, &cf) catch |e| {
            try ctx.out.flush();
            try ctx.err.print("pelican migrate: {s} ({s})\n", .{ cf.msg, @errorName(e) });
            return exit.failure;
        };
        _ = outcome;
        return exit.ok;
    }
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
        _ = f;
        return .{ .sessions_layout = true, .written_by = "pelican test" };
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

test "a v0.2 dir migrates to the current format: config untouched, sessions created, agent.json kept" {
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
    try testing.expectEqual(@as(u32, 1), rep.changes); // one session
    try testing.expect(!rep.prune_after_start);
    try testing.expect(!rep.deferred);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
    // The daemon never rewrites the operator's config file.
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "pelican migrate --config") != null);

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
    // Backups an earlier (alpha) start left: pruned once nothing is pending.
    try f.tmp.dir.createDirPath(testing.io, "data/" ++ backup_dir ++ "/v3-config-keys/config");
    const rep = try f.go(f.opts());
    try testing.expectEqual(@as(u32, 0), rep.steps_run);
    try testing.expect(rep.prune_after_start);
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

test "a crash after each step's stage or swap resumes to the same result" {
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
        // Steps that stage nothing (all but sessions) never reach .staged.
        if (p == .swapped or s.to == 4) try testing.expectError(error.InjectedCrash, r) else _ = try r;
        // FORMAT never names a step that did not finish.
        if (f.has("data/FORMAT")) try testing.expect(parseFormat(try f.get("data/FORMAT")).?.version < s.to or (p == .staged and s.to < 4));
        const rep = try f.go(f.opts());
        try testing.expectEqual(@as(u32, 4), rep.to);
        try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
        try testing.expectEqualStrings(want_cfg, try f.get("etc/pelican.toml"));
        try testing.expectEqualStrings(want_s, try f.get("data/instances/a1/sessions/default.json"));
        try testing.expect(!f.has("data/instances/a1/sessions/default.json" ++ stage_suffix));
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
    try testing.expectEqual(@as(u32, 1), rep.changes);
    try testing.expect(!f.has("data/FORMAT"));
    try testing.expect(!f.has("data/" ++ lock_file));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try testing.expect(!f.has("data/instances/a1/sessions"));
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    try testing.expect(std.mem.indexOf(u8, log.buffered(), "would create instances/a1/sessions/default.json") != null);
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
    o.crash = .{ .step = 3, .point = .swapped }; // stop right after journal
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

// ------------------------------------------------------------ r2 tests

fn withSecondInstance(f: *Fixture) !void {
    try f.tmp.dir.createDirPath(testing.io, "data/instances/b2/workspace");
    try f.put("data/instances/b2/agent.json", "{\"pelican_agent\":1,\"kind\":\"codex\"}");
}

test "session install falls back to link+unlink where RENAME_NOREPLACE is unsupported, still never replacing" {
    for ([_]linux.E{ .INVAL, .OPNOTSUPP, .NOSYS }) |en| {
        var f = try Fixture.init();
        defer f.deinit();
        inject = .{ .rename_errno = en };
        defer inject = .{};
        const rep = try f.go(f.opts());
        try testing.expect(!rep.deferred);
        try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
        try testing.expect(f.has("data/instances/a1/sessions/default.json"));
        try testing.expect(!f.has("data/instances/a1/sessions/default.json" ++ stage_suffix));
        try testing.expect(inject.rename_errno == null); // the injection fired
    }
    // The fallback is still no-replace: an existing target is EEXIST and untouched.
    var f = try Fixture.init();
    defer f.deinit();
    try f.tmp.dir.createDirPath(testing.io, "data/instances/a1/sessions");
    try f.put("data/instances/a1/sessions/keep.json", "keep");
    try f.put("data/instances/a1/sessions/new.tmp", "new");
    var d = try f.tmp.dir.openDir(testing.io, "data/instances/a1/sessions", .{});
    defer d.close(testing.io);
    inject = .{ .rename_errno = .INVAL };
    defer inject = .{};
    try testing.expectEqual(linux.E.EXIST, installNoReplace(d.handle, "new.tmp", "keep.json"));
    try testing.expectEqualStrings("keep", try f.get("data/instances/a1/sessions/keep.json"));
    inject = .{ .rename_errno = .OPNOTSUPP };
    try testing.expectEqual(linux.E.SUCCESS, installNoReplace(d.handle, "new.tmp", "fresh.json"));
    try testing.expectEqualStrings("new", try f.get("data/instances/a1/sessions/fresh.json"));
    try testing.expect(!f.has("data/instances/a1/sessions/new.tmp"));
}

test "a session that cannot be installed is skipped: stage cleaned, agent.json kept, FORMAT stays, the daemon still starts" {
    const Case = enum { rename_io, stage_nospace, dir_fsync };
    for ([_]Case{ .rename_io, .stage_nospace, .dir_fsync }) |cs| {
        var f = try Fixture.init();
        defer f.deinit();
        try withSecondInstance(&f);
        switch (cs) {
            .rename_io => inject = .{ .rename_errno = .IO },
            .stage_nospace => inject = .{ .stage_fail = true },
            .dir_fsync => inject = .{ .dir_fsync_fail = true },
        }
        defer inject = .{};
        var logb: [8192]u8 = undefined;
        var log: Io.Writer = .fixed(&logb);
        var o = f.opts();
        o.log = &log;
        // No error: the daemon starts; the step is deferred.
        const rep = try f.go(o);
        try testing.expect(rep.deferred);
        try testing.expectEqual(@as(u32, 3), parseFormat(try f.get("data/FORMAT")).?.version);
        try testing.expect(f.has("data/instances/a1/agent.json"));
        try testing.expect(!f.has("data/instances/a1/sessions/default.json" ++ stage_suffix));
        try testing.expect(std.mem.indexOf(u8, log.buffered(), "retried at the next start") != null);
        // The other instance is still converted.
        try testing.expect(f.has("data/instances/b2/sessions/default.json"));
        if (cs != .dir_fsync) try testing.expect(!f.has("data/instances/a1/sessions/default.json"));
        // The next start finishes it.
        inject = .{};
        const r2 = try f.go(f.opts());
        try testing.expect(!r2.deferred);
        try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
        try testing.expect(f.has("data/instances/a1/sessions/default.json"));
    }
}

fn nlinkOf(f: *Fixture, rel: [:0]const u8) !u32 {
    var x: linux.Statx = undefined;
    if (linux.errno(linux.statx(f.tmp.dir.handle, rel, linux.AT.SYMLINK_NOFOLLOW, .{ .NLINK = true }, &x)) != .SUCCESS) return error.TestUnexpectedResult;
    return x.nlink;
}

test "a retry redoes the dir fsyncs: default.json being visible is not proof it is durable" {
    var f = try Fixture.init();
    defer f.deinit();
    inject = .{ .dir_fsync_fail = true };
    defer inject = .{};
    const r1 = try f.go(f.opts());
    try testing.expect(r1.deferred);
    try testing.expectEqual(@as(u32, 3), parseFormat(try f.get("data/FORMAT")).?.version);
    try testing.expect(f.has("data/instances/a1/sessions/default.json")); // visible, maybe not durable
    // The retry: the fsync hook is called again (sessions dir and instance dir) before FORMAT 4.
    inject = .{};
    const r2 = try f.go(f.opts());
    try testing.expect(!r2.deferred);
    try testing.expect(inject.sync_calls >= 2);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
    // And the retry's own fsync failing keeps FORMAT behind again.
    try f.put("data/FORMAT", "format = 3\n");
    inject = .{ .dir_fsync_fail = true };
    const r3 = try f.go(f.opts());
    try testing.expect(r3.deferred);
    try testing.expectEqual(@as(u32, 3), parseFormat(try f.get("data/FORMAT")).?.version);
    inject = .{};
    try testing.expect(!(try f.go(f.opts())).deferred);
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
}

test "a crash between linkat and unlinkat leaves nlink 2 and a stage; the next run leaves nlink 1 and no stage" {
    var f = try Fixture.init();
    defer f.deinit();
    try f.tmp.dir.createDirPath(testing.io, "data/instances/a1/sessions");
    try f.put("data/instances/a1/sessions/default.json", "{}");
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.linkat(f.tmp.dir.handle, "data/instances/a1/sessions/default.json", f.tmp.dir.handle, "data/instances/a1/sessions/default.json" ++ stage_suffix, 0)));
    try testing.expectEqual(@as(u32, 2), try nlinkOf(&f, "data/instances/a1/sessions/default.json"));
    inject = .{};
    defer inject = .{};
    const r = try f.go(f.opts());
    try testing.expect(!r.deferred);
    try testing.expect(inject.sync_calls >= 3); // stage unlink, sessions dir, instance dir
    try testing.expectEqual(@as(u32, 1), try nlinkOf(&f, "data/instances/a1/sessions/default.json"));
    try testing.expect(!f.has("data/instances/a1/sessions/default.json" ++ stage_suffix));
    try testing.expectEqualStrings("{}", try f.get("data/instances/a1/sessions/default.json"));
    try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
}

test "sessions open or statx errors other than ENOENT keep FORMAT at 3; the next run finishes" {
    const Case = enum { open_acces, open_io, statx_io };
    for ([_]Case{ .open_acces, .open_io, .statx_io }) |cs| {
        var f = try Fixture.init();
        defer f.deinit();
        if (cs == .statx_io) {
            try f.tmp.dir.createDirPath(testing.io, "data/instances/a1/sessions");
            try f.put("data/instances/a1/sessions/default.json", "{}");
        }
        switch (cs) {
            .open_acces => inject = .{ .open_errno = .ACCES },
            .open_io => inject = .{ .open_errno = .IO },
            .statx_io => inject = .{ .statx_errno = .IO },
        }
        defer inject = .{};
        var logb: [8192]u8 = undefined;
        var log: Io.Writer = .fixed(&logb);
        var o = f.opts();
        o.log = &log;
        const r1 = try f.go(o);
        try testing.expect(r1.deferred);
        try testing.expectEqual(@as(u32, 3), parseFormat(try f.get("data/FORMAT")).?.version);
        try testing.expect(std.mem.indexOf(u8, log.buffered(), "retried at the next start") != null);
        inject = .{};
        const r2 = try f.go(f.opts());
        try testing.expect(!r2.deferred);
        try testing.expectEqual(@as(u32, 4), parseFormat(try f.get("data/FORMAT")).?.version);
    }
}

test "the daemon's migration leaves the config file alone, deprecated keys and all" {
    var f = try Fixture.init();
    defer f.deinit();
    _ = try f.go(f.opts());
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    var it = try f.tmp.dir.openDir(testing.io, "etc", .{ .iterate = true });
    defer it.close(testing.io);
    var n: u32 = 0;
    var iter = it.iterate();
    while (try iter.next(testing.io)) |_| n += 1;
    try testing.expectEqual(@as(u32, 1), n); // no backup, no lock file, no temp
    // A format-3 dir (a v0.3 alpha counted the config step) reads as before.
    try f.put("data/FORMAT", "format = 3\n");
    const rep = try f.go(f.opts());
    try testing.expectEqual(@as(u32, 3), rep.from);
}

test "pelican migrate --config: diff, backup beside the file with the original mode, then nothing left to do" {
    var f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const z = try std.fmt.allocPrintSentinel(a, "{s}", .{f.cfg}, 0);
    _ = linux.chmod(z, 0o640);
    var fail: Fail = .{};
    var ob: [8192]u8 = undefined;
    var w: Io.Writer = .fixed(&ob);
    // Dry run: shows the change, writes nothing (not even the lock file).
    try testing.expectEqual(ConfigOutcome.would_rewrite, try migrateConfig(a, f.cfg, true, &w, &fail));
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml"));
    try testing.expect(!f.has("etc/pelican.toml.pelican-bak"));
    try testing.expect(!f.has("etc/pelican.toml.lock"));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "- claude = \"/opt/claude/bin/claude\"") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "+ command = \"/opt/claude/bin/claude\"") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "dry run") != null);
    // For real.
    w = .fixed(&ob);
    try testing.expectEqual(ConfigOutcome.rewritten, try migrateConfig(a, f.cfg, false, &w, &fail));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "backup: ") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "etc/pelican.toml.pelican-bak") != null);
    try testing.expectEqualStrings(legacy_cfg, try f.get("etc/pelican.toml.pelican-bak"));
    var ed = try f.tmp.dir.openDir(testing.io, "etc", .{});
    defer ed.close(testing.io);
    const st = try ed.statFile(testing.io, "pelican.toml.pelican-bak", .{});
    try testing.expectEqual(@as(u32, 0o640), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
    const cfg = try f.get("etc/pelican.toml");
    try testing.expect(std.mem.indexOf(u8, cfg, "# operator comment") != null);
    try testing.expect(std.mem.indexOf(u8, cfg, "[agents.claude]\ncommand = \"/opt/claude/bin/claude\"   # pinned") != null);
    try testing.expect(std.mem.indexOf(u8, cfg, "turn_timeout = \"90s\"   # long turns") != null);
    const c2 = try config.parse(a, cfg);
    try testing.expectEqual(@as(u64, 90_000), config.effectiveTurnTimeoutMs(&c2));
    // Again: nothing to do, no second backup.
    w = .fixed(&ob);
    try testing.expectEqual(ConfigOutcome.nothing_to_do, try migrateConfig(a, f.cfg, false, &w, &fail));
    try testing.expect(!f.has("etc/pelican.toml.pelican-bak.1"));
    // A file that is not there.
    const none = try std.fs.path.join(a, &.{ f.root, "etc", "none.toml" });
    try testing.expectEqual(ConfigOutcome.no_file, try migrateConfig(a, none, false, &w, &fail));
}

test "pelican migrate --config: a replaced file whose dir fsync failed is an error that says so" {
    var f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    var fail: Fail = .{};
    var ob: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&ob);
    config_write_inject = error.WrittenNotDurable;
    defer config_write_inject = null;
    try testing.expectError(error.WrittenNotDurable, migrateConfig(a, f.cfg, false, &w, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "replaced") != null);
    try testing.expect(std.mem.indexOf(u8, fail.msg, "may not be durable") != null);
    try testing.expect(std.mem.indexOf(u8, fail.msg, "pelican.toml.pelican-bak") != null);
    try testing.expect(std.mem.indexOf(u8, try f.get("etc/pelican.toml"), "[agents.claude]") != null);
}

test "config rewrite keeps the legacy line's comment when the destination already exists" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const aa = ar.allocator();
    var notes: std.ArrayList([]const u8) = .empty;
    // limits.turn_timeout set (and winning): its line gets the legacy comment too.
    const o1 = (try rewriteConfigText(aa, "[agents]\nturn_timeout = \"90s\"   # legacy note\n[limits]\nturn_timeout = \"30m\"   # mine\n", &notes)).?;
    try testing.expectEqualStrings("[agents]\n[limits]\nturn_timeout = \"30m\"   # mine   # legacy note\n", o1);
    // The kept line has no comment of its own.
    const o2 = (try rewriteConfigText(aa, "[limits]\nturn_timeout = \"30m\"\n[agents]\nturn_timeout = \"90s\"   # legacy note\n", &notes)).?;
    try testing.expect(std.mem.indexOf(u8, o2, "turn_timeout = \"30m\"   # legacy note\n") != null);
    // limits.turn_timeout explicitly at its default: the value moves, comment kept.
    const o3 = (try rewriteConfigText(aa, "[agents]\nturn_timeout = \"90s\"   # legacy note\n[limits]\nturn_timeout = \"10m\"\n", &notes)).?;
    try testing.expectEqualStrings("[agents]\n[limits]\nturn_timeout = \"90s\"   # legacy note\n", o3);
}

test "prune: refused while a step is pending; a failed fsync rolls back and says so only when it did" {
    var f = try Fixture.init();
    defer f.deinit();
    var fail: Fail = .{};
    const a = f.arena.allocator();
    const keep = "data/" ++ backup_dir ++ "/v3-config-keys/config/pelican.toml";
    try f.tmp.dir.createDirPath(testing.io, "data/" ++ backup_dir ++ "/v3-config-keys/config");
    try f.put(keep, "orig");
    // Deferred at a step: FORMAT behind, backups kept.
    var o = f.opts();
    o.crash = .{ .step = 3, .point = .format_full };
    _ = try f.go(o);
    try testing.expectError(error.Pending, pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "pending") != null);
    try testing.expect(f.has(keep));
    _ = try f.go(f.opts());

    // fsync fails, the rename back works: "kept", and they are back.
    prune_fsync_fail = true;
    defer prune_fsync_fail = false;
    try testing.expectError(error.MigrationFailed, pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "migration backups kept") != null);
    try testing.expectEqualStrings("orig", try f.get(keep));
    try testing.expect(!f.has("data/" ++ pruning_dir));

    // fsync fails and the rename back fails: no "kept"; nothing deleted.
    prune_rollback_fail = true;
    defer prune_rollback_fail = false;
    try testing.expectError(error.MigrationFailed, pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "migration backups kept") == null);
    try testing.expect(std.mem.indexOf(u8, fail.msg, "could not be put back") != null);
    try testing.expect(f.has("data/" ++ pruning_dir ++ "/v3-config-keys/config/pelican.toml"));
    prune_rollback_fail = false;

    // The tombstone is not deleted while its rename cannot be fsynced.
    try testing.expectError(error.MigrationFailed, pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.msg, "not removed") != null);
    try testing.expect(f.has("data/" ++ pruning_dir ++ "/v3-config-keys/config/pelican.toml"));
    // With a working fsync it is finished (and a later prune finds nothing).
    prune_fsync_fail = false;
    try testing.expect(try pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(!f.has("data/" ++ pruning_dir));
    try testing.expect(!f.has("data/" ++ backup_dir));
    try testing.expect(!(try pruneBackups(a, testing.io, f.data, .{}, &fail)));
    // An empty tombstone from a crash is finished too.
    try f.tmp.dir.createDirPath(testing.io, "data/" ++ pruning_dir);
    try testing.expect(try pruneBackups(a, testing.io, f.data, .{}, &fail));
    try testing.expect(!f.has("data/" ++ pruning_dir));
}

test "prune's existence check tells absent from unreadable" {
    var f = try Fixture.init();
    defer f.deinit();
    var d = try f.tmp.dir.openDir(testing.io, "data", .{});
    defer d.close(testing.io);
    try testing.expectEqual(false, try existsStrict(testing.io, d, "nothing"));
    try f.put("data/afile", "x");
    try testing.expectEqual(true, try existsStrict(testing.io, d, "afile"));
    // A path under a regular file is ENOTDIR: an error, not "absent".
    try testing.expect(if (existsStrict(testing.io, d, "afile/child")) |_| false else |_| true);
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
