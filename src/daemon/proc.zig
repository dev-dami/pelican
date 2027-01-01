//! Named processes of an instance (ADR 0002 §1, card dx-env).
//!
//! An instance is an environment; processes inside it are first-class and
//! named. This module keeps the daemon's process table: services and
//! terminals started with `proc.start`, each in its own cgroup leaf
//! `p-<name>` of the instance group (CLONE_INTO_CGROUP), joining the
//! instance's namespace holder (its program, or the `pelican-init` anchor
//! of an instance without one: Modules.ensureHolder). Output goes to a
//! bounded ring per process (`ring_max`) that `proc.attach` replays from
//! any byte offset; input goes to the process's stdin pipe.
//!
//! Single-threaded: the server's fast tick drains every process's pipes
//! (non-blocking) and collects exits (waitid on the pidfd); `read` drains
//! the one asked about first, so an attached client sees output at once.
//! The anchor exits as soon as no process but itself is left
//! (Modules.anchorIdle), so a per-turn agent instance with nothing else
//! running holds 0 processes between turns (ADR 0001).
const std = @import("std");
const linux = std.os.linux;
const be = @import("backend.zig");
const protocol = @import("../protocol/root.zig");
const cgroup = @import("../cgroup/root.zig");
const isolation = @import("../isolation/root.zig");
const iso_backend = isolation.backend;
const fsx = @import("fsx.zig");
const loop_mod = @import("loop.zig");
const modules = @import("modules.zig");
const turn_mod = @import("turn.zig");
const interactive = @import("interactive.zig");
const Modules = modules.Modules;

/// Per-process output ring (ADR `limits.proc_ring` default).
pub const ring_max: usize = 1 << 20;
/// Named processes per instance (running or exited, kept for `list`).
pub const max_procs: usize = 32;
/// Bytes drained from one pipe per pump (keeps a tick short).
const pump_chunk: usize = 64 * 1024;
/// A restarting service waits this long between exit and relaunch.
const restart_delay_ms: i64 = 1000;

/// `on_resume`: not restarted when it exits, but started again when the
/// instance is resumed after a hibernate; `always` also does that.
pub const Restart = enum { never, on_failure, always, on_resume };

pub const ProcSpec = struct {
    name: []const u8,
    argv: []const []const u8,
    env: []const []const u8 = &.{},
    cwd: ?[]const u8 = null,
    pty: ?struct { rows: u16, cols: u16 } = null,
    restart: Restart = .never,
    durable: bool = false,
    log: bool = false,
    /// Interactive Claude (interactive.zig): `argv` holds extra CLI
    /// arguments only and may be empty.
    agent: bool = false,
    limits: struct { memory_max: ?u64 = null, pids_max: ?u32 = null, cpu_weight: ?u32 = null } = .{},
};

pub const ProcRef = struct { instance: []const u8, proc: []const u8 };

pub const Kind = enum { program, service, terminal, exec, turn, harness, anchor };

/// A bounded byte ring: the last `cap` bytes written, addressed by their
/// absolute offset since the process started.
pub const Ring = struct {
    buf: []u8 = &.{},
    /// Bytes ever written.
    total: u64 = 0,
    cap: usize = ring_max,

    pub fn deinit(r: *Ring, gpa: std.mem.Allocator) void {
        gpa.free(r.buf);
        r.* = .{};
    }

    /// Append (grows the buffer up to `cap`, then overwrites the oldest).
    pub fn write(r: *Ring, gpa: std.mem.Allocator, data: []const u8) void {
        if (data.len == 0) return;
        if (r.buf.len < r.cap) {
            const need = @min(r.cap, @as(usize, @intCast(@min(r.total, r.cap))) + data.len);
            if (need > r.buf.len) {
                const want = @min(r.cap, @max(need, r.buf.len * 2, 4096));
                if (gpa.alloc(u8, want)) |nb| {
                    const have: usize = @intCast(@min(r.total, r.buf.len));
                    const first_off = r.total - have;
                    var i: usize = 0;
                    while (i < have) : (i += 1) nb[@intCast((first_off + i) % want)] = r.buf[@intCast((first_off + i) % r.buf.len)];
                    gpa.free(r.buf);
                    r.buf = nb;
                } else |_| {}
            }
        }
        r.overwrite(data);
    }

    fn overwrite(r: *Ring, data: []const u8) void {
        if (r.buf.len == 0) {
            r.total += data.len;
            return;
        }
        for (data, 0..) |b, i| r.buf[@intCast((r.total + i) % r.buf.len)] = b;
        r.total += data.len;
    }

    /// Oldest offset still held.
    pub fn first(r: *const Ring) u64 {
        return r.total - @min(r.total, r.buf.len);
    }

    /// Copy bytes from absolute offset `from` (clamped to what is held)
    /// into `out`; returns how many.
    pub fn copyOut(r: *const Ring, from_in: u64, out: []u8) usize {
        const from = @max(from_in, r.first());
        if (from >= r.total or r.buf.len == 0) return 0;
        const n: usize = @intCast(@min(@as(u64, out.len), r.total - from));
        for (out[0..n], 0..) |*b, i| b.* = r.buf[@intCast((from + i) % r.buf.len)];
        return n;
    }
};

pub const Entry = struct {
    name: []u8,
    kind: Kind,
    argv: []const []const u8,
    env: []const []const u8,
    cwd: []const u8,
    restart: Restart,
    /// Holds name/argv/env/cwd.
    arena: std.heap.ArenaAllocator,
    pidfd: i32 = -1,
    pid: i32 = 0,
    stdin_fd: i32 = -1,
    out_fd: i32 = -1,
    err_fd: i32 = -1,
    /// The process's own leaf `p-<name>` (dir fd; -1 = no cgroup).
    cg_fd: i32 = -1,
    ring: Ring = .{},
    started_ms: i64 = 0,
    exited: bool = false,
    exit_code: ?i32 = null,
    signal: ?i32 = null,
    /// Monotonic ms a restart is due (0 = none).
    restart_at: i64 = 0,
    restarts: u32 = 0,
    attached: u32 = 0,
    stopped: bool = false,
    /// Re-adopted after a daemon restart: not our child (exit seen through
    /// the pidfd turning readable, status unknown), stdin gone.
    adopted: bool = false,
    /// Output file `instances/<n>/procs/<name>.out` (stdout and stderr of
    /// a service): read end, write end (kept for truncation), and the
    /// offset read so far. A file, not a pipe: a service survives a daemon
    /// restart without SIGPIPE, and its output is replayed after it.
    log_fd: i32 = -1,
    log_wfd: i32 = -1,
    log_off: u64 = 0,
    /// Terminal: its window size (out_fd is the pty master; input goes
    /// there too).
    rows: u16 = 24,
    cols: u16 = 80,
    /// Terminal: input taken by `proc.input` that the pty had no room for
    /// yet (from `inq_off`). The pump hands it over; a client can detach
    /// without losing it.
    inq: std.ArrayList(u8) = .empty,
    inq_off: usize = 0,
    /// Daemon-wide identity of this record, never reused (an attach is bound
    /// to it: a destroyed-and-recreated instance or a re-created process of
    /// the same name is a different record, whoever owns it).
    serial: u64 = 0,
    /// No cgroup leaf (cg_fd < 0): the instance's pid namespace, so the
    /// process's session is swept when it exits (nsSessionSweep).
    pidns_ino: u64 = 0,
    /// A live Claude: its gateway and accounting.
    live: ?*interactive.Live = null,

    fn closeFds(e: *Entry) void {
        for ([_]*i32{ &e.stdin_fd, &e.out_fd, &e.err_fd, &e.log_fd, &e.log_wfd }) |fd| {
            fsx.closeFd(fd.*);
            fd.* = -1;
        }
    }

    fn free(e: *Entry, gpa: std.mem.Allocator) void {
        e.closeFds();
        fsx.closeFd(e.pidfd);
        fsx.closeFd(e.cg_fd);
        e.ring.deinit(gpa);
        e.inq.deinit(gpa);
        if (e.live) |l| l.destroy(gpa);
        e.arena.deinit();
    }

    pub fn state(e: *const Entry) []const u8 {
        if (!e.exited) return "running";
        if (e.restart_at != 0) return "restarting";
        return "exited";
    }
};

/// Next Entry.serial (daemon-wide; 0 = "any" in `read`).
var next_serial: u64 = 1;
fn newSerial() u64 {
    const s = next_serial;
    next_serial += 1;
    return s;
}

pub const Inst = struct {
    list: std.ArrayList(*Entry) = .empty,
};

pub const Table = struct {
    map: std.StringHashMapUnmanaged(*Inst) = .empty,

    pub fn deinit(t: *Table, gpa: std.mem.Allocator) void {
        var it = t.map.iterator();
        while (it.next()) |kv| {
            // Left running, like programs: a daemon restart re-adopts the
            // services (readopt); only the daemon's handles go.
            for (kv.value_ptr.*.list.items) |e| {
                e.free(gpa);
                gpa.destroy(e);
            }
            kv.value_ptr.*.list.deinit(gpa);
            gpa.destroy(kv.value_ptr.*);
            gpa.free(kv.key_ptr.*);
        }
        t.map.deinit(gpa);
    }
};

/// Process names: `[a-z0-9-]{1,32}`, not starting with '-'; `main`,
/// `init` and the exec/turn/harness prefixes are the daemon's.
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or s[0] == '-') return false;
    for (s) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    if (std.mem.eql(u8, s, "main") or std.mem.eql(u8, s, "init")) return false;
    for ([_][]const u8{ "x-", "t-", "a-" }) |p| if (std.mem.startsWith(u8, s, p)) return false;
    return true;
}

pub fn parseSignal(s: []const u8) ?linux.SIG {
    const map = [_]struct { []const u8, linux.SIG }{
        .{ "TERM", .TERM }, .{ "KILL", .KILL }, .{ "INT", .INT }, .{ "HUP", .HUP }, .{ "STOP", .STOP }, .{ "CONT", .CONT },
    };
    for (map) |kv| if (std.ascii.eqlIgnoreCase(s, kv[0]) or (s.len > 3 and std.ascii.eqlIgnoreCase(s[0..3], "SIG") and std.ascii.eqlIgnoreCase(s[3..], kv[0]))) return kv[1];
    return null;
}

fn instOf(m: *Modules, name: []const u8) ?*Inst {
    return m.env_procs.map.get(name);
}

pub fn find(m: *Modules, inst: []const u8, proc: []const u8) ?*Entry {
    const i = instOf(m, inst) orelse return null;
    for (i.list.items) |e| if (std.mem.eql(u8, e.name, proc)) return e;
    return null;
}

/// Live named processes of `inst` (running or restarting).
pub fn liveCount(m: *Modules, inst: []const u8) usize {
    const i = instOf(m, inst) orelse return 0;
    var n: usize = 0;
    for (i.list.items) |e| if (!e.exited or e.restart_at != 0) {
        n += 1;
    };
    return n;
}

fn setNonblock(fd: i32) void {
    if (fd < 0) return;
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(fl) != .SUCCESS) return;
    _ = linux.fcntl(fd, linux.F.SETFL, fl | @as(usize, 0o4000)); // O_NONBLOCK
}

// ---- output files, launch records, ptys -------------------------------------

/// `instances/<inst>/procs/<name><ext>` beneath the data dir.
fn procPath(buf: []u8, inst: []const u8, name: []const u8, ext: []const u8) ?[:0]const u8 {
    return std.fmt.bufPrintZ(buf, "instances/{s}/procs/{s}{s}", .{ inst, name, ext }) catch null;
}

fn ensureProcDir(m: *Modules, inst: []const u8) !void {
    var pb: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/procs", .{inst}) catch return error.InvalidName;
    switch (linux.errno(linux.mkdirat(m.data_fd, rel, 0o700))) {
        .SUCCESS, .EXIST => {},
        else => |e| {
            m.setLaunchDiag("cannot create {s} beneath the data dir: {s}", .{ rel, @tagName(e) });
            return error.AccessDenied;
        },
    }
}

fn openAt(m: *Modules, rel: [:0]const u8, flags: linux.O) !i32 {
    const r = fsx.openat2(m.data_fd, rel.ptr, flags, if (flags.CREAT) 0o600 else 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) {
        m.setLaunchDiag("cannot open {s} beneath the data dir: {s}", .{ rel, @tagName(linux.errno(r)) });
        return error.AccessDenied;
    }
    return @intCast(r);
}

/// Open (append) the service's output file: the write end the child gets,
/// a read end from `log_off` (0: a fresh process replays all of it).
fn openLog(m: *Modules, inst: []const u8, e: *Entry) !void {
    try ensureProcDir(m, inst);
    var pb: [200]u8 = undefined;
    const rel = procPath(&pb, inst, e.name, ".out") orelse return error.InvalidName;
    if (e.log_wfd < 0) e.log_wfd = try openAt(m, rel, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .NOFOLLOW = true, .CLOEXEC = true });
    if (e.log_fd < 0) e.log_fd = try openAt(m, rel, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true });
    if (!e.adopted) {
        // A new process starts a new file (the ring keeps what came before).
        _ = linux.ftruncate(e.log_wfd, 0);
        e.log_off = 0;
    }
}

/// What a daemon restart needs to re-adopt a running service.
const Record = struct {
    v: u32 = 1,
    name: []const u8,
    pid: i32,
    started_ms: i64,
    restart: Restart = .never,
    restarts: u32 = 0,
    argv: []const []const u8 = &.{},
    cwd: []const u8 = "/workspace",
};

fn writeRecord(m: *Modules, a: std.mem.Allocator, inst: []const u8, e: *Entry) void {
    const blob = std.json.Stringify.valueAlloc(a, Record{ .name = e.name, .pid = e.pid, .started_ms = e.started_ms, .restart = e.restart, .restarts = e.restarts, .argv = e.argv, .cwd = e.cwd }, .{}) catch return;
    var tb: [200]u8 = undefined;
    var fb: [200]u8 = undefined;
    const tmp = procPath(&tb, inst, e.name, ".json.tmp") orelse return;
    const fin = procPath(&fb, inst, e.name, ".json") orelse return;
    ensureProcDir(m, inst) catch return;
    turn_mod.writeFileAtomic(m, tmp, fin, blob) catch |err|
        m.say("proc: {s}/{s}: launch record not saved ({s}); a daemon restart will stop it", .{ inst, e.name, @errorName(err) });
}

/// The processes to start again when a hibernated instance is resumed
/// (`restart` = on-resume or always), kept in the instance's procs dir as
/// `_resume.json` (an underscore can never be a process name).
const ResumeProc = struct {
    name: []const u8,
    restart: Restart,
    argv: []const []const u8,
    env: []const []const u8 = &.{},
    /// Relative to /workspace ("" = /workspace itself).
    cwd: []const u8 = "",
};

const ResumeFile = struct { v: u32 = 1, procs: []const ResumeProc = &.{} };

const resume_file = "_resume.json";
const resume_file_max: usize = 256 * 1024;

/// Does `e` come back when its instance is resumed? A process the user
/// stopped (proc kill TERM/KILL) never does; one that exited 0 on its own
/// is done unless it is `always`.
fn comesBack(e: *const Entry) bool {
    if (e.kind != .service or e.stopped) return false;
    if (e.restart != .always and e.restart != .on_resume) return false;
    if (!e.exited or e.restart_at != 0) return true;
    // Gone already (a graceful stop SIGTERMs it before the hibernate):
    // killed or crashed counts, a clean exit by itself does not.
    return e.restart == .on_resume and (e.signal != null or (e.exit_code orelse 1) != 0);
}

/// Before an instance's processes are stopped for a hibernate: remember
/// the ones that should come back. Removes the file when none should.
pub fn saveForResume(m: *Modules, a: std.mem.Allocator, inst: []const u8) void {
    // An old peck starts none of its saved services, so what it has saved
    // stays as it is.
    if (turn_mod.oldPeck(m, a, inst) != null) return;
    var pb: [200]u8 = undefined;
    var tb: [200]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&pb, "instances/{s}/procs/" ++ resume_file, .{inst}) catch return;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/procs/" ++ resume_file ++ ".tmp", .{inst}) catch return;
    var keep: std.ArrayList(ResumeProc) = .empty;
    if (instOf(m, inst)) |i| for (i.list.items) |e| if (comesBack(e)) {
        const cwd = if (std.mem.startsWith(u8, e.cwd, "/workspace/")) e.cwd["/workspace/".len..] else "";
        keep.append(a, .{ .name = e.name, .restart = e.restart, .argv = e.argv, .env = e.env, .cwd = cwd }) catch return;
    };
    if (keep.items.len == 0) {
        _ = linux.unlinkat(m.data_fd, fin, 0);
        return;
    }
    const blob = std.json.Stringify.valueAlloc(a, ResumeFile{ .procs = keep.items }, .{}) catch return;
    ensureProcDir(m, inst) catch return;
    turn_mod.writeFileAtomic(m, tmp, fin, blob) catch |err|
        m.say("proc: {s}: processes to restart on resume not saved ({s}); they will not come back", .{ inst, @errorName(err) });
}

/// The hibernate did not happen: forget what saveForResume wrote.
pub fn dropResume(m: *Modules, inst: []const u8) void {
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    if (turn_mod.oldPeck(m, ar.allocator(), inst) != null) return;
    var pb: [200]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&pb, "instances/{s}/procs/" ++ resume_file, .{inst}) catch return;
    _ = linux.unlinkat(m.data_fd, fin, 0);
}

/// Are there processes a resume would start again?
pub fn hasSaved(m: *Modules, inst: []const u8) bool {
    var pb: [200]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/procs/" ++ resume_file, .{inst}) catch return false;
    return (fsx.lstatAt(m.data_fd, rel.ptr) catch return true) != null;
}

/// After a successful resume: start the saved processes again. A failure is
/// returned when the peck's first process cannot start or there is no room;
/// the saved file is then untouched. Another process that cannot start now
/// stays saved for the next resume.
pub fn restoreOnResume(m: *Modules, a: std.mem.Allocator, inst: []const u8) ?protocol.ErrorBody {
    var pb: [200]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/procs/" ++ resume_file, .{inst}) catch return null;
    const fd = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(fd) != .SUCCESS) return null; // nothing saved
    defer fsx.closeFd(@intCast(fd));
    const buf = a.alloc(u8, resume_file_max) catch return .{ .code = protocol.code.internal, .message = "out of memory" };
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(@intCast(fd), buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    const rf = std.json.parseFromSliceLeaky(ResumeFile, a, buf[0..n], .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
        m.say("proc: {s}: unreadable {s}; dropped", .{ inst, resume_file });
        _ = linux.unlinkat(m.data_fd, rel, 0);
        return null;
    };
    // The first process (the namespace anchor) is what needs room.
    if (rf.procs.len > 0 and !m.procs.contains(inst) and !m.adopted.contains(inst)) {
        if (m.envRefusal(a, inst, "resume")) |f| return f;
        _ = m.ensureHolder(a, inst) catch |e| return modules.launchFail(ProcRef, a, "resume", e, m.launchDiag()).fail;
    }
    var failed: std.ArrayList(ResumeProc) = .empty;
    for (rf.procs) |rp| {
        const caller: be.Caller = .{ .uid = linux.geteuid(), .gid = linux.getegid() };
        switch (start(m, a, caller, inst, .{ .name = rp.name, .argv = rp.argv, .env = rp.env, .cwd = if (rp.cwd.len > 0) rp.cwd else null, .restart = rp.restart })) {
            .ok => m.say("proc: {s}/{s}: restarted on resume", .{ inst, rp.name }),
            .fail => |f| {
                m.say("proc: {s}/{s}: not restarted on resume: {s}", .{ inst, rp.name, f.message });
                if (std.mem.eql(u8, f.code, protocol.code.limit_reached)) return f;
                // A name already running is done; anything else is retried.
                if (!std.mem.eql(u8, f.code, protocol.code.exists)) failed.append(a, rp) catch {};
            },
        }
    }
    if (failed.items.len == 0) {
        _ = linux.unlinkat(m.data_fd, rel, 0);
        return null;
    }
    var tb: [200]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/procs/" ++ resume_file ++ ".tmp", .{inst}) catch return null;
    const blob = std.json.Stringify.valueAlloc(a, ResumeFile{ .procs = failed.items }, .{}) catch return null;
    turn_mod.writeFileAtomic(m, tmp, rel, blob) catch {};
    return null;
}

/// Remove `name`'s launch record and output file (it is gone for good).
fn removeFiles(m: *Modules, inst: []const u8, name: []const u8) void {
    var pb: [200]u8 = undefined;
    if (procPath(&pb, inst, name, ".json")) |p| _ = linux.unlinkat(m.data_fd, p, 0);
    if (procPath(&pb, inst, name, ".out")) |p| _ = linux.unlinkat(m.data_fd, p, 0);
}

const TIOCSPTLCK: u32 = 0x40045431;
const TIOCGPTPEER: u32 = 0x5441;
const TIOCSWINSZ: u32 = 0x5414;

fn setWinsize(fd: i32, rows: u16, cols: u16) void {
    var ws: extern struct { row: u16, col: u16, xpix: u16 = 0, ypix: u16 = 0 } = .{ .row = rows, .col = cols };
    _ = linux.ioctl(fd, TIOCSWINSZ, @intFromPtr(&ws));
}

/// The ptmx of the devpts instance mounted in the namespace holder's
/// root (rung full), resolved inside that root (RESOLVE_IN_ROOT: a link
/// the instance planted cannot point the daemon at a host path) and
/// checked to be a ptmx device (char 5:2). -1 = none (use the host's).
fn instancePtmx(holder_pid: i32) i32 {
    var pb: [32]u8 = undefined;
    const root = std.fmt.bufPrintZ(&pb, "/proc/{d}/root", .{holder_pid}) catch return -1;
    const rr = linux.open(root, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rr) != .SUCCESS) return -1;
    const rfd: i32 = @intCast(rr);
    defer fsx.closeFd(rfd);
    const r = fsx.openat2(rfd, "dev/pts/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0, 0x10 | 0x02 | 0x04); // IN_ROOT | NO_MAGICLINKS | NO_SYMLINKS
    if (linux.errno(r) != .SUCCESS) return -1;
    const fd: i32 = @intCast(r);
    var st: linux.Statx = undefined;
    const ok = linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st)) == .SUCCESS;
    if (!ok or (st.mode & linux.S.IFMT) != linux.S.IFCHR or st.rdev_major != 5 or st.rdev_minor != 2) {
        fsx.closeFd(fd);
        return -1;
    }
    return fd;
}

/// A new pty pair: from the instance's own devpts when `holder_pid` > 0
/// has one (rung full), else the host's /dev/ptmx. The master (daemon
/// side) and the slave opened through the master (TIOCGPTPEER: no path
/// lookup).
fn openPty(rows: u16, cols: u16, holder_pid: i32) !struct { master: i32, slave: i32 } {
    const own = if (holder_pid > 0) instancePtmx(holder_pid) else -1;
    const r: usize = if (own >= 0) @intCast(own) else linux.open("/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.NoPty;
    const master: i32 = @intCast(r);
    errdefer fsx.closeFd(master);
    var unlock: c_int = 0;
    if (linux.errno(linux.ioctl(master, TIOCSPTLCK, @intFromPtr(&unlock))) != .SUCCESS) return error.NoPty;
    const flags: u32 = @bitCast(linux.O{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true });
    const s = linux.ioctl(master, TIOCGPTPEER, flags);
    if (linux.errno(s) != .SUCCESS) return error.NoPty;
    setWinsize(master, rows, cols);
    return .{ .master = master, .slave = @intCast(s) };
}

/// `proc.resize`: a terminal's window size.
pub fn resize(m: *Modules, a: std.mem.Allocator, instance: []const u8, proc: []const u8, rows: u16, cols: u16) be.Outcome(void) {
    const e = find(m, instance, proc) orelse return notFound(void, a, instance, proc);
    if (e.kind != .terminal) return be.fail(void, protocol.code.invalid_state, std.fmt.allocPrint(a, "process '{s}' has no terminal (start it with --tty)", .{proc}) catch "no terminal");
    if (e.exited or e.out_fd < 0) return be.fail(void, protocol.code.invalid_state, std.fmt.allocPrint(a, "process '{s}' already exited", .{proc}) catch "process already exited");
    e.rows = rows;
    e.cols = cols;
    setWinsize(e.out_fd, rows, cols);
    return .{ .ok = {} };
}

/// New output of a service: read from its file into the ring. Past two
/// rings the file starts over (the ring holds the tail), so it stays
/// bounded.
fn drainLog(m: *Modules, e: *Entry) void {
    if (e.log_fd < 0) return;
    var buf: [16 * 1024]u8 = undefined;
    var got: usize = 0;
    while (got < pump_chunk) {
        const r = linux.pread(e.log_fd, &buf, buf.len, @intCast(e.log_off));
        switch (linux.errno(r)) {
            .SUCCESS => {
                if (r == 0) break;
                e.ring.write(m.gpa, buf[0..r]);
                e.log_off += r;
                got += r;
            },
            .INTR => continue,
            else => break,
        }
    } else return;
    if (e.log_off >= 2 * ring_max and e.log_wfd >= 0) {
        _ = linux.ftruncate(e.log_wfd, 0);
        e.log_off = 0;
    }
}

/// Whether a process we are not the parent of has exited (its pidfd turns
/// readable).
fn pidfdExited(pidfd: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&pfd, 1, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    return rc > 0;
}

/// Start (or restart) `e` inside the instance's namespace holder.
fn launch(m: *Modules, a: std.mem.Allocator, inst: []const u8, e: *Entry) !void {
    const holder = try m.ensureHolder(a, inst);
    if (e.cg_fd < 0) if (m.groupFor(inst)) |g| {
        var lb: [48]u8 = undefined;
        const leaf = std.fmt.bufPrint(&lb, cgroup.proc_prefix ++ "{s}", .{e.name}) catch return error.InvalidName;
        e.cg_fd = try cgroup.openLeaf(g.fd, leaf);
        // A daemon that died under an idle Claude leaves its leaf frozen.
        if (std.mem.eql(u8, e.name, interactive.proc_name)) cgroup.thawStart(.{ .path = "", .fd = e.cg_fd }) catch {};
    };
    var diag: isolation.Diag = .{};
    // A live Claude sets its own HOME, TERM and proxy: each name once.
    const env = if (e.live != null)
        try interactive.mergeEnv(a, m.holderEnv(a, inst), e.env)
    else
        try std.mem.concat(a, []const u8, &.{ m.holderEnv(a, inst), e.env, if (e.kind == .terminal) &[_][]const u8{"TERM=xterm-256color"} else &.{} });
    var rlimits = m.fsizeRlimitFor(a, inst);
    // No core dump of a live Claude (as for a turn).
    if (e.live != null) rlimits = try std.mem.concat(a, isolation.Rlimit, &.{ rlimits orelse &.{}, &.{.{ .resource = .CORE, .soft = 0, .hard = 0 }} });
    // A terminal: a pty pair (host /dev/ptmx, slave by TIOCGPTPEER), the
    // slave the child's stdio and controlling tty. A service: stdin a
    // pipe, stdout+stderr its output file.
    var slave: i32 = -1;
    defer fsx.closeFd(slave);
    if (e.kind == .terminal) {
        const pp = try openPty(e.rows, e.cols, if (m.rung != null and m.rung.? == .full) holder.pid else 0);
        e.out_fd = pp.master;
        slave = pp.slave;
    } else try openLog(m, inst, e);
    const io: [3]isolation.Stdio = if (slave >= 0) .{ .{ .fd = slave }, .{ .fd = slave }, .{ .fd = slave } } else .{ .pipe, .{ .fd = e.log_wfd }, .{ .fd = e.log_wfd } };
    const child = m.joinHolder(a, inst, holder, .{
        .argv = e.argv,
        .env = env,
        .cwd = e.cwd,
        .stdin = io[0],
        .stdout = io[1],
        .stderr = io[2],
        .ctty = slave >= 0,
        .diag = &diag,
        .rlimits = rlimits,
        .cgroup_fd = if (e.cg_fd >= 0) e.cg_fd else null,
    }) catch |err| {
        if (diag.len > 0) m.setLaunchDiag("proc {s}: {s}", .{ e.name, diag.message() });
        return err;
    };
    if (m.groupFor(inst) == null and !modules.hasPidNs(child)) {
        m.killTransient(child, inst);
        return error.NoContainment;
    }
    var owned = child;
    adopt(e, &owned);
    if (e.cg_fd < 0) e.pidns_ino = modules.pidNsInoOf(owned.pid);
    iso_backend.destroy(owned);
    setNonblock(e.out_fd);
    setNonblock(e.stdin_fd);
    if (e.kind != .terminal) writeRecord(m, a, inst, e);
    e.exited = false;
    e.exit_code = null;
    e.signal = null;
    e.restart_at = 0;
    e.started_ms = loop_mod.wallMs();
}

/// The child's descriptors move to the entry (already close-on-exec). Not
/// duplicated: with none left a dup fails after a successful launch, and the
/// exit is then never collected.
fn adopt(e: *Entry, child: *isolation.Child) void {
    e.pidfd = child.pidfd;
    child.pidfd = -1;
    e.pid = child.pid;
    e.stdin_fd = child.stdin orelse -1;
    child.stdin = null;
}

/// `proc.start`: a named process in instance `instance`.
pub fn start(m: *Modules, a: std.mem.Allocator, caller: be.Caller, instance: []const u8, spec: ProcSpec) be.Outcome(ProcRef) {
    const R = ProcRef;
    _ = caller;
    if (spec.agent) return interactive.start(m, a, instance, spec);
    if (!validName(spec.name)) return be.fail(R, protocol.code.bad_params, "proc name must be 1..32 chars of [a-z0-9-] (not main, init, or starting with x-, t-, a-, -)");
    if (spec.argv.len == 0) return be.fail(R, protocol.code.bad_params, "params.argv must be a non-empty array of strings");
    if (spec.pty) |pt| if (pt.rows == 0 or pt.cols == 0 or pt.rows > 1000 or pt.cols > 1000)
        return be.fail(R, protocol.code.bad_params, "pty rows and cols must be 1..1000");
    if (spec.pty != null and spec.restart != .never) return be.fail(R, protocol.code.bad_params, "a terminal (pty) is never restarted: drop restart");
    for (spec.env) |kv| if (std.mem.indexOfScalar(u8, kv, '=') == null or kv[0] == '=' or std.mem.indexOfScalar(u8, kv, 0) != null)
        return be.fail(R, protocol.code.bad_params, "each env entry must be K=V");
    const cwd = cwdFor(a, spec.cwd) orelse return be.fail(R, protocol.code.bad_params, "cwd must be a relative path under the workspace (no '..')");
    if (m.envRefusal(a, instance, "proc.start")) |f| return .{ .fail = f };
    return insert(m, a, instance, spec, cwd, null);
}

/// Add an already checked process to `instance`'s table and launch it.
/// `live` (a live Claude) passes to the entry only on success.
pub fn insert(m: *Modules, a: std.mem.Allocator, instance: []const u8, spec: ProcSpec, cwd: []const u8, live: ?*interactive.Live) be.Outcome(ProcRef) {
    const R = ProcRef;
    const gop = m.env_procs.map.getOrPut(m.gpa, instance) catch return be.fail(R, protocol.code.internal, "out of memory");
    if (!gop.found_existing) {
        gop.key_ptr.* = m.gpa.dupe(u8, instance) catch {
            _ = m.env_procs.map.remove(instance);
            return be.fail(R, protocol.code.internal, "out of memory");
        };
        gop.value_ptr.* = m.gpa.create(Inst) catch {
            const k = gop.key_ptr.*;
            _ = m.env_procs.map.remove(instance);
            m.gpa.free(k);
            return be.fail(R, protocol.code.internal, "out of memory");
        };
        gop.value_ptr.*.* = .{};
    }
    const inst = gop.value_ptr.*;
    // A name is reused only once its earlier process is gone.
    for (inst.list.items, 0..) |e, i| if (std.mem.eql(u8, e.name, spec.name)) {
        if (!e.exited or e.restart_at != 0) return be.fail(R, protocol.code.exists, std.fmt.allocPrint(a, "process '{s}' is already running in '{s}'; stop it first (pelican proc kill)", .{ spec.name, instance }) catch "process already running");
        removeFiles(m, instance, e.name);
        if (e.live) |l| l.finalize(m);
        e.free(m.gpa);
        m.gpa.destroy(e);
        _ = inst.list.orderedRemove(i);
        break;
    };
    if (inst.list.items.len >= max_procs) {
        // Drop the oldest exited one to make room.
        var dropped = false;
        for (inst.list.items, 0..) |e, i| if (e.exited and e.restart_at == 0) {
            removeFiles(m, instance, e.name);
            if (e.live) |l| l.finalize(m);
            e.free(m.gpa);
            m.gpa.destroy(e);
            _ = inst.list.orderedRemove(i);
            dropped = true;
            break;
        };
        if (!dropped) return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "instance '{s}' already runs {d} processes (the most per instance)", .{ instance, max_procs }) catch "too many processes");
    }
    // Without an instance cgroup, processes that left their named
    // process's session (daemonized) count toward the limit too.
    if (m.groupFor(instance) == null and !m.turns.map.contains(instance)) if (m.procs.get(instance)) |h| if (h.pidns_ino != 0) {
        var keep: [max_procs]i32 = undefined;
        var nk: usize = 0;
        var nlive: usize = 0;
        for (inst.list.items) |x| if (!x.exited and x.pid > 0) {
            keep[nk] = x.pid;
            nk += 1;
            nlive += 1;
        };
        const strays = modules.nsSessionSweep(h.pidns_ino, h.child.pid, 0, keep[0..nk]);
        if (nlive + strays >= max_procs) return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "instance '{s}' runs {d} named processes and {d} other tasks outside them (no instance cgroup on this host: they count toward the {d}-process limit; stop some)", .{ instance, nlive, strays, max_procs }) catch "too many processes");
    };
    const e = m.gpa.create(Entry) catch return be.fail(R, protocol.code.internal, "out of memory");
    e.* = .{ .name = undefined, .kind = if (spec.pty != null) .terminal else .service, .argv = undefined, .env = undefined, .cwd = undefined, .restart = spec.restart, .arena = .init(m.gpa), .serial = newSerial() };
    if (spec.pty) |pt| {
        e.rows = pt.rows;
        e.cols = pt.cols;
    }
    const ea = e.arena.allocator();
    const dup = struct {
        fn all(x: std.mem.Allocator, xs: []const []const u8) ![]const []const u8 {
            const out = try x.alloc([]const u8, xs.len);
            for (xs, out) |s, *o| o.* = try x.dupe(u8, s);
            return out;
        }
    };
    e.name = ea.dupe(u8, spec.name) catch return oom(m, e);
    e.argv = dup.all(ea, spec.argv) catch return oom(m, e);
    e.env = dup.all(ea, spec.env) catch return oom(m, e);
    e.cwd = ea.dupe(u8, cwd) catch return oom(m, e);
    e.live = live;
    launch(m, a, instance, e) catch |err| {
        e.live = null;
        removeFiles(m, instance, e.name);
        e.free(m.gpa);
        m.gpa.destroy(e);
        m.anchorCheck(instance);
        return modules.launchFail(R, a, "proc.start", err, m.launchDiag());
    };
    inst.list.append(m.gpa, e) catch {
        _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
        if (e.cg_fd >= 0) cgroup.killGroupFd(e.cg_fd) catch {};
        e.live = null;
        e.free(m.gpa);
        m.gpa.destroy(e);
        return be.fail(R, protocol.code.internal, "out of memory; process killed");
    };
    m.touch(instance);
    m.say("proc: {s}/{s} started (pid {d})", .{ instance, e.name, e.pid });
    return .{ .ok = .{ .instance = instance, .proc = e.name } };
}

fn oom(m: *Modules, e: *Entry) be.Outcome(ProcRef) {
    e.arena.deinit();
    m.gpa.destroy(e);
    return be.fail(ProcRef, protocol.code.internal, "out of memory");
}

/// "/workspace" or "/workspace/<rel>" for a client cwd; null = refused.
fn cwdFor(a: std.mem.Allocator, rel: ?[]const u8) ?[]const u8 {
    const r = rel orelse return "/workspace";
    if (r.len == 0 or std.mem.eql(u8, r, ".")) return "/workspace";
    const safe = be.safeRelPath(r) orelse return null;
    return std.fmt.allocPrint(a, "/workspace/{s}", .{safe}) catch null;
}

pub const Row = struct {
    name: []const u8,
    kind: []const u8,
    state: []const u8,
    pid: i32 = 0,
    started_ms: i64 = 0,
    exit_code: ?i32 = null,
    signal: ?i32 = null,
    attached: u32 = 0,
    restarts: u32 = 0,
    output_bytes: u64 = 0,
    /// Re-adopted after a daemon restart (exit status unknown, no stdin).
    adopted: bool = false,
    tty: bool = false,
    /// Entry.serial: which record of this name.
    serial: u64 = 0,
};

/// `proc.list`: the program or anchor (if running), then named processes.
pub fn list(m: *Modules, a: std.mem.Allocator, instance: []const u8) be.Outcome([]const Row) {
    const R = []const Row;
    _ = m.st.get(instance) catch |e| return be.lookupError(R, a, instance, e);
    var out: std.ArrayList(Row) = .empty;
    if (m.holderInfo(instance)) |h| out.append(a, .{ .name = if (h.anchor) "init" else "main", .kind = if (h.anchor) "anchor" else "program", .state = "running", .pid = h.pid }) catch {};
    if (instOf(m, instance)) |inst| for (inst.list.items) |e| {
        pumpEntry(m, e);
        out.append(a, .{ .name = e.name, .kind = @tagName(e.kind), .state = e.state(), .pid = if (e.exited) 0 else e.pid, .started_ms = e.started_ms, .exit_code = e.exit_code, .signal = e.signal, .attached = e.attached, .restarts = e.restarts, .output_bytes = e.ring.total, .adopted = e.adopted, .tty = e.kind == .terminal, .serial = e.serial }) catch {};
    };
    return .{ .ok = out.items };
}

/// `proc.signal`.
pub fn signal(m: *Modules, a: std.mem.Allocator, instance: []const u8, proc: []const u8, sig: linux.SIG) be.Outcome(void) {
    const e = find(m, instance, proc) orelse return notFound(void, a, instance, proc);
    if (e.exited) {
        // A pending restart is cancelled by TERM/KILL.
        if (e.restart_at != 0 and (sig == .TERM or sig == .KILL)) {
            e.restart_at = 0;
            e.stopped = true;
            return .{ .ok = {} };
        }
        return be.fail(void, protocol.code.invalid_state, std.fmt.allocPrint(a, "process '{s}' already exited", .{proc}) catch "process already exited");
    }
    if (sig == .TERM or sig == .KILL) e.stopped = true;
    // A frozen Claude would not act on it.
    interactive.rouse(m, e);
    // KILL takes the whole tree (its leaf), not only the leader.
    if (sig == .KILL and e.cg_fd >= 0) cgroup.killGroupFd(e.cg_fd) catch {};
    const r = linux.pidfd_send_signal(e.pidfd, sig, null, 0);
    if (linux.errno(r) != .SUCCESS and linux.errno(r) != .SRCH) return be.fail(void, protocol.code.internal, "signal failed");
    return .{ .ok = {} };
}

/// Most unread input held for one terminal.
const inq_max = 4 * 1024 * 1024;

/// Bytes of `data` that `fd` takes without blocking.
fn writeSome(fd: i32, data: []const u8) usize {
    var off: usize = 0;
    while (off < data.len) {
        const r = linux.write(fd, data[off..].ptr, data.len - off);
        switch (linux.errno(r)) {
            .SUCCESS => off += r,
            .INTR => continue,
            else => break,
        }
    }
    return off;
}

fn flushInput(m: *Modules, e: *Entry) void {
    if (e.inq.items.len == 0 or e.out_fd < 0) return;
    e.inq_off += writeSome(e.out_fd, e.inq.items[e.inq_off..]);
    if (e.inq_off == e.inq.items.len) {
        e.inq.clearAndFree(m.gpa);
        e.inq_off = 0;
    }
}

/// `proc.input`: bytes to the process's stdin, never blocking; `eof` closes
/// it afterwards. A terminal takes all of it (up to `inq_max` unread); a
/// pipe takes what fits now.
pub fn input(m: *Modules, a: std.mem.Allocator, instance: []const u8, proc: []const u8, data: []const u8, eof: bool) be.Outcome(usize) {
    const e = find(m, instance, proc) orelse return notFound(usize, a, instance, proc);
    // `not_found` is a refusal for good, and `pelican term` sends no more after
    // it. `invalid_state` is one that may pass: a service about to be restarted
    // here, a wake that failed in `Modules`.
    if (e.exited) {
        const code = if (e.restart_at != 0) protocol.code.invalid_state else protocol.code.not_found;
        return be.fail(usize, code, std.fmt.allocPrint(a, "process '{s}' already exited", .{proc}) catch "process already exited");
    }
    const wfd = if (e.kind == .terminal) e.out_fd else e.stdin_fd;
    if (wfd < 0) return be.fail(usize, protocol.code.not_found, if (e.adopted) "the process was re-adopted after a daemon restart: its stdin is gone" else "the process's stdin is closed");
    flushInput(m, e);
    var off = if (e.inq.items.len == 0) writeSome(wfd, data) else 0;
    if (e.kind == .terminal) {
        const n = @min(data.len - off, inq_max -| (e.inq.items.len - e.inq_off));
        if (n > 0) {
            // Bytes already queued and written go before it grows.
            e.inq.replaceRangeAssumeCapacity(0, e.inq_off, &.{});
            e.inq_off = 0;
            if (e.inq.appendSlice(m.gpa, data[off..][0..n])) |_| {
                off += n;
            } else |_| {}
        }
    }
    if (eof) {
        if (e.kind == .terminal) {
            // A terminal's end of input is its EOF character (^D).
            if (e.inq.items.len == 0) {
                _ = linux.write(wfd, "\x04", 1);
            } else if (off == data.len) e.inq.append(m.gpa, 0x04) catch {};
        } else {
            fsx.closeFd(e.stdin_fd);
            e.stdin_fd = -1;
        }
    }
    return .{ .ok = off };
}

pub const ReadOut = struct {
    data: []const u8,
    /// Offset after `data`.
    next: u64,
    /// Offset the data starts at (> since: older bytes were dropped).
    from: u64,
    /// The process exited and all its output was read.
    done: bool = false,
    exit_code: ?i32 = null,
    signal: ?i32 = null,
    /// The record read (Entry.serial).
    serial: u64 = 0,
    /// Why it ended, when the OOM killer is known to have ended it.
    message: ?[]const u8 = null,
};

/// Output of `proc` from absolute offset `since` (at most `max` bytes).
/// `serial` != 0: only that record (an attach bound at its start); another
/// record under the same name (instance destroyed and re-created, process
/// re-created) answers not_found, so its output never reaches the attach.
pub fn read(m: *Modules, a: std.mem.Allocator, instance: []const u8, proc: []const u8, since: u64, max: usize, serial: u64) be.Outcome(ReadOut) {
    const e = find(m, instance, proc) orelse {
        // Removed with its namespace: if the OOM killer just did that, say so.
        if (m.oomNotice(a, instance, loop_mod.wallMs() - 10_000)) |why| return be.fail(ReadOut, protocol.code.limit_reached, why);
        return notFound(ReadOut, a, instance, proc);
    };
    if (serial != 0 and e.serial != serial) return notFound(ReadOut, a, instance, proc);
    pumpEntry(m, e);
    const from = @max(since, e.ring.first());
    const buf = a.alloc(u8, @min(max, @as(usize, @intCast(e.ring.total -| from)))) catch return be.fail(ReadOut, protocol.code.internal, "out of memory");
    const n = e.ring.copyOut(from, buf);
    const next = from + n;
    const drained = e.out_fd < 0 and e.err_fd < 0 and e.log_fd < 0;
    const done = e.exited and e.restart_at == 0 and drained and next >= e.ring.total;
    const why = if (done and e.signal != null) m.oomNotice(a, instance, e.started_ms) else null;
    return .{ .ok = .{ .data = buf[0..n], .next = next, .from = from, .done = done, .exit_code = e.exit_code, .signal = e.signal, .serial = e.serial, .message = why } };
}

/// Attach bookkeeping (list column `attached`), for record `serial` only.
pub fn attachDelta(m: *Modules, instance: []const u8, proc: []const u8, serial: u64, up: bool) void {
    const e = find(m, instance, proc) orelse return;
    if (e.serial != serial) return;
    if (up) e.attached += 1 else e.attached -|= 1;
    if (e.live) |l| if (up) {
        l.idle.seen_client = true;
    };
}

/// Validate an attach target; the server then reads with `read`.
pub fn attach(m: *Modules, a: std.mem.Allocator, caller: be.Caller, ref: ProcRef, since: u64) be.Outcome(u64) {
    _ = caller;
    const e = find(m, ref.instance, ref.proc) orelse return notFound(u64, a, ref.instance, ref.proc);
    return .{ .ok = @max(since, e.ring.first()) };
}

fn notFound(comptime T: type, a: std.mem.Allocator, instance: []const u8, proc: []const u8) be.Outcome(T) {
    return be.fail(T, protocol.code.not_found, std.fmt.allocPrint(a, "no process '{s}' in instance '{s}' (pelican proc ls {s})", .{ proc, instance, instance }) catch "no such process");
}

fn drain(m: *Modules, e: *Entry, fdp: *i32) void {
    var buf: [16 * 1024]u8 = undefined;
    var got: usize = 0;
    while (fdp.* >= 0 and got < pump_chunk) {
        const r = linux.read(fdp.*, &buf, buf.len);
        switch (linux.errno(r)) {
            .SUCCESS => {
                if (r == 0) {
                    fsx.closeFd(fdp.*);
                    fdp.* = -1;
                    return;
                }
                e.ring.write(m.gpa, buf[0..r]);
                got += r;
            },
            .INTR => continue,
            .AGAIN => return,
            else => {
                fsx.closeFd(fdp.*);
                fdp.* = -1;
                return;
            },
        }
    }
}

/// Drain one process's pipes and collect its exit.
pub fn pumpEntry(m: *Modules, e: *Entry) void {
    flushInput(m, e);
    drain(m, e, &e.out_fd);
    drain(m, e, &e.err_fd);
    drainLog(m, e);
    if (e.exited) {
        // Exited: what it wrote last is read, then the file is let go.
        if (e.log_fd >= 0) {
            drainLog(m, e);
            fsx.closeFd(e.log_fd);
            fsx.closeFd(e.log_wfd);
            e.log_fd = -1;
            e.log_wfd = -1;
        }
        return;
    }
    if (e.pidfd < 0) return;
    if (e.adopted) {
        // Not our child: no status to collect, only that it is gone.
        if (!pidfdExited(e.pidfd)) return;
        e.exited = true;
    } else {
        var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
        const r = linux.waitid(.PIDFD, e.pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null);
        if (linux.errno(r) == .SUCCESS and info.fields.common.first.piduid.pid == 0) return;
        e.exited = true;
        if (linux.errno(r) == .SUCCESS) {
            const st = info.fields.common.second.sigchld.status;
            if (info.code == @intFromEnum(linux.CLD.EXITED)) e.exit_code = st else e.signal = st;
        }
    }
    // Without a cgroup leaf its descendants are found by session in the
    // instance's pid namespace and killed with it (a process that left the
    // session lives until the namespace anchor ends; ADR 0002).
    if (e.cg_fd < 0 and e.pidns_ino != 0 and e.pid > 0) _ = modules.nsSessionSweep(e.pidns_ino, 0, e.pid, &.{});
    fsx.closeFd(e.pidfd);
    e.pidfd = -1;
    fsx.closeFd(e.stdin_fd);
    e.stdin_fd = -1;
    e.inq.clearAndFree(m.gpa);
    e.inq_off = 0;
    // Its tree goes with it (a service's stray children never outlive it).
    if (e.cg_fd >= 0) cgroup.killGroupFd(e.cg_fd) catch {};
    // No idle freeze stays on the emptied leaf.
    if (e.live != null and e.cg_fd >= 0) cgroup.thawStart(.{ .path = "", .fd = e.cg_fd }) catch {};
    if (e.live) |l| l.finalize(m);
    const failed = e.signal != null or (e.exit_code orelse 1) != 0;
    if (!e.stopped and !e.adopted and (e.restart == .always or (e.restart == .on_failure and failed)))
        e.restart_at = loop_mod.nowMs() + restart_delay_ms;
    drainLog(m, e);
}

/// Fast tick: drain every process, collect exits, run due restarts, and
/// let idle anchors go. Returns ms until it wants to run again.
pub fn pump(m: *Modules, a: std.mem.Allocator) i64 {
    var want: i64 = 1000;
    var it = m.env_procs.map.iterator();
    while (it.next()) |kv| {
        const name = kv.key_ptr.*;
        for (kv.value_ptr.*.list.items) |e| {
            pumpEntry(m, e);
            if (e.live != null) interactive.idleTick(m, e);
            if (!e.exited) want = @min(want, @as(i64, if (e.attached > 0 or e.inq.items.len > 0) 20 else 100));
            if (e.exited and e.restart_at != 0) {
                if (loop_mod.nowMs() >= e.restart_at) {
                    e.closeFds();
                    e.restarts += 1;
                    launch(m, a, name, e) catch |err| {
                        const refused = err == error.PeckRefused;
                        m.say("proc: {s}/{s}: restart failed: {s}", .{ name, e.name, if (refused) m.launchDiag() else @errorName(err) });
                        // A refused peck stays stopped.
                        e.restart_at = if (refused) 0 else loop_mod.nowMs() + restart_delay_ms * 5;
                    };
                } else want = @min(want, e.restart_at - loop_mod.nowMs());
            }
        }
    }
    m.anchorSweep();
    adoptedAnchorSweep(m);
    return want;
}

/// A re-adopted agent instance (no program) whose re-adopted processes
/// all ended and no turn runs: its anchor goes too (cgroup.kill), so it
/// holds 0 processes again; `reap` then forgets it silently. The same for
/// an old peck whose processes were only tracked: its slot is free again.
fn adoptedAnchorSweep(m: *Modules) void {
    var it = m.adopted.keyIterator();
    while (it.next()) |k| {
        const name = k.*;
        if (m.hasProgram(name) or liveCount(m, name) > 0 or m.turns.map.contains(name)) continue;
        stopLeftAnchor(m, name);
    }
    var left = m.groups.keyIterator();
    while (left.next()) |k| if (m.leftAlone(k.*)) stopLeftAnchor(m, k.*);
}

fn stopLeftAnchor(m: *Modules, name: []const u8) void {
    const g = m.groupFor(name) orelse return;
    if (cgroup.populatedBesides(g.fd, cgroup.anchor_leaf)) return;
    if (!(cgroup.isPopulated(g.*) catch false)) return;
    cgroup.killAll(g.*) catch {};
    m.say("instance {s}: its re-adopted processes ended; namespace anchor stopped", .{name});
}

pub fn instFor(m: *Modules, instance: []const u8) ?*Inst {
    const gop = m.env_procs.map.getOrPut(m.gpa, instance) catch return null;
    if (gop.found_existing) return gop.value_ptr.*;
    gop.key_ptr.* = m.gpa.dupe(u8, instance) catch {
        _ = m.env_procs.map.remove(instance);
        return null;
    };
    gop.value_ptr.* = m.gpa.create(Inst) catch {
        const k = gop.key_ptr.*;
        _ = m.env_procs.map.remove(instance);
        m.gpa.free(k);
        return null;
    };
    gop.value_ptr.*.* = .{};
    return gop.value_ptr.*;
}

fn readSmallAt(m: *Modules, a: std.mem.Allocator, rel: [:0]const u8) ?[]u8 {
    const fd = openAt(m, rel, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }) catch return null;
    defer fsx.closeFd(fd);
    const buf = a.alloc(u8, 16 * 1024) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    return buf[0..n];
}

/// Daemon restart, for an agent instance the previous daemon left with
/// running services: re-adopt each `p-<name>` leaf that holds the process
/// its launch record names (pinned by pidfd, checked to be in that leaf);
/// kill every other one (no record, another pid, a terminal). Re-adopted
/// processes run on and are listed, signalled and attached (their output
/// file is replayed); their stdin is gone and their exit status unknown,
/// and they are not restarted. Returns how many were re-adopted.
pub fn readopt(m: *Modules, inst: []const u8, gfd: i32) usize {
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const a = ar.allocator();
    var leaves: std.ArrayList([]const u8) = .empty;
    const C = struct {
        a: std.mem.Allocator,
        l: *std.ArrayList([]const u8),
        fn each(c: @This(), child: []const u8) cgroup.fs.Error!void {
            if (!std.mem.startsWith(u8, child, cgroup.proc_prefix)) return;
            c.l.append(c.a, c.a.dupe(u8, child) catch return) catch {};
        }
    };
    cgroup.fs.eachSubdir(gfd, C{ .a = a, .l = &leaves }, C.each) catch {};
    var n: usize = 0;
    for (leaves.items) |leaf| {
        const name = leaf[cgroup.proc_prefix.len..];
        const lfd = cgroup.fs.openDir(gfd, leaf) catch continue;
        if (!(cgroup.isPopulated(.{ .path = "", .fd = lfd }) catch true)) {
            fsx.closeFd(lfd);
            cgroup.removeLeaf(gfd, leaf);
            continue;
        }
        if (readoptOne(m, a, inst, name, lfd)) |why| {
            m.say("restart: {s}/{s}: not re-adopted ({s}); killed", .{ inst, name, why });
            cgroup.killGroupFd(lfd) catch {};
            fsx.closeFd(lfd);
            removeFiles(m, inst, name);
            continue;
        }
        n += 1;
    }
    return n;
}

/// One leaf; null = re-adopted (it owns `lfd` then), else why not.
fn readoptOne(m: *Modules, a: std.mem.Allocator, inst: []const u8, name: []const u8, lfd: i32) ?[]const u8 {
    if (!validName(name)) return "not a process name";
    var pb: [200]u8 = undefined;
    const rel = procPath(&pb, inst, name, ".json") orelse return "name too long";
    const text = readSmallAt(m, a, rel) orelse return "no launch record";
    const rec = std.json.parseFromSliceLeaky(Record, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return "unreadable launch record";
    if (rec.v != 1 or !std.mem.eql(u8, rec.name, name) or rec.pid <= 0 or rec.argv.len == 0) return "invalid launch record";
    const prc = linux.pidfd_open(rec.pid, 0);
    if (linux.errno(prc) != .SUCCESS) return "its recorded process is gone";
    const pidfd: i32 = @intCast(prc);
    // Pinned first, then found among the leaf's members, then still alive:
    // the pid in the leaf was that very process (not a reuse).
    var pids: [256]linux.pid_t = undefined;
    const members = cgroup.procs(.{ .path = "", .fd = lfd }, &pids) catch &.{};
    const inside = std.mem.indexOfScalar(linux.pid_t, members, rec.pid) != null;
    if (!inside or pidfdExited(pidfd)) {
        fsx.closeFd(pidfd);
        return "its recorded pid is another process now";
    }
    const i = instFor(m, inst) orelse {
        fsx.closeFd(pidfd);
        return "out of memory";
    };
    const e = m.gpa.create(Entry) catch {
        fsx.closeFd(pidfd);
        return "out of memory";
    };
    e.* = .{ .name = undefined, .kind = .service, .argv = undefined, .env = &.{}, .cwd = undefined, .restart = rec.restart, .arena = .init(m.gpa), .adopted = true, .pidfd = pidfd, .pid = rec.pid, .cg_fd = lfd, .started_ms = rec.started_ms, .restarts = rec.restarts, .serial = newSerial() };
    const ea = e.arena.allocator();
    const ok = blk: {
        e.name = ea.dupe(u8, name) catch break :blk false;
        const av = ea.alloc([]const u8, rec.argv.len) catch break :blk false;
        for (rec.argv, av) |s, *o| o.* = ea.dupe(u8, s) catch break :blk false;
        e.argv = av;
        e.cwd = ea.dupe(u8, rec.cwd) catch break :blk false;
        i.list.append(m.gpa, e) catch break :blk false;
        break :blk true;
    };
    if (!ok) {
        e.cg_fd = -1;
        e.pidfd = -1;
        fsx.closeFd(pidfd);
        e.arena.deinit();
        m.gpa.destroy(e);
        return "out of memory";
    }
    openLog(m, inst, e) catch {};
    m.say("restart: {s}/{s}: re-adopted (pid {d}); its output file is replayed, its stdin is gone", .{ inst, name, rec.pid });
    return null;
}

/// Kill every named process of `instance` (hibernate, destroy, storage
/// stop) and forget them.
pub fn stopInstance(m: *Modules, instance: []const u8) void {
    const kv = m.env_procs.map.fetchRemove(instance) orelse return;
    for (kv.value.list.items) |e| {
        if (e.cg_fd >= 0) cgroup.killGroupFd(e.cg_fd) catch {};
        if (!e.exited and e.pidfd >= 0) {
            _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
            var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            if (!e.adopted) _ = linux.waitid(.PIDFD, e.pidfd, &info, linux.W.EXITED, null);
        }
        removeFiles(m, instance, e.name);
        if (e.live) |l| l.finalize(m);
        e.free(m.gpa);
        m.gpa.destroy(e);
    }
    kv.value.list.deinit(m.gpa);
    m.gpa.destroy(kv.value);
    m.gpa.free(kv.key);
}

test "proc names and signals" {
    try std.testing.expect(validName("web"));
    try std.testing.expect(validName("dev-server-2"));
    try std.testing.expect(!validName("main"));
    try std.testing.expect(!validName("init"));
    try std.testing.expect(!validName("x-1"));
    try std.testing.expect(!validName("t-default-3"));
    try std.testing.expect(!validName("Web"));
    try std.testing.expect(!validName(""));
    try std.testing.expect(parseSignal("TERM").? == .TERM);
    try std.testing.expect(parseSignal("sigkill").? == .KILL);
    try std.testing.expect(parseSignal("USR1") == null);
}

test "ring keeps the last cap bytes at their offsets" {
    const gpa = std.testing.allocator;
    var r: Ring = .{ .cap = 8 };
    defer r.deinit(gpa);
    r.write(gpa, "abc");
    var out: [16]u8 = undefined;
    try std.testing.expectEqualStrings("abc", out[0..r.copyOut(0, &out)]);
    r.write(gpa, "defgh");
    try std.testing.expectEqualStrings("abcdefgh", out[0..r.copyOut(0, &out)]);
    r.write(gpa, "XYZ");
    try std.testing.expectEqual(@as(u64, 11), r.total);
    try std.testing.expectEqual(@as(u64, 3), r.first());
    try std.testing.expectEqualStrings("defghXYZ", out[0..r.copyOut(0, &out)]);
    try std.testing.expectEqualStrings("hXYZ", out[0..r.copyOut(7, &out)]);
    try std.testing.expectEqual(@as(usize, 0), r.copyOut(11, &out));
    // One write larger than the ring keeps its tail.
    r.write(gpa, "0123456789");
    try std.testing.expectEqual(@as(u64, 21), r.total);
    try std.testing.expectEqualStrings("23456789", out[0..r.copyOut(0, &out)]);
}

test "cwd stays under the workspace" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("/workspace", cwdFor(a, null).?);
    try std.testing.expectEqualStrings("/workspace/app", cwdFor(a, "app").?);
    try std.testing.expect(cwdFor(a, "../etc") == null);
    try std.testing.expect(cwdFor(a, "/etc") == null);
}

test "pecks e6: a child launched with the last descriptor is still collected" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var child = try isolation.launch(a, .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdin = .pipe, .stdout = .devnull, .stderr = .devnull });
    const pid = child.pid;
    defer {
        _ = linux.kill(pid, .KILL);
        var status: u32 = 0;
        _ = linux.waitpid(pid, &status, 0);
    }
    var e: Entry = .{ .name = @constCast("claude"), .kind = .terminal, .argv = &.{}, .env = &.{}, .cwd = "/", .restart = .never, .arena = .init(std.testing.allocator) };
    defer {
        fsx.closeFd(e.pidfd);
        fsx.closeFd(e.stdin_fd);
    }
    // No descriptor left: every slot under a lowered limit is taken.
    var old: linux.rlimit = undefined;
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &old)));
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &.{ .cur = 128, .max = old.max })));
    var filler: [128]i32 = undefined;
    var n: usize = 0;
    while (n < filler.len) : (n += 1) {
        const r = linux.open("/dev/null", .{ .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) break;
        filler[n] = @intCast(r);
    }
    adopt(&e, &child);
    iso_backend.destroy(child);
    for (filler[0..n]) |fd| _ = linux.close(fd);
    _ = linux.setrlimit(.NOFILE, &old);

    try std.testing.expect(e.pidfd >= 0);
    try std.testing.expect(e.stdin_fd >= 0);
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.pidfd_send_signal(e.pidfd, .KILL, null, 0)));
    var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.waitid(.PIDFD, e.pidfd, &info, linux.W.EXITED | linux.W.NOWAIT, null)));
}

test "pecks x4: proc.input tells a refusal for good from one that passes" {
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    const inst = instFor(m, "web") orelse return error.OutOfMemory;
    const e = try m.gpa.create(Entry);
    e.* = .{ .name = @constCast("svc"), .kind = .service, .argv = &.{}, .env = &.{}, .cwd = "/", .restart = .always, .arena = .init(m.gpa), .adopted = true };
    try inst.list.append(m.gpa, e);
    const code = struct {
        fn of(mm: *Modules, al: std.mem.Allocator) []const u8 {
            return switch (input(mm, al, "web", "svc", "x", false)) {
                .fail => |f| f.code,
                .ok => "ok",
            };
        }
    }.of;
    // Re-adopted: the stdin went with the old daemon.
    try std.testing.expectEqualStrings(protocol.code.not_found, code(m, a));
    // Closed by an earlier `eof`, or lost with a terminal.
    e.adopted = false;
    try std.testing.expectEqualStrings(protocol.code.not_found, code(m, a));
    // Gone, and nothing will start it again.
    e.exited = true;
    try std.testing.expectEqualStrings(protocol.code.not_found, code(m, a));
    // About to be restarted, with a new stdin: the same bytes may go again.
    e.restart_at = 5;
    try std.testing.expectEqualStrings(protocol.code.invalid_state, code(m, a));
    e.restart_at = 0;
}

test "pecks e6: a terminal keeps the input its process has not read yet" {
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    const inst = instFor(m, "peck-x") orelse return error.OutOfMemory;
    const e = try m.gpa.create(Entry);
    e.* = .{ .name = @constCast("claude"), .kind = .terminal, .argv = &.{}, .env = &.{}, .cwd = "/", .restart = .never, .arena = .init(m.gpa) };
    try inst.list.append(m.gpa, e);
    const pty = try openPty(24, 80, 0);
    defer fsx.closeFd(pty.slave);
    e.out_fd = pty.master;
    setNonblock(e.out_fd);
    setNonblock(pty.slave);
    var t: linux.termios = undefined;
    _ = linux.tcgetattr(pty.slave, &t);
    t.lflag.ICANON = false;
    t.lflag.ECHO = false;
    t.lflag.ISIG = false;
    t.iflag.ICRNL = false;
    t.iflag.IXON = false;
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.tcsetattr(pty.slave, .NOW, &t)));

    const data = try a.alloc(u8, 1 << 20);
    for (data, 0..) |*c, i| c.* = 'a' + @as(u8, @intCast((i / 7 + i) % 26));
    // Nothing reads the terminal: all of it is still taken, in two calls.
    const first = input(m, a, "peck-x", "claude", data[0 .. data.len / 2], false);
    try std.testing.expectEqual(data.len / 2, first.ok);
    const second = input(m, a, "peck-x", "claude", data[data.len / 2 ..], false);
    try std.testing.expectEqual(data.len - data.len / 2, second.ok);
    // The process starts reading: the pump hands it over, whole and in order.
    var got: std.ArrayList(u8) = .empty;
    const deadline = loop_mod.nowMs() + 20_000;
    var buf: [4096]u8 = undefined;
    while (got.items.len < data.len and loop_mod.nowMs() < deadline) {
        const r = linux.read(pty.slave, &buf, buf.len);
        if (linux.errno(r) == .SUCCESS and r > 0) try got.appendSlice(a, buf[0..r]) else pumpEntry(m, e);
    }
    try std.testing.expectEqualSlices(u8, data, got.items);
}

/// `pelican __anchor`: an instance's namespace anchor (ADR 0002 §1). It
/// runs as pid 1 of the instance's pid namespace and only reaps: every
/// orphan re-parents to it. SIGTERM/SIGINT/SIGHUP end it (the daemon
/// normally kills its leaf). It touches no allocator and no file, so its
/// resident memory is the few pages of this loop.
pub fn anchorMain() noreturn {
    var set = linux.sigemptyset();
    for ([_]linux.SIG{ .CHLD, .TERM, .INT, .HUP }) |sg| linux.sigaddset(&set, sg);
    _ = linux.sigprocmask(linux.SIG.BLOCK, &set, null);
    // Not pid 1 (no pid namespace): still reap re-parented descendants.
    _ = linux.prctl(@intFromEnum(linux.PR.SET_CHILD_SUBREAPER), 1, 0, 0, 0);
    const sfd = linux.signalfd(-1, &set, linux.SFD.CLOEXEC);
    if (linux.errno(sfd) != .SUCCESS) linux.exit_group(70);
    for (0..3) |fd| _ = linux.close(@intCast(fd));
    // Setup done: not dumpable, so a workload process of the same uid can
    // neither ptrace it nor read its /proc files (the anchor holds the
    // instance's namespaces). Signals from that uid are not stopped by
    // this; without a pid namespace the daemon notices the anchor's exit,
    // stops the instance's processes and says so (light rung, ADR 0002).
    _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
    var info: [128]u8 align(8) = undefined;
    while (true) {
        const r = linux.read(@intCast(sfd), &info, info.len);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS or r < 4) linux.exit_group(71);
        const signo = std.mem.readInt(u32, info[0..4], .little);
        if (signo != @intFromEnum(linux.SIG.CHLD)) linux.exit_group(0);
        var st: u32 = 0;
        while (true) {
            const w = linux.waitpid(-1, &st, linux.W.NOHANG);
            if (linux.errno(w) != .SUCCESS or w == 0) break;
        }
    }
}

test "p6-fix: which named processes come back when their instance is resumed" {
    var e: Entry = .{ .name = undefined, .kind = .service, .argv = &.{}, .env = &.{}, .cwd = "/workspace", .restart = .never, .arena = .init(std.testing.allocator) };
    defer e.arena.deinit();
    // never / on-failure: not today, not now.
    try std.testing.expect(!comesBack(&e));
    e.restart = .on_failure;
    try std.testing.expect(!comesBack(&e));
    // Running: on-resume and always come back.
    e.restart = .on_resume;
    try std.testing.expect(comesBack(&e));
    e.restart = .always;
    try std.testing.expect(comesBack(&e));
    // The user killed it: it stays down.
    e.stopped = true;
    try std.testing.expect(!comesBack(&e));
    e.stopped = false;
    // Exited by itself with 0: done for on-resume; always had a restart pending.
    e.exited = true;
    e.exit_code = 0;
    e.restart = .on_resume;
    try std.testing.expect(!comesBack(&e));
    e.restart = .always;
    e.restart_at = 5;
    try std.testing.expect(comesBack(&e));
    e.restart_at = 0;
    // Killed by the graceful stop's SIGTERM, or crashed: on-resume brings it back.
    e.restart = .on_resume;
    e.exit_code = null;
    e.signal = 15;
    try std.testing.expect(comesBack(&e));
    e.signal = null;
    e.exit_code = 3;
    try std.testing.expect(comesBack(&e));
    // A terminal is never restarted.
    e.kind = .terminal;
    try std.testing.expect(!comesBack(&e));
}

test "p6-fix: the resume file round-trips and a process named _resume cannot exist" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const procs = [_]ResumeProc{.{ .name = "web", .restart = .on_resume, .argv = &.{ "python3", "-m", "http.server" }, .env = &.{"A=1"}, .cwd = "app" }};
    const blob = try std.json.Stringify.valueAlloc(a, ResumeFile{ .procs = &procs }, .{});
    const back = try std.json.parseFromSliceLeaky(ResumeFile, a, blob, .{ .ignore_unknown_fields = true });
    try std.testing.expectEqual(@as(usize, 1), back.procs.len);
    try std.testing.expectEqual(Restart.on_resume, back.procs[0].restart);
    try std.testing.expectEqualStrings("app", back.procs[0].cwd);
    try std.testing.expect(!validName("_resume"));
}
