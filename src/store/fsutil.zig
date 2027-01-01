//! Filesystem helpers for the store: atomic writes, directory fsync, the
//! store lock, fault-injection points, and an fd-relative tree walker that
//! never follows a symlink or crosses a filesystem (used by checkpoint, du
//! and tree removal).
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const linux = std.os.linux;
const fd_t = linux.fd_t;

/// SyncFailed: fsync reported an I/O error. SyncUnsupported: the fd or its
/// filesystem does not implement fsync (EINVAL). Neither is success: a
/// caller that needs durability must treat both as "not durable"; the
/// distinct name lets it tell the operator the filesystem is unsuitable.
pub const SyncError = error{ SyncFailed, SyncUnsupported };

/// fsync a directory so a rename/create inside it is durable. `dir` must be
/// a real fd (open with `.iterate = true`); an O_PATH fd fails with EBADF.
pub fn fsyncDir(dir: Dir) SyncError!void {
    return fsyncFd(dir.handle);
}

pub fn fsyncFd(fd: fd_t) SyncError!void {
    const rc = linux.fsync(fd);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .INVAL => return error.SyncUnsupported,
        else => return error.SyncFailed,
    }
}

/// Bytes an unprivileged writer may still allocate on the filesystem holding
/// `dir` (fstatfs f_bavail * f_bsize); null on error.
pub fn freeBytes(dir: Dir) ?u64 {
    // x86_64/aarch64 struct statfs: f_type, f_bsize, f_blocks, f_bfree,
    // f_bavail, ... (all 8 bytes), 120 bytes in total.
    var buf: [16]u64 = undefined;
    const rc = linux.syscall2(.fstatfs, @bitCast(@as(isize, dir.handle)), @intFromPtr(&buf));
    if (linux.errno(rc) != .SUCCESS) return null;
    return buf[4] *| buf[1];
}

// ---------------------------------------------------------------- diag

/// Human-readable detail for the last error (corruption offset, lock owner).
pub const Diag = struct {
    buf: [320]u8 = undefined,
    len: usize = 0,

    pub fn set(self: *Diag, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.buf, fmt, args) catch self.buf[0..];
        self.len = s.len;
    }

    pub fn message(self: *const Diag) []const u8 {
        return self.buf[0..self.len];
    }
};

pub fn diagSet(d: ?*Diag, comptime fmt: []const u8, args: anytype) void {
    if (d) |p| p.set(fmt, args);
}

// ---------------------------------------------------------------- faults

/// Test-only crash/failure points. Production code leaves `point = .none`.
pub const Fault = enum {
    none,
    rotate_open,
    manifest_write,
    compact_write,
    compact_corrupt,
    ckpt_session,
    ckpt_manifest,
    ckpt_delta,
    ckpt_dirsync,
    ckpt_commit,
    ckpt_gc,
    ckpt_journal,
    destroy_rename,
    /// fsync(instances/) after the trash rename fails.
    destroy_dirsync,
    /// MANIFEST renamed into place, then the dir fsync fails.
    manifest_dirsync,
    /// Journal segment write fails during a flush.
    journal_write,
    /// Journal segment read fails (scan, replay).
    journal_read,
    /// Reading a checkpoint generation file fails with an I/O error.
    ckpt_read,
    /// Writing or fsyncing the journal COMMIT marker fails.
    marker_write,
    /// fsync of the recovered newest segment on open fails.
    open_sync,
    /// Reading checkpoint.json during compaction fails with an I/O error.
    compact_ckpt_read,
    /// Between the journal segment write and its fsync.
    journal_sync,
    /// Before a failed journal flush is cut back to the durable length.
    journal_cut,
    /// Between the COMMIT slot write and its fsync.
    marker_sync,
    /// Between the cut-back of a failed flush and the fsync of that cut.
    cut_sync,
    /// Writing the seq floor (`journal.seq`).
    seq_floor,
    /// Notification (hook only): every journal segment file was fsynced
    /// (crash tests track what a power loss keeps).
    seg_synced,
    /// Notification (hook only): COMMIT was fsynced.
    marker_synced,
};

pub const Faults = struct {
    point: Fault = .none,
    /// Test-only: asked at every journal write/fsync step (crash matrix,
    /// injected ENOSPC). Production code leaves it null.
    hook: ?*const Hook = null,

    pub const Action = enum { pass, crash, no_space };
    pub const Hook = struct {
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque, p: Fault) Action,
    };

    pub fn hit(self: Faults, p: Fault) error{InjectedFault}!void {
        if (self.point == p) return error.InjectedFault;
    }

    /// `hit`, then the hook: crash = InjectedFault, no_space = NoSpaceLeft.
    pub fn step(self: Faults, p: Fault) error{ InjectedFault, NoSpaceLeft }!void {
        try self.hit(p);
        if (self.hook) |h| switch (h.f(h.ctx, p)) {
            .pass => {},
            .crash => return error.InjectedFault,
            .no_space => return error.NoSpaceLeft,
        };
    }
};

// ---------------------------------------------------------------- lock

pub const lock_name = "store.lock";
const LOCK_EX = 2;
const LOCK_NB = 4;

/// Exclusive flock on `<data_dir>/store.lock`, held until `release`. The
/// file stays (stable path); it holds the owner's pid for the error message.
pub const Lock = struct {
    fd: fd_t,

    pub fn acquire(root: Dir, diag: ?*Diag) !Lock {
        const lock = try hold(root, diag);
        lock.publish();
        return lock;
    }

    /// The flock alone: nothing is written to an existing lock file, so a
    /// caller may still refuse the dir and leave it unchanged. `publish`
    /// once the dir is accepted.
    pub fn hold(root: Dir, diag: ?*Diag) !Lock {
        // An existing lock file is opened without O_CREAT first: on a full
        // disk that still works (a full disk never keeps the daemon down
        // for want of a lock inode).
        var rc = linux.openat(root.handle, lock_name, .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        if (linux.errno(rc) == .NOENT)
            rc = linux.openat(root.handle, lock_name, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600);
        if (linux.errno(rc) != .SUCCESS) {
            diagSet(diag, "cannot open {s}: {s}", .{ lock_name, @tagName(linux.errno(rc)) });
            return error.LockFailed;
        }
        const fd: fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        const lr = linux.flock(fd, LOCK_EX | LOCK_NB);
        switch (linux.errno(lr)) {
            .SUCCESS => {},
            .AGAIN => {
                var pb: [24]u8 = undefined;
                const n = linux.pread(fd, &pb, pb.len, 0);
                const raw = if (linux.errno(n) == .SUCCESS) std.mem.trim(u8, pb[0..n], " \n") else "";
                // The file is advisory; print only a parsed number, never its bytes.
                if (std.fmt.parseInt(u32, raw, 10)) |pid| {
                    diagSet(diag, "store is locked by another process (advisory pid {d}); is another pelican daemon running on this data dir?", .{pid});
                } else |_| {
                    diagSet(diag, "store is locked by another process; is another pelican daemon running on this data dir?", .{});
                }
                return error.Locked;
            },
            else => |e| {
                diagSet(diag, "flock {s}: {s}", .{ lock_name, @tagName(e) });
                return error.LockFailed;
            },
        }
        return .{ .fd = fd };
    }

    /// Record our pid, for the error message another process prints.
    pub fn publish(self: Lock) void {
        var pb: [24]u8 = undefined;
        const s = std.fmt.bufPrint(&pb, "{d}\n", .{linux.getpid()}) catch unreachable;
        _ = linux.ftruncate(self.fd, 0);
        _ = linux.pwrite(self.fd, s.ptr, s.len, 0);
    }

    pub fn release(self: *Lock) void {
        _ = linux.close(self.fd);
        self.fd = -1;
    }
};

// ---------------------------------------------------------------- atomic writes

/// Write `bytes` to `dir/name` atomically: `name.tmp` + fsync + rename +
/// fsync(dir). A crash leaves either the old file or the new one, plus at
/// worst a stray `.tmp` that `cleanTmp` removes.
pub fn atomicWrite(io: Io, dir: Dir, name: []const u8, bytes: []const u8) !void {
    return atomicWriteOpts(io, dir, name, bytes, .full);
}

pub const Sync = enum {
    /// fsync file and dir: durable on return.
    full,
    /// fsync file only; caller fsyncs the dir once after a batch of renames.
    file,
    /// No fsync: still tmp+rename (never torn), may be lost on power failure.
    none,
};

pub fn atomicWriteOpts(io: Io, dir: Dir, name: []const u8, bytes: []const u8, sync: Sync) !void {
    var tmp_buf: [Dir.max_path_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{name});
    {
        const f = try dir.createFile(io, tmp, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, bytes);
        if (sync != .none) try f.sync(io);
    }
    try Dir.rename(dir, tmp, dir, name, io);
    if (sync == .full) try fsyncDir(dir);
}

/// Remove `*.tmp` files left by an interrupted atomicWrite. Returns count.
pub fn cleanTmp(io: Io, dir: Dir) !u32 {
    var n: u32 = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind == .file and std.mem.endsWith(u8, e.name, ".tmp")) {
            dir.deleteFile(io, e.name) catch continue;
            n += 1;
        }
    }
    return n;
}

pub const PathError = error{PathEscape};

/// `name` must be one plain path component: no '/', not "." or "..", no NUL.
pub fn checkComponent(name: []const u8) PathError!void {
    if (name.len == 0 or name.len > 255 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.PathEscape;
    for (name) |c| if (c == '/' or c == 0) return error.PathEscape;
}

// ---------------------------------------------------------------- stat

pub const Kind = enum { file, dir, symlink, other };

pub const Stat = struct {
    kind: Kind,
    mode: u16,
    size: u64,
    blocks: u64,
    ino: u64,
    dev: u64,
    /// Mount id (statx STATX_MNT_ID); 0 if the kernel did not report it.
    mnt: u64,
    nlink: u32,
    mtime_ns: i96,
};

fn fromStatx(s: *const linux.Statx) Stat {
    const fmt = s.mode & linux.S.IFMT;
    return .{
        .kind = if (fmt == linux.S.IFDIR) .dir else if (fmt == linux.S.IFLNK) .symlink else if (fmt == linux.S.IFREG) .file else .other,
        .mode = s.mode,
        .size = s.size,
        .blocks = s.blocks,
        .ino = s.ino,
        .dev = (@as(u64, s.dev_major) << 32) | s.dev_minor,
        .mnt = if (s.mask.MNT_ID) s.mnt_id else 0,
        .nlink = s.nlink,
        .mtime_ns = @as(i96, s.mtime.sec) * std.time.ns_per_s + s.mtime.nsec,
    };
}

const statx_mask: linux.STATX = .{ .TYPE = true, .MODE = true, .NLINK = true, .INO = true, .SIZE = true, .BLOCKS = true, .MTIME = true, .MNT_ID = true };

/// True if `b` is on another filesystem or another mount than `a` (a bind
/// mount of the same filesystem has the same st_dev but a new mount id).
pub fn otherMount(a: Stat, b: Stat) bool {
    if (a.dev != b.dev) return true;
    return a.mnt != 0 and b.mnt != 0 and a.mnt != b.mnt;
}

/// lstat-like, relative to `fd`. Never follows a symlink.
pub fn statAt(fd: fd_t, name: [*:0]const u8) !Stat {
    var stx: linux.Statx = undefined;
    const rc = linux.statx(fd, name, linux.AT.SYMLINK_NOFOLLOW, statx_mask, &stx);
    return switch (linux.errno(rc)) {
        .SUCCESS => fromStatx(&stx),
        .NOENT => error.FileNotFound,
        .ACCES, .PERM => error.AccessDenied,
        .NOTDIR => error.NotDir,
        else => error.Unexpected,
    };
}

pub fn statFd(fd: fd_t) !Stat {
    var stx: linux.Statx = undefined;
    const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH | linux.AT.SYMLINK_NOFOLLOW, statx_mask, &stx);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    return fromStatx(&stx);
}

const dir_flags: linux.O = .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };

/// openat(O_DIRECTORY|O_NOFOLLOW). With `fix_perms`, a dir we may not read
/// (mode 000 overlay workdir, non-root) is chmodded 0700 through its own
/// verified O_PATH fd first, never through a path that could be a link.
fn openDirAt(fd: fd_t, name: [*:0]const u8, fix_perms: bool) !fd_t {
    var tried_fix = false;
    while (true) {
        const rc = linux.openat(fd, name, dir_flags, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .NOENT => return error.FileNotFound,
            .LOOP, .NOTDIR => return error.NotDir,
            .ACCES, .PERM => {
                if (!fix_perms or tried_fix) return error.AccessDenied;
                tried_fix = true;
                try chmodViaPath(fd, name);
            },
            else => return error.Unexpected,
        }
    }
}

fn chmodViaPath(fd: fd_t, name: [*:0]const u8) !void {
    var f = dir_flags;
    f.PATH = true;
    const rc = linux.openat(fd, name, f, 0);
    if (linux.errno(rc) != .SUCCESS) return error.AccessDenied;
    const pfd: fd_t = @intCast(rc);
    defer _ = linux.close(pfd);
    const st = try statFd(pfd);
    if (st.kind != .dir) return error.NotDir;
    // fchmod does not work on O_PATH fds; the /proc magic link resolves to
    // exactly this inode (no path walk), so it cannot be redirected.
    var pb: [64]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "/proc/self/fd/{d}", .{pfd}) catch unreachable;
    if (linux.errno(linux.fchmodat(linux.AT.FDCWD, p, (st.mode & 0o7777) | 0o700)) != .SUCCESS) return error.AccessDenied;
}

// ---------------------------------------------------------------- walker

pub const WalkOptions = struct {
    /// Do not descend into a dir on another filesystem (it is still reported,
    /// with `descended = false`).
    same_fs: bool = true,
    /// Make every dir 0700-or-more via fchmod on its verified fd (removal).
    fix_perms: bool = false,
    /// Also report each descended dir again after its contents (removal).
    post_order: bool = false,
    /// Test hook: runs between the root's stat and its open.
    root_hook: ?WalkHook = null,
    /// Readdir entries the walk may consume. Every entry readdir returns is
    /// charged (vanished ones, hard links, mount points included); when one
    /// more is returned past the budget the walk ends early and sets
    /// `Walker.exhausted`.
    max_entries: u64 = std.math.maxInt(u64),
};

/// Test hook: runs right before a child dir is opened.
pub const WalkHook = struct {
    ctx: *anyopaque,
    before_open: *const fn (ctx: *anyopaque, parent_fd: fd_t, name: [:0]const u8) void,
};

pub const Entry = struct {
    /// Fd of the dir holding `name` (valid until the next `next`).
    parent_fd: fd_t,
    name: [:0]const u8,
    /// Path relative to the walk root.
    path: []const u8,
    stat: Stat,
    /// Dir whose contents were walked.
    descended: bool = false,
    /// post_order: this dir's contents are done.
    leave: bool = false,
};

/// Depth-first walk of `parent/name` using only fd-relative syscalls:
/// children are opened with O_NOFOLLOW|O_DIRECTORY and stat'ed with
/// AT_SYMLINK_NOFOLLOW, so a symlink swapped in mid-walk is reported as a
/// symlink and never entered.
pub const Walker = struct {
    gpa: std.mem.Allocator,
    io: Io,
    opts: WalkOptions,
    hook: ?WalkHook = null,
    /// Stat of the walk root (dev + mount id of the tree).
    root: Stat,
    stack: std.ArrayList(Frame) = .empty,
    path: [Dir.max_path_bytes]u8 = undefined,
    path_len: usize = 0,
    name_buf: [256]u8 = undefined,
    /// Readdir entries charged so far (see `WalkOptions.max_entries`).
    entries: u64 = 0,
    /// The walk stopped at `max_entries` with entries left unread.
    exhausted: bool = false,

    const Frame = struct {
        fd: fd_t,
        it: Dir.Iterator,
        path_len: usize,
        name: [256]u8,
        name_len: usize,
        stat: Stat,
    };

    /// FileNotFound if `parent/name` is missing; NotDir if it is not a real
    /// directory (symlinks included).
    pub fn init(gpa: std.mem.Allocator, io: Io, parent: Dir, name: []const u8, opts: WalkOptions) !Walker {
        try checkComponent(name);
        var nz: [256]u8 = undefined;
        @memcpy(nz[0..name.len], name);
        nz[name.len] = 0;
        const name_z = nz[0..name.len :0];
        const pst = try statFd(parent.handle);
        const st = try statAt(parent.handle, name_z);
        if (st.kind != .dir) return error.NotDir;
        if (opts.same_fs and otherMount(pst, st)) return error.CrossDevice;
        if (opts.root_hook) |h| h.before_open(h.ctx, parent.handle, name_z);
        const fd = try openDirAt(parent.handle, name_z, opts.fix_perms);
        errdefer _ = linux.close(fd);
        const fst = try statFd(fd);
        if (fst.kind != .dir or fst.ino != st.ino or fst.dev != st.dev) return error.NotDir;
        // Recheck what was opened: a mount placed on the path after the stat
        // (even a bind of the same dir: same dev and ino, new mount id).
        if (opts.same_fs and (otherMount(pst, fst) or otherMount(st, fst))) return error.CrossDevice;
        var w: Walker = .{ .gpa = gpa, .io = io, .opts = opts, .root = fst };
        try w.push(fd, name, fst);
        return w;
    }

    pub fn deinit(self: *Walker) void {
        for (self.stack.items) |*f| _ = linux.close(f.fd);
        self.stack.deinit(self.gpa);
        self.* = undefined;
    }

    fn push(self: *Walker, fd: fd_t, name: []const u8, st: Stat) !void {
        if (self.opts.fix_perms and (st.mode & 0o700) != 0o700) {
            if (linux.errno(linux.fchmod(fd, (st.mode & 0o7777) | 0o700)) != .SUCCESS) return error.AccessDenied;
        }
        var fr: Frame = .{
            .fd = fd,
            .it = Dir.iterateAssumeFirstIteration(.{ .handle = fd }),
            .path_len = self.path_len,
            .name = undefined,
            .name_len = name.len,
            .stat = st,
        };
        @memcpy(fr.name[0..name.len], name);
        try self.stack.append(self.gpa, fr);
    }

    pub fn next(self: *Walker) !?Entry {
        while (self.stack.items.len > 0) {
            const top = &self.stack.items[self.stack.items.len - 1];
            const e = try top.it.next(self.io) orelse {
                const fr = self.stack.pop().?;
                _ = linux.close(fr.fd);
                self.path_len = fr.path_len;
                if (self.stack.items.len == 0 or !self.opts.post_order) continue;
                @memcpy(self.name_buf[0..fr.name_len], fr.name[0..fr.name_len]);
                self.name_buf[fr.name_len] = 0;
                const parent = &self.stack.items[self.stack.items.len - 1];
                // path of the finished dir = parent path + name
                const plen = self.childPath(fr.name[0..fr.name_len]) catch unreachable;
                return .{ .parent_fd = parent.fd, .name = self.name_buf[0..fr.name_len :0], .path = self.path[0..plen], .stat = fr.stat, .descended = true, .leave = true };
            };
            if (self.entries == self.opts.max_entries) {
                self.exhausted = true;
                return null;
            }
            self.entries += 1;
            if (e.name.len > 255) return error.NameTooLong;
            @memcpy(self.name_buf[0..e.name.len], e.name);
            self.name_buf[e.name.len] = 0;
            const name = self.name_buf[0..e.name.len :0];
            const pfd = top.fd;
            const plen = try self.childPath(name);
            var st = statAt(pfd, name) catch |err| switch (err) {
                error.FileNotFound => continue, // vanished
                else => return err,
            };
            var entry: Entry = .{ .parent_fd = pfd, .name = name, .path = self.path[0..plen], .stat = st };
            if (st.kind != .dir) return entry;
            if (self.opts.same_fs and otherMount(self.root, st)) return entry;
            if (self.hook) |h| h.before_open(h.ctx, pfd, name);
            const fd = openDirAt(pfd, name, self.opts.fix_perms) catch |err| switch (err) {
                error.FileNotFound => continue,
                error.NotDir => {
                    // Swapped for a symlink/file since readdir: report what
                    // it is now, never enter it.
                    st = statAt(pfd, name) catch continue;
                    entry.stat = st;
                    return entry;
                },
                else => return err,
            };
            const fst = statFd(fd) catch |err| {
                _ = linux.close(fd);
                return err;
            };
            if (fst.kind != .dir or (self.opts.same_fs and otherMount(self.root, fst))) {
                _ = linux.close(fd);
                entry.stat = fst;
                return entry;
            }
            entry.stat = fst;
            entry.descended = true;
            self.push(fd, name, fst) catch |err| {
                _ = linux.close(fd);
                return err;
            };
            // Children are under this path now (the frame saved the
            // parent's length for its pop).
            self.path_len = plen;
            return entry;
        }
        return null;
    }

    /// Write `<current path>/<name>` into self.path; returns its length.
    /// Does not change `path_len`.
    fn childPath(self: *Walker, name: []const u8) !usize {
        const sep: usize = if (self.path_len > 0) 1 else 0;
        const n = self.path_len + sep + name.len;
        if (n > self.path.len) return error.NameTooLong;
        if (sep == 1) self.path[self.path_len] = '/';
        @memcpy(self.path[self.path_len + sep .. n], name);
        return n;
    }
};

/// Remove `parent/name` recursively without following a symlink or
/// crossing a mount. `name` must be a single component and a real directory.
pub fn removeTreeSafe(io: Io, gpa: std.mem.Allocator, parent: Dir, name: []const u8) !void {
    return removeTreeHook(io, gpa, parent, name, null);
}

pub fn removeTreeHook(io: Io, gpa: std.mem.Allocator, parent: Dir, name: []const u8, hook: ?WalkHook) !void {
    try checkComponent(name);
    var nz: [256]u8 = undefined;
    @memcpy(nz[0..name.len], name);
    nz[name.len] = 0;
    // Entries created while we walk (a racing writer) may be missed by
    // getdents; a few more passes pick them up.
    var pass: u32 = 0;
    while (true) : (pass += 1) {
        {
            var w = Walker.init(gpa, io, parent, name, .{ .fix_perms = true, .post_order = true }) catch |e| switch (e) {
                error.FileNotFound => return,
                error.NotDir, error.CrossDevice => return error.PathEscape,
                else => return e,
            };
            defer w.deinit();
            w.hook = hook;
            while (try w.next()) |e| {
                if (e.stat.kind == .dir) {
                    if (!e.descended) return error.CrossDevice; // a mount inside
                    if (!e.leave) continue;
                    unlinkAt(e.parent_fd, e.name, linux.AT.REMOVEDIR) catch |err| switch (err) {
                        error.DirNotEmpty => {},
                        else => return err,
                    };
                } else try unlinkAt(e.parent_fd, e.name, 0);
            }
        }
        unlinkAt(parent.handle, nz[0..name.len :0], linux.AT.REMOVEDIR) catch |err| switch (err) {
            error.DirNotEmpty => if (pass < 4) continue else return err,
            else => return err,
        };
        return;
    }
}

fn unlinkAt(fd: fd_t, name: [*:0]const u8, flags: u32) !void {
    switch (linux.errno(linux.unlinkat(fd, name, flags))) {
        .SUCCESS, .NOENT => {},
        .ACCES, .PERM => return error.AccessDenied,
        .BUSY => return error.CrossDevice,
        .NOTEMPTY => return error.DirNotEmpty,
        else => return error.Unexpected,
    }
}

pub const Usage = struct {
    /// Allocated bytes (st_blocks * 512), like `du`.
    bytes: u64 = 0,
    /// Inodes below the root: files, dirs, symlinks, others (a hard-linked
    /// inode once).
    files: u64 = 0,
    /// Readdir entries the scan consumed (every name: hard links, skipped
    /// mounts and vanished entries too).
    entries: u64 = 0,
    /// The scan stopped at `DuOptions.max_entries` with entries unread:
    /// both counts are lower bounds and the result must not pass a limit.
    truncated: bool = false,
};

pub const DuOptions = struct {
    /// Readdir entry budget (bounds the scan's time); see
    /// `WalkOptions.max_entries`.
    max_entries: u64 = 4_000_000,
    /// Hard-linked inodes remembered for dedup (bounds RAM). Past it, more
    /// links are counted each time: an over-count, never an under-count.
    max_links: u32 = 65_536,
    /// Test hook, see `WalkOptions.root_hook`.
    root_hook: ?WalkHook = null,
    /// Shared hard-link table (caller-owned), so a link spanning two trees
    /// of one instance (upper + workspace) is charged once. null = own.
    seen: ?*std.AutoHashMapUnmanaged([2]u64, void) = null,
};

/// du of `parent/name` (missing dir = 0). Symlinks are counted, never
/// followed; other filesystems are skipped; hard links count once per
/// (dev, ino) while the link table has room.
pub fn du(io: Io, gpa: std.mem.Allocator, parent: Dir, name: []const u8) !Usage {
    return duOpts(io, gpa, parent, name, .{});
}

pub fn duOpts(io: Io, gpa: std.mem.Allocator, parent: Dir, name: []const u8, opts: DuOptions) !Usage {
    var w = Walker.init(gpa, io, parent, name, .{ .root_hook = opts.root_hook, .max_entries = opts.max_entries }) catch |e| switch (e) {
        error.FileNotFound => return .{},
        error.NotDir, error.CrossDevice => return error.PathEscape,
        else => return e,
    };
    defer w.deinit();
    var own: std.AutoHashMapUnmanaged([2]u64, void) = .empty;
    defer own.deinit(gpa);
    const seen = opts.seen orelse &own;
    var u: Usage = .{};
    while (try w.next()) |e| {
        if (otherMount(w.root, e.stat)) continue;
        if (e.stat.nlink > 1 and e.stat.kind != .dir) {
            const key: [2]u64 = .{ e.stat.dev, e.stat.ino };
            if (seen.contains(key)) continue;
            if (seen.count() < opts.max_links) try seen.put(gpa, key, {});
        }
        u.bytes += e.stat.blocks * 512;
        u.files += 1;
    }
    u.entries = w.entries;
    u.truncated = w.exhausted;
    return u;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "atomicWrite replaces and cleanTmp sweeps" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try atomicWrite(io, tmp.dir, "a.json", "one");
    try atomicWrite(io, tmp.dir, "a.json", "two");
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("two", try tmp.dir.readFile(io, "a.json", &buf));
    const f = try tmp.dir.createFile(io, "b.json.tmp", .{});
    f.close(io);
    try testing.expectEqual(@as(u32, 1), try cleanTmp(io, tmp.dir));
}

test "fsyncDir reports errors (O_PATH fd fails)" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fsyncDir(tmp.dir);
    try tmp.dir.createDirPath(io, "d");
    var d = try tmp.dir.openDir(io, "d", .{}); // O_PATH
    defer d.close(io);
    try testing.expectError(error.SyncFailed, fsyncDir(d));
}

test "lock is exclusive and names the owner" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var a = try Lock.acquire(tmp.dir, null);
    var diag: Diag = .{};
    try testing.expectError(error.Locked, Lock.acquire(tmp.dir, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "locked by another process") != null);
    a.release();
    var b = try Lock.acquire(tmp.dir, null);
    b.release();
}

test "removeTreeSafe refuses symlinks and bad names" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "victim/keep");
    try tmp.dir.createDirPath(io, "box/sub/deeper");
    try tmp.dir.writeFile(io, .{ .sub_path = "box/sub/f", .data = "x" });
    try tmp.dir.symLink(io, "../victim", "box/link", .{});
    try tmp.dir.symLink(io, "victim", "lnk", .{});
    try testing.expectError(error.PathEscape, removeTreeSafe(io, testing.allocator, tmp.dir, "lnk"));
    try testing.expectError(error.PathEscape, removeTreeSafe(io, testing.allocator, tmp.dir, ".."));
    try testing.expectError(error.PathEscape, removeTreeSafe(io, testing.allocator, tmp.dir, "a/b"));
    try removeTreeSafe(io, testing.allocator, tmp.dir, "box");
    _ = try tmp.dir.statFile(io, "victim/keep", .{});
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "box", .{}));
}

const SwapCtx = struct {
    root: Dir,
    target: []const u8,
    swapped: bool = false,
    fn before(ctx: *anyopaque, parent_fd: fd_t, name: [:0]const u8) void {
        const self: *SwapCtx = @ptrCast(@alignCast(ctx));
        if (self.swapped or !std.mem.eql(u8, name, "a")) return;
        self.swapped = true;
        const p: Dir = .{ .handle = parent_fd };
        Dir.rename(p, "a", p, "a.real", testing.io) catch unreachable;
        p.symLink(testing.io, self.target, "a", .{}) catch unreachable;
    }
};

test "walker: a dir swapped for a symlink mid-walk is never entered" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "outside/inner");
    try tmp.dir.writeFile(io, .{ .sub_path = "outside/precious", .data = "keep" });
    try tmp.dir.setFilePermissions(io, "outside/inner", @enumFromInt(0o500), .{});
    try tmp.dir.createDirPath(io, "tree/a/b");
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/a/b/f", .data = "x" });
    const target = try tmp.dir.realPathFileAlloc(io, "outside", testing.allocator);
    defer testing.allocator.free(target);

    // removal with chmod pass
    var ctx: SwapCtx = .{ .root = tmp.dir, .target = target };
    try removeTreeHook(io, testing.allocator, tmp.dir, "tree", .{ .ctx = &ctx, .before_open = SwapCtx.before });
    try testing.expect(ctx.swapped);
    _ = try tmp.dir.statFile(io, "outside/precious", .{});
    const st = try tmp.dir.statFile(io, "outside/inner", .{});
    try testing.expectEqual(@as(u32, 0o500), @intFromEnum(st.permissions) & 0o777);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "tree", .{}));

    // du and plain walk
    try tmp.dir.createDirPath(io, "t2/a/b");
    var w = try Walker.init(testing.allocator, io, tmp.dir, "t2", .{});
    defer w.deinit();
    var ctx2: SwapCtx = .{ .root = tmp.dir, .target = target };
    w.hook = .{ .ctx = &ctx2, .before_open = SwapCtx.before };
    var n: u32 = 0;
    while (try w.next()) |e| {
        n += 1;
        try testing.expect(std.mem.indexOf(u8, e.path, "precious") == null);
        try testing.expect(std.mem.indexOf(u8, e.path, "inner") == null);
    }
    try testing.expect(ctx2.swapped);
    try testing.expect(n >= 1);
}

test "removeTreeSafe handles mode-000 dirs" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "w/work/work");
    try tmp.dir.writeFile(io, .{ .sub_path = "w/work/work/f", .data = "x" });
    try tmp.dir.setFilePermissions(io, "w/work/work", @enumFromInt(0o000), .{});
    try tmp.dir.setFilePermissions(io, "w/work", @enumFromInt(0o000), .{});
    try removeTreeSafe(io, testing.allocator, tmp.dir, "w");
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "w", .{}));
}

test "du counts allocated bytes; hard links once" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "w/sub");
    try tmp.dir.writeFile(io, .{ .sub_path = "w/sub/f", .data = "x" ** 10000 });
    const u = try du(io, testing.allocator, tmp.dir, "w");
    try testing.expect(u.bytes >= 10000);
    try testing.expectEqual(@as(u64, 2), u.files); // sub + f
    try tmp.dir.hardLink("w/sub/f", tmp.dir, "w/f2", io, .{});
    const uh = try du(io, testing.allocator, tmp.dir, "w");
    try testing.expectEqual(u.bytes, uh.bytes);
    try testing.expectEqual(@as(u64, 0), (try du(io, testing.allocator, tmp.dir, "nope")).bytes);
}

test "fsync EINVAL is SyncUnsupported, not success" {
    var fds: [2]i32 = undefined;
    try testing.expect(linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) == .SUCCESS);
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    try testing.expectError(error.SyncUnsupported, fsyncFd(fds[0]));
}

test "lock message prints a parsed advisory pid, never raw bytes" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var a = try Lock.acquire(tmp.dir, null);
    defer a.release();
    var diag: Diag = .{};
    try testing.expectError(error.Locked, Lock.acquire(tmp.dir, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "advisory pid ") != null);
    // Hostile bytes in the lock file: no pid, no echo.
    _ = linux.ftruncate(a.fd, 0);
    const junk = "\x1b[2Jevil";
    _ = linux.pwrite(a.fd, junk, junk.len, 0);
    try testing.expectError(error.Locked, Lock.acquire(tmp.dir, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "evil") == null);
    try testing.expect(std.mem.indexOf(u8, diag.message(), "pid") == null);
}

test "walker and removal refuse a same-filesystem bind mount (mount id)" {
    const io = testing.io;
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var td_buf: [80]u8 = undefined;
    var rnd: [8]u8 = undefined;
    io.random(&rnd);
    const base = try std.fmt.bufPrint(&td_buf, "/tmp/pelican-c4-mnt-{x}", .{std.mem.readInt(u64, &rnd, .little)});
    try Dir.cwd().createDir(io, base, .default_dir);
    defer Dir.cwd().deleteTree(io, base) catch {};
    var root = try Dir.cwd().openDir(io, base, .{ .iterate = true });
    defer root.close(io);
    try root.createDirPath(io, "src");
    try root.writeFile(io, .{ .sub_path = "src/precious", .data = "keep" });
    try root.createDirPath(io, "tree/m");
    var sp: [128:0]u8 = undefined;
    var dp: [128:0]u8 = undefined;
    const s = try std.fmt.bufPrintZ(&sp, "{s}/src", .{base});
    const d = try std.fmt.bufPrintZ(&dp, "{s}/tree/m", .{base});
    if (linux.errno(linux.mount(s, d, null, linux.MS.BIND, 0)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.umount2(d, linux.MNT.DETACH);
    const mst = try statAt(root.handle, "tree");
    {
        var w = try Walker.init(testing.allocator, io, root, "tree", .{});
        defer w.deinit();
        var saw = false;
        while (try w.next()) |e| {
            try testing.expect(std.mem.indexOf(u8, e.path, "precious") == null);
            if (std.mem.eql(u8, e.path, "m")) {
                saw = true;
                try testing.expect(!e.descended);
                // Same st_dev as the tree: only the mount id tells them apart.
                try testing.expectEqual(mst.dev, e.stat.dev);
                try testing.expect(e.stat.mnt != mst.mnt);
            }
        }
        try testing.expect(saw);
    }
    try testing.expectError(error.CrossDevice, removeTreeSafe(io, testing.allocator, root, "tree"));
    _ = try root.statFile(io, "src/precious", .{});
}

test "h-c4: du is bounded; dirs count as inodes; a full link table over-counts" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    // Dir-only tree: 1 + 10 dirs, no files.
    try tmp.dir.createDirPath(io, "d");
    for (0..10) |i| {
        var nb: [32]u8 = undefined;
        try tmp.dir.createDirPath(io, try std.fmt.bufPrint(&nb, "d/x{d}", .{i}));
    }
    const all = try du(io, testing.allocator, tmp.dir, "d");
    try testing.expectEqual(@as(u64, 10), all.files);
    try testing.expect(!all.truncated);
    // The entry cap stops the walk.
    const cut = try duOpts(io, testing.allocator, tmp.dir, "d", .{ .max_entries = 4 });
    try testing.expect(cut.truncated);
    try testing.expectEqual(@as(u64, 4), cut.files);
    // Hard links: deduped while the table has room, over-counted past it.
    try tmp.dir.createDirPath(io, "h");
    try tmp.dir.writeFile(io, .{ .sub_path = "h/a", .data = "x" ** 5000 });
    try tmp.dir.writeFile(io, .{ .sub_path = "h/b", .data = "y" ** 5000 });
    try tmp.dir.hardLink("h/a", tmp.dir, "h/a2", io, .{});
    try tmp.dir.hardLink("h/b", tmp.dir, "h/b2", io, .{});
    const dedup = try du(io, testing.allocator, tmp.dir, "h");
    try testing.expectEqual(@as(u64, 2), dedup.files);
    const tight = try duOpts(io, testing.allocator, tmp.dir, "h", .{ .max_links = 1 });
    try testing.expectEqual(@as(u64, 3), tight.files);
    try testing.expect(tight.bytes > dedup.bytes);
    // h2-c4: hard links are charged to the entry budget like any name.
    try testing.expectEqual(@as(u64, 4), dedup.entries);
    const capped = try duOpts(io, testing.allocator, tmp.dir, "h", .{ .max_entries = 3 });
    try testing.expect(capped.truncated);
    try testing.expectEqual(@as(u64, 3), capped.entries);
    const exact = try duOpts(io, testing.allocator, tmp.dir, "h", .{ .max_entries = 4 });
    try testing.expect(!exact.truncated);
}

const BindCtx = struct {
    path: [:0]const u8,
    mounted: bool = false,
    fn before(ctx: *anyopaque, parent_fd: fd_t, name: [:0]const u8) void {
        _ = parent_fd;
        _ = name;
        const self: *BindCtx = @ptrCast(@alignCast(ctx));
        self.mounted = linux.errno(linux.mount(self.path, self.path, null, linux.MS.BIND, 0)) == .SUCCESS;
    }
};

test "h-c4: walker rechecks the root fd: a mount placed between stat and open is refused" {
    const io = testing.io;
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var td_buf: [80]u8 = undefined;
    var rnd: [8]u8 = undefined;
    io.random(&rnd);
    const base = try std.fmt.bufPrint(&td_buf, "/tmp/pelican-c4-rootmnt-{x}", .{std.mem.readInt(u64, &rnd, .little)});
    try Dir.cwd().createDir(io, base, .default_dir);
    defer Dir.cwd().deleteTree(io, base) catch {};
    var root = try Dir.cwd().openDir(io, base, .{ .iterate = true });
    defer root.close(io);
    try root.createDirPath(io, "tree");
    try root.writeFile(io, .{ .sub_path = "tree/f", .data = "x" });
    var tp: [128:0]u8 = undefined;
    var ctx: BindCtx = .{ .path = try std.fmt.bufPrintZ(&tp, "{s}/tree", .{base}) };
    defer if (ctx.mounted) {
        _ = linux.umount2(ctx.path, linux.MNT.DETACH);
    };
    const hook: WalkHook = .{ .ctx = &ctx, .before_open = BindCtx.before };
    // A bind of the same dir: same dev and ino, only the mount id differs.
    const r = duOpts(io, testing.allocator, root, "tree", .{ .root_hook = hook });
    if (!ctx.mounted) return error.SkipZigTest;
    try testing.expectError(error.PathEscape, r);
}
