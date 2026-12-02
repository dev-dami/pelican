//! User checkpoints (card d5-fork): named copies of an instance's writable
//! state (overlay upper, workspace, agent home + agent.json) under
//! `instances/<n>/checkpoints/<name>/`, and the tree copy they are built
//! with. Not the hibernate checkpoint (checkpoint.zig: session blob +
//! manifest generations); this one is a full, restorable copy.
//!
//! Layout of one checkpoint:
//!   checkpoints/<name>/manifest.json   the commit point (Manifest)
//!   checkpoints/<name>/{upper,workspace,agent}/   copies (those that existed)
//!   checkpoints/<name>/agent.json      the agent config + CLI session id
//! It is built in `checkpoints/.tmp-<name>` and renamed into place after
//! manifest.json is fsynced, so a crash leaves either nothing or a whole
//! checkpoint; leftovers (`.tmp-*`, a dir without a valid manifest) are
//! removed by `gc`.
//!
//! The copy (`copyTree`) walks the source with dir fds only: every open is
//! O_NOFOLLOW relative to its parent, symlinks are recreated (never
//! followed), so a hostile tree cannot point the copy outside itself.
//! Regular files are reflinked (FICLONE) where the filesystem shares
//! extents (btrfs, XFS reflink=1), else copied in the kernel
//! (copy_file_range), else read/write. Overlay whiteouts (char 0:0) and
//! xattrs (trusted.overlay.opaque, ...) are kept; other devices and
//! sockets are skipped. Hard links become separate files. Owners are kept
//! as root (optionally remapped: a fork moves the source instance's
//! uid/gid to the new one); rootless copies are owned by the daemon user.
//! Entries, depth and allocated bytes are capped (`Options`): past a cap
//! the copy stops with an error and the caller removes the partial copy.
const std = @import("std");
const linux = std.os.linux;

pub const Ids = struct { uid: u32, gid: u32 };

pub const Remap = struct { from: Ids, to: Ids };

pub const Options = struct {
    /// Set owners (needs root); false: new entries belong to the caller.
    chown: bool = false,
    /// With `chown`: entries owned by `from` get `to` (uid and gid each).
    remap: ?Remap = null,
    max_entries: u64 = 1 << 20,
    /// Allocated bytes (st_blocks) of the source the copy may take.
    max_bytes: u64 = std.math.maxInt(u64),
    max_depth: u32 = 128,
    /// Try FICLONE first.
    reflink: bool = true,
    /// Clear setuid/setgid bits on the copies (a fork: the files move to
    /// another uid, so a set-id bit would hand that uid's rights on).
    strip_setid: bool = false,
    /// Paths relative to the copy root that are not copied (credentials:
    /// `credential_files`); a match counts in Stats.excluded.
    exclude: []const []const u8 = &.{},
    /// Tests only: fail with error.IoFailed once this many entries were
    /// copied (a fault mid-copy). 0 = never.
    fail_after: u64 = 0,
};

/// Files in an agent home that hold credentials (paths relative to the
/// home): never copied into a checkpoint or a fork. codex's auth.json
/// (Pelican rewrites it before every turn from the configured creds),
/// claude's OAuth store when someone logged in inside the instance
/// (CLAUDE_CONFIG_DIR = $HOME/.claude), and the usual git/gh token stores.
/// A restore keeps the live instance's copies of these.
pub const credential_files = [_][]const u8{
    ".codex/auth.json",
    ".claude/.credentials.json",
    ".git-credentials",
    ".netrc",
    ".config/gh/hosts.yml",
};

/// Extended attributes a copy keeps; every other one is dropped. user.*
/// (application data, overlay's userxattr mode) and trusted.overlay.*
/// (opaque dirs, redirects, origin: what the overlay upper needs). Never
/// security.* (file capabilities, SELinux/AppArmor labels: a copied
/// security.capability would grant caps to another uid's binary) nor
/// system.* (POSIX ACLs name uids of the source).
pub fn xattrAllowed(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "user.") or std.mem.startsWith(u8, name, "trusted.overlay.");
}

pub const Stats = struct {
    entries: u64 = 0,
    /// Allocated bytes of the source entries (a reflinked copy shares
    /// them, but is counted in full: the extents unshare on write).
    bytes: u64 = 0,
    files: u64 = 0,
    reflinked: u64 = 0,
    copied: u64 = 0,
    skipped: u64 = 0,
    /// Entries left out by Options.exclude (credentials).
    excluded: u64 = 0,
    /// Name of the entry an error happened at ("" = none).
    fail_buf: [128]u8 = undefined,
    fail_len: usize = 0,

    pub fn failedAt(s: *const Stats) []const u8 {
        return s.fail_buf[0..s.fail_len];
    }
    fn setFail(s: *Stats, name: []const u8) void {
        const n = @min(name.len, s.fail_buf.len);
        @memcpy(s.fail_buf[0..n], name[0..n]);
        s.fail_len = n;
    }
    pub fn add(s: *Stats, o: Stats) void {
        s.entries += o.entries;
        s.bytes += o.bytes;
        s.files += o.files;
        s.reflinked += o.reflinked;
        s.copied += o.copied;
        s.skipped += o.skipped;
        s.excluded += o.excluded;
    }
};

pub const Error = error{ OutOfMemory, TooManyEntries, TooDeep, OverBudget, NoSpaceLeft, AccessDenied, NotFound, IoFailed };

const FICLONE: u32 = 0x40049409; // _IOW(0x94, 9, int)
const dir_flags: linux.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };

pub fn errOf(r: usize) Error {
    return switch (linux.errno(r)) {
        .NOSPC, .DQUOT => error.NoSpaceLeft,
        .ACCES, .PERM => error.AccessDenied,
        .NOENT => error.NotFound,
        .NOMEM => error.OutOfMemory,
        else => error.IoFailed,
    };
}

fn ok(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}

pub fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}

/// Open directory `name` beneath `parent` (no symlink followed).
pub fn openDir(parent: i32, name: [*:0]const u8) Error!i32 {
    const r = linux.openat(parent, name, dir_flags, 0);
    if (!ok(r)) return errOf(r);
    return @intCast(r);
}

/// mkdir (EEXIST is fine) + openDir.
pub fn makeDir(parent: i32, name: [*:0]const u8, mode: u32) Error!i32 {
    const mk = linux.mkdirat(parent, name, mode);
    if (!ok(mk) and linux.errno(mk) != .EXIST) return errOf(mk);
    return openDir(parent, name);
}

const Dirent = extern struct { ino: u64, off: i64, reclen: u16, type: u8 };

/// Iterates the names of an open dir (getdents64); skips "." and "..".
pub const DirIter = struct {
    fd: i32,
    buf: []u8,
    n: usize = 0,
    pos: usize = 0,

    pub fn next(it: *DirIter) Error!?[:0]const u8 {
        while (true) {
            if (it.pos >= it.n) {
                const r = linux.getdents64(it.fd, it.buf.ptr, it.buf.len);
                if (!ok(r)) return errOf(r);
                if (r == 0) return null;
                it.n = r;
                it.pos = 0;
            }
            const d: *align(1) const Dirent = @ptrCast(it.buf[it.pos..].ptr);
            const name_ptr: [*:0]const u8 = @ptrCast(it.buf[it.pos + 19 ..].ptr);
            it.pos += d.reclen;
            const name = std.mem.span(name_ptr);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            return name;
        }
    }
};

const stat_mask: linux.STATX = .{ .TYPE = true, .MODE = true, .UID = true, .GID = true, .SIZE = true, .BLOCKS = true, .MTIME = true, .ATIME = true, .INO = true };

fn statAt(dir: i32, name: [*:0]const u8) Error!linux.Statx {
    var stx: linux.Statx = undefined;
    const r = linux.statx(dir, name, linux.AT.SYMLINK_NOFOLLOW, stat_mask, &stx);
    if (!ok(r)) return errOf(r);
    return stx;
}

/// statx of an open fd (O_PATH included): the metadata of exactly the
/// inode the fd holds, never of whatever the name points at now.
fn fstatx(fd: i32) Error!linux.Statx {
    var stx: linux.Statx = undefined;
    const r = linux.statx(fd, "", linux.AT.EMPTY_PATH | linux.AT.SYMLINK_NOFOLLOW, stat_mask, &stx);
    if (!ok(r)) return errOf(r);
    return stx;
}

fn sameInode(x: linux.Statx, y: linux.Statx) bool {
    return x.ino == y.ino and x.dev_major == y.dev_major and x.dev_minor == y.dev_minor and
        (x.mode & linux.S.IFMT) == (y.mode & linux.S.IFMT);
}

const path_flags: linux.O = .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true };

/// Open `name` beneath `dir` as O_PATH (no symlink followed, no device
/// driver opened, no fifo blocked on) and return the fd + its metadata.
pub fn openPath(dir: i32, name: [*:0]const u8) Error!struct { fd: i32, stx: linux.Statx } {
    const r = linux.openat(dir, name, path_flags, 0);
    if (!ok(r)) return errOf(r);
    const fd: i32 = @intCast(r);
    const stx = fstatx(fd) catch |e| {
        closeFd(fd);
        return e;
    };
    return .{ .fd = fd, .stx = stx };
}

/// Reopen the inode an O_PATH fd holds (/proc/self/fd/N: the same inode,
/// whatever the name points at by now) with `flags`, and check it is still
/// the inode `want` describes. Only ever called for regular files.
pub fn reopen(pfd: i32, flags: linux.O, want: linux.Statx) Error!i32 {
    var b: [40]u8 = undefined;
    const p = std.fmt.bufPrintZ(&b, "/proc/self/fd/{d}", .{pfd}) catch return error.IoFailed;
    const r = linux.openat(linux.AT.FDCWD, p, flags, 0);
    if (!ok(r)) return errOf(r);
    const fd: i32 = @intCast(r);
    const got = fstatx(fd) catch |e| {
        closeFd(fd);
        return e;
    };
    if (!sameInode(got, want)) {
        closeFd(fd);
        return error.IoFailed;
    }
    return fd;
}

/// Open the directory an O_PATH fd holds (`openat(pfd, ".")`), checked.
pub fn reopenDir(pfd: i32, want: linux.Statx) Error!i32 {
    const fd = try openDir(pfd, ".");
    const got = fstatx(fd) catch |e| {
        closeFd(fd);
        return e;
    };
    if (!sameInode(got, want)) {
        closeFd(fd);
        return error.IoFailed;
    }
    return fd;
}

fn owner(o: Options, uid: u32, gid: u32) Ids {
    var out: Ids = .{ .uid = uid, .gid = gid };
    if (o.remap) |m| {
        if (uid == m.from.uid) out.uid = m.to.uid;
        if (gid == m.from.gid) out.gid = m.to.gid;
    }
    return out;
}

fn times(stx: linux.Statx) [2]linux.timespec {
    return .{
        .{ .sec = @intCast(stx.atime.sec), .nsec = @intCast(stx.atime.nsec) },
        .{ .sec = @intCast(stx.mtime.sec), .nsec = @intCast(stx.mtime.nsec) },
    };
}

/// Copy the allowed xattrs (`xattrAllowed`) fd -> fd, best effort (an
/// attribute the target refuses, e.g. trusted.* rootless, is skipped).
fn copyXattrs(src: i32, dst: i32) void {
    var names: [4096]u8 = undefined;
    const r = linux.flistxattr(src, &names, names.len);
    if (!ok(r) or r == 0) return;
    var val: [4096]u8 = undefined;
    var it = std.mem.splitScalar(u8, names[0..r], 0);
    while (it.next()) |n| {
        if (n.len == 0 or n.len >= 255 or !xattrAllowed(n)) continue;
        var nb: [256]u8 = undefined;
        @memcpy(nb[0..n.len], n);
        nb[n.len] = 0;
        const nz: [*:0]const u8 = @ptrCast(&nb);
        const g = linux.fgetxattr(src, nz, &val, val.len);
        if (!ok(g)) continue;
        _ = linux.fsetxattr(dst, nz, &val, g, 0);
    }
}

const SEEK_DATA = 3;
const SEEK_HOLE = 4;

/// Copy a regular file's data. Only the data extents are copied (SEEK_DATA
/// / SEEK_HOLE) and the size set after, so a sparse file stays sparse: the
/// copy allocates what the source does, which is what the byte budget
/// (st_blocks) counted. Never past `size` (the file as measured).
fn copyData(src: i32, dst: i32, size: u64, o: Options, st: *Stats) Error!void {
    if (o.reflink and ok(linux.ioctl(dst, FICLONE, @intCast(src)))) {
        st.reflinked += 1;
        return;
    }
    st.copied += 1;
    const end: i64 = @intCast(@min(size, std.math.maxInt(i63)));
    var off: i64 = 0;
    while (off < end) {
        const d = linux.lseek(src, off, SEEK_DATA);
        if (!ok(d)) {
            if (linux.errno(d) == .NXIO) break; // only a hole is left
            return errOf(d);
        }
        const data: i64 = @intCast(d);
        if (data >= end) break;
        const h = linux.lseek(src, data, SEEK_HOLE);
        const hole: i64 = if (ok(h)) @min(@as(i64, @intCast(h)), end) else end;
        try copyRange(src, dst, data, hole - data);
        off = hole;
    }
    const t = linux.ftruncate(dst, end);
    if (!ok(t)) return errOf(t);
}

/// Copy [off, off+len) at the same offsets: copy_file_range, else pread/pwrite.
fn copyRange(src: i32, dst: i32, off: i64, len: i64) Error!void {
    var in_off = off;
    var out_off = off;
    var left = len;
    while (left > 0) {
        const r = linux.copy_file_range(src, &in_off, dst, &out_off, @intCast(@min(left, 1 << 30)), 0);
        if (ok(r)) {
            if (r == 0) return; // shrank meanwhile
            left -= @intCast(r);
            continue;
        }
        switch (linux.errno(r)) {
            .INTR => continue,
            .XDEV, .NOSYS, .INVAL, .OPNOTSUPP, .BADF => break,
            else => return errOf(r),
        }
    }
    var buf: [64 * 1024]u8 = undefined;
    while (left > 0) {
        const n = linux.pread(src, &buf, @intCast(@min(left, buf.len)), in_off);
        if (linux.errno(n) == .INTR) continue;
        if (!ok(n)) return errOf(n);
        if (n == 0) return;
        var w_off: usize = 0;
        while (w_off < n) {
            const w = linux.pwrite(dst, buf[w_off..n].ptr, n - w_off, out_off);
            if (linux.errno(w) == .INTR) continue;
            if (!ok(w)) return errOf(w);
            w_off += w;
            out_off += @intCast(w);
        }
        in_off += @intCast(n);
        left -= @intCast(n);
    }
}

fn modeOf(stx: linux.Statx, o: Options) u32 {
    const m: u32 = stx.mode & 0o7777;
    return if (o.strip_setid) m & ~@as(u32, 0o6000) else m;
}

/// Finish an fd-backed entry: owner, then mode (chown clears set-id
/// bits; `strip_setid` keeps them cleared), then times.
fn finish(fd: i32, stx: linux.Statx, o: Options) Error!void {
    if (o.chown) {
        const ids = owner(o, stx.uid, stx.gid);
        const r = linux.fchown(fd, ids.uid, ids.gid);
        if (!ok(r)) return errOf(r);
    }
    const r = linux.fchmod(fd, modeOf(stx, o));
    if (!ok(r)) return errOf(r);
    const t = times(stx);
    _ = linux.futimens(fd, &t);
}

/// Copy the contents of dir `src` into the (existing, normally empty) dir
/// `dst`. `dst < 0`: measure only. Adds to `st`; on error `st` names the
/// entry and the partial copy stays for the caller to remove.
pub fn copyTree(gpa: std.mem.Allocator, src: i32, dst: i32, o: Options, st: *Stats) Error!void {
    return walk(gpa, src, dst, o, st, 0, "");
}

/// Allocated bytes and entries of the contents of dir `src`.
pub fn measure(gpa: std.mem.Allocator, src: i32, o: Options, st: *Stats) Error!void {
    return walk(gpa, src, -1, o, st, 0, "");
}

/// Copy the one entry `name` of dir `src` into dir `dst` (same checks as
/// copyTree; a dir is copied whole).
pub fn copyEntry(gpa: std.mem.Allocator, src: i32, dst: i32, name: [:0]const u8, o: Options, st: *Stats) Error!void {
    return entry(gpa, src, dst, name, o, st, 0, null);
}

const max_rel = 256;

fn excluded(o: Options, rel: []const u8) bool {
    for (o.exclude) |x| if (std.mem.eql(u8, x, rel)) return true;
    return false;
}

/// `rel`: the path of `src` below the copy root, null once it is longer
/// than any exclude can be.
fn walk(gpa: std.mem.Allocator, src: i32, dst: i32, o: Options, st: *Stats, depth: u32, rel: ?[]const u8) Error!void {
    if (depth >= o.max_depth) return error.TooDeep;
    const buf = try gpa.alloc(u8, 8192 + max_rel);
    defer gpa.free(buf);
    const rb = buf[8192..];
    // From the start, even on an fd already read (measure, then copy).
    _ = linux.lseek(src, 0, 0);
    var it: DirIter = .{ .fd = src, .buf = buf[0..8192] };
    while (try it.next()) |name| {
        var child: ?[]const u8 = null;
        if (rel) |r| if (o.exclude.len > 0) {
            child = if (r.len == 0)
                std.fmt.bufPrint(rb, "{s}", .{name}) catch null
            else
                std.fmt.bufPrint(rb, "{s}/{s}", .{ r, name }) catch null;
            if (child) |c| if (excluded(o, c)) {
                st.excluded += 1;
                continue;
            };
        };
        entry(gpa, src, dst, name, o, st, depth, child) catch |e| {
            if (st.fail_len == 0) st.setFail(name);
            return e;
        };
    }
}

/// One entry: opened O_PATH first, every decision taken on that fd's own
/// metadata (type, size, owner, mode); a regular file or dir is then
/// reopened from that fd (the same inode, checked), so a name swapped
/// between the stat and the open cannot redirect the copy. Devices,
/// sockets and fifos are never opened beyond O_PATH.
fn entry(gpa: std.mem.Allocator, src: i32, dst: i32, name: [:0]const u8, o: Options, st: *Stats, depth: u32, rel: ?[]const u8) Error!void {
    const pe = try openPath(src, name.ptr);
    defer closeFd(pe.fd);
    const stx = pe.stx;
    st.entries += 1;
    if (st.entries > o.max_entries) return error.TooManyEntries;
    if (o.fail_after > 0 and st.entries > o.fail_after) return error.IoFailed;
    st.bytes +|= stx.blocks *| 512;
    if (st.bytes > o.max_bytes) return error.OverBudget;
    const kind = stx.mode & linux.S.IFMT;
    if (dst < 0) {
        if (kind == linux.S.IFDIR) {
            const sd = try reopenDir(pe.fd, stx);
            defer closeFd(sd);
            try walk(gpa, sd, -1, o, st, depth + 1, rel);
        }
        return;
    }
    switch (kind) {
        linux.S.IFDIR => {
            const sd = try reopenDir(pe.fd, stx);
            defer closeFd(sd);
            const dd = try makeDir(dst, name.ptr, 0o700);
            defer closeFd(dd);
            copyXattrs(sd, dd);
            try walk(gpa, sd, dd, o, st, depth + 1, rel);
            try finish(dd, stx, o);
        },
        linux.S.IFREG => {
            const sf = try reopen(pe.fd, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NONBLOCK = true }, stx);
            defer closeFd(sf);
            const dr = linux.openat(dst, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
            if (!ok(dr)) return errOf(dr);
            const df: i32 = @intCast(dr);
            defer closeFd(df);
            st.files += 1;
            try copyData(sf, df, stx.size, o, st);
            copyXattrs(sf, df);
            try finish(df, stx, o);
        },
        linux.S.IFLNK => {
            var tb: [4097]u8 = undefined;
            // The O_PATH fd of the link itself: readlink of exactly it.
            const n = linux.readlinkat(pe.fd, "", &tb, tb.len - 1);
            if (!ok(n)) return errOf(n);
            if (n >= tb.len - 1) return error.IoFailed;
            tb[n] = 0;
            const r = linux.symlinkat(@ptrCast(&tb), dst, name.ptr);
            if (!ok(r)) return errOf(r);
            if (o.chown) {
                const ids = owner(o, stx.uid, stx.gid);
                const c = linux.fchownat(dst, name.ptr, ids.uid, ids.gid, linux.AT.SYMLINK_NOFOLLOW);
                if (!ok(c)) return errOf(c);
            }
            const t = times(stx);
            _ = linux.utimensat(dst, name.ptr, &t, linux.AT.SYMLINK_NOFOLLOW);
        },
        linux.S.IFCHR, linux.S.IFIFO => {
            // Only overlay whiteouts (char 0:0) and fifos, recreated with
            // mknod (never opened); other devices are never an instance's
            // to keep.
            if (kind == linux.S.IFCHR and (stx.rdev_major != 0 or stx.rdev_minor != 0)) {
                st.skipped += 1;
                return;
            }
            const r = linux.mknodat(dst, name.ptr, kind | 0o600, 0);
            if (!ok(r)) {
                // Rootless cannot make a whiteout; it has no overlay either.
                if (linux.errno(r) == .PERM) {
                    st.skipped += 1;
                    return;
                }
                return errOf(r);
            }
            if (o.chown) {
                const ids = owner(o, stx.uid, stx.gid);
                _ = linux.fchownat(dst, name.ptr, ids.uid, ids.gid, linux.AT.SYMLINK_NOFOLLOW);
            }
            _ = linux.fchmodat(dst, name.ptr, modeOf(stx, o));
        },
        else => st.skipped += 1,
    }
}

/// Remove everything inside dir `dir` (not `dir` itself). Nothing is
/// followed; a read-only subdir of ours is made writable first.
pub fn clearTree(gpa: std.mem.Allocator, dir: i32) Error!void {
    return clearDepth(gpa, dir, 0);
}

fn clearDepth(gpa: std.mem.Allocator, dir: i32, depth: u32) Error!void {
    if (depth >= 256) return error.TooDeep;
    const buf = try gpa.alloc(u8, 8192);
    defer gpa.free(buf);
    // Rescan until a pass finds nothing: removing while iterating may skip.
    while (true) {
        _ = linux.lseek(dir, 0, 0);
        var it: DirIter = .{ .fd = dir, .buf = buf };
        var seen = false;
        while (try it.next()) |name| {
            seen = true;
            const u = linux.unlinkat(dir, name.ptr, 0);
            if (ok(u) or linux.errno(u) == .NOENT) continue;
            if (linux.errno(u) != .ISDIR and linux.errno(u) != .PERM) return errOf(u);
            const sub = openDir(dir, name.ptr) catch |e| {
                if (e == error.NotFound) continue;
                return e;
            };
            _ = linux.fchmod(sub, 0o700);
            const r = clearDepth(gpa, sub, depth + 1);
            closeFd(sub);
            try r;
            const rd = linux.unlinkat(dir, name.ptr, linux.AT.REMOVEDIR);
            if (!ok(rd) and linux.errno(rd) != .NOENT) return errOf(rd);
        }
        if (!seen) return;
    }
}

/// Remove `name` beneath `parent` (a dir tree or a file); absent is fine.
pub fn removeTree(gpa: std.mem.Allocator, parent: i32, name: [*:0]const u8) Error!void {
    const u = linux.unlinkat(parent, name, 0);
    if (ok(u) or linux.errno(u) == .NOENT) return;
    const sub = openDir(parent, name) catch |e| return if (e == error.NotFound) {} else e;
    _ = linux.fchmod(sub, 0o700);
    const r = clearTree(gpa, sub);
    closeFd(sub);
    try r;
    const rd = linux.unlinkat(parent, name, linux.AT.REMOVEDIR);
    if (!ok(rd) and linux.errno(rd) != .NOENT) return errOf(rd);
}

// ---- manifest ----------------------------------------------------------------

/// The parts of an instance a checkpoint copies (dirs under instances/<n>/).
pub const parts = [_][]const u8{ "upper", "workspace", "agent" };

/// Largest manifest accepted.
pub const max_manifest: usize = 16 * 1024;
/// Checkpoints kept per instance.
pub const max_per_instance: usize = 32;

pub const Manifest = struct {
    pelican_checkpoint: u32 = 1,
    name: []const u8,
    instance: []const u8,
    created_ms: i64,
    /// Allocated bytes of the copied trees (see Stats.bytes).
    bytes: u64,
    entries: u64,
    reflinked: u64 = 0,
    copied: u64 = 0,
    skipped: u64 = 0,
    /// Which of `parts` existed and were copied.
    parts: []const []const u8 = &.{},
    /// agent.json was copied (an agent instance).
    agent: bool = false,
    agent_kind: ?[]const u8 = null,
    /// The CLI session id at checkpoint time (agent instances).
    session: ?[]const u8 = null,
};

pub fn encodeManifest(a: std.mem.Allocator, m: Manifest) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(a, m, .{ .emit_null_optional_fields = false }) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
    };
}

/// A manifest, or null when `text` is not a valid one for checkpoint
/// `name` (wrong version, other name, unknown part).
pub fn parseManifest(a: std.mem.Allocator, text: []const u8, name: []const u8) ?Manifest {
    if (text.len > max_manifest) return null;
    const m = std.json.parseFromSliceLeaky(Manifest, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    if (m.pelican_checkpoint != 1 or !std.mem.eql(u8, m.name, name) or !validName(m.name)) return null;
    for (m.parts) |p| {
        var known = false;
        for (parts) |k| known = known or std.mem.eql(u8, p, k);
        if (!known) return null;
    }
    return m;
}

/// Checkpoint names: 1..64 of [A-Za-z0-9._-], not starting with '.' or '-'.
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 64 or s[0] == '.' or s[0] == '-') return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    return true;
}

/// Largest N of an automatic name `c<N>`.
pub const max_auto: u64 = 999_999_999;

/// The next automatic name: `c<N>`, N one past the highest `c<digits>`
/// (digits only; a suffix past `max_auto` is ignored). null when that
/// would pass `max_auto`: the caller asks for an explicit name.
pub fn autoName(buf: []u8, existing: []const []const u8) ?[]const u8 {
    var hi: u64 = 0;
    for (existing) |e| {
        if (e.len < 2 or e.len > 11 or e[0] != 'c') continue;
        const digits = for (e[1..]) |c| {
            if (!std.ascii.isDigit(c)) break false;
        } else true;
        if (!digits) continue;
        const n = std.fmt.parseInt(u64, e[1..], 10) catch continue;
        if (n <= max_auto) hi = @max(hi, n);
    }
    if (hi >= max_auto) return null;
    return std.fmt.bufPrint(buf, "c{d}", .{hi + 1}) catch null;
}

/// Claude Code keys a session's project dir by its cwd with every
/// non-alphanumeric byte replaced by '-'. A fork on a rung where the cwd
/// is the host workspace path (light, limits_only) renames the copied
/// project dir to the new instance's key so `--resume` finds it.
pub fn claudeProjectKey(buf: []u8, cwd: []const u8) ?[]const u8 {
    if (cwd.len > buf.len) return null;
    for (cwd, 0..) |c, i| buf[i] = if (std.ascii.isAlphanumeric(c)) c else '-';
    return buf[0..cwd.len];
}

/// Read a small file beneath `dir` (no symlink) into `a`; null if absent
/// or larger than `max`.
pub fn readSmall(a: std.mem.Allocator, dir: i32, name: [*:0]const u8, max: usize) ?[]u8 {
    // O_PATH + fstat first: only a regular file is ever opened for reading.
    const pe = openPath(dir, name) catch return null;
    defer closeFd(pe.fd);
    if (pe.stx.mode & linux.S.IFMT != linux.S.IFREG) return null;
    const fd = reopen(pe.fd, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NONBLOCK = true }, pe.stx) catch return null;
    defer closeFd(fd);
    const buf = a.alloc(u8, max + 1) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) return null;
        if (rc == 0) break;
        n += rc;
    }
    if (n > max) return null;
    return buf[0..n];
}

/// Write `data` to `name` beneath `dir`: tmp + fsync + rename + dir fsync.
pub fn writeAtomic(dir: i32, name: []const u8, data: []const u8, mode: u32) Error!void {
    var tb: [96]u8 = undefined;
    var nb: [80]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, ".{s}.tmp", .{name}) catch return error.IoFailed;
    const fin = std.fmt.bufPrintZ(&nb, "{s}", .{name}) catch return error.IoFailed;
    _ = linux.unlinkat(dir, tmp, 0);
    const r = linux.openat(dir, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, mode);
    if (!ok(r)) return errOf(r);
    const fd: i32 = @intCast(r);
    defer closeFd(fd);
    var off: usize = 0;
    while (off < data.len) {
        const w = linux.write(fd, data[off..].ptr, data.len - off);
        if (linux.errno(w) == .INTR) continue;
        if (!ok(w)) return errOf(w);
        off += w;
    }
    const s = linux.fsync(fd);
    if (!ok(s)) return errOf(s);
    const rn = linux.renameat(dir, tmp, dir, fin);
    if (!ok(rn)) return errOf(rn);
    // The rename is durable only once its dir is (review r211): a failed
    // dir fsync is an error, the caller must not act as if it were written.
    const ds = fsyncDir(dir);
    if (!ok(ds)) return errOf(ds);
}

/// Test seam (review r211): make the next `fsyncDir` calls fail with EIO.
pub var test_fail_dir_fsync: bool = false;
pub var test_dir_fsyncs: u32 = 0;

/// fsync of a directory fd (the raw syscall result).
pub fn fsyncDir(dir: i32) usize {
    if (@import("builtin").is_test) test_dir_fsyncs += 1;
    if (@import("builtin").is_test and test_fail_dir_fsync) return @bitCast(-@as(isize, @intFromEnum(linux.E.IO)));
    return linux.fsync(dir);
}

// ---- crash-safe restore --------------------------------------------------------
//
// A restore never touches the live trees until a full copy of the
// checkpoint exists beside them:
//   1. buildStage: checkpoints/.restore/new-<part> for every part the
//      checkpoint has or the instance has (an empty dir replaces a live part
//      the checkpoint lacks; the overlay work dir is replaced empty), the
//      live credential files carried into new-agent, the final agent.json,
//      syncfs, then the marker (fsynced). A failure removes the stage; the
//      instance is untouched.
//   2. finishRestore: per part, rename live <part> -> .restore/old-<part>,
//      then .restore/new-<part> -> <part>; agent.json moved in; the marker
//      unlinked; the stage (now the old trees) removed.
// The stage sits under checkpoints/ (same filesystem, and in hard quota
// mode the same project id via PROJINHERIT), so the renames never copy.
// At daemon start, finishRestore runs for every instance: a stage with the
// marker is rolled forward (each step is decided by which names exist, so
// it resumes after a crash anywhere), one without is removed.

pub const stage_name = ".restore";
pub const marker_name = "marker.json";
/// Dirs a restore replaces: the checkpoint parts and the overlay work dir.
pub const swap_parts = parts ++ [_][]const u8{"work"};

pub const Recovery = enum { none, rolled_back, finished };

fn exists(dir: i32, name: [*:0]const u8) bool {
    var stx: linux.Statx = undefined;
    return ok(linux.statx(dir, name, linux.AT.SYMLINK_NOFOLLOW, .{}, &stx));
}

pub const StageSpec = struct {
    /// Parts the checkpoint holds (Manifest.parts).
    ck_parts: []const []const u8,
    /// The agent.json to install (null: leave the live one).
    agent_json: ?[]const u8 = null,
    /// Paths in the live agent home kept across the restore (credentials).
    keep: []const []const u8 = &credential_files,
    /// Marker contents (for people reading the data dir).
    marker: []const u8 = "{\"pelican_restore\":1}\n",
};

fn inList(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

/// Step 1 (above). `inst` the instance dir, `root` its checkpoints dir,
/// `ck` the checkpoint dir. On error the stage is removed.
pub fn buildStage(gpa: std.mem.Allocator, inst: i32, root: i32, ck: i32, spec: StageSpec, o: Options, st: *Stats) Error!void {
    try removeTree(gpa, root, stage_name);
    const stage = try makeDir(root, stage_name, 0o700);
    defer closeFd(stage);
    errdefer removeTree(gpa, root, stage_name) catch {};
    var nb: [32]u8 = undefined;
    var pb: [32]u8 = undefined;
    for (swap_parts) |p| {
        const pz = std.fmt.bufPrintZ(&pb, "{s}", .{p}) catch return error.IoFailed;
        const in_ck = inList(spec.ck_parts, p);
        const live: ?i32 = openDir(inst, pz.ptr) catch |e| if (e == error.NotFound) null else return e;
        defer if (live) |l| closeFd(l);
        if (!in_ck and live == null) continue;
        const newp = std.fmt.bufPrintZ(&nb, "new-{s}", .{p}) catch return error.IoFailed;
        const d = try makeDir(stage, newp.ptr, 0o700);
        defer closeFd(d);
        if (in_ck) {
            const s = try openDir(ck, pz.ptr);
            defer closeFd(s);
            try copyTree(gpa, s, d, o, st);
        }
        // The top dir keeps the live one's owner, mode and xattrs (else the
        // checkpoint's): the instance's uid owns its home, overlay marks
        // its upper root.
        const top = live orelse try openDir(ck, pz.ptr);
        defer if (live == null) closeFd(top);
        copyXattrs(top, d);
        try finish(d, try fstatx(top), o);
        if (std.mem.eql(u8, p, "agent")) if (live) |l| for (spec.keep) |rel| try carry(gpa, l, d, rel, o, st);
    }
    if (spec.agent_json) |t| try writeAtomic(stage, "agent.json", t, 0o600);
    // Every copied byte on disk before the marker says the stage is whole.
    const sy = linux.syncfs(stage);
    if (!ok(sy)) return errOf(sy);
    try writeAtomic(stage, marker_name, spec.marker, 0o600);
    _ = linux.fsync(root);
}

/// Copy the file `rel` (a/b/c) of dir `src` into the same place under
/// `dst` when both parents exist and `dst` lacks it; silently nothing
/// otherwise.
fn carry(gpa: std.mem.Allocator, src: i32, dst: i32, rel: []const u8, o: Options, st: *Stats) Error!void {
    var s = src;
    var d = dst;
    defer if (s != src) closeFd(s);
    defer if (d != dst) closeFd(d);
    var it = std.mem.splitScalar(u8, rel, '/');
    var nb: [128]u8 = undefined;
    while (it.next()) |comp| {
        const cz = std.fmt.bufPrintZ(&nb, "{s}", .{comp}) catch return;
        if (it.peek() == null) {
            if (exists(d, cz.ptr) or !exists(s, cz.ptr)) return;
            var po = o;
            po.exclude = &.{};
            return copyEntry(gpa, s, d, cz, po, st);
        }
        const ns = openDir(s, cz.ptr) catch return;
        const nd = openDir(d, cz.ptr) catch {
            closeFd(ns);
            return;
        };
        if (s != src) closeFd(s);
        if (d != dst) closeFd(d);
        s = ns;
        d = nd;
    }
}

fn renameStep(od: i32, on: [*:0]const u8, nd: i32, nn: [*:0]const u8, steps: *u32, crash_after: ?u32) Error!void {
    const r = linux.renameat(od, on, nd, nn);
    if (!ok(r)) return errOf(r);
    _ = linux.fsync(od);
    if (nd != od) _ = linux.fsync(nd);
    steps.* += 1;
    if (crash_after) |c| if (steps.* >= c) return error.IoFailed;
}

/// Step 2 (above), also the start-up recovery. `crash_after` (tests):
/// stop with error.IoFailed after that many renames, as a crash would.
pub fn finishRestore(gpa: std.mem.Allocator, inst: i32, root: i32, crash_after: ?u32) Error!Recovery {
    const stage = openDir(root, stage_name) catch |e| return if (e == error.NotFound) .none else e;
    if (!exists(stage, marker_name)) {
        closeFd(stage);
        try removeTree(gpa, root, stage_name);
        _ = linux.fsync(root);
        return .rolled_back;
    }
    defer closeFd(stage);
    var steps: u32 = 0;
    var nb: [32]u8 = undefined;
    var ob: [32]u8 = undefined;
    var pb: [32]u8 = undefined;
    for (swap_parts) |p| {
        const pz = std.fmt.bufPrintZ(&pb, "{s}", .{p}) catch return error.IoFailed;
        const newp = std.fmt.bufPrintZ(&nb, "new-{s}", .{p}) catch return error.IoFailed;
        const oldp = std.fmt.bufPrintZ(&ob, "old-{s}", .{p}) catch return error.IoFailed;
        if (!exists(stage, newp.ptr)) continue; // done, or not in this restore
        if (exists(inst, pz.ptr)) {
            if (exists(stage, oldp.ptr)) {
                // Live moved away already, and something made an empty
                // one since: drop it (never a non-empty one).
                const rd = linux.unlinkat(inst, pz.ptr, linux.AT.REMOVEDIR);
                if (!ok(rd)) return errOf(rd);
            } else try renameStep(inst, pz.ptr, stage, oldp.ptr, &steps, crash_after);
        }
        try renameStep(stage, newp.ptr, inst, pz.ptr, &steps, crash_after);
    }
    if (exists(stage, "agent.json")) try renameStep(stage, "agent.json", inst, "agent.json", &steps, crash_after);
    // Past the point of no return: the marker goes, then the old trees (a
    // stage without a marker is removed at the next start).
    const u = linux.unlinkat(stage, marker_name, 0);
    if (!ok(u) and linux.errno(u) != .NOENT) return errOf(u);
    _ = linux.fsync(stage);
    try removeTree(gpa, root, stage_name);
    _ = linux.fsync(root);
    return .finished;
}

// ---- tests -------------------------------------------------------------------

const testing = std.testing;

var tmp_seq: u32 = 0;

fn tmpDir(buf: []u8) ![:0]const u8 {
    const base = "/tmp/pelican-d5snap-";
    tmp_seq += 1;
    const p = try std.fmt.bufPrintZ(buf, "{s}{d}-{d}", .{ base, linux.getpid(), tmp_seq });
    const r = linux.mkdirat(linux.AT.FDCWD, p, 0o700);
    if (!ok(r)) return error.TestSetup;
    return p;
}

fn putFile(dir: i32, name: [*:0]const u8, data: []const u8, mode: u32) !void {
    const r = linux.openat(dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true }, mode);
    if (!ok(r)) return error.TestSetup;
    defer closeFd(@intCast(r));
    _ = linux.write(@intCast(r), data.ptr, data.len);
}

test "manifest: round trip, name and part checks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m: Manifest = .{ .name = "c1", .instance = "web", .created_ms = 1234, .bytes = 4096, .entries = 3, .parts = &.{ "upper", "workspace" }, .agent = true, .agent_kind = "claude", .session = "abc-123" };
    const text = try encodeManifest(a, m);
    const back = parseManifest(a, text, "c1") orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("web", back.instance);
    try testing.expectEqual(@as(u64, 4096), back.bytes);
    try testing.expectEqualStrings("abc-123", back.session.?);
    try testing.expectEqual(@as(usize, 2), back.parts.len);
    // Another checkpoint's manifest, a bad version, an unknown part, junk.
    try testing.expect(parseManifest(a, text, "c2") == null);
    try testing.expect(parseManifest(a, "{\"pelican_checkpoint\":2,\"name\":\"c1\",\"instance\":\"w\",\"created_ms\":1,\"bytes\":0,\"entries\":0}", "c1") == null);
    try testing.expect(parseManifest(a, "{\"pelican_checkpoint\":1,\"name\":\"c1\",\"instance\":\"w\",\"created_ms\":1,\"bytes\":0,\"entries\":0,\"parts\":[\"../etc\"]}", "c1") == null);
    try testing.expect(parseManifest(a, "not json", "c1") == null);
}

test "names: valid, auto, claude project key" {
    for ([_][]const u8{ "c1", "before-refactor", "v1.2_x" }) |n| try testing.expect(validName(n));
    for ([_][]const u8{ "", ".hidden", "-x", "a/b", "a b", "x" ** 65, ".." }) |n| try testing.expect(!validName(n));
    var b: [16]u8 = undefined;
    try testing.expectEqualStrings("c1", autoName(&b, &.{}).?);
    try testing.expectEqualStrings("c8", autoName(&b, &.{ "c2", "keep", "c7", "cx" }).?);
    // A suffix that would overflow (or is past max_auto) is ignored, never
    // wrapped; the last automatic name refuses the next.
    try testing.expectEqualStrings("c3", autoName(&b, &.{ "c2", "c18446744073709551615", "c99999999999999999999", "c1000000000", "c+5" }).?);
    try testing.expect(autoName(&b, &.{"c999999999"}) == null);
    try testing.expectEqualStrings("c999999999", autoName(&b, &.{"c999999998"}).?);
    var kb: [64]u8 = undefined;
    try testing.expectEqualStrings("-var-lib-p-instances-a-workspace", claudeProjectKey(&kb, "/var/lib/p/instances/a/workspace").?);
}

test "copyTree: files, dirs, symlinks, modes, times; measure; clear" {
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const root = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, root.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, root.ptr) catch {};
        closeFd(rfd);
    }
    const src = try makeDir(rfd, "src", 0o755);
    defer closeFd(src);
    const dst = try makeDir(rfd, "dst", 0o700);
    defer closeFd(dst);
    try putFile(src, "a.txt", "hello", 0o640);
    const sub = try makeDir(src, "sub", 0o750);
    try putFile(sub, "b.bin", "x" ** 10000, 0o600);
    _ = linux.symlinkat("../../../../etc/passwd", sub, "evil");
    const ro = try makeDir(sub, "ro", 0o700);
    try putFile(ro, "c", "c", 0o400);
    _ = linux.fchmod(ro, 0o500);
    closeFd(ro);
    closeFd(sub);

    // A 1 GiB sparse file: measured by its blocks, copied as a hole.
    {
        const r = linux.openat(src, "sparse", .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
        try testing.expect(ok(r));
        defer closeFd(@intCast(r));
        try testing.expect(ok(linux.pwrite(@intCast(r), "end", 3, 1 << 30)));
    }

    var ms: Stats = .{};
    try measure(gpa, src, .{}, &ms);
    try testing.expectEqual(@as(u64, 7), ms.entries);
    try testing.expect(ms.bytes < 1 << 20);

    var st: Stats = .{};
    try copyTree(gpa, src, dst, .{ .max_bytes = 1 << 20 }, &st);
    try testing.expectEqual(@as(u64, 7), st.entries);
    try testing.expectEqual(@as(u64, 4), st.files);
    const sp = try statAt(dst, "sparse");
    try testing.expectEqual(@as(u64, (1 << 30) + 3), sp.size);
    try testing.expect(sp.blocks * 512 < 1 << 20);
    try testing.expectEqual(st.files, st.reflinked + st.copied);
    try testing.expectEqual(ms.bytes, st.bytes);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try testing.expectEqualStrings("hello", readSmall(arena.allocator(), dst, "a.txt", 100).?);
    const a_st = try statAt(dst, "a.txt");
    try testing.expectEqual(@as(u32, 0o640), a_st.mode & 0o7777);
    const s_st = try statAt(src, "a.txt");
    try testing.expectEqual(s_st.mtime.sec, a_st.mtime.sec);
    const dsub = try openDir(dst, "sub");
    defer closeFd(dsub);
    try testing.expectEqual(@as(usize, 10000), readSmall(arena.allocator(), dsub, "b.bin", 20000).?.len);
    try testing.expectEqual(@as(u32, 0o750), (try statAt(dst, "sub")).mode & 0o7777);
    // The symlink is recreated, never followed.
    var lb: [256]u8 = undefined;
    const n = linux.readlinkat(dsub, "evil", &lb, lb.len);
    try testing.expectEqualStrings("../../../../etc/passwd", lb[0..n]);
    try testing.expectEqual(@as(u32, 0o500), (try statAt(dsub, "ro")).mode & 0o7777);

    // Caps: entries and bytes stop the copy and name the entry.
    const dst2 = try makeDir(rfd, "dst2", 0o700);
    defer closeFd(dst2);
    var s2: Stats = .{};
    try testing.expectError(error.TooManyEntries, copyTree(gpa, src, dst2, .{ .max_entries = 2 }, &s2));
    try testing.expect(s2.failedAt().len > 0);
    var s3: Stats = .{};
    try testing.expectError(error.OverBudget, measure(gpa, src, .{ .max_bytes = 1 }, &s3));

    // clearTree empties dst (read-only subdir included); removeTree drops dst2.
    try clearTree(gpa, dst);
    var s4: Stats = .{};
    try measure(gpa, dst, .{}, &s4);
    try testing.expectEqual(@as(u64, 0), s4.entries);
    try removeTree(gpa, rfd, "dst2");
    try testing.expectError(error.NotFound, openDir(rfd, "dst2"));
}

test "copyTree as root: owners remapped, whiteouts kept" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const root = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, root.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, root.ptr) catch {};
        closeFd(rfd);
    }
    const src = try makeDir(rfd, "src", 0o755);
    defer closeFd(src);
    const dst = try makeDir(rfd, "dst", 0o700);
    defer closeFd(dst);
    try putFile(src, "mine", "1", 0o644);
    _ = linux.fchownat(src, "mine", 4100001, 4100001, 0);
    try putFile(src, "other", "2", 0o644);
    _ = linux.fchownat(src, "other", 0, 0, 0);
    try testing.expect(ok(linux.mknodat(src, "gone", linux.S.IFCHR | 0o000, 0)));
    var st: Stats = .{};
    try copyTree(gpa, src, dst, .{ .chown = true, .remap = .{ .from = .{ .uid = 4100001, .gid = 4100001 }, .to = .{ .uid = 4100002, .gid = 4100002 } } }, &st);
    const m = try statAt(dst, "mine");
    try testing.expectEqual(@as(u32, 4100002), m.uid);
    try testing.expectEqual(@as(u32, 4100002), m.gid);
    try testing.expectEqual(@as(u32, 0), (try statAt(dst, "other")).uid);
    const w = try statAt(dst, "gone");
    try testing.expectEqual(@as(u32, linux.S.IFCHR), w.mode & linux.S.IFMT);
}

test "copyTree: devices and fifos never opened; reopen checks the inode" {
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const root = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, root.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, root.ptr) catch {};
        closeFd(rfd);
    }
    const src = try makeDir(rfd, "src", 0o755);
    defer closeFd(src);
    const dst = try makeDir(rfd, "dst", 0o700);
    defer closeFd(dst);
    // A fifo nobody writes: an open of it (even O_RDONLY) would block.
    try testing.expect(ok(linux.mknodat(src, "pipe", linux.S.IFIFO | 0o600, 0)));
    // Root: a real char device (1:3, /dev/null's numbers) is skipped.
    if (linux.geteuid() == 0) try testing.expect(ok(linux.mknodat(src, "null", linux.S.IFCHR | 0o666, (1 << 8) | 3)));
    try putFile(src, "f", "data", 0o644);
    var st: Stats = .{};
    try copyTree(gpa, src, dst, .{}, &st);
    try testing.expectEqual(@as(u32, linux.S.IFIFO), (try statAt(dst, "pipe")).mode & linux.S.IFMT);
    if (linux.geteuid() == 0) {
        try testing.expect(!exists(dst, "null"));
        try testing.expectEqual(@as(u64, 1), st.skipped);
    }
    // reopen refuses an fd whose inode is not the one measured.
    const a = try openPath(src, "f");
    defer closeFd(a.fd);
    const b = try openPath(src, "pipe");
    defer closeFd(b.fd);
    try testing.expectError(error.IoFailed, reopen(a.fd, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, b.stx));
    const fd = try reopen(a.fd, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, a.stx);
    closeFd(fd);
    // A name that is no regular file is never read by readSmall.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try testing.expect(readSmall(arena.allocator(), src, "pipe", 100) == null);
    try testing.expectEqualStrings("data", readSmall(arena.allocator(), src, "f", 100).?);
}

test "copyTree: set-id stripped on request, xattr allowlist, credentials excluded" {
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const root = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, root.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, root.ptr) catch {};
        closeFd(rfd);
    }
    const src = try makeDir(rfd, "src", 0o755);
    defer closeFd(src);
    try putFile(src, "suid", "x", 0o755);
    try testing.expect(ok(linux.fchmodat(src, "suid", 0o6755)));
    const codex = try makeDir(src, ".codex", 0o700);
    try putFile(codex, "auth.json", "{\"token\":\"secret\"}", 0o600);
    try putFile(codex, "config.toml", "x=1", 0o600);
    closeFd(codex);
    const cl = try makeDir(src, ".claude", 0o700);
    try putFile(cl, ".credentials.json", "{}", 0o600);
    closeFd(cl);
    // xattrs: user.* kept; as root trusted.overlay.* kept, other trusted.* dropped.
    {
        const r = linux.openat(src, "suid", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        defer closeFd(@intCast(r));
        _ = linux.fsetxattr(@intCast(r), "user.keep", "1", 1, 0);
        if (linux.geteuid() == 0) {
            try testing.expect(ok(linux.fsetxattr(@intCast(r), "trusted.overlay.opaque", "y", 1, 0)));
            try testing.expect(ok(linux.fsetxattr(@intCast(r), "trusted.other", "z", 1, 0)));
        }
    }
    const dst = try makeDir(rfd, "dst", 0o700);
    defer closeFd(dst);
    var st: Stats = .{};
    try copyTree(gpa, src, dst, .{ .strip_setid = true, .exclude = &credential_files }, &st);
    try testing.expectEqual(@as(u32, 0o755), (try statAt(dst, "suid")).mode & 0o7777);
    try testing.expectEqual(@as(u64, 2), st.excluded);
    try testing.expect(!exists(dst, ".codex/auth.json"));
    try testing.expect(exists(dst, ".codex/config.toml"));
    try testing.expect(!exists(dst, ".claude/.credentials.json"));
    {
        const r = linux.openat(dst, "suid", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        defer closeFd(@intCast(r));
        var v: [8]u8 = undefined;
        const sr = linux.openat(src, "suid", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        defer closeFd(@intCast(sr));
        if (ok(linux.fgetxattr(@intCast(sr), "user.keep", &v, v.len)))
            try testing.expect(ok(linux.fgetxattr(@intCast(r), "user.keep", &v, v.len)));
        if (linux.geteuid() == 0) {
            try testing.expect(ok(linux.fgetxattr(@intCast(r), "trusted.overlay.opaque", &v, v.len)));
            try testing.expect(!ok(linux.fgetxattr(@intCast(r), "trusted.other", &v, v.len)));
        }
    }
    // Without strip_setid (checkpoint/restore: same uid) the bits stay.
    const dst2 = try makeDir(rfd, "dst2", 0o700);
    defer closeFd(dst2);
    var s2: Stats = .{};
    try copyTree(gpa, src, dst2, .{}, &s2);
    try testing.expect((try statAt(dst2, "suid")).mode & 0o4000 != 0);
    try testing.expect(xattrAllowed("user.x") and xattrAllowed("trusted.overlay.redirect"));
    try testing.expect(!xattrAllowed("security.capability") and !xattrAllowed("system.posix_acl_access") and !xattrAllowed("trusted.x"));
}

const Fixture = struct { inst: i32, root: i32, ck: i32 };

fn restoreFixture(rfd: i32) !Fixture {
    const inst = try makeDir(rfd, "inst", 0o700);
    // Live: upper, workspace, agent (with a credential), work.
    inline for (.{ "upper", "workspace", "agent", "work" }) |p| {
        const d = try makeDir(inst, p, 0o755);
        try putFile(d, "live.txt", "live", 0o644);
        closeFd(d);
    }
    {
        const ag = try openDir(inst, "agent");
        defer closeFd(ag);
        const c = try makeDir(ag, ".codex", 0o700);
        defer closeFd(c);
        try putFile(c, "auth.json", "live-creds", 0o600);
    }
    try putFile(inst, "agent.json", "{\"old\":1}", 0o600);
    const root = try makeDir(inst, "checkpoints", 0o700);
    const ck = try makeDir(root, "c1", 0o700);
    // Checkpoint: workspace + agent only (upper is replaced empty).
    inline for (.{ "workspace", "agent" }) |p| {
        const d = try makeDir(ck, p, 0o755);
        try putFile(d, "ck.txt", "ck", 0o644);
        if (comptime std.mem.eql(u8, p, "agent")) {
            const c = try makeDir(d, ".codex", 0o700);
            closeFd(c);
        }
        closeFd(d);
    }
    return .{ .inst = inst, .root = root, .ck = ck };
}

fn expectRestored(gpa: std.mem.Allocator, inst: i32, root: i32) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try openDir(inst, "workspace");
    defer closeFd(ws);
    try testing.expectEqualStrings("ck", readSmall(a, ws, "ck.txt", 10).?);
    try testing.expect(!exists(ws, "live.txt"));
    const ag = try openDir(inst, "agent");
    defer closeFd(ag);
    try testing.expect(exists(ag, "ck.txt"));
    // The live credential survives the restore.
    try testing.expectEqualStrings("live-creds", readSmall(a, ag, ".codex/auth.json", 20).?);
    var s: Stats = .{};
    const up = try openDir(inst, "upper");
    defer closeFd(up);
    try measure(gpa, up, .{}, &s);
    const wk = try openDir(inst, "work");
    defer closeFd(wk);
    try measure(gpa, wk, .{}, &s);
    try testing.expectEqual(@as(u64, 0), s.entries);
    try testing.expectEqualStrings("{\"new\":1}", readSmall(a, inst, "agent.json", 20).?);
    try testing.expect(!exists(root, stage_name));
    try testing.expect(exists(root, "c1/workspace/ck.txt"));
}

fn expectLive(gpa: std.mem.Allocator, inst: i32, root: i32) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    inline for (.{ "upper", "workspace", "agent", "work" }) |p| {
        const d = try openDir(inst, p);
        defer closeFd(d);
        try testing.expectEqualStrings("live", readSmall(arena.allocator(), d, "live.txt", 10).?);
        try testing.expect(!exists(d, "ck.txt"));
    }
    try testing.expectEqualStrings("{\"old\":1}", readSmall(arena.allocator(), inst, "agent.json", 20).?);
    try testing.expect(!exists(root, stage_name));
}

test "restore: a fault mid-copy leaves the live instance untouched" {
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const tr = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, tr.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, tr.ptr) catch {};
        closeFd(rfd);
    }
    const f = try restoreFixture(rfd);
    defer closeFd(f.inst);
    defer closeFd(f.root);
    defer closeFd(f.ck);
    var st: Stats = .{};
    const spec: StageSpec = .{ .ck_parts = &.{ "workspace", "agent" }, .agent_json = "{\"new\":1}" };
    try testing.expectError(error.IoFailed, buildStage(gpa, f.inst, f.root, f.ck, spec, .{ .fail_after = 2 }, &st));
    try expectLive(gpa, f.inst, f.root);
    // A stage left without its marker (a crash mid-copy) is rolled back.
    const s = try makeDir(f.root, stage_name, 0o700);
    const n = try makeDir(s, "new-workspace", 0o700);
    closeFd(n);
    closeFd(s);
    try testing.expectEqual(Recovery.rolled_back, try finishRestore(gpa, f.inst, f.root, null));
    try expectLive(gpa, f.inst, f.root);
    try testing.expectEqual(Recovery.none, try finishRestore(gpa, f.inst, f.root, null));
}

test "restore: a crash after any swap step is finished at the next start" {
    const gpa = testing.allocator;
    // Renames: 4 parts x 2 (live away, new in) + agent.json = 9; a crash
    // after each one, and none.
    var crash: u32 = 1;
    while (crash <= 10) : (crash += 1) {
        var pb: [64]u8 = undefined;
        const tr = try tmpDir(&pb);
        const rfd = try openDir(linux.AT.FDCWD, tr.ptr);
        defer {
            removeTree(gpa, linux.AT.FDCWD, tr.ptr) catch {};
            closeFd(rfd);
        }
        const f = try restoreFixture(rfd);
        defer closeFd(f.inst);
        defer closeFd(f.root);
        defer closeFd(f.ck);
        var st: Stats = .{};
        try buildStage(gpa, f.inst, f.root, f.ck, .{ .ck_parts = &.{ "workspace", "agent" }, .agent_json = "{\"new\":1}" }, .{}, &st);
        try testing.expect(exists(f.root, stage_name ++ "/" ++ marker_name));
        if (crash <= 9) {
            try testing.expectError(error.IoFailed, finishRestore(gpa, f.inst, f.root, crash));
            try testing.expectEqual(Recovery.finished, try finishRestore(gpa, f.inst, f.root, null));
        } else try testing.expectEqual(Recovery.finished, try finishRestore(gpa, f.inst, f.root, null));
        try expectRestored(gpa, f.inst, f.root);
    }
}
