//! Project quota (hard storage limit) primitives: ext4/XFS `prjquota`.
//!
//! An instance's `workspace/`, `upper/` and `work/` get one project id with
//! FS_XFLAG_PROJINHERIT (FS_IOC_FSSETXATTR), so everything created below
//! them is charged to it, and quotactl_fd(Q_SETQUOTA, PRJQUOTA) caps the
//! project's blocks. The kernel then fails writes past the cap with EDQUOT.
//!
//! Nothing here assumes the feature: `probe` asks the data filesystem
//! (Q_XGETQSTAT) whether project quota is *enforced* (ext4 with the
//! `project,quota` features but mounted without `prjquota` only accounts).
//! Changing a project id needs root in the initial user namespace, so a
//! rootless daemon is always `soft`.
const std = @import("std");
const linux = std.os.linux;
const fsutil = @import("fsutil.zig");

const fd_t = linux.fd_t;

/// struct fsxattr (uapi/linux/fs.h).
const FsXattr = extern struct {
    xflags: u32 = 0,
    extsize: u32 = 0,
    nextents: u32 = 0,
    projid: u32 = 0,
    cowextsize: u32 = 0,
    pad: [8]u8 = [_]u8{0} ** 8,
};
comptime {
    std.debug.assert(@sizeOf(FsXattr) == 28);
}
const FS_IOC_FSGETXATTR: u32 = 0x801c581f; // _IOR('X', 31, struct fsxattr)
const FS_IOC_FSSETXATTR: u32 = 0x401c5820; // _IOW('X', 32, struct fsxattr)
const FS_XFLAG_PROJINHERIT: u32 = 0x200;

/// struct if_dqblk (uapi/linux/quota.h).
const DqBlk = extern struct {
    bhardlimit: u64 = 0, // 1 KiB blocks
    bsoftlimit: u64 = 0,
    curspace: u64 = 0, // bytes
    ihardlimit: u64 = 0,
    isoftlimit: u64 = 0,
    curinodes: u64 = 0,
    btime: u64 = 0,
    itime: u64 = 0,
    valid: u32 = 0,
};
const PRJQUOTA: u32 = 2;
const Q_GETQUOTA: u32 = 0x800007;
const Q_SETQUOTA: u32 = 0x800008;
const Q_XGETQSTAT: u32 = (('X' << 8) + 5);
const QIF_BLIMITS: u32 = 1;
const QIF_ILIMITS: u32 = 4;
const FS_QUOTA_PDQ_ACCT: u16 = 0x0010;
const FS_QUOTA_PDQ_ENFD: u16 = 0x0020;

fn qcmd(cmd: u32, typ: u32) u32 {
    return (cmd << 8) | (typ & 0xff);
}

fn quotactlFd(fd: fd_t, cmd: u32, id: u32, addr: usize) linux.E {
    const rc = linux.syscall4(.quotactl_fd, @as(usize, @bitCast(@as(isize, fd))), cmd, id, addr);
    return linux.errno(rc);
}

/// Project ids Pelican hands out: [base, base + span). Ids outside it are
/// never touched, so an admin's own projects on the same fs stay theirs.
pub const projid_base: u32 = 0x5e000000;
pub const projid_span: u32 = 0x00ffffff;

pub const Probe = struct {
    enforced: bool,
    /// Why not (for `doctor` / status); empty when enforced.
    why: []const u8 = "",
};

/// Is project quota enforced on the filesystem holding `fd`?
pub fn probe(fd: fd_t) Probe {
    if (linux.geteuid() != 0) return .{ .enforced = false, .why = "rootless: project ids need root" };
    var buf: [128]u8 align(8) = [_]u8{0} ** 128;
    const e = quotactlFd(fd, qcmd(Q_XGETQSTAT, PRJQUOTA), 0, @intFromPtr(&buf));
    switch (e) {
        .SUCCESS => {},
        // ENOSYS: no quotactl_fd (kernel < 5.14) or no quota ops on this fs.
        .NOSYS => return .{ .enforced = false, .why = "data fs has no quota support (or kernel < 5.14); mount it with prjquota" },
        .OPNOTSUPP, .INVAL, .NOENT, .SRCH, .NODEV => return .{ .enforced = false, .why = "data fs has no project quota (mount with prjquota)" },
        .PERM, .ACCES => return .{ .enforced = false, .why = "quotactl not permitted" },
        else => return .{ .enforced = false, .why = "quotactl failed" },
    }
    // struct fs_quota_stat: s8 version; u16 flags (offset 2).
    const flags = std.mem.readInt(u16, buf[2..4], .little);
    if (flags & FS_QUOTA_PDQ_ENFD == 0)
        return .{ .enforced = false, .why = if (flags & FS_QUOTA_PDQ_ACCT != 0) "project quota accounted but not enforced (mount with prjquota)" else "project quota off (mount with prjquota)" };
    return .{ .enforced = true };
}

pub fn getProjid(fd: fd_t) !u32 {
    var x: FsXattr = .{};
    if (linux.errno(linux.ioctl(fd, FS_IOC_FSGETXATTR, @intFromPtr(&x))) != .SUCCESS) return error.Unsupported;
    return x.projid;
}

/// Set `fd`'s project id; dirs also get PROJINHERIT.
pub fn setProjid(fd: fd_t, id: u32, is_dir: bool) !void {
    _ = try setProjidChanged(fd, id, is_dir);
}

/// `setProjid`; true when it was not already set (dirs: with PROJINHERIT).
pub fn setProjidChanged(fd: fd_t, id: u32, is_dir: bool) !bool {
    var x: FsXattr = .{};
    if (linux.errno(linux.ioctl(fd, FS_IOC_FSGETXATTR, @intFromPtr(&x))) != .SUCCESS) return error.Unsupported;
    if (x.projid == id and (!is_dir or x.xflags & FS_XFLAG_PROJINHERIT != 0)) return false;
    x.projid = id;
    if (is_dir) x.xflags |= FS_XFLAG_PROJINHERIT;
    return switch (linux.errno(linux.ioctl(fd, FS_IOC_FSSETXATTR, @intFromPtr(&x)))) {
        .SUCCESS => true,
        .PERM, .ACCES => error.AccessDenied,
        else => error.Unsupported,
    };
}

/// Cap project `id` at `bytes` (rounded up to 1 KiB) and `inodes` (0 = no
/// limit for either).
pub fn setLimit(fs_fd: fd_t, id: u32, bytes: u64, inodes: u64) !void {
    var q: DqBlk = .{ .valid = QIF_BLIMITS | QIF_ILIMITS };
    q.bhardlimit = (bytes + 1023) / 1024;
    q.bsoftlimit = q.bhardlimit;
    q.ihardlimit = inodes;
    q.isoftlimit = inodes;
    return switch (quotactlFd(fs_fd, qcmd(Q_SETQUOTA, PRJQUOTA), id, @intFromPtr(&q))) {
        .SUCCESS => {},
        .PERM, .ACCES => error.AccessDenied,
        else => error.Unsupported,
    };
}

pub const ProjUsage = struct { bytes: u64, limit: u64, inodes: u64 };

/// Bytes charged to project `id` (exact, from the kernel; no walk).
pub fn usage(fs_fd: fd_t, id: u32) !ProjUsage {
    var q: DqBlk = .{};
    return switch (quotactlFd(fs_fd, qcmd(Q_GETQUOTA, PRJQUOTA), id, @intFromPtr(&q))) {
        .SUCCESS => .{ .bytes = q.curspace, .limit = q.bhardlimit * 1024, .inodes = q.curinodes },
        // No dquot yet: nothing charged.
        .SRCH, .NOENT => .{ .bytes = 0, .limit = 0, .inodes = 0 },
        else => error.Unsupported,
    };
}

/// Stable candidate project id for `name` (FNV-1a into the Pelican range);
/// `attempt` linear-probes past ids already taken.
pub fn projidFor(name: []const u8, attempt: u32) u32 {
    var h: u32 = 0x811c9dc5;
    for (name) |c| {
        h ^= c;
        h *%= 0x01000193;
    }
    return projid_base + ((h +% attempt) % projid_span) + 1;
}

pub fn inRange(id: u32) bool {
    return id > projid_base and id <= projid_base + projid_span;
}

/// What `tagTree` left with its old project id, so the caller can charge
/// it to the instance itself (hard mode adds it to the kernel's figure):
///  - regular files with more than one hard link: another link may lie
///    outside the instance (a host file linked in before a migration), and
///    FS_IOC_FSSETXATTR as root would move that host inode into the
///    instance's project. Never re-tagged; counted once per inode.
///    One that already carries the id (linked inside the tree after it was
///    tagged) is charged by the kernel and not counted again.
///  - symlinks, fifos, sockets and devices: they cannot be opened for the
///    ioctl safely (O_PATH fds refuse it, so their id cannot even be read).
///    Counted only when their dir got the id in this pass: under a dir
///    that already had it (PROJINHERIT) the inode was created after
///    tagging and inherited it (a rename in from another project fails
///    with EXDEV), so the kernel charges it already.
pub const Untagged = struct {
    inodes: u64 = 0,
    bytes: u64 = 0,
    /// Of those, multi-link regular files.
    links: u64 = 0,
    seen: std.AutoHashMapUnmanaged([2]u64, void) = .empty,

    pub fn deinit(u: *Untagged, gpa: std.mem.Allocator) void {
        u.seen.deinit(gpa);
    }

    fn add(u: *Untagged, gpa: std.mem.Allocator, st: Lst, link: bool) !void {
        if (st.nlink > 1) {
            const gop = try u.seen.getOrPut(gpa, .{ st.dev, st.ino });
            if (gop.found_existing) return;
        }
        u.inodes += 1;
        u.bytes +|= st.blocks * 512;
        if (link) u.links += 1;
    }
};

/// Give every dir and single-link regular file below `parent/name` project
/// `id` (dirs inherit it for what comes later); what is left is added to
/// `left` (see Untagged). Bounded by `max_entries`: past it
/// error.TooManyFiles (the caller falls back).
pub fn tagTree(io: std.Io, gpa: std.mem.Allocator, parent: std.Io.Dir, name: []const u8, id: u32, max_entries: u64, left: *Untagged) !void {
    return tagTreeWith(io, gpa, parent, name, id, max_entries, left, setProjidChanged);
}

/// `tagTree` with the ioctl injected (tests record what would be tagged).
pub fn tagTreeWith(io: std.Io, gpa: std.mem.Allocator, parent: std.Io.Dir, name: []const u8, id: u32, max_entries: u64, left: *Untagged, comptime set: fn (fd_t, u32, bool) anyerror!bool) !void {
    const root = try openNoFollow(parent.handle, name, true);
    defer _ = linux.close(root);
    // Dirs that got the id in this pass (dev, ino): their pre-existing
    // specials are not charged to it yet.
    var fresh: std.AutoHashMapUnmanaged([2]u64, void) = .empty;
    defer fresh.deinit(gpa);
    if (try set(root, id, true)) {
        const rs = try lstatAt(root, "");
        try fresh.put(gpa, .{ rs.dev, rs.ino }, {});
    }
    var w = try fsutil.Walker.init(gpa, io, parent, name, .{ .max_entries = max_entries });
    defer w.deinit();
    while (try w.next()) |e| {
        const is_dir = e.stat.kind == .dir;
        if (!is_dir and e.stat.kind != .file) {
            const ps = try lstatAt(e.parent_fd, "");
            if (!fresh.contains(.{ ps.dev, ps.ino })) continue;
            const st = lstatAt(e.parent_fd, e.name) catch continue;
            try left.add(gpa, st, false);
            continue;
        }
        const fd = openNoFollow(e.parent_fd, e.name, is_dir) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer _ = linux.close(fd);
        // Judged on the inode actually opened (the entry may have been
        // swapped since the walker's stat).
        const st = try lstatAt(fd, "");
        if (st.kind != @as(u32, if (is_dir) linux.S.IFDIR else linux.S.IFREG)) {
            try left.add(gpa, st, false);
            continue;
        }
        if (!is_dir and !retaggable(st)) {
            if ((getProjid(fd) catch 0) != id) try left.add(gpa, st, true);
            continue;
        }
        if (try set(fd, id, is_dir) and is_dir) try fresh.put(gpa, .{ st.dev, st.ino }, {});
    }
    if (w.exhausted) return error.TooManyFiles;
}

/// May a regular file be moved into the instance's project? Only when this
/// is its only link (no other name, inside or outside the instance).
pub fn retaggable(st: Lst) bool {
    return st.nlink <= 1;
}

pub const Lst = struct { dev: u64, ino: u64, nlink: u32, blocks: u64, kind: u32 };

/// statx without following a symlink; "" = `dfd` itself.
pub fn lstatAt(dfd: fd_t, name: [:0]const u8) !Lst {
    var x: linux.Statx = undefined;
    const flags: u32 = linux.AT.SYMLINK_NOFOLLOW | (if (name.len == 0) @as(u32, linux.AT.EMPTY_PATH) else 0);
    const rc = linux.statx(dfd, name.ptr, flags, .{ .TYPE = true, .NLINK = true, .INO = true, .BLOCKS = true }, &x);
    return switch (linux.errno(rc)) {
        .SUCCESS => .{ .dev = (@as(u64, x.dev_major) << 32) | x.dev_minor, .ino = x.ino, .nlink = x.nlink, .blocks = x.blocks, .kind = x.mode & linux.S.IFMT },
        .NOENT, .NOTDIR => error.FileNotFound,
        else => error.Unexpected,
    };
}

fn openNoFollow(dfd: fd_t, name: []const u8, dir: bool) !fd_t {
    var buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    if (name.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    const flags: linux.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true, .DIRECTORY = dir, .NOCTTY = true };
    const rc = linux.openat(dfd, @ptrCast(&buf), flags, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .NOENT => error.FileNotFound,
        .LOOP, .NOTDIR => error.PathEscape,
        .ACCES, .PERM => error.AccessDenied,
        else => error.Unexpected,
    };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "projidFor: stable, in range, probing moves it" {
    const a = projidFor("web", 0);
    try testing.expectEqual(a, projidFor("web", 0));
    try testing.expect(inRange(a));
    try testing.expect(projidFor("web", 1) != a);
    try testing.expect(inRange(projidFor("web", projid_span)));
    try testing.expect(!inRange(0));
    try testing.expect(!inRange(projid_base));
}

test "probe on a tmp dir never claims enforcement it cannot prove" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const p = probe(tmp.dir.handle);
    if (!p.enforced) try testing.expect(p.why.len > 0);
}

test "tagTree never retags a file hard-linked from outside the tree; specials are counted" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.createDirPath(io, "t/sub");
    try tmp.dir.writeFile(io, .{ .sub_path = "host-secret", .data = "x" ** 5000 });
    try tmp.dir.writeFile(io, .{ .sub_path = "t/own", .data = "y" });
    try tmp.dir.writeFile(io, .{ .sub_path = "t/sub/inner-a", .data = "z" });
    // A host file linked into the tree (same fs), and a link pair inside.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.linkat(tmp.dir.handle, "host-secret", tmp.dir.handle, "t/link", 0)));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.linkat(tmp.dir.handle, "t/sub/inner-a", tmp.dir.handle, "t/inner-b", 0)));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("/etc/passwd", tmp.dir.handle, "t/sym")));
    const R = struct {
        var n_dirs: u32 = 0;
        var n_files: u32 = 0;
        fn set(fd: fd_t, _: u32, is_dir: bool) !bool {
            const st = try lstatAt(fd, "");
            // Never a multi-link file (host-secret's inode included).
            if (!is_dir) try testing.expectEqual(@as(u32, 1), st.nlink);
            if (is_dir) n_dirs += 1 else n_files += 1;
            return true;
        }
    };
    var left: Untagged = .{};
    defer left.deinit(testing.allocator);
    try tagTreeWith(io, testing.allocator, tmp.dir, "t", 7, 1000, &left, R.set);
    try testing.expectEqual(@as(u32, 2), R.n_dirs); // t, t/sub
    try testing.expectEqual(@as(u32, 1), R.n_files); // t/own only
    // host-secret's inode once, inner-a/inner-b once, the symlink.
    try testing.expectEqual(@as(u64, 3), left.inodes);
    try testing.expectEqual(@as(u64, 2), left.links);
    try testing.expect(left.bytes >= 4096);
}

test "struct layouts match the uapi" {
    try testing.expectEqual(@as(usize, 72), @sizeOf(DqBlk));
    try testing.expectEqual(@as(u32, 0x80000702), qcmd(Q_GETQUOTA, PRJQUOTA));
}
