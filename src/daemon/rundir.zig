//! Run dir handling for the daemon: one verified dir fd, an exclusive
//! flock held for the daemon's lifetime, the socket bound in a private
//! subdir then renamed into place, and cleanup that removes only the
//! inodes this daemon created.
//!
//! Integration: `openRunDir` stands in for platform.paths.ensureRunDir
//! (c11-fix); swap it once that lands. It must return a dir fd opened
//! O_DIRECTORY|O_NOFOLLOW, owned by our euid, with no group/other write.
const std = @import("std");
const linux = std.os.linux;
const fsx = @import("fsx.zig");

pub const lock_name = "pelican.lock";
pub const pid_name = "pelican.pid";
pub const sock_name = "pelican.sock";

pub const Error = error{
    AlreadyRunning,
    RunDirUnsafe,
    RunDirFailed,
    SocketPathTaken,
    SocketFailed,
    BindFailed,
    ListenFailed,
    PidFileFailed,
    OutOfMemory,
};

const AT_REMOVEDIR: u32 = 0x200;
const keep_id: u32 = std.math.maxInt(u32);

fn z(buf: []u8, s: []const u8) Error![*:0]const u8 {
    return (std.fmt.bufPrintZ(buf, "{s}", .{s}) catch return error.RunDirFailed).ptr;
}

/// Create `path` if needed and open it as a verified dir fd: not a symlink,
/// owned by our euid, mode `mode` (no group/other write allowed).
/// Every ancestor is walked from "/" with O_NOFOLLOW and must be a real dir
/// owned by root or our euid, not group/other writable unless sticky and
/// root-owned (fsx.openTrustedDir).
pub fn openRunDir(io: std.Io, path: []const u8, mode: u32, why: ?*[]const u8) Error!i32 {
    _ = io;
    return fsx.openTrustedDir(path, mode, true, why) catch |e| switch (e) {
        error.Untrusted, error.BadPath => error.RunDirUnsafe,
        else => error.RunDirFailed,
    };
}

/// Open the daemon log relative to the pinned run dir: O_NOFOLLOW|O_APPEND,
/// and it must be a regular file with one link, owned by our euid.
pub fn openLog(dirfd: i32, name: [*:0]const u8) Error!i32 {
    const r = linux.openat(dirfd, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true, .NOCTTY = true }, 0o600);
    if (linux.errno(r) != .SUCCESS) return error.RunDirUnsafe;
    const fd: i32 = @intCast(r);
    errdefer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return error.RunDirFailed;
    if (!linux.S.ISREG(st.mode) or st.nlink != 1 or st.uid != linux.geteuid()) return error.RunDirUnsafe;
    // Writes may block like any log; only the open had to be non-blocking.
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    _ = linux.fcntl(fd, linux.F.SETFL, fl & ~@as(usize, @as(u32, @bitCast(linux.O{ .NONBLOCK = true }))));
    return fd;
}

/// Take the exclusive daemon lock in `dirfd`. The returned fd holds it
/// until closed (or the process exits). AlreadyRunning if another holds it.
pub fn lock(dirfd: i32) Error!i32 {
    const r = linux.openat(dirfd, lock_name, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0o600);
    if (linux.errno(r) != .SUCCESS) return error.RunDirFailed;
    const fd: i32 = @intCast(r);
    errdefer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return error.RunDirFailed;
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid()) return error.RunDirUnsafe;
    while (true) {
        const l = linux.flock(fd, fsx.LOCK_EX | fsx.LOCK_NB);
        switch (linux.errno(l)) {
            .SUCCESS => return fd,
            .INTR => continue,
            .AGAIN => return error.AlreadyRunning,
            else => return error.RunDirFailed,
        }
    }
}

/// pid recorded in the pid file, if readable.
pub fn readPid(dirfd: i32) ?i32 {
    const r = linux.openat(dirfd, pid_name, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var buf: [32]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    return std.fmt.parseInt(i32, std.mem.trim(u8, buf[0..n], " \n"), 10) catch null;
}

pub const Identity = struct {
    ino: u64 = 0,
    dev_major: u32 = 0,
    dev_minor: u32 = 0,

    fn of(st: fsx.Stat) Identity {
        return .{ .ino = st.ino, .dev_major = st.dev_major, .dev_minor = st.dev_minor };
    }
    fn matches(self: Identity, st: fsx.Stat) bool {
        return self.ino != 0 and self.ino == st.ino and self.dev_major == st.dev_major and self.dev_minor == st.dev_minor;
    }
};

pub const Bound = struct {
    listen_fd: i32,
    socket: Identity,
};

/// Bind and listen on `<dir>/pelican.sock`. Needs the lock. The socket is
/// created inside a fresh 0700 subdir (so nobody can race its mode or
/// owner), chmod/chowned there, then renamed into place. A stale socket
/// is replaced; anything else at that name is refused.
pub fn bindSocket(dirfd: i32, mode: u32, gid: ?u32) Error!Bound {
    return bindSocketAs(dirfd, sock_name, mode, gid);
}

/// `bindSocket` under another name, for the daemon's other socket.
pub fn bindSocketAs(dirfd: i32, name: [:0]const u8, mode: u32, gid: ?u32) Error!Bound {
    var nb: [64]u8 = undefined;
    const sub_name: [*:0]const u8 = (std.fmt.bufPrintZ(&nb, ".bind-{d}", .{linux.getpid()}) catch return error.RunDirFailed).ptr;

    // Refuse to replace a non-socket at the final name.
    if (fsx.lstatAt(dirfd, name) catch return error.RunDirFailed) |st| {
        if (!linux.S.ISSOCK(st.mode)) return error.SocketPathTaken;
    }

    // Fresh private subdir (a leftover one is ours: we hold the lock).
    var tries: u8 = 0;
    while (true) : (tries += 1) {
        const m = linux.mkdirat(dirfd, sub_name, 0o700);
        if (linux.errno(m) == .SUCCESS) break;
        if (linux.errno(m) != .EXIST or tries > 0) return error.RunDirFailed;
        removeSub(dirfd, sub_name, name);
    }
    defer removeSub(dirfd, sub_name, name);
    const sr = linux.openat(dirfd, sub_name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(sr) != .SUCCESS) return error.RunDirFailed;
    const subfd: i32 = @intCast(sr);
    defer fsx.closeFd(subfd);
    const sst = fsx.fstat(subfd) catch return error.RunDirFailed;
    if (sst.uid != linux.geteuid() or sst.mode & 0o077 != 0) return error.RunDirUnsafe;

    // Bind through the verified fd: /proc/self/fd/<subfd>/pelican.sock.
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    const p = std.fmt.bufPrint(addr.path[0 .. addr.path.len - 1], "/proc/self/fd/{d}/{s}", .{ subfd, name }) catch return error.BindFailed;
    _ = p;
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    errdefer fsx.closeFd(fd);
    const old = linux.syscall1(.umask, 0o177);
    const b = linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un));
    _ = linux.syscall1(.umask, old);
    if (linux.errno(b) != .SUCCESS) return error.BindFailed;
    errdefer _ = linux.unlinkat(subfd, name, 0);
    if (gid) |g| if (linux.errno(linux.fchownat(subfd, name, keep_id, g, linux.AT.SYMLINK_NOFOLLOW)) != .SUCCESS) return error.BindFailed;
    if (linux.errno(linux.fchmodat(subfd, name, mode)) != .SUCCESS) return error.BindFailed;
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;
    const st = (fsx.lstatAt(subfd, name) catch return error.BindFailed) orelse return error.BindFailed;
    if (!linux.S.ISSOCK(st.mode)) return error.BindFailed;

    // Publish. A socket already there is replaced only if nothing answers
    // on it (a live daemon that lost its lock must not be hijacked); it is
    // unlinked under our flock, then the new one is renamed in with
    // RENAME_NOREPLACE so nothing else that appeared meanwhile is clobbered.
    if (fsx.lstatAt(dirfd, name) catch return error.RunDirFailed) |old_st| {
        if (!linux.S.ISSOCK(old_st.mode)) return error.SocketPathTaken;
        if (answers(dirfd, name)) return error.AlreadyRunning;
        const u = linux.unlinkat(dirfd, name, 0);
        if (linux.errno(u) != .SUCCESS and linux.errno(u) != .NOENT) return error.BindFailed;
    }
    switch (linux.errno(linux.renameat2(subfd, name, dirfd, name, .{ .NOREPLACE = true }))) {
        .SUCCESS => {},
        .EXIST => return error.SocketPathTaken,
        else => return error.BindFailed,
    }
    return .{ .listen_fd = fd, .socket = Identity.of(st) };
}

/// True if something accepts connections on `<dir>/<name>`.
fn answers(dirfd: i32, name: []const u8) bool {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    _ = std.fmt.bufPrint(addr.path[0 .. addr.path.len - 1], "/proc/self/fd/{d}/{s}", .{ dirfd, name }) catch return false;
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(r) != .SUCCESS) return false;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    return linux.errno(linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))) == .SUCCESS;
}

fn removeSub(dirfd: i32, sub_name: [*:0]const u8, name: [*:0]const u8) void {
    const r = linux.openat(dirfd, sub_name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) == .SUCCESS) {
        const fd: i32 = @intCast(r);
        _ = linux.unlinkat(fd, name, 0);
        fsx.closeFd(fd);
    }
    _ = linux.unlinkat(dirfd, sub_name, AT_REMOVEDIR);
}

/// Write our pid to `<dir>/pelican.pid` (no symlink follow, regular file).
pub fn writePid(dirfd: i32) Error!Identity {
    const r = linux.openat(dirfd, pid_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0o644);
    if (linux.errno(r) != .SUCCESS) return error.PidFileFailed;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return error.PidFileFailed;
    if (!linux.S.ISREG(st.mode) or st.nlink != 1) return error.PidFileFailed;
    if (linux.errno(linux.ftruncate(fd, 0)) != .SUCCESS) return error.PidFileFailed;
    var buf: [24]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d}\n", .{linux.getpid()}) catch unreachable;
    if (linux.errno(linux.write(fd, s.ptr, s.len)) != .SUCCESS) return error.PidFileFailed;
    return Identity.of(st);
}

/// Unlink `name` only if it is still the inode we created.
pub fn unlinkIfOurs(dirfd: i32, name: [*:0]const u8, id: Identity) bool {
    const st = (fsx.lstatAt(dirfd, name) catch return false) orelse return false;
    if (!id.matches(st)) return false;
    return linux.errno(linux.unlinkat(dirfd, name, 0)) == .SUCCESS;
}

// ---- tests ----

const testing = std.testing;

test "lock is exclusive, socket replaces only a stale socket, cleanup checks the inode" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-c6-run-{d}-{d}", .{ linux.getpid(), @import("loop.zig").nowMs() });
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const dfd = try openRunDir(io, dir, 0o700, null);
    defer fsx.closeFd(dfd);

    // Second lock (another open file description) is refused.
    const l1 = try lock(dfd);
    try testing.expectError(error.AlreadyRunning, lock(dfd));
    fsx.closeFd(l1);
    const l2 = try lock(dfd);
    defer fsx.closeFd(l2);

    // A regular file at pelican.sock is not ours to remove.
    const f = linux.openat(dfd, sock_name, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
    fsx.closeFd(@intCast(f));
    try testing.expectError(error.SocketPathTaken, bindSocket(dfd, 0o600, null));
    _ = linux.unlinkat(dfd, sock_name, 0);

    // First bind; then a second bind replaces the (now stale) socket.
    const b1 = try bindSocket(dfd, 0o600, null);
    fsx.closeFd(b1.listen_fd);
    const b2 = try bindSocket(dfd, 0o640, null);
    defer fsx.closeFd(b2.listen_fd);
    // b2 is live (listening): a third bind must not replace it.
    try testing.expectError(error.AlreadyRunning, bindSocket(dfd, 0o600, null));
    const st = (try fsx.lstatAt(dfd, sock_name)).?;
    try testing.expect(linux.S.ISSOCK(st.mode));
    try testing.expectEqual(@as(u32, 0o640), st.mode & 0o777);
    try testing.expect(b2.socket.matches(st));
    // No private bind dir left behind.
    var nb: [32]u8 = undefined;
    try testing.expect((try fsx.lstatAt(dfd, try std.fmt.bufPrintZ(&nb, ".bind-{d}", .{linux.getpid()}))) == null);

    // Stale identity (b1) must not unlink the live socket; b2 may.
    try testing.expect(!unlinkIfOurs(dfd, sock_name, b1.socket));
    try testing.expect((try fsx.lstatAt(dfd, sock_name)) != null);
    try testing.expect(unlinkIfOurs(dfd, sock_name, b2.socket));
    try testing.expect((try fsx.lstatAt(dfd, sock_name)) == null);

    // Pid file: written through the dir fd, a symlink there is refused.
    const pid_id = try writePid(dfd);
    try testing.expectEqual(linux.getpid(), readPid(dfd).?);
    try testing.expect(unlinkIfOurs(dfd, pid_name, pid_id));
    var tb: [512]u8 = undefined;
    const target = try std.fmt.bufPrintZ(&tb, "{s}/victim", .{dir});
    _ = linux.symlinkat(target, dfd, pid_name);
    try testing.expectError(error.PidFileFailed, writePid(dfd));
    try testing.expect((try fsx.lstatAt(dfd, "victim")) == null);
}

test "openRunDir refuses a symlinked or foreign run dir" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-c6-rdl-{d}-{d}", .{ linux.getpid(), @import("loop.zig").nowMs() });
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ dir, "real" }));
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    _ = linux.symlink(try std.fmt.bufPrintZ(&b1, "{s}/real", .{dir}), try std.fmt.bufPrintZ(&b2, "{s}/link", .{dir}));
    try testing.expectError(error.RunDirUnsafe, openRunDir(io, try std.fs.path.join(a, &.{ dir, "link" }), 0o700, null));
    if (linux.geteuid() == 0) {
        const other = try std.fs.path.join(a, &.{ dir, "other" });
        try std.Io.Dir.cwd().createDirPath(io, other);
        _ = linux.chown(try std.fmt.bufPrintZ(&b1, "{s}", .{other}), 65534, 65534);
        try testing.expectError(error.RunDirUnsafe, openRunDir(io, other, 0o700, null));
    }
    // A world-writable (non-sticky) ancestor: refused.
    const ww = try std.fs.path.join(a, &.{ dir, "ww" });
    try std.Io.Dir.cwd().createDirPath(io, ww);
    _ = linux.chmod(try std.fmt.bufPrintZ(&b1, "{s}", .{ww}), 0o777);
    try testing.expectError(error.RunDirUnsafe, openRunDir(io, try std.fs.path.join(a, &.{ ww, "run" }), 0o700, null));
}

test "log opens relative to the run dir: no symlink, regular file only" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-c6-log-{d}-{d}", .{ linux.getpid(), @import("loop.zig").nowMs() });
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const dfd = try openRunDir(io, dir, 0o700, null);
    defer fsx.closeFd(dfd);
    const fd = try openLog(dfd, "pelican.log");
    _ = linux.write(fd, "x\n", 2);
    fsx.closeFd(fd);
    var tb: [512]u8 = undefined;
    _ = linux.symlinkat(try std.fmt.bufPrintZ(&tb, "{s}/victim", .{dir}), dfd, "evil.log");
    try testing.expectError(error.RunDirUnsafe, openLog(dfd, "evil.log"));
    try testing.expect((try fsx.lstatAt(dfd, "victim")) == null);
    _ = linux.mkdirat(dfd, "dir.log", 0o700);
    try testing.expectError(error.RunDirUnsafe, openLog(dfd, "dir.log"));
}
