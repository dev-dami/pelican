//! Raw cgroupfs access, relative to held directory fds. Every name passed
//! here is ONE path component, opened with O_NOFOLLOW from a dir fd the
//! caller already verified, so a renamed or replaced entry cannot redirect
//! a later open, write, mkdir or rmdir (no path-prefix re-resolution).
//! Each control file is read or written with raw syscalls into a caller
//! buffer: no allocation, errno kept precise (EBUSY, EINVAL, ...).
const std = @import("std");
const linux = std.os.linux;

pub const Error = error{
    AccessDenied,
    NotFound,
    Busy,
    InvalidArgument,
    Unsupported,
    NameTooLong,
    NoSpace,
    Exists,
    Unexpected,
};

pub const max_path = 4096;
/// statfs f_type of cgroup2 (include/uapi/linux/magic.h).
pub const cgroup2_super_magic: u32 = 0x63677270;

pub fn mapErrno(e: linux.E) Error {
    return switch (e) {
        .ACCES, .PERM, .ROFS => error.AccessDenied,
        .NOENT, .SRCH, .NOTDIR => error.NotFound,
        .BUSY, .AGAIN => error.Busy,
        .INVAL, .RANGE => error.InvalidArgument,
        .OPNOTSUPP, .NODEV, .NODATA => error.Unsupported,
        .NAMETOOLONG => error.NameTooLong,
        .NOSPC => error.NoSpace,
        .EXIST => error.Exists,
        // A symlink hit with O_NOFOLLOW.
        .LOOP => error.InvalidArgument,
        else => error.Unexpected,
    };
}

fn check(r: usize) Error!usize {
    const e = linux.errno(r);
    if (e != .SUCCESS) return mapErrno(e);
    return r;
}

/// One plain component: not empty, ".", "..", and no '/'.
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    return std.mem.indexOfScalar(u8, name, '/') == null and std.mem.indexOfScalar(u8, name, 0) == null;
}

const NameBuf = [256]u8;

fn z(buf: *NameBuf, name: []const u8) Error![:0]const u8 {
    if (name.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    return buf[0..name.len :0];
}

/// Test builds count closes of fds that were not open (EBADF): a double
/// close is a bug (it can close an fd another thread just opened).
pub var bad_closes: std.atomic.Value(u32) = .init(0);

pub fn close(fd: i32) void {
    if (fd < 0) return;
    const r = linux.close(fd);
    if (@import("builtin").is_test and linux.errno(r) == .BADF) _ = bad_closes.fetchAdd(1, .monotonic);
}

/// Number of open fds of this process (tests: leak checks).
pub fn countOpenFds() usize {
    const dfd = openAbsDir("/proc/self/fd") catch return 0;
    defer close(dfd);
    var n: usize = 0;
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        const r = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        var off: usize = 0;
        while (off < r) {
            const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            off += d.reclen;
            if (d.type != linux.DT.DIR) n += 1;
        }
    }
    return n - 1; // the /proc/self/fd dir fd itself
}

/// Open an absolute directory path (only for the configured mount point).
pub fn openAbsDir(path: []const u8) Error!i32 {
    var pb: [max_path]u8 = undefined;
    if (path.len + 1 > pb.len) return error.NameTooLong;
    @memcpy(pb[0..path.len], path);
    pb[path.len] = 0;
    const r = try check(linux.open(pb[0..path.len :0].ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0));
    return @intCast(r);
}

/// Open subdirectory `name` of `dirfd`, never following a symlink.
pub fn openDir(dirfd: i32, name: []const u8) Error!i32 {
    if (!validName(name)) return error.InvalidArgument;
    var nb: NameBuf = undefined;
    const r = linux.openat(dirfd, (try z(&nb, name)).ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    // ENOTDIR here: the entry is a symlink or a file, not a group dir.
    if (linux.errno(r) == .NOTDIR) return error.InvalidArgument;
    return @intCast(try check(r));
}

/// A second open file description for the directory `dirfd` itself (so
/// flock/getdents on it do not share state with `dirfd`).
pub fn reopenDir(dirfd: i32) Error!i32 {
    const r = try check(linux.openat(dirfd, ".", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0));
    return @intCast(r);
}

pub fn dup(fd: i32) Error!i32 {
    const r = try check(linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 0));
    return @intCast(r);
}

/// Open control file `name` in `dirfd` (O_NOFOLLOW).
pub fn openFile(dirfd: i32, name: []const u8, acc: std.posix.ACCMODE, nonblock: bool) Error!i32 {
    if (!validName(name)) return error.InvalidArgument;
    var nb: NameBuf = undefined;
    const r = try check(linux.openat(dirfd, (try z(&nb, name)).ptr, .{ .ACCMODE = acc, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = nonblock }, 0));
    return @intCast(r);
}

/// Read a whole small file into buf. NoSpace if it does not fit.
pub fn read(dirfd: i32, name: []const u8, buf: []u8) Error![]const u8 {
    const fd = try openFile(dirfd, name, .RDONLY, false);
    defer close(fd);
    var n: usize = 0;
    while (true) {
        if (n == buf.len) return error.NoSpace;
        const r = try check(linux.read(fd, buf[n..].ptr, buf.len - n));
        if (r == 0) break;
        n += r;
    }
    return buf[0..n];
}

/// Stream a file of newline-terminated records of any size; `f` sees each
/// complete record (without '\n'). A trailing partial record is dropped,
/// so a value cut at a buffer boundary is never parsed. Records longer
/// than 255 bytes are InvalidArgument. `f` may return `bool` instead of
/// void: false stops the read at once (nothing further is drained).
pub fn eachLine(dirfd: i32, name: []const u8, ctx: anytype, comptime f: anytype) Error!void {
    const stoppable = @typeInfo(@TypeOf(f)).@"fn".return_type.? == bool;
    const fd = try openFile(dirfd, name, .RDONLY, false);
    defer close(fd);
    var buf: [4096]u8 = undefined;
    var keep: usize = 0;
    while (true) {
        const r = try check(linux.read(fd, buf[keep..].ptr, buf.len - keep));
        if (r == 0) return;
        const end = keep + r;
        var start: usize = 0;
        while (std.mem.indexOfScalarPos(u8, buf[0..end], start, '\n')) |nl| {
            if (stoppable) {
                if (!f(ctx, buf[start..nl])) return;
            } else f(ctx, buf[start..nl]);
            start = nl + 1;
        }
        keep = end - start;
        if (keep > 255) return error.InvalidArgument;
        std.mem.copyForwards(u8, buf[0..keep], buf[start..end]);
    }
}

/// One write(2) of data. cgroup control files take a single write per value.
pub fn write(dirfd: i32, name: []const u8, data: []const u8) Error!void {
    const fd = try openFile(dirfd, name, .WRONLY, false);
    defer close(fd);
    const r = try check(linux.write(fd, data.ptr, data.len));
    if (r != data.len) return error.Unexpected;
}

/// mkdirat; true if created, false if it already existed.
pub fn mkdirAt(dirfd: i32, name: []const u8) Error!bool {
    if (!validName(name)) return error.InvalidArgument;
    var nb: NameBuf = undefined;
    const e = linux.errno(linux.mkdirat(dirfd, (try z(&nb, name)).ptr, 0o755));
    if (e == .EXIST) return false;
    if (e != .SUCCESS) return mapErrno(e);
    return true;
}

pub fn rmdirAt(dirfd: i32, name: []const u8) Error!void {
    if (!validName(name)) return error.InvalidArgument;
    var nb: NameBuf = undefined;
    _ = try check(linux.unlinkat(dirfd, (try z(&nb, name)).ptr, linux.AT.REMOVEDIR));
}

/// faccessat(dirfd, name) with F_OK/W_OK; name "" = the dir itself.
pub fn access(dirfd: i32, name: []const u8, mode: u32) bool {
    var nb: NameBuf = undefined;
    const p: [*:0]const u8 = if (name.len == 0) "." else (z(&nb, name) catch return false).ptr;
    return linux.errno(linux.faccessat(dirfd, p, mode, 0)) == .SUCCESS;
}

pub fn exists(dirfd: i32, name: []const u8) bool {
    return access(dirfd, name, linux.F_OK);
}

pub fn writable(dirfd: i32, name: []const u8) bool {
    return access(dirfd, name, linux.W_OK);
}

/// statfs f_type of the filesystem holding fd.
pub fn fsMagic(fd: i32) ?u32 {
    var buf: [128]u8 align(8) = undefined;
    const r = linux.syscall2(.fstatfs, @as(usize, @bitCast(@as(isize, fd))), @intFromPtr(&buf));
    if (linux.errno(r) != .SUCCESS) return null;
    // struct statfs starts with `long f_type` on 64-bit Linux.
    const v = std.mem.readInt(usize, buf[0..@sizeOf(usize)], @import("builtin").cpu.arch.endian());
    return @truncate(v);
}

pub fn isCgroup2(fd: i32) bool {
    return fsMagic(fd) == cgroup2_super_magic;
}

/// (dev, ino) of fd, or of entry `name` in dirfd (no follow).
pub const Ident = struct { dev_major: u32, dev_minor: u32, ino: u64 };

pub fn ident(dirfd: i32, name: []const u8) Error!Ident {
    var nb: NameBuf = undefined;
    const p: [*:0]const u8 = if (name.len == 0) "" else (try z(&nb, name)).ptr;
    var st: linux.Statx = undefined;
    const flags: u32 = linux.AT.SYMLINK_NOFOLLOW | (if (name.len == 0) @as(u32, linux.AT.EMPTY_PATH) else 0);
    _ = try check(linux.statx(dirfd, p, flags, .{ .INO = true }, &st));
    return .{ .dev_major = st.dev_major, .dev_minor = st.dev_minor, .ino = st.ino };
}

pub fn sameIdent(a: Ident, b: Ident) bool {
    return a.ino == b.ino and a.dev_major == b.dev_major and a.dev_minor == b.dev_minor;
}

pub fn getXattr(fd: i32, name: [:0]const u8, buf: []u8) Error![]const u8 {
    const r = try check(linux.fgetxattr(fd, name.ptr, buf.ptr, buf.len));
    return buf[0..r];
}

/// XATTR_CREATE: fails if already set.
pub fn setXattrCreate(fd: i32, name: [:0]const u8, value: []const u8) Error!void {
    _ = try check(linux.fsetxattr(fd, name.ptr, value.ptr, value.len, 1));
}

/// fsetxattr with no flags: create or replace.
pub fn setXattr(fd: i32, name: [:0]const u8, value: []const u8) Error!void {
    _ = try check(linux.fsetxattr(fd, name.ptr, value.ptr, value.len, 0));
}

/// fremovexattr; NotFound/Unsupported (ENODATA) when it is not set.
pub fn removeXattr(fd: i32, name: [:0]const u8) Error!void {
    _ = try check(linux.fremovexattr(@intCast(fd), name.ptr));
}

/// flistxattr into buf: NUL-separated names. NoSpace if buf is too small.
pub fn listXattr(fd: i32, buf: []u8) Error![]const u8 {
    const r = linux.flistxattr(fd, buf.ptr, buf.len);
    if (linux.errno(r) == .RANGE) return error.NoSpace;
    return buf[0..try check(r)];
}

/// Calls f(ctx, name) for each subdirectory of dirfd (via a fresh open
/// file description, so dirfd's offset is untouched).
pub fn eachSubdir(dirfd: i32, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8) Error!void) Error!void {
    const fd = try reopenDir(dirfd);
    defer close(fd);
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        const n = try check(linux.getdents64(fd, &buf, buf.len));
        if (n == 0) return;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            const name_ptr: [*:0]const u8 = @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")]);
            const name = std.mem.span(name_ptr);
            off += d.reclen;
            if (d.type != linux.DT.DIR) continue;
            if (!validName(name)) continue;
            try f(ctx, name);
        }
    }
}

pub fn sleepMs(ms: u32) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast(@as(u64, ms % 1000) * std.time.ns_per_ms) };
    _ = linux.nanosleep(&ts, null);
}

/// Monotonic milliseconds (CLOCK_MONOTONIC: immune to wall-clock jumps).
pub fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

test "validName rejects anything but one plain component" {
    try std.testing.expect(validName("i-a"));
    for ([_][]const u8{ "", ".", "..", "a/b", "/a", "x" ** 256 }) |n| try std.testing.expect(!validName(n));
}

test "eachLine stops reading when a bool callback says false" {
    var nbuf: [64]u8 = undefined;
    const leaf = std.fmt.bufPrint(&nbuf, "pelican-r3-eachline-stop-{d}", .{linux.getpid()}) catch unreachable;
    var pbuf: [96]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pbuf, "/tmp/{s}", .{leaf}) catch unreachable;
    const wfd: i32 = @intCast(linux.open(p, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600));
    const body = "1\n2\n3\n4\n";
    _ = linux.write(wfd, body.ptr, body.len);
    _ = linux.close(wfd);
    defer _ = linux.unlink(p);
    const S = struct {
        n: *u32,
        fn each(c: @This(), _: []const u8) bool {
            c.n.* += 1;
            return c.n.* < 2;
        }
    };
    var n: u32 = 0;
    const dfd = try openAbsDir("/tmp");
    defer close(dfd);
    try eachLine(dfd, leaf, S{ .n = &n }, S.each);
    try std.testing.expectEqual(@as(u32, 2), n);
}

test "eachLine parses only complete records across buffer boundaries" {
    var nbuf: [64]u8 = undefined;
    const leaf = std.fmt.bufPrint(&nbuf, "pelican-c2-eachline-{d}", .{linux.getpid()}) catch unreachable;
    var pbuf: [80]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pbuf, "/tmp/{s}", .{leaf}) catch unreachable;
    const fd: i32 = @intCast(linux.open(p, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600));
    defer _ = linux.unlink(p);
    // 2000 records of 7 bytes ("123456\n") = 14000 bytes, crossing 4 KiB
    // boundaries mid-record, then a partial record with no newline.
    var i: usize = 0;
    while (i < 2000) : (i += 1) _ = linux.write(fd, "123456\n", 7);
    _ = linux.write(fd, "99", 2);
    _ = linux.close(fd);
    const dfd = try openAbsDir("/tmp");
    defer close(dfd);
    const C = struct {
        n: *usize,
        bad: *usize,
        fn each(c: @This(), line: []const u8) void {
            if (std.mem.eql(u8, line, "123456")) c.n.* += 1 else c.bad.* += 1;
        }
    };
    var n: usize = 0;
    var bad: usize = 0;
    try eachLine(dfd, leaf, C{ .n = &n, .bad = &bad }, C.each);
    try std.testing.expectEqual(@as(usize, 2000), n);
    try std.testing.expectEqual(@as(usize, 0), bad);
}

test "openDir refuses a symlink" {
    var nbuf: [64]u8 = undefined;
    const leaf = std.fmt.bufPrint(&nbuf, "pelican-c2-symlink-{d}", .{linux.getpid()}) catch unreachable;
    var pbuf: [80]u8 = undefined;
    const d = std.fmt.bufPrintZ(&pbuf, "/tmp/{s}", .{leaf}) catch unreachable;
    try std.testing.expect(linux.errno(linux.symlink("/tmp", d)) == .SUCCESS);
    defer _ = linux.unlink(d);
    const t = try openAbsDir("/tmp");
    defer close(t);
    try std.testing.expectError(error.InvalidArgument, openDir(t, leaf));
    try std.testing.expectError(error.InvalidArgument, openDir(t, "../tmp"));
}
