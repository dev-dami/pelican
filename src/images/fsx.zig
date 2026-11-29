//! fd-relative filesystem primitives for building layers safely. Every
//! destination op is relative to a directory fd and never follows a
//! symlink; sources are opened first and classified with fstat after the
//! open, so a swap between check and use cannot redirect a copy.
const std = @import("std");
const linux = std.os.linux;
const S = linux.S;

pub const Fd = i32;

pub const Error = error{
    Exists,
    NotFound,
    NotDir,
    /// A symlink sat where a directory or file was expected.
    SymlinkInPath,
    AccessDenied,
    NameTooLong,
    NoSpace,
    BadPath,
    TooDeep,
    /// The source changed between classification and open.
    SourceChanged,
    Unexpected,
};

fn check(r: usize) Error!usize {
    return switch (linux.errno(r)) {
        .SUCCESS => r,
        .EXIST, .NOTEMPTY => error.Exists,
        .NOENT => error.NotFound,
        .NOTDIR => error.NotDir,
        .LOOP, .XDEV => error.SymlinkInPath,
        .ACCES, .PERM, .ROFS => error.AccessDenied,
        .NAMETOOLONG => error.NameTooLong,
        .NOSPC, .DQUOT => error.NoSpace,
        else => error.Unexpected,
    };
}

pub fn close(fd: Fd) void {
    _ = linux.close(fd);
}

fn z(buf: *[4096]u8, s: []const u8) Error![:0]const u8 {
    if (s.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

/// One path component: non-empty, no '/', not "." or "..".
pub fn validComponent(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    return std.mem.indexOfScalar(u8, name, '/') == null and std.mem.indexOfScalar(u8, name, 0) == null;
}

pub const Stat = struct {
    mode: u32,
    size: u64,
    blocks: u64,
    ino: u64,
    dev_major: u32,
    dev_minor: u32,

    pub fn isDir(s: Stat) bool {
        return s.mode & S.IFMT == S.IFDIR;
    }
    pub fn isReg(s: Stat) bool {
        return s.mode & S.IFMT == S.IFREG;
    }
    pub fn isLink(s: Stat) bool {
        return s.mode & S.IFMT == S.IFLNK;
    }
    pub fn same(a: Stat, b: Stat) bool {
        return a.ino == b.ino and a.dev_major == b.dev_major and a.dev_minor == b.dev_minor and a.mode & S.IFMT == b.mode & S.IFMT;
    }
};

const AT_EMPTY_PATH = 0x1000;

fn statxAt(dir: Fd, name: [*:0]const u8, flags: u32) Error!Stat {
    var sx: linux.Statx = undefined;
    _ = try check(linux.statx(dir, name, flags, .{ .TYPE = true, .MODE = true, .SIZE = true, .BLOCKS = true, .INO = true }, &sx));
    return .{ .mode = sx.mode, .size = sx.size, .blocks = sx.blocks, .ino = sx.ino, .dev_major = sx.dev_major, .dev_minor = sx.dev_minor };
}

/// fstat of an open fd (works for O_PATH fds too).
pub fn fstat(fd: Fd) Error!Stat {
    return statxAt(fd, "", AT_EMPTY_PATH | linux.AT.SYMLINK_NOFOLLOW);
}

/// lstat of `name` in `dir`.
pub fn lstatAt(dir: Fd, name: []const u8) Error!Stat {
    var b: [4096]u8 = undefined;
    return statxAt(dir, (try z(&b, name)).ptr, linux.AT.SYMLINK_NOFOLLOW);
}

fn openat(dir: Fd, name: []const u8, flags: linux.O, mode: u32) Error!Fd {
    var b: [4096]u8 = undefined;
    var f = flags;
    f.CLOEXEC = true;
    return @intCast(try check(linux.openat(dir, (try z(&b, name)).ptr, f, mode)));
}

/// Open directory `name` in `dir`; a symlink there is an error.
pub fn openDirAt(dir: Fd, name: []const u8) Error!Fd {
    return openat(dir, name, .{ .DIRECTORY = true, .NOFOLLOW = true }, 0);
}

/// Open the entry itself (O_PATH|O_NOFOLLOW): safe for any file type.
pub fn openPathAt(dir: Fd, name: []const u8) Error!Fd {
    return openat(dir, name, .{ .PATH = true, .NOFOLLOW = true }, 0);
}

/// Open regular file `name` for reading; never follows, never blocks.
pub fn openFileAt(dir: Fd, name: []const u8) Error!Fd {
    return openat(dir, name, .{ .NOFOLLOW = true, .NONBLOCK = true }, 0);
}

/// Create file `name` in `dir`: fails if anything (even a dangling link) is there.
pub fn createExcl(dir: Fd, name: []const u8, mode: u32) Error!Fd {
    return openat(dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true }, mode);
}

const OpenHow = extern struct { flags: u64, mode: u64, resolve: u64 };
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// Open absolute `path` refusing a symlink in ANY component (openat2
/// RESOLVE_NO_SYMLINKS). Pass a realpath. `dir` selects O_DIRECTORY.
pub fn openNoLinks(path: []const u8, dir: bool) Error!Fd {
    var b: [4096]u8 = undefined;
    const p = try z(&b, path);
    const flags: linux.O = .{ .DIRECTORY = dir, .NOFOLLOW = true, .NONBLOCK = !dir, .CLOEXEC = true };
    var how: OpenHow = .{ .flags = @as(u32, @bitCast(flags)), .mode = 0, .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    const r = linux.syscall4(.openat2, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(p.ptr), @intFromPtr(&how), @sizeOf(OpenHow));
    return @intCast(try check(r));
}

pub fn mkdirAt(dir: Fd, name: []const u8, mode: u32) Error!void {
    var b: [4096]u8 = undefined;
    _ = try check(linux.mkdirat(dir, (try z(&b, name)).ptr, mode));
}

pub fn symlinkAt(target: []const u8, dir: Fd, name: []const u8) Error!void {
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    _ = try check(linux.symlinkat((try z(&b1, target)).ptr, dir, (try z(&b2, name)).ptr));
}

/// readlink of `name` in `dir` (or of an O_PATH fd itself with name "").
pub fn readlinkAt(dir: Fd, name: []const u8, buf: []u8) Error![]u8 {
    var b: [4096]u8 = undefined;
    const n = try check(linux.readlinkat(dir, (try z(&b, name)).ptr, buf.ptr, buf.len));
    if (n >= buf.len) return error.NameTooLong;
    return buf[0..n];
}

pub fn unlinkAt(dir: Fd, name: []const u8, is_dir: bool) Error!void {
    var b: [4096]u8 = undefined;
    _ = try check(linux.unlinkat(dir, (try z(&b, name)).ptr, if (is_dir) linux.AT.REMOVEDIR else 0));
}

pub fn fchmod(fd: Fd, mode: u32) Error!void {
    _ = try check(linux.fchmod(fd, mode));
}

pub fn writeAll(fd: Fd, data: []const u8) Error!void {
    var off: usize = 0;
    while (off < data.len) {
        const r = linux.write(fd, data[off..].ptr, data.len - off);
        if (linux.errno(r) == .INTR) continue;
        off += try check(r);
    }
}

/// Copy all bytes of `src` to `dst` (both plain fds).
pub fn copyFd(src: Fd, dst: Fd) Error!void {
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const r = linux.read(src, &buf, buf.len);
        if (linux.errno(r) == .INTR) continue;
        const n = try check(r);
        if (n == 0) return;
        try writeAll(dst, buf[0..n]);
    }
}

pub fn flockEx(fd: Fd) Error!void {
    while (true) {
        const r = linux.flock(fd, std.posix.LOCK.EX);
        if (linux.errno(r) == .INTR) continue;
        _ = try check(r);
        return;
    }
}

/// rename that fails with Exists instead of replacing a target.
pub fn renameNoReplace(old: []const u8, new: []const u8) Error!void {
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    _ = try check(linux.renameat2(linux.AT.FDCWD, (try z(&b1, old)).ptr, linux.AT.FDCWD, (try z(&b2, new)).ptr, .{ .NOREPLACE = true }));
}

/// Names in an open directory fd (excluding . and ..), arena-allocated.
pub fn listDir(arena: std.mem.Allocator, dir: Fd) (Error || error{OutOfMemory})![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var buf: [8192]u8 align(8) = undefined;
    while (true) {
        const n = try check(linux.getdents64(dir, &buf, buf.len));
        if (n == 0) break;
        var off: usize = 0;
        while (off + 19 < n) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            if (reclen == 0 or off + reclen > n) break;
            const raw = buf[off + 19 .. off + reclen];
            const name = raw[0 .. std.mem.indexOfScalar(u8, raw, 0) orelse raw.len];
            off += reclen;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            try out.append(arena, try arena.dupe(u8, name));
        }
    }
    return out.items;
}

/// ELF read-at source over a plain fd.
pub const FdSource = struct {
    fd: Fd,
    pub fn readAt(self: FdSource, buf: []u8, off: u64) anyerror!usize {
        var done: usize = 0;
        while (done < buf.len) {
            const r = linux.pread(self.fd, buf[done..].ptr, buf.len - done, @intCast(off + done));
            if (linux.errno(r) == .INTR) continue;
            const n = try check(r);
            if (n == 0) break;
            done += n;
        }
        return done;
    }
};

test "openNoLinks refuses a symlinked component; createExcl refuses a link" {
    const io = std.testing.io;
    const base = "/tmp/pelican-c7-fsx";
    std.Io.Dir.cwd().deleteTree(io, base) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, base) catch {};
    try std.Io.Dir.cwd().createDirPath(io, base ++ "/real");
    try std.Io.Dir.cwd().symLink(io, "real", base ++ "/link", .{});
    const ok = try openNoLinks(base ++ "/real", true);
    defer close(ok);
    try std.testing.expect((try fstat(ok)).isDir());
    try std.testing.expect(openNoLinks(base ++ "/link", true) == error.NotDir); // O_DIRECTORY|O_NOFOLLOW on a link
    try std.testing.expectError(error.SymlinkInPath, openNoLinks(base ++ "/link/.", true));
    const root = try openNoLinks(base, true);
    defer close(root);
    try std.testing.expectError(error.Exists, createExcl(root, "link", 0o644));
    try std.testing.expectError(error.NotDir, openDirAt(root, "link"));
    const p = try openPathAt(root, "link");
    defer close(p);
    try std.testing.expect((try fstat(p)).isLink());
    var lb: [64]u8 = undefined;
    try std.testing.expectEqualStrings("real", try readlinkAt(p, "", &lb));
}
