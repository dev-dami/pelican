//! Safe file access for the daemon: workspace reads/writes that can never
//! leave the workspace (openat2 RESOLVE_BENEATH|NO_SYMLINKS), and the
//! fd-relative helpers the run dir code uses.
const std = @import("std");
const linux = std.os.linux;
const be = @import("backend.zig");
const protocol = @import("../protocol/root.zig");

pub const Error = error{ BadPath, PathEscapes, NotRegularFile, IsDir, NotFound, AccessDenied, TooLarge, NoSpace, IoFailed, OutOfMemory };

// ---- raw fd helpers ----

pub const OpenHow = extern struct { flags: u64, mode: u64, resolve: u64 };
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
/// What every workspace lookup uses: stay under the dir, follow no links.
pub const resolve_strict: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

/// openat2(2); std.os.linux does not wrap it. Returns the raw result.
pub fn openat2(dirfd: i32, path: [*:0]const u8, flags: linux.O, mode: u32, resolve: u64) usize {
    var how: OpenHow = .{ .flags = @as(u32, @bitCast(flags)), .mode = mode, .resolve = resolve };
    return linux.syscall4(.openat2, @bitCast(@as(isize, dirfd)), @intFromPtr(path), @intFromPtr(&how), @sizeOf(OpenHow));
}

pub const LOCK_EX: i32 = 2;
pub const LOCK_NB: i32 = 4;

pub const Stat = struct { mode: u32, uid: u32, nlink: u32, ino: u64, dev_major: u32, dev_minor: u32, size: u64 };

const stat_mask: linux.STATX = .{ .TYPE = true, .MODE = true, .NLINK = true, .UID = true, .INO = true, .SIZE = true };

fn fromStatx(x: linux.Statx) Stat {
    return .{ .mode = x.mode, .uid = x.uid, .nlink = x.nlink, .ino = x.ino, .dev_major = x.dev_major, .dev_minor = x.dev_minor, .size = x.size };
}

/// fstat via statx(AT_EMPTY_PATH).
pub fn fstat(fd: i32) Error!Stat {
    var x: linux.Statx = undefined;
    const r = linux.statx(fd, "", linux.AT.EMPTY_PATH, stat_mask, &x);
    if (linux.errno(r) != .SUCCESS) return error.IoFailed;
    return fromStatx(x);
}

/// lstat of `name` relative to `dirfd` (no symlink follow). null = absent.
pub fn lstatAt(dirfd: i32, name: [*:0]const u8) Error!?Stat {
    var x: linux.Statx = undefined;
    const r = linux.statx(dirfd, name, linux.AT.SYMLINK_NOFOLLOW, stat_mask, &x);
    return switch (linux.errno(r)) {
        .SUCCESS => fromStatx(x),
        .NOENT => null,
        else => error.IoFailed,
    };
}

pub fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}

fn mapErrno(e: linux.E) Error {
    return switch (e) {
        .LOOP, .XDEV => error.PathEscapes,
        .NOENT, .NOTDIR => error.NotFound,
        .ACCES, .PERM, .ROFS => error.AccessDenied,
        .ISDIR => error.IsDir,
        .NXIO, .NODEV, .TXTBSY => error.NotRegularFile,
        .NOSPC, .DQUOT => error.NoSpace,
        .FBIG => error.TooLarge,
        .NAMETOOLONG, .INVAL => error.BadPath,
        .NOMEM => error.OutOfMemory,
        else => error.IoFailed,
    };
}

fn toZ(buf: []u8, s: []const u8) Error![*:0]const u8 {
    return (std.fmt.bufPrintZ(buf, "{s}", .{s}) catch return error.BadPath).ptr;
}

/// Open a directory by absolute path; the last component must not be a link.
pub fn openDirNoFollow(path: []const u8) Error!i32 {
    var b: [std.fs.max_path_bytes + 1]u8 = undefined;
    const r = linux.open(try toZ(&b, path), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        // O_DIRECTORY|O_NOFOLLOW on a symlink gives ENOTDIR.
        .NOTDIR, .LOOP => return error.PathEscapes,
        else => |e| return mapErrno(e),
    }
    return @intCast(r);
}

/// Open `rel` beneath `dirfd` with no symlinks anywhere on the way. The
/// result must be a regular file with one link (no hardlinks to elsewhere).
fn openRegular(dirfd: i32, rel: []const u8, flags: linux.O, mode: u32) Error!i32 {
    var b: [4097]u8 = undefined;
    var f = flags;
    f.NOFOLLOW = true;
    f.CLOEXEC = true;
    f.NOCTTY = true;
    f.NONBLOCK = true; // a FIFO must not block the reactor on open
    const r = openat2(dirfd, try toZ(&b, rel), f, mode, resolve_strict);
    if (linux.errno(r) != .SUCCESS) return mapErrno(linux.errno(r));
    const fd: i32 = @intCast(r);
    errdefer closeFd(fd);
    const st = try fstat(fd);
    if (linux.S.ISDIR(st.mode)) return error.IsDir;
    if (!linux.S.ISREG(st.mode)) return error.NotRegularFile;
    if (st.nlink > 1) return error.PathEscapes;
    return fd;
}

/// Workspace-relative path: relative, no "..", no NUL, no empty name.
fn checkRel(rel: []const u8) Error![]const u8 {
    return be.safeRelPath(rel) orelse error.BadPath;
}

fn failFor(comptime T: type, a: std.mem.Allocator, what: []const u8, rel: []const u8, e: Error) be.Outcome(T) {
    const c: []const u8 = switch (e) {
        error.PathEscapes, error.AccessDenied => protocol.code.permission_denied,
        error.NotFound => protocol.code.not_found,
        error.BadPath, error.NotRegularFile, error.IsDir => protocol.code.bad_params,
        error.TooLarge => protocol.code.too_large,
        error.NoSpace => protocol.code.limit_reached,
        else => protocol.code.internal,
    };
    const why: []const u8 = switch (e) {
        error.PathEscapes => "path leaves the workspace or goes through a symlink or hardlink; refused",
        error.BadPath => "path must be relative to the workspace, without '..'",
        error.NotRegularFile => "not a regular file",
        error.IsDir => "path is a directory",
        error.NotFound => "no such file",
        error.AccessDenied => "permission denied",
        error.NoSpace => "no space left",
        error.TooLarge => "file too large",
        else => @errorName(e),
    };
    return .{ .fail = .{ .code = c, .message = std.fmt.allocPrint(a, "workspace: {s} '{s}': {s}", .{ what, rel[0..@min(rel.len, 200)], why }) catch why } };
}

/// Read from `rel` inside the workspace at `ws` (absolute path).
pub fn readIn(a: std.mem.Allocator, ws: []const u8, rel: []const u8, offset: u64, max: usize) be.Outcome(be.ReadResult) {
    const r = readInner(a, ws, rel, offset, max) catch |e| return failFor(be.ReadResult, a, "read", rel, e);
    return .{ .ok = r };
}

fn readInner(a: std.mem.Allocator, ws: []const u8, rel_in: []const u8, offset: u64, max: usize) Error!be.ReadResult {
    const rel = try checkRel(rel_in);
    const dfd = try openDirNoFollow(ws);
    defer closeFd(dfd);
    const fd = try openRegular(dfd, rel, .{ .ACCMODE = .RDONLY }, 0);
    defer closeFd(fd);
    const st = try fstat(fd);
    if (offset >= st.size) return .{ .data = "", .size = st.size, .eof = true };
    const want: usize = @intCast(@min(@as(u64, max), st.size - offset));
    const buf = try a.alloc(u8, want);
    var n: usize = 0;
    while (n < want) {
        const r = linux.pread(fd, buf[n..].ptr, want - n, @intCast(offset + n));
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |e| return mapErrno(e),
        }
        if (r == 0) break;
        n += r;
    }
    return .{ .data = buf[0..n], .size = st.size, .eof = offset + n >= st.size };
}

/// Write (or append) `data` to `rel` inside the workspace at `ws`,
/// creating missing parent dirs (each one checked: no links).
pub fn writeIn(a: std.mem.Allocator, ws: []const u8, rel: []const u8, data: []const u8, append: bool) be.Outcome(u64) {
    writeInner(ws, rel, data, append) catch |e| return failFor(u64, a, "write", rel, e);
    return .{ .ok = data.len };
}

fn writeInner(ws: []const u8, rel_in: []const u8, data: []const u8, append: bool) Error!void {
    const rel = try checkRel(rel_in);
    var cur = try openDirNoFollow(ws);
    defer closeFd(cur);
    var b: [4097]u8 = undefined;
    var it = std.mem.splitScalar(u8, rel, '/');
    var name = it.next().?;
    while (it.next()) |next| {
        if (name.len > 0 and !std.mem.eql(u8, name, ".")) {
            const zn = try toZ(&b, name);
            const m = linux.mkdirat(cur, zn, 0o755);
            if (linux.errno(m) != .SUCCESS and linux.errno(m) != .EXIST) return mapErrno(linux.errno(m));
            const r = openat2(cur, zn, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, resolve_strict);
            if (linux.errno(r) != .SUCCESS) return mapErrno(linux.errno(r));
            closeFd(cur);
            cur = @intCast(r);
        }
        name = next;
    }
    if (name.len == 0 or std.mem.eql(u8, name, ".")) return error.BadPath;
    const fd = try openRegular(cur, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = append }, 0o644);
    defer closeFd(fd);
    // Truncate only now that the fd is known to be a plain file.
    if (!append and linux.errno(linux.ftruncate(fd, 0)) != .SUCCESS) return error.IoFailed;
    var off: usize = 0;
    while (off < data.len) {
        const r = linux.write(fd, data[off..].ptr, data.len - off);
        switch (linux.errno(r)) {
            .SUCCESS => off += r,
            .INTR => continue,
            else => |e| return mapErrno(e),
        }
    }
}

// ---- tests ----

const testing = std.testing;

fn z(buf: []u8, s: []const u8) [*:0]const u8 {
    return (std.fmt.bufPrintZ(buf, "{s}", .{s}) catch unreachable).ptr;
}

fn symlink(target: []const u8, at: []const u8) !void {
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    if (linux.errno(linux.symlink(z(&b1, target), z(&b2, at))) != .SUCCESS) return error.SymlinkFailed;
}

fn tmpDir(a: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const d = try std.fmt.allocPrint(a, "/tmp/pelican-c6-{s}-{d}-{d}", .{ tag, linux.getpid(), @import("loop.zig").nowMs() });
    try std.Io.Dir.cwd().createDirPath(testing.io, d);
    return d;
}

test "workspace read/write refuses symlink escapes, .. and absolute paths" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "ws");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const ws = try std.fs.path.join(a, &.{ root, "workspace" });
    const outside = try std.fs.path.join(a, &.{ root, "outside.txt" });
    try std.Io.Dir.cwd().createDirPath(io, ws);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = outside, .data = "secret" });
    try symlink("/etc/passwd", try std.fs.path.join(a, &.{ ws, "passwd" }));
    try symlink(outside, try std.fs.path.join(a, &.{ ws, "out" }));
    try symlink("/etc", try std.fs.path.join(a, &.{ ws, "etc" }));
    try symlink(root, try std.fs.path.join(a, &.{ ws, "up" }));

    // Reads through a symlink (file or dir component) are refused.
    for ([_][]const u8{ "passwd", "out", "etc/passwd", "up/outside.txt", "../outside.txt", "a/../../outside.txt", "/etc/passwd" }) |p| {
        const r = readIn(a, ws, p, 0, 4096);
        if (r != .fail) {
            std.debug.print("read of '{s}' was allowed: {s}\n", .{ p, r.ok.data[0..@min(r.ok.data.len, 40)] });
            return error.EscapeAllowed;
        }
    }
    // Writes through a symlink are refused and the target is unchanged.
    for ([_][]const u8{ "out", "up/outside.txt", "../outside.txt", "/tmp/x", "up/new.txt" }) |p| {
        const r = writeIn(a, ws, p, "pwned", false);
        if (r != .fail) {
            std.debug.print("write of '{s}' was allowed\n", .{p});
            return error.EscapeAllowed;
        }
        try testing.expect(writeIn(a, ws, p, "pwned", true) == .fail);
    }
    const after = try std.Io.Dir.cwd().readFileAlloc(io, outside, a, .limited(64));
    try testing.expectEqualStrings("secret", after);
    try testing.expect(std.Io.Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ root, "new.txt" }), .{}) == error.FileNotFound);

    // Normal files still work, including nested dirs created on write.
    try testing.expectEqual(@as(u64, 5), writeIn(a, ws, "sub/dir/f.bin", "hello", false).ok);
    try testing.expectEqual(@as(u64, 3), writeIn(a, ws, "sub/dir/f.bin", "\x00\xff!", true).ok);
    const r = readIn(a, ws, "sub/dir/f.bin", 4, 100).ok;
    try testing.expectEqualSlices(u8, "o\x00\xff!", r.data);
    try testing.expect(r.eof);
    try testing.expectEqual(@as(u64, 8), r.size);
    try testing.expectEqual(@as(u64, 2), writeIn(a, ws, "sub/dir/f.bin", "ok", false).ok);
    try testing.expectEqualSlices(u8, "ok", readIn(a, ws, "sub/dir/f.bin", 0, 100).ok.data);
    try testing.expectEqualStrings(protocol.code.not_found, readIn(a, ws, "missing", 0, 1).fail.code);
}

test "workspace read/write refuses FIFOs and directories without blocking" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const ws = try tmpDir(a, "fifo");
    defer std.Io.Dir.cwd().deleteTree(io, ws) catch {};
    var b: [512]u8 = undefined;
    const fifo = try std.fs.path.join(a, &.{ ws, "pipe" });
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(linux.AT.FDCWD, z(&b, fifo), linux.S.IFIFO | 0o600, 0)));
    try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ ws, "d" }));
    try testing.expect(readIn(a, ws, "pipe", 0, 10) == .fail);
    try testing.expect(writeIn(a, ws, "pipe", "x", true) == .fail);
    try testing.expect(readIn(a, ws, "d", 0, 10) == .fail);
    try testing.expect(writeIn(a, ws, "d", "x", false) == .fail);
}
