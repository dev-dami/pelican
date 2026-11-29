//! Raw cgroupfs file access. Each cgroup file is read or written with one
//! syscall into a caller buffer: no allocation, errno kept precise
//! (EBUSY, EINVAL, ...), which matters for cgroup control files.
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
    Unexpected,
};

pub const max_path = 4096;

pub fn mapErrno(e: linux.E) Error {
    return switch (e) {
        .ACCES, .PERM, .ROFS => error.AccessDenied,
        .NOENT, .SRCH, .NOTDIR => error.NotFound,
        .BUSY, .AGAIN => error.Busy,
        .INVAL, .RANGE => error.InvalidArgument,
        .OPNOTSUPP, .NODEV => error.Unsupported,
        .NAMETOOLONG => error.NameTooLong,
        .NOSPC => error.NoSpace,
        else => error.Unexpected,
    };
}

/// "<dir>/<file>\0" into buf. file may be empty (dir only).
pub fn join(buf: *[max_path]u8, dir: []const u8, file: []const u8) Error![:0]const u8 {
    const need = dir.len + 1 + file.len + 1;
    if (need > buf.len) return error.NameTooLong;
    @memcpy(buf[0..dir.len], dir);
    var n = dir.len;
    if (file.len > 0) {
        buf[n] = '/';
        n += 1;
        @memcpy(buf[n..][0..file.len], file);
        n += file.len;
    }
    buf[n] = 0;
    return buf[0..n :0];
}

fn check(r: usize) Error!usize {
    const e = linux.errno(r);
    if (e != .SUCCESS) return mapErrno(e);
    return r;
}

pub fn openAt(dir: []const u8, file: []const u8, flags: linux.O) Error!i32 {
    var pb: [max_path]u8 = undefined;
    const p = try join(&pb, dir, file);
    var f = flags;
    f.CLOEXEC = true;
    const r = try check(linux.open(p.ptr, f, 0));
    return @intCast(r);
}

pub fn close(fd: i32) void {
    _ = linux.close(fd);
}

/// Read a whole small file into buf. Errors if it does not fit.
pub fn read(dir: []const u8, file: []const u8, buf: []u8) Error![]const u8 {
    const fd = try openAt(dir, file, .{ .ACCMODE = .RDONLY });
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

/// One write(2) of data. cgroup control files take a single write per value.
pub fn write(dir: []const u8, file: []const u8, data: []const u8) Error!void {
    const fd = try openAt(dir, file, .{ .ACCMODE = .WRONLY });
    defer close(fd);
    const r = try check(linux.write(fd, data.ptr, data.len));
    if (r != data.len) return error.Unexpected;
}

/// mkdir; true if created, false if it already existed.
pub fn mkdir(dir: []const u8) Error!bool {
    var pb: [max_path]u8 = undefined;
    const p = try join(&pb, dir, "");
    const r = linux.mkdir(p.ptr, 0o755);
    const e = linux.errno(r);
    if (e == .EXIST) return false;
    if (e != .SUCCESS) return mapErrno(e);
    return true;
}

pub fn rmdir(dir: []const u8) Error!void {
    var pb: [max_path]u8 = undefined;
    const p = try join(&pb, dir, "");
    _ = try check(linux.rmdir(p.ptr));
}

pub fn exists(dir: []const u8, file: []const u8) bool {
    var pb: [max_path]u8 = undefined;
    const p = join(&pb, dir, file) catch return false;
    return linux.errno(linux.access(p.ptr, linux.F_OK)) == .SUCCESS;
}

pub fn writable(dir: []const u8, file: []const u8) bool {
    var pb: [max_path]u8 = undefined;
    const p = join(&pb, dir, file) catch return false;
    return linux.errno(linux.access(p.ptr, linux.W_OK)) == .SUCCESS;
}

/// Calls f(ctx, name) for each subdirectory of dir.
pub fn eachSubdir(dir: []const u8, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8) Error!void) Error!void {
    const fd = try openAt(dir, "", .{ .ACCMODE = .RDONLY, .DIRECTORY = true });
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
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            try f(ctx, name);
        }
    }
}

pub fn sleepMs(ms: u32) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast(@as(u64, ms % 1000) * std.time.ns_per_ms) };
    _ = linux.nanosleep(&ts, null);
}

test "join builds a terminated path" {
    var b: [max_path]u8 = undefined;
    try std.testing.expectEqualStrings("/a/b/memory.max", try join(&b, "/a/b", "memory.max"));
    try std.testing.expectEqualStrings("/a/b", try join(&b, "/a/b", ""));
    const long = "x" ** max_path;
    try std.testing.expectError(error.NameTooLong, join(&b, long, "f"));
}

test "read missing file is NotFound" {
    var b: [64]u8 = undefined;
    try std.testing.expectError(error.NotFound, read("/nonexistent-pelican-c2", "x", &b));
}
