//! Small libc-free helpers: environment, argv, whole-file read, atomic write.
const std = @import("std");
const linux = std.os.linux;
const Allocator = std.mem.Allocator;

pub const Error = error{ FileRead, FileWrite, FileTooLarge, OutOfMemory };

/// Whole file, or null when it does not exist.
pub fn readFile(gpa: Allocator, path: []const u8, max: usize) Error!?[]u8 {
    const pz = try gpa.dupeZ(u8, path);
    defer gpa.free(pz);
    const r = linux.open(pz.ptr, .{ .CLOEXEC = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return null,
        else => return error.FileRead,
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    var chunk: [8192]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &chunk, chunk.len);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.FileRead,
        }
        if (n == 0) break;
        if (list.items.len + n > max) return error.FileTooLarge;
        try list.appendSlice(gpa, chunk[0..n]);
    }
    return try list.toOwnedSlice(gpa);
}

/// tmp file + fsync + rename: readers see the old or the new file, never half.
pub fn writeFileAtomic(gpa: Allocator, path: []const u8, data: []const u8) Error!void {
    const tmp = try std.fmt.allocPrintSentinel(gpa, "{s}.tmp", .{path}, 0);
    defer gpa.free(tmp);
    const dst = try gpa.dupeZ(u8, path);
    defer gpa.free(dst);
    const r = linux.open(tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(r) != .SUCCESS) return error.FileWrite;
    const fd: i32 = @intCast(r);
    var closed = false;
    defer if (!closed) {
        _ = linux.close(fd);
    };
    var off: usize = 0;
    while (off < data.len) {
        const n = linux.write(fd, data.ptr + off, data.len - off);
        switch (linux.errno(n)) {
            .SUCCESS => off += n,
            .INTR => continue,
            else => return error.FileWrite,
        }
    }
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.FileWrite;
    _ = linux.close(fd);
    closed = true;
    if (linux.errno(linux.rename(tmp.ptr, dst.ptr)) != .SUCCESS) return error.FileWrite;
}

/// Value of an environment variable (copied), read from /proc/self/environ.
pub fn getenv(gpa: Allocator, key: []const u8) Error!?[]u8 {
    const blob = (try readFile(gpa, "/proc/self/environ", 4 * 1024 * 1024)) orelse return null;
    defer gpa.free(blob);
    var it = std.mem.splitScalar(u8, blob, 0);
    while (it.next()) |kv| {
        if (kv.len > key.len and kv[key.len] == '=' and std.mem.eql(u8, kv[0..key.len], key))
            return try gpa.dupe(u8, kv[key.len + 1 ..]);
    }
    return null;
}

/// argv[1..] from /proc/self/cmdline.
pub fn args(gpa: Allocator) Error![]const []const u8 {
    const blob = (try readFile(gpa, "/proc/self/cmdline", 1024 * 1024)) orelse return &.{};
    var list: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, blob, 0);
    _ = it.next();
    while (it.next()) |a| if (a.len > 0 or it.peek() != null) try list.append(gpa, a);
    return try list.toOwnedSlice(gpa);
}

/// API key: env var first, then the first line of `file_path`.
pub fn loadKey(gpa: Allocator, env_name: []const u8, file_path: ?[]const u8) Error![]const u8 {
    if (try getenv(gpa, env_name)) |k| if (k.len > 0) return k;
    if (file_path) |p| if (try readFile(gpa, p, 4096)) |raw| {
        defer gpa.free(raw);
        const line = std.mem.trim(u8, raw[0 .. std.mem.indexOfScalar(u8, raw, '\n') orelse raw.len], " \t\r");
        if (line.len > 0) return try gpa.dupe(u8, line);
    };
    return error.FileRead;
}
