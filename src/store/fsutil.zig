//! Filesystem helpers for the store: atomic writes, directory fsync,
//! symlink-safe tree removal and du-style usage.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const linux = std.os.linux;

/// fsync a directory so a rename/create inside it is durable.
pub fn fsyncDir(dir: Dir) void {
    _ = linux.fsync(dir.handle);
}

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
    if (sync == .full) fsyncDir(dir);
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
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.PathEscape;
    for (name) |c| if (c == '/' or c == 0) return error.PathEscape;
}

/// Remove `parent/name` recursively without ever following a symlink out of
/// `parent`. `name` must be a single component and a real directory (not a
/// symlink); deleteTree itself opens subdirs with O_NOFOLLOW.
pub fn removeTreeSafe(io: Io, parent: Dir, name: []const u8) !void {
    try checkComponent(name);
    const st = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound => return,
        else => return e,
    };
    if (st.kind != .directory) return error.PathEscape;
    // Overlay workdirs can be mode 000; make dirs writable so unlink works
    // when not root.
    makeWritable(io, parent, name) catch {};
    try parent.deleteTree(io, name);
}

fn makeWritable(io: Io, parent: Dir, name: []const u8) !void {
    var d = try parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
    defer d.close(io);
    var w = try d.walk(std.heap.page_allocator);
    defer w.deinit();
    while (try w.next(io)) |e| {
        if (e.kind == .directory) {
            e.dir.setFilePermissions(io, e.basename, @enumFromInt(0o700), .{ .follow_symlinks = false }) catch {};
        }
    }
}

pub const Usage = struct {
    /// Allocated bytes (st_blocks * 512), like `du`.
    bytes: u64 = 0,
    files: u64 = 0,
};

/// du of `parent/name` (missing dir = 0). Symlinks are counted, never
/// followed; hard links are counted once.
pub fn du(io: Io, gpa: std.mem.Allocator, parent: Dir, name: []const u8) !Usage {
    var d = parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound => return .{},
        else => return e,
    };
    defer d.close(io);
    var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen.deinit(gpa);
    var u: Usage = .{};
    var w = try d.walk(gpa);
    defer w.deinit();
    while (try w.next(io)) |e| {
        var stx: linux.Statx = undefined;
        const rc = linux.statx(e.dir.handle, e.basename.ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .BLOCKS = true, .NLINK = true, .INO = true }, &stx);
        if (linux.errno(rc) != .SUCCESS) continue;
        if (stx.nlink > 1 and e.kind != .directory) {
            const gop = try seen.getOrPut(gpa, stx.ino);
            if (gop.found_existing) continue;
        }
        u.bytes += stx.blocks * 512;
        if (e.kind != .directory) u.files += 1;
    }
    return u;
}

test "atomicWrite replaces and cleanTmp sweeps" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try atomicWrite(io, tmp.dir, "a.json", "one");
    try atomicWrite(io, tmp.dir, "a.json", "two");
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("two", try tmp.dir.readFile(io, "a.json", &buf));
    const f = try tmp.dir.createFile(io, "b.json.tmp", .{});
    f.close(io);
    try std.testing.expectEqual(@as(u32, 1), try cleanTmp(io, tmp.dir));
}

test "removeTreeSafe refuses symlinks and bad names" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "victim/keep");
    try tmp.dir.createDirPath(io, "box");
    try tmp.dir.symLink(io, "../victim", "box/link", .{});
    try tmp.dir.symLink(io, "victim", "lnk", .{});
    try std.testing.expectError(error.PathEscape, removeTreeSafe(io, tmp.dir, "lnk"));
    try std.testing.expectError(error.PathEscape, removeTreeSafe(io, tmp.dir, ".."));
    try std.testing.expectError(error.PathEscape, removeTreeSafe(io, tmp.dir, "a/b"));
    try removeTreeSafe(io, tmp.dir, "box");
    _ = try tmp.dir.statFile(io, "victim/keep", .{});
}

test "du counts allocated bytes" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "w/sub");
    try tmp.dir.writeFile(io, .{ .sub_path = "w/sub/f", .data = "x" ** 10000 });
    const u = try du(io, std.testing.allocator, tmp.dir, "w");
    try std.testing.expect(u.bytes >= 10000);
    try std.testing.expectEqual(@as(u64, 1), u.files);
    try std.testing.expectEqual(@as(u64, 0), (try du(io, std.testing.allocator, tmp.dir, "nope")).bytes);
}
