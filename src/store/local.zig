//! local: the default StorageBackend (card p6-store), a directory under the
//! data dir (`<data_dir>/store/`). A key is a path below it; a put writes
//! a temp file beside the target, fsyncs it and renames it in (all or
//! nothing), then fsyncs the dir. Every path component is opened with
//! O_NOFOLLOW from the store's own dir fd.
const std = @import("std");
const linux = std.os.linux;
const snap = @import("snapshot.zig");

pub const Error = error{ OutOfMemory, NotFound, IoFailed, NoSpaceLeft, AccessDenied, BadKey, TooLarge, Canceled };

pub const Stat = struct { size: u64 };
pub const Item = struct { key: []const u8, size: u64 };
pub const Page = struct { items: []const Item, next: ?[]const u8 };

fn ok(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}

fn mapErr(e: anyerror) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotFound => error.NotFound,
        error.NoSpaceLeft => error.NoSpaceLeft,
        error.AccessDenied => error.AccessDenied,
        else => error.IoFailed,
    };
}

pub const Local = struct {
    gpa: std.mem.Allocator,
    root: i32,
    /// Set by another thread to stop a put/get between chunks (Canceled).
    cancel: ?*const std.atomic.Value(bool) = null,

    /// `root`: the store dir (an open dir fd, owned by the Local from now on).
    pub fn init(gpa: std.mem.Allocator, root: i32) Local {
        return .{ .gpa = gpa, .root = root };
    }

    /// A copy with its own dup of the store dir fd.
    pub fn clone(l: *const Local, gpa: std.mem.Allocator) Error!Local {
        const r = linux.fcntl(l.root, linux.F.DUPFD_CLOEXEC, 0);
        if (!ok(r)) return error.IoFailed;
        return .{ .gpa = gpa, .root = @intCast(r) };
    }

    fn canceled(l: *const Local) bool {
        const c = l.cancel orelse return false;
        return c.load(.acquire);
    }

    pub fn deinit(l: *Local) void {
        snap.closeFd(l.root);
        l.root = -1;
    }

    /// The parent dir of `key` (created when `make`) and the leaf name.
    fn parent(l: *Local, key: []const u8, make: bool, leaf_buf: []u8) Error!struct { fd: i32, leaf: [:0]const u8 } {
        var fd = l.root;
        var rest = key;
        errdefer if (fd != l.root) snap.closeFd(fd);
        while (std.mem.indexOfScalar(u8, rest, '/')) |i| {
            var cb: [256]u8 = undefined;
            const comp = std.fmt.bufPrintZ(&cb, "{s}", .{rest[0..i]}) catch return error.BadKey;
            var created = false;
            if (make) {
                const mk = linux.mkdirat(fd, comp.ptr, 0o700);
                created = ok(mk);
                if (!created and linux.errno(mk) != .EXIST) return mapErr(snap.errOf(mk));
            }
            const nfd = snap.openDir(fd, comp.ptr) catch |e| return mapErr(e);
            // A dir made here is durable only with its own fsync and its
            // parent's (r215): a crash after the put must not lose the path.
            if (created and (!ok(snap.fsyncDir(nfd)) or !ok(snap.fsyncDir(fd)))) {
                snap.closeFd(nfd);
                return error.IoFailed;
            }
            if (fd != l.root) snap.closeFd(fd);
            fd = nfd;
            rest = rest[i + 1 ..];
        }
        const leaf = std.fmt.bufPrintZ(leaf_buf, "{s}", .{rest}) catch return error.BadKey;
        return .{ .fd = fd, .leaf = leaf };
    }

    pub fn put(l: *Local, key: []const u8, fd: i32, size: u64) Error!void {
        var lb: [256]u8 = undefined;
        const p = try l.parent(key, true, &lb);
        defer if (p.fd != l.root) snap.closeFd(p.fd);
        var rnd: [8]u8 = undefined;
        _ = linux.getrandom(&rnd, rnd.len, 0);
        var tb: [300]u8 = undefined;
        const tmp = std.fmt.bufPrintZ(&tb, ".{s}.tmp-{x}", .{ p.leaf, std.mem.readInt(u64, &rnd, .little) }) catch return error.BadKey;
        const r = linux.openat(p.fd, tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        if (!ok(r)) return mapErr(snap.errOf(r));
        const out: i32 = @intCast(r);
        var done = false;
        defer {
            snap.closeFd(out);
            if (!done) _ = linux.unlinkat(p.fd, tmp.ptr, 0);
        }
        var buf: [128 * 1024]u8 = undefined;
        var off: u64 = 0;
        while (off < size) {
            const want: usize = @intCast(@min(size - off, buf.len));
            const n = linux.pread(fd, &buf, want, @intCast(off));
            if (linux.errno(n) == .INTR) continue;
            if (!ok(n) or n == 0) return error.IoFailed;
            if (l.canceled()) return error.Canceled;
            var w: usize = 0;
            while (w < n) {
                const k = linux.write(out, buf[w..].ptr, n - w);
                if (linux.errno(k) == .INTR) continue;
                if (!ok(k)) return mapErr(snap.errOf(k));
                w += k;
            }
            off += n;
        }
        if (!ok(linux.fsync(out))) return error.IoFailed;
        if (!ok(linux.renameat(p.fd, tmp.ptr, p.fd, p.leaf.ptr))) return error.IoFailed;
        done = true;
        // The rename is durable only with its dir (review r211): a failed
        // dir fsync fails the put, so an offload never frees the trees.
        if (!ok(snap.fsyncDir(p.fd))) return error.IoFailed;
    }

    /// At most `max` bytes (more: TooLarge).
    pub fn get(l: *Local, key: []const u8, fd: i32, max: u64) Error!u64 {
        var lb: [256]u8 = undefined;
        const p = try l.parent(key, false, &lb);
        defer if (p.fd != l.root) snap.closeFd(p.fd);
        const r = linux.openat(p.fd, p.leaf.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (!ok(r)) return mapErr(snap.errOf(r));
        const in: i32 = @intCast(r);
        defer snap.closeFd(in);
        var buf: [128 * 1024]u8 = undefined;
        var total: u64 = 0;
        while (true) {
            const n = linux.read(in, &buf, buf.len);
            if (linux.errno(n) == .INTR) continue;
            if (!ok(n)) return error.IoFailed;
            if (n == 0) break;
            if (l.canceled()) return error.Canceled;
            if (total +| n > max) return error.TooLarge;
            var w: usize = 0;
            while (w < n) {
                const k = linux.write(fd, buf[w..].ptr, n - w);
                if (linux.errno(k) == .INTR) continue;
                if (!ok(k)) return mapErr(snap.errOf(k));
                w += k;
            }
            total += n;
        }
        return total;
    }

    pub fn stat(l: *Local, key: []const u8) Error!?Stat {
        var lb: [256]u8 = undefined;
        const p = l.parent(key, false, &lb) catch |e| return if (e == error.NotFound) null else e;
        defer if (p.fd != l.root) snap.closeFd(p.fd);
        var stx: linux.Statx = undefined;
        const r = linux.statx(p.fd, p.leaf.ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .SIZE = true }, &stx);
        if (linux.errno(r) == .NOENT) return null;
        if (!ok(r)) return error.IoFailed;
        if (!linux.S.ISREG(stx.mode)) return null;
        return .{ .size = stx.size };
    }

    pub fn delete(l: *Local, key: []const u8) Error!void {
        var lb: [256]u8 = undefined;
        const p = l.parent(key, false, &lb) catch |e| return if (e == error.NotFound) {} else e;
        defer if (p.fd != l.root) snap.closeFd(p.fd);
        const r = linux.unlinkat(p.fd, p.leaf.ptr, 0);
        if (!ok(r) and linux.errno(r) != .NOENT) return error.IoFailed;
        _ = linux.fsync(p.fd);
    }

    /// Keys under `prefix`, sorted, 1000 per page; the cursor is the last key of the previous page.
    pub fn list(l: *Local, a: std.mem.Allocator, prefix: []const u8, cursor: ?[]const u8) Error!Page {
        var all: std.ArrayList(Item) = .empty;
        // Walk from the deepest existing dir the prefix names.
        const cut = if (std.mem.lastIndexOfScalar(u8, prefix, '/')) |i| prefix[0..i] else "";
        var start = l.root;
        if (cut.len > 0) {
            var lb: [256]u8 = undefined;
            const withleaf = try std.fmt.allocPrint(a, "{s}/x", .{cut});
            const p = l.parent(withleaf, false, &lb) catch |e| return if (e == error.NotFound) Page{ .items = &.{}, .next = null } else e;
            start = p.fd;
        }
        defer if (start != l.root) snap.closeFd(start);
        try l.walk(a, start, cut, prefix, &all, 0);
        std.mem.sort(Item, all.items, {}, struct {
            fn lt(_: void, x: Item, y: Item) bool {
                return std.mem.lessThan(u8, x.key, y.key);
            }
        }.lt);
        var from: usize = 0;
        if (cursor) |c| {
            while (from < all.items.len and !std.mem.lessThan(u8, c, all.items[from].key)) from += 1;
        }
        const to = @min(all.items.len, from + 1000);
        const items = all.items[from..to];
        return .{ .items = items, .next = if (to < all.items.len) items[items.len - 1].key else null };
    }

    fn walk(l: *Local, a: std.mem.Allocator, dir: i32, rel: []const u8, prefix: []const u8, out: *std.ArrayList(Item), depth: u32) Error!void {
        if (depth > 16 or out.items.len > 1_000_000) return;
        var buf: [8192]u8 = undefined;
        var it: snap.DirIter = .{ .fd = dir, .buf = &buf };
        while (it.next() catch return error.IoFailed) |name| {
            if (name[0] == '.') continue; // temp files
            const key = if (rel.len == 0) try a.dupe(u8, name) else try std.fmt.allocPrint(a, "{s}/{s}", .{ rel, name });
            var stx: linux.Statx = undefined;
            if (!ok(linux.statx(dir, name.ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .SIZE = true }, &stx))) continue;
            if (linux.S.ISDIR(stx.mode)) {
                const sub = snap.openDir(dir, name.ptr) catch continue;
                defer snap.closeFd(sub);
                try l.walk(a, sub, key, prefix, out, depth + 1);
            } else if (linux.S.ISREG(stx.mode) and std.mem.startsWith(u8, key, prefix)) {
                try out.append(a, .{ .key = key, .size = stx.size });
            }
        }
    }
};

test "local backend: put/get/stat/list/delete" {
    const t = std.testing;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    var pb: [96]u8 = undefined;
    const dir = try std.fmt.bufPrintZ(&pb, "/tmp/pelican-local-{x}", .{std.mem.readInt(u64, &rnd, .little)});
    try t.expect(ok(linux.mkdirat(linux.AT.FDCWD, dir, 0o700)));
    const root = try snap.openDir(linux.AT.FDCWD, dir.ptr);
    var l = Local.init(t.allocator, root);
    defer {
        snap.clearTree(t.allocator, l.root) catch {};
        l.deinit();
        _ = linux.unlinkat(linux.AT.FDCWD, dir, linux.AT.REMOVEDIR);
    }
    const src_r = linux.memfd_create("src", 0);
    const src: i32 = @intCast(src_r);
    defer snap.closeFd(src);
    _ = linux.write(src, "payload!", 8);
    try l.put("instances/a/checkpoints/c1.tar.zst", src, 8);
    try l.put("instances/a/workspace.tar.zst", src, 4);
    try t.expectEqual(@as(u64, 8), (try l.stat("instances/a/checkpoints/c1.tar.zst")).?.size);
    try t.expect((try l.stat("instances/b/workspace.tar.zst")) == null);
    const dst: i32 = @intCast(linux.memfd_create("dst", 0));
    defer snap.closeFd(dst);
    try t.expectEqual(@as(u64, 8), try l.get("instances/a/checkpoints/c1.tar.zst", dst, 1 << 20));
    try t.expectError(error.TooLarge, l.get("instances/a/checkpoints/c1.tar.zst", dst, 7));
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const pg = try l.list(ar.allocator(), "instances/a/", null);
    try t.expectEqual(@as(usize, 2), pg.items.len);
    try t.expectEqualStrings("instances/a/checkpoints/c1.tar.zst", pg.items[0].key);
    try l.delete("instances/a/workspace.tar.zst");
    try l.delete("instances/a/workspace.tar.zst");
    try t.expect((try l.stat("instances/a/workspace.tar.zst")) == null);
    try t.expectError(error.NotFound, l.get("instances/zz/workspace.tar.zst", dst, 1 << 20));
}

test "local backend r211: a failed dir fsync fails the put; cancel stops it; clone owns its fd" {
    const t = std.testing;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    var pb: [96]u8 = undefined;
    const dir = try std.fmt.bufPrintZ(&pb, "/tmp/pelican-local-r211-{x}", .{std.mem.readInt(u64, &rnd, .little)});
    try t.expect(ok(linux.mkdirat(linux.AT.FDCWD, dir, 0o700)));
    const root = try snap.openDir(linux.AT.FDCWD, dir.ptr);
    var l = Local.init(t.allocator, root);
    defer {
        snap.clearTree(t.allocator, l.root) catch {};
        l.deinit();
        _ = linux.unlinkat(linux.AT.FDCWD, dir, linux.AT.REMOVEDIR);
    }
    const src: i32 = @intCast(linux.memfd_create("src", 0));
    defer snap.closeFd(src);
    _ = linux.write(src, "payload!", 8);
    snap.test_fail_dir_fsync = true;
    const r = l.put("instances/a/workspace.tar.zst", src, 8);
    snap.test_fail_dir_fsync = false;
    try t.expectError(error.IoFailed, r);
    // writeAtomic: the same rule.
    snap.test_fail_dir_fsync = true;
    const w = snap.writeAtomic(l.root, "marker.json", "{}", 0o600);
    snap.test_fail_dir_fsync = false;
    try t.expectError(error.IoFailed, w);
    // Canceled between chunks.
    var c: std.atomic.Value(bool) = .init(true);
    l.cancel = &c;
    try t.expectError(error.Canceled, l.put("instances/a/x.tar.zst", src, 8));
    l.cancel = null;
    // A clone works after the original's fd is gone.
    var cl = try l.clone(t.allocator);
    defer cl.deinit();
    try cl.put("instances/a/y.tar.zst", src, 8);
    try t.expectEqual(@as(u64, 8), (try cl.stat("instances/a/y.tar.zst")).?.size);
}

test "local backend r215: every dir a put creates is fsynced with its parent" {
    const t = std.testing;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    var pb: [96]u8 = undefined;
    const dir = try std.fmt.bufPrintZ(&pb, "/tmp/pelican-local-r215-{x}", .{std.mem.readInt(u64, &rnd, .little)});
    try t.expect(ok(linux.mkdirat(linux.AT.FDCWD, dir, 0o700)));
    const root = try snap.openDir(linux.AT.FDCWD, dir.ptr);
    var l = Local.init(t.allocator, root);
    defer {
        snap.clearTree(t.allocator, l.root) catch {};
        l.deinit();
        _ = linux.unlinkat(linux.AT.FDCWD, dir, linux.AT.REMOVEDIR);
    }
    const src: i32 = @intCast(linux.memfd_create("src", 0));
    defer snap.closeFd(src);
    _ = linux.write(src, "payload!", 8);
    // Three new dirs: each fsynced, each parent fsynced, plus the leaf dir.
    snap.test_dir_fsyncs = 0;
    try l.put("a/b/c/obj", src, 8);
    try t.expectEqual(@as(u32, 7), snap.test_dir_fsyncs);
    // Existing path: only the leaf dir.
    snap.test_dir_fsyncs = 0;
    try l.put("a/b/c/obj2", src, 8);
    try t.expectEqual(@as(u32, 1), snap.test_dir_fsyncs);
    // One new dir under an existing one: its fsync, its parent's, the leaf.
    snap.test_dir_fsyncs = 0;
    try l.put("a/b/d/obj", src, 8);
    try t.expectEqual(@as(u32, 3), snap.test_dir_fsyncs);
    // A failed fsync of a created dir fails the put (no object lands).
    snap.test_fail_dir_fsync = true;
    const r = l.put("x/y/obj", src, 8);
    snap.test_fail_dir_fsync = false;
    try t.expectError(error.IoFailed, r);
    try t.expect((try l.stat("x/y/obj")) == null);
}
