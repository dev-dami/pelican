//! Config file I/O through a trusted, pinned parent directory.
//!
//! `config set` / `config init` often run as root, so the path to the file
//! must not be something another user can redirect. `open` walks the path
//! from "/" one component at a time with O_DIRECTORY|O_NOFOLLOW and checks
//! every directory it passes:
//!   - a real directory, never a symlink;
//!   - owned by root, or by our euid when we are not root;
//!   - not group- or other-writable, unless sticky and root-owned (/tmp).
//! The file's own (final) directory is stricter: never group- or
//! other-writable, sticky or not. In a sticky dir another user could own a
//! previous config or a same-named entry and swap the temp file before the
//! rename; in a dir only the owner can write, the temp file is private.
//! The parent's fd is then pinned: lock, read, temp file and rename all use
//! *at() calls on it, so swapping a directory later changes nothing.
//! As root a symlinked config file is refused. Without root it is followed
//! (the target's own chain is checked the same way) so dotfile setups work.
//! Bind mounts on the path are followed like directories: only owner and
//! mode are checked.
//!
//! A replaced file keeps its owner and permission bits (set-id and sticky
//! bits dropped) and a short allowlist of xattrs: user.*, the POSIX access
//! ACL and the SELinux label. Others (security.capability, trusted.*) are
//! never replayed onto the new file.
const std = @import("std");
const linux = std.os.linux;

pub const Error = error{
    OutOfMemory,
    BadPath,
    SymlinkInPath,
    UntrustedDirectory,
    NotDirectory,
    SymlinkRefused,
    DanglingSymlink,
    TooManySymlinks,
    NotRegularFile,
    UntrustedFile,
    FileNotFound,
    LockUntrusted,
    Timeout,
    StreamTooLong,
    XattrCopyFailed,
    /// The new file replaced the old one, but the directory fsync failed:
    /// the change may not survive a crash. Distinct from a failed write.
    WrittenNotDurable,
    /// `writeExpect`: the live file no longer holds the expected bytes (an
    /// operator edited it meanwhile); nothing was replaced.
    Changed,
    SystemError,
};

/// Why the last call failed, for the user. Lives in the arena.
pub const Fail = struct { msg: []const u8 = "" };

const LOCK_EX = 2;
const LOCK_NB = 4;

/// How long `lock` waits for another config writer.
pub const lock_timeout_ms: u64 = 10_000;

/// Largest live file `writeExpect` re-reads to compare.
const max_expect: usize = 4 << 20;

fn errnoOf(r: usize) linux.E {
    return linux.errno(r);
}

fn fd(r: usize) i32 {
    return @intCast(r);
}

fn failf(arena: std.mem.Allocator, f: *Fail, e: Error, comptime fmt: []const u8, args: anytype) Error {
    f.msg = std.fmt.allocPrint(arena, fmt, args) catch return error.OutOfMemory;
    return e;
}

fn statFd(dirfd: i32, name: [*:0]const u8, flags: u32) ?linux.Statx {
    var sx: linux.Statx = undefined;
    const r = linux.statx(dirfd, name, flags, .{ .TYPE = true, .MODE = true, .NLINK = true, .UID = true, .GID = true }, &sx);
    return if (errnoOf(r) == .SUCCESS) sx else null;
}

fn isType(sx: linux.Statx, t: u16) bool {
    return sx.mode & linux.S.IFMT == t;
}

/// The trust rule for a directory on the path.
pub fn trustedDir(sx: linux.Statx, euid: u32) bool {
    if (sx.uid != 0 and sx.uid != euid) return false;
    if (sx.mode & 0o022 != 0) return sx.mode & linux.S.ISVTX != 0 and sx.uid == 0;
    return true;
}

pub const Target = struct {
    /// Pinned parent directory (O_RDONLY|O_DIRECTORY, fsync-able).
    dir: i32,
    /// Final component inside `dir`.
    name: [:0]const u8,
    /// Absolute path of the file, for messages.
    path: []const u8,
    lock_fd: i32 = -1,

    pub fn close(t: *Target) void {
        if (t.lock_fd >= 0) _ = linux.close(t.lock_fd);
        _ = linux.close(t.dir);
        t.lock_fd = -1;
    }

    /// Exclusive flock on `<name>.lock` in the pinned dir: created 0600 with
    /// O_NOFOLLOW, and it must be a regular file with one link, owned by us,
    /// with no group/other permission bits (flock works on a read-only fd,
    /// so a 0644 lock could be held by anyone). Waits up to `timeout_ms`.
    pub fn lock(t: *Target, arena: std.mem.Allocator, timeout_ms: u64, f: *Fail) Error!void {
        const lname = try std.fmt.allocPrintSentinel(arena, "{s}.lock", .{t.name}, 0);
        const r = linux.openat(t.dir, lname, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0o600);
        if (errnoOf(r) != .SUCCESS) return failf(arena, f, error.LockUntrusted, "{s}.lock: cannot open lock file: {s}", .{ t.path, @tagName(errnoOf(r)) });
        const lfd = fd(r);
        errdefer _ = linux.close(lfd);
        const sx = statFd(lfd, "", linux.AT.EMPTY_PATH) orelse return failf(arena, f, error.SystemError, "{s}.lock: cannot stat", .{t.path});
        if (!isType(sx, linux.S.IFREG) or sx.nlink != 1 or sx.uid != linux.geteuid() or sx.mode & 0o077 != 0)
            return failf(arena, f, error.LockUntrusted, "{s}.lock: refusing lock file that is not a private (0600) regular file owned by uid {d} (uid {d}, mode {o:0>4}, links {d}); remove it", .{ t.path, linux.geteuid(), sx.uid, sx.mode & 0o7777, sx.nlink });
        const deadline = nowMs() + timeout_ms;
        while (true) {
            const lr = linux.flock(lfd, LOCK_EX | LOCK_NB);
            switch (errnoOf(lr)) {
                .SUCCESS => break,
                .INTR => continue,
                .AGAIN => {
                    if (nowMs() >= deadline) return failf(arena, f, error.Timeout, "{s}.lock: timed out after {d} ms waiting for another config writer", .{ t.path, timeout_ms });
                    const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
                    _ = linux.nanosleep(&ts, null);
                },
                else => |e| return failf(arena, f, error.SystemError, "{s}.lock: flock: {s}", .{ t.path, @tagName(e) }),
            }
        }
        t.lock_fd = lfd;
    }

    /// True if the file exists (as anything).
    pub fn exists(t: *const Target) bool {
        return statFd(t.dir, t.name, linux.AT.SYMLINK_NOFOLLOW) != null;
    }

    /// Read the file (at most `max` bytes). Missing = null.
    pub fn read(t: *const Target, arena: std.mem.Allocator, max: usize, f: *Fail) Error!?[]u8 {
        return t.readImpl(arena, max, false, f);
    }

    /// `read`, and the file itself must be owned by our euid (root for the
    /// daemon) and not group/other-writable: what a privileged reader acts
    /// on must not be editable by anyone else.
    pub fn readTrusted(t: *const Target, arena: std.mem.Allocator, max: usize, f: *Fail) Error!?[]u8 {
        return t.readImpl(arena, max, true, f);
    }

    fn readImpl(t: *const Target, arena: std.mem.Allocator, max: usize, owned: bool, f: *Fail) Error!?[]u8 {
        const r = linux.openat(t.dir, t.name, .{ .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
        switch (errnoOf(r)) {
            .SUCCESS => {},
            .NOENT => return null,
            .LOOP => return failf(arena, f, error.SymlinkRefused, "{s} became a symlink; refusing to read it", .{t.path}),
            else => |e| return failf(arena, f, error.SystemError, "{s}: open: {s}", .{ t.path, @tagName(e) }),
        }
        const rfd = fd(r);
        defer _ = linux.close(rfd);
        const sx = statFd(rfd, "", linux.AT.EMPTY_PATH) orelse return failf(arena, f, error.SystemError, "{s}: cannot stat", .{t.path});
        if (!isType(sx, linux.S.IFREG)) return failf(arena, f, error.NotRegularFile, "{s} is not a regular file", .{t.path});
        if (owned and (sx.uid != linux.geteuid() or sx.mode & 0o022 != 0))
            return failf(arena, f, error.UntrustedFile, "{s} is not trusted (owner uid {d}, mode {o:0>4}): it must be owned by uid {d} and not group/other-writable", .{ t.path, sx.uid, sx.mode & 0o7777, linux.geteuid() });
        var out: std.ArrayList(u8) = .empty;
        var buf: [16384]u8 = undefined;
        while (true) {
            const n = linux.read(rfd, &buf, buf.len);
            switch (errnoOf(n)) {
                .SUCCESS => {},
                .INTR => continue,
                else => |e| return failf(arena, f, error.SystemError, "{s}: read: {s}", .{ t.path, @tagName(e) }),
            }
            if (n == 0) break;
            if (out.items.len + n > max) return failf(arena, f, error.StreamTooLong, "{s}: file is larger than {d} bytes", .{ t.path, max });
            try out.appendSlice(arena, buf[0..n]);
        }
        return out.items;
    }

    /// Replace the file atomically: random-named temp (O_EXCL|O_NOFOLLOW,
    /// 0600) in the pinned dir, write, give it the old file's owner, mode
    /// and xattrs (a new file: 0666 minus umask), fsync, renameat, fsync
    /// the dir. error.WrittenNotDurable means the rename happened.
    pub fn write(t: *const Target, arena: std.mem.Allocator, data: []const u8, f: *Fail) Error!void {
        return t.writeExpect(arena, data, null, f);
    }

    /// `write`, but only while the live file still holds `expect` (null:
    /// unconditionally): it is re-read right before the rename, and on a
    /// mismatch the temp file is dropped and error.Changed returned. For
    /// writers that do not hold the editor's attention (d5-migrate): an
    /// operator's concurrent edit is never overwritten. The window between
    /// that re-read and the rename is a few syscalls, and no lock stops an
    /// editor that does not take `lock`: a save landing in that window is
    /// replaced (the caller's backup holds the bytes it read). Only an
    /// explicit operator command (`pelican migrate --config`) uses this; the
    /// daemon never rewrites the config file by itself.
    pub fn writeExpect(t: *const Target, arena: std.mem.Allocator, data: []const u8, expect: ?[]const u8, f: *Fail) Error!void {
        var old_fd: i32 = -1;
        defer if (old_fd >= 0) {
            _ = linux.close(old_fd);
        };
        var old: ?linux.Statx = null;
        const orr = linux.openat(t.dir, t.name, .{ .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
        switch (errnoOf(orr)) {
            .SUCCESS => {
                old_fd = fd(orr);
                old = statFd(old_fd, "", linux.AT.EMPTY_PATH) orelse return failf(arena, f, error.SystemError, "{s}: cannot stat", .{t.path});
                if (!isType(old.?, linux.S.IFREG)) return failf(arena, f, error.NotRegularFile, "{s} is not a regular file", .{t.path});
            },
            .NOENT => {},
            .LOOP => return failf(arena, f, error.SymlinkRefused, "{s} became a symlink; refusing to replace it", .{t.path}),
            else => |e| return failf(arena, f, error.SystemError, "{s}: open: {s}", .{ t.path, @tagName(e) }),
        }

        var rnd: [8]u8 = undefined;
        if (errnoOf(linux.getrandom(&rnd, rnd.len, 0)) != .SUCCESS) return failf(arena, f, error.SystemError, "getrandom failed", .{});
        const tmp = try std.fmt.allocPrintSentinel(arena, "{s}.tmp.{x}", .{ t.name, rnd }, 0);
        const tr = linux.openat(t.dir, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        if (errnoOf(tr) != .SUCCESS) return failf(arena, f, error.SystemError, "{s}: cannot create temp file: {s}", .{ t.path, @tagName(errnoOf(tr)) });
        const tfd = fd(tr);
        var renamed = false;
        defer if (!renamed) {
            _ = linux.unlinkat(t.dir, tmp, 0);
        };
        {
            defer _ = linux.close(tfd);
            var off: usize = 0;
            while (off < data.len) {
                const n = linux.write(tfd, data[off..].ptr, data.len - off);
                switch (errnoOf(n)) {
                    .SUCCESS => off += n,
                    .INTR => {},
                    else => |e| return failf(arena, f, error.SystemError, "{s}: write: {s}", .{ t.path, @tagName(e) }),
                }
            }
            if (old) |o| {
                if (linux.geteuid() == 0) {
                    const cr = linux.fchown(tfd, o.uid, o.gid);
                    if (errnoOf(cr) != .SUCCESS) return failf(arena, f, error.SystemError, "{s}: fchown: {s}", .{ t.path, @tagName(errnoOf(cr)) });
                } else if (o.gid != linux.getegid()) {
                    // Not root: keep the group where we may (a group we are
                    // in); otherwise the new file has our primary group.
                    _ = linux.fchown(tfd, std.math.maxInt(u32), o.gid);
                }
                // Permission bits only: a config file never needs set-id or
                // sticky, and a privileged rewrite must not restore them.
                if (errnoOf(linux.fchmod(tfd, o.mode & 0o777)) != .SUCCESS) return failf(arena, f, error.SystemError, "{s}: fchmod failed", .{t.path});
                // ACLs last: the ACL xattr then matches the copied mode.
                try copyXattrsWith(SysXattr, arena, old_fd, tfd, t.path, f);
            } else {
                const mask: u32 = @truncate(linux.syscall1(.umask, 0o022));
                _ = linux.syscall1(.umask, mask);
                if (errnoOf(linux.fchmod(tfd, 0o666 & ~mask)) != .SUCCESS) return failf(arena, f, error.SystemError, "{s}: fchmod failed", .{t.path});
            }
            if (errnoOf(linux.fsync(tfd)) != .SUCCESS) return failf(arena, f, error.SystemError, "{s}: fsync of new file failed", .{t.path});
        }
        if (expect) |want| {
            var rf: Fail = .{};
            const live = t.readImpl(arena, max_expect, false, &rf) catch null;
            const same = if (live) |l| std.mem.eql(u8, l, want) else false;
            if (!same) return failf(arena, f, error.Changed, "{s} changed while it was being rewritten (edited by someone else?); left as it is now", .{t.path});
        }
        const rr = linux.renameat(t.dir, tmp, t.dir, t.name);
        if (errnoOf(rr) != .SUCCESS) return failf(arena, f, error.SystemError, "{s}: rename: {s}", .{ t.path, @tagName(errnoOf(rr)) });
        renamed = true;
        const sr = linux.fsync(t.dir);
        if (errnoOf(sr) != .SUCCESS) return failf(arena, f, error.WrittenNotDurable, "{s}: written but not durable: directory fsync failed: {s}", .{ t.path, @tagName(errnoOf(sr)) });
    }
};

fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

/// Linux caps both a name list and one value at 64 KiB (XATTR_LIST_MAX,
/// XATTR_SIZE_MAX). One call into a buffer that size cannot race a
/// concurrent size change the way a size probe followed by a read can.
pub const xattr_buf_len: usize = 65536;

/// The xattrs a rewrite carries over. Everything else (security.capability,
/// security.ima/evm, trusted.*, system.posix_acl_default) is dropped.
pub fn xattrPreserved(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "user.") or
        std.mem.eql(u8, name, "system.posix_acl_access") or
        std.mem.eql(u8, name, "security.selinux");
}

/// The real syscalls behind copyXattrsWith (tests pass a fake).
pub const SysXattr = struct {
    pub fn list(fd_: i32, buf: []u8) usize {
        return linux.flistxattr(fd_, buf.ptr, buf.len);
    }
    pub fn get(fd_: i32, name: [*:0]const u8, buf: []u8) usize {
        return linux.fgetxattr(fd_, name, buf.ptr, buf.len);
    }
    pub fn set(fd_: i32, name: [*:0]const u8, val: []const u8) usize {
        return linux.fsetxattr(fd_, name, val.ptr, val.len, 0);
    }
};

/// Copy the preserved xattrs of `from` to `to`. Each list/get is one call
/// into a fixed `xattr_buf_len` buffer, and a returned length larger than
/// the buffer is refused, so fsetxattr never reads past what was filled.
pub fn copyXattrsWith(comptime Ops: type, arena: std.mem.Allocator, from: i32, to: i32, path: []const u8, f: *Fail) Error!void {
    const list = try arena.alloc(u8, xattr_buf_len);
    const got = Ops.list(from, list);
    switch (errnoOf(got)) {
        .SUCCESS => {},
        .OPNOTSUPP => return,
        else => |e| return failf(arena, f, error.XattrCopyFailed, "{s}: listxattr: {s}", .{ path, @tagName(e) }),
    }
    if (got > list.len) return failf(arena, f, error.XattrCopyFailed, "{s}: listxattr returned {d} bytes for a {d}-byte buffer", .{ path, got, list.len });
    if (got == 0) return;
    const val = try arena.alloc(u8, xattr_buf_len);
    var it = std.mem.splitScalar(u8, list[0..got], 0);
    while (it.next()) |name| {
        if (name.len == 0 or !xattrPreserved(name)) continue;
        const nz = try arena.dupeZ(u8, name);
        const vg = Ops.get(from, nz, val);
        switch (errnoOf(vg)) {
            .SUCCESS => {},
            .NODATA => continue, // removed since the list call
            else => |e| return failf(arena, f, error.XattrCopyFailed, "{s}: getxattr {s}: {s}", .{ path, name, @tagName(e) }),
        }
        if (vg > val.len) return failf(arena, f, error.XattrCopyFailed, "{s}: getxattr {s} returned {d} bytes for a {d}-byte buffer", .{ path, name, vg, val.len });
        const sr = Ops.set(to, nz, val[0..vg]);
        if (errnoOf(sr) != .SUCCESS) return failf(arena, f, error.XattrCopyFailed, "{s}: cannot copy xattr {s} to the new file: {s}", .{ path, name, @tagName(errnoOf(sr)) });
    }
}

/// Resolve `path` (relative = against the cwd) to a pinned parent dir and
/// final name, checking every directory on the way. `create_dirs` makes
/// missing directories (0755 minus umask), each checked like the rest.
pub fn open(arena: std.mem.Allocator, path: []const u8, create_dirs: bool, f: *Fail) Error!Target {
    return openDepth(arena, path, create_dirs, f, 0);
}

fn openDepth(arena: std.mem.Allocator, path: []const u8, create_dirs: bool, f: *Fail, depth: u8) Error!Target {
    if (path.len == 0) return failf(arena, f, error.BadPath, "empty path", .{});
    const abs = if (path[0] == '/') path else blk: {
        var cb: [4096]u8 = undefined;
        const r = linux.getcwd(&cb, cb.len);
        if (errnoOf(r) != .SUCCESS) return failf(arena, f, error.SystemError, "cannot get the current directory", .{});
        const cwd = std.mem.sliceTo(&cb, 0);
        break :blk try std.fs.path.join(arena, &.{ cwd, path });
    };
    const base = std.fs.path.basename(abs);
    if (base.len == 0 or std.mem.eql(u8, base, ".") or std.mem.eql(u8, base, "..") or abs[abs.len - 1] == '/')
        return failf(arena, f, error.BadPath, "{s}: not a file path", .{path});
    const dirpath = std.fs.path.dirname(abs) orelse "/";
    const euid = linux.geteuid();

    const rr = linux.openat(linux.AT.FDCWD, "/", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (errnoOf(rr) != .SUCCESS) return failf(arena, f, error.SystemError, "cannot open /: {s}", .{@tagName(errnoOf(rr))});
    var cur = fd(rr);
    errdefer _ = linux.close(cur);
    try checkDir(arena, cur, "/", euid, f);
    var it = std.mem.tokenizeScalar(u8, dirpath, '/');
    while (it.next()) |comp| {
        if (std.mem.eql(u8, comp, ".")) continue;
        const shown = abs[0 .. it.index];
        const cz = try arena.dupeZ(u8, comp);
        var r = linux.openat(cur, cz, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (errnoOf(r) == .NOENT and create_dirs) {
            const mr = linux.mkdirat(cur, cz, 0o755);
            if (errnoOf(mr) != .SUCCESS and errnoOf(mr) != .EXIST) return failf(arena, f, error.SystemError, "{s}: mkdir: {s}", .{ shown, @tagName(errnoOf(mr)) });
            r = linux.openat(cur, cz, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        }
        switch (errnoOf(r)) {
            .SUCCESS => {},
            .NOENT => return failf(arena, f, error.FileNotFound, "{s}: no such directory", .{shown}),
            .LOOP, .NOTDIR => {
                const sx = statFd(cur, cz, linux.AT.SYMLINK_NOFOLLOW);
                if (sx != null and isType(sx.?, linux.S.IFLNK))
                    return failf(arena, f, error.SymlinkInPath, "{s} is a symlink; config writes need a path of real directories (use the resolved path)", .{shown});
                return failf(arena, f, error.NotDirectory, "{s} is not a directory", .{shown});
            },
            else => |e| return failf(arena, f, error.SystemError, "{s}: open: {s}", .{ shown, @tagName(e) }),
        }
        _ = linux.close(cur);
        cur = fd(r);
        try checkDir(arena, cur, shown, euid, f);
    }

    try checkFinalDir(arena, cur, dirpath, f);
    const name = try arena.dupeZ(u8, base);
    if (statFd(cur, name, linux.AT.SYMLINK_NOFOLLOW)) |sx| if (isType(sx, linux.S.IFLNK)) {
        if (euid == 0)
            return failf(arena, f, error.SymlinkRefused, "{s} is a symlink; as root pelican will not read or write a config through a symlink (point --config at the real file)", .{abs});
        if (sx.uid != euid and sx.uid != 0)
            return failf(arena, f, error.SymlinkRefused, "{s} is a symlink owned by uid {d}; refusing to follow it", .{ abs, sx.uid });
        if (depth >= 8) return failf(arena, f, error.TooManySymlinks, "{s}: too many levels of symlinks", .{abs});
        var lb: [4096]u8 = undefined;
        const lr = linux.readlinkat(cur, name, &lb, lb.len);
        if (errnoOf(lr) != .SUCCESS or lr == lb.len) return failf(arena, f, error.SystemError, "{s}: readlink failed", .{abs});
        const dest = lb[0..lr];
        const next = if (dest.len > 0 and dest[0] == '/') try arena.dupe(u8, dest) else try std.fs.path.join(arena, &.{ dirpath, dest });
        _ = linux.close(cur);
        var t = openDepth(arena, next, false, f, depth + 1) catch |e| return if (e == error.FileNotFound)
            failf(arena, f, error.DanglingSymlink, "{s} is a dangling symlink (to {s})", .{ abs, dest })
        else
            e;
        if (!t.exists()) {
            t.close();
            return failf(arena, f, error.DanglingSymlink, "{s} is a dangling symlink (to {s})", .{ abs, dest });
        }
        return t;
    };
    return .{ .dir = cur, .name = name, .path = abs };
}

/// The file's own directory: already trusted by checkDir, and also not
/// group/other-writable even when sticky, so nobody else can create, own or
/// swap entries next to the config (its temp file, its lock).
fn checkFinalDir(arena: std.mem.Allocator, dfd: i32, shown: []const u8, f: *Fail) Error!void {
    const sx = statFd(dfd, "", linux.AT.EMPTY_PATH) orelse return failf(arena, f, error.SystemError, "{s}: cannot stat", .{shown});
    if (sx.mode & 0o022 != 0)
        return failf(arena, f, error.UntrustedDirectory, "{s} is writable by others (mode {o:0>4}): the directory that holds a config file must not be group/other-writable, even if sticky; keep it in a directory only its owner can write", .{ shown, sx.mode & 0o7777 });
}

fn checkDir(arena: std.mem.Allocator, dfd: i32, shown: []const u8, euid: u32, f: *Fail) Error!void {
    const sx = statFd(dfd, "", linux.AT.EMPTY_PATH) orelse return failf(arena, f, error.SystemError, "{s}: cannot stat", .{shown});
    if (!trustedDir(sx, euid)) {
        const who: []const u8 = if (euid == 0) "root" else "root or you";
        return failf(arena, f, error.UntrustedDirectory, "{s} is not trusted (owner uid {d}, mode {o:0>4}): every directory on a config path must be owned by {s} and not group/other-writable (unless sticky and root-owned)", .{ shown, sx.uid, sx.mode & 0o7777, who });
    }
}
