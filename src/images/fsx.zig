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
    /// An offset or size outside what the syscall can take.
    OutOfRange,
    /// A copy went past its byte or entry limit.
    LimitExceeded,
    /// A path component is not root-owned, or is group/other-writable,
    /// where a privileged build requires a trusted chain.
    Untrusted,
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
    uid: u32 = 0,
    nlink: u32 = 1,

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
    _ = try check(linux.statx(dir, name, flags, .{ .TYPE = true, .MODE = true, .SIZE = true, .BLOCKS = true, .INO = true, .UID = true, .NLINK = true }, &sx));
    return .{ .mode = sx.mode, .size = sx.size, .blocks = sx.blocks, .ino = sx.ino, .dev_major = sx.dev_major, .dev_minor = sx.dev_minor, .uid = sx.uid, .nlink = sx.nlink };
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

/// A fresh open file description of dir fd `dir` (own getdents offset), so
/// listing it never disturbs other users of a shared pinned fd.
pub fn reopenDir(dir: Fd) Error!Fd {
    return openat(dir, ".", .{ .DIRECTORY = true, .NOFOLLOW = true }, 0);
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
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;

/// openat2(dir, rel, flags, resolve). `rel` must be relative unless dir
/// is AT_FDCWD. O_CLOEXEC is always added.
pub fn openat2(dir: Fd, rel: []const u8, flags: linux.O, resolve: u64) Error!Fd {
    var b: [4096]u8 = undefined;
    const p = try z(&b, rel);
    var f = flags;
    f.CLOEXEC = true;
    var how: OpenHow = .{ .flags = @as(u32, @bitCast(f)), .mode = 0, .resolve = resolve };
    const r = linux.syscall4(.openat2, @bitCast(@as(isize, dir)), @intFromPtr(p.ptr), @intFromPtr(&how), @sizeOf(OpenHow));
    return @intCast(try check(r));
}

/// Does `rel` exist inside the tree rooted at `root` (an open dir fd)?
/// Resolved with RESOLVE_IN_ROOT: symlinks (absolute or `..`) stay inside
/// `root` and never reach host files. The last component is not followed.
pub fn existsInRoot(root: Fd, rel: []const u8) bool {
    const r = std.mem.trimStart(u8, rel, "/");
    if (r.len == 0) return true;
    const fd = openat2(root, r, .{ .PATH = true, .NOFOLLOW = true }, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV) catch return false;
    close(fd);
    return true;
}

pub const OpenKind = enum { path, dir, file };

/// A trusted component for privileged imports: root-owned and not
/// group/other-writable (a sticky dir like /tmp is accepted as an ancestor;
/// its root-owned child is what pins the chain).
pub fn trusted(st: Stat, last: bool) bool {
    if (st.uid != 0) return false;
    if (st.mode & 0o022 == 0) return true;
    return !last and st.isDir() and st.mode & S.ISVTX != 0;
}

/// A descendant inside a privileged import: strictly trusted, root-owned and
/// not group/other-writable, with no sticky exception (a sticky
/// world-writable dir below the import root would let any user plant
/// entries, hard links to root files included). Symlinks (mode 0777) only
/// need to be root-owned.
pub fn trustedStrict(st: Stat) bool {
    if (st.uid != 0) return false;
    if (st.isLink()) return true;
    return st.mode & 0o022 == 0;
}

/// Open absolute `path` walking it from "/" one component at a time with
/// O_NOFOLLOW (a symlink anywhere is SymlinkInPath). With `require_trusted`
/// every component, the target included, must pass `trusted`. Returns the
/// target opened as `kind`, classified by fstat on that fd.
pub fn openTrusted(path: []const u8, kind: OpenKind, require_trusted: bool) Error!Fd {
    var sticky = false;
    return openTrustedEx(path, kind, require_trusted, &sticky);
}

/// `openTrusted` that also reports whether a component was accepted only
/// through the sticky-ancestor exception (`sticky_seen`): such a chain is
/// not strictly trusted, so no hard-link exemption may apply under it.
pub fn openTrustedEx(path: []const u8, kind: OpenKind, require_trusted: bool, sticky_seen: *bool) Error!Fd {
    sticky_seen.* = false;
    if (path.len == 0 or path[0] != '/') return error.BadPath;
    var cur = try openat(linux.AT.FDCWD, "/", .{ .PATH = true, .DIRECTORY = true }, 0);
    errdefer close(cur);
    if (require_trusted and !trusted(try fstat(cur), false)) return error.Untrusted;
    var it = std.mem.tokenizeScalar(u8, path, '/');
    var name: ?[]const u8 = it.next();
    if (name == null) {
        if (kind == .file) return error.BadPath;
        const fd = try openat(cur, ".", .{ .DIRECTORY = kind == .dir, .PATH = kind == .path }, 0);
        close(cur);
        return fd;
    }
    while (name) |c| {
        if (!validComponent(c)) return error.BadPath;
        const nxt = it.next();
        const last = nxt == null;
        const flags: linux.O = if (!last) .{ .PATH = true, .NOFOLLOW = true, .DIRECTORY = true } else switch (kind) {
            .path => .{ .PATH = true, .NOFOLLOW = true },
            .dir => .{ .DIRECTORY = true, .NOFOLLOW = true },
            .file => .{ .NOFOLLOW = true, .NONBLOCK = true },
        };
        // O_NOFOLLOW on a link gives ELOOP (file) or ENOTDIR (O_DIRECTORY).
        const fd = openat(cur, c, flags, 0) catch |e| {
            if (e == error.NotDir) {
                const ls = lstatAt(cur, c) catch return e;
                if (ls.isLink()) return error.SymlinkInPath;
            }
            return e;
        };
        errdefer close(fd);
        const st = try fstat(fd);
        if (st.isLink()) return error.SymlinkInPath;
        if (require_trusted and !trusted(st, last)) return error.Untrusted;
        if (st.mode & 0o022 != 0 or st.uid != 0) sticky_seen.* = true;
        if (last and kind == .file and !st.isReg()) return error.BadPath;
        close(cur);
        cur = fd;
        name = nxt;
    }
    return cur;
}

/// An ancestor of a store dir that no other user can replace: owned by root
/// or by us, and not group/other-writable, except a sticky dir above the
/// last component (others cannot rename or remove our entry in it).
pub fn anchoredOk(st: Stat, last: bool) bool {
    if (!st.isDir()) return false;
    if (st.uid != 0 and st.uid != linux.geteuid()) return false;
    if (st.mode & 0o022 == 0) return true;
    return !last and st.mode & S.ISVTX != 0;
}

pub const AnchorError = Error || error{UntrustedAncestor};

/// Open directory `path` (absolute, a realpath) walking from "/" with
/// O_NOFOLLOW, every component checked with `anchoredOk` on the opened fd.
/// The result is a pinned O_DIRECTORY fd: everything below is reached
/// relative to it, so no ancestor rename or swap can redirect later opens.
pub fn openAnchored(path: []const u8) AnchorError!Fd {
    return openAnchoredMode(path, null);
}

/// `openAnchored` that creates missing components (`mode`, before umask)
/// with mkdirat on the already validated parent fd, then opens and checks
/// the new dir like any other: nothing is created under an ancestor that
/// failed `anchoredOk`, and no path is re-resolved. `path` is the realpath
/// of the longest existing prefix followed by the missing names.
pub fn openAnchoredCreate(path: []const u8, mode: u32) AnchorError!Fd {
    return openAnchoredMode(path, mode);
}

fn openAnchoredMode(path: []const u8, create: ?u32) AnchorError!Fd {
    if (path.len == 0 or path[0] != '/') return error.BadPath;
    var cur = try openat(linux.AT.FDCWD, "/", .{ .DIRECTORY = true, .NOFOLLOW = true }, 0);
    errdefer close(cur);
    var it = std.mem.tokenizeScalar(u8, path, '/');
    var name = it.next();
    if (!anchoredOk(try fstat(cur), name == null)) return error.UntrustedAncestor;
    while (name) |c| {
        if (!validComponent(c)) return error.BadPath;
        const nxt = it.next();
        const fd = openat(cur, c, .{ .DIRECTORY = true, .NOFOLLOW = true }, 0) catch |e| retry: {
            if (e == error.NotFound) if (create) |m| {
                mkdirAt(cur, c, m) catch |me| if (me != error.Exists) return me;
                break :retry try openat(cur, c, .{ .DIRECTORY = true, .NOFOLLOW = true }, 0);
            };
            if (e == error.NotDir) {
                const ls = lstatAt(cur, c) catch return e;
                if (ls.isLink()) return error.SymlinkInPath;
            }
            return e;
        };
        close(cur);
        cur = fd;
        if (!anchoredOk(try fstat(cur), nxt == null)) return error.UntrustedAncestor;
        name = nxt;
    }
    return cur;
}

/// chmod the inode an O_PATH fd pins, through /proc/self/fd/N (the magic
/// link resolves to that exact inode; no name is re-resolved).
pub fn chmodPinned(pfd: Fd, mode: u32) Error!void {
    var b: [64]u8 = undefined;
    const p = std.fmt.bufPrintZ(&b, "/proc/self/fd/{d}", .{pfd}) catch return error.NameTooLong;
    _ = try check(linux.fchmodat(linux.AT.FDCWD, p.ptr, mode));
}

/// Streaming getdents64 over an open dir fd: one fixed buffer, no name is
/// kept past the next `next` call. Wide dirs cost O(1) memory to scan.
pub const DirIter = struct {
    fd: Fd,
    buf: [4096]u8 align(8) = undefined,
    n: usize = 0,
    off: usize = 0,

    pub fn init(fd: Fd) DirIter {
        return .{ .fd = fd };
    }

    /// Next name (excluding . and ..), valid until the next call; null at end.
    pub fn next(self: *DirIter) Error!?[]const u8 {
        while (true) {
            if (self.off + 19 >= self.n) {
                self.n = try check(linux.getdents64(self.fd, &self.buf, self.buf.len));
                self.off = 0;
                if (self.n == 0) return null;
            }
            const off = self.off;
            const reclen = std.mem.readInt(u16, self.buf[off + 16 ..][0..2], .little);
            if (reclen == 0 or off + reclen > self.n) {
                self.off = self.n; // malformed record: read the next batch
                continue;
            }
            self.off += reclen;
            const raw = self.buf[off + 19 .. off + reclen];
            const name = raw[0 .. std.mem.indexOfScalar(u8, raw, 0) orelse raw.len];
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            return name;
        }
    }
};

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
    var left: u64 = std.math.maxInt(u64);
    _ = try copyFdLimit(src, dst, &left);
}

/// Copy `src` to `dst`, charging every byte to `left`; stops with
/// LimitExceeded before writing past it (a file growing mid-copy included).
pub fn copyFdLimit(src: Fd, dst: Fd, left: *u64) Error!u64 {
    var buf: [64 * 1024]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const r = linux.read(src, &buf, buf.len);
        if (linux.errno(r) == .INTR) continue;
        const n = try check(r);
        if (n == 0) return total;
        if (n > left.*) return error.LimitExceeded;
        left.* -= n;
        try writeAll(dst, buf[0..n]);
        total += n;
    }
}

pub fn flockEx(fd: Fd) Error!void {
    return flock(fd, std.posix.LOCK.EX);
}

pub fn flockSh(fd: Fd) Error!void {
    return flock(fd, std.posix.LOCK.SH);
}

fn flock(fd: Fd, op: i32) Error!void {
    while (true) {
        const r = linux.flock(fd, op);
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

/// renameat2(RENAME_NOREPLACE) relative to directory fds.
pub fn renameNoReplaceAt(odir: Fd, old: []const u8, ndir: Fd, new: []const u8) Error!void {
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    _ = try check(linux.renameat2(odir, (try z(&b1, old)).ptr, ndir, (try z(&b2, new)).ptr, .{ .NOREPLACE = true }));
}

/// Remove entry `name` of `dir` and everything below it, never following a
/// symlink. Dirs we own get u+rwx first (via the opened no-follow fd), so a
/// rootless store can delete read-only copied dirs. Returns the first error.
pub fn deleteTreeAt(arena: std.mem.Allocator, dir: Fd, name: []const u8) (Error || error{OutOfMemory})!void {
    return deleteTreeDepth(arena, dir, name, 0);
}

fn deleteTreeDepth(arena: std.mem.Allocator, dir: Fd, name: []const u8, depth: u32) (Error || error{OutOfMemory})!void {
    if (depth > 512) return error.TooDeep;
    const p = openPathAt(dir, name) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
    const st = fstat(p) catch |e| {
        close(p);
        return e;
    };
    if (!st.isDir()) {
        close(p);
        return unlinkAt(dir, name, false) catch |e| switch (e) {
            error.NotFound => {},
            else => e,
        };
    }
    // Restore owner rwx through the pinned inode first: an owner-unreadable
    // dir (mode 0, 0300, ...) cannot even be opened for listing otherwise.
    const owned = st.uid == linux.geteuid();
    const fixed = if (owned and st.mode & 0o700 != 0o700) chmodPinned(p, (st.mode & 0o7777) | 0o700) else {};
    close(p);
    try fixed;
    const d = try openDirAt(dir, name);
    defer close(d);
    const dst = try fstat(d);
    if (!dst.same(st)) return error.SourceChanged;
    if (dst.uid == linux.geteuid() and dst.mode & 0o700 != 0o700) try fchmod(d, (dst.mode & 0o7777) | 0o700);
    // Stream: removing entries while reading is fine (entries not removed
    // are each returned once); no name list is ever built.
    var it = DirIter.init(d);
    while (try it.next()) |n| try deleteTreeDepth(arena, d, n, depth + 1);
    unlinkAt(dir, name, true) catch |e| switch (e) {
        error.NotFound => {},
        else => return e,
    };
}

/// Names in an open directory fd (excluding . and ..), arena-allocated.
/// Read through a fresh description (`reopenDir`), so a shared fd's offset
/// is untouched. For small dirs only (the store root); trees use `DirIter`.
pub fn listDir(arena: std.mem.Allocator, dir: Fd) (Error || error{OutOfMemory})![]const []const u8 {
    const d = try reopenDir(dir);
    defer close(d);
    var out: std.ArrayList([]const u8) = .empty;
    var it = DirIter.init(d);
    while (try it.next()) |name| try out.append(arena, try arena.dupe(u8, name));
    return out.items;
}

/// ELF read-at source over a plain fd.
pub const FdSource = struct {
    fd: Fd,
    pub fn readAt(self: FdSource, buf: []u8, off: u64) anyerror!usize {
        // pread takes a signed offset: check the whole range [off, off+len)
        // fits before the syscall (an attacker-controlled offset above
        // i64 max must be an error, not a trap).
        const end = std.math.add(u64, off, buf.len) catch return error.OutOfRange;
        if (end > std.math.maxInt(i64)) return error.OutOfRange;
        var done: usize = 0;
        while (done < buf.len) {
            const pos: i64 = @intCast(off + done);
            const r = linux.pread(self.fd, buf[done..].ptr, buf.len - done, pos);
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
