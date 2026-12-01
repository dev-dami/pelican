//! User checkpoints (card d5-fork): named copies of an instance's writable
//! state (overlay upper, workspace, agent home + agent.json) under
//! `instances/<n>/checkpoints/<name>/`, and the tree copy they are built
//! with. Not the hibernate checkpoint (checkpoint.zig: session blob +
//! manifest generations); this one is a full, restorable copy.
//!
//! Layout of one checkpoint:
//!   checkpoints/<name>/manifest.json   the commit point (Manifest)
//!   checkpoints/<name>/{upper,workspace,agent}/   copies (those that existed)
//!   checkpoints/<name>/agent.json      the agent config + CLI session id
//! It is built in `checkpoints/.tmp-<name>` and renamed into place after
//! manifest.json is fsynced, so a crash leaves either nothing or a whole
//! checkpoint; leftovers (`.tmp-*`, a dir without a valid manifest) are
//! removed by `gc`.
//!
//! The copy (`copyTree`) walks the source with dir fds only: every open is
//! O_NOFOLLOW relative to its parent, symlinks are recreated (never
//! followed), so a hostile tree cannot point the copy outside itself.
//! Regular files are reflinked (FICLONE) where the filesystem shares
//! extents (btrfs, XFS reflink=1), else copied in the kernel
//! (copy_file_range), else read/write. Overlay whiteouts (char 0:0) and
//! xattrs (trusted.overlay.opaque, ...) are kept; other devices and
//! sockets are skipped. Hard links become separate files. Owners are kept
//! as root (optionally remapped: a fork moves the source instance's
//! uid/gid to the new one); rootless copies are owned by the daemon user.
//! Entries, depth and allocated bytes are capped (`Options`): past a cap
//! the copy stops with an error and the caller removes the partial copy.
const std = @import("std");
const linux = std.os.linux;

pub const Ids = struct { uid: u32, gid: u32 };

pub const Remap = struct { from: Ids, to: Ids };

pub const Options = struct {
    /// Set owners (needs root); false: new entries belong to the caller.
    chown: bool = false,
    /// With `chown`: entries owned by `from` get `to` (uid and gid each).
    remap: ?Remap = null,
    max_entries: u64 = 1 << 20,
    /// Allocated bytes (st_blocks) of the source the copy may take.
    max_bytes: u64 = std.math.maxInt(u64),
    max_depth: u32 = 128,
    /// Try FICLONE first.
    reflink: bool = true,
};

pub const Stats = struct {
    entries: u64 = 0,
    /// Allocated bytes of the source entries (a reflinked copy shares
    /// them, but is counted in full: the extents unshare on write).
    bytes: u64 = 0,
    files: u64 = 0,
    reflinked: u64 = 0,
    copied: u64 = 0,
    skipped: u64 = 0,
    /// Name of the entry an error happened at ("" = none).
    fail_buf: [128]u8 = undefined,
    fail_len: usize = 0,

    pub fn failedAt(s: *const Stats) []const u8 {
        return s.fail_buf[0..s.fail_len];
    }
    fn setFail(s: *Stats, name: []const u8) void {
        const n = @min(name.len, s.fail_buf.len);
        @memcpy(s.fail_buf[0..n], name[0..n]);
        s.fail_len = n;
    }
    pub fn add(s: *Stats, o: Stats) void {
        s.entries += o.entries;
        s.bytes += o.bytes;
        s.files += o.files;
        s.reflinked += o.reflinked;
        s.copied += o.copied;
        s.skipped += o.skipped;
    }
};

pub const Error = error{ OutOfMemory, TooManyEntries, TooDeep, OverBudget, NoSpaceLeft, AccessDenied, NotFound, IoFailed };

const FICLONE: u32 = 0x40049409; // _IOW(0x94, 9, int)
const dir_flags: linux.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };

fn errOf(r: usize) Error {
    return switch (linux.errno(r)) {
        .NOSPC, .DQUOT => error.NoSpaceLeft,
        .ACCES, .PERM => error.AccessDenied,
        .NOENT => error.NotFound,
        .NOMEM => error.OutOfMemory,
        else => error.IoFailed,
    };
}

fn ok(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}

pub fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}

/// Open directory `name` beneath `parent` (no symlink followed).
pub fn openDir(parent: i32, name: [*:0]const u8) Error!i32 {
    const r = linux.openat(parent, name, dir_flags, 0);
    if (!ok(r)) return errOf(r);
    return @intCast(r);
}

/// mkdir (EEXIST is fine) + openDir.
pub fn makeDir(parent: i32, name: [*:0]const u8, mode: u32) Error!i32 {
    const mk = linux.mkdirat(parent, name, mode);
    if (!ok(mk) and linux.errno(mk) != .EXIST) return errOf(mk);
    return openDir(parent, name);
}

const Dirent = extern struct { ino: u64, off: i64, reclen: u16, type: u8 };

/// Iterates the names of an open dir (getdents64); skips "." and "..".
const DirIter = struct {
    fd: i32,
    buf: []u8,
    n: usize = 0,
    pos: usize = 0,

    fn next(it: *DirIter) Error!?[:0]const u8 {
        while (true) {
            if (it.pos >= it.n) {
                const r = linux.getdents64(it.fd, it.buf.ptr, it.buf.len);
                if (!ok(r)) return errOf(r);
                if (r == 0) return null;
                it.n = r;
                it.pos = 0;
            }
            const d: *align(1) const Dirent = @ptrCast(it.buf[it.pos..].ptr);
            const name_ptr: [*:0]const u8 = @ptrCast(it.buf[it.pos + 19 ..].ptr);
            it.pos += d.reclen;
            const name = std.mem.span(name_ptr);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            return name;
        }
    }
};

fn statAt(dir: i32, name: [*:0]const u8) Error!linux.Statx {
    var stx: linux.Statx = undefined;
    const r = linux.statx(dir, name, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true, .GID = true, .SIZE = true, .BLOCKS = true, .MTIME = true, .ATIME = true }, &stx);
    if (!ok(r)) return errOf(r);
    return stx;
}

fn owner(o: Options, uid: u32, gid: u32) Ids {
    var out: Ids = .{ .uid = uid, .gid = gid };
    if (o.remap) |m| {
        if (uid == m.from.uid) out.uid = m.to.uid;
        if (gid == m.from.gid) out.gid = m.to.gid;
    }
    return out;
}

fn times(stx: linux.Statx) [2]linux.timespec {
    return .{
        .{ .sec = @intCast(stx.atime.sec), .nsec = @intCast(stx.atime.nsec) },
        .{ .sec = @intCast(stx.mtime.sec), .nsec = @intCast(stx.mtime.nsec) },
    };
}

/// Copy xattrs fd -> fd, best effort (an attribute the target refuses,
/// e.g. trusted.* rootless, is skipped).
fn copyXattrs(src: i32, dst: i32) void {
    var names: [4096]u8 = undefined;
    const r = linux.flistxattr(src, &names, names.len);
    if (!ok(r) or r == 0) return;
    var val: [4096]u8 = undefined;
    var it = std.mem.splitScalar(u8, names[0..r], 0);
    while (it.next()) |n| {
        if (n.len == 0 or n.len >= 255) continue;
        var nb: [256]u8 = undefined;
        @memcpy(nb[0..n.len], n);
        nb[n.len] = 0;
        const nz: [*:0]const u8 = @ptrCast(&nb);
        const g = linux.fgetxattr(src, nz, &val, val.len);
        if (!ok(g)) continue;
        _ = linux.fsetxattr(dst, nz, &val, g, 0);
    }
}

const SEEK_DATA = 3;
const SEEK_HOLE = 4;

/// Copy a regular file's data. Only the data extents are copied (SEEK_DATA
/// / SEEK_HOLE) and the size set after, so a sparse file stays sparse: the
/// copy allocates what the source does, which is what the byte budget
/// (st_blocks) counted. Never past `size` (the file as measured).
fn copyData(src: i32, dst: i32, size: u64, o: Options, st: *Stats) Error!void {
    if (o.reflink and ok(linux.ioctl(dst, FICLONE, @intCast(src)))) {
        st.reflinked += 1;
        return;
    }
    st.copied += 1;
    const end: i64 = @intCast(@min(size, std.math.maxInt(i63)));
    var off: i64 = 0;
    while (off < end) {
        const d = linux.lseek(src, off, SEEK_DATA);
        if (!ok(d)) {
            if (linux.errno(d) == .NXIO) break; // only a hole is left
            return errOf(d);
        }
        const data: i64 = @intCast(d);
        if (data >= end) break;
        const h = linux.lseek(src, data, SEEK_HOLE);
        const hole: i64 = if (ok(h)) @min(@as(i64, @intCast(h)), end) else end;
        try copyRange(src, dst, data, hole - data);
        off = hole;
    }
    const t = linux.ftruncate(dst, end);
    if (!ok(t)) return errOf(t);
}

/// Copy [off, off+len) at the same offsets: copy_file_range, else pread/pwrite.
fn copyRange(src: i32, dst: i32, off: i64, len: i64) Error!void {
    var in_off = off;
    var out_off = off;
    var left = len;
    while (left > 0) {
        const r = linux.copy_file_range(src, &in_off, dst, &out_off, @intCast(@min(left, 1 << 30)), 0);
        if (ok(r)) {
            if (r == 0) return; // shrank meanwhile
            left -= @intCast(r);
            continue;
        }
        switch (linux.errno(r)) {
            .INTR => continue,
            .XDEV, .NOSYS, .INVAL, .OPNOTSUPP, .BADF => break,
            else => return errOf(r),
        }
    }
    var buf: [64 * 1024]u8 = undefined;
    while (left > 0) {
        const n = linux.pread(src, &buf, @intCast(@min(left, buf.len)), in_off);
        if (linux.errno(n) == .INTR) continue;
        if (!ok(n)) return errOf(n);
        if (n == 0) return;
        var w_off: usize = 0;
        while (w_off < n) {
            const w = linux.pwrite(dst, buf[w_off..n].ptr, n - w_off, out_off);
            if (linux.errno(w) == .INTR) continue;
            if (!ok(w)) return errOf(w);
            w_off += w;
            out_off += @intCast(w);
        }
        in_off += @intCast(n);
        left -= @intCast(n);
    }
}

/// Finish an fd-backed entry: owner, then mode (chown clears set-id
/// bits), then times.
fn finish(fd: i32, stx: linux.Statx, o: Options) Error!void {
    if (o.chown) {
        const ids = owner(o, stx.uid, stx.gid);
        const r = linux.fchown(fd, ids.uid, ids.gid);
        if (!ok(r)) return errOf(r);
    }
    const r = linux.fchmod(fd, stx.mode & 0o7777);
    if (!ok(r)) return errOf(r);
    const t = times(stx);
    _ = linux.futimens(fd, &t);
}

/// Copy the contents of dir `src` into the (existing, normally empty) dir
/// `dst`. `dst < 0`: measure only. Adds to `st`; on error `st` names the
/// entry and the partial copy stays for the caller to remove.
pub fn copyTree(gpa: std.mem.Allocator, src: i32, dst: i32, o: Options, st: *Stats) Error!void {
    return walk(gpa, src, dst, o, st, 0);
}

/// Allocated bytes and entries of the contents of dir `src`.
pub fn measure(gpa: std.mem.Allocator, src: i32, o: Options, st: *Stats) Error!void {
    return walk(gpa, src, -1, o, st, 0);
}

fn walk(gpa: std.mem.Allocator, src: i32, dst: i32, o: Options, st: *Stats, depth: u32) Error!void {
    if (depth >= o.max_depth) return error.TooDeep;
    const buf = try gpa.alloc(u8, 8192);
    defer gpa.free(buf);
    // From the start, even on an fd already read (measure, then copy).
    _ = linux.lseek(src, 0, 0);
    var it: DirIter = .{ .fd = src, .buf = buf };
    while (try it.next()) |name| {
        entry(gpa, src, dst, name, o, st, depth) catch |e| {
            if (st.fail_len == 0) st.setFail(name);
            return e;
        };
    }
}

fn entry(gpa: std.mem.Allocator, src: i32, dst: i32, name: [:0]const u8, o: Options, st: *Stats, depth: u32) Error!void {
    const stx = try statAt(src, name.ptr);
    st.entries += 1;
    if (st.entries > o.max_entries) return error.TooManyEntries;
    st.bytes +|= stx.blocks *| 512;
    if (st.bytes > o.max_bytes) return error.OverBudget;
    const kind = stx.mode & linux.S.IFMT;
    if (dst < 0) {
        if (kind == linux.S.IFDIR) {
            const sd = try openDir(src, name.ptr);
            defer closeFd(sd);
            try walk(gpa, sd, -1, o, st, depth + 1);
        }
        return;
    }
    switch (kind) {
        linux.S.IFDIR => {
            const sd = try openDir(src, name.ptr);
            defer closeFd(sd);
            const dd = try makeDir(dst, name.ptr, 0o700);
            defer closeFd(dd);
            copyXattrs(sd, dd);
            try walk(gpa, sd, dd, o, st, depth + 1);
            try finish(dd, stx, o);
        },
        linux.S.IFREG => {
            const sr = linux.openat(src, name.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
            if (!ok(sr)) return errOf(sr);
            const sf: i32 = @intCast(sr);
            defer closeFd(sf);
            const dr = linux.openat(dst, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
            if (!ok(dr)) return errOf(dr);
            const df: i32 = @intCast(dr);
            defer closeFd(df);
            st.files += 1;
            try copyData(sf, df, stx.size, o, st);
            copyXattrs(sf, df);
            try finish(df, stx, o);
        },
        linux.S.IFLNK => {
            var tb: [4097]u8 = undefined;
            const n = linux.readlinkat(src, name.ptr, &tb, tb.len - 1);
            if (!ok(n)) return errOf(n);
            if (n >= tb.len - 1) return error.IoFailed;
            tb[n] = 0;
            const r = linux.symlinkat(@ptrCast(&tb), dst, name.ptr);
            if (!ok(r)) return errOf(r);
            if (o.chown) {
                const ids = owner(o, stx.uid, stx.gid);
                const c = linux.fchownat(dst, name.ptr, ids.uid, ids.gid, linux.AT.SYMLINK_NOFOLLOW);
                if (!ok(c)) return errOf(c);
            }
            const t = times(stx);
            _ = linux.utimensat(dst, name.ptr, &t, linux.AT.SYMLINK_NOFOLLOW);
        },
        linux.S.IFCHR, linux.S.IFIFO => {
            // Only overlay whiteouts (char 0:0) and fifos; other devices
            // are never an instance's to keep.
            if (kind == linux.S.IFCHR and (stx.rdev_major != 0 or stx.rdev_minor != 0)) {
                st.skipped += 1;
                return;
            }
            const r = linux.mknodat(dst, name.ptr, kind | 0o600, 0);
            if (!ok(r)) {
                // Rootless cannot make a whiteout; it has no overlay either.
                if (linux.errno(r) == .PERM) {
                    st.skipped += 1;
                    return;
                }
                return errOf(r);
            }
            if (o.chown) {
                const ids = owner(o, stx.uid, stx.gid);
                _ = linux.fchownat(dst, name.ptr, ids.uid, ids.gid, linux.AT.SYMLINK_NOFOLLOW);
            }
            _ = linux.fchmodat(dst, name.ptr, stx.mode & 0o7777);
        },
        else => st.skipped += 1,
    }
}

/// Remove everything inside dir `dir` (not `dir` itself). Nothing is
/// followed; a read-only subdir of ours is made writable first.
pub fn clearTree(gpa: std.mem.Allocator, dir: i32) Error!void {
    return clearDepth(gpa, dir, 0);
}

fn clearDepth(gpa: std.mem.Allocator, dir: i32, depth: u32) Error!void {
    if (depth >= 256) return error.TooDeep;
    const buf = try gpa.alloc(u8, 8192);
    defer gpa.free(buf);
    // Rescan until a pass finds nothing: removing while iterating may skip.
    while (true) {
        _ = linux.lseek(dir, 0, 0);
        var it: DirIter = .{ .fd = dir, .buf = buf };
        var seen = false;
        while (try it.next()) |name| {
            seen = true;
            const u = linux.unlinkat(dir, name.ptr, 0);
            if (ok(u) or linux.errno(u) == .NOENT) continue;
            if (linux.errno(u) != .ISDIR and linux.errno(u) != .PERM) return errOf(u);
            const sub = openDir(dir, name.ptr) catch |e| {
                if (e == error.NotFound) continue;
                return e;
            };
            _ = linux.fchmod(sub, 0o700);
            const r = clearDepth(gpa, sub, depth + 1);
            closeFd(sub);
            try r;
            const rd = linux.unlinkat(dir, name.ptr, linux.AT.REMOVEDIR);
            if (!ok(rd) and linux.errno(rd) != .NOENT) return errOf(rd);
        }
        if (!seen) return;
    }
}

/// Remove `name` beneath `parent` (a dir tree or a file); absent is fine.
pub fn removeTree(gpa: std.mem.Allocator, parent: i32, name: [*:0]const u8) Error!void {
    const u = linux.unlinkat(parent, name, 0);
    if (ok(u) or linux.errno(u) == .NOENT) return;
    const sub = openDir(parent, name) catch |e| return if (e == error.NotFound) {} else e;
    _ = linux.fchmod(sub, 0o700);
    const r = clearTree(gpa, sub);
    closeFd(sub);
    try r;
    const rd = linux.unlinkat(parent, name, linux.AT.REMOVEDIR);
    if (!ok(rd) and linux.errno(rd) != .NOENT) return errOf(rd);
}

// ---- manifest ----------------------------------------------------------------

/// The parts of an instance a checkpoint copies (dirs under instances/<n>/).
pub const parts = [_][]const u8{ "upper", "workspace", "agent" };

/// Largest manifest accepted.
pub const max_manifest: usize = 16 * 1024;
/// Checkpoints kept per instance.
pub const max_per_instance: usize = 32;

pub const Manifest = struct {
    pelican_checkpoint: u32 = 1,
    name: []const u8,
    instance: []const u8,
    created_ms: i64,
    /// Allocated bytes of the copied trees (see Stats.bytes).
    bytes: u64,
    entries: u64,
    reflinked: u64 = 0,
    copied: u64 = 0,
    skipped: u64 = 0,
    /// Which of `parts` existed and were copied.
    parts: []const []const u8 = &.{},
    /// agent.json was copied (an agent instance).
    agent: bool = false,
    agent_kind: ?[]const u8 = null,
    /// The CLI session id at checkpoint time (agent instances).
    session: ?[]const u8 = null,
};

pub fn encodeManifest(a: std.mem.Allocator, m: Manifest) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(a, m, .{ .emit_null_optional_fields = false }) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
    };
}

/// A manifest, or null when `text` is not a valid one for checkpoint
/// `name` (wrong version, other name, unknown part).
pub fn parseManifest(a: std.mem.Allocator, text: []const u8, name: []const u8) ?Manifest {
    if (text.len > max_manifest) return null;
    const m = std.json.parseFromSliceLeaky(Manifest, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    if (m.pelican_checkpoint != 1 or !std.mem.eql(u8, m.name, name) or !validName(m.name)) return null;
    for (m.parts) |p| {
        var known = false;
        for (parts) |k| known = known or std.mem.eql(u8, p, k);
        if (!known) return null;
    }
    return m;
}

/// Checkpoint names: 1..64 of [A-Za-z0-9._-], not starting with '.' or '-'.
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 64 or s[0] == '.' or s[0] == '-') return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    return true;
}

/// The next automatic name: `c<N>`, N one past the highest `c<digits>`.
pub fn autoName(buf: []u8, existing: []const []const u8) []const u8 {
    var hi: u64 = 0;
    for (existing) |e| {
        if (e.len < 2 or e[0] != 'c') continue;
        const n = std.fmt.parseInt(u64, e[1..], 10) catch continue;
        hi = @max(hi, n);
    }
    return std.fmt.bufPrint(buf, "c{d}", .{hi + 1}) catch "c1";
}

/// Claude Code keys a session's project dir by its cwd with every
/// non-alphanumeric byte replaced by '-'. A fork on a rung where the cwd
/// is the host workspace path (light, limits_only) renames the copied
/// project dir to the new instance's key so `--resume` finds it.
pub fn claudeProjectKey(buf: []u8, cwd: []const u8) ?[]const u8 {
    if (cwd.len > buf.len) return null;
    for (cwd, 0..) |c, i| buf[i] = if (std.ascii.isAlphanumeric(c)) c else '-';
    return buf[0..cwd.len];
}

/// Read a small file beneath `dir` (no symlink) into `a`; null if absent
/// or larger than `max`.
pub fn readSmall(a: std.mem.Allocator, dir: i32, name: [*:0]const u8, max: usize) ?[]u8 {
    const r = linux.openat(dir, name, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (!ok(r)) return null;
    const fd: i32 = @intCast(r);
    defer closeFd(fd);
    const buf = a.alloc(u8, max + 1) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) return null;
        if (rc == 0) break;
        n += rc;
    }
    if (n > max) return null;
    return buf[0..n];
}

/// Write `data` to `name` beneath `dir`: tmp + fsync + rename + dir fsync.
pub fn writeAtomic(dir: i32, name: []const u8, data: []const u8, mode: u32) Error!void {
    var tb: [96]u8 = undefined;
    var nb: [80]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, ".{s}.tmp", .{name}) catch return error.IoFailed;
    const fin = std.fmt.bufPrintZ(&nb, "{s}", .{name}) catch return error.IoFailed;
    _ = linux.unlinkat(dir, tmp, 0);
    const r = linux.openat(dir, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, mode);
    if (!ok(r)) return errOf(r);
    const fd: i32 = @intCast(r);
    defer closeFd(fd);
    var off: usize = 0;
    while (off < data.len) {
        const w = linux.write(fd, data[off..].ptr, data.len - off);
        if (linux.errno(w) == .INTR) continue;
        if (!ok(w)) return errOf(w);
        off += w;
    }
    const s = linux.fsync(fd);
    if (!ok(s)) return errOf(s);
    const rn = linux.renameat(dir, tmp, dir, fin);
    if (!ok(rn)) return errOf(rn);
    _ = linux.fsync(dir);
}

// ---- tests -------------------------------------------------------------------

const testing = std.testing;

var tmp_seq: u32 = 0;

fn tmpDir(buf: []u8) ![:0]const u8 {
    const base = "/tmp/pelican-d5snap-";
    tmp_seq += 1;
    const p = try std.fmt.bufPrintZ(buf, "{s}{d}-{d}", .{ base, linux.getpid(), tmp_seq });
    const r = linux.mkdirat(linux.AT.FDCWD, p, 0o700);
    if (!ok(r)) return error.TestSetup;
    return p;
}

fn putFile(dir: i32, name: [*:0]const u8, data: []const u8, mode: u32) !void {
    const r = linux.openat(dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true }, mode);
    if (!ok(r)) return error.TestSetup;
    defer closeFd(@intCast(r));
    _ = linux.write(@intCast(r), data.ptr, data.len);
}

test "manifest: round trip, name and part checks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m: Manifest = .{ .name = "c1", .instance = "web", .created_ms = 1234, .bytes = 4096, .entries = 3, .parts = &.{ "upper", "workspace" }, .agent = true, .agent_kind = "claude", .session = "abc-123" };
    const text = try encodeManifest(a, m);
    const back = parseManifest(a, text, "c1") orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("web", back.instance);
    try testing.expectEqual(@as(u64, 4096), back.bytes);
    try testing.expectEqualStrings("abc-123", back.session.?);
    try testing.expectEqual(@as(usize, 2), back.parts.len);
    // Another checkpoint's manifest, a bad version, an unknown part, junk.
    try testing.expect(parseManifest(a, text, "c2") == null);
    try testing.expect(parseManifest(a, "{\"pelican_checkpoint\":2,\"name\":\"c1\",\"instance\":\"w\",\"created_ms\":1,\"bytes\":0,\"entries\":0}", "c1") == null);
    try testing.expect(parseManifest(a, "{\"pelican_checkpoint\":1,\"name\":\"c1\",\"instance\":\"w\",\"created_ms\":1,\"bytes\":0,\"entries\":0,\"parts\":[\"../etc\"]}", "c1") == null);
    try testing.expect(parseManifest(a, "not json", "c1") == null);
}

test "names: valid, auto, claude project key" {
    for ([_][]const u8{ "c1", "before-refactor", "v1.2_x" }) |n| try testing.expect(validName(n));
    for ([_][]const u8{ "", ".hidden", "-x", "a/b", "a b", "x" ** 65, ".." }) |n| try testing.expect(!validName(n));
    var b: [16]u8 = undefined;
    try testing.expectEqualStrings("c1", autoName(&b, &.{}));
    try testing.expectEqualStrings("c8", autoName(&b, &.{ "c2", "keep", "c7", "cx" }));
    var kb: [64]u8 = undefined;
    try testing.expectEqualStrings("-var-lib-p-instances-a-workspace", claudeProjectKey(&kb, "/var/lib/p/instances/a/workspace").?);
}

test "copyTree: files, dirs, symlinks, modes, times; measure; clear" {
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const root = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, root.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, root.ptr) catch {};
        closeFd(rfd);
    }
    const src = try makeDir(rfd, "src", 0o755);
    defer closeFd(src);
    const dst = try makeDir(rfd, "dst", 0o700);
    defer closeFd(dst);
    try putFile(src, "a.txt", "hello", 0o640);
    const sub = try makeDir(src, "sub", 0o750);
    try putFile(sub, "b.bin", "x" ** 10000, 0o600);
    _ = linux.symlinkat("../../../../etc/passwd", sub, "evil");
    const ro = try makeDir(sub, "ro", 0o700);
    try putFile(ro, "c", "c", 0o400);
    _ = linux.fchmod(ro, 0o500);
    closeFd(ro);
    closeFd(sub);

    // A 1 GiB sparse file: measured by its blocks, copied as a hole.
    {
        const r = linux.openat(src, "sparse", .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
        try testing.expect(ok(r));
        defer closeFd(@intCast(r));
        try testing.expect(ok(linux.pwrite(@intCast(r), "end", 3, 1 << 30)));
    }

    var ms: Stats = .{};
    try measure(gpa, src, .{}, &ms);
    try testing.expectEqual(@as(u64, 7), ms.entries);
    try testing.expect(ms.bytes < 1 << 20);

    var st: Stats = .{};
    try copyTree(gpa, src, dst, .{ .max_bytes = 1 << 20 }, &st);
    try testing.expectEqual(@as(u64, 7), st.entries);
    try testing.expectEqual(@as(u64, 4), st.files);
    const sp = try statAt(dst, "sparse");
    try testing.expectEqual(@as(u64, (1 << 30) + 3), sp.size);
    try testing.expect(sp.blocks * 512 < 1 << 20);
    try testing.expectEqual(st.files, st.reflinked + st.copied);
    try testing.expectEqual(ms.bytes, st.bytes);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try testing.expectEqualStrings("hello", readSmall(arena.allocator(), dst, "a.txt", 100).?);
    const a_st = try statAt(dst, "a.txt");
    try testing.expectEqual(@as(u32, 0o640), a_st.mode & 0o7777);
    const s_st = try statAt(src, "a.txt");
    try testing.expectEqual(s_st.mtime.sec, a_st.mtime.sec);
    const dsub = try openDir(dst, "sub");
    defer closeFd(dsub);
    try testing.expectEqual(@as(usize, 10000), readSmall(arena.allocator(), dsub, "b.bin", 20000).?.len);
    try testing.expectEqual(@as(u32, 0o750), (try statAt(dst, "sub")).mode & 0o7777);
    // The symlink is recreated, never followed.
    var lb: [256]u8 = undefined;
    const n = linux.readlinkat(dsub, "evil", &lb, lb.len);
    try testing.expectEqualStrings("../../../../etc/passwd", lb[0..n]);
    try testing.expectEqual(@as(u32, 0o500), (try statAt(dsub, "ro")).mode & 0o7777);

    // Caps: entries and bytes stop the copy and name the entry.
    const dst2 = try makeDir(rfd, "dst2", 0o700);
    defer closeFd(dst2);
    var s2: Stats = .{};
    try testing.expectError(error.TooManyEntries, copyTree(gpa, src, dst2, .{ .max_entries = 2 }, &s2));
    try testing.expect(s2.failedAt().len > 0);
    var s3: Stats = .{};
    try testing.expectError(error.OverBudget, measure(gpa, src, .{ .max_bytes = 1 }, &s3));

    // clearTree empties dst (read-only subdir included); removeTree drops dst2.
    try clearTree(gpa, dst);
    var s4: Stats = .{};
    try measure(gpa, dst, .{}, &s4);
    try testing.expectEqual(@as(u64, 0), s4.entries);
    try removeTree(gpa, rfd, "dst2");
    try testing.expectError(error.NotFound, openDir(rfd, "dst2"));
}

test "copyTree as root: owners remapped, whiteouts kept" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const gpa = testing.allocator;
    var pb: [64]u8 = undefined;
    const root = try tmpDir(&pb);
    const rfd = try openDir(linux.AT.FDCWD, root.ptr);
    defer {
        removeTree(gpa, linux.AT.FDCWD, root.ptr) catch {};
        closeFd(rfd);
    }
    const src = try makeDir(rfd, "src", 0o755);
    defer closeFd(src);
    const dst = try makeDir(rfd, "dst", 0o700);
    defer closeFd(dst);
    try putFile(src, "mine", "1", 0o644);
    _ = linux.fchownat(src, "mine", 4100001, 4100001, 0);
    try putFile(src, "other", "2", 0o644);
    _ = linux.fchownat(src, "other", 0, 0, 0);
    try testing.expect(ok(linux.mknodat(src, "gone", linux.S.IFCHR | 0o000, 0)));
    var st: Stats = .{};
    try copyTree(gpa, src, dst, .{ .chown = true, .remap = .{ .from = .{ .uid = 4100001, .gid = 4100001 }, .to = .{ .uid = 4100002, .gid = 4100002 } } }, &st);
    const m = try statAt(dst, "mine");
    try testing.expectEqual(@as(u32, 4100002), m.uid);
    try testing.expectEqual(@as(u32, 4100002), m.gid);
    try testing.expectEqual(@as(u32, 0), (try statAt(dst, "other")).uid);
    const w = try statAt(dst, "gone");
    try testing.expectEqual(@as(u32, linux.S.IFCHR), w.mode & linux.S.IFMT);
}
