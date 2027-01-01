//! Safe file access for the daemon: workspace reads/writes that can never
//! leave the workspace (openat2 RESOLVE_BENEATH|NO_SYMLINKS), and the
//! fd-relative helpers the run dir code uses.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const be = @import("backend.zig");
const store = @import("../store/root.zig");
const version = @import("../cli/root.zig").version;
const protocol = @import("../protocol/root.zig");

/// NoSpace = ENOSPC, DiskQuota = EDQUOT (kept apart: jf2-root2).
pub const Error = error{ BadPath, PathEscapes, NotRegularFile, IsDir, NotFound, AccessDenied, TooLarge, NoSpace, DiskQuota, IoFailed, OutOfMemory, Exists, ChownFailed };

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

/// Whether `path` (the last component not followed) is the dir held by `fd`.
pub fn isDirAt(fd: i32, path: []const u8) bool {
    var b: [std.fs.max_path_bytes + 1]u8 = undefined;
    const held = fstat(fd) catch return false;
    const named = lstatAt(linux.AT.FDCWD, toZ(&b, path) catch return false) catch return false;
    const st = named orelse return false;
    return st.ino == held.ino and st.dev_major == held.dev_major and st.dev_minor == held.dev_minor;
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
        .NOSPC => error.NoSpace,
        .DQUOT => error.DiskQuota,
        .FBIG => error.TooLarge,
        .NAMETOOLONG, .INVAL => error.BadPath,
        .NOMEM => error.OutOfMemory,
        .EXIST => error.Exists,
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

pub const TrustError = error{ Untrusted, Missing, KernelTooOld, IoFailed, BadPath };

/// Probe openat2 once at startup, before anything is created. ENOSYS
/// (kernel < 5.6) means workspace access cannot be confined: fail closed.
pub fn probeOpenat2() TrustError!void {
    const r = openat2(linux.AT.FDCWD, "/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0, 0);
    if (linux.errno(r) == .SUCCESS) closeFd(@intCast(r));
    return probeResult(linux.errno(r));
}

pub fn probeResult(e: linux.E) TrustError!void {
    return switch (e) {
        .SUCCESS => {},
        .NOSYS => error.KernelTooOld,
        else => error.IoFailed,
    };
}

/// What `probeOpenat2` says about ENOSYS on a kernel older than 5.6.
pub const kernel_too_old_msg = "kernel too old: openat2(2) is missing (needs Linux 5.6+); refusing to start because workspace access could not be confined";
/// ENOSYS on a kernel that has openat2: a seccomp filter took it away.
pub const openat2_filtered_msg = "openat2(2) is blocked by a seccomp filter (the kernel has it: Linux 5.6+); a systemd unit with RestrictSUIDSGID= or SystemCallFilter= does this, remove them; refusing to start because workspace access could not be confined";

/// The ENOSYS message for this host's kernel (uname release).
pub fn openat2NosysMsg() []const u8 {
    var u: linux.utsname = undefined;
    if (linux.errno(linux.uname(&u)) != .SUCCESS) return kernel_too_old_msg;
    return nosysMsgFor(std.mem.sliceTo(&u.release, 0));
}

/// `release`: "6.8.0-151-generic" etc. Unparsable: assume too old.
pub fn nosysMsgFor(release: []const u8) []const u8 {
    var it = std.mem.tokenizeAny(u8, release, ".-+");
    const major = std.fmt.parseInt(u32, it.next() orelse "", 10) catch return kernel_too_old_msg;
    const minor = std.fmt.parseInt(u32, it.next() orelse "", 10) catch return kernel_too_old_msg;
    return if (major > 5 or (major == 5 and minor >= 6)) openat2_filtered_msg else kernel_too_old_msg;
}

/// A directory on the trusted chain may be changed only by root or us:
/// owned by root or `euid`, and not group/other writable unless it is
/// sticky and root-owned (like /tmp).
pub fn trustedAncestor(st: Stat, euid: u32) bool {
    if (!linux.S.ISDIR(st.mode)) return false;
    if (st.uid != 0 and st.uid != euid) return false;
    if (st.mode & 0o022 != 0) return st.mode & 0o1000 != 0 and st.uid == 0;
    return true;
}

/// Open absolute `path` as a dir fd by walking from "/" one component at
/// a time with O_NOFOLLOW, checking every ancestor with `trustedAncestor`.
/// Missing components are created (mode `mode`) when `create`. The final
/// dir must be owned by our euid; it is chmod'ed to `mode` and must end up
/// without group/other write.
pub fn openTrustedDir(path: []const u8, mode: u32, create: bool, why: ?*[]const u8) TrustError!i32 {
    const d = try pinTrustedDir(path, mode, create, why);
    errdefer closeFd(d);
    try setDirMode(d, mode, why);
    return d;
}

fn say(why: ?*[]const u8, msg: []const u8) void {
    if (why) |p| p.* = msg;
}

/// The checks of `openTrustedDir` that change nothing about a dir that
/// already exists: the trusted walk and the final dir's owner and mode.
fn pinTrustedDir(path: []const u8, mode: u32, create: bool, why: ?*[]const u8) TrustError!i32 {
    const euid = linux.geteuid();
    if (path.len == 0 or path[0] != '/') {
        say(why, "path must be absolute");
        return error.BadPath;
    }
    const r0 = linux.open("/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r0) != .SUCCESS) return error.IoFailed;
    var cur: i32 = @intCast(r0);
    errdefer closeFd(cur);
    var b: [256]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, path, '/');
    var created = false;
    while (it.next()) |comp| {
        if (std.mem.eql(u8, comp, ".")) continue;
        created = false;
        if (std.mem.eql(u8, comp, "..")) {
            say(why, "path contains '..'");
            return error.BadPath;
        }
        const st = fstat(cur) catch return error.IoFailed;
        if (!trustedAncestor(st, euid)) {
            say(why, "an ancestor dir is writable by other users (or owned by another user)");
            return error.Untrusted;
        }
        const zn = (std.fmt.bufPrintZ(&b, "{s}", .{comp}) catch return error.BadPath).ptr;
        const flags: linux.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
        var r = linux.openat(cur, zn, flags, 0);
        if (linux.errno(r) == .NOENT and create) {
            const m = linux.mkdirat(cur, zn, mode);
            if (linux.errno(m) != .SUCCESS and linux.errno(m) != .EXIST) {
                say(why, "cannot create a path component");
                return error.Missing;
            }
            created = linux.errno(m) == .SUCCESS;
            r = linux.openat(cur, zn, flags, 0);
        }
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .NOENT => {
                say(why, "does not exist");
                return error.Missing;
            },
            .NOTDIR, .LOOP => {
                say(why, "a path component is a symlink or not a directory");
                return error.Untrusted;
            },
            else => return error.IoFailed,
        }
        closeFd(cur);
        cur = @intCast(r);
    }
    const st = fstat(cur) catch return error.IoFailed;
    if (st.uid != euid) {
        say(why, "owned by another user");
        return error.Untrusted;
    }
    // A dir that already existed writable by group/other may hold files
    // someone else planted: chmod would not make its contents ours.
    if (!created and st.mode & 0o022 != 0) {
        say(why, "it already existed group or world writable, so its contents cannot be trusted; remove it (or fix its mode and contents) and start again");
        return error.Untrusted;
    }
    return cur;
}

fn setDirMode(fd: i32, mode: u32, why: ?*[]const u8) TrustError!void {
    var st = fstat(fd) catch return error.IoFailed;
    if (st.mode & 0o7777 != mode) _ = linux.fchmod(fd, mode);
    st = fstat(fd) catch return error.IoFailed;
    if (st.mode & 0o022 != 0) {
        say(why, "group or world writable");
        return error.Untrusted;
    }
}

// ---- data dir ----

/// The data dir format this build reads and writes. There are no
/// migrations: any other format is refused.
pub const data_format: u32 = 4;
const format_file = "FORMAT";
const format_max = 4096;

pub const DataDir = struct { fd: i32, lock: store.fsutil.Lock };

/// Test hooks (unit tests only): run between the first check and the lock,
/// and once the dir is accepted, before the caller opens anything in it.
pub var test_before_lock: ?*const fn () void = null;
pub var test_after_open: ?*const fn () void = null;

const bad_format_msg = "invalid or unreadable FORMAT; expected format 4";
const legacy_msg = "unversioned data directory contains existing state; expected format 4";

/// Open the daemon's data dir: trusted chain, current format (or a fresh
/// dir), store lock. A refused dir is left exactly as it was: no chmod, no
/// lock file, no marker, and an existing lock file keeps its bytes. On success the caller owns the fd and the lock.
/// `why` is static or allocated in `a`.
pub fn openDataDir(a: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) !DataDir {
    why.* = "cannot open or check the data directory";
    const fd = try pinTrustedDir(path, 0o700, true, why);
    errdefer closeFd(fd);
    _ = try checkDataDir(a, io, fd, why);
    if (builtin.is_test) if (test_before_lock) |f| f();
    const dir: std.Io.Dir = .{ .handle = fd };
    var diag: store.fsutil.Diag = .{};
    var lock = store.fsutil.Lock.hold(dir, &diag) catch |e| {
        why.* = try a.dupe(u8, diag.message());
        return e;
    };
    errdefer lock.release();
    // Again under the lock: another pelican may have changed it since.
    // Nothing is changed until this passes.
    const state = try checkDataDir(a, io, fd, why);
    try setDirMode(fd, 0o700, why);
    lock.publish();
    if (state == .fresh) {
        const text = try std.fmt.allocPrint(a, "format = {d}\nwritten_by = pelican {s}\n", .{ data_format, version });
        store.fsutil.atomicWrite(io, dir, format_file, text) catch |e| {
            why.* = try std.fmt.allocPrint(a, "cannot write FORMAT: {s}", .{@errorName(e)});
            return e;
        };
    }
    if (builtin.is_test) if (test_after_open) |f| f();
    return .{ .fd = fd, .lock = lock };
}

/// Read-only. `.fresh`: no FORMAT and nothing that holds daemon state.
fn checkDataDir(a: std.mem.Allocator, io: std.Io, data_fd: i32, why: *[]const u8) !enum { fresh, current } {
    const found = readFormat(data_fd) catch {
        why.* = bad_format_msg;
        return error.BadFormat;
    };
    if (found) |v| {
        if (v != data_format) {
            why.* = try std.fmt.allocPrint(a, "unsupported data directory format: expected {d}, found {d}", .{ data_format, v });
            return error.UnsupportedFormat;
        }
        try refuseUnsupported(a, io, data_fd, why);
        return .current;
    }
    const d = try reopenDir(data_fd, ".", why);
    defer d.close(io);
    var it = d.iterate();
    while (it.next(io) catch return unreadable(why)) |e| {
        if (!try freshEntry(d.handle, e.name)) {
            why.* = legacy_msg;
            return error.UnversionedState;
        }
    }
    return .fresh;
}

/// What may be in a data dir before the daemon's first start: images built
/// ahead of it, the installer's record and script copy (rootless install.sh
/// keeps both here) and its temp files, and what an interrupted first start
/// leaves. Anything else is state this build would take over unread.
fn freshEntry(data_fd: i32, name: []const u8) !bool {
    var b: [256]u8 = undefined;
    const st = try lstatAt(data_fd, try toZ(&b, name)) orelse return true;
    if (std.mem.eql(u8, name, "images") or std.mem.eql(u8, name, "lost+found")) return linux.S.ISDIR(st.mode);
    for ([_][]const u8{ ".install-state", "install.sh", store.fsutil.lock_name, format_file ++ ".tmp" }) |ok| {
        if (std.mem.eql(u8, name, ok)) return linux.S.ISREG(st.mode);
    }
    return std.mem.startsWith(u8, name, ".pelican.") and linux.S.ISREG(st.mode);
}

/// The FORMAT version; null when there is no FORMAT.
fn readFormat(data_fd: i32) error{BadFormat}!?u32 {
    const r = openat2(data_fd, format_file, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .NOCTTY = true, .CLOEXEC = true }, 0, resolve_strict);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return null,
        else => return error.BadFormat,
    }
    const fd: i32 = @intCast(r);
    defer closeFd(fd);
    const st = fstat(fd) catch return error.BadFormat;
    if (!linux.S.ISREG(st.mode)) return error.BadFormat;
    var buf: [format_max + 1]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const got = linux.read(fd, buf[n..].ptr, buf.len - n);
        switch (linux.errno(got)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.BadFormat,
        }
        if (got == 0) break;
        n += got;
    }
    if (n > format_max) return error.BadFormat;
    return parseFormat(buf[0..n]) orelse error.BadFormat;
}

/// `key = value` lines and `#` comments, exactly one numeric `format`.
fn parseFormat(text: []const u8) ?u32 {
    var version_found: ?u32 = null;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        if (!std.mem.eql(u8, std.mem.trim(u8, line[0..eq], " \t"), "format")) continue;
        if (version_found != null) return null; // two versions: which one? refuse
        version_found = std.fmt.parseInt(u32, std.mem.trim(u8, line[eq + 1 ..], " \t"), 10) catch return null;
    }
    return version_found;
}

/// State an older build kept in an instance dir and this one would ignore:
/// an alpha's marker of a workspace moved to remote storage (cannot be
/// fetched back), and the `profile` and `lifecycle` records, which set an
/// instance's limits and resume rules.
fn refuseUnsupported(a: std.mem.Allocator, io: std.Io, data_fd: i32, why: *[]const u8) !void {
    if (try lstatAt(data_fd, "instances") == null) return;
    const d = try reopenDir(data_fd, "instances", why);
    defer d.close(io);
    var it = d.iterate();
    var recorded: std.ArrayList([]const u8) = .empty;
    while (it.next(io) catch return unreadable(why)) |e| {
        // Dot names are half-created or half-destroyed dirs, never adopted.
        if (e.name.len == 0 or e.name[0] == '.') continue;
        var b: [300]u8 = undefined;
        const dir_st = try lstatAt(d.handle, try toZ(&b, e.name)) orelse continue;
        if (!linux.S.ISDIR(dir_st.mode)) continue;
        const marker = std.fmt.bufPrintZ(&b, "{s}/offloaded.json", .{e.name}) catch return unreadable(why);
        if (try lstatAt(d.handle, marker) != null) {
            why.* = try std.fmt.allocPrint(a, "instance '{s}' has its workspace in remote storage (instances/{s}/offloaded.json), which this version cannot read", .{ e.name, e.name });
            return error.Offloaded;
        }
        const profile = try lstatAt(d.handle, std.fmt.bufPrintZ(&b, "{s}/profile", .{e.name}) catch return unreadable(why)) != null;
        const lifecycle = try lstatAt(d.handle, std.fmt.bufPrintZ(&b, "{s}/lifecycle", .{e.name}) catch return unreadable(why)) != null;
        if (!profile and !lifecycle) continue;
        const what = if (profile and lifecycle) "profile, lifecycle" else if (profile) "profile" else "lifecycle";
        try recorded.append(a, try std.fmt.allocPrint(a, "'{s}' ({s})", .{ e.name, what }));
    }
    if (recorded.items.len == 0) return;
    std.mem.sort([]const u8, recorded.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    why.* = try std.fmt.allocPrint(a, "instances with profile or lifecycle records, which this version does not apply (they would get other limits and resume rules): {s}. Start the old version again and finish with them there, or destroy them there (`pelican destroy <name>`), then start this version", .{try std.mem.join(a, ", ", recorded.items)});
    return error.UnsupportedRecords;
}

fn unreadable(why: *[]const u8) error{IoFailed} {
    why.* = "cannot list the data directory";
    return error.IoFailed;
}

/// A fresh fd of `rel` under `dirfd` to iterate, so the pinned one is not moved.
fn reopenDir(dirfd: i32, rel: [*:0]const u8, why: *[]const u8) !std.Io.Dir {
    const r = openat2(dirfd, rel, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, resolve_strict);
    if (linux.errno(r) != .SUCCESS) return unreadable(why);
    return .{ .handle = @intCast(r) };
}

/// Open (creating when `create`) `instances/<id>/workspace` under the
/// trusted data dir fd. Each missing component is made with mkdirat and
/// re-opened O_NOFOLLOW from the previous fd; the final fd comes from one
/// openat2(RESOLVE_BENEATH|NO_SYMLINKS) off `data_fd`.
pub fn openWorkspace(data_fd: i32, id: []const u8, create: bool) Error!i32 {
    if (id.len == 0 or id.len > 64 or std.mem.indexOfAny(u8, id, "/\x00") != null or std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, "..")) return error.BadPath;
    var b: [128]u8 = undefined;
    if (create) {
        var cur = data_fd;
        defer if (cur != data_fd) closeFd(cur);
        for ([_][]const u8{ "instances", id, "workspace" }, [_]u32{ 0o700, 0o755, 0o755 }) |comp, m| {
            const zn = try toZ(&b, comp);
            const mk = linux.mkdirat(cur, zn, m);
            if (linux.errno(mk) != .SUCCESS and linux.errno(mk) != .EXIST) return mapErrno(linux.errno(mk));
            const r = linux.openat(cur, zn, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .NOTDIR, .LOOP => return error.PathEscapes,
                else => |e| return mapErrno(e),
            }
            if (cur != data_fd) closeFd(cur);
            cur = @intCast(r);
        }
    }
    const rel = std.fmt.bufPrintZ(&b, "instances/{s}/workspace", .{id}) catch return error.BadPath;
    const r = openat2(data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, resolve_strict);
    switch (linux.errno(r)) {
        .SUCCESS => return @intCast(r),
        .NOTDIR => return error.PathEscapes,
        else => |e| return mapErrno(e),
    }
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

pub fn failFor(comptime T: type, a: std.mem.Allocator, what: []const u8, rel: []const u8, e: Error) be.Outcome(T) {
    const c: []const u8 = switch (e) {
        error.PathEscapes, error.AccessDenied => protocol.code.permission_denied,
        error.NotFound => protocol.code.not_found,
        error.BadPath, error.NotRegularFile, error.IsDir => protocol.code.bad_params,
        error.TooLarge => protocol.code.too_large,
        error.NoSpace, error.DiskQuota => protocol.code.limit_reached,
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
        error.DiskQuota => "disk quota exceeded",
        error.TooLarge => "file too large",
        error.ChownFailed => "cannot give it to the instance's owner (chown failed); nothing was written",
        else => @errorName(e),
    };
    return .{ .fail = .{ .code = c, .message = std.fmt.allocPrint(a, "workspace: {s} '{s}': {s}", .{ what, rel[0..@min(rel.len, 200)], why }) catch why } };
}

/// Read from `rel` inside the workspace dir fd `ws` (from openWorkspace).
pub fn readIn(a: std.mem.Allocator, ws: i32, rel: []const u8, offset: u64, max: usize) be.Outcome(be.ReadResult) {
    const r = readInner(a, ws, rel, offset, max) catch |e| return failFor(be.ReadResult, a, "read", rel, e);
    return .{ .ok = r };
}

fn readInner(a: std.mem.Allocator, ws: i32, rel_in: []const u8, offset: u64, max: usize) Error!be.ReadResult {
    const rel = try checkRel(rel_in);
    const fd = try openRegular(ws, rel, .{ .ACCMODE = .RDONLY }, 0);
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

/// Host uid/gid the instance runs as. Given on a root daemon, whose
/// writes would otherwise be root-owned (and, under the unit's UMask=0027,
/// unreadable to the instance's sandbox user).
pub const Owner = struct { uid: u32, gid: u32 };

/// Give an fd we just created to `own` (fchown on the held fd, never by
/// path) with an explicit mode, so the daemon's umask does not matter.
fn handTo(fd: i32, own: Owner, mode: u32) Error!void {
    if (linux.errno(linux.fchown(fd, own.uid, own.gid)) != .SUCCESS) return error.ChownFailed;
    if (linux.errno(linux.fchmod(fd, mode)) != .SUCCESS) return error.ChownFailed;
}

/// Write (or append) `data` to `rel` inside the workspace dir fd `ws`,
/// creating missing parent dirs (each one checked: no links). With
/// `owner`, every dir and file this creates is fchown'ed to it (dirs 0755,
/// files 0644) and an existing file is fchown'ed back to it; a failed
/// chown fails the write and removes what this call created.
pub fn writeIn(a: std.mem.Allocator, ws: i32, rel: []const u8, data: []const u8, append: bool, owner: ?Owner) be.Outcome(u64) {
    writeInner(ws, rel, data, append, owner) catch |e| return failFor(u64, a, "write", rel, e);
    return .{ .ok = data.len };
}

/// `writeIn` with the error itself (the daemon words ENOSPC / EDQUOT).
pub fn writeInRaw(ws: i32, rel: []const u8, data: []const u8, append: bool, owner: ?Owner) Error!void {
    return writeInner(ws, rel, data, append, owner);
}

/// The parent dir of workspace-relative `rel` (opened beneath `ws`, no
/// links on the way; `ws` itself, not owned, for a top-level name) and
/// the last component.
fn openParent(ws: i32, rel_in: []const u8, buf: []u8) Error!struct { fd: i32, base: [*:0]const u8 } {
    const rel = try checkRel(rel_in);
    const slash = std.mem.lastIndexOfScalar(u8, rel, '/');
    const base = if (slash) |s| rel[s + 1 ..] else rel;
    if (base.len == 0 or std.mem.eql(u8, base, ".")) return error.BadPath;
    if (rel.len + 1 > buf.len) return error.BadPath;
    @memcpy(buf[0..rel.len], rel);
    buf[rel.len] = 0;
    const bz: [*:0]const u8 = @ptrCast(buf[rel.len - base.len ..].ptr);
    const s = slash orelse return .{ .fd = ws, .base = bz };
    if (s == 0) return error.BadPath;
    buf[s] = 0;
    const r = openat2(ws, @ptrCast(buf[0..s].ptr), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, resolve_strict);
    if (linux.errno(r) != .SUCCESS) return mapErrno(linux.errno(r));
    return .{ .fd = @intCast(r), .base = bz };
}

/// Rename the regular file `from` onto `to` (same directory, both
/// workspace-relative, card dx-limits uploads). Returns the file's size.
pub fn renameIn(ws: i32, from: []const u8, to: []const u8) Error!u64 {
    var b1: [4097]u8 = undefined;
    var b2: [4097]u8 = undefined;
    const pf = try openParent(ws, from, &b1);
    defer if (pf.fd != ws) closeFd(pf.fd);
    const pt = try openParent(ws, to, &b2);
    defer if (pt.fd != ws) closeFd(pt.fd);
    const st = (try lstatAt(pf.fd, pf.base)) orelse return error.NotFound;
    if (!linux.S.ISREG(st.mode)) return error.NotRegularFile;
    const r = linux.renameat(pf.fd, pf.base, pt.fd, pt.base);
    if (linux.errno(r) != .SUCCESS) return mapErrno(linux.errno(r));
    return st.size;
}

/// Remove the file `rel` (workspace-relative, no links on the way).
pub fn unlinkIn(ws: i32, rel: []const u8) Error!void {
    var b: [4097]u8 = undefined;
    const p = try openParent(ws, rel, &b);
    defer if (p.fd != ws) closeFd(p.fd);
    const r = linux.unlinkat(p.fd, p.base, 0);
    switch (linux.errno(r)) {
        .SUCCESS, .NOENT => {},
        else => |e| return mapErrno(e),
    }
}

/// Why `truncateHomeAs` refused (exit code of its helper; 0 = emptied).
pub const TruncateRefusal = enum(u8) {
    ok = 0,
    not_found = 10,
    escapes = 11,
    not_regular = 12,
    hard_linked = 13,
    wrong_owner = 14,
    access_denied = 15,
    drop_failed = 16,
    failed = 17,

    pub fn message(r: TruncateRefusal) []const u8 {
        return switch (r) {
            .ok => "emptied",
            .not_found => "no such file (write --home only empties a file that exists; it never creates one)",
            .escapes => "path leaves the agent home or goes through a symlink; refused",
            .not_regular => "not a regular file; refused",
            .hard_linked => "file has more than one hard link (it may be a host file linked in); refused, left untouched",
            .wrong_owner => "file is not owned by the instance; refused, left untouched",
            .access_denied => "permission denied for the instance's user",
            .drop_failed => "cannot switch to the instance's user; nothing was done",
            .failed => "truncate failed",
        };
    }
};

/// Empty the existing file `rel` beneath the agent home `home` (jf2-root2,
/// `write --home`). A forked helper drops to the instance's credentials
/// first (`as`: setgroups(0), gid, uid; null = keep ours, rootless), then
/// does ONE home-relative openat2(RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS)
/// with O_WRONLY|O_NOFOLLOW (never O_CREAT: nothing is ever created), and
/// truncates only when the opened fd is a regular file with one link owned
/// by `owner_uid`. Path checks run as the instance, so the daemon's own
/// privileges never reach a file the instance could not have emptied.
pub fn truncateHomeAs(home: i32, rel_in: []const u8, as: ?Owner, owner_uid: u32) Error!TruncateRefusal {
    const rel = try checkRel(rel_in);
    var b: [4097]u8 = undefined;
    const path = try toZ(&b, rel);
    const pid = linux.fork();
    switch (linux.errno(pid)) {
        .SUCCESS => {},
        else => return error.IoFailed,
    }
    if (pid == 0) linux.exit_group(@intFromEnum(truncateChild(home, path, as, owner_uid)));
    var st: u32 = 0;
    while (true) {
        const w = linux.waitpid(@intCast(pid), &st, 0);
        if (linux.errno(w) == .INTR) continue;
        if (linux.errno(w) != .SUCCESS) return error.IoFailed;
        break;
    }
    if (!linux.W.IFEXITED(st)) return error.IoFailed;
    return std.enums.fromInt(TruncateRefusal, linux.W.EXITSTATUS(st)) orelse error.IoFailed;
}

/// Child side of `truncateHomeAs`: raw syscalls only, then exit.
fn truncateChild(home: i32, path: [*:0]const u8, as: ?Owner, owner_uid: u32) TruncateRefusal {
    if (as) |o| {
        const no_groups = [0]linux.gid_t{};
        if (linux.errno(linux.setgroups(0, &no_groups)) != .SUCCESS) return .drop_failed;
        if (linux.errno(linux.setresgid(o.gid, o.gid, o.gid)) != .SUCCESS) return .drop_failed;
        if (linux.errno(linux.setresuid(o.uid, o.uid, o.uid)) != .SUCCESS) return .drop_failed;
    }
    const r = openat2(home, path, .{ .ACCMODE = .WRONLY, .NOFOLLOW = true, .CLOEXEC = true, .NOCTTY = true, .NONBLOCK = true }, 0, resolve_strict);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT, .NOTDIR => return .not_found,
        .LOOP, .XDEV => return .escapes,
        .ACCES, .PERM => return .access_denied,
        .ISDIR, .NXIO, .TXTBSY => return .not_regular,
        else => return .failed,
    }
    const fd: i32 = @intCast(r);
    const st = fstat(fd) catch return .failed;
    if (!linux.S.ISREG(st.mode)) return .not_regular;
    if (st.nlink != 1) return .hard_linked;
    if (st.uid != owner_uid) return .wrong_owner;
    if (linux.errno(linux.ftruncate(fd, 0)) != .SUCCESS) return .failed;
    return .ok;
}

/// Something this write created, to undo if handing it over fails. The
/// parent is instance-writable, so the name is only removed while it
/// still is the inode we made (dev+ino via lstat, no symlink follow).
/// Most dirs one write walks through (each held open for undo).
const max_depth = 512;

const Made = struct { parent: i32, name: [*:0]const u8, st: Stat };

fn sameInode(x: Stat, y: Stat) bool {
    return x.ino == y.ino and x.dev_major == y.dev_major and x.dev_minor == y.dev_minor;
}

/// Remove `m` if `parent/name` is still the inode we created; otherwise
/// leave it (the instance replaced it) and log.
fn undoMade(m: Made, is_dir: bool) void {
    const now = lstatAt(m.parent, m.name) catch null;
    if (now == null or !sameInode(now.?, m.st)) {
        std.log.warn("workspace: write cleanup: '{s}' was replaced meanwhile; left in place", .{std.mem.span(m.name)});
        return;
    }
    const r = linux.unlinkat(m.parent, m.name, if (is_dir) linux.AT.REMOVEDIR else 0);
    if (linux.errno(r) != .SUCCESS) std.log.warn("workspace: write cleanup: cannot remove '{s}': {s}", .{ std.mem.span(m.name), @tagName(linux.errno(r)) });
}

fn writeInner(ws: i32, rel_in: []const u8, data: []const u8, append: bool, owner: ?Owner) Error!void {
    const rel = try checkRel(rel_in);
    // Walk from the original workspace fd, one component at a time; never
    // re-resolve from the top. Every dir fd stays open until the end, so
    // a failed hand-over can undo what this call made (deepest first).
    var fds: [max_depth]i32 = undefined;
    var nfds: usize = 0;
    defer for (fds[0..nfds]) |f| closeFd(f);
    var made: [max_depth]Made = undefined;
    var nmade: usize = 0;
    var names: [4097]u8 = undefined;
    if (rel.len >= names.len) return error.BadPath;
    @memcpy(names[0..rel.len], rel);
    names[rel.len] = 0;
    errdefer {
        var k = nmade;
        while (k > 0) : (k -= 1) undoMade(made[k - 1], true);
    }
    var cur = ws;
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, rel, start, '/')) |slash| {
        const name = rel[start..slash];
        names[slash] = 0;
        const zn: [*:0]const u8 = @ptrCast(names[start..].ptr);
        start = slash + 1;
        if (name.len == 0 or std.mem.eql(u8, name, ".")) continue;
        if (nfds == fds.len) return error.BadPath; // deeper than max_depth
        const m = linux.mkdirat(cur, zn, 0o755);
        if (linux.errno(m) != .SUCCESS and linux.errno(m) != .EXIST) return mapErrno(linux.errno(m));
        const r = openat2(cur, zn, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, resolve_strict);
        if (linux.errno(r) != .SUCCESS) return mapErrno(linux.errno(r));
        const dfd: i32 = @intCast(r);
        fds[nfds] = dfd;
        nfds += 1;
        if (linux.errno(m) == .SUCCESS) if (owner) |own| {
            made[nmade] = .{ .parent = cur, .name = zn, .st = try fstat(dfd) };
            nmade += 1;
            try handTo(dfd, own, 0o755);
        };
        cur = dfd;
    }
    const name = rel[start..];
    if (name.len == 0 or std.mem.eql(u8, name, ".")) return error.BadPath;
    const zname: [*:0]const u8 = @ptrCast(names[start..].ptr);
    const wr: linux.O = .{ .ACCMODE = .WRONLY, .APPEND = append };
    var excl = wr;
    excl.CREAT = true;
    excl.EXCL = true;
    var created = false;
    const fd = blk: {
        if (owner == null) {
            var c = wr;
            c.CREAT = true;
            break :blk try openRegular(cur, name, c, 0o644);
        }
        // With an owner, tell a new file from an existing one: only a new
        // one gets the mode, and only a new one is removed on failure.
        if (openRegular(cur, name, excl, 0o644)) |f| {
            created = true;
            break :blk f;
        } else |e| if (e != error.Exists) return e;
        if (openRegular(cur, name, wr, 0)) |f| break :blk f else |e| if (e != error.NotFound) return e;
        // Removed between the two opens: create it once more, then give up.
        const f = try openRegular(cur, name, excl, 0o644);
        created = true;
        break :blk f;
    };
    defer closeFd(fd);
    if (owner) |own| {
        const st = try fstat(fd);
        const ok = if (created) handTo(fd, own, 0o644) else if (linux.errno(linux.fchown(fd, own.uid, own.gid)) != .SUCCESS) error.ChownFailed;
        ok catch |e| {
            if (created) undoMade(.{ .parent = cur, .name = zname, .st = st }, false);
            return e;
        };
    }
    // From here the dirs and file belong to the instance: keep them even
    // if writing fails.
    nmade = 0;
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
    const wsfd = try openDirNoFollow(ws);
    defer closeFd(wsfd);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = outside, .data = "secret" });
    try symlink("/etc/passwd", try std.fs.path.join(a, &.{ ws, "passwd" }));
    try symlink(outside, try std.fs.path.join(a, &.{ ws, "out" }));
    try symlink("/etc", try std.fs.path.join(a, &.{ ws, "etc" }));
    try symlink(root, try std.fs.path.join(a, &.{ ws, "up" }));

    // Reads through a symlink (file or dir component) are refused.
    for ([_][]const u8{ "passwd", "out", "etc/passwd", "up/outside.txt", "../outside.txt", "a/../../outside.txt", "/etc/passwd" }) |p| {
        const r = readIn(a, wsfd, p, 0, 4096);
        if (r != .fail) {
            std.debug.print("read of '{s}' was allowed: {s}\n", .{ p, r.ok.data[0..@min(r.ok.data.len, 40)] });
            return error.EscapeAllowed;
        }
    }
    // Writes through a symlink are refused and the target is unchanged.
    for ([_][]const u8{ "out", "up/outside.txt", "../outside.txt", "/tmp/x", "up/new.txt" }) |p| {
        const r = writeIn(a, wsfd, p, "pwned", false, null);
        if (r != .fail) {
            std.debug.print("write of '{s}' was allowed\n", .{p});
            return error.EscapeAllowed;
        }
        try testing.expect(writeIn(a, wsfd, p, "pwned", true, null) == .fail);
    }
    const after = try std.Io.Dir.cwd().readFileAlloc(io, outside, a, .limited(64));
    try testing.expectEqualStrings("secret", after);
    try testing.expect(std.Io.Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ root, "new.txt" }), .{}) == error.FileNotFound);

    // Normal files still work, including nested dirs created on write.
    try testing.expectEqual(@as(u64, 5), writeIn(a, wsfd, "sub/dir/f.bin", "hello", false, null).ok);
    try testing.expectEqual(@as(u64, 3), writeIn(a, wsfd, "sub/dir/f.bin", "\x00\xff!", true, null).ok);
    const r = readIn(a, wsfd, "sub/dir/f.bin", 4, 100).ok;
    try testing.expectEqualSlices(u8, "o\x00\xff!", r.data);
    try testing.expect(r.eof);
    try testing.expectEqual(@as(u64, 8), r.size);
    try testing.expectEqual(@as(u64, 2), writeIn(a, wsfd, "sub/dir/f.bin", "ok", false, null).ok);
    try testing.expectEqualSlices(u8, "ok", readIn(a, wsfd, "sub/dir/f.bin", 0, 100).ok.data);
    try testing.expectEqualStrings(protocol.code.not_found, readIn(a, wsfd, "missing", 0, 1).fail.code);
}

fn ownerOf(a: std.mem.Allocator, root: []const u8, rel: []const u8) !Stat {
    var b: [512]u8 = undefined;
    const st = try lstatAt(linux.AT.FDCWD, z(&b, try std.fs.path.join(a, &.{ root, rel })));
    return st orelse error.FileNotFound;
}

test "jf2-root2: write --home empties only an instance-owned single-link regular file, as the instance; symlink, hard link, missing file refused and untouched (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const cwd = std.Io.Dir.cwd();
    const root = try tmpDir(a, "home");
    defer cwd.deleteTree(io, root) catch {};
    const home = try std.fs.path.join(a, &.{ root, "home" });
    const host = try std.fs.path.join(a, &.{ root, "host-secret" });
    try cwd.createDirPath(io, home);
    try cwd.writeFile(io, .{ .sub_path = host, .data = "host data" });
    const own: Owner = .{ .uid = 4261, .gid = 4262 };
    var b: [512]u8 = undefined;
    _ = linux.chown(z(&b, home), own.uid, own.gid);
    const big = try std.fs.path.join(a, &.{ home, "big.log" });
    try cwd.writeFile(io, .{ .sub_path = big, .data = "x" ** 4096 });
    _ = linux.chown(z(&b, big), own.uid, own.gid);
    try symlink(host, try std.fs.path.join(a, &.{ home, "lnk" }));
    var b2: [512]u8 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.link(z(&b, host), z(&b2, try std.fs.path.join(a, &.{ home, "hl" })))));
    // A host file chowned to the instance and hard-linked in: still refused.
    const host2 = try std.fs.path.join(a, &.{ root, "host-owned-by-inst" });
    try cwd.writeFile(io, .{ .sub_path = host2, .data = "keep me" });
    _ = linux.chown(z(&b, host2), own.uid, own.gid);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.link(z(&b, host2), z(&b2, try std.fs.path.join(a, &.{ home, "hl2" })))));
    const rootf = try std.fs.path.join(a, &.{ home, "root-file" });
    try cwd.writeFile(io, .{ .sub_path = rootf, .data = "root" });
    _ = linux.chmod(z(&b, rootf), 0o666);
    try cwd.createDirPath(io, try std.fs.path.join(a, &.{ home, "dir" }));
    const hfd = try openDirNoFollow(home);
    defer closeFd(hfd);
    try testing.expectEqual(TruncateRefusal.escapes, try truncateHomeAs(hfd, "lnk", own, own.uid));
    // A root-owned host file linked in: the instance cannot even open it.
    try testing.expectEqual(TruncateRefusal.access_denied, try truncateHomeAs(hfd, "hl", own, own.uid));
    try testing.expectEqual(TruncateRefusal.hard_linked, try truncateHomeAs(hfd, "hl2", own, own.uid));
    try testing.expectEqual(TruncateRefusal.wrong_owner, try truncateHomeAs(hfd, "root-file", own, own.uid));
    try testing.expectEqual(TruncateRefusal.not_found, try truncateHomeAs(hfd, "missing/new.txt", own, own.uid));
    try testing.expectEqual(TruncateRefusal.not_found, try truncateHomeAs(hfd, "missing.txt", own, own.uid));
    try testing.expectEqual(TruncateRefusal.not_regular, try truncateHomeAs(hfd, "dir", own, own.uid));
    try testing.expectError(error.BadPath, truncateHomeAs(hfd, "../host-secret", own, own.uid));
    // Nothing was created, no host file touched.
    try testing.expect((try lstatAt(linux.AT.FDCWD, z(&b, try std.fs.path.join(a, &.{ home, "missing.txt" })))) == null);
    try testing.expect((try lstatAt(linux.AT.FDCWD, z(&b, try std.fs.path.join(a, &.{ home, "missing" })))) == null);
    try testing.expectEqual(@as(u64, 9), (try ownerOf(a, root, "host-secret")).size);
    try testing.expectEqual(@as(u64, 7), (try ownerOf(a, root, "host-owned-by-inst")).size);
    try testing.expectEqual(@as(u64, 4), (try ownerOf(a, home, "root-file")).size);
    // The instance's own file is emptied.
    try testing.expectEqual(TruncateRefusal.ok, try truncateHomeAs(hfd, "big.log", own, own.uid));
    try testing.expectEqual(@as(u64, 0), (try ownerOf(a, home, "big.log")).size);
}

test "workspace write with an owner: every created file and dir is fchown'ed to it, mode set regardless of umask" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const ws = try tmpDir(a, "own");
    defer std.Io.Dir.cwd().deleteTree(io, ws) catch {};
    const wsfd = try openDirNoFollow(ws);
    defer closeFd(wsfd);
    const own: Owner = .{ .uid = 4251, .gid = 4252 };
    // B1: the daemon unit runs with UMask=0027; files must still be readable.
    const old = linux.syscall1(.umask, 0o077);
    defer _ = linux.syscall1(.umask, old);
    try testing.expectEqual(@as(u64, 2), writeIn(a, wsfd, "notes.txt", "hi", false, own).ok);
    try testing.expectEqual(@as(u64, 1), writeIn(a, wsfd, "a/b/c.txt", "x", false, own).ok);
    for ([_][]const u8{ "notes.txt", "a/b/c.txt" }) |f| {
        const st = try ownerOf(a, ws, f);
        try testing.expectEqual(own.uid, st.uid);
        try testing.expectEqual(@as(u32, 0o644), st.mode & 0o7777);
    }
    for ([_][]const u8{ "a", "a/b" }) |d| {
        const st = try ownerOf(a, ws, d);
        try testing.expectEqual(own.uid, st.uid);
        try testing.expectEqual(@as(u32, 0o755), st.mode & 0o7777);
    }
    // Overwrite and append keep it instance-owned, and keep an existing mode.
    var b: [512]u8 = undefined;
    _ = linux.chmod(z(&b, try std.fs.path.join(a, &.{ ws, "notes.txt" })), 0o700);
    try testing.expectEqual(@as(u64, 3), writeIn(a, wsfd, "notes.txt", "new", false, own).ok);
    try testing.expectEqual(@as(u64, 1), writeIn(a, wsfd, "notes.txt", "!", true, own).ok);
    const st = try ownerOf(a, ws, "notes.txt");
    try testing.expectEqual(own.uid, st.uid);
    try testing.expectEqual(@as(u32, 0o700), st.mode & 0o7777);
    try testing.expectEqualSlices(u8, "new!", readIn(a, wsfd, "notes.txt", 0, 10).ok.data);
    // A root-owned file left by an older daemon is handed back on overwrite.
    _ = linux.chown(z(&b, try std.fs.path.join(a, &.{ ws, "notes.txt" })), 0, 0);
    try testing.expectEqual(@as(u64, 1), writeIn(a, wsfd, "notes.txt", "y", false, own).ok);
    try testing.expectEqual(own.uid, (try ownerOf(a, ws, "notes.txt")).uid);
    // No owner (rootless): nothing chown'ed.
    try testing.expectEqual(@as(u64, 1), writeIn(a, wsfd, "plain/p.txt", "p", false, null).ok);
    try testing.expectEqual(@as(u32, 0), (try ownerOf(a, ws, "plain/p.txt")).uid);
}

test "workspace write with an owner: a failure after mkdir removes every dir it made, deepest first; a replaced name is left alone" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const ws = try tmpDir(a, "undo");
    defer std.Io.Dir.cwd().deleteTree(io, ws) catch {};
    const wsfd = try openDirNoFollow(ws);
    defer closeFd(wsfd);
    const own: Owner = .{ .uid = 4251, .gid = 4252 };
    try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ ws, "keep" }));
    // d/e/f are made, then the leaf name is too long: all three go, keep stays.
    const long = "x" ** 300;
    try testing.expect(writeIn(a, wsfd, "keep/d/e/f/" ++ long, "x", false, own) == .fail);
    try testing.expect((try lstatAt(wsfd, "keep/d")) == null);
    try testing.expect((try lstatAt(wsfd, "keep")) != null);
    // undo checks dev+ino: a dir swapped in under the same name stays.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mkdirat(wsfd, "swap", 0o755)));
    const first = (try lstatAt(wsfd, "swap")).?;
    // The instance moves ours aside and puts its own dir there.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.renameat(wsfd, "swap", wsfd, "old")));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mkdirat(wsfd, "swap", 0o755)));
    const second = (try lstatAt(wsfd, "swap")).?;
    try testing.expect(!sameInode(first, second));
    undoMade(.{ .parent = wsfd, .name = "swap", .st = first }, true);
    try testing.expect((try lstatAt(wsfd, "swap")) != null);
    undoMade(.{ .parent = wsfd, .name = "swap", .st = second }, true);
    try testing.expect((try lstatAt(wsfd, "swap")) == null);
}

test "workspace write with an owner: a failed chown fails the write and leaves nothing behind (real, forked)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const ws = try tmpDir(a, "ownfail");
    defer std.Io.Dir.cwd().deleteTree(io, ws) catch {};
    var b: [512]u8 = undefined;
    _ = linux.chmod(z(&b, ws), 0o777);
    const wsfd = try openDirNoFollow(ws);
    defer closeFd(wsfd);
    var args: @import("../isolation/sys.zig").CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const sys = @import("../isolation/sys.zig");
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        // Child: an unprivileged writer cannot chown, like a daemon without CAP_CHOWN.
        if (!sys.ok(linux.setresgid(65534, 65534, 65534))) linux.exit_group(10);
        if (!sys.ok(linux.setresuid(65534, 65534, 65534))) linux.exit_group(11);
        var buf: [4096]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        const own: Owner = .{ .uid = 4251, .gid = 4252 };
        const r1 = writeIn(fba.allocator(), wsfd, "f.txt", "x", false, own);
        if (r1 != .fail) linux.exit_group(12);
        if (std.mem.indexOf(u8, r1.fail.message, "owner") == null) linux.exit_group(13);
        if (writeIn(fba.allocator(), wsfd, "d/e/f.txt", "x", false, own) != .fail) linux.exit_group(14);
        if ((lstatAt(wsfd, "f.txt") catch linux.exit_group(15)) != null) linux.exit_group(16);
        if ((lstatAt(wsfd, "d") catch linux.exit_group(17)) != null) linux.exit_group(18);
        linux.exit_group(0);
    }
    const status = try sys.waitPid(@intCast(rc));
    try testing.expectEqual(@as(u32, 0), sys.exitCode(status));
}

test "workspace read/write refuses FIFOs and directories without blocking" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const ws = try tmpDir(a, "fifo");
    defer std.Io.Dir.cwd().deleteTree(io, ws) catch {};
    const wsfd = try openDirNoFollow(ws);
    defer closeFd(wsfd);
    var b: [512]u8 = undefined;
    const fifo = try std.fs.path.join(a, &.{ ws, "pipe" });
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(linux.AT.FDCWD, z(&b, fifo), linux.S.IFIFO | 0o600, 0)));
    try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ ws, "d" }));
    try testing.expect(readIn(a, wsfd, "pipe", 0, 10) == .fail);
    try testing.expect(writeIn(a, wsfd, "pipe", "x", true, null) == .fail);
    try testing.expect(readIn(a, wsfd, "d", 0, 10) == .fail);
    try testing.expect(writeIn(a, wsfd, "d", "x", false, null) == .fail);
}

test "openat2 probe: ENOSYS fails closed as kernel too old" {
    try probeOpenat2(); // this host has it
    try testing.expectError(error.KernelTooOld, probeResult(.NOSYS));
    try probeResult(.SUCCESS);
}

test "openat2 ENOSYS: blamed on a seccomp filter on 5.6+, on the kernel before" {
    // B2: RestrictSUIDSGID=yes made ENOSYS on 6.8, reported as "kernel too old".
    try testing.expectEqualStrings(openat2_filtered_msg, nosysMsgFor("6.8.0-151-generic"));
    try testing.expectEqualStrings(openat2_filtered_msg, nosysMsgFor("5.6.0"));
    try testing.expectEqualStrings(openat2_filtered_msg, nosysMsgFor("5.15.0-1+deb"));
    try testing.expectEqualStrings(kernel_too_old_msg, nosysMsgFor("5.4.0-200-generic"));
    try testing.expectEqualStrings(kernel_too_old_msg, nosysMsgFor("4.19.0"));
    try testing.expectEqualStrings(kernel_too_old_msg, nosysMsgFor("garbage"));
    try testing.expect(std.mem.indexOf(u8, openat2_filtered_msg, "RestrictSUIDSGID") != null);
}

test "trusted dir walk: creates, refuses symlinks, foreign owners and writable ancestors" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "trust");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    var b1: [512]u8 = undefined;
    _ = linux.chmod(z(&b1, root), 0o700);
    // Creates missing components; final dir gets the mode.
    const fd = try openTrustedDir(try std.fs.path.join(a, &.{ root, "x/y" }), 0o700, true, null);
    try testing.expectEqual(@as(u32, 0o700), (try fstat(fd)).mode & 0o7777);
    closeFd(fd);
    // A symlinked component is refused.
    try symlink(try std.fs.path.join(a, &.{ root, "x" }), try std.fs.path.join(a, &.{ root, "lnk" }));
    try testing.expectError(error.Untrusted, openTrustedDir(try std.fs.path.join(a, &.{ root, "lnk/y" }), 0o700, false, null));
    try testing.expectError(error.BadPath, openTrustedDir("rel/path", 0o700, true, null));
    // An existing leaf that was group/other writable is refused, not chmod'ed into trust.
    _ = linux.chmod(z(&b1, try std.fs.path.join(a, &.{ root, "x/y" })), 0o777);
    var why0: []const u8 = "";
    try testing.expectError(error.Untrusted, openTrustedDir(try std.fs.path.join(a, &.{ root, "x/y" }), 0o700, true, &why0));
    try testing.expect(std.mem.indexOf(u8, why0, "already existed") != null);
    _ = linux.chmod(z(&b1, try std.fs.path.join(a, &.{ root, "x/y" })), 0o700);
    try testing.expectError(error.BadPath, openTrustedDir(try std.fs.path.join(a, &.{ root, "x/../x" }), 0o700, true, null));
    // A world-writable, non-sticky ancestor is refused.
    const ww = try std.fs.path.join(a, &.{ root, "ww" });
    try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ ww, "d" }));
    _ = linux.chmod(z(&b1, ww), 0o777);
    var why: []const u8 = "";
    try testing.expectError(error.Untrusted, openTrustedDir(try std.fs.path.join(a, &.{ ww, "d" }), 0o700, false, &why));
    try testing.expect(std.mem.indexOf(u8, why, "ancestor") != null);
    // Sticky + root-owned (like /tmp) is fine; sticky but ours is not.
    try testing.expect(trustedAncestor(.{ .mode = linux.S.IFDIR | 0o1777, .uid = 0, .nlink = 2, .ino = 1, .dev_major = 0, .dev_minor = 0, .size = 0 }, 1000));
    try testing.expect(!trustedAncestor(.{ .mode = linux.S.IFDIR | 0o1777, .uid = 1000, .nlink = 2, .ino = 1, .dev_major = 0, .dev_minor = 0, .size = 0 }, 1000));
    try testing.expect(!trustedAncestor(.{ .mode = linux.S.IFDIR | 0o755, .uid = 1234, .nlink = 2, .ino = 1, .dev_major = 0, .dev_minor = 0, .size = 0 }, 1000));
    if (linux.geteuid() == 0) {
        const other = try std.fs.path.join(a, &.{ root, "other" });
        try std.Io.Dir.cwd().createDirPath(io, other);
        _ = linux.chown(z(&b1, other), 65534, 65534);
        try testing.expectError(error.Untrusted, openTrustedDir(other, 0o700, false, null));
    }
}

test "workspace opens from the data dir fd; a symlinked instance dir is refused" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "wsfd");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const data = try openTrustedDir(try std.fs.path.join(a, &.{ root, "data" }), 0o700, true, null);
    defer closeFd(data);
    const ws = try openWorkspace(data, "web", true);
    try testing.expectEqual(@as(u64, 2), writeIn(a, ws, "a/b/c.txt", "hi", false, null).ok);
    closeFd(ws);
    const ws2 = try openWorkspace(data, "web", false);
    try testing.expectEqualSlices(u8, "hi", readIn(a, ws2, "a/b/c.txt", 0, 10).ok.data);
    closeFd(ws2);
    // instances/evil -> outside: refused on open and on create.
    const outside = try std.fs.path.join(a, &.{ root, "outside" });
    try std.Io.Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ outside, "workspace" }));
    try symlink(outside, try std.fs.path.join(a, &.{ root, "data/instances/evil" }));
    try testing.expectError(error.PathEscapes, openWorkspace(data, "evil", false));
    try testing.expectError(error.PathEscapes, openWorkspace(data, "evil", true));
    try testing.expectError(error.BadPath, openWorkspace(data, "..", true));
    try testing.expectError(error.BadPath, openWorkspace(data, "a/b", true));
    try testing.expectError(error.NotFound, openWorkspace(data, "missing", false));
}

fn testMtime(a: std.mem.Allocator, dirfd: i32, name: []const u8) ![]const u8 {
    var x: linux.Statx = undefined;
    const r = linux.statx(dirfd, try a.dupeZ(u8, name), linux.AT.SYMLINK_NOFOLLOW, .{ .MTIME = true }, &x);
    if (linux.errno(r) != .SUCCESS) return error.IoFailed;
    return std.fmt.allocPrint(a, "{d}.{d:0>9}", .{ x.mtime.sec, x.mtime.nsec });
}

/// Every entry under `path`, and `path` itself, with mode, inode, mtime and
/// contents, in name order.
pub fn testSnapshot(a: std.mem.Allocator, io: std.Io, path: []const u8) ![]const u8 {
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var lines: std.ArrayList([]const u8) = .empty;
    var walker = try dir.walk(a);
    defer walker.deinit();
    while (try walker.next(io)) |e| {
        var b: [1024]u8 = undefined;
        const st = (try lstatAt(dir.handle, try toZ(&b, e.path))).?;
        const data = if (linux.S.ISREG(st.mode)) try dir.readFileAlloc(io, e.path, a, .limited(1 << 16)) else "";
        try lines.append(a, try std.fmt.allocPrint(a, "{s} {o} {d} {s} {s}", .{ e.path, st.mode, st.ino, try testMtime(a, dir.handle, e.path), data }));
    }
    std.mem.sort([]const u8, lines.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    const self = (try lstatAt(linux.AT.FDCWD, try toZ(try a.alloc(u8, path.len + 1), path))).?;
    try lines.append(a, try std.fmt.allocPrint(a, ". {o} {d} {s}", .{ self.mode, self.ino, try testMtime(a, linux.AT.FDCWD, path) }));
    return std.mem.join(a, "\n", lines.items);
}

const TestData = struct {
    a: std.mem.Allocator,
    path: []const u8,
    dir: std.Io.Dir,

    /// A new empty data dir, mode 0750 so that a chmod on refusal shows.
    fn make(a: std.mem.Allocator, root: []const u8, name: []const u8) !TestData {
        const io = testing.io;
        const path = try std.fs.path.join(a, &.{ root, name });
        try std.Io.Dir.cwd().createDirPath(io, path);
        _ = linux.chmod((try a.dupeZ(u8, path)).ptr, 0o750);
        return .{ .a = a, .path = path, .dir = try std.Io.Dir.cwd().openDir(io, path, .{}) };
    }
    fn file(t: TestData, name: []const u8, data: []const u8) !void {
        if (std.fs.path.dirname(name)) |d| try t.dir.createDirPath(testing.io, d);
        try t.dir.writeFile(testing.io, .{ .sub_path = name, .data = data });
    }
    fn refused(t: TestData, want: anyerror, msg: []const u8) !void {
        const before = try testSnapshot(t.a, testing.io, t.path);
        var why: []const u8 = "";
        try testing.expectError(want, openDataDir(t.a, testing.io, t.path, &why));
        try testing.expectEqualStrings(msg, why);
        try testing.expectEqualStrings(before, try testSnapshot(t.a, testing.io, t.path));
    }
    fn opened(t: TestData) !void {
        var why: []const u8 = "";
        var d = openDataDir(t.a, testing.io, t.path, &why) catch |e| {
            std.debug.print("{s}: {s}\n", .{ t.path, why });
            return e;
        };
        d.lock.release();
        closeFd(d.fd);
    }
};

test "FORMAT: a fresh data dir gets format 4; a current one is left alone" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "fmt-fresh");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    // Not there yet.
    var why: []const u8 = "";
    const new = try std.fs.path.join(a, &.{ root, "new/data" });
    var d = try openDataDir(a, io, new, &why);
    d.lock.release();
    closeFd(d.fd);

    // What the installer and `image create` leave before the first start.
    const t = try TestData.make(a, root, "installed");
    try t.file("images/host/layer/f", "x");
    try t.file(".install-state", "v 1\n");
    try t.file("install.sh", "#!/bin/sh\n");
    try t.file(".pelican.a1b2c3", "");
    try t.file("store.lock", "1\n");
    try t.file("FORMAT.tmp", "form");
    try t.opened();
    const want = "format = 4\nwritten_by = pelican " ++ version ++ "\n";
    try testing.expectEqualStrings(want, try t.dir.readFileAlloc(io, "FORMAT", a, .limited(4096)));

    // Format 4 is accepted unchanged, with whatever state it holds.
    const cur = try TestData.make(a, root, "current");
    const text = "# c\nformat = 4\nwritten_by = pelican 0.0.1\nlater_key = y\n";
    try cur.file("FORMAT", text);
    try cur.file("instances/a/meta.json", "{}");
    try cur.file("instances/.trash-b/offloaded.json", "{}");
    try cur.file("journal/MANIFEST", "m");
    try cur.opened();
    try testing.expectEqualStrings(text, try cur.dir.readFileAlloc(io, "FORMAT", a, .limited(4096)));
}

test "FORMAT: other formats, unversioned state and bad markers are refused with nothing changed" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "fmt-refuse");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    var n: usize = 0;
    const next = struct {
        fn f(al: std.mem.Allocator, r: []const u8, i: *usize) !TestData {
            i.* += 1;
            return TestData.make(al, r, try std.fmt.allocPrint(al, "d{d}", .{i.*}));
        }
    }.f;

    for ([_]u32{ 0, 3, 5 }) |v| {
        const t = try next(a, root, &n);
        try t.file("FORMAT", try std.fmt.allocPrint(a, "format = {d}\n", .{v}));
        try t.refused(error.UnsupportedFormat, try std.fmt.allocPrint(a, "unsupported data directory format: expected 4, found {d}", .{v}));
    }
    for ([_][]const u8{ "instances/a/meta.json", "journal/seg-1.log", "journal.seq", "daemon.starts", "store/x", "migrate-backup/x", "something-else" }) |p| {
        const t = try next(a, root, &n);
        try t.file(p, "old");
        try t.refused(error.UnversionedState, legacy_msg);
    }
    // An allowed name of the wrong kind is not allowed.
    const k = try next(a, root, &n);
    try k.file("images", "not a dir");
    try k.refused(error.UnversionedState, legacy_msg);

    for ([_][]const u8{ "", "format = x\n", "format = 4\nformat = 4\n", "junk\n", "written_by = p\n", "format = 4\n" ++ "#" ** 5000 }) |text| {
        const t = try next(a, root, &n);
        try t.file("FORMAT", text);
        try t.refused(error.BadFormat, bad_format_msg);
    }
    // Not a regular file: a symlink (even to a good marker) or a directory.
    const s = try next(a, root, &n);
    try s.file("real", "format = 4\n");
    try symlink("real", try std.fs.path.join(a, &.{ s.path, "FORMAT" }));
    try s.refused(error.BadFormat, bad_format_msg);
    const dd = try next(a, root, &n);
    try dd.file("FORMAT/x", "");
    try dd.refused(error.BadFormat, bad_format_msg);

    const off = try next(a, root, &n);
    try off.file("FORMAT", "format = 4\n");
    try off.file("instances/gone/offloaded.json", "{}");
    try off.refused(error.Offloaded, "instance 'gone' has its workspace in remote storage (instances/gone/offloaded.json), which this version cannot read");
}

test "FORMAT: a data dir another process holds is error.Locked" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "fmt-lock");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const t = try TestData.make(a, root, "data");
    var why: []const u8 = "";
    var held = try openDataDir(a, io, t.path, &why);
    defer {
        held.lock.release();
        closeFd(held.fd);
    }
    try testing.expectError(error.Locked, openDataDir(a, io, t.path, &why));
    try testing.expect(std.mem.indexOf(u8, why, "locked") != null);
}

test "finding 4: instances with profile or lifecycle records are refused by name, unchanged; without them it opens" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "fmt-records");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const t = try TestData.make(a, root, "data");
    try t.file("FORMAT", "format = 4\n");
    try t.file("instances/small/meta.json", "{}");
    try t.file("instances/small/profile", "profile=restricted\npids_max=64\n");
    try t.file("instances/hand/lifecycle", "name=manual\nmode=manual\n");
    try t.file("instances/plain/meta.json", "{}");
    // Half-made or half-destroyed dirs are never adopted.
    try t.file("instances/.trash-x/profile", "p");
    try t.refused(error.UnsupportedRecords, "instances with profile or lifecycle records, which this version does not apply (they would get other limits and resume rules): 'hand' (lifecycle), 'small' (profile). Start the old version again and finish with them there, or destroy them there (`pelican destroy <name>`), then start this version");
    try t.dir.deleteTree(io, "instances/small");
    try t.dir.deleteTree(io, "instances/hand");
    try t.opened();
}

test "finding 6: a start that loses the lock changes nothing, and one that fails the check under the lock does not chmod or rewrite the lock file" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "fmt-contend");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const t = try TestData.make(a, root, "data");
    try t.file("FORMAT", "format = 4\n");
    try t.file("store.lock", "12345\n");
    const held = try t.dir.openFile(io, "store.lock", .{ .mode = .read_write });
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.flock(held.handle, LOCK_EX | LOCK_NB)));
    try t.refused(error.Locked, "store is locked by another process (advisory pid 12345); is another pelican daemon running on this data dir?");
    held.close(io);
}

fn testNewerFormat() void {
    std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = test_format_path, .data = "format = 5\n" }) catch unreachable;
}
var test_format_path: []const u8 = "";

test "finding 6: a dir that turns bad before the lock keeps its mode and lock file" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const root = try tmpDir(a, "fmt-turned");
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const t = try TestData.make(a, root, "data");
    try t.file("FORMAT", "format = 4\n");
    try t.file("store.lock", "12345\n");
    test_format_path = try std.fs.path.join(a, &.{ t.path, "FORMAT" });
    test_before_lock = testNewerFormat;
    defer test_before_lock = null;
    var why: []const u8 = "";
    try testing.expectError(error.UnsupportedFormat, openDataDir(a, io, t.path, &why));
    try testing.expectEqualStrings("12345\n", try t.dir.readFileAlloc(io, "store.lock", a, .limited(64)));
    var b: [1024]u8 = undefined;
    try testing.expectEqual(@as(u32, 0o750), (try lstatAt(linux.AT.FDCWD, try toZ(&b, t.path))).?.mode & 0o7777);
}
