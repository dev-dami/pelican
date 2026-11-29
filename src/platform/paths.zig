//! Well-known directories for root and rootless runs, plus the run-dir
//! safety check. Env overrides (tests, packaging): PELICAN_DATA_DIR,
//! PELICAN_RUN_DIR, PELICAN_CONFIG (a dir, or a path ending in .toml).
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");

pub const Mode = enum { root, rootless };

pub const socket_name = "pelican.sock";
pub const config_file_name = "pelican.toml";

pub const Paths = struct {
    /// pelican.toml lives here.
    config_dir: []const u8,
    /// Instances, journal, checkpoints, images.
    data_dir: []const u8,
    /// Socket and pid file. Volatile.
    run_dir: []const u8,
    /// `<run_dir>/pelican.sock`.
    socket: []const u8,
    /// `<config_dir>/pelican.toml`, or PELICAN_CONFIG when it names a file.
    config_file: []const u8 = "",
    /// True when no usable home was found and config/data fell back to
    /// /tmp/pelican-<uid> (volatile; doctor warns).
    home_fallback: bool = false,
};

pub const Error = error{ OutOfMemory, NoHome };

/// root: /etc/pelican, /var/lib/pelican, /run/pelican.
/// rootless: $XDG_CONFIG_HOME/pelican, $XDG_DATA_HOME/pelican,
/// $XDG_RUNTIME_DIR/pelican. Fallbacks: HOME (only if it is a dir we own),
/// else the passwd home (same rule), else /tmp/pelican-<uid>/{config,data};
/// run dir falls back to /tmp/pelican-<uid>. XDG_RUNTIME_DIR is ignored when
/// it is not a directory owned by the effective uid (e.g. under setpriv
/// with root's environment). Never returns NoHome (kept for the contract).
pub fn resolvePaths(arena: std.mem.Allocator, mode: Mode, env: *const std.process.Environ.Map) Error!Paths {
    return resolvePathsUid(arena, mode, env, linux.geteuid());
}

pub fn resolvePathsUid(arena: std.mem.Allocator, mode: Mode, env: *const std.process.Environ.Map, uid: linux.uid_t) error{OutOfMemory}!Paths {
    const j = std.fs.path.join;
    var p: Paths = switch (mode) {
        .root => .{
            .config_dir = "/etc/pelican",
            .data_dir = "/var/lib/pelican",
            .run_dir = "/run/pelican",
            .socket = "",
        },
        .rootless => blk: {
            const tmp_base = try std.fmt.allocPrint(arena, "/tmp/pelican-{d}", .{uid});
            const home = try findHome(arena, env, uid);
            const config_dir = if (nonEmpty(env.get("XDG_CONFIG_HOME"))) |x|
                try j(arena, &.{ x, "pelican" })
            else if (home) |h|
                try j(arena, &.{ h, ".config", "pelican" })
            else
                try j(arena, &.{ tmp_base, "config" });
            const data_dir = if (nonEmpty(env.get("XDG_DATA_HOME"))) |x|
                try j(arena, &.{ x, "pelican" })
            else if (home) |h|
                try j(arena, &.{ h, ".local", "share", "pelican" })
            else
                try j(arena, &.{ tmp_base, "data" });
            const run_dir = if (nonEmpty(env.get("XDG_RUNTIME_DIR"))) |x| (if (ownedDir(arena, x, uid))
                try j(arena, &.{ x, "pelican" })
            else
                tmp_base) else tmp_base;
            const used_fallback = home == null and
                (nonEmpty(env.get("XDG_CONFIG_HOME")) == null or nonEmpty(env.get("XDG_DATA_HOME")) == null);
            break :blk .{
                .config_dir = config_dir,
                .data_dir = data_dir,
                .run_dir = run_dir,
                .socket = "",
                .home_fallback = used_fallback,
            };
        },
    };
    if (nonEmpty(env.get("PELICAN_DATA_DIR"))) |x| p.data_dir = x;
    if (nonEmpty(env.get("PELICAN_RUN_DIR"))) |x| p.run_dir = x;
    if (nonEmpty(env.get("PELICAN_CONFIG"))) |x| {
        if (std.mem.endsWith(u8, x, ".toml")) {
            p.config_file = x;
            p.config_dir = std.fs.path.dirname(x) orelse ".";
        } else p.config_dir = x;
    }
    if (p.config_file.len == 0) p.config_file = try j(arena, &.{ p.config_dir, config_file_name });
    p.socket = try j(arena, &.{ p.run_dir, socket_name });
    return p;
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const v = s orelse return null;
    return if (v.len == 0) null else v;
}

fn ownedDir(arena: std.mem.Allocator, path: []const u8, uid: linux.uid_t) bool {
    const z = arena.dupeZ(u8, path) catch return false;
    const st = sys.statPath(z, false) orelse return false;
    return linux.S.ISDIR(st.mode) and st.uid == uid;
}

/// HOME if it is a dir owned by `uid`; else the passwd home under the same
/// rule; else null.
fn findHome(arena: std.mem.Allocator, env: *const std.process.Environ.Map, uid: linux.uid_t) error{OutOfMemory}!?[]const u8 {
    if (nonEmpty(env.get("HOME"))) |h| if (ownedDir(arena, h, uid)) return h;
    if (try passwdEntry(arena, uid)) |pw| if (ownedDir(arena, pw.home, uid)) return pw.home;
    return null;
}

pub const PasswdEntry = struct { name: []const u8, home: []const u8 };

/// Look `uid` up in /etc/passwd (static binary: no NSS).
pub fn passwdEntry(arena: std.mem.Allocator, uid: linux.uid_t) error{OutOfMemory}!?PasswdEntry {
    const text = sys.readAlloc(arena, "/etc/passwd", 1 << 20) orelse return null;
    return parsePasswd(text, uid);
}

pub fn parsePasswd(text: []const u8, uid: linux.uid_t) ?PasswdEntry {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var f = std.mem.splitScalar(u8, line, ':');
        const name = f.next() orelse continue;
        _ = f.next() orelse continue;
        const uid_s = f.next() orelse continue;
        _ = f.next() orelse continue;
        _ = f.next() orelse continue;
        const home = f.next() orelse continue;
        const u = std.fmt.parseInt(linux.uid_t, uid_s, 10) catch continue;
        if (u == uid) return .{ .name = name, .home = home };
    }
    return null;
}

// ---------------------------------------------------------------- run dir
//
// The run dir is walked one component at a time from "/" with
// openat(O_PATH|O_DIRECTORY|O_NOFOLLOW), so no symlink is ever followed
// (also not via a trailing slash) and every check is made on the fd that
// was opened, not on a path that could be swapped afterwards. Every
// ancestor must be a directory owned by root or by us, and not writable by
// group/other unless it is root-owned and sticky (as /tmp is).

pub const RunDirState = enum {
    /// Exists, a real dir, owned by us, mode exactly 0700.
    ok,
    /// Missing; the deepest existing ancestor is safe and writable by us.
    creatable,
    /// Missing and cannot be created, or a component cannot be searched.
    parent_unwritable,
    /// It, or a component on the way, is a symlink or not a directory.
    not_dir,
    /// Exists but owned by another uid (possible squatting in /tmp).
    not_owned,
    /// Exists, ours, but its permission bits are not exactly 0700.
    bad_mode,
    /// Relative, or has a ".." component.
    bad_path,
    /// An ancestor is owned by another non-root user, or writable by
    /// group/other without being a root-owned sticky dir: the path could be
    /// swapped under us.
    unsafe_ancestor,
};

pub const RunDirInfo = struct {
    state: RunDirState,
    /// Mode bits (07777) of the run dir, or of the unsafe ancestor for
    /// `unsafe_ancestor`; null when it was not reached.
    mode: ?u32 = null,
    /// Normalised path (no "//", "/.", or trailing slash).
    path: []const u8 = "",
};

/// A verified run dir held open as an O_PATH fd. Create the socket and pid
/// file through `entryPath`, which names them via /proc/self/fd/<fd>/, so
/// they land in the directory that was checked even if an ancestor path is
/// later swapped. (O_PATH fds work as dirfd for openat/mkdirat/unlinkat too.)
pub const RunDir = struct {
    fd: i32,
    path: [:0]const u8,

    pub fn close(self: RunDir) void {
        _ = linux.close(self.fd);
    }

    /// "/proc/self/fd/<fd>/<name>"; fits in sun_path (108) for short names.
    pub fn entryPath(self: RunDir, buf: []u8, name: []const u8) error{NoSpaceLeft}![:0]u8 {
        return std.fmt.bufPrintSentinel(buf, "/proc/self/fd/{d}/{s}", .{ self.fd, name }, 0);
    }
};

/// Absolute path with "." and empty components dropped and no trailing
/// slash; null when relative or when it has a ".." component.
pub fn normalizeRunDir(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}!?[:0]const u8 {
    if (path.len == 0 or path[0] != '/') return null;
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, path, '/');
    while (it.next()) |c| {
        if (std.mem.eql(u8, c, "..")) return null;
        if (std.mem.eql(u8, c, ".")) continue;
        try out.append(arena, '/');
        try out.appendSlice(arena, c);
    }
    if (out.items.len == 0) try out.append(arena, '/');
    return try out.toOwnedSliceSentinel(arena, 0);
}

fn fstatFd(fd: i32) ?linux.Statx {
    var st: linux.Statx = undefined;
    const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &st);
    if (linux.errno(rc) != .SUCCESS) return null;
    return st;
}

/// Directory owned by root or us; group/other-writable only when root-owned
/// and sticky.
pub fn ancestorSafe(mode: u32, uid: linux.uid_t, euid: linux.uid_t) bool {
    if (!linux.S.ISDIR(mode)) return false;
    if (uid != 0 and uid != euid) return false;
    if (mode & 0o022 != 0) return uid == 0 and mode & linux.S.ISVTX != 0;
    return true;
}

/// A run dir inspection; `fd` (O_PATH) is set only when the state is ok.
pub const Walk = struct { info: RunDirInfo, fd: ?i32 = null };

fn walkRunDir(arena: std.mem.Allocator, path: []const u8, create: bool) error{OutOfMemory}!Walk {
    const norm = (try normalizeRunDir(arena, path)) orelse return .{ .info = .{ .state = .bad_path, .path = path } };
    const flags: linux.O = .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
    const euid = linux.geteuid();
    const root_rc = linux.open("/", flags, 0);
    if (linux.errno(root_rc) != .SUCCESS) return .{ .info = .{ .state = .parent_unwritable, .path = norm } };
    var fd: i32 = @intCast(root_rc);
    var name_buf: [256]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, norm, '/');
    while (it.next()) |comp| {
        // `fd` is an ancestor of the target.
        const ast = fstatFd(fd) orelse {
            _ = linux.close(fd);
            return .{ .info = .{ .state = .parent_unwritable, .path = norm } };
        };
        if (!ancestorSafe(ast.mode, ast.uid, euid)) {
            _ = linux.close(fd);
            return .{ .info = .{ .state = .unsafe_ancestor, .mode = ast.mode & 0o7777, .path = norm } };
        }
        const cz = std.fmt.bufPrintSentinel(&name_buf, "{s}", .{comp}, 0) catch {
            _ = linux.close(fd);
            return .{ .info = .{ .state = .bad_path, .path = norm } };
        };
        var rc = linux.openat(fd, cz, flags, 0);
        if (linux.errno(rc) == .NOENT) {
            if (!create) {
                const can = linux.errno(linux.faccessat(fd, ".", sys.W_OK | sys.X_OK, 0)) == .SUCCESS;
                _ = linux.close(fd);
                return .{ .info = .{ .state = if (can) .creatable else .parent_unwritable, .path = norm } };
            }
            const e = linux.errno(linux.mkdirat(fd, cz, 0o700));
            if (e != .SUCCESS and e != .EXIST) {
                _ = linux.close(fd);
                return .{ .info = .{ .state = .parent_unwritable, .path = norm } };
            }
            rc = linux.openat(fd, cz, flags, 0);
        }
        _ = linux.close(fd);
        switch (linux.errno(rc)) {
            .SUCCESS => fd = @intCast(rc),
            .LOOP, .NOTDIR => return .{ .info = .{ .state = .not_dir, .path = norm } },
            else => return .{ .info = .{ .state = .parent_unwritable, .path = norm } },
        }
    }
    const st = fstatFd(fd) orelse {
        _ = linux.close(fd);
        return .{ .info = .{ .state = .parent_unwritable, .path = norm } };
    };
    const mode: u32 = st.mode & 0o7777;
    const state: RunDirState = if (!linux.S.ISDIR(st.mode))
        .not_dir
    else if (st.uid != euid)
        .not_owned
    else if (mode != 0o700) // exactly 0700: no setuid/setgid/sticky either
        .bad_mode
    else
        .ok;
    if (state != .ok) {
        _ = linux.close(fd);
        return .{ .info = .{ .state = state, .mode = mode, .path = norm } };
    }
    return .{ .info = .{ .state = .ok, .mode = mode, .path = norm }, .fd = fd };
}

/// Inspect the run dir without changing anything.
pub fn inspectRunDir(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}!RunDirInfo {
    const w = try walkRunDir(arena, path, false);
    if (w.fd) |fd| _ = linux.close(fd);
    return w.info;
}

/// Like `inspectRunDir`, but when the dir is ok it stays open (O_PATH) in
/// the result for the caller to use and close. Creates nothing.
pub fn inspectRunDirOpen(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}!Walk {
    return walkRunDir(arena, path, false);
}

pub fn checkRunDir(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}!RunDirState {
    return (try inspectRunDir(arena, path)).state;
}

pub const RunDirError = error{ OutOfMemory, RunDirNotDir, RunDirNotOwned, RunDirBadMode, RunDirCreateFailed, RunDirBadPath, RunDirUnsafeAncestor };

/// Create the run dir (and missing parents) with mode 0700, verify it as
/// described above, and return it held open. A pre-existing dir with the
/// wrong owner or mode is refused, not repaired. Caller closes.
pub fn ensureRunDir(arena: std.mem.Allocator, path: []const u8) RunDirError!RunDir {
    const w = try walkRunDir(arena, path, true);
    return switch (w.info.state) {
        .ok => .{ .fd = w.fd.?, .path = arena.dupeZ(u8, w.info.path) catch |e| {
            _ = linux.close(w.fd.?);
            return e;
        } },
        .not_dir => error.RunDirNotDir,
        .not_owned => error.RunDirNotOwned,
        .bad_mode => error.RunDirBadMode,
        .bad_path => error.RunDirBadPath,
        .unsafe_ancestor => error.RunDirUnsafeAncestor,
        .creatable, .parent_unwritable => error.RunDirCreateFailed,
    };
}

/// Nearest ancestor of `path` (or `path` itself) that exists.
pub fn nearestExisting(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}![:0]const u8 {
    var cur: []const u8 = path;
    while (true) {
        const z = try arena.dupeZ(u8, cur);
        if (sys.exists(z)) return z;
        cur = std.fs.path.dirname(cur) orelse return try arena.dupeZ(u8, if (std.fs.path.isAbsolute(path)) "/" else ".");
    }
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "root paths and env overrides" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    const r = try resolvePaths(a.allocator(), .root, &env);
    try testing.expectEqualStrings("/run/pelican/pelican.sock", r.socket);
    try testing.expectEqualStrings("/etc/pelican/pelican.toml", r.config_file);
    try env.put("PELICAN_DATA_DIR", "/x/data");
    try env.put("PELICAN_RUN_DIR", "/x/run");
    try env.put("PELICAN_CONFIG", "/x/etc/custom.toml");
    const o = try resolvePaths(a.allocator(), .root, &env);
    try testing.expectEqualStrings("/x/data", o.data_dir);
    try testing.expectEqualStrings("/x/run/pelican.sock", o.socket);
    try testing.expectEqualStrings("/x/etc", o.config_dir);
    try testing.expectEqualStrings("/x/etc/custom.toml", o.config_file);
    try env.put("PELICAN_CONFIG", "/x/cfgdir");
    const d = try resolvePaths(a.allocator(), .root, &env);
    try testing.expectEqualStrings("/x/cfgdir/pelican.toml", d.config_file);
}

test "rootless XDG vars and fallbacks" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    const uid = linux.geteuid();
    // Explicit XDG config/data are taken as given.
    try env.put("XDG_CONFIG_HOME", "/c");
    try env.put("XDG_DATA_HOME", "/d");
    const x = try resolvePathsUid(ar, .rootless, &env, uid);
    try testing.expectEqualStrings("/c/pelican", x.config_dir);
    try testing.expectEqualStrings("/d/pelican", x.data_dir);
    try testing.expect(!x.home_fallback);

    // No HOME, no XDG, uid with no passwd home: /tmp/pelican-<uid>.
    var empty = std.process.Environ.Map.init(testing.allocator);
    defer empty.deinit();
    const f = try resolvePathsUid(ar, .rootless, &empty, 4000123);
    try testing.expectEqualStrings("/tmp/pelican-4000123/config", f.config_dir);
    try testing.expectEqualStrings("/tmp/pelican-4000123/data", f.data_dir);
    try testing.expectEqualStrings("/tmp/pelican-4000123/pelican.sock", f.socket);
    try testing.expect(f.home_fallback);

    // HOME and XDG_RUNTIME_DIR owned by another uid are ignored.
    try empty.put("HOME", "/");
    try empty.put("XDG_RUNTIME_DIR", "/");
    const g = try resolvePathsUid(ar, .rootless, &empty, 4000123);
    try testing.expectEqualStrings("/tmp/pelican-4000123", g.run_dir);
    try testing.expect(g.home_fallback);

    // HOME and XDG_RUNTIME_DIR owned by us are used (root owns "/").
    if (uid == 0) {
        const h = try resolvePathsUid(ar, .rootless, &empty, 0);
        try testing.expectEqualStrings("/.config/pelican", h.config_dir);
        try testing.expectEqualStrings("/pelican/pelican.sock", h.socket);
    }
}

test "parsePasswd" {
    const t = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nbad\n";
    try testing.expectEqualStrings("/nonexistent", parsePasswd(t, 65534).?.home);
    try testing.expectEqualStrings("root", parsePasswd(t, 0).?.name);
    try testing.expect(parsePasswd(t, 5) == null);
}

test "ensureRunDir creates 0700 and refuses foreign or loose dirs" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base = try std.fmt.allocPrint(ar, "/tmp/pelican-c11-ut-{d}", .{linux.getpid()});
    const dir = try std.fmt.allocPrint(ar, "{s}/nested/run", .{base});
    defer rmTree(ar, base, &.{ "/nested/run", "/nested", "/file", "" });
    try testing.expectEqual(RunDirState.creatable, try checkRunDir(ar, dir));
    const rd = try ensureRunDir(ar, dir);
    rd.close();
    try testing.expectEqual(RunDirState.ok, try checkRunDir(ar, dir));
    const st = sys.statPath(try ar.dupeZ(u8, dir), true).?;
    try testing.expectEqual(@as(u16, 0o700), st.mode & 0o777);
    // Loosen mode: refused, real mode reported.
    _ = linux.chmod(try ar.dupeZ(u8, dir), 0o755);
    try testing.expectError(error.RunDirBadMode, ensureRunDir(ar, dir));
    try testing.expectEqual(@as(?u32, 0o755), (try inspectRunDir(ar, dir)).mode);
    // A file in the way: refused.
    const f = try std.fmt.allocPrint(ar, "{s}/file", .{base});
    const fd = linux.open(try ar.dupeZ(u8, f), .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    try testing.expect(linux.errno(fd) == .SUCCESS);
    _ = linux.close(@intCast(fd));
    try testing.expectError(error.RunDirNotDir, ensureRunDir(ar, f));
    // Foreign owner (only testable as root): chown to nobody.
    if (linux.geteuid() == 0) {
        const z = try ar.dupeZ(u8, dir);
        _ = linux.chmod(z, 0o700);
        _ = linux.chown(z, 65534, 65534);
        try testing.expectError(error.RunDirNotOwned, ensureRunDir(ar, dir));
    }
}

test "run dir: trailing slash on a symlink, 0500, file ancestor, dotdot" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base = try std.fmt.allocPrint(ar, "/tmp/pelican-c11-ut2-{d}", .{linux.getpid()});
    _ = linux.mkdir(try ar.dupeZ(u8, base), 0o700);
    defer rmTree(ar, base, &.{ "/real", "/link", "/file", "/ro", "" });
    const real = try std.fmt.allocPrintSentinel(ar, "{s}/real", .{base}, 0);
    const link = try std.fmt.allocPrintSentinel(ar, "{s}/link", .{base}, 0);
    _ = linux.mkdir(real, 0o700);
    _ = linux.symlink(real, link);
    try testing.expectEqual(RunDirState.ok, try checkRunDir(ar, real));
    try testing.expectEqual(RunDirState.ok, try checkRunDir(ar, try std.fmt.allocPrint(ar, "{s}//./", .{real})));
    try testing.expectEqual(RunDirState.not_dir, try checkRunDir(ar, link));
    try testing.expectEqual(RunDirState.not_dir, try checkRunDir(ar, try std.fmt.allocPrint(ar, "{s}/", .{link})));
    try testing.expectEqual(RunDirState.not_dir, try checkRunDir(ar, try std.fmt.allocPrint(ar, "{s}//", .{link})));
    try testing.expectError(error.RunDirNotDir, ensureRunDir(ar, try std.fmt.allocPrint(ar, "{s}/", .{link})));
    try testing.expectError(error.RunDirNotDir, ensureRunDir(ar, try std.fmt.allocPrint(ar, "{s}/sub", .{link})));
    // Owned but mode 0500: not usable, and the real mode is reported.
    const ro = try std.fmt.allocPrintSentinel(ar, "{s}/ro", .{base}, 0);
    _ = linux.mkdir(ro, 0o500);
    _ = linux.chmod(ro, 0o500);
    const ri = try inspectRunDir(ar, ro);
    try testing.expectEqual(RunDirState.bad_mode, ri.state);
    try testing.expectEqual(@as(?u32, 0o500), ri.mode);
    // A writable regular file is not a usable ancestor.
    const file = try std.fmt.allocPrintSentinel(ar, "{s}/file", .{base}, 0);
    const fd = linux.open(file, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    _ = linux.close(@intCast(fd));
    try testing.expectEqual(RunDirState.not_dir, try checkRunDir(ar, try std.fmt.allocPrint(ar, "{s}/file/run", .{base})));
    // ".." and relative paths are refused.
    try testing.expectEqual(RunDirState.bad_path, try checkRunDir(ar, try std.fmt.allocPrint(ar, "{s}/real/../real", .{base})));
    try testing.expectEqual(RunDirState.bad_path, try checkRunDir(ar, "relative/run"));
    try testing.expectError(error.RunDirBadPath, ensureRunDir(ar, "run/.."));
    // Exactly 0700: sticky or setgid bits on the dir are refused too.
    _ = linux.chmod(real, 0o1700);
    const sticky = try inspectRunDir(ar, real);
    try testing.expectEqual(RunDirState.bad_mode, sticky.state);
    try testing.expectEqual(@as(?u32, 0o1700), sticky.mode);
    _ = linux.chmod(real, 0o2700);
    try testing.expectEqual(RunDirState.bad_mode, try checkRunDir(ar, real));
    _ = linux.chmod(real, 0o700);
    try testing.expectEqual(RunDirState.ok, try checkRunDir(ar, real));
}

fn openFdCount() usize {
    var buf: [4096]u8 = undefined;
    const fd_rc = linux.open("/proc/self/fd", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return 0;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (true) {
        const r = linux.getdents64(fd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        var off: usize = 0;
        while (off < r) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            n += 1;
            off += reclen;
        }
    }
    return n;
}

test "ensureRunDir: no fd leak when an allocation fails" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const dir = try std.fmt.allocPrintSentinel(ar, "/tmp/pelican-c11-ut4-{d}", .{linux.getpid()}, 0);
    _ = linux.mkdir(dir, 0o700);
    defer _ = linux.rmdir(dir);
    const before = openFdCount();
    var i: usize = 0;
    var hit_oom = false;
    while (i < 64) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(ar, .{ .fail_index = i });
        if (ensureRunDir(fa.allocator(), dir)) |rd| {
            rd.close();
            break;
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            hit_oom = true;
        }
        try testing.expectEqual(before, openFdCount());
    }
    try testing.expect(hit_oom);
    try testing.expectEqual(before, openFdCount());
}

test "run dir: ancestors writable by others are refused unless sticky root-owned" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base = try std.fmt.allocPrint(ar, "/tmp/pelican-c11-ut3-{d}", .{linux.getpid()});
    const bz = try ar.dupeZ(u8, base);
    _ = linux.mkdir(bz, 0o700);
    defer rmTree(ar, base, &.{ "/run", "" });
    const run = try std.fmt.allocPrint(ar, "{s}/run", .{base});
    _ = linux.chmod(bz, 0o777);
    try testing.expectEqual(RunDirState.unsafe_ancestor, try checkRunDir(ar, run));
    try testing.expectError(error.RunDirUnsafeAncestor, ensureRunDir(ar, run));
    _ = linux.chmod(bz, 0o1777);
    // Sticky is enough only when root owns it (as with /tmp).
    const want: RunDirState = if (linux.geteuid() == 0) .creatable else .unsafe_ancestor;
    try testing.expectEqual(want, try checkRunDir(ar, run));
    _ = linux.chmod(bz, 0o755);
    try testing.expectEqual(RunDirState.creatable, try checkRunDir(ar, run));
    try testing.expect(ancestorSafe(linux.S.IFDIR | 0o1777, 0, 1000));
    try testing.expect(!ancestorSafe(linux.S.IFDIR | 0o1777, 1000, 1001));
    try testing.expect(!ancestorSafe(linux.S.IFDIR | 0o755, 1000, 1001));
    try testing.expect(!ancestorSafe(linux.S.IFREG | 0o755, 0, 0));
    try testing.expect(!ancestorSafe(linux.S.IFDIR | 0o775, 0, 0));
}

test "run dir: entries go into the verified dir even after a path swap" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base = try std.fmt.allocPrint(ar, "/tmp/pelican-c11-ut4-{d}", .{linux.getpid()});
    defer rmTree(ar, base, &.{ "/moved/run/pelican.sock", "/moved/run", "/moved", "/a/run", "/a", "" });
    const rd = try ensureRunDir(ar, try std.fmt.allocPrint(ar, "{s}/a/run/", .{base}));
    defer rd.close();
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "{s}/a/run", .{base}), rd.path);
    // Swap the ancestor after the check.
    const az = try std.fmt.allocPrintSentinel(ar, "{s}/a", .{base}, 0);
    const mz = try std.fmt.allocPrintSentinel(ar, "{s}/moved", .{base}, 0);
    try testing.expect(linux.errno(linux.rename(az, mz)) == .SUCCESS);
    _ = linux.mkdir(az, 0o700);
    var buf: [128]u8 = undefined;
    const sp = try rd.entryPath(&buf, socket_name);
    const s = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try testing.expect(linux.errno(s) == .SUCCESS);
    defer _ = linux.close(@intCast(s));
    var addr: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..sp.len], sp);
    try testing.expect(linux.errno(linux.bind(@intCast(s), @ptrCast(&addr), @sizeOf(linux.sockaddr.un))) == .SUCCESS);
    try testing.expect(sys.exists(try std.fmt.allocPrintSentinel(ar, "{s}/moved/run/pelican.sock", .{base}, 0)));
    try testing.expect(!sys.exists(try std.fmt.allocPrintSentinel(ar, "{s}/a/run", .{base}, 0)));
}

fn rmTree(ar: std.mem.Allocator, base: []const u8, rel: []const []const u8) void {
    for (rel) |s| {
        const z = std.fmt.allocPrintSentinel(ar, "{s}{s}", .{ base, s }, 0) catch return;
        _ = linux.unlink(z);
        _ = linux.rmdir(z);
    }
}
