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

pub const RunDirState = enum {
    /// Exists, a real dir, owned by us, no group/other bits.
    ok,
    /// Missing; the nearest existing ancestor is writable, so it can be made.
    creatable,
    /// Missing and cannot be created.
    parent_unwritable,
    /// Exists but is a symlink or not a dir.
    not_dir,
    /// Exists but owned by another uid (possible squatting in /tmp).
    not_owned,
    /// Exists, ours, but group/other can access it.
    bad_mode,
};

/// Inspect the run dir without changing anything.
pub fn checkRunDir(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}!RunDirState {
    const z = try arena.dupeZ(u8, path);
    if (sys.statPath(z, true)) |st| {
        if (!linux.S.ISDIR(st.mode)) return .not_dir;
        if (st.uid != linux.geteuid()) return .not_owned;
        if (st.mode & 0o077 != 0) return .bad_mode;
        return .ok;
    }
    const anc = try nearestExisting(arena, path);
    return if (sys.canAccess(anc, sys.W_OK)) .creatable else .parent_unwritable;
}

pub const RunDirError = error{ OutOfMemory, RunDirNotDir, RunDirNotOwned, RunDirBadMode, RunDirCreateFailed };

/// Create the run dir (and missing parents) with mode 0700 and verify it is
/// a real directory owned by the effective uid with no group/other access.
/// Refuses a pre-existing dir owned by someone else (squatting in /tmp).
pub fn ensureRunDir(arena: std.mem.Allocator, path: []const u8) RunDirError!void {
    try mkdirP(arena, path, 0o700);
    switch (try checkRunDir(arena, path)) {
        .ok => {},
        .not_dir => return error.RunDirNotDir,
        .not_owned => return error.RunDirNotOwned,
        .bad_mode => return error.RunDirBadMode,
        .creatable, .parent_unwritable => return error.RunDirCreateFailed,
    }
}

/// mkdir -p. Existing components are left as they are.
pub fn mkdirP(arena: std.mem.Allocator, path: []const u8, mode: u32) error{ OutOfMemory, RunDirCreateFailed }!void {
    const z = try arena.dupeZ(u8, path);
    var i: usize = 1;
    while (i <= z.len) : (i += 1) {
        if (i != z.len and z[i] != '/') continue;
        const saved = z[i];
        z[i] = 0;
        const rc = linux.mkdir(z[0..i :0], mode);
        z[i] = saved;
        const e = linux.errno(rc);
        if (e != .SUCCESS and e != .EXIST) return error.RunDirCreateFailed;
    }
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
    defer rmTree(ar, base);
    try testing.expectEqual(RunDirState.creatable, try checkRunDir(ar, dir));
    try ensureRunDir(ar, dir);
    try testing.expectEqual(RunDirState.ok, try checkRunDir(ar, dir));
    const st = sys.statPath(try ar.dupeZ(u8, dir), true).?;
    try testing.expectEqual(@as(u16, 0o700), st.mode & 0o777);
    // Loosen mode: refused.
    _ = linux.chmod(try ar.dupeZ(u8, dir), 0o755);
    try testing.expectError(error.RunDirBadMode, ensureRunDir(ar, dir));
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

fn rmTree(ar: std.mem.Allocator, base: []const u8) void {
    const paths = [_][]const u8{ "/nested/run", "/nested", "/file", "" };
    for (paths) |s| {
        const z = std.fmt.allocPrintSentinel(ar, "{s}{s}", .{ base, s }, 0) catch return;
        _ = linux.unlink(z);
        _ = linux.rmdir(z);
    }
}
