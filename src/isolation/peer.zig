//! Is a process (e.g. a unix socket peer) inside an instance sandbox? For
//! daemon peer authorization: Landlock ABI 4 does not stop a light sandbox
//! from connect()ing to a same-uid pathname socket, so the daemon checks the
//! SO_PEERCRED / SO_PEERPIDFD peer with `isSandboxed` and rejects it.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");
const launch = @import("launch.zig");
const fd_t = linux.fd_t;

/// The process to inspect. Prefer `.pidfd` (SO_PEERPIDFD, kernel 6.5+): a
/// bare pid can be recycled between SO_PEERCRED and this call.
pub const Target = union(enum) {
    pid: linux.pid_t,
    pidfd: fd_t,
};

/// Where the cgroup v2 hierarchy is mounted; a `cgroup_root` given under it
/// is taken relative to it.
pub const cgroup_mount = "/sys/fs/cgroup";

/// True when `target` is in a pid or user namespace other than the
/// caller's, or sits in a cgroup at or under `cgroup_root`.
///
/// Identities, not strings: namespaces compare by nsfs inode; cgroups by
/// directory inode. The target's /proc/<pid>/cgroup path is opened under a
/// held fd of the cgroup2 mount (openat2 BENEATH, no symlinks, no xdev) and
/// its parents are walked by inode up to the root's inode. That path is
/// relative to the caller's cgroup namespace, so the mount must show the
/// hierarchy from that same root (its /proc/self/mountinfo root is "/");
/// otherwise the check fails closed.
///
/// The namespace test is the durable one: a sandbox process can not leave
/// its user/pid namespace, but the cgroup test sees only where the target
/// is now (moving out needs write access to cgroupfs, which no rung grants).
///
/// `cgroup_root` is the instance cgroup parent, as /proc/<pid>/cgroup shows
/// it ("/pelican") or under /sys/fs/cgroup ("/sys/fs/cgroup/pelican"); null
/// asks for the namespace test only. Fails closed: when the process is
/// gone, not visible in our pid namespace, its cgroup is removed
/// ("(deleted)") or unresolvable, the root does not resolve to a cgroup2
/// dir, or anything cannot be read, it returns true.
pub fn isSandboxed(target: Target, cgroup_root: ?[]const u8) bool {
    return inspect(target, cgroup_root) catch true;
}

const Fail = error{Uninspectable};

fn inspect(target: Target, cgroup_root: ?[]const u8) Fail!bool {
    var own_fd: fd_t = -1;
    defer sys.close(own_fd);
    const pidfd: fd_t = switch (target) {
        .pidfd => |f| f,
        .pid => |p| blk: {
            if (p <= 0) return error.Uninspectable;
            own_fd = switch (sys.liftRc(linux.pidfd_open(p, 0))) {
                .fd => |f| f,
                .err => return error.Uninspectable,
            };
            break :blk own_fd;
        },
    };
    const pid = try pidOf(pidfd);
    var path_buf: [32]u8 = undefined;
    const proc_path = std.fmt.bufPrintZ(&path_buf, "/proc/{d}", .{pid}) catch return error.Uninspectable;
    const dir = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, proc_path, .{ .DIRECTORY = true, .CLOEXEC = true }, 0))) {
        .fd => |f| f,
        .err => return error.Uninspectable,
    };
    defer sys.close(dir);
    if (sys.fsMagic(dir) != sys.PROC_SUPER_MAGIC) return error.Uninspectable;
    // Still running after the open: the pid was not recycled in between,
    // so `dir` is the pidfd's process (its reads fail once it is gone).
    if (launch.pidfdState(pidfd) != .running) return error.Uninspectable;

    if (!try sameNs(dir, "ns/pid", "/proc/self/ns/pid")) return true;
    if (!try sameNs(dir, "ns/user", "/proc/self/ns/user")) return true;
    const root = cgroup_root orelse return false;

    const view = try View.open(cgroup_mount);
    defer view.close();
    const root_fd = try view.openPath(root, .root);
    defer sys.close(root_fd);
    var cg_buf: [4096]u8 = undefined;
    const cg = try readAt(dir, "cgroup", &cg_buf);
    const path = unifiedPath(cg) orelse return error.Uninspectable;
    const at = try view.openPath(path, .proc);
    defer sys.close(at);
    // The cgroup read and opened belonged to the pidfd's process.
    if (launch.pidfdState(pidfd) != .running) return error.Uninspectable;
    return view.under(at, root_fd);
}

/// How a cgroup path is written.
pub const PathForm = enum {
    /// A configured root: may carry the /sys/fs/cgroup prefix, empty
    /// components and a trailing '/'.
    root,
    /// Exactly as /proc/<pid>/cgroup prints it.
    proc,
};

/// The cgroup2 mount, held by fd and checked to show the hierarchy from
/// our cgroup namespace root.
const View = struct {
    mnt: fd_t,

    fn open(mount_path: [*:0]const u8) Fail!View {
        const mnt = switch (sys.openat2(linux.AT.FDCWD, mount_path, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, sys.RESOLVE_NO_SYMLINKS | sys.RESOLVE_NO_MAGICLINKS)) {
            .fd => |f| f,
            .err => return error.Uninspectable,
        };
        errdefer sys.close(mnt);
        if (sys.fsMagic(mnt) != sys.CGROUP2_SUPER_MAGIC) return error.Uninspectable;
        var st: linux.Statx = undefined;
        if (!sys.ok(linux.statx(mnt, "", linux.AT.EMPTY_PATH, .{ .MNT_ID = true }, &st)) or !st.mask.MNT_ID) return error.Uninspectable;
        if (!try mountRootIsNsRoot(st.mnt_id)) return error.Uninspectable;
        return .{ .mnt = mnt };
    }

    fn close(v: View) void {
        sys.close(v.mnt);
    }

    /// O_PATH fd of the cgroup dir `path` names, resolved beneath the mount.
    fn openPath(v: View, path: []const u8, form: PathForm) Fail!fd_t {
        var buf: [4096]u8 = undefined;
        const rel = relPath(path, form, &buf) orelse return error.Uninspectable;
        return switch (sys.openat2(v.mnt, rel, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, sys.RESOLVE_BENEATH | sys.RESOLVE_NO_SYMLINKS | sys.RESOLVE_NO_MAGICLINKS | sys.RESOLVE_NO_XDEV)) {
            .fd => |f| f,
            .err => error.Uninspectable,
        };
    }

    /// `at` is `root` or a descendant: walk parents by inode.
    fn under(v: View, at: fd_t, root: fd_t) Fail!bool {
        const want = try ident(root);
        const top = try ident(v.mnt);
        var cur = at;
        var owned: fd_t = -1;
        defer sys.close(owned);
        var depth: usize = 0;
        while (depth < max_depth) : (depth += 1) {
            const id = try ident(cur);
            if (id.eql(want)) return true;
            if (id.eql(top)) return false;
            const up = switch (sys.openat2(cur, "..", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, sys.RESOLVE_NO_SYMLINKS | sys.RESOLVE_NO_MAGICLINKS | sys.RESOLVE_NO_XDEV)) {
                .fd => |f| f,
                .err => return error.Uninspectable,
            };
            sys.close(owned);
            owned = up;
            cur = up;
        }
        return error.Uninspectable;
    }

    const max_depth = 512;
};

const Ident = struct {
    ino: u64,
    major: u32,
    minor: u32,

    fn eql(a: Ident, b: Ident) bool {
        return a.ino == b.ino and a.major == b.major and a.minor == b.minor;
    }
};

fn ident(fd: fd_t) Fail!Ident {
    var st: linux.Statx = undefined;
    if (!sys.ok(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st)) or !st.mask.INO) return error.Uninspectable;
    return .{ .ino = st.ino, .major = st.dev_major, .minor = st.dev_minor };
}

/// `path` as a relative path for openat2 beneath the mount ("." for the
/// hierarchy root), checked component by component: no "." or ".." (but
/// "..worker" is a name), no " (deleted)" suffix (a removed cgroup), no
/// NUL. A `.proc` path must be absolute with no empty component.
pub fn relPath(path_in: []const u8, form: PathForm, buf: []u8) ?[:0]const u8 {
    var path = path_in;
    if (path.len == 0 or path[0] != '/') return null;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return null;
    if (std.mem.endsWith(u8, path, " (deleted)")) return null;
    if (form == .root and std.mem.startsWith(u8, path, cgroup_mount) and
        (path.len == cgroup_mount.len or path[cgroup_mount.len] == '/'))
        path = path[cgroup_mount.len..];
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, path, '/');
    _ = it.next(); // before the leading '/'
    while (it.next()) |c| {
        if (c.len == 0) {
            // "/" alone is the root; "//" or a trailing "/" only in config.
            if (form == .proc and path.len != 1) return null;
            continue;
        }
        if (std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return null;
        const sep: usize = @intFromBool(n > 0);
        if (n + sep + c.len + 1 > buf.len) return null;
        if (sep == 1) {
            buf[n] = '/';
            n += 1;
        }
        @memcpy(buf[n..][0..c.len], c);
        n += c.len;
    }
    if (n == 0) {
        if (buf.len < 2) return null;
        buf[0] = '.';
        n = 1;
    }
    buf[n] = 0;
    return buf[0..n :0];
}

/// The mount with id `mnt_id` shows the cgroup2 hierarchy from our cgroup
/// namespace root: its /proc/self/mountinfo root field (printed relative
/// to the reader's cgroup namespace) is "/" and its type is cgroup2.
fn mountRootIsNsRoot(mnt_id: u64) Fail!bool {
    const fd = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, "/proc/self/mountinfo", .{ .CLOEXEC = true }, 0))) {
        .fd => |f| f,
        .err => return error.Uninspectable,
    };
    defer sys.close(fd);
    var buf: [8192]u8 = undefined;
    var have: usize = 0;
    while (true) {
        const rc = linux.read(fd, buf[have..].ptr, buf.len - have);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.Uninspectable,
        }
        const eof = rc == 0;
        have += rc;
        var start: usize = 0;
        while (std.mem.indexOfScalarPos(u8, buf[0..have], start, '\n')) |nl| : (start = nl + 1) {
            if (mountinfoVerdict(buf[start..nl], mnt_id)) |v| return v;
        }
        if (eof) {
            if (start < have) if (mountinfoVerdict(buf[start..have], mnt_id)) |v| return v;
            return error.Uninspectable; // our mount is not listed
        }
        if (start == 0 and have == buf.len) return error.Uninspectable; // line too long
        std.mem.copyForwards(u8, buf[0 .. have - start], buf[start..have]);
        have -= start;
    }
}

/// For the mountinfo line of mount `mnt_id`: root "/" and type cgroup2.
/// Null for other mounts' lines.
pub fn mountinfoVerdict(line: []const u8, mnt_id: u64) ?bool {
    var f = std.mem.splitScalar(u8, line, ' ');
    const id = std.fmt.parseInt(u64, f.next() orelse return null, 10) catch return null;
    if (id != mnt_id) return null;
    _ = f.next(); // parent
    _ = f.next(); // major:minor
    const root = f.next() orelse return false;
    const sep = std.mem.indexOf(u8, line, " - ") orelse return false;
    var t = std.mem.splitScalar(u8, line[sep + 3 ..], ' ');
    const fstype = t.next() orelse return false;
    return std.mem.eql(u8, root, "/") and std.mem.eql(u8, fstype, "cgroup2");
}

/// Pid of a pidfd in our pid namespace (fdinfo "Pid:"); <= 0 means exited
/// or not visible here.
fn pidOf(pidfd: fd_t) Fail!linux.pid_t {
    var path_buf: [48]u8 = undefined;
    const path = std.fmt.bufPrintZ(&path_buf, "/proc/self/fdinfo/{d}", .{pidfd}) catch return error.Uninspectable;
    var buf: [1024]u8 = undefined;
    const info = try readAt(linux.AT.FDCWD, path, &buf);
    var lines = std.mem.splitScalar(u8, info, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "Pid:")) continue;
        const v = std.mem.trim(u8, line[4..], " \t");
        const pid = std.fmt.parseInt(linux.pid_t, v, 10) catch return error.Uninspectable;
        if (pid <= 0) return error.Uninspectable;
        return pid;
    }
    return error.Uninspectable; // not a pidfd
}

fn sameNs(dir: fd_t, theirs: [*:0]const u8, ours: [*:0]const u8) Fail!bool {
    var a: linux.Statx = undefined;
    var b: linux.Statx = undefined;
    const mask: linux.STATX = .{ .INO = true };
    if (!sys.ok(linux.statx(dir, theirs, 0, mask, &a)) or !a.mask.INO) return error.Uninspectable;
    if (!sys.ok(linux.statx(linux.AT.FDCWD, ours, 0, mask, &b)) or !b.mask.INO) return error.Uninspectable;
    return a.ino == b.ino and a.dev_major == b.dev_major and a.dev_minor == b.dev_minor;
}

/// Whole small file; a file that fills `buf` is refused (could be cut).
fn readAt(dir: fd_t, path: [*:0]const u8, buf: []u8) Fail![]const u8 {
    const fd = switch (sys.liftRc(linux.openat(dir, path, .{ .CLOEXEC = true }, 0))) {
        .fd => |f| f,
        .err => return error.Uninspectable,
    };
    defer sys.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf.ptr + n, buf.len - n);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return buf[0..n];
                n += rc;
            },
            .INTR => continue,
            else => return error.Uninspectable,
        }
    }
    return error.Uninspectable;
}

/// The cgroup v2 path from /proc/<pid>/cgroup text ("0::/a/b").
pub fn unifiedPath(text: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::")) {
            const p = line[3..];
            if (p.len == 0 or p[0] != '/') return null;
            return p;
        }
    }
    return null;
}

const testing = std.testing;

test "relPath: component-wise, mount prefix stripped, fails closed" {
    var b: [64]u8 = undefined;
    try testing.expectEqualStrings("pelican/i-1", relPath("/pelican/i-1", .proc, &b).?);
    try testing.expectEqualStrings("pelican", relPath("/sys/fs/cgroup/pelican/", .root, &b).?);
    try testing.expectEqualStrings(".", relPath("/sys/fs/cgroup", .root, &b).?);
    try testing.expectEqualStrings(".", relPath("/", .proc, &b).?);
    // "..worker" is a name, not a parent reference.
    try testing.expectEqualStrings("p/..worker", relPath("/p/..worker", .proc, &b).?);
    // /proc paths are not prefix-stripped: a cgroup may be named "sys".
    try testing.expectEqualStrings("sys/fs/cgroup/x", relPath("/sys/fs/cgroup/x", .proc, &b).?);
    try testing.expectEqualStrings("sys/fs/cgroupx", relPath("/sys/fs/cgroupx", .root, &b).?);
    try testing.expect(relPath("/../../pelican/i-1", .proc, &b) == null);
    try testing.expect(relPath("/p/./i", .proc, &b) == null);
    try testing.expect(relPath("/p/i-1 (deleted)", .proc, &b) == null);
    try testing.expect(relPath("/p//i", .proc, &b) == null);
    try testing.expect(relPath("/p/", .proc, &b) == null);
    try testing.expect(relPath("relative", .root, &b) == null);
    try testing.expect(relPath("", .root, &b) == null);
    try testing.expect(relPath("/a\x00b", .root, &b) == null);
    var tiny: [4]u8 = undefined;
    try testing.expect(relPath("/pelican", .proc, &tiny) == null);
}

test "mountinfoVerdict: our mount must show the hierarchy root as cgroup2" {
    const ok_line = "36 25 0:30 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw,nsdelegate";
    try testing.expectEqual(@as(?bool, true), mountinfoVerdict(ok_line, 36));
    try testing.expectEqual(@as(?bool, null), mountinfoVerdict(ok_line, 37));
    // A mount of a sub-tree, or one shown outside our cgroup namespace.
    try testing.expectEqual(@as(?bool, false), mountinfoVerdict("36 25 0:30 /user.slice /sys/fs/cgroup rw - cgroup2 cgroup2 rw", 36));
    try testing.expectEqual(@as(?bool, false), mountinfoVerdict("36 25 0:30 /.. /sys/fs/cgroup rw - cgroup2 cgroup2 rw", 36));
    try testing.expectEqual(@as(?bool, false), mountinfoVerdict("36 25 0:30 / /sys/fs/cgroup rw - tmpfs tmpfs rw", 36));
    try testing.expectEqual(@as(?bool, false), mountinfoVerdict("36 25 0:30 /", 36));
}

test "unifiedPath reads the v2 line only" {
    try testing.expectEqualStrings("/a/b", unifiedPath("1:name=systemd:/x\n0::/a/b\n").?);
    try testing.expect(unifiedPath("1:cpu:/x\n") == null);
    try testing.expect(unifiedPath("0::\n") == null);
}

fn ownCgroup(buf: []u8) ![]const u8 {
    const text = readAt(linux.AT.FDCWD, "/proc/self/cgroup", buf) catch return error.SkipZigTest;
    return unifiedPath(text) orelse error.SkipZigTest;
}

/// This host shows the cgroup2 hierarchy from our namespace root.
fn viewOk() bool {
    const v = View.open(cgroup_mount) catch return false;
    v.close();
    return true;
}

test "isSandboxed: self is not, unless its own cgroup is the root; an unresolvable root fails closed (real)" {
    if (!viewOk()) return error.SkipZigTest;
    var buf: [4096]u8 = undefined;
    const own = try ownCgroup(&buf);
    const me = linux.getpid();
    try testing.expect(!isSandboxed(.{ .pid = me }, null));
    // A root that does not resolve is not "no match": deny.
    try testing.expect(isSandboxed(.{ .pid = me }, "/pelican-test-c3-nonexistent"));
    try testing.expect(isSandboxed(.{ .pid = me }, "/pelican/../x"));
    try testing.expect(isSandboxed(.{ .pid = me }, own));
    var mb: [4200]u8 = undefined;
    try testing.expect(isSandboxed(.{ .pid = me }, try std.fmt.bufPrint(&mb, "{s}{s}", .{ cgroup_mount, own })));
    // The whole hierarchy holds everyone.
    try testing.expect(isSandboxed(.{ .pid = me }, "/"));
    const pfd: fd_t = @intCast(linux.pidfd_open(me, 0));
    defer sys.close(pfd);
    try testing.expect(isSandboxed(.{ .pidfd = pfd }, own));
}

test "isSandboxed fails closed: bad pid, bad fd, non-pidfd, exited zombie (real)" {
    try testing.expect(isSandboxed(.{ .pid = 0 }, null));
    try testing.expect(isSandboxed(.{ .pid = -5 }, null));
    try testing.expect(isSandboxed(.{ .pidfd = -1 }, null));
    const p = try sys.pipe(true);
    defer for (p) |f| sys.close(f);
    try testing.expect(isSandboxed(.{ .pidfd = p[0] }, null));
    // A child that exited but is not reaped yet.
    var pidfd: fd_t = -1;
    var args: sys.CloneArgs = .{ .flags = linux.CLONE.PIDFD, .pidfd = @intFromPtr(&pidfd), .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) linux.exit_group(0);
    defer sys.close(pidfd);
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    _ = linux.poll(&pfd, 1, 10_000);
    try testing.expect(isSandboxed(.{ .pidfd = pidfd }, null));
    try testing.expect(isSandboxed(.{ .pid = @intCast(rc) }, null));
    _ = try sys.waitPid(@intCast(rc));
}

/// A child parked on a pipe: it exits on EOF (the gate closes on every exit
/// path of the parent) and after 30 s at most.
const Parked = struct {
    pid: linux.pid_t,
    pidfd: fd_t,
    gate: fd_t,

    fn start(flags: u64, cgroup_fd: ?fd_t) !Parked {
        const p = try sys.pipe(true);
        var pidfd: fd_t = -1;
        var args: sys.CloneArgs = .{ .flags = flags | linux.CLONE.PIDFD, .pidfd = @intFromPtr(&pidfd), .exit_signal = @intFromEnum(linux.SIG.CHLD) };
        if (cgroup_fd) |c| {
            args.flags |= linux.CLONE.INTO_CGROUP;
            args.cgroup = @intCast(c);
        }
        const rc = sys.clone3(&args);
        if (!sys.ok(rc)) {
            sys.close(p[0]);
            sys.close(p[1]);
            return error.SkipZigTest;
        }
        if (rc == 0) {
            _ = linux.close(p[1]);
            // Returns on EOF (or data) or after 30 s, whichever comes first.
            var pfd = [1]linux.pollfd{.{ .fd = p[0], .events = linux.POLL.IN, .revents = 0 }};
            _ = linux.poll(&pfd, 1, 30_000);
            linux.exit_group(0);
        }
        sys.close(p[0]);
        return .{ .pid = @intCast(rc), .pidfd = pidfd, .gate = p[1] };
    }

    fn stop(c: Parked) void {
        sys.close(c.gate);
        _ = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
        _ = sys.waitPid(c.pid) catch {};
        sys.close(c.pidfd);
    }
};

test "isSandboxed: a process in another pid or user namespace is (real)" {
    const c = try Parked.start(linux.CLONE.NEWUSER | linux.CLONE.NEWPID, null);
    defer c.stop();
    try testing.expect(isSandboxed(.{ .pidfd = c.pidfd }, null));
    try testing.expect(isSandboxed(.{ .pid = c.pid }, "/"));
    // A user namespace alone (light rung without a pid ns) is durable too.
    const u = try Parked.start(linux.CLONE.NEWUSER, null);
    defer u.stop();
    try testing.expect(isSandboxed(.{ .pidfd = u.pidfd }, null));
}

/// A test cgroup tree base/{i-1,other}, created and removed by this test.
const TestTree = struct {
    base: [96]u8 = undefined,
    base_len: usize = 0,
    made: u2 = 0,

    fn path(t: *const TestTree, buf: []u8, sub: []const u8) [:0]const u8 {
        return std.fmt.bufPrintZ(buf, "{s}{s}", .{ t.base[0..t.base_len], sub }) catch unreachable;
    }

    fn create(t: *TestTree) !void {
        const b = try std.fmt.bufPrintZ(&t.base, "{s}/pelican-test-c3-peer-{d}", .{ cgroup_mount, linux.getpid() });
        t.base_len = b.len;
        // Exists or no cgroupfs: not ours, leave it alone.
        if (!sys.ok(linux.mkdirat(linux.AT.FDCWD, b, 0o755))) return error.SkipZigTest;
        t.made = 1;
        var pb: [128]u8 = undefined;
        if (!sys.ok(linux.mkdirat(linux.AT.FDCWD, t.path(&pb, "/i-1"), 0o755))) return error.SkipZigTest;
        t.made = 2;
        if (!sys.ok(linux.mkdirat(linux.AT.FDCWD, t.path(&pb, "/other"), 0o755))) return error.SkipZigTest;
        t.made = 3;
    }

    /// Children should be stopped first; cgroup.kill is the backstop.
    fn destroy(t: *TestTree) void {
        var pb: [128]u8 = undefined;
        var kb: [144]u8 = undefined;
        for ([_][]const u8{ "/other", "/i-1", "" }, 0..) |sub, i| {
            if (@as(usize, t.made) < 3 - i) continue;
            const kill = std.fmt.bufPrintZ(&kb, "{s}{s}/cgroup.kill", .{ t.base[0..t.base_len], sub }) catch continue;
            _ = sys.writeFileAt(linux.AT.FDCWD, kill, "1");
            var n: usize = 0;
            while (n < 100 and !sys.ok(linux.unlinkat(linux.AT.FDCWD, t.path(&pb, sub), linux.AT.REMOVEDIR))) : (n += 1) {
                var ts: linux.timespec = .{ .sec = 0, .nsec = 10_000_000 };
                _ = linux.nanosleep(&ts, null);
            }
        }
    }

    fn openDir(t: *const TestTree, sub: []const u8) !fd_t {
        var pb: [128]u8 = undefined;
        return switch (sys.liftRc(linux.openat(linux.AT.FDCWD, t.path(&pb, sub), .{ .DIRECTORY = true, .CLOEXEC = true }, 0))) {
            .fd => |f| f,
            .err => error.SkipZigTest,
        };
    }

    fn move(t: *const TestTree, sub: []const u8, pid: linux.pid_t) !void {
        var pb: [144]u8 = undefined;
        var vb: [16]u8 = undefined;
        const p = try std.fmt.bufPrintZ(&pb, "{s}{s}/cgroup.procs", .{ t.base[0..t.base_len], sub });
        try testing.expectEqual(linux.E.SUCCESS, sys.writeFileAt(linux.AT.FDCWD, p, try std.fmt.bufPrint(&vb, "{d}", .{pid})));
    }
};

test "isSandboxed: cgroup by identity, under the instance root is, a sibling is not (real, root)" {
    if (linux.geteuid() != 0 or !viewOk()) return error.SkipZigTest;
    var t: TestTree = .{};
    defer t.destroy();
    try t.create();
    const cg = try t.openDir("/i-1");
    defer sys.close(cg);
    const c = try Parked.start(0, cg);
    defer c.stop();
    var pb: [128]u8 = undefined;
    const base = t.path(&pb, "");
    try testing.expect(isSandboxed(.{ .pidfd = c.pidfd }, base));
    try testing.expect(isSandboxed(.{ .pid = c.pid }, base[cgroup_mount.len..]));
    var ib: [128]u8 = undefined;
    try testing.expect(isSandboxed(.{ .pidfd = c.pidfd }, t.path(&ib, "/i-1/")));
    // Same namespaces, cgroup elsewhere: not sandboxed for that root.
    var ob: [128]u8 = undefined;
    try testing.expect(!isSandboxed(.{ .pidfd = c.pidfd }, t.path(&ob, "/other")));
    try testing.expect(!isSandboxed(.{ .pid = linux.getpid() }, base));
    // A name-prefix of the instance ("i" vs "i-1") does not resolve: deny,
    // never a string match.
    try testing.expect(isSandboxed(.{ .pid = linux.getpid() }, t.path(&ob, "/i")));
}

test "isSandboxed: moved out of the instance cgroup, the user namespace still marks it (real, root)" {
    if (linux.geteuid() != 0 or !viewOk()) return error.SkipZigTest;
    var t: TestTree = .{};
    defer t.destroy();
    try t.create();
    const cg = try t.openDir("/i-1");
    defer sys.close(cg);
    var ib: [128]u8 = undefined;
    const inst = t.path(&ib, "/i-1");
    const sb = try Parked.start(linux.CLONE.NEWUSER, cg);
    defer sb.stop();
    const plain = try Parked.start(0, cg);
    defer plain.stop();
    try testing.expect(isSandboxed(.{ .pidfd = sb.pidfd }, inst));
    try testing.expect(isSandboxed(.{ .pidfd = plain.pidfd }, inst));
    // The move a sandbox can not make itself (no cgroupfs write access).
    try t.move("/other", sb.pid);
    try t.move("/other", plain.pid);
    try testing.expect(isSandboxed(.{ .pidfd = sb.pidfd }, inst));
    // Without a namespace of its own only the current cgroup counts.
    try testing.expect(!isSandboxed(.{ .pidfd = plain.pidfd }, inst));
}
