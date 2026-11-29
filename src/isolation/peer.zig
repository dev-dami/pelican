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

/// True when `target` sits in a cgroup at or under `cgroup_root`, or in a
/// pid namespace other than the caller's. `cgroup_root` is the instance
/// cgroup parent, either as /proc/<pid>/cgroup shows it ("/pelican") or as
/// a path under /sys/fs/cgroup ("/sys/fs/cgroup/pelican"); null checks the
/// pid namespace only. Fails closed: when the process is gone, not visible
/// in our pid namespace, or anything cannot be read, it returns true.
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
    // Still running after the open: the pid was not recycled in between,
    // so `dir` is the pidfd's process (its reads fail once it is gone).
    if (launch.pidfdState(pidfd) != .running) return error.Uninspectable;

    if (!try samePidNs(dir)) return true;
    const root = cgroup_root orelse return false;
    var cg_buf: [4096]u8 = undefined;
    const cg = try readAt(dir, "cgroup", &cg_buf);
    const path = unifiedPath(cg) orelse return error.Uninspectable;
    if (launch.pidfdState(pidfd) != .running) return error.Uninspectable;
    return cgroupUnder(path, root);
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

fn samePidNs(dir: fd_t) Fail!bool {
    var a: linux.Statx = undefined;
    var b: linux.Statx = undefined;
    const mask: linux.STATX = .{ .INO = true };
    if (!sys.ok(linux.statx(dir, "ns/pid", 0, mask, &a))) return error.Uninspectable;
    if (!sys.ok(linux.statx(linux.AT.FDCWD, "/proc/self/ns/pid", 0, mask, &b))) return error.Uninspectable;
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

/// `path` (as /proc/<pid>/cgroup shows it) is `root` or below it, on
/// component boundaries. A path outside our cgroup namespace ("/../x") is
/// never below. `root` may carry the /sys/fs/cgroup mount prefix.
pub fn cgroupUnder(path: []const u8, root_in: []const u8) bool {
    var root = root_in;
    if (std.mem.startsWith(u8, root, cgroup_mount) and (root.len == cgroup_mount.len or root[cgroup_mount.len] == '/'))
        root = root[cgroup_mount.len..];
    root = std.mem.trimEnd(u8, root, "/");
    if (std.mem.indexOf(u8, path, "/..") != null) return false;
    if (root.len == 0) return true; // the whole hierarchy
    if (!std.mem.startsWith(u8, path, root)) return false;
    return path.len == root.len or path[root.len] == '/';
}

const testing = std.testing;

test "cgroupUnder matches whole components, strips the mount prefix" {
    try testing.expect(cgroupUnder("/pelican/i-1", "/pelican"));
    try testing.expect(cgroupUnder("/pelican", "/pelican/"));
    try testing.expect(cgroupUnder("/pelican/i-1/sub", "/sys/fs/cgroup/pelican"));
    try testing.expect(!cgroupUnder("/pelican2/i-1", "/pelican"));
    try testing.expect(!cgroupUnder("/user.slice", "/pelican"));
    try testing.expect(!cgroupUnder("/../../pelican/i-1", "/pelican"));
    try testing.expect(cgroupUnder("/anything", "/"));
    try testing.expect(cgroupUnder("/anything", "/sys/fs/cgroup"));
    try testing.expect(!cgroupUnder("/sys/fs/cgroupx", "/sys/fs/cgroupx/a"));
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

test "isSandboxed: self is not, unless its own cgroup is the root (real)" {
    var buf: [4096]u8 = undefined;
    const own = try ownCgroup(&buf);
    const me = linux.getpid();
    try testing.expect(!isSandboxed(.{ .pid = me }, "/pelican-test-c3-nonexistent"));
    try testing.expect(!isSandboxed(.{ .pid = me }, null));
    try testing.expect(isSandboxed(.{ .pid = me }, own));
    var mb: [4200]u8 = undefined;
    try testing.expect(isSandboxed(.{ .pid = me }, try std.fmt.bufPrint(&mb, "{s}{s}", .{ cgroup_mount, own })));
    const pfd: fd_t = @intCast(linux.pidfd_open(me, 0));
    defer sys.close(pfd);
    try testing.expect(!isSandboxed(.{ .pidfd = pfd }, "/pelican-test-c3-nonexistent"));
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

test "isSandboxed: a process in another pid namespace is (real)" {
    const c = try Parked.start(linux.CLONE.NEWUSER | linux.CLONE.NEWPID, null);
    defer c.stop();
    try testing.expect(isSandboxed(.{ .pidfd = c.pidfd }, null));
    try testing.expect(isSandboxed(.{ .pid = c.pid }, "/pelican-test-c3-nonexistent"));
}

test "isSandboxed: a process in a cgroup under the instance root is, a sibling is not (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var nb: [96]u8 = undefined;
    const base = try std.fmt.bufPrintZ(&nb, "{s}/pelican-test-c3-peer-{d}", .{ cgroup_mount, linux.getpid() });
    if (!sys.ok(linux.mkdirat(linux.AT.FDCWD, base, 0o755))) return error.SkipZigTest; // exists or no cgroupfs: not ours
    defer _ = linux.unlinkat(linux.AT.FDCWD, base, linux.AT.REMOVEDIR);
    var ib: [112]u8 = undefined;
    const inst = try std.fmt.bufPrintZ(&ib, "{s}/i-1", .{base});
    try testing.expect(sys.ok(linux.mkdirat(linux.AT.FDCWD, inst, 0o755)));
    defer _ = linux.unlinkat(linux.AT.FDCWD, inst, linux.AT.REMOVEDIR);
    const cg: fd_t = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, inst, .{ .DIRECTORY = true, .CLOEXEC = true }, 0))) {
        .fd => |f| f,
        .err => return error.SkipZigTest,
    };
    defer sys.close(cg);
    const c = try Parked.start(0, cg);
    defer c.stop();
    try testing.expect(isSandboxed(.{ .pidfd = c.pidfd }, base));
    try testing.expect(isSandboxed(.{ .pid = c.pid }, base[cgroup_mount.len..]));
    try testing.expect(isSandboxed(.{ .pidfd = c.pidfd }, inst));
    // Same pid ns, cgroup elsewhere: not sandboxed for this root.
    try testing.expect(!isSandboxed(.{ .pidfd = c.pidfd }, "/pelican-test-c3-nonexistent"));
    try testing.expect(!isSandboxed(.{ .pid = linux.getpid() }, base));
}
