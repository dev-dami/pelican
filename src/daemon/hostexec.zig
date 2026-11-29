//! Exec policy and the host spawn used by the `limits_only` rung.
//!
//! Policy (fail closed): an unknown rung refuses exec; a host exec needs the
//! operator opt-in (`security.allow_host_exec`) AND a caller that is root or
//! the daemon's own euid (never a `pelican` group member).
//!
//! Spawn: clone3(CLONE_PIDFD|CLONE_INTO_CGROUP) so the child starts inside
//! the instance cgroup (no window outside its limits; a placement failure
//! means no child at all). The child drops to the configured uid/gid when
//! the daemon is root, sets no_new_privs, and reports a failed setup or
//! execve through a CLOEXEC pipe, so the parent knows exec happened.
const std = @import("std");
const linux = std.os.linux;
const platform = @import("../platform/root.zig");
const be = @import("backend.zig");

pub const Decision = enum {
    isolated,
    host,
    refuse_unknown_rung,
    refuse_not_opted_in,
    refuse_caller,

    pub fn message(d: Decision) []const u8 {
        return switch (d) {
            .isolated, .host => "",
            .refuse_unknown_rung => "exec refused: the isolation rung is unknown (host probe unavailable); refusing rather than running on the host",
            .refuse_not_opted_in => "exec refused: this host has no isolation (rung limits_only) and host exec is off; set security.allow_host_exec = true to allow it (NOT a security boundary)",
            .refuse_caller => "exec refused: host exec (rung limits_only) is allowed only for root or the daemon's own user",
        };
    }
};

pub fn decide(rung: ?platform.Rung, allow_host_exec: bool, caller_uid: u32, euid: u32) Decision {
    const r = rung orelse return .refuse_unknown_rung;
    return switch (r) {
        .full, .light => .isolated,
        .limits_only => if (!allow_host_exec)
            .refuse_not_opted_in
        else if (caller_uid != 0 and caller_uid != euid)
            .refuse_caller
        else
            .host,
    };
}

pub const Creds = struct { uid: u32, gid: u32 };

pub const Spec = struct {
    argv: []const []const u8,
    /// Working dir fd (the workspace); fchdir'ed in the child.
    cwd_fd: i32,
    /// cgroup dir fd for CLONE_INTO_CGROUP. Required.
    cgroup_fd: i32,
    /// Drop to these when non-null (the daemon must be root).
    creds: ?Creds = null,
};

pub const Error = error{ OutOfMemory, BadArgv, NotFound, SpawnFailed, CgroupPlacementFailed, CredsFailed, ExecFailed };

const default_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const CloneArgs = extern struct {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 0,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    cgroup: u64 = 0,
};
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_INTO_CGROUP: u64 = 0x200000000;
/// Kernel value (std's CLOSE_RANGE constants are wrong in 0.16).
const CLOSE_RANGE_CLOEXEC: usize = 4;

/// Child setup step that failed, reported with its errno.
const Stage = enum(u32) { stdio = 1, chdir = 2, groups = 3, gid = 4, uid = 5, nnp = 6, exec = 7 };

/// Resolve argv[0] against a fixed PATH (the daemon's env is not passed on).
fn resolve(a: std.mem.Allocator, prog: []const u8) Error![:0]const u8 {
    if (prog.len == 0 or std.mem.indexOfScalar(u8, prog, 0) != null) return error.BadArgv;
    if (std.mem.indexOfScalar(u8, prog, '/') != null) return a.dupeZ(u8, prog);
    var it = std.mem.splitScalar(u8, default_path, ':');
    while (it.next()) |dir| {
        const p = try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, prog }, 0);
        if (linux.errno(linux.faccessat(linux.AT.FDCWD, p, linux.X_OK, 0)) == .SUCCESS) return p;
    }
    return error.NotFound;
}

/// Spawn `spec.argv` on the host. Returns pipes (non-blocking read ends)
/// and a pidfd; the caller owns them.
pub fn spawn(a: std.mem.Allocator, spec: Spec) Error!be.ExecHandle {
    if (spec.argv.len == 0) return error.BadArgv;
    // Everything the child needs is prepared before clone3: after it, the
    // child only makes raw syscalls.
    const path = try resolve(a, spec.argv[0]);
    const argv = try a.allocSentinel(?[*:0]const u8, spec.argv.len, null);
    for (spec.argv, 0..) |s, i| {
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.BadArgv;
        argv[i] = (try a.dupeZ(u8, s)).ptr;
    }
    const envp = try a.allocSentinel(?[*:0]const u8, 2, null);
    envp[0] = "PATH=" ++ default_path;
    envp[1] = "HOME=/";

    var outp: [2]i32 = undefined;
    var errp: [2]i32 = undefined;
    var ctl: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&outp, .{ .CLOEXEC = true })) != .SUCCESS) return error.SpawnFailed;
    defer closeFd(outp[1]);
    errdefer closeFd(outp[0]);
    if (linux.errno(linux.pipe2(&errp, .{ .CLOEXEC = true })) != .SUCCESS) return error.SpawnFailed;
    defer closeFd(errp[1]);
    errdefer closeFd(errp[0]);
    if (linux.errno(linux.pipe2(&ctl, .{ .CLOEXEC = true })) != .SUCCESS) return error.SpawnFailed;
    defer closeFd(ctl[0]);
    var ctl_w_open = true;
    defer if (ctl_w_open) closeFd(ctl[1]);
    const nul_r = linux.open("/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(nul_r) != .SUCCESS) return error.SpawnFailed;
    const nul: i32 = @intCast(nul_r);
    defer closeFd(nul);

    var pidfd: i32 = -1;
    var args: CloneArgs = .{
        .flags = CLONE_PIDFD | CLONE_INTO_CGROUP,
        .pidfd = @intFromPtr(&pidfd),
        .exit_signal = @intFromEnum(linux.SIG.CHLD),
        .cgroup = @intCast(spec.cgroup_fd),
    };
    const r = linux.syscall2(.clone3, @intFromPtr(&args), @sizeOf(CloneArgs));
    switch (linux.errno(r)) {
        .SUCCESS => {},
        // The cgroup fd was refused: no child exists; nothing ran.
        .BADF, .BUSY, .OPNOTSUPP, .NOENT, .ACCES, .PERM, .INVAL => return error.CgroupPlacementFailed,
        else => return error.SpawnFailed,
    }
    if (r == 0) child(spec, path, argv, envp, outp[1], errp[1], nul, ctl[1]);

    // Parent: EOF on ctl = execve succeeded; 8 bytes = stage + errno.
    closeFd(ctl[1]);
    ctl_w_open = false;
    var msg: [8]u8 = undefined;
    var got: usize = 0;
    while (got < msg.len) {
        const n = linux.read(ctl[0], msg[got..].ptr, msg.len - got);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        got += n;
    }
    if (got != 0) {
        _ = linux.pidfd_send_signal(pidfd, .KILL, null, 0);
        var info: linux.siginfo_t = undefined;
        while (linux.errno(linux.waitid(.PIDFD, pidfd, &info, linux.W.EXITED, null)) == .INTR) {}
        closeFd(pidfd);
        const stage = std.mem.readInt(u32, msg[0..4], .little);
        const eno = std.mem.readInt(u32, msg[4..8], .little);
        return switch (stage) {
            @intFromEnum(Stage.groups), @intFromEnum(Stage.gid), @intFromEnum(Stage.uid) => error.CredsFailed,
            @intFromEnum(Stage.exec) => if (eno == @intFromEnum(linux.E.NOENT)) error.NotFound else error.ExecFailed,
            else => error.SpawnFailed,
        };
    }
    for ([_]i32{ outp[0], errp[0] }) |fd| {
        const fl = linux.fcntl(fd, linux.F.GETFL, 0);
        _ = linux.fcntl(fd, linux.F.SETFL, fl | @as(usize, @as(u32, @bitCast(linux.O{ .NONBLOCK = true }))));
    }
    return .{ .stdout_fd = outp[0], .stderr_fd = errp[0], .pidfd = pidfd };
}

fn child(spec: Spec, path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8, out_w: i32, err_w: i32, nul: i32, ctl_w: i32) noreturn {
    if (linux.errno(linux.dup2(nul, 0)) != .SUCCESS or
        linux.errno(linux.dup2(out_w, 1)) != .SUCCESS or
        linux.errno(linux.dup2(err_w, 2)) != .SUCCESS) die(ctl_w, .stdio, linux.E.BADF);
    var e = linux.errno(linux.fchdir(spec.cwd_fd));
    if (e != .SUCCESS) die(ctl_w, .chdir, e);
    if (spec.creds) |c| {
        const gid = c.gid;
        e = linux.errno(linux.setgroups(1, @ptrCast(&gid)));
        if (e != .SUCCESS) die(ctl_w, .groups, e);
        e = linux.errno(linux.setresgid(c.gid, c.gid, c.gid));
        if (e != .SUCCESS) die(ctl_w, .gid, e);
        e = linux.errno(linux.setresuid(c.uid, c.uid, c.uid));
        if (e != .SUCCESS) die(ctl_w, .uid, e);
    }
    e = linux.errno(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0));
    if (e != .SUCCESS) die(ctl_w, .nnp, e);
    // Nothing else the daemon holds may leak into the program.
    _ = linux.syscall3(.close_range, 3, std.math.maxInt(u32), CLOSE_RANGE_CLOEXEC);
    e = linux.errno(linux.execve(path, argv, envp));
    die(ctl_w, .exec, e);
}

fn die(ctl_w: i32, stage: Stage, e: linux.E) noreturn {
    var msg: [8]u8 = undefined;
    std.mem.writeInt(u32, msg[0..4], @intFromEnum(stage), .little);
    std.mem.writeInt(u32, msg[4..8], @intFromEnum(e), .little);
    _ = linux.write(ctl_w, &msg, msg.len);
    linux.exit_group(127);
}

fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}

// ---- tests ----

const testing = std.testing;

test "exec policy fails closed" {
    const euid: u32 = 1000;
    // Unknown rung: refused whatever the opt-in or caller.
    try testing.expectEqual(Decision.refuse_unknown_rung, decide(null, true, 0, euid));
    // limits_only without the opt-in: refused, even for root.
    try testing.expectEqual(Decision.refuse_not_opted_in, decide(.limits_only, false, 0, euid));
    try testing.expectEqual(Decision.refuse_not_opted_in, decide(.limits_only, false, euid, euid));
    // With the opt-in: a group member (any other uid) is refused.
    try testing.expectEqual(Decision.refuse_caller, decide(.limits_only, true, 4242, euid));
    try testing.expectEqual(Decision.host, decide(.limits_only, true, euid, euid));
    try testing.expectEqual(Decision.host, decide(.limits_only, true, 0, euid));
    // Isolated rungs never use the host path.
    try testing.expectEqual(Decision.isolated, decide(.full, false, 4242, euid));
    try testing.expectEqual(Decision.isolated, decide(.light, true, 4242, euid));
}

fn drain(fd: i32, buf: []u8) []const u8 {
    var n: usize = 0;
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    while (n < buf.len) {
        if (linux.poll(&pfd, 1, 5000) == 0) break;
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .AGAIN or linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    return buf[0..n];
}

test "host spawn starts inside the cgroup with dropped creds; bad cgroup aborts" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const cgroup = @import("../cgroup/root.zig");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const base = try std.fmt.allocPrint(a, "/sys/fs/cgroup/pelican-test-i1-hx-{d}", .{linux.getpid()});
    var b = switch (cgroup.probe(a, .{ .root_path = base, .mode = .root })) {
        .available => |x| x,
        .unavailable => return error.SkipZigTest,
    };
    var tree = cgroup.setup(a, b, .{}) catch return error.SkipZigTest;
    b.deinit();
    defer {
        tree.destroy(5000) catch {};
        tree.deinit();
    }
    var g = try tree.createInstance(a, "t1");
    defer {
        tree.removeInstance(g, 5000) catch {};
        g.close();
    }
    const cfd = g.fd;
    const cwd_r = linux.open("/tmp", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    const cwd: i32 = @intCast(cwd_r);
    defer closeFd(cwd);

    const h = try spawn(a, .{ .argv = &.{ "sh", "-c", "cat /proc/self/cgroup; id -u; id -g; pwd" }, .cwd_fd = cwd, .cgroup_fd = cfd, .creds = .{ .uid = 65534, .gid = 65534 } });
    defer for ([_]i32{ h.stdout_fd, h.stderr_fd, h.pidfd }) |fd| closeFd(fd);
    var buf: [512]u8 = undefined;
    const out = drain(h.stdout_fd, &buf);
    var info: linux.siginfo_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.waitid(.PIDFD, h.pidfd, &info, linux.W.EXITED, null)));
    const want = try std.fmt.allocPrint(a, "0::{s}\n65534\n65534\n/tmp\n", .{g.path["/sys/fs/cgroup".len..]});
    try testing.expectEqualStrings(want, out);

    // A missing program: NotFound, no child left.
    try testing.expectError(error.NotFound, spawn(a, .{ .argv = &.{"/nonexistent/prog"}, .cwd_fd = cwd, .cgroup_fd = cfd }));
    // Not a cgroup dir: clone3 refuses, so nothing runs.
    try testing.expectError(error.CgroupPlacementFailed, spawn(a, .{ .argv = &.{ "/bin/sh", "-c", "touch /tmp/pelican-c6-should-not-exist" }, .cwd_fd = cwd, .cgroup_fd = cwd }));
    try testing.expect(linux.errno(linux.access("/tmp/pelican-c6-should-not-exist", 0)) == .NOENT);
}
