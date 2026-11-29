//! Launch and stop one extension process with raw Linux syscalls.
//! stdin+stdout: one end of an AF_UNIX socketpair (so the daemon writes with
//! MSG_NOSIGNAL and never takes SIGPIPE). stderr: a pipe the host drains to
//! the log. The child gets its own session (so the whole group can be
//! killed), only fds 0-2, rlimits, an optional cgroup, no_new_privs, a
//! parent-death signal, and drops root. Setup errors come back to the parent
//! over a CLOEXEC pipe and fail the launch. Exits are watched via a pidfd;
//! nothing here blocks in waitpid.
const std = @import("std");
const linux = std.os.linux;

pub const Error = error{ OutOfMemory, SpawnFailed, NotFound };

pub const Limits = struct {
    /// RLIMIT_AS bytes; 0 = leave as is.
    address_space: u64 = 0,
    nofile: u64 = 256,
};

pub const Spec = struct {
    /// Resolved executable path.
    exe: []const u8,
    argv: []const []const u8,
    /// "KEY=value" strings.
    env: []const []const u8,
    limits: Limits = .{},
    /// If set and we are root: setgroups([]), setgid, setuid before exec.
    drop_to: ?struct { uid: u32, gid: u32 } = null,
    /// If set: the child writes itself into this `cgroup.procs` file first;
    /// failing that fails the launch.
    cgroup_procs: ?[]const u8 = null,
    /// Filled in when spawn fails in the child's sandbox setup or exec.
    diag: ?*SpawnDiag = null,
};

pub const Child = struct {
    pid: linux.pid_t,
    /// pidfd for the child: readable once it exits; reap with `reaped`.
    pidfd: linux.fd_t,
    /// Daemon end of the socketpair (non-blocking): write = child stdin,
    /// read = child stdout.
    sock: linux.fd_t,
    /// Read end of the child's stderr pipe (non-blocking).
    err: linux.fd_t,
};

/// Which sandbox step failed in the child, reported through a CLOEXEC pipe
/// before exec (EOF on that pipe = exec succeeded).
pub const SpawnDiag = struct {
    step: []const u8 = "",
    errno: u16 = 0,
};

const steps = [_][]const u8{ "", "fd setup", "cgroup join", "rlimit", "setgroups", "setgid", "setuid", "no_new_privs", "pdeathsig", "parent exited", "exec" };

fn stepCode(comptime name: []const u8) u8 {
    inline for (steps, 0..) |s, i| if (comptime std.mem.eql(u8, s, name)) return i;
    @compileError("unknown step " ++ name);
}

fn ok(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}

fn setNonblock(fd: linux.fd_t) void {
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    if (!ok(fl)) return;
    const nb: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    _ = linux.fcntl(fd, linux.F.SETFL, fl | nb);
}

/// Find `name` in `path_env` (colon list) unless it already has a '/'.
/// Relative paths with '/' resolve against `base_dir`.
pub fn resolveExe(arena: std.mem.Allocator, name: []const u8, base_dir: []const u8, path_env: []const u8) Error![]const u8 {
    if (name.len == 0) return error.NotFound;
    if (std.mem.indexOfScalar(u8, name, '/') != null) {
        const full = if (std.fs.path.isAbsolute(name)) name else try std.fs.path.join(arena, &.{ base_dir, name });
        const z = try arena.dupeZ(u8, full);
        if (!ok(linux.access(z, 1))) return error.NotFound; // X_OK
        return full;
    }
    var it = std.mem.tokenizeScalar(u8, path_env, ':');
    while (it.next()) |dir| {
        const full = try std.fs.path.join(arena, &.{ dir, name });
        const z = try arena.dupeZ(u8, full);
        if (ok(linux.access(z, 1))) return full;
    }
    return error.NotFound;
}

fn zlist(arena: std.mem.Allocator, items: []const []const u8) Error![*:null]const ?[*:0]const u8 {
    const out = try arena.allocSentinel(?[*:0]const u8, items.len, null);
    for (items, 0..) |s, i| out[i] = (try arena.dupeZ(u8, s)).ptr;
    return out.ptr;
}

/// In the child: report the failed step on fd 3 and exit.
fn childFail(code: u8, r: usize) noreturn {
    const e: u16 = @intFromEnum(linux.errno(r));
    const msg = [3]u8{ code, @truncate(e), @truncate(e >> 8) };
    _ = linux.write(3, &msg, 3);
    linux.exit_group(127);
}

/// fcntl(F_DUPFD[_CLOEXEC]) to the lowest free fd >= `min`.
fn dupAbove(fd: linux.fd_t, min: usize, cloexec: bool) usize {
    return linux.fcntl(fd, if (cloexec) linux.F.DUPFD_CLOEXEC else linux.F.DUPFD, min);
}

/// Fork and exec. All allocation happens before fork; the child only makes
/// syscalls. In the child: fds 0/1/2 are the socket and stderr pipe and
/// every other fd is closed; a failing sandbox step (cgroup join, rlimits,
/// dropping root, no_new_privs, pdeathsig) or exec fails the launch with
/// error.SpawnFailed and `spec.diag` says which. `arena` must outlive the
/// call only.
pub fn spawn(arena: std.mem.Allocator, spec: Spec) Error!Child {
    const exe_z = try arena.dupeZ(u8, spec.exe);
    const argv = try zlist(arena, spec.argv);
    const envp = try zlist(arena, spec.env);
    const cg_z: ?[:0]const u8 = if (spec.cgroup_procs) |p| try arena.dupeZ(u8, p) else null;

    var sv: [2]i32 = undefined;
    if (!ok(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv))) return error.SpawnFailed;
    var ep: [2]i32 = undefined;
    if (!ok(linux.pipe2(&ep, .{ .CLOEXEC = true }))) {
        _ = linux.close(sv[0]);
        _ = linux.close(sv[1]);
        return error.SpawnFailed;
    }
    var xp: [2]i32 = undefined; // sandbox error pipe
    if (!ok(linux.pipe2(&xp, .{ .CLOEXEC = true }))) {
        for ([_]i32{ sv[0], sv[1], ep[0], ep[1] }) |fd| _ = linux.close(fd);
        return error.SpawnFailed;
    }
    const parent = linux.getpid();

    const r = linux.fork();
    if (!ok(r)) {
        for ([_]i32{ sv[0], sv[1], ep[0], ep[1], xp[0], xp[1] }) |fd| _ = linux.close(fd);
        return error.SpawnFailed;
    }
    if (r == 0) {
        // Child: only syscalls from here on. Move our three fds above 3 so
        // the dup2s below cannot clobber one another, then close the rest.
        const s = dupAbove(sv[1], 4, false);
        const e = dupAbove(ep[1], 4, false);
        const x = dupAbove(xp[1], 4, true);
        if (!ok(s) or !ok(e) or !ok(x)) linux.exit_group(127);
        if (!ok(linux.dup3(@intCast(x), 3, @as(u32, @bitCast(linux.O{ .CLOEXEC = true }))))) linux.exit_group(127);
        if (!ok(linux.dup2(@intCast(s), 0)) or !ok(linux.dup2(@intCast(s), 1)) or !ok(linux.dup2(@intCast(e), 2)))
            childFail(stepCode("fd setup"), linux.dup2(@intCast(s), 0));
        const cr = linux.close_range(4, std.math.maxInt(linux.fd_t), .{ .UNSHARE = false, .CLOEXEC = false });
        if (!ok(cr)) childFail(stepCode("fd setup"), cr);
        _ = linux.setsid();
        if (cg_z) |p| {
            const fd = linux.open(p, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
            if (!ok(fd)) childFail(stepCode("cgroup join"), fd);
            const w = linux.write(@intCast(fd), "0\n", 2);
            if (!ok(w)) childFail(stepCode("cgroup join"), w);
            _ = linux.close(@intCast(fd));
        }
        _ = linux.setrlimit(.CORE, &.{ .cur = 0, .max = 0 });
        if (spec.limits.nofile != 0) {
            const lr = linux.setrlimit(.NOFILE, &.{ .cur = spec.limits.nofile, .max = spec.limits.nofile });
            if (!ok(lr)) childFail(stepCode("rlimit"), lr);
        }
        if (spec.limits.address_space != 0) {
            const lr = linux.setrlimit(.AS, &.{ .cur = spec.limits.address_space, .max = spec.limits.address_space });
            if (!ok(lr)) childFail(stepCode("rlimit"), lr);
        }
        if (spec.drop_to) |d| {
            if (linux.geteuid() == 0) {
                const none = [_]linux.gid_t{};
                const g = linux.setgroups(0, &none);
                if (!ok(g)) childFail(stepCode("setgroups"), g);
                const gi = linux.setgid(d.gid);
                if (!ok(gi)) childFail(stepCode("setgid"), gi);
                const ui = linux.setuid(d.uid);
                if (!ok(ui)) childFail(stepCode("setuid"), ui);
            }
        }
        const nn = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        if (!ok(nn)) childFail(stepCode("no_new_privs"), nn);
        // After the uid change (which clears it), so it sticks.
        const pd = linux.prctl(@intFromEnum(linux.PR.SET_PDEATHSIG), @intFromEnum(linux.SIG.KILL), 0, 0, 0);
        if (!ok(pd)) childFail(stepCode("pdeathsig"), pd);
        // The parent may have died before PDEATHSIG was armed.
        if (linux.getppid() != parent) linux.exit_group(127);
        _ = linux.chdir("/");
        const ex = linux.execve(exe_z.ptr, argv, envp);
        childFail(stepCode("exec"), ex);
    }
    const pid: linux.pid_t = @intCast(r);
    _ = linux.close(sv[1]);
    _ = linux.close(ep[1]);
    _ = linux.close(xp[1]);
    // EOF = exec succeeded (CLOEXEC); 3 bytes = a step failed.
    var msg: [3]u8 = undefined;
    var got: usize = 0;
    while (got < msg.len) {
        const n = linux.read(xp[0], msg[got..].ptr, msg.len - got);
        if (linux.errno(n) == .INTR) continue;
        if (!ok(n) or n == 0) break;
        got += n;
    }
    _ = linux.close(xp[0]);
    const pfd = linux.pidfd_open(pid, 0);
    if (got != 0 or !ok(pfd)) {
        if (spec.diag) |d| d.* = if (got == msg.len)
            .{ .step = if (msg[0] < steps.len) steps[msg[0]] else "unknown", .errno = @as(u16, msg[1]) | @as(u16, msg[2]) << 8 }
        else
            .{ .step = "pidfd_open", .errno = @intFromEnum(linux.errno(pfd)) };
        _ = linux.kill(pid, .KILL);
        var status: u32 = 0;
        _ = linux.waitpid(pid, &status, 0); // it is exiting already
        if (ok(pfd)) _ = linux.close(@intCast(pfd));
        _ = linux.close(sv[0]);
        _ = linux.close(ep[0]);
        return error.SpawnFailed;
    }
    setNonblock(sv[0]);
    setNonblock(ep[0]);
    return .{ .pid = pid, .pidfd = @intCast(pfd), .sock = sv[0], .err = ep[0] };
}

/// Non-blocking reap: poll the pidfd and, once readable, waitid(P_PIDFD,
/// WNOHANG). Returns true if the child is gone (and reaped).
pub fn reaped(pid: linux.pid_t, pidfd: linux.fd_t) bool {
    _ = pid;
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    const pr = linux.poll(&pfd, 1, 0);
    if (!ok(pr)) return false;
    if (pr == 0) return false;
    var info: linux.siginfo_t = undefined;
    const r = linux.waitid(.PIDFD, pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null);
    return switch (linux.errno(r)) {
        .SUCCESS => true,
        .CHILD => true,
        else => false,
    };
}

/// Wait up to `ms` for the pidfd to become readable (child exited).
fn waitExit(pidfd: linux.fd_t, ms: u32) void {
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    _ = linux.poll(&pfd, 1, @intCast(ms));
}

/// SIGKILL the child's whole session/group. Never blocks: returns true if it
/// is already reaped, else the caller keeps the pidfd and reaps it later.
pub fn kill(c: Child) bool {
    _ = linux.kill(-c.pid, .KILL);
    _ = linux.kill(c.pid, .KILL);
    waitExit(c.pidfd, 0);
    return reaped(c.pid, c.pidfd);
}

/// SIGTERM the group, wait (poll on the pidfd, not waitpid) up to
/// `grace_ms`, then SIGKILL. Returns true if reaped.
pub fn stop(c: Child, grace_ms: u32) bool {
    _ = linux.kill(-c.pid, .TERM);
    waitExit(c.pidfd, grace_ms);
    if (reaped(c.pid, c.pidfd)) {
        _ = linux.kill(-c.pid, .KILL); // leftover group members
        return true;
    }
    _ = linux.kill(-c.pid, .KILL);
    _ = linux.kill(c.pid, .KILL);
    waitExit(c.pidfd, 100);
    return reaped(c.pid, c.pidfd);
}

pub fn sleepMs(ms: u32) void {
    var ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast(@as(u64, ms % 1000) * std.time.ns_per_ms) };
    _ = linux.nanosleep(&ts, null);
}

pub fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), std.time.ns_per_ms);
}


fn readAll(fd: linux.fd_t, buf: []u8, want_nl: bool) []u8 {
    var n: usize = 0;
    var tries: u32 = 0;
    while (tries < 300 and n < buf.len) : (tries += 1) {
        if (want_nl and std.mem.indexOfScalar(u8, buf[0..n], '\n') != null) break;
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (ok(r) and r > 0) n += r else sleepMs(10);
    }
    return buf[0..n];
}

test "spawn sh, talk over the socket, capture stderr" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const exe = try resolveExe(a, "sh", "", "/usr/bin:/bin");
    const c = try spawn(a, .{
        .exe = exe,
        .argv = &.{ "sh", "-c", "read x; echo \"got $x\"; echo oops >&2" },
        .env = &.{"PATH=/usr/bin:/bin"},
        .drop_to = .{ .uid = 65534, .gid = 65534 },
    });
    defer {
        _ = linux.close(c.sock);
        _ = linux.close(c.err);
    }
    _ = linux.sendto(c.sock, "hi\n", 3, linux.MSG.NOSIGNAL, null, 0);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("got hi\n", readAll(c.sock, &buf, true));
    var ebuf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("oops\n", readAll(c.err, &ebuf, true));
    if (!kill(c)) {
        waitExit(c.pidfd, 1000);
        try std.testing.expect(reaped(c.pid, c.pidfd));
    }
    _ = linux.close(c.pidfd);
}

test "child: every inherited fd but 0, 1, 2 is closed across exec" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // A sentinel without CLOEXEC, as a careless caller would leave it.
    const sr = linux.open("/dev/null", .{ .ACCMODE = .RDONLY }, 0);
    try std.testing.expect(ok(sr));
    const sentinel: linux.fd_t = @intCast(sr);
    defer _ = linux.close(sentinel);
    const script = try std.fmt.allocPrint(a, "if [ -e /proc/self/fd/{d} ]; then echo open; else echo closed; fi", .{sentinel});
    const c = try spawn(a, .{ .exe = "/bin/sh", .argv = &.{ "sh", "-c", script }, .env = &.{} });
    defer {
        _ = linux.close(c.sock);
        _ = linux.close(c.err);
        _ = kill(c);
        _ = linux.close(c.pidfd);
    }
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("closed\n", readAll(c.sock, &buf, true));
}

test "sandbox setup errors fail the launch and name the step" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var diag: SpawnDiag = .{};
    try std.testing.expectError(error.SpawnFailed, spawn(a, .{
        .exe = "/bin/sh",
        .argv = &.{ "sh", "-c", "exit 0" },
        .env = &.{},
        .cgroup_procs = "/nonexistent/pelican-c9/cgroup.procs",
        .diag = &diag,
    }));
    try std.testing.expectEqualStrings("cgroup join", diag.step);
    try std.testing.expectEqual(@as(u16, @intFromEnum(linux.E.NOENT)), diag.errno);
    diag = .{};
    try std.testing.expectError(error.SpawnFailed, spawn(a, .{ .exe = "/nonexistent/pelican-ext", .argv = &.{"x"}, .env = &.{}, .diag = &diag }));
    try std.testing.expectEqualStrings("exec", diag.step);
}

test "an orphaned extension exits when the daemon dies" {
    var p: [2]i32 = undefined;
    try std.testing.expect(ok(linux.pipe2(&p, .{ .CLOEXEC = true })));
    defer _ = linux.close(p[0]);
    const f = linux.fork();
    try std.testing.expect(ok(f));
    if (f == 0) {
        // Stand-in daemon: launch, report the pid, die at once.
        var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        const c = spawn(arena_state.allocator(), .{ .exe = "/bin/sleep", .argv = &.{ "sleep", "30" }, .env = &.{} }) catch linux.exit_group(1);
        const pid: i32 = c.pid;
        _ = linux.write(p[1], std.mem.asBytes(&pid), 4);
        linux.exit_group(0);
    }
    _ = linux.close(p[1]);
    var status: u32 = 0;
    _ = linux.waitpid(@intCast(f), &status, 0);
    var pid: i32 = 0;
    try std.testing.expectEqual(@as(usize, 4), linux.read(p[0], std.mem.asBytes(&pid), 4));
    var gone = false;
    var tries: u32 = 0;
    while (tries < 300 and !gone) : (tries += 1) {
        var pb: [64]u8 = undefined;
        const path = try std.fmt.bufPrintZ(&pb, "/proc/{d}/stat", .{pid});
        const fd = linux.open(path, .{ .ACCMODE = .RDONLY }, 0);
        if (!ok(fd)) {
            gone = true;
            break;
        }
        var sb: [256]u8 = undefined;
        const n = linux.read(@intCast(fd), &sb, sb.len);
        _ = linux.close(@intCast(fd));
        const st = if (ok(n)) sb[0..n] else sb[0..0];
        const rp = std.mem.lastIndexOfScalar(u8, st, ')') orelse 0;
        if (st.len > rp + 2 and (st[rp + 2] == 'Z' or st[rp + 2] == 'X')) gone = true else sleepMs(10);
    }
    if (!gone) _ = linux.kill(pid, .KILL);
    try std.testing.expect(gone);
}

test "resolveExe reports a missing command" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    try std.testing.expectError(error.NotFound, resolveExe(arena_state.allocator(), "no-such-pelican-cmd", "", "/usr/bin:/bin"));
    try std.testing.expectError(error.NotFound, resolveExe(arena_state.allocator(), "./missing", "/tmp", ""));
}
