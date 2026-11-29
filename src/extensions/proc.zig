//! Launch and stop one extension process with raw Linux syscalls.
//! stdin+stdout: one end of an AF_UNIX socketpair (so the daemon writes with
//! MSG_NOSIGNAL and never takes SIGPIPE). stderr: a pipe the host drains to
//! the log. The child gets its own session (so the whole group can be
//! killed), rlimits, an optional cgroup, no_new_privs, and drops root.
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
    /// If set: the child writes itself into this `cgroup.procs` file first.
    cgroup_procs: ?[]const u8 = null,
};

pub const Child = struct {
    pid: linux.pid_t,
    /// Daemon end of the socketpair (non-blocking): write = child stdin,
    /// read = child stdout.
    sock: linux.fd_t,
    /// Read end of the child's stderr pipe (non-blocking).
    err: linux.fd_t,
};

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

fn childFail(msg: []const u8) noreturn {
    _ = linux.write(2, msg.ptr, msg.len);
    linux.exit_group(127);
}

/// Fork and exec. All allocation happens before fork; the child only makes
/// syscalls. `arena` must outlive the call only.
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

    const r = linux.fork();
    if (!ok(r)) {
        for ([_]i32{ sv[0], sv[1], ep[0], ep[1] }) |fd| _ = linux.close(fd);
        return error.SpawnFailed;
    }
    if (r == 0) {
        // Child: only syscalls from here on.
        if (!ok(linux.dup2(sv[1], 0)) or !ok(linux.dup2(sv[1], 1)) or !ok(linux.dup2(ep[1], 2)))
            linux.exit_group(127);
        _ = linux.setsid();
        if (cg_z) |p| {
            const fd = linux.open(p, .{ .ACCMODE = .WRONLY }, 0);
            if (ok(fd)) {
                _ = linux.write(@intCast(fd), "0\n", 2);
                _ = linux.close(@intCast(fd));
            }
        }
        _ = linux.setrlimit(.CORE, &.{ .cur = 0, .max = 0 });
        if (spec.limits.nofile != 0) _ = linux.setrlimit(.NOFILE, &.{ .cur = spec.limits.nofile, .max = spec.limits.nofile });
        if (spec.limits.address_space != 0) _ = linux.setrlimit(.AS, &.{ .cur = spec.limits.address_space, .max = spec.limits.address_space });
        if (spec.drop_to) |d| {
            if (linux.geteuid() == 0) {
                const none = [_]linux.gid_t{};
                if (!ok(linux.setgroups(0, &none))) childFail("pelican-ext: setgroups failed\n");
                if (!ok(linux.setgid(d.gid))) childFail("pelican-ext: setgid failed\n");
                if (!ok(linux.setuid(d.uid))) childFail("pelican-ext: setuid failed\n");
            }
        }
        _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        _ = linux.prctl(@intFromEnum(linux.PR.SET_PDEATHSIG), @intFromEnum(linux.SIG.KILL), 0, 0, 0);
        _ = linux.chdir("/");
        _ = linux.execve(exe_z.ptr, argv, envp);
        childFail("pelican-ext: exec failed\n");
    }
    _ = linux.close(sv[1]);
    _ = linux.close(ep[1]);
    setNonblock(sv[0]);
    setNonblock(ep[0]);
    return .{ .pid = @intCast(r), .sock = sv[0], .err = ep[0] };
}

/// Non-blocking reap. Returns true if the child has exited (or is gone).
pub fn reaped(pid: linux.pid_t) bool {
    var status: u32 = 0;
    const r = linux.waitpid(pid, &status, linux.W.NOHANG);
    if (!ok(r)) return true; // ECHILD: already gone
    return r != 0;
}

/// SIGKILL the child's whole session/group and reap it.
pub fn kill(pid: linux.pid_t) void {
    _ = linux.kill(-pid, .KILL);
    _ = linux.kill(pid, .KILL);
    var status: u32 = 0;
    _ = linux.waitpid(pid, &status, 0);
}

/// SIGTERM the group, wait up to `grace_ms`, then SIGKILL.
pub fn stop(pid: linux.pid_t, grace_ms: u32) void {
    _ = linux.kill(-pid, .TERM);
    var waited: u32 = 0;
    while (waited < grace_ms) : (waited += 10) {
        if (reaped(pid)) {
            _ = linux.kill(-pid, .KILL); // leftover group members
            return;
        }
        sleepMs(10);
    }
    kill(pid);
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
    var n: usize = 0;
    var tries: u32 = 0;
    while (tries < 200 and std.mem.indexOfScalar(u8, buf[0..n], '\n') == null) : (tries += 1) {
        const r = linux.read(c.sock, buf[n..].ptr, buf.len - n);
        if (ok(r) and r > 0) n += r else sleepMs(10);
    }
    try std.testing.expectEqualStrings("got hi\n", buf[0..n]);
    var ebuf: [64]u8 = undefined;
    var en: usize = 0;
    tries = 0;
    while (tries < 200 and en == 0) : (tries += 1) {
        const r = linux.read(c.err, &ebuf, ebuf.len);
        if (ok(r) and r > 0) en = r else sleepMs(10);
    }
    try std.testing.expectEqualStrings("oops\n", ebuf[0..en]);
    kill(c.pid);
}

test "resolveExe reports a missing command" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    try std.testing.expectError(error.NotFound, resolveExe(arena_state.allocator(), "no-such-pelican-cmd", "", "/usr/bin:/bin"));
    try std.testing.expectError(error.NotFound, resolveExe(arena_state.allocator(), "./missing", "/tmp", ""));
}
