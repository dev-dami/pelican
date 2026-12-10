//! Subprocesses without threads: pipe2 + fork + execve, one fiber drives
//! every pipe through `rt.waitFds`, the child is reaped through a pidfd.
//! The child is its own process group so a timeout or cancel can kill the
//! whole tree with kill(-pgid, SIGKILL).
const std = @import("std");
const linux = std.os.linux;
const rtm = @import("runtime.zig");
const Runtime = rtm.Runtime;

pub const Error = rtm.Error || error{ FileNotFound, OutputTooLarge, SpawnFailed };

pub const Options = struct {
    /// Bytes written to the child's stdin, then closed.
    stdin: ?[]const u8 = null,
    /// Bytes written to the child's fd 3, then closed.
    fd3: ?[]const u8 = null,
    timeout_ns: ?u64 = null,
    /// Combined stdout + stderr cap; the group is killed past it.
    max_output: usize = 16 * 1024 * 1024,
    /// Extra "KEY=VAL" entries appended to the inherited environment.
    env_extra: []const []const u8 = &.{},
};

pub const Result = struct {
    stdout: []u8,
    stderr: []u8,
    /// Exit code, or -signal when the child was killed by a signal.
    code: i32,
};

// ------------------------------------------------------------- environment

var environ_buf: ?[]u8 = null;

/// NUL-separated KEY=VAL blob of /proc/self/environ, read once.
fn environBlob() []const u8 {
    if (environ_buf) |b| return b;
    const a = std.heap.page_allocator;
    var list: std.ArrayList(u8) = .empty;
    const r = linux.open("/proc/self/environ", .{ .CLOEXEC = true }, 0);
    if (linux.errno(r) == .SUCCESS) {
        const fd: i32 = @intCast(r);
        defer _ = linux.close(fd);
        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = linux.read(fd, &chunk, chunk.len);
            if (linux.errno(n) != .SUCCESS or n == 0) break;
            list.appendSlice(a, chunk[0..n]) catch break;
        }
    }
    environ_buf = list.toOwnedSlice(a) catch &.{};
    return environ_buf.?;
}

fn envLookup(blob: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, blob, 0);
    while (it.next()) |kv| {
        if (kv.len > key.len and kv[key.len] == '=' and std.mem.eql(u8, kv[0..key.len], key)) return kv[key.len + 1 ..];
    }
    return null;
}

fn resolve(arena: std.mem.Allocator, blob: []const u8, name: []const u8) Error![:0]const u8 {
    if (std.mem.indexOfScalar(u8, name, '/') != null) return arena.dupeZ(u8, name) catch error.OutOfMemory;
    const path = envLookup(blob, "PATH") orelse "/usr/local/bin:/usr/bin:/bin";
    var it = std.mem.splitScalar(u8, path, ':');
    while (it.next()) |dir| {
        const d = if (dir.len == 0) "." else dir;
        const full = std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ d, name }, 0) catch return error.OutOfMemory;
        if (linux.errno(linux.access(full.ptr, 1)) == .SUCCESS) return full;
    }
    return error.FileNotFound;
}

// ----------------------------------------------------------------- helpers

const O_NONBLOCK: usize = 0o4000;

fn closeFd(fd: *i32) void {
    if (fd.* >= 0) _ = linux.close(fd.*);
    fd.* = -1;
}

fn makePipe() Error![2]i32 {
    var p: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&p, .{ .CLOEXEC = true })) != .SUCCESS) return error.SystemResources;
    return p;
}

fn setNonblock(fd: i32) void {
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    _ = linux.fcntl(fd, linux.F.SETFL, fl | O_NONBLOCK);
}

/// dup2 that also clears CLOEXEC when src == dst.
fn place(src: i32, dst: i32) void {
    if (src == dst) {
        _ = linux.fcntl(src, linux.F.SETFD, 0);
    } else {
        _ = linux.dup2(src, dst);
    }
}

fn decode(status: u32) i32 {
    if (linux.W.IFEXITED(status)) return linux.W.EXITSTATUS(status);
    if (linux.W.IFSIGNALED(status)) return -@as(i32, @intCast(@intFromEnum(linux.W.TERMSIG(status))));
    return -1;
}

/// Wait for `pid` without ever blocking the scheduler thread on wait4: park on
/// the pidfd until it is readable (the child is a zombie), then collect with
/// WNOHANG. Without a pidfd, poll WNOHANG behind a sleep backoff. ECHILD is
/// terminal (no status will ever arrive); only EINTR is retried.
fn reapAsync(rt: *Runtime, pid: i32, pidfd: i32, deadline: ?u64) Error!i32 {
    while (true) {
        var wait_ns: ?u64 = null;
        if (deadline) |d| {
            const now = rtm.nowNs();
            if (now >= d) return error.Timeout;
            wait_ns = d - now;
        }
        if (pidfd >= 0) {
            _ = try rt.waitFd(pidfd, linux.EPOLL.IN, wait_ns);
        } else {
            try rt.sleep(std.time.ns_per_ms);
        }
        var status: u32 = 0;
        const r = linux.wait4(pid, &status, linux.W.NOHANG, null);
        if (linux.errno(r) == .SUCCESS and r == @as(usize, @intCast(pid))) return decode(status);
        switch (linux.errno(r)) {
            // Still running although the pidfd is readable: probe again.
            .SUCCESS => try rt.sleep(std.time.ns_per_ms),
            .INTR => {},
            // ECHILD (reaped elsewhere, or never our child) and anything else:
            // no status is coming, so stop instead of spinning.
            else => return error.SpawnFailed,
        }
    }
}

/// Kill the process group and collect the child after a failure. Bounded and
/// never blocking: a short pidfd wait per probe, WNOHANG only, so a cancelled
/// fiber still returns instead of wedging the scheduler.
fn reapAfterKill(rt: *Runtime, pid: i32, pidfd: i32) void {
    killGroup(pid);
    // A cancelled fiber would see waitFd/sleep fail at once and spin out its
    // tries before the child is reaped, leaving a zombie. Reaping is cleanup
    // that must finish, so the cancelled flag is lifted for its duration and
    // restored after (re-raised if another cancel arrives meanwhile).
    const f = rt.self();
    var was_cancelled = f.cancelled;
    defer f.cancelled = f.cancelled or was_cancelled;
    var tries: usize = 0;
    while (tries < 256) : (tries += 1) {
        if (f.cancelled) was_cancelled = true;
        f.cancelled = false;
        var status: u32 = 0;
        const r = linux.wait4(pid, &status, linux.W.NOHANG, null);
        switch (linux.errno(r)) {
            .SUCCESS => if (r == @as(usize, @intCast(pid))) return,
            .CHILD => return,
            else => {},
        }
        if (pidfd >= 0) {
            // Generous: after SIGKILL the pidfd is readable in milliseconds.
            _ = rt.waitFd(pidfd, linux.EPOLL.IN, 2 * std.time.ns_per_s) catch {};
        } else {
            rt.sleep(std.time.ns_per_ms) catch {};
        }
    }
}

/// SIGPIPE is raised for the thread that wrote to a pipe whose reader is gone,
/// so a child that exits early would kill the whole runtime. The pipe write
/// batches block it for their own duration only: the host's SIGPIPE
/// disposition is never modified, and the pending signal is drained before the
/// mask is restored.
fn sigpipeSet() linux.sigset_t {
    var set = linux.sigemptyset();
    linux.sigaddset(&set, .PIPE);
    return set;
}

/// Block SIGPIPE for the calling thread; returns the mask to restore.
fn blockSigpipe() linux.sigset_t {
    const set = sigpipeSet();
    var old: linux.sigset_t = undefined;
    _ = linux.sigprocmask(linux.SIG.BLOCK, &set, &old);
    return old;
}

/// Consume any SIGPIPE the writes just left pending, then restore `old`.
fn unblockSigpipe(old: linux.sigset_t) void {
    const set = sigpipeSet();
    const zero = linux.timespec{ .sec = 0, .nsec = 0 };
    while (linux.errno(linux.syscall4(.rt_sigtimedwait, @intFromPtr(&set), 0, @intFromPtr(&zero), linux.NSIG / 8)) == .SUCCESS) {}
    _ = linux.sigprocmask(linux.SIG.SETMASK, &old, null);
}

/// Give the child default SIGPIPE handling, whatever the host has. Runs in the
/// forked child, so it cannot affect the parent. Ignored dispositions survive
/// execve; the reset does not.
fn childSigpipeDefault() void {
    const act: linux.Sigaction = .{
        .handler = .{ .handler = linux.SIG.DFL },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(.PIPE, &act, null);
    const set = sigpipeSet();
    _ = linux.sigprocmask(linux.SIG.UNBLOCK, &set, null);
}

fn killGroup(pid: i32) void {
    _ = linux.kill(-pid, .KILL);
    _ = linux.kill(pid, .KILL);
}

// -------------------------------------------------------------------- exec

pub fn exec(rt: *Runtime, gpa: std.mem.Allocator, argv: []const []const u8, opts: Options) Error!Result {
    if (argv.len == 0) return error.FileNotFound;
    try rt.checkCancel();

    var arena_s = std.heap.ArenaAllocator.init(gpa);
    defer arena_s.deinit();
    const arena = arena_s.allocator();

    const blob = environBlob();
    const path = try resolve(arena, blob, argv[0]);

    const c_argv = arena.alloc(?[*:0]const u8, argv.len + 1) catch return error.OutOfMemory;
    for (argv, 0..) |a, i| c_argv[i] = (arena.dupeZ(u8, a) catch return error.OutOfMemory).ptr;
    c_argv[argv.len] = null;

    var env_list: std.ArrayList(?[*:0]const u8) = .empty;
    var eit = std.mem.splitScalar(u8, blob, 0);
    while (eit.next()) |kv| {
        if (kv.len == 0) continue;
        // Extra entries override inherited ones with the same key.
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse kv.len;
        var shadowed = false;
        for (opts.env_extra) |x| {
            if (x.len > eq and x[eq] == '=' and std.mem.eql(u8, x[0..eq], kv[0..eq])) shadowed = true;
        }
        if (shadowed) continue;
        env_list.append(arena, (arena.dupeZ(u8, kv) catch return error.OutOfMemory).ptr) catch return error.OutOfMemory;
    }
    for (opts.env_extra) |x| env_list.append(arena, (arena.dupeZ(u8, x) catch return error.OutOfMemory).ptr) catch return error.OutOfMemory;
    env_list.append(arena, null) catch return error.OutOfMemory;
    const c_env: [*:null]const ?[*:0]const u8 = @ptrCast(env_list.items.ptr);
    const c_argv_p: [*:null]const ?[*:0]const u8 = @ptrCast(c_argv.ptr);

    // Parent ends start at -1 so one cleanup path closes whatever exists.
    var in_r: i32 = -1;
    var in_w: i32 = -1;
    var out_r: i32 = -1;
    var out_w: i32 = -1;
    var err_r: i32 = -1;
    var err_w: i32 = -1;
    var f3_r: i32 = -1;
    var f3_w: i32 = -1;
    var pidfd: i32 = -1;
    defer {
        closeFd(&in_r);
        closeFd(&in_w);
        closeFd(&out_r);
        closeFd(&out_w);
        closeFd(&err_r);
        closeFd(&err_w);
        closeFd(&f3_r);
        closeFd(&f3_w);
        closeFd(&pidfd);
    }
    {
        const p0 = try makePipe();
        in_r = p0[0];
        in_w = p0[1];
        const p1 = try makePipe();
        out_r = p1[0];
        out_w = p1[1];
        const p2 = try makePipe();
        err_r = p2[0];
        err_w = p2[1];
        if (opts.fd3 != null) {
            const p3 = try makePipe();
            f3_r = p3[0];
            f3_w = p3[1];
        }
    }

    const fr = linux.fork();
    switch (linux.errno(fr)) {
        .SUCCESS => {},
        else => return error.SpawnFailed,
    }
    if (fr == 0) {
        // Child: only raw syscalls from here, no runtime, no allocation.
        _ = linux.setpgid(0, 0);
        childSigpipeDefault();
        place(in_r, 0);
        place(out_w, 1);
        place(err_w, 2);
        if (f3_r >= 0) place(f3_r, 3);
        _ = linux.execve(path.ptr, c_argv_p, c_env);
        linux.exit_group(127);
    }
    const pid: i32 = @intCast(fr);
    // Also set the group from the parent to close the race with a fast kill.
    _ = linux.setpgid(pid, pid);
    closeFd(&in_r);
    closeFd(&out_w);
    closeFd(&err_w);
    closeFd(&f3_r);
    setNonblock(in_w);
    setNonblock(out_r);
    setNonblock(err_r);
    if (f3_w >= 0) setNonblock(f3_w);
    // Opened up front: the exit and cleanup paths both need it, and the write
    // loop watches it so a child that dies with input still queued cannot
    // leave the runtime parked on a pipe nobody reads.
    {
        const pr = linux.pidfd_open(pid, 0);
        if (linux.errno(pr) == .SUCCESS) pidfd = @intCast(pr);
    }

    var reaped = false;
    errdefer if (!reaped) reapAfterKill(rt, pid, pidfd);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var err: std.ArrayList(u8) = .empty;
    errdefer err.deinit(gpa);

    const deadline: ?u64 = if (opts.timeout_ns) |t| rtm.nowNs() +| t else null;
    var in_off: usize = 0;
    var f3_off: usize = 0;
    const in_data = opts.stdin orelse "";
    const f3_data = opts.fd3 orelse "";
    if (in_data.len == 0) closeFd(&in_w);
    if (f3_w >= 0 and f3_data.len == 0) closeFd(&f3_w);

    // Keep pumping the write ends after stdout and stderr close: stdin/fd3 may
    // still have megabytes to deliver to a child that no longer reads its
    // output. The loop only ends when every pipe is done or the child is gone.
    while (out_r >= 0 or err_r >= 0 or in_w >= 0 or f3_w >= 0) {
        var items: [5]rtm.PollItem = undefined;
        var which: [5]u8 = undefined; // 0 out, 1 err, 2 stdin, 3 fd3, 4 child
        var n: usize = 0;
        if (out_r >= 0) {
            items[n] = .{ .fd = out_r, .events = linux.EPOLL.IN };
            which[n] = 0;
            n += 1;
        }
        if (err_r >= 0) {
            items[n] = .{ .fd = err_r, .events = linux.EPOLL.IN };
            which[n] = 1;
            n += 1;
        }
        if (in_w >= 0) {
            items[n] = .{ .fd = in_w, .events = linux.EPOLL.OUT };
            which[n] = 2;
            n += 1;
        }
        if (f3_w >= 0) {
            items[n] = .{ .fd = f3_w, .events = linux.EPOLL.OUT };
            which[n] = 3;
            n += 1;
        }
        // Nothing left to read and input still queued: also watch for the exit,
        // so a dead child ends the feed instead of parking us forever. Without
        // a pidfd the EPIPE below is the only signal that it is gone.
        if ((in_w >= 0 or f3_w >= 0) and out_r < 0 and err_r < 0 and pidfd >= 0) {
            items[n] = .{ .fd = pidfd, .events = linux.EPOLL.IN };
            which[n] = 4;
            n += 1;
        }
        var wait_ns: ?u64 = null;
        if (deadline) |d| {
            const now = rtm.nowNs();
            if (now >= d) return error.Timeout;
            wait_ns = d - now;
        }
        try rt.waitFds(items[0..n], wait_ns);

        var child_gone = false;
        for (items[0..n], which[0..n]) |it, w| {
            if (it.revents == 0) continue;
            switch (w) {
                0, 1 => {
                    const fdp = if (w == 0) &out_r else &err_r;
                    const buf = if (w == 0) &out else &err;
                    var chunk: [16384]u8 = undefined;
                    while (true) {
                        const r = linux.read(fdp.*, &chunk, chunk.len);
                        switch (linux.errno(r)) {
                            .SUCCESS => {
                                if (r == 0) {
                                    closeFd(fdp);
                                    break;
                                }
                                if (out.items.len + err.items.len + r > opts.max_output) return error.OutputTooLarge;
                                buf.appendSlice(gpa, chunk[0..r]) catch return error.OutOfMemory;
                            },
                            .AGAIN => break,
                            .INTR => continue,
                            else => {
                                closeFd(fdp);
                                break;
                            },
                        }
                    }
                },
                2, 3 => {
                    const fdp = if (w == 2) &in_w else &f3_w;
                    const data = if (w == 2) in_data else f3_data;
                    const off = if (w == 2) &in_off else &f3_off;
                    const old = blockSigpipe();
                    defer unblockSigpipe(old);
                    while (off.* < data.len) {
                        const r = linux.write(fdp.*, data.ptr + off.*, data.len - off.*);
                        switch (linux.errno(r)) {
                            .SUCCESS => off.* += r,
                            .AGAIN => break,
                            .INTR => continue,
                            else => { // EPIPE: the child stopped reading
                                off.* = data.len;
                                break;
                            },
                        }
                    }
                    if (off.* >= data.len) closeFd(fdp);
                },
                // The child is gone with input still queued: nothing can read
                // it now, so drop the pipes and go reap.
                4 => {
                    child_gone = true;
                    closeFd(&in_w);
                    closeFd(&f3_w);
                },
                else => unreachable,
            }
        }
        if (child_gone) break;
    }
    closeFd(&in_w);
    closeFd(&f3_w);

    // Every stream is closed; collect the exit itself.
    const code = try reapAsync(rt, pid, pidfd, deadline);
    reaped = true;

    const so = out.toOwnedSlice(gpa) catch return error.OutOfMemory;
    errdefer gpa.free(so);
    const se = err.toOwnedSlice(gpa) catch return error.OutOfMemory;
    return .{ .stdout = so, .stderr = se, .code = code };
}
