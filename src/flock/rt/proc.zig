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

fn reap(pid: i32) i32 {
    var status: u32 = 0;
    while (true) {
        const r = linux.wait4(pid, &status, 0, null);
        switch (linux.errno(r)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return -1,
        }
    }
    return decode(status);
}

fn decode(status: u32) i32 {
    if (linux.W.IFEXITED(status)) return linux.W.EXITSTATUS(status);
    if (linux.W.IFSIGNALED(status)) return -@as(i32, @intCast(@intFromEnum(linux.W.TERMSIG(status))));
    return -1;
}

fn setSigpipe(ignore: bool) void {
    const act: linux.Sigaction = .{
        .handler = .{ .handler = @ptrFromInt(@as(usize, if (ignore) 1 else 0)) },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(.PIPE, &act, null);
}

/// A write to a pipe whose reader died must give EPIPE, not kill us.
fn ignoreSigpipe() void {
    if (!sigpipe_done) {
        sigpipe_done = true;
        setSigpipe(true);
    }
}

var sigpipe_done = false;

fn defaultSigpipe() void {
    setSigpipe(false);
}

fn killGroup(pid: i32) void {
    _ = linux.kill(-pid, .KILL);
    _ = linux.kill(pid, .KILL);
}

// -------------------------------------------------------------------- exec

pub fn exec(rt: *Runtime, gpa: std.mem.Allocator, argv: []const []const u8, opts: Options) Error!Result {
    if (argv.len == 0) return error.FileNotFound;
    try rt.checkCancel();
    ignoreSigpipe();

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
        defaultSigpipe();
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

    var reaped = false;
    errdefer if (!reaped) {
        killGroup(pid);
        _ = reap(pid);
    };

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

    while (out_r >= 0 or err_r >= 0) {
        var items: [4]rtm.PollItem = undefined;
        var which: [4]u8 = undefined; // 0 out, 1 err, 2 stdin, 3 fd3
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
        var wait_ns: ?u64 = null;
        if (deadline) |d| {
            const now = rtm.nowNs();
            if (now >= d) return error.Timeout;
            wait_ns = d - now;
        }
        try rt.waitFds(items[0..n], wait_ns);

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
                    while (off.* < data.len) {
                        const r = linux.write(fdp.*, data.ptr + off.*, data.len - off.*);
                        switch (linux.errno(r)) {
                            .SUCCESS => off.* += r,
                            .AGAIN => break,
                            .INTR => continue,
                            else => { // EPIPE: child stopped reading
                                off.* = data.len;
                                break;
                            },
                        }
                    }
                    if (off.* >= data.len) closeFd(fdp);
                },
                else => unreachable,
            }
        }
    }
    closeFd(&in_w);
    closeFd(&f3_w);

    // Streams are closed; wait for the exit itself.
    var status: u32 = 0;
    const pr = linux.pidfd_open(pid, 0);
    if (linux.errno(pr) == .SUCCESS) {
        pidfd = @intCast(pr);
        while (true) {
            var wait_ns: ?u64 = null;
            if (deadline) |d| {
                const now = rtm.nowNs();
                if (now >= d) return error.Timeout;
                wait_ns = d - now;
            }
            _ = try rt.waitFd(pidfd, linux.EPOLL.IN, wait_ns);
            const r = linux.wait4(pid, &status, linux.W.NOHANG, null);
            if (linux.errno(r) == .SUCCESS and r == @as(usize, @intCast(pid))) break;
            if (linux.errno(r) != .SUCCESS and linux.errno(r) != .INTR) return error.SpawnFailed;
        }
    } else {
        while (true) {
            const r = linux.wait4(pid, &status, linux.W.NOHANG, null);
            if (linux.errno(r) == .SUCCESS and r == @as(usize, @intCast(pid))) break;
            if (deadline) |d| if (rtm.nowNs() >= d) return error.Timeout;
            try rt.sleep(std.time.ns_per_ms);
        }
    }
    reaped = true;

    const so = out.toOwnedSlice(gpa) catch return error.OutOfMemory;
    errdefer gpa.free(so);
    const se = err.toOwnedSlice(gpa) catch return error.OutOfMemory;
    return .{ .stdout = so, .stderr = se, .code = decode(status) };
}
