//! Kernel fd sources for the loop: signalfd, pidfd, PSI triggers, inotify,
//! and the io_uring probe. Each returns a plain fd the caller owns.
const std = @import("std");
const linux = std.os.linux;
const loop_mod = @import("loop.zig");
const check = loop_mod.check;

pub const fd_t = linux.fd_t;
pub const Error = loop_mod.Error || error{ InvalidTrigger, NameTooLong };

/// Blocks `sigs` for the calling thread (call before spawning threads so they
/// inherit the mask) and returns a non-blocking signalfd for them.
pub fn signalFd(sigs: []const linux.SIG) Error!fd_t {
    var set = linux.sigemptyset();
    for (sigs) |s| linux.sigaddset(&set, s);
    _ = try check(linux.sigprocmask(linux.SIG.BLOCK, &set, null));
    return @intCast(try check(linux.signalfd(-1, &set, linux.SFD.NONBLOCK | linux.SFD.CLOEXEC)));
}

/// Unblocks `sigs` again (for clean shutdown and tests).
pub fn unblockSignals(sigs: []const linux.SIG) void {
    var set = linux.sigemptyset();
    for (sigs) |s| linux.sigaddset(&set, s);
    _ = linux.sigprocmask(linux.SIG.UNBLOCK, &set, null);
}

/// Next pending signal on a signalfd, or null when drained.
pub fn readSignal(fd: fd_t) ?linux.signalfd_siginfo {
    var info: linux.signalfd_siginfo = undefined;
    const r = linux.read(fd, std.mem.asBytes(&info), @sizeOf(linux.signalfd_siginfo));
    if (linux.errno(r) != .SUCCESS or r != @sizeOf(linux.signalfd_siginfo)) return null;
    return info;
}

/// pidfd for a child: becomes readable when it exits.
pub fn pidFd(pid: linux.pid_t) Error!fd_t {
    return @intCast(try check(linux.pidfd_open(pid, 0)));
}

pub const Exit = union(enum) { exited: u8, signaled: u32, running };

/// Reap a child through its pidfd. `running` if it has not exited yet.
pub fn reapPidFd(pidfd: fd_t) Error!Exit {
    var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
    _ = try check(linux.waitid(.PIDFD, pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null));
    if (info.fields.common.first.piduid.pid == 0) return .running;
    const status = info.fields.common.second.sigchld.status;
    // CLD_EXITED = 1, CLD_KILLED = 2, CLD_DUMPED = 3.
    return switch (info.code) {
        1 => .{ .exited = @truncate(@as(u32, @bitCast(status))) },
        else => .{ .signaled = @bitCast(status) },
    };
}

/// PSI trigger on a pressure file (e.g. `<cgroup>/memory.pressure` or
/// `/proc/pressure/memory`): "some|full <stall_us> <window_us>". Watch the
/// returned fd with EPOLL.PRI. Closing it removes the trigger.
pub fn psiTrigger(path: []const u8, kind: []const u8, stall_us: u32, window_us: u32) Error!fd_t {
    if (!std.mem.eql(u8, kind, "some") and !std.mem.eql(u8, kind, "full")) return error.InvalidTrigger;
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len >= pbuf.len) return error.NameTooLong;
    @memcpy(pbuf[0..path.len], path);
    pbuf[path.len] = 0;
    const fd: fd_t = @intCast(try check(linux.open(@ptrCast(&pbuf), .{ .ACCMODE = .RDWR, .NONBLOCK = true, .CLOEXEC = true }, 0)));
    errdefer _ = linux.close(fd);
    var tbuf: [64]u8 = undefined;
    const t = std.fmt.bufPrintZ(&tbuf, "{s} {d} {d}", .{ kind, stall_us, window_us }) catch return error.InvalidTrigger;
    const r = linux.write(fd, t.ptr, t.len + 1);
    if (linux.errno(r) != .SUCCESS) return error.InvalidTrigger;
    return fd;
}

/// Optional: inotify fd watching `path` with `mask` (IN.* flags).
pub fn inotifyFd(path: [*:0]const u8, mask: u32) Error!fd_t {
    const fd: fd_t = @intCast(try check(linux.inotify_init1(linux.IN.NONBLOCK | linux.IN.CLOEXEC)));
    errdefer _ = linux.close(fd);
    _ = try check(linux.inotify_add_watch(fd, path, mask));
    return fd;
}

/// True when the kernel lets this process create an io_uring. The loop uses
/// epoll either way; this only reports availability (see loop.Backend).
pub fn ioUringAvailable() bool {
    var ring = linux.IoUring.init(4, 0) catch return false;
    ring.deinit();
    return true;
}

// ---- tests (real kernel objects) ----

const testing = std.testing;
const Loop = loop_mod.Loop;

test "signalfd delivers a blocked signal through the loop" {
    const sigs = [_]linux.SIG{.USR2};
    const sfd = try signalFd(&sigs);
    defer {
        _ = linux.close(sfd);
        unblockSignals(&sigs);
    }
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    const S = struct {
        signo: u32 = 0,
        fn cb(ctx: ?*anyopaque, l: *Loop, fd: fd_t, _: u32) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            while (readSignal(fd)) |info| s.signo = info.signo;
            l.stop();
        }
    };
    var s: S = .{};
    _ = try loop.watch(sfd, linux.EPOLL.IN, &s, S.cb, 0);
    _ = linux.kill(linux.getpid(), .USR2);
    try loop.run({});
    try testing.expectEqual(@as(u32, @intFromEnum(linux.SIG.USR2)), s.signo);
}

test "pidfd becomes readable on child exit and reaps the exit code" {
    const pid_r = linux.fork();
    const pid: linux.pid_t = @intCast(try check(pid_r));
    if (pid == 0) linux.exit_group(7);
    const pfd = try pidFd(pid);
    defer _ = linux.close(pfd);
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    const S = struct {
        exit: Exit = .running,
        fn cb(ctx: ?*anyopaque, l: *Loop, fd: fd_t, _: u32) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.exit = reapPidFd(fd) catch .running;
            l.stop();
        }
    };
    var s: S = .{};
    _ = try loop.watch(pfd, linux.EPOLL.IN, &s, S.cb, 0);
    try loop.run({});
    try testing.expectEqual(Exit{ .exited = 7 }, s.exit);
}

test "psi trigger registers with EPOLLPRI; bad trigger is rejected" {
    const fd = psiTrigger("/proc/pressure/memory", "some", 150_000, 2_000_000) catch |e| {
        // Hosts without PSI or without permission: skip, do not fail.
        std.log.warn("psi unavailable: {s}", .{@errorName(e)});
        return error.SkipZigTest;
    };
    defer _ = linux.close(fd);
    var loop = try Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    _ = try loop.watch(fd, linux.EPOLL.PRI, null, null, 1);
    _ = try loop.poll({}, 0);
    try testing.expectError(error.InvalidTrigger, psiTrigger("/proc/pressure/memory", "most", 1, 1));
}

test "io_uring probe does not crash" {
    _ = ioUringAvailable();
}
