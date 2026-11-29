//! Raw Linux syscalls the isolation module needs that std does not wrap, plus
//! small helpers that are safe to call in a forked child (no allocation).
const std = @import("std");
const linux = std.os.linux;

pub const fd_t = linux.fd_t;

/// struct clone_args, CLONE_ARGS_SIZE_VER2 (88 bytes, kernel 5.7+).
pub const CloneArgs = extern struct {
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

comptime {
    std.debug.assert(@sizeOf(CloneArgs) == 88);
}

/// clone3 with no stack: fork semantics. Returns 0 in the child, the pid in
/// the parent, or a negated errno (check with `linux.errno`).
pub fn clone3(args: *CloneArgs) usize {
    return linux.syscall2(.clone3, @intFromPtr(args), @sizeOf(CloneArgs));
}

pub fn sethostname(name: []const u8) usize {
    return linux.syscall2(.sethostname, @intFromPtr(name.ptr), name.len);
}

pub fn errnoOf(rc: usize) linux.E {
    return linux.errno(rc);
}

pub fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

pub fn close(fd: fd_t) void {
    if (fd >= 0) _ = linux.close(fd);
}

/// write(2) the whole buffer, retrying on EINTR and short writes.
pub fn writeAll(fd: fd_t, bytes: []const u8) linux.E {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = linux.write(fd, bytes.ptr + off, bytes.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => continue,
            else => |e| return e,
        }
    }
    return .SUCCESS;
}

/// read(2) until EOF or the buffer is full. Returns bytes read.
pub fn readAll(fd: fd_t, buf: []u8) usize {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = linux.read(fd, buf.ptr + off, buf.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                off += rc;
            },
            .INTR => continue,
            else => break,
        }
    }
    return off;
}

/// Open `path` (relative to `dir`) and write `data` into it.
pub fn writeFileAt(dir: fd_t, path: [*:0]const u8, data: []const u8) linux.E {
    const rc = linux.openat(dir, path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return linux.errno(rc);
    const fd: fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    return writeAll(fd, data);
}

pub fn pipe(cloexec: bool) error{SystemResources}![2]fd_t {
    var fds: [2]fd_t = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = cloexec })) != .SUCCESS) return error.SystemResources;
    return fds;
}

/// Bring the loopback interface up in the current net namespace.
pub fn loopbackUp() linux.E {
    const s = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(s) != .SUCCESS) return linux.errno(s);
    const fd: fd_t = @intCast(s);
    defer _ = linux.close(fd);
    // struct ifreq: char name[16]; union { short flags; ... } (40 bytes).
    var ifr = [_]u8{0} ** 40;
    ifr[0] = 'l';
    ifr[1] = 'o';
    const SIOCGIFFLAGS = 0x8913;
    const SIOCSIFFLAGS = 0x8914;
    const IFF_UP: u16 = 0x1;
    var rc = linux.ioctl(fd, SIOCGIFFLAGS, @intFromPtr(&ifr));
    if (linux.errno(rc) != .SUCCESS) return linux.errno(rc);
    const flags = std.mem.readInt(u16, ifr[16..18], .little) | IFF_UP;
    std.mem.writeInt(u16, ifr[16..18], flags, .little);
    rc = linux.ioctl(fd, SIOCSIFFLAGS, @intFromPtr(&ifr));
    return linux.errno(rc);
}

/// Wait for `pid` and return the raw wait status.
pub fn waitPid(pid: linux.pid_t) error{ChildLost}!u32 {
    var status: u32 = 0;
    while (true) {
        const rc = linux.wait4(pid, &status, 0, null);
        switch (linux.errno(rc)) {
            .SUCCESS => return status,
            .INTR => continue,
            else => return error.ChildLost,
        }
    }
}

/// Shell-style exit code from a wait status: code, or 128+signal.
pub fn exitCode(status: u32) u32 {
    if (linux.W.IFEXITED(status)) return linux.W.EXITSTATUS(status);
    if (linux.W.IFSIGNALED(status)) return 128 + (status & 0x7f);
    return 255;
}

test "exit code decoding" {
    try std.testing.expectEqual(@as(u32, 3), exitCode(3 << 8));
    try std.testing.expectEqual(@as(u32, 128 + 9), exitCode(9));
    try std.testing.expectEqual(@as(u32, 0), exitCode(0));
}
