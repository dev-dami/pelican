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

/// struct open_how for openat2(2).
const OpenHow = extern struct { flags: u64, mode: u64 = 0, resolve: u64 };
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

/// Open an existing directory as an O_PATH fd, refusing a symlink in any
/// component (openat2 RESOLVE_NO_SYMLINKS). The fd pins the directory: a
/// later rename or symlink swap of the path does not change what it names.
pub fn pinDir(path: [*:0]const u8) union(enum) { fd: fd_t, err: linux.E } {
    const how: OpenHow = .{
        .flags = @as(u32, @bitCast(linux.O{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true })),
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    const rc = linux.syscall4(.openat2, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(path), @intFromPtr(&how), @sizeOf(OpenHow));
    if (linux.errno(rc) != .SUCCESS) return .{ .err = linux.errno(rc) };
    return .{ .fd = @intCast(rc) };
}

/// Same file (device and inode)? False if either statx fails.
pub fn sameFile(a: fd_t, b: fd_t) bool {
    var sa: linux.Statx = undefined;
    var sb: linux.Statx = undefined;
    const mask: linux.STATX = .{ .INO = true };
    if (linux.errno(linux.statx(a, "", linux.AT.EMPTY_PATH, mask, &sa)) != .SUCCESS) return false;
    if (linux.errno(linux.statx(b, "", linux.AT.EMPTY_PATH, mask, &sb)) != .SUCCESS) return false;
    return sa.ino == sb.ino and sa.dev_major == sb.dev_major and sa.dev_minor == sb.dev_minor;
}

/// Make sure fds 0, 1 and 2 are open (on /dev/null), so pipes and other fds
/// the launcher creates never land on a stdio slot.
pub fn reserveStdio() void {
    var fd: fd_t = 0;
    while (fd < 3) : (fd += 1) {
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) != .BADF) continue;
        const rc = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(rc) != .SUCCESS) return;
        // Lowest free fd: it is `fd` unless another thread raced us.
        if (@as(fd_t, @intCast(rc)) != fd) _ = linux.close(@intCast(rc));
    }
}

/// Block every signal in the calling thread; returns the previous mask.
pub fn blockAll() linux.sigset_t {
    const all = linux.sigfillset();
    var old: linux.sigset_t = undefined;
    _ = linux.sigprocmask(linux.SIG.SETMASK, &all, &old);
    return old;
}

pub fn setMask(m: *const linux.sigset_t) void {
    _ = linux.sigprocmask(linux.SIG.SETMASK, m, null);
}

/// Child side: every signal disposition back to SIG_DFL. Raw rt_sigaction
/// (std's wrapper asserts on KILL/STOP and needs a restorer).
pub fn resetSignals() void {
    const KSigaction = extern struct { handler: usize = 0, flags: usize = 0, restorer: usize = 0, mask: u64 = 0 };
    const dfl: KSigaction = .{};
    var sig: usize = 1;
    while (sig < linux.NSIG) : (sig += 1) {
        _ = linux.syscall4(.rt_sigaction, sig, @intFromPtr(&dfl), 0, 8);
    }
}

/// capget/capset header; std's cap_user_header_t has pid: usize, so the
/// kernel would read padding as the pid.
pub const CapHeader = extern struct { version: u32 = 0x20080522, pid: i32 = 0 };
pub const CapData = extern struct { effective: u32 = 0, permitted: u32 = 0, inheritable: u32 = 0 };

/// True when the calling thread holds any effective, permitted or
/// inheritable capability (or capget fails).
pub fn holdsCaps() bool {
    var hdr: CapHeader = .{};
    var data = [2]CapData{ .{}, .{} };
    if (linux.errno(linux.syscall2(.capget, @intFromPtr(&hdr), @intFromPtr(&data))) != .SUCCESS) return true;
    for (data) |d| if (d.effective | d.permitted | d.inheritable != 0) return true;
    return false;
}

pub fn clearCaps() usize {
    var hdr: CapHeader = .{};
    const data = [2]CapData{ .{}, .{} };
    return linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data));
}

/// Pid of the caller as seen by the procfs `proc_dir` belongs to.
pub fn pidVia(proc_dir: fd_t) ?i32 {
    var buf: [24]u8 = undefined;
    const rc = linux.readlinkat(proc_dir, "self", &buf, buf.len);
    if (linux.errno(rc) != .SUCCESS) return null;
    return std.fmt.parseInt(i32, buf[0..rc], 10) catch null;
}

test "exit code decoding" {
    try std.testing.expectEqual(@as(u32, 3), exitCode(3 << 8));
    try std.testing.expectEqual(@as(u32, 128 + 9), exitCode(9));
    try std.testing.expectEqual(@as(u32, 0), exitCode(0));
}

test "pinDir refuses a symlinked path and pins a real dir" {
    var buf: [64]u8 = undefined;
    const base = try std.fmt.bufPrintZ(&buf, "/tmp/pelican-c3-pin-{d}", .{linux.getpid()});
    var lb: [80]u8 = undefined;
    const link = try std.fmt.bufPrintZ(&lb, "{s}/link", .{base});
    var db: [80]u8 = undefined;
    const dir = try std.fmt.bufPrintZ(&db, "{s}/dir", .{base});
    try std.testing.expect(ok(linux.mkdirat(linux.AT.FDCWD, base, 0o700)));
    defer _ = linux.unlinkat(linux.AT.FDCWD, base, linux.AT.REMOVEDIR);
    try std.testing.expect(ok(linux.mkdirat(linux.AT.FDCWD, dir, 0o700)));
    defer _ = linux.unlinkat(linux.AT.FDCWD, dir, linux.AT.REMOVEDIR);
    try std.testing.expect(ok(linux.symlinkat("/etc", linux.AT.FDCWD, link)));
    defer _ = linux.unlinkat(linux.AT.FDCWD, link, 0);
    try std.testing.expectEqual(linux.E.LOOP, pinDir(link).err);
    close(pinDir(dir).fd);
}

test "holdsCaps sees root's capabilities" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    try std.testing.expect(holdsCaps());
}
