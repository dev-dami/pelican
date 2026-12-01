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

/// Move a fresh fd off the stdio slots: if `fd` < 3 it is duplicated to the
/// lowest free fd >= 3 (CLOEXEC) and the original closed. Null (and `fd`
/// closed) when that dup fails.
pub fn lift(fd: fd_t) ?fd_t {
    if (fd >= 3) return fd;
    const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
    _ = linux.close(fd);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

/// lift() on a raw syscall result that is an fd or a negated errno.
pub fn liftRc(rc: usize) union(enum) { fd: fd_t, err: linux.E } {
    if (linux.errno(rc) != .SUCCESS) return .{ .err = linux.errno(rc) };
    return if (lift(@intCast(rc))) |fd| .{ .fd = fd } else .{ .err = .MFILE };
}

/// CLOEXEC pipe, both ends >= 3.
pub fn pipe(cloexec: bool) error{SystemResources}![2]fd_t {
    var fds: [2]fd_t = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = cloexec })) != .SUCCESS) return error.SystemResources;
    return liftPair(fds);
}

/// CLOEXEC AF_UNIX stream socketpair, both ends >= 3. Writes use
/// `sendNoSignal`, so a dead peer is EPIPE, never SIGPIPE.
pub fn socketPair() error{SystemResources}![2]fd_t {
    var fds: [2]fd_t = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS) return error.SystemResources;
    return liftPair(fds);
}

fn liftPair(fds: [2]fd_t) error{SystemResources}![2]fd_t {
    const a = lift(fds[0]) orelse {
        _ = linux.close(fds[1]);
        return error.SystemResources;
    };
    const b = lift(fds[1]) orelse {
        _ = linux.close(a);
        return error.SystemResources;
    };
    return .{ a, b };
}

/// send(2) with MSG_NOSIGNAL, retrying on EINTR.
pub fn sendNoSignal(fd: fd_t, bytes: []const u8) linux.E {
    while (true) {
        const rc = linux.sendto(fd, bytes.ptr, bytes.len, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => return if (rc == bytes.len) .SUCCESS else .PIPE,
            .INTR => continue,
            else => |e| return e,
        }
    }
}

/// Real, effective and saved uid and gid, and whether group 0 is among the
/// supplementary groups. Safe in a forked child.
pub const Ids = struct {
    uid: [3]u32 = .{ 0, 0, 0 },
    gid: [3]u32 = .{ 0, 0, 0 },
    group0: bool = false,

    /// Any id 0, or the id query failed (fail closed).
    pub fn anyRoot(i: Ids) bool {
        for (i.uid ++ i.gid) |x| if (x == 0) return true;
        return i.group0;
    }
};

pub fn ids() Ids {
    var i: Ids = .{};
    if (linux.errno(linux.getresuid(&i.uid[0], &i.uid[1], &i.uid[2])) != .SUCCESS) return .{};
    if (linux.errno(linux.getresgid(&i.gid[0], &i.gid[1], &i.gid[2])) != .SUCCESS) return .{};
    var groups: [256]linux.gid_t = undefined;
    const n = linux.getgroups(groups.len, &groups);
    if (linux.errno(n) != .SUCCESS) {
        i.group0 = true; // more than 256 groups or failure: fail closed
    } else {
        for (groups[0..n]) |g| if (g == 0) {
            i.group0 = true;
        };
    }
    return i;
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
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;

/// openat2(2): open `path` relative to `dir` with RESOLVE_* `resolve` flags.
pub fn openat2(dir: fd_t, path: [*:0]const u8, flags: linux.O, resolve: u64) union(enum) { fd: fd_t, err: linux.E } {
    const how: OpenHow = .{ .flags = @as(u32, @bitCast(flags)), .resolve = resolve };
    const rc = linux.syscall4(.openat2, @bitCast(@as(isize, dir)), @intFromPtr(path), @intFromPtr(&how), @sizeOf(OpenHow));
    return switch (liftRc(rc)) {
        .fd => |fd| .{ .fd = fd },
        .err => |e| .{ .err = e },
    };
}

pub const CGROUP2_SUPER_MAGIC: u64 = 0x63677270;
pub const PROC_SUPER_MAGIC: u64 = 0x9fa0;

/// Filesystem magic (statfs f_type) of the file `fd` names; null on error.
pub fn fsMagic(fd: fd_t) ?u64 {
    // struct statfs starts with `long f_type` on every 64-bit Linux ABI.
    var buf: [256]u8 align(8) = undefined;
    if (!ok(linux.syscall2(.fstatfs, @bitCast(@as(isize, fd)), @intFromPtr(&buf)))) return null;
    return std.mem.readInt(u64, buf[0..8], @import("builtin").cpu.arch.endian()) & 0xffff_ffff;
}

/// struct mount_attr (linux/mount.h, MOUNT_ATTR_SIZE_VER0).
const MountAttr = extern struct { attr_set: u64, attr_clr: u64, propagation: u64, userns_fd: u64 };

/// mount_setattr(fd, "", AT_EMPTY_PATH | AT_RECURSIVE) setting nosuid,nodev
/// (+ro) on the mount `fd` is the root of and on every mount below it. It
/// only sets, never clears, so a flag the kernel locks on a copied mount
/// stays. Raw: std's wrapper passes three of the syscall's five arguments.
pub fn mountSetattrRec(fd: fd_t, ro: bool) usize {
    var set: u64 = 0x2 | 0x4; // MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV
    if (ro) set |= 0x1; // MOUNT_ATTR_RDONLY
    var attr: MountAttr = .{ .attr_set = set, .attr_clr = 0, .propagation = 0, .userns_fd = 0 };
    const at_recursive: u32 = 0x8000;
    return linux.syscall5(.mount_setattr, @bitCast(@as(isize, fd)), @intFromPtr(@as([*:0]const u8, "")), linux.AT.EMPTY_PATH | at_recursive, @intFromPtr(&attr), @sizeOf(MountAttr));
}

/// statfs f_flags (ST_*) of the mount `path` is on; null on error.
pub fn mountFlags(path: [*:0]const u8) ?u64 {
    // x86_64/aarch64 struct statfs: ten 8-byte fields, then f_flags.
    var buf: [256]u8 align(8) = undefined;
    if (!ok(linux.syscall2(.statfs, @intFromPtr(path), @intFromPtr(&buf)))) return null;
    return std.mem.readInt(u64, buf[80..88], @import("builtin").cpu.arch.endian());
}

/// Open an existing directory as an O_PATH fd, refusing a symlink in any
/// component (openat2 RESOLVE_NO_SYMLINKS). The fd pins the directory: a
/// later rename or symlink swap of the path does not change what it names.
pub fn pinDir(path: [*:0]const u8) union(enum) { fd: fd_t, err: linux.E } {
    const how: OpenHow = .{
        .flags = @as(u32, @bitCast(linux.O{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true })),
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    const rc = linux.syscall4(.openat2, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(path), @intFromPtr(&how), @sizeOf(OpenHow));
    return switch (liftRc(rc)) {
        .fd => |fd| .{ .fd = fd },
        .err => |e| .{ .err = e },
    };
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

/// Make sure fds 0, 1 and 2 are open (on /dev/null), so fds the launcher
/// creates are not handed to a child as its stdio by accident. Fails when a
/// closed slot cannot be filled.
pub fn reserveStdio() linux.E {
    return reserveStdioWith("/dev/null");
}

pub fn reserveStdioWith(null_path: [*:0]const u8) linux.E {
    var fd: fd_t = 0;
    while (fd < 3) : (fd += 1) {
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) != .BADF) continue;
        const rc = linux.openat(linux.AT.FDCWD, null_path, .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(rc) != .SUCCESS) return linux.errno(rc);
        // Lowest free fd: it is `fd` unless another thread raced us; then
        // the slot is open anyway.
        if (@as(fd_t, @intCast(rc)) != fd) _ = linux.close(@intCast(rc));
    }
    return .SUCCESS;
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

test "reserveStdio fails when a closed slot cannot be filled (real, forked)" {
    var args: CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = clone3(&args);
    if (!ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        _ = linux.close(0);
        if (reserveStdioWith("/nonexistent/pelican-null") == .SUCCESS) linux.exit_group(10);
        if (reserveStdio() != .SUCCESS) linux.exit_group(11);
        if (linux.errno(linux.fcntl(0, linux.F.GETFD, 0)) != .SUCCESS) linux.exit_group(12);
        linux.exit_group(0);
    }
    const status = try waitPid(@intCast(rc));
    try std.testing.expectEqual(@as(u32, 0), exitCode(status));
}

test "pipe and socketPair ends never land on 0-2 (real, forked)" {
    var args: CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = clone3(&args);
    if (!ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        _ = linux.close(0);
        _ = linux.close(1);
        _ = linux.close(2);
        const p = pipe(true) catch linux.exit_group(10);
        if (p[0] < 3 or p[1] < 3) linux.exit_group(11);
        const s = socketPair() catch linux.exit_group(12);
        if (s[0] < 3 or s[1] < 3) linux.exit_group(13);
        _ = linux.close(s[1]);
        // Peer gone: EPIPE, and no SIGPIPE kills us.
        if (sendNoSignal(s[0], "g") != .PIPE) linux.exit_group(16);
        linux.exit_group(0);
    }
    const status = try waitPid(@intCast(rc));
    try std.testing.expectEqual(@as(u32, 0), exitCode(status));
}

test "ids reports root" {
    const i = ids();
    try std.testing.expectEqual(linux.geteuid() == 0, i.uid[1] == 0);
    if (linux.geteuid() == 0) try std.testing.expect(i.anyRoot());
}
