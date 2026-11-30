//! Raw Linux syscall helpers shared across modules. No libc, no Io: every
//! function here is a thin wrapper over std.os.linux and is safe to call in a
//! forked child (no allocation, no locks).
const std = @import("std");
const linux = std.os.linux;

// ---------------------------------------------------------------- errno

/// Error set produced by `check`. Names follow std conventions so callers can
/// merge it into their own sets.
pub const Error = error{
    PermissionDenied, // EPERM
    AccessDenied, // EACCES
    FileNotFound, // ENOENT
    PathAlreadyExists, // EEXIST
    NotDir, // ENOTDIR
    InvalidArgument, // EINVAL
    Unsupported, // ENOSYS, EOPNOTSUPP
    SystemResources, // ENOMEM, ENFILE, EMFILE, EUSERS
    Busy, // EBUSY
    Interrupted, // EINTR
    WouldBlock, // EAGAIN
    NoSpaceLeft, // ENOSPC
    ReadOnlyFileSystem, // EROFS
    BadFd, // EBADF
    NoSuchProcess, // ESRCH
    Unexpected,
};

/// Map a raw syscall errno to `Error`.
pub fn errnoToError(e: linux.E) Error {
    return switch (e) {
        .PERM => error.PermissionDenied,
        .ACCES => error.AccessDenied,
        .NOENT => error.FileNotFound,
        .EXIST => error.PathAlreadyExists,
        .NOTDIR => error.NotDir,
        .INVAL => error.InvalidArgument,
        .NOSYS, .OPNOTSUPP => error.Unsupported,
        .NOMEM, .NFILE, .MFILE, .USERS => error.SystemResources,
        .BUSY => error.Busy,
        .INTR => error.Interrupted,
        .AGAIN => error.WouldBlock,
        .NOSPC => error.NoSpaceLeft,
        .ROFS => error.ReadOnlyFileSystem,
        .BADF => error.BadFd,
        .SRCH => error.NoSuchProcess,
        else => error.Unexpected,
    };
}

/// Turn a raw `usize` syscall return into the value or an `Error`.
pub fn check(rc: usize) Error!usize {
    const e = linux.errno(rc);
    if (e == .SUCCESS) return rc;
    return errnoToError(e);
}

/// Same as `check` but retries on EINTR.
pub fn checkRetry(comptime f: anytype, args: anytype) Error!usize {
    while (true) {
        const rc = @call(.auto, f, args);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e == .SUCCESS) return rc;
        return errnoToError(e);
    }
}

// ---------------------------------------------------------------- small files

/// Read up to `buf.len` bytes of a (proc/sys) file. Null on any error.
pub fn readSmall(path: [*:0]const u8, buf: []u8) ?[]u8 {
    const fd_rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return null,
        }
        if (r == 0) break;
        n += r;
    }
    return buf[0..n];
}

/// Read a whole procfs/sysfs file into `buf`, looping read() until EOF.
/// Such files stat as size 0, so size-trusting readers (readFileAlloc) see
/// them empty. error.FileTooBig when `buf` fills before EOF (never a
/// silently truncated result); other failures map through `errnoToError`.
pub fn readProc(path: [*:0]const u8, buf: []u8) (Error || error{FileTooBig})![]u8 {
    const fd: i32 = @intCast(try check(linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0)));
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (true) {
        if (n == buf.len) {
            var probe: [1]u8 = undefined;
            if (try checkRetry(linux.read, .{ fd, &probe, 1 }) == 0) return buf[0..n];
            return error.FileTooBig;
        }
        const r = try checkRetry(linux.read, .{ fd, buf[n..].ptr, buf.len - n });
        if (r == 0) return buf[0..n];
        n += r;
    }
}

/// Read a whole file into `arena`, up to `max` bytes. Null on any error.
pub fn readAlloc(arena: std.mem.Allocator, path: [*:0]const u8, max: usize) ?[]u8 {
    const buf = arena.alloc(u8, max) catch return null;
    return readSmall(path, buf);
}

/// Read a sysctl-like file holding one integer. Null when absent or garbage.
pub fn readInt(comptime T: type, path: [*:0]const u8) ?T {
    var buf: [64]u8 = undefined;
    const s = readSmall(path, &buf) orelse return null;
    return std.fmt.parseInt(T, std.mem.trim(u8, s, " \t\r\n"), 10) catch null;
}

/// Open, write all of `data`, close. Returns the errno-mapped error.
pub fn writeFile(path: [*:0]const u8, data: []const u8) Error!void {
    const fd: i32 = @intCast(try check(linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0)));
    defer _ = linux.close(fd);
    var off: usize = 0;
    while (off < data.len) {
        const n = try checkRetry(linux.write, .{ fd, data[off..].ptr, data.len - off });
        if (n == 0) return error.Unexpected;
        off += n;
    }
}

// ---------------------------------------------------------------- stat

/// statx of `path` (no symlink follow when `nofollow`). Null on error.
pub fn statPath(path: [*:0]const u8, nofollow: bool) ?linux.Statx {
    var st: linux.Statx = undefined;
    const flags: u32 = if (nofollow) linux.AT.SYMLINK_NOFOLLOW else 0;
    const rc = linux.statx(linux.AT.FDCWD, path, flags, linux.STATX.BASIC_STATS, &st);
    if (linux.errno(rc) != .SUCCESS) return null;
    return st;
}

pub fn isDir(path: [*:0]const u8) bool {
    const st = statPath(path, false) orelse return false;
    return linux.S.ISDIR(st.mode);
}

pub fn exists(path: [*:0]const u8) bool {
    return statPath(path, true) != null;
}

/// access(2) with the real uid. `mode`: R_OK=4, W_OK=2, X_OK=1, F_OK=0.
pub fn canAccess(path: [*:0]const u8, mode: u32) bool {
    return linux.errno(linux.faccessat(linux.AT.FDCWD, path, mode, 0)) == .SUCCESS;
}

pub const W_OK: u32 = 2;
pub const R_OK: u32 = 4;
pub const X_OK: u32 = 1;

/// statfs(2) result, x86_64/aarch64 layout.
pub const Statfs = extern struct {
    type: i64,
    bsize: i64,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32,
    namelen: i64,
    frsize: i64,
    flags: i64,
    spare: [4]i64,
};

pub const CGROUP2_SUPER_MAGIC: i64 = 0x63677270;

pub fn statfs(path: [*:0]const u8) ?Statfs {
    var s: Statfs = undefined;
    const rc = linux.syscall2(.statfs, @intFromPtr(path), @intFromPtr(&s));
    if (linux.errno(rc) != .SUCCESS) return null;
    return s;
}

// ---------------------------------------------------------------- uts

/// sethostname(2); std.os.linux does not wrap it.
pub fn sethostname(name: []const u8) Error!void {
    _ = try check(linux.syscall2(.sethostname, @intFromPtr(name.ptr), name.len));
}

// ---------------------------------------------------------------- clone3

/// struct clone_args (linux/sched.h), size 88 (CLONE_ARGS_SIZE_VER2).
pub const CloneArgs = extern struct {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = @intFromEnum(linux.SIG.CHLD),
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    /// cgroup dir fd, used with `CLONE_INTO_CGROUP`.
    cgroup: u64 = 0,
};

pub const CLONE_INTO_CGROUP: u64 = 0x200000000;
pub const CLONE_CLEAR_SIGHAND: u64 = 0x100000000;

/// clone3(2) with fork semantics when `args.stack == 0`: returns the child
/// pid in the parent and 0 in the child. Only async-signal-safe work (raw
/// syscalls) is allowed in the child before execve/exit.
pub fn clone3(args: *const CloneArgs) Error!linux.pid_t {
    const rc = try check(linux.syscall2(.clone3, @intFromPtr(args), @sizeOf(CloneArgs)));
    return @intCast(rc);
}

// ---------------------------------------------------------------- landlock

pub const landlock = struct {
    pub const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    pub const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    pub const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    pub const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    pub const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    pub const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    pub const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    pub const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    pub const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    pub const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    pub const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    pub const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    pub const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    /// ABI 2.
    pub const ACCESS_FS_REFER: u64 = 1 << 13;
    /// ABI 3.
    pub const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    /// ABI 5.
    pub const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
    /// ABI 4.
    pub const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    pub const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    pub const CREATE_RULESET_VERSION: u32 = 1 << 0;
    pub const RULE_PATH_BENEATH: u32 = 1;
    pub const RULE_NET_PORT: u32 = 2;

    pub const RulesetAttr = extern struct {
        handled_access_fs: u64,
        handled_access_net: u64 = 0,
    };
    pub const PathBeneathAttr = extern struct {
        allowed_access: u64 align(1),
        parent_fd: i32 align(1),
    };
    pub const NetPortAttr = extern struct {
        allowed_access: u64,
        port: u64,
    };

    /// Kernel Landlock ABI version, 0 when unsupported or disabled.
    pub fn abiVersion() u32 {
        const rc = linux.syscall3(.landlock_create_ruleset, 0, 0, CREATE_RULESET_VERSION);
        if (linux.errno(rc) != .SUCCESS) return 0;
        return @intCast(rc);
    }

    /// All filesystem access rights the given ABI understands.
    pub fn fsAccessForAbi(abi: u32) u64 {
        if (abi == 0) return 0;
        var m: u64 = (1 << 13) - 1; // ABI 1: bits 0..12
        if (abi >= 2) m |= ACCESS_FS_REFER;
        if (abi >= 3) m |= ACCESS_FS_TRUNCATE;
        if (abi >= 5) m |= ACCESS_FS_IOCTL_DEV;
        return m;
    }

    /// Network access rights the given ABI understands (ABI 4+).
    pub fn netAccessForAbi(abi: u32) u64 {
        return if (abi >= 4) ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP else 0;
    }

    /// Returns a ruleset fd. `attr.handled_access_net` must be 0 below ABI 4.
    pub fn createRuleset(attr: *const RulesetAttr) Error!i32 {
        const size: usize = if (attr.handled_access_net == 0) 8 else @sizeOf(RulesetAttr);
        return @intCast(try check(linux.syscall3(.landlock_create_ruleset, @intFromPtr(attr), size, 0)));
    }

    pub fn addPathBeneath(ruleset_fd: i32, allowed_access: u64, parent_fd: i32) Error!void {
        const a: PathBeneathAttr = .{ .allowed_access = allowed_access, .parent_fd = parent_fd };
        _ = try check(linux.syscall4(.landlock_add_rule, @as(usize, @intCast(ruleset_fd)), RULE_PATH_BENEATH, @intFromPtr(&a), 0));
    }

    pub fn addNetPort(ruleset_fd: i32, allowed_access: u64, port: u16) Error!void {
        const a: NetPortAttr = .{ .allowed_access = allowed_access, .port = port };
        _ = try check(linux.syscall4(.landlock_add_rule, @as(usize, @intCast(ruleset_fd)), RULE_NET_PORT, @intFromPtr(&a), 0));
    }

    /// Requires no_new_privs (or CAP_SYS_ADMIN) first.
    pub fn restrictSelf(ruleset_fd: i32) Error!void {
        _ = try check(linux.syscall2(.landlock_restrict_self, @as(usize, @intCast(ruleset_fd)), 0));
    }
};

/// prctl(PR_SET_NO_NEW_PRIVS, 1).
pub fn setNoNewPrivs() Error!void {
    _ = try check(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0));
}

// ---------------------------------------------------------------- misc

/// Monotonic nanoseconds (no Io needed).
pub fn monoNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Number of CPUs this process may run on.
pub fn cpuCount() u32 {
    var set: linux.cpu_set_t = std.mem.zeroes(linux.cpu_set_t);
    const rc = linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &set);
    if (linux.errno(rc) != .SUCCESS) return 1;
    const n = linux.CPU_COUNT(set);
    return if (n == 0) 1 else @intCast(n);
}

test "errno mapping" {
    try std.testing.expectError(error.PermissionDenied, check(@bitCast(@as(isize, -1))));
    try std.testing.expectError(error.FileNotFound, check(@bitCast(@as(isize, -2))));
    try std.testing.expectEqual(@as(usize, 7), try check(7));
}

test "readInt and readSmall on procfs" {
    try std.testing.expect(readInt(u64, "/proc/sys/kernel/pid_max") != null);
    try std.testing.expect(readInt(u64, "/nonexistent/x") == null);
    var b: [16]u8 = undefined;
    const s = readSmall("/proc/self/stat", &b).?;
    try std.testing.expectEqual(@as(usize, 16), s.len);
}

test "readProc reads procfs files whose stat size is 0 until EOF" {
    var st: linux.Statx = undefined;
    _ = linux.statx(linux.AT.FDCWD, "/proc/self/status", 0, .{ .SIZE = true }, &st);
    try std.testing.expectEqual(@as(u64, 0), st.size); // the trap readFileAlloc falls into
    var buf: [16384]u8 = undefined;
    const text = try readProc("/proc/self/status", &buf);
    try std.testing.expect(std.mem.indexOf(u8, text, "\nUid:\t") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\nGroups:\t") != null);
    var tiny: [8]u8 = undefined;
    try std.testing.expectError(error.FileTooBig, readProc("/proc/self/status", &tiny));
    try std.testing.expectError(error.FileNotFound, readProc("/proc/self/no-such-file", &buf));
}

test "landlock abi and statfs" {
    const abi = landlock.abiVersion();
    try std.testing.expect(abi <= 64);
    if (abi >= 1) try std.testing.expect(landlock.fsAccessForAbi(abi) & landlock.ACCESS_FS_MAKE_SYM != 0);
    const s = statfs("/proc") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i64, 0x9fa0), s.type);
    try std.testing.expect(cpuCount() >= 1);
}

test "clone3 fork semantics" {
    const args: CloneArgs = .{};
    const pid = clone3(&args) catch |e| switch (e) {
        error.Unsupported => return error.SkipZigTest,
        else => return e,
    };
    if (pid == 0) linux.exit_group(42);
    var status: u32 = 0;
    _ = linux.waitpid(pid, &status, 0);
    try std.testing.expectEqual(@as(u8, 42), linux.W.EXITSTATUS(status));
}
