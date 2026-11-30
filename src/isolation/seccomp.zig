//! Seccomp denylist (SCOPE.md §d). Built at comptime from syscall names, so
//! the numbers always match the target arch. Denied calls fail with EPERM
//! (ENOSYS for io_uring so libraries fall back), except a foreign arch or
//! x32 ABI call, which kills the process.
const std = @import("std");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;
const sys = @import("sys.zig");

pub const SockFilter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
pub const SockFprog = extern struct { len: u16, filter: [*]const SockFilter };

/// Fail with EPERM once the sandbox is set up.
pub const deny_eperm = [_][]const u8{
    "kexec_load",  "kexec_file_load", "init_module",       "finit_module", "delete_module",
    "bpf",         "perf_event_open", "keyctl",            "add_key",      "request_key",
    "userfaultfd", "mount",           "umount2",           "pivot_root",   "swapon",
    "swapoff",     "reboot",          "open_by_handle_at", "fsopen",       "fsconfig",
    "fsmount",     "fspick",          "move_mount",        "open_tree",    "mount_setattr",
    // Cross-process access. Rung light has no pid namespace, so the
    // operator's other same-uid processes are visible; the kernel's
    // ptrace-access check (same uid, Yama scope 1 allows a descendant only
    // for ptrace attach) does not stop pidfd_getfd or process_vm_* on a
    // same-uid target everywhere. Deny all four in every seccomp rung.
    "ptrace",      "pidfd_getfd",     "process_vm_readv",  "process_vm_writev",
};
/// Fail with ENOSYS (callers treat it as "not supported" and fall back).
pub const deny_enosys = [_][]const u8{ "io_uring_setup", "io_uring_enter", "io_uring_register" };

const BPF_LD_W_ABS: u16 = 0x00 | 0x00 | 0x20;
const BPF_JMP_JEQ_K: u16 = 0x05 | 0x10 | 0x00;
const BPF_JMP_JGE_K: u16 = 0x05 | 0x30 | 0x00;
const BPF_RET_K: u16 = 0x06 | 0x00;

/// AUDIT_ARCH_* for the build target (std's AUDIT.ARCH does not compile in
/// Zig 0.16: it names elf.EM members that no longer exist).
pub const audit_arch: u32 = switch (@import("builtin").cpu.arch) {
    .x86_64 => 0xC000003E,
    .aarch64 => 0xC00000B7,
    .riscv64 => 0xC00000F3,
    else => @compileError("isolation/seccomp: add AUDIT_ARCH for this arch"),
};

const off_nr = 0;
const off_arch = 4;
const x32_bit: u32 = 0x40000000;

fn stmt(code: u16, k: u32) SockFilter {
    return .{ .code = code, .jt = 0, .jf = 0, .k = k };
}
fn jump(code: u16, k: u32, jt: u8, jf: u8) SockFilter {
    return .{ .code = code, .jt = jt, .jf = jf, .k = k };
}

/// Socket policy added to the filter. Unix sockets are denied by default in
/// every rung: Landlock ABI 4 does not mediate connect() on a pathname unix
/// socket and rung light has no mount namespace, so a sandbox could reach
/// the operator's systemd user bus (/run/user/<uid>/bus) and start a
/// transient unit outside the sandbox; any sandbox in the host net
/// namespace also reaches host abstract sockets. socketpair(AF_UNIX,
/// stream/seqpacket) stays: it is connected at birth and names no address.
pub const NetFilter = enum {
    /// No socket rules: network allowed or isolated by a net namespace,
    /// and `Spec.allow_unix` keeps AF_UNIX.
    none,
    /// The default when network needs no seccomp: socket(AF_UNIX) fails
    /// with EPERM, every other family passes; socketpair() only AF_UNIX
    /// stream/seqpacket.
    no_unix,
    /// socket() and socketpair() only for AF_UNIX; every other family
    /// (inet, inet6, packet, netlink, vsock, ...) fails with EPERM.
    unix_only,
    /// socket() fails for every family, AF_UNIX included (host abstract
    /// unix sockets are reachable without a net ns or Landlock ABI 6);
    /// socketpair() only AF_UNIX stream/seqpacket (already connected, so
    /// no address can be named).
    no_sockets,
};

const off_arg0 = 16; // seccomp_data.args[0], low 32 bits on little endian
const off_arg1 = 24;
const BPF_ALU_AND_K: u16 = 0x04 | 0x50 | 0x00;
const sock_type_mask: u32 = 0xf;

const base_len = 6 + 2 * (deny_eperm.len + deny_enosys.len) + 1;

fn netLen(comptime f: NetFilter) usize {
    return switch (f) {
        .none => 0,
        .no_unix => 5 + 8,
        .unix_only => 5 + 5,
        .no_sockets => 2 + 8,
    };
}

fn sysNr(comptime name: []const u8) u32 {
    return @intCast(@intFromEnum(@field(linux.SYS, name)));
}

const ret_eperm = SECCOMP.RET.ERRNO | @as(u32, @intFromEnum(linux.E.PERM));

/// socketpair(AF_UNIX, type & 0xf != SOCK_DGRAM, ...) only: a datagram
/// socket could sendto() any host socket address. 8 instructions; every
/// branch returns, so a fall-through still holds nr.
fn socketpairStreamOnly(p: []SockFilter, at: usize) usize {
    const i = at;
    p[i] = jump(BPF_JMP_JEQ_K, sysNr("socketpair"), 0, 7);
    p[i + 1] = stmt(BPF_LD_W_ABS, off_arg0);
    p[i + 2] = jump(BPF_JMP_JEQ_K, linux.AF.UNIX, 0, 4);
    p[i + 3] = stmt(BPF_LD_W_ABS, off_arg1);
    p[i + 4] = stmt(BPF_ALU_AND_K, sock_type_mask);
    p[i + 5] = jump(BPF_JMP_JEQ_K, linux.SOCK.DGRAM, 1, 0);
    p[i + 6] = stmt(BPF_RET_K, SECCOMP.RET.ALLOW);
    p[i + 7] = stmt(BPF_RET_K, ret_eperm);
    return i + 8;
}

fn build(comptime f: NetFilter) [base_len + netLen(f)]SockFilter {
    @setEvalBranchQuota(10_000);
    const len = base_len + netLen(f);
    var p: [len]SockFilter = undefined;
    var i: usize = 0;
    p[i] = stmt(BPF_LD_W_ABS, off_arch);
    i += 1;
    p[i] = jump(BPF_JMP_JEQ_K, audit_arch, 1, 0);
    i += 1;
    p[i] = stmt(BPF_RET_K, SECCOMP.RET.KILL_PROCESS);
    i += 1;
    p[i] = stmt(BPF_LD_W_ABS, off_nr);
    i += 1;
    // x32 ABI calls (nr | 0x40000000) bypass the numbers below: kill them.
    p[i] = jump(BPF_JMP_JGE_K, x32_bit, 0, 1);
    p[i + 1] = stmt(BPF_RET_K, SECCOMP.RET.KILL_PROCESS);
    i += 2;
    // Every branch below returns, so the accumulator still holds nr on a
    // fall-through.
    switch (f) {
        .none => {},
        .no_unix => {
            // socket(family, ...): every family but AF_UNIX.
            p[i] = jump(BPF_JMP_JEQ_K, sysNr("socket"), 0, 4);
            p[i + 1] = stmt(BPF_LD_W_ABS, off_arg0);
            p[i + 2] = jump(BPF_JMP_JEQ_K, linux.AF.UNIX, 0, 1);
            p[i + 3] = stmt(BPF_RET_K, ret_eperm);
            p[i + 4] = stmt(BPF_RET_K, SECCOMP.RET.ALLOW);
            i += 5;
            i = socketpairStreamOnly(&p, i);
        },
        .unix_only => {
            // socket(family, ...): AF_UNIX only.
            p[i] = jump(BPF_JMP_JEQ_K, sysNr("socket"), 0, 4);
            p[i + 1] = stmt(BPF_LD_W_ABS, off_arg0);
            p[i + 2] = jump(BPF_JMP_JEQ_K, linux.AF.UNIX, 0, 1);
            p[i + 3] = stmt(BPF_RET_K, SECCOMP.RET.ALLOW);
            p[i + 4] = stmt(BPF_RET_K, ret_eperm);
            i += 5;
            p[i] = jump(BPF_JMP_JEQ_K, sysNr("socketpair"), 0, 4);
            p[i + 1] = stmt(BPF_LD_W_ABS, off_arg0);
            p[i + 2] = jump(BPF_JMP_JEQ_K, linux.AF.UNIX, 0, 1);
            p[i + 3] = stmt(BPF_RET_K, SECCOMP.RET.ALLOW);
            p[i + 4] = stmt(BPF_RET_K, ret_eperm);
            i += 5;
        },
        .no_sockets => {
            p[i] = jump(BPF_JMP_JEQ_K, sysNr("socket"), 0, 1);
            p[i + 1] = stmt(BPF_RET_K, ret_eperm);
            i += 2;
            i = socketpairStreamOnly(&p, i);
        },
    }
    for (deny_eperm) |name| {
        p[i] = jump(BPF_JMP_JEQ_K, sysNr(name), 0, 1);
        p[i + 1] = stmt(BPF_RET_K, ret_eperm);
        i += 2;
    }
    for (deny_enosys) |name| {
        p[i] = jump(BPF_JMP_JEQ_K, sysNr(name), 0, 1);
        p[i + 1] = stmt(BPF_RET_K, SECCOMP.RET.ERRNO | @as(u32, @intFromEnum(linux.E.NOSYS)));
        i += 2;
    }
    p[i] = stmt(BPF_RET_K, SECCOMP.RET.ALLOW);
    i += 1;
    std.debug.assert(i == len);
    return p;
}

/// The filter programs, computed at compile time.
pub const program = build(.none);
pub const program_no_unix = build(.no_unix);
pub const program_unix_only = build(.unix_only);
pub const program_no_sockets = build(.no_sockets);

/// Install the filter on the calling thread. Needs no_new_privs (or
/// CAP_SYS_ADMIN). Safe in a forked child.
pub fn install(f: NetFilter) linux.E {
    const fprog: SockFprog = switch (f) {
        .none => .{ .len = program.len, .filter = &program },
        .no_unix => .{ .len = program_no_unix.len, .filter = &program_no_unix },
        .unix_only => .{ .len = program_unix_only.len, .filter = &program_unix_only },
        .no_sockets => .{ .len = program_no_sockets.len, .filter = &program_no_sockets },
    };
    return linux.errno(linux.seccomp(SECCOMP.SET_MODE_FILTER, 0, &fprog));
}

test "filter checks arch first and ends with allow" {
    try std.testing.expectEqual(BPF_LD_W_ABS, program[0].code);
    try std.testing.expectEqual(@as(u32, off_arch), program[0].k);
    try std.testing.expectEqual(SECCOMP.RET.KILL_PROCESS, program[2].k);
    try std.testing.expectEqual(SECCOMP.RET.ALLOW, program[program.len - 1].k);
    // Every deny rule is a jeq followed by an errno return.
    var i: usize = 6;
    while (i < program.len - 1) : (i += 2) {
        try std.testing.expectEqual(BPF_JMP_JEQ_K, program[i].code);
        try std.testing.expectEqual(SECCOMP.RET.ERRNO, program[i + 1].k & SECCOMP.RET.ACTION_FULL);
    }
}

test "installed filter denies keyctl, mount, ptrace, pidfd_getfd, process_vm_* but allows getpid (real, forked)" {
    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        // Child: only raw syscalls from here.
        if (!sys.ok(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0))) linux.exit_group(10);
        if (install(.none) != .SUCCESS) linux.exit_group(11);
        if (linux.errno(linux.syscall1(.keyctl, 0)) != .PERM) linux.exit_group(12);
        if (linux.errno(linux.mount("none", "/", null, 0, 0)) != .PERM) linux.exit_group(13);
        if (linux.errno(linux.syscall2(.io_uring_setup, 1, 0)) != .NOSYS) linux.exit_group(14);
        if (linux.getpid() <= 0) linux.exit_group(15);
        // Cross-process access to the parent (same uid): EPERM from the
        // filter, not ESRCH/EBADF from the kernel.
        const parent = linux.getppid();
        if (linux.errno(linux.ptrace(linux.PTRACE.ATTACH, parent, 0, 0, 0)) != .PERM) linux.exit_group(16);
        if (linux.errno(linux.syscall4(.ptrace, linux.PTRACE.TRACEME, 0, 0, 0)) != .PERM) linux.exit_group(17);
        const pfd = linux.pidfd_open(parent, 0);
        if (!sys.ok(pfd)) linux.exit_group(18);
        if (linux.errno(linux.syscall3(.pidfd_getfd, pfd, 0, 0)) != .PERM) linux.exit_group(19);
        var byte: u8 = 0;
        var local: [1]std.posix.iovec = .{.{ .base = @ptrCast(&byte), .len = 1 }};
        var remote: [1]std.posix.iovec_const = .{.{ .base = @ptrCast(&byte), .len = 1 }};
        if (linux.errno(linux.syscall6(.process_vm_readv, @intCast(parent), @intFromPtr(&local), 1, @intFromPtr(&remote), 1, 0)) != .PERM) linux.exit_group(20);
        if (linux.errno(linux.syscall6(.process_vm_writev, @intCast(parent), @intFromPtr(&local), 1, @intFromPtr(&remote), 1, 0)) != .PERM) linux.exit_group(21);
        linux.exit_group(0);
    }
    const status = try sys.waitPid(@intCast(rc));
    try std.testing.expectEqual(@as(u32, 0), sys.exitCode(status));
}

/// Forked child: install `f`, then exit 0 when every socket()/socketpair()
/// result matches. Exit codes name the failing check.
fn checkFilter(f: NetFilter) !void {
    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        if (!sys.ok(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0))) linux.exit_group(10);
        if (install(f) != .SUCCESS) linux.exit_group(11);
        const fams = [_]u32{ linux.AF.INET, linux.AF.INET6, linux.AF.PACKET, linux.AF.NETLINK, linux.AF.VSOCK, linux.AF.TIPC, linux.AF.BLUETOOTH, 63 };
        for (fams) |fam| {
            // no_unix leaves other families to the kernel (EAFNOSUPPORT,
            // EPERM for packet without caps, ...).
            const s = linux.socket(fam, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
            if (f != .no_unix and linux.errno(s) != .PERM) linux.exit_group(12);
            if (sys.ok(s)) _ = linux.close(@intCast(s));
            var pair: [2]i32 = undefined;
            if (linux.errno(linux.socketpair(fam, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)) != .PERM) linux.exit_group(13);
        }
        if (f == .no_unix) {
            const in = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
            if (!sys.ok(in)) linux.exit_group(19);
            _ = linux.close(@intCast(in));
        }
        // AF_LOCAL is AF_UNIX: one number, one rule.
        const u = linux.socket(linux.AF.LOCAL, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (sys.ok(u) != (f == .unix_only)) linux.exit_group(14);
        if (f != .unix_only and linux.errno(u) != .PERM) linux.exit_group(15);
        const ud = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (sys.ok(ud) != (f == .unix_only)) linux.exit_group(20);
        var pair: [2]i32 = undefined;
        if (!sys.ok(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair))) linux.exit_group(16);
        const dg = linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &pair);
        if (sys.ok(dg) != (f == .unix_only)) linux.exit_group(17);
        if (linux.errno(linux.syscall1(.keyctl, 0)) != .PERM) linux.exit_group(18);
        // Every net variant keeps the cross-process denies.
        if (linux.errno(linux.syscall4(.ptrace, linux.PTRACE.ATTACH, @intCast(linux.getppid()), 0, 0)) != .PERM) linux.exit_group(21);
        if (linux.errno(linux.syscall3(.pidfd_getfd, 0, 0, 0)) != .PERM) linux.exit_group(22);
        linux.exit_group(0);
    }
    const status = try sys.waitPid(@intCast(rc));
    try std.testing.expectEqual(@as(u32, 0), sys.exitCode(status));
}

test "no_unix filter (the default): socket(AF_UNIX/AF_LOCAL) denied, inet allowed, socketpair only AF_UNIX stream (real, forked)" {
    try checkFilter(.no_unix);
}

test "unix_only filter: only AF_UNIX for socket and socketpair; vsock and inet socketpair denied (real, forked)" {
    try checkFilter(.unix_only);
}

test "no_sockets filter: no socket() at all, socketpair only AF_UNIX stream (real, forked)" {
    try checkFilter(.no_sockets);
}

test "every filter variant lists the cross-process denies" {
    inline for (.{ "ptrace", "pidfd_getfd", "process_vm_readv", "process_vm_writev" }) |name| {
        inline for (.{ &program, &program_no_unix, &program_unix_only, &program_no_sockets }) |prog| {
            var found = false;
            for (prog.*, 0..) |ins, i| {
                if (ins.code == BPF_JMP_JEQ_K and ins.k == sysNr(name) and i + 1 < prog.len and prog[i + 1].k == ret_eperm) found = true;
            }
            try std.testing.expect(found);
        }
    }
}
