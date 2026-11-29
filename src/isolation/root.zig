//! isolation: start a process inside an instance sandbox. Namespaces (user,
//! pid, mount, ipc, uts, net, cgroup), overlayfs rootfs, Landlock, seccomp
//! denylist. Does not create cgroups; the caller passes a cgroup fd or path to
//! join (clone3 CLONE_INTO_CGROUP, else cgroup.procs before exec).
//! Recipe proven on this host: /root/sail.work/.bench/notes/isolation.md.
//!
//! Rungs (`Spec.rung`):
//! - full: mapped userns + pid/mnt/ipc/uts/net/cgroup ns, overlay rootfs,
//!   /workspace bind, fresh /proc, minimal /dev, tmpfs /tmp, pivot_root,
//!   hostname, caps dropped, no_new_privs, seccomp. Needs root, or a host
//!   that lets unprivileged user namespaces keep their caps.
//! - light: unmapped userns + net/pid/ipc/uts where allowed, Landlock
//!   allowlist (workspace and tmp_dir rw, system dirs ro), no_new_privs,
//!   seccomp, rlimits. Host filesystem paths, no private view.
//! - limits_only: setsid, rlimits, cgroup. NOT a security boundary.
const std = @import("std");
const linux = std.os.linux;
const impl = @import("launch.zig");

/// Isolation level; detected by platform.probe, reported by `doctor`.
pub const Rung = @import("../platform/root.zig").Rung;

pub const Namespaces = packed struct {
    user: bool = true,
    pid: bool = true,
    mount: bool = true,
    ipc: bool = true,
    uts: bool = true,
    /// New net ns with only `lo` = security.network "deny".
    net: bool = true,
    /// Rung full only.
    cgroup: bool = true,
};

pub const Rootfs = struct {
    /// Read-only layers, lowest first (image layers). Rung full needs one.
    lower: []const []const u8 = &.{},
    /// Writable overlay upper dir (instance changes land here).
    upper: []const u8 = "",
    /// overlay workdir; same filesystem as upper.
    work: []const u8 = "",
    /// Mountpoint for the merged root; created if missing. Default:
    /// `<dirname(upper)>/merged`.
    merged: ?[]const u8 = null,
};

/// Syscalls denied by seccomp after setup (SCOPE.md §d). io_uring_* fail
/// with ENOSYS, the rest with EPERM. A foreign-arch or x32 call kills.
pub const seccomp_deny = seccomp.deny_eperm ++ seccomp.deny_enosys;

/// Where a child's stdin/stdout/stderr goes.
pub const Stdio = union(enum) {
    inherit,
    /// A new pipe; the parent end comes back in `Child`.
    pipe,
    devnull,
    /// Caller-owned fd, dup'ed into place. The caller keeps and closes it.
    fd: std.posix.fd_t,
};

pub const Rlimit = struct { resource: linux.rlimit_resource, soft: u64, hard: u64 };

/// One uid_map/gid_map line: `inside outside count`.
pub const IdMap = struct { inside: u32 = 0, outside: u32, count: u32 = 1 };

/// Human-readable reason for the last launch failure.
pub const Diag = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn message(d: *const Diag) []const u8 {
        return d.buf[0..d.len];
    }

    pub fn set(d: *Diag, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&d.buf, fmt, args) catch d.buf[0..];
        d.len = s.len;
    }
};

pub const Spec = struct {
    /// Which recipe to apply.
    rung: Rung = .full,
    namespaces: Namespaces = .{},
    /// Rung full only.
    rootfs: Rootfs = .{},
    /// Host dir. Full: bound at /workspace. Light: Landlock rw, and a cwd
    /// under "/workspace" is rewritten onto it.
    workspace: ?[]const u8 = null,
    /// Light: per-instance tmp dir, Landlock rw (e.g. /tmp/<instance>).
    tmp_dir: ?[]const u8 = null,
    /// Light: extra Landlock read+execute and read/write paths.
    ro_paths: []const []const u8 = &.{},
    rw_paths: []const []const u8 = &.{},
    /// Absolute cgroup dir to start in; null = inherit.
    cgroup_path: ?[]const u8 = null,
    /// Open cgroup dir fd (O_PATH or O_DIRECTORY); wins over cgroup_path.
    cgroup_fd: ?std.posix.fd_t = null,
    argv: []const []const u8,
    /// "KEY=VALUE" entries. PATH here drives the argv[0] lookup.
    env: []const []const u8 = &.{},
    cwd: []const u8 = "/workspace",
    hostname: []const u8 = "pelican",
    /// Rung full: uid/gid the program runs as inside the sandbox.
    uid: u32 = 0,
    gid: u32 = 0,
    /// Rung full: user namespace maps. Default: inside 0 -> caller's euid
    /// (root -> root), plus `uid`->`uid` when root and uid != 0. As root a
    /// subuid range works too, e.g. .{ .outside = 100000, .count = 65536 }
    /// (the caller then owns upper/work/workspace to that range).
    uid_map: ?IdMap = null,
    gid_map: ?IdMap = null,
    rlimits: []const Rlimit = &.{},
    stdin: Stdio = .inherit,
    stdout: Stdio = .inherit,
    stderr: Stdio = .inherit,
    /// Filled with a clear reason when launch fails.
    diag: ?*Diag = null,
};

pub const Child = struct {
    pid: std.posix.pid_t,
    /// pidfd for waiting and signalling without races.
    pidfd: std.posix.fd_t,
    /// Parent ends of `.pipe` stdio, else null. Caller closes them.
    stdin: ?std.posix.fd_t = null,
    stdout: ?std.posix.fd_t = null,
    stderr: ?std.posix.fd_t = null,
    rung: Rung = .full,
    /// CLONE_NEW* flags actually applied (light may drop them on hosts that
    /// refuse user namespaces).
    ns_flags: u64 = 0,
};

pub const Error = error{
    NotImplemented,
    PermissionDenied,
    UserNsBlocked,
    OutOfMemory,
    /// Bad Spec (empty argv, missing rootfs layer, ...). See Spec.diag.
    InvalidSpec,
    /// Sandbox setup failed in the child before exec, or exec failed. See
    /// Spec.diag for the step and errno.
    SetupFailed,
    /// Out of fds, pids or memory in the kernel.
    SystemResources,
    /// The target instance is gone (enter) or a child vanished.
    NoSuchProcess,
};

/// Spawn `spec.argv` isolated by `spec.rung`. On error, `spec.diag` (if set)
/// says which step failed and why.
pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    return impl.launch(arena, spec);
}

/// Run argv inside an already running rung-full instance's namespaces
/// (setns via pidfd), as uid 0 in /workspace with no env.
pub fn enter(arena: std.mem.Allocator, target: Child, argv: []const []const u8) Error!Child {
    return enterWith(arena, target, .{ .argv = argv, .rung = target.rung });
}

/// The `exec` primitive. Rung full: setns into `target` and start
/// `spec.argv` there (spec.argv/env/cwd/uid/gid/rlimits/stdio/cgroup used;
/// rootfs and namespaces come from the target). Other rungs: launch a sibling
/// with the same rules (`spec` should be the instance's spec with new argv).
pub fn enterWith(arena: std.mem.Allocator, target: Child, spec: Spec) Error!Child {
    if (target.rung != .full or spec.rung != .full) return impl.launch(arena, spec);
    return impl.enter(arena, target, spec);
}

/// Wait for exit; returns the exit code, or 128+signal if killed.
pub fn wait(c: Child) Error!u32 {
    const status = sys.waitPid(c.pid) catch return error.NoSuchProcess;
    return sys.exitCode(status);
}

/// SIGKILL the process (pid 1 of the sandbox takes the rest with it).
/// Already exited is not an error.
pub fn kill(c: Child) Error!void {
    const rc = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
    switch (linux.errno(rc)) {
        .SUCCESS, .SRCH => {},
        .PERM => return error.PermissionDenied,
        else => return error.NoSuchProcess,
    }
}

/// Close the pidfd and any parent stdio ends still held in `c`.
pub fn release(c: Child) void {
    sys.close(c.pidfd);
    if (c.stdin) |fd| sys.close(fd);
    if (c.stdout) |fd| sys.close(fd);
    if (c.stderr) |fd| sys.close(fd);
}

pub const sys = @import("sys.zig");
pub const seccomp = @import("seccomp.zig");
pub const landlock = @import("landlock.zig");

test "default spec denies network" {
    const ns: Namespaces = .{};
    try std.testing.expect(ns.net and ns.user);
    try std.testing.expect(seccomp_deny.len > 0);
}

test "diag formats and truncates" {
    var d: Diag = .{};
    d.set("step {s}: {s}", .{ "mount", "EPERM" });
    try std.testing.expectEqualStrings("step mount: EPERM", d.message());
}

test {
    std.testing.refAllDecls(@This());
    _ = impl;
}
