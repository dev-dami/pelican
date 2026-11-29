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
//! - light: userns + net/pid/ipc/uts, each kept where the kernel allows it
//!   (what is missing is reported in `Child.reduced`), Landlock allowlist
//!   (workspace and tmp_dir rw via pinned fds, system dirs ro),
//!   no_new_privs, seccomp, rlimits. As root it drops to `Spec.uid/gid`
//!   (required) with no groups and no capabilities; not root but holding
//!   uid/gid 0 in any real/saved slot is refused. Without a net ns, seccomp
//!   allows only AF_UNIX sockets, and none at all (socketpair only) unless
//!   Landlock ABI 6 scopes abstract sockets or `Spec.allow_unix`. Host
//!   filesystem paths, no private view; no granted path may overlap the
//!   daemon run dir.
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
    /// Daemon run dir (holds its socket). Light: no Landlock path, full: no
    /// workspace, may contain it or lie inside it. Null = "/run/pelican";
    /// rootless daemons must pass theirs.
    run_dir: ?[]const u8 = null,
    /// Light without a net ns and without Landlock ABI 6: keep AF_UNIX
    /// sockets (host abstract unix sockets become reachable; reported in
    /// `Child.reduced.host_abstract_unix`). Default: socket() denied.
    allow_unix: bool = false,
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
    /// Rung light launched as root: the dedicated unprivileged uid/gid the
    /// child drops to (required, not 0). Ignored for rootless light.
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

/// A set of namespaces (no defaults).
pub const NsSet = packed struct {
    user: bool = false,
    pid: bool = false,
    mount: bool = false,
    ipc: bool = false,
    uts: bool = false,
    net: bool = false,
    cgroup: bool = false,

    pub fn any(s: NsSet) bool {
        return @as(u7, @bitCast(s)) != 0;
    }
};

/// Isolation a light launch asked for but did not get (for doctor/daemon).
pub const Reduced = struct {
    /// Requested namespaces the kernel refused.
    missing: NsSet = .{},
    /// `missing.net` and no network wanted: seccomp allows socket() and
    /// socketpair() for AF_UNIX only; every other family fails with EPERM.
    inet_seccomp: bool = false,
    /// Also socket(AF_UNIX) fails (no net ns, no Landlock ABI 6, no
    /// `Spec.allow_unix`): host abstract sockets stay out of reach.
    /// socketpair(AF_UNIX, stream/seqpacket) still works.
    unix_denied: bool = false,
    /// `Spec.allow_unix` with no net ns and no ABI 6: host abstract unix
    /// sockets are reachable from the sandbox.
    host_abstract_unix: bool = false,
    /// `missing.pid`: Landlock ABI 6 signal scoping blocks signals to
    /// processes outside the sandbox. False = same-uid host processes can be
    /// signalled.
    signal_scope: bool = false,
};

/// The trusted launch policy kept by a Child; see `enterWith`.
pub const Policy = impl.Policy;

/// What `enterWith` takes from the caller. Everything else (rung, uid/gid,
/// namespaces, cgroup, rlimits, Landlock, seccomp) comes from the instance's
/// launch policy and cannot be overridden.
pub const Exec = struct {
    argv: []const []const u8,
    env: []const []const u8 = &.{},
    cwd: []const u8 = "/workspace",
    stdin: Stdio = .inherit,
    stdout: Stdio = .inherit,
    stderr: Stdio = .inherit,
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
    /// CLONE_NEW* flags actually applied (light keeps only those the kernel
    /// allows).
    ns_flags: u64 = 0,
    /// What a light launch is missing; empty for full / limits_only.
    reduced: Reduced = .{},
    /// Trusted launch policy, reference counted (heap, not the caller's
    /// arena). Every Child from launch/enter holds one reference until
    /// `release`. Null for a Child not made by launch.
    policy: ?*Policy = null,
    /// Identity of `policy`: a stale Child never reaches a freed or reused
    /// policy.
    policy_id: u64 = 0,
    /// The instance itself: its `release` also stops new enters.
    owns_policy: bool = false,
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
/// says which step failed and why. `arena` only holds launch scratch; it
/// may be freed once launch returns.
pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    return impl.launch(arena, spec);
}

/// Run argv in a running instance, in /workspace with no env.
pub fn enter(arena: std.mem.Allocator, target: Child, argv: []const []const u8) Error!Child {
    return enterWith(arena, target, .{ .argv = argv });
}

/// The `exec` primitive, under the instance's own launch policy. Rung full:
/// join the namespaces pinned at launch (a later unshare inside the
/// instance does not redirect it), the instance cgroup, same rlimits,
/// uid/gid and seccomp. Light / limits_only: a sibling with the same pinned
/// Landlock dirs, uid drop, namespaces, cgroup, rlimits and seccomp.
pub fn enterWith(arena: std.mem.Allocator, target: Child, x: Exec) Error!Child {
    return impl.enter(arena, target, x);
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

/// Close the pidfd and any parent stdio ends still held in `c`, and drop
/// its policy reference. For the instance this also refuses later enters;
/// the policy fds close when the last entered Child is released too. Safe
/// to race with `enterWith` on the same instance. Call once per Child.
pub fn release(c: Child) void {
    impl.unref(c.policy, c.policy_id, c.owns_policy);
    sys.close(c.pidfd);
    if (c.stdin) |fd| sys.close(fd);
    if (c.stdout) |fd| sys.close(fd);
    if (c.stderr) |fd| sys.close(fd);
}

/// Most `ro_paths` + `rw_paths` per launch (more is InvalidSpec).
pub const max_paths = impl.max_paths;

/// Fds kept per instance between launch and release, for admission against
/// RLIMIT_NOFILE (see the doc in launch.zig: + rw_paths, + pipe ends).
pub fn fdsPerInstance(rung: Rung) usize {
    return impl.fdsPerInstance(rung);
}

/// Extra fds one launch/enter needs while it runs.
pub const launch_fd_peak = impl.launch_fd_peak;

/// Raise the RLIMIT_NOFILE soft limit to the hard limit; returns the new
/// soft limit. For the daemon at start, before admitting instances.
pub fn raiseNofile() u64 {
    var lim: linux.rlimit = undefined;
    if (!sys.ok(linux.prlimit(0, .NOFILE, null, &lim))) return 0;
    if (lim.cur < lim.max) {
        const want: linux.rlimit = .{ .cur = lim.max, .max = lim.max };
        if (sys.ok(linux.prlimit(0, .NOFILE, &want, null))) return lim.max;
    }
    return lim.cur;
}

pub const sys = @import("sys.zig");
pub const seccomp = @import("seccomp.zig");
pub const landlock = @import("landlock.zig");
/// Test-only fault injection (refused namespaces, enter helper death).
pub const test_hooks = impl.hooks;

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

test "raiseNofile lifts the soft limit to the hard limit (real, forked)" {
    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        var lim: linux.rlimit = undefined;
        if (!sys.ok(linux.prlimit(0, .NOFILE, null, &lim))) linux.exit_group(10);
        const low: linux.rlimit = .{ .cur = 64, .max = lim.max };
        if (!sys.ok(linux.prlimit(0, .NOFILE, &low, null))) linux.exit_group(11);
        if (raiseNofile() != lim.max) linux.exit_group(12);
        if (!sys.ok(linux.prlimit(0, .NOFILE, null, &lim)) or lim.cur != lim.max) linux.exit_group(13);
        linux.exit_group(0);
    }
    try std.testing.expectEqual(@as(u32, 0), sys.exitCode(try sys.waitPid(@intCast(rc))));
}

test "fd budget per rung" {
    try std.testing.expect(fdsPerInstance(.full) > fdsPerInstance(.light));
    try std.testing.expect(fdsPerInstance(.limits_only) >= 2);
}

test {
    std.testing.refAllDecls(@This());
    _ = impl;
}
