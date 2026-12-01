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
//!   uid/gid 0 in any real/saved slot is refused. Without a net ns and no
//!   network wanted, seccomp denies every socket() family. Host filesystem
//!   paths, no private view; no granted path may overlap the daemon run dir.
//! - limits_only: setsid, rlimits, cgroup. NOT a security boundary.
//!
//! Unix sockets (full and light, every network policy): seccomp fails
//! socket(AF_UNIX) with EPERM unless `Spec.allow_unix`; socketpair(AF_UNIX,
//! stream/seqpacket) still works. Landlock ABI 4 does not mediate connect()
//! on a pathname unix socket and light has no mount namespace, so without
//! this a sandbox reaches the operator's systemd user bus and runs commands
//! outside it via StartTransientUnit; a sandbox in the host net namespace
//! also reaches host abstract sockets. An AF_UNIX socket on stdio is
//! refused in every rung (SCM_RIGHTS could pass one in), and every other
//! inherited fd is closed at exec.
//! Socket families (full and light): socket() is an allowlist of inet,
//! inet6, netlink (and unix with `Spec.allow_unix`); AF_VSOCK reaches the
//! host from any net namespace, so it and every other family fail EPERM.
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
    /// Optional pinned dir fds (O_PATH is enough, each >= 3) of `lower`,
    /// same order and length; the caller keeps them open until launch
    /// returns. With them the overlay is assembled from the pins: inside
    /// its own mount namespace the child re-opens each `lower` path, refuses
    /// to start unless it is the pinned dir (same device and inode), and
    /// mounts that fresh fd (/proc/self/fd/N), so a layer path swapped after
    /// the caller validated it is never mounted. (A parent-namespace fd
    /// can not be a lowerdir: overlayfs on 6.8 needs the layer's mount in
    /// the mounter's namespace, EINVAL otherwise.) Build with `lowerFds`.
    lower_fds: []const std.posix.fd_t = &.{},
    /// Writable overlay upper dir (instance changes land here).
    upper: []const u8 = "",
    /// overlay workdir; same filesystem as upper.
    work: []const u8 = "",
    /// Optional caller pins (open dirs, >= 3) of `upper` and `work`, e.g.
    /// the fds it fchown'ed: launch uses them (after checking the path
    /// still names them) instead of pinning again. Not closed by launch.
    upper_fd: ?std.posix.fd_t = null,
    work_fd: ?std.posix.fd_t = null,
    /// Mountpoint for the merged root; created if missing. Default:
    /// `<dirname(upper)>/merged`.
    merged: ?[]const u8 = null,
    /// Host paths bound over the assembled rootfs, in order (parents
    /// before children): image host binds (`/usr`, ...), agent CLI
    /// binaries, the agent home.
    binds: []const Bind = &.{},
};

/// One host path bound into the rung-full rootfs. The child re-opens
/// `src` inside its own mount namespace (no symlink in any component, while
/// it still has the parent's host ids), refuses to start unless that is the
/// pinned file (same device and inode), creates the mountpoint `dst` in the
/// merged root (in the overlay upper) and binds it there: nosuid, nodev,
/// read-only unless `writable`, keeping the source mount's locked flags.
pub const Bind = struct {
    /// Absolute host path, symlink-free.
    src: []const u8,
    /// Caller's pin of `src` (O_PATH is enough, >= 3); open until launch returns.
    src_fd: std.posix.fd_t,
    /// Destination relative to the rootfs root ("usr", "opt/pelican/agents/claude"):
    /// no leading '/', no "." or ".." or empty component.
    dst: []const u8,
    /// `src` is a regular file (the mountpoint is an empty file); else a dir.
    file: bool = false,
    writable: bool = false,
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
    /// Full: optional caller pin of `workspace` (see Rootfs.upper_fd).
    workspace_fd: ?std.posix.fd_t = null,
    /// Light: per-instance tmp dir, Landlock rw (e.g. /tmp/<instance>).
    tmp_dir: ?[]const u8 = null,
    /// Light: extra Landlock read+execute and read/write paths.
    ro_paths: []const []const u8 = &.{},
    rw_paths: []const []const u8 = &.{},
    /// Daemon run dir (holds its socket). Light: no Landlock path, full: no
    /// workspace, may contain it or lie inside it. Null = "/run/pelican";
    /// rootless daemons must pass theirs.
    run_dir: ?[]const u8 = null,
    /// Keep socket(AF_UNIX) and accept AF_UNIX stdio. Default false: seccomp
    /// denies socket(AF_UNIX) in every rung, because host unix sockets (the
    /// operator's D-Bus user bus, systemd's private socket, abstract
    /// sockets in a shared net ns) are a way out of the sandbox. Light
    /// reports it in `Child.reduced.host_unix`.
    allow_unix: bool = false,
    /// With `namespaces.net`: that namespace is the instance's network
    /// (security.network = "allow" through an egress proxy the launcher
    /// binds on its loopback in `test_hooks.pre_go`), not a deny. Light:
    /// the namespace is required (a refusal fails the launch, never a
    /// fallback to the host network), Landlock leaves TCP alone and seccomp
    /// keeps inet/inet6 (unix and vsock still denied).
    net_proxy: bool = false,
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
    /// With `inet_seccomp`: socket(AF_UNIX) fails too (the default; it
    /// does in every rung without `Spec.allow_unix`, but only here does it
    /// change what the warning says). socketpair(AF_UNIX, stream/seqpacket)
    /// still works.
    unix_denied: bool = false,
    /// `Spec.allow_unix`: host unix sockets (pathname ones always, as light
    /// has no mount ns; abstract ones too without a net ns) are reachable.
    host_unix: bool = false,
    /// `missing.pid`: Landlock ABI 6 signal scoping blocks signals to
    /// processes outside the sandbox. False = same-uid host processes can be
    /// signalled.
    signal_scope: bool = false,

    /// Room `describe` needs for every clause at once.
    pub const describe_max = 512;

    /// Anything to warn about.
    pub fn any(r: Reduced) bool {
        return r.missing.any() or r.inet_seccomp or r.unix_denied or r.host_unix;
    }

    /// One short sentence for an operator warning, clauses joined by "; ",
    /// e.g. "no network namespace: outbound sockets are blocked; git over
    /// ssh and curl will fail". Empty when nothing is reduced. Truncated
    /// (never fails) when `buf` is shorter than `describe_max`.
    pub fn describe(r: Reduced, buf: []u8) []const u8 {
        var n: usize = 0;
        const clauses = [_]struct { bool, []const u8 }{
            .{ r.missing.net and r.unix_denied, "no network namespace: outbound sockets are blocked (unix sockets too, socketpair only); git over ssh and curl will fail" },
            .{ r.missing.net and r.inet_seccomp and !r.unix_denied, "no network namespace: outbound sockets are blocked (unix sockets only); git over ssh and curl will fail" },
            .{ r.host_unix, "unix sockets allowed: host unix sockets (D-Bus, systemd) are reachable from the sandbox" },
            .{ r.missing.pid and r.signal_scope, "no pid namespace: host processes are visible (signals to them are blocked by Landlock)" },
            .{ r.missing.pid and !r.signal_scope, "no pid namespace: host processes are visible and same-uid ones can be signalled" },
            .{ r.missing.user, "no user namespace" },
            .{ r.missing.ipc, "no ipc namespace: host SysV IPC and POSIX message queues are shared" },
            .{ r.missing.uts, "no uts namespace: the hostname is the host's" },
            .{ r.missing.mount, "no mount namespace" },
            .{ r.missing.cgroup, "no cgroup namespace: the host cgroup tree is visible" },
            .{ r.missing.net and !r.inet_seccomp, "no network namespace: the host network is reachable" },
        };
        for (clauses) |c| {
            if (!c[0]) continue;
            for ([_][]const u8{ if (n == 0) "" else "; ", c[1] }) |part| {
                const k = @min(part.len, buf.len - n);
                @memcpy(buf[n..][0..k], part[0..k]);
                n += k;
            }
        }
        return buf[0..n];
    }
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
    /// Overrides the launch policy's rlimits for this process (the daemon
    /// passes a reloaded RLIMIT_FSIZE); null = the policy's.
    rlimits: ?[]const Rlimit = null,
    /// Cgroup dir fd this process starts in instead of the instance's
    /// (CLONE_INTO_CGROUP, else cgroup.procs before it runs). The daemon
    /// passes a per-exec child of the instance cgroup, so one exec's whole
    /// tree can be killed (cgroup.kill) even past setsid. Must lie inside
    /// the instance's cgroup; null = the instance's own.
    cgroup_fd: ?std.posix.fd_t = null,
    /// dx-env terminals: stdin is a pty slave; make it the process's
    /// controlling tty (TIOCSCTTY after setsid).
    ctty: bool = false,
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

/// Root daemon, rung full: try once, at start, the switch that makes the
/// sandbox ids own each instance's user namespace (CAP_SETPCAP,
/// CAP_SETUID, CAP_SETGID, set*id syscalls). Fails with the reason and
/// the missing capability in `diag`. Rootless: no-op.
pub fn checkNsOwner(uid: u32, gid: u32, diag: ?*Diag) Error!void {
    return impl.checkNsOwner(uid, gid, diag);
}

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

/// Peer authorization helper for the daemon: is this process (SO_PEERPIDFD
/// or SO_PEERCRED pid) in another pid or user namespace, or inside an
/// instance cgroup (compared by inode, not path)? Fails closed (true),
/// also for a root that does not resolve. See peer.zig.
pub fn isSandboxed(target: PeerTarget, instance_cgroup_root: ?[]const u8) bool {
    return peer.isSandboxed(target, instance_cgroup_root);
}
pub const PeerTarget = peer.Target;

/// `Rootfs.lower_fds` from any slice of layers with an `fd` field (e.g.
/// images.openLayers(...).lower), in the same order.
pub fn lowerFds(arena: std.mem.Allocator, layers: anytype) error{OutOfMemory}![]const std.posix.fd_t {
    const out = try arena.alloc(std.posix.fd_t, layers.len);
    for (layers, out) |l, *f| f.* = l.fd;
    return out;
}
pub const peer = @import("peer.zig");
/// IsolationBackend (p6-iso): the seam the daemon launches through.
pub const backend = @import("backend.zig");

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

test "Reduced.describe: actionable sentence per gap, empty when complete, truncates safely" {
    var buf: [Reduced.describe_max]u8 = undefined;
    try std.testing.expectEqualStrings("", (Reduced{}).describe(&buf));
    try std.testing.expect(!(Reduced{}).any());
    const net: Reduced = .{ .missing = .{ .net = true }, .inet_seccomp = true };
    try std.testing.expect(net.any());
    try std.testing.expectEqualStrings("no network namespace: outbound sockets are blocked (unix sockets only); git over ssh and curl will fail", net.describe(&buf));
    const all: Reduced = .{
        .missing = .{ .user = true, .pid = true, .mount = true, .ipc = true, .uts = true, .net = true, .cgroup = true },
        .inet_seccomp = true,
        .unix_denied = true,
    };
    const msg = all.describe(&buf);
    try std.testing.expect(std.mem.startsWith(u8, msg, "no network namespace: outbound sockets are blocked (unix sockets too"));
    try std.testing.expect(std.mem.indexOf(u8, msg, "; no pid namespace: host processes are visible and same-uid ones can be signalled") != null);
    try std.testing.expect(std.mem.indexOf(u8, msg, "unix sockets only") == null);
    try std.testing.expect(msg.len < buf.len); // every clause fits
    var tiny: [8]u8 = undefined;
    try std.testing.expectEqualStrings("no netwo", all.describe(&tiny));
    try std.testing.expectEqualStrings("", all.describe(&.{}));
    const unix: Reduced = .{ .host_unix = true };
    try std.testing.expect(unix.any());
    try std.testing.expectEqualStrings("unix sockets allowed: host unix sockets (D-Bus, systemd) are reachable from the sandbox", unix.describe(&buf));
}

test "fd budget per rung" {
    try std.testing.expect(fdsPerInstance(.full) > fdsPerInstance(.light));
    try std.testing.expect(fdsPerInstance(.limits_only) >= 2);
}

test {
    std.testing.refAllDecls(@This());
    _ = impl;
    _ = @import("submounts.zig");
    _ = @import("backend.zig");
    _ = @import("extbackend.zig");
}
