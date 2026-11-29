//! isolation: start a process inside an instance sandbox. Namespaces (user,
//! pid, mount, ipc, uts, net), overlayfs rootfs, Landlock, seccomp denylist.
//! Does not touch cgroups; the caller passes a cgroup fd or path.
//! Recipe proven on this host: /root/sail.work/.bench/notes/isolation.md.
const std = @import("std");

/// Isolation level; detected by platform.probe, reported by `doctor`.
pub const Rung = @import("../platform/root.zig").Rung;

pub const Namespaces = packed struct {
    user: bool = true,
    pid: bool = true,
    mount: bool = true,
    ipc: bool = true,
    uts: bool = true,
    /// New net ns with no interfaces = security.network "deny".
    net: bool = true,
};

pub const Rootfs = struct {
    /// Read-only layers, lowest first (image layers).
    lower: []const []const u8,
    /// Writable workspace dir (overlay upper).
    upper: []const u8,
    /// overlay workdir; same filesystem as upper.
    work: []const u8,
};

/// Syscalls killed by seccomp (SCOPE.md §d).
pub const seccomp_deny = [_][]const u8{ "io_uring_setup", "io_uring_enter", "io_uring_register", "bpf", "keyctl", "add_key", "request_key", "userfaultfd", "perf_event_open" };

pub const Spec = struct {
    /// Which recipe to apply. `light` skips user mapping, mounts and rootfs.
    rung: Rung = .full,
    namespaces: Namespaces = .{},
    rootfs: Rootfs,
    /// Absolute cgroup dir to start in (CLONE_INTO_CGROUP); null = inherit.
    cgroup_path: ?[]const u8 = null,
    argv: []const []const u8,
    env: []const []const u8 = &.{},
    cwd: []const u8 = "/workspace",
    hostname: []const u8 = "pelican",
};

pub const Child = struct {
    pid: std.posix.pid_t,
    /// pidfd for waiting and signalling without races.
    pidfd: std.posix.fd_t,
};

pub const Error = error{ NotImplemented, PermissionDenied, UserNsBlocked, OutOfMemory };

/// Spawn `spec.argv` isolated. Stub.
pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    _ = arena;
    _ = spec;
    return error.NotImplemented;
}

/// Run argv inside an already running instance's namespaces (setns). Stub.
pub fn enter(arena: std.mem.Allocator, target: Child, argv: []const []const u8) Error!Child {
    _ = arena;
    _ = target;
    _ = argv;
    return error.NotImplemented;
}

/// Wait for exit; returns the exit status. Stub.
pub fn wait(c: Child) Error!u32 {
    _ = c;
    return error.NotImplemented;
}

pub fn kill(c: Child) Error!void {
    _ = c;
    return error.NotImplemented;
}

test "default spec denies network" {
    const ns: Namespaces = .{};
    try std.testing.expect(ns.net and ns.user);
    try std.testing.expect(seccomp_deny.len > 0);
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("sys.zig");
    _ = @import("seccomp.zig");
    _ = @import("landlock.zig");
}
