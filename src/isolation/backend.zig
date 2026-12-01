//! IsolationBackend (ADR 0002 §9, card p6-iso): the one seam the daemon
//! starts, joins, stops and releases instance processes through.
//!
//! - `namespaces`: the v0.2 rungs (full / light / limits_only), i.e.
//!   isolation/launch.zig, unchanged. Every call forwards to root.zig.
//! - `extension:<name>`: a portable extension (docs/EXTENSIONS.md, protocol
//!   v1, capability `isolation`) whose command the daemon runs as a helper
//!   per process: born in the target cgroup (clone3 CLONE_INTO_CGROUP),
//!   seccomp chosen by the core, uid dropped, a JSON request on fd 3, a
//!   reply, a core check (cgroup membership, namespace inodes), then "go".
//!
//! The daemon owns a `Backend` value (its configured `[isolation] backend`)
//! for `probe` and `launch`; `join`, `stop`, `wait` and `destroy` act on a
//! `Child` the backend made.
const std = @import("std");
const iso = @import("root.zig");

pub const Child = iso.Child;
pub const Spec = iso.Spec;
pub const Exec = iso.Exec;
pub const Error = iso.Error;
pub const Rung = iso.Rung;

pub const Kind = enum { namespaces, extension };

/// Which §6 features the backend gives every instance. The core picks
/// seccomp, unix sockets and forwarding from these, never from a backend's
/// declaration alone.
pub const Caps = struct {
    own_userns: bool = false,
    own_pidns: bool = false,
    own_mountns: bool = false,
    own_netns: bool = false,
    /// Every process it starts is born in the cgroup it is given.
    cgroup: bool = true,
};

/// What `prepare` hands to `launch`: the namespaces backend's Spec as is.
pub const Env = struct { spec: Spec };

pub const Backend = struct {
    kind: Kind = .namespaces,
    /// `extension`: the resolved helper (daemon-lifetime memory).
    ext: ?*const ExtHelper = null,
    /// `extension`: what its probe hello declared, and what the core could
    /// confirm on the probe process (`verified` ⊆ `declared`).
    declared: Caps = .{},
    verified: Caps = .{},
    /// `extension`: why the probe failed ("" = probed fine). Launches are
    /// refused while this is set.
    probe_error: []const u8 = "",

    pub fn name(b: *const Backend) []const u8 {
        return switch (b.kind) {
            .namespaces => "namespaces",
            .extension => if (b.ext) |e| e.label else "extension",
        };
    }

    /// Caps of the namespaces backend on rung `rung`: full gives all four,
    /// light gives user/pid/net where the kernel allows them (a launch's
    /// `Child.reduced` says what it actually got), limits_only none.
    pub fn probe(b: *const Backend, rung: ?Rung) Caps {
        if (b.kind == .extension) return b.verified;
        const r = rung orelse return .{};
        return switch (r) {
            .full => .{ .own_userns = true, .own_pidns = true, .own_mountns = true, .own_netns = true },
            .light => .{ .own_userns = true, .own_pidns = true, .own_netns = true },
            .limits_only => .{},
        };
    }

    pub fn prepare(b: *const Backend, spec: Spec) Env {
        _ = b;
        return .{ .spec = spec };
    }

    /// Start an instance's first process (or a one-off probe).
    pub fn launch(b: *const Backend, arena: std.mem.Allocator, spec: Spec) Error!Child {
        return switch (b.kind) {
            .namespaces => iso.launch(arena, b.prepare(spec).spec),
            // The daemon calls launchExt for this backend; a Spec carries
            // namespaces-rung details an extension cannot honour.
            .extension => error.NotImplemented,
        };
    }
};

/// Run a process inside the running instance `target` (exec, turn, named
/// process), under the instance's own launch policy.
pub fn join(arena: std.mem.Allocator, target: Child, x: Exec) Error!Child {
    if (isExt(target)) return ext.join(arena, target, x);
    return iso.enterWith(arena, target, x);
}

/// SIGKILL the process. Already exited is not an error.
pub fn stop(c: Child) Error!void {
    return iso.kill(c);
}

/// Wait for exit; the exit code, or 128+signal.
pub fn wait(c: Child) Error!u32 {
    return iso.wait(c);
}

/// Drop the handle (pidfd, stdio ends, policy reference). Once per Child.
pub fn destroy(c: Child) void {
    if (isExt(c)) return ext.release(c);
    iso.release(c);
}

/// Whether `c` came from an extension backend.
pub fn isExt(c: Child) bool {
    return c.policy == null and c.policy_id & ext.tag != 0;
}

pub const ext = @import("extbackend.zig");
pub const ExtHelper = ext.Helper;
pub const ExtLaunch = ext.Launch;

test "namespaces backend caps follow the rung" {
    const b: Backend = .{};
    try std.testing.expect(b.probe(.full).own_mountns);
    try std.testing.expect(!b.probe(.light).own_mountns);
    try std.testing.expect(!b.probe(.limits_only).own_netns);
    try std.testing.expect(!b.probe(null).own_pidns);
    try std.testing.expectEqualStrings("namespaces", b.name());
}
