//! The one seam the daemon starts, joins, stops and releases instance
//! processes through: the built-in namespace rungs (full / light /
//! limits_only) of isolation/launch.zig.
const std = @import("std");
const iso = @import("root.zig");

pub const Child = iso.Child;
pub const Spec = iso.Spec;
pub const Exec = iso.Exec;
pub const Error = iso.Error;
pub const Rung = iso.Rung;

/// The namespaces every instance gets on a rung.
pub const Caps = struct {
    own_userns: bool = false,
    own_pidns: bool = false,
    own_mountns: bool = false,
    own_netns: bool = false,
};

/// Caps on rung `rung`: full gives all four, light gives user/pid/net where
/// the kernel allows them (a launch's `Child.reduced` says what it actually
/// got), limits_only none.
pub fn probe(rung: ?Rung) Caps {
    const r = rung orelse return .{};
    return switch (r) {
        .full => .{ .own_userns = true, .own_pidns = true, .own_mountns = true, .own_netns = true },
        .light => .{ .own_userns = true, .own_pidns = true, .own_netns = true },
        .limits_only => .{},
    };
}

/// `probe` as text, for status and doctor.
pub fn describe(rung: ?Rung) []const u8 {
    return switch (rung orelse return "none") {
        .full => "own user ns, own pid ns, own mount ns, own net ns",
        .light => "own user ns, own pid ns, own net ns",
        .limits_only => "none",
    };
}

/// Start an instance's first process (or a one-off probe).
pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    return iso.launch(arena, spec);
}

/// Run a process inside the running instance `target` (exec, turn, named
/// process), under the instance's own launch policy.
pub fn join(arena: std.mem.Allocator, target: Child, x: Exec) Error!Child {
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
    iso.release(c);
}

test "namespaces backend caps follow the rung" {
    try std.testing.expect(probe(.full).own_mountns);
    try std.testing.expect(!probe(.light).own_mountns);
    try std.testing.expect(!probe(.limits_only).own_netns);
    try std.testing.expect(!probe(null).own_pidns);
}
