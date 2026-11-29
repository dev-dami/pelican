//! cgroup: cgroup v2 tree. One parent `pelican` group holds the host budget,
//! with `runtime` and one `instance-<id>` child per instance (§3).
const std = @import("std");

/// Parent group name under the delegated root.
pub const name = "pelican";
pub const runtime_child = "runtime";

pub const Limits = struct {
    /// memory.max in bytes; null = "max".
    memory_max: ?u64 = null,
    /// memory.high in bytes; null = "max".
    memory_high: ?u64 = null,
    swap_max: ?u64 = null,
    /// cpu.max as CPUs (3.0 = 300000/100000); null = "max".
    cpu: ?f64 = null,
    cpu_weight: ?u32 = null,
    pids_max: ?u32 = null,
};

/// PSI from memory.pressure: "some"/"full" avg10 in percent.
pub const Pressure = struct { some_avg10: f32 = 0, full_avg10: f32 = 0 };

pub const Group = struct {
    /// Absolute path under /sys/fs/cgroup.
    path: []const u8,
};

pub const Error = error{ NotImplemented, NoCgroup2, NotDelegated, OutOfMemory, AccessDenied };

/// Find the base this process may write: /sys/fs/cgroup as root, the systemd
/// delegated subtree when rootless. Stub.
pub fn findBase(arena: std.mem.Allocator, io: std.Io) Error![]const u8 {
    _ = arena;
    _ = io;
    return error.NotImplemented;
}

/// Create (or adopt) `<base>/pelican` and enable controllers. Stub.
pub fn ensureParent(arena: std.mem.Allocator, io: std.Io, base: []const u8, limits: Limits) Error!Group {
    _ = arena;
    _ = io;
    _ = base;
    _ = limits;
    return error.NotImplemented;
}

/// Create `<parent>/<child>`. Stub.
pub fn createChild(arena: std.mem.Allocator, io: std.Io, parent: Group, child: []const u8) Error!Group {
    _ = arena;
    _ = io;
    _ = parent;
    _ = child;
    return error.NotImplemented;
}

pub fn setLimits(io: std.Io, g: Group, limits: Limits) Error!void {
    _ = io;
    _ = g;
    _ = limits;
    return error.NotImplemented;
}

/// Move pid into the group (cgroup.procs). Stub.
pub fn addProcess(io: std.Io, g: Group, pid: std.posix.pid_t) Error!void {
    _ = io;
    _ = g;
    _ = pid;
    return error.NotImplemented;
}

pub fn readPressure(io: std.Io, g: Group) Error!Pressure {
    _ = io;
    _ = g;
    return error.NotImplemented;
}

/// memory.current in bytes. Stub.
pub fn memoryCurrent(io: std.Io, g: Group) Error!u64 {
    _ = io;
    _ = g;
    return error.NotImplemented;
}

/// Kill all procs and rmdir. Stub.
pub fn remove(io: std.Io, g: Group) Error!void {
    _ = io;
    _ = g;
    return error.NotImplemented;
}

test "group name is pelican" {
    try std.testing.expectEqualStrings("pelican", name);
    const l: Limits = .{};
    try std.testing.expect(l.memory_max == null);
}

test {
    std.testing.refAllDecls(@This());
}
