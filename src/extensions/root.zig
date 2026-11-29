//! extensions: hook host (§6). v0.1 ships Portable (external executable over
//! the versioned JSON-lines protocol) and Declarative (config). Native is
//! later; the struct below is internal and never an external ABI.
const std = @import("std");
const events = @import("../events/root.zig");

pub const Kind = enum { native, portable, declarative };

pub const Error = error{ NotImplemented, LoadFailed, VersionMismatch, OutOfMemory };

/// Opaque per-hook context; filled in by the daemon.
pub const Context = opaque {};
/// Instance handle passed to lifecycle hooks (instance id).
pub const InstanceRef = struct { id: []const u8 };

pub const Extension = struct {
    name: []const u8,
    version: u32,
    kind: Kind,
    on_load: ?*const fn (*Context) anyerror!void = null,
    on_event: ?*const fn (*const events.Event) anyerror!void = null,
    on_spawn: ?*const fn (InstanceRef) anyerror!void = null,
    on_sleep: ?*const fn (InstanceRef) anyerror!void = null,
    on_resume: ?*const fn (InstanceRef) anyerror!void = null,
    on_unload: ?*const fn () void = null,
};

/// Portable extension manifest: `<config_dir>/extensions/<name>.toml`.
pub const Manifest = struct {
    name: []const u8,
    /// Executable started by the daemon; speaks protocol on stdin/stdout.
    exec: []const []const u8,
    /// Topics forwarded to it.
    subscribe: []const []const u8 = &.{},
};

pub const Host = struct {
    gpa: std.mem.Allocator,

    pub fn init(gpa: std.mem.Allocator) Host {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Host) void {
        _ = self;
    }

    /// Start a portable extension. Stub.
    pub fn loadPortable(self: *Host, io: std.Io, m: Manifest) Error!void {
        _ = self;
        _ = io;
        _ = m;
        return error.NotImplemented;
    }

    /// Deliver an event to every subscriber. Stub.
    pub fn broadcast(self: *Host, ev: events.Event) Error!void {
        _ = self;
        _ = ev;
        return error.NotImplemented;
    }
};

test "host broadcast is a stub" {
    var h = Host.init(std.testing.allocator);
    defer h.deinit();
    try std.testing.expectError(error.NotImplemented, h.broadcast(.{ .topic = "x" }));
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("glob.zig");
    _ = @import("extconfig.zig");
    _ = @import("proc.zig");
    _ = @import("portable.zig");
    _ = @import("declarative.zig");
}
