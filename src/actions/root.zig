//! actions: user-defined `[actions.*]` rules (§5). Matches an event topic to
//! actions and turns each match into a run plan for the daemon.
const std = @import("std");
const config = @import("../config/root.zig");
const events = @import("../events/root.zig");

pub const Error = error{ NotImplemented, OutOfMemory };

/// What the daemon should do for one matched action.
pub const Plan = struct {
    action: *const config.Action,
    instance: []const u8,
    command: []const []const u8,
    memory_max: ?u64,
    hibernate_after: bool,
};

pub const Dispatcher = struct {
    rules: []const config.Action,

    /// Index rules by topic. Stub beyond storing the slice.
    pub fn init(gpa: std.mem.Allocator, rules: []const config.Action) Error!Dispatcher {
        _ = gpa;
        return .{ .rules = rules };
    }

    pub fn deinit(self: *Dispatcher, gpa: std.mem.Allocator) void {
        _ = self;
        _ = gpa;
    }

    /// Plans for every rule whose `on` matches `ev.topic`. Stub.
    pub fn match(self: *const Dispatcher, arena: std.mem.Allocator, ev: events.Event) Error![]const Plan {
        _ = self;
        _ = arena;
        _ = ev;
        return error.NotImplemented;
    }
};

test "dispatcher match is a stub" {
    var d = try Dispatcher.init(std.testing.allocator, &.{});
    defer d.deinit(std.testing.allocator);
    try std.testing.expectError(error.NotImplemented, d.match(std.testing.allocator, .{ .topic = "x" }));
}

test {
    std.testing.refAllDecls(@This());
}
