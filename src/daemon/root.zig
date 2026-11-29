//! daemon: `pelican daemon`. Wires the other modules together: loads config,
//! creates the cgroup, opens the store, listens on the socket, runs the event
//! loop, serves protocol requests. Owns request -> module routing server-side.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");

pub const Options = struct {
    /// Override config dir (default: platform paths).
    config_dir: ?[]const u8 = null,
    /// Stay in the foreground (always true in v0.1).
    foreground: bool = true,
};

pub const Error = error{ NotImplemented, AlreadyRunning, OutOfMemory };

/// Run until shutdown. Stub.
pub fn run(ctx: *Ctx, opts: Options) Error!void {
    _ = ctx;
    _ = opts;
    return error.NotImplemented;
}

/// Serve one decoded request. Stub.
pub fn handle(arena: std.mem.Allocator, req: protocol.Request) Error!protocol.Response {
    _ = arena;
    _ = req;
    return error.NotImplemented;
}

/// `pelican daemon [--config-dir DIR]`.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = args;
    try run(ctx, .{});
    return 0;
}

test "handle is a stub" {
    try std.testing.expectError(error.NotImplemented, handle(std.testing.allocator, .{ .id = 1, .method = .status }));
}

test {
    std.testing.refAllDecls(@This());
}
