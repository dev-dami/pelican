//! client: connects to the daemon socket, sends one protocol Request per CLI
//! primitive, prints the Response. Owns argv -> params for each Method.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");

pub const Client = struct {
    io: std.Io,
    next_id: u64 = 1,

    pub const Error = error{ NotImplemented, DaemonNotRunning, OutOfMemory } || protocol.Error;

    /// Connect to `socket_path`. Stub.
    pub fn connect(io: std.Io, socket_path: []const u8) Error!Client {
        _ = io;
        _ = socket_path;
        return error.NotImplemented;
    }

    /// Send one request, wait for its response. Stub.
    pub fn call(self: *Client, arena: std.mem.Allocator, method: protocol.Method, params: ?std.json.Value) Error!protocol.Response {
        _ = self;
        _ = arena;
        _ = method;
        _ = params;
        return error.NotImplemented;
    }

    pub fn close(self: *Client) void {
        _ = self;
    }
};

/// Build `params` for `method` from CLI args. Stub.
pub fn paramsFromArgs(arena: std.mem.Allocator, method: protocol.Method, args: []const []const u8) error{ NotImplemented, OutOfMemory, BadArgs }!?std.json.Value {
    _ = arena;
    _ = method;
    _ = args;
    return error.NotImplemented;
}

/// Entry for every CLI primitive routed through the daemon.
pub fn cmd(ctx: *Ctx, method: protocol.Method, args: []const []const u8) anyerror!u8 {
    _ = try paramsFromArgs(ctx.arena, method, args);
    return error.NotImplemented;
}

test "cmd is a stub" {
    var ob: [16]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &out, &env);
    try std.testing.expectError(error.NotImplemented, cmd(&ctx, .list, &.{}));
}

test {
    std.testing.refAllDecls(@This());
}
