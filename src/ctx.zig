//! Integrator-owned seam shared by every module that implements a command.
//! Change only by integrator; adding a field is fine, renaming breaks workers.
const std = @import("std");

/// Process-wide handles a command needs. Built once in main.zig.
pub const Ctx = struct {
    /// General-purpose allocator (leak-checked in Debug).
    gpa: std.mem.Allocator,
    /// Lives until exit; never free from it.
    arena: std.mem.Allocator,
    /// All I/O in Zig 0.16 goes through an Io instance.
    io: std.Io,
    env: *const std.process.Environ.Map,
    /// Buffered; main.zig flushes both after the command returns.
    out: *std.Io.Writer,
    err: *std.Io.Writer,
};

/// Signature every routed command exposes. `args` excludes the command words
/// themselves (for `pelican config get host.memory`, args = {"host.memory"}).
/// Return the process exit code. Return error.NotImplemented while a stub.
pub const CmdFn = *const fn (ctx: *Ctx, args: []const []const u8) anyerror!u8;

/// Exit codes shared by all commands.
pub const exit = struct {
    pub const ok: u8 = 0;
    pub const failure: u8 = 1;
    pub const not_implemented: u8 = 2;
    pub const usage: u8 = 64;
};

/// Build a Ctx for unit tests (no real stdout).
pub fn testing(out: *std.Io.Writer, err: *std.Io.Writer, env: *const std.process.Environ.Map) Ctx {
    return .{
        .gpa = std.testing.allocator,
        .arena = std.testing.allocator,
        .io = std.testing.io,
        .env = env,
        .out = out,
        .err = err,
    };
}
