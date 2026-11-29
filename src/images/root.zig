//! images: read-only rootfs layers under `<data_dir>/images` (§7) and the
//! `pelican image` command (create, extend, list, rm).
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;

pub const Error = error{ NotImplemented, NotFound, Exists, OutOfMemory };

pub const Image = struct {
    name: []const u8,
    /// Layer dirs, lowest first; feed isolation.Rootfs.lower.
    layers: []const []const u8,
};

/// Build the minimal base layer. Stub.
pub fn create(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) Error!Image {
    _ = arena;
    _ = io;
    _ = data_dir;
    _ = name;
    return error.NotImplemented;
}

/// Add a toolchain layer (`--with node`). Stub.
pub fn extend(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, base: []const u8, with: []const u8) Error!Image {
    _ = arena;
    _ = io;
    _ = data_dir;
    _ = base;
    _ = with;
    return error.NotImplemented;
}

pub fn open(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) Error!Image {
    _ = arena;
    _ = io;
    _ = data_dir;
    _ = name;
    return error.NotImplemented;
}

pub fn list(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8) Error![]const Image {
    _ = arena;
    _ = io;
    _ = data_dir;
    return error.NotImplemented;
}

/// `pelican image <create|extend|list|rm> ...`.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = ctx;
    _ = args;
    return error.NotImplemented;
}

test "image list is a stub" {
    try std.testing.expectError(error.NotImplemented, list(std.testing.allocator, std.testing.io, "/nonexistent"));
}

test {
    std.testing.refAllDecls(@This());
}
