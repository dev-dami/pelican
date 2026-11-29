//! cli: user-facing text and argument helpers. Owns `version`, `help`, usage
//! text, and flag parsing shared by every command module.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;

pub const version = "0.1.0-dev";

pub const usage_text =
    \\usage: pelican <command> [args]
    \\
    \\  daemon                      run the runtime daemon
    \\  spawn exec read write emit  instance primitives (talk to the daemon)
    \\  await checkpoint hibernate
    \\  resume destroy list status
    \\  config get|set|reload       read or change settings
    \\  image                       manage rootfs images
    \\  doctor                      check this host
    \\  version                     print version
    \\
;

pub fn writeUsage(w: *std.Io.Writer) !void {
    try w.writeAll(usage_text);
}

pub fn cmdVersion(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = args;
    try ctx.out.print("pelican {s}\n", .{version});
    return 0;
}

pub fn cmdHelp(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = args;
    try writeUsage(ctx.out);
    return 0;
}

/// Parsed `--key value` / `--flag` options plus positionals.
pub const Args = struct {
    positional: []const []const u8,
    /// Returns the value of `--name value` or `--name=value`, if present.
    pub fn flag(self: Args, name: []const u8) ?[]const u8 {
        _ = self;
        _ = name;
        return null;
    }
};

/// Split argv into flags and positionals. Stub.
pub fn parse(arena: std.mem.Allocator, args: []const []const u8) error{ NotImplemented, OutOfMemory }!Args {
    _ = arena;
    _ = args;
    return error.NotImplemented;
}

test "version prints name and version" {
    var ob: [64]u8 = undefined;
    var eb: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    try std.testing.expectEqual(@as(u8, 0), try cmdVersion(&ctx, &.{}));
    try std.testing.expectEqualStrings("pelican " ++ version ++ "\n", out.buffered());
}

test {
    std.testing.refAllDecls(@This());
}
