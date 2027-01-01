//! cli: user-facing text and argument helpers. Owns `version`, `help`, usage
//! text, and flag parsing shared by every command module.
const std = @import("std");
const builtin = @import("builtin");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;

pub const help = @import("help.zig");

pub const version = "0.1.1";

/// Git commit the binary was built from, or "unknown". Filled from a
/// `build_options` module re-exported by the root source file
/// (`pub const build_options = @import("build_options");` in main.zig) once the
/// build provides one; no edit here is needed then.
pub const commit: []const u8 = blk: {
    const root = @import("root");
    if (@hasDecl(root, "build_options") and @hasDecl(root.build_options, "commit"))
        break :blk root.build_options.commit;
    break :blk "unknown";
};

/// Short usage, printed to stderr on no command or an unknown command.
pub const usage_text =
    \\usage: pelican <command> [args]
    \\
    \\  daemon                      run the runtime daemon
    \\  spawn exec read write emit  instance primitives (talk to the daemon)
    \\  await checkpoint hibernate
    \\  resume destroy list status
    \\  config get|set|init|reload  read or change settings
    \\  image                       manage rootfs images
    \\  doctor                      check this host
    \\  version                     print version
    \\
    \\Run 'pelican help' for details.
    \\
;

pub fn writeUsage(w: *std.Io.Writer) !void {
    try w.writeAll(usage_text);
}

/// True if `args` asks for help (`-h` or `--help` before any `--`).
pub fn wantsHelp(args: []const []const u8) bool {
    for (args) |a| {
        if (std.mem.eql(u8, a, "--")) return false;
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) return true;
    }
    return false;
}

/// Write the help for command words `name` ("spawn", "config get", "config").
/// Returns false if no such command or group exists.
pub fn writeCommandHelp(w: *std.Io.Writer, name: []const u8) !bool {
    var words: [4][]const u8 = undefined;
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, name, ' ');
    while (it.next()) |part| {
        if (n == words.len) return false;
        words[n] = part;
        n += 1;
    }
    return writeHelpWords(w, words[0..n]);
}

fn writeHelpWords(w: *std.Io.Writer, words: []const []const u8) !bool {
    if (help.find(words)) |c| {
        try help.writeCommand(w, c);
        return true;
    }
    if (words.len == 1 and help.isGroupPrefix(words[0])) {
        try help.writeGroup(w, words[0]);
        return true;
    }
    return false;
}

pub fn cmdVersion(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var verbose = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            _ = try writeCommandHelp(ctx.out, "version");
            return exit.ok;
        } else if (std.mem.eql(u8, a, "--verbose") or std.mem.eql(u8, a, "-v")) {
            verbose = true;
        } else {
            try ctx.err.print("pelican version: unknown argument '{s}'\n", .{a});
            return exit.usage;
        }
    }
    try ctx.out.print("pelican {s}\n", .{version});
    if (verbose) {
        try ctx.out.print(
            \\commit:   {s}
            \\target:   {s}-{s}
            \\build:    {s}
            \\zig:      {s}
            \\protocol: {d}
            \\
        , .{
            commit,
            @tagName(builtin.target.cpu.arch),
            @tagName(builtin.target.os.tag),
            @tagName(builtin.mode),
            builtin.zig_version_string,
            @import("../protocol/root.zig").version,
        });
    }
    return exit.ok;
}

/// `pelican help [<command words>]`.
pub fn cmdHelp(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    if (args.len == 0) {
        try help.writeOverview(ctx.out, version);
        return exit.ok;
    }
    const words = if (std.mem.eql(u8, args[0], "--help") or std.mem.eql(u8, args[0], "-h"))
        &[_][]const u8{"help"}
    else
        args;
    if (try writeHelpWords(ctx.out, words)) return exit.ok;
    try ctx.err.writeAll("pelican help: unknown command '");
    for (words, 0..) |word, i| {
        if (i > 0) try ctx.err.writeByte(' ');
        try ctx.err.writeAll(word);
    }
    try ctx.err.writeAll("'\nRun 'pelican help' for the list of commands.\n");
    return exit.usage;
}

/// Parsed `--key value` / `--flag` options plus positionals.
pub const Args = struct {
    positional: []const []const u8,
    flags: []const Flag = &.{},

    pub const Flag = struct {
        /// Without dashes: "image" for `--image`, "h" for `-h`.
        name: []const u8,
        /// null for a boolean flag.
        value: ?[]const u8,
    };

    /// Returns the value of `--name value` or `--name=value`, if present.
    /// The last occurrence wins.
    pub fn flag(self: Args, name: []const u8) ?[]const u8 {
        var found: ?[]const u8 = null;
        for (self.flags) |f| {
            if (std.mem.eql(u8, f.name, name)) {
                if (f.value) |v| found = v;
            }
        }
        return found;
    }

    /// True if `--name` (with or without a value) is present.
    pub fn has(self: Args, name: []const u8) bool {
        for (self.flags) |f| {
            if (std.mem.eql(u8, f.name, name)) return true;
        }
        return false;
    }
};

/// Split argv into flags and positionals. `--name=value` always carries a
/// value. `--name value` takes the next argument as its value when that
/// argument does not start with '-'; use `parseWith` to declare boolean flags
/// that never take one. `--` ends flag parsing; `-` alone is positional.
pub fn parse(arena: std.mem.Allocator, args: []const []const u8) error{ NotImplemented, OutOfMemory }!Args {
    return parseWith(arena, args, &.{});
}

/// Like `parse`, but each name in `bool_flags` never consumes the next argument.
pub fn parseWith(arena: std.mem.Allocator, args: []const []const u8, bool_flags: []const []const u8) error{ NotImplemented, OutOfMemory }!Args {
    var pos: std.ArrayList([]const u8) = .empty;
    var flags: std.ArrayList(Args.Flag) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--")) {
            try pos.appendSlice(arena, args[i + 1 ..]);
            break;
        }
        if (a.len < 2 or a[0] != '-') {
            try pos.append(arena, a);
            continue;
        }
        const body = if (a[1] == '-') a[2..] else a[1..];
        if (std.mem.indexOfScalar(u8, body, '=')) |eq| {
            try flags.append(arena, .{ .name = body[0..eq], .value = body[eq + 1 ..] });
            continue;
        }
        const is_bool = for (bool_flags) |b| {
            if (std.mem.eql(u8, b, body)) break true;
        } else false;
        if (!is_bool and i + 1 < args.len and !std.mem.startsWith(u8, args[i + 1], "-")) {
            try flags.append(arena, .{ .name = body, .value = args[i + 1] });
            i += 1;
        } else {
            try flags.append(arena, .{ .name = body, .value = null });
        }
    }
    return .{ .positional = try pos.toOwnedSlice(arena), .flags = try flags.toOwnedSlice(arena) };
}

// ---- tests ----

const TestCtx = struct {
    ob: [4096]u8 = undefined,
    eb: [512]u8 = undefined,
    out: std.Io.Writer = undefined,
    err: std.Io.Writer = undefined,
    env: std.process.Environ.Map = undefined,
    ctx: Ctx = undefined,

    fn init(self: *TestCtx) void {
        self.out = .fixed(&self.ob);
        self.err = .fixed(&self.eb);
        self.env = std.process.Environ.Map.init(std.testing.allocator);
        self.ctx = @import("../ctx.zig").testing(&self.out, &self.err, &self.env);
    }
    fn deinit(self: *TestCtx) void {
        self.env.deinit();
    }
};

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, hay, needle) != null;
}

test "version prints name and version" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdVersion(&t.ctx, &.{}));
    try std.testing.expectEqualStrings("pelican " ++ version ++ "\n", t.out.buffered());
}

test "version --verbose shows commit, target and build mode" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdVersion(&t.ctx, &.{"--verbose"}));
    const o = t.out.buffered();
    try std.testing.expect(std.mem.startsWith(u8, o, "pelican " ++ version ++ "\n"));
    try std.testing.expect(contains(o, "commit:   " ++ commit));
    try std.testing.expect(contains(o, "target:   " ++ @tagName(builtin.target.cpu.arch) ++ "-linux"));
    try std.testing.expect(contains(o, "build:    " ++ @tagName(builtin.mode)));
}

test "version rejects unknown arguments with usage exit code" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(exit.usage, try cmdVersion(&t.ctx, &.{"--bogus"}));
    try std.testing.expect(contains(t.err.buffered(), "unknown argument '--bogus'"));
    try std.testing.expectEqual(@as(usize, 0), t.out.buffered().len);
}

test "version --help prints its usage" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdVersion(&t.ctx, &.{"--help"}));
    try std.testing.expect(std.mem.startsWith(u8, t.out.buffered(), "Usage: pelican version"));
}

test "help with no args lists every command grouped" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdHelp(&t.ctx, &.{}));
    const o = t.out.buffered();
    for (help.commands) |c| if (!c.hidden) try std.testing.expect(contains(o, c.name));
    try std.testing.expect(!contains(o, "  peck "));
    try std.testing.expect(contains(o, "Instances:"));
    try std.testing.expect(contains(o, "pelican <command> --help"));
}

test "help <cmd> shows usage and body" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdHelp(&t.ctx, &.{"spawn"}));
    const o = t.out.buffered();
    try std.testing.expect(std.mem.startsWith(u8, o, "Usage: pelican spawn <name>"));
    try std.testing.expect(contains(o, "Create an isolated instance"));
    try std.testing.expect(contains(o, "--image"));
}

test "help config shows the group, help config get the subcommand" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdHelp(&t.ctx, &.{"config"}));
    try std.testing.expect(contains(t.out.buffered(), "config reload"));
    var t2: TestCtx = .{};
    t2.init();
    defer t2.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdHelp(&t2.ctx, &.{ "config", "get" }));
    try std.testing.expect(std.mem.startsWith(u8, t2.out.buffered(), "Usage: pelican config get [--config PATH] [<key>]"));
}

test "help for an unknown command exits 64 with a hint" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(exit.usage, try cmdHelp(&t.ctx, &.{ "frob", "x" }));
    try std.testing.expect(contains(t.err.buffered(), "unknown command 'frob x'"));
}

test "help --help describes help" {
    var t: TestCtx = .{};
    t.init();
    defer t.deinit();
    try std.testing.expectEqual(@as(u8, 0), try cmdHelp(&t.ctx, &.{"--help"}));
    try std.testing.expect(std.mem.startsWith(u8, t.out.buffered(), "Usage: pelican help"));
}

test "every routed command has help text" {
    const routes = @import("../main.zig").routes;
    for (routes) |r| {
        var buf: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try std.testing.expect(try writeCommandHelp(&w, r.name));
    }
}

test "wantsHelp stops at --" {
    try std.testing.expect(wantsHelp(&.{ "x", "--help" }));
    try std.testing.expect(wantsHelp(&.{"-h"}));
    try std.testing.expect(!wantsHelp(&.{ "id", "--", "ls", "--help" }));
    try std.testing.expect(!wantsHelp(&.{}));
}

test "parse splits flags and positionals" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = try parse(arena.allocator(), &.{ "box", "--image", "minimal", "--x=1", "-", "--", "--not-a-flag" });
    try std.testing.expectEqual(@as(usize, 3), a.positional.len);
    try std.testing.expectEqualStrings("box", a.positional[0]);
    try std.testing.expectEqualStrings("-", a.positional[1]);
    try std.testing.expectEqualStrings("--not-a-flag", a.positional[2]);
    try std.testing.expectEqualStrings("minimal", a.flag("image").?);
    try std.testing.expectEqualStrings("1", a.flag("x").?);
    try std.testing.expect(a.flag("missing") == null);
}

test "parseWith keeps boolean flags from eating positionals" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = try parseWith(arena.allocator(), &.{ "--foreground", "name", "--config-dir", "/d", "-v" }, &.{"foreground"});
    try std.testing.expect(a.has("foreground"));
    try std.testing.expect(a.flag("foreground") == null);
    try std.testing.expectEqualStrings("name", a.positional[0]);
    try std.testing.expectEqualStrings("/d", a.flag("config-dir").?);
    try std.testing.expect(a.has("v"));
    // Empty value via = is a value, not a boolean.
    const b = try parse(arena.allocator(), &.{"--image="});
    try std.testing.expectEqualStrings("", b.flag("image").?);
}

test {
    std.testing.refAllDecls(@This());
}
