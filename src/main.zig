//! Integrator-owned. Parses the command words and routes to a module.
//! Module workers fill in the routed functions; they never edit this file.
const std = @import("std");
const Ctx = @import("ctx.zig").Ctx;
const CmdFn = @import("ctx.zig").CmdFn;
const exit = @import("ctx.zig").exit;

pub const platform = @import("platform/root.zig");
pub const config = @import("config/root.zig");
pub const cgroup = @import("cgroup/root.zig");
pub const isolation = @import("isolation/root.zig");
pub const instance = @import("instance/root.zig");
pub const store = @import("store/root.zig");
pub const events = @import("events/root.zig");
pub const actions = @import("actions/root.zig");
pub const governor = @import("governor/root.zig");
pub const protocol = @import("protocol/root.zig");
pub const daemon = @import("daemon/root.zig");
pub const client = @import("client/root.zig");
pub const peck = @import("client/peck.zig");
pub const extensions = @import("extensions/root.zig");
pub const images = @import("images/root.zig");
pub const agents = @import("agents/root.zig");
pub const egress = @import("egress/root.zig");
pub const cli = @import("cli/root.zig");
pub const build_options = @import("build_options");

pub const Route = struct {
    /// One or two command words, e.g. "spawn" or "config get".
    name: []const u8,
    run: CmdFn,
    /// The arguments are passed on untouched: no `--help` interception, so a
    /// prompt that is literally `--help` (or starts with `-`) survives.
    passthrough: bool = false,
};

/// A client-side primitive: the CLI command sends `method` to the daemon.
fn viaClient(comptime method: protocol.Method) CmdFn {
    return struct {
        fn run(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
            return client.cmd(ctx, method, args);
        }
    }.run;
}

/// `config set` writes the file, then reloads a running daemon.
fn configSet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    return config.cmdSetWith(ctx, args, client.reloadAfterSet);
}

/// A public peck command: the embedded script runs with `verb` as `$1` and
/// the rest of argv untouched.
fn scriptVerb(comptime verb: []const u8) CmdFn {
    return struct {
        fn run(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
            return peck.runScript(ctx, verb, args);
        }
    }.run;
}

/// `list --json` is the binary's legacy instance JSON; bare `list` is the
/// script's list of pecks.
fn listCmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    for (args) |x| {
        if (std.mem.eql(u8, x, "--")) break;
        if (std.mem.eql(u8, x, "--json") or std.mem.eql(u8, x, "--json=true"))
            return client.cmd(ctx, .list, args);
    }
    return peck.runScript(ctx, "list", args);
}

pub const routes = [_]Route{
    .{ .name = "daemon", .run = daemon.cmd },
    .{ .name = "spawn", .run = viaClient(.spawn) },
    .{ .name = "exec", .run = viaClient(.exec) },
    .{ .name = "turn", .run = viaClient(.turn) },
    .{ .name = "upload", .run = viaClient(.upload_begin) },
    .{ .name = "attach", .run = viaClient(.proc_attach) },
    .{ .name = "port", .run = client.cmdPort },
    .{ .name = "read", .run = viaClient(.read) },
    .{ .name = "write", .run = viaClient(.write) },
    .{ .name = "emit", .run = viaClient(.emit) },
    .{ .name = "await", .run = viaClient(.await) },
    .{ .name = "checkpoint", .run = viaClient(.checkpoint) },
    .{ .name = "restore", .run = viaClient(.restore) },
    .{ .name = "fork", .run = viaClient(.fork) },
    .{ .name = "hibernate", .run = viaClient(.hibernate) },
    .{ .name = "resume", .run = viaClient(.@"resume") },
    .{ .name = "destroy", .run = viaClient(.destroy) },
    .{ .name = "list", .run = listCmd },
    .{ .name = "rm", .run = scriptVerb("rm") },
    .{ .name = "run", .run = scriptVerb("run"), .passthrough = true },
    .{ .name = "diff", .run = scriptVerb("diff") },
    .{ .name = "apply", .run = scriptVerb("apply") },
    .{ .name = "allow", .run = scriptVerb("allow") },
    .{ .name = "login", .run = scriptVerb("login") },
    .{ .name = "logout", .run = scriptVerb("logout") },
    .{ .name = "peck", .run = peck.cmd },
    .{ .name = "client", .run = peck.cmdClient },
    .{ .name = "setup", .run = @import("setup.zig").cmd },
    .{ .name = "status", .run = viaClient(.status) },
    .{ .name = "proc start", .run = viaClient(.proc_start) },
    .{ .name = "proc ls", .run = viaClient(.proc_list) },
    .{ .name = "proc attach", .run = viaClient(.proc_attach) },
    .{ .name = "proc input", .run = viaClient(.proc_input) },
    .{ .name = "proc kill", .run = viaClient(.proc_signal) },
    .{ .name = "session open", .run = viaClient(.session_open) },
    .{ .name = "session ls", .run = viaClient(.session_list) },
    .{ .name = "session close", .run = viaClient(.session_close) },
    .{ .name = "gc", .run = viaClient(.gc) },
    .{ .name = "top", .run = client.top.cmdTop },
    .{ .name = "term", .run = client.term.cmdTerm },
    .{ .name = "metrics", .run = client.top.cmdMetrics },
    .{ .name = "config get", .run = config.cmdGet },
    .{ .name = "config set", .run = configSet },
    .{ .name = "config init", .run = config.cmdInit },
    .{ .name = "config reload", .run = viaClient(.config_reload) },
    .{ .name = "image", .run = images.cmd },
    .{ .name = "doctor", .run = platform.cmdDoctor },
    .{ .name = "migrate", .run = store.migrate.cmd },
    .{ .name = "version", .run = cli.cmdVersion },
    .{ .name = "help", .run = cli.cmdHelp },
};

pub const Match = struct { route: Route, rest: []const []const u8 };

/// Longest match on the leading command words.
pub fn match(argv: []const []const u8) ?Match {
    if (argv.len >= 2) {
        for (routes) |r| {
            const sp = std.mem.indexOfScalar(u8, r.name, ' ') orelse continue;
            if (std.mem.eql(u8, r.name[0..sp], argv[0]) and std.mem.eql(u8, r.name[sp + 1 ..], argv[1]))
                return .{ .route = r, .rest = argv[2..] };
        }
    }
    if (argv.len >= 1) {
        for (routes) |r| {
            if (std.mem.eql(u8, r.name, argv[0])) return .{ .route = r, .rest = argv[1..] };
        }
    }
    return null;
}

/// Runs one command and maps errors to exit codes. Separate from main for tests.
pub fn dispatch(ctx: *Ctx, argv: []const []const u8) u8 {
    if (argv.len == 0) {
        cli.writeUsage(ctx.err) catch {};
        return exit.usage;
    }
    if (argv.len == 1 and (std.mem.eql(u8, argv[0], "--help") or std.mem.eql(u8, argv[0], "-h")))
        return cli.cmdHelp(ctx, &.{}) catch exit.failure;
    if (argv.len == 1 and std.mem.eql(u8, argv[0], "--version"))
        return cli.cmdVersion(ctx, &.{}) catch exit.failure;
    const m = match(argv) orelse {
        ctx.err.print("pelican: unknown command '{s}'\n", .{argv[0]}) catch {};
        cli.writeUsage(ctx.err) catch {};
        return exit.usage;
    };
    if (!m.route.passthrough and cli.wantsHelp(m.rest)) {
        _ = cli.writeCommandHelp(ctx.out, m.route.name) catch {};
        return exit.ok;
    }
    return m.route.run(ctx, m.rest) catch |e| switch (e) {
        error.NotImplemented => {
            ctx.err.print("pelican: {s}: not implemented\n", .{m.route.name}) catch {};
            return exit.not_implemented;
        },
        // Any client path that loses the daemon mid-call says so plainly.
        error.ConnectionClosed => {
            ctx.err.print("pelican {s}: lost connection to the daemon (it stopped or restarted); check `pelican status`\n", .{m.route.name}) catch {};
            return exit.failure;
        },
        else => {
            ctx.err.print("pelican: {s}: {s}\n", .{ m.route.name, @errorName(e) }) catch {};
            return exit.failure;
        },
    };
}

pub fn main(init: std.process.Init) u8 {
    // dx-env: `pelican __anchor` is an instance's namespace anchor (pid 1
    // of its namespaces); it runs before anything else is set up.
    if (init.minimal.args.vector.len == 2 and std.mem.eql(u8, std.mem.span(init.minimal.args.vector[1]), daemon.anchor_arg)) daemon.anchorMain();
    const io = init.io;
    var out_buf: [4096]u8 = undefined;
    var err_buf: [1024]u8 = undefined;
    // Streaming (write/writev, no offset), never positional: stdout and
    // stderr may share one O_APPEND or already-written file (`>log 2>&1`,
    // `{ echo H; pelican read ..; } >f`), and pwrite at offset 0 clobbers it.
    var out_w: std.Io.File.Writer = .initStreaming(.stdout(), io, &out_buf);
    var err_w: std.Io.File.Writer = .initStreaming(.stderr(), io, &err_buf);

    const arena = init.arena.allocator();
    const all = init.minimal.args.toSlice(arena) catch return exit.failure;
    var ctx: Ctx = .{
        .gpa = init.gpa,
        .arena = arena,
        .io = io,
        .env = init.environ_map,
        .out = &out_w.interface,
        .err = &err_w.interface,
    };
    const argv: []const []const u8 = if (all.len > 0) all[1..] else &.{};
    const code = dispatch(&ctx, argv);
    out_w.interface.flush() catch {};
    err_w.interface.flush() catch {};
    return code;
}

test "every documented command routes" {
    const want = [_][]const []const u8{
        &.{"daemon"},     &.{"spawn"},   &.{"exec"},          &.{"read"},
        &.{"write"},      &.{"emit"},    &.{"await"},         &.{"checkpoint"},
        &.{"hibernate"},  &.{"resume"},  &.{"destroy"},       &.{"list"},
        &.{"status"},     &.{ "config", "get" }, &.{ "config", "set" }, &.{ "config", "reload" }, &.{ "config", "init" },
        &.{"image"},      &.{"doctor"},  &.{"version"},       &.{"top"},
        &.{"metrics"},    &.{"upload"},  &.{"attach"},        &.{"migrate"},
    };
    for (want) |argv| try std.testing.expect(match(argv) != null);
    try std.testing.expect(match(&.{"nope"}) == null);
    try std.testing.expect(match(&.{"config"}) == null);
}

test "spawn without a name is a usage error; --help, -h and --version answer" {
    var ob: [4096]u8 = undefined;
    var eb: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var ctx = @import("ctx.zig").testing(&out, &err, &env);
    try std.testing.expectEqual(exit.usage, dispatch(&ctx, &.{"spawn"}));
    try std.testing.expect(std.mem.indexOf(u8, err.buffered(), "usage") != null);
    for ([_][]const u8{ "--help", "-h", "--version" }) |flag| {
        out.end = 0;
        try std.testing.expectEqual(exit.ok, dispatch(&ctx, &.{flag}));
        try std.testing.expect(out.buffered().len > 0);
    }
    out.end = 0;
    try std.testing.expectEqual(exit.ok, dispatch(&ctx, &.{ "spawn", "--help" }));
    try std.testing.expect(std.mem.indexOf(u8, out.buffered(), "spawn") != null);
}

test "peck card: the peck, client, setup and script routes exist" {
    const v = @import("client/peck.zig");
    try std.testing.expect(v.validId("web"));
    try std.testing.expect(!v.validId("-web"));
    for ([_][]const []const u8{
        &.{ "peck", "open", "web" },
        &.{"client"},
        &.{"setup"},
        &.{"run"},
        &.{"diff"},
        &.{"apply"},
        &.{"login"},
        &.{"logout"},
        &.{"rm"},
        &.{"allow"},
        &.{"list"},
    }) |argv| try std.testing.expect(match(argv) != null);
    // A two-word engine route still wins over the single `peck` route.
    try std.testing.expectEqualStrings("peck", match(&.{ "peck", "live", "web" }).?.route.name);
    // `run` passes its arguments through: a prompt that is `--help` is a prompt.
    try std.testing.expect(match(&.{ "run", "--help" }).?.route.passthrough);
    try std.testing.expect(!match(&.{ "diff", "--help" }).?.route.passthrough);
}

test {
    // Pull in every module's tests.
    std.testing.refAllDecls(@This());
    _ = @import("agents_native_test.zig");
}
