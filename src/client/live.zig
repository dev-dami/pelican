//! `pelican peck live <id> [-- "prompt"]` and `pelican peck allow <id> <domain>`
//! (docs/PECKS.md). The daemon's instance of peck `<id>` is `peck-<id>`.
//!
//! `live` starts Claude in the peck, or reconnects to the one already there,
//! and shows its screen. Losing this terminal, its input or the daemon
//! connection only detaches: nothing here ever sends an end of input, a stop
//! or a signal to Claude.
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");
const term = @import("term.zig");
const Client = @import("root.zig").Client;
const peck = @import("peck.zig");

const live_usage = "pelican peck live <id> [-- \"prompt\"]";
const allow_usage = "pelican peck allow <id> [domain]";

/// The daemon process name of the live screen.
const proc_name = "claude";
/// The only `exists` answer that means "reconnect".
const already_live = "Claude is already live in this peck";

pub const max_id = 32;

pub fn validId(id: []const u8) bool {
    if (id.len == 0 or id.len > max_id) return false;
    for (id) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-')) return false;
    return true;
}

fn instanceName(a: std.mem.Allocator, id: []const u8) error{OutOfMemory}![]const u8 {
    return std.fmt.allocPrint(a, "peck-{s}", .{id});
}

const LiveArgs = struct { id: []const u8, prompt: ?[]const u8 = null };

/// `<id>` or `<id> -- <prompt>`; null = a usage error.
fn parseLive(args: []const []const u8) ?LiveArgs {
    if (args.len == 1 and validId(args[0])) return .{ .id = args[0] };
    if (args.len == 3 and validId(args[0]) and std.mem.eql(u8, args[1], "--")) return .{ .id = args[0], .prompt = args[2] };
    return null;
}

fn startParams(a: std.mem.Allocator, instance: []const u8, size: term.Size, prompt: ?[]const u8) error{OutOfMemory}!std.json.Value {
    var o = protocol.Obj.init(a);
    try o.str(a, "instance", instance);
    try o.str(a, "name", proc_name);
    try o.boolean(a, "agent", true);
    var pty = protocol.Obj.init(a);
    try pty.int(a, "rows", size.rows);
    try pty.int(a, "cols", size.cols);
    try o.put(a, "pty", pty.value());
    var argv: std.json.Array = .init(a);
    if (prompt) |p| {
        // "--" so a prompt that starts with '-' is never read as a flag.
        try argv.append(.{ .string = "--" });
        try argv.append(.{ .string = p });
    }
    try o.put(a, "argv", .{ .array = argv });
    return o.value();
}

/// No domain asks for the list.
fn allowParams(a: std.mem.Allocator, instance: []const u8, domain: []const u8) error{OutOfMemory}!std.json.Value {
    var o = protocol.Obj.init(a);
    try o.str(a, "instance", instance);
    try o.str(a, "domain", domain);
    return o.value();
}

/// What `allow` did, or (no `added`) what the peck may reach.
fn writeAllowed(w: *std.Io.Writer, id: []const u8, added: ?[]const u8, domains: []const std.json.Value) !void {
    if (added) |d| {
        try w.print("peck {s} may now reach {s}\n", .{ id, d });
        return;
    }
    if (domains.len == 0) {
        try w.print("peck {s} can reach no site, only the model. Allow one: pelican allow pypi.org\n", .{id});
        return;
    }
    try w.print("peck {s} can reach the model and:\n", .{id});
    for (domains) |d| if (d == .string) try w.print("  {s}\n", .{d.string});
}

const Started = enum { show, fail };

/// What `proc.start`'s answer means. A duplicate live screen is a reconnect
/// (the prompt is not submitted again); every other error is shown.
fn startOutcome(err: ?protocol.ErrorBody) Started {
    const e = err orelse return .show;
    if (std.mem.eql(u8, e.code, protocol.code.exists) and std.mem.eql(u8, e.message, already_live)) return .show;
    return .fail;
}

/// The command's exit code from `proc.attach`'s result (the daemon already
/// reports a signal as 128+signal).
fn exitCode(result: ?std.json.Value) u8 {
    const r = result orelse return 0;
    if (protocol.getU64(r, "exit_code")) |c| return @intCast(@min(c, 255));
    if (protocol.getU64(r, "signal")) |s| return @intCast(@min(128 +| s, 255));
    return 0;
}

pub fn cmdLive(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    const a = ctx.arena;
    const parsed = parseLive(args) orelse {
        try ctx.err.print("usage: {s}\n", .{live_usage});
        return 64;
    };
    if (parsed.prompt) |p| if (!std.unicode.utf8ValidateSlice(p)) {
        try ctx.err.print("pelican peck live: the prompt is not valid UTF-8\n", .{});
        return 64;
    };
    const inst = try instanceName(a, parsed.id);
    const tty = blk: {
        var t: linux.termios = undefined;
        break :blk linux.errno(linux.tcgetattr(0, &t)) == .SUCCESS;
    };
    var ca = (try term.connect(ctx, a)) orelse return 1;
    defer ca.close();
    var cb = (try term.connect(ctx, a)) orelse return 1;
    defer cb.close();

    const size: term.Size = term.winSize(0) orelse term.winSize(1) orelse .{ .rows = 24, .cols = 80 };
    const started = ca.call(a, .proc_start, try startParams(a, inst, size, parsed.prompt)) catch |e| {
        try ctx.err.print("pelican peck live: {s}\n", .{@errorName(e)});
        return 1;
    };
    if (startOutcome(started.@"error") == .fail) {
        try ctx.err.print("pelican: {s}\n", .{try peck.plainMessage(a, parsed.id, started.@"error".?)});
        return 1;
    }
    if (started.@"error" != null and parsed.prompt != null)
        try ctx.err.print("pelican: Claude is already running in this peck; reconnecting without sending the prompt.\n", .{});
    try ctx.out.flush();
    try ctx.err.flush();
    // The record this terminal talks to: on a reconnect the list names it.
    var serial = protocol.getU64(started.result orelse .null, "serial") orelse 0;
    if (serial == 0) serial = term.procSerial(a, &ca, inst, proc_name);
    if (serial == 0) {
        try ctx.err.print("pelican: Claude ended before this terminal could attach; run `pelican run` again\n", .{});
        return 1;
    }

    var raw = if (tty) term.Raw.enter() else null;
    defer if (raw) |*r| r.leave();
    // A reconnect may come from a terminal of another size, and the input
    // thread only reports later changes.
    var in: term.Input = .{ .c = &cb, .gpa = ctx.gpa, .inst = inst, .proc = proc_name, .serial = serial, .attach_fd = ca.fd, .tty = tty, .detach_only = true };
    {
        var ar = std.heap.ArenaAllocator.init(ctx.gpa);
        defer ar.deinit();
        in.resize(ar.allocator(), size.rows, size.cols);
        in.sent_size = size;
    }
    var out = term.Output.open(1, &in.detached);
    defer out.close();
    // Claude asks for bracketed paste once, at its start, which a long
    // session's replay may no longer hold; without it a pasted Ctrl-] detaches.
    if (raw) |*r| if (r.out >= 0) out.write("\x1b[?2004h");
    const th = try std.Thread.spawn(.{}, term.Input.run, .{&in});
    // `in` and `cb` live on this frame: the thread is gone before they are.
    defer {
        in.stop.store(true, .release);
        _ = linux.shutdown(cb.fd, linux.SHUT.RDWR);
        th.join();
    }

    var o = protocol.Obj.init(a);
    try o.str(a, "instance", inst);
    try o.str(a, "proc", proc_name);
    try o.int(a, "serial", serial);
    try o.int(a, "since", 0);
    const res = ca.callStream(a, .proc_attach, o.value(), &out, term.onChunk);
    // Back to the screen and the cursor from before Claude's, so what is
    // printed next does not overwrite what was said there. `out` drops writes
    // after a detach, so this goes to the terminal directly.
    if (raw) |*r| if (r.out >= 0 and out.alt and term.writable(r.out)) {
        _ = linux.write(r.out, "\x1b[?1049l", 8);
    };
    if (raw) |*r| r.leave();
    raw = null;
    const r = res catch {
        if (in.detached.load(.acquire) and !in.lost.load(.acquire)) {
            // A stuck stderr must not keep a detached client around.
            if (!term.writable(2)) return 0;
            try ctx.err.print("\r\nDetached from Claude. It keeps working; `pelican run` brings you back.\n", .{});
            if (in.unsent > 0) try ctx.err.print("The last {d} bytes you typed were not sent: Claude is not reading.\n", .{in.unsent});
            return 0;
        }
        // The daemon starts a live Claude again after its own restart.
        try ctx.err.print("\r\npelican: lost the connection to Claude (did the server restart?). Your conversation is kept; run `pelican run` to get it back.\n", .{});
        return 1;
    };
    if (r.@"error") |e| {
        try ctx.err.print("\r\npelican: {s}\n", .{try peck.plainMessage(a, parsed.id, e)});
        return 1;
    }
    return exitCode(r.result);
}

pub fn cmdAllow(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    const a = ctx.arena;
    const domain: []const u8 = if (args.len == 2) args[1] else "";
    if (args.len < 1 or args.len > 2 or !validId(args[0]) or (args.len == 2 and domain.len == 0) or !std.unicode.utf8ValidateSlice(domain)) {
        try ctx.err.print("usage: {s}\n", .{allow_usage});
        return 64;
    }
    const params = try allowParams(a, try instanceName(a, args[0]), domain);
    var c = (try term.connect(ctx, a)) orelse return 1;
    defer c.close();
    const r = c.call(a, .peck_allow, params) catch |e| {
        try ctx.err.print("pelican: lost the connection to the server's daemon ({s}); try again\n", .{@errorName(e)});
        return 1;
    };
    if (r.@"error") |e| {
        try ctx.err.print("pelican: {s}\n", .{try peck.plainMessage(a, args[0], e)});
        return 1;
    }
    const list = protocol.getField(r.result orelse .null, "domains");
    // The daemon took it, so it is one name: lower case, no trailing dot.
    const added = if (domain.len == 0) null else try std.ascii.allocLowerString(a, std.mem.trimEnd(u8, domain, "."));
    try writeAllowed(ctx.out, args[0], added, if (list != null and list.? == .array) list.?.array.items else &.{});
    return 0;
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

test "pecks live: arguments, ids and the prompt's bytes" {
    try testing.expect(validId("my-repo-1a2b"));
    try testing.expect(validId("a" ** 32));
    for ([_][]const u8{ "", "a" ** 33, "A", "a_b", "a.b", "a/b", "..", "a b" }) |bad| try testing.expect(!validId(bad));

    try testing.expect(parseLive(&.{"x"}).?.prompt == null);
    const p = parseLive(&.{ "x", "--", "  --help me  \n" }).?;
    try testing.expectEqualStrings("x", p.id);
    try testing.expectEqualStrings("  --help me  \n", p.prompt.?);
    for ([_][]const []const u8{ &.{}, &.{"BAD"}, &.{ "x", "hi" }, &.{ "x", "--" }, &.{ "x", "--", "a", "b" }, &.{ "--", "x" } }) |bad|
        try testing.expect(parseLive(bad) == null);
}

test "pecks live: proc.start and peck.allow payloads name peck-<id>" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const inst = try instanceName(a, "live1");
    try testing.expectEqualStrings("peck-live1", inst);

    const v = try startParams(a, inst, .{ .rows = 50, .cols = 132 }, "-p not a flag");
    try testing.expectEqualStrings("peck-live1", protocol.getStr(v, "instance").?);
    try testing.expectEqualStrings("claude", protocol.getStr(v, "name").?);
    try testing.expectEqual(true, protocol.getBool(v, "agent").?);
    const pty = v.object.get("pty").?;
    try testing.expectEqual(@as(u64, 50), protocol.getU64(pty, "rows").?);
    try testing.expectEqual(@as(u64, 132), protocol.getU64(pty, "cols").?);
    const argv = v.object.get("argv").?.array.items;
    try testing.expectEqual(@as(usize, 2), argv.len);
    try testing.expectEqualStrings("--", argv[0].string);
    try testing.expectEqualStrings("-p not a flag", argv[1].string);

    const bare = try startParams(a, inst, .{ .rows = 24, .cols = 80 }, null);
    try testing.expectEqual(@as(usize, 0), bare.object.get("argv").?.array.items.len);

    const al = try allowParams(a, inst, "example.com");
    try testing.expectEqualStrings("peck-live1", protocol.getStr(al, "instance").?);
    try testing.expectEqualStrings("example.com", protocol.getStr(al, "domain").?);
}

test "peck allow: says what it did, or lists what the peck may reach" {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeAllowed(&aw.writer, "web", "pypi.org", &.{});
    try testing.expectEqualStrings("peck web may now reach pypi.org\n", aw.written());
    aw.clearRetainingCapacity();
    try writeAllowed(&aw.writer, "web", null, &.{});
    try testing.expectEqualStrings("peck web can reach no site, only the model. Allow one: pelican allow pypi.org\n", aw.written());
    aw.clearRetainingCapacity();
    try writeAllowed(&aw.writer, "web", null, &.{ .{ .string = "a.org" }, .{ .string = "b.org" } });
    try testing.expectEqualStrings("peck web can reach the model and:\n  a.org\n  b.org\n", aw.written());
}

test "pecks live: only the live duplicate reconnects; exit codes" {
    try testing.expectEqual(Started.show, startOutcome(null));
    try testing.expectEqual(Started.show, startOutcome(.{ .code = "exists", .message = already_live }));
    try testing.expectEqual(Started.fail, startOutcome(.{ .code = "exists", .message = "process 'claude' is already running" }));
    try testing.expectEqual(Started.fail, startOutcome(.{ .code = "busy", .message = "another agent is running in this peck" }));
    try testing.expectEqual(Started.fail, startOutcome(.{ .code = "busy", .message = already_live }));

    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var o = protocol.Obj.init(a);
    try o.int(a, "signal", 9);
    try testing.expectEqual(@as(u8, 137), exitCode(o.value()));
    try o.int(a, "exit_code", 137);
    try testing.expectEqual(@as(u8, 137), exitCode(o.value()));
    try testing.expectEqual(@as(u8, 0), exitCode(null));
}

test "pecks live: usage errors exit 64 before touching a daemon" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out.writer, &out.writer, &env);
    try testing.expectEqual(@as(u8, 64), try cmdLive(&ctx, &.{"Not Valid"}));
    try testing.expectEqual(@as(u8, 64), try cmdLive(&ctx, &.{ "x", "--", "\xff" }));
    try testing.expectEqual(@as(u8, 64), try cmdAllow(&ctx, &.{}));
    try testing.expectEqual(@as(u8, 64), try cmdAllow(&ctx, &.{ "x", "" }));
    try testing.expectEqual(@as(u8, 64), try cmdAllow(&ctx, &.{ "Bad", "example.com" }));
}

// What a `detach_only` input thread sends when its local input ends.
test "pecks live: detach on local EOF or Ctrl-] sends no end of input" {
    for ([_][]const u8{ "", "\x1d" }) |typed| {
        var stdin: [2]i32 = undefined;
        var rpc: [2]i32 = undefined;
        var attach: [2]i32 = undefined;
        try testing.expect(linux.errno(linux.pipe2(&stdin, .{ .CLOEXEC = true })) == .SUCCESS);
        for ([_]*[2]i32{ &rpc, &attach }) |p| try testing.expect(linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, p)) == .SUCCESS);
        defer for ([_]i32{ stdin[0], rpc[1], attach[0], attach[1] }) |fd| {
            _ = linux.close(fd);
        };
        _ = linux.write(stdin[1], typed.ptr, typed.len);
        _ = linux.close(stdin[1]);

        var c: Client = .{ .io = testing.io, .fd = rpc[0] };
        defer c.close();
        var in: term.Input = .{ .c = &c, .gpa = testing.allocator, .inst = "peck-x", .proc = proc_name, .attach_fd = attach[0], .tty = typed.len > 0, .detach_only = true, .in_fd = stdin[0] };
        in.run();

        try testing.expect(in.detached.load(.acquire));
        var b: [64]u8 = undefined;
        // The attach connection was shut down...
        try testing.expectEqual(@as(usize, 0), linux.read(attach[1], &b, b.len));
        // ...and no request went out on the input connection.
        const n = linux.recvfrom(rpc[1], &b, b.len, linux.MSG.DONTWAIT, null, null);
        try testing.expectEqual(linux.E.AGAIN, linux.errno(n));
    }
}
