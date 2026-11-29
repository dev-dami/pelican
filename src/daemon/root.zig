//! daemon: `pelican daemon`. Wires the other modules together: loads config,
//! creates the cgroup, opens the store, listens on the socket, runs the event
//! loop, serves protocol requests. Owns request -> module routing server-side.
//!
//! Files: loop.zig (epoll loop, swappable for events.Loop), server.zig
//! (socket server + protocol), backend.zig (server <-> modules seam),
//! modules.zig (real backend calling the other modules).
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");
const platform = @import("../platform/root.zig");
const cli = @import("../cli/root.zig");

pub const loop = @import("loop.zig");
pub const backend = @import("backend.zig");
pub const server = @import("server.zig");
pub const modules = @import("modules.zig");
pub const fsx = @import("fsx.zig");

pub const Options = struct {
    /// Override config dir (default: platform paths).
    config_dir: ?[]const u8 = null,
    /// Stay in the foreground. Without it, `pelican daemon` forks, waits
    /// until the socket accepts, and returns.
    foreground: bool = true,
    data_dir: ?[]const u8 = null,
    run_dir: ?[]const u8 = null,
};

pub const Error = error{ NotImplemented, AlreadyRunning, OutOfMemory };

pub const pid_file = "pelican.pid";
pub const log_file = "pelican.log";

/// Resolved daemon paths: flags > env (PELICAN_CONFIG_DIR, PELICAN_DATA_DIR,
/// PELICAN_RUN_DIR, PELICAN_CGROUP_BASE) > platform defaults.
pub fn resolve(arena: std.mem.Allocator, env: *const std.process.Environ.Map, opts: Options) !modules.Paths {
    const base = try platform.resolvePaths(arena, platform.detectMode(), env);
    const run_dir = opts.run_dir orelse nonEmpty(env.get("PELICAN_RUN_DIR")) orelse base.run_dir;
    return .{
        .config_dir = opts.config_dir orelse nonEmpty(env.get("PELICAN_CONFIG_DIR")) orelse base.config_dir,
        .data_dir = opts.data_dir orelse nonEmpty(env.get("PELICAN_DATA_DIR")) orelse base.data_dir,
        .run_dir = run_dir,
        .socket = try std.fs.path.join(arena, &.{ run_dir, platform.socket_name }),
        .cgroup_base = nonEmpty(env.get("PELICAN_CGROUP_BASE")),
    };
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const v = s orelse return null;
    return if (v.len == 0) null else v;
}

fn logLine(w: *std.Io.Writer, comptime fmt: []const u8, args: anytype) void {
    w.print("pelican daemon: " ++ fmt ++ "\n", args) catch {};
    w.flush() catch {};
}

/// Run until shutdown.
pub fn run(ctx: *Ctx, opts: Options) Error!void {
    runChecked(ctx, opts) catch |e| switch (e) {
        error.AlreadyRunning => return error.AlreadyRunning,
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            logLine(ctx.err, "fatal: {s}", .{@errorName(e)});
            return error.NotImplemented;
        },
    };
}

fn runChecked(ctx: *Ctx, opts: Options) !void {
    const a = ctx.arena;
    const paths = try resolve(a, ctx.env, opts);
    const mode = platform.detectMode();
    try makeDir(ctx.io, paths.run_dir, if (mode == .root) 0o755 else 0o700);
    try makeDir(ctx.io, paths.data_dir, 0o700);

    if (try alreadyRunning(a, ctx.io, paths)) |pid| {
        ctx.err.print("pelican daemon: already running (pid {d}) on {s}\n", .{ pid, paths.socket }) catch {};
        return error.AlreadyRunning;
    }

    if (!opts.foreground) {
        if (try daemonize(ctx, paths)) return; // parent: child is up
    }

    // Signals go through a signalfd; the default actions must not fire.
    var mask = linux.sigemptyset();
    for ([_]linux.SIG{ .TERM, .INT, .HUP, .PIPE }) |s| linux.sigaddset(&mask, s);
    _ = linux.sigprocmask(linux.SIG.BLOCK, &mask, null);
    var sigs = linux.sigemptyset();
    for ([_]linux.SIG{ .TERM, .INT, .HUP }) |s| linux.sigaddset(&sigs, s);
    const sfd_r = linux.signalfd(-1, &sigs, linux.SFD.NONBLOCK | linux.SFD.CLOEXEC);
    if (linux.errno(sfd_r) != .SUCCESS) return error.SignalFdFailed;
    const sfd: i32 = @intCast(sfd_r);
    defer _ = linux.close(sfd);

    // Wiring: config -> cgroup base -> registry/journal replay -> governor -> actions.
    const mods = try modules.Modules.init(ctx.gpa, ctx.io, paths, mode, ctx.err);
    defer mods.deinit();

    // Socket: 0660 + group pelican (root, if the group exists) or 0600.
    var policy: server.PeerPolicy = .{ .euid = linux.geteuid() };
    var sock_gid: ?u32 = null;
    if (mode == .root) {
        if (lookupGroup(a, ctx.io, "pelican")) |g| {
            policy.gid = g.gid;
            policy.uids = g.uids;
            sock_gid = g.gid;
        }
    }
    const sock_mode: u32 = if (sock_gid != null) 0o660 else 0o600;
    const lfd = try listenUnix(paths.socket, sock_mode, sock_gid);
    defer {
        _ = linux.close(lfd);
        unlinkPath(paths.socket);
    }
    try writePidFile(a, ctx.io, paths.run_dir);
    defer unlinkPath(std.fs.path.join(a, &.{ paths.run_dir, pid_file }) catch "");

    var srv = try server.Server.init(ctx.gpa, mods.backend(), .{
        .listen_fd = lfd,
        .signal_fd = sfd,
        .policy = policy,
        .log = ctx.err,
        .socket_path = paths.socket,
    });
    defer srv.deinit();
    logLine(ctx.err, "listening on {s} (mode {s}, pid {d}, socket {o})", .{ paths.socket, @tagName(mode), linux.getpid(), sock_mode });
    try srv.run();
}

fn makeDir(io: std.Io, path: []const u8, mode: u32) !void {
    std.Io.Dir.cwd().createDirPath(io, path) catch |e| {
        std.debug.print("pelican daemon: cannot create {s}: {s}\n", .{ path, @errorName(e) });
        return e;
    };
    var buf: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return;
    _ = linux.chmod(z, mode);
}

fn unlinkPath(path: []const u8) void {
    var buf: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return;
    _ = linux.unlink(z);
}

fn sockAddr(path: []const u8) !linux.sockaddr.un {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.SocketPathTooLong;
    @memcpy(addr.path[0..path.len], path);
    return addr;
}

/// Connect to a unix socket (blocking). Returns the fd.
pub fn connectUnix(path: []const u8) !i32 {
    const addr = try sockAddr(path);
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    const c = linux.connect(fd, &addr, @sizeOf(linux.sockaddr.un));
    if (linux.errno(c) != .SUCCESS) {
        _ = linux.close(fd);
        return error.ConnectFailed;
    }
    return fd;
}

/// Bind + listen (non-blocking). The socket file is created with `mode`
/// (umask is tightened around bind so it is never wider), then chowned to
/// `gid` if given.
pub fn listenUnix(path: []const u8, mode: u32, gid: ?u32) !i32 {
    const addr = try sockAddr(path);
    unlinkPath(path);
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    errdefer _ = linux.close(fd);
    const old = linux.syscall1(.umask, 0o177);
    const b = linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un));
    _ = linux.syscall1(.umask, old);
    if (linux.errno(b) != .SUCCESS) return error.BindFailed;
    const z: [*:0]const u8 = @ptrCast(&addr.path);
    if (gid) |g| _ = linux.chown(z, 0, g);
    if (linux.errno(linux.chmod(z, mode)) != .SUCCESS) return error.ChmodFailed;
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;
    return fd;
}

/// pid of a live daemon answering on the socket, or null (stale files removed).
fn alreadyRunning(a: std.mem.Allocator, io: std.Io, paths: modules.Paths) !?i32 {
    const pf = try std.fs.path.join(a, &.{ paths.run_dir, pid_file });
    const text = std.Io.Dir.cwd().readFileAlloc(io, pf, a, .limited(64)) catch return null;
    const pid = std.fmt.parseInt(i32, std.mem.trim(u8, text, " \n"), 10) catch return null;
    if (pid > 0 and pid != linux.getpid() and linux.errno(linux.kill(pid, @enumFromInt(0))) == .SUCCESS) {
        if (connectUnix(paths.socket)) |fd| {
            _ = linux.close(fd);
            return pid;
        } else |_| {}
    }
    unlinkPath(pf);
    unlinkPath(paths.socket);
    return null;
}

fn writePidFile(a: std.mem.Allocator, io: std.Io, run_dir: []const u8) !void {
    const pf = try std.fs.path.join(a, &.{ run_dir, pid_file });
    const f = try std.Io.Dir.cwd().createFile(io, pf, .{});
    defer f.close(io);
    var buf: [24]u8 = undefined;
    try f.writeStreamingAll(io, try std.fmt.bufPrint(&buf, "{d}\n", .{linux.getpid()}));
}

/// Fork into the background. Returns true in the parent once the child's
/// socket accepts connections; false in the child, which carries on.
fn daemonize(ctx: *Ctx, paths: modules.Paths) !bool {
    const logp = try std.fs.path.join(ctx.arena, &.{ paths.run_dir, log_file });
    const r = linux.fork();
    if (linux.errno(r) != .SUCCESS) return error.ForkFailed;
    if (r == 0) {
        _ = linux.setsid();
        var buf: [std.fs.max_path_bytes + 1]u8 = undefined;
        const z = try std.fmt.bufPrintZ(&buf, "{s}", .{logp});
        const lf = linux.open(z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o600);
        const nul = linux.open("/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(nul) == .SUCCESS) _ = linux.dup2(@intCast(nul), 0);
        if (linux.errno(lf) == .SUCCESS) {
            _ = linux.dup2(@intCast(lf), 1);
            _ = linux.dup2(@intCast(lf), 2);
        }
        return false;
    }
    const pid: i32 = @intCast(r);
    const deadline = loop.nowMs() + 10_000;
    while (loop.nowMs() < deadline) {
        var status: u32 = 0;
        const w = linux.waitpid(pid, &status, linux.W.NOHANG);
        if (linux.errno(w) == .SUCCESS and w == @as(usize, @intCast(pid))) {
            ctx.err.print("pelican daemon: exited during startup; see {s}\n", .{logp}) catch {};
            return error.StartupFailed;
        }
        if (connectUnix(paths.socket)) |fd| {
            _ = linux.close(fd);
            ctx.out.print("pelican daemon started (pid {d}), socket {s}, log {s}\n", .{ pid, paths.socket, logp }) catch {};
            return true;
        } else |_| {}
        var ts: linux.timespec = .{ .sec = 0, .nsec = 50_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
    ctx.err.print("pelican daemon: did not come up within 10s; see {s}\n", .{logp}) catch {};
    return error.StartupFailed;
}

pub const Group = struct { gid: u32, uids: []const u32 };

/// Look up a group in /etc/group; member names resolve via /etc/passwd.
pub fn lookupGroup(a: std.mem.Allocator, io: std.Io, name: []const u8) ?Group {
    const groups = std.Io.Dir.cwd().readFileAlloc(io, "/etc/group", a, .limited(1 << 20)) catch return null;
    const passwd = std.Io.Dir.cwd().readFileAlloc(io, "/etc/passwd", a, .limited(1 << 20)) catch "";
    return parseGroup(a, groups, passwd, name);
}

pub fn parseGroup(a: std.mem.Allocator, groups: []const u8, passwd: []const u8, name: []const u8) ?Group {
    var lines = std.mem.splitScalar(u8, groups, '\n');
    while (lines.next()) |line| {
        var f = std.mem.splitScalar(u8, line, ':');
        if (!std.mem.eql(u8, f.next() orelse continue, name)) continue;
        _ = f.next();
        const gid = std.fmt.parseInt(u32, f.next() orelse return null, 10) catch return null;
        var uids: std.ArrayList(u32) = .empty;
        var members = std.mem.splitScalar(u8, f.next() orelse "", ',');
        while (members.next()) |m| {
            if (m.len == 0) continue;
            var pl = std.mem.splitScalar(u8, passwd, '\n');
            while (pl.next()) |pline| {
                var pf = std.mem.splitScalar(u8, pline, ':');
                if (!std.mem.eql(u8, pf.next() orelse continue, m)) continue;
                _ = pf.next();
                const uid = std.fmt.parseInt(u32, pf.next() orelse break, 10) catch break;
                uids.append(a, uid) catch {};
                break;
            }
        }
        return .{ .gid = gid, .uids = uids.items };
    }
    return null;
}

/// Serve one decoded request without daemon state: hello and ping answer
/// directly; everything else needs a running daemon (Server).
pub fn handle(arena: std.mem.Allocator, req: protocol.Request) Error!protocol.Response {
    var o = protocol.Obj.init(arena);
    switch (req.method) {
        .hello => {
            try o.str(arena, "server", "pelican " ++ cli.version);
            try o.int(arena, "version", protocol.version);
        },
        .ping => try o.boolean(arena, "pong", true),
        else => return .{ .id = req.id, .@"error" = .{ .code = protocol.code.not_implemented, .message = "needs a running daemon" } },
    }
    return .{ .id = req.id, .result = o.value() };
}

const usage =
    \\usage: pelican daemon [--foreground] [--config-dir D] [--data-dir D] [--run-dir D]
    \\  Without --foreground, forks, waits for the socket, and returns.
    \\  Env overrides: PELICAN_CONFIG_DIR PELICAN_DATA_DIR PELICAN_RUN_DIR PELICAN_CGROUP_BASE
    \\
;

/// `pelican daemon [--foreground] [--config-dir DIR] [--data-dir DIR] [--run-dir DIR]`.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var opts: Options = .{ .foreground = false };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--foreground") or std.mem.eql(u8, arg, "-f")) {
            opts.foreground = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try ctx.out.writeAll(usage);
            return 0;
        } else if (std.mem.eql(u8, arg, "--config-dir") or std.mem.eql(u8, arg, "--data-dir") or std.mem.eql(u8, arg, "--run-dir")) {
            if (i + 1 >= args.len) {
                try ctx.err.print("pelican daemon: {s} needs a value\n{s}", .{ arg, usage });
                return 64;
            }
            i += 1;
            const v = args[i];
            if (arg[2] == 'c') opts.config_dir = v else if (arg[2] == 'd') opts.data_dir = v else opts.run_dir = v;
        } else {
            try ctx.err.print("pelican daemon: unknown argument '{s}'\n{s}", .{ arg, usage });
            return 64;
        }
    }
    run(ctx, opts) catch |e| switch (e) {
        error.AlreadyRunning => return 1,
        error.NotImplemented => return 1,
        else => return e,
    };
    return 0;
}

test "handle answers ping and hello without state" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const r = try handle(ar.allocator(), .{ .id = 1, .method = .ping });
    try std.testing.expect(protocol.getBool(r.result, "pong").?);
    const s = try handle(ar.allocator(), .{ .id = 2, .method = .status });
    try std.testing.expectEqualStrings("not_implemented", s.@"error".?.code);
}

test "parseGroup finds gid and members" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const g = parseGroup(ar.allocator(), "root:x:0:\npelican:x:997:alice,bob\n", "alice:x:1001:1001::/h:/bin/sh\nbob:x:1002:1002::/h:/bin/sh\n", "pelican").?;
    try std.testing.expectEqual(@as(u32, 997), g.gid);
    try std.testing.expectEqualSlices(u32, &.{ 1001, 1002 }, g.uids);
    try std.testing.expect(parseGroup(ar.allocator(), "root:x:0:\n", "", "pelican") == null);
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("inprocess_test.zig");
}
