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
const client = @import("../client/root.zig");
const events = @import("../events/root.zig");
const isolation = @import("../isolation/root.zig");
const store = @import("../store/root.zig");

pub const loop = @import("loop.zig");
pub const backend = @import("backend.zig");
pub const server = @import("server.zig");
pub const modules = @import("modules.zig");
pub const fsx = @import("fsx.zig");
pub const rundir = @import("rundir.zig");
pub const hostexec = @import("hostexec.zig");
pub const anchorMain = @import("proc.zig").anchorMain;
pub const anchor_arg = modules.anchor_arg;
pub const upload = @import("upload.zig");
pub const durable = @import("durable.zig");
pub const metrics = @import("metrics.zig");
pub const api = @import("api.zig");
const config_listen = @import("../config/root.zig").listen;

pub const Options = struct {
    /// Override config dir (default: platform paths).
    config_dir: ?[]const u8 = null,
    /// Stay in the foreground. Without it, `pelican daemon` forks, waits
    /// until the socket accepts, and returns.
    foreground: bool = true,
    data_dir: ?[]const u8 = null,
    run_dir: ?[]const u8 = null,
    /// Root: cgroup base path (`--cgroup-root`), verified by cgroup.probe.
    cgroup_root: ?[]const u8 = null,
    /// Settings not (yet) in the config file; see modules.Settings.
    settings: modules.Settings = .{},
};

pub const Error = error{ NotImplemented, AlreadyRunning, OutOfMemory };

pub const pid_file = "pelican.pid";
/// How long the starting command waits for the forked daemon to listen.
pub const ready_timeout_ms: i64 = 10_000;
pub const log_file = "pelican.log";

/// Resolved daemon paths: flags > env (PELICAN_CONFIG_DIR, PELICAN_DATA_DIR,
/// PELICAN_RUN_DIR) > platform defaults; the data dir also takes
/// runtime.data_dir from the config (flag > env > config > default). PELICAN_CONFIG (a dir, or a file
/// ending in .toml) picks the config when no config dir is given.
pub fn resolve(arena: std.mem.Allocator, env: *const std.process.Environ.Map, opts: Options) !modules.Paths {
    const base = try platform.resolvePaths(arena, platform.detectMode(), env);
    const run_dir = opts.run_dir orelse nonEmpty(env.get("PELICAN_RUN_DIR")) orelse base.run_dir;
    const dir_override = opts.config_dir orelse nonEmpty(env.get("PELICAN_CONFIG_DIR"));
    return .{
        .config_dir = dir_override orelse base.config_dir,
        .config_file = if (dir_override != null) "" else base.config_file,
        .data_dir = opts.data_dir orelse nonEmpty(env.get("PELICAN_DATA_DIR")) orelse base.data_dir,
        // Neither flag nor env: runtime.data_dir in the config may move it
        // (Modules.init, once the config is loaded).
        .data_dir_from_default = opts.data_dir == null and nonEmpty(env.get("PELICAN_DATA_DIR")) == null,
        .run_dir = run_dir,
        .socket = try std.fs.path.join(arena, &.{ run_dir, platform.socket_name }),
        .cgroup_root = opts.cgroup_root,
    };
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const v = s orelse return null;
    return if (v.len == 0) null else v;
}

fn requirePeerPidfd(w: *std.Io.Writer, supported: bool) error{KernelTooOld}!void {
    if (supported) return;
    logLine(w, "{s}", .{server.peer_pidfd_floor_msg});
    return error.KernelTooOld;
}

test "startup refuses a kernel without SO_PEERPIDFD, naming the 6.5 floor" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try std.testing.expectError(error.KernelTooOld, requirePeerPidfd(&w, false));
    try std.testing.expect(std.mem.indexOf(u8, w.buffered(), "Linux 6.5") != null);
    try requirePeerPidfd(&w, true);
    // This host (kernel >= 6.5) has it.
    try std.testing.expect(server.peerPidfdSupported());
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
    // 1. Managed signals blocked first, while still single-threaded, so
    // TERM/INT/HUP only ever reach the signalfd (children unblock them).
    _ = events.fds.blockManagedSignals() catch |e| {
        ctx.err.print("pelican daemon: {s}: signals must be blocked before any thread starts\n", .{@errorName(e)}) catch {};
        return e;
    };
    // 2. Every instance costs fds (namespaces, pipes, pidfds).
    const nofile = isolation.raiseNofile();
    const paths = try resolve(a, ctx.env, opts);
    const mode = platform.detectMode();
    // Nothing is created before this: without openat2 the workspace cannot
    // be confined, so the daemon refuses to start.
    fsx.probeOpenat2() catch |e| {
        if (e == error.KernelTooOld) ctx.err.print("pelican daemon: {s}\n", .{fsx.openat2NosysMsg()}) catch {};
        return e;
    };
    // Likewise SO_PEERPIDFD: without it no peer can be identified, so the
    // daemon would come up and then refuse every client.
    try requirePeerPidfd(ctx.err, server.peerPidfdSupported());
    var why: []const u8 = "";
    const dfd = rundir.openRunDir(ctx.io, paths.run_dir, if (mode == .root) 0o755 else 0o700, &why) catch |e| {
        ctx.err.print("pelican daemon: run dir {s}: {s} ({s})\n", .{ paths.run_dir, why, @errorName(e) }) catch {};
        return e;
    };
    defer _ = linux.close(dfd);

    // The lock decides who owns the run dir; taken before the socket is touched.
    const lock_fd = rundir.lock(dfd) catch |e| {
        if (e == error.AlreadyRunning) {
            if (rundir.readPid(dfd)) |pid|
                ctx.err.print("pelican daemon: already running (pid {d}) on {s}\n", .{ pid, paths.socket }) catch {}
            else
                ctx.err.print("pelican daemon: already running on {s}\n", .{paths.socket}) catch {};
        }
        return e;
    };
    defer _ = linux.close(lock_fd);

    // Readiness: the child writes one byte here once it listens.
    var ready_fd: i32 = -1;
    defer if (ready_fd >= 0) {
        _ = linux.close(ready_fd);
    };
    if (!opts.foreground) {
        if (try daemonize(ctx, paths, dfd, &ready_fd)) return; // parent: child is up
    }

    // SIGPIPE: a peer closing mid-write must not kill the daemon.
    var pipe_mask = linux.sigemptyset();
    linux.sigaddset(&pipe_mask, .PIPE);
    _ = linux.sigprocmask(linux.SIG.BLOCK, &pipe_mask, null);
    // The signalfd takes the same set blockManagedSignals blocked.
    const sfd = try events.fds.signalFd(&events.fds.managed_signals);
    defer _ = linux.close(sfd);

    // 3-8. config (trusted chain) -> store (lock + replay) -> cgroup tree
    // (probe, setup, moveSelfToRuntime) -> images -> governor -> actions.
    var settings = opts.settings;
    if (paths.cgroup_root == null and mode == .root and nonEmpty(ctx.env.get("INVOCATION_ID")) != null and settings.cgroup_mode == null)
        settings.cgroup_mode = .delegated; // systemd unit with Delegate=yes
    const mods = try modules.Modules.init(ctx.gpa, ctx.io, paths, mode, ctx.err, settings);
    defer mods.deinit();

    // Socket: 0600 (root + the daemon user) unless the operator opted in to
    // a group with `security.socket_group`; then 0660 + that group (root
    // mode only, and only if the group exists; otherwise 0600, logged).
    var policy: server.PeerPolicy = .{ .euid = linux.geteuid() };
    var sock_gid: ?u32 = null;
    // From the config the modules loaded through the trusted chain.
    const group_name: []const u8 = mods.cfg.security.socket_group orelse "";
    if (group_name.len > 0) {
        if (mode != .root) {
            logLine(ctx.err, "security.socket_group={s} ignored in rootless mode; socket stays 0600", .{group_name});
        } else if (lookupGroup(a, ctx.io, group_name)) |g| {
            policy.gid = g.gid;
            policy.uids = g.uids;
            sock_gid = g.gid;
        } else {
            logLine(ctx.err, "security.socket_group={s}: no such group; socket stays 0600", .{group_name});
        }
    }
    const sock_mode: u32 = if (sock_gid != null) 0o660 else 0o600;
    const bound = rundir.bindSocket(dfd, sock_mode, sock_gid) catch |e| {
        if (e == error.SocketPathTaken)
            ctx.err.print("pelican daemon: {s} exists and is not a socket; refusing to replace it\n", .{paths.socket}) catch {};
        if (e == error.AlreadyRunning)
            ctx.err.print("pelican daemon: another daemon is running (it answers on {s}); not replacing its socket\n", .{paths.socket}) catch {};
        return e;
    };
    defer {
        _ = linux.close(bound.listen_fd);
        _ = rundir.unlinkIfOurs(dfd, rundir.sock_name, bound.socket);
    }
    const pid_id = try rundir.writePid(dfd);
    defer _ = rundir.unlinkIfOurs(dfd, rundir.pid_name, pid_id);

    // c4-top: optional Prometheus endpoint (read at start), restart count.
    var metrics_fd: i32 = -1;
    defer if (metrics_fd >= 0) {
        _ = linux.close(metrics_fd);
    };
    // A configured token that cannot be read safely turns the endpoint off
    // (fail closed), never on without auth.
    const mc = mods.cfg.metrics;
    var metrics_token: ?[32]u8 = null;
    var token_ok = true;
    if (mc.listen.len > 0 and mc.token_file.len > 0) {
        if (metrics.readToken(mc.token_file)) |h| metrics_token = h else |e| {
            token_ok = false;
            logLine(ctx.err, "metrics: metrics.token_file {s}: {s} (needs a regular file owned by the daemon user, mode 0600, one non-empty line); endpoint off", .{ mc.token_file, @errorName(e) });
        }
    }
    if (mc.listen.len > 0 and token_ok) if (config_listen.parse(mc.listen)) |addr| {
        if (metrics.listenTcp(addr)) |fd| {
            metrics_fd = fd;
            const auth: []const u8 = if (metrics_token != null) " (bearer token required)" else if (addr.loopback()) " (no token: host totals only)" else " (NOT loopback, no token: anyone who can reach it reads host totals)";
            logLine(ctx.err, "metrics: serving Prometheus text on http://{s}/metrics{s}", .{ mc.listen, auth });
        } else |e| logLine(ctx.err, "metrics: cannot listen on {s} ({s}); endpoint off", .{ mc.listen, @errorName(e) });
    };
    // p6-api: the Orchestration API. Never on without tokens it can check:
    // an unreadable or unsafe tokens file turns it off (logged), the same
    // fail-closed rule as the metrics token.
    var api_fd: i32 = -1;
    var api_spec: ?config_listen.ApiListen = null;
    // Registered before the listener cleanup below, so it runs after it.
    defer if (api_spec) |sp| switch (sp) {
        .unix => |path| ctx.gpa.free(path),
        .tcp => {},
    };
    var api_tokens: api.Tokens = .{};
    const ac = mods.cfg.api;
    if (ac.listen.len > 0) api_start: {
        const spec = switch (config_listen.parseApi(ac.listen)) {
            .ok => |sp| sp,
            else => {
                logLine(ctx.err, "api: api.listen '{s}' is not usable; API off", .{ac.listen});
                break :api_start;
            },
        };
        var diag: api.Diag = .{};
        api_tokens = api.loadFile(ctx.gpa, ac.tokens_file, &diag) catch |e| {
            logLine(ctx.err, "api: api.tokens_file {s}: {s} ({s}); API off", .{ ac.tokens_file, diag.text(), @errorName(e) });
            break :api_start;
        };
        if (api_tokens.list.len == 0) logLine(ctx.err, "api: {s} holds no tokens yet; every request gets 401 until it does (SIGHUP re-reads it)", .{ac.tokens_file});
        api_fd = api.listen(spec) catch |e| {
            logLine(ctx.err, "api: cannot listen on {s} ({s}); API off", .{ ac.listen, @errorName(e) });
            api_tokens.deinit(ctx.gpa);
            api_tokens = .{};
            break :api_start;
        };
        // The config arena is freed by a reload: keep our own copy of a
        // unix path for the cleanup at exit.
        api_spec = switch (spec) {
            .tcp => spec,
            .unix => |path| if (ctx.gpa.dupe(u8, path)) |own| .{ .unix = own } else |_| blk: {
                logLine(ctx.err, "api: out of memory copying {s}; the socket file is left at exit", .{path});
                break :blk null;
            },
        };
        logLine(ctx.err, "api: serving the v1 protocol over HTTP on {s} ({d} token(s) from {s})", .{ ac.listen, api_tokens.list.len, ac.tokens_file });
    }
    defer if (api_fd >= 0) {
        _ = linux.close(api_fd);
        if (api_spec) |sp| api.cleanup(sp);
    };
    var starts_warn: ?[]const u8 = null;
    const restarts = metrics.bumpRestarts(paths.data_dir, &starts_warn);
    if (starts_warn) |w| logLine(ctx.err, "metrics: {s}", .{w});
    var srv = try server.Server.init(ctx.gpa, mods.backend(), .{
        .metrics_fd = metrics_fd,
        .metrics_per_instance = mc.per_instance,
        .metrics_token = metrics_token,
        .metrics_host_totals_for_owners = mc.host_totals_for_owners,
        .api_fd = api_fd,
        .api_tokens = api_tokens,
        .api_tokens_file = ac.tokens_file,
        .api_max_conns = ac.max_connections,
        .restarts = restarts,
        .listen_fd = bound.listen_fd,
        .signal_fd = sfd,
        .policy = policy,
        .log = ctx.err,
        .socket_path = paths.socket,
        // Peers inside any instance cgroup are refused (sandbox -> socket).
        .cgroup_base = if (mods.tree) |t| t.base else null,
    });
    defer srv.deinit();
    logLine(ctx.err, "listening on {s} (mode {s}, rung {s}, pid {d}, socket {o}, nofile {d})", .{ paths.socket, @tagName(mode), if (mods.rung) |r| @tagName(r) else "unknown", linux.getpid(), sock_mode, nofile });
    notifyReady(ctx.env);
    if (ready_fd >= 0) {
        _ = linux.write(ready_fd, "1", 1);
        _ = linux.close(ready_fd);
        ready_fd = -1;
    }
    // d5-migrate: this start came up without migrating; the backups an
    // earlier migrating start kept have done their job.
    if (mods.migrate_prune) {
        var mf: store.migrate.Fail = .{};
        if (store.migrate.pruneBackups(a, ctx.io, mods.paths.data_dir, .{ .lock_held = true }, &mf)) |gone| {
            if (gone) logLine(ctx.err, "migrate: removed the migration backups ({s}/{s})", .{ mods.paths.data_dir, store.migrate.backup_dir });
        } else |e| logLine(ctx.err, "migrate: backups kept: {s} ({s})", .{ mf.msg, @errorName(e) });
    }
    try srv.run();
}

/// sd_notify READY=1 when started by systemd (Type=notify).
fn notifyReady(env: *const std.process.Environ.Map) void {
    const path = nonEmpty(env.get("NOTIFY_SOCKET")) orelse return;
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return;
    @memcpy(addr.path[0..path.len], path);
    if (path[0] == '@') addr.path[0] = 0; // abstract namespace
    const fd_r = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(fd_r) != .SUCCESS) return;
    const fd: i32 = @intCast(fd_r);
    defer _ = linux.close(fd);
    const msg = "READY=1";
    _ = linux.sendto(fd, msg, msg.len, 0, @ptrCast(&addr), @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len));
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

/// Fork into the background. Returns true in the parent once the child
/// reports (through a pipe) that it is listening; false in the child, which
/// carries on with `ready_fd` set to the pipe's write end.
fn daemonize(ctx: *Ctx, paths: modules.Paths, run_fd: i32, ready_fd: *i32) !bool {
    const logp = try std.fs.path.join(ctx.arena, &.{ paths.run_dir, log_file });
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    const r = linux.fork();
    if (linux.errno(r) != .SUCCESS) {
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
        return error.ForkFailed;
    }
    if (r == 0) {
        _ = linux.close(fds[0]);
        ready_fd.* = fds[1];
        _ = linux.setsid();
        // The log is opened relative to the pinned run dir fd (no path walk).
        const lf = rundir.openLog(run_fd, log_file) catch |e| {
            ctx.err.print("pelican daemon: log {s}: not a regular file we own ({s})\n", .{ logp, @errorName(e) }) catch {};
            return e;
        };
        const nul = linux.open("/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(nul) == .SUCCESS) _ = linux.dup2(@intCast(nul), 0);
        _ = linux.dup2(lf, 1);
        _ = linux.dup2(lf, 2);
        _ = linux.close(lf);
        return false;
    }
    _ = linux.close(fds[1]);
    defer _ = linux.close(fds[0]);
    const pid: i32 = @intCast(r);
    var pfd = [1]linux.pollfd{.{ .fd = fds[0], .events = linux.POLL.IN, .revents = 0 }};
    const deadline = loop.nowMs() + ready_timeout_ms;
    while (true) {
        const left = deadline - loop.nowMs();
        if (left <= 0) break;
        const pr = linux.poll(&pfd, 1, @intCast(left));
        if (linux.errno(pr) == .INTR) continue;
        if (linux.errno(pr) != .SUCCESS) break;
        if (pr == 0) break;
        var b: [1]u8 = undefined;
        const n = linux.read(fds[0], &b, 1);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) == .SUCCESS and n == 1) {
            ctx.out.print("pelican daemon started (pid {d}), socket {s}, log {s}\n", .{ pid, paths.socket, logp }) catch {};
            return true;
        }
        // EOF: the child exited (or closed the pipe) before listening.
        var status: u32 = 0;
        _ = linux.waitpid(pid, &status, 0);
        ctx.err.print("pelican daemon: exited during startup; see {s}\n", .{logp}) catch {};
        return error.StartupFailed;
    }
    // Not ready in time: kill the child (and its session) and reap it.
    _ = linux.kill(-pid, .KILL);
    _ = linux.kill(pid, .KILL);
    var status: u32 = 0;
    _ = linux.waitpid(pid, &status, 0);
    ctx.err.print("pelican daemon: did not come up within {d}s; killed it; see {s}\n", .{ @divTrunc(ready_timeout_ms, 1000), logp }) catch {};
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
    \\usage: pelican daemon [--foreground] [--config-dir D] [--data-dir D] [--run-dir D] [--cgroup-root P]
    \\       pelican daemon stop
    \\  Without --foreground, forks, waits for the socket, and returns.
    \\  --cgroup-root (root only): cgroup base, default /sys/fs/cgroup/pelican
    \\  (under systemd: the unit's delegated cgroup).
    \\  Env overrides: PELICAN_CONFIG_DIR PELICAN_DATA_DIR PELICAN_RUN_DIR
    \\
;

/// `pelican daemon [--foreground] [--config-dir DIR] [--data-dir DIR] [--run-dir DIR]`.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var opts: Options = .{ .foreground = false };
    if (args.len >= 1 and std.mem.eql(u8, args[0], "stop")) return client.cmd(ctx, .shutdown, args[1..]);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--foreground") or std.mem.eql(u8, arg, "-f")) {
            opts.foreground = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try ctx.out.writeAll(usage);
            return 0;
        } else if (std.mem.eql(u8, arg, "--cgroup-root")) {
            if (i + 1 >= args.len) {
                try ctx.err.print("pelican daemon: {s} needs a value\n{s}", .{ arg, usage });
                return 64;
            }
            i += 1;
            opts.cgroup_root = args[i];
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
    _ = @import("migrate_test.zig");
    _ = @import("storage.zig");
    _ = @import("park.zig");
    _ = @import("uidpool.zig");
    _ = @import("reload.zig");
    _ = @import("session.zig");
    _ = @import("proc.zig");
    _ = @import("profiles.zig");
    _ = @import("lifecycle.zig");
    _ = @import("gc.zig");
}
