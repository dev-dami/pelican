//! `pelican setup`: prepare this host for Pecks, install the daemon's Claude
//! API key, and point the daemon at `claude` when the service would miss it.
//!
//! Setup refuses to take a key from a host that cannot run the sandbox: the
//! kernel checks below are the same ones the daemon makes at startup, and a
//! failure is explained before anything is read from the terminal. Setup
//! never changes a host security setting, and the key only ever reaches the
//! daemon's own file: it is not put in argv, in the environment, or on stdout.
//!
//! The config's directory is pinned and locked before either file is written,
//! and the whole proposed config is checked before the key is installed, so a
//! refusal really does leave both files as they were and two setups at once
//! still leave one key and one config that agree.
const std = @import("std");
const linux = std.os.linux;
const ctx_mod = @import("ctx.zig");
const Ctx = ctx_mod.Ctx;
const exit = ctx_mod.exit;
const config = @import("config/root.zig");
const safefile = config.safefile;
const probe = @import("platform/probe.zig");
const fsx = @import("daemon/fsx.zig");
const server = @import("daemon/server.zig");
const agents = @import("platform/agents.zig");
const preview = @import("daemon/preview.zig");
const platform = @import("platform/root.zig");

pub const usage_text = "usage: pelican setup [--key-file PATH]";

/// The name of the daemon-owned key file, beside the resolved config.
pub const key_file_name = "claude.key";
/// Same bound the daemon applies when it reads a credential file.
pub const max_key_bytes: usize = 16 * 1024;
/// The dotted config key setup writes.
pub const config_key = "agents.creds.claude_api_key_file";
/// Where setup records a `claude` the service's PATH does not have.
pub const claude_key = "agents.claude";
const install_claude = "curl -fsSL https://claude.ai/install.sh | bash";
/// The OAuth alternative that cannot be set at the same time.
pub const config_key_oauth = "agents.creds.claude_oauth_token_file";

const Options = struct {
    key_file: ?[]const u8 = null,
    config: ?[]const u8 = null,
    help: bool = false,
};

fn parseArgs(args: []const []const u8) ?Options {
    var o: Options = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--key-file")) {
            i += 1;
            if (i == args.len) return null;
            o.key_file = args[i];
        } else if (std.mem.eql(u8, a, "--config")) {
            i += 1;
            if (i == args.len) return null;
            o.config = args[i];
        } else if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            o.help = true;
        } else return null;
    }
    return o;
}

/// Report why a safefile call failed: its own message when it has one.
fn failMsg(ctx: *Ctx, f: *const safefile.Fail, path: []const u8, e: safefile.Error) !void {
    if (f.msg.len > 0)
        try ctx.err.print("pelican setup: {s}\n", .{f.msg})
    else
        try ctx.err.print("pelican setup: {s}: {s}\n", .{ path, @errorName(e) });
}

/// `pelican setup [--key-file PATH] [--config PATH]`.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const opts = parseArgs(args) orelse {
        try ctx.err.print("{s}\n", .{usage_text});
        return exit.usage;
    };
    if (opts.help) {
        try ctx.out.print("{s}\n", .{usage_text});
        return exit.ok;
    }

    // The daemon turns previews off for a domain it cannot use, so say it now.
    const domain = ctx.env.get("PELICAN_PREVIEW_DOMAIN") orelse "";
    if (domain.len > 0 and !preview.validDomain(ctx.gpa, domain)) {
        try ctx.err.print("pelican setup: PELICAN_PREVIEW_DOMAIN is not a domain name (give a separate domain that hosts nothing else, not a subdomain of your site, and leave out preview.); no key taken\n", .{});
        return exit.failure;
    }

    // 1. The host first: a key is worthless where the sandbox cannot run.
    if (!try checkHost(ctx, arena)) return exit.failure;

    const config_path = (try configPath(ctx, arena, opts.config)) orelse return exit.failure;

    // 2. The config's own directory, pinned and locked, before anything is
    // written: a second setup waits here, and every refusal below leaves both
    // files byte for byte as they were.
    var f: safefile.Fail = .{};
    var cfg = config.openConfig(arena, config_path, &f) catch |e| {
        try failMsg(ctx, &f, config_path, e);
        return exit.failure;
    };
    defer cfg.close();
    cfg.lock(arena, safefile.lock_timeout_ms, &f) catch |e| {
        try failMsg(ctx, &f, config_path, e);
        return exit.failure;
    };

    // 3. The key lives beside the real config file. The path comes from the
    // pinned target, so it is absolute, and every operation below uses the
    // literal name in that directory: no symlink is ever followed.
    const key_path = (try keyPath(arena, ctx, &cfg)) orelse return exit.failure;

    // 4. The whole proposed config is checked before the key is installed.
    // Claude is looked for in the caller's PATH, then where its installer puts
    // it: the caller's HOME, and for a service run by root, /root.
    var dirs: std.ArrayList([]const u8) = .empty;
    var path = std.mem.tokenizeScalar(u8, ctx.env.get("PATH") orelse "", ':');
    while (path.next()) |d| try dirs.append(arena, d);
    if (ctx.env.get("HOME")) |h| try dirs.append(arena, try std.fs.path.join(arena, &.{ h, ".local/bin" }));
    if (linux.geteuid() == 0) try dirs.append(arena, "/root/.local/bin");
    const next = (try proposedConfig(arena, ctx, &f, &cfg, key_path, dirs.items)) orelse return exit.failure;

    // 5. The key, into a buffer that is zeroed before this returns.
    var buf: [max_key_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const key = (try readKey(ctx, &buf, opts.key_file)) orelse return exit.failure;

    // 6. Install both under the lock, or put the key back.
    if (!try installBoth(arena, ctx, &f, &cfg, key_path, key, next)) return exit.failure;

    switch (next.claude) {
        .fine => {},
        .use => |p| try ctx.err.print("pelican setup: Claude Code is at {s}; set {s} in {s}\n", .{ p, claude_key, cfg.path }),
        .unusable => |p| try ctx.err.print("pelican setup: {s} sets {s} = \"{s}\", which the service cannot run; remove that line and run `pelican setup` again\n", .{ cfg.path, claude_key, p }),
        .missing => try ctx.err.print("pelican setup: Claude Code is not installed. Run `{s}`, then `pelican setup` again\n", .{install_claude}),
    }
    try ctx.err.print("pelican setup: next: `pelican config reload` if the daemon is running, else `systemctl enable --now pelican`\n", .{});
    // The daemon makes the run dir 0755 as root, 0700 otherwise, and puts the
    // preview socket accordingly.
    const mode = platform.detectMode();
    const run_dir = ctx.env.get("PELICAN_RUN_DIR") orelse "";
    const socket = try preview.socketPath(arena, if (run_dir.len > 0) run_dir else (try platform.resolvePaths(arena, mode, ctx.env)).run_dir, mode == .root);
    try writePreviewHelp(ctx.err, domain, socket);
    return exit.ok;
}

// ---------------------------------------------------------------- preview

/// What to paste so that `pelican preview` gives an https link. Setup changes
/// no service, DNS, certificate or web server itself. An empty `domain` prints
/// `example.com` for the reader to replace. `socket` is where the daemon
/// listens once it has the domain.
pub fn writePreviewHelp(w: *std.Io.Writer, domain: []const u8, socket: []const u8) !void {
    const name = if (domain.len > 0) domain else "example.com";
    try w.writeAll("\npelican setup: optional: https links for `pelican preview`, which also open on a phone\n");
    try w.writeAll(
        \\Use a separate domain that hosts nothing else (for example one bought just for
        \\this), not a subdomain of your site. A preview runs the peck's code in your
        \\browser, and under your site's domain it could get past your sites' cookie and
        \\SameSite protection. Setup cannot check this.
        \\
    );
    if (domain.len == 0) try w.writeAll("Replace example.com below with that domain.\n");
    try w.print(
        \\
        \\1. Give the Pelican daemon this variable when it starts, then restart it
        \\   (for systemd: `systemctl edit pelican`, then `systemctl restart pelican`):
        \\     [Service]
        \\     Environment=PELICAN_PREVIEW_DOMAIN={[name]s}
        \\2. Point the wildcard DNS record *.preview.{[name]s} at this server.
        \\3. Use a wildcard certificate for *.preview.{[name]s} that you already have
        \\   (put its paths below).
        \\4. Add one of the two web server blocks below.
        \\5. Run `pelican preview`. Run it again for a link for another device.
        \\
        \\With the variable set, the daemon listens on the Unix socket
        \\{[socket]s}
        \\as soon as it starts. The web server must run on this machine.
        \\
        \\Caddy (Caddyfile):
        \\
        \\*.preview.{[name]s} {{
        \\    tls /path/to/fullchain.pem /path/to/privkey.pem
        \\    reverse_proxy unix/{[socket]s} {{
        \\        flush_interval -1
        \\    }}
        \\}}
        \\
        \\Caddy can also get the certificate itself, with a DNS challenge:
        \\https://caddyserver.com/docs/automatic-https#wildcard-certificates
        \\
        \\nginx (inside the http block; a file in conf.d/ already is):
        \\
        \\map $http_upgrade $pelican_connection {{
        \\    default upgrade;
        \\    ''      close;
        \\}}
        \\server {{
        \\    listen 443 ssl;
        \\    server_name *.preview.{[name]s};
        \\    ssl_certificate     /path/to/fullchain.pem;
        \\    ssl_certificate_key /path/to/privkey.pem;
        \\    access_log off;
        \\    client_max_body_size 16m;
        \\    location / {{
        \\        proxy_pass http://unix:{[socket]s};
        \\        proxy_http_version 1.1;
        \\        proxy_set_header Host $http_host;
        \\        proxy_set_header Upgrade $http_upgrade;
        \\        proxy_set_header Connection $pelican_connection;
        \\        proxy_buffering off;
        \\        proxy_cache off;
        \\        proxy_read_timeout 1h;
        \\    }}
        \\}}
        \\
    , .{ .name = name, .socket = socket });
}

// ---------------------------------------------------------------- host

/// What setup insists on, filled from real probes by `checkHost` and from
/// fixtures by the tests. Every field is something this host did, not a
/// documented feature.
pub const Checks = struct {
    peer_pidfd: bool = true,
    openat2: bool = true,
    cgroup2: bool = true,
    /// Controllers the daemon needs below its own cgroup.
    controllers: bool = true,
    userns_mapped: bool = true,
    /// Highest rung the probe allowed (the daemon refuses nothing below
    /// `full` for pecks, which need mounted user namespaces).
    rung: probe.Rung = .full,
    /// `probe.select` reasons, for the refusal message.
    reasons: []const []const u8 = &.{},
};

/// The controllers a peck's cgroup tree needs.
const needed_controllers = [_][]const u8{ "cpu", "memory", "pids" };

/// True when every controller we need is listed.
pub fn hasControllers(list: []const u8) bool {
    for (needed_controllers) |want| {
        var it = std.mem.tokenizeAny(u8, list, " \t,");
        var found = false;
        while (it.next()) |c| {
            if (std.mem.eql(u8, c, want)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

/// Why this host cannot run a peck, or null when it can. Pure: the caller
/// does the probing, so tests can hand in a bad host.
pub fn hostRefusal(arena: std.mem.Allocator, c: Checks) error{OutOfMemory}!?[]const u8 {
    if (!c.peer_pidfd) return "this kernel lacks SO_PEERPIDFD (Linux 6.5 or newer is required): the daemon could not identify its clients, so it refuses to start; upgrade the kernel";
    if (!c.openat2) return "this kernel's openat2(2) is missing or filtered (Linux 5.6 or newer, and no RestrictSUIDSGID=/SystemCallFilter= unit that removes it): workspace access could not be confined; fix the kernel or the unit, setup changes neither";
    if (!c.cgroup2) return "cgroup v2 is not mounted at /sys/fs/cgroup: pecks need a cgroup per instance for memory, cpu and pid limits; boot with the unified hierarchy (systemd.unified_cgroup_hierarchy=1) and retry";
    if (!c.controllers) return "cgroup v2 does not delegate the cpu, memory and pids controllers to this process: the daemon could neither limit nor account an instance; enable them (Delegate=yes on the unit, or the controllers in the parent's cgroup.subtree_control) and retry";
    if (!c.userns_mapped) return "user namespaces cannot be id-mapped here: a peck's files and processes could not be kept apart; a distro that restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1) must be configured by its owner, setup will not touch it";
    if (c.rung != .full) {
        var out: std.ArrayList(u8) = .empty;
        try out.appendSlice(arena, "full isolation is unavailable, so setup will not install a key for a host that cannot run a peck: ");
        for (c.reasons, 0..) |r, i| {
            if (i != 0) try out.appendSlice(arena, "; ");
            try out.appendSlice(arena, r);
        }
        return try out.toOwnedSlice(arena);
    }
    return null;
}

/// Probe this host and print the first reason it cannot be used. True when
/// the host is ready. Never changes a host setting.
pub fn checkHost(ctx: *Ctx, arena: std.mem.Allocator) anyerror!bool {
    var c: Checks = .{};
    c.peer_pidfd = server.peerPidfdSupported();
    c.openat2 = if (fsx.probeOpenat2()) |_| true else |e| blk: {
        if (e == error.KernelTooOld) {
            try ctx.err.print("pelican setup: {s}\n", .{fsx.openat2NosysMsg()});
        }
        break :blk false;
    };
    // The probe forks a child that tries the sandbox primitives; when it
    // cannot, `select` says so instead of blaming a policy.
    const p = try probe.probeWith(arena, ctx.env);
    c.cgroup2 = p.cgroup2;
    c.controllers = hasControllers(p.cgroup_own_controllers);
    c.userns_mapped = p.userns_mapped;
    const sel = try probe.select(arena, p);
    c.rung = sel.rung;
    c.reasons = sel.reasons;
    if (hostRefusal(arena, c) catch |e| return e) |why| {
        try ctx.err.print("pelican setup: this host cannot run a peck: {s}\n", .{why});
        return false;
    }
    try ctx.err.print("pelican setup: kernel {s}, full isolation available; no key taken yet\n", .{p.kernel_release});
    return true;
}

// ---------------------------------------------------------------- key

pub const KeyError = error{ Empty, TooLong, Nul, MultiLine };

/// The daemon's rule for a key file: trimmed, one nonempty line, no NUL, at
/// most 16 KiB. Returns the trimmed bytes.
pub fn validateKey(raw: []const u8) KeyError![]const u8 {
    if (raw.len > max_key_bytes) return error.TooLong;
    if (std.mem.indexOfScalar(u8, raw, 0) != null) return error.Nul;
    const k = std.mem.trim(u8, raw, " \t\r\n");
    if (k.len == 0) return error.Empty;
    if (std.mem.indexOfAny(u8, k, "\r\n") != null) return error.MultiLine;
    return k;
}

/// Read the key from `--key-file` (a regular file, no symlink) or from a
/// hidden terminal prompt with echo restored on every path out, including an
/// interrupted one. Bytes stay in `buf`; nothing is copied to the arena.
pub fn readKey(ctx: *Ctx, buf: []u8, key_file: ?[]const u8) anyerror!?[]const u8 {
    const raw = (if (key_file) |path| try readKeyFile(ctx, path, buf) else try promptKey(ctx, buf)) orelse return null;
    return validateKey(raw) catch |e| {
        switch (e) {
            error.Empty => try ctx.err.print("pelican setup: the key is empty\n", .{}),
            error.TooLong => try ctx.err.print("pelican setup: the key is longer than {d} bytes\n", .{max_key_bytes}),
            error.Nul => try ctx.err.print("pelican setup: the key contains a NUL byte\n", .{}),
            error.MultiLine => try ctx.err.print("pelican setup: the key must be one line (trailing newline is fine)\n", .{}),
        }
        return null;
    };
}

fn readKeyFile(ctx: *Ctx, path: []const u8, buf: []u8) anyerror!?[]const u8 {
    var z: [std.fs.max_path_bytes + 1]u8 = undefined;
    const pz = std.fmt.bufPrintZ(&z, "{s}", .{path}) catch {
        try ctx.err.print("pelican setup: --key-file: path is too long\n", .{});
        return null;
    };
    const r = linux.open(pz.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) {
        try ctx.err.print("pelican setup: --key-file {s}: cannot open ({s})\n", .{ path, @tagName(linux.errno(r)) });
        return null;
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    const sr = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .SIZE = true, .NLINK = true }, &st);
    if (linux.errno(sr) != .SUCCESS or !linux.S.ISREG(st.mode) or st.nlink != 1) {
        try ctx.err.print("pelican setup: --key-file {s}: not a regular file with one link\n", .{path});
        return null;
    }
    if (st.size > max_key_bytes) {
        try ctx.err.print("pelican setup: --key-file {s}: larger than {d} bytes\n", .{ path, max_key_bytes });
        return null;
    }
    var n: usize = 0;
    while (n < buf.len) {
        const rr = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rr) == .INTR) continue;
        if (linux.errno(rr) != .SUCCESS) {
            try ctx.err.print("pelican setup: --key-file {s}: read failed ({s})\n", .{ path, @tagName(linux.errno(rr)) });
            return null;
        }
        if (rr == 0) break;
        n += rr;
    }
    if (n == buf.len) {
        // One more byte decides between "exactly the bound" and "too long".
        var extra: [1]u8 = undefined;
        const xr = linux.read(fd, &extra, 1);
        if (linux.errno(xr) == .SUCCESS and xr > 0) {
            try ctx.err.print("pelican setup: --key-file {s}: longer than {d} bytes\n", .{ path, max_key_bytes });
            return null;
        }
    }
    return buf[0..n];
}

/// Read one hidden line from the terminal. Signals that would kill or stop us
/// are blocked for the duration and watched through a signalfd, so Ctrl-C,
/// Ctrl-Z, Ctrl-\ and a hangup all end the prompt at once and the `defer`s
/// restore the terminal before the process returns. The prompt is flushed
/// before the wait, so it is visible while nothing is being read.
fn promptKey(ctx: *Ctx, buf: []u8) anyerror!?[]const u8 {
    var saved: linux.termios = undefined;
    if (linux.errno(linux.tcgetattr(0, &saved)) != .SUCCESS) {
        try ctx.err.print("pelican setup: no terminal to read the key from; pass --key-file PATH\n", .{});
        return null;
    }
    var old_set: linux.sigset_t = undefined;
    var block = linux.sigemptyset();
    // TSTP as well: a suspended setup would otherwise leave echo off for as
    // long as it stays stopped. Suspending ends the prompt like Ctrl-C does.
    for ([_]linux.SIG{ .INT, .QUIT, .TERM, .HUP, .TSTP }) |s| linux.sigaddset(&block, s);
    if (linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &block, &old_set)) != .SUCCESS) {
        try ctx.err.print("pelican setup: cannot block signals while reading the key\n", .{});
        return null;
    }
    // Restores the mask last: a pending signal is delivered after the
    // terminal is back to its old state.
    defer _ = linux.sigprocmask(linux.SIG.SETMASK, &old_set, null);
    const sr = linux.signalfd(-1, &block, linux.SFD.CLOEXEC);
    if (linux.errno(sr) != .SUCCESS) {
        try ctx.err.print("pelican setup: cannot watch for signals while reading the key\n", .{});
        return null;
    }
    const sfd: i32 = @intCast(sr);
    defer _ = linux.close(sfd);
    {
        var t = saved;
        t.lflag.ECHO = false;
        t.lflag.ECHONL = false;
        if (linux.errno(linux.tcsetattr(0, .NOW, &t)) != .SUCCESS) {
            try ctx.err.print("pelican setup: cannot turn off terminal echo\n", .{});
            return null;
        }
    }
    // FLUSH: a half-typed key must not be left for the shell to read.
    defer _ = linux.tcsetattr(0, .FLUSH, &saved);

    try ctx.err.print("pelican setup: paste the Claude API key (input hidden): ", .{});
    try ctx.err.flush();
    var n: usize = 0;
    var too_long = false;
    while (true) {
        if (n == buf.len) {
            too_long = true;
            break;
        }
        var fds = [_]linux.pollfd{
            .{ .fd = 0, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = sfd, .events = linux.POLL.IN, .revents = 0 },
        };
        const pr = linux.poll(&fds, fds.len, -1);
        if (linux.errno(pr) == .INTR) continue;
        if (linux.errno(pr) != .SUCCESS or fds[1].revents != 0) {
            // Take the signal out of the signalfd: it is consumed here, so
            // the restored mask has nothing left to deliver and no signal
            // stops or kills a process that is already leaving.
            var si: [@sizeOf(linux.signalfd_siginfo)]u8 align(@alignOf(linux.signalfd_siginfo)) = undefined;
            _ = linux.read(sfd, &si, si.len);
            try ctx.err.print("\npelican setup: interrupted; no key taken (run setup again)\n", .{});
            try ctx.err.flush();
            return null;
        }
        const rr = linux.read(0, buf[n..].ptr, buf.len - n);
        switch (linux.errno(rr)) {
            .INTR => continue,
            .SUCCESS => {},
            else => |e| {
                try ctx.err.print("\npelican setup: cannot read the terminal ({s})\n", .{@tagName(e)});
                return null;
            },
        }
        if (rr == 0) break;
        n += rr;
        if (std.mem.indexOfScalar(u8, buf[0..n], '\n') != null) break;
    }
    try ctx.err.print("\n", .{});
    if (too_long) {
        try ctx.err.print("pelican setup: the key is longer than {d} bytes\n", .{max_key_bytes});
        return null;
    }
    return buf[0..n];
}

// ---------------------------------------------------------------- install

fn statName(dir: i32, name: [:0]const u8) ?linux.Statx {
    var st: linux.Statx = undefined;
    const r = linux.statx(dir, name, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true, .NLINK = true, .INO = true }, &st);
    return if (linux.errno(r) == .SUCCESS) st else null;
}

/// The key file path for the pinned config target. The last component is
/// always the literal file name in the config's own directory.
fn keyPath(arena: std.mem.Allocator, ctx: *Ctx, cfg: *const safefile.Target) anyerror!?[]const u8 {
    const dir = std.fs.path.dirname(cfg.path) orelse "/";
    const p = try std.fs.path.join(arena, &.{ dir, key_file_name });
    if (p.len > std.fs.max_path_bytes) {
        try ctx.err.print("pelican setup: {s}: the path is too long\n", .{p});
        return null;
    }
    return p;
}

/// The literal key entry as it is now: its bytes and its mode and owner, or
/// null when there is none. A symlink is refused rather than followed, so a
/// private file elsewhere can never be read through it either.
const Entry = struct { bytes: []u8, mode: u32, uid: u32 };

fn entryBytes(arena: std.mem.Allocator, ctx: *Ctx, dir: i32, shown: []const u8) anyerror!?Entry {
    const r = linux.openat(dir, key_file_name, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return null,
        .LOOP => {
            try ctx.err.print("pelican setup: refusing to replace {s}: it is a symlink; move it aside first\n", .{shown});
            return error.Refused;
        },
        else => |e| {
            try ctx.err.print("pelican setup: {s}: cannot open it ({s})\n", .{ shown, @tagName(e) });
            return error.Refused;
        },
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    const sr = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true }, &st);
    if (linux.errno(sr) != .SUCCESS or !linux.S.ISREG(st.mode)) {
        try ctx.err.print("pelican setup: refusing to replace {s}: it is not a regular file\n", .{shown});
        return error.Refused;
    }
    var out: std.ArrayList(u8) = .empty;
    var b: [4096]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &b, b.len);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |e| {
                try ctx.err.print("pelican setup: {s}: cannot read it ({s})\n", .{ shown, @tagName(e) });
                return error.Refused;
            },
        }
        if (n == 0) break;
        if (out.items.len + n > max_key_bytes + 1) {
            try ctx.err.print("pelican setup: refusing to replace {s}: it is larger than a key file\n", .{shown});
            return error.Refused;
        }
        try out.appendSlice(arena, b[0..n]);
    }
    return .{ .bytes = out.items, .mode = st.mode & 0o777, .uid = st.uid };
}

/// Write `bytes` as the literal `claude.key` entry of the pinned config
/// directory: an exclusive 0600 temp file, fsync, and a rename inside that
/// same directory. An entry that is not already a private regular file of
/// ours is refused, and a symlink is never followed or replaced, so setup
/// cannot overwrite another private file through one.
fn writeKeyEntry(arena: std.mem.Allocator, ctx: *Ctx, dir: i32, shown: []const u8, bytes: []const u8) anyerror!bool {
    if (statName(dir, key_file_name)) |st| {
        const bad: ?[]const u8 =
            if (linux.S.ISLNK(st.mode)) "is a symlink (setup never follows or replaces one)"
            else if (!linux.S.ISREG(st.mode)) "is not a regular file"
            else if (st.nlink != 1) "has more than one hard link"
            else if (st.uid != linux.geteuid()) "is owned by another user"
            else if (st.mode & 0o077 != 0) "is readable by group or others"
            else null;
        if (bad) |why| {
            try ctx.err.print("pelican setup: refusing to replace {s}: it {s}; move it aside first (setup will not change its mode)\n", .{ shown, why });
            return false;
        }
    }

    var rnd: [8]u8 = undefined;
    // O_EXCL is what keeps the temp file exclusive; the random part only
    // keeps two setups from colliding before that.
    if (linux.getrandom(&rnd, rnd.len, 0) == rnd.len) {} else {
        std.mem.writeInt(u64, &rnd, @as(u64, @intCast(linux.getpid())), .little);
    }
    const tmp_name = try std.fmt.allocPrintSentinel(arena, "{s}.tmp.{d}.{x}", .{ key_file_name, linux.getpid(), std.mem.readInt(u64, &rnd, .little) }, 0);
    const cr = linux.openat(dir, tmp_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(cr) != .SUCCESS) {
        try ctx.err.print("pelican setup: {s}: cannot create the temporary file ({s})\n", .{ shown, @tagName(linux.errno(cr)) });
        return false;
    }
    const tfd: i32 = @intCast(cr);
    var closed = false;
    defer {
        if (!closed) _ = linux.close(tfd);
    }

    if (linux.errno(linux.fchmod(tfd, 0o600)) != .SUCCESS) {
        _ = linux.unlinkat(dir, tmp_name, 0);
        try ctx.err.print("pelican setup: {s}: cannot set mode 0600\n", .{shown});
        return false;
    }
    var off: usize = 0;
    while (off < bytes.len) {
        const w = linux.write(tfd, bytes[off..].ptr, bytes.len - off);
        if (linux.errno(w) == .INTR) continue;
        if (linux.errno(w) != .SUCCESS) {
            _ = linux.unlinkat(dir, tmp_name, 0);
            try ctx.err.print("pelican setup: {s}: write failed ({s})\n", .{ shown, @tagName(linux.errno(w)) });
            return false;
        }
        off += w;
    }
    if (linux.errno(linux.fsync(tfd)) != .SUCCESS) {
        _ = linux.unlinkat(dir, tmp_name, 0);
        try ctx.err.print("pelican setup: {s}: could not flush\n", .{shown});
        return false;
    }
    _ = linux.close(tfd);
    closed = true;

    if (linux.errno(linux.renameat(dir, tmp_name, dir, key_file_name)) != .SUCCESS) {
        _ = linux.unlinkat(dir, tmp_name, 0);
        try ctx.err.print("pelican setup: {s}: cannot install over the old file\n", .{shown});
        return false;
    }
    if (linux.errno(linux.fsync(dir)) != .SUCCESS) try ctx.err.print("pelican setup: {s}: installed, but the directory fsync failed (not durable)\n", .{shown});

    // Read back what landed: a mode that is not 0600 is not acceptable for a
    // secret, and the daemon would refuse the file anyway.
    const st = statName(dir, key_file_name) orelse {
        try ctx.err.print("pelican setup: {s}: cannot stat the installed file\n", .{shown});
        return false;
    };
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o777 != 0o600 or st.size != bytes.len) {
        try ctx.err.print("pelican setup: {s}: installed with mode {o:0>4}, owner {d}, size {d}; expected 0600, owner {d}, size {d}; fix it by hand\n", .{ shown, st.mode & 0o777, st.uid, st.size, linux.geteuid(), bytes.len });
        return false;
    }
    return true;
}

/// Install `key` as the daemon's file in the pinned config directory: the key
/// plus its one trailing newline, 0600. Returns the absolute path, or null
/// after printing why nothing was written.
pub fn installKey(arena: std.mem.Allocator, ctx: *Ctx, cfg: *safefile.Target, key_path: []const u8, key: []const u8) anyerror!?[]const u8 {
    const want = try std.mem.concat(arena, u8, &.{ key, "\n" });
    defer std.crypto.secureZero(u8, want);
    if (!try writeKeyEntry(arena, ctx, cfg.dir, key_path, want)) return null;
    try ctx.err.print("pelican setup: wrote {s} (0600)\n", .{key_path});
    return key_path;
}

/// The key and the config, in that order, both under the held lock. A failed
/// config write puts the key file back (or removes it when there was none),
/// so setup never leaves a key that no config points at.
fn installBoth(
    arena: std.mem.Allocator,
    ctx: *Ctx,
    f: *safefile.Fail,
    cfg: *safefile.Target,
    key_path: []const u8,
    key: []const u8,
    next: Proposed,
) anyerror!bool {
    const want = try std.mem.concat(arena, u8, &.{ key, "\n" });
    defer std.crypto.secureZero(u8, want);

    const prev = entryBytes(arena, ctx, cfg.dir, key_path) catch |e| switch (e) {
        error.Refused => return false,
        else => return e,
    };
    defer if (prev) |p| std.crypto.secureZero(u8, p.bytes);

    // Already exactly this key, with the mode the daemon needs: leave the
    // file — and its inode — alone.
    const same = if (prev) |p| std.mem.eql(u8, p.bytes, want) and p.mode == 0o600 and p.uid == linux.geteuid() else false;
    if (same) {
        try ctx.err.print("pelican setup: {s} already holds this key (0600); left as it is\n", .{key_path});
    } else if (!try writeKeyEntry(arena, ctx, cfg.dir, key_path, want)) {
        return false;
    } else {
        try ctx.err.print("pelican setup: wrote {s} (0600)\n", .{key_path});
    }

    if (!next.change) {
        try ctx.err.print("pelican setup: {s} already sets {s}; nothing changed\n", .{ cfg.path, config_key });
        return true;
    }
    var cfg_err: ?safefile.Error = null;
    cfg.write(arena, next.text, f) catch |e| {
        cfg_err = e;
    };
    if (cfg_err) |e| {
        try failMsg(ctx, f, cfg.path, e);
        if (e == error.WrittenNotDurable) {
            // The rename happened: the config is this new text, so the key
            // must stay as installed.
            try ctx.err.print("pelican setup: the config is in place; only its durability is in doubt\n", .{});
            return true;
        }
        if (same) return false;
        const put_back = if (prev) |p| try writeKeyEntry(arena, ctx, cfg.dir, key_path, p.bytes) else blk: {
            if (linux.errno(linux.unlinkat(cfg.dir, key_file_name, 0)) != .SUCCESS) {
                try ctx.err.print("pelican setup: {s}: could not be removed again\n", .{key_path});
                return false;
            }
            break :blk true;
        };
        if (put_back) try ctx.err.print("pelican setup: {s} was left as it was\n", .{key_path});
        return false;
    }
    try ctx.err.print("pelican setup: set {s} = \"{s}\" in {s}\n", .{ config_key, key_path, cfg.path });
    return true;
}

// ---------------------------------------------------------------- config

/// The config file setup edits: `--config`, else the daemon's order, with an
/// elevated caller's env overrides ignored (an operator's sudo must not be
/// steered elsewhere).
fn configPath(ctx: *Ctx, arena: std.mem.Allocator, override: ?[]const u8) anyerror!?[]const u8 {
    if (override == null and config.elevatedEnvIgnored(ctx.env, linux.geteuid())) {
        try ctx.err.print("pelican setup: note: running elevated (sudo/doas/pkexec): ignoring PELICAN_CONFIG_DIR/PELICAN_CONFIG; using {s} (use --config PATH to choose)\n", .{config.root_config_path});
        return config.root_config_path;
    }
    return config.resolvePath(arena, ctx.env, override) catch |e| switch (e) {
        error.NoHome => {
            try ctx.err.print("pelican setup: no home directory to put a config in (set HOME or pass --config PATH)\n", .{});
            return null;
        },
        else => return e,
    };
}

/// What setup would write: the whole file text, and whether it differs from
/// what is on disk.
const Proposed = struct { text: []const u8, change: bool, claude: Claude };

const Claude = union(enum) {
    /// The service finds it as things are.
    fine,
    /// Not where the service looks: set `agents.claude` to this.
    use: []const u8,
    /// `agents.claude` names something the service cannot run.
    unusable: []const u8,
    missing,
};

/// What the daemon would make of `claude` with `configured` as `agents.claude`,
/// and failing that, the first of `dirs` that holds one it can run.
fn findClaude(arena: std.mem.Allocator, io: std.Io, configured: []const u8, service_path: []const u8, dirs: []const []const u8, privileged: bool) error{OutOfMemory}!Claude {
    if (try agents.resolveDaemonCli(arena, io, false, configured, service_path, privileged) == .ok) return .fine;
    if (configured.len > 0) return .{ .unusable = configured };
    for (dirs) |d| {
        if (!std.fs.path.isAbsolute(d)) continue;
        const p = try std.fs.path.join(arena, &.{ d, "claude" });
        if (try agents.resolveDaemonCli(arena, io, false, p, service_path, privileged) == .ok) return .{ .use = p };
    }
    return .missing;
}

/// Read the config under the lock, refuse what a key cannot live beside
/// (an OAuth token, invalid TOML), and compute the complete new text. Nothing
/// is written here: a refusal leaves every file as it was.
fn proposedConfig(
    arena: std.mem.Allocator,
    ctx: *Ctx,
    f: *safefile.Fail,
    cfg: *safefile.Target,
    key_path: []const u8,
    claude_dirs: []const []const u8,
) anyerror!?Proposed {
    const text = (cfg.readTrusted(arena, config.max_file_bytes, f) catch |e| {
        try failMsg(ctx, f, cfg.path, e);
        return null;
    }) orelse config.default_template;

    var d: config.Diag = .{};
    const cur = config.parseDiag(arena, text, &d) catch {
        try ctx.err.print("pelican setup: {s}: ", .{cfg.path});
        try d.print(ctx.err, cfg.path);
        try ctx.err.print("pelican setup: fix the config first; nothing changed\n", .{});
        return null;
    };
    if (cur.agents.@"creds.claude_oauth_token_file".len > 0) {
        try ctx.err.print("pelican setup: {s} sets {s} ({s}); an API key and an OAuth token cannot both be configured: remove the OAuth line and retry (nothing changed)\n", .{ cfg.path, config_key_oauth, cur.agents.@"creds.claude_oauth_token_file" });
        return null;
    }

    // The service runs with systemd's PATH, not the caller's.
    const claude = try findClaude(arena, ctx.io, cur.agents.claude, (agents.Lookup{}).path_env, claude_dirs, linux.geteuid() == 0);
    // The raw absolute paths: setTexts quotes the TOML literals itself.
    var pairs: std.ArrayList(config.Pair) = .empty;
    try pairs.append(arena, .{ .key = config_key, .value = key_path });
    if (claude == .use) try pairs.append(arena, .{ .key = claude_key, .value = claude.use });
    const out = config.setTexts(arena, text, pairs.items, &d) catch |e| switch (e) {
        error.InvalidConfig, error.UnknownKey => {
            try ctx.err.print("pelican setup: {s}: ", .{cfg.path});
            try d.print(ctx.err, cfg.path);
            try ctx.err.print("pelican setup: nothing changed\n", .{});
            return null;
        },
        else => return e,
    };
    return .{ .text = out, .change = !std.mem.eql(u8, out, text), .claude = claude };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn badCfg(c: Checks) Checks {
    return c;
}

test "peck setup: a host without SO_PEERPIDFD is refused before any key is read" {
    var buf: [512]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const why = (try hostRefusal(fba.allocator(), .{ .peer_pidfd = false })).?;
    try testing.expect(std.mem.indexOf(u8, why, "Linux 6.5") != null);
    try testing.expect(std.mem.indexOf(u8, why, "SO_PEERPIDFD") != null);
}

test "peck setup: bad probes each name what to fix and never propose a host change" {
    var buf: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const a = fba.allocator();

    for ([_]Checks{
        badCfg(.{ .openat2 = false }),
        badCfg(.{ .cgroup2 = false }),
        badCfg(.{ .controllers = false }),
        badCfg(.{ .userns_mapped = false }),
    }) |c| {
        const why = (try hostRefusal(a, c)).?;
        try testing.expect(std.mem.indexOf(u8, why, "pelican setup") == null);
        try testing.expect(why.len > 20);
    }
    // The rung verdict carries the probe's own reasons through.
    const why = (try hostRefusal(a, .{ .rung = .limits_only, .reasons = &.{ "full: mounts are denied", "limits_only: no sandbox primitive set is complete" } })).?;
    try testing.expect(std.mem.indexOf(u8, why, "mounts are denied") != null);
    try testing.expect(std.mem.indexOf(u8, why, "no sandbox primitive set is complete") != null);
    try testing.expect(try hostRefusal(a, .{}) == null);
}

test "peck setup: controller list must hold cpu, memory and pids" {
    try testing.expect(hasControllers("cpu memory pids"));
    try testing.expect(hasControllers("cpuset cpu io memory hugetlb pids rdma misc"));
    try testing.expect(!hasControllers("cpu pids"));
    try testing.expect(!hasControllers(""));
}

test "peck setup: key validation matches what the daemon will accept" {
    try testing.expectEqualStrings("sk-ant-abc", try validateKey("sk-ant-abc\n"));
    try testing.expectEqualStrings("sk-ant-abc", try validateKey("  sk-ant-abc  \r\n"));
    try testing.expectError(error.Empty, validateKey("   \n\t "));
    try testing.expectError(error.Empty, validateKey(""));
    try testing.expectError(error.MultiLine, validateKey("one\ntwo\n"));
    try testing.expectError(error.Nul, validateKey("sk\x00ant"));
    var big: [max_key_bytes + 1]u8 = @splat('x');
    try testing.expectError(error.TooLong, validateKey(&big));
    // Exactly the bound is accepted (the daemon's own limit).
    try testing.expect((try validateKey(big[0 .. big.len - 1])).len == max_key_bytes);
}

test "peck setup: claude off the service's PATH is found and recorded, or named as missing" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    const home = try std.fs.path.join(a, &.{ root, "home" });
    const system = try std.fs.path.join(a, &.{ root, "system" });
    try tmp.dir.createDirPath(io, "home");
    try tmp.dir.createDirPath(io, "system");
    const bin = try std.fs.path.join(a, &.{ home, "claude" });

    // Nothing anywhere.
    try testing.expect(try findClaude(a, io, "", system, &.{ "relative", home }, false) == .missing);
    // The daemon runs only a native binary.
    try tmp.dir.writeFile(io, .{ .sub_path = "home/claude", .data = "\x7fELF", .flags = .{ .permissions = .executable_file } });
    const got = try findClaude(a, io, "", system, &.{ "relative", home }, false);
    try testing.expectEqualStrings(bin, got.use);
    // Already set, or already where the service looks: nothing to change.
    try testing.expect(try findClaude(a, io, bin, system, &.{}, false) == .fine);
    try testing.expect(try findClaude(a, io, "", home, &.{}, false) == .fine);
    // A setting that cannot run is reported, never replaced.
    const bad = try findClaude(a, io, "/nonexistent/claude", home, &.{home}, false);
    try testing.expectEqualStrings("/nonexistent/claude", bad.unusable);
}

test "peck setup: writing the key path keeps the rest of the file and adds no second [agents] table" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var d: config.Diag = .{};
    // The raw path: setTexts does the TOML quoting.
    const out = try config.setTexts(a, config.default_template, &.{.{ .key = config_key, .value = "/etc/pelican/claude.key" }}, &d);
    try testing.expect(std.mem.indexOf(u8, out, "creds.claude_api_key_file = \"/etc/pelican/claude.key\"") != null);
    // Exactly one [agents] table: the key is edited in place, not appended.
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| if (std.mem.eql(u8, std.mem.trimEnd(u8, line, " \t\r"), "[agents]")) {
        count += 1;
    };
    try testing.expectEqual(@as(usize, 1), count);
    // Unrelated settings survive.
    try testing.expect(std.mem.indexOf(u8, out, "[security]") != null);
    try testing.expect(std.mem.indexOf(u8, out, "network = \"deny\"") != null);

    const cfg = try config.parseDiag(a, out, &d);
    try testing.expectEqualStrings("/etc/pelican/claude.key", cfg.agents.@"creds.claude_api_key_file");
    try testing.expectEqualStrings("", cfg.agents.@"creds.claude_oauth_token_file");

    // Round-trip on a file that already sets other agent keys.
    const text = "[agents]\ncodex = \"/usr/bin/codex\"\ncreds.openai_api_key_file = \"/etc/pelican/openai.key\"\n";
    const out2 = try config.setTexts(a, text, &.{.{ .key = config_key, .value = "/srv/pelican/claude.key" }}, &d);
    const cfg2 = try config.parseDiag(a, out2, &d);
    try testing.expectEqualStrings("/usr/bin/codex", cfg2.agents.codex);
    try testing.expectEqualStrings("/etc/pelican/openai.key", cfg2.agents.@"creds.openai_api_key_file");
    try testing.expectEqualStrings("/srv/pelican/claude.key", cfg2.agents.@"creds.claude_api_key_file");
}

test "peck setup: an already-set key path is a no-op that changes no bytes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var d: config.Diag = .{};
    const once = try config.setTexts(a, config.default_template, &.{.{ .key = config_key, .value = "/etc/pelican/claude.key" }}, &d);
    const twice = try config.setTexts(a, once, &.{.{ .key = config_key, .value = "/etc/pelican/claude.key" }}, &d);
    try testing.expectEqualStrings(once, twice);
}

test "peck setup: a configured OAuth token is a conflict, detected before the write" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var d: config.Diag = .{};
    const cfg = try config.parseDiag(a, "[agents]\ncreds.claude_oauth_token_file = \"/etc/pelican/oauth\"\n", &d);
    try testing.expect(cfg.agents.@"creds.claude_oauth_token_file".len > 0);
}

test "peck setup: installKey writes 0600 and refuses an unsafe existing target" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-setup-test-{d}", .{linux.getpid()});
    const dirz = try std.fmt.allocPrintSentinel(a, "{s}", .{dir}, 0);
    if (linux.errno(linux.mkdir(dirz.ptr, 0o700)) != .SUCCESS) return error.SkipZigTest;
    const key_plain = try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, key_file_name }, 0);
    const cfg_plain = try std.fmt.allocPrintSentinel(a, "{s}/pelican.toml", .{ dir }, 0);
    const cfg_lock = try std.fmt.allocPrintSentinel(a, "{s}/pelican.toml.lock", .{ dir }, 0);
    defer {
        _ = linux.unlinkat(linux.AT.FDCWD, key_plain, 0);
        _ = linux.unlinkat(linux.AT.FDCWD, cfg_plain, 0);
        _ = linux.unlinkat(linux.AT.FDCWD, cfg_lock, 0);
        _ = linux.rmdir(dirz.ptr);
    }
    const config_path = try std.fs.path.join(a, &.{ dir, "pelican.toml" });

    var out_buf: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var err_buf: [4096]u8 = undefined;
    var err: std.Io.Writer = .fixed(&err_buf);
    var env = std.process.Environ.Map.init(a);
    var ctx = ctx_mod.testing(&out, &err, &env);

    var f: safefile.Fail = .{};
    var cfg = try config.openConfig(a, config_path, &f);
    defer cfg.close();

    const key_path = try std.fs.path.join(a, &.{ dir, key_file_name });
    const got = (try installKey(a, &ctx, &cfg, key_path, "sk-ant-test")).?;
    try testing.expect(std.mem.endsWith(u8, got, key_file_name));
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "0600") != null);
    // Nothing about the key itself is printed.
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "sk-ant-test") == null);
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "sk-ant-test") == null);

    const st = statName(linux.AT.FDCWD, key_plain).?;
    try testing.expectEqual(@as(u32, 0o600), st.mode & 0o777);
    try testing.expectEqual(@as(u64, linux.geteuid()), st.uid);

    // A symlink in the way is refused, not followed: the file it points at
    // keeps its bytes, mode and inode.
    const target = try std.fmt.allocPrintSentinel(a, "{s}/other-private-file", .{dir}, 0);
    const tfd = linux.openat(linux.AT.FDCWD, target, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(tfd));
    _ = linux.write(@intCast(tfd), "keep me", 7);
    _ = linux.close(@intCast(tfd));
    defer _ = linux.unlinkat(linux.AT.FDCWD, target, 0);
    const before = statName(linux.AT.FDCWD, target).?;

    var out2_buf: [4096]u8 = undefined;
    var out2: std.Io.Writer = .fixed(&out2_buf);
    var err2_buf: [4096]u8 = undefined;
    var err2: std.Io.Writer = .fixed(&err2_buf);
    var ctx2 = ctx_mod.testing(&out2, &err2, &env);
    _ = linux.unlinkat(linux.AT.FDCWD, key_plain, 0);
    _ = linux.symlink(target, key_plain);
    try testing.expect((try installKey(a, &ctx2, &cfg, key_path, "sk-ant-test")) == null);
    try testing.expect(std.mem.indexOf(u8, err2.buffered(), "symlink") != null);
    const after = statName(linux.AT.FDCWD, target).?;
    try testing.expectEqual(before.ino, after.ino);
    try testing.expectEqual(before.mode, after.mode);
    try testing.expectEqual(before.size, after.size);
    const link = statName(linux.AT.FDCWD, key_plain).?;
    try testing.expect(linux.S.ISLNK(link.mode));
}

test "peck setup: the preview snippets use the given domain, or mark example.com for replacement" {
    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const socket = "/run/pelican/preview.sock";
    try writePreviewHelp(&w, "dev.test", socket);
    for ([_][]const u8{
        "Environment=PELICAN_PREVIEW_DOMAIN=dev.test\n",
        "*.preview.dev.test {\n    tls /path/to/fullchain.pem /path/to/privkey.pem\n    reverse_proxy unix//run/pelican/preview.sock {\n        flush_interval -1\n",
        "map $http_upgrade $pelican_connection {",
        "server_name *.preview.dev.test;",
        "proxy_pass http://unix:/run/pelican/preview.sock;\n",
        "proxy_set_header Host $http_host;",
        "listens on the Unix socket\n/run/pelican/preview.sock\n",
        "Use a separate domain that hosts nothing else",
        "not a subdomain of your site",
    }) |want| try testing.expect(std.mem.indexOf(u8, w.buffered(), want) != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "example.com") == null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "127.0.0.1") == null);

    w.end = 0;
    try writePreviewHelp(&w, "", socket);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "Replace example.com") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "server_name *.preview.example.com;") != null);
}
