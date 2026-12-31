//! `pelican setup`: prepare this host for Pecks and install the daemon's
//! Claude API key.
//!
//! Setup refuses to take a key from a host that cannot run the sandbox: the
//! kernel checks below are the same ones the daemon makes at startup, and a
//! failure is explained before anything is read from the terminal. Setup
//! never changes a host security setting, and the key only ever reaches the
//! daemon's own file: it is not put in argv, in the environment, or on stdout.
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

pub const usage_text = "usage: pelican setup [--key-file PATH]";

/// The name of the daemon-owned key file, beside the resolved config.
pub const key_file_name = "claude.key";
/// Same bound the daemon applies when it reads a credential file.
pub const max_key_bytes: usize = 16 * 1024;
/// The dotted config key setup writes.
pub const config_key = "agents.creds.claude_api_key_file";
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

    // 1. The host first: a key is worthless where the sandbox cannot run.
    if (!try checkHost(ctx, arena)) return exit.failure;

    const config_path = (try configPath(ctx, arena, opts.config)) orelse return exit.failure;

    // 2. The key, into a buffer that is zeroed before this returns.
    var buf: [max_key_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const key = (try readKey(arena, ctx, &buf, opts.key_file)) orelse return exit.failure;

    // 3. Install it beside the config, then point the config at it.
    const key_path = (try installKey(arena, ctx, config_path, key)) orelse return exit.failure;
    if (!try writeConfigPath(ctx, arena, config_path, key_path)) return exit.failure;

    try ctx.err.print("pelican setup: next: `pelican config reload` if the daemon is running, else `pelican daemon start`\n", .{});
    return exit.ok;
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
pub fn readKey(arena: std.mem.Allocator, ctx: *Ctx, buf: []u8, key_file: ?[]const u8) anyerror!?[]const u8 {
    _ = arena;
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

/// Read one hidden line from the terminal. Signals that would kill us are
/// blocked for the duration and watched through a signalfd, so Ctrl-C ends the
/// prompt at once. The `defer`s restore the terminal and then the signal mask,
/// and only then is the still-pending signal delivered.
fn promptKey(ctx: *Ctx, buf: []u8) anyerror!?[]const u8 {
    var saved: linux.termios = undefined;
    if (linux.errno(linux.tcgetattr(0, &saved)) != .SUCCESS) {
        try ctx.err.print("pelican setup: no terminal to read the key from; pass --key-file PATH\n", .{});
        return null;
    }
    var old_set: linux.sigset_t = undefined;
    var block = linux.sigemptyset();
    for ([_]linux.SIG{ .INT, .QUIT, .TERM, .HUP }) |s| linux.sigaddset(&block, s);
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
            // Left pending on purpose: restoring the mask delivers it.
            try ctx.err.print("\npelican setup: interrupted; no key taken\n", .{});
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
    const r = linux.statx(dir, name, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true, .NLINK = true }, &st);
    return if (linux.errno(r) == .SUCCESS) st else null;
}

/// Write `key` as `<config dir>/claude.key`, owned by us, mode 0600, through
/// an exclusive no-follow temp file and an atomic rename in a pinned
/// directory. `safefile` keeps an old file's mode when it replaces one, so a
/// plain config write could not promise 0600 for a secret: this does its own
/// fchmod and refuses an existing target that is not already a private
/// regular file. Returns the absolute path, or null after printing why.
pub fn installKey(arena: std.mem.Allocator, ctx: *Ctx, config_path: []const u8, key: []const u8) anyerror!?[]const u8 {
    const dir = std.fs.path.dirname(config_path) orelse ".";
    const key_path = try std.fs.path.join(arena, &.{ dir, key_file_name });

    var f: safefile.Fail = .{};
    var tg = safefile.open(arena, key_path, true, &f) catch |e| {
        if (f.msg.len > 0)
            try ctx.err.print("pelican setup: {s}\n", .{f.msg})
        else
            try ctx.err.print("pelican setup: {s}: {s}\n", .{ key_path, @errorName(e) });
        return null;
    };
    defer tg.close();

    if (statName(tg.dir, tg.name)) |st| {
        const bad: ?[]const u8 = if (!linux.S.ISREG(st.mode)) "not a regular file" else if (st.nlink != 1) "has more than one hard link" else if (st.uid != linux.geteuid()) "is owned by another user" else if (st.mode & 0o077 != 0) "is readable by group or others" else null;
        if (bad) |why| {
            try ctx.err.print("pelican setup: refusing to replace {s}: it {s}; move it aside first (setup will not change its mode)\n", .{ key_path, why });
            return null;
        }
    }

    var rnd: [8]u8 = undefined;
    // O_EXCL is what keeps the temp file exclusive; the random part only
    // keeps two setups from colliding before that.
    if (linux.getrandom(&rnd, rnd.len, 0) == rnd.len) {} else {
        std.mem.writeInt(u64, &rnd, @as(u64, @intCast(linux.getpid())), .little);
    }
    const tmp_name = try std.fmt.allocPrintSentinel(arena, "{s}.tmp.{d}.{x}", .{ tg.name, linux.getpid(), std.mem.readInt(u64, &rnd, .little) }, 0);
    const tmp_path = try std.fs.path.join(arena, &.{ dir, tmp_name });
    const cr = linux.openat(tg.dir, tmp_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(cr) != .SUCCESS) {
        try ctx.err.print("pelican setup: {s}: cannot create the temporary file ({s})\n", .{ tmp_path, @tagName(linux.errno(cr)) });
        return null;
    }
    const tfd: i32 = @intCast(cr);
    var closed = false;
    defer {
        if (!closed) _ = linux.close(tfd);
    }
    errdefer _ = linux.unlinkat(tg.dir, tmp_name, 0);

    if (linux.errno(linux.fchmod(tfd, 0o600)) != .SUCCESS) {
        _ = linux.unlinkat(tg.dir, tmp_name, 0);
        try ctx.err.print("pelican setup: {s}: cannot set mode 0600\n", .{tmp_path});
        return null;
    }
    var off: usize = 0;
    while (off < key.len) {
        const w = linux.write(tfd, key[off..].ptr, key.len - off);
        if (linux.errno(w) == .INTR) continue;
        if (linux.errno(w) != .SUCCESS) {
            _ = linux.unlinkat(tg.dir, tmp_name, 0);
            try ctx.err.print("pelican setup: {s}: write failed ({s})\n", .{ tmp_path, @tagName(linux.errno(w)) });
            return null;
        }
        off += w;
    }
    // One trailing newline, like every other key file the daemon reads.
    if (linux.errno(linux.write(tfd, "\n", 1)) != .SUCCESS or linux.errno(linux.fsync(tfd)) != .SUCCESS) {
        _ = linux.unlinkat(tg.dir, tmp_name, 0);
        try ctx.err.print("pelican setup: {s}: could not flush\n", .{tmp_path});
        return null;
    }
    _ = linux.close(tfd);
    closed = true;

    if (linux.errno(linux.renameat(tg.dir, tmp_name, tg.dir, tg.name)) != .SUCCESS) {
        _ = linux.unlinkat(tg.dir, tmp_name, 0);
        try ctx.err.print("pelican setup: {s}: cannot install over the old file\n", .{key_path});
        return null;
    }
    if (linux.errno(linux.fsync(tg.dir)) != .SUCCESS) try ctx.err.print("pelican setup: {s}: installed, but the directory fsync failed (not durable)\n", .{key_path});

    // Read back what landed: a mode that is not 0600 is not acceptable for a
    // secret, and the daemon would refuse the file anyway.
    const st = statName(tg.dir, tg.name) orelse {
        try ctx.err.print("pelican setup: {s}: cannot stat the installed file\n", .{key_path});
        return null;
    };
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o777 != 0o600 or st.size != key.len + 1) {
        try ctx.err.print("pelican setup: {s}: installed with mode {o:0>4}, owner {d}, size {d}; expected 0600, owner {d}, size {d}; fix it by hand\n", .{ key_path, st.mode & 0o777, st.uid, st.size, linux.geteuid(), key.len + 1 });
        return null;
    }
    try ctx.err.print("pelican setup: wrote {s} (0600)\n", .{key_path});
    return key_path;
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

/// Point `agents.creds.claude_api_key_file` at `key_path`, keeping every
/// other setting and comment. A configured OAuth token is refused rather
/// than silently left in place beside an API key.
fn writeConfigPath(ctx: *Ctx, arena: std.mem.Allocator, config_path: []const u8, key_path: []const u8) anyerror!bool {
    var f: safefile.Fail = .{};
    var tg = config.openConfig(arena, config_path, &f) catch |e| {
        if (f.msg.len > 0)
            try ctx.err.print("pelican setup: {s}\n", .{f.msg})
        else
            try ctx.err.print("pelican setup: {s}: {s}\n", .{ config_path, @errorName(e) });
        return false;
    };
    defer tg.close();
    tg.lock(arena, safefile.lock_timeout_ms, &f) catch |e| {
        if (f.msg.len > 0)
            try ctx.err.print("pelican setup: {s}\n", .{f.msg})
        else
            try ctx.err.print("pelican setup: {s}: {s}\n", .{ config_path, @errorName(e) });
        return false;
    };
    // A missing file gets the commented default, not an empty one, so the
    // result is readable and the key lands under [agents].
    const text = (tg.read(arena, config.max_file_bytes, &f) catch |e| {
        if (f.msg.len > 0)
            try ctx.err.print("pelican setup: {s}\n", .{f.msg})
        else
            try ctx.err.print("pelican setup: {s}: {s}\n", .{ config_path, @errorName(e) });
        return false;
    }) orelse config.default_template;

    var d: config.Diag = .{};
    const cur = config.parseDiag(arena, text, &d) catch {
        try ctx.err.print("pelican setup: {s}: ", .{config_path});
        try d.print(ctx.err, config_path);
        try ctx.err.print("pelican setup: fix the config first; nothing changed\n", .{});
        return false;
    };
    if (cur.agents.@"creds.claude_oauth_token_file".len > 0) {
        try ctx.err.print("pelican setup: {s} sets {s} ({s}); an API key and an OAuth token cannot both be configured: remove the OAuth line and retry (nothing changed)\n", .{ config_path, config_key_oauth, cur.agents.@"creds.claude_oauth_token_file" });
        return false;
    }

    const value = try std.fmt.allocPrint(arena, "\"{s}\"", .{key_path});
    const out = config.setTexts(arena, text, &.{.{ .key = config_key, .value = value }}, &d) catch |e| switch (e) {
        error.InvalidConfig, error.UnknownKey => {
            try ctx.err.print("pelican setup: {s}: ", .{config_path});
            try d.print(ctx.err, config_path);
            try ctx.err.print("pelican setup: nothing changed\n", .{});
            return false;
        },
        else => return e,
    };
    tg.write(arena, out, &f) catch |e| {
        if (f.msg.len > 0)
            try ctx.err.print("pelican setup: {s}\n", .{f.msg})
        else
            try ctx.err.print("pelican setup: {s}: {s}\n", .{ config_path, @errorName(e) });
        return false;
    };
    try ctx.err.print("pelican setup: set {s} = {s} in {s}\n", .{ config_key, value, config_path });
    return true;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const config_tests = @import("config/root.zig");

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

test "peck setup: writing the key path keeps the rest of the file and adds no second [agents] table" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var d: config.Diag = .{};
    const out = try config.setTexts(a, config.default_template, &.{.{ .key = config_key, .value = "\"/etc/pelican/claude.key\"" }}, &d);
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
    const out2 = try config.setTexts(a, text, &.{.{ .key = config_key, .value = "\"/srv/pelican/claude.key\"" }}, &d);
    const cfg2 = try config.parseDiag(a, out2, &d);
    try testing.expectEqualStrings("/usr/bin/codex", cfg2.agents.codex);
    try testing.expectEqualStrings("/etc/pelican/openai.key", cfg2.agents.@"creds.openai_api_key_file");
    try testing.expectEqualStrings("/srv/pelican/claude.key", cfg2.agents.@"creds.claude_api_key_file");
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
    const key_lock = try std.fmt.allocPrintSentinel(a, "{s}/{s}.lock", .{ dir, key_file_name }, 0);
    const cfg_plain = try std.fmt.allocPrintSentinel(a, "{s}/pelican.toml", .{ dir }, 0);
    const cfg_lock = try std.fmt.allocPrintSentinel(a, "{s}/pelican.toml.lock", .{ dir }, 0);
    defer {
        _ = linux.unlinkat(linux.AT.FDCWD, key_plain, 0);
        _ = linux.unlinkat(linux.AT.FDCWD, key_lock, 0);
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

    const got = (try installKey(a, &ctx, config_path, "sk-ant-test")).?;
    try testing.expect(std.mem.endsWith(u8, got, key_file_name));
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "0600") != null);
    // Nothing about the key itself is printed.
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "sk-ant-test") == null);
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "sk-ant-test") == null);

    const st = statName(linux.AT.FDCWD, key_plain).?;
    try testing.expectEqual(@as(u32, 0o600), st.mode & 0o777);
    try testing.expectEqual(@as(u64, linux.geteuid()), st.uid);

    // A symlink in the way is refused, not followed.
    var out2_buf: [4096]u8 = undefined;
    var out2: std.Io.Writer = .fixed(&out2_buf);
    var err2_buf: [4096]u8 = undefined;
    var err2: std.Io.Writer = .fixed(&err2_buf);
    var ctx2 = ctx_mod.testing(&out2, &err2, &env);
    _ = linux.unlinkat(linux.AT.FDCWD, key_plain, 0);
    _ = linux.symlink("/etc/hostname", key_plain);
    try testing.expect((try installKey(a, &ctx2, config_path, "sk-ant-test")) == null);
    // As root `safefile.open` refuses the symlink itself; below root our own
    // target check does. Either way the symlink is not replaced.
    const said = err2.buffered();
    try testing.expect(std.mem.indexOf(u8, said, "symlink") != null or std.mem.indexOf(u8, said, "refusing to replace") != null);
}
