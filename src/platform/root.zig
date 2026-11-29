//! platform: thin Linux layer. Run mode (root or rootless), well-known paths,
//! raw syscall wrappers other modules share, and `pelican doctor` host checks.
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;

pub const Mode = enum { root, rootless };

/// root when the effective uid is 0, else rootless.
pub fn detectMode() Mode {
    return if (linux.geteuid() == 0) .root else .rootless;
}

pub const Paths = struct {
    /// pelican.toml lives here.
    config_dir: []const u8,
    /// Instances, journal, checkpoints, images.
    data_dir: []const u8,
    /// Socket and pid file. Volatile.
    run_dir: []const u8,
    /// `<run_dir>/pelican.sock`.
    socket: []const u8,
};

pub const socket_name = "pelican.sock";

/// root: /etc/pelican, /var/lib/pelican, /run/pelican.
/// rootless: $XDG_CONFIG_HOME/pelican, $XDG_DATA_HOME/pelican,
/// $XDG_RUNTIME_DIR/pelican, falling back to ~/.config, ~/.local/share and
/// /tmp/pelican-<uid>.
pub fn resolvePaths(arena: std.mem.Allocator, mode: Mode, env: *const std.process.Environ.Map) error{ OutOfMemory, NoHome }!Paths {
    const j = std.fs.path.join;
    switch (mode) {
        .root => return .{
            .config_dir = "/etc/pelican",
            .data_dir = "/var/lib/pelican",
            .run_dir = "/run/pelican",
            .socket = "/run/pelican/" ++ socket_name,
        },
        .rootless => {
            const home = env.get("HOME");
            const config_dir = if (nonEmpty(env.get("XDG_CONFIG_HOME"))) |x|
                try j(arena, &.{ x, "pelican" })
            else
                try j(arena, &.{ home orelse return error.NoHome, ".config", "pelican" });
            const data_dir = if (nonEmpty(env.get("XDG_DATA_HOME"))) |x|
                try j(arena, &.{ x, "pelican" })
            else
                try j(arena, &.{ home orelse return error.NoHome, ".local", "share", "pelican" });
            const run_dir = if (nonEmpty(env.get("XDG_RUNTIME_DIR"))) |x|
                try j(arena, &.{ x, "pelican" })
            else
                try std.fmt.allocPrint(arena, "/tmp/pelican-{d}", .{linux.geteuid()});
            return .{
                .config_dir = config_dir,
                .data_dir = data_dir,
                .run_dir = run_dir,
                .socket = try j(arena, &.{ run_dir, socket_name }),
            };
        },
    }
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const v = s orelse return null;
    return if (v.len == 0) null else v;
}

/// Isolation level this host allows. Recipe and evidence:
/// /root/sail.work/.bench/notes/isolation.md (gitignored).
pub const Rung = enum {
    /// Root, or rootless with userns caps: mapped userns, overlay rootfs,
    /// pivot_root, all namespaces, landlock, seccomp, cgroup.
    full,
    /// Rootless default on AppArmor-restricted hosts: unmapped userns plus
    /// net/pid/ipc/uts, landlock, seccomp, no_new_privs, rlimits. No private
    /// filesystem view.
    light,
    /// Process groups and rlimits (+cgroup). NOT a security boundary.
    limits_only,
};

/// What the host supports. Filled by `probe`.
pub const Probe = struct {
    mode: Mode = .rootless,
    rung: Rung = .limits_only,
    kernel_release: []const u8 = "",
    cgroup2: bool = false,
    cgroup_delegated: bool = false,
    psi: bool = false,
    user_namespaces: bool = false,
    overlayfs: bool = false,
    landlock_abi: u32 = 0,
    seccomp: bool = false,
    io_uring: bool = false,
};

/// Inspect the host. Stub.
pub fn probe(arena: std.mem.Allocator) error{ NotImplemented, OutOfMemory }!Probe {
    _ = arena;
    return error.NotImplemented;
}

/// Highest rung the probe results allow. Stub.
pub fn rungFor(p: Probe) error{NotImplemented}!Rung {
    _ = p;
    return error.NotImplemented;
}

/// `pelican doctor`: print probe results, the isolation rung, and what each
/// missing piece disables.
pub fn cmdDoctor(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = args;
    _ = try probe(ctx.arena);
    return error.NotImplemented;
}

test "paths for root and rootless" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();

    const r = try resolvePaths(arena, .root, &env);
    try std.testing.expectEqualStrings("/run/pelican/pelican.sock", r.socket);

    try env.put("HOME", "/home/u");
    try env.put("XDG_RUNTIME_DIR", "/run/user/1000");
    const u = try resolvePaths(arena, .rootless, &env);
    try std.testing.expectEqualStrings("/home/u/.config/pelican", u.config_dir);
    try std.testing.expectEqualStrings("/home/u/.local/share/pelican", u.data_dir);
    try std.testing.expectEqualStrings("/run/user/1000/pelican/pelican.sock", u.socket);
}

test {
    std.testing.refAllDecls(@This());
}
