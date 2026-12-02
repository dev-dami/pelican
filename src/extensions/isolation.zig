//! Capability `isolation` (card p6-iso): resolve the `[extensions.<name>]`
//! an `[isolation] backend = "extension:<name>"` names into the helper the
//! daemon runs per instance process (src/isolation/extbackend.zig), and
//! describe a backend's caps for status and doctor. Shared by the daemon
//! and `pelican doctor` so both see the same helper.
const std = @import("std");
const extconfig = @import("extconfig.zig");
const proc = @import("proc.zig");
const extbackend = @import("../isolation/extbackend.zig");
const Caps = @import("../isolation/backend.zig").Caps;

pub const Helper = extbackend.Helper;

pub const Resolved = union(enum) {
    helper: Helper,
    /// Why not, for the log, status and doctor.
    problem: []const u8,
};

/// Read pelican.toml and extensions.d from `config_dir` (with the
/// extension loader's ownership rules) and resolve extension `name`.
pub fn resolve(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8, name: []const u8) Resolved {
    var d: extconfig.Diag = .{};
    var file: []const u8 = "";
    const parsed = extconfig.load(arena, io, config_dir, &d, &file) catch |e| return .{
        .problem = std.fmt.allocPrint(arena, "cannot read the extension config in {s}: {s}{s}{s}", .{ config_dir, @errorName(e), if (d.msg.len > 0) ": " else "", d.msg }) catch "cannot read the extension config",
    };
    // The extension host's default PATH (host.Options.path_env).
    return resolveIn(arena, parsed, name, "/usr/local/bin:/usr/bin:/bin");
}

pub fn resolveIn(arena: std.mem.Allocator, parsed: extconfig.Parsed, name: []const u8, path_env: []const u8) Resolved {
    const mk = struct {
        fn f(a: std.mem.Allocator, comptime fmt: []const u8, args: anytype) Resolved {
            return .{ .problem = std.fmt.allocPrint(a, fmt, args) catch "isolation backend unavailable" };
        }
    }.f;
    for (parsed.extensions) |e| {
        if (!std.mem.eql(u8, e.name, name)) continue;
        if (!e.enabled) return mk(arena, "[extensions.{s}] is disabled (enabled = false)", .{name});
        if (e.command.len == 0) return mk(arena, "[extensions.{s}] has no command", .{name});
        if (e.privileged) return mk(arena, "[extensions.{s}]: {s}", .{ name, privileged_removed });
        const exe = proc.resolveExe(arena, e.command[0], e.base_dir, path_env) catch
            return mk(arena, "[extensions.{s}] command '{s}' is not an executable file", .{ name, e.command[0] });
        const argv = arena.dupe([]const u8, e.command) catch return mk(arena, "out of memory", .{});
        argv[0] = exe;
        const env = arena.alloc([]const u8, e.env.len) catch return mk(arena, "out of memory", .{});
        for (e.env, env) |kv, *o| o.* = std.fmt.allocPrint(arena, "{s}={s}", .{ kv.key, kv.value }) catch return mk(arena, "out of memory", .{});
        return .{ .helper = .{
            .label = std.fmt.allocPrint(arena, "extension:{s}", .{name}) catch "extension",
            .name = arena.dupe(u8, name) catch name,
            .exe = exe,
            .argv = argv,
            .env = env,
            .timeout_ms = e.timeout_ms,
        } };
    }
    for (parsed.skipped) |why| if (std.mem.indexOf(u8, why, name) != null)
        return mk(arena, "[extensions.{s}] was refused: {s}", .{ name, why });
    return mk(arena, "no [extensions.{s}] in pelican.toml or extensions.d", .{name});
}

/// Why a helper cannot be `privileged` (removed in v0.6).
pub const privileged_removed = "privileged isolation helpers were removed in v0.6: a helper runs as the sandbox user with no capabilities";

/// The load-time refusal for `[isolation] backend = "extension:<name>"`
/// when `[extensions.<name>]` sets `privileged`, else null.
pub fn privilegedRefusal(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8, backend: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, backend, "extension:")) return null;
    const name = backend["extension:".len..];
    var d: extconfig.Diag = .{};
    var file: []const u8 = "";
    const parsed = extconfig.load(arena, io, config_dir, &d, &file) catch return null;
    for (parsed.extensions) |e| {
        if (std.mem.eql(u8, e.name, name) and e.privileged)
            return std.fmt.allocPrint(arena, "[extensions.{s}]: {s}", .{ name, privileged_removed }) catch privileged_removed;
    }
    return null;
}

/// Whether the cgroup2 mount that holds `path` (the longest cgroup2 mount
/// point that is a prefix of it, per /proc/self/mountinfo text) has the
/// `nsdelegate` super option. Without it a helper's cgroup namespace does
/// not stop it from moving itself out of its cgroup.
pub const Nsdelegate = enum { yes, no, no_mount };

pub fn cgroupNsdelegate(mountinfo: []const u8, path: []const u8) Nsdelegate {
    var best_len: usize = 0;
    var found = false;
    var has = false;
    var lines = std.mem.splitScalar(u8, mountinfo, '\n');
    while (lines.next()) |line| {
        // id parent maj:min root mountpoint opts [optional...] - fstype source superopts
        const sep = std.mem.indexOf(u8, line, " - ") orelse continue;
        var pre = std.mem.tokenizeScalar(u8, line[0..sep], ' ');
        var i: usize = 0;
        var mp: []const u8 = "";
        while (pre.next()) |f| : (i += 1) if (i == 4) {
            mp = f;
            break;
        };
        if (mp.len == 0) continue;
        var post = std.mem.tokenizeScalar(u8, line[sep + 3 ..], ' ');
        const fstype = post.next() orelse continue;
        if (!std.mem.eql(u8, fstype, "cgroup2")) continue;
        _ = post.next();
        const super = post.next() orelse "";
        const under = std.mem.eql(u8, mp, "/") or (std.mem.startsWith(u8, path, mp) and (path.len == mp.len or path[mp.len] == '/'));
        if (!under) continue;
        if (found and mp.len < best_len) continue;
        found = true;
        best_len = mp.len;
        has = false;
        var opts = std.mem.splitScalar(u8, super, ',');
        while (opts.next()) |o| if (std.mem.eql(u8, o, "nsdelegate")) {
            has = true;
        };
    }
    if (!found) return .no_mount;
    return if (has) .yes else .no;
}

/// Why `[isolation] backend` cannot run under `euid`, or null. An
/// extension backend needs a root daemon (p6-iso-r1): rootless, its helper
/// and workload would run as the uid that owns the delegated cgroup tree
/// and could move themselves out of the instance cgroup.
pub fn rootlessRefusal(backend: []const u8, euid: u32) ?[]const u8 {
    if (euid == 0 or !std.mem.startsWith(u8, backend, "extension:")) return null;
    return "[isolation] backend = \"extension:...\" needs a root daemon: rootless, the helper and its workload would run as the user that owns the delegated cgroup tree and could move out of the instance cgroup. Run the daemon as root, or use backend = \"namespaces\"; refusing to start";
}

/// "own netns, own mount ns" style list; "none" when empty. A claim the
/// core could not confirm is shown as "claimed, unverified".
pub fn describeCaps(arena: std.mem.Allocator, declared: Caps, verified: Caps) []const u8 {
    var out: std.ArrayList(u8) = .empty;
    const items = [_]struct { []const u8, bool, bool }{
        .{ "own user ns", declared.own_userns, verified.own_userns },
        .{ "own pid ns", declared.own_pidns, verified.own_pidns },
        .{ "own mount ns", declared.own_mountns, verified.own_mountns },
        .{ "own net ns", declared.own_netns, verified.own_netns },
    };
    for (items) |it| {
        if (!it[1] and !it[2]) continue;
        if (out.items.len > 0) out.appendSlice(arena, ", ") catch {};
        out.appendSlice(arena, it[0]) catch {};
        if (!it[2]) out.appendSlice(arena, " (claimed, unverified: not used)") catch {};
    }
    if (out.items.len == 0) return "none (no namespaces of its own: network deny is enforced by seccomp, unix_sockets is refused on extension backends)";
    return out.items;
}

test "resolveIn: found, disabled, missing" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    const exts = [_]extconfig.ExtConfig{
        .{ .name = "iso", .command = &.{ "/bin/sh", "-c", "x" }, .env = &.{.{ .key = "K", .value = "v" }}, .timeout_ms = 900 },
        .{ .name = "off", .command = &.{"/bin/sh"}, .enabled = false },
    };
    const p: extconfig.Parsed = .{ .extensions = &exts };
    const r = resolveIn(a, p, "iso", "/usr/bin:/bin");
    try std.testing.expectEqualStrings("/bin/sh", r.helper.exe);
    try std.testing.expectEqualStrings("K=v", r.helper.env[0]);
    try std.testing.expectEqualStrings("extension:iso", r.helper.label);
    try std.testing.expectEqual(@as(u32, 900), r.helper.timeout_ms);
    try std.testing.expect(std.mem.indexOf(u8, resolveIn(a, p, "off", "/bin").problem, "disabled") != null);
    try std.testing.expect(std.mem.indexOf(u8, resolveIn(a, p, "nope", "/bin").problem, "no [extensions.nope]") != null);
}

test "describeCaps marks unverified claims" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const s = describeCaps(ab.allocator(), .{ .own_netns = true, .own_pidns = true }, .{ .own_pidns = true });
    try std.testing.expectEqualStrings("own pid ns, own net ns (claimed, unverified: not used)", s);
    try std.testing.expect(std.mem.startsWith(u8, describeCaps(ab.allocator(), .{}, .{}), "none"));
}

test "cgroupNsdelegate: the cgroup2 mount that holds the path decides" {
    const mi =
        \\24 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
        \\33 24 0:28 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
        \\40 33 0:30 / /sys/fs/cgroup/other rw,relatime - cgroup2 cgroup2 rw
        \\
    ;
    try std.testing.expectEqual(Nsdelegate.yes, cgroupNsdelegate(mi, "/sys/fs/cgroup/pelican/base"));
    try std.testing.expectEqual(Nsdelegate.no, cgroupNsdelegate(mi, "/sys/fs/cgroup/other/x"));
    try std.testing.expectEqual(Nsdelegate.yes, cgroupNsdelegate(mi, "/sys/fs/cgroup"));
    // "/sys/fs/cgroup/otherx" is not below ".../other".
    try std.testing.expectEqual(Nsdelegate.yes, cgroupNsdelegate(mi, "/sys/fs/cgroup/otherx"));
    const plain = "33 24 0:28 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw,memory_recursiveprot\n";
    try std.testing.expectEqual(Nsdelegate.no, cgroupNsdelegate(plain, "/sys/fs/cgroup/pelican"));
    // nsdelegate as a per-mount option is not the super option.
    try std.testing.expectEqual(Nsdelegate.no, cgroupNsdelegate("33 24 0:28 / /sys/fs/cgroup rw,nsdelegate - cgroup2 cgroup2 rw\n", "/sys/fs/cgroup/p"));
    try std.testing.expectEqual(Nsdelegate.no_mount, cgroupNsdelegate("24 1 8:2 / / rw - ext4 /dev/sda2 rw\n", "/sys/fs/cgroup/p"));
}

test "resolveIn: a privileged helper is refused with the v0.6 message" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    const exts = [_]extconfig.ExtConfig{.{ .name = "iso", .command = &.{"/bin/sh"}, .privileged = true }};
    const r = resolveIn(a, .{ .extensions = &exts }, "iso", "/usr/bin:/bin");
    try std.testing.expect(std.mem.indexOf(u8, r.problem, "privileged isolation helpers were removed in v0.6: a helper runs as the sandbox user with no capabilities") != null);
}

test "rootlessRefusal: extension backends need root; namespaces never refused" {
    try std.testing.expect(rootlessRefusal("extension:x", 1000) != null);
    try std.testing.expect(std.mem.indexOf(u8, rootlessRefusal("extension:x", 1000).?, "root daemon") != null);
    try std.testing.expect(rootlessRefusal("extension:x", 0) == null);
    try std.testing.expect(rootlessRefusal("namespaces", 1000) == null);
}
