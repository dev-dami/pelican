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
            .privileged = e.privileged,
        } };
    }
    for (parsed.skipped) |why| if (std.mem.indexOf(u8, why, name) != null)
        return mk(arena, "[extensions.{s}] was refused: {s}", .{ name, why });
    return mk(arena, "no [extensions.{s}] in pelican.toml or extensions.d", .{name});
}

/// Why an `[isolation] backend` cannot run under `euid`, or null. An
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
    if (out.items.len == 0) return "none (no namespaces of its own: network deny is enforced by seccomp, unix_sockets needs an own mount ns and is refused; the core gives a netns where one is needed)";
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

test "rootlessRefusal: extension backends need root; namespaces never refused" {
    try std.testing.expect(rootlessRefusal("extension:x", 1000) != null);
    try std.testing.expect(std.mem.indexOf(u8, rootlessRefusal("extension:x", 1000).?, "root daemon") != null);
    try std.testing.expect(rootlessRefusal("extension:x", 0) == null);
    try std.testing.expect(rootlessRefusal("namespaces", 1000) == null);
}
