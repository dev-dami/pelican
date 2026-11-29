//! `pelican doctor [--json]`: host checklist, selected isolation rung with an
//! honest security claim, and concrete fix hints. Exit 0 when pelican can run
//! here, 1 when it cannot.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;
const probe_mod = @import("probe.zig");
const Probe = probe_mod.Probe;
const Rung = probe_mod.Rung;

pub const Status = enum {
    ok,
    warn,
    fail,

    pub fn mark(s: Status) []const u8 {
        return switch (s) {
            .ok => "✓",
            .warn => "!",
            .fail => "✗",
        };
    }
};

pub const Check = struct {
    name: []const u8,
    status: Status,
    detail: []const u8,
    hint: ?[]const u8 = null,
};

pub const Report = struct {
    usable: bool,
    rung: Rung,
    claim: []const u8,
    checks: []const Check,
    probe: Probe,
};

const apparmor_hint = "rootless full isolation needs: sudo pelican-install --apparmor-userns or sysctl kernel.apparmor_restrict_unprivileged_userns=0 (weakens host security)";

/// Turn probe results into the checklist. A `fail` check makes the host
/// unusable; `warn` only disables a feature or lowers the rung.
pub fn buildReport(arena: std.mem.Allocator, p: Probe) error{OutOfMemory}!Report {
    var l: std.ArrayList(Check) = .empty;
    const f = struct {
        fn s(a: std.mem.Allocator, comptime fmt: []const u8, args: anytype) ![]const u8 {
            return std.fmt.allocPrint(a, fmt, args);
        }
    }.s;
    const root = p.mode == .root;

    try l.append(arena, .{ .name = "mode", .status = .ok, .detail = try f(arena, "{s} (uid {d}{s}{s})", .{ @tagName(p.mode), p.uid, if (p.username != null) ", " else "", p.username orelse "" }) });
    try l.append(arena, .{ .name = "kernel", .status = if (p.kernel_release.len > 0) .ok else .warn, .detail = p.kernel_release });

    // cgroups
    if (!p.cgroup2) {
        try l.append(arena, .{ .name = "cgroup v2", .status = .warn, .detail = "not mounted at /sys/fs/cgroup; memory/cpu/pids limits fall back to rlimits", .hint = "boot with systemd.unified_cgroup_hierarchy=1" });
    } else {
        try l.append(arena, .{ .name = "cgroup v2", .status = .ok, .detail = try f(arena, "mounted; controllers: {s}", .{p.cgroup_controllers}) });
        if (p.cgroup_delegated) {
            try l.append(arena, .{ .name = "cgroup delegation", .status = .ok, .detail = try f(arena, "own cgroup writable: {s} (controllers: {s})", .{ p.cgroup_path, p.cgroup_own_controllers }) });
        } else if (p.cgroup_user_delegation) {
            try l.append(arena, .{ .name = "cgroup delegation", .status = .warn, .detail = try f(arena, "current cgroup {s} is not ours; systemd user manager can delegate one", .{p.cgroup_path}), .hint = "run under: systemd-run --user --scope -p Delegate=yes pelican daemon (or the pelican --user unit)" });
        } else {
            try l.append(arena, .{
                .name = "cgroup delegation",
                .status = .warn,
                .detail = try f(arena, "cgroup {s} not writable; per-instance memory/cpu/pids limits disabled (rlimits only)", .{p.cgroup_path}),
                .hint = if (root) null else "enable linger and log in once so user@UID.service exists: sudo loginctl enable-linger $USER",
            });
        }
    }
    try l.append(arena, if (p.psi)
        .{ .name = "PSI", .status = .ok, .detail = "/proc/pressure available" }
    else
        .{ .name = "PSI", .status = .warn, .detail = "no pressure stall info; governor uses usage only", .hint = "boot with psi=1" });

    // namespaces
    if (p.apparmor_restrict_userns) |v|
        try l.append(arena, .{ .name = "apparmor userns sysctl", .status = if (v == 0 or root) .ok else .warn, .detail = try f(arena, "kernel.apparmor_restrict_unprivileged_userns={d}", .{v}), .hint = if (v != 0 and !root) apparmor_hint else null });
    try l.append(arena, if (p.namespaces)
        .{ .name = "user namespaces", .status = .ok, .detail = "user+net+pid+ipc+uts namespaces can be created" }
    else if (p.user_namespaces)
        .{ .name = "user namespaces", .status = .warn, .detail = "user namespace works but net/pid/ipc/uts unshare failed" }
    else
        .{ .name = "user namespaces", .status = .warn, .detail = try f(arena, "cannot create a user namespace: creation is blocked entirely (user.max_user_namespaces={?d})", .{p.max_user_namespaces}), .hint = "sysctl user.max_user_namespaces=15000 (and kernel.unprivileged_userns_clone=1 on Debian kernels)" });
    if (p.user_namespaces)
        try l.append(arena, if (p.userns_mapped)
            .{ .name = "uid_map", .status = .ok, .detail = "setgroups, uid_map and gid_map writes succeed in a new user namespace" }
        else
            .{
                .name = "uid_map",
                .status = .warn,
                .detail = try f(arena, "user namespace created but id mapping denied ({s}){s}", .{
                    try probe_mod.deniedMaps(arena, p),
                    if (p.apparmor_restrict_userns orelse 0 != 0) ": it has no capabilities (AppArmor restriction, see above)" else "",
                }),
                // The sysctl line above already carries the AppArmor fix.
                .hint = if (p.apparmor_restrict_userns == null) "check the LSM policy for user namespaces (AppArmor/SELinux)" else null,
            });
    try l.append(arena, if (p.overlay_userns)
        .{ .name = "overlayfs", .status = .ok, .detail = "overlay mounts work inside a user namespace" }
    else if (p.overlayfs)
        .{ .name = "overlayfs", .status = .warn, .detail = "overlay available but not mountable from this account's user namespace" }
    else
        .{ .name = "overlayfs", .status = .warn, .detail = "overlay filesystem missing", .hint = "sudo modprobe overlay" });

    // confinement
    // Each sentence below states only what the probe child did.
    if (p.user_namespaces and p.userns_mapped)
        try l.append(arena, if (p.pivot_root_overlay)
            .{ .name = "pivot_root", .status = .ok, .detail = "pivot_root into an overlay worked in a private mount namespace; the old root was detached" }
        else if (p.pivot_root)
            .{ .name = "pivot_root", .status = .warn, .detail = "pivot_root worked only into the tmpfs fallback (the overlay mount failed); no overlay pivot" }
        else if (!p.mount_private)
            .{ .name = "pivot_root", .status = .warn, .detail = "mount propagation could not be made private; no mounts were tried" }
        else if (!p.userns_mount)
            .{ .name = "pivot_root", .status = .warn, .detail = "tmpfs mount denied in the user namespace; pivot_root not tried" }
        else
            .{ .name = "pivot_root", .status = .warn, .detail = "pivot_root, or detaching the old root after it, failed" });
    try l.append(arena, if (p.landlock_enforced)
        .{ .name = "landlock", .status = .ok, .detail = try f(arena, "ABI {d}; a filesystem ruleset was enforced (network rules not probed)", .{p.landlock_abi}) }
    else if (p.landlock_abi > 0)
        .{ .name = "landlock", .status = .warn, .detail = try f(arena, "ABI {d} reported but enforcing a ruleset failed", .{p.landlock_abi}) }
    else
        .{ .name = "landlock", .status = .warn, .detail = "unavailable", .hint = "kernel 5.13+ with landlock in the lsm= boot parameter" });
    try l.append(arena, if (p.seccomp)
        .{ .name = "seccomp", .status = .ok, .detail = "seccomp filters can be installed (an allow-all test filter after no_new_privs)" }
    else
        .{ .name = "seccomp", .status = .warn, .detail = "installing a seccomp filter failed; no syscall denylist" });
    try l.append(arena, .{
        .name = "io_uring",
        .status = .ok,
        .detail = try f(arena, "{s} on the host (kernel.io_uring_disabled={?d})", .{ if (p.io_uring) "available" else "unavailable", p.io_uring_disabled }),
    });

    // systemd
    try l.append(arena, if (p.systemd)
        .{ .name = "systemd", .status = .ok, .detail = "running as init" }
    else
        .{ .name = "systemd", .status = .warn, .detail = "not running; use `pelican daemon` in the foreground or another supervisor" });
    if (!root and p.systemd) {
        try l.append(arena, if (p.user_bus) |b|
            .{ .name = "user bus", .status = .ok, .detail = b }
        else
            .{ .name = "user bus", .status = .warn, .detail = try f(arena, "no user D-Bus socket (XDG_RUNTIME_DIR={s}); cannot install a systemd --user unit from here", .{p.xdg_runtime_dir orelse "unset"}), .hint = "log in through a real session, or: sudo loginctl enable-linger $USER, then export XDG_RUNTIME_DIR=/run/user/$(id -u)" });
        try l.append(arena, if (p.linger orelse false)
            .{ .name = "linger", .status = .ok, .detail = "enabled; user services survive logout" }
        else
            .{ .name = "linger", .status = .warn, .detail = "disabled; the daemon stops when you log out", .hint = "enable linger: sudo loginctl enable-linger $USER" });
    }

    try l.append(arena, if (p.busybox) |b|
        (if (p.busybox_static)
            .{ .name = "busybox", .status = .ok, .detail = try f(arena, "{s} (static)", .{b}) }
        else
            .{ .name = "busybox", .status = .warn, .detail = try f(arena, "{s} is dynamically linked; not usable as a minimal rootfs", .{b}) })
    else
        .{ .name = "busybox", .status = .warn, .detail = "no static busybox; default base rootfs unavailable", .hint = "sudo apt install busybox-static (or import an image)" });

    try l.append(arena, .{ .name = "resources", .status = .ok, .detail = try f(arena, "{d} CPUs, {d} MiB available of {d} MiB", .{ p.cpus, p.mem_available >> 20, p.mem_total >> 20 }) });

    // paths (fatal when unusable)
    var usable = true;
    if (p.data_dir.len > 0) {
        if (!p.data_dir_writable) {
            usable = false;
            try l.append(arena, .{ .name = "data dir", .status = .fail, .detail = try f(arena, "{s} is not writable", .{p.data_dir}), .hint = "set PELICAN_DATA_DIR or XDG_DATA_HOME to a directory you own" });
        } else {
            const free_mib = (p.data_dir_free orelse 0) >> 20;
            try l.append(arena, .{ .name = "data dir", .status = if (free_mib < 256 or p.home_fallback) .warn else .ok, .detail = try f(arena, "{s} ({d} MiB free{s})", .{ p.data_dir, free_mib, if (p.home_fallback) "; no usable HOME, volatile /tmp fallback" else "" }), .hint = if (p.home_fallback) "set HOME or XDG_DATA_HOME/XDG_CONFIG_HOME (e.g. setpriv --reset-env)" else null });
        }
    }
    if (p.run_dir_state) |st| {
        const c: Check = switch (st) {
            .ok => .{ .name = "run dir", .status = .ok, .detail = try f(arena, "{s} (mode {o:0>4}, ours)", .{ p.run_dir, p.run_dir_mode orelse 0 }) },
            .bad_path => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} must be an absolute path without '..'", .{p.run_dir}), .hint = "set PELICAN_RUN_DIR to an absolute path" },
            .unsafe_ancestor => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} has an ancestor (mode {o:0>4}) that other users could write or own; the path could be swapped", .{ p.run_dir, p.run_dir_mode orelse 0 }), .hint = "use a run dir whose parents are root-owned or yours, and not group/other-writable unless sticky (like /tmp)" },
            .creatable => .{ .name = "run dir", .status = .ok, .detail = try f(arena, "{s} (will be created 0700)", .{p.run_dir}) },
            .parent_unwritable => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} cannot be created", .{p.run_dir}), .hint = "set PELICAN_RUN_DIR or XDG_RUNTIME_DIR to a directory you own" },
            .not_dir => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s}: it or a component on the way is a symlink or not a directory", .{p.run_dir}), .hint = "use a path made only of real directories" },
            .not_owned => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} is owned by another user (possible squatting)", .{p.run_dir}), .hint = "remove it as root, or set PELICAN_RUN_DIR" },
            .bad_mode => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} has mode {o:0>4}; needs exactly 0700", .{ p.run_dir, p.run_dir_mode orelse 0 }), .hint = try f(arena, "chmod 700 {s}", .{p.run_dir}) },
        };
        if (c.status == .fail) usable = false;
        try l.append(arena, c);
    }

    return .{ .usable = usable, .rung = p.rung, .claim = p.rung.claim(), .checks = try l.toOwnedSlice(arena), .probe = p };
}

pub fn writeText(w: *std.Io.Writer, r: Report) std.Io.Writer.Error!void {
    try w.print("pelican doctor\n\n", .{});
    for (r.checks) |c| {
        try w.print("  {s} {s}: {s}\n", .{ c.status.mark(), c.name, c.detail });
        if (c.hint) |h| if (c.status != .ok) try w.print("      fix: {s}\n", .{h});
    }
    try w.print("\nisolation rung: {s}\n  {s}\n", .{ @tagName(r.rung), r.claim });
    if (r.rung == .limits_only) try w.print("  WARNING: limits_only is NOT a security boundary.\n", .{});
    try w.print("why:\n", .{});
    for (r.probe.reasons) |why| try w.print("  - {s}\n", .{why});
    try w.print("\n{s} (probe {d} us)\n", .{ if (r.usable) "usable: yes" else "usable: NO (fix the ✗ items)", r.probe.probe_us });
}

pub fn writeJson(w: *std.Io.Writer, r: Report) std.Io.Writer.Error!void {
    try std.json.Stringify.value(r, .{ .emit_null_optional_fields = false }, w);
    try w.writeByte('\n');
}

pub fn cmdDoctor(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var json = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try ctx.out.print("usage: pelican doctor [--json]\nChecks what this host allows and which isolation rung pelican will use.\nExit 0 if pelican can run here, 1 if not.\n", .{});
            return exit.ok;
        } else {
            try ctx.err.print("pelican doctor: unknown argument '{s}'\nusage: pelican doctor [--json]\n", .{a});
            return exit.usage;
        }
    }
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const p = try probe_mod.probeWith(arena, ctx.env);
    const r = try buildReport(arena, p);
    if (json) try writeJson(ctx.out, r) else try writeText(ctx.out, r);
    return if (r.usable) exit.ok else exit.failure;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "report: rootless light host with hints" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var p: Probe = .{ .mode = .rootless, .uid = 65534, .rung = .light, .cgroup2 = true, .namespaces = true, .user_namespaces = true, .apparmor_restrict_userns = 1, .landlock_abi = 4, .landlock_enforced = true, .seccomp = true, .systemd = true, .linger = false, .data_dir = "/tmp/x", .data_dir_writable = true, .data_dir_free = 1 << 40, .run_dir = "/tmp/r", .run_dir_state = .creatable, .reasons = &.{"light: because"} };
    var r = try buildReport(ar, p);
    try testing.expect(r.usable);
    var buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeText(&w, r);
    const out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "isolation rung: light") != null);
    try testing.expect(std.mem.indexOf(u8, out, "NO private filesystem view") != null);
    try testing.expect(std.mem.indexOf(u8, out, "sudo loginctl enable-linger $USER") != null);
    try testing.expect(std.mem.indexOf(u8, out, "--apparmor-userns") != null);
    try testing.expect(std.mem.indexOf(u8, out, "✓ landlock: ABI 4; a filesystem ruleset was enforced (network rules not probed)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "tcp") == null);
    try testing.expect(std.mem.indexOf(u8, out, "denied inside instances") == null);
    try testing.expect(std.mem.indexOf(u8, out, "✓ seccomp: seccomp filters can be installed") != null);
    // userns created, mapping denied (AppArmor): said as such, per write.
    try testing.expect(std.mem.indexOf(u8, out, "! uid_map: user namespace created but id mapping denied (setgroups write denied, uid_map write denied, gid_map write denied): it has no capabilities") != null);

    p.run_dir_state = .not_owned;
    p.rung = .limits_only;
    r = try buildReport(ar, p);
    try testing.expect(!r.usable);
    w = .fixed(&buf);
    try writeText(&w, r);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "NOT a security boundary") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "✗ run dir") != null);

    // An owned 0500 run dir is shown with its real mode, never as "0700".
    p.run_dir_state = .bad_mode;
    p.run_dir_mode = 0o500;
    w = .fixed(&buf);
    try writeText(&w, try buildReport(ar, p));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "mode 0500; needs exactly 0700") != null);
    p.run_dir_state = .ok;
    p.run_dir_mode = 0o700;
    w = .fixed(&buf);
    try writeText(&w, try buildReport(ar, p));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "/tmp/r (mode 0700, ours)") != null);
    p.run_dir_state = .not_owned;

    w = .fixed(&buf);
    try writeJson(&w, r);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, w.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("limits_only", parsed.value.object.get("rung").?.string);
    try testing.expectEqual(false, parsed.value.object.get("usable").?.bool);
}

test "cmdDoctor: bad flag and real run" {
    var ob: [16384]u8 = undefined;
    var eb: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PELICAN_DATA_DIR", "/tmp");
    try env.put("PELICAN_RUN_DIR", "/tmp/pelican-c11-doctor-ut-missing");
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    try testing.expectEqual(exit.usage, try cmdDoctor(&ctx, &.{"--bogus"}));
    try testing.expectEqual(exit.ok, try cmdDoctor(&ctx, &.{"--json"}));
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "\"rung\":") != null);
}

fn textOf(buf: []u8, p: Probe) ![]const u8 {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var w: std.Io.Writer = .fixed(buf);
    try writeText(&w, try buildReport(a.allocator(), p));
    return w.buffered();
}

test "report: userns blocked vs created-but-unmapped, and which pivot ran" {
    var buf: [8192]u8 = undefined;
    var p: Probe = .{ .mode = .rootless, .uid = 1000, .reasons = &.{"x"} };
    // Creation blocked entirely: no uid_map line at all.
    var out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "cannot create a user namespace: creation is blocked entirely") != null);
    try testing.expect(std.mem.indexOf(u8, out, "uid_map") == null);
    // Created, only gid_map denied.
    p.user_namespaces = true;
    p.userns_setgroups = true;
    p.userns_uid_map = true;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "user namespace created but id mapping denied (gid_map write denied)\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "pivot_root") == null);
    // Mapped; pivot only into the tmpfs fallback is never called an overlay pivot.
    p.userns_gid_map = true;
    p.userns_mapped = true;
    p.mount_private = true;
    p.userns_mount = true;
    p.pivot_root = true;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "✓ uid_map: setgroups, uid_map and gid_map writes succeed") != null);
    try testing.expect(std.mem.indexOf(u8, out, "! pivot_root: pivot_root worked only into the tmpfs fallback") != null);
    try testing.expect(std.mem.indexOf(u8, out, "pivot_root into an overlay") == null);
    p.overlay_userns = true;
    p.pivot_root_overlay = true;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "✓ pivot_root: pivot_root into an overlay worked") != null);
    p.pivot_root = false;
    p.pivot_root_overlay = false;
    p.userns_mount = false;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "tmpfs mount denied in the user namespace; pivot_root not tried") != null);
}
