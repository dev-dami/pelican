//! `pelican doctor [--json] [--data-dir <dir>]`: host checklist, selected isolation rung with an
//! honest security claim, and concrete fix hints. Exit 0 when pelican can run
//! here, 1 when it cannot.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;
const probe_mod = @import("probe.zig");
const Probe = probe_mod.Probe;
const Rung = probe_mod.Rung;
const agents = @import("agents.zig");
const client = @import("../client/root.zig");
const config = @import("../config/root.zig");
const platform = @import("root.zig");
const images = @import("../images/root.zig");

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

const apparmor_hint = "for rootless full isolation, an admin re-runs the release tarball's installer as root: sudo sh install.sh --apparmor-userns. The profile covers only the root-installed /usr/local/bin/pelican, so rootless users must run that binary, not ~/.local/bin/pelican. Or: sysctl kernel.apparmor_restrict_unprivileged_userns=0 (weakens host security for every user)";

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
    // The probe child's own steps. A step that never ran is "skipped", a
    // probe that could not be set up says so, and the AppArmor sysctl is
    // only ever a likely cause, never a proven one.
    const skipped = "skipped (earlier step failed)";
    const setup_failed = p.probe_setup == .failed;
    var eb: [32]u8 = undefined;
    const E = struct {
        /// " (EPERM)" for a failed stage, "" otherwise.
        fn paren(a: std.mem.Allocator, st: probe_mod.Stage, pre: []const u8, post: []const u8) ![]const u8 {
            var b: [32]u8 = undefined;
            return switch (st) {
                .failed => |e| std.fmt.allocPrint(a, " ({s}{s}{s})", .{ pre, probe_mod.errnoName(&b, e), post }),
                else => if (post.len > 0) std.fmt.allocPrint(a, " ({s})", .{post[2..]}) else "",
            };
        }
    };
    if (p.apparmor_restrict_userns) |v|
        try l.append(arena, .{ .name = "apparmor userns sysctl", .status = if (v == 0 or root) .ok else .warn, .detail = try f(arena, "kernel.apparmor_restrict_unprivileged_userns={d}", .{v}), .hint = if (v != 0 and !root) apparmor_hint else null });
    const us = p.stages.userns;
    try l.append(arena, if (setup_failed)
        .{ .name = "user namespaces", .status = .warn, .detail = try f(arena, "probe could not run: {s}", .{try probe_mod.setupReason(arena, p)}) }
    else if (p.namespaces)
        .{ .name = "user namespaces", .status = .ok, .detail = "user+net+pid+ipc+uts namespaces can be created" }
    else if (p.user_namespaces)
        .{ .name = "user namespaces", .status = .warn, .detail = try f(arena, "user namespace works but net/pid/ipc/uts unshare failed{s}", .{try E.paren(arena, p.stages.namespaces, "", "")}) }
    else if (us == .failed and probe_mod.isResourceErrno(us.failed))
        .{ .name = "user namespaces", .status = .warn, .detail = try f(arena, "probe could not run: unshare(CLONE_NEWUSER) failed ({s})", .{probe_mod.errnoName(&eb, us.failed)}) }
    else
        .{ .name = "user namespaces", .status = .warn, .detail = try f(arena, "cannot create a user namespace: creation is blocked entirely{s}", .{try E.paren(arena, us, "", try f(arena, "; user.max_user_namespaces={?d}", .{p.max_user_namespaces}))}), .hint = "sysctl user.max_user_namespaces=15000 (and kernel.unprivileged_userns_clone=1 on Debian kernels)" });
    if (p.user_namespaces)
        try l.append(arena, if (p.userns_mapped)
            .{ .name = "uid_map", .status = .ok, .detail = "setgroups, uid_map and gid_map writes succeed in a new user namespace" }
        else
            .{
                .name = "uid_map",
                .status = .warn,
                .detail = try f(arena, "user namespace created but id mapping denied ({s}){s}", .{
                    try probe_mod.deniedMaps(arena, p),
                    if (p.apparmor_restrict_userns orelse 0 != 0) try f(arena, "; likely due to kernel.apparmor_restrict_unprivileged_userns={d} (see above)", .{p.apparmor_restrict_userns.?}) else "",
                }),
                // The sysctl line above already carries the AppArmor fix.
                .hint = if (p.apparmor_restrict_userns == null) "check the LSM policy for user namespaces (AppArmor/SELinux)" else null,
            });
    try l.append(arena, if (p.overlay_userns)
        .{ .name = "overlayfs", .status = .ok, .detail = "overlay mounts work inside a user namespace" }
    else if (!p.overlayfs)
        .{ .name = "overlayfs", .status = .warn, .detail = "overlay filesystem missing", .hint = "sudo modprobe overlay" }
    else if (p.stages.overlay == .failed)
        .{ .name = "overlayfs", .status = .warn, .detail = try f(arena, "overlay available but the mount failed inside this account's user namespace ({s})", .{probe_mod.errnoName(&eb, p.stages.overlay.failed)}) }
    else
        .{ .name = "overlayfs", .status = .warn, .detail = "overlay available; mount in a user namespace " ++ skipped });

    // confinement
    // Each sentence below states only what the probe child did.
    if (p.user_namespaces and p.userns_mapped)
        try l.append(arena, if (p.pivot_root_overlay)
            .{ .name = "pivot_root", .status = .ok, .detail = "pivot_root into an overlay worked in a private mount namespace; the old root was detached" }
        else if (p.pivot_root)
            .{ .name = "pivot_root", .status = .warn, .detail = "pivot_root worked only into the tmpfs fallback (the overlay mount failed); no overlay pivot" }
        else if (p.stages.mountns == .failed)
            .{ .name = "pivot_root", .status = .warn, .detail = try f(arena, "unshare(CLONE_NEWNS) failed ({s}); no mounts were tried", .{probe_mod.errnoName(&eb, p.stages.mountns.failed)}) }
        else if (!p.mount_private)
            .{ .name = "pivot_root", .status = .warn, .detail = try f(arena, "mount propagation could not be made private{s}; no mounts were tried", .{try E.paren(arena, p.stages.private, "", "")}) }
        else if (p.stages.scratch == .failed)
            .{ .name = "pivot_root", .status = .warn, .detail = try f(arena, "probe could not run: scratch dir setup failed ({s}); no mounts were tried", .{probe_mod.errnoName(&eb, p.stages.scratch.failed)}) }
        else if (!p.userns_mount and p.stages.tmpfs == .failed)
            .{ .name = "pivot_root", .status = .warn, .detail = try f(arena, "tmpfs mount denied in the user namespace ({s}); pivot_root not tried", .{probe_mod.errnoName(&eb, p.stages.tmpfs.failed)}) }
        else if (!p.userns_mount)
            .{ .name = "pivot_root", .status = .warn, .detail = skipped }
        else
            .{ .name = "pivot_root", .status = .warn, .detail = try f(arena, "pivot_root, or detaching the old root after it, failed{s}", .{try E.paren(arena, p.stages.pivot_root, "", "")}) });
    try l.append(arena, if (setup_failed)
        .{ .name = "landlock", .status = .warn, .detail = try f(arena, "ABI {d}; enforcing a ruleset " ++ skipped, .{p.landlock_abi}) }
    else if (p.landlock_enforced)
        .{ .name = "landlock", .status = .ok, .detail = try f(arena, "ABI {d}; a filesystem ruleset was enforced (network rules not probed)", .{p.landlock_abi}) }
    else if (p.landlock_abi > 0)
        .{ .name = "landlock", .status = .warn, .detail = try f(arena, "ABI {d} reported but enforcing a ruleset failed", .{p.landlock_abi}) }
    else
        .{ .name = "landlock", .status = .warn, .detail = "unavailable", .hint = "kernel 5.13+ with landlock in the lsm= boot parameter" });
    try l.append(arena, if (setup_failed)
        .{ .name = "seccomp", .status = .warn, .detail = "installing a filter " ++ skipped }
    else if (p.seccomp)
        .{ .name = "seccomp", .status = .ok, .detail = "seccomp filters can be installed (an allow-all test filter after no_new_privs)" }
    else
        .{ .name = "seccomp", .status = .warn, .detail = "installing a seccomp filter failed; no syscall denylist" });
    if (p.probe_cleanup == .failed)
        try l.append(arena, .{
            .name = "probe cleanup",
            .status = .warn,
            .detail = try f(arena, "could not remove the probe's scratch dir {s} ({s})", .{ p.probe_leftover orelse "?", probe_mod.errnoName(&eb, p.probe_cleanup.failed) }),
            .hint = if (p.probe_leftover) |left| try f(arena, "inspect and remove it: rm -r {s}", .{left}) else null,
        });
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

    if (p.agent) |ag| try agentChecks(arena, &l, ag, p.busybox != null and p.busybox_static);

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
    if (p.run_dir_state) |st_raw| {
        // Root mode: the daemon makes its run dir 0755 and the unit's
        // RuntimeDirectoryMode is 0750; only a group/other write bit is
        // unsafe there. Rootless keeps the exact-0700 rule.
        const root_mode_ok = st_raw == .bad_mode and p.mode == .root and
            p.run_dir_mode != null and (p.run_dir_mode.? & 0o022) == 0;
        const st = if (root_mode_ok) .ok else st_raw;
        const c: Check = switch (st) {
            .ok => .{ .name = "run dir", .status = .ok, .detail = try f(arena, "{s} (mode {o:0>4}, ours)", .{ p.run_dir, p.run_dir_mode orelse 0 }) },
            .bad_path => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} must be an absolute path without '..'", .{p.run_dir}), .hint = "set PELICAN_RUN_DIR to an absolute path" },
            .unsafe_ancestor => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} has an ancestor (mode {o:0>4}) that other users could write or own; the path could be swapped", .{ p.run_dir, p.run_dir_mode orelse 0 }), .hint = "use a run dir whose parents are root-owned or yours, and not group/other-writable unless sticky (like /tmp)" },
            // Root: the shipped unit makes it 0750 group pelican (the
            // socket group must reach the socket); a daemon started by hand
            // makes it 0755 (the socket's own 0600/0660 guards it).
            .creatable => .{ .name = "run dir", .status = .ok, .detail = try f(arena, "{s} (will be created {s})", .{ p.run_dir, if (p.mode == .root) "0750 group pelican by the systemd unit, 0755 by a daemon started by hand" else "0700" }) },
            .parent_unwritable => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} cannot be created", .{p.run_dir}), .hint = "set PELICAN_RUN_DIR or XDG_RUNTIME_DIR to a directory you own" },
            .not_dir => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s}: it or a component on the way is a symlink or not a directory", .{p.run_dir}), .hint = "use a path made only of real directories" },
            .not_owned => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} is owned by another user (possible squatting)", .{p.run_dir}), .hint = "remove it as root, or set PELICAN_RUN_DIR" },
            .bad_mode => .{ .name = "run dir", .status = .fail, .detail = try f(arena, "{s} has mode {o:0>4}; needs {s}", .{ p.run_dir, p.run_dir_mode orelse 0, if (p.mode == .root) "no group or other write bit" else "exactly 0700" }), .hint = if (p.mode == .root)
                // Others could already have planted entries: never bless it with chmod.
                try f(arena, "others could have planted entries in it: stop the daemon, remove {s} (rm -r) and start the daemon again so it is recreated", .{p.run_dir})
            else
                try f(arena, "chmod 700 {s}", .{p.run_dir}) },
        };
        if (c.status == .fail) usable = false;
        try l.append(arena, c);
    }

    return .{ .usable = usable, .rung = p.rung, .claim = p.rung.claim(), .checks = try l.toOwnedSlice(arena), .probe = p };
}

/// "agent image" (can `pelican image create agent` work here?) plus one line
/// per agent CLI with its version. Never fatal: they gate turns, not pelican.
fn agentChecks(arena: std.mem.Allocator, l: *std.ArrayList(Check), ag: agents.Host, busybox_ok: bool) error{OutOfMemory}!void {
    const f = std.fmt.allocPrint;
    var missing: std.ArrayList(u8) = .empty;
    var pkgs: std.ArrayList(u8) = .empty;
    if (ag.git == null) {
        try missing.appendSlice(arena, "git, ");
        try pkgs.appendSlice(arena, " git");
    }
    if (ag.certs == null) {
        try missing.appendSlice(arena, "CA certificates, ");
        try pkgs.appendSlice(arena, " ca-certificates");
    }
    if (ag.bash == null) {
        try missing.appendSlice(arena, "bash, ");
        try pkgs.appendSlice(arena, " bash");
    }
    if (!busybox_ok) {
        try missing.appendSlice(arena, "static busybox, ");
        try pkgs.appendSlice(arena, " busybox-static");
    }
    if (missing.items.len == 0) {
        try l.append(arena, .{ .name = "agent image", .status = .ok, .detail = try f(arena, "can be built: git {s}{s}, certs {s}, ssh {s}, rg {s}", .{
            ag.git.?.real,
            if (ag.git_remote_http == null) " (no git-remote-http: https remotes will not work)" else " + https",
            ag.certs.?.real,
            if (ag.ssh) |t| t.real else "absent",
            if (ag.rg) |t| t.real else "absent",
        }) });
    } else {
        try l.append(arena, .{ .name = "agent image", .status = .warn, .detail = try f(arena, "cannot be built: missing {s}", .{missing.items[0 .. missing.items.len - 2]}), .hint = try f(arena, "sudo apt install{s}", .{pkgs.items}) });
    }
    inline for (.{ .{ "claude", "curl -fsSL https://claude.ai/install.sh | bash" }, .{ "codex", "npm install -g @openai/codex" } }) |k| {
        const t: ?agents.Tool = @field(ag, k[0]);
        try l.append(arena, if (t) |x|
            .{ .name = k[0], .status = .ok, .detail = try f(arena, "{s} ({s})", .{ x.version orelse "version unknown", x.real }) }
        else
            .{ .name = k[0], .status = .warn, .detail = "not found in PATH or ~/.local/bin; turns with this agent are unavailable", .hint = k[1] });
    }
}

pub fn writeText(w: *std.Io.Writer, r: Report) std.Io.Writer.Error!void {
    try w.print("pelican doctor\n\n", .{});
    for (r.checks) |c| {
        try w.print("  {s} {s}: {s}\n", .{ c.status.mark(), c.name, c.detail });
        if (c.hint) |h| if (c.status != .ok) try w.print("      fix: {s}\n", .{h});
    }
    try w.print("\nisolation rung: {s}\n  (probed from this shell; the daemon reports its own in `pelican status`)\n  {s}\n", .{ @tagName(r.rung), r.claim });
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
    var data_flag: ?[]const u8 = null;
    var k: usize = 0;
    while (k < args.len) : (k += 1) {
        const a = args[k];
        if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, a, "--data-dir")) {
            k += 1;
            if (k == args.len or args[k].len == 0) {
                try ctx.err.print("pelican doctor: --data-dir needs a directory\nusage: pelican doctor [--json] [--data-dir <dir>]\n", .{});
                return exit.usage;
            }
            data_flag = args[k];
        } else if (std.mem.startsWith(u8, a, "--data-dir=")) {
            data_flag = a["--data-dir=".len..];
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try ctx.out.print("usage: pelican doctor [--json] [--data-dir <dir>]\nChecks what this host allows and which isolation rung pelican will use.\n--data-dir: check the data dir a daemon started with that flag would use.\nExit 0 if pelican can run here, 1 if not.\n", .{});
            return exit.ok;
        } else {
            try ctx.err.print("pelican doctor: unknown argument '{s}'\nusage: pelican doctor [--json] [--data-dir <dir>]\n", .{a});
            return exit.usage;
        }
    }
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var p = try probe_mod.probeWith(arena, ctx.env);
    // The data dir the daemon would pick (flag > env > runtime.data_dir >
    // default), with the daemon's own refusals (jf2-root2).
    const dd = dataDirVerdict(arena, ctx.io, ctx.env, data_flag, p.data_dir);
    if (!std.mem.eql(u8, dd.dir, p.data_dir)) try probe_mod.setDataDir(arena, &p, dd.dir);
    // Configured [agents] paths first; as root no HOME search and only
    // files owned by root (or SUDO_UID) count.
    var lookup = agents.Lookup.forProcess(ctx.env);
    if (configAgents(arena, ctx)) |ag| {
        lookup.claude_path = ag.claude;
        lookup.codex_path = ag.codex;
    }
    p.agent = try agents.find(arena, ctx.io, lookup);
    var r = try buildReport(arena, p);
    // The claude/codex lines say what the daemon will run, not this shell.
    r.checks = try daemonCliChecks(arena, r.checks, p.agent.?, try daemonView(arena, ctx.io, ctx.env, lookup));
    r.checks = try agentImageCheck(arena, ctx, r.checks, dd.dir);
    r.checks = try networkCheck(arena, r.checks, configNetwork(arena, ctx));
    r.checks = try credsCheck(arena, r.checks, configAgents(arena, ctx));
    r.checks = try metricsCheck(arena, r.checks, configMetrics(arena, ctx));
    r.checks = try mcpCheck(arena, r.checks, configFull(arena, ctx));
    r.checks = try isolationCheck(arena, ctx, r.checks, configFull(arena, ctx), r.rung);
    r.checks = try keyFileChecks(arena, r.checks, configAgents(arena, ctx), daemonUid(arena, ctx.env) orelse std.os.linux.geteuid());
    r.checks = try withDrift(arena, ctx.io, ctx.env, r.checks);
    if (dd.problem) |c| {
        r.checks = try std.mem.concat(arena, Check, &.{ r.checks, &.{c} });
        r.usable = false;
    }
    if (json) try writeJson(ctx.out, r) else try writeText(ctx.out, r);
    return if (r.usable) exit.ok else exit.failure;
}

/// What the daemon will run for each agent CLI (agents.resolveDaemonCli,
/// the resolver the daemon's turns use): the configured `[agents]` path,
/// else its own PATH, never a HOME dir.
pub const DaemonView = struct {
    claude: agents.Resolved = .not_found,
    codex: agents.Resolved = .not_found,
    claude_configured: []const u8 = "",
    codex_configured: []const u8 = "",
    /// Which PATH was searched, for the message.
    source: []const u8,
    /// Set when the daemon runs but its PATH cannot be known (its
    /// environment is unreadable to this user): nothing was resolved.
    unknown: ?[]const u8 = null,
};

/// systemd's PATH for a system service (what the shipped unit gets).
pub const systemd_service_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The running daemon is the process on the other end of its socket
/// (SO_PEERCRED, not a pid file); its PATH comes from /proc/<pid>/environ.
/// No daemon: as root, systemd's service PATH; else this shell's PATH (a
/// rootless daemon started from a shell inherits it).
fn daemonView(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, shell: agents.Lookup) !DaemonView {
    var path: []const u8 = shell.path_env;
    var source: []const u8 = "this shell's PATH (no daemon is running; a rootless daemon uses the PATH it was started with)";
    var privileged = std.os.linux.geteuid() == 0;
    if (privileged) {
        path = systemd_service_path;
        source = "systemd's PATH for the service (no daemon is running)";
    }
    var v: DaemonView = .{ .claude_configured = shell.claude_path, .codex_configured = shell.codex_path, .source = source };
    const socks = client.socketCandidates(arena, env) catch &.{};
    for (socks) |sock| {
        const peer = client.daemonPeer(sock) catch |e| switch (e) {
            error.NoDaemon => continue,
            error.AccessDenied => {
                v.unknown = try std.fmt.allocPrint(arena, "a daemon listens on {s} but this user may not connect to it; run doctor as the daemon's user (root for a system install)", .{sock});
                break;
            },
            error.UntrustedDaemon => continue,
        };
        privileged = peer.uid == 0;
        // procfs stats as size 0: read to EOF (readProc), never by size.
        const env_path = try std.fmt.allocPrintSentinel(arena, "/proc/{d}/environ", .{peer.pid}, 0);
        const env_buf = try arena.alloc(u8, 256 * 1024);
        const environ = platform.sys.readProc(env_path, env_buf) catch |e| {
            v.unknown = try std.fmt.allocPrint(arena, "can't read the environment of the running daemon (pid {d}, {s}: {s}); run doctor as root or as the daemon's user", .{ peer.pid, env_path, @errorName(e) });
            break;
        };
        const found = environPath(environ);
        path = found orelse agents.daemon_default_path;
        v.source = if (found != null)
            try std.fmt.allocPrint(arena, "the running daemon's PATH (pid {d})", .{peer.pid})
        else if (environ.len == 0)
            try std.fmt.allocPrint(arena, "the built-in PATH {s} (the running daemon, pid {d}, has an empty environment)", .{ agents.daemon_default_path, peer.pid })
        else
            try std.fmt.allocPrint(arena, "the built-in PATH {s} (the running daemon, pid {d}, has no PATH in its environment)", .{ agents.daemon_default_path, peer.pid });
        break;
    }
    // A configured path does not depend on PATH: resolve it even when the
    // daemon's environment is unknown.
    if (v.unknown == null or shell.claude_path.len > 0) v.claude = try agents.resolveDaemonCli(arena, io, false, shell.claude_path, path, privileged);
    if (v.unknown == null or shell.codex_path.len > 0) v.codex = try agents.resolveDaemonCli(arena, io, true, shell.codex_path, path, privileged);
    return v;
}

/// PATH from a NUL-separated /proc/<pid>/environ (the last one wins, as
/// getenv's first match is not guaranteed); null when there is none.
pub fn environPath(environ: []const u8) ?[]const u8 {
    var path: ?[]const u8 = null;
    var it = std.mem.splitScalar(u8, environ, 0);
    while (it.next()) |kv| if (std.mem.startsWith(u8, kv, "PATH=")) {
        path = kv[5..];
    };
    return path;
}

test "environPath: PATH from an environ block, null when absent or empty" {
    try std.testing.expectEqualStrings("/a:/b", environPath("HOME=/root\x00PATH=/a:/b\x00X=1\x00").?);
    try std.testing.expect(environPath("") == null);
    try std.testing.expect(environPath("HOME=/\x00") == null);
}

/// Replace the claude/codex lines (found from this shell) with what the
/// daemon will run; a CLI only this shell finds is a warning with the
/// `[agents]` line that fixes it.
pub fn daemonCliChecks(arena: std.mem.Allocator, checks: []const Check, shell: agents.Host, v: DaemonView) ![]const Check {
    const f = std.fmt.allocPrint;
    var l: std.ArrayList(Check) = .empty;
    for (checks) |c| {
        const is_claude = std.mem.eql(u8, c.name, "claude");
        if (!is_claude and !std.mem.eql(u8, c.name, "codex")) {
            try l.append(arena, c);
            continue;
        }
        const d = if (is_claude) v.claude else v.codex;
        const s = if (is_claude) shell.claude else shell.codex;
        const conf = if (is_claude) v.claude_configured else v.codex_configured;
        const name = c.name;
        if (d == .ok) {
            const t = d.ok;
            try l.append(arena, .{ .name = name, .status = .ok, .detail = if (conf.len > 0)
                try f(arena, "{s} ({s}), set by agents.{s}", .{ t.version orelse "version unknown", t.real, name })
            else
                try f(arena, "{s} ({s}), as the daemon finds it on {s}", .{ t.version orelse "version unknown", t.real, v.source }) });
        } else if (d == .wrapper) {
            try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "the daemon finds a wrapper script for {s}, not its native binary; turns with this agent fail", .{name}), .hint = try f(arena, "set agents.{s} = \"/path/to/native/{s}\" in pelican.toml", .{ name, name }) });
        } else if (conf.len > 0) {
            try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "agents.{s} = \"{s}\" is not an executable file the daemon can use (as root: owned by root); turns with this agent fail", .{ name, conf }), .hint = try f(arena, "point agents.{s} in pelican.toml at the installed binary", .{name}) });
        } else if (v.unknown) |why| {
            try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "unknown whether the daemon finds it: {s}", .{why}), .hint = try f(arena, "or set agents.{s} in pelican.toml to pin the binary", .{name}) });
        } else if (s) |t| {
            // claude: the stable link (not the versioned file an update
            // replaces); codex: the native binary behind the npm wrapper.
            const pin = if (is_claude) t.path else t.real;
            try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "found at {s} from this shell, but the daemon will not find it on {s}; turns with this agent fail", .{ t.path, v.source }), .hint = try f(arena, "set agents.{s} = \"{s}\" in pelican.toml, then restart the daemon", .{ name, pin }) });
        } else try l.append(arena, c);
    }
    return l.items;
}

/// The data dir a daemon would use and, when it would refuse to start, why
/// (the daemon's checks: an absolute path; runtime.data_dir never hides
/// instances still under the old dir).
pub const DataDirVerdict = struct { dir: []const u8, problem: ?Check = null };

pub fn dataDirVerdict(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, flag: ?[]const u8, default_dir: []const u8) DataDirVerdict {
    const f = std.fmt.allocPrint;
    const env_dir: ?[]const u8 = if (env.get("PELICAN_DATA_DIR")) |d| (if (d.len > 0) d else null) else null;
    const current = flag orelse env_dir orelse default_dir;
    if (!std.fs.path.isAbsolute(current))
        return .{ .dir = current, .problem = .{ .name = "data dir (config)", .status = .fail, .detail = f(arena, "{s} must be an absolute path", .{current}) catch "data dir must be an absolute path", .hint = if (flag != null) "pass --data-dir an absolute path" else "set PELICAN_DATA_DIR to an absolute path" } };
    const cfg_dir = config.configDataDir(arena, io, env);
    return switch (config.pickDataDir(io, current, flag == null and env_dir == null, cfg_dir)) {
        .keep => .{ .dir = current },
        .use => |d| .{ .dir = d },
        .relative => .{ .dir = current, .problem = .{ .name = "data dir (config)", .status = .fail, .detail = f(arena, "runtime.data_dir = \"{s}\" must be an absolute path; the daemon refuses to start", .{cfg_dir}) catch "runtime.data_dir must be absolute", .hint = "set runtime.data_dir to an absolute path, or remove it" } },
        .stranded => .{ .dir = current, .problem = .{ .name = "data dir (config)", .status = .fail, .detail = f(arena, "runtime.data_dir = {s}, but instances exist under the old data dir {s}/instances; the daemon refuses to start (it would not see them)", .{ cfg_dir, current }) catch "instances stranded under the old data dir", .hint = f(arena, "stop the daemon and move {s}/* to {s}/, or remove runtime.data_dir", .{ current, cfg_dir }) catch null } },
    };
}

test "jf2-root2: doctor's data dir verdict follows the daemon (flag > env > config; relative and stranded refused)" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = testing.io;
    const cwd = std.Io.Dir.cwd();
    const root = try std.fmt.allocPrint(a, "/tmp/pelican-jf2r2-doctor-{d}", .{std.os.linux.getpid()});
    defer cwd.deleteTree(io, root) catch {};
    const etc = try std.fs.path.join(a, &.{ root, "etc" });
    const old = try std.fs.path.join(a, &.{ root, "old" });
    const new = try std.fs.path.join(a, &.{ root, "new" });
    try cwd.createDirPath(io, etc);
    var env = std.process.Environ.Map.init(a);
    try env.put("PELICAN_CONFIG_DIR", etc);
    const cfgp = try std.fs.path.join(a, &.{ etc, "pelican.toml" });
    try cwd.writeFile(io, .{ .sub_path = cfgp, .data = try std.fmt.allocPrint(a, "[runtime]\ndata_dir = \"{s}\"\n", .{new}) });
    var v = dataDirVerdict(a, io, &env, null, old);
    try testing.expectEqualStrings(new, v.dir);
    try testing.expect(v.problem == null);
    // An instance under the old dir: refused, as the daemon does.
    try cwd.createDirPath(io, try std.fs.path.join(a, &.{ old, "instances", "web" }));
    v = dataDirVerdict(a, io, &env, null, old);
    try testing.expect(v.problem != null and v.problem.?.status == .fail);
    try testing.expect(std.mem.indexOf(u8, v.problem.?.detail, "old data dir") != null);
    // --data-dir wins over the config (no stranded question then).
    v = dataDirVerdict(a, io, &env, old, "/var/lib/pelican");
    try testing.expectEqualStrings(old, v.dir);
    try testing.expect(v.problem == null);
    v = dataDirVerdict(a, io, &env, "rel/dir", old);
    try testing.expect(v.problem != null);
    // A relative runtime.data_dir is refused.
    try cwd.writeFile(io, .{ .sub_path = cfgp, .data = "[runtime]\ndata_dir = \"rel\"\n" });
    v = dataDirVerdict(a, io, &env, null, new);
    try testing.expect(v.problem != null and std.mem.indexOf(u8, v.problem.?.detail, "absolute") != null);
}

/// jf2-agentpath: an `agent` image built before it carried bash.
fn agentImageCheck(arena: std.mem.Allocator, ctx: *Ctx, checks: []const Check, dd: []const u8) ![]const Check {
    const why = images.agentImageProblem(arena, ctx.io, dd, "agent") orelse return checks;
    return try std.mem.concat(arena, Check, &.{ checks, &.{.{ .name = "agent image (built)", .status = .warn, .detail = why }} });
}

/// security.network from the config file the daemon would read; null when
/// it cannot be read (doctor still runs).
fn configAgents(arena: std.mem.Allocator, ctx: *Ctx) ?config.Agents {
    const path = config.resolvePath(arena, ctx.env, null) catch return null;
    var d: config.Diag = .{};
    const cfg = config.loadFile(arena, ctx.io, path, &d) catch return null;
    return cfg.agents;
}

fn configFull(arena: std.mem.Allocator, ctx: *Ctx) ?config.Config {
    const path = config.resolvePath(arena, ctx.env, null) catch return null;
    var d: config.Diag = .{};
    return config.loadFile(arena, ctx.io, path, &d) catch null;
}

/// d5-mcp: a remote `[agents.mcp.<name>]` server (url) that the instance
/// network policy blocks: network = "deny", or "allow" without its host in
/// security.egress_allow (an empty list allows any public host).
fn mcpCheck(arena: std.mem.Allocator, checks: []const Check, cfg: ?config.Config) error{OutOfMemory}![]const Check {
    const c = cfg orelse return checks;
    var out: std.ArrayList(Check) = .empty;
    try out.appendSlice(arena, checks);
    for (c.agent_mcp) |s| {
        if (s.url.len == 0) continue;
        const host = urlHost(s.url);
        const blocked = switch (c.security.network) {
            .deny => true,
            .allow => !allowListed(c.security.egress_allow, host),
            .host => false,
        };
        if (!blocked) continue;
        try out.append(arena, .{
            .name = "agent mcp",
            .status = .warn,
            .detail = try std.fmt.allocPrint(arena, "[agents.mcp.{s}] {s}: unreachable from instances ({s})", .{ s.name, s.url, if (c.security.network == .deny) "security.network = \"deny\"" else "its host is not in security.egress_allow" }),
            .hint = try std.fmt.allocPrint(arena, "set security.network = \"allow\" and add \"{s}\" to security.egress_allow", .{host}),
        });
    }
    return out.items;
}

fn urlHost(url: []const u8) []const u8 {
    const s = std.mem.indexOf(u8, url, "://") orelse return "";
    var rest = url[s + 3 ..];
    if (std.mem.indexOfAny(u8, rest, "/?#")) |e| rest = rest[0..e];
    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| rest = rest[at + 1 ..];
    if (rest.len > 0 and rest[0] == '[') return if (std.mem.indexOfScalar(u8, rest, ']')) |e| rest[1..e] else "";
    if (std.mem.lastIndexOfScalar(u8, rest, ':')) |c| rest = rest[0..c];
    return rest;
}

/// The egress proxy's host match (egress/policy.zig): exact, "*.suffix", "*", empty = any.
fn allowListed(list: []const []const u8, host: []const u8) bool {
    if (list.len == 0) return true;
    for (list) |e| {
        if (std.mem.eql(u8, e, "*") or std.ascii.eqlIgnoreCase(e, host)) return true;
        if (std.mem.startsWith(u8, e, "*.") and host.len > e.len - 1 and std.ascii.endsWithIgnoreCase(host, e[1..])) return true;
    }
    return false;
}

test "mcpCheck: warns for remote MCP servers the network policy blocks" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const mcp = [_]config.AgentMcp{ .{ .name = "local", .command = "x" }, .{ .name = "gh", .url = "https://api.github.com/mcp" } };
    const deny = try mcpCheck(a, &.{}, .{ .agent_mcp = &mcp });
    try testing.expectEqual(@as(usize, 1), deny.len);
    try testing.expect(std.mem.indexOf(u8, deny[0].detail, "deny") != null);
    const listed = try mcpCheck(a, &.{}, .{ .agent_mcp = &mcp, .security = .{ .network = .allow, .egress_allow = &.{"*.github.com"} } });
    try testing.expectEqual(@as(usize, 0), listed.len);
    const missing = try mcpCheck(a, &.{}, .{ .agent_mcp = &mcp, .security = .{ .network = .allow, .egress_allow = &.{"api.anthropic.com"} } });
    try testing.expectEqual(@as(usize, 1), missing.len);
    try testing.expect(std.mem.indexOf(u8, missing[0].hint.?, "api.github.com") != null);
    try testing.expectEqual(@as(usize, 0), (try mcpCheck(a, &.{}, .{ .agent_mcp = &mcp, .security = .{ .network = .host } })).len);
}

fn configNetwork(arena: std.mem.Allocator, ctx: *Ctx) ?config.Network {
    const path = config.resolvePath(arena, ctx.env, null) catch return null;
    var d: config.Diag = .{};
    const cfg = config.loadFile(arena, ctx.io, path, &d) catch return null;
    return cfg.security.network;
}

fn configMetrics(arena: std.mem.Allocator, ctx: *Ctx) ?config.Metrics {
    const path = config.resolvePath(arena, ctx.env, null) catch return null;
    var d: config.Diag = .{};
    const cfg = config.loadFile(arena, ctx.io, path, &d) catch return null;
    return cfg.metrics;
}

/// c4-top: the Prometheus endpoint has no auth; warn unless it listens on
/// loopback only.
fn metricsCheck(arena: std.mem.Allocator, checks: []const Check, m: ?config.Metrics) error{OutOfMemory}![]const Check {
    const mc = m orelse return checks;
    if (mc.listen.len == 0) return checks;
    const addr = config.listen.parse(mc.listen);
    if (addr != null and addr.?.loopback()) return checks;
    const out = try arena.alloc(Check, checks.len + 1);
    @memcpy(out[0..checks.len], checks);
    out[checks.len] = .{
        .name = "metrics",
        .status = .warn,
        .detail = if (mc.token_file.len > 0)
            try std.fmt.allocPrint(arena, "metrics.listen = \"{s}\" is not loopback: the bearer token (metrics.token_file) travels in clear over plain HTTP{s}", .{ mc.listen, if (mc.per_instance) "; with it a scraper reads every owner's instance names and usage" else "" })
        else
            try std.fmt.allocPrint(arena, "metrics.listen = \"{s}\" is not loopback and has no metrics.token_file: anyone who can reach it reads host-wide totals (instance counts, turns, queue waits, memory)", .{mc.listen}),
        .hint = "listen on 127.0.0.1 (or ::1) and scrape through an ssh tunnel or a local agent",
    };
    return out;
}

/// p6-iso: which IsolationBackend the daemon would use and its caps. For
/// `extension:<name>` the helper is resolved and probed here too (as root:
/// dropped to uid/gid 65534; the daemon probes as security.sandbox_user and
/// `pelican status` shows its own result).
fn isolationCheck(arena: std.mem.Allocator, ctx: *Ctx, checks: []const Check, cfg: ?config.Config, rung: Rung) error{OutOfMemory}![]const Check {
    const backend = if (cfg) |c| c.isolation.backend else "namespaces";
    const ext_iso = @import("../extensions/isolation.zig");
    const iso_backend = @import("../isolation/backend.zig");
    var c: Check = .{ .name = "isolation backend", .status = .ok, .detail = "" };
    if (config.isolationExtension(backend)) |ename| {
        const path = config.resolvePath(arena, ctx.env, null) catch "";
        const dir = std.fs.path.dirname(path) orelse ".";
        switch (ext_iso.resolve(arena, ctx.io, dir, ename)) {
            .problem => |why| {
                c.status = .fail;
                c.detail = try std.fmt.allocPrint(arena, "{s}: unavailable: {s}", .{ backend, why });
                c.hint = "define [extensions.<name>] (pelican.toml or extensions.d) with a command whose hello lists the capability \"isolation\" (docs/EXTENSIONS.md), or set isolation.backend = \"namespaces\"";
            },
            .helper => |h| {
                const root = std.os.linux.geteuid() == 0;
                const pr = iso_backend.ext.probe(arena, &h, if (root and !h.privileged) .{ .uid = 65534, .gid = 65534 } else null);
                if (pr.err.len > 0) {
                    c.status = .fail;
                    c.detail = try std.fmt.allocPrint(arena, "{s}: probe failed: {s}", .{ backend, pr.err });
                } else {
                    c.detail = try std.fmt.allocPrint(arena, "{s}: caps {s}", .{ backend, ext_iso.describeCaps(arena, pr.declared, pr.verified) });
                }
            },
        }
    } else {
        const b: iso_backend.Backend = .{};
        const caps = b.probe(rung);
        c.detail = try std.fmt.allocPrint(arena, "namespaces (rung {s}): {s}", .{ @tagName(rung), ext_iso.describeCaps(arena, caps, caps) });
    }
    return std.mem.concat(arena, Check, &.{ checks, &.{c} });
}

/// `checks` plus a warning when the config shares the host network.
fn networkCheck(arena: std.mem.Allocator, checks: []const Check, net: ?config.Network) error{OutOfMemory}![]const Check {
    if (net != .host) return checks;
    const out = try arena.alloc(Check, checks.len + 1);
    @memcpy(out[0..checks.len], checks);
    out[checks.len] = .{
        .name = "network",
        .status = .warn,
        .detail = "security.network = \"host\": instances share the host network namespace (host 127.0.0.1 services and abstract unix sockets are reachable)",
        .hint = "set security.network = \"allow\" (egress proxy with egress_allow) or \"deny\"",
    };
    return out;
}

/// a2-creds: a ChatGPT login for codex (`agents.creds.codex_auth_json_file`)
/// cannot go through the credential gateway; it is copied into every codex
/// instance, which can read it. Warn when it is the codex credential.
fn credsCheck(arena: std.mem.Allocator, checks: []const Check, ag: ?config.Agents) error{OutOfMemory}![]const Check {
    const a = ag orelse return checks;
    if (a.@"creds.codex_auth_json_file".len == 0 or a.@"creds.openai_api_key_file".len > 0) return checks;
    const out = try arena.alloc(Check, checks.len + 1);
    @memcpy(out[0..checks.len], checks);
    out[checks.len] = .{
        .name = "agent creds",
        .status = .warn,
        .detail = "codex creds: auth.json mode (agents.creds.codex_auth_json_file): the ChatGPT login is copied into every codex instance's agent home; the instance (and whoever drives it) can read it, and codex reaches OpenAI past the gateway (no [providers.openai] grants, models or budgets; agents.max_tokens_per_day not enforced for codex)",
        .hint = "switch to the gateway key mode: agents.creds.openai_api_key_file (API keys stay in the daemon behind the credential gateway)",
    };
    return out;
}

/// The uid of the running daemon (its socket's peer), or null.
fn daemonUid(arena: std.mem.Allocator, env: *const std.process.Environ.Map) ?u32 {
    const socks = client.socketCandidates(arena, env) catch return null;
    for (socks) |sock| {
        const peer = client.daemonPeer(sock) catch continue;
        return peer.uid;
    }
    return null;
}

/// Per agent: the `[agents.creds]` key file the daemon (uid `daemon_uid`)
/// reads at each turn exists, is a regular file (not a symlink), is owned
/// by the daemon user and is 0600-like; or no key is configured (turns
/// fail up front). Nothing is read: only lstat'ed.
pub fn keyFileChecks(arena: std.mem.Allocator, checks: []const Check, ag_opt: ?config.Agents, daemon_uid: u32) error{OutOfMemory}![]const Check {
    const ag = ag_opt orelse return checks;
    const f = std.fmt.allocPrint;
    var l: std.ArrayList(Check) = .empty;
    try l.appendSlice(arena, checks);
    const Item = struct { agent: []const u8, keys: [2][]const u8, paths: [2][]const u8, base_url: []const u8 };
    const items = [_]Item{
        .{ .agent = "claude", .keys = .{ "claude_api_key_file", "claude_oauth_token_file" }, .paths = .{ ag.@"creds.claude_api_key_file", ag.@"creds.claude_oauth_token_file" }, .base_url = ag.claude_base_url },
        .{ .agent = "codex", .keys = .{ "openai_api_key_file", "codex_auth_json_file" }, .paths = .{ ag.@"creds.openai_api_key_file", ag.@"creds.codex_auth_json_file" }, .base_url = ag.codex_base_url },
    };
    for (items) |it| {
        const name = try f(arena, "{s} key", .{it.agent});
        // The daemon reads the first one set (turn.readCreds).
        const idx: ?usize = if (it.paths[0].len > 0) 0 else if (it.paths[1].len > 0) 1 else null;
        const i = idx orelse {
            if (it.base_url.len > 0) {
                try l.append(arena, .{ .name = name, .status = .ok, .detail = try f(arena, "no key file; agents.{s}_base_url is set (the endpoint there must hold the key)", .{it.agent}) });
            } else try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "no API key configured for {s}: its turns are refused", .{it.agent}), .hint = try f(arena, "set [agents.creds] {s} = \"/path/to/key\" (mode 0600, owned by the daemon user) in pelican.toml, then pelican config reload", .{it.keys[0]}) });
            continue;
        };
        const key = it.keys[i];
        const path = it.paths[i];
        var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
        const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch {
            try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "agents.creds.{s}: path too long", .{key}) });
            continue;
        };
        const linux = std.os.linux;
        var st: linux.Statx = undefined;
        const rc = linux.statx(linux.AT.FDCWD, z, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true }, &st);
        const e = linux.errno(rc);
        if (e != .SUCCESS) {
            try l.append(arena, .{ .name = name, .status = .warn, .detail = if (e == .ACCES)
                try f(arena, "agents.creds.{s} = \"{s}\": this user cannot check it ({s}); run doctor as the daemon's user", .{ key, path, @tagName(e) })
            else
                try f(arena, "agents.creds.{s} = \"{s}\": the daemon cannot read it ({s}); its turns fail", .{ key, path, @tagName(e) }), .hint = if (e == .NOENT) "create the file (one line: the key), mode 0600, owned by the daemon user" else null });
            continue;
        }
        const mode: u32 = st.mode;
        const why: ?[]const u8 = if (!linux.S.ISREG(mode))
            "is not a regular file (a symlink is refused)"
        else if (st.uid != daemon_uid)
            try f(arena, "is owned by uid {d}, not the daemon user (uid {d})", .{ st.uid, daemon_uid })
        else if (mode & 0o077 != 0)
            try f(arena, "has mode {o}: group/other bits must be off (chmod 600)", .{mode & 0o777})
        else if (mode & 0o400 == 0)
            "is not readable by its owner (chmod 600)"
        else
            null;
        // Another user sees only what its own permissions allow (a parent
        // directory it cannot search hides the file from it, not from the
        // daemon); say so.
        const me = linux.geteuid();
        const as = if (me != 0 and me != daemon_uid) try f(arena, " (checked as uid {d}: doctor sees only what this user can see; run it as root or the daemon's user)", .{me}) else "";
        if (why) |w| {
            try l.append(arena, .{ .name = name, .status = .warn, .detail = try f(arena, "agents.creds.{s} = \"{s}\" {s}; its turns fail{s}", .{ key, path, w, as }) });
        } else try l.append(arena, .{ .name = name, .status = .ok, .detail = try f(arena, "agents.creds.{s} = \"{s}\" (readable by the daemon, uid {d}){s}", .{ key, path, daemon_uid, as }) });
    }
    return l.items;
}

test "keyFileChecks: none configured warns; a 0600 file of the daemon user is ok; 0644, missing or another owner warn" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const me = std.os.linux.geteuid();
    const none = try keyFileChecks(a, &.{}, .{}, me);
    try testing.expectEqual(@as(usize, 2), none.len);
    try testing.expect(none[0].status == .warn and std.mem.indexOf(u8, none[0].detail, "no API key configured for claude") != null);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "k", .data = "sk-x\n" });
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", a);
    const k = try std.fs.path.join(a, &.{ dir, "k" });
    const kz = try a.dupeZ(u8, k);
    _ = std.os.linux.chmod(kz, 0o600);
    const ok = try keyFileChecks(a, &.{}, .{ .@"creds.claude_api_key_file" = k }, me);
    try testing.expect(ok[0].status == .ok);
    const other = (try keyFileChecks(a, &.{}, .{ .@"creds.claude_api_key_file" = k }, me + 1))[0].detail;
    try testing.expect(std.mem.indexOf(u8, other, "not the daemon user") != null);
    // Checked by someone else than root or the daemon user: said so.
    if (me != 0) try testing.expect(std.mem.indexOf(u8, other, "doctor sees only what this user can see") != null);
    _ = std.os.linux.chmod(kz, 0o644);
    try testing.expect(std.mem.indexOf(u8, (try keyFileChecks(a, &.{}, .{ .@"creds.claude_api_key_file" = k }, me))[0].detail, "chmod 600") != null);
    const gone = try keyFileChecks(a, &.{}, .{ .@"creds.openai_api_key_file" = "/nonexistent/pelican-key" }, me);
    try testing.expect(gone[1].status == .warn and std.mem.indexOf(u8, gone[1].detail, "NOENT") != null);
}

test "credsCheck: warns only for a codex ChatGPT login without an API key" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const none = try credsCheck(ar.allocator(), &.{}, null);
    try testing.expectEqual(@as(usize, 0), none.len);
    const keyed = try credsCheck(ar.allocator(), &.{}, .{ .@"creds.codex_auth_json_file" = "/x", .@"creds.openai_api_key_file" = "/k" });
    try testing.expectEqual(@as(usize, 0), keyed.len);
    const warned = try credsCheck(ar.allocator(), &.{}, .{ .@"creds.codex_auth_json_file" = "/x" });
    try testing.expectEqual(@as(usize, 1), warned.len);
    try testing.expect(warned[0].status == .warn);
}

/// Append a "not live" (or "pending") warning per entry of a running
/// daemon's `<run dir>/drift.json` (settings configured but not live; see
/// daemon/reload.zig). No daemon or no file: `checks` unchanged.
fn withDrift(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, checks: []const Check) ![]const Check {
    const socks = client.socketCandidates(arena, env) catch return checks;
    for (socks) |s| {
        const dir = std.fs.path.dirname(s) orelse continue;
        const path = try std.fs.path.join(arena, &.{ dir, "drift.json" });
        const text = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch continue;
        return try driftChecks(arena, checks, text, path);
    }
    return checks;
}

fn driftChecks(arena: std.mem.Allocator, checks: []const Check, text: []const u8, path: []const u8) ![]const Check {
    const Entry = struct { key: []const u8, kind: []const u8, reason: []const u8 };
    const Doc = struct { items: []const Entry };
    const doc = std.json.parseFromSliceLeaky(Doc, arena, text, .{ .ignore_unknown_fields = true }) catch
        return try std.mem.concat(arena, Check, &.{ checks, &.{.{ .name = "config drift", .status = .warn, .detail = try std.fmt.allocPrint(arena, "{s} is not valid JSON", .{path}) }} });
    var l: std.ArrayList(Check) = .empty;
    try l.appendSlice(arena, checks);
    for (doc.items) |it| try l.append(arena, .{
        .name = if (std.mem.eql(u8, it.kind, "pending")) "pending" else if (std.mem.eql(u8, it.kind, "notice")) "instance" else "not live",
        .status = .warn,
        .detail = try std.fmt.allocPrint(arena, "{s}: {s}", .{ it.key, it.reason }),
        .hint = "reported by the running daemon (pelican status lists the same)",
    });
    return l.items;
}

test "f-reload: doctor turns drift.json into not-live warnings" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const out = try driftChecks(a, &.{}, "{\"items\":[{\"key\":\"host.cpu\",\"kind\":\"failed\",\"reason\":\"not delegated\"},{\"key\":\"host.memory\",\"kind\":\"pending\",\"reason\":\"later\"}]}", "x");
    try std.testing.expectEqual(@as(usize, 2), out.len);
    try std.testing.expectEqualStrings("not live", out[0].name);
    try std.testing.expectEqualStrings("host.cpu: not delegated", out[0].detail);
    try std.testing.expectEqualStrings("pending", out[1].name);
    try std.testing.expectEqual(@as(usize, 1), (try driftChecks(a, &.{}, "nope", "x")).len);
}

// ---------------------------------------------------------------- tests

test "doctor warns when metrics.listen is not loopback" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    try testing.expectEqual(@as(usize, 0), (try metricsCheck(a.allocator(), &.{}, null)).len);
    try testing.expectEqual(@as(usize, 0), (try metricsCheck(a.allocator(), &.{}, .{})).len);
    try testing.expectEqual(@as(usize, 0), (try metricsCheck(a.allocator(), &.{}, .{ .listen = "127.0.0.1:9464" })).len);
    try testing.expectEqual(@as(usize, 0), (try metricsCheck(a.allocator(), &.{}, .{ .listen = "[::1]:9464" })).len);
    const w = try metricsCheck(a.allocator(), &.{}, .{ .listen = "0.0.0.0:9464" });
    try testing.expectEqual(Status.warn, w[0].status);
    try testing.expect(std.mem.indexOf(u8, w[0].detail, "no metrics.token_file") != null);
    const t = try metricsCheck(a.allocator(), &.{}, .{ .listen = "0.0.0.0:9464", .per_instance = true, .token_file = "/etc/pelican/metrics.token" });
    try testing.expect(std.mem.indexOf(u8, t[0].detail, "in clear") != null);
}

test "doctor warns when security.network = host" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const none = try networkCheck(a.allocator(), &.{}, .allow);
    try testing.expectEqual(@as(usize, 0), none.len);
    const w = try networkCheck(a.allocator(), &.{}, .host);
    try testing.expectEqual(Status.warn, w[0].status);
    try testing.expect(std.mem.indexOf(u8, w[0].detail, "host network namespace") != null);
}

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
    try testing.expect(std.mem.indexOf(u8, out, "isolation rung: light\n  (probed from this shell; the daemon reports its own in `pelican status`)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "NO private filesystem view") != null);
    try testing.expect(std.mem.indexOf(u8, out, "sudo loginctl enable-linger $USER") != null);
    try testing.expect(std.mem.indexOf(u8, out, "--apparmor-userns") != null);
    // The hint names the real installer, its flag, and the one binary the profile covers.
    try testing.expect(std.mem.indexOf(u8, out, "pelican-install") == null);
    try testing.expect(std.mem.indexOf(u8, out, "sudo sh install.sh --apparmor-userns") != null);
    try testing.expect(std.mem.indexOf(u8, out, "only the root-installed /usr/local/bin/pelican") != null);
    try testing.expect(std.mem.indexOf(u8, out, "✓ landlock: ABI 4; a filesystem ruleset was enforced (network rules not probed)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "tcp") == null);
    try testing.expect(std.mem.indexOf(u8, out, "denied inside instances") == null);
    try testing.expect(std.mem.indexOf(u8, out, "✓ seccomp: seccomp filters can be installed") != null);
    // userns created, mapping denied (AppArmor): said as such, per write.
    try testing.expect(std.mem.indexOf(u8, out, "! uid_map: user namespace created but id mapping denied (setgroups write denied, uid_map write denied, gid_map write denied); likely due to kernel.apparmor_restrict_unprivileged_userns=1 (see above)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "strips") == null and std.mem.indexOf(u8, out, "it has no capabilities") == null);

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

test "report: agent image and agent CLI lines" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var p: Probe = .{ .mode = .root, .uid = 0, .rung = .full, .busybox = "/usr/bin/busybox", .busybox_static = true, .reasons = &.{} };
    p.agent = .{
        .git = .{ .path = "/usr/bin/git", .real = "/usr/bin/git" },
        .git_remote_http = .{ .path = "/usr/lib/git-core/git-remote-http", .real = "/usr/lib/git-core/git-remote-http" },
        .certs = .{ .path = "/etc/ssl/certs/ca-certificates.crt", .real = "/etc/ssl/certs/ca-certificates.crt" },
        .bash = .{ .path = "/usr/bin/bash", .real = "/usr/bin/bash" },
        .claude = .{ .path = "/root/.local/bin/claude", .real = "/root/.local/share/claude/versions/2.1.332", .version = "2.1.332" },
    };
    var buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeText(&w, try buildReport(ar, p));
    var out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "✓ agent image: can be built: git /usr/bin/git + https, certs /etc/ssl/certs/ca-certificates.crt, ssh absent, rg absent") != null);
    try testing.expect(std.mem.indexOf(u8, out, "✓ claude: 2.1.332 (/root/.local/share/claude/versions/2.1.332)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "! codex: not found") != null);

    p.agent.?.git = null;
    p.busybox_static = false;
    w = .fixed(&buf);
    try writeText(&w, try buildReport(ar, p));
    out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "! agent image: cannot be built: missing git, static busybox") != null);
    try testing.expect(std.mem.indexOf(u8, out, "fix: sudo apt install git busybox-static") != null);

    // Not probed (unit Probe): no agent lines at all.
    p.agent = null;
    w = .fixed(&buf);
    try writeText(&w, try buildReport(ar, p));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "agent image") == null);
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
    p.stages.tmpfs = .{ .failed = 1 };
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "tmpfs mount denied in the user namespace (EPERM); pivot_root not tried") != null);
    // A scratch setup failure is not a mount denial.
    p.stages.tmpfs = .not_attempted;
    p.stages.scratch = .{ .failed = 24 }; // EMFILE
    p.overlay_userns = false;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "! pivot_root: probe could not run: scratch dir setup failed (EMFILE); no mounts were tried") != null);
    try testing.expect(std.mem.indexOf(u8, out, "denied") == null);
    try testing.expect(std.mem.indexOf(u8, out, "! overlayfs: overlay filesystem missing") != null);
    p.overlayfs = true;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "! overlayfs: overlay available; mount in a user namespace skipped (earlier step failed)") != null);
    // unshare(NEWUSER) failing for lack of resources is not "blocked".
    p = .{ .mode = .rootless, .uid = 1000, .reasons = &.{"x"}, .probe_setup = .ok };
    p.stages.userns = .{ .failed = 12 }; // ENOMEM
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "! user namespaces: probe could not run: unshare(CLONE_NEWUSER) failed (ENOMEM)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "blocked") == null);
    p.stages.userns = .{ .failed = 28 }; // ENOSPC: max_user_namespaces
    p.max_user_namespaces = 0;
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "creation is blocked entirely (ENOSPC; user.max_user_namespaces=0)") != null);
}

test "report: probe setup failure and cleanup failure" {
    var buf: [8192]u8 = undefined;
    // fork hit the task limit: nothing was observed, nothing is blamed.
    var p: Probe = .{ .mode = .rootless, .uid = 1000, .reasons = &.{"x"}, .probe_setup = .{ .failed = 11 }, .probe_setup_step = "fork", .overlayfs = true, .landlock_abi = 4, .apparmor_restrict_userns = 1 };
    var out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "! user namespaces: probe could not run: fork failed (EAGAIN: task limit reached)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "! overlayfs: overlay available; mount in a user namespace skipped (earlier step failed)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "! seccomp: installing a filter skipped (earlier step failed)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "! landlock: ABI 4; enforcing a ruleset skipped (earlier step failed)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "blocked") == null);
    try testing.expect(std.mem.indexOf(u8, out, "denied") == null);
    try testing.expect(std.mem.indexOf(u8, out, "probe cleanup") == null);
    // A scratch dir the parent could not remove is shown, with the path.
    p = .{ .mode = .root, .reasons = &.{"x"}, .probe_setup = .ok, .probe_cleanup = .{ .failed = 39 }, .probe_leftover = "/run/pelican/probe-1-ab" };
    out = try textOf(&buf, p);
    try testing.expect(std.mem.indexOf(u8, out, "! probe cleanup: could not remove the probe's scratch dir /run/pelican/probe-1-ab (ENOTEMPTY)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "fix: inspect and remove it: rm -r /run/pelican/probe-1-ab") != null);
}

test "report: root run dir 0755/0750 is usable; a group/other write bit is not; rootless still needs 0700" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base: Probe = .{ .mode = .root, .uid = 0, .rung = .full, .cgroup2 = true, .namespaces = true, .user_namespaces = true, .landlock_abi = 4, .landlock_enforced = true, .seccomp = true, .systemd = true, .data_dir = "/var/lib/pelican", .data_dir_writable = true, .data_dir_free = 1 << 40, .run_dir = "/run/pelican", .run_dir_state = .bad_mode };
    for ([_]u32{ 0o755, 0o750 }) |m| {
        var p = base;
        p.run_dir_mode = m;
        const r = try buildReport(ar, p);
        for (r.checks) |c| if (std.mem.eql(u8, c.name, "run dir")) try testing.expect(c.status == .ok);
    }
    // jf2-root2: a run dir still to be made is announced with the mode the
    // unit gives it (0750, socket group), not 0700; rootless says 0700.
    for ([_]probe_mod.Mode{ .root, .rootless }) |md| {
        var p = base;
        p.mode = md;
        p.run_dir_state = .creatable;
        const r = try buildReport(ar, p);
        for (r.checks) |c| if (std.mem.eql(u8, c.name, "run dir"))
            try testing.expect(std.mem.indexOf(u8, c.detail, if (md == .root) "0750 group pelican by the systemd unit" else "(will be created 0700)") != null);
    }
    for ([_]u32{ 0o775, 0o757, 0o1777 }) |m| {
        var p = base;
        p.run_dir_mode = m;
        const r = try buildReport(ar, p);
        try testing.expect(!r.usable);
        for (r.checks) |c| if (std.mem.eql(u8, c.name, "run dir")) {
            try testing.expect(c.status == .fail);
            try testing.expect(std.mem.indexOf(u8, c.detail, "no group or other write bit") != null);
            try testing.expect(std.mem.indexOf(u8, c.hint.?, "stop the daemon, remove /run/pelican") != null);
            try testing.expect(std.mem.indexOf(u8, c.hint.?, "chmod") == null);
        };
    }
    var rl = base;
    rl.mode = .rootless;
    rl.uid = 1000;
    rl.run_dir_mode = 0o755;
    try testing.expect(!(try buildReport(ar, rl)).usable);
}

test "jf2-agentpath: claude/codex lines say what the daemon will run, not this shell" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const shell: agents.Host = .{
        .claude = .{ .path = "/root/.local/bin/claude", .real = "/root/.local/share/claude/versions/2.1.332", .version = "2.1.332" },
        .codex = .{ .path = "/usr/local/bin/codex", .real = "/usr/local/bin/codex" },
    };
    const checks = [_]Check{
        .{ .name = "claude", .status = .ok, .detail = "shell" },
        .{ .name = "codex", .status = .ok, .detail = "shell" },
        .{ .name = "other", .status = .ok, .detail = "kept" },
    };
    // The daemon's PATH (systemd's) has codex but not ~/.local/bin/claude.
    const v: DaemonView = .{ .codex = .{ .ok = shell.codex.? }, .source = "systemd's PATH for the service (no daemon is running)" };
    const out = try daemonCliChecks(a, &checks, shell, v);
    try testing.expectEqual(@as(usize, 3), out.len);
    try testing.expectEqual(Status.warn, out[0].status);
    try testing.expect(std.mem.indexOf(u8, out[0].detail, "found at /root/.local/bin/claude from this shell, but the daemon will not find it on systemd's PATH") != null);
    try testing.expectEqualStrings("set agents.claude = \"/root/.local/bin/claude\" in pelican.toml, then restart the daemon", out[0].hint.?);
    try testing.expectEqual(Status.ok, out[1].status);
    try testing.expect(std.mem.indexOf(u8, out[1].detail, "as the daemon finds it on systemd's PATH") != null);
    try testing.expectEqualStrings("kept", out[2].detail);
    // Configured: that path only, named as such; a wrapper is its own case.
    const vc: DaemonView = .{ .claude = .{ .ok = shell.claude.? }, .codex = .not_found, .claude_configured = "/root/.local/bin/claude", .codex_configured = "/nope", .source = "x" };
    const oc = try daemonCliChecks(a, &checks, shell, vc);
    try testing.expect(std.mem.indexOf(u8, oc[0].detail, "set by agents.claude") != null);
    try testing.expectEqual(Status.warn, oc[1].status);
    try testing.expect(std.mem.indexOf(u8, oc[1].detail, "agents.codex = \"/nope\" is not an executable file") != null);
    const vw: DaemonView = .{ .claude = .wrapper, .source = "x" };
    try testing.expect(std.mem.indexOf(u8, (try daemonCliChecks(a, &checks, shell, vw))[0].detail, "wrapper script") != null);
    // A daemon whose environment cannot be read: say so, never "no daemon".
    const vu: DaemonView = .{ .source = "x", .unknown = "can't read the environment of the running daemon (pid 7); run doctor as root" };
    const ou = try daemonCliChecks(a, &checks, shell, vu);
    try testing.expect(std.mem.indexOf(u8, ou[0].detail, "can't read the environment of the running daemon (pid 7)") != null);
    try testing.expect(std.mem.indexOf(u8, ou[0].detail, "no daemon") == null);
}
