//! Host probe: what this kernel and account allow, and which isolation rung
//! that buys. Read-only apart from one throwaway child process that tries a
//! user namespace (and mounts inside its own private mount namespace).
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");
const paths = @import("paths.zig");

pub const Mode = paths.Mode;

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

    /// One honest line about what the rung protects.
    pub fn claim(r: Rung) []const u8 {
        return switch (r) {
            .full => "separate namespaces and a private overlay rootfs per instance; still shares the host kernel",
            .light => "own net/pid/ipc/uts namespaces but NO private filesystem view; Landlock pins the paths an instance may touch; shares the host kernel",
            .limits_only => "resource limits only: NO security boundary; instances run as you and can reach everything you can",
        };
    }
};

/// Result bits of the throwaway user-namespace child.
pub const UsernsResult = packed struct(u8) {
    /// unshare(NEWUSER) alone worked.
    userns: bool = false,
    /// unshare(NEWUSER|NEWNET|NEWPID|NEWIPC|NEWUTS) worked.
    namespaces: bool = false,
    setgroups: bool = false,
    uid_map: bool = false,
    gid_map: bool = false,
    /// tmpfs mount in a private mount ns owned by the new userns.
    mount: bool = false,
    /// overlay mount inside that userns.
    overlay: bool = false,
    /// Set by the child on exit so a crash (signal) is not read as results.
    valid: bool = false,
};

/// What the host supports. Filled by `probe` / `probeWith`.
pub const Probe = struct {
    mode: Mode = .rootless,
    rung: Rung = .limits_only,
    kernel_release: []const u8 = "",
    uid: u32 = 0,
    username: ?[]const u8 = null,

    // cgroup v2
    cgroup2: bool = false,
    /// Controllers at the cgroup2 root.
    cgroup_controllers: []const u8 = "",
    /// Our own cgroup ("0::<path>" in /proc/self/cgroup).
    cgroup_path: []const u8 = "",
    /// Controllers available to children of our cgroup.
    cgroup_own_controllers: []const u8 = "",
    /// We can create child cgroups and write subtree_control in our cgroup.
    cgroup_delegated: bool = false,
    /// Rootless: systemd user@<uid>.service exists and is owned by us, so
    /// `systemd-run --user --scope -p Delegate=yes` can hand us a subtree.
    cgroup_user_delegation: bool = false,
    psi: bool = false,

    // namespaces
    user_namespaces: bool = false,
    namespaces: bool = false,
    userns_uid_map: bool = false,
    userns_mount: bool = false,
    overlayfs: bool = false,
    overlay_userns: bool = false,
    /// kernel.apparmor_restrict_unprivileged_userns; null when absent.
    apparmor_restrict_userns: ?u8 = null,
    /// user.max_user_namespaces; null when absent.
    max_user_namespaces: ?u64 = null,

    // confinement
    landlock_abi: u32 = 0,
    seccomp: bool = false,
    io_uring: bool = false,
    /// kernel.io_uring_disabled (0 on, 1 unprivileged off, 2 off).
    io_uring_disabled: ?u8 = null,

    // systemd
    systemd: bool = false,
    xdg_runtime_dir: ?[]const u8 = null,
    user_bus: ?[]const u8 = null,
    /// Rootless only; null for root or when the user name is unknown.
    linger: ?bool = null,

    busybox: ?[]const u8 = null,
    busybox_static: bool = false,

    mem_total: u64 = 0,
    mem_available: u64 = 0,
    cpus: u32 = 0,

    // paths (probeWith only)
    data_dir: []const u8 = "",
    data_dir_free: ?u64 = null,
    data_dir_writable: bool = false,
    run_dir: []const u8 = "",
    run_dir_state: ?paths.RunDirState = null,
    /// Real mode bits (07777) behind `run_dir_state`, when reached.
    run_dir_mode: ?u32 = null,
    home_fallback: bool = false,

    /// Why the rung was chosen, and what blocked the higher ones.
    reasons: []const []const u8 = &.{},
    probe_us: u64 = 0,
};

/// Host-only probe (no path checks).
pub fn probe(arena: std.mem.Allocator) error{ NotImplemented, OutOfMemory }!Probe {
    var p = try probeHost(arena);
    try finish(arena, &p);
    return p;
}

/// Full probe including run dir and data dir checks.
pub fn probeWith(arena: std.mem.Allocator, env: *const std.process.Environ.Map) error{OutOfMemory}!Probe {
    const t0 = sys.monoNs();
    var p = try probeHost(arena);
    if (env.get("XDG_RUNTIME_DIR")) |x| {
        if (x.len > 0) p.xdg_runtime_dir = x;
    }
    if (p.mode == .rootless) p.user_bus = try findUserBus(arena, p.xdg_runtime_dir, p.uid);
    const ps = try paths.resolvePathsUid(arena, p.mode, env, p.uid);
    p.home_fallback = ps.home_fallback;
    p.data_dir = ps.data_dir;
    p.run_dir = ps.run_dir;
    const rdi = try paths.inspectRunDir(arena, ps.run_dir);
    p.run_dir_state = rdi.state;
    p.run_dir_mode = rdi.mode;
    const anc = try paths.nearestExisting(arena, ps.data_dir);
    p.data_dir_writable = sys.isDir(anc) and sys.canAccess(anc, sys.W_OK | sys.X_OK);
    if (sys.statfs(anc)) |s| p.data_dir_free = s.bavail * @as(u64, @intCast(s.bsize));
    try finish(arena, &p);
    p.probe_us = (sys.monoNs() - t0) / 1000;
    return p;
}

fn finish(arena: std.mem.Allocator, p: *Probe) error{OutOfMemory}!void {
    const sel = try select(arena, p.*);
    p.rung = sel.rung;
    p.reasons = sel.reasons;
}

fn probeHost(arena: std.mem.Allocator) error{OutOfMemory}!Probe {
    const t0 = sys.monoNs();
    var p: Probe = .{};
    p.uid = linux.geteuid();
    p.mode = if (p.uid == 0) .root else .rootless;
    if (try paths.passwdEntry(arena, p.uid)) |pw| p.username = pw.name;

    var uts: linux.utsname = undefined;
    if (linux.errno(linux.uname(&uts)) == .SUCCESS)
        p.kernel_release = try arena.dupe(u8, std.mem.sliceTo(&uts.release, 0));

    try probeCgroup(arena, &p);
    p.psi = sys.exists("/proc/pressure/memory");

    p.apparmor_restrict_userns = sys.readInt(u8, "/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    p.max_user_namespaces = sys.readInt(u64, "/proc/sys/user/max_user_namespaces");
    if (sys.readAlloc(arena, "/proc/filesystems", 8192)) |fs| p.overlayfs = hasFs(fs, "overlay");
    const ur = tryUserns();
    p.user_namespaces = ur.userns;
    p.namespaces = ur.namespaces;
    p.userns_uid_map = ur.uid_map and ur.gid_map;
    p.userns_mount = ur.mount;
    p.overlay_userns = ur.overlay;

    p.landlock_abi = sys.landlock.abiVersion();
    // PR_GET_SECCOMP fails with EINVAL when the kernel lacks seccomp.
    p.seccomp = linux.errno(linux.prctl(@intFromEnum(linux.PR.GET_SECCOMP), 0, 0, 0, 0)) == .SUCCESS and
        sys.exists("/proc/sys/kernel/seccomp/actions_avail");
    p.io_uring_disabled = sys.readInt(u8, "/proc/sys/kernel/io_uring_disabled");
    p.io_uring = ioUringWorks();

    p.systemd = sys.isDir("/run/systemd/system");
    if (p.mode == .rootless) {
        if (p.username) |n| {
            const lp = try std.fmt.allocPrintSentinel(arena, "/var/lib/systemd/linger/{s}", .{n}, 0);
            p.linger = sys.exists(lp);
        }
    }

    for ([_][:0]const u8{ "/usr/bin/busybox", "/bin/busybox", "/usr/local/bin/busybox" }) |b| {
        if (sys.exists(b)) {
            p.busybox = b;
            p.busybox_static = isStaticElf(b);
            break;
        }
    }

    if (sys.readAlloc(arena, "/proc/meminfo", 4096)) |mi| {
        p.mem_total = meminfoKb(mi, "MemTotal:") * 1024;
        p.mem_available = meminfoKb(mi, "MemAvailable:") * 1024;
    }
    p.cpus = sys.cpuCount();
    p.probe_us = (sys.monoNs() - t0) / 1000;
    return p;
}

fn probeCgroup(arena: std.mem.Allocator, p: *Probe) error{OutOfMemory}!void {
    const s = sys.statfs("/sys/fs/cgroup") orelse return;
    p.cgroup2 = s.type == sys.CGROUP2_SUPER_MAGIC;
    if (!p.cgroup2) return;
    if (sys.readAlloc(arena, "/sys/fs/cgroup/cgroup.controllers", 512)) |c|
        p.cgroup_controllers = std.mem.trim(u8, c, " \n");
    const self = sys.readAlloc(arena, "/proc/self/cgroup", 4096) orelse return;
    p.cgroup_path = parseSelfCgroup(self) orelse return;
    const dir = try std.fmt.allocPrint(arena, "/sys/fs/cgroup{s}", .{if (std.mem.eql(u8, p.cgroup_path, "/")) "" else p.cgroup_path});
    const ctl = try std.fmt.allocPrintSentinel(arena, "{s}/cgroup.controllers", .{dir}, 0);
    if (sys.readAlloc(arena, ctl, 512)) |c| p.cgroup_own_controllers = std.mem.trim(u8, c, " \n");
    const dirz = try arena.dupeZ(u8, dir);
    const stc = try std.fmt.allocPrintSentinel(arena, "{s}/cgroup.subtree_control", .{dir}, 0);
    const procs = try std.fmt.allocPrintSentinel(arena, "{s}/cgroup.procs", .{dir}, 0);
    p.cgroup_delegated = sys.canAccess(dirz, sys.W_OK) and sys.canAccess(stc, sys.W_OK) and sys.canAccess(procs, sys.W_OK);
    if (p.mode == .rootless) {
        const svc = try std.fmt.allocPrintSentinel(arena, "/sys/fs/cgroup/user.slice/user-{d}.slice/user@{d}.service", .{ p.uid, p.uid }, 0);
        if (sys.statPath(svc, false)) |st| p.cgroup_user_delegation = st.uid == p.uid;
    }
}

pub fn parseSelfCgroup(text: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::")) return line[3..];
    }
    return null;
}

fn hasFs(text: []const u8, name: []const u8) bool {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        const last = std.mem.trim(u8, line[(std.mem.lastIndexOfScalar(u8, line, '\t') orelse 0)..], " \t");
        if (std.mem.eql(u8, last, name)) return true;
    }
    return false;
}

pub fn meminfoKb(text: []const u8, key: []const u8) u64 {
    const i = std.mem.indexOf(u8, text, key) orelse return 0;
    var rest = text[i + key.len ..];
    rest = std.mem.trimStart(u8, rest, " ");
    const end = std.mem.indexOfAny(u8, rest, " \n") orelse rest.len;
    return std.fmt.parseInt(u64, rest[0..end], 10) catch 0;
}

fn findUserBus(arena: std.mem.Allocator, xdg: ?[]const u8, uid: u32) error{OutOfMemory}!?[]const u8 {
    if (xdg) |x| {
        const b = try std.fmt.allocPrintSentinel(arena, "{s}/bus", .{x}, 0);
        if (sys.statPath(b, false)) |st| if (st.uid == uid) return b;
    }
    const b = try std.fmt.allocPrintSentinel(arena, "/run/user/{d}/bus", .{uid}, 0);
    if (sys.statPath(b, false)) |st| if (st.uid == uid) return b;
    return null;
}

/// True when the ELF file has no PT_INTERP program header.
fn isStaticElf(path: [*:0]const u8) bool {
    var buf: [4096]u8 = undefined;
    const b = sys.readSmall(path, &buf) orelse return false;
    if (b.len < 64 or !std.mem.eql(u8, b[0..4], "\x7fELF") or b[4] != 2) return false;
    const phoff = std.mem.readInt(u64, b[32..40], .little);
    const phentsize = std.mem.readInt(u16, b[54..56], .little);
    const phnum = std.mem.readInt(u16, b[56..58], .little);
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const off = phoff + i * phentsize;
        if (off + 4 > b.len) return false;
        if (std.mem.readInt(u32, b[off..][0..4], .little) == 3) return false; // PT_INTERP
    }
    return true;
}

fn ioUringWorks() bool {
    var params = std.mem.zeroes(linux.io_uring_params);
    const rc = linux.io_uring_setup(1, &params);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
}

/// Fork a child that tries user namespaces, uid/gid maps and mounts inside
/// its own namespaces, then exits. The host sees no change.
pub fn tryUserns() UsernsResult {
    const uid = linux.geteuid();
    const gid = linux.getegid();
    var ubuf: [32]u8 = undefined;
    var gbuf: [32]u8 = undefined;
    const umap = std.fmt.bufPrint(&ubuf, "0 {d} 1\n", .{uid}) catch return .{};
    const gmap = std.fmt.bufPrint(&gbuf, "0 {d} 1\n", .{gid}) catch return .{};

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return .{};
    if (pid_rc == 0) usernsChild(umap, gmap);
    const pid: linux.pid_t = @intCast(pid_rc);
    var status: u32 = 0;
    while (true) {
        const r = linux.waitpid(pid, &status, 0);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS) return .{};
        break;
    }
    if (status & 0x7f != 0) return .{}; // killed by a signal
    const res: UsernsResult = @bitCast(linux.W.EXITSTATUS(status));
    return if (res.valid) res else .{};
}

fn usernsChild(umap: []const u8, gmap: []const u8) noreturn {
    var r: UsernsResult = .{ .valid = true };
    const C = linux.CLONE;
    if (linux.errno(linux.unshare(C.NEWUSER | C.NEWNET | C.NEWPID | C.NEWIPC | C.NEWUTS)) == .SUCCESS) {
        r.namespaces = true;
        r.userns = true;
    } else if (linux.errno(linux.unshare(C.NEWUSER)) == .SUCCESS) {
        r.userns = true;
    }
    if (!r.userns) linux.exit_group(@as(u8, @bitCast(r)));
    r.setgroups = if (sys.writeFile("/proc/self/setgroups", "deny")) |_| true else |_| false;
    r.uid_map = if (sys.writeFile("/proc/self/uid_map", umap)) |_| true else |_| false;
    r.gid_map = if (sys.writeFile("/proc/self/gid_map", gmap)) |_| true else |_| false;
    if (r.uid_map and r.gid_map and linux.errno(linux.unshare(C.NEWNS)) == .SUCCESS) {
        const M = linux.MS;
        _ = linux.mount(null, "/", null, M.REC | M.PRIVATE, 0);
        if (linux.errno(linux.mount("none", "/tmp", "tmpfs", 0, @intFromPtr("size=1m"))) == .SUCCESS) {
            r.mount = true;
            const dirs = [_][*:0]const u8{ "/tmp/l", "/tmp/u", "/tmp/w", "/tmp/m" };
            for (dirs) |d| _ = linux.mkdir(d, 0o700);
            const opts = "lowerdir=/tmp/l,upperdir=/tmp/u,workdir=/tmp/w";
            r.overlay = linux.errno(linux.mount("overlay", "/tmp/m", "overlay", 0, @intFromPtr(opts))) == .SUCCESS;
        }
    }
    linux.exit_group(@as(u8, @bitCast(r)));
}

pub const Selection = struct { rung: Rung, reasons: []const []const u8 };

/// Highest rung the probe results allow, with the reasons recorded.
/// full: (root or rootless) mapped userns + all namespaces + mounts and
///   overlay inside the userns + seccomp.
/// light: unmapped userns + net/pid/ipc/uts + landlock (ABI >= 1) + seccomp.
/// limits_only: otherwise.
pub fn select(arena: std.mem.Allocator, p: Probe) error{OutOfMemory}!Selection {
    var why: std.ArrayList([]const u8) = .empty;
    const A = struct {
        fn add(a: std.mem.Allocator, l: *std.ArrayList([]const u8), comptime fmt: []const u8, args: anytype) !void {
            try l.append(a, try std.fmt.allocPrint(a, fmt, args));
        }
    };
    var full_ok = true;
    if (!p.namespaces) {
        full_ok = false;
        try A.add(arena, &why, "full: cannot create user+net+pid+ipc+uts namespaces", .{});
    } else if (!p.userns_uid_map) {
        full_ok = false;
        if (p.apparmor_restrict_userns orelse 0 != 0)
            try A.add(arena, &why, "full: uid_map write denied in new user namespace (kernel.apparmor_restrict_unprivileged_userns={d} strips its capabilities)", .{p.apparmor_restrict_userns.?})
        else
            try A.add(arena, &why, "full: uid_map write denied in new user namespace", .{});
    } else if (!p.userns_mount) {
        full_ok = false;
        try A.add(arena, &why, "full: mounts are denied inside the user namespace", .{});
    } else if (!p.overlay_userns) {
        full_ok = false;
        try A.add(arena, &why, "full: overlayfs mount inside the user namespace failed{s}", .{if (p.overlayfs) "" else " (overlay filesystem not available)"});
    }
    if (!p.seccomp) {
        full_ok = false;
        try A.add(arena, &why, "full/light: kernel lacks seccomp filters", .{});
    }
    if (full_ok) {
        try A.add(arena, &why, "full: mapped user namespace, mounts and overlay work{s}", .{if (p.mode == .root) " (running as root)" else " (rootless)"});
        return .{ .rung = .full, .reasons = try why.toOwnedSlice(arena) };
    }
    var light_ok = p.seccomp;
    if (!p.namespaces) light_ok = false;
    if (p.landlock_abi == 0) {
        light_ok = false;
        try A.add(arena, &why, "light: Landlock unavailable (needs kernel 5.13+ with landlock in the lsm= list)", .{});
    }
    if (light_ok) {
        try A.add(arena, &why, "light: unmapped user namespace with net/pid/ipc/uts works, Landlock ABI {d}, seccomp", .{p.landlock_abi});
        return .{ .rung = .light, .reasons = try why.toOwnedSlice(arena) };
    }
    try A.add(arena, &why, "limits_only: no sandbox primitive set is complete; only rlimits and cgroups apply", .{});
    return .{ .rung = .limits_only, .reasons = try why.toOwnedSlice(arena) };
}

/// Highest rung the probe results allow.
pub fn rungFor(p: Probe) error{NotImplemented}!Rung {
    var buf: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const s = select(fba.allocator(), p) catch return .limits_only;
    return s.rung;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "select: rungs and reasons" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const full: Probe = .{ .mode = .root, .namespaces = true, .user_namespaces = true, .userns_uid_map = true, .userns_mount = true, .overlay_userns = true, .overlayfs = true, .seccomp = true, .landlock_abi = 4 };
    try testing.expectEqual(Rung.full, (try select(ar, full)).rung);
    try testing.expectEqual(Rung.full, try rungFor(full));

    var light = full;
    light.mode = .rootless;
    light.userns_uid_map = false;
    light.apparmor_restrict_userns = 1;
    const s = try select(ar, light);
    try testing.expectEqual(Rung.light, s.rung);
    try testing.expect(std.mem.indexOf(u8, s.reasons[0], "apparmor_restrict_unprivileged_userns=1") != null);

    var lim = light;
    lim.landlock_abi = 0;
    try testing.expectEqual(Rung.limits_only, (try select(ar, lim)).rung);
    var lim2 = full;
    lim2.namespaces = false;
    try testing.expectEqual(Rung.limits_only, try rungFor(lim2));
}

test "parsers" {
    try testing.expectEqualStrings("/user.slice/x.scope", parseSelfCgroup("0::/user.slice/x.scope\n").?);
    try testing.expect(parseSelfCgroup("1:name=x:/\n") == null);
    try testing.expectEqual(@as(u64, 1234), meminfoKb("MemTotal:  99 kB\nMemAvailable:    1234 kB\n", "MemAvailable:"));
    try testing.expect(hasFs("nodev\tcgroup2\nnodev\toverlay\n", "overlay"));
    try testing.expect(!hasFs("nodev\tcgroup2\n", "overlay"));
    try testing.expect(isStaticElf("/proc/self/exe")); // our test binary is static (no libc)
}

test "probe the real host" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    // Best of three: the bound is on the probe's own cost, not on scheduler
    // noise from a loaded host.
    var best: u64 = std.math.maxInt(u64);
    var p: Probe = undefined;
    for (0..3) |_| {
        const t0 = sys.monoNs();
        p = try probeWith(a.allocator(), &env);
        best = @min(best, (sys.monoNs() - t0) / std.time.ns_per_ms);
    }
    if (best >= 50) std.debug.print("probe took {d} ms at best\n", .{best});
    try testing.expect(best < 50);
    try testing.expect(p.kernel_release.len > 0);
    try testing.expect(p.cpus >= 1 and p.mem_total > 0);
    try testing.expect(p.reasons.len > 0);
    if (p.mode == .root) {
        // Root on this host: everything works, rung full.
        try testing.expect(p.userns_uid_map);
        try testing.expectEqual(Rung.full, p.rung);
    }
}
