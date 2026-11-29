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
    /// Root, or rootless with userns caps: mapped userns, all namespaces,
    /// overlay rootfs via pivot_root, seccomp (+ Landlock when enforceable).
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
            .full => "separate namespaces, a private overlay rootfs (pivot_root) and a seccomp filter per instance; still shares the host kernel",
            .light => "own net/pid/ipc/uts namespaces and a seccomp filter but NO private filesystem view; Landlock pins the paths an instance may touch; shares the host kernel",
            .limits_only => "resource limits only: NO security boundary; instances run as you and can reach everything you can",
        };
    }
};

/// Result bits of the throwaway probe child. Each bit is set only after the
/// operation itself succeeded in the child.
pub const UsernsResult = packed struct(u16) {
    /// unshare(NEWUSER) alone worked.
    userns: bool = false,
    /// unshare(NEWUSER|NEWNET|NEWPID|NEWIPC|NEWUTS) worked.
    namespaces: bool = false,
    setgroups: bool = false,
    uid_map: bool = false,
    gid_map: bool = false,
    /// MS_REC|MS_PRIVATE on / in the child's own mount ns worked. When it
    /// fails no mount at all is attempted.
    private_mounts: bool = false,
    /// tmpfs mounted on a fresh scratch dir made inside the private ns.
    mount: bool = false,
    /// overlay mount inside that userns.
    overlay: bool = false,
    /// pivot_root into the overlay (or the tmpfs when overlay failed), set
    /// only after the old root was detached and its mount point removed.
    pivot_root: bool = false,
    /// An allow-all seccomp filter was installed after no_new_privs.
    seccomp: bool = false,
    /// A Landlock ruleset was enforced (landlock_restrict_self).
    landlock: bool = false,
    /// Set by the child on exit so a crash (signal) is not read as results.
    valid: bool = false,
    /// The pivot above went into the overlay, not the tmpfs fallback.
    pivot_overlay: bool = false,
    _pad: u3 = 0,
};

/// What the probe child sends back: result bits plus the scratch dir it
/// created (name relative to the scratch parent, and its dev/inode), so the
/// parent removes exactly that dir and nothing else.
const ChildMsg = extern struct {
    bits: u16 = 0,
    name_len: u8 = 0,
    _r: u8 = 0,
    dev_major: u32 = 0,
    dev_minor: u32 = 0,
    ino: u64 = 0,
    name: [64]u8 = @splat(0),
};

/// Prefix of the probe child's scratch dir (`<prefix><pid>-<16 hex>`, the
/// suffix random, mkdtemp-style). The dir is created fresh by the child
/// after its mounts are private, and removed by the parent. Tests point it
/// under /tmp/pelican-c11*.
pub var scratch_prefix: []const u8 = "/tmp/pelican-probe-";

/// Tests only: behave as if MS_REC|MS_PRIVATE failed in the child.
var test_fail_private: bool = false;
/// Tests only: behave as if detaching the old root failed after pivot_root.
var test_fail_detach: bool = false;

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
    /// unshare(CLONE_NEWUSER) worked (creation not blocked entirely).
    user_namespaces: bool = false,
    namespaces: bool = false,
    /// Each id-mapping write in the new user namespace, tracked separately.
    userns_setgroups: bool = false,
    userns_uid_map: bool = false,
    userns_gid_map: bool = false,
    /// setgroups, uid_map and gid_map all succeeded.
    userns_mapped: bool = false,
    /// Mount propagation could be made private in the probe's mount ns.
    mount_private: bool = false,
    userns_mount: bool = false,
    overlayfs: bool = false,
    overlay_userns: bool = false,
    /// pivot_root worked in the probe's mount ns and the old root was
    /// detached and removed (into the overlay or the tmpfs fallback).
    pivot_root: bool = false,
    /// That pivot went into the overlay, not the tmpfs fallback.
    pivot_root_overlay: bool = false,
    /// kernel.apparmor_restrict_unprivileged_userns; null when absent.
    apparmor_restrict_userns: ?u8 = null,
    /// user.max_user_namespaces; null when absent.
    max_user_namespaces: ?u64 = null,

    // confinement
    landlock_abi: u32 = 0,
    /// A Landlock ruleset was actually enforced in the probe child.
    landlock_enforced: bool = false,
    /// An allow-all seccomp filter was actually installed in the probe child.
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
    p.run_dir = rdi.path; // normalised: the path that was actually checked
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
    p.userns_setgroups = ur.setgroups;
    p.userns_uid_map = ur.uid_map;
    p.userns_gid_map = ur.gid_map;
    p.userns_mapped = ur.setgroups and ur.uid_map and ur.gid_map;
    p.mount_private = ur.private_mounts;
    p.userns_mount = ur.mount;
    p.overlay_userns = ur.overlay;
    p.pivot_root = ur.pivot_root;
    p.pivot_root_overlay = ur.pivot_root and ur.pivot_overlay;

    p.landlock_abi = sys.landlock.abiVersion();
    p.landlock_enforced = ur.landlock;
    p.seccomp = ur.seccomp;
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

/// Split `scratch_prefix` into its parent dir and the name prefix.
fn splitPrefix(buf: []u8, prefix: []const u8) ?struct { dir: [:0]const u8, base: []const u8 } {
    const slash = std.mem.lastIndexOfScalar(u8, prefix, '/') orelse return null;
    const base = prefix[slash + 1 ..];
    if (base.len == 0 or base.len > 32) return null;
    const dir = std.fmt.bufPrintSentinel(buf, "{s}", .{if (slash == 0) "/" else prefix[0..slash]}, 0) catch return null;
    return .{ .dir = dir, .base = base };
}

/// Pid encoded in a scratch dir name `<base><pid>` or `<base><pid>-<hex>`.
pub fn stalePid(name: []const u8, base: []const u8) ?linux.pid_t {
    if (!std.mem.startsWith(u8, name, base)) return null;
    const rest = name[base.len..];
    const dash = std.mem.indexOfScalar(u8, rest, '-') orelse rest.len;
    if (dash < rest.len) {
        const sfx = rest[dash + 1 ..];
        if (sfx.len == 0) return null;
        for (sfx) |c| if (!std.ascii.isHex(c)) return null;
    }
    const pid = std.fmt.parseInt(linux.pid_t, rest[0..dash], 10) catch return null;
    return if (pid > 0) pid else null;
}

/// Best effort: remove empty scratch dirs left by probe children that died
/// before their parent could clean up. Only dirs (not symlinks) owned by us
/// whose pid is gone; rmdir fails harmlessly on anything non-empty.
fn sweepStale(dir: [:0]const u8, base: []const u8) void {
    const euid = linux.geteuid();
    const fd_rc = linux.open(dir, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return;
    const dfd: i32 = @intCast(fd_rc);
    defer _ = linux.close(dfd);
    var buf: [8192]u8 align(8) = undefined;
    var rounds: usize = 0;
    while (rounds < 4096) : (rounds += 1) {
        const r = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) return;
        var off: usize = 0;
        while (off + 19 < r) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            if (reclen == 0) return;
            const name = std.mem.sliceTo(buf[off + 19 .. off + reclen], 0);
            off += reclen;
            const pid = stalePid(name, base) orelse continue;
            if (linux.errno(linux.syscall2(.kill, @as(usize, @bitCast(@as(isize, pid))), 0)) != .SRCH) continue;
            var nb: [128]u8 = undefined;
            const nz = std.fmt.bufPrintSentinel(&nb, "{s}", .{name}, 0) catch continue;
            var st: linux.Statx = undefined;
            if (linux.errno(linux.statx(dfd, nz, linux.AT.SYMLINK_NOFOLLOW, linux.STATX.BASIC_STATS, &st)) != .SUCCESS) continue;
            if (!linux.S.ISDIR(st.mode) or st.uid != euid) continue;
            _ = linux.unlinkat(dfd, nz, linux.AT.REMOVEDIR);
        }
    }
}

/// mkdtemp-style: create `<base><pid>-<16 random hex>` under `pfd` with mode
/// 0700, retrying on EEXIST. Fills `msg` with the name and its dev/inode.
fn makeScratch(pfd: i32, base: []const u8, msg: *ChildMsg) ?[:0]const u8 {
    var tries: usize = 0;
    while (tries < 16) : (tries += 1) {
        var rnd: [8]u8 = undefined;
        if (linux.getrandom(&rnd, rnd.len, 0) != rnd.len) return null;
        const name = std.fmt.bufPrintSentinel(msg.name[0 .. msg.name.len - 1], "{s}{d}-{x}", .{ base, linux.getpid(), &rnd }, 0) catch return null;
        switch (linux.errno(linux.mkdirat(pfd, name, 0o700))) {
            .SUCCESS => {},
            .EXIST => continue,
            else => return null,
        }
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(pfd, name, linux.AT.SYMLINK_NOFOLLOW, linux.STATX.BASIC_STATS, &st)) != .SUCCESS) return null;
        msg.name_len = @intCast(name.len);
        msg.dev_major = st.dev_major;
        msg.dev_minor = st.dev_minor;
        msg.ino = st.ino;
        return name;
    }
    return null;
}

/// Remove the scratch dir the child reported, only if it is still that very
/// dir: a real directory, ours, same dev and inode.
fn removeReported(pfd: i32, msg: *const ChildMsg, base: []const u8) bool {
    if (msg.name_len == 0 or msg.name_len >= msg.name.len) return false;
    const name = msg.name[0..msg.name_len];
    if (std.mem.indexOfScalar(u8, name, '/') != null or stalePid(name, base) == null) return false;
    var nb: [64]u8 = undefined;
    const nz = std.fmt.bufPrintSentinel(&nb, "{s}", .{name}, 0) catch return false;
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(pfd, nz, linux.AT.SYMLINK_NOFOLLOW, linux.STATX.BASIC_STATS, &st)) != .SUCCESS) return false;
    if (!linux.S.ISDIR(st.mode) or st.uid != linux.geteuid()) return false;
    if (st.dev_major != msg.dev_major or st.dev_minor != msg.dev_minor or st.ino != msg.ino) return false;
    return linux.errno(linux.unlinkat(pfd, nz, linux.AT.REMOVEDIR)) == .SUCCESS;
}

/// Fork a child that tries user namespaces, uid/gid maps and mounts inside
/// its own namespaces, then exits. The host sees no change.
pub fn tryUserns() UsernsResult {
    const uid = linux.geteuid();
    const gid = linux.getegid();
    var ubuf: [32]u8 = undefined;
    var gbuf: [32]u8 = undefined;
    var dbuf: [160]u8 = undefined;
    const umap = std.fmt.bufPrint(&ubuf, "0 {d} 1\n", .{uid}) catch return .{};
    const gmap = std.fmt.bufPrint(&gbuf, "0 {d} 1\n", .{gid}) catch return .{};
    const sp = splitPrefix(&dbuf, scratch_prefix) orelse return .{};
    sweepStale(sp.dir, sp.base);
    const pfd_rc = linux.open(sp.dir, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(pfd_rc) != .SUCCESS) return .{};
    const pfd: i32 = @intCast(pfd_rc);
    defer _ = linux.close(pfd);

    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return .{};
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) {
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
        return .{};
    }
    if (pid_rc == 0) {
        _ = linux.close(fds[0]);
        usernsChild(fds[1], umap, gmap, pfd, sp.dir, sp.base);
    }
    _ = linux.close(fds[1]);
    const pid: linux.pid_t = @intCast(pid_rc);
    var status: u32 = 0;
    var waited = false;
    while (true) {
        const r = linux.waitpid(pid, &status, 0);
        if (linux.errno(r) == .INTR) continue;
        waited = linux.errno(r) == .SUCCESS;
        break;
    }
    var msg: ChildMsg = .{};
    const raw = std.mem.asBytes(&msg);
    var n: usize = 0;
    while (n < raw.len) {
        const r = linux.read(fds[0], raw[n..].ptr, raw.len - n);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    _ = linux.close(fds[0]);
    // The child's mounts died with its namespace; the dir it made is empty.
    if (n == raw.len) _ = removeReported(pfd, &msg, sp.base);
    if (!waited or n != raw.len or status & 0x7f != 0) return .{};
    const res: UsernsResult = @bitCast(msg.bits);
    return if (res.valid) res else .{};
}

const SockFilter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
const SockFprog = extern struct { len: u16, filter: [*]const SockFilter };

/// no_new_privs + a one-instruction allow-all filter: proves a filter can be
/// installed here, not only that the kernel knows seccomp.
fn installAllowAllSeccomp() bool {
    sys.setNoNewPrivs() catch return false;
    const prog = [_]SockFilter{.{ .code = 0x06, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW }}; // BPF_RET|BPF_K
    const fprog: SockFprog = .{ .len = prog.len, .filter = &prog };
    return linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &fprog)) == .SUCCESS;
}

fn enforceLandlock() bool {
    if (sys.landlock.abiVersion() == 0) return false;
    const fd = sys.landlock.createRuleset(&.{ .handled_access_fs = sys.landlock.ACCESS_FS_MAKE_SOCK }) catch return false;
    defer _ = linux.close(fd);
    sys.landlock.restrictSelf(fd) catch return false;
    return true;
}

fn report(wfd: i32, r: UsernsResult, msg: *ChildMsg) noreturn {
    msg.bits = @bitCast(r);
    const raw = std.mem.asBytes(msg);
    _ = linux.write(wfd, raw.ptr, raw.len);
    linux.exit_group(0);
}

fn usernsChild(wfd: i32, umap: []const u8, gmap: []const u8, pfd: i32, dir: [:0]const u8, base: []const u8) noreturn {
    var r: UsernsResult = .{ .valid = true };
    var msg: ChildMsg = .{};
    r.seccomp = installAllowAllSeccomp();
    const C = linux.CLONE;
    if (linux.errno(linux.unshare(C.NEWUSER | C.NEWNET | C.NEWPID | C.NEWIPC | C.NEWUTS)) == .SUCCESS) {
        r.namespaces = true;
        r.userns = true;
    } else if (linux.errno(linux.unshare(C.NEWUSER)) == .SUCCESS) {
        r.userns = true;
    }
    if (r.userns) {
        r.setgroups = if (sys.writeFile("/proc/self/setgroups", "deny")) |_| true else |_| false;
        r.uid_map = if (sys.writeFile("/proc/self/uid_map", umap)) |_| true else |_| false;
        r.gid_map = if (sys.writeFile("/proc/self/gid_map", gmap)) |_| true else |_| false;
        if (r.uid_map and r.gid_map and linux.errno(linux.unshare(C.NEWNS)) == .SUCCESS) {
            // No mount of any kind unless propagation to the host is cut.
            const private_ok = !test_fail_private and
                linux.errno(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0)) == .SUCCESS;
            if (private_ok) {
                r.private_mounts = true;
                scratchMounts(&r, pfd, dir, base, &msg);
            }
        }
    }
    // Last: the ruleset would get in the way of the mkdirs above.
    r.landlock = enforceLandlock();
    report(wfd, r, &msg);
}

/// Mount tmpfs on a dir made fresh here (never over an existing path),
/// overlay inside it, then pivot_root into it and drop the old root.
fn scratchMounts(r: *UsernsResult, pfd: i32, dir: [:0]const u8, base: []const u8, msg: *ChildMsg) void {
    const name = makeScratch(pfd, base, msg) orelse return;
    var pbuf: [256]u8 = undefined;
    const scratch = std.fmt.bufPrintSentinel(&pbuf, "{s}/{s}", .{ if (std.mem.eql(u8, dir, "/")) "" else dir, name }, 0) catch return;
    // `pfd` was opened before unshare(CLONE_NEWNS): anything reached through
    // it belongs to a mount of the host namespace, and the kernel refuses to
    // mount there. Look the dir up again by path, inside our own namespace,
    // and check it is still the dir made above.
    const dfd_rc = linux.open(scratch, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(dfd_rc) != .SUCCESS) return;
    var dst: linux.Statx = undefined;
    if (linux.errno(linux.statx(@intCast(dfd_rc), "", linux.AT.EMPTY_PATH | linux.AT.SYMLINK_NOFOLLOW, linux.STATX.BASIC_STATS, &dst)) != .SUCCESS) return;
    if (dst.dev_major != msg.dev_major or dst.dev_minor != msg.dev_minor or dst.ino != msg.ino) return;
    var vbuf: [64]u8 = undefined;
    const via = std.fmt.bufPrintSentinel(&vbuf, "/proc/self/fd/{d}", .{dfd_rc}, 0) catch return;
    if (linux.errno(linux.mount("none", via, "tmpfs", 0, @intFromPtr("size=1m,mode=0700"))) != .SUCCESS) return;
    r.mount = true;
    var b: [4][320]u8 = undefined;
    const names = [_][]const u8{ "l", "u", "w", "m" };
    var sub: [4][:0]const u8 = undefined;
    for (names, 0..) |nm, i| {
        sub[i] = std.fmt.bufPrintSentinel(&b[i], "{s}/{s}", .{ scratch, nm }, 0) catch return;
        _ = linux.mkdir(sub[i], 0o700);
    }
    var obuf: [1100]u8 = undefined;
    const opts = std.fmt.bufPrintSentinel(&obuf, "lowerdir={s},upperdir={s},workdir={s}", .{ sub[0], sub[1], sub[2] }, 0) catch return;
    r.overlay = linux.errno(linux.mount("overlay", sub[3], "overlay", 0, @intFromPtr(opts.ptr))) == .SUCCESS;
    const new_root: [:0]const u8 = if (r.overlay) sub[3] else scratch;
    if (linux.errno(linux.chdir(new_root)) != .SUCCESS) return;
    if (linux.errno(linux.mkdir("old", 0o700)) != .SUCCESS) return;
    if (linux.errno(linux.pivot_root(".", "old")) != .SUCCESS) return;
    if (linux.errno(linux.chdir("/")) != .SUCCESS) return;
    // Only a pivot whose old root is gone counts.
    if (test_fail_detach or linux.errno(linux.umount2("/old", 2)) != .SUCCESS) return; // MNT_DETACH
    if (linux.errno(linux.rmdir("/old")) != .SUCCESS) return;
    r.pivot_root = true;
    r.pivot_overlay = r.overlay;
}

pub const Selection = struct { rung: Rung, reasons: []const []const u8 };

/// "uid_map write denied, gid_map write denied" etc. for the writes that failed.
pub fn deniedMaps(arena: std.mem.Allocator, p: Probe) error{OutOfMemory}![]const u8 {
    var l: std.ArrayList(u8) = .empty;
    inline for (.{ .{ p.userns_setgroups, "setgroups" }, .{ p.userns_uid_map, "uid_map" }, .{ p.userns_gid_map, "gid_map" } }) |e| {
        if (!e[0]) {
            if (l.items.len > 0) try l.appendSlice(arena, ", ");
            try l.appendSlice(arena, e[1] ++ " write denied");
        }
    }
    return l.toOwnedSlice(arena);
}

/// Highest rung the probe results allow, with the reasons recorded. Every
/// input is something the probe child actually did, not a feature flag.
/// full: mapped userns + user/net/pid/ipc/uts + private mount propagation +
///   tmpfs and overlay mounts + pivot_root into the overlay + an installed
///   seccomp filter. Landlock is an extra layer, reported but not required.
/// light: unmapped userns + net/pid/ipc/uts + an enforced Landlock ruleset
///   + an installed seccomp filter.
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
    } else if (!p.userns_mapped) {
        full_ok = false;
        const which = try deniedMaps(arena, p);
        if (p.apparmor_restrict_userns orelse 0 != 0)
            try A.add(arena, &why, "full: user namespace created but id mapping denied ({s}; kernel.apparmor_restrict_unprivileged_userns={d} strips its capabilities)", .{ which, p.apparmor_restrict_userns.? })
        else
            try A.add(arena, &why, "full: user namespace created but id mapping denied ({s})", .{which});
    } else if (!p.mount_private) {
        full_ok = false;
        try A.add(arena, &why, "full: could not make mount propagation private in the user namespace; no mounts were attempted", .{});
    } else if (!p.userns_mount) {
        full_ok = false;
        try A.add(arena, &why, "full: mounts are denied inside the user namespace", .{});
    } else if (!p.overlay_userns) {
        full_ok = false;
        try A.add(arena, &why, "full: overlayfs mount inside the user namespace failed{s}", .{if (p.overlayfs) "" else " (overlay filesystem not available)"});
    } else if (!p.pivot_root_overlay) {
        full_ok = false;
        try A.add(arena, &why, "full: pivot_root into the overlay (with the old root detached) failed", .{});
    }
    if (!p.seccomp) {
        full_ok = false;
        try A.add(arena, &why, "full/light: installing a seccomp filter failed", .{});
    }
    if (full_ok) {
        try A.add(arena, &why, "full: mapped user namespace, private mounts, overlay, pivot_root and a seccomp filter all worked{s}", .{if (p.mode == .root) " (running as root)" else " (rootless)"});
        if (p.landlock_enforced)
            try A.add(arena, &why, "full: Landlock ABI {d} enforced as an extra layer", .{p.landlock_abi})
        else
            try A.add(arena, &why, "full: Landlock could not be enforced; the extra filesystem layer is missing", .{});
        return .{ .rung = .full, .reasons = try why.toOwnedSlice(arena) };
    }
    var light_ok = p.seccomp;
    if (!p.namespaces) light_ok = false;
    if (!p.landlock_enforced) {
        light_ok = false;
        if (p.landlock_abi == 0)
            try A.add(arena, &why, "light: Landlock unavailable (needs kernel 5.13+ with landlock in the lsm= list)", .{})
        else
            try A.add(arena, &why, "light: Landlock ABI {d} reported but enforcing a ruleset failed", .{p.landlock_abi});
    }
    if (light_ok) {
        try A.add(arena, &why, "light: unmapped user namespace with net/pid/ipc/uts, an enforced Landlock ruleset (ABI {d}) and a seccomp filter all worked", .{p.landlock_abi});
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
    const full: Probe = .{ .mode = .root, .namespaces = true, .user_namespaces = true, .userns_setgroups = true, .userns_uid_map = true, .userns_gid_map = true, .userns_mapped = true, .mount_private = true, .userns_mount = true, .overlay_userns = true, .overlayfs = true, .pivot_root = true, .pivot_root_overlay = true, .seccomp = true, .landlock_abi = 4, .landlock_enforced = true };
    const fs = try select(ar, full);
    try testing.expectEqual(Rung.full, fs.rung);
    try testing.expect(std.mem.indexOf(u8, fs.reasons[fs.reasons.len - 1], "Landlock ABI 4 enforced as an extra layer") != null);
    try testing.expectEqual(Rung.full, try rungFor(full));

    // Landlock is an extra layer for full, not a requirement; it is reported.
    var no_ll = full;
    no_ll.landlock_enforced = false;
    const nl = try select(ar, no_ll);
    try testing.expectEqual(Rung.full, nl.rung);
    try testing.expect(std.mem.indexOf(u8, nl.reasons[nl.reasons.len - 1], "Landlock could not be enforced") != null);

    // Each proven step is required for full.
    inline for (.{ "userns_mapped", "mount_private", "userns_mount", "overlay_userns", "pivot_root_overlay", "seccomp" }) |field| {
        var q = full;
        @field(q, field) = false;
        try testing.expect((try select(ar, q)).rung != .full);
    }
    // seccomp known to the kernel is not enough: the filter must install.
    var no_sc = full;
    no_sc.seccomp = false;
    try testing.expectEqual(Rung.limits_only, (try select(ar, no_sc)).rung);
    // A pivot that only reached the tmpfs fallback is not the overlay pivot.
    var no_pr = full;
    no_pr.pivot_root_overlay = false;
    const ps = try select(ar, no_pr);
    try testing.expectEqual(Rung.light, ps.rung);
    try testing.expect(std.mem.indexOf(u8, ps.reasons[0], "pivot_root") != null);
    var no_priv = full;
    no_priv.mount_private = false;
    try testing.expect(std.mem.indexOf(u8, (try select(ar, no_priv)).reasons[0], "no mounts were attempted") != null);

    var light = full;
    light.mode = .rootless;
    light.userns_uid_map = false;
    light.userns_mapped = false;
    light.apparmor_restrict_userns = 1;
    const s = try select(ar, light);
    try testing.expectEqual(Rung.light, s.rung);
    try testing.expect(std.mem.indexOf(u8, s.reasons[0], "apparmor_restrict_unprivileged_userns=1") != null);
    try testing.expect(std.mem.indexOf(u8, s.reasons[0], "created but id mapping denied (uid_map write denied;") != null);
    // uid_map alone succeeding is not "mapped": each write is reported.
    var gid_only = full;
    gid_only.userns_gid_map = false;
    gid_only.userns_mapped = false;
    const gs = try select(ar, gid_only);
    try testing.expect(gs.rung != .full);
    try testing.expect(std.mem.indexOf(u8, gs.reasons[0], "(gid_map write denied)") != null);

    // Landlock ABI reported but not enforceable: not light.
    var lim = light;
    lim.landlock_enforced = false;
    const ls = try select(ar, lim);
    try testing.expectEqual(Rung.limits_only, ls.rung);
    try testing.expect(std.mem.indexOf(u8, ls.reasons[1], "enforcing a ruleset failed") != null);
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

const Observed = struct { created: bool, mapped: bool };

/// Independent of the probe, like `unshare -U true` vs `unshare -Ur true`:
/// can a user namespace be created, and can it write setgroups, uid_map and
/// gid_map? Null when the fork itself failed.
fn observeUserns() ?Observed {
    const uid = linux.geteuid();
    const gid = linux.getegid();
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return null;
    if (pid_rc == 0) {
        if (linux.errno(linux.unshare(linux.CLONE.NEWUSER)) != .SUCCESS) linux.exit_group(2);
        var b: [32]u8 = undefined;
        sys.writeFile("/proc/self/setgroups", "deny") catch linux.exit_group(1);
        sys.writeFile("/proc/self/uid_map", std.fmt.bufPrint(&b, "0 {d} 1\n", .{uid}) catch linux.exit_group(1)) catch linux.exit_group(1);
        sys.writeFile("/proc/self/gid_map", std.fmt.bufPrint(&b, "0 {d} 1\n", .{gid}) catch linux.exit_group(1)) catch linux.exit_group(1);
        linux.exit_group(0);
    }
    var status: u32 = 0;
    while (linux.errno(linux.waitpid(@intCast(pid_rc), &status, 0)) == .INTR) {}
    if (status & 0x7f != 0) return null;
    const code = (status >> 8) & 0xff;
    return .{ .created = code != 2, .mapped = code == 0 };
}

/// Entries in the scratch parent dir whose name starts with the prefix base.
fn scratchCount() usize {
    var dbuf: [160]u8 = undefined;
    const sp = splitPrefix(&dbuf, scratch_prefix) orelse return 999;
    return countPrefix(sp.dir, sp.base);
}

fn scratchLeft() bool {
    return scratchCount() != 0;
}

/// CPU time (user+sys) of this process and its waited-for children, in us.
fn cpuUs() u64 {
    var t: u64 = 0;
    for ([_]i32{ 0, -1 }) |who| { // RUSAGE_SELF, RUSAGE_CHILDREN
        var ru: linux.rusage = undefined;
        if (linux.errno(linux.getrusage(who, &ru)) != .SUCCESS) continue;
        for ([_]linux.timeval{ ru.utime, ru.stime }) |tv|
            t += @as(u64, @intCast(tv.sec)) * 1_000_000 + @as(u64, @intCast(tv.usec));
    }
    return t;
}

test "probe the real host" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    const saved = scratch_prefix;
    scratch_prefix = "/tmp/pelican-c11-probe-";
    defer scratch_prefix = saved;
    // Best of three, in CPU time (ours plus the probe child's): the bound is
    // on the probe's own cost, not on scheduler noise from a loaded host.
    var best: u64 = std.math.maxInt(u64);
    var p: Probe = undefined;
    for (0..3) |_| {
        const c0 = cpuUs();
        p = try probeWith(a.allocator(), &env);
        best = @min(best, (cpuUs() - c0) / 1000);
    }
    if (best >= 50) std.debug.print("probe used {d} ms CPU at best\n", .{best});
    try testing.expect(best < 50);
    try testing.expect(!scratchLeft());
    try testing.expect(p.kernel_release.len > 0);
    try testing.expect(p.cpus >= 1 and p.mem_total > 0);
    try testing.expect(p.reasons.len > 0);
    // Consistency with an independent observation, whatever this host's
    // policy is.
    if (observeUserns()) |o| {
        try testing.expectEqual(o.created, p.user_namespaces);
        try testing.expectEqual(o.mapped, p.userns_mapped);
    }
    try testing.expectEqual(p.userns_setgroups and p.userns_uid_map and p.userns_gid_map, p.userns_mapped);
    if (p.pivot_root) try testing.expect(p.userns_mount);
    if (p.pivot_root_overlay) try testing.expect(p.pivot_root and p.overlay_userns);
    try testing.expectEqual((try select(a.allocator(), p)).rung, p.rung);
    if (p.rung == .full) try testing.expect(p.userns_mapped and p.mount_private and p.overlay_userns and p.pivot_root_overlay and p.seccomp);
    if (p.rung == .light) try testing.expect(p.namespaces and p.landlock_enforced and p.seccomp);
    if (p.landlock_enforced) try testing.expect(p.landlock_abi > 0);
    if (p.userns_mount) try testing.expect(p.mount_private);
}

test "probe child as root: tmpfs, overlay and pivot_root all work (regression)" {
    // Root on a host with overlay: the child must mount on a target looked up
    // inside its own mount namespace. A target taken from a dir fd opened
    // before unshare(CLONE_NEWNS) lives in the host namespace and the kernel
    // refuses the mount (EINVAL), which read as "mounts are denied".
    if (linux.geteuid() != 0 or !sys.exists("/sys/module/overlay")) return error.SkipZigTest;
    const saved = scratch_prefix;
    scratch_prefix = "/tmp/pelican-c11-probe-rt-";
    defer scratch_prefix = saved;
    const r = tryUserns();
    try testing.expect(r.valid);
    try testing.expect(r.mount);
    try testing.expect(r.overlay);
    try testing.expect(r.pivot_root and r.pivot_overlay);
    try testing.expect(!scratchLeft());
}

test "probe child: failed MS_PRIVATE means no mount at all" {
    const saved = scratch_prefix;
    scratch_prefix = "/tmp/pelican-c11-probe-np-";
    defer scratch_prefix = saved;
    test_fail_private = true;
    defer test_fail_private = false;
    const r = tryUserns();
    try testing.expect(r.valid);
    try testing.expect(!r.private_mounts and !r.mount and !r.overlay and !r.pivot_root);
    try testing.expect(!scratchLeft());
}

test "probe child: pivot counts only once the old root is detached" {
    const saved = scratch_prefix;
    scratch_prefix = "/tmp/pelican-c11-probe-dt-";
    defer scratch_prefix = saved;
    const ok = tryUserns();
    try testing.expect(ok.valid);
    try testing.expect(!scratchLeft());
    test_fail_detach = true;
    defer test_fail_detach = false;
    const r = tryUserns();
    try testing.expect(r.valid);
    try testing.expect(!r.pivot_root and !r.pivot_overlay);
    // Everything before the detach still happened where the host allows it.
    try testing.expectEqual(ok.mount, r.mount);
    try testing.expectEqual(ok.overlay, r.overlay);
    try testing.expect(!scratchLeft());
}

test "stalePid parses scratch names" {
    try testing.expectEqual(@as(?linux.pid_t, 42), stalePid("pp-42-00ff", "pp-"));
    try testing.expectEqual(@as(?linux.pid_t, 42), stalePid("pp-42", "pp-"));
    try testing.expect(stalePid("pp-42-", "pp-") == null);
    try testing.expect(stalePid("pp-42-xyz", "pp-") == null);
    try testing.expect(stalePid("pp-0-ab", "pp-") == null);
    try testing.expect(stalePid("qq-42-ab", "pp-") == null);
    try testing.expect(stalePid("pp-x-ab", "pp-") == null);
}

test "scratch dir: random names, exact removal, stale sweep" {
    var dbuf: [160]u8 = undefined;
    const sp = splitPrefix(&dbuf, "/tmp/pelican-c11-sc-").?;
    try testing.expectEqualStrings("/tmp", sp.dir);
    try testing.expectEqualStrings("pelican-c11-sc-", sp.base);
    // Own parent dir made with a random name, so nothing outside it is touched.
    var pb: [64]u8 = undefined;
    var rnd: [6]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    const parent = try std.fmt.bufPrintSentinel(&pb, "/tmp/pelican-c11-sc.{x}", .{&rnd}, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mkdir(parent, 0o700)));
    const pfd: i32 = @intCast(linux.open(parent, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0));
    defer {
        for ([_][:0]const u8{ "pp-1-ab", "pp-2147483646-ab", "pp-2147483645-ab", "pp-2147483644-ab/x", "pp-2147483644-ab", "target" }) |n|
            _ = linux.unlinkat(pfd, n, linux.AT.REMOVEDIR);
        _ = linux.unlinkat(pfd, "pp-2147483645-ab", 0);
        _ = linux.close(pfd);
        _ = linux.rmdir(parent);
    }

    var m1: ChildMsg = .{};
    var m2: ChildMsg = .{};
    const n1 = makeScratch(pfd, "pp-", &m1).?;
    const n2 = makeScratch(pfd, "pp-", &m2).?;
    try testing.expect(!std.mem.eql(u8, n1, n2));
    try testing.expectEqual(@as(usize, "pp-".len + 1 + 16), n1.len - std.fmt.count("{d}", .{linux.getpid()}));
    // Same name but a different inode (dir swapped): not removed.
    var swapped = m1;
    swapped.ino +%= 1;
    try testing.expect(!removeReported(pfd, &swapped, "pp-"));
    try testing.expect(removeReported(pfd, &m1, "pp-"));
    // Replaced by a symlink after the child reported it: left alone.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.unlinkat(pfd, n2, linux.AT.REMOVEDIR)));
    _ = linux.mkdirat(pfd, "target", 0o700);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("target", pfd, n2)));
    try testing.expect(!removeReported(pfd, &m2, "pp-"));
    _ = linux.unlinkat(pfd, n2, 0);
    // A name with a slash or a foreign prefix is never acted on.
    var bad = m1;
    @memcpy(bad.name[0..6], "../etc");
    bad.name_len = 6;
    try testing.expect(!removeReported(pfd, &bad, "pp-"));

    // Stale sweep: dead pid + empty dir of ours goes; live pid, symlink,
    // and non-empty dirs stay.
    _ = linux.mkdirat(pfd, "pp-2147483646-ab", 0o700);
    _ = linux.mkdirat(pfd, "pp-1-ab", 0o700);
    _ = linux.symlinkat("target", pfd, "pp-2147483645-ab");
    _ = linux.mkdirat(pfd, "pp-2147483644-ab", 0o700);
    _ = linux.mkdirat(pfd, "pp-2147483644-ab/x", 0o700);

    sweepStale(parent, "pp-");

    var st: linux.Statx = undefined;
    const S = struct {
        fn there(fd: i32, n: [*:0]const u8, out: *linux.Statx) bool {
            return linux.errno(linux.statx(fd, n, linux.AT.SYMLINK_NOFOLLOW, linux.STATX.BASIC_STATS, out)) == .SUCCESS;
        }
    };
    try testing.expect(!S.there(pfd, "pp-2147483646-ab", &st));
    try testing.expect(S.there(pfd, "pp-1-ab", &st));
    try testing.expect(S.there(pfd, "pp-2147483645-ab", &st));
    try testing.expect(S.there(pfd, "pp-2147483644-ab", &st));
    try testing.expect(S.there(pfd, "target", &st));
}

test "scratch test leaves nothing behind" {
    // Runs after the test above (declaration order): its parent dir is gone.
    try testing.expectEqual(@as(usize, 0), countPrefix("/tmp", "pelican-c11-sc."));
}

fn countPrefix(dir: [:0]const u8, base: []const u8) usize {
    const fd_rc = linux.open(dir, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return 999;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var buf: [8192]u8 align(8) = undefined;
    var n: usize = 0;
    while (true) {
        const r = linux.getdents64(fd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        var off: usize = 0;
        while (off < r) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            if (std.mem.startsWith(u8, std.mem.sliceTo(buf[off + 19 .. off + reclen], 0), base)) n += 1;
            off += reclen;
        }
    }
    return n;
}
