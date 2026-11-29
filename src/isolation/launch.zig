//! launch/enter internals. The parent prepares everything (strings, arrays,
//! fds) in a `Plan`; the forked child runs only raw syscalls on that plan,
//! reports the first failing step through a CLOEXEC pipe, and execs. EOF on
//! that pipe means exec succeeded.
const std = @import("std");
const linux = std.os.linux;
const root = @import("root.zig");
const sys = @import("sys.zig");
const seccomp = @import("seccomp.zig");
const landlock = @import("landlock.zig");

const Spec = root.Spec;
const Child = root.Child;
const Error = root.Error;
const fd_t = sys.fd_t;
const Z = [*:0]const u8;

const Mode = enum { full, light, limits, enter };

const default_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Devices bound from the host into the minimal /dev of rung full.
const dev_nodes = [_][2]Z{
    .{ "/dev/null", "dev/null" },     .{ "/dev/zero", "dev/zero" },
    .{ "/dev/full", "dev/full" },     .{ "/dev/random", "dev/random" },
    .{ "/dev/urandom", "dev/urandom" }, .{ "/dev/tty", "dev/tty" },
};
const dev_links = [_][2]Z{
    .{ "/proc/self/fd", "dev/fd" },     .{ "/proc/self/fd/0", "dev/stdin" },
    .{ "/proc/self/fd/1", "dev/stdout" }, .{ "/proc/self/fd/2", "dev/stderr" },
};

/// Light rung: read+execute system paths. /etc is a short list of files a
/// program needs to start and resolve names, not the whole dir.
const light_ro = [_]Z{
    "/usr",                "/bin",                "/sbin",          "/lib",
    "/lib64",              "/lib32",              "/etc/passwd",    "/etc/group",
    "/etc/hosts",          "/etc/resolv.conf",    "/etc/nsswitch.conf", "/etc/host.conf",
    "/etc/ld.so.cache",    "/etc/ld.so.conf",     "/etc/ld.so.conf.d", "/etc/localtime",
    "/etc/ssl",            "/etc/ca-certificates", "/etc/alternatives", "/etc/os-release",
};
const light_dev = [_]Z{ "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty" };


/// Namespaces in setns order (user first: it grants the caps for the rest).
const ns_kinds = [_]struct { flag: u64, name: []const u8 }{
    .{ .flag = linux.CLONE.NEWUSER, .name = "user" },
    .{ .flag = linux.CLONE.NEWNS, .name = "mnt" },
    .{ .flag = linux.CLONE.NEWPID, .name = "pid" },
    .{ .flag = linux.CLONE.NEWNET, .name = "net" },
    .{ .flag = linux.CLONE.NEWIPC, .name = "ipc" },
    .{ .flag = linux.CLONE.NEWUTS, .name = "uts" },
    .{ .flag = linux.CLONE.NEWCGROUP, .name = "cgroup" },
};
pub const ns_count = ns_kinds.len;

/// Test-only fault injection. Never set outside tests.
pub const hooks = struct {
    /// CLONE_NEW* bits clone3 pretends the kernel refused (EPERM).
    pub var refuse_ns: u64 = 0;
    /// enter: the helper exits right after cloning the real child.
    pub var enter_helper_dies: bool = false;
};

/// The trusted policy of a launched instance. `enterWith` takes everything
/// mandatory from here, never from the caller. Lives in the launch arena;
/// its fds are closed by `root.release` of the instance.
pub const Policy = struct {
    rung: root.Rung,
    /// CLONE_NEW* flags actually applied at launch.
    ns_flags: u64 = 0,
    /// Rung full: the instance's namespaces, opened right after clone. A
    /// later unshare inside the instance does not move these.
    ns_fds: [ns_count]fd_t = @splat(-1),
    /// Instance cgroup (own dup), -1 = none.
    cgroup_fd: fd_t = -1,
    rlimits: []const root.Rlimit = &.{},
    uid: u32 = 0,
    gid: u32 = 0,
    /// Light launched by root: map uid/gid 1:1 and drop to them.
    drop_uid: bool = false,
    /// Light with no net namespace: socket(AF_INET...) denied by seccomp.
    deny_inet: bool = false,
    /// Light: Landlock rules; workspace/tmp/rw entries carry pinned fds.
    rules: []const landlock.Rule = &.{},
    /// Pinned workspace dir (light: cwd under /workspace resolves here).
    ws_fd: fd_t = -1,
    hostname: []const u8 = "pelican",
    set_hostname: bool = false,
    reduced: root.Reduced = .{},
    /// Every fd above that the policy owns.
    owned: [24]fd_t = undefined,
    n_owned: usize = 0,

    fn own(p: *Policy, fd: fd_t) void {
        std.debug.assert(p.n_owned < p.owned.len);
        p.owned[p.n_owned] = fd;
        p.n_owned += 1;
    }

    pub fn close(p: *Policy) void {
        for (p.owned[0..p.n_owned]) |fd| sys.close(fd);
        p.n_owned = 0;
        p.ns_fds = @splat(-1);
        p.cgroup_fd = -1;
        p.ws_fd = -1;
    }
};

const Plan = struct {
    mode: Mode,
    argv: [*:null]const ?Z,
    envp: [*:null]const ?Z,
    exec_paths: []const Z,
    argv0: []const u8,
    cwd: Z,
    /// Pinned dir to fchdir into before `cwd` (then relative); -1 = none.
    cwd_fd: fd_t = -1,
    hostname: []const u8,
    set_hostname: bool = false,
    lo_up: bool = false,
    /// The child runs in a user namespace the parent maps (full / enter).
    userns: bool = false,
    // rung full
    merged: Z = "",
    overlay: Z = "",
    overlay_ux: Z = "",
    /// Workspace path and the dir the parent pinned for it.
    workspace: ?Z = null,
    ws_pin: fd_t = -1,
    uid: u32 = 0,
    gid: u32 = 0,
    // rung light
    rules: []const landlock.Rule = &.{},
    drop_uid: bool = false,
    deny_inet: bool = false,
    rlimits: []const root.Rlimit = &.{},
    /// Child ends for fd 0,1,2; -1 = inherit.
    stdio: [3]fd_t = .{ -1, -1, -1 },
    sync_rd: fd_t = -1,
    sync_wr: fd_t = -1,
    err_wr: fd_t = -1,
    // enter
    ns_fds: [ns_count]fd_t = @splat(-1),
    pid_wr: fd_t = -1,
    proc_fd: fd_t = -1,
    cgroup_fd: fd_t = -1,
};

// ---------------------------------------------------------------- child side

fn fail(p: *const Plan, step: []const u8, e: linux.E) noreturn {
    var buf: [384]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "{s}: {s}", .{ step, @tagName(e) }) catch buf[0..];
    _ = sys.writeAll(p.err_wr, msg);
    linux.exit_group(127);
}

fn failMsg(p: *const Plan, msg: []const u8) noreturn {
    _ = sys.writeAll(p.err_wr, msg);
    linux.exit_group(127);
}

fn check(p: *const Plan, rc: usize, step: []const u8) void {
    const e = sys.errnoOf(rc);
    if (e != .SUCCESS) fail(p, step, e);
}

/// Block until the parent has written id maps / joined the cgroup.
fn waitGo(p: *const Plan) void {
    sys.close(p.sync_wr);
    var b: [1]u8 = undefined;
    if (sys.readAll(p.sync_rd, &b) != 1) linux.exit_group(126); // parent gave up
    sys.close(p.sync_rd);
}

fn mkdirOk(p: *const Plan, path: Z) void {
    const rc = linux.mkdirat(linux.AT.FDCWD, path, 0o755);
    const e = sys.errnoOf(rc);
    if (e != .SUCCESS and e != .EXIST) fail(p, std.mem.span(path), e);
}

fn becomeRootInNs(p: *const Plan) void {
    check(p, linux.setresgid(0, 0, 0), "setresgid 0 in user namespace");
    check(p, linux.setresuid(0, 0, 0), "setresuid 0 in user namespace");
}

fn setupRootfs(p: *const Plan) void {
    check(p, linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0), "make / rprivate");
    var rc = linux.mount("overlay", p.merged, "overlay", 0, @intFromPtr(p.overlay));
    if (sys.errnoOf(rc) == .INVAL) rc = linux.mount("overlay", p.merged, "overlay", 0, @intFromPtr(p.overlay_ux));
    check(p, rc, "mount overlay rootfs");
    check(p, linux.chdir(p.merged), "chdir merged rootfs");
    for ([_]Z{ "workspace", "proc", "dev", "tmp" }) |d| mkdirOk(p, d);
    if (p.workspace) |ws| bindWorkspace(p, ws);
    check(p, linux.mount("proc", "proc", "proc", linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, 0), "mount /proc");
    check(p, linux.mount("tmpfs", "dev", "tmpfs", linux.MS.NOSUID | linux.MS.NOEXEC, @intFromPtr(@as(Z, "mode=755,size=1m"))), "mount /dev tmpfs");
    for (dev_nodes) |n| {
        const orc = linux.openat(linux.AT.FDCWD, n[1], .{ .CREAT = true, .CLOEXEC = true }, 0o666);
        check(p, orc, "create /dev node");
        sys.close(@intCast(orc));
        const mrc = linux.mount(n[0], n[1], null, linux.MS.BIND, 0);
        // A host without /dev/tty still gets a working sandbox.
        if (!sys.ok(mrc) and !std.mem.eql(u8, std.mem.span(n[0]), "/dev/tty")) fail(p, std.mem.span(n[1]), sys.errnoOf(mrc));
    }
    for (dev_links) |l| check(p, linux.symlinkat(l[0], linux.AT.FDCWD, l[1]), "symlink in /dev");
    mkdirOk(p, "dev/shm");
    check(p, linux.mount("tmpfs", "dev/shm", "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, @intFromPtr(@as(Z, "mode=1777"))), "mount /dev/shm");
    check(p, linux.mount("tmpfs", "tmp", "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, @intFromPtr(@as(Z, "mode=1777"))), "mount /tmp tmpfs");
    check(p, linux.pivot_root(".", "."), "pivot_root");
    check(p, linux.umount2(".", linux.MNT.DETACH), "detach old root");
    check(p, linux.chdir("/"), "chdir /");
}

/// Bind the workspace the parent pinned, not whatever the host path names
/// now. The pinned fd belongs to the parent's mount namespace (a bind from it
/// is EINVAL), so re-open the path here, symlink-free, and insist it is the
/// same directory.
fn bindWorkspace(p: *const Plan, ws: Z) void {
    const fd = switch (sys.pinDir(ws)) {
        .fd => |f| f,
        .err => |e| fail(p, "re-open workspace (no symlinks)", e),
    };
    if (!sys.sameFile(fd, p.ws_pin)) failMsg(p, "workspace was replaced during launch");
    var buf: [32]u8 = undefined;
    const src = std.fmt.bufPrintZ(&buf, "/proc/self/fd/{d}", .{fd}) catch unreachable;
    check(p, linux.mount(src, "workspace", null, linux.MS.BIND | linux.MS.REC, 0), "bind workspace at /workspace");
    sys.close(fd);
}

/// Supplied fds are first copied above 2, so a supplied fd that sits on
/// another stdio slot (e.g. stdout = fd 0) is not clobbered by an earlier dup.
fn setupStdio(p: *const Plan) void {
    var tmp: [3]fd_t = .{ -1, -1, -1 };
    for (p.stdio, 0..) |fd, i| {
        if (fd < 0) continue;
        const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
        check(p, rc, "stdio dup");
        tmp[i] = @intCast(rc);
    }
    for (tmp, 0..) |fd, target| {
        if (fd < 0) continue;
        check(p, linux.dup3(fd, @intCast(target), 0), "stdio dup3");
    }
}

fn applyRlimits(p: *const Plan) void {
    for (p.rlimits) |r| {
        const lim: linux.rlimit = .{ .cur = r.soft, .max = r.hard };
        check(p, linux.prlimit(0, r.resource, &lim, null), "setrlimit");
    }
}

fn dropBounding(p: *const Plan, strict: bool) void {
    var cap: usize = 0;
    while (cap < 64) : (cap += 1) {
        const rc = linux.prctl(@intFromEnum(linux.PR.CAPBSET_DROP), cap, 0, 0, 0);
        const e = sys.errnoOf(rc);
        if (e == .INVAL) break;
        // Without CAP_SETPCAP (rootless, caps stripped) the bounding set
        // cannot shrink; no_new_privs keeps exec from using it.
        if (e == .PERM and !strict) break;
        check(p, rc, "drop bounding capability");
    }
}

/// `strict_groups`: setgroups must succeed (light as root). Rootless full
/// may be refused setgroups by the map writer: fine there.
fn dropCaps(p: *const Plan, strict_groups: bool) void {
    dropBounding(p, true);
    _ = linux.prctl(@intFromEnum(linux.PR.CAP_AMBIENT), 4, 0, 0, 0); // CLEAR_ALL
    const grc = linux.setgroups(0, @ptrFromInt(@alignOf(linux.gid_t)));
    if (strict_groups) check(p, grc, "setgroups 0");
    check(p, linux.setresgid(p.gid, p.gid, p.gid), "setresgid to spec.gid");
    check(p, linux.setresuid(p.uid, p.uid, p.uid), "setresuid to spec.uid");
    check(p, sys.clearCaps(), "capset 0");
}

/// Light: fail closed. As root, drop to spec.uid/gid with no groups and no
/// capability in any set; rootless, clear whatever caps are held. Then
/// refuse to go on if any capability or uid 0 is left.
fn dropLight(p: *const Plan) void {
    if (p.drop_uid) {
        dropCaps(p, true);
    } else {
        dropBounding(p, false);
        _ = linux.prctl(@intFromEnum(linux.PR.CAP_AMBIENT), 4, 0, 0, 0);
        check(p, sys.clearCaps(), "capset 0");
    }
    if (sys.holdsCaps()) failMsg(p, "capabilities still held after drop");
    if (p.drop_uid and (linux.geteuid() == 0 or linux.getuid() == 0)) failMsg(p, "still uid 0 after drop");
}

fn chdirCwd(p: *const Plan) void {
    if (p.cwd_fd >= 0) check(p, linux.fchdir(p.cwd_fd), "fchdir to pinned workspace");
    check(p, linux.chdir(p.cwd), "chdir to spec.cwd");
}

fn lockdownAndExec(p: *const Plan, use_seccomp: bool, use_landlock: bool) noreturn {
    chdirCwd(p);
    // Raw call: std.os.linux.CLOSE_RANGE has the wrong bits in 0.16 (kernel:
    // UNSHARE = 2, CLOEXEC = 4). Mark, do not close: the error pipe must live.
    check(p, linux.syscall3(.close_range, 3, std.math.maxInt(u32), 4), "close_range");
    if (use_seccomp or use_landlock)
        check(p, linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0), "no_new_privs");
    if (use_landlock) {
        if (landlock.restrict(p.rules)) |f| fail(p, f.step, f.err);
    }
    if (use_seccomp) {
        const e = seccomp.install(p.deny_inet);
        if (e != .SUCCESS) fail(p, "seccomp", e);
    }
    // The workload starts with an empty signal mask (the launcher blocked
    // everything around clone).
    const empty = linux.sigemptyset();
    sys.setMask(&empty);
    var last: linux.E = .NOENT;
    for (p.exec_paths) |path| {
        last = sys.errnoOf(linux.execve(path, p.argv, p.envp));
        if (last != .NOENT and last != .NOTDIR) break;
    }
    var buf: [320]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "exec {s}: {s}", .{ p.argv0, @tagName(last) }) catch buf[0..];
    failMsg(p, msg);
}

fn childMain(p: *const Plan) noreturn {
    // Signals stay blocked (the parent blocked them) until just before exec.
    sys.resetSignals();
    waitGo(p);
    switch (p.mode) {
        .full => {
            if (p.userns) becomeRootInNs(p);
            check(p, linux.setsid(), "setsid");
            setupRootfs(p);
            if (p.set_hostname) check(p, sys.sethostname(p.hostname), "sethostname");
            if (p.lo_up) {
                const e = sys.loopbackUp();
                if (e != .SUCCESS) fail(p, "bring up lo", e);
            }
            setupStdio(p);
            applyRlimits(p);
            dropCaps(p, false);
            lockdownAndExec(p, true, false);
        },
        .light => {
            check(p, linux.setsid(), "setsid");
            // Without caps in the namespace (AppArmor-restricted hosts) this
            // fails; the uts ns is still private.
            if (p.set_hostname) _ = sys.sethostname(p.hostname);
            setupStdio(p);
            applyRlimits(p);
            dropLight(p);
            lockdownAndExec(p, true, true);
        },
        .limits => {
            check(p, linux.setsid(), "setsid");
            setupStdio(p);
            applyRlimits(p);
            lockdownAndExec(p, false, false);
        },
        .enter => unreachable,
    }
}

/// Intermediate process for enter: join the instance's pinned namespaces,
/// then start the real child as a sibling (CLONE_PARENT) so the caller is its
/// parent. The real child reports its own pid (as the caller's procfs sees
/// it) before anything else, so the caller can reap it even if this helper
/// dies.
fn enterMain(p: *const Plan) noreturn {
    for (ns_kinds, p.ns_fds) |k, fd| {
        if (fd < 0) continue;
        const rc = linux.setns(fd, 0);
        if (!sys.ok(rc)) {
            var buf: [48]u8 = undefined;
            fail(p, std.fmt.bufPrint(&buf, "setns {s} into instance", .{k.name}) catch "setns", sys.errnoOf(rc));
        }
    }
    var joined: i32 = @intFromBool(p.cgroup_fd >= 0);
    var args: sys.CloneArgs = .{ .flags = linux.CLONE.PARENT };
    if (joined != 0) {
        args.flags |= linux.CLONE.INTO_CGROUP;
        args.cgroup = @intCast(p.cgroup_fd);
    }
    var rc = sys.clone3(&args);
    if (!sys.ok(rc) and joined != 0) {
        // The caller writes cgroup.procs before releasing the child.
        joined = 0;
        args = .{ .flags = linux.CLONE.PARENT };
        rc = sys.clone3(&args);
    }
    check(p, rc, "clone3 into instance");
    if (rc == 0) {
        sys.resetSignals();
        const self = sys.pidVia(p.proc_fd) orelse fail(p, "read own pid", .NOENT);
        const report = [2]i32{ self, joined };
        _ = sys.writeAll(p.pid_wr, std.mem.asBytes(&report));
        sys.close(p.pid_wr);
        waitGo(p);
        if (p.userns) becomeRootInNs(p);
        check(p, linux.setsid(), "setsid");
        setupStdio(p);
        applyRlimits(p);
        dropCaps(p, false);
        lockdownAndExec(p, true, false);
    }
    if (hooks.enter_helper_dies) linux.exit_group(1);
    linux.exit_group(0);
}

// --------------------------------------------------------------- parent side

const Fds = struct {
    list: [16]fd_t = undefined,
    n: usize = 0,
    fn add(f: *Fds, fd: fd_t) void {
        f.list[f.n] = fd;
        f.n += 1;
    }
    fn closeAll(f: *Fds) void {
        for (f.list[0..f.n]) |fd| sys.close(fd);
        f.n = 0;
    }
};

fn diagSet(diag: ?*root.Diag, comptime fmt: []const u8, args: anytype) void {
    if (diag) |d| d.set(fmt, args);
}

fn cstrs(arena: std.mem.Allocator, items: []const []const u8) ![*:null]const ?Z {
    const out = try arena.allocSentinel(?Z, items.len, null);
    for (items, 0..) |s, i| out[i] = try arena.dupeZ(u8, s);
    return out.ptr;
}

fn execCandidates(arena: std.mem.Allocator, argv0: []const u8, env: []const []const u8) ![]const Z {
    if (std.mem.indexOfScalar(u8, argv0, '/') != null) {
        const one = try arena.alloc(Z, 1);
        one[0] = try arena.dupeZ(u8, argv0);
        return one;
    }
    var path: []const u8 = default_path;
    for (env) |e| {
        if (std.mem.startsWith(u8, e, "PATH=")) path = e["PATH=".len..];
    }
    var list: std.ArrayList(Z) = .empty;
    var it = std.mem.tokenizeScalar(u8, path, ':');
    while (it.next()) |dir| try list.append(arena, try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ dir, argv0 }, 0));
    return list.items;
}

/// `lowerdir=top:...:bottom,upperdir=U,workdir=W[,userxattr]`.
pub fn overlayOptions(arena: std.mem.Allocator, rf: root.Rootfs, userxattr: bool) error{ OutOfMemory, InvalidSpec }!Z {
    if (rf.lower.len == 0 or rf.upper.len == 0 or rf.work.len == 0) return error.InvalidSpec;
    var w: std.Io.Writer.Allocating = .init(arena);
    w.writer.writeAll("lowerdir=") catch return error.OutOfMemory;
    var i = rf.lower.len;
    while (i > 0) {
        i -= 1;
        const l = rf.lower[i];
        if (std.mem.indexOfAny(u8, l, ":,") != null) return error.InvalidSpec;
        w.writer.writeAll(l) catch return error.OutOfMemory;
        if (i > 0) w.writer.writeByte(':') catch return error.OutOfMemory;
    }
    for ([_][]const u8{ rf.upper, rf.work }) |s| if (std.mem.indexOfAny(u8, s, ":,") != null) return error.InvalidSpec;
    w.writer.print(",upperdir={s},workdir={s}{s}", .{ rf.upper, rf.work, if (userxattr) ",userxattr" else "" }) catch return error.OutOfMemory;
    w.writer.writeByte(0) catch return error.OutOfMemory;
    const s = w.written();
    return s[0 .. s.len - 1 :0];
}

/// uid_map text for the child. Root may add a second identity line so a
/// non-zero `uid` inside is mapped.
pub fn mapText(arena: std.mem.Allocator, m: ?root.IdMap, inside_id: u32, euid: u32) ![]const u8 {
    if (m) |x| return std.fmt.allocPrint(arena, "{d} {d} {d}\n", .{ x.inside, x.outside, x.count });
    if (euid == 0 and inside_id != 0)
        return std.fmt.allocPrint(arena, "0 0 1\n{d} {d} 1\n", .{ inside_id, inside_id });
    return std.fmt.allocPrint(arena, "0 {d} 1\n", .{euid});
}

/// Light: a cwd under "/workspace" becomes a path relative to the pinned
/// workspace fd. Returns the (possibly relative) path and the fd to start at.
fn lightCwd(arena: std.mem.Allocator, cwd: []const u8, ws_fd: fd_t) !struct { path: []const u8, fd: fd_t } {
    if (ws_fd >= 0) {
        if (std.mem.eql(u8, cwd, "/workspace")) return .{ .path = ".", .fd = ws_fd };
        if (std.mem.startsWith(u8, cwd, "/workspace/"))
            return .{ .path = try std.fmt.allocPrint(arena, "./{s}", .{cwd["/workspace/".len..]}), .fd = ws_fd };
    }
    return .{ .path = cwd, .fd = -1 };
}

/// Pin `path` (no symlink in any component) into the policy.
fn pin(pol: *Policy, diag: ?*root.Diag, what: []const u8, path: []const u8) Error!fd_t {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch {
        diagSet(diag, "isolation: {s} path too long", .{what});
        return error.InvalidSpec;
    };
    switch (sys.pinDir(z)) {
        .fd => |fd| {
            pol.own(fd);
            return fd;
        },
        .err => |e| {
            const why = if (e == .LOOP) "a symlink is not allowed anywhere in the path" else "must be an existing directory";
            diagSet(diag, "isolation: {s} {s}: {s} ({s})", .{ what, path, why, @tagName(e) });
            return error.InvalidSpec;
        },
    }
}

fn lightRules(arena: std.mem.Allocator, spec: Spec, pol: *Policy) Error![]const landlock.Rule {
    var list: std.ArrayList(landlock.Rule) = .empty;
    if (spec.workspace) |ws| {
        pol.ws_fd = try pin(pol, spec.diag, "workspace", ws);
        try list.append(arena, .{ .path = try arena.dupeZ(u8, ws), .kind = .rw, .fd = pol.ws_fd });
    }
    if (spec.tmp_dir) |t| try list.append(arena, .{ .path = try arena.dupeZ(u8, t), .kind = .rw, .fd = try pin(pol, spec.diag, "tmp_dir", t) });
    for (spec.rw_paths) |x| try list.append(arena, .{ .path = try arena.dupeZ(u8, x), .kind = .rw, .fd = try pin(pol, spec.diag, "rw path", x) });
    for (light_dev) |x| try list.append(arena, .{ .path = x, .kind = .dev });
    for (light_ro) |x| try list.append(arena, .{ .path = x, .kind = .ro });
    for (spec.ro_paths) |x| try list.append(arena, .{ .path = try arena.dupeZ(u8, x), .kind = .ro });
    return list.items;
}

fn nsFlags(ns: root.Namespaces, mode: Mode) u64 {
    var f: u64 = 0;
    if (ns.user) f |= linux.CLONE.NEWUSER;
    if (ns.pid) f |= linux.CLONE.NEWPID;
    if (ns.ipc) f |= linux.CLONE.NEWIPC;
    if (ns.uts) f |= linux.CLONE.NEWUTS;
    if (ns.net) f |= linux.CLONE.NEWNET;
    if (mode == .full) {
        f |= linux.CLONE.NEWNS; // overlay + pivot_root need it
        if (ns.cgroup) f |= linux.CLONE.NEWCGROUP;
    }
    return f;
}

fn nsSet(flags: u64) root.NsSet {
    return .{
        .user = flags & linux.CLONE.NEWUSER != 0,
        .pid = flags & linux.CLONE.NEWPID != 0,
        .mount = flags & linux.CLONE.NEWNS != 0,
        .ipc = flags & linux.CLONE.NEWIPC != 0,
        .uts = flags & linux.CLONE.NEWUTS != 0,
        .net = flags & linux.CLONE.NEWNET != 0,
        .cgroup = flags & linux.CLONE.NEWCGROUP != 0,
    };
}

/// clone3, honouring the test hook that fakes a refused namespace.
fn cloneRaw(args: *sys.CloneArgs) usize {
    if (args.flags & hooks.refuse_ns != 0) return @bitCast(-@as(isize, @intFromEnum(linux.E.PERM)));
    return sys.clone3(args);
}

/// Which of `want` (CLONE_NEW* bits) the kernel lets us create, found one
/// namespace at a time with throwaway children. A user namespace is tried
/// first: rootless, it is what makes the others possible.
fn probeNamespaces(want: u64) u64 {
    const order = [_]u64{ linux.CLONE.NEWUSER, linux.CLONE.NEWPID, linux.CLONE.NEWNET, linux.CLONE.NEWIPC, linux.CLONE.NEWUTS, linux.CLONE.NEWNS, linux.CLONE.NEWCGROUP };
    var allowed: u64 = 0;
    for (order) |f| {
        if (want & f == 0) continue;
        var args: sys.CloneArgs = .{ .flags = allowed | f, .exit_signal = @intFromEnum(linux.SIG.CHLD) };
        const rc = cloneRaw(&args);
        if (rc == 0) linux.exit_group(0);
        if (!sys.ok(rc)) continue;
        _ = sys.waitPid(@intCast(rc)) catch {};
        allowed |= f;
    }
    return allowed;
}

fn openStdio(s: root.Stdio, is_input: bool, fds: *Fds, parent_end: *?fd_t) Error!fd_t {
    switch (s) {
        .inherit => return -1,
        .fd => |fd| return fd,
        .devnull => {
            const rc = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
            if (!sys.ok(rc)) return error.SystemResources;
            fds.add(@intCast(rc));
            return @intCast(rc);
        },
        .pipe => {
            const p = sys.pipe(true) catch return error.SystemResources;
            const child_end = if (is_input) p[0] else p[1];
            parent_end.* = if (is_input) p[1] else p[0];
            fds.add(child_end);
            return child_end;
        },
    }
}

fn preparePlan(arena: std.mem.Allocator, x: root.Exec, mode: Mode, pol: *const Policy) Error!Plan {
    if (x.argv.len == 0 or x.argv[0].len == 0) {
        diagSet(x.diag, "isolation: empty argv", .{});
        return error.InvalidSpec;
    }
    var plan: Plan = .{
        .mode = mode,
        .argv = try cstrs(arena, x.argv),
        .envp = try cstrs(arena, x.env),
        .exec_paths = try execCandidates(arena, x.argv[0], x.env),
        .argv0 = x.argv[0],
        .cwd = undefined,
        .hostname = pol.hostname,
        .set_hostname = pol.set_hostname,
        .uid = pol.uid,
        .gid = pol.gid,
        .rlimits = pol.rlimits,
        .rules = pol.rules,
        .drop_uid = pol.drop_uid,
        .deny_inet = pol.deny_inet,
    };
    if (mode == .light or mode == .limits) {
        const c = try lightCwd(arena, x.cwd, pol.ws_fd);
        plan.cwd = try arena.dupeZ(u8, c.path);
        plan.cwd_fd = c.fd;
    } else {
        plan.cwd = try arena.dupeZ(u8, x.cwd);
    }
    return plan;
}

/// Open the spec's cgroup and keep an own dup in the policy.
fn openCgroup(spec: Spec, pol: *Policy) Error!void {
    var rc: usize = undefined;
    if (spec.cgroup_fd) |fd| {
        rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
        if (!sys.ok(rc)) {
            diagSet(spec.diag, "isolation: dup cgroup fd: {s}", .{@tagName(sys.errnoOf(rc))});
            return error.InvalidSpec;
        }
    } else {
        const path = spec.cgroup_path orelse return;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch {
            diagSet(spec.diag, "isolation: cgroup path too long", .{});
            return error.InvalidSpec;
        };
        rc = linux.openat(linux.AT.FDCWD, z, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (!sys.ok(rc)) {
            diagSet(spec.diag, "isolation: open cgroup {s}: {s}", .{ path, @tagName(sys.errnoOf(rc)) });
            return error.InvalidSpec;
        }
    }
    pol.cgroup_fd = @intCast(rc);
    pol.own(pol.cgroup_fd);
}

fn joinCgroupByProcs(cg: fd_t, pid: linux.pid_t) linux.E {
    var buf: [16]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d}\n", .{pid}) catch unreachable;
    return sys.writeFileAt(cg, "cgroup.procs", s);
}

const IdMaps = struct { uid: []const u8, gid: []const u8 };

fn writeIdMaps(diag: ?*root.Diag, maps: IdMaps, pid: linux.pid_t) Error!void {
    var path: [64]u8 = undefined;
    if (linux.geteuid() != 0) {
        const sp = std.fmt.bufPrintZ(&path, "/proc/{d}/setgroups", .{pid}) catch unreachable;
        _ = sys.writeFileAt(linux.AT.FDCWD, sp, "deny");
    }
    const files = [_]struct { name: []const u8, text: []const u8 }{ .{ .name = "uid_map", .text = maps.uid }, .{ .name = "gid_map", .text = maps.gid } };
    for (files) |f| {
        const p = std.fmt.bufPrintZ(&path, "/proc/{d}/{s}", .{ pid, f.name }) catch unreachable;
        const e = sys.writeFileAt(linux.AT.FDCWD, p, f.text);
        if (e != .SUCCESS) {
            diagSet(diag, "isolation: write {s} ({s}): {s}; user namespaces are restricted here, use rung light", .{ f.name, std.mem.trimEnd(u8, f.text, "\n"), @tagName(e) });
            return error.UserNsBlocked;
        }
    }
}

/// Open /proc/<pid>/ns/* for every applied namespace into `out`.
fn pinNamespaces(diag: ?*root.Diag, pid: linux.pid_t, flags: u64, pol: *Policy) Error!void {
    for (ns_kinds, 0..) |k, i| {
        if (flags & k.flag == 0) continue;
        var buf: [64]u8 = undefined;
        const p = std.fmt.bufPrintZ(&buf, "/proc/{d}/ns/{s}", .{ pid, k.name }) catch unreachable;
        const rc = linux.openat(linux.AT.FDCWD, p, .{ .CLOEXEC = true }, 0);
        if (!sys.ok(rc)) {
            diagSet(diag, "isolation: open {s}: {s}", .{ p, @tagName(sys.errnoOf(rc)) });
            return error.SystemResources;
        }
        pol.ns_fds[i] = @intCast(rc);
        pol.own(pol.ns_fds[i]);
    }
}

/// Parent end of the handshake: release the child, then collect its setup
/// error (if any) from the error pipe. On error the child has exited (or is
/// exiting); the caller reaps it.
fn finish(diag: ?*root.Diag, rung: root.Rung, err_rd: fd_t, sync_wr: fd_t) Error!void {
    const go = [1]u8{'g'};
    _ = sys.writeAll(sync_wr, &go);
    sys.close(sync_wr);
    var buf: [400]u8 = undefined;
    const n = sys.readAll(err_rd, &buf);
    sys.close(err_rd);
    if (n == 0) return;
    const msg = buf[0..n];
    const denied = std.mem.endsWith(u8, msg, ": PERM") or std.mem.endsWith(u8, msg, ": ACCES");
    const hint = if (rung == .full and linux.geteuid() != 0 and denied and !std.mem.startsWith(u8, msg, "exec "))
        "; this host strips capabilities from unprivileged user namespaces, use rung light"
    else
        "";
    diagSet(diag, "isolation ({s}): {s}{s}", .{ @tagName(rung), msg, hint });
    return error.SetupFailed;
}

const SpawnOpts = struct {
    want_ns: u64,
    /// Id maps to write when the child got a user namespace.
    maps: ?IdMaps = null,
    /// Rung light: on refusal, keep each namespace the kernel allows.
    fallback: bool = false,
    /// Record the applied namespaces as fds in the policy (launch, full).
    pin_ns: bool = false,
    /// Light, the spec asked for no network.
    want_no_net: bool = false,
};

/// Clone the child described by `plan` under `pol`, run the handshake, and
/// return it. `pol` is only written when `o.pin_ns`.
fn spawn(diag: ?*root.Diag, rung: root.Rung, plan: *Plan, pol: *Policy, stdio: [3]root.Stdio, o: SpawnOpts) Error!Child {
    var owned: Fds = .{}; // closed on every path
    defer owned.closeAll();
    var keep: Fds = .{}; // parent stdio ends: closed only on failure
    errdefer keep.closeAll();

    var child: Child = .{ .pid = 0, .pidfd = -1, .rung = rung };
    plan.stdio[0] = try openStdio(stdio[0], true, &owned, &child.stdin);
    plan.stdio[1] = try openStdio(stdio[1], false, &owned, &child.stdout);
    plan.stdio[2] = try openStdio(stdio[2], false, &owned, &child.stderr);
    for ([_]?fd_t{ child.stdin, child.stdout, child.stderr }) |p| if (p) |fd| keep.add(fd);

    const errp = sys.pipe(true) catch return error.SystemResources;
    owned.add(errp[1]);
    var err_rd: fd_t = errp[0];
    defer sys.close(err_rd);
    const syncp = sys.pipe(true) catch return error.SystemResources;
    owned.add(syncp[0]);
    var sync_wr: fd_t = syncp[1];
    defer sys.close(sync_wr);
    plan.err_wr = errp[1];
    plan.sync_rd = syncp[0];
    plan.sync_wr = syncp[1];

    const cg = pol.cgroup_fd;
    const ns = o.want_ns;
    var pidfd: fd_t = -1;
    var flags: u64 = ns | linux.CLONE.PIDFD;
    var into_cgroup = cg >= 0;
    var probed = false;
    var rc: usize = 0;
    // Everything blocked across clone; the child resets dispositions and
    // unblocks just before exec.
    const old_mask = sys.blockAll();
    while (true) {
        // Plan is copied into the child at clone: decide per attempt.
        plan.deny_inet = o.want_no_net and flags & linux.CLONE.NEWNET == 0;
        var args: sys.CloneArgs = .{
            .flags = flags | (if (into_cgroup) @as(u64, linux.CLONE.INTO_CGROUP) else 0),
            .pidfd = @intFromPtr(&pidfd),
            .exit_signal = @intFromEnum(linux.SIG.CHLD),
            .cgroup = if (into_cgroup) @intCast(cg) else 0,
        };
        rc = cloneRaw(&args);
        if (rc == 0) childMain(plan);
        if (sys.ok(rc)) break;
        const e = sys.errnoOf(rc);
        if (into_cgroup and e != .AGAIN and e != .NOMEM) {
            into_cgroup = false; // fall back to cgroup.procs before exec
            continue;
        }
        if (o.fallback and !probed and flags & ns != 0 and (e == .PERM or e == .INVAL or e == .NOSPC or e == .USERS)) {
            probed = true;
            flags = probeNamespaces(ns) | linux.CLONE.PIDFD;
            into_cgroup = cg >= 0;
            continue;
        }
        sys.setMask(&old_mask);
        if (ns & linux.CLONE.NEWUSER != 0 and (e == .PERM or e == .NOSPC or e == .USERS)) {
            diagSet(diag, "isolation: clone3 with user namespace: {s}; use rung light", .{@tagName(e)});
            return error.UserNsBlocked;
        }
        diagSet(diag, "isolation: clone3: {s}", .{@tagName(e)});
        return if (e == .AGAIN or e == .NOMEM) error.SystemResources else error.PermissionDenied;
    }
    sys.setMask(&old_mask);
    const pid: linux.pid_t = @intCast(rc);
    child.pid = pid;
    child.pidfd = pidfd;
    child.ns_flags = flags & ns;
    owned.closeAll(); // child ends live on in the child only
    errdefer {
        sys.close(sync_wr);
        sync_wr = -1;
        _ = linux.pidfd_send_signal(pidfd, .KILL, null, 0);
        _ = sys.waitPid(pid) catch {};
        sys.close(pidfd);
    }

    if (o.pin_ns) try pinNamespaces(diag, pid, child.ns_flags, pol);
    if (o.maps) |m| if (child.ns_flags & linux.CLONE.NEWUSER != 0) try writeIdMaps(diag, m, pid);
    if (cg >= 0 and !into_cgroup) {
        const e = joinCgroupByProcs(cg, pid);
        if (e != .SUCCESS) {
            diagSet(diag, "isolation: join cgroup (cgroup.procs): {s}", .{@tagName(e)});
            return if (e == .ACCES or e == .PERM) error.PermissionDenied else error.InvalidSpec;
        }
    }
    const fin = finish(diag, rung, err_rd, sync_wr);
    err_rd = -1;
    sync_wr = -1;
    try fin; // errdefer above reaps the child and closes the pidfd
    return child;
}

fn reducedFor(want: u64, got: u64, want_no_net: bool) root.Reduced {
    const missing = nsSet(want & ~got);
    return .{
        .missing = missing,
        .inet_seccomp = missing.net and want_no_net,
        .signal_scope = missing.pid and landlock.abiVersion() >= 6,
    };
}

pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    // Before any fd is opened: nothing of ours may land on fds 0-2.
    sys.reserveStdio();
    const mode: Mode = switch (spec.rung) {
        .full => .full,
        .light => .light,
        .limits_only => .limits,
    };
    if (spec.hostname.len > 64) {
        diagSet(spec.diag, "isolation: hostname longer than 64 bytes", .{});
        return error.InvalidSpec;
    }
    const euid = linux.geteuid();
    if (mode == .light and euid == 0 and (spec.uid == 0 or spec.gid == 0)) {
        diagSet(spec.diag, "isolation: rung light as root needs spec.uid and spec.gid of a dedicated unprivileged user (not 0)", .{});
        return error.InvalidSpec;
    }
    const pol = try arena.create(Policy);
    pol.* = .{
        .rung = spec.rung,
        .rlimits = try arena.dupe(root.Rlimit, spec.rlimits),
        .uid = spec.uid,
        .gid = spec.gid,
        .hostname = try arena.dupe(u8, spec.hostname),
        .set_hostname = mode != .limits and spec.namespaces.uts,
        .drop_uid = mode == .light and euid == 0,
    };
    errdefer pol.close();
    // Validate argv before touching the filesystem.
    var plan = try preparePlan(arena, .{ .argv = spec.argv, .diag = spec.diag, .cwd = "/" }, mode, pol);

    var o: SpawnOpts = .{ .want_ns = if (mode == .limits) 0 else nsFlags(spec.namespaces, mode) };
    if (mode == .full) {
        plan.overlay = overlayOptions(arena, spec.rootfs, false) catch |e| {
            diagSet(spec.diag, "isolation: rung full needs rootfs.lower (no ':' or ','), upper and work", .{});
            return e;
        };
        plan.overlay_ux = try overlayOptions(arena, spec.rootfs, true);
        const merged = spec.rootfs.merged orelse try std.fs.path.join(arena, &.{ std.fs.path.dirname(spec.rootfs.upper) orelse "/", "merged" });
        plan.merged = try arena.dupeZ(u8, merged);
        const mrc = linux.mkdirat(linux.AT.FDCWD, plan.merged, 0o755);
        if (!sys.ok(mrc) and sys.errnoOf(mrc) != .EXIST) {
            diagSet(spec.diag, "isolation: mkdir {s}: {s}", .{ merged, @tagName(sys.errnoOf(mrc)) });
            return error.InvalidSpec;
        }
        if (spec.workspace) |ws| {
            plan.ws_pin = try pin(pol, spec.diag, "workspace", ws);
            plan.workspace = try arena.dupeZ(u8, ws);
        }
        plan.lo_up = spec.namespaces.net;
        plan.userns = spec.namespaces.user;
        if (spec.namespaces.user) o.maps = .{
            .uid = try mapText(arena, spec.uid_map, spec.uid, euid),
            .gid = try mapText(arena, spec.gid_map, spec.gid, linux.getegid()),
        };
        o.pin_ns = true;
    } else if (mode == .limits) {
        if (spec.workspace) |ws| pol.ws_fd = try pin(pol, spec.diag, "workspace", ws);
    } else if (mode == .light) {
        pol.rules = try lightRules(arena, spec, pol);
        o.fallback = true;
        o.want_no_net = spec.namespaces.net;
        // Root: map the drop target 1:1 so the child can switch to it.
        if (pol.drop_uid) o.maps = .{
            .uid = try std.fmt.allocPrint(arena, "{d} {d} 1\n", .{ spec.uid, spec.uid }),
            .gid = try std.fmt.allocPrint(arena, "{d} {d} 1\n", .{ spec.gid, spec.gid }),
        };
    }
    try openCgroup(spec, pol);
    // Plan with the real cwd now that the workspace is pinned.
    const full_plan = try preparePlan(arena, .{ .argv = spec.argv, .env = spec.env, .cwd = spec.cwd, .diag = spec.diag }, mode, pol);
    plan.envp = full_plan.envp;
    plan.exec_paths = full_plan.exec_paths;
    plan.cwd = full_plan.cwd;
    plan.cwd_fd = full_plan.cwd_fd;
    plan.rules = pol.rules;

    var child = try spawn(spec.diag, spec.rung, &plan, pol, .{ spec.stdin, spec.stdout, spec.stderr }, o);
    pol.ns_flags = child.ns_flags;
    pol.deny_inet = o.want_no_net and child.ns_flags & linux.CLONE.NEWNET == 0;
    if (mode == .light) pol.reduced = reducedFor(o.want_ns, child.ns_flags, o.want_no_net);
    child.reduced = pol.reduced;
    child.policy = pol;
    child.owns_policy = true;
    return child;
}

/// Light / limits_only enter: a sibling under the instance's own policy
/// (pinned dirs, uid drop, cgroup, rlimits, seccomp, namespaces it got).
fn enterSibling(arena: std.mem.Allocator, pol: *Policy, x: root.Exec) Error!Child {
    const mode: Mode = if (pol.rung == .light) .light else .limits;
    var plan = try preparePlan(arena, x, mode, pol);
    var o: SpawnOpts = .{ .want_ns = pol.ns_flags, .want_no_net = pol.deny_inet };
    if (pol.drop_uid) o.maps = .{
        .uid = try std.fmt.allocPrint(arena, "{d} {d} 1\n", .{ pol.uid, pol.uid }),
        .gid = try std.fmt.allocPrint(arena, "{d} {d} 1\n", .{ pol.gid, pol.gid }),
    };
    var child = try spawn(x.diag, pol.rung, &plan, pol, .{ x.stdin, x.stdout, x.stderr }, o);
    child.reduced = pol.reduced;
    child.policy = pol;
    return child;
}

pub fn enter(arena: std.mem.Allocator, target: Child, x: root.Exec) Error!Child {
    sys.reserveStdio();
    const pol = target.policy orelse {
        diagSet(x.diag, "isolation: enter: target has no launch policy (not from launch)", .{});
        return error.InvalidSpec;
    };
    // Is the instance still there? Pinned namespaces outlive it.
    switch (sys.errnoOf(linux.syscall4(.pidfd_send_signal, @intCast(target.pidfd), 0, 0, 0))) {
        .SUCCESS => {},
        .SRCH => {
            diagSet(x.diag, "isolation: enter: instance has exited", .{});
            return error.NoSuchProcess;
        },
        else => |e| {
            diagSet(x.diag, "isolation: enter: pidfd: {s}", .{@tagName(e)});
            return error.NoSuchProcess;
        },
    }
    if (pol.rung != .full) return enterSibling(arena, pol, x);
    if (pol.ns_flags == 0) {
        diagSet(x.diag, "isolation: enter: target has no namespaces", .{});
        return error.InvalidSpec;
    }
    var plan = try preparePlan(arena, x, .enter, pol);
    plan.ns_fds = pol.ns_fds;
    plan.userns = pol.ns_flags & linux.CLONE.NEWUSER != 0;
    plan.cgroup_fd = pol.cgroup_fd;

    var owned: Fds = .{};
    defer owned.closeAll();
    var keep: Fds = .{};
    errdefer keep.closeAll();

    var child: Child = .{ .pid = 0, .pidfd = -1, .rung = .full, .ns_flags = pol.ns_flags, .policy = pol };
    plan.stdio[0] = try openStdio(x.stdin, true, &owned, &child.stdin);
    plan.stdio[1] = try openStdio(x.stdout, false, &owned, &child.stdout);
    plan.stdio[2] = try openStdio(x.stderr, false, &owned, &child.stderr);
    for ([_]?fd_t{ child.stdin, child.stdout, child.stderr }) |p| if (p) |fd| keep.add(fd);

    const errp = sys.pipe(true) catch return error.SystemResources;
    owned.add(errp[1]);
    var err_rd: fd_t = errp[0];
    defer sys.close(err_rd);
    const syncp = sys.pipe(true) catch return error.SystemResources;
    owned.add(syncp[0]);
    var sync_wr: fd_t = syncp[1];
    defer sys.close(sync_wr);
    const pidp = sys.pipe(true) catch return error.SystemResources;
    owned.add(pidp[1]);
    defer sys.close(pidp[0]);
    const prc = linux.openat(linux.AT.FDCWD, "/proc", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (!sys.ok(prc)) {
        diagSet(x.diag, "isolation: enter: open /proc: {s}", .{@tagName(sys.errnoOf(prc))});
        return error.SystemResources;
    }
    owned.add(@intCast(prc));
    plan.err_wr = errp[1];
    plan.sync_rd = syncp[0];
    plan.sync_wr = syncp[1];
    plan.pid_wr = pidp[1];
    plan.proc_fd = @intCast(prc);

    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const old_mask = sys.blockAll();
    const rc = sys.clone3(&args);
    if (rc == 0) enterMain(&plan);
    sys.setMask(&old_mask);
    if (!sys.ok(rc)) {
        diagSet(x.diag, "isolation: enter: clone3: {s}", .{@tagName(sys.errnoOf(rc))});
        return error.SystemResources;
    }
    const mid: linux.pid_t = @intCast(rc);
    owned.closeAll();
    // The real child writes its pid before waiting for "go"; EOF means the
    // helper died before cloning it.
    var report = [2]i32{ 0, 0 };
    const n = sys.readAll(pidp[0], std.mem.asBytes(&report));
    const mid_status = sys.waitPid(mid) catch 0;
    if (n != @sizeOf(@TypeOf(report))) {
        sys.close(sync_wr);
        sync_wr = -1;
        var buf: [400]u8 = undefined;
        const m = sys.readAll(err_rd, &buf);
        diagSet(x.diag, "isolation: enter: {s}", .{if (m > 0) buf[0..m] else "helper process failed"});
        return if (m > 0 and std.mem.indexOf(u8, buf[0..m], "SRCH") != null) error.NoSuchProcess else error.SetupFailed;
    }
    const gpid = report[0];
    const pfd = linux.pidfd_open(gpid, 0);
    if (!sys.ok(pfd)) {
        sys.close(sync_wr);
        sync_wr = -1;
        _ = sys.waitPid(gpid) catch {};
        diagSet(x.diag, "isolation: enter: pidfd_open: {s}", .{@tagName(sys.errnoOf(pfd))});
        return error.SystemResources;
    }
    child.pid = gpid;
    child.pidfd = @intCast(pfd);
    errdefer {
        sys.close(sync_wr);
        sync_wr = -1;
        _ = linux.pidfd_send_signal(child.pidfd, .KILL, null, 0);
        _ = sys.waitPid(gpid) catch {};
        sys.close(child.pidfd);
    }
    if (sys.exitCode(mid_status) != 0) {
        // Release the child first (it gets EOF and exits) so the error pipe
        // reaches EOF too.
        sys.close(sync_wr);
        sync_wr = -1;
        var buf: [400]u8 = undefined;
        const m = sys.readAll(err_rd, &buf);
        diagSet(x.diag, "isolation: enter: helper exited {d}{s}{s}", .{ sys.exitCode(mid_status), if (m > 0) ": " else "", buf[0..m] });
        return error.SetupFailed;
    }
    if (plan.cgroup_fd >= 0 and report[1] == 0) {
        const e = joinCgroupByProcs(plan.cgroup_fd, gpid);
        if (e != .SUCCESS) {
            diagSet(x.diag, "isolation: enter: join cgroup (cgroup.procs): {s}", .{@tagName(e)});
            return if (e == .ACCES or e == .PERM) error.PermissionDenied else error.InvalidSpec;
        }
    }
    const fin = finish(x.diag, .full, err_rd, sync_wr);
    err_rd = -1;
    sync_wr = -1;
    try fin;
    return child;
}
// --------------------------------------------------------------------- tests

const testing = std.testing;

test "overlay options list layers top first and reject separators" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const o = try overlayOptions(a.allocator(), .{ .lower = &.{ "/l/base", "/l/app" }, .upper = "/i/up", .work = "/i/wk" }, false);
    try testing.expectEqualStrings("lowerdir=/l/app:/l/base,upperdir=/i/up,workdir=/i/wk", std.mem.span(o));
    const u = try overlayOptions(a.allocator(), .{ .lower = &.{"/l"}, .upper = "/u", .work = "/w" }, true);
    try testing.expect(std.mem.endsWith(u8, std.mem.span(u), ",userxattr"));
    try testing.expectError(error.InvalidSpec, overlayOptions(a.allocator(), .{ .lower = &.{"/a,b"}, .upper = "/u", .work = "/w" }, false));
    try testing.expectError(error.InvalidSpec, overlayOptions(a.allocator(), .{ .upper = "/u", .work = "/w" }, false));
}

test "id map text" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    try testing.expectEqualStrings("0 1000 1\n", try mapText(a.allocator(), null, 0, 1000));
    try testing.expectEqualStrings("0 0 1\n1000 1000 1\n", try mapText(a.allocator(), null, 1000, 0));
    try testing.expectEqualStrings("0 100000 65536\n", try mapText(a.allocator(), .{ .outside = 100000, .count = 65536 }, 5, 0));
}

test "exec candidates follow PATH from env" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const c = try execCandidates(a.allocator(), "sh", &.{ "X=1", "PATH=/a:/b" });
    try testing.expectEqual(@as(usize, 2), c.len);
    try testing.expectEqualStrings("/b/sh", std.mem.span(c[1]));
    const d = try execCandidates(a.allocator(), "/bin/sh", &.{});
    try testing.expectEqualStrings("/bin/sh", std.mem.span(d[0]));
}

test "light cwd under /workspace resolves from the pinned workspace fd" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const sub = try lightCwd(a.allocator(), "/workspace/sub", 7);
    try testing.expectEqualStrings("./sub", sub.path);
    try testing.expectEqual(@as(fd_t, 7), sub.fd);
    try testing.expectEqualStrings(".", (try lightCwd(a.allocator(), "/workspace", 7)).path);
    const etc = try lightCwd(a.allocator(), "/etc", 7);
    try testing.expectEqualStrings("/etc", etc.path);
    try testing.expectEqual(@as(fd_t, -1), etc.fd);
}

test "empty argv is rejected with a message" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(a.allocator(), .{ .argv = &.{}, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "argv") != null);
}

test "limits_only runs a program with pipes, rlimits and exit code (real)" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var d: root.Diag = .{};
    const c = launch(a.allocator(), .{
        .rung = .limits_only,
        .argv = &.{ "sh", "-c", "ulimit -n; exit 7" },
        .cwd = "/",
        .rlimits = &.{.{ .resource = .NOFILE, .soft = 77, .hard = 77 }},
        .stdout = .pipe,
        .diag = &d,
    }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer root.release(c);
    var buf: [64]u8 = undefined;
    const n = sys.readAll(c.stdout.?, &buf);
    try testing.expectEqualStrings("77\n", buf[0..n]);
    try testing.expectEqual(@as(u32, 7), try root.wait(c));
}

test "exec failure reports the program name" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var d: root.Diag = .{};
    try testing.expectError(error.SetupFailed, launch(a.allocator(), .{
        .rung = .limits_only,
        .argv = &.{"/nonexistent/pelican-prog"},
        .cwd = "/",
        .diag = &d,
    }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "exec /nonexistent/pelican-prog: NOENT") != null);
}

/// Build a busybox-only rootfs under /tmp/pelican-c3-unit-<pid>. Null when
/// not root or busybox is missing (the test skips).
fn testRootfs(a: std.mem.Allocator) !?[]const u8 {
    if (linux.geteuid() != 0) return null;
    const io = testing.io;
    const cwd = std.Io.Dir.cwd();
    cwd.access(io, "/usr/bin/busybox", .{}) catch return null;
    const base = try std.fmt.allocPrint(a, "/tmp/pelican-c3-unit-{d}", .{linux.getpid()});
    cwd.deleteTree(io, base) catch {};
    for ([_][]const u8{ "low/bin", "up", "wk", "ws" }) |d| try cwd.createDirPath(io, try std.fs.path.join(a, &.{ base, d }));
    try cwd.copyFile("/usr/bin/busybox", cwd, try std.fs.path.join(a, &.{ base, "low/bin/busybox" }), io, .{});
    return base;
}

fn runCapture(a: std.mem.Allocator, spec: Spec) !struct { out: []const u8, code: u32 } {
    var d: root.Diag = .{};
    var s = spec;
    s.stdout = .pipe;
    s.diag = &d;
    const c = launch(a, s) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer root.release(c);
    const buf = try a.alloc(u8, 8192);
    const n = sys.readAll(c.stdout.?, buf);
    return .{ .out = buf[0..n], .code = try root.wait(c) };
}

test "rung full: root in ns, own hostname, private root, no net, writes land in upper (real, root)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = (try testRootfs(a)) orelse return error.SkipZigTest;
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const j = std.fs.path.join;
    const script =
        \\B=/bin/busybox
        \\echo "uid=$($B id -u) gid=$($B id -g)"
        \\echo "host=$($B hostname)"
        \\echo "root=$($B ls / | $B tr '\n' ' ')"
        \\echo "pid=$$"
        \\$B nc -w 1 1.1.1.1 53 </dev/null >/dev/null 2>&1 && echo net=yes || echo net=no
        \\echo data > /newfile && echo w > /workspace/f
        \\$B cat /proc/self/status | $B grep CapEff
    ;
    const r = try runCapture(a, .{
        .rung = .full,
        .rootfs = .{ .lower = &.{try j(a, &.{ base, "low" })}, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .workspace = try j(a, &.{ base, "ws" }),
        .hostname = "sbx-test",
        .argv = &.{ "/bin/busybox", "sh", "-c", script },
    });
    try testing.expectEqual(@as(u32, 0), r.code);
    const want = [_][]const u8{
        "uid=0 gid=0\n",                      "host=sbx-test\n",
        "root=bin dev proc tmp workspace \n", "pid=1\n",
        "net=no\n",                           "CapEff:\t0000000000000000\n",
    };
    for (want) |w| {
        if (std.mem.indexOf(u8, r.out, w) == null) {
            std.debug.print("missing {f} in:\n{s}\n", .{ std.zig.fmtString(w), r.out });
            return error.TestUnexpectedResult;
        }
    }
    const cwd = std.Io.Dir.cwd();
    const up = try cwd.readFileAlloc(testing.io, try j(a, &.{ base, "up/newfile" }), a, .limited(64));
    try testing.expectEqualStrings("data\n", up);
    const ws = try cwd.readFileAlloc(testing.io, try j(a, &.{ base, "ws/f" }), a, .limited(64));
    try testing.expectEqualStrings("w\n", ws);
    // The lower layer is untouched.
    try testing.expectError(error.FileNotFound, cwd.access(testing.io, try j(a, &.{ base, "low/newfile" }), .{}));
}

fn tmpDir(a: std.mem.Allocator, tag: []const u8) ![:0]const u8 {
    const p = try std.fmt.allocPrintSentinel(a, "/tmp/pelican-c3-unit-{s}-{d}", .{ tag, linux.getpid() }, 0);
    std.Io.Dir.cwd().deleteTree(testing.io, p) catch {};
    if (!sys.ok(linux.mkdirat(linux.AT.FDCWD, p, 0o755))) return error.MkdirFailed;
    return p;
}

test "closed stdio slots: supplied fds are not clobbered and setup errors still arrive (real, forked)" {
    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        const a = arena.allocator();
        var path_buf: [64]u8 = undefined;
        const path = std.fmt.bufPrintZ(&path_buf, "/tmp/pelican-c3-unit-stdio-{d}", .{linux.getpid()}) catch linux.exit_group(20);
        // A caller-owned fd >= 3, then 0 and 1 closed.
        const keep_rc = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .WRONLY }, 0);
        if (!sys.ok(keep_rc)) linux.exit_group(21);
        const keep: fd_t = @intCast(keep_rc);
        _ = linux.close(0);
        _ = linux.close(1);
        // 1) stderr is a supplied fd that sits on slot 1, stdout a pipe.
        const frc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true }, 0o600);
        if (!sys.ok(frc)) linux.exit_group(22);
        const file: fd_t = @intCast(frc);
        // exit_group skips defers: unlink now, the fd keeps the file.
        _ = linux.unlinkat(linux.AT.FDCWD, path, 0);
        const c = launch(a, .{
            .rung = .limits_only,
            .argv = &.{ "/bin/sh", "-c", "echo out; echo err >&2" },
            .cwd = "/",
            .stdout = .pipe,
            .stderr = .{ .fd = file },
        }) catch linux.exit_group(23);
        var buf: [64]u8 = undefined;
        const n = sys.readAll(c.stdout.?, &buf);
        if (root.wait(c) catch 99 != 0) linux.exit_group(24);
        if (!std.mem.eql(u8, buf[0..n], "out\n")) linux.exit_group(25);
        const m = linux.pread(file, &buf, buf.len, 0);
        if (!sys.ok(m) or !std.mem.eql(u8, buf[0..m], "err\n")) linux.exit_group(26);
        root.release(c);
        _ = linux.close(file);
        // 2) a setup error with stdout supplied must still be reported.
        _ = linux.close(0);
        _ = linux.close(1);
        var d: root.Diag = .{};
        if (launch(a, .{ .rung = .limits_only, .argv = &.{"/nonexistent/pelican-prog"}, .cwd = "/", .stdout = .{ .fd = keep }, .diag = &d })) |c2| {
            _ = root.wait(c2) catch {};
            linux.exit_group(27);
        } else |e| {
            if (e != error.SetupFailed) linux.exit_group(28);
        }
        if (std.mem.indexOf(u8, d.message(), "exec /nonexistent/pelican-prog: NOENT") == null) linux.exit_group(29);
        linux.exit_group(0);
    }
    const status = try sys.waitPid(@intCast(rc));
    try testing.expectEqual(@as(u32, 0), sys.exitCode(status));
}

test "child starts with an empty signal mask and default dispositions (real)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var term = linux.sigemptyset();
    linux.sigaddset(&term, .TERM);
    var old: linux.sigset_t = undefined;
    _ = linux.sigprocmask(linux.SIG.BLOCK, &term, &old);
    defer sys.setMask(&old);

    const r = try runCapture(a, .{ .rung = .limits_only, .cwd = "/", .argv = &.{ "/bin/sh", "-c", "exec grep SigBlk /proc/self/status" } });
    try testing.expectEqualStrings("SigBlk:\t0000000000000000\n", r.out);

    const c = try launch(a, .{ .rung = .limits_only, .cwd = "/", .argv = &.{ "/bin/sleep", "30" } });
    defer root.release(c);
    _ = linux.pidfd_send_signal(c.pidfd, .TERM, null, 0);
    var tries: usize = 0;
    var status: u32 = 0;
    while (tries < 300) : (tries += 1) {
        const w = linux.wait4(c.pid, &status, linux.W.NOHANG, null);
        if (sys.ok(w) and w == @as(usize, @intCast(c.pid))) break;
        var ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    } else {
        root.kill(c) catch {};
        _ = sys.waitPid(c.pid) catch {};
        return error.SigtermIgnored;
    }
    try testing.expectEqual(@as(u32, 128 + 15), sys.exitCode(status));
}

test "light: a workspace replaced by a symlink is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = try tmpDir(a, "symlink");
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const link = try std.fmt.allocPrintSentinel(a, "{s}/ws", .{base}, 0);
    try testing.expect(sys.ok(linux.symlinkat("/etc", linux.AT.FDCWD, link)));
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .workspace = link, .argv = &.{"/bin/true"}, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "symlink") != null);
}

test "light as root without a drop uid is refused" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(a.allocator(), .{ .rung = .light, .argv = &.{"/bin/true"}, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "spec.uid") != null);
}

test "light: refused net namespace keeps the others, denies inet sockets, reports it (real, root)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "nonet");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    hooks.refuse_ns = linux.CLONE.NEWNET;
    defer hooks.refuse_ns = 0;
    var d: root.Diag = .{};
    const c = launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .workspace = ws, .argv = &.{ "/bin/sh", "-c", "exit 0" }, .stdout = .devnull, .diag = &d }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
    try testing.expect(c.ns_flags & linux.CLONE.NEWNET == 0);
    try testing.expect(c.ns_flags & linux.CLONE.NEWPID != 0);
    try testing.expect(c.reduced.missing.net and !c.reduced.missing.pid);
    try testing.expect(c.reduced.inet_seccomp);
    try testing.expect(c.policy.?.deny_inet);
}

test "enter: policy carries rlimits; a helper dying after clone neither hangs nor leaks (real, root)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = (try testRootfs(a)) orelse return error.SkipZigTest;
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const j = std.fs.path.join;
    var d: root.Diag = .{};
    const inst = launch(a, .{
        .rung = .full,
        .rootfs = .{ .lower = &.{try j(a, &.{ base, "low" })}, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .workspace = try j(a, &.{ base, "ws" }),
        .rlimits = &.{.{ .resource = .NOFILE, .soft = 77, .hard = 77 }},
        .argv = &.{ "/bin/busybox", "sleep", "30" },
        .diag = &d,
    }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer {
        root.kill(inst) catch {};
        _ = root.wait(inst) catch {};
        root.release(inst);
    }
    const e = root.enterWith(a, inst, .{ .argv = &.{ "/bin/busybox", "sh", "-c", "ulimit -n" }, .stdout = .pipe, .diag = &d }) catch |err| {
        std.debug.print("enter: {s}: {s}\n", .{ @errorName(err), d.message() });
        return err;
    };
    var buf: [32]u8 = undefined;
    const n = sys.readAll(e.stdout.?, &buf);
    try testing.expectEqual(@as(u32, 0), try root.wait(e));
    root.release(e);
    try testing.expectEqualStrings("77\n", buf[0..n]);

    hooks.enter_helper_dies = true;
    defer hooks.enter_helper_dies = false;
    try testing.expectError(error.SetupFailed, root.enterWith(a, inst, .{ .argv = &.{"/bin/busybox"}, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "helper exited 1") != null);
    // The real child was reaped: the only child left is the instance.
    // wait4(-1, WNOHANG) is 0 while children exist and none is a zombie.
    var st: u32 = 0;
    try testing.expectEqual(@as(usize, 0), linux.wait4(-1, &st, linux.W.NOHANG, null));
}
