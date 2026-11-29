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

const Plan = struct {
    mode: Mode,
    argv: [*:null]const ?Z,
    envp: [*:null]const ?Z,
    exec_paths: []const Z,
    argv0: []const u8,
    cwd: Z,
    hostname: []const u8,
    set_hostname: bool = false,
    lo_up: bool = false,
    map_ids: bool = false,
    // rung full
    merged: Z = "",
    overlay: Z = "",
    overlay_ux: Z = "",
    workspace: ?Z = null,
    uid: u32 = 0,
    gid: u32 = 0,
    // rung light
    rules: []const landlock.Rule = &.{},
    rlimits: []const root.Rlimit = &.{},
    /// Child ends for fd 0,1,2; -1 = inherit.
    stdio: [3]fd_t = .{ -1, -1, -1 },
    sync_rd: fd_t = -1,
    sync_wr: fd_t = -1,
    err_wr: fd_t = -1,
    // enter
    target_pidfd: fd_t = -1,
    setns_flags: u32 = 0,
    pid_wr: fd_t = -1,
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
    if (p.workspace) |ws| check(p, linux.mount(ws, "workspace", null, linux.MS.BIND | linux.MS.REC, 0), "bind workspace at /workspace");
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

fn setupStdio(p: *const Plan) void {
    for (p.stdio, 0..) |fd, target| {
        if (fd < 0) continue;
        const t: fd_t = @intCast(target);
        if (fd == t) {
            check(p, linux.fcntl(fd, linux.F.SETFD, 0), "stdio fcntl");
        } else {
            check(p, linux.dup3(fd, t, 0), "stdio dup3");
        }
    }
}

fn applyRlimits(p: *const Plan) void {
    for (p.rlimits) |r| {
        const lim: linux.rlimit = .{ .cur = r.soft, .max = r.hard };
        check(p, linux.prlimit(0, r.resource, &lim, null), "setrlimit");
    }
}

fn dropCaps(p: *const Plan) void {
    var cap: usize = 0;
    while (cap < 64) : (cap += 1) {
        const rc = linux.prctl(@intFromEnum(linux.PR.CAPBSET_DROP), cap, 0, 0, 0);
        if (sys.errnoOf(rc) == .INVAL) break;
        check(p, rc, "drop bounding capability");
    }
    _ = linux.prctl(@intFromEnum(linux.PR.CAP_AMBIENT), 4, 0, 0, 0); // CLEAR_ALL
    // setgroups is refused when the map writer denied it (rootless): fine.
    _ = linux.setgroups(0, @ptrFromInt(@alignOf(linux.gid_t)));
    check(p, linux.setresgid(p.gid, p.gid, p.gid), "setresgid to spec.gid");
    check(p, linux.setresuid(p.uid, p.uid, p.uid), "setresuid to spec.uid");
    // Own header type: std's cap_user_header_t has pid: usize, so the kernel
    // would read padding as the pid (EPERM).
    const CapHeader = extern struct { version: u32, pid: i32 };
    var hdr: CapHeader = .{ .version = 0x20080522, .pid = 0 };
    const data = [2]linux.cap_user_data_t{ .{ .effective = 0, .permitted = 0, .inheritable = 0 }, .{ .effective = 0, .permitted = 0, .inheritable = 0 } };
    check(p, linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data)), "capset 0");
}

fn lockdownAndExec(p: *const Plan, use_seccomp: bool, use_landlock: bool) noreturn {
    check(p, linux.chdir(p.cwd), "chdir to spec.cwd");
    // Raw call: std.os.linux.CLOSE_RANGE has the wrong bits in 0.16 (kernel:
    // UNSHARE = 2, CLOEXEC = 4). Mark, do not close: the error pipe must live.
    check(p, linux.syscall3(.close_range, 3, std.math.maxInt(u32), 4), "close_range");
    if (use_seccomp or use_landlock)
        check(p, linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0), "no_new_privs");
    if (use_landlock) {
        if (landlock.restrict(p.rules)) |f| fail(p, f.step, f.err);
    }
    if (use_seccomp) {
        const e = seccomp.install();
        if (e != .SUCCESS) fail(p, "seccomp", e);
    }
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
    waitGo(p);
    switch (p.mode) {
        .full => {
            if (p.map_ids) becomeRootInNs(p);
            check(p, linux.setsid(), "setsid");
            setupRootfs(p);
            if (p.set_hostname) check(p, sys.sethostname(p.hostname), "sethostname");
            if (p.lo_up) {
                const e = sys.loopbackUp();
                if (e != .SUCCESS) fail(p, "bring up lo", e);
            }
            setupStdio(p);
            applyRlimits(p);
            dropCaps(p);
            lockdownAndExec(p, true, false);
        },
        .light => {
            check(p, linux.setsid(), "setsid");
            // Without caps in the namespace (AppArmor-restricted hosts) this
            // fails; the uts ns is still private.
            if (p.set_hostname) _ = sys.sethostname(p.hostname);
            setupStdio(p);
            applyRlimits(p);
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

/// Intermediate process for enter: join the target's namespaces, then start
/// the real child as a sibling (CLONE_PARENT) so the caller can wait on it.
fn enterMain(p: *const Plan) noreturn {
    check(p, linux.setns(p.target_pidfd, p.setns_flags), "setns into instance");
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
        waitGo(p);
        becomeRootInNs(p);
        check(p, linux.setsid(), "setsid");
        setupStdio(p);
        applyRlimits(p);
        dropCaps(p);
        lockdownAndExec(p, true, false);
    }
    const report = [2]i32{ @intCast(rc), joined };
    _ = sys.writeAll(p.pid_wr, std.mem.asBytes(&report));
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

fn diagSet(spec: Spec, comptime fmt: []const u8, args: anytype) void {
    if (spec.diag) |d| d.set(fmt, args);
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

fn lightCwd(arena: std.mem.Allocator, spec: Spec) ![]const u8 {
    if (spec.workspace) |ws| {
        if (std.mem.eql(u8, spec.cwd, "/workspace") or std.mem.startsWith(u8, spec.cwd, "/workspace/"))
            return std.fmt.allocPrint(arena, "{s}{s}", .{ ws, spec.cwd["/workspace".len..] });
    }
    return spec.cwd;
}

fn lightRules(arena: std.mem.Allocator, spec: Spec) ![]const landlock.Rule {
    var list: std.ArrayList(landlock.Rule) = .empty;
    if (spec.workspace) |ws| try list.append(arena, .{ .path = try arena.dupeZ(u8, ws), .kind = .rw });
    if (spec.tmp_dir) |t| try list.append(arena, .{ .path = try arena.dupeZ(u8, t), .kind = .rw });
    for (spec.rw_paths) |x| try list.append(arena, .{ .path = try arena.dupeZ(u8, x), .kind = .rw });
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

fn prepareCommon(arena: std.mem.Allocator, spec: Spec, mode: Mode) Error!Plan {
    if (spec.argv.len == 0 or spec.argv[0].len == 0) {
        diagSet(spec, "isolation: empty argv", .{});
        return error.InvalidSpec;
    }
    if (spec.hostname.len > 64) {
        diagSet(spec, "isolation: hostname longer than 64 bytes", .{});
        return error.InvalidSpec;
    }
    const cwd = if (mode == .full or mode == .enter) spec.cwd else try lightCwd(arena, spec);
    return .{
        .mode = mode,
        .argv = try cstrs(arena, spec.argv),
        .envp = try cstrs(arena, spec.env),
        .exec_paths = try execCandidates(arena, spec.argv[0], spec.env),
        .argv0 = spec.argv[0],
        .cwd = try arena.dupeZ(u8, cwd),
        .hostname = spec.hostname,
        .uid = spec.uid,
        .gid = spec.gid,
        .rlimits = spec.rlimits,
    };
}

fn openCgroup(spec: Spec, fds: *Fds) Error!fd_t {
    if (spec.cgroup_fd) |fd| return fd;
    const path = spec.cgroup_path orelse return -1;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch {
        diagSet(spec, "isolation: cgroup path too long", .{});
        return error.InvalidSpec;
    };
    const rc = linux.openat(linux.AT.FDCWD, z, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (!sys.ok(rc)) {
        diagSet(spec, "isolation: open cgroup {s}: {s}", .{ path, @tagName(sys.errnoOf(rc)) });
        return error.InvalidSpec;
    }
    fds.add(@intCast(rc));
    return @intCast(rc);
}

fn joinCgroupByProcs(cg: fd_t, pid: linux.pid_t) linux.E {
    var buf: [16]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d}\n", .{pid}) catch unreachable;
    return sys.writeFileAt(cg, "cgroup.procs", s);
}

fn writeIdMaps(arena: std.mem.Allocator, spec: Spec, pid: linux.pid_t) Error!void {
    const euid = linux.geteuid();
    const egid = linux.getegid();
    var path: [64]u8 = undefined;
    if (euid != 0) {
        const sp = std.fmt.bufPrintZ(&path, "/proc/{d}/setgroups", .{pid}) catch unreachable;
        _ = sys.writeFileAt(linux.AT.FDCWD, sp, "deny");
    }
    const um = try mapText(arena, spec.uid_map, spec.uid, euid);
    const gm = try mapText(arena, spec.gid_map, spec.gid, egid);
    const files = [_]struct { name: []const u8, text: []const u8 }{ .{ .name = "uid_map", .text = um }, .{ .name = "gid_map", .text = gm } };
    for (files) |f| {
        const p = std.fmt.bufPrintZ(&path, "/proc/{d}/{s}", .{ pid, f.name }) catch unreachable;
        const e = sys.writeFileAt(linux.AT.FDCWD, p, f.text);
        if (e != .SUCCESS) {
            diagSet(spec, "isolation: write {s} ({s}): {s}; user namespaces are restricted here, use rung light", .{ f.name, std.mem.trimEnd(u8, f.text, "\n"), @tagName(e) });
            return error.UserNsBlocked;
        }
    }
}

/// Parent end of the handshake: release the child, then collect its setup
/// error (if any) from the error pipe. On error the child has exited (or is
/// exiting); the caller reaps it.
fn finish(spec: Spec, err_rd: fd_t, sync_wr: fd_t) Error!void {
    const go = [1]u8{'g'};
    _ = sys.writeAll(sync_wr, &go);
    sys.close(sync_wr);
    var buf: [400]u8 = undefined;
    const n = sys.readAll(err_rd, &buf);
    sys.close(err_rd);
    if (n == 0) return;
    const msg = buf[0..n];
    const denied = std.mem.endsWith(u8, msg, ": PERM") or std.mem.endsWith(u8, msg, ": ACCES");
    const hint = if (spec.rung == .full and linux.geteuid() != 0 and denied and !std.mem.startsWith(u8, msg, "exec "))
        "; this host strips capabilities from unprivileged user namespaces, use rung light"
    else
        "";
    diagSet(spec, "isolation ({s}): {s}{s}", .{ @tagName(spec.rung), msg, hint });
    return error.SetupFailed;
}

pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    const mode: Mode = switch (spec.rung) {
        .full => .full,
        .light => .light,
        .limits_only => .limits,
    };
    var plan = try prepareCommon(arena, spec, mode);
    var owned: Fds = .{}; // closed on every path
    defer owned.closeAll();
    var keep: Fds = .{}; // parent stdio ends: closed only on failure
    errdefer keep.closeAll();

    if (mode == .full) {
        plan.overlay = overlayOptions(arena, spec.rootfs, false) catch |e| {
            diagSet(spec, "isolation: rung full needs rootfs.lower (no ':' or ','), upper and work", .{});
            return e;
        };
        plan.overlay_ux = try overlayOptions(arena, spec.rootfs, true);
        const merged = spec.rootfs.merged orelse try std.fs.path.join(arena, &.{ std.fs.path.dirname(spec.rootfs.upper) orelse "/", "merged" });
        plan.merged = try arena.dupeZ(u8, merged);
        const mrc = linux.mkdirat(linux.AT.FDCWD, plan.merged, 0o755);
        if (!sys.ok(mrc) and sys.errnoOf(mrc) != .EXIST) {
            diagSet(spec, "isolation: mkdir {s}: {s}", .{ merged, @tagName(sys.errnoOf(mrc)) });
            return error.InvalidSpec;
        }
        if (spec.workspace) |ws| plan.workspace = try arena.dupeZ(u8, ws);
        plan.set_hostname = spec.namespaces.uts;
        plan.lo_up = spec.namespaces.net;
        plan.map_ids = spec.namespaces.user;
    } else if (mode == .light) {
        plan.rules = try lightRules(arena, spec);
        plan.set_hostname = spec.namespaces.uts;
    }

    var child: Child = .{ .pid = 0, .pidfd = -1, .rung = spec.rung };
    plan.stdio[0] = try openStdio(spec.stdin, true, &owned, &child.stdin);
    plan.stdio[1] = try openStdio(spec.stdout, false, &owned, &child.stdout);
    plan.stdio[2] = try openStdio(spec.stderr, false, &owned, &child.stderr);
    for ([_]?fd_t{ child.stdin, child.stdout, child.stderr }) |p| if (p) |fd| keep.add(fd);

    const errp = sys.pipe(true) catch return error.SystemResources;
    const syncp = sys.pipe(true) catch {
        sys.close(errp[0]);
        sys.close(errp[1]);
        return error.SystemResources;
    };
    plan.err_wr = errp[1];
    plan.sync_rd = syncp[0];
    plan.sync_wr = syncp[1];
    owned.add(errp[1]);
    owned.add(syncp[0]);
    var err_rd: fd_t = errp[0];
    var sync_wr: fd_t = syncp[1];
    defer sys.close(err_rd);
    defer sys.close(sync_wr);

    // Own list: `owned` is closed right after clone, but the cgroup.procs
    // fallback still needs this fd.
    var cg_owned: Fds = .{};
    defer cg_owned.closeAll();
    const cg = try openCgroup(spec, &cg_owned);
    const ns: u64 = if (mode == .limits) 0 else nsFlags(spec.namespaces, mode);

    var pidfd: fd_t = -1;
    var flags: u64 = ns | linux.CLONE.PIDFD;
    var into_cgroup = cg >= 0;
    var rc: usize = 0;
    while (true) {
        var args: sys.CloneArgs = .{
            .flags = flags | (if (into_cgroup) @as(u64, linux.CLONE.INTO_CGROUP) else 0),
            .pidfd = @intFromPtr(&pidfd),
            .exit_signal = @intFromEnum(linux.SIG.CHLD),
            .cgroup = if (into_cgroup) @intCast(cg) else 0,
        };
        rc = sys.clone3(&args);
        if (rc == 0) childMain(&plan);
        if (sys.ok(rc)) break;
        const e = sys.errnoOf(rc);
        if (into_cgroup and e != .AGAIN and e != .NOMEM) {
            into_cgroup = false; // fall back to cgroup.procs before exec
            continue;
        }
        if (mode == .light and flags & ns != 0 and (e == .PERM or e == .INVAL or e == .NOSPC or e == .USERS)) {
            flags = linux.CLONE.PIDFD; // host refuses namespaces: landlock only
            into_cgroup = cg >= 0;
            continue;
        }
        if (ns & linux.CLONE.NEWUSER != 0 and (e == .PERM or e == .NOSPC or e == .USERS)) {
            diagSet(spec, "isolation: clone3 with user namespace: {s}; use rung light", .{@tagName(e)});
            return error.UserNsBlocked;
        }
        diagSet(spec, "isolation: clone3: {s}", .{@tagName(e)});
        return if (e == .AGAIN or e == .NOMEM) error.SystemResources else error.PermissionDenied;
    }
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

    if (mode == .full and plan.map_ids) try writeIdMaps(arena, spec, pid);
    if (cg >= 0 and !into_cgroup) {
        const e = joinCgroupByProcs(cg, pid);
        if (e != .SUCCESS) {
            diagSet(spec, "isolation: join cgroup (cgroup.procs): {s}", .{@tagName(e)});
            return if (e == .ACCES or e == .PERM) error.PermissionDenied else error.InvalidSpec;
        }
    }
    const fin = finish(spec, err_rd, sync_wr);
    err_rd = -1;
    sync_wr = -1;
    try fin; // errdefer above reaps the child and closes the pidfd
    return child;
}

pub fn enter(arena: std.mem.Allocator, target: Child, spec: Spec) Error!Child {
    var plan = try prepareCommon(arena, spec, .enter);
    var owned: Fds = .{};
    defer owned.closeAll();
    var keep: Fds = .{};
    errdefer keep.closeAll();

    // All CLONE_NEW* bits live in the low 32 bits.
    const setns_flags: u32 = @truncate(target.ns_flags);
    if (setns_flags == 0) {
        diagSet(spec, "isolation: enter: target has no namespaces", .{});
        return error.InvalidSpec;
    }
    plan.setns_flags = setns_flags;
    plan.target_pidfd = target.pidfd;

    var child: Child = .{ .pid = 0, .pidfd = -1, .rung = .full, .ns_flags = target.ns_flags };
    plan.stdio[0] = try openStdio(spec.stdin, true, &owned, &child.stdin);
    plan.stdio[1] = try openStdio(spec.stdout, false, &owned, &child.stdout);
    plan.stdio[2] = try openStdio(spec.stderr, false, &owned, &child.stderr);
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
    plan.err_wr = errp[1];
    plan.sync_rd = syncp[0];
    plan.sync_wr = syncp[1];
    plan.pid_wr = pidp[1];
    var cg_owned: Fds = .{}; // outlives `owned`: the cgroup.procs fallback needs it
    defer cg_owned.closeAll();
    plan.cgroup_fd = try openCgroup(spec, &cg_owned);

    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (rc == 0) enterMain(&plan);
    if (!sys.ok(rc)) {
        diagSet(spec, "isolation: enter: clone3: {s}", .{@tagName(sys.errnoOf(rc))});
        return error.SystemResources;
    }
    const mid: linux.pid_t = @intCast(rc);
    owned.closeAll();
    const mid_status = sys.waitPid(mid) catch 0;
    var report = [2]i32{ 0, 0 };
    const n = sys.readAll(pidp[0], std.mem.asBytes(&report));
    const gpid = report[0];
    if (n != @sizeOf(@TypeOf(report)) or sys.exitCode(mid_status) != 0) {
        var buf: [400]u8 = undefined;
        const m = sys.readAll(err_rd, &buf);
        diagSet(spec, "isolation: enter: {s}", .{if (m > 0) buf[0..m] else "intermediate process failed"});
        return if (m > 0 and std.mem.indexOf(u8, buf[0..m], "SRCH") != null) error.NoSuchProcess else error.SetupFailed;
    }
    const prc = linux.pidfd_open(gpid, 0);
    if (!sys.ok(prc)) {
        sys.close(sync_wr);
        sync_wr = -1;
        _ = sys.waitPid(gpid) catch {};
        return error.SystemResources;
    }
    child.pid = gpid;
    child.pidfd = @intCast(prc);
    errdefer {
        sys.close(sync_wr);
        sync_wr = -1;
        _ = linux.pidfd_send_signal(child.pidfd, .KILL, null, 0);
        _ = sys.waitPid(gpid) catch {};
        sys.close(child.pidfd);
    }
    if (plan.cgroup_fd >= 0 and report[1] == 0) {
        const e = joinCgroupByProcs(plan.cgroup_fd, gpid);
        if (e != .SUCCESS) {
            diagSet(spec, "isolation: enter: join cgroup (cgroup.procs): {s}", .{@tagName(e)});
            return if (e == .ACCES or e == .PERM) error.PermissionDenied else error.InvalidSpec;
        }
    }
    const fin = finish(spec, err_rd, sync_wr);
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

test "light cwd maps /workspace onto the host workspace" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    try testing.expectEqualStrings("/srv/ws/sub", try lightCwd(a.allocator(), .{ .argv = &.{"x"}, .workspace = "/srv/ws", .cwd = "/workspace/sub" }));
    try testing.expectEqualStrings("/etc", try lightCwd(a.allocator(), .{ .argv = &.{"x"}, .workspace = "/srv/ws", .cwd = "/etc" }));
}

test "empty argv is rejected with a message" {
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(testing.allocator, .{ .argv = &.{}, .diag = &d }));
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
