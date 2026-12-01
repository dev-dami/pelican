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
const submounts = @import("submounts.zig");

const Spec = root.Spec;
const Child = root.Child;
const Error = root.Error;
const fd_t = sys.fd_t;
const Z = [*:0]const u8;

const Mode = enum { full, light, limits, enter };

const default_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Devices bound from the host into the minimal /dev of rung full.
const dev_nodes = [_][2]Z{
    .{ "/dev/null", "dev/null" },       .{ "/dev/zero", "dev/zero" },
    .{ "/dev/full", "dev/full" },       .{ "/dev/random", "dev/random" },
    .{ "/dev/urandom", "dev/urandom" }, .{ "/dev/tty", "dev/tty" },
};
const dev_links = [_][2]Z{
    .{ "/proc/self/fd", "dev/fd" },       .{ "/proc/self/fd/0", "dev/stdin" },
    .{ "/proc/self/fd/1", "dev/stdout" }, .{ "/proc/self/fd/2", "dev/stderr" },
};

/// Light rung: read+execute system paths. /etc is a short list of files a
/// program needs to start and resolve names, not the whole dir.
const light_ro = [_]Z{
    "/usr",             "/bin",                 "/sbin",              "/lib",
    "/lib64",           "/lib32",               "/etc/passwd",        "/etc/group",
    "/etc/hosts",       "/etc/resolv.conf",     "/etc/nsswitch.conf", "/etc/host.conf",
    "/etc/ld.so.cache", "/etc/ld.so.conf",      "/etc/ld.so.conf.d",  "/etc/localtime",
    "/etc/ssl",         "/etc/ca-certificates", "/etc/alternatives",  "/etc/os-release",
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
    /// The child is SIGKILLed (and gone) before the parent sends "go".
    pub var kill_before_go: bool = false;
    /// No-net stdio inspection (statx) fails with EIO.
    pub var stdio_inspect_fail: bool = false;
    /// The child's re-opened lower layer counts as a different dir (a
    /// swap between the parent's check and the child's re-open).
    pub var lower_swapped: bool = false;
    /// Not a test hook: the daemon sets it around one `launch` call (the
    /// daemon is single-threaded). It runs in the parent after the
    /// containment check and before the child is released, with the
    /// child's pid and the namespaces it got. False = the child is killed
    /// and reaped before it runs anything; launch fails with SetupFailed.
    /// Used to commit the crash-recovery pid record before the workload runs.
    pub var pre_go: ?PreGo = null;
};

pub const PreGo = struct {
    ctx: *anyopaque,
    run: *const fn (ctx: *anyopaque, pid: linux.pid_t, ns_flags: u64) bool,
};

/// Most `ro_paths` + `rw_paths` a light launch accepts.
pub const max_paths = 64;

/// The trusted policy of a launched instance. `enterWith` takes everything
/// mandatory from here, never from the caller. Heap-allocated (own arena on
/// the page allocator) and reference counted: the instance Child and every
/// entered Child hold one reference. `release` of the instance marks it
/// closing (no new enter); the last reference closes the fds and frees it.
/// Children refer to it by pointer plus `id`, checked against a registry of
/// live policies, so a stale Child never touches freed memory.
pub const Policy = struct {
    arena_state: std.heap.ArenaAllocator,
    /// Registry fields, guarded by `registry.lock`.
    id: u64 = 0,
    refs: u32 = 0,
    closing: bool = false,
    next: ?*Policy = null,

    rung: root.Rung,
    /// CLONE_NEW* flags actually applied at launch.
    ns_flags: u64 = 0,
    /// Rung full: the instance's namespaces, opened right after clone. A
    /// later unshare inside the instance does not move these.
    ns_fds: [ns_count]fd_t = @splat(-1),
    /// Instance cgroup (own dup), -1 = none.
    cgroup_fd: fd_t = -1,
    /// Own dup of the instance pidfd: enter checks liveness with it.
    pidfd: fd_t = -1,
    rlimits: []const root.Rlimit = &.{},
    uid: u32 = 0,
    gid: u32 = 0,
    /// Light launched by root: map uid/gid 1:1 and drop to them.
    drop_uid: bool = false,
    /// Rung full launched as root: every process of the instance (exec
    /// included) must clear its supplementary groups before switching ids.
    strict_groups: bool = false,
    /// The spec asked for no network (namespaces.net): no stdio socket of
    /// any family is accepted.
    no_net: bool = false,
    /// `Spec.net_proxy`: the own net namespace is the instance's network
    /// (egress proxy on its loopback): light keeps TCP and inet sockets and
    /// never runs without that namespace.
    net_proxy: bool = false,
    /// `Spec.allow_unix`: seccomp keeps socket(AF_UNIX) and AF_UNIX stdio
    /// is accepted (when the network is allowed).
    allow_unix: bool = false,
    /// Light: Landlock rules; workspace/tmp/rw entries carry pinned fds.
    rules: []const landlock.Rule = &.{},
    /// Pinned workspace dir (light: cwd under /workspace resolves here).
    ws_fd: fd_t = -1,
    hostname: []const u8 = "pelican",
    set_hostname: bool = false,
    reduced: root.Reduced = .{},
    /// Every fd above that the policy owns.
    owned: std.ArrayList(fd_t) = .empty,

    fn create(rung: root.Rung) Error!*Policy {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        const p = arena.allocator().create(Policy) catch {
            arena.deinit();
            return error.OutOfMemory;
        };
        p.* = .{ .arena_state = arena, .rung = rung };
        return p;
    }

    fn gpa(p: *Policy) std.mem.Allocator {
        return p.arena_state.allocator();
    }

    /// Take ownership of `fd` (closed on failure).
    fn own(p: *Policy, fd: fd_t) Error!void {
        p.owned.append(p.gpa(), fd) catch {
            sys.close(fd);
            return error.OutOfMemory;
        };
    }

    fn closeFds(p: *Policy) void {
        for (p.owned.items) |fd| sys.close(fd);
        p.owned.clearRetainingCapacity();
        p.ns_fds = @splat(-1);
        p.cgroup_fd = -1;
        p.ws_fd = -1;
        p.pidfd = -1;
    }

    /// Close the fds and free the memory (the policy itself included).
    fn destroy(p: *Policy) void {
        p.closeFds();
        var arena = p.arena_state;
        arena.deinit();
    }
};

/// Live policies. A tiny spin lock: critical sections are a list walk and a
/// counter update.
const registry = struct {
    var lock: std.atomic.Mutex = .unlocked;
    var head: ?*Policy = null;
    var next_id: u64 = 1;

    fn acquireLock() void {
        while (!lock.tryLock()) {
            std.atomic.spinLoopHint();
            _ = linux.syscall0(.sched_yield);
        }
    }

    fn find(p: *Policy) bool {
        var it = head;
        while (it) |x| : (it = x.next) if (x == p) return true;
        return false;
    }

    fn unlink(p: *Policy) void {
        if (head == p) {
            head = p.next;
            return;
        }
        var it = head;
        while (it) |x| : (it = x.next) if (x.next == p) {
            x.next = p.next;
            return;
        };
    }
};

/// Publish a fully built policy with one reference (the instance's).
fn register(p: *Policy) void {
    registry.acquireLock();
    defer registry.lock.unlock();
    p.id = registry.next_id;
    registry.next_id += 1;
    p.refs = 1;
    p.next = registry.head;
    registry.head = p;
}

/// A new reference to the live, not closing policy `p` with `id`, or null.
pub fn acquire(p: ?*Policy, id: u64) ?*Policy {
    const pol = p orelse return null;
    registry.acquireLock();
    defer registry.lock.unlock();
    if (!registry.find(pol) or pol.id != id or pol.closing) return null;
    pol.refs += 1;
    return pol;
}

/// Drop one reference (`closing`: the instance's, which also stops new
/// enters). The last one closes the fds and frees the policy. A pointer/id
/// that is not live is ignored.
pub fn unref(p: ?*Policy, id: u64, closing: bool) void {
    const pol = p orelse return;
    const last = blk: {
        registry.acquireLock();
        defer registry.lock.unlock();
        if (!registry.find(pol) or pol.id != id or pol.refs == 0) return;
        if (closing) pol.closing = true;
        pol.refs -= 1;
        if (pol.refs != 0) break :blk false;
        registry.unlink(pol);
        break :blk true;
    };
    if (last) pol.destroy();
}

/// Number of live policies (tests).
pub fn liveCount() usize {
    registry.acquireLock();
    defer registry.lock.unlock();
    var n: usize = 0;
    var it = registry.head;
    while (it) |x| : (it = x.next) n += 1;
    return n;
}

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
    /// Rootfs.lower_fds: the child re-opens each path, checks it against
    /// the pin and dup3s it over `fd`, which `overlay` names.
    lower_pins: []const LowerPin = &.{},
    /// Upper, work and merged dirs, pinned by the parent and re-pinned by
    /// the child like `lower_pins`; the overlay names upper and work as
    /// /proc/self/fd/N, and is attached on top of the merged fd. So the
    /// mapped root (an unprivileged host uid when the daemon is root)
    /// never resolves a host path it may not be allowed to search.
    dir_pins: []const LowerPin = &.{},
    merged_fd: fd_t = -1,
    /// Rootfs.binds, pinned by the parent; re-pinned by the child like
    /// `lower_pins`, then bound in setupRootfs.
    bind_pins: []const BindPin = &.{},
    /// Workspace path and the dir the parent pinned for it.
    workspace: ?Z = null,
    ws_pin: fd_t = -1,
    /// The id maps were written by root: setgroups is allowed in the
    /// namespace and must succeed (no host supplementary group survives).
    strict_groups: bool = false,
    uid: u32 = 0,
    gid: u32 = 0,
    // rung light
    rules: []const landlock.Rule = &.{},
    /// Light: the policy allows network, so Landlock leaves TCP alone.
    net_allowed: bool = false,
    drop_uid: bool = false,
    /// Default-deny: every path that forgets to choose still blocks
    /// socket(AF_UNIX).
    net_filter: seccomp.NetFilter = .no_unix,
    rlimits: []const root.Rlimit = &.{},
    /// Child ends for fd 0,1,2; -1 = inherit.
    stdio: [3]fd_t = .{ -1, -1, -1 },
    /// fd 0 becomes the controlling tty (Exec.ctty).
    ctty: bool = false,
    sync_rd: fd_t = -1,
    sync_wr: fd_t = -1,
    err_wr: fd_t = -1,
    // enter
    ns_fds: [ns_count]fd_t = @splat(-1),
    /// Light enter: join the instance init's namespaces through its pidfd
    /// (one setns, user first) instead of pinned ns fds.
    join_pidfd: fd_t = -1,
    join_ns: u64 = 0,
    pid_wr: fd_t = -1,
    proc_fd: fd_t = -1,
    cgroup_fd: fd_t = -1,
};

const LowerPin = struct { path: Z, fd: fd_t, ino: u64, major: u32, minor: u32 };
const BindPin = struct { pin: LowerPin, dst: Z, file: bool, writable: bool };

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

/// Switch to the namespace's root: with a root-written map that is an
/// unprivileged host uid/gid, and the daemon's supplementary groups (its
/// socket group among them) are dropped first.
fn becomeRootInNs(p: *const Plan) void {
    const grc = linux.setgroups(0, @ptrFromInt(@alignOf(linux.gid_t)));
    if (p.strict_groups) check(p, grc, "setgroups 0 in user namespace");
    check(p, linux.setresgid(0, 0, 0), "setresgid 0 in user namespace");
    check(p, linux.setresuid(0, 0, 0), "setresuid 0 in user namespace");
}

/// User namespaces a full-rung instance may nest (its agents' own
/// sandboxes, e.g. bubblewrap, need a few). The kernel checks this limit
/// in the instance's namespace on top of the per-user one above it (the
/// owner, the sandbox uid), so one instance cannot use up that shared
/// budget; the program runs without CAP_SYS_RESOURCE and cannot raise it.
pub const nested_userns_max = 64;

/// Written as root in the new namespace (the user sysctls are the writer's
/// own namespace's), after /proc is mounted, before the caps are dropped.
fn capNestedUserns(p: *const Plan) void {
    const e = sys.writeFileAt(linux.AT.FDCWD, "/proc/sys/user/max_user_namespaces", std.fmt.comptimePrint("{d}\n", .{nested_userns_max}));
    if (e != .SUCCESS) fail(p, "cap nested user namespaces (/proc/sys/user/max_user_namespaces)", e);
}

/// In our own mount namespace: re-open every pinned lower layer by path,
/// require the pinned dir (device + inode), and put the fresh fd (whose
/// mount is in this namespace, as overlayfs requires) at the pin's number.
/// Runs before becomeRootInNs (still the parent's host ids), so the host
/// paths resolve even when the namespace root may not search them.
fn repinLowers(p: *const Plan) void {
    repinList(p, p.lower_pins, "rootfs lower layer", hooks.lower_swapped);
    repinList(p, p.dir_pins, "rootfs upper/work/merged dir", false);
    repinBinds(p);
}

/// Rootfs.binds: like repinList, for files or dirs, refusing symlinks.
fn repinBinds(p: *const Plan) void {
    var sb: [160]u8 = undefined;
    for (p.bind_pins) |b| {
        const nfd = switch (sys.openat2(linux.AT.FDCWD, b.pin.path, .{ .PATH = true, .CLOEXEC = true }, sys.RESOLVE_NO_SYMLINKS | sys.RESOLVE_NO_MAGICLINKS)) {
            .fd => |f| f,
            .err => |e| fail(p, std.fmt.bufPrint(&sb, "re-open bind source {s} (no symlinks)", .{b.pin.path}) catch "re-open bind source", e),
        };
        var st: linux.Statx = undefined;
        check(p, linux.statx(nfd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st), "stat bind source");
        if (!st.mask.INO or st.ino != b.pin.ino or st.dev_major != b.pin.major or st.dev_minor != b.pin.minor)
            fail(p, std.fmt.bufPrint(&sb, "bind source {s} no longer names the pinned file", .{b.pin.path}) catch "bind source replaced", .STALE);
        check(p, linux.dup3(nfd, b.pin.fd, @as(u32, @bitCast(linux.O{ .CLOEXEC = true }))), "dup3 bind source");
        sys.close(nfd);
    }
}

/// Mountpoint `dst` (relative to the cwd, the merged root): every parent
/// dir, then a dir or an empty file. Existing entries are fine.
const beneath = sys.RESOLVE_BENEATH | sys.RESOLVE_NO_SYMLINKS | sys.RESOLVE_NO_MAGICLINKS;

/// O_PATH fd of `rel` beneath `rfd` (no symlink, no "..").
fn openBeneath(p: *const Plan, rfd: fd_t, rel: Z, dir: bool) fd_t {
    var sb: [160]u8 = undefined;
    return switch (sys.openat2(rfd, rel, .{ .PATH = true, .DIRECTORY = dir, .CLOEXEC = true }, beneath)) {
        .fd => |f| f,
        .err => |e| fail(p, std.fmt.bufPrint(&sb, "bind destination /{s} (beneath the rootfs, no symlinks)", .{rel}) catch "bind destination", e),
    };
}

/// Create the mountpoint `dst` (relative) beneath `rfd` one component at
/// a time with openat2 RESOLVE_BENEATH|NO_SYMLINKS, so a symlink planted
/// in the image or overlay cannot redirect it outside the rootfs.
fn makeMountpoint(p: *const Plan, rfd: fd_t, dst: Z, file: bool) void {
    var sb: [160]u8 = undefined;
    const d = std.mem.span(dst);
    var cur: fd_t = openBeneath(p, rfd, ".", true);
    var it = std.mem.splitScalar(u8, d, '/');
    var comp_buf: [256]u8 = undefined;
    while (it.next()) |comp| {
        if (comp.len == 0 or std.mem.eql(u8, comp, ".") or std.mem.eql(u8, comp, "..")) fail(p, "bind destination has an empty, . or .. component", .INVAL);
        if (comp.len >= comp_buf.len) fail(p, "bind destination component too long", .NAMETOOLONG);
        @memcpy(comp_buf[0..comp.len], comp);
        comp_buf[comp.len] = 0;
        const cz: Z = @ptrCast(&comp_buf);
        const last = it.peek() == null;
        if (last and file) {
            const rc = switch (sys.openat2(cur, cz, .{ .ACCMODE = .RDONLY, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, beneath)) {
                .fd => |f| f,
                .err => |e| fail(p, std.fmt.bufPrint(&sb, "create bind mountpoint /{s}", .{d}) catch "create bind mountpoint", e),
            };
            sys.close(rc);
        } else {
            const e = sys.errnoOf(linux.mkdirat(cur, cz, 0o755));
            if (e != .SUCCESS and e != .EXIST) fail(p, std.fmt.bufPrint(&sb, "mkdir /{s}", .{d}) catch "mkdir", e);
            const next = openBeneath(p, cur, cz, true);
            sys.close(cur);
            cur = next;
        }
    }
    sys.close(cur);
}

/// Bind every pinned Rootfs.binds entry at its mountpoint (read-only ones
/// recursively), then make the whole bound tree nosuid,nodev (+ro unless
/// writable).
///
/// Read-only binds are recursive because a host dir may carry submounts:
/// systemd's ProtectKernelModules=yes mounts over /usr/lib/modules in the
/// daemon's namespace, and a non-recursive bind of a tree with a locked
/// child is EINVAL in a user namespace. Every submount was vetted by the
/// parent (submounts.zig: no proc/sysfs/cgroup/..., no socket in a tmpfs).
/// Writable binds stay non-recursive; the parent refused any with a
/// submount. The flags go on with mount_setattr(AT_RECURSIVE), which only
/// sets attributes: flags the kernel locks on a copied mount (noexec,
/// atime, ro) are kept, and every submount ends up read-only too. The
/// target is always reached through an fd opened beneath the rootfs (cwd).
fn bindAll(p: *const Plan) void {
    var sb: [160]u8 = undefined;
    if (p.bind_pins.len == 0) return;
    const rfd = openBeneath(p, linux.AT.FDCWD, ".", true);
    defer sys.close(rfd);
    for (p.bind_pins) |b| {
        makeMountpoint(p, rfd, b.dst, b.file);
        const tfd = openBeneath(p, rfd, b.dst, !b.file);
        var buf: [32]u8 = undefined;
        var tbuf: [32]u8 = undefined;
        const src = std.fmt.bufPrintZ(&buf, "/proc/self/fd/{d}", .{b.pin.fd}) catch unreachable;
        const tgt = std.fmt.bufPrintZ(&tbuf, "/proc/self/fd/{d}", .{tfd}) catch unreachable;
        check(p, linux.mount(src, tgt, null, linux.MS.BIND | (if (b.writable) @as(u32, 0) else linux.MS.REC), 0), std.fmt.bufPrint(&sb, "bind {s} at /{s}", .{ b.pin.path, b.dst }) catch "bind");
        sys.close(tfd);
        // Re-opened: now the new mount's root.
        const mfd = openBeneath(p, rfd, b.dst, !b.file);
        defer sys.close(mfd);
        check(p, sys.mountSetattrRec(mfd, !b.writable), std.fmt.bufPrint(&sb, "set bind /{s} nosuid,nodev{s} (recursive)", .{ b.dst, if (b.writable) "" else ",ro" }) catch "mount_setattr bind");
    }
}

fn repinList(p: *const Plan, pins: []const LowerPin, what: []const u8, swapped: bool) void {
    var sb: [96]u8 = undefined;
    for (pins) |lp| {
        const rc = linux.openat(linux.AT.FDCWD, lp.path, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
        check(p, rc, std.fmt.bufPrint(&sb, "re-open {s}", .{what}) catch "re-open");
        const nfd: fd_t = @intCast(rc);
        var st: linux.Statx = undefined;
        check(p, linux.statx(nfd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st), "stat rootfs dir");
        if (swapped or !st.mask.INO or st.ino != lp.ino or st.dev_major != lp.major or st.dev_minor != lp.minor)
            fail(p, std.fmt.bufPrint(&sb, "{s} path no longer names the pinned dir", .{what}) catch "pinned dir replaced", .STALE);
        check(p, linux.dup3(nfd, lp.fd, @as(u32, @bitCast(linux.O{ .CLOEXEC = true }))), "dup3 rootfs dir");
        sys.close(nfd);
    }
}

fn negErrno(e: linux.E) usize {
    return @bitCast(-@as(isize, @intFromEnum(e)));
}

/// fsopen + fsconfig + fsmount the overlay from `opts` (as overlayOptions
/// builds it); returns the detached mount fd or an errno, `step` naming
/// the call that failed.
fn overlayFsmount(opts: []const u8, step: *[]const u8) usize {
    step.* = "fsopen overlay";
    const frc = linux.fsopen("overlay", .{ .CLOEXEC = true });
    if (!sys.ok(frc)) return frc;
    const fsfd: fd_t = @intCast(frc);
    defer sys.close(fsfd);
    var kb: [32]u8 = undefined;
    var vb: [2048]u8 = undefined;
    var it = std.mem.splitScalar(u8, opts, ',');
    step.* = "fsconfig overlay";
    while (it.next()) |kv| {
        if (kv.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, kv, '=');
        const key = std.fmt.bufPrintZ(&kb, "{s}", .{kv[0 .. eq orelse kv.len]}) catch return negErrno(.INVAL);
        const rc = if (eq) |i| blk: {
            const v = std.fmt.bufPrintZ(&vb, "{s}", .{kv[i + 1 ..]}) catch return negErrno(.NAMETOOLONG);
            break :blk linux.fsconfig(fsfd, .SET_STRING, key, v, 0);
        } else linux.fsconfig(fsfd, .SET_FLAG, key, null, 0);
        if (!sys.ok(rc)) return rc;
    }
    step.* = "create overlay";
    const crc = linux.fsconfig(fsfd, .CREATE, null, null, 0);
    if (!sys.ok(crc)) return crc;
    step.* = "fsmount overlay";
    return linux.fsmount(fsfd, .{ .CLOEXEC = true }, @bitCast(@as(u32, 0)));
}

/// `ws_fd`: the workspace, re-opened by openWorkspace (-1 = none).
fn setupRootfs(p: *const Plan, ws_fd: fd_t) void {
    // The id change in becomeRootInNs made us non-dumpable, which hands
    // /proc/self/fd to host root; the overlay options name layers there.
    check(p, linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 1, 0, 0, 0), "set dumpable");
    check(p, linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0), "make / rprivate");
    var step: []const u8 = "";
    var rc = overlayFsmount(std.mem.span(p.overlay), &step);
    if (sys.errnoOf(rc) == .INVAL) rc = overlayFsmount(std.mem.span(p.overlay_ux), &step);
    check(p, rc, step);
    const mfd: fd_t = @intCast(rc);
    // Attach on the pinned merged dir (no path walk), then enter the
    // overlay through its own mount fd.
    const mv: linux.MOVE_MOUNT = @bitCast(@as(u32, 0x4 | 0x40)); // F_EMPTY_PATH | T_EMPTY_PATH
    check(p, linux.move_mount(mfd, "", p.merged_fd, "", mv), "attach overlay rootfs");
    check(p, linux.fchdir(mfd), "chdir merged rootfs");
    sys.close(mfd);
    for ([_]Z{ "workspace", "proc", "dev", "tmp" }) |d| mkdirOk(p, d);
    if (ws_fd >= 0) {
        var buf: [32]u8 = undefined;
        const src = std.fmt.bufPrintZ(&buf, "/proc/self/fd/{d}", .{ws_fd}) catch unreachable;
        check(p, linux.mount(src, "workspace", null, linux.MS.BIND, 0), "bind workspace at /workspace");
        sys.close(ws_fd);
    }
    bindAll(p);
    // hidepid=invisible: a process of another uid (none should exist in
    // the namespace) is not even listed.
    check(p, linux.mount("proc", "proc", "proc", linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, @intFromPtr(@as(Z, "hidepid=invisible"))), "mount /proc");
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
    // A devpts of its own (dx-env): the daemon opens a terminal's pty from
    // it (proc --tty, pelican term), so `tty` names /dev/pts/N inside. Best
    // effort: without it a terminal uses the host's ptmx (no name inside).
    mkdirOk(p, "dev/pts");
    if (sys.ok(linux.mount("devpts", "dev/pts", "devpts", linux.MS.NOSUID | linux.MS.NOEXEC, @intFromPtr(@as(Z, "newinstance,ptmxmode=0666,mode=0620")))))
        _ = linux.symlinkat("pts/ptmx", linux.AT.FDCWD, "dev/ptmx");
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
/// Re-opened before becomeRootInNs, bound in setupRootfs.
fn openWorkspace(p: *const Plan) fd_t {
    const ws = p.workspace orelse return -1;
    const fd = switch (sys.pinDir(ws)) {
        .fd => |f| f,
        .err => |e| fail(p, "re-open workspace (no symlinks)", e),
    };
    if (!sys.sameFile(fd, p.ws_pin)) failMsg(p, "workspace was replaced during launch");
    return fd;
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
    // After setsid (every mode calls it first): the pty slave on fd 0
    // becomes the session's controlling terminal.
    if (p.ctty) check(p, linux.ioctl(0, 0x540E, 0), "TIOCSCTTY");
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
    // Real, effective and saved ids and the groups, both branches.
    if (sys.ids().anyRoot()) failMsg(p, "uid or gid 0 still held after drop");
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
        if (landlock.restrict(p.rules, p.net_allowed)) |f| fail(p, f.step, f.err);
    }
    if (use_seccomp) {
        const e = seccomp.install(p.net_filter);
        if (e != .SUCCESS) fail(p, "seccomp", e);
        // full and light (the seccomp rungs): a normal umask, whatever the
        // daemon runs with (the unit's UMask=0027), so image tools and
        // agents see the modes they expect. limits_only keeps the host's.
        _ = linux.syscall1(.umask, 0o022);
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
            // Host paths first, while the ids are still the parent's.
            repinLowers(p);
            const ws_fd = openWorkspace(p);
            if (p.userns) becomeRootInNs(p);
            check(p, linux.setsid(), "setsid");
            setupRootfs(p, ws_fd);
            if (p.userns) capNestedUserns(p);
            if (p.set_hostname) check(p, sys.sethostname(p.hostname), "sethostname");
            if (p.lo_up) {
                const e = sys.loopbackUp();
                if (e != .SUCCESS) fail(p, "bring up lo", e);
            }
            setupStdio(p);
            applyRlimits(p);
            dropCaps(p, p.strict_groups);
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
    if (p.join_pidfd >= 0) {
        // User namespace first (the kernel orders it), so the pid namespace
        // check passes for a rootless daemon too.
        check(p, linux.setns(p.join_pidfd, @truncate(p.join_ns)), "setns into instance (pidfd)");
    }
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
        sys.close(p.pid_wr);
        waitGo(p);
        if (p.mode == .light) {
            // Same steps as a light launch, inside the instance's own
            // namespaces: its pid namespace's init dying kills it too.
            check(p, linux.setsid(), "setsid");
            setupStdio(p);
            applyRlimits(p);
            dropLight(p);
            lockdownAndExec(p, true, true);
        }
        if (p.userns) becomeRootInNs(p);
        check(p, linux.setsid(), "setsid");
        setupStdio(p);
        applyRlimits(p);
        dropCaps(p, p.strict_groups);
        lockdownAndExec(p, true, false);
    }
    // The helper reports the real child's pid (clone3 returns it in the
    // helper's own, i.e. the caller's, pid namespace: setns into a pid
    // namespace only moves children). Reported by the helper, never by the
    // child: an init teardown may kill the child before it runs a single
    // instruction, and the caller must still learn the pid to reap it.
    const report = [2]i32{ @intCast(rc), joined };
    if (sys.writeAll(p.pid_wr, std.mem.asBytes(&report)) != .SUCCESS) linux.exit_group(1);
    if (hooks.enter_helper_dies) linux.exit_group(1);
    linux.exit_group(0);
}

// --------------------------------------------------------------- parent side

const Fds = struct {
    list: [16]fd_t = undefined,
    n: usize = 0,
    fn add(f: *Fds, fd: fd_t) void {
        std.debug.assert(f.n < f.list.len);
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

/// Steady-state fds this module keeps per instance between launch and
/// release (instance Child pidfd + the policy's own fds). Add one per light
/// `rw_paths` entry and one per `.pipe` stdio end. Entered children cost
/// one pidfd plus their pipe ends. A launch or enter in flight needs up to
/// `launch_fd_peak` more for a moment.
pub fn fdsPerInstance(rung: root.Rung) usize {
    return switch (rung) {
        // pidfd, policy pidfd, ns fds, cgroup
        .full => 2 + ns_count + 1,
        // pidfd, policy pidfd, cgroup, workspace, tmp_dir
        .light => 5,
        // pidfd, policy pidfd, cgroup, workspace
        .limits_only => 4,
    };
}

/// Transient fds during one launch/enter: stdio snapshots and child ends,
/// error pipe, go socketpair, enter pid pipe and /proc, workspace pin, and
/// the run-dir check.
pub const launch_fd_peak = 16;

/// Caller stdio, snapshotted before anything else is opened: `.fd` and
/// `.inherit` entries are validated (F_GETFD) and duplicated to >= 3, so a
/// caller fd that sits on a closed stdio slot is not confused with our
/// /dev/null reservation, and the fd checked (no-net) is the fd the child
/// gets: another thread cannot swap fd 0-2 between check and clone. An
/// `.inherit` slot that is closed becomes `.devnull`.
const StdioSet = struct {
    s: [3]root.Stdio,
    dups: Fds = .{},

    fn snapshot(in: [3]root.Stdio, diag: ?*root.Diag) Error!StdioSet {
        var set: StdioSet = .{ .s = in };
        errdefer set.dups.closeAll();
        for (&set.s, 0..) |*x, i| {
            const fd: fd_t = switch (x.*) {
                .fd => |fd| fd,
                .inherit => @intCast(i),
                else => continue,
            };
            const inherit = x.* == .inherit;
            if (fd < 0 or !sys.ok(linux.fcntl(fd, linux.F.GETFD, 0))) {
                if (inherit) {
                    x.* = .devnull;
                    continue;
                }
                diagSet(diag, "isolation: stdio {d}: fd {d} is not open", .{ i, fd });
                return error.InvalidSpec;
            }
            const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
            if (!sys.ok(rc)) {
                diagSet(diag, "isolation: stdio {d}: dup fd {d}: {s}", .{ i, fd, @tagName(sys.errnoOf(rc)) });
                return error.SystemResources;
            }
            set.dups.add(@intCast(rc));
            x.* = .{ .fd = @intCast(rc) };
        }
        return set;
    }

    /// Every rung, every policy: no AF_UNIX socket on stdio unless
    /// `Spec.allow_unix`, connected stream pairs included: SCM_RIGHTS lets
    /// the other end hand the sandbox a host socket (the user bus, say),
    /// and datagram/listening/unconnected ones reach host paths. No
    /// network (`pol.no_net`): no socket of any family either (a TCP
    /// socket as stdout is a way out), `allow_unix` or not. Pipes, files,
    /// ttys and /dev/null pass. An fd that cannot be inspected is refused.
    /// Every other inherited fd is closed at exec (close_range CLOEXEC).
    fn checkSockets(set: *const StdioSet, diag: ?*root.Diag, pol: *const Policy) Error!void {
        if (!pol.no_net and pol.allow_unix) return;
        const why: []const u8 = if (pol.no_net) "the policy denies network" else "unix sockets are denied unless spec.allow_unix";
        for (set.s, 0..) |x, i| {
            const fd: fd_t = switch (x) {
                .fd => |f| f,
                // snapshot turned every inherit into .fd or .devnull
                .inherit => unreachable,
                else => continue,
            };
            switch (noNetStdio(fd)) {
                .ok => {},
                .inspect => |e| {
                    diagSet(diag, "isolation: stdio {d}: cannot inspect fd ({s}) and {s}; refusing", .{ i, @tagName(e), why });
                    return error.InvalidSpec;
                },
                .family => |dom| if (pol.no_net) {
                    diagSet(diag, "isolation: stdio {d} is a non-unix socket (family {d}) but the policy denies network", .{ i, dom });
                    return error.InvalidSpec;
                },
                .refused => |kind| {
                    diagSet(diag, "isolation: stdio {d} is a unix socket ({s}), but {s}; pass .pipe, .devnull, a pipe or a file", .{ i, kind, why });
                    return error.InvalidSpec;
                },
            }
        }
    }

    fn deinit(set: *StdioSet) void {
        set.dups.closeAll();
    }
};

const NoNetVerdict = union(enum) {
    ok,
    /// statx/getsockopt/getpeername failed: fail closed.
    inspect: linux.E,
    /// A socket of this family (not AF_UNIX).
    family: u32,
    /// An AF_UNIX socket of a refused kind.
    refused: []const u8,
};

/// See `StdioSet.checkSockets`.
fn noNetStdio(fd: fd_t) NoNetVerdict {
    var st: linux.Statx = undefined;
    const src = if (hooks.stdio_inspect_fail) @as(usize, @bitCast(-@as(isize, @intFromEnum(linux.E.IO)))) else linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st);
    if (!sys.ok(src)) return .{ .inspect = sys.errnoOf(src) };
    if (!st.mask.TYPE) return .{ .inspect = .NODATA };
    if (!linux.S.ISSOCK(st.mode)) return .ok;
    var dom: u32 = 0;
    var ty: u32 = 0;
    var listening: u32 = 0;
    for ([_]struct { u32, *u32 }{ .{ linux.SO.DOMAIN, &dom }, .{ linux.SO.TYPE, &ty }, .{ linux.SO.ACCEPTCONN, &listening } }) |q| {
        const e = sockOpt(fd, q[0], q[1]);
        if (e != .SUCCESS) return .{ .inspect = e };
    }
    if (dom != linux.AF.UNIX) return .{ .family = dom };
    if (listening != 0) return .{ .refused = "listening: accept reaches host clients" };
    if (ty == linux.SOCK.DGRAM) return .{ .refused = "datagram: sendto reaches any host socket path" };
    return .{ .refused = "SCM_RIGHTS over it can pass in a host or network socket" };
}

fn sockOpt(fd: fd_t, opt: u32, v: *u32) linux.E {
    v.* = 0;
    var len: linux.socklen_t = @sizeOf(u32);
    return sys.errnoOf(linux.getsockopt(fd, linux.SOL.SOCKET, opt, @ptrCast(v), &len));
}

fn reserve(diag: ?*root.Diag) Error!void {
    const e = sys.reserveStdio();
    if (e != .SUCCESS) {
        diagSet(diag, "isolation: fds 0-2 are closed and /dev/null cannot be opened to hold them: {s}", .{@tagName(e)});
        return error.SystemResources;
    }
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

/// Rootfs.lower_fds checked against `lower`: same length, fds >= 3 that
/// name directories, and each path names its pin right now (a clear early
/// error; the child checks again in its own mount namespace).
fn lowerPins(arena: std.mem.Allocator, diag: ?*root.Diag, rf: root.Rootfs) Error![]const LowerPin {
    if (rf.lower_fds.len != rf.lower.len) {
        diagSet(diag, "isolation: rootfs.lower_fds has {d} fds for {d} lower layers", .{ rf.lower_fds.len, rf.lower.len });
        return error.InvalidSpec;
    }
    const out = try arena.alloc(LowerPin, rf.lower.len);
    for (rf.lower, rf.lower_fds, out) |path, fd, *lp| {
        var st: linux.Statx = undefined;
        const mask: linux.STATX = .{ .TYPE = true, .INO = true };
        if (fd < 3 or !sys.ok(linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &st)) or !st.mask.INO or !linux.S.ISDIR(st.mode)) {
            diagSet(diag, "isolation: rootfs.lower_fds: fd {d} for {s} is not an open directory (>= 3)", .{ fd, path });
            return error.InvalidSpec;
        }
        lp.* = .{ .path = try arena.dupeZ(u8, path), .fd = fd, .ino = st.ino, .major = st.dev_major, .minor = st.dev_minor };
        var now: linux.Statx = undefined;
        if (!sys.ok(linux.statx(linux.AT.FDCWD, lp.path, 0, mask, &now)) or now.ino != lp.ino or now.dev_major != lp.major or now.dev_minor != lp.minor) {
            diagSet(diag, "isolation: rootfs layer {s} no longer names its pinned dir (replaced since it was opened)", .{path});
            return error.InvalidSpec;
        }
    }
    return out;
}

fn mapErr(diag: ?*root.Diag, what: []const u8, e: error{ OutOfMemory, InvalidSpec }) Error {
    if (e == error.InvalidSpec) diagSet(diag, "isolation: rung full as root needs spec.{s}_map naming an unprivileged host id (not 0), e.g. the sandbox user; the instance root must not be host root", .{what});
    return e;
}

/// A caller's pin of `path`: an open directory (>= 3) that the path still
/// names (same device and inode).
fn checkGivenPin(diag: ?*root.Diag, what: []const u8, path: []const u8, fd: fd_t) Error!void {
    var st: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .INO = true };
    if (fd < 3 or !sys.ok(linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &st)) or !st.mask.INO or !linux.S.ISDIR(st.mode)) {
        diagSet(diag, "isolation: {s} fd {d} for {s} is not an open directory (>= 3)", .{ what, fd, path });
        return error.InvalidSpec;
    }
    const pfd = try pinPath(diag, what, path);
    defer sys.close(pfd);
    if (!sys.sameFile(pfd, fd)) {
        diagSet(diag, "isolation: {s} {s} no longer names its pinned dir (replaced since it was opened)", .{ what, path });
        return error.InvalidSpec;
    }
}

/// Pin each dir (no symlinks) with its device and inode, or take the
/// caller's pin (`given`, checked); fds launch opened land in `fds` (the
/// caller closes them).
fn dirPins(arena: std.mem.Allocator, diag: ?*root.Diag, paths: []const []const u8, given: []const ?fd_t, fds: []fd_t) Error![]const LowerPin {
    const out = try arena.alloc(LowerPin, paths.len);
    for (paths, out, given, 0..) |path, *lp, g, i| {
        const fd = if (g) |gfd| blk: {
            try checkGivenPin(diag, "rootfs dir", path, gfd);
            break :blk gfd;
        } else blk: {
            const f = try pinPath(diag, "rootfs dir", path);
            fds[i] = f;
            break :blk f;
        };
        var st: linux.Statx = undefined;
        if (!sys.ok(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st)) or !st.mask.INO) {
            diagSet(diag, "isolation: stat rootfs dir {s} failed", .{path});
            return error.InvalidSpec;
        }
        lp.* = .{ .path = try arena.dupeZ(u8, path), .fd = fd, .ino = st.ino, .major = st.dev_major, .minor = st.dev_minor };
    }
    return out;
}

/// Check and stat every Rootfs.binds entry (parent side).
fn bindPins(arena: std.mem.Allocator, diag: ?*root.Diag, binds: []const root.Bind) Error![]const BindPin {
    const out = try arena.alloc(BindPin, binds.len);
    var mountinfo: ?[]const u8 = null;
    for (binds, out) |b, *bp| {
        if (!b.file) {
            if (mountinfo == null) mountinfo = try readMountinfo(arena, diag);
            try vetBindSource(arena, diag, mountinfo.?, b.src, b.writable);
        }
        if (!validBindDst(b.dst) or b.src.len == 0 or b.src[0] != '/') {
            diagSet(diag, "isolation: bind {s} -> {s}: destination must be relative with no '.', '..' or empty component; source absolute", .{ b.src, b.dst });
            return error.InvalidSpec;
        }
        var st: linux.Statx = undefined;
        const mask: linux.STATX = .{ .TYPE = true, .INO = true };
        if (b.src_fd < 3 or !sys.ok(linux.statx(b.src_fd, "", linux.AT.EMPTY_PATH, mask, &st)) or !st.mask.INO) {
            diagSet(diag, "isolation: bind {s}: fd {d} is not an open file (>= 3)", .{ b.src, b.src_fd });
            return error.InvalidSpec;
        }
        if (if (b.file) !linux.S.ISREG(st.mode) else !linux.S.ISDIR(st.mode)) {
            diagSet(diag, "isolation: bind {s}: expected a {s}", .{ b.src, if (b.file) "regular file" else "directory" });
            return error.InvalidSpec;
        }
        bp.* = .{
            .pin = .{ .path = try arena.dupeZ(u8, b.src), .fd = b.src_fd, .ino = st.ino, .major = st.dev_major, .minor = st.dev_minor },
            .dst = try arena.dupeZ(u8, b.dst),
            .file = b.file,
            .writable = b.writable,
        };
    }
    return out;
}

/// /proc/self/mountinfo of the daemon (the namespace the child clones).
fn readMountinfo(arena: std.mem.Allocator, diag: ?*root.Diag) Error![]const u8 {
    const rc = linux.open("/proc/self/mountinfo", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (!sys.ok(rc)) {
        diagSet(diag, "isolation: read /proc/self/mountinfo: {s}", .{@tagName(sys.errnoOf(rc))});
        return error.SetupFailed;
    }
    const fd: fd_t = @intCast(rc);
    defer sys.close(fd);
    const cap = 16 << 20;
    var out: std.ArrayList(u8) = .empty;
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &buf, buf.len);
        if (!sys.ok(n)) {
            diagSet(diag, "isolation: read /proc/self/mountinfo: {s}", .{@tagName(sys.errnoOf(n))});
            return error.SetupFailed;
        }
        if (n == 0) break;
        if (out.items.len + n > cap) {
            diagSet(diag, "isolation: /proc/self/mountinfo is over {d} bytes", .{cap});
            return error.SystemResources;
        }
        try out.appendSlice(arena, buf[0..n]);
    }
    return out.items;
}

/// Refuse a bind source whose submounts must not reach an instance.
fn vetBindSource(arena: std.mem.Allocator, diag: ?*root.Diag, mountinfo: []const u8, src: []const u8, writable: bool) Error!void {
    const r = (try submounts.vet(arena, mountinfo, src, writable, &submounts.scanPath)) orelse return;
    diagSet(diag, "isolation: bind {s}: refusing the {s} mount at {s} below it: {s}", .{ src, r.fstype, r.point, r.why });
    return error.InvalidSpec;
}

fn validBindDst(d: []const u8) bool {
    if (d.len == 0 or d[0] == '/' or std.mem.indexOfScalar(u8, d, 0) != null) return false;
    var it = std.mem.splitScalar(u8, d, '/');
    while (it.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return false;
    }
    return true;
}

test "validBindDst" {
    try std.testing.expect(validBindDst("usr"));
    try std.testing.expect(validBindDst("opt/pelican/agents/claude"));
    try std.testing.expect(!validBindDst("/usr"));
    try std.testing.expect(!validBindDst("a/../b"));
    try std.testing.expect(!validBindDst("a//b"));
    try std.testing.expect(!validBindDst(""));
    try std.testing.expect(!validBindDst("a/."));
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

/// uid_map text for the child. Rootless: inside 0 -> the caller's id.
/// Root must name the map (an unprivileged host id): a root daemon never
/// maps anything to host id 0, so an instance root is never host root.
/// `own`: the caller's euid (uid map) or egid (gid map).
pub fn mapText(arena: std.mem.Allocator, m: ?root.IdMap, euid: u32, own: u32) error{ OutOfMemory, InvalidSpec }![]const u8 {
    if (m) |x| {
        if (euid == 0 and (x.outside == 0 or x.count == 0)) return error.InvalidSpec;
        return std.fmt.allocPrint(arena, "{d} {d} {d}\n", .{ x.inside, x.outside, x.count });
    }
    if (euid == 0) return error.InvalidSpec;
    return std.fmt.allocPrint(arena, "0 {d} 1\n", .{own});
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

/// Open `path` as a pinned dir fd (no symlink in any component). The caller
/// owns it.
fn pinPath(diag: ?*root.Diag, what: []const u8, path: []const u8) Error!fd_t {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch {
        diagSet(diag, "isolation: {s} path too long", .{what});
        return error.InvalidSpec;
    };
    switch (sys.pinDir(z)) {
        .fd => |fd| return fd,
        .err => |e| {
            const why = if (e == .LOOP) "a symlink is not allowed anywhere in the path" else "must be an existing directory";
            diagSet(diag, "isolation: {s} {s}: {s} ({s})", .{ what, path, why, @tagName(e) });
            return if (e == .MFILE or e == .NFILE or e == .NOMEM) error.SystemResources else error.InvalidSpec;
        },
    }
}

/// Pin `path` into the policy.
fn pin(pol: *Policy, diag: ?*root.Diag, what: []const u8, path: []const u8) Error!fd_t {
    const fd = try pinPath(diag, what, path);
    try pol.own(fd);
    return fd;
}

fn lightRules(spec: Spec, pol: *Policy) Error![]const landlock.Rule {
    const a = pol.gpa();
    var list: std.ArrayList(landlock.Rule) = .empty;
    try list.ensureTotalCapacity(a, 2 + spec.rw_paths.len + light_dev.len + light_ro.len + spec.ro_paths.len);
    if (spec.workspace) |ws| {
        pol.ws_fd = try pin(pol, spec.diag, "workspace", ws);
        list.appendAssumeCapacity(.{ .path = try a.dupeZ(u8, ws), .kind = .rw, .fd = pol.ws_fd });
    }
    if (spec.tmp_dir) |t| list.appendAssumeCapacity(.{ .path = try a.dupeZ(u8, t), .kind = .rw, .fd = try pin(pol, spec.diag, "tmp_dir", t) });
    for (spec.rw_paths) |x| list.appendAssumeCapacity(.{ .path = try a.dupeZ(u8, x), .kind = .rw, .fd = try pin(pol, spec.diag, "rw path", x) });
    for (light_dev) |x| list.appendAssumeCapacity(.{ .path = x, .kind = .dev });
    for (light_ro) |x| list.appendAssumeCapacity(.{ .path = x, .kind = .ro });
    for (spec.ro_paths) |x| list.appendAssumeCapacity(.{ .path = try a.dupeZ(u8, x), .kind = .ro });
    return list.items;
}

/// Canonical path of an open fd (/proc/self/fd readlink).
fn fdPath(fd: fd_t, buf: []u8) ?[]const u8 {
    var lb: [32]u8 = undefined;
    const link = std.fmt.bufPrintZ(&lb, "/proc/self/fd/{d}", .{fd}) catch return null;
    const rc = linux.readlinkat(linux.AT.FDCWD, link, buf.ptr, buf.len);
    if (!sys.ok(rc) or rc >= buf.len) return null;
    return buf[0..rc];
}

/// `a` and `b` are the same dir or one contains the other.
pub fn pathsOverlap(a: []const u8, b: []const u8) bool {
    const short, const long = if (a.len <= b.len) .{ a, b } else .{ b, a };
    if (!std.mem.startsWith(u8, long, short)) return false;
    if (long.len == short.len) return true;
    return std.mem.endsWith(u8, short, "/") or long[short.len] == '/';
}

/// Daemon run dir used when `Spec.run_dir` is null.
const default_run_dir = "/run/pelican";

/// Landlock grants a whole subtree, so no granted path may contain the
/// daemon's run dir (its socket) or lie inside it.
fn checkRunDir(diag: ?*root.Diag, spec_run_dir: ?[]const u8, rules: []const landlock.Rule) Error!void {
    const given = spec_run_dir orelse default_run_dir;
    var zb: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&zb, "{s}", .{given}) catch {
        diagSet(diag, "isolation: run_dir path too long", .{});
        return error.InvalidSpec;
    };
    var rb: [std.fs.max_path_bytes]u8 = undefined;
    var run: []const u8 = given;
    const rrc = linux.openat(linux.AT.FDCWD, z, .{ .PATH = true, .CLOEXEC = true }, 0);
    if (sys.ok(rrc)) {
        defer sys.close(@intCast(rrc));
        if (fdPath(@intCast(rrc), &rb)) |c| run = c;
    }
    for (rules) |r| {
        var fd = r.fd;
        var opened = false;
        if (fd < 0) {
            const orc = linux.openat(linux.AT.FDCWD, r.path, .{ .PATH = true, .CLOEXEC = true }, 0);
            if (!sys.ok(orc)) continue; // missing: Landlock skips it too
            fd = @intCast(orc);
            opened = true;
        }
        defer if (opened) sys.close(fd);
        var pb: [std.fs.max_path_bytes]u8 = undefined;
        const path = fdPath(fd, &pb) orelse std.mem.span(r.path);
        if (pathsOverlap(path, run)) {
            diagSet(diag, "isolation: {s} overlaps the daemon run dir {s}; its socket must stay out of the sandbox", .{ std.mem.span(r.path), run });
            return error.InvalidSpec;
        }
    }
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

/// Seccomp socket rules for one child. socket(AF_UNIX) is denied in every
/// rung unless `allow_unix` (see seccomp.NetFilter for why; Landlock ABI 6
/// abstract scoping does not cover pathname sockets, so it earns no
/// exemption). Every filter allows at most inet, inet6, netlink (and unix
/// with `allow_unix`): AF_VSOCK crosses a net namespace. Without a net
/// namespace and no network wanted, inet is denied too.
fn netFilterFor(want_no_net: bool, got_netns: bool, allow_unix: bool) seccomp.NetFilter {
    const inet_blocked = want_no_net and !got_netns;
    if (inet_blocked) return if (allow_unix) .unix_only else .no_sockets;
    return if (allow_unix) .with_unix else .no_unix;
}

/// Child end of a stdio slot (-1 = inherit). A `.pipe` parent end goes into
/// `keep` at once, so a later failure closes it.
fn openStdio(s: root.Stdio, is_input: bool, fds: *Fds, keep: *Fds, parent_end: *?fd_t) Error!fd_t {
    switch (s) {
        .inherit => return -1,
        .fd => |fd| return fd,
        .devnull => {
            const fd = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0))) {
                .fd => |f| f,
                .err => return error.SystemResources,
            };
            fds.add(fd);
            return fd;
        },
        .pipe => {
            const p = sys.pipe(true) catch return error.SystemResources;
            const child_end = if (is_input) p[0] else p[1];
            parent_end.* = if (is_input) p[1] else p[0];
            keep.add(parent_end.*.?);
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
        .ctty = x.ctty,
        .argv = try cstrs(arena, x.argv),
        .envp = try cstrs(arena, x.env),
        .exec_paths = try execCandidates(arena, x.argv[0], x.env),
        .argv0 = x.argv[0],
        .cwd = undefined,
        .hostname = pol.hostname,
        .set_hostname = pol.set_hostname,
        .uid = pol.uid,
        .gid = pol.gid,
        .rlimits = x.rlimits orelse pol.rlimits,
        .rules = pol.rules,
        .net_allowed = !pol.no_net or pol.net_proxy,
        .drop_uid = pol.drop_uid,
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
    var fd: fd_t = undefined;
    if (spec.cgroup_fd) |cfd| {
        const rc = linux.fcntl(cfd, linux.F.DUPFD_CLOEXEC, 3);
        if (!sys.ok(rc)) {
            diagSet(spec.diag, "isolation: dup cgroup fd: {s}", .{@tagName(sys.errnoOf(rc))});
            return error.InvalidSpec;
        }
        fd = @intCast(rc);
    } else {
        const path = spec.cgroup_path orelse return;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch {
            diagSet(spec.diag, "isolation: cgroup path too long", .{});
            return error.InvalidSpec;
        };
        fd = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, z, .{ .DIRECTORY = true, .CLOEXEC = true }, 0))) {
            .fd => |f| f,
            .err => |e| {
                diagSet(spec.diag, "isolation: open cgroup {s}: {s}", .{ path, @tagName(e) });
                return error.InvalidSpec;
            },
        };
    }
    try pol.own(fd);
    pol.cgroup_fd = fd;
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

/// Open /proc/<pid>/ns/* for every applied namespace into the policy.
fn pinNamespaces(diag: ?*root.Diag, pid: linux.pid_t, flags: u64, pol: *Policy) Error!void {
    for (ns_kinds, 0..) |k, i| {
        if (flags & k.flag == 0) continue;
        var buf: [64]u8 = undefined;
        const p = std.fmt.bufPrintZ(&buf, "/proc/{d}/ns/{s}", .{ pid, k.name }) catch unreachable;
        const fd = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, p, .{ .CLOEXEC = true }, 0))) {
            .fd => |f| f,
            .err => |e| {
                diagSet(diag, "isolation: open {s}: {s}", .{ p, @tagName(e) });
                return error.SystemResources;
            },
        };
        try pol.own(fd);
        pol.ns_fds[i] = fd;
    }
}

/// Test hook: SIGKILL the child and wait until it is gone (pidfd readable),
/// without reaping it.
fn killBeforeGo(pidfd: fd_t) void {
    _ = linux.pidfd_send_signal(pidfd, .KILL, null, 0);
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    _ = linux.poll(&pfd, 1, 5000);
}

/// Parent end of the handshake: release the child, then collect its setup
/// error (if any) from the error pipe. On error the child has exited (or is
/// exiting); the caller reaps it. "go" goes over a socketpair with
/// MSG_NOSIGNAL: a child that died first is EPIPE, never SIGPIPE.
fn finish(diag: ?*root.Diag, rung: root.Rung, pidfd: fd_t, err_rd: fd_t, sync_wr: fd_t) Error!void {
    if (hooks.kill_before_go) killBeforeGo(pidfd);
    const sent = sys.sendNoSignal(sync_wr, "g");
    sys.close(sync_wr);
    var buf: [400]u8 = undefined;
    const n = sys.readAll(err_rd, &buf);
    sys.close(err_rd);
    if (n == 0) {
        if (sent == .SUCCESS) return;
        diagSet(diag, "isolation ({s}): child died before it was released ({s})", .{ @tagName(rung), @tagName(sent) });
        return error.SetupFailed;
    }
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
    /// Light, network through a proxy in the own net namespace: a refused
    /// CLONE_NEWNET fails the launch (no fallback to the host network).
    require_netns: bool = false,
    /// `Spec.allow_unix`: seccomp keeps socket(AF_UNIX).
    allow_unix: bool = false,
    /// Run `hooks.pre_go` before "go" (launch only, never enter).
    pre_go: bool = false,
    /// Root daemon, rung full: the host ids the user namespace is created
    /// as (its owner), see `NsOwner`.
    ns_owner: ?NsOwner = null,
};

/// The kernel charges a user namespace's ucounts (inotify instances and
/// watches, nested user namespaces, mqueue bytes, ...) up the namespace
/// chain to its owner: the euid that created it. Created by the root
/// daemon, every instance would be charged to host root and could exhaust
/// root's fs.inotify.max_user_instances. So the launching thread creates
/// the namespace as the sandbox ids. Credentials are per thread (raw
/// syscalls; nothing broadcasts them to the daemon's other threads) and
/// SECBIT_NO_SETUID_FIXUP keeps this thread's caps for the clone
/// (CLONE_INTO_CGROUP). Only the effective ids switch: real, saved and
/// filesystem ids keep the daemon's own (uid 0; gid 0, or the unit's
/// Group=), so the child still checks host paths as it did before it
/// becomes root in its namespace, exactly as when the namespace was owned
/// by root. `restore` switches back right after clone3. The child starts
/// with fresh caps in its new namespace either way (full there, none on
/// the host, default securebits). Needs CAP_SETPCAP, CAP_SETUID and
/// CAP_SETGID with set*id syscalls not filtered; `checkNsOwner` tries the
/// round trip once at daemon start.
const NsOwner = struct {
    uid: u32,
    gid: u32,
    const no_setuid_fixup: usize = 1 << 2;
    const keep: u32 = std.math.maxInt(u32);

    /// One switch at a time in the process: dumpability lives in the
    /// shared mm, so an overlapping caller could save another's transient
    /// value. Held from `become` to `restore`/`restoreChecked`.
    var lock: std.atomic.Mutex = .unlocked;

    fn lockSwitch() void {
        while (!lock.tryLock()) {
            std.atomic.spinLoopHint();
            _ = linux.syscall0(.sched_yield);
        }
    }

    /// This thread's effective and filesystem ids, as the kernel reports
    /// them in /proc/thread-self/status ("Uid:" and "Gid:": real,
    /// effective, saved, filesystem). setfs[ug]id cannot report errors
    /// (a seccomp EPERM comes back as an id-shaped value), so every save
    /// and every check reads them from here.
    const Ids = struct { euid: u32, fsuid: u32, egid: u32, fsgid: u32 };

    fn readIds() ?Ids {
        const fd = linux.open("/proc/thread-self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (!sys.ok(fd)) return null;
        defer sys.close(@intCast(fd));
        var buf: [4096]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const r = linux.read(@intCast(fd), buf[n..].ptr, buf.len - n);
            if (!sys.ok(r)) return null;
            if (r == 0) break;
            n += r;
        }
        return parseIds(buf[0..n]);
    }

    fn parseIds(text: []const u8) ?Ids {
        const u = field4(text, "Uid:") orelse return null;
        const g = field4(text, "Gid:") orelse return null;
        return .{ .euid = u[1], .fsuid = u[3], .egid = g[1], .fsgid = g[3] };
    }

    fn field4(text: []const u8, key: []const u8) ?[4]u32 {
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, key)) continue;
            var it = std.mem.tokenizeAny(u8, line[key.len..], " \t");
            var out: [4]u32 = undefined;
            for (&out) |*x| x.* = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
            return out;
        }
        return null;
    }

    /// What the switch changes on the thread (and, for dumpability, on
    /// the whole process: it lives in the shared mm) that `restore` puts back.
    const Saved = struct { bits: usize, dumpable: usize, pdeathsig: u32, ids: Ids };

    /// The first step that failed, with its errno. `ids_ok`: the thread's
    /// ids were verified back to the saved ones (only a prctl step failed).
    const Failed = struct { step: []const u8, err: linux.E, ids_ok: bool };

    /// Holds `lock` on success (released by `restore`/`restoreChecked`).
    fn become(o: NsOwner, diag: ?*root.Diag) Error!Saved {
        lockSwitch();
        errdefer lock.unlock();
        const bits = linux.prctl(@intFromEnum(linux.PR.GET_SECUREBITS), 0, 0, 0, 0);
        if (!sys.ok(bits)) return ownerErr(diag, "get securebits", sys.errnoOf(bits));
        const dumpable = linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0);
        if (!sys.ok(dumpable)) return ownerErr(diag, "get dumpable", sys.errnoOf(dumpable));
        var pdeathsig: u32 = 0;
        var rc = linux.prctl(@intFromEnum(linux.PR.GET_PDEATHSIG), @intFromPtr(&pdeathsig), 0, 0, 0);
        if (!sys.ok(rc)) return ownerErr(diag, "get pdeathsig", sys.errnoOf(rc));
        const ids = readIds() orelse return ownerErr(diag, "read /proc/thread-self/status", .NOENT);
        const saved: Saved = .{ .bits = bits, .dumpable = dumpable, .pdeathsig = pdeathsig, .ids = ids };
        rc = linux.prctl(@intFromEnum(linux.PR.SET_SECUREBITS), bits | no_setuid_fixup, 0, 0, 0);
        if (!sys.ok(rc)) return ownerErr(diag, "set securebits", sys.errnoOf(rc));
        var step: []const u8 = "switch effective gid";
        rc = linux.setresgid(keep, o.gid, keep);
        if (sys.ok(rc)) {
            step = "switch effective uid";
            rc = linux.setresuid(keep, o.uid, keep);
        }
        if (sys.ok(rc)) {
            // Filesystem ids back to the daemon's: the child resolves host
            // paths as before (repinLowers, openWorkspace) until it
            // becomes root in its namespace.
            _ = linux.syscall1(.setfsgid, ids.fsgid);
            _ = linux.syscall1(.setfsuid, ids.fsuid);
            step = "keep filesystem ids";
            rc = @bitCast(-@as(isize, @intFromEnum(linux.E.PERM)));
            if (readIds()) |now| if (now.euid == o.uid and now.egid == o.gid and now.fsuid == ids.fsuid and now.fsgid == ids.fsgid) return saved;
        }
        const e = sys.errnoOf(rc);
        // Roll back. Ids not verified back: the thread is half-switched
        // and must not go on.
        if (restoreLocked(saved)) |f| if (!f.ids_ok) exitHalfSwitched(f);
        return ownerErr(diag, step, e); // errdefer releases the lock
    }

    /// Back to the daemon's euid, egid and filesystem ids and the old
    /// securebits. An id change also makes the process non-dumpable (it
    /// takes fs.suid_dumpable: /proc/<pid> files turn root-only,
    /// ptrace-based tools break) and clears this thread's parent-death
    /// signal; both are put back. Cannot fail for a thread whose saved ids
    /// are the daemon's and that kept CAP_SETPCAP; if it ever did, the
    /// daemon must not go on with a half-switched thread.
    fn restore(s: Saved) void {
        if (restoreChecked(s)) |f| exitHalfSwitched(f);
    }

    /// `restore` that reports the first failed step instead of exiting.
    /// Releases `lock`.
    fn restoreChecked(s: Saved) ?Failed {
        defer lock.unlock();
        return restoreLocked(s);
    }

    fn restoreLocked(s: Saved) ?Failed {
        // Each id class on its own, re-read after every change: only what
        // differs from the saved value is touched (when `become` stopped
        // at a filtered set*id, calling it again would fail the same way),
        // and a setresgid that moved fsgid along is caught even when the
        // egid itself is back.
        var now = readIds() orelse return .{ .step = "read ids", .err = .NOENT, .ids_ok = false };
        var rc: usize = 0;
        if (now.euid != s.ids.euid) {
            rc = linux.setresuid(keep, s.ids.euid, keep);
            if (!sys.ok(rc)) return .{ .step = "euid", .err = sys.errnoOf(rc), .ids_ok = false };
            now = readIds() orelse return .{ .step = "read ids", .err = .NOENT, .ids_ok = false };
        }
        if (now.egid != s.ids.egid) {
            rc = linux.setresgid(keep, s.ids.egid, keep);
            if (!sys.ok(rc)) return .{ .step = "egid", .err = sys.errnoOf(rc), .ids_ok = false };
            now = readIds() orelse return .{ .step = "read ids", .err = .NOENT, .ids_ok = false };
        }
        if (now.fsuid != s.ids.fsuid or now.fsgid != s.ids.fsgid) {
            _ = linux.syscall1(.setfsuid, s.ids.fsuid);
            _ = linux.syscall1(.setfsgid, s.ids.fsgid);
            now = readIds() orelse return .{ .step = "read ids", .err = .NOENT, .ids_ok = false };
        }
        if (!std.meta.eql(now, s.ids)) return .{ .step = "ids", .err = .PERM, .ids_ok = false };
        rc = linux.prctl(@intFromEnum(linux.PR.SET_SECUREBITS), s.bits, 0, 0, 0);
        if (!sys.ok(rc)) return .{ .step = "securebits", .err = sys.errnoOf(rc), .ids_ok = true };
        // PR_SET_DUMPABLE takes only 0 or 1. A daemon that started as 2
        // (SUID_DUMP_ROOT: systemd's User=root starts it so where
        // fs.suid_dumpable=2, Ubuntu's default) got that same value back
        // from the id change itself, unless the sysctl changed since; then
        // it keeps the sysctl's current policy.
        if (s.dumpable <= 1 and linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0) != s.dumpable) {
            rc = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), s.dumpable, 0, 0, 0);
            if (!sys.ok(rc)) return .{ .step = "dumpable", .err = sys.errnoOf(rc), .ids_ok = true };
        }
        rc = linux.prctl(@intFromEnum(linux.PR.SET_PDEATHSIG), s.pdeathsig, 0, 0, 0);
        if (!sys.ok(rc)) return .{ .step = "pdeathsig", .err = sys.errnoOf(rc), .ids_ok = true };
        return null;
    }

    fn exitHalfSwitched(f: Failed) noreturn {
        std.debug.print("pelican: isolation: could not restore root ids after creating a user namespace ({s}: {s}); exiting\n", .{ f.step, @tagName(f.err) });
        linux.exit_group(70);
    }

    fn ownerErr(diag: ?*root.Diag, step: []const u8, e: linux.E) Error {
        diagSet(diag, "isolation: user namespace owner: {s}: {s}{s}", .{ step, @tagName(e), hint(step, e) });
        return error.PermissionDenied;
    }

    /// What an operator can do about a failed step.
    fn hint(step: []const u8, e: linux.E) []const u8 {
        if (e != .PERM) return "";
        if (std.mem.eql(u8, step, "set securebits"))
            return " (the daemon lacks CAP_SETPCAP, e.g. a systemd CapabilityBoundingSet= without it; it needs CAP_SETPCAP CAP_SETUID CAP_SETGID)";
        if (std.mem.startsWith(u8, step, "switch effective") or std.mem.eql(u8, step, "keep filesystem ids"))
            return " (the daemon lacks CAP_SETUID/CAP_SETGID or a seccomp filter blocks set*id, e.g. a systemd CapabilityBoundingSet= without them or SystemCallFilter=~@setuid)";
        if (std.mem.startsWith(u8, step, "restore "))
            return " (the switch itself worked; a prctl could not be undone)";
        return "";
    }
};

/// Root daemon, rung full: try the user-namespace owner switch (see
/// `NsOwner`) once as `uid`/`gid`, without cloning. The daemon calls it at
/// start, so a unit or container that takes away what the switch needs
/// fails there with the reason in `diag` instead of at the first spawn.
/// Only a thread whose ids cannot be put back exits (with the reason).
/// Rootless: nothing to check.
pub fn checkNsOwner(uid: u32, gid: u32, diag: ?*root.Diag) Error!void {
    if (linux.geteuid() != 0) return;
    const old_mask = sys.blockAll();
    defer sys.setMask(&old_mask);
    const s = try (NsOwner{ .uid = uid, .gid = gid }).become(diag);
    if (NsOwner.restoreChecked(s)) |f| {
        if (!f.ids_ok) NsOwner.exitHalfSwitched(f);
        var b: [32]u8 = undefined;
        return NsOwner.ownerErr(diag, std.fmt.bufPrint(&b, "restore {s}", .{f.step}) catch "restore", f.err);
    }
}

/// Clone the child described by `plan` under `pol`, run the handshake, and
/// return it. `pol` is only written when `o.pin_ns`.
fn spawn(diag: ?*root.Diag, rung: root.Rung, plan: *Plan, pol: *Policy, stdio: [3]root.Stdio, o: SpawnOpts) Error!Child {
    var owned: Fds = .{}; // closed on every path
    defer owned.closeAll();
    var keep: Fds = .{}; // parent stdio ends: closed only on failure
    errdefer keep.closeAll();

    var child: Child = .{ .pid = 0, .pidfd = -1, .rung = rung };
    plan.stdio[0] = try openStdio(stdio[0], true, &owned, &keep, &child.stdin);
    plan.stdio[1] = try openStdio(stdio[1], false, &owned, &keep, &child.stdout);
    plan.stdio[2] = try openStdio(stdio[2], false, &owned, &keep, &child.stderr);

    const errp = sys.pipe(true) catch return error.SystemResources;
    owned.add(errp[1]);
    var err_rd: fd_t = errp[0];
    defer sys.close(err_rd);
    const syncp = sys.socketPair() catch return error.SystemResources;
    owned.add(syncp[0]);
    var sync_wr: fd_t = syncp[1];
    defer sys.close(sync_wr);
    plan.err_wr = errp[1];
    plan.sync_rd = syncp[0];
    plan.sync_wr = syncp[1];

    const cg = if (plan.cgroup_fd >= 0) plan.cgroup_fd else pol.cgroup_fd;
    const ns = o.want_ns;
    var pidfd: fd_t = -1;
    var flags: u64 = ns | linux.CLONE.PIDFD;
    var into_cgroup = cg >= 0;
    var probed = false;
    var rc: usize = 0;
    // Everything blocked across clone; the child resets dispositions and
    // unblocks just before exec.
    const old_mask = sys.blockAll();
    const owner_saved: ?NsOwner.Saved = if (o.ns_owner) |w| if (ns & linux.CLONE.NEWUSER != 0) (w.become(diag) catch |e| {
        sys.setMask(&old_mask);
        return e;
    }) else null else null;
    while (true) {
        // Plan is copied into the child at clone: decide per attempt.
        plan.net_filter = netFilterFor(o.want_no_net, flags & linux.CLONE.NEWNET != 0, o.allow_unix);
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
        if (owner_saved) |b| NsOwner.restore(b);
        sys.setMask(&old_mask);
        if (ns & linux.CLONE.NEWUSER != 0 and (e == .PERM or e == .NOSPC or e == .USERS)) {
            diagSet(diag, "isolation: clone3 with user namespace: {s}; use rung light", .{@tagName(e)});
            return error.UserNsBlocked;
        }
        diagSet(diag, "isolation: clone3: {s}", .{@tagName(e)});
        return if (e == .AGAIN or e == .NOMEM) error.SystemResources else error.PermissionDenied;
    }
    if (owner_saved) |b| NsOwner.restore(b);
    sys.setMask(&old_mask);
    const pid: linux.pid_t = @intCast(rc);
    child.pid = pid;
    child.pidfd = pidfd;
    child.ns_flags = flags & ns;
    owned.closeAll(); // child ends live on in the child only
    errdefer {
        sys.close(sync_wr);
        sync_wr = -1;
        _ = linux.pidfd_send_signal(child.pidfd, .KILL, null, 0);
        _ = sys.waitPid(pid) catch {};
        sys.close(child.pidfd);
    }
    // All private fds >= 3, the pidfd from clone3 included.
    child.pidfd = sys.lift(pidfd) orelse {
        child.pidfd = -1;
        diagSet(diag, "isolation: move pidfd above 2: out of fds", .{});
        return error.SystemResources;
    };

    if (o.pin_ns) try pinNamespaces(diag, pid, child.ns_flags, pol);
    if (o.maps) |m| if (child.ns_flags & linux.CLONE.NEWUSER != 0) try writeIdMaps(diag, m, pid);
    if (cg >= 0 and !into_cgroup) {
        const e = joinCgroupByProcs(cg, pid);
        if (e != .SUCCESS) {
            diagSet(diag, "isolation: join cgroup (cgroup.procs): {s}", .{@tagName(e)});
            return if (e == .ACCES or e == .PERM) error.PermissionDenied else error.InvalidSpec;
        }
    }
    // Containment barrier: the program must not run before we know we can
    // stop everything it starts. A pid namespace was asked for and there
    // is no cgroup, yet the fallback dropped the namespace: killing the
    // child would not reach its descendants. Refused while the child
    // still waits for "go" (the errdefer kills and reaps it).
    if (cg < 0 and ns & linux.CLONE.NEWPID != 0 and child.ns_flags & linux.CLONE.NEWPID == 0) {
        diagSet(diag, "isolation ({s}): no pid namespace and no cgroup: its descendants could not be stopped, so it is not started", .{@tagName(rung)});
        return error.PermissionDenied;
    }
    if (o.require_netns and child.ns_flags & linux.CLONE.NEWNET == 0) {
        diagSet(diag, "isolation ({s}): security.network = \"allow\" needs the instance's own net namespace (its egress proxy lives there) and this host refused one to this daemon; set security.network = \"host\" explicitly to share the host network (host loopback services reachable), or run the daemon as root", .{@tagName(rung)});
        return error.PermissionDenied;
    }
    if (o.pre_go) if (hooks.pre_go) |h| if (!h.run(h.ctx, pid, child.ns_flags)) {
        diagSet(diag, "isolation ({s}): the launcher's pre-start step failed; the program was not started", .{@tagName(rung)});
        return error.SetupFailed;
    };
    const fin = finish(diag, rung, child.pidfd, err_rd, sync_wr);
    err_rd = -1;
    sync_wr = -1;
    try fin; // errdefer above reaps the child and closes the pidfd
    return child;
}

fn reducedFor(want: u64, got: u64, filter: seccomp.NetFilter) root.Reduced {
    const missing = nsSet(want & ~got);
    const abi6 = landlock.abiVersion() >= 6;
    return .{
        .missing = missing,
        .inet_seccomp = filter == .unix_only or filter == .no_sockets,
        .unix_denied = filter == .no_sockets,
        .host_unix = filter == .with_unix or filter == .unix_only,
        .signal_scope = missing.pid and abi6,
    };
}

/// Kill, reap and close a child that was started but cannot be handed out.
fn abandon(c: Child) void {
    _ = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
    _ = sys.waitPid(c.pid) catch {};
    sys.close(c.pidfd);
    for ([_]?fd_t{ c.stdin, c.stdout, c.stderr }) |p| if (p) |fd| sys.close(fd);
}

pub fn launch(arena: std.mem.Allocator, spec: Spec) Error!Child {
    // Snapshot caller fds first, then fill closed stdio slots: nothing of
    // ours may land on fds 0-2.
    var stdio = try StdioSet.snapshot(.{ spec.stdin, spec.stdout, spec.stderr }, spec.diag);
    defer stdio.deinit();
    try reserve(spec.diag);
    const mode: Mode = switch (spec.rung) {
        .full => .full,
        .light => .light,
        .limits_only => .limits,
    };
    if (spec.hostname.len > 64) {
        diagSet(spec.diag, "isolation: hostname longer than 64 bytes", .{});
        return error.InvalidSpec;
    }
    if (spec.ro_paths.len + spec.rw_paths.len > max_paths) {
        diagSet(spec.diag, "isolation: {d} ro/rw paths, at most {d}", .{ spec.ro_paths.len + spec.rw_paths.len, max_paths });
        return error.InvalidSpec;
    }
    const euid = linux.geteuid();
    if (mode == .light) {
        const ids = sys.ids();
        if (euid == 0) {
            if (spec.uid == 0 or spec.gid == 0) {
                diagSet(spec.diag, "isolation: rung light as root needs spec.uid and spec.gid of a dedicated unprivileged user (not 0)", .{});
                return error.InvalidSpec;
            }
        } else if (ids.anyRoot()) {
            // Not root, yet a real/saved uid or a gid is 0: without euid 0
            // it cannot be dropped, and it would survive exec. Fail closed.
            diagSet(spec.diag, "isolation: rung light: uid {d}/{d}/{d} gid {d}/{d}/{d}{s}: id 0 without euid 0 cannot be dropped; run fully as root or fully unprivileged", .{
                ids.uid[0], ids.uid[1], ids.uid[2], ids.gid[0], ids.gid[1], ids.gid[2], if (ids.group0) " (group 0 held)" else "",
            });
            return error.PermissionDenied;
        }
    }
    const pol = try Policy.create(spec.rung);
    errdefer pol.destroy();
    const pa = pol.gpa();
    pol.rlimits = try pa.dupe(root.Rlimit, spec.rlimits);
    pol.uid = spec.uid;
    pol.gid = spec.gid;
    pol.hostname = try pa.dupe(u8, spec.hostname);
    pol.set_hostname = mode != .limits and spec.namespaces.uts;
    pol.drop_uid = mode == .light and euid == 0;
    pol.no_net = mode != .limits and spec.namespaces.net;
    pol.net_proxy = pol.no_net and spec.net_proxy;
    pol.allow_unix = spec.allow_unix;
    try stdio.checkSockets(spec.diag, pol);
    // Validate argv before touching the filesystem.
    var plan = try preparePlan(arena, .{ .argv = spec.argv, .diag = spec.diag, .cwd = "/" }, mode, pol);

    // Rung full: the workspace pin is only needed until the child has bound
    // it; the child has its own copy from clone, so ours goes at the end.
    var ws_pin: fd_t = -1;
    defer sys.close(ws_pin);
    var dir_fds: [3]fd_t = @splat(-1);
    defer for (dir_fds) |fd| sys.close(fd);
    var o: SpawnOpts = .{ .want_ns = if (mode == .limits) 0 else nsFlags(spec.namespaces, mode), .allow_unix = spec.allow_unix, .pre_go = true };
    if (mode == .full) {
        var opt_rf = spec.rootfs;
        if (spec.rootfs.lower_fds.len > 0) {
            plan.lower_pins = try lowerPins(arena, spec.diag, spec.rootfs);
            const names = try arena.alloc([]const u8, plan.lower_pins.len);
            for (plan.lower_pins, names) |lp, *n| n.* = try std.fmt.allocPrint(arena, "/proc/self/fd/{d}", .{lp.fd});
            opt_rf.lower = names;
        }
        plan.overlay = overlayOptions(arena, opt_rf, false) catch |e| {
            diagSet(spec.diag, "isolation: rung full needs rootfs.lower (no ':' or ','), upper and work", .{});
            return e;
        };
        plan.overlay_ux = try overlayOptions(arena, opt_rf, true);
        const merged = spec.rootfs.merged orelse try std.fs.path.join(arena, &.{ std.fs.path.dirname(spec.rootfs.upper) orelse "/", "merged" });
        plan.merged = try arena.dupeZ(u8, merged);
        const mrc = linux.mkdirat(linux.AT.FDCWD, plan.merged, 0o755);
        if (!sys.ok(mrc) and sys.errnoOf(mrc) != .EXIST) {
            diagSet(spec.diag, "isolation: mkdir {s}: {s}", .{ merged, @tagName(sys.errnoOf(mrc)) });
            return error.InvalidSpec;
        }
        plan.dir_pins = try dirPins(arena, spec.diag, &.{ spec.rootfs.upper, spec.rootfs.work, merged }, &.{ spec.rootfs.upper_fd, spec.rootfs.work_fd, null }, &dir_fds);
        opt_rf.upper = try std.fmt.allocPrint(arena, "/proc/self/fd/{d}", .{plan.dir_pins[0].fd});
        opt_rf.work = try std.fmt.allocPrint(arena, "/proc/self/fd/{d}", .{plan.dir_pins[1].fd});
        plan.overlay = try overlayOptions(arena, opt_rf, false);
        plan.overlay_ux = try overlayOptions(arena, opt_rf, true);
        plan.merged_fd = plan.dir_pins[2].fd;
        plan.bind_pins = try bindPins(arena, spec.diag, spec.rootfs.binds);
        if (spec.workspace) |ws| {
            if (spec.workspace_fd) |g| {
                try checkGivenPin(spec.diag, "workspace", ws, g);
                plan.ws_pin = g;
            } else {
                ws_pin = try pinPath(spec.diag, "workspace", ws);
                plan.ws_pin = ws_pin;
            }
            plan.workspace = try arena.dupeZ(u8, ws);
            try checkRunDir(spec.diag, spec.run_dir, &.{.{ .path = plan.workspace.?, .kind = .rw, .fd = plan.ws_pin }});
            // Bound non-recursively: a mount below the workspace is refused.
            try vetBindSource(arena, spec.diag, try readMountinfo(arena, spec.diag), ws, true);
        }
        plan.lo_up = spec.namespaces.net;
        plan.userns = spec.namespaces.user;
        if (euid == 0 and !spec.namespaces.user) {
            diagSet(spec.diag, "isolation: rung full as root needs a user namespace (the instance would be host root)", .{});
            return error.InvalidSpec;
        }
        plan.strict_groups = euid == 0;
        pol.strict_groups = plan.strict_groups;
        if (spec.namespaces.user) o.maps = .{
            .uid = mapText(arena, spec.uid_map, euid, euid) catch |e| return mapErr(spec.diag, "uid", e),
            .gid = mapText(arena, spec.gid_map, euid, linux.getegid()) catch |e| return mapErr(spec.diag, "gid", e),
        };
        o.pin_ns = true;
        // Root: the namespace is owned by the id its root maps to.
        if (euid == 0 and spec.namespaces.user) o.ns_owner = .{ .uid = spec.uid_map.?.outside, .gid = spec.gid_map.?.outside };
    } else if (mode == .limits) {
        if (spec.workspace) |ws| pol.ws_fd = try pin(pol, spec.diag, "workspace", ws);
    } else if (mode == .light) {
        pol.rules = try lightRules(spec, pol);
        try checkRunDir(spec.diag, spec.run_dir, pol.rules);
        o.fallback = true;
        o.want_no_net = spec.namespaces.net and !pol.net_proxy;
        o.require_netns = pol.net_proxy;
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

    var child = try spawn(spec.diag, spec.rung, &plan, pol, stdio.s, o);
    const dup = linux.fcntl(child.pidfd, linux.F.DUPFD_CLOEXEC, 3);
    if (!sys.ok(dup)) {
        abandon(child);
        diagSet(spec.diag, "isolation: dup pidfd: {s}", .{@tagName(sys.errnoOf(dup))});
        return error.SystemResources;
    }
    pol.own(@intCast(dup)) catch |e| {
        abandon(child);
        return e;
    };
    pol.pidfd = @intCast(dup);
    pol.ns_flags = child.ns_flags;
    if (mode == .light) pol.reduced = reducedFor(o.want_ns, child.ns_flags, plan.net_filter);
    child.reduced = pol.reduced;
    register(pol);
    child.policy = pol;
    child.policy_id = pol.id;
    child.owns_policy = true;
    return child;
}

/// Light / limits_only enter: a sibling under the instance's own policy
/// (pinned dirs, uid drop, cgroup, rlimits, seccomp, namespaces it got).
fn enterSibling(arena: std.mem.Allocator, pol: *Policy, x: root.Exec, stdio: [3]root.Stdio) Error!Child {
    const mode: Mode = if (pol.rung == .light) .light else .limits;
    var plan = try preparePlan(arena, x, mode, pol);
    // A per-exec cgroup (daemon) wins over the instance's; launch leaves -1.
    plan.cgroup_fd = x.cgroup_fd orelse -1;
    var o: SpawnOpts = .{ .want_ns = pol.ns_flags, .want_no_net = mode == .light and pol.no_net and !pol.net_proxy, .require_netns = mode == .light and pol.net_proxy, .allow_unix = pol.allow_unix };
    if (pol.drop_uid) o.maps = .{
        .uid = try std.fmt.allocPrint(arena, "{d} {d} 1\n", .{ pol.uid, pol.uid }),
        .gid = try std.fmt.allocPrint(arena, "{d} {d} 1\n", .{ pol.gid, pol.gid }),
    };
    var child = try spawn(x.diag, pol.rung, &plan, pol, stdio, o);
    child.reduced = pol.reduced;
    return child;
}

/// Whether the process behind `pidfd` has exited, without waiting.
pub fn pidfdState(pidfd: fd_t) union(enum) { running, exited, err: linux.E } {
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    while (true) {
        const rc = linux.poll(&pfd, 1, 0);
        switch (sys.errnoOf(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |e| return .{ .err = e },
        }
        if (rc == 0) return .running;
        if (pfd[0].revents & linux.POLL.NVAL != 0) return .{ .err = .BADF };
        return .exited; // IN, or HUP/ERR: gone either way
    }
}

pub fn enter(arena: std.mem.Allocator, target: Child, x: root.Exec) Error!Child {
    var stdio = try StdioSet.snapshot(.{ x.stdin, x.stdout, x.stderr }, x.diag);
    defer stdio.deinit();
    try reserve(x.diag);
    if (target.policy == null) {
        diagSet(x.diag, "isolation: enter: target has no launch policy (not from launch)", .{});
        return error.InvalidSpec;
    }
    // A reference keeps the policy fds open even if the instance is
    // released while we work.
    const pol = acquire(target.policy, target.policy_id) orelse {
        diagSet(x.diag, "isolation: enter: instance was released", .{});
        return error.NoSuchProcess;
    };
    errdefer unref(pol, pol.id, false);
    // Is the instance still there? Pinned namespaces outlive it. The pidfd
    // turns readable once the process exits, zombie or not (signal 0 would
    // still succeed on an unreaped zombie).
    switch (pidfdState(pol.pidfd)) {
        .running => {},
        .exited => {
            diagSet(x.diag, "isolation: enter: instance has exited", .{});
            return error.NoSuchProcess;
        },
        .err => |e| {
            diagSet(x.diag, "isolation: enter: poll pidfd: {s}", .{@tagName(e)});
            return error.NoSuchProcess;
        },
    }
    try stdio.checkSockets(x.diag, pol);
    // Light with a pid namespace joins the instance's namespaces (setns on
    // the init's pidfd): a fresh sibling namespace would outlive the init,
    // and without a cgroup nothing else could stop it.
    const join = pol.rung == .light and pol.ns_flags & linux.CLONE.NEWPID != 0;
    // A sibling gets fresh namespaces: with network through the proxy that
    // would be an empty net namespace (no proxy, and a second identity a
    // re-adopt would refuse). Joining needs the pid namespace, so refuse.
    if (pol.rung == .light and !join and pol.net_proxy) {
        diagSet(x.diag, "isolation: exec into this light instance is refused: security.network = \"allow\" needs it to join the instance's net namespace (its egress proxy lives there), which takes the instance's pid namespace, and this host refused one at launch", .{});
        return error.PermissionDenied;
    }
    var child = if (pol.rung == .full or join) try enterFull(arena, pol, x, stdio.s) else try enterSibling(arena, pol, x, stdio.s);
    child.policy = pol;
    child.policy_id = pol.id;
    child.owns_policy = false;
    return child;
}

fn enterFull(arena: std.mem.Allocator, pol: *Policy, x: root.Exec, stdio: [3]root.Stdio) Error!Child {
    if (pol.ns_flags == 0) {
        diagSet(x.diag, "isolation: enter: target has no namespaces", .{});
        return error.InvalidSpec;
    }
    const light = pol.rung == .light;
    var plan = try preparePlan(arena, x, if (light) .light else .enter, pol);
    if (light) {
        plan.net_filter = netFilterFor(pol.no_net and !pol.net_proxy, pol.ns_flags & linux.CLONE.NEWNET != 0, pol.allow_unix);
        plan.join_pidfd = pol.pidfd;
        plan.join_ns = pol.ns_flags;
    } else {
        plan.net_filter = netFilterFor(false, true, pol.allow_unix);
        plan.ns_fds = pol.ns_fds;
    }
    plan.userns = pol.ns_flags & linux.CLONE.NEWUSER != 0;
    // The launch's group policy: an exec into a root-launched full
    // instance clears its groups (setgroups 0 must succeed) before the ids.
    plan.strict_groups = !light and pol.strict_groups;
    plan.cgroup_fd = x.cgroup_fd orelse pol.cgroup_fd;

    var owned: Fds = .{};
    defer owned.closeAll();
    var keep: Fds = .{};
    errdefer keep.closeAll();

    var child: Child = .{ .pid = 0, .pidfd = -1, .rung = pol.rung, .ns_flags = pol.ns_flags };
    plan.stdio[0] = try openStdio(stdio[0], true, &owned, &keep, &child.stdin);
    plan.stdio[1] = try openStdio(stdio[1], false, &owned, &keep, &child.stdout);
    plan.stdio[2] = try openStdio(stdio[2], false, &owned, &keep, &child.stderr);

    const errp = sys.pipe(true) catch return error.SystemResources;
    owned.add(errp[1]);
    var err_rd: fd_t = errp[0];
    defer sys.close(err_rd);
    const syncp = sys.socketPair() catch return error.SystemResources;
    owned.add(syncp[0]);
    var sync_wr: fd_t = syncp[1];
    defer sys.close(sync_wr);
    const pidp = sys.pipe(true) catch return error.SystemResources;
    owned.add(pidp[1]);
    defer sys.close(pidp[0]);
    const proc_fd = switch (sys.liftRc(linux.openat(linux.AT.FDCWD, "/proc", .{ .DIRECTORY = true, .CLOEXEC = true }, 0))) {
        .fd => |f| f,
        .err => |e| {
            diagSet(x.diag, "isolation: enter: open /proc: {s}", .{@tagName(e)});
            return error.SystemResources;
        },
    };
    owned.add(proc_fd);
    plan.err_wr = errp[1];
    plan.sync_rd = syncp[0];
    plan.sync_wr = syncp[1];
    plan.pid_wr = pidp[1];
    plan.proc_fd = proc_fd;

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
    const pfd = switch (sys.liftRc(linux.pidfd_open(gpid, 0))) {
        .fd => |f| f,
        .err => |e| {
            sys.close(sync_wr);
            sync_wr = -1;
            _ = sys.waitPid(gpid) catch {};
            diagSet(x.diag, "isolation: enter: pidfd_open: {s}", .{@tagName(e)});
            return error.SystemResources;
        },
    };
    child.pid = gpid;
    child.pidfd = pfd;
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
    const fin = finish(x.diag, pol.rung, child.pidfd, err_rd, sync_wr);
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
    // Rootless: inside 0 -> own id.
    try testing.expectEqualStrings("0 1000 1\n", try mapText(a.allocator(), null, 1000, 1000));
    try testing.expectEqualStrings("0 1001 1\n", try mapText(a.allocator(), null, 1000, 1001));
    // Root: the sandbox user, never host 0 (B1: "0 0 1" made the instance host root).
    try testing.expectEqualStrings("0 998 1\n", try mapText(a.allocator(), .{ .outside = 998 }, 0, 0));
    try testing.expectEqualStrings("0 100000 65536\n", try mapText(a.allocator(), .{ .outside = 100000, .count = 65536 }, 0, 0));
    try testing.expectError(error.InvalidSpec, mapText(a.allocator(), null, 0, 0));
    try testing.expectError(error.InvalidSpec, mapText(a.allocator(), null, 0, 988));
    try testing.expectError(error.InvalidSpec, mapText(a.allocator(), .{ .outside = 0 }, 0, 0));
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
    // As root the instance root is an unprivileged host id: it owns what
    // it must write, like the daemon's sandbox user.
    for ([_][]const u8{ "up", "wk", "ws" }) |d| {
        const z = try a.dupeZ(u8, try std.fs.path.join(a, &.{ base, d }));
        if (!sys.ok(linux.fchownat(linux.AT.FDCWD, z, test_sandbox_id, test_sandbox_id, 0))) return error.ChownFailed;
    }
    return base;
}

/// An unprivileged host id no account uses: the unit tests' sandbox user.
const test_sandbox_id: u32 = 0x5e1_0000 + 4242;
const test_map: root.IdMap = .{ .outside = test_sandbox_id };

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

test "rung full: overlay assembled from pinned lower fds; a swapped layer path is refused (real, root)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = (try testRootfs(a)) orelse return error.SkipZigTest;
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const j = std.fs.path.join;
    const io = testing.io;
    const cwd = std.Io.Dir.cwd();
    // Two layers, lowest first: busybox, then a top layer that shadows a file.
    try cwd.createDirPath(io, try j(a, &.{ base, "top" }));
    try cwd.writeFile(io, .{ .sub_path = try j(a, &.{ base, "low/marker" }), .data = "low\n" });
    try cwd.writeFile(io, .{ .sub_path = try j(a, &.{ base, "top/marker" }), .data = "top\n" });
    const low = try j(a, &.{ base, "low" });
    const top = try j(a, &.{ base, "top" });
    var fds: [2]fd_t = undefined;
    for ([_][]const u8{ low, top }, &fds) |p, *f| f.* = switch (sys.pinDir(try a.dupeZ(u8, p))) {
        .fd => |x| x,
        .err => return error.SkipZigTest,
    };
    defer for (fds) |f| sys.close(f);
    const lowers = [_][]const u8{ low, top };
    const spec: Spec = .{
        .rung = .full,
        .rootfs = .{ .lower = &lowers, .lower_fds = &fds, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .uid_map = test_map,
        .gid_map = test_map,
        .argv = &.{ "/bin/busybox", "cat", "/marker" },
        .cwd = "/",
    };
    const r = try runCapture(a, spec);
    try testing.expectEqual(@as(u32, 0), r.code);
    try testing.expectEqualStrings("top\n", r.out);

    // Mismatched lengths and a non-directory fd are spec errors.
    var d: root.Diag = .{};
    var bad = spec;
    bad.diag = &d;
    bad.rootfs.lower_fds = fds[0..1];
    try testing.expectError(error.InvalidSpec, launch(a, bad));
    try testing.expect(std.mem.indexOf(u8, d.message(), "1 fds for 2 lower layers") != null);
    const p = try sys.pipe(true);
    defer for (p) |f| sys.close(f);
    bad.rootfs.lower_fds = &.{ fds[0], p[0] };
    try testing.expectError(error.InvalidSpec, launch(a, bad));
    try testing.expect(std.mem.indexOf(u8, d.message(), "not an open directory") != null);

    // The child re-checks in its own mount namespace (swap after the
    // parent's check, simulated).
    hooks.lower_swapped = true;
    bad = spec;
    bad.diag = &d;
    const hr = launch(a, bad);
    hooks.lower_swapped = false;
    try testing.expectError(error.SetupFailed, hr);
    try testing.expect(std.mem.indexOf(u8, d.message(), "no longer names the pinned dir: STALE") != null);

    // A real swap: the top layer path now names a decoy dir.
    const moved = try j(a, &.{ base, "top.pinned" });
    try cwd.rename(top, cwd, moved, io);
    try cwd.createDirPath(io, top);
    try cwd.writeFile(io, .{ .sub_path = try j(a, &.{ base, "top/marker" }), .data = "decoy\n" });
    try testing.expectError(error.InvalidSpec, launch(a, bad));
    try testing.expect(std.mem.indexOf(u8, d.message(), "no longer names its pinned dir") != null);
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
        \\echo x 2>/dev/null >/proc/sys/kernel/core_pattern && echo core=written || echo core=denied
        \\echo h 2>/dev/null >/proc/sysrq-trigger && echo sysrq=written || echo sysrq=denied
        \\$B grep -q 'Groups:.[0-9]' /proc/self/status && echo groups=some || echo groups=none
        \\echo "userns_max=$($B cat /proc/sys/user/max_user_namespaces)"
        \\$B unshare -U true && echo nested=ok || echo nested=refused
        \\i=0; while [ $i -lt 64 ]; do $B unshare -U $B sleep 8 >/dev/null 2>&1 & i=$((i+1)); done
        \\me=$($B readlink /proc/self/ns/user); live=0; t=0
        \\while [ $t -lt 50 ]; do live=$(for q in /proc/[0-9]*; do $B readlink $q/ns/user 2>/dev/null; done | $B grep -vxF "$me" |$B sort -u | $B wc -l); [ "$live" -ge 64 ] && break; $B sleep 0.1; t=$((t+1)); done
        \\echo "nest_live=$live"
        \\$B unshare -U true 2>/dev/null && echo nest65=ok || echo nest65=refused
    ;
    const r = try runCapture(a, .{
        .rung = .full,
        .rootfs = .{ .lower = &.{try j(a, &.{ base, "low" })}, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .workspace = try j(a, &.{ base, "ws" }),
        .uid_map = test_map,
        .gid_map = test_map,
        .hostname = "sbx-test",
        .argv = &.{ "/bin/busybox", "sh", "-c", script },
    });
    try testing.expectEqual(@as(u32, 0), r.code);
    const want = [_][]const u8{
        "uid=0 gid=0\n",                      "host=sbx-test\n",
        "root=bin dev proc tmp workspace \n", "pid=1\n",
        "net=no\n",                           "CapEff:\t0000000000000000\n",
        "core=denied\n",                      "sysrq=denied\n",
        "groups=none\n",                     "userns_max=64\n",
        "nested=ok\n",                       "nest_live=64\n",
        "nest65=refused\n",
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
    // B1: on the host the instance root is the sandbox id, never uid 0.
    for ([_][]const u8{ "up/newfile", "ws/f" }) |f| {
        var st: linux.Statx = undefined;
        try testing.expect(sys.ok(linux.statx(linux.AT.FDCWD, try a.dupeZ(u8, try j(a, &.{ base, f })), 0, .{ .UID = true, .GID = true }, &st)));
        try testing.expectEqual(test_sandbox_id, st.uid);
        try testing.expectEqual(test_sandbox_id, st.gid);
    }
    // The lower layer is untouched.
    try testing.expectError(error.FileNotFound, cwd.access(testing.io, try j(a, &.{ base, "low/newfile" }), .{}));
}

/// NS_GET_OWNER_UID: the host uid that created (owns) a user namespace.
fn nsOwnerUid(pid: linux.pid_t) !u32 {
    var buf: [48]u8 = undefined;
    const p = try std.fmt.bufPrintZ(&buf, "/proc/{d}/ns/user", .{pid});
    const rc = linux.open(p, .{ .CLOEXEC = true }, 0);
    if (!sys.ok(rc)) return error.OpenNs;
    const fd: fd_t = @intCast(rc);
    defer sys.close(fd);
    var uid: u32 = std.math.maxInt(u32);
    if (!sys.ok(linux.ioctl(fd, 0xb704, @intFromPtr(&uid)))) return error.Ioctl;
    return uid;
}

test "rung full as root: the user namespace is owned by the sandbox uid, so ucounts (inotify, nested userns) never charge host root (real, root)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = (try testRootfs(a)) orelse return error.SkipZigTest;
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const j = std.fs.path.join;
    // The image layer sits under a root-only dir (like the daemon's image
    // store): the child re-opens it by path before it becomes root in its
    // namespace, so its filesystem ids must still be host 0 then.
    const sec = try j(a, &.{ base, "sec" });
    try std.Io.Dir.cwd().createDirPath(testing.io, sec);
    try testing.expect(sys.ok(linux.fchmodat(linux.AT.FDCWD, try a.dupeZ(u8, sec), 0o700)));
    try testing.expect(sys.ok(linux.renameat(linux.AT.FDCWD, try a.dupeZ(u8, try j(a, &.{ base, "low" })), linux.AT.FDCWD, try a.dupeZ(u8, try j(a, &.{ sec, "low" })))));
    const low = try j(a, &.{ sec, "low" });
    const low_fd = switch (sys.pinDir(try a.dupeZ(u8, low))) {
        .fd => |x| x,
        .err => return error.SkipZigTest,
    };
    defer sys.close(low_fd);
    try testing.expect(sys.ok(linux.prctl(@intFromEnum(linux.PR.SET_PDEATHSIG), @intFromEnum(linux.SIG.USR2), 0, 0, 0)));
    var d: root.Diag = .{};
    const c = launch(a, .{
        .rung = .full,
        .rootfs = .{ .lower = &.{low}, .lower_fds = &.{low_fd}, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .uid_map = test_map,
        .gid_map = test_map,
        .stdout = .pipe,
        .diag = &d,
        .argv = &.{ "/bin/busybox", "sh", "-c", "echo up; exec /bin/busybox sleep 30" },
    }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer root.release(c);
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), sys.readAll(c.stdout.?, buf[0..3]));
    const owner = nsOwnerUid(c.pid);
    _ = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
    _ = root.wait(c) catch {};
    try testing.expectEqual(test_sandbox_id, try owner);
    // The launching thread is root again, with its caps and securebits.
    const ids = sys.ids();
    for (ids.uid ++ ids.gid) |x| try testing.expectEqual(@as(u32, 0), x);
    try testing.expectEqual(@as(usize, 0), linux.prctl(@intFromEnum(linux.PR.GET_SECUREBITS), 0, 0, 0, 0));
    // The id round trip must not leave the daemon non-dumpable (its
    // /proc/<pid> files root-only for every reader) or drop pdeathsig.
    try testing.expectEqual(@as(usize, 1), linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0));
    var sig: u32 = 0;
    _ = linux.prctl(@intFromEnum(linux.PR.GET_PDEATHSIG), @intFromPtr(&sig), 0, 0, 0);
    try testing.expect(sys.ok(linux.prctl(@intFromEnum(linux.PR.SET_PDEATHSIG), 0, 0, 0, 0)));
    try testing.expectEqual(@as(u32, @intFromEnum(linux.SIG.USR2)), sig);
}

test "rung full as root without a sandbox map is refused, never host root (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = (try testRootfs(a)) orelse return error.SkipZigTest;
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const j = std.fs.path.join;
    var d: root.Diag = .{};
    var spec: Spec = .{
        .rung = .full,
        .rootfs = .{ .lower = &.{try j(a, &.{ base, "low" })}, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .argv = &.{"/bin/busybox"},
        .cwd = "/",
        .diag = &d,
    };
    try testing.expectError(error.InvalidSpec, launch(a, spec));
    try testing.expect(std.mem.indexOf(u8, d.message(), "spec.uid_map naming an unprivileged host id") != null);
    spec.uid_map = .{ .outside = 0 };
    spec.gid_map = test_map;
    try testing.expectError(error.InvalidSpec, launch(a, spec));
    spec.uid_map = test_map;
    spec.namespaces.user = false;
    try testing.expectError(error.InvalidSpec, launch(a, spec));
    try testing.expect(std.mem.indexOf(u8, d.message(), "needs a user namespace") != null);
    // A caller pin (the fd it fchown'ed) that the path no longer names is
    // refused; the right one is used.
    spec.namespaces.user = true;
    spec.gid_map = test_map;
    spec.argv = &.{ "/bin/busybox", "true" };
    spec.workspace = try j(a, &.{ base, "ws" });
    const wrong = switch (sys.pinDir(try a.dupeZ(u8, try j(a, &.{ base, "low" })))) {
        .fd => |f| f,
        .err => return error.SkipZigTest,
    };
    defer sys.close(wrong);
    spec.rootfs.upper_fd = wrong;
    try testing.expectError(error.InvalidSpec, launch(a, spec));
    try testing.expect(std.mem.indexOf(u8, d.message(), "no longer names its pinned dir") != null);
    const up = switch (sys.pinDir(try a.dupeZ(u8, spec.rootfs.upper))) {
        .fd => |f| f,
        .err => return error.SkipZigTest,
    };
    defer sys.close(up);
    spec.rootfs.upper_fd = up;
    const c = launch(a, spec) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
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
    // No net ns: AF_UNIX socket() is denied too, Landlock ABI 6 or not
    // (abstract scoping does not cover pathname sockets).
    try testing.expect(c.reduced.unix_denied);
    try testing.expect(!c.reduced.host_unix);
    try testing.expect(c.policy.?.no_net);
}

test "light net_proxy: a refused net namespace fails the launch, never the host network (real, root)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "proxynonet");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    hooks.refuse_ns = linux.CLONE.NEWNET;
    defer hooks.refuse_ns = 0;
    var d: root.Diag = .{};
    try testing.expectError(error.PermissionDenied, launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .net_proxy = true, .workspace = ws, .argv = &.{ "/bin/sh", "-c", "exit 0" }, .stdout = .devnull, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "network = \"host\"") != null);
}

test "light net_proxy: own net namespace, host loopback unreachable, TCP not denied by Landlock, unix denied (real, root, python3)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    if (!sys.ok(linux.access("/usr/bin/python3", linux.X_OK))) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "proxyns");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    // A host loopback listener the instance must not reach.
    const l = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try testing.expect(sys.ok(l));
    defer sys.close(@intCast(l));
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    try testing.expect(sys.ok(linux.bind(@intCast(l), @ptrCast(&sa), @sizeOf(linux.sockaddr.in))));
    try testing.expect(sys.ok(linux.listen(@intCast(l), 4)));
    var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try testing.expect(sys.ok(linux.getsockname(@intCast(l), @ptrCast(&sa), &sl)));
    const port = std.mem.bigToNative(u16, sa.port);
    const py = try std.fmt.allocPrint(a,
        \\import socket, errno, sys
        \\try:
        \\    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); sys.exit(3)
        \\except PermissionError: pass
        \\s = socket.socket()
        \\e = s.connect_ex(("127.0.0.1", {d}))
        \\# Not EACCES/EPERM (Landlock or seccomp): the namespace has no route.
        \\sys.exit(0 if e in (errno.ENETUNREACH, errno.ECONNREFUSED, errno.EADDRNOTAVAIL) else 10 + e)
    , .{port});
    var d: root.Diag = .{};
    const c = launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .net_proxy = true, .workspace = ws, .argv = &.{ "/usr/bin/python3", "-c", py }, .stdout = .devnull, .stderr = .devnull, .diag = &d }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
    try testing.expect(c.ns_flags & linux.CLONE.NEWNET != 0);
    try testing.expect(!c.reduced.inet_seccomp and !c.reduced.host_unix);
}

test "light net_proxy without a pid namespace: exec is refused, never a fresh empty netns (real, root)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "proxynopid");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    // A cgroup contains it (no pid namespace without one is refused).
    const cg = try std.fmt.allocPrintSentinel(a, "/sys/fs/cgroup/pelican-test-a2-lightnet-u{d}", .{linux.getpid()}, 0);
    if (!sys.ok(linux.mkdirat(linux.AT.FDCWD, cg, 0o755))) return error.SkipZigTest;
    defer {
        const kp = std.fmt.allocPrintSentinel(a, "{s}/cgroup.kill", .{cg}, 0) catch unreachable;
        const kf = linux.open(kp, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
        if (sys.ok(kf)) {
            _ = linux.write(@intCast(kf), "1", 1);
            _ = linux.close(@intCast(kf));
        }
        var i: usize = 0;
        while (i < 100 and !sys.ok(linux.unlinkat(linux.AT.FDCWD, cg, linux.AT.REMOVEDIR))) : (i += 1) {
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = 10 * std.time.ns_per_ms }, null);
        }
    }
    hooks.refuse_ns = linux.CLONE.NEWPID;
    var d: root.Diag = .{};
    const c = launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .net_proxy = true, .cgroup_path = cg, .workspace = ws, .argv = &.{ "/bin/sh", "-c", "sleep 30" }, .stdout = .devnull, .stderr = .devnull, .diag = &d }) catch |e| {
        hooks.refuse_ns = 0;
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    hooks.refuse_ns = 0;
    defer root.release(c);
    defer {
        root.kill(c) catch {};
        _ = root.wait(c) catch {}; // reaped: no zombie for later tests
    }
    try testing.expect(c.ns_flags & linux.CLONE.NEWPID == 0 and c.ns_flags & linux.CLONE.NEWNET != 0);
    var d2: root.Diag = .{};
    try testing.expectError(error.PermissionDenied, root.enterWith(a, c, .{ .argv = &.{"/bin/true"}, .cwd = "/workspace", .stdin = .devnull, .stdout = .devnull, .stderr = .devnull, .diag = &d2 }));
    try testing.expect(std.mem.indexOf(u8, d2.message(), "join the instance's net namespace") != null);
}

test "light: no pid namespace and no cgroup is refused before the program runs (real, root)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "nopid");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    const marker = try std.fmt.allocPrint(a, "{s}/ran", .{ws});
    hooks.refuse_ns = linux.CLONE.NEWPID;
    defer hooks.refuse_ns = 0;
    var d: root.Diag = .{};
    try testing.expectError(error.PermissionDenied, launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .workspace = ws, .argv = &.{ "/bin/sh", "-c", try std.fmt.allocPrint(a, "touch {s}", .{marker}) }, .stdout = .devnull, .stderr = .devnull, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "no pid namespace and no cgroup") != null);
    try testing.expect(linux.errno(linux.access(try a.dupeZ(u8, marker), 0)) == .NOENT);
}

const PreGoProbe = struct {
    marker: [:0]const u8,
    allow: bool,
    calls: u32 = 0,
    ran_before: bool = false,
    pid: linux.pid_t = 0,
    fn run(ctx: *anyopaque, pid: linux.pid_t, ns_flags: u64) bool {
        const self: *PreGoProbe = @ptrCast(@alignCast(ctx));
        _ = ns_flags;
        self.calls += 1;
        self.pid = pid;
        self.ran_before = linux.errno(linux.access(self.marker, 0)) != .NOENT;
        return self.allow;
    }
};

test "pre_go runs before the program and a refusal means it never runs (real, root)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "prego");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    const marker = try std.fmt.allocPrintSentinel(a, "{s}/ran", .{ws}, 0);
    const argv: []const []const u8 = &.{ "/bin/sh", "-c", try std.fmt.allocPrint(a, "touch {s}", .{marker}) };
    var probe: PreGoProbe = .{ .marker = marker, .allow = false };
    hooks.pre_go = .{ .ctx = &probe, .run = PreGoProbe.run };
    defer hooks.pre_go = null;
    var d: root.Diag = .{};
    try testing.expectError(error.SetupFailed, launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .workspace = ws, .argv = argv, .stdout = .devnull, .stderr = .devnull, .diag = &d }));
    try testing.expectEqual(@as(u32, 1), probe.calls);
    try testing.expect(probe.pid > 0 and !probe.ran_before);
    try testing.expect(std.mem.indexOf(u8, d.message(), "pre-start step failed") != null);
    try testing.expect(linux.errno(linux.access(marker, 0)) == .NOENT);

    probe.allow = true;
    const c = try launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .workspace = ws, .argv = argv, .stdout = .devnull, .stderr = .devnull, .diag = &d });
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
    try testing.expectEqual(@as(u32, 2), probe.calls);
    try testing.expectEqual(c.pid, probe.pid);
    try testing.expect(!probe.ran_before);
    try testing.expect(linux.errno(linux.access(marker, 0)) == .SUCCESS);
}

test "light enter joins the instance pid namespace: killing the init kills the exec, no cgroup (real, root)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "joinpid");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    var d: root.Diag = .{};
    const inst = launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .workspace = ws, .argv = &.{ "/bin/sleep", "30" }, .stdout = .devnull, .stderr = .devnull, .diag = &d }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
        return e;
    };
    var inst_live = true;
    defer if (inst_live) {
        root.kill(inst) catch {};
        _ = root.wait(inst) catch {};
        root.release(inst);
    };
    if (inst.ns_flags & linux.CLONE.NEWPID == 0) return error.SkipZigTest;
    const e = root.enterWith(a, inst, .{ .argv = &.{ "/bin/sh", "-c", "echo $$; exec sleep 30" }, .stdout = .pipe, .diag = &d }) catch |err| {
        std.debug.print("enter: {s}: {s}\n", .{ @errorName(err), d.message() });
        return err;
    };
    defer {
        _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
        _ = root.wait(e) catch {};
        root.release(e);
    }
    // Inside the instance pid namespace the exec is not pid 1 (the init is)
    // and it shares the init's namespace.
    var buf: [32]u8 = undefined;
    var got: usize = 0;
    while (got == 0 or buf[got - 1] != '\n') {
        const n = linux.read(e.stdout.?, buf[got..].ptr, buf.len - got);
        if (!sys.ok(n) or n == 0) break;
        got += n;
    }
    const inner = try std.fmt.parseInt(i32, std.mem.trim(u8, buf[0..got], " \n"), 10);
    try testing.expect(inner > 1);
    var l1: [64]u8 = undefined;
    var l2: [64]u8 = undefined;
    const p1 = try std.fmt.allocPrintSentinel(a, "/proc/{d}/ns/pid", .{inst.pid}, 0);
    const p2 = try std.fmt.allocPrintSentinel(a, "/proc/{d}/ns/pid", .{e.pid}, 0);
    const n1 = linux.readlink(p1, &l1, l1.len);
    const n2 = linux.readlink(p2, &l2, l2.len);
    try testing.expect(sys.ok(n1) and sys.ok(n2));
    try testing.expectEqualStrings(l1[0..n1], l2[0..n2]);
    // Kill only the init: the namespace goes, and the exec with it. (The
    // init finishes exiting only once we reap the exec, our child.)
    try root.kill(inst);
    var waited: u32 = 0;
    while (pidfdState(e.pidfd) == .running and waited < 3000) : (waited += 10) {
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try testing.expect(pidfdState(e.pidfd) == .exited);
    _ = root.wait(e) catch {};
    _ = try root.wait(inst);
    root.release(inst);
    inst_live = false;
}

test "enter: policy carries rlimits; a helper dying after clone neither hangs nor leaks (real, root)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = (try testRootfs(a)) orelse return error.SkipZigTest;
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const j = std.fs.path.join;
    var d: root.Diag = .{};
    const fds_before = openFdCount();
    const inst = launch(a, .{
        .rung = .full,
        .rootfs = .{ .lower = &.{try j(a, &.{ base, "low" })}, .upper = try j(a, &.{ base, "up" }), .work = try j(a, &.{ base, "wk" }) },
        .workspace = try j(a, &.{ base, "ws" }),
        .uid_map = test_map,
        .gid_map = test_map,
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
    // Held per instance: pidfd, policy pidfd, 7 ns fds (no cgroup here);
    // the workspace pin is gone after setup.
    try testing.expectEqual(@as(usize, 2 + ns_count), openFdCount() - fds_before);
    try testing.expect(openFdCount() - fds_before <= fdsPerInstance(.full));
    const e = root.enterWith(a, inst, .{ .argv = &.{ "/bin/busybox", "sh", "-c", "ulimit -n" }, .stdout = .pipe, .diag = &d }) catch |err| {
        std.debug.print("enter: {s}: {s}\n", .{ @errorName(err), d.message() });
        return err;
    };
    var buf: [32]u8 = undefined;
    const n = sys.readAll(e.stdout.?, &buf);
    try testing.expectEqual(@as(u32, 0), try root.wait(e));
    root.release(e);
    try testing.expectEqualStrings("77\n", buf[0..n]);

    // An exec into a root-launched full instance keeps none of the
    // caller's supplementary groups (the daemon's socket group, say).
    var saved: [64]linux.gid_t = undefined;
    const ng = linux.getgroups(saved.len, &saved);
    try testing.expect(sys.ok(ng));
    const extra = [_]linux.gid_t{ 4242, test_sandbox_id };
    try testing.expect(sys.ok(linux.setgroups(extra.len, &extra)));
    const eg = root.enterWith(a, inst, .{ .argv = &.{ "/bin/busybox", "grep", "^Groups:", "/proc/self/status" }, .stdout = .pipe, .diag = &d });
    try testing.expect(sys.ok(linux.setgroups(ng, &saved)));
    const ge = eg catch |err| {
        std.debug.print("enter: {s}: {s}\n", .{ @errorName(err), d.message() });
        return err;
    };
    var gbuf: [128]u8 = undefined;
    const gn = sys.readAll(ge.stdout.?, &gbuf);
    try testing.expectEqual(@as(u32, 0), try root.wait(ge));
    root.release(ge);
    try testing.expectEqualStrings("Groups:", std.mem.trim(u8, gbuf[0..gn], " \t\n"));

    hooks.enter_helper_dies = true;
    defer hooks.enter_helper_dies = false;
    try testing.expectError(error.SetupFailed, root.enterWith(a, inst, .{ .argv = &.{"/bin/busybox"}, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "helper exited 1") != null);
    // The real child was reaped: the only child left is the instance.
    // wait4(-1, WNOHANG) is 0 while children exist and none is a zombie.
    var st: u32 = 0;
    try testing.expectEqual(@as(usize, 0), linux.wait4(-1, &st, linux.W.NOHANG, null));
}

fn openFdCount() usize {
    var n: usize = 0;
    var fd: i32 = 0;
    while (fd < 4096) : (fd += 1) {
        if (sys.ok(linux.fcntl(fd, linux.F.GETFD, 0))) n += 1;
    }
    return n;
}

/// Run `body` in a forked child (fresh copy of this process). The child
/// must end with exit_group; returns its exit code.
fn forked(comptime body: fn () noreturn) !u32 {
    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) body();
    return sys.exitCode(try sys.waitPid(@intCast(rc)));
}

test "light with ruid 0 but euid != 0 is refused, not run with uid 0 (real, forked, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const T = struct {
        fn body() noreturn {
            if (!sys.ok(linux.setresuid(0, 65534, 65534))) linux.exit_group(10);
            if (linux.geteuid() == 0 or linux.getuid() != 0) linux.exit_group(11);
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            var d: root.Diag = .{};
            if (launch(arena.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .diag = &d })) |c| {
                _ = root.wait(c) catch {};
                linux.exit_group(12);
            } else |e| if (e != error.PermissionDenied) linux.exit_group(13);
            if (std.mem.indexOf(u8, d.message(), "cannot be dropped") == null) linux.exit_group(14);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "ns owner round trip under systemd's User=root + Group=: dumpable 2 and a non-zero egid survive, the daemon does not exit (real, forked, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const T = struct {
        fn body() noreturn {
            // Like `User=root Group=pelican`: gid 4242 everywhere, and an id
            // change already made the process take fs.suid_dumpable.
            if (!sys.ok(linux.setresgid(4242, 4242, 4242))) linux.exit_group(10);
            const start = linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0);
            var d: root.Diag = .{};
            checkNsOwner(test_sandbox_id, test_sandbox_id, &d) catch linux.exit_group(11);
            var r: u32 = 0;
            var e: u32 = 0;
            var s: u32 = 0;
            _ = linux.getresgid(&r, &e, &s);
            if (r != 4242 or e != 4242 or s != 4242) linux.exit_group(12);
            if (linux.syscall1(.setfsgid, NsOwner.keep) != 4242) linux.exit_group(13);
            if (linux.geteuid() != 0 or linux.syscall1(.setfsuid, NsOwner.keep) != 0) linux.exit_group(14);
            if (linux.prctl(@intFromEnum(linux.PR.GET_SECUREBITS), 0, 0, 0, 0) != 0) linux.exit_group(15);
            if (linux.prctl(@intFromEnum(linux.PR.GET_DUMPABLE), 0, 0, 0, 0) != start) linux.exit_group(16);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "ns owner ids: /proc status Uid:/Gid: lines give effective (2nd) and filesystem (4th) ids" {
    const t = "Name:\tx\nUid:\t0\t2100000000\t0\t7\nGid:\t5\t4242\t5\t9\nGroups:\t\n";
    const ids = NsOwner.parseIds(t).?;
    try testing.expectEqual(NsOwner.Ids{ .euid = 2100000000, .fsuid = 7, .egid = 4242, .fsgid = 9 }, ids);
    try testing.expect(NsOwner.parseIds("Uid:\t0\t0\t0\nGid:\t0\t0\t0\t0\n") == null);
    try testing.expect(NsOwner.parseIds("Gid:\t0\t0\t0\t0\n") == null);
}

/// Forked-test helpers: drop one capability from this thread's effective
/// and permitted sets; filter syscalls `nrs` with EPERM.
const TestCreds = struct {
    const Hdr = extern struct { version: u32, pid: i32 };
    const Data = extern struct { effective: u32, permitted: u32, inheritable: u32 };
    fn dropCap(cap: u5) bool {
        var h: Hdr = .{ .version = 0x20080522, .pid = 0 };
        var data: [2]Data = undefined;
        if (!sys.ok(linux.syscall2(.capget, @intFromPtr(&h), @intFromPtr(&data)))) return false;
        data[0].effective &= ~(@as(u32, 1) << cap);
        data[0].permitted &= ~(@as(u32, 1) << cap);
        return sys.ok(linux.syscall2(.capset, @intFromPtr(&h), @intFromPtr(&data)));
    }
    const Insn = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
    const Prog = extern struct { len: u16, filter: [*]const Insn };
    fn eperm(comptime nrs: [2]linux.SYS) bool {
        const ld_nr: u16 = 0x20; // BPF_LD|BPF_W|BPF_ABS, offset 0 = nr
        const jeq: u16 = 0x15; // BPF_JMP|BPF_JEQ|BPF_K
        const ret: u16 = 0x06; // BPF_RET|BPF_K
        const insns = [_]Insn{
            .{ .code = ld_nr, .jt = 0, .jf = 0, .k = 0 },
            .{ .code = jeq, .jt = 2, .jf = 0, .k = @intCast(@intFromEnum(nrs[0])) },
            .{ .code = jeq, .jt = 1, .jf = 0, .k = @intCast(@intFromEnum(nrs[1])) },
            .{ .code = ret, .jt = 0, .jf = 0, .k = 0x7fff0000 }, // ALLOW
            .{ .code = ret, .jt = 0, .jf = 0, .k = 0x00050000 | @as(u32, @intFromEnum(linux.E.PERM)) }, // ERRNO
        };
        const prog: Prog = .{ .len = insns.len, .filter = &insns };
        return sys.ok(linux.prctl(@intFromEnum(linux.PR.SET_SECCOMP), 2, @intFromPtr(&prog), 0, 0));
    }
};

test "ns owner rollback restores fsgid on its own: target gid = daemon egid, fsgid differs, setresuid refused (real, forked, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const T = struct {
        fn body() noreturn {
            if (!sys.ok(linux.setresgid(4242, 4242, 4242))) linux.exit_group(10);
            _ = linux.syscall1(.setfsgid, 0);
            if (!TestCreds.dropCap(linux.CAP.SETUID)) linux.exit_group(11);
            var d: root.Diag = .{};
            if (checkNsOwner(test_sandbox_id, 4242, &d)) |_| linux.exit_group(12) else |_| {}
            if (std.mem.indexOf(u8, d.message(), "switch effective uid: PERM") == null) linux.exit_group(13);
            const now = NsOwner.readIds() orelse linux.exit_group(14);
            if (now.euid != 0 or now.fsuid != 0 or now.egid != 4242) linux.exit_group(15);
            if (now.fsgid != 0) linux.exit_group(16);
            if (!NsOwner.lock.tryLock()) linux.exit_group(17);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "ns owner with setfsuid/setfsgid filtered (EPERM) fails closed and rolls back, never reads the errno as an id (real, forked, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const T = struct {
        fn body() noreturn {
            if (!TestCreds.eperm(.{ .setfsuid, .setfsgid })) linux.exit_group(10);
            var d: root.Diag = .{};
            if (checkNsOwner(test_sandbox_id, test_sandbox_id, &d)) |_| linux.exit_group(11) else |_| {}
            if (std.mem.indexOf(u8, d.message(), "keep filesystem ids: PERM") == null) linux.exit_group(12);
            const now = NsOwner.readIds() orelse linux.exit_group(13);
            if (now.euid != 0 or now.fsuid != 0 or now.egid != 0 or now.fsgid != 0) linux.exit_group(14);
            if (!NsOwner.lock.tryLock()) linux.exit_group(15);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "ns owner check without CAP_SETPCAP names the missing capability and leaves root ids (real, forked, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const T = struct {
        const Hdr = extern struct { version: u32, pid: i32 };
        const Data = extern struct { effective: u32, permitted: u32, inheritable: u32 };
        fn body() noreturn {
            var h: Hdr = .{ .version = 0x20080522, .pid = 0 };
            var data: [2]Data = undefined;
            if (!sys.ok(linux.syscall2(.capget, @intFromPtr(&h), @intFromPtr(&data)))) linux.exit_group(10);
            data[0].effective &= ~@as(u32, 1 << linux.CAP.SETPCAP);
            data[0].permitted &= ~@as(u32, 1 << linux.CAP.SETPCAP);
            if (!sys.ok(linux.syscall2(.capset, @intFromPtr(&h), @intFromPtr(&data)))) linux.exit_group(11);
            var d: root.Diag = .{};
            if (checkNsOwner(test_sandbox_id, test_sandbox_id, &d)) |_| linux.exit_group(12) else |_| {}
            if (std.mem.indexOf(u8, d.message(), "set securebits: PERM") == null) linux.exit_group(13);
            if (std.mem.indexOf(u8, d.message(), "lacks CAP_SETPCAP") == null) linux.exit_group(14);
            if (linux.geteuid() != 0 or linux.getegid() != 0) linux.exit_group(15);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "a non-unix socket as stdio is refused when the policy denies network" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const s = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (!sys.ok(s)) return error.SkipZigTest;
    defer sys.close(@intCast(s));
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(a.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .stdout = .{ .fd = @intCast(s) }, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "non-unix socket") != null);
    // limits_only has no network policy: the same fd is accepted.
    const c = try launch(a.allocator(), .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .stdout = .{ .fd = @intCast(s) } });
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
}

test "no-net stdio: every unix socket is refused, even a connected stream pair (SCM_RIGHTS); a pipe passes (real)" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const Case = struct { ty: u32, listen: bool, pair: bool, ok: bool, needle: []const u8 };
    const needle = "is a unix socket";
    const cases = [_]Case{
        .{ .ty = linux.SOCK.DGRAM, .listen = false, .pair = true, .ok = false, .needle = needle },
        .{ .ty = linux.SOCK.STREAM, .listen = false, .pair = false, .ok = false, .needle = needle },
        .{ .ty = linux.SOCK.STREAM, .listen = true, .pair = false, .ok = false, .needle = needle },
        .{ .ty = linux.SOCK.SEQPACKET, .listen = false, .pair = true, .ok = false, .needle = needle },
        .{ .ty = linux.SOCK.STREAM, .listen = false, .pair = true, .ok = false, .needle = needle },
    };
    {
        // A pipe is the supported channel: no fd passing over it.
        const p = try sys.pipe(true);
        defer for (p) |f| sys.close(f);
        const c = try launch(a.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .{ .fd = p[0] }, .stdout = .devnull, .stderr = .devnull });
        defer root.release(c);
        try testing.expectEqual(@as(u32, 0), try root.wait(c));
    }
    for (cases) |cs| {
        var fds: [2]i32 = .{ -1, -1 };
        if (cs.pair) {
            try testing.expect(sys.ok(linux.socketpair(linux.AF.UNIX, cs.ty | linux.SOCK.CLOEXEC, 0, &fds)));
        } else {
            const rc = linux.socket(linux.AF.UNIX, cs.ty | linux.SOCK.CLOEXEC, 0);
            try testing.expect(sys.ok(rc));
            fds[0] = @intCast(rc);
            if (cs.listen) {
                // Abstract, pid-unique name; nothing on disk to clean up.
                var addr: linux.sockaddr.un = .{ .path = @splat(0) };
                const name = try std.fmt.bufPrint(addr.path[1..], "pelican-c3-unit-listen-{d}", .{linux.getpid()});
                try testing.expect(sys.ok(linux.bind(fds[0], @ptrCast(&addr), @intCast(@sizeOf(linux.sa_family_t) + 1 + name.len))));
                try testing.expect(sys.ok(linux.listen(fds[0], 1)));
            }
        }
        defer for (fds) |f| if (f >= 0) sys.close(f);
        var d: root.Diag = .{};
        const r = launch(a.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .devnull, .stdout = .{ .fd = fds[0] }, .stderr = .devnull, .diag = &d });
        if (cs.ok) {
            const c = try r;
            defer root.release(c);
            try testing.expectEqual(@as(u32, 0), try root.wait(c));
        } else {
            try testing.expectError(error.InvalidSpec, r);
            try testing.expect(std.mem.indexOf(u8, d.message(), cs.needle) != null);
        }
    }
}

test "netFilterFor: socket(AF_UNIX) denied in every combination unless allow_unix" {
    // want_no_net, got_netns, allow_unix -> filter
    const C = struct { bool, bool, bool, seccomp.NetFilter };
    const cases = [_]C{
        .{ false, false, false, .no_unix }, // network allowed, host netns (the full+network hole)
        .{ false, true, false, .no_unix },
        .{ true, true, false, .no_unix }, // own net ns: pathname sockets still reachable in light
        .{ true, false, false, .no_sockets },
        .{ true, false, true, .unix_only },
        .{ false, false, true, .with_unix },
        .{ true, true, true, .with_unix },
    };
    for (cases) |c| try testing.expectEqual(c[3], netFilterFor(c[0], c[1], c[2]));
    // A plan nobody configured still denies unix sockets.
    try testing.expectEqual(seccomp.NetFilter.no_unix, std.meta.fieldInfo(Plan, .net_filter).defaultValue().?);
}

test "unix stdio is refused in every rung with network allowed; allow_unix accepts it (real)" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var fds: [2]i32 = .{ -1, -1 };
    try testing.expect(sys.ok(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &fds)));
    defer for (fds) |f| sys.close(f);
    const net_ok: root.Namespaces = .{ .net = false };
    const specs = [_]root.Spec{
        .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/" },
        .{ .rung = .light, .uid = 65534, .gid = 65534, .namespaces = net_ok, .argv = &.{"/bin/true"}, .cwd = "/" },
        .{ .rung = .full, .namespaces = net_ok, .uid_map = test_map, .gid_map = test_map, .argv = &.{"/bin/true"}, .cwd = "/" },
    };
    for (specs) |base| {
        var sp = base;
        var d: root.Diag = .{};
        sp.stdin = .devnull;
        sp.stdout = .{ .fd = fds[0] };
        sp.stderr = .devnull;
        sp.diag = &d;
        try testing.expectError(error.InvalidSpec, launch(a.allocator(), sp));
        try testing.expect(std.mem.indexOf(u8, d.message(), "is a unix socket") != null);
        try testing.expect(std.mem.indexOf(u8, d.message(), "spec.allow_unix") != null);
    }
    // Opt-in: limits_only with allow_unix accepts the same fd.
    const c = try launch(a.allocator(), .{ .rung = .limits_only, .allow_unix = true, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .devnull, .stdout = .{ .fd = fds[0] }, .stderr = .devnull });
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
}

test "an inherited AF_UNIX fd above stdio never reaches the child (real)" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var fds: [2]i32 = .{ -1, -1 };
    // No CLOEXEC: as if the daemon leaked a connected socket.
    try testing.expect(sys.ok(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &fds)));
    defer for (fds) |f| sys.close(f);
    const script = try std.fmt.allocPrint(a.allocator(), "test ! -e /proc/self/fd/{d} && test ! -e /proc/self/fd/{d}", .{ fds[0], fds[1] });
    const c = try launch(a.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sh", "-c", script }, .cwd = "/", .stdin = .devnull, .stdout = .devnull, .stderr = .devnull });
    defer root.release(c);
    try testing.expectEqual(@as(u32, 0), try root.wait(c));
}

test "light with network allowed: socket(AF_UNIX) is EPERM, socketpair and inet work (real, root, python3)" {
    if (linux.geteuid() != 0 or landlock.abiVersion() == 0) return error.SkipZigTest;
    if (!sys.ok(linux.access("/usr/bin/python3", linux.X_OK))) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ws = try tmpDir(a, "unixdeny");
    defer std.Io.Dir.cwd().deleteTree(testing.io, ws) catch {};
    _ = linux.chmod(ws, 0o777);
    const py =
        \\import socket, errno, sys
        \\for fam in (socket.AF_UNIX,):
        \\    try:
        \\        socket.socket(fam, socket.SOCK_STREAM); sys.exit(3)
        \\    except PermissionError as e:
        \\        assert e.errno == errno.EPERM
        \\a, b = socket.socketpair(); a.send(b"x"); assert b.recv(1) == b"x"
        \\socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close()
        \\# Landlock must leave TCP alone when network is allowed (was EACCES).
        \\l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(1)
        \\socket.create_connection(l.getsockname(), timeout=5).close()
    ;
    for ([_]bool{ false, true }) |allow| {
        var d: root.Diag = .{};
        const c = launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .namespaces = .{ .net = false }, .allow_unix = allow, .workspace = ws, .argv = &.{ "/usr/bin/python3", "-c", py }, .stdout = .devnull, .stderr = .devnull, .diag = &d }) catch |e| {
            std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), d.message() });
            return e;
        };
        defer root.release(c);
        // allow_unix: socket() succeeds, so the script exits 3.
        try testing.expectEqual(@as(u32, if (allow) 3 else 0), try root.wait(c));
        try testing.expectEqual(allow, c.reduced.host_unix);
    }
}

test "no-net stdio: .inherit is snapshotted and checked too (real, forked)" {
    const T = struct {
        fn body() noreturn {
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            const s = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
            if (!sys.ok(s)) linux.exit_group(0); // no inet: nothing to test
            // An inet socket on fd 1, stdout left at .inherit.
            if (!sys.ok(linux.dup2(@intCast(s), 1))) linux.exit_group(10);
            var d: root.Diag = .{};
            if (launch(arena.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .devnull, .stderr = .devnull, .diag = &d })) |c| {
                _ = root.wait(c) catch {};
                linux.exit_group(11);
            } else |e| if (e != error.InvalidSpec) linux.exit_group(12);
            if (std.mem.indexOf(u8, d.message(), "stdio 1 is a non-unix socket") == null) linux.exit_group(13);
            // A closed inherited slot becomes /dev/null, not a refusal.
            _ = linux.close(1);
            const c = launch(arena.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .devnull, .stderr = .devnull, .diag = &d }) catch linux.exit_group(14);
            if ((root.wait(c) catch linux.exit_group(15)) != 0) linux.exit_group(16);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "no-net stdio: an fd that cannot be inspected is refused (fault injection)" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const p = try sys.pipe(true);
    defer for (p) |f| sys.close(f);
    hooks.stdio_inspect_fail = true;
    defer hooks.stdio_inspect_fail = false;
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(a.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .devnull, .stdout = .{ .fd = p[1] }, .stderr = .devnull, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "cannot inspect") != null);
}

test "enter refuses an instance that exited but is not reaped (zombie)" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const inst = try launch(a.allocator(), .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .devnull, .stdout = .devnull, .stderr = .devnull });
    defer root.release(inst);
    // Wait for exit without reaping: the pidfd turns readable.
    var pfd = [1]linux.pollfd{.{ .fd = inst.pidfd, .events = linux.POLL.IN, .revents = 0 }};
    try testing.expectEqual(@as(usize, 1), linux.poll(&pfd, 1, 10_000));
    try testing.expect(pidfdState(inst.pidfd) == .exited);
    // Still a zombie: signal 0 succeeds, which is why enter must not use it.
    try testing.expectEqual(linux.E.SUCCESS, sys.errnoOf(linux.syscall4(.pidfd_send_signal, @intCast(inst.pidfd), 0, 0, 0)));
    var d: root.Diag = .{};
    try testing.expectError(error.NoSuchProcess, root.enterWith(a.allocator(), inst, .{ .argv = &.{"/bin/true"}, .cwd = "/", .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "exited") != null);
    try testing.expectEqual(@as(u32, 0), try root.wait(inst));
}

test "a granted path overlapping the daemon run dir is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = try tmpDir(a, "rundir");
    defer std.Io.Dir.cwd().deleteTree(testing.io, base) catch {};
    const run = try std.fmt.allocPrintSentinel(a, "{s}/run", .{base}, 0);
    const sub = try std.fmt.allocPrintSentinel(a, "{s}/run/sub", .{base}, 0);
    try testing.expect(sys.ok(linux.mkdirat(linux.AT.FDCWD, run, 0o755)));
    try testing.expect(sys.ok(linux.mkdirat(linux.AT.FDCWD, sub, 0o755)));
    var d: root.Diag = .{};
    // An ancestor (rw) and a dir inside (ro) are both refused.
    try testing.expectError(error.InvalidSpec, launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .run_dir = run, .rw_paths = &.{base}, .argv = &.{"/bin/true"}, .cwd = "/", .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "run dir") != null);
    try testing.expectError(error.InvalidSpec, launch(a, .{ .rung = .light, .uid = 65534, .gid = 65534, .run_dir = run, .ro_paths = &.{sub}, .argv = &.{"/bin/true"}, .cwd = "/", .diag = &d }));
    try testing.expect(pathsOverlap("/run/pelican", "/run"));
    try testing.expect(pathsOverlap("/run/pelican/x", "/run/pelican"));
    try testing.expect(!pathsOverlap("/run/pelican2", "/run/pelican"));
    try testing.expect(pathsOverlap("/", "/run/pelican"));
}

test "1000 paths: InvalidSpec, not a crash" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const paths: [1000][]const u8 = @splat("/tmp");
    var d: root.Diag = .{};
    try testing.expectError(error.InvalidSpec, launch(a.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .rw_paths = &paths, .argv = &.{"/bin/true"}, .diag = &d }));
    try testing.expect(std.mem.indexOf(u8, d.message(), "at most 64") != null);
    try testing.expectError(error.InvalidSpec, launch(a.allocator(), .{ .rung = .light, .uid = 65534, .gid = 65534, .ro_paths = &paths, .argv = &.{"/bin/true"} }));
}

test "a child killed before go: EPIPE not SIGPIPE, reaped, launcher survives (real, forked)" {
    const T = struct {
        fn body() noreturn {
            sys.resetSignals(); // SIGPIPE back to its default: terminate
            hooks.kill_before_go = true;
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            var d: root.Diag = .{};
            if (launch(arena.allocator(), .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .diag = &d })) |c| {
                _ = root.wait(c) catch {};
                linux.exit_group(10);
            } else |e| if (e != error.SetupFailed) linux.exit_group(11);
            if (std.mem.indexOf(u8, d.message(), "died before") == null) linux.exit_group(12);
            // Reaped: no child left at all.
            var st: u32 = 0;
            if (sys.errnoOf(linux.wait4(-1, &st, linux.W.NOHANG, null)) != .CHILD) linux.exit_group(13);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "stdio .fd is validated and snapshotted before fds 0-2 are reserved (real, forked)" {
    const T = struct {
        fn body() noreturn {
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            var d: root.Diag = .{};
            // fd 0 closed and passed as stdin: refused, not silently our
            // /dev/null reservation.
            _ = linux.close(0);
            if (launch(arena.allocator(), .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .{ .fd = 0 }, .diag = &d })) |c| {
                _ = root.wait(c) catch {};
                linux.exit_group(10);
            } else |e| if (e != error.InvalidSpec) linux.exit_group(11);
            if (std.mem.indexOf(u8, d.message(), "not open") == null) linux.exit_group(12);
            if (launch(arena.allocator(), .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .stdout = .{ .fd = 999 } })) |_| linux.exit_group(13) else |_| {}
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "a stdio pipe already made is closed when a later one fails (real, forked)" {
    const T = struct {
        fn body() noreturn {
            // No holes below the highest open fd, then room for 3 more: the
            // stdin pipe fits, the stdout pipe does not.
            var top: i32 = 0;
            var fd: i32 = 0;
            while (fd < 4096) : (fd += 1) {
                if (sys.ok(linux.fcntl(fd, linux.F.GETFD, 0))) top = fd;
            }
            fd = 0;
            while (fd < top) : (fd += 1) {
                if (!sys.ok(linux.fcntl(fd, linux.F.GETFD, 0))) _ = linux.openat(linux.AT.FDCWD, "/dev/null", .{}, 0);
            }
            const before = openFdCount();
            const lim: linux.rlimit = .{ .cur = @intCast(top + 1 + 3), .max = 4096 };
            if (!sys.ok(linux.prlimit(0, .NOFILE, &lim, null))) linux.exit_group(10);
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            if (launch(arena.allocator(), .{ .rung = .limits_only, .argv = &.{"/bin/true"}, .cwd = "/", .stdin = .pipe, .stdout = .pipe })) |c| {
                _ = root.wait(c) catch {};
                linux.exit_group(11);
            } else |e| if (e != error.SystemResources) linux.exit_group(12);
            if (openFdCount() != before) linux.exit_group(13);
            linux.exit_group(0);
        }
    };
    try testing.expectEqual(@as(u32, 0), try forked(T.body));
}

test "release racing enter: no use after free, policy freed, no fd leak (real, threads)" {
    const live0 = liveCount();
    const fds0 = openFdCount();
    var round: usize = 0;
    while (round < 20) : (round += 1) {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const inst = try launch(arena.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/" });
        const T = struct {
            fn run(c: Child, ok_count: *std.atomic.Value(u32)) void {
                var i: usize = 0;
                while (i < 4) : (i += 1) {
                    var ar = std.heap.ArenaAllocator.init(std.heap.page_allocator);
                    defer ar.deinit();
                    const e = enter(ar.allocator(), c, .{ .argv = &.{"/bin/true"}, .cwd = "/" }) catch continue;
                    _ = root.wait(e) catch {};
                    root.release(e);
                    _ = ok_count.fetchAdd(1, .monotonic);
                }
            }
        };
        var oks: std.atomic.Value(u32) = .init(0);
        const th = try std.Thread.spawn(.{}, T.run, .{ inst, &oks });
        if (round % 2 == 1) {
            var ts: linux.timespec = .{ .sec = 0, .nsec = 2 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
        }
        root.release(inst); // races the thread's enters
        th.join();
        // The instance is ours and unreaped: its pid cannot be reused.
        _ = linux.kill(inst.pid, .KILL);
        _ = sys.waitPid(inst.pid) catch {};
        // A released instance refuses enter.
        try testing.expectError(error.NoSuchProcess, enter(arena.allocator(), inst, .{ .argv = &.{"/bin/true"} }));
    }
    try testing.expectEqual(live0, liveCount());
    try testing.expectEqual(fds0, openFdCount());
}

/// jf2-agentpath: in a private mount namespace, mount under a temp bind
/// source and check what vetBindSource says. 0 = all as expected.
fn submountProbe(dir: []const u8) u8 {
    var ab: [256 << 10]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&ab);
    const a = fba.allocator();
    if (!sys.ok(linux.unshare(linux.CLONE.NEWNS))) return 10;
    if (!sys.ok(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0))) return 11;
    const src = std.fmt.allocPrintSentinel(a, "{s}/src", .{dir}, 0) catch return 12;
    const t = std.fmt.allocPrintSentinel(a, "{s}/src/t", .{dir}, 0) catch return 12;
    const pp = std.fmt.allocPrintSentinel(a, "{s}/src/p", .{dir}, 0) catch return 12;
    for ([_]Z{ src, t, pp }) |d| if (!sys.ok(linux.mkdir(d, 0o755))) return 13;
    // An empty tmpfs below (as ProtectKernelModules leaves /usr/lib/modules): fine.
    if (!sys.ok(linux.mount("tmpfs", t, "tmpfs", 0, @intFromPtr(@as(Z, "mode=000"))))) return 14;
    var d: root.Diag = .{};
    vetBindSource(a, &d, readMountinfo(a, &d) catch return 15, src, false) catch return 16;
    // ... but not under a writable bind.
    if (vetBindSource(a, &d, readMountinfo(a, &d) catch return 15, src, true)) |_| return 17 else |_| {}
    if (std.mem.indexOf(u8, d.message(), "writable bind") == null) return 18;
    // A unix socket in it: refused, naming the mount.
    const s = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
    if (!sys.ok(s)) return 19;
    var sa: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = undefined };
    @memset(&sa.path, 0);
    const sp = std.fmt.allocPrint(a, "{s}/sock", .{t}) catch return 12;
    @memcpy(sa.path[0..sp.len], sp);
    if (!sys.ok(linux.bind(@intCast(s), @ptrCast(&sa), @sizeOf(linux.sockaddr.un)))) return 20;
    if (vetBindSource(a, &d, readMountinfo(a, &d) catch return 15, src, false)) |_| return 21 else |_| {}
    if (std.mem.indexOf(u8, d.message(), "socket") == null or std.mem.indexOf(u8, d.message(), t) == null) return 22;
    if (!sys.ok(linux.umount2(t, linux.MNT.DETACH))) return 23;
    // A proc instance below: refused.
    if (!sys.ok(linux.mount("proc", pp, "proc", 0, 0))) return 24;
    if (vetBindSource(a, &d, readMountinfo(a, &d) catch return 15, src, false)) |_| return 25 else |_| {}
    if (std.mem.indexOf(u8, d.message(), "proc mount") == null) return 26;
    return 0;
}

test "jf2-agentpath: a bind source with proc or a socket-holding tmpfs below is refused; an empty tmpfs passes read-only only" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var nb: [96]u8 = undefined;
    const dir = try std.fmt.bufPrintZ(&nb, "/tmp/pelican-jf2-sub-{d}", .{linux.getpid()});
    try std.testing.expect(sys.ok(linux.mkdir(dir, 0o755)));
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, dir) catch {};
    const pid = linux.fork();
    if (pid == 0) linux.exit_group(submountProbe(dir));
    var status: u32 = 0;
    _ = linux.waitpid(@intCast(pid), &status, 0);
    try std.testing.expectEqual(@as(u32, 0), status);
}
