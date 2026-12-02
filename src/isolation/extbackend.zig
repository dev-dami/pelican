//! The `extension:<name>` IsolationBackend (card p6-iso, ADR 0002 §9;
//! hardened in p6-iso-r1). Root daemon only: a rootless helper would run
//! as the uid that owns the delegated cgroup tree and could move out of it
//! (the daemon refuses the backend at start when not root).
//!
//! Per process, the daemon runs the extension's configured command as a
//! helper with raw syscalls (no allocation after clone3):
//!   - born in its own cgroup with CLONE_INTO_CGROUP | CLONE_NEWCGROUP: the
//!     instance group for a launch, the exec's own leaf for a join (one is
//!     made below the instance when the caller gave none). Its cgroup
//!     namespace is rooted there, and cgroupfs is mounted nsdelegate, so
//!     nothing it starts can migrate out (even as root); a failed start
//!     kills that cgroup only, never the rest of the instance;
//!   - its network namespace is the core's decision, made before it
//!     exists: the instance's own (created by the core, joined by every
//!     exec, recorded by inode) or none, then the no-socket filter applies
//!     from its first instruction;
//!   - stdio is the process's stdio; fd 3 is a control socket;
//!   - rlimits, RLIMIT_CORE=0, uid/gid drop to the instance's sandbox ids
//!     (owners of nothing in cgroupfs). A `privileged` helper keeps root
//!     but loses CAP_SYS_ADMIN (no setns back into the host's cgroup or
//!     net namespace), CAP_SYS_PTRACE, CAP_SYS_MODULE, CAP_SYS_RAWIO and
//!     CAP_BPF from its bounding, permitted, effective, inheritable and
//!     ambient sets; no_new_privs and the seccomp filter the core selected;
//!   - argv = the extension command followed by the workload argv (a
//!     privileged helper: the command only); env = the extension's env +
//!     PELICAN_ISOLATION_OP / PELICAN_EXT_NAME / PELICAN_PROTOCOL, never
//!     the client's; cwd = the workspace (O_PATH|O_NOFOLLOW, the client's
//!     subdir resolved with openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS),
//!     or "/" for a privileged helper.
//! Protocol on fd 3 (docs/EXTENSIONS.md "Capability isolation"), all of it
//! (exec status, request, reply) under one deadline, the extension's
//! timeout, on a non-blocking socket:
//!   daemon -> {"pelican":1,"type":"isolation","op":"launch"|"join",...}
//!   helper -> {"pelican":1,"type":"isolation_result","ok":true}
//!   daemon freezes the helper's cgroup, checks every process in it (each
//!     pinned by pidfd, its /proc dir confirmed by a signal 0 after the
//!     reads) has the namespaces the verified caps promise and the
//!     instance's recorded netns, thaws it, then sends
//!     {"pelican":1,"type":"go"}\n followed by the workload env as
//!     NUL-terminated KEY=VALUE entries, and shuts its end down (EOF ends
//!     the env; a leaked fd 3 is dead). The helper closes fd 3 and runs the
//!     workload; its exit status is the process's.
//! Probe (daemon start): op "probe", the helper answers a protocol v1
//! `hello` with `"capabilities":["isolation"]` and an `isolation` object of
//! claimed caps; each claim is kept only if the probe process's namespace
//! inode really differs from the daemon's.
const std = @import("std");
const linux = std.os.linux;
const iso = @import("root.zig");
const sys = @import("sys.zig");
const seccomp = @import("seccomp.zig");
const cgfs = @import("../cgroup/fs.zig");
const Caps = @import("backend.zig").Caps;

const Child = iso.Child;
const Exec = iso.Exec;
const Error = iso.Error;
const Stdio = iso.Stdio;
const fd_t = linux.fd_t;
const Z = [*:0]const u8;

/// Bit set in `Child.policy_id` for extension-backed children.
pub const tag: u64 = 1 << 63;
/// Longest reply line accepted from a helper.
pub const max_line: usize = 64 * 1024;
/// Most processes one helper cgroup may hold at verification.
pub const max_verify: usize = 512;

/// One `[extensions.<name>]` resolved for helper use.
pub const Helper = struct {
    /// "extension:<name>", for doctor and messages.
    label: []const u8,
    name: []const u8,
    /// Resolved executable and its full configured argv (argv[0] included).
    exe: []const u8,
    argv: []const []const u8,
    /// "KEY=value" from the extension's `env`.
    env: []const []const u8 = &.{},
    timeout_ms: u32 = 2000,
    /// Keep the daemon's uid (root, minus the capabilities above) instead
    /// of the instance's sandbox ids.
    privileged: bool = false,
};

pub const Op = enum { probe, launch, join };

/// What `launch` needs from the daemon.
pub const Launch = struct {
    instance: []const u8,
    argv: []const []const u8,
    /// The workload env: sent on fd 3 after go only.
    env: []const []const u8 = &.{},
    /// Host path: the instance workspace (the helper's cwd).
    workspace: []const u8,
    cwd: []const u8 = "",
    /// The instance cgroup (required). Dup'ed and kept for joins.
    cgroup_fd: fd_t,
    /// The core gives the instance a network namespace of its own,
    /// created here before the helper exists and joined by every exec.
    own_netns: bool = false,
    /// Root daemon: the instance's sandbox ids (null = privileged helper).
    drop: ?struct { uid: u32, gid: u32 } = null,
    /// Selected by the core from the policy (never the helper's say-so).
    filter: seccomp.NetFilter,
    rlimits: []const iso.Rlimit = &.{},
    /// Caps every process of the helper must show (the verified ones).
    expect: Caps = .{},
    stdin: Stdio = .devnull,
    stdout: Stdio = .devnull,
    stderr: Stdio = .devnull,
    diag: ?*iso.Diag = null,
};

/// Where one helper runs (resolved by launch/join).
const Plan = struct {
    /// The helper's own cgroup (cgroupns root, frozen for the check,
    /// killed on failure); -1 = none (probe).
    cg: fd_t = -1,
    /// Network namespace the helper is put in before it runs; -1 = none.
    netns_fd: fd_t = -1,
    /// Inode every process must show for its netns (0 = no check).
    net_ino: u64 = 0,
};

// ------------------------------------------------------------ registry

/// The launch policy of one extension-backed instance, reference counted
/// like launch.zig's: the instance Child holds one, each joined Child one.
const Entry = struct {
    id: u64,
    refs: u32 = 1,
    closing: bool = false,
    next: ?*Entry = null,
    helper: *const Helper,
    cgroup_fd: fd_t,
    /// The instance's own netns (core-made), else -1.
    netns_fd: fd_t = -1,
    net_ino: u64 = 0,
    drop: ?struct { uid: u32, gid: u32 },
    filter: seccomp.NetFilter,
    expect: Caps,
    ws_len: usize = 0,
    ws: [4096]u8 = undefined,
    name_len: usize = 0,
    name: [256]u8 = undefined,
};

const registry = struct {
    var lock: std.atomic.Mutex = .unlocked;
    var head: ?*Entry = null;
    var next_id: u64 = 1;
    var leaf_seq: u64 = 0;

    fn acquire() void {
        while (!lock.tryLock()) {
            std.atomic.spinLoopHint();
            _ = linux.syscall0(.sched_yield);
        }
    }

    fn find(id: u64) ?*Entry {
        var it = head;
        while (it) |x| : (it = x.next) if (x.id == id) return x;
        return null;
    }

    fn unlink(p: *Entry) void {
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

/// Snapshot of an entry taken under the lock (with one reference held).
fn ref(id: u64) ?*Entry {
    registry.acquire();
    defer registry.lock.unlock();
    const e = registry.find(id) orelse return null;
    if (e.closing) return null;
    e.refs += 1;
    return e;
}

fn unref(id: u64, closing: bool) void {
    const last = blk: {
        registry.acquire();
        defer registry.lock.unlock();
        const e = registry.find(id) orelse return;
        if (closing) e.closing = true;
        e.refs -= 1;
        if (e.refs != 0) return;
        registry.unlink(e);
        break :blk e;
    };
    sys.close(last.cgroup_fd);
    if (last.netns_fd >= 0) sys.close(last.netns_fd);
    std.heap.page_allocator.destroy(last);
}

/// Live extension-backed policies (tests).
pub fn liveCount() usize {
    registry.acquire();
    defer registry.lock.unlock();
    var n: usize = 0;
    var it = registry.head;
    while (it) |x| : (it = x.next) n += 1;
    return n;
}

// ------------------------------------------------------------ API

/// Start an instance's first process through `h`.
pub fn launch(arena: std.mem.Allocator, h: *const Helper, l: Launch) Error!Child {
    if (l.cgroup_fd < 0) {
        diagSet(l.diag, "isolation ({s}): every process needs the instance cgroup; none was given", .{h.label});
        return error.InvalidSpec;
    }
    if (l.workspace.len > 4096 or l.instance.len > 256) return error.InvalidSpec;
    const cg = linux.fcntl(l.cgroup_fd, linux.F.DUPFD_CLOEXEC, 3);
    if (linux.errno(cg) != .SUCCESS) return error.SystemResources;
    const e = std.heap.page_allocator.create(Entry) catch {
        sys.close(@intCast(cg));
        return error.OutOfMemory;
    };
    e.* = .{ .id = 0, .helper = h, .cgroup_fd = @intCast(cg), .drop = if (l.drop) |d| .{ .uid = d.uid, .gid = d.gid } else null, .filter = l.filter, .expect = l.expect };
    @memcpy(e.ws[0..l.workspace.len], l.workspace);
    e.ws_len = l.workspace.len;
    @memcpy(e.name[0..l.instance.len], l.instance);
    e.name_len = l.instance.len;
    if (l.own_netns) {
        e.netns_fd = newNetns() orelse {
            diagSet(l.diag, "isolation ({s}): cannot create the instance's network namespace", .{h.label});
            sys.close(e.cgroup_fd);
            std.heap.page_allocator.destroy(e);
            return error.SetupFailed;
        };
        e.net_ino = fdIno(e.netns_fd) orelse 0;
    }
    var c = run(arena, h, .launch, l, .{ .cg = l.cgroup_fd, .netns_fd = e.netns_fd, .net_ino = e.net_ino }) catch |err| {
        sys.close(e.cgroup_fd);
        if (e.netns_fd >= 0) sys.close(e.netns_fd);
        std.heap.page_allocator.destroy(e);
        return err;
    };
    registry.acquire();
    e.id = registry.next_id | tag;
    registry.next_id += 1;
    e.next = registry.head;
    registry.head = e;
    registry.lock.unlock();
    c.policy_id = e.id;
    c.owns_policy = true;
    return c;
}

/// `exec` into an extension-backed instance: a join helper in `x.cgroup_fd`
/// (the exec's own leaf) or in a fresh leaf made below the instance's
/// cgroup, under the instance's policy and in its netns.
pub fn join(arena: std.mem.Allocator, target: Child, x: Exec) Error!Child {
    const e = ref(target.policy_id) orelse {
        diagSet(x.diag, "isolation: enter: instance was released", .{});
        return error.NoSuchProcess;
    };
    var keep = false;
    defer if (!keep) unref(e.id, false);
    switch (pidfdAlive(target.pidfd)) {
        .running => {},
        else => {
            diagSet(x.diag, "isolation: enter: the instance has exited", .{});
            return error.NoSuchProcess;
        },
    }
    var made: Leaf = .{};
    const leaf = x.cgroup_fd orelse blk: {
        made = makeLeaf(e.cgroup_fd) orelse {
            diagSet(x.diag, "isolation ({s}): cannot create a cgroup leaf for the exec", .{e.helper.label});
            return error.SetupFailed;
        };
        break :blk made.fd;
    };
    defer made.close(e.cgroup_fd);
    const ws = e.ws[0..e.ws_len];
    var c = try run(arena, e.helper, .join, .{
        .instance = e.name[0..e.name_len],
        .argv = x.argv,
        .env = x.env,
        .workspace = ws,
        .cwd = x.cwd,
        .cgroup_fd = leaf,
        .own_netns = e.netns_fd >= 0,
        .drop = if (e.drop) |d| .{ .uid = d.uid, .gid = d.gid } else null,
        .filter = e.filter,
        .rlimits = x.rlimits orelse &.{},
        .expect = e.expect,
        .stdin = x.stdin,
        .stdout = x.stdout,
        .stderr = x.stderr,
        .diag = x.diag,
    }, .{ .cg = leaf, .netns_fd = e.netns_fd, .net_ino = e.net_ino });
    made.keep = true;
    keep = true;
    c.policy_id = e.id;
    c.owns_policy = false;
    return c;
}

pub fn release(c: Child) void {
    unref(c.policy_id, c.owns_policy);
    sys.close(c.pidfd);
    if (c.stdin) |fd| sys.close(fd);
    if (c.stdout) |fd| sys.close(fd);
    if (c.stderr) |fd| sys.close(fd);
}

/// The cwd below the workspace, relative ("" = the workspace itself):
/// "/workspace/x" (the sandbox view the daemon's exec paths use) or an
/// absolute host path under `ws`; anything else is the workspace. A ".."
/// component is refused (and openat2 RESOLVE_BENEATH backs that up).
pub fn relCwd(ws: []const u8, cwd: []const u8) error{InvalidSpec}![]const u8 {
    var rel: []const u8 = "";
    if (std.mem.startsWith(u8, cwd, "/workspace/")) {
        rel = cwd["/workspace/".len..];
    } else if (ws.len > 0 and std.mem.startsWith(u8, cwd, ws) and cwd.len > ws.len and cwd[ws.len] == '/') {
        rel = cwd[ws.len + 1 ..];
    }
    var it = std.mem.tokenizeScalar(u8, rel, '/');
    while (it.next()) |c| if (std.mem.eql(u8, c, "..")) return error.InvalidSpec;
    return std.mem.trim(u8, rel, "/");
}

pub const CwdError = error{ DotDot, Workspace, Subdir, OutOfMemory };

/// The helper's starting directory as an O_PATH fd (caller closes): "/"
/// for a privileged helper or the probe (`fixed`), else the workspace
/// (opened O_NOFOLLOW) and the client's subdir resolved beneath it with
/// no symlink anywhere on the way.
pub fn openCwd(arena: std.mem.Allocator, ws: []const u8, cwd: []const u8, fixed: bool) CwdError!fd_t {
    const dir: linux.O = .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true };
    if (fixed) {
        const rc = linux.open("/", dir, 0);
        if (linux.errno(rc) != .SUCCESS) return error.Workspace;
        return @intCast(rc);
    }
    const rel = relCwd(ws, cwd) catch return error.DotDot;
    const ws_z = try arena.dupeZ(u8, ws);
    var wo = dir;
    wo.NOFOLLOW = true;
    const wrc = linux.open(ws_z, wo, 0);
    if (linux.errno(wrc) != .SUCCESS) return error.Workspace;
    const wfd: fd_t = @intCast(wrc);
    if (rel.len == 0) return wfd;
    defer sys.close(wfd);
    const rel_z = try arena.dupeZ(u8, rel);
    return switch (sys.openat2(wfd, rel_z, dir, sys.RESOLVE_BENEATH | sys.RESOLVE_NO_SYMLINKS | sys.RESOLVE_NO_MAGICLINKS)) {
        .fd => |fd| fd,
        .err => error.Subdir,
    };
}

// ------------------------------------------------------------ probe

pub const ProbeResult = struct {
    declared: Caps = .{},
    verified: Caps = .{},
    /// "" = fine, else why the backend cannot be used.
    err: []const u8 = "",
};

const HelloMsg = struct {
    pelican: i64 = 0,
    type: []const u8 = "",
    name: []const u8 = "",
    capabilities: []const []const u8 = &.{},
    isolation: ?struct {
        own_userns: bool = false,
        own_pidns: bool = false,
        own_mountns: bool = false,
        own_netns: bool = false,
    } = null,
};

const ResultMsg = struct {
    pelican: i64 = 0,
    type: []const u8 = "",
    ok: ?bool = null,
    @"error": []const u8 = "",
};

/// Run the helper once (op "probe", no cgroup, its own session, dropped to
/// `drop`, under the strictest filter) and read its declared caps; keep
/// each one only if the probe process's namespace really differs.
pub fn probe(arena: std.mem.Allocator, h: *const Helper, drop: ?struct { uid: u32, gid: u32 }) ProbeResult {
    var diag: iso.Diag = .{};
    const deadline = nowMs() + h.timeout_ms;
    var sp = spawnHelper(arena, h, .probe, .{
        .instance = "",
        .argv = &.{},
        .workspace = "/",
        .cwd = "",
        .cgroup_fd = -1,
        .drop = if (drop) |d| .{ .uid = d.uid, .gid = d.gid } else null,
        .filter = .no_sockets,
        .diag = &diag,
    }, .{}, deadline) catch |e| return .{ .err = std.fmt.allocPrint(arena, "cannot start the helper: {s}: {s}", .{ @errorName(e), diag.message() }) catch "cannot start the helper" };
    defer sp.reap(true);
    sys.close(sp.ctl_child);
    sp.ctl_child = -1;
    sendAll(sp.ctl, "{\"pelican\":1,\"type\":\"hello\",\"daemon\":\"pelican\",\"op\":\"probe\"}\n", deadline) catch
        return .{ .err = "the helper closed its control socket before the hello" };
    var buf: [max_line]u8 = undefined;
    const line = readLine(sp.ctl, &buf, deadline) catch |e| return .{ .err = switch (e) {
        error.Timeout => "no hello from the helper within the extension's timeout",
        error.TooLong => "the helper's hello is over 64 KiB",
        error.Closed => "the helper exited before its hello",
    } };
    const msg = std.json.parseFromSliceLeaky(HelloMsg, arena, line, .{ .ignore_unknown_fields = true }) catch
        return .{ .err = "the helper's hello is not valid JSON" };
    if (msg.pelican != 1) return .{ .err = "the helper speaks a protocol other than pelican 1" };
    if (!std.mem.eql(u8, msg.type, "hello")) return .{ .err = "the helper's first line is not a hello" };
    var has = false;
    for (msg.capabilities) |c| if (std.mem.eql(u8, c, "isolation")) {
        has = true;
    };
    if (!has) return .{ .err = "the extension's hello does not list the capability \"isolation\"" };
    const d = msg.isolation orelse return .{ .err = "the helper's hello has no \"isolation\" caps object" };
    const declared: Caps = .{ .own_userns = d.own_userns, .own_pidns = d.own_pidns, .own_mountns = d.own_mountns, .own_netns = d.own_netns };
    const seen = observe(sp.pid);
    sendAll(sp.ctl, "{\"pelican\":1,\"type\":\"shutdown\"}\n", nowMs() + 200) catch {};
    return .{ .declared = declared, .verified = meet(declared, seen) };
}

/// The claims that hold.
pub fn meet(declared: Caps, seen: Caps) Caps {
    return .{
        .own_userns = declared.own_userns and seen.own_userns,
        .own_pidns = declared.own_pidns and seen.own_pidns,
        .own_mountns = declared.own_mountns and seen.own_mountns,
        .own_netns = declared.own_netns and seen.own_netns,
    };
}

/// Which namespaces of `pid` differ from the daemon's (for our own unreaped
/// child: its pid cannot be reused). The pid namespace counts through
/// pid_for_children too (unshare(CLONE_NEWPID) moves only the children).
pub fn observe(pid: linux.pid_t) Caps {
    var b: [32]u8 = undefined;
    const p = std.fmt.bufPrintZ(&b, "/proc/{d}", .{pid}) catch return .{};
    const rc = linux.open(p, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return .{};
    const dfd: fd_t = @intCast(rc);
    defer sys.close(dfd);
    const n = nsOf(dfd) orelse return .{};
    return differs(n, selfNs() orelse return .{});
}

/// Namespace inodes of one process.
const Ns = struct { user: u64, mnt: u64, net: u64, pid: u64, pid_children: u64 };

fn nsOf(dfd: fd_t) ?Ns {
    return .{
        .user = inoAt(dfd, "ns/user") orelse return null,
        .mnt = inoAt(dfd, "ns/mnt") orelse return null,
        .net = inoAt(dfd, "ns/net") orelse return null,
        .pid = inoAt(dfd, "ns/pid") orelse return null,
        // Absent until the pid ns of a dying process is gone: same as pid.
        .pid_children = inoAt(dfd, "ns/pid_for_children") orelse inoAt(dfd, "ns/pid") orelse return null,
    };
}

fn selfNs() ?Ns {
    const rc = linux.open("/proc/self", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    defer sys.close(@intCast(rc));
    return nsOf(@intCast(rc));
}

fn differs(n: Ns, mine: Ns) Caps {
    return .{
        .own_userns = n.user != mine.user,
        .own_mountns = n.mnt != mine.mnt,
        .own_netns = n.net != mine.net,
        .own_pidns = n.pid != mine.pid or n.pid_children != mine.pid,
    };
}

fn inoAt(dfd: fd_t, path: Z) ?u64 {
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(dfd, path, 0, .{ .INO = true }, &st)) != .SUCCESS) return null;
    return st.ino;
}

fn fdIno(fd: fd_t) ?u64 {
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st)) != .SUCCESS) return null;
    return st.ino;
}

// ------------------------------------------------------------ one helper

fn run(arena: std.mem.Allocator, h: *const Helper, op: Op, l: Launch, p: Plan) Error!Child {
    // One deadline for the exec status, the request and the reply.
    const deadline = nowMs() + h.timeout_ms;
    var sp = try spawnHelper(arena, h, op, l, p, deadline);
    errdefer sp.fail(p.cg);
    sys.close(sp.ctl_child);
    sp.ctl_child = -1;
    const req = encodeRequest(arena, op, l) catch return error.OutOfMemory;
    sendAll(sp.ctl, req, deadline) catch |e| {
        diagSet(l.diag, "isolation ({s}): {s}", .{ h.label, switch (e) {
            error.Timeout => "the helper did not take the request within the extension's timeout",
            error.Closed => "the helper closed its control socket before the request",
        } });
        return error.SetupFailed;
    };
    var buf: [max_line]u8 = undefined;
    const line = readLine(sp.ctl, &buf, deadline) catch |e| {
        diagSet(l.diag, "isolation ({s}): {s}", .{ h.label, switch (e) {
            error.Timeout => "no isolation_result from the helper within the extension's timeout",
            error.TooLong => "the helper's reply is over 64 KiB",
            error.Closed => "the helper exited before replying",
        } });
        return error.SetupFailed;
    };
    const msg = std.json.parseFromSliceLeaky(ResultMsg, arena, line, .{ .ignore_unknown_fields = true }) catch {
        diagSet(l.diag, "isolation ({s}): the helper's reply is not valid JSON", .{h.label});
        return error.SetupFailed;
    };
    if (msg.pelican != 1 or !std.mem.eql(u8, msg.type, "isolation_result")) {
        diagSet(l.diag, "isolation ({s}): expected an isolation_result (pelican 1) from the helper", .{h.label});
        return error.SetupFailed;
    }
    if (msg.ok != true) {
        diagSet(l.diag, "isolation ({s}): the helper refused: {s}", .{ h.label, if (msg.@"error".len > 0) msg.@"error" else "no reason given" });
        return error.SetupFailed;
    }
    // The contract, checked by the core on every process the helper has
    // (frozen, so none can fork or change namespaces meanwhile).
    var why: [256]u8 = undefined;
    if (verifyFrozen(p, sp.pid, l.expect, deadline + 1000, &why)) |reason| {
        diagSet(l.diag, "isolation ({s}): {s}; refused", .{ h.label, reason });
        return error.SetupFailed;
    }
    const go_deadline = nowMs() + h.timeout_ms;
    sendAll(sp.ctl, "{\"pelican\":1,\"type\":\"go\"}\n", go_deadline) catch {
        diagSet(l.diag, "isolation ({s}): the helper exited before go", .{h.label});
        return error.SetupFailed;
    };
    for (l.env) |kv| {
        if (std.mem.indexOfScalar(u8, kv, 0) != null) continue;
        (blk: {
            sendAll(sp.ctl, kv, go_deadline) catch |e| break :blk e;
            sendAll(sp.ctl, "\x00", go_deadline) catch |e| break :blk e;
        }) catch {
            diagSet(l.diag, "isolation ({s}): the helper did not take the workload env after go within the extension's timeout", .{h.label});
            return error.SetupFailed;
        };
    }
    // EOF ends the env; the helper's fd 3, if it leaks into the workload,
    // is dead both ways.
    _ = linux.shutdown(sp.ctl, linux.SHUT.RDWR);
    sys.close(sp.ctl);
    sp.ctl = -1;
    return .{
        .pid = sp.pid,
        .pidfd = sp.pidfd,
        .stdin = sp.parent[0],
        .stdout = sp.parent[1],
        .stderr = sp.parent[2],
        .rung = .limits_only,
        .ns_flags = 0,
    };
}

/// The request (no env: that follows go). One JSON line.
pub fn encodeRequest(arena: std.mem.Allocator, op: Op, l: Launch) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    const w = &aw.writer;
    try w.print("{{\"pelican\":1,\"type\":\"isolation\",\"op\":\"{s}\",\"instance\":", .{@tagName(op)});
    try std.json.Stringify.encodeJsonString(l.instance, .{}, w);
    try w.writeAll(",\"workspace\":");
    try std.json.Stringify.encodeJsonString(l.workspace, .{}, w);
    try w.writeAll(",\"cwd\":");
    try std.json.Stringify.encodeJsonString(l.cwd, .{}, w);
    try w.writeAll(",\"argv\":[");
    for (l.argv, 0..) |s, i| {
        if (i > 0) try w.writeByte(',');
        try std.json.Stringify.encodeJsonString(s, .{}, w);
    }
    try w.print("],\"caps\":{{\"own_userns\":{},\"own_pidns\":{},\"own_mountns\":{},\"own_netns\":{}}}}}\n", .{ l.expect.own_userns, l.expect.own_pidns, l.expect.own_mountns, l.expect.own_netns or l.own_netns });
    return aw.written();
}

// ------------------------------------------------------------ verification

const PidSet = struct {
    buf: [max_verify]linux.pid_t = undefined,
    n: usize = 0,
    over: bool = false,
    err: bool = false,

    fn add(s: *PidSet, line: []const u8) void {
        const p = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
        if (s.n == s.buf.len) {
            s.over = true;
            return;
        }
        s.buf[s.n] = p;
        s.n += 1;
    }
};

/// Every pid in `dfd`'s cgroup.procs and its descendants' (depth-bounded).
fn collect(dfd: fd_t, set: *PidSet, depth: u8) void {
    const L = struct {
        fn each(s: *PidSet, line: []const u8) void {
            s.add(line);
        }
    };
    cgfs.eachLine(dfd, "cgroup.procs", set, L.each) catch {
        set.err = true;
        return;
    };
    const C = struct {
        d: fd_t,
        s: *PidSet,
        depth: u8,
        fn each(c: @This(), child: []const u8) cgfs.Error!void {
            if (c.depth >= 8) {
                c.s.over = true;
                return;
            }
            const cfd = cgfs.openDir(c.d, child) catch |e| switch (e) {
                error.NotFound => return,
                else => {
                    c.s.err = true;
                    return;
                },
            };
            defer cgfs.close(cfd);
            collect(cfd, c.s, c.depth + 1);
        }
    };
    cgfs.eachSubdir(dfd, C{ .d = dfd, .s = set, .depth = depth }, C.each) catch {
        set.err = true;
    };
}

fn setFreeze(cg: fd_t, on: bool) bool {
    return sys.writeFileAt(cg, "cgroup.freeze", if (on) "1" else "0") == .SUCCESS;
}

fn waitFrozen(cg: fd_t, deadline: i64) bool {
    while (true) {
        var b: [256]u8 = undefined;
        const t = cgfs.read(cg, "cgroup.events", &b) catch return false;
        if (std.mem.indexOf(u8, t, "frozen 1") != null) return true;
        if (nowMs() >= deadline) return false;
        cgfs.sleepMs(1);
    }
}

/// null = every process in the helper's cgroup holds; else why not (in
/// `why`). Freezes `p.cg`, reads each process's namespaces through a
/// pidfd-pinned /proc dir, thaws.
fn verifyFrozen(p: Plan, leader: linux.pid_t, expect: Caps, deadline: i64, why: []u8) ?[]const u8 {
    const W = struct {
        fn f(b: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
            return std.fmt.bufPrint(b, fmt, args) catch "verification failed";
        }
    };
    if (p.cg < 0) return "the helper has no cgroup";
    if (!setFreeze(p.cg, true)) return "cannot freeze the helper's cgroup";
    defer _ = setFreeze(p.cg, false);
    if (!waitFrozen(p.cg, deadline)) return "the helper's cgroup did not freeze in time";
    var set: PidSet = .{};
    collect(p.cg, &set, 0);
    if (set.err) return "cannot list the helper's cgroup";
    if (set.over) return W.f(why, "the helper's cgroup holds more than {d} processes or nests too deep", .{max_verify});
    if (std.mem.indexOfScalar(linux.pid_t, set.buf[0..set.n], leader) == null) return "the helper is not in the cgroup it was started in";
    const mine = selfNs() orelse return "cannot read the daemon's namespaces";
    for (set.buf[0..set.n]) |pid| {
        if (verifyPid(pid, expect, p.net_ino, mine, why)) |r| return r;
    }
    return null;
}

/// One process against the policy: pinned by pidfd first, its /proc dir
/// opened and read, then a signal 0 through the pidfd proves the dir was
/// that very process (not a reused pid).
fn verifyPid(pid: linux.pid_t, expect: Caps, net_ino: u64, mine: Ns, why: []u8) ?[]const u8 {
    const W = struct {
        fn f(b: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
            return std.fmt.bufPrint(b, fmt, args) catch "verification failed";
        }
    };
    const pr = linux.pidfd_open(pid, 0);
    if (linux.errno(pr) != .SUCCESS) return W.f(why, "process {d} of the helper vanished during the check", .{pid});
    const pfd: fd_t = @intCast(pr);
    defer sys.close(pfd);
    var b: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&b, "/proc/{d}", .{pid}) catch return "bad pid";
    const rc = linux.open(path, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return W.f(why, "process {d} of the helper vanished during the check", .{pid});
    const dfd: fd_t = @intCast(rc);
    defer sys.close(dfd);
    const n = nsOf(dfd);
    if (linux.errno(linux.pidfd_send_signal(pfd, @enumFromInt(0), null, 0)) != .SUCCESS)
        return W.f(why, "process {d} of the helper vanished during the check", .{pid});
    const ns = n orelse return W.f(why, "cannot read the namespaces of process {d}", .{pid});
    const seen = differs(ns, mine);
    inline for (.{ "own_userns", "own_pidns", "own_mountns", "own_netns" }) |f| {
        if (@field(expect, f) and !@field(seen, f))
            return W.f(why, "the helper's caps say {s} but its process {d} does not have it", .{ f, pid });
    }
    if (net_ino != 0 and ns.net != net_ino)
        return W.f(why, "process {d} of the helper is not in the instance's network namespace", .{pid});
    return null;
}

// ------------------------------------------------------------ cgroup and netns

const Leaf = struct {
    fd: fd_t = -1,
    name_len: usize = 0,
    name: [32]u8 = undefined,
    keep: bool = false,

    /// Close; a leaf whose helper failed is killed and removed (best effort:
    /// a later exec's sweep of empty `x-` leaves removes it otherwise).
    fn close(lf: *Leaf, parent: fd_t) void {
        if (lf.fd < 0) return;
        sys.close(lf.fd);
        lf.fd = -1;
        if (lf.keep) return;
        var nb: [33]u8 = undefined;
        const nz = std.fmt.bufPrintZ(&nb, "{s}", .{lf.name[0..lf.name_len]}) catch return;
        var tries: u32 = 0;
        while (tries < 100) : (tries += 1) {
            const r = linux.unlinkat(parent, nz, linux.AT.REMOVEDIR);
            if (linux.errno(r) != .BUSY) return;
            cgfs.sleepMs(2);
        }
    }
};

/// `<parent>/x-iso<seq>`: a fresh leaf for one exec (the `x-` prefix makes
/// the daemon's exec-leaf sweep remove it once empty).
fn makeLeaf(parent: fd_t) ?Leaf {
    var tries: u32 = 0;
    while (tries < 16) : (tries += 1) {
        registry.acquire();
        if (registry.leaf_seq == 0) registry.leaf_seq = @intCast(@max(1, nowMs()));
        const seq = registry.leaf_seq;
        registry.leaf_seq +%= 1;
        registry.lock.unlock();
        var lf: Leaf = .{};
        const name = std.fmt.bufPrint(&lf.name, "x-iso{d}", .{seq}) catch return null;
        lf.name_len = name.len;
        const made = cgfs.mkdirAt(parent, name) catch return null;
        if (!made) continue;
        lf.fd = cgfs.openDir(parent, name) catch {
            cgfs.rmdirAt(parent, name) catch {};
            return null;
        };
        return lf;
    }
    return null;
}

/// A fresh network namespace (only loopback, up) as an fd, made by a
/// short-lived child so the daemon's own threads never change namespace.
fn newNetns() ?fd_t {
    const p = sys.pipe(true) catch return null;
    var args: sys.CloneArgs = .{ .flags = linux.CLONE.NEWNET, .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const r = sys.clone3(&args);
    if (linux.errno(r) != .SUCCESS) {
        sys.close(p[0]);
        sys.close(p[1]);
        return null;
    }
    if (r == 0) {
        _ = sys.loopbackUp();
        _ = linux.write(p[1], "x", 1);
        while (true) _ = linux.pause();
    }
    sys.close(p[1]);
    const pid: linux.pid_t = @intCast(r);
    var one: [1]u8 = undefined;
    const got = sys.readAll(p[0], &one);
    sys.close(p[0]);
    var fd: ?fd_t = null;
    if (got == 1) {
        var b: [40]u8 = undefined;
        if (std.fmt.bufPrintZ(&b, "/proc/{d}/ns/net", .{pid})) |path| {
            const rc = linux.open(path, .{ .CLOEXEC = true }, 0);
            if (linux.errno(rc) == .SUCCESS) fd = @intCast(rc);
        } else |_| {}
    }
    _ = linux.kill(pid, .KILL);
    _ = sys.waitPid(pid) catch {};
    return fd;
}

fn pidfdAlive(pidfd: fd_t) enum { running, exited } {
    var pfd = [_]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    const r = linux.poll(&pfd, 1, 0);
    if (linux.errno(r) != .SUCCESS) return .exited;
    return if (r == 0) .running else .exited;
}

// ------------------------------------------------------------ fd 3 I/O

const ReadErr = error{ Timeout, TooLong, Closed };

/// Wait for `events` on `fd` until `deadline`; false = timed out.
fn waitFd(fd: fd_t, events: i16, deadline: i64) error{ Timeout, Closed }!void {
    while (true) {
        const left = deadline - nowMs();
        if (left <= 0) return error.Timeout;
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const pr = linux.poll(&pfd, 1, @intCast(@min(left, 60_000)));
        if (linux.errno(pr) == .INTR) continue;
        if (linux.errno(pr) != .SUCCESS) return error.Closed;
        if (pr == 0) return error.Timeout;
        return;
    }
}

/// All of `bytes` to the non-blocking socket `fd` by `deadline`.
fn sendAll(fd: fd_t, bytes: []const u8, deadline: i64) error{ Timeout, Closed }!void {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = linux.sendto(fd, bytes.ptr + off, bytes.len - off, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => {},
            .AGAIN => try waitFd(fd, linux.POLL.OUT, deadline),
            else => return error.Closed,
        }
    }
}

/// One '\n'-terminated line from `fd` by `deadline`.
fn readLine(fd: fd_t, buf: []u8, deadline: i64) ReadErr![]const u8 {
    var n: usize = 0;
    while (true) {
        if (std.mem.indexOfScalar(u8, buf[0..n], '\n')) |i| return buf[0..i];
        if (n == buf.len) return error.TooLong;
        try waitFd(fd, linux.POLL.IN, deadline);
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .INTR or linux.errno(r) == .AGAIN) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) return error.Closed;
        n += r;
    }
}

/// The exec status pipe: bytes until EOF, by `deadline`.
fn readStatus(fd: fd_t, buf: []u8, deadline: i64) error{Timeout}!usize {
    var n: usize = 0;
    while (true) {
        waitFd(fd, linux.POLL.IN, deadline) catch |e| switch (e) {
            error.Timeout => return error.Timeout,
            error.Closed => return n,
        };
        if (n == buf.len) return n;
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .INTR or linux.errno(r) == .AGAIN) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) return n;
        n += r;
    }
}

fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), std.time.ns_per_ms);
}

fn diagSet(diag: ?*iso.Diag, comptime fmt: []const u8, args: anytype) void {
    if (diag) |d| d.set(fmt, args);
}

const Spawned = struct {
    pid: linux.pid_t,
    pidfd: fd_t,
    /// Daemon end of the control socket; the helper's end until closed.
    ctl: fd_t,
    ctl_child: fd_t,
    /// Parent ends of `.pipe` stdio.
    parent: [3]?fd_t = .{ null, null, null },

    /// Kill the helper (and its session for a probe) and reap it.
    fn reap(s: *Spawned, session: bool) void {
        if (s.ctl >= 0) sys.close(s.ctl);
        if (s.ctl_child >= 0) sys.close(s.ctl_child);
        // Give a probe that got its shutdown a moment to leave by itself.
        if (session) {
            var pfd = [_]linux.pollfd{.{ .fd = s.pidfd, .events = linux.POLL.IN, .revents = 0 }};
            _ = linux.poll(&pfd, 1, 200);
            // Its session id is its pid, reserved while it is unreaped.
            _ = linux.kill(-s.pid, .KILL);
        }
        _ = linux.pidfd_send_signal(s.pidfd, .KILL, null, 0);
        _ = sys.waitPid(s.pid) catch {};
        sys.close(s.pidfd);
        for (s.parent) |p| if (p) |fd| sys.close(fd);
    }

    /// A refused launch or join: nothing it started may survive. `cg` is
    /// the helper's own cgroup (the instance group at launch, the exec's
    /// leaf at a join), never the rest of the instance.
    fn fail(s: *Spawned, cg: fd_t) void {
        if (cg >= 0) _ = sys.writeFileAt(cg, "cgroup.kill", "1");
        s.reap(false);
    }
};

const steps = [_][]const u8{ "", "fd setup", "rlimit", "setgroups", "setgid", "setuid", "no_new_privs", "seccomp", "chdir", "exec", "setsid", "setns (net)", "capabilities" };

fn stepOf(comptime n: []const u8) u8 {
    inline for (steps, 0..) |s, i| if (comptime std.mem.eql(u8, s, n)) return i;
    @compileError("step " ++ n);
}

fn childFail(st: fd_t, comptime step: []const u8, rc: usize) noreturn {
    const e: u16 = @intCast(@intFromEnum(linux.errno(rc)));
    const msg = [3]u8{ stepOf(step), @truncate(e), @truncate(e >> 8) };
    _ = linux.write(st, &msg, 3);
    linux.exit_group(127);
}

/// Capabilities a privileged (root) helper never keeps: CAP_SYS_ADMIN
/// (setns back into the host's cgroup or net namespace, mounts),
/// CAP_SYS_PTRACE (another process's hands), CAP_SYS_MODULE, CAP_SYS_RAWIO,
/// CAP_BPF.
pub const dropped_caps = [_]u6{ 21, 19, 16, 17, 39 };

/// Drop `dropped_caps` from the bounding set and E/P/I, clear ambient.
/// Raw syscalls only (runs in the forked child).
fn dropPrivCaps() usize {
    for (dropped_caps) |c| {
        const r = linux.prctl(@intFromEnum(linux.PR.CAPBSET_DROP), c, 0, 0, 0);
        if (linux.errno(r) != .SUCCESS) return r;
    }
    const ra = linux.prctl(@intFromEnum(linux.PR.CAP_AMBIENT), linux.PR.CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    if (linux.errno(ra) != .SUCCESS) return ra;
    var hdr: sys.CapHeader = .{};
    var data = [2]sys.CapData{ .{}, .{} };
    const g = linux.syscall2(.capget, @intFromPtr(&hdr), @intFromPtr(&data));
    if (linux.errno(g) != .SUCCESS) return g;
    for (dropped_caps) |c| {
        const m = ~(@as(u32, 1) << @as(u5, @intCast(c % 32)));
        const d = &data[c / 32];
        d.effective &= m;
        d.permitted &= m;
        d.inheritable &= m;
    }
    hdr = .{};
    return linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data));
}

fn zlist(arena: std.mem.Allocator, items: []const []const u8) ![*:null]const ?Z {
    const out = try arena.allocSentinel(?Z, items.len, null);
    for (items, out) |s, *o| o.* = try arena.dupeZ(u8, s);
    return out;
}

/// clone3 the helper. Returns with the exec settled (status pipe EOF) or
/// refused by `deadline`.
fn spawnHelper(arena: std.mem.Allocator, h: *const Helper, op: Op, l: Launch, p: Plan, deadline: i64) Error!Spawned {
    const oom = error.OutOfMemory;
    // argv: the extension command, then the workload argv. A privileged
    // helper (root) gets the workload only in the request. The client's env
    // reaches no helper's own environment: it follows go on fd 3.
    const argv_s = if (h.privileged) h.argv else std.mem.concat(arena, []const u8, &.{ h.argv, l.argv }) catch return oom;
    var env_l: std.ArrayList([]const u8) = .empty;
    var has_path = false;
    for (h.env) |kv| {
        if (std.mem.startsWith(u8, kv, "PATH=")) has_path = true;
        env_l.append(arena, kv) catch return oom;
    }
    if (!has_path) env_l.append(arena, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") catch return oom;
    env_l.append(arena, std.fmt.allocPrint(arena, "PELICAN_ISOLATION_OP={s}", .{@tagName(op)}) catch return oom) catch return oom;
    env_l.append(arena, std.fmt.allocPrint(arena, "PELICAN_EXT_NAME={s}", .{h.name}) catch return oom) catch return oom;
    env_l.append(arena, "PELICAN_PROTOCOL=1") catch return oom;
    const exe_z = arena.dupeZ(u8, h.exe) catch return oom;
    const argv = zlist(arena, argv_s) catch return oom;
    const envp = zlist(arena, env_l.items) catch return oom;
    const cwd_fd = openCwd(arena, l.workspace, l.cwd, h.privileged or op == .probe) catch |e| {
        switch (e) {
            error.DotDot => diagSet(l.diag, "isolation ({s}): cwd '{s}' leaves the workspace (\"..\"); refused", .{ h.label, l.cwd }),
            error.Workspace => diagSet(l.diag, "isolation ({s}): cannot open the instance workspace {s} (a symlink is refused)", .{ h.label, l.workspace }),
            error.Subdir => diagSet(l.diag, "isolation ({s}): cwd '{s}' is not a directory below the workspace (symlinks refused); refused", .{ h.label, l.cwd }),
            error.OutOfMemory => return oom,
        }
        return error.InvalidSpec;
    };
    defer sys.close(cwd_fd);

    // Stdio: child fds and parent ends.
    var child_io: [3]fd_t = .{ -1, -1, -1 };
    var parent_io: [3]?fd_t = .{ null, null, null };
    var owned: [3]bool = .{ false, false, false };
    errdefer for (0..3) |i| {
        if (owned[i]) sys.close(child_io[i]);
        if (parent_io[i]) |fd| sys.close(fd);
    };
    for ([_]Stdio{ l.stdin, l.stdout, l.stderr }, 0..) |s, i| switch (s) {
        .inherit => child_io[i] = @intCast(i),
        .fd => |fd| child_io[i] = fd,
        .devnull => {
            const rc = linux.open("/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
            if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
            child_io[i] = @intCast(rc);
            owned[i] = true;
        },
        .pipe => {
            const pp = sys.pipe(true) catch return error.SystemResources;
            // stdin: the child reads pp[0]; stdout/stderr: it writes pp[1].
            if (i == 0) {
                child_io[i] = pp[0];
                parent_io[i] = pp[1];
            } else {
                child_io[i] = pp[1];
                parent_io[i] = pp[0];
            }
            owned[i] = true;
        },
    };
    const sv = sys.socketPair() catch return error.SystemResources;
    // Until `Spawned` owns them (its reap/fail closes both ends).
    var sv_live = true;
    errdefer if (sv_live) {
        sys.close(sv[0]);
        sys.close(sv[1]);
    };
    const xp = sys.pipe(true) catch return error.SystemResources;
    defer sys.close(xp[0]);

    var rl_buf: [16]linux.rlimit = undefined;
    var rl_res: [16]linux.rlimit_resource = undefined;
    const nrl = @min(l.rlimits.len, rl_buf.len);
    for (l.rlimits[0..nrl], 0..) |r, i| {
        rl_buf[i] = .{ .cur = r.soft, .max = r.hard };
        rl_res[i] = r.resource;
    }
    const drop = l.drop;
    const filter = l.filter;
    const session = op == .probe;
    const priv = h.privileged;
    const netns = p.netns_fd;

    var pidfd: fd_t = -1;
    var args: sys.CloneArgs = .{
        .flags = linux.CLONE.PIDFD,
        .pidfd = @intFromPtr(&pidfd),
        .exit_signal = @intFromEnum(linux.SIG.CHLD),
    };
    if (p.cg >= 0) {
        // Born in its own cgroup with a cgroup namespace rooted there:
        // with nsdelegate nothing inside can migrate out of it.
        args.flags |= linux.CLONE.INTO_CGROUP | linux.CLONE.NEWCGROUP;
        args.cgroup = @intCast(p.cg);
    }
    const r = sys.clone3(&args);
    if (linux.errno(r) != .SUCCESS) {
        sys.close(xp[1]);
        diagSet(l.diag, "isolation ({s}): clone3 into the instance cgroup: {s}", .{ h.label, @tagName(linux.errno(r)) });
        return error.SetupFailed;
    }
    if (r == 0) {
        // Child: raw syscalls only. Lift every fd we place above 10 first so
        // the dup2s cannot clobber each other.
        const st_r = linux.fcntl(xp[1], linux.F.DUPFD_CLOEXEC, 10);
        if (linux.errno(st_r) != .SUCCESS) linux.exit_group(127);
        const st: fd_t = @intCast(st_r);
        var hi: [6]fd_t = .{ -1, -1, -1, -1, -1, -1 };
        const src = [6]fd_t{ child_io[0], child_io[1], child_io[2], sv[1], cwd_fd, netns };
        for (src, 0..) |fd, i| {
            if (fd < 0) continue;
            const d = linux.fcntl(fd, linux.F.DUPFD, 10);
            if (linux.errno(d) != .SUCCESS) childFail(st, "fd setup", d);
            hi[i] = @intCast(d);
        }
        for (hi[0..4], 0..) |fd, i| {
            const d = linux.dup2(fd, @intCast(i));
            if (linux.errno(d) != .SUCCESS) childFail(st, "fd setup", d);
        }
        // Keep the status pipe (cloexec) past close_range at 4, the cwd at
        // 5 and the netns at 6.
        const cloexec: u32 = @bitCast(linux.O{ .CLOEXEC = true });
        const s4 = linux.dup3(st, 4, cloexec);
        if (linux.errno(s4) != .SUCCESS) childFail(st, "fd setup", s4);
        const s5 = linux.dup3(hi[4], 5, cloexec);
        if (linux.errno(s5) != .SUCCESS) childFail(4, "fd setup", s5);
        if (hi[5] >= 0) {
            const s6 = linux.dup3(hi[5], 6, cloexec);
            if (linux.errno(s6) != .SUCCESS) childFail(4, "fd setup", s6);
        }
        _ = linux.close_range(if (hi[5] >= 0) 7 else 6, std.math.maxInt(fd_t), .{ .UNSHARE = false, .CLOEXEC = false });
        sys.resetSignals();
        var empty = std.mem.zeroes(linux.sigset_t);
        _ = linux.sigprocmask(linux.SIG.SETMASK, &empty, null);
        if (session) {
            const ss = linux.setsid();
            if (linux.errno(ss) != .SUCCESS) childFail(4, "setsid", ss);
        }
        _ = linux.setrlimit(.CORE, &.{ .cur = 0, .max = 0 });
        for (rl_buf[0..nrl], rl_res[0..nrl]) |*v, res| {
            const lr = linux.setrlimit(res, v);
            if (linux.errno(lr) != .SUCCESS) childFail(4, "rlimit", lr);
        }
        // The core's network namespace, before anything of the helper runs.
        if (hi[5] >= 0) {
            const sn = linux.setns(6, linux.CLONE.NEWNET);
            if (linux.errno(sn) != .SUCCESS) childFail(4, "setns (net)", sn);
            _ = linux.close(6);
        }
        // The cwd the core resolved (beneath the workspace, no symlinks;
        // "/" for a privileged helper).
        const cd = linux.fchdir(5);
        if (linux.errno(cd) != .SUCCESS) childFail(4, "chdir", cd);
        _ = linux.close(5);
        if (drop) |d| {
            if (linux.geteuid() == 0) {
                const none = [_]linux.gid_t{};
                const g = linux.setgroups(0, &none);
                if (linux.errno(g) != .SUCCESS) childFail(4, "setgroups", g);
                const gi = linux.setresgid(d.gid, d.gid, d.gid);
                if (linux.errno(gi) != .SUCCESS) childFail(4, "setgid", gi);
                const ui = linux.setresuid(d.uid, d.uid, d.uid);
                if (linux.errno(ui) != .SUCCESS) childFail(4, "setuid", ui);
            }
        } else if (priv and linux.geteuid() == 0) {
            const dc = dropPrivCaps();
            if (linux.errno(dc) != .SUCCESS) childFail(4, "capabilities", dc);
        }
        const nn = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        if (linux.errno(nn) != .SUCCESS) childFail(4, "no_new_privs", nn);
        const sc = seccomp.install(filter);
        if (sc != .SUCCESS) childFail(4, "seccomp", @bitCast(-@as(isize, @intFromEnum(sc))));
        const ex = linux.execve(exe_z, argv, envp);
        childFail(4, "exec", ex);
    }
    sys.close(xp[1]);
    for (0..3) |i| if (owned[i]) {
        sys.close(child_io[i]);
        owned[i] = false;
    };
    var sp: Spawned = .{ .pid = @intCast(r), .pidfd = pidfd, .ctl = sv[0], .ctl_child = sv[1], .parent = parent_io };
    parent_io = .{ null, null, null };
    sv_live = false;
    // The daemon's end never blocks: every exchange is under the deadline.
    const fl = linux.fcntl(sp.ctl, linux.F.GETFL, 0);
    if (linux.errno(fl) == .SUCCESS) _ = linux.fcntl(sp.ctl, linux.F.SETFL, fl | @as(usize, @as(u32, @bitCast(linux.O{ .NONBLOCK = true }))));
    // Exec status: EOF = exec'd; 3 bytes = a setup step failed.
    var msg: [3]u8 = undefined;
    const n = readStatus(xp[0], &msg, deadline) catch {
        diagSet(l.diag, "isolation ({s}): the helper did not exec within the extension's timeout", .{h.label});
        sp.fail(p.cg);
        return error.SetupFailed;
    };
    if (n == 3) {
        const step = if (msg[0] < steps.len) steps[msg[0]] else "?";
        const e: u16 = @as(u16, msg[1]) | (@as(u16, msg[2]) << 8);
        diagSet(l.diag, "isolation ({s}): helper setup failed at {s}: {s}", .{ h.label, step, @tagName(@as(linux.E, @enumFromInt(e))) });
        sp.fail(p.cg);
        return error.SetupFailed;
    }
    return sp;
}

test "relCwd: below the workspace only, never through .." {
    try std.testing.expectEqualStrings("", try relCwd("/d/ws", "/workspace"));
    try std.testing.expectEqualStrings("", try relCwd("/d/ws", ""));
    try std.testing.expectEqualStrings("sub/x", try relCwd("/d/ws", "/workspace/sub/x/"));
    try std.testing.expectEqualStrings("x", try relCwd("/d/ws", "/d/ws/x"));
    try std.testing.expectEqualStrings("", try relCwd("/d/ws", "/etc"));
    try std.testing.expectEqualStrings("", try relCwd("/d/ws", "/d/wsx"));
    try std.testing.expectError(error.InvalidSpec, relCwd("/d/ws", "/workspace/../../etc"));
    try std.testing.expectError(error.InvalidSpec, relCwd("/d/ws", "/d/ws/a/../.."));
}

test "meet keeps only claims the core saw" {
    const d: Caps = .{ .own_netns = true, .own_mountns = true };
    const s: Caps = .{ .own_netns = false, .own_mountns = true, .own_pidns = true };
    const m = meet(d, s);
    try std.testing.expect(!m.own_netns and m.own_mountns and !m.own_pidns);
}

test "request is one JSON line with the workload" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    const s = try encodeRequest(a, .launch, .{ .instance = "i\"1", .argv = &.{ "sh", "-c", "echo hi" }, .env = &.{"A=b"}, .workspace = "/w", .cwd = "/w", .cgroup_fd = 3, .filter = .no_sockets });
    try std.testing.expect(std.mem.endsWith(u8, s, "\n"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, s, "\n"));
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, s[0 .. s.len - 1], .{});
    try std.testing.expectEqualStrings("i\"1", v.object.get("instance").?.string);
    try std.testing.expectEqualStrings("echo hi", v.object.get("argv").?.array.items[2].string);
    // The client's env never travels before go.
    try std.testing.expect(v.object.get("env") == null);
    try std.testing.expect(std.mem.indexOf(u8, s, "A=b") == null);
}

test "openCwd: the workspace or a real subdir below it; symlinks and .. refused; privileged gets /" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var b: [64]u8 = undefined;
    const d = try std.fmt.bufPrintZ(&b, "/tmp/pelican-p6isor1-cwd-{d}", .{linux.getpid()});
    const dir = try a.dupe(u8, d);
    const ws = try std.fs.path.join(a, &.{ dir, "ws" });
    _ = linux.mkdir(d, 0o755);
    _ = linux.mkdir(try a.dupeZ(u8, ws), 0o755);
    _ = linux.mkdir(try a.dupeZ(u8, try std.fs.path.join(a, &.{ ws, "sub" })), 0o755);
    _ = linux.symlink("/etc", try a.dupeZ(u8, try std.fs.path.join(a, &.{ ws, "esc" })));
    _ = linux.symlink(try a.dupeZ(u8, ws), try a.dupeZ(u8, try std.fs.path.join(a, &.{ dir, "wslink" })));
    defer {
        _ = linux.unlink(a.dupeZ(u8, std.fs.path.join(a, &.{ dir, "wslink" }) catch "") catch "");
        _ = linux.unlink(a.dupeZ(u8, std.fs.path.join(a, &.{ ws, "esc" }) catch "") catch "");
        _ = linux.rmdir(a.dupeZ(u8, std.fs.path.join(a, &.{ ws, "sub" }) catch "") catch "");
        _ = linux.rmdir(a.dupeZ(u8, ws) catch "");
        _ = linux.rmdir(d);
    }
    const sub = try openCwd(a, ws, "/workspace/sub", false);
    var pb: [64]u8 = undefined;
    const lp = try std.fmt.bufPrintZ(&pb, "/proc/self/fd/{d}", .{sub});
    var out: [256]u8 = undefined;
    const n = linux.readlink(lp, &out, out.len);
    sys.close(sub);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n], "/ws/sub"));
    try std.testing.expectError(error.Subdir, openCwd(a, ws, "/workspace/esc", false));
    try std.testing.expectError(error.Subdir, openCwd(a, ws, "/workspace/missing", false));
    try std.testing.expectError(error.DotDot, openCwd(a, ws, "/workspace/../..", false));
    try std.testing.expectError(error.Workspace, openCwd(a, try std.fs.path.join(a, &.{ dir, "wslink" }), "", false));
    const root = try openCwd(a, ws, "/workspace/esc", true);
    const lr = try std.fmt.bufPrintZ(&pb, "/proc/self/fd/{d}", .{root});
    const n2 = linux.readlink(lr, &out, out.len);
    sys.close(root);
    try std.testing.expectEqualStrings("/", out[0..n2]);
}

/// Root-only fixture: a test cgroup with an instance group, a helper
/// script and a workspace. Skips when not root or no writable cgroupfs.
const Fix = struct {
    a: std.mem.Allocator,
    dir: []const u8,
    top: [:0]const u8,
    inst_fd: fd_t,
    exe: []const u8,

    const helper_body =
        \\#!/bin/sh
        \\D="$T_DIR"
        \\env > "$D/pre.$PELICAN_ISOLATION_OP"
        \\IFS= read -r req <&3
        \\if [ -e "$D/refuse" ] && [ "$PELICAN_ISOLATION_OP" = join ]; then
        \\  printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":false,"error":"no"}' >&3; exit 1
        \\fi
        \\case "$T_MODE" in
        \\forknet) unshare -n sh -c ": > $D/inner; exec sleep 30" &
        \\  while [ ! -e "$D/inner" ]; do sleep 0.05; done ;;
        \\esac
        \\printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":true}' >&3
        \\IFS= read -r go <&3
        \\cat <&3 > "$D/envblock.$PELICAN_ISOLATION_OP"
        \\exec "$@"
        \\
    ;

    fn init(a: std.mem.Allocator, tag_: []const u8) !Fix {
        if (linux.geteuid() != 0) return error.SkipZigTest;
        if (linux.access("/bin/sh", 1) != 0) return error.SkipZigTest;
        const top = try std.fmt.allocPrintSentinel(a, "/sys/fs/cgroup/pelican-test-p6-iso-r1-{s}-{d}", .{ tag_, linux.getpid() }, 0);
        if (linux.errno(linux.mkdir(top, 0o755)) != .SUCCESS) return error.SkipZigTest;
        _ = sys.writeAll(blk: {
            const rc = linux.open(try std.fmt.allocPrintSentinel(a, "{s}/memory.max", .{top}, 0), .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
            break :blk if (linux.errno(rc) == .SUCCESS) @as(fd_t, @intCast(rc)) else -1;
        }, "268435456");
        const inst = try std.fmt.allocPrintSentinel(a, "{s}/i", .{top}, 0);
        _ = linux.mkdir(inst, 0o755);
        const ifd = linux.open(inst, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(ifd) != .SUCCESS) return error.SkipZigTest;
        const dir = try std.fmt.allocPrint(a, "/tmp/pelican-p6isor1-{s}-{d}", .{ tag_, linux.getpid() });
        _ = linux.mkdir(try a.dupeZ(u8, dir), 0o755);
        _ = linux.mkdir(try a.dupeZ(u8, try std.fs.path.join(a, &.{ dir, "ws" })), 0o755);
        _ = linux.mkdir(try a.dupeZ(u8, try std.fs.path.join(a, &.{ dir, "ws", "sub" })), 0o755);
        return .{ .a = a, .dir = dir, .top = top, .inst_fd = @intCast(ifd), .exe = try writeHelper(a, dir, helper_body) };
    }

    fn ws(f: Fix) []const u8 {
        return std.fs.path.join(f.a, &.{ f.dir, "ws" }) catch "";
    }

    fn read(f: Fix, name: []const u8) []const u8 {
        const p = std.fs.path.join(f.a, &.{ f.dir, name }) catch return "";
        const rc = linux.open(f.a.dupeZ(u8, p) catch return "", .{ .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return "";
        defer sys.close(@intCast(rc));
        const buf = f.a.alloc(u8, 64 * 1024) catch return "";
        return buf[0..sys.readAll(@intCast(rc), buf)];
    }

    fn touch(f: Fix, name: []const u8) void {
        const p = std.fs.path.join(f.a, &.{ f.dir, name }) catch return;
        const rc = linux.open(f.a.dupeZ(u8, p) catch return, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o644);
        if (linux.errno(rc) == .SUCCESS) sys.close(@intCast(rc));
    }

    /// Pids anywhere below the instance group.
    fn procs(f: Fix) usize {
        var set: PidSet = .{};
        collect(f.inst_fd, &set, 0);
        return set.n;
    }

    fn deinit(f: *Fix) void {
        _ = sys.writeFileAt(f.inst_fd, "cgroup.kill", "1");
        var tries: u32 = 0;
        while (f.procs() > 0 and tries < 200) : (tries += 1) cgfs.sleepMs(5);
        // Leaves first, then the instance group and the top.
        const C = struct {
            d: fd_t,
            fn each(c: @This(), child: []const u8) cgfs.Error!void {
                cgfs.rmdirAt(c.d, child) catch {};
            }
        };
        cgfs.eachSubdir(f.inst_fd, C{ .d = f.inst_fd }, C.each) catch {};
        sys.close(f.inst_fd);
        _ = linux.rmdir(f.a.dupeZ(u8, std.fmt.allocPrint(f.a, "{s}/i", .{f.top}) catch "") catch "");
        _ = linux.rmdir(f.top);
        var argv = [_:null]?Z{ "/bin/rm", "-rf", f.a.dupeZ(u8, f.dir) catch "", null };
        const pid = linux.fork();
        if (pid == 0) {
            _ = linux.execve("/bin/rm", &argv, &[_:null]?Z{null});
            linux.exit_group(127);
        }
        _ = sys.waitPid(@intCast(pid)) catch {};
    }
};

test "launch (root): env only after go, cwd beneath the workspace, cgroupns rooted at the instance, leaked fd 3 is dead" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "env");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{tdir}, .timeout_ms = 5000 };
    const script = try std.fmt.allocPrint(a, "pwd > {0s}/pwd; cat /proc/self/cgroup > {0s}/cg; (echo x >&3) 2>/dev/null; echo $? > {0s}/fd3w", .{f.dir});
    var diag: iso.Diag = .{};
    const c = launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sh", "-c", script }, .env = &.{ "SECRET_P6=xyz", "B=2" }, .workspace = f.ws(), .cwd = "/workspace/sub", .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    _ = sys.waitPid(c.pid) catch {};
    release(c);
    try std.testing.expect(std.mem.indexOf(u8, f.read("pre.launch"), "SECRET_P6") == null);
    try std.testing.expectEqualStrings("SECRET_P6=xyz\x00B=2\x00", f.read("envblock.launch"));
    try std.testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, f.read("pwd"), "\n"), "/ws/sub"));
    try std.testing.expectEqualStrings("0::/\n", f.read("cg"));
    try std.testing.expect(!std.mem.eql(u8, std.mem.trimEnd(u8, f.read("fd3w"), "\n"), "0"));
    try std.testing.expectEqual(@as(usize, 0), liveCount());
}

test "launch (root): every process is checked, not just the leader; refusal leaves nothing" {
    if (linux.access("/usr/bin/unshare", 1) != 0) return error.SkipZigTest;
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "all");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{ tdir, "T_MODE=forknet" }, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .own_netns = true, .filter = .with_unix, .diag = &diag }));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "not in the instance's network namespace") != null);
    var tries: u32 = 0;
    while (f.procs() > 0 and tries < 200) : (tries += 1) cgfs.sleepMs(5);
    try std.testing.expectEqual(@as(usize, 0), f.procs());
    try std.testing.expectEqual(@as(usize, 0), liveCount());
}

test "join (root): a refused join kills its own leaf only, never the instance; joins share the instance netns" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "join");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{tdir}, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    const c = launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .own_netns = true, .filter = .with_unix, .diag = &diag }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    defer {
        _ = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
        _ = sys.waitPid(c.pid) catch {};
        release(c);
    }
    // A good join (no leaf given: one is made) lands in the instance netns.
    const script = try std.fmt.allocPrint(a, "readlink /proc/self/ns/net > {0s}/joinnet; readlink /proc/{1d}/ns/net > {0s}/instnet", .{ f.dir, c.pid });
    const j = join(a, c, .{ .argv = &.{ "/bin/sh", "-c", script }, .stdin = .devnull, .stdout = .devnull, .stderr = .devnull, .diag = &diag }) catch |e| {
        std.debug.print("join: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    _ = sys.waitPid(j.pid) catch {};
    release(j);
    try std.testing.expect(f.read("joinnet").len > 0);
    try std.testing.expectEqualStrings(f.read("instnet"), f.read("joinnet"));
    // A refused one: the instance's process survives.
    f.touch("refuse");
    try std.testing.expectError(error.SetupFailed, join(a, c, .{ .argv = &.{"/bin/true"}, .diag = &diag }));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "the helper refused") != null);
    try std.testing.expect(pidfdAlive(c.pidfd) == .running);
}

test "launch (root): the handshake is bounded by one deadline even when the helper never reads" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "dl");
    defer f.deinit();
    const exe = try writeHelper(a, f.dir, "#!/bin/sh\nexec sleep 30\n");
    // Privileged: the 1 MiB workload goes only through the request.
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = exe, .argv = &.{exe}, .timeout_ms = 300, .privileged = true };
    const big = try a.alloc(u8, 1 << 20);
    @memset(big, 'x');
    var diag: iso.Diag = .{};
    const t0 = nowMs();
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{big}, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expect(nowMs() - t0 < 3000);
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "did not take the request") != null);
}

test "launch (root): a privileged helper has no CAP_SYS_ADMIN and cannot migrate out of its cgroup" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "priv");
    defer f.deinit();
    const body = try std.fmt.allocPrint(a,
        \\#!/bin/sh
        \\grep CapBnd /proc/self/status > {0s}/capbnd
        \\pwd > {0s}/privpwd
        \\if (echo $$ > {1s}/cgroup.procs) 2>/dev/null; then echo moved > {0s}/mig; else echo refused > {0s}/mig; fi
        \\IFS= read -r req <&3
        \\printf '%s\n' '{{"pelican":1,"type":"isolation_result","ok":true}}' >&3
        \\IFS= read -r go <&3
        \\exec 3>&-
        \\exit 0
        \\
    , .{ f.dir, f.top });
    const exe = try writeHelper(a, f.dir, body);
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = exe, .argv = &.{exe}, .timeout_ms = 5000, .privileged = true };
    var diag: iso.Diag = .{};
    const c = launch(a, &h, .{ .instance = "i", .argv = &.{"/bin/true"}, .workspace = f.ws(), .cwd = "/workspace/sub", .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    _ = sys.waitPid(c.pid) catch {};
    release(c);
    const cb = std.mem.trim(u8, f.read("capbnd")["CapBnd:".len..], " \t\n");
    const mask = try std.fmt.parseInt(u64, cb, 16);
    try std.testing.expect(mask & (1 << 21) == 0); // CAP_SYS_ADMIN
    try std.testing.expect(mask & (1 << 19) == 0); // CAP_SYS_PTRACE
    try std.testing.expect(mask & (1 << 12) != 0); // CAP_NET_ADMIN kept
    try std.testing.expectEqualStrings("refused\n", f.read("mig"));
    try std.testing.expectEqualStrings("/\n", f.read("privpwd"));
}

fn writeHelper(a: std.mem.Allocator, dir: []const u8, body: []const u8) ![]const u8 {
    const p = try std.fs.path.join(a, &.{ dir, "helper" });
    const pz = try a.dupeZ(u8, p);
    const rc = linux.open(pz, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o755);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    _ = sys.writeAll(@intCast(rc), body);
    sys.close(@intCast(rc));
    return p;
}

fn tmpDir(a: std.mem.Allocator) ![]const u8 {
    var b: [64]u8 = undefined;
    const d = try std.fmt.bufPrintZ(&b, "/tmp/pelican-p6iso-{d}", .{linux.getpid()});
    _ = linux.mkdir(d, 0o755);
    return a.dupe(u8, d);
}

test "probe: a real helper's claimed netns that it does not have is not verified" {
    if (linux.access("/bin/sh", 1) != 0) return error.SkipZigTest;
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    const dir = try tmpDir(a);
    const exe = try writeHelper(a, dir,
        \\#!/bin/sh
        \\read -r hello <&3
        \\printf '%s\n' '{"pelican":1,"type":"hello","name":"t","version":"0","capabilities":["isolation"],"isolation":{"own_netns":true,"own_pidns":false}}' >&3
        \\read -r bye <&3
        \\
    );
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = exe, .argv = &.{exe}, .timeout_ms = 3000 };
    const pr = probe(a, &h, null);
    try std.testing.expectEqualStrings("", pr.err);
    try std.testing.expect(pr.declared.own_netns);
    try std.testing.expect(!pr.verified.own_netns);
    // No capability "isolation": refused.
    _ = try writeHelper(a, dir,
        \\#!/bin/sh
        \\read -r hello <&3
        \\printf '%s\n' '{"pelican":1,"type":"hello","name":"t","version":"0","capabilities":[]}' >&3
        \\
    );
    const pr2 = probe(a, &h, null);
    try std.testing.expect(std.mem.indexOf(u8, pr2.err, "isolation") != null);
    // Silent helper: bounded by the timeout.
    _ = try writeHelper(a, dir, "#!/bin/sh\nsleep 5\n");
    const h3: Helper = .{ .label = "extension:t", .name = "t", .exe = exe, .argv = &.{exe}, .timeout_ms = 200 };
    const pr3 = probe(a, &h3, null);
    try std.testing.expect(std.mem.indexOf(u8, pr3.err, "timeout") != null);
    _ = linux.unlink(try a.dupeZ(u8, exe));
    _ = linux.rmdir(try a.dupeZ(u8, dir));
}
