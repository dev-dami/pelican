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
//!   - it has no network namespace of its own from the core: the no-socket
//!     (or no-unix) seccomp filter applies from its first instruction;
//!     `security.unix_sockets` is refused on extension backends (the mount
//!     boundary cannot be verified before the helper runs);
//!   - stdio is the process's stdio; fd 3 is a control socket;
//!   - rlimits, RLIMIT_CORE=0, uid/gid drop to the instance's sandbox ids
//!     (owners of nothing in cgroupfs), so the helper holds no capability;
//!     no_new_privs and the seccomp filter the core selected. There is no
//!     privileged mode (removed in v0.6);
//!   - argv = the extension command followed by the workload argv; env =
//!     the extension's env + PELICAN_ISOLATION_OP / PELICAN_EXT_NAME /
//!     PELICAN_PROTOCOL, never the client's; cwd = the workspace
//!     (O_PATH|O_NOFOLLOW, the client's subdir resolved with openat2
//!     RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS).
//! Protocol on fd 3 (docs/EXTENSIONS.md "Capability isolation"), all of it
//! (exec status, request, reply) under one deadline, the extension's
//! timeout, on a non-blocking socket:
//!   daemon -> {"pelican":1,"type":"isolation","op":"launch"|"join",...}
//!   helper -> {"pelican":1,"type":"isolation_result","ok":true}
//!   daemon freezes the helper's cgroup, checks every process in it and
//!     every thread of each (each process pinned by pidfd, its /proc dir
//!     confirmed by a signal 0 after the reads): the namespaces the
//!     verified caps promise, and every thread in its process's namespaces.
//!     The check is a snapshot taken while frozen; later forks inherit the
//!     verified namespaces, and the seccomp filter plus the lack of any
//!     capability keep a process from joining host namespaces. The daemon
//!     thaws it (a failed thaw kills the leaf and refuses), then sends
//!     {"pelican":1,"type":"go"}\n followed by the workload env as
//!     NUL-terminated KEY=VALUE entries (at most 1 MiB and 4096 entries),
//!     and shuts its write end down (EOF ends the env; a leaked fd 3 is
//!     dead). The helper replies {"type":"env_ok"}\n within the deadline,
//!     else the launch is refused and the leaf killed, then closes fd 3 and
//!     runs the workload; its exit status is the process's.
//! Probe (daemon start): op "probe", the helper answers a protocol v1
//! `hello` with `"capabilities":["isolation"]` and an `isolation` object of
//! claimed caps; each claim is kept only if the probe process's namespace
//! inode really differs from the daemon's.
const std = @import("std");
const builtin = @import("builtin");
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
/// Most threads verified across the helper cgroup's processes.
pub const max_threads: usize = 4096;
/// The workload env sent after go: at most this many bytes (each KEY=VALUE
/// plus its NUL) and entries, in all.
pub const max_env_bytes: usize = 1 << 20;
pub const max_env_entries: usize = 4096;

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
    /// Root daemon: the instance's sandbox ids (required as root: a helper
    /// never runs as root).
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
    var c = run(arena, h, .launch, l, .{ .cg = l.cgroup_fd }) catch |err| {
        sys.close(e.cgroup_fd);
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
/// cgroup, under the instance's policy.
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
        .drop = if (e.drop) |d| .{ .uid = d.uid, .gid = d.gid } else null,
        .filter = e.filter,
        .rlimits = x.rlimits orelse &.{},
        .expect = e.expect,
        .stdin = x.stdin,
        .stdout = x.stdout,
        .stderr = x.stderr,
        .diag = x.diag,
    }, .{ .cg = leaf });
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
/// for the probe (`fixed`), else the workspace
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

const AckMsg = struct {
    pelican: i64 = 1,
    type: []const u8 = "",
    /// -1 = absent (refused: the ack must count what it read).
    bytes: i64 = -1,
    entries: i64 = -1,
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
const Ns = struct { user: u64, mnt: u64, net: u64, pid: u64, pid_children: u64, ipc: u64, uts: u64, cgroup: u64 };

fn nsOf(dfd: fd_t) ?Ns {
    return .{
        .user = inoAt(dfd, "ns/user") orelse return null,
        .mnt = inoAt(dfd, "ns/mnt") orelse return null,
        .net = inoAt(dfd, "ns/net") orelse return null,
        .pid = inoAt(dfd, "ns/pid") orelse return null,
        // Absent until the pid ns of a dying process is gone: same as pid.
        .pid_children = inoAt(dfd, "ns/pid_for_children") orelse inoAt(dfd, "ns/pid") orelse return null,
        .ipc = inoAt(dfd, "ns/ipc") orelse return null,
        .uts = inoAt(dfd, "ns/uts") orelse return null,
        .cgroup = inoAt(dfd, "ns/cgroup") orelse return null,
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

// ------------------------------------------------------------ one helper

fn run(arena: std.mem.Allocator, h: *const Helper, op: Op, l: Launch, p: Plan) Error!Child {
    // The workload env is bounded before anything starts (it is sent after
    // go, so an oversized one would otherwise stall a verified helper).
    var env_bytes: usize = 0;
    var env_n: usize = 0;
    for (l.env) |kv| {
        if (std.mem.indexOfScalar(u8, kv, 0) != null) continue;
        env_n += 1;
        env_bytes += kv.len + 1;
    }
    if (env_n > max_env_entries or env_bytes > max_env_bytes) {
        diagSet(l.diag, "isolation ({s}): the workload env is {d} entries / {d} bytes; the most an extension backend takes is {d} entries / {d} bytes; refused", .{ h.label, env_n, env_bytes, max_env_entries, max_env_bytes });
        return error.InvalidSpec;
    }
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
    if (verifyFrozen(p, sp.pid, l.expect, deadline, &why)) |reason| {
        diagSet(l.diag, "isolation ({s}): {s}; refused", .{ h.label, reason });
        return error.SetupFailed;
    }
    const go_deadline = nowMs() + h.timeout_ms;
    sendAll(sp.ctl, "{\"pelican\":1,\"type\":\"go\"}\n", go_deadline) catch {
        diagSet(l.diag, "isolation ({s}): the helper exited before go", .{h.label});
        return error.SetupFailed;
    };
    // The helper has nothing to say before it has read the env: anything
    // already readable on fd 3 is an ack (or worse) queued ahead of time.
    if (fdReadable(sp.ctl)) {
        diagSet(l.diag, "isolation ({s}): the helper spoke before the env was sent (an env_ok queued ahead of the env is not an acknowledgement); refused", .{h.label});
        return error.SetupFailed;
    }
    var sent_bytes: i64 = 0;
    var sent_entries: i64 = 0;
    for (l.env) |kv| {
        if (std.mem.indexOfScalar(u8, kv, 0) != null) continue;
        sent_bytes += @intCast(kv.len + 1);
        sent_entries += 1;
        (blk: {
            sendAll(sp.ctl, kv, go_deadline) catch |e| break :blk e;
            sendAll(sp.ctl, "\x00", go_deadline) catch |e| break :blk e;
        }) catch {
            diagSet(l.diag, "isolation ({s}): the helper did not take the workload env after go within the extension's timeout", .{h.label});
            return error.SetupFailed;
        };
    }
    // EOF ends the env. The helper must then ack it (it has read all of it
    // and is about to run the workload) within the deadline; no ack, no
    // launch (the leaf is killed).
    _ = linux.shutdown(sp.ctl, linux.SHUT.WR);
    const ack_line = readLine(sp.ctl, &buf, go_deadline) catch |e| {
        diagSet(l.diag, "isolation ({s}): {s}", .{ h.label, switch (e) {
            error.Timeout => "no env_ok from the helper within the extension's timeout after the workload env",
            error.TooLong => "the helper's env_ok is over 64 KiB",
            error.Closed => "the helper closed its control socket without acknowledging the workload env (env_ok)",
        } });
        return error.SetupFailed;
    };
    const ack = std.json.parseFromSliceLeaky(AckMsg, arena, ack_line, .{ .ignore_unknown_fields = true }) catch {
        diagSet(l.diag, "isolation ({s}): the helper's env acknowledgement is not valid JSON", .{h.label});
        return error.SetupFailed;
    };
    if (ack.pelican != 1 or !std.mem.eql(u8, ack.type, "env_ok")) {
        diagSet(l.diag, "isolation ({s}): expected {{\"type\":\"env_ok\",\"bytes\":N,\"entries\":M}} from the helper after the workload env", .{h.label});
        return error.SetupFailed;
    }
    if (ack.bytes != sent_bytes or ack.entries != sent_entries) {
        diagSet(l.diag, "isolation ({s}): the helper's env_ok counts {d} bytes / {d} entries but the daemon sent {d} bytes / {d} entries (env_ok); refused", .{ h.label, ack.bytes, ack.entries, sent_bytes, sent_entries });
        return error.SetupFailed;
    }
    // The helper's fd 3, if it leaks into the workload, is dead both ways.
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
    try w.print("],\"caps\":{{\"own_userns\":{},\"own_pidns\":{},\"own_mountns\":{},\"own_netns\":{}}}}}\n", .{ l.expect.own_userns, l.expect.own_pidns, l.expect.own_mountns, l.expect.own_netns });
    return aw.written();
}

// ------------------------------------------------------------ verification

const PidSet = struct {
    buf: [max_verify]linux.pid_t = undefined,
    n: usize = 0,
    over: bool = false,
    err: bool = false,
    /// Monotonic ms after which the enumeration stops (`late`).
    deadline: i64 = std.math.maxInt(i64),
    late: bool = false,

    /// false = stop reading now (the deadline expired: nothing further is
    /// drained from cgroup.procs).
    fn add(s: *PidSet, line: []const u8) bool {
        if (s.late or nowMs() >= s.deadline) {
            s.late = true;
            return false;
        }
        const p = std.fmt.parseInt(linux.pid_t, line, 10) catch return true;
        if (s.n == s.buf.len) {
            s.over = true;
            return true;
        }
        s.buf[s.n] = p;
        s.n += 1;
        return true;
    }
};

/// Every pid in `dfd`'s cgroup.procs and its descendants' (depth-bounded).
fn collect(dfd: fd_t, set: *PidSet, depth: u8) void {
    if (nowMs() >= set.deadline) {
        set.late = true;
        return;
    }
    const L = struct {
        fn each(s: *PidSet, line: []const u8) bool {
            return s.add(line);
        }
    };
    cgfs.eachLine(dfd, "cgroup.procs", set, L.each) catch {
        set.err = true;
        return;
    };
    if (set.late) return;
    const C = struct {
        d: fd_t,
        s: *PidSet,
        depth: u8,
        fn each(c: @This(), child: []const u8) cgfs.Error!void {
            if (c.depth >= 8) {
                c.s.over = true;
                return;
            }
            if (c.s.late or nowMs() >= c.s.deadline) {
                c.s.late = true;
                // Stops the sibling scan (eachSubdir returns on an error).
                return error.InvalidArgument;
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
            if (c.s.late) return error.InvalidArgument;
        }
    };
    cgfs.eachSubdir(dfd, C{ .d = dfd, .s = set, .depth = depth }, C.each) catch {
        if (!set.late) set.err = true;
    };
}

/// Tests only: stall the end of a successful verification.
var test_verify_delay_ms: u32 = 0;

/// Tests only: make the thaw after a check fail.
var test_thaw_fails: bool = false;

fn thaw(cg: fd_t) bool {
    if (builtin.is_test and test_thaw_fails) return false;
    return setFreeze(cg, false);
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

/// null = every process (and thread) in the helper's cgroup holds; else why
/// not (in `why`). Freezes `p.cg`, reads each process's and thread's
/// namespaces through a pidfd-pinned /proc dir, thaws. Everything, the
/// enumeration included, is bounded by `deadline` (the handshake's). The
/// thaw's result is checked: a failed thaw is a refusal (the caller kills
/// the leaf). The result is a snapshot taken while frozen.
fn verifyFrozen(p: Plan, leader: linux.pid_t, expect: Caps, deadline: i64, why: []u8) ?[]const u8 {
    if (p.cg < 0) return "the helper has no cgroup";
    if (!setFreeze(p.cg, true)) {
        _ = setFreeze(p.cg, false);
        return "cannot freeze the helper's cgroup";
    }
    const bad = verifyWhileFrozen(p, leader, expect, deadline, why);
    if (!thaw(p.cg)) return bad orelse "cannot thaw the helper's cgroup after the check";
    return bad;
}

fn verifyWhileFrozen(p: Plan, leader: linux.pid_t, expect: Caps, deadline: i64, why: []u8) ?[]const u8 {
    const expired = "the helper's cgroup could not be checked before the handshake deadline";
    if (!waitFrozen(p.cg, deadline)) return if (nowMs() >= deadline) expired else "the helper's cgroup did not freeze in time";
    var set: PidSet = .{ .deadline = deadline };
    collect(p.cg, &set, 0);
    if (set.late) return expired;
    if (set.err) return "cannot list the helper's cgroup";
    if (set.over) return fmtWhy(why, "the helper's cgroup holds more than {d} processes or nests too deep", .{max_verify});
    if (std.mem.indexOfScalar(linux.pid_t, set.buf[0..set.n], leader) == null) return "the helper is not in the cgroup it was started in";
    const mine = selfNs() orelse return "cannot read the daemon's namespaces";
    var threads: usize = 0;
    for (set.buf[0..set.n]) |pid| {
        if (verifyPid(pid, expect, mine, deadline, &threads, why)) |r| return r;
    }
    if (test_verify_delay_ms > 0) cgfs.sleepMs(test_verify_delay_ms);
    // Success is only success inside the deadline.
    if (nowMs() >= deadline) return expired;
    return null;
}

fn fmtWhy(b: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
    return std.fmt.bufPrint(b, fmt, args) catch "verification failed";
}

/// Every thread of one process must be in the process's own namespaces
/// (a thread may unshare on its own).
const ThreadCheck = struct {
    task_fd: fd_t,
    want: Ns,
    deadline: i64,
    threads: *usize,
    res: enum { ok, late, over, vanished, unreadable, differs } = .ok,
    tid: [24]u8 = undefined,
    tid_len: usize = 0,

    fn each(c: *ThreadCheck, name: []const u8) cgfs.Error!void {
        const stop = error.InvalidArgument;
        if (nowMs() >= c.deadline) {
            c.res = .late;
            return stop;
        }
        c.threads.* += 1;
        if (c.threads.* > max_threads) {
            c.res = .over;
            return stop;
        }
        const n = @min(name.len, c.tid.len);
        @memcpy(c.tid[0..n], name[0..n]);
        c.tid_len = n;
        var nb: [32]u8 = undefined;
        const nz = std.fmt.bufPrintZ(&nb, "{s}", .{name}) catch {
            c.res = .unreadable;
            return stop;
        };
        const rc = linux.openat(c.task_fd, nz, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) {
            c.res = .vanished;
            return stop;
        }
        const tfd: fd_t = @intCast(rc);
        defer sys.close(tfd);
        const tn = nsOf(tfd) orelse {
            c.res = .unreadable;
            return stop;
        };
        if (!std.meta.eql(tn, c.want)) {
            c.res = .differs;
            return stop;
        }
    }
};

/// One process (and each of its threads) against the policy: pinned by
/// pidfd first, its /proc dir opened and read, then a signal 0 through the
/// pidfd proves the dir was that very process (not a reused pid).
fn verifyPid(pid: linux.pid_t, expect: Caps, mine: Ns, deadline: i64, threads: *usize, why: []u8) ?[]const u8 {
    const pr = linux.pidfd_open(pid, 0);
    if (linux.errno(pr) != .SUCCESS) return fmtWhy(why, "process {d} of the helper vanished during the check", .{pid});
    const pfd: fd_t = @intCast(pr);
    defer sys.close(pfd);
    var b: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&b, "/proc/{d}", .{pid}) catch return "bad pid";
    const rc = linux.open(path, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return fmtWhy(why, "process {d} of the helper vanished during the check", .{pid});
    const dfd: fd_t = @intCast(rc);
    defer sys.close(dfd);
    const n = nsOf(dfd);
    var tc: ThreadCheck = .{ .task_fd = -1, .want = undefined, .deadline = deadline, .threads = threads };
    var task_failed = false;
    if (n) |want| {
        tc.want = want;
        const trc = linux.openat(dfd, "task", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(trc) == .SUCCESS) {
            tc.task_fd = @intCast(trc);
            cgfs.eachSubdir(tc.task_fd, &tc, ThreadCheck.each) catch {
                if (tc.res == .ok) task_failed = true;
            };
            sys.close(tc.task_fd);
        } else task_failed = true;
    }
    if (linux.errno(linux.pidfd_send_signal(pfd, @enumFromInt(0), null, 0)) != .SUCCESS)
        return fmtWhy(why, "process {d} of the helper vanished during the check", .{pid});
    const ns = n orelse return fmtWhy(why, "cannot read the namespaces of process {d}", .{pid});
    if (task_failed) return fmtWhy(why, "cannot list the threads of process {d}", .{pid});
    const tid = tc.tid[0..tc.tid_len];
    switch (tc.res) {
        .ok => {},
        .late => return "the helper's threads could not be checked before the handshake deadline",
        .over => return fmtWhy(why, "the helper's cgroup holds more than {d} threads", .{max_threads}),
        .vanished => return fmtWhy(why, "thread {s} of process {d} vanished during the check", .{ tid, pid }),
        .unreadable => return fmtWhy(why, "cannot read the namespaces of thread {s} of process {d}", .{ tid, pid }),
        .differs => return fmtWhy(why, "thread {s} of process {d} is in namespaces its process is not in", .{ tid, pid }),
    }
    const seen = differs(ns, mine);
    inline for (.{ "own_userns", "own_pidns", "own_mountns", "own_netns" }) |f| {
        if (@field(expect, f) and !@field(seen, f))
            return fmtWhy(why, "the helper's caps say {s} but its process {d} does not have it", .{ f, pid });
    }
    return null;
}

// ------------------------------------------------------------ cgroup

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

/// Data already waiting on `fd`, without waiting.
fn fdReadable(fd: fd_t) bool {
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const r = linux.poll(&pfd, 1, 0);
    return linux.errno(r) == .SUCCESS and r > 0 and (pfd[0].revents & linux.POLL.IN) != 0;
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
        // One byte at a time: bytes queued behind the newline stay on the
        // socket (the "spoke before the env" check must see them).
        const r = linux.read(fd, buf[n..].ptr, 1);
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

const steps = [_][]const u8{ "", "fd setup", "rlimit", "setgroups", "setgid", "setuid", "no_new_privs", "seccomp", "chdir", "exec", "setsid" };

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

fn zlist(arena: std.mem.Allocator, items: []const []const u8) ![*:null]const ?Z {
    const out = try arena.allocSentinel(?Z, items.len, null);
    for (items, out) |s, *o| o.* = try arena.dupeZ(u8, s);
    return out;
}

/// clone3 the helper. Returns with the exec settled (status pipe EOF) or
/// refused by `deadline`.
fn spawnHelper(arena: std.mem.Allocator, h: *const Helper, op: Op, l: Launch, p: Plan, deadline: i64) Error!Spawned {
    const oom = error.OutOfMemory;
    // argv: the extension command, then the workload argv. The client's env
    // reaches no helper's own environment: it follows go on fd 3.
    const argv_s = std.mem.concat(arena, []const u8, &.{ h.argv, l.argv }) catch return oom;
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
    const cwd_fd = openCwd(arena, l.workspace, l.cwd, op == .probe) catch |e| {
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
        var hi: [5]fd_t = .{ -1, -1, -1, -1, -1 };
        const src = [5]fd_t{ child_io[0], child_io[1], child_io[2], sv[1], cwd_fd };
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
        // Keep the status pipe (cloexec) past close_range at 4 and the cwd
        // at 5.
        const cloexec: u32 = @bitCast(linux.O{ .CLOEXEC = true });
        const s4 = linux.dup3(st, 4, cloexec);
        if (linux.errno(s4) != .SUCCESS) childFail(st, "fd setup", s4);
        const s5 = linux.dup3(hi[4], 5, cloexec);
        if (linux.errno(s5) != .SUCCESS) childFail(4, "fd setup", s5);
        _ = linux.close_range(6, std.math.maxInt(fd_t), .{ .UNSHARE = false, .CLOEXEC = false });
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
        // The cwd the core resolved (beneath the workspace, no symlinks).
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

test "openCwd: the workspace or a real subdir below it; symlinks and .. refused; the probe gets /" {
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
        \\if [ "$T_MODE" = forkmnt ] && [ -z "$T_REEXEC" ]; then T_REEXEC=1 exec unshare -m --propagation unchanged "$0" "$@"; fi
        \\env > "$D/pre.$PELICAN_ISOLATION_OP"
        \\IFS= read -r req <&3
        \\if [ -e "$D/refuse" ] && [ "$PELICAN_ISOLATION_OP" = join ]; then
        \\  printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":false,"error":"no"}' >&3; exit 1
        \\fi
        \\case "$T_MODE" in
        \\forkmnt) # this process in a mount ns of its own, a child back in the test's
        \\  nsenter --mount="$T_HOSTMNT" sleep 30 &
        \\  sleep 0.3 ;;
        \\esac
        \\printf '%s\n' '{"pelican":1,"type":"isolation_result","ok":true}' >&3
        \\[ "$T_MODE" = early ] && printf '{"type":"env_ok","bytes":0,"entries":0}\n' >&3
        \\IFS= read -r go <&3
        \\cat <&3 > "$D/envblock.$PELICAN_ISOLATION_OP"
        \\case "$T_MODE" in
        \\noack) exec 3>&- ;;
        \\badack) printf '%s\n' '{"type":"nope"}' >&3 ;;
        \\nocount) printf '%s\n' '{"type":"env_ok"}' >&3 ;;
        \\wrongcount) printf '%s\n' '{"type":"env_ok","bytes":1,"entries":1}' >&3 ;;
        \\early) ;;
        \\*) printf '{"type":"env_ok","bytes":%s,"entries":%s}\n' "$(($(wc -c < "$D/envblock.$PELICAN_ISOLATION_OP")))" "$(tr -cd '\000' < "$D/envblock.$PELICAN_ISOLATION_OP" | wc -c)" >&3 ;;
        \\esac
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
    if (linux.access("/usr/bin/unshare", 1) != 0 or linux.access("/usr/bin/nsenter", 1) != 0) return error.SkipZigTest;
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "all");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const hostmnt = try std.fmt.allocPrint(a, "T_HOSTMNT=/proc/{d}/ns/mnt", .{linux.getpid()});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{ tdir, "T_MODE=forkmnt", hostmnt }, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    // The leader is in a mount ns of its own (own_mountns holds); its child
    // went back to the daemon's: refused.
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .expect = .{ .own_mountns = true }, .filter = .no_sockets, .diag = &diag }));
    std.testing.expect(std.mem.indexOf(u8, diag.message(), "own_mountns but its process") != null) catch |e| {
        std.debug.print("diag: {s}\n", .{diag.message()});
        return e;
    };
    var tries: u32 = 0;
    while (f.procs() > 0 and tries < 200) : (tries += 1) cgfs.sleepMs(5);
    try std.testing.expectEqual(@as(usize, 0), f.procs());
    try std.testing.expectEqual(@as(usize, 0), liveCount());
}

test "launch (root): every thread is checked: a thread that unshared its mount ns refuses the launch" {
    if (linux.access("/usr/bin/python3", 1) != 0) return error.SkipZigTest;
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "thr");
    defer f.deinit();
    const exe = try writeHelper(a, f.dir,
        \\#!/usr/bin/python3
        \\import ctypes, os, threading, time
        \\def t():
        \\    ctypes.CDLL(None).unshare(0x00020000)
        \\    time.sleep(30)
        \\threading.Thread(target=t, daemon=True).start()
        \\time.sleep(0.3)
        \\buf = b""
        \\while not buf.endswith(b"\n"):
        \\    buf += os.read(3, 65536)
        \\os.write(3, b'{"pelican":1,"type":"isolation_result","ok":true}\n')
        \\time.sleep(30)
        \\
    );
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = exe, .argv = &.{exe}, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{"/bin/true"}, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "is in namespaces its process is not in") != null);
    var tries: u32 = 0;
    while (f.procs() > 0 and tries < 200) : (tries += 1) cgfs.sleepMs(5);
    try std.testing.expectEqual(@as(usize, 0), f.procs());
}

test "verifyFrozen (root): enumeration is bounded by the deadline; the cgroup is thawed after a refusal" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "dlv");
    defer f.deinit();
    var why: [256]u8 = undefined;
    const r = verifyFrozen(.{ .cg = f.inst_fd }, 1, .{}, nowMs() - 1, &why);
    try std.testing.expect(r != null);
    try std.testing.expect(std.mem.indexOf(u8, r.?, "before the handshake deadline") != null);
    var b: [256]u8 = undefined;
    const ev = try cgfs.read(f.inst_fd, "cgroup.events", &b);
    try std.testing.expect(std.mem.indexOf(u8, ev, "frozen 0") != null);
}

test "launch (root): a failed thaw refuses the launch and kills the (frozen) helper" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "thaw");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{tdir}, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    test_thaw_fails = true;
    defer test_thaw_fails = false;
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "cannot thaw") != null);
    var tries: u32 = 0;
    while (f.procs() > 0 and tries < 400) : (tries += 1) cgfs.sleepMs(5);
    try std.testing.expectEqual(@as(usize, 0), f.procs());
    test_thaw_fails = false;
    _ = setFreeze(f.inst_fd, false);
}

test "launch (root): the workload env is capped (4096 entries, 1 MiB) before anything starts" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "envcap");
    defer f.deinit();
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .timeout_ms = 2000 };
    var diag: iso.Diag = .{};
    const many = try a.alloc([]const u8, max_env_entries + 1);
    @memset(many, "A=1");
    try std.testing.expectError(error.InvalidSpec, launch(a, &h, .{ .instance = "i", .argv = &.{"/bin/true"}, .env = many, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "the most an extension backend takes") != null);
    const big = try a.alloc(u8, 200 * 1024);
    @memset(big, 'x');
    const fat = [_][]const u8{ big, big, big, big, big, big };
    try std.testing.expectError(error.InvalidSpec, launch(a, &h, .{ .instance = "i", .argv = &.{"/bin/true"}, .env = &fat, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expectEqual(@as(usize, 0), f.procs());
}

test "launch (root): the helper must ack the workload env (env_ok) or the launch is refused and the leaf killed" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "ack");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    for ([_][]const u8{ "T_MODE=noack", "T_MODE=badack", "T_MODE=nocount", "T_MODE=wrongcount", "T_MODE=early" }) |mode| {
        const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{ tdir, mode }, .timeout_ms = 1500 };
        var diag: iso.Diag = .{};
        try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .env = &.{"K=v"}, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
        try std.testing.expect(std.mem.indexOf(u8, diag.message(), "env_ok") != null);
        if (std.mem.eql(u8, mode, "T_MODE=early")) try std.testing.expect(std.mem.indexOf(u8, diag.message(), "spoke before the env was sent") != null);
        if (std.mem.eql(u8, mode, "T_MODE=wrongcount")) try std.testing.expect(std.mem.indexOf(u8, diag.message(), "counts 1 bytes / 1 entries but the daemon sent 4 bytes / 1 entries") != null);
        var tries: u32 = 0;
        while (f.procs() > 0 and tries < 400) : (tries += 1) cgfs.sleepMs(5);
        try std.testing.expectEqual(@as(usize, 0), f.procs());
    }
    try std.testing.expectEqual(@as(usize, 0), liveCount());
}

test "launch (root): an env_ok that counts exactly what was sent (with entries) is accepted" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "ackok");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{tdir}, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    const c = launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .env = &.{ "K=v", "LONGER=value" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    _ = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
    _ = sys.waitPid(c.pid) catch {};
    release(c);
}

test "verifyWhileFrozen (root): a verification that passes only after the deadline is refused" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "dlok");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{tdir}, .timeout_ms = 1500 };
    var diag: iso.Diag = .{};
    test_verify_delay_ms = 1800;
    defer test_verify_delay_ms = 0;
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "before the handshake deadline") != null);
    var tries: u32 = 0;
    while (f.procs() > 0 and tries < 400) : (tries += 1) cgfs.sleepMs(5);
    try std.testing.expectEqual(@as(usize, 0), f.procs());
}

test "PidSet: once the deadline has passed no further pid is taken and the read stops" {
    var set: PidSet = .{ .deadline = nowMs() + 100000 };
    try std.testing.expect(set.add("123"));
    try std.testing.expectEqual(@as(usize, 1), set.n);
    set.deadline = nowMs() - 1;
    try std.testing.expect(!set.add("124"));
    try std.testing.expect(set.late);
    try std.testing.expectEqual(@as(usize, 1), set.n);
    set.deadline = nowMs() + 100000; // late is sticky
    try std.testing.expect(!set.add("125"));
    try std.testing.expectEqual(@as(usize, 1), set.n);
}

test "join (root): a refused join kills its own leaf only, never the instance" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    var f = try Fix.init(a, "join");
    defer f.deinit();
    const tdir = try std.fmt.allocPrint(a, "T_DIR={s}", .{f.dir});
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = f.exe, .argv = &.{f.exe}, .env = &.{tdir}, .timeout_ms = 5000 };
    var diag: iso.Diag = .{};
    const c = launch(a, &h, .{ .instance = "i", .argv = &.{ "/bin/sleep", "30" }, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }) catch |e| {
        std.debug.print("launch: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    defer {
        _ = linux.pidfd_send_signal(c.pidfd, .KILL, null, 0);
        _ = sys.waitPid(c.pid) catch {};
        release(c);
    }
    // A good join (no leaf given: one is made).
    const j = join(a, c, .{ .argv = &.{ "/bin/sh", "-c", "true" }, .stdin = .devnull, .stdout = .devnull, .stderr = .devnull, .diag = &diag }) catch |e| {
        std.debug.print("join: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    _ = sys.waitPid(j.pid) catch {};
    release(j);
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
    const h: Helper = .{ .label = "extension:t", .name = "t", .exe = exe, .argv = &.{exe}, .timeout_ms = 300 };
    // Eight 64 KiB args: a request far past the socket buffer that the
    // helper never reads.
    const chunk = try a.alloc(u8, 64 * 1024);
    @memset(chunk, 'x');
    const big = [_][]const u8{ chunk, chunk, chunk, chunk, chunk, chunk, chunk, chunk };
    var diag: iso.Diag = .{};
    const t0 = nowMs();
    try std.testing.expectError(error.SetupFailed, launch(a, &h, .{ .instance = "i", .argv = &big, .workspace = f.ws(), .cgroup_fd = f.inst_fd, .filter = .no_sockets, .diag = &diag }));
    try std.testing.expect(nowMs() - t0 < 3000);
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "did not take the request") != null);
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
