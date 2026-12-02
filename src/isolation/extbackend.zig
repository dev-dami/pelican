//! The `extension:<name>` IsolationBackend (card p6-iso, ADR 0002 §9).
//!
//! Per process, the daemon runs the extension's configured command as a
//! helper with raw syscalls (no allocation after clone3):
//!   - born in the target cgroup (clone3 CLONE_INTO_CGROUP: the instance's
//!     group, or an exec's leaf below it), so it and everything it starts
//!     is charged to the instance and killed by its cgroup.kill;
//!   - its stdio is the process's stdio; fd 3 is a control socket;
//!   - rlimits, RLIMIT_CORE=0, uid/gid drop (root daemon, unless the
//!     extension is `privileged`), no_new_privs and the seccomp filter the
//!     core selected from the *verified* caps (never the helper's say-so);
//!   - argv = the extension command followed by the workload argv, env = the
//!     workload env plus PELICAN_ISOLATION_OP / PELICAN_EXT_NAME /
//!     PELICAN_PROTOCOL, cwd = the instance workspace.
//! Protocol on fd 3 (docs/EXTENSIONS.md "Capability isolation"):
//!   daemon -> {"pelican":1,"type":"isolation","op":"launch"|"join",...}
//!   helper -> {"pelican":1,"type":"isolation_result","ok":true}
//!   daemon checks the helper is in the cgroup and its namespaces match
//!   the verified caps, then -> {"pelican":1,"type":"go"} (fd 3 closes);
//!   the helper then runs the workload; its exit status is the process's.
//! Probe (daemon start): op "probe", the helper answers a protocol v1
//! `hello` with `"capabilities":["isolation"]` and an `isolation` object of
//! claimed caps; each claim is kept only if the probe process's namespace
//! inode really differs from the daemon's.
const std = @import("std");
const linux = std.os.linux;
const iso = @import("root.zig");
const sys = @import("sys.zig");
const seccomp = @import("seccomp.zig");
const Caps = @import("backend.zig").Caps;

const Child = iso.Child;
const Exec = iso.Exec;
const Error = iso.Error;
const Stdio = iso.Stdio;
const fd_t = linux.fd_t;
const Z = [*:0]const u8;

/// High bit of `Child.policy_id` marks a Child of this backend.
pub const tag: u64 = 1 << 63;
/// Longest reply line accepted from a helper.
pub const max_line: usize = 64 * 1024;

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
    /// Keep the daemon's uid (root) instead of the instance's sandbox ids.
    privileged: bool = false,
};

pub const Op = enum { probe, launch, join };

/// What `launch` needs from the daemon.
pub const Launch = struct {
    instance: []const u8,
    argv: []const []const u8,
    env: []const []const u8 = &.{},
    /// Host path: the instance workspace (the helper's cwd).
    workspace: []const u8,
    cwd: []const u8 = "",
    /// The instance cgroup (required). Dup'ed and kept for joins.
    cgroup_fd: fd_t,
    /// Root daemon: the instance's sandbox ids (null = keep, rootless).
    drop: ?struct { uid: u32, gid: u32 } = null,
    /// Selected by the core from the verified caps and the network policy.
    filter: seccomp.NetFilter,
    rlimits: []const iso.Rlimit = &.{},
    /// Caps the launched helper must show (the verified ones).
    expect: Caps = .{},
    stdin: Stdio = .devnull,
    stdout: Stdio = .devnull,
    stderr: Stdio = .devnull,
    diag: ?*iso.Diag = null,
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
    var c = run(arena, h, .launch, .{
        .instance = l.instance,
        .argv = l.argv,
        .env = l.env,
        .workspace = l.workspace,
        .cwd = l.cwd,
        .cgroup_fd = l.cgroup_fd,
        .drop = l.drop,
        .filter = l.filter,
        .rlimits = l.rlimits,
        .expect = l.expect,
        .stdin = l.stdin,
        .stdout = l.stdout,
        .stderr = l.stderr,
        .diag = l.diag,
    }) catch |err| {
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
/// (an exec leaf) or the instance's cgroup, under the instance's policy.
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
    const ws = e.ws[0..e.ws_len];
    var c = try run(arena, e.helper, .join, .{
        .instance = e.name[0..e.name_len],
        .argv = x.argv,
        .env = x.env,
        .workspace = ws,
        .cwd = x.cwd,
        .cgroup_fd = x.cgroup_fd orelse e.cgroup_fd,
        .drop = if (e.drop) |d| .{ .uid = d.uid, .gid = d.gid } else null,
        .filter = e.filter,
        .rlimits = x.rlimits orelse &.{},
        .expect = e.expect,
        .stdin = x.stdin,
        .stdout = x.stdout,
        .stderr = x.stderr,
        .diag = x.diag,
    });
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
/// component is refused. The helper enters `ws` before its uid drop (the
/// data dir above it is the daemon's alone) and this part after it, as the
/// sandbox ids, so a symlink in the workspace cannot lead out of it.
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
    var sp = spawnHelper(arena, h, .probe, .{
        .instance = "",
        .argv = &.{},
        .workspace = "/",
        .cwd = "",
        .cgroup_fd = -1,
        .drop = if (drop) |d| .{ .uid = d.uid, .gid = d.gid } else null,
        .filter = .no_sockets,
        .diag = &diag,
    }) catch |e| return .{ .err = std.fmt.allocPrint(arena, "cannot start the helper: {s}: {s}", .{ @errorName(e), diag.message() }) catch "cannot start the helper" };
    defer sp.reap(true);
    sys.close(sp.ctl_child);
    sp.ctl_child = -1;
    if (sys.sendNoSignal(sp.ctl, "{\"pelican\":1,\"type\":\"hello\",\"daemon\":\"pelican\",\"op\":\"probe\"}\n") != .SUCCESS)
        return .{ .err = "the helper closed its control socket before the hello" };
    var buf: [max_line]u8 = undefined;
    const line = readLine(sp.ctl, &buf, h.timeout_ms) catch |e| return .{ .err = switch (e) {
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
    _ = sys.sendNoSignal(sp.ctl, "{\"pelican\":1,\"type\":\"shutdown\"}\n");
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

/// Which namespaces of `pid` differ from the daemon's. The pid namespace
/// counts through pid_for_children too (unshare(CLONE_NEWPID) moves only
/// the children).
pub fn observe(pid: linux.pid_t) Caps {
    var c: Caps = .{};
    c.own_userns = nsDiffers(pid, "user");
    c.own_mountns = nsDiffers(pid, "mnt");
    c.own_netns = nsDiffers(pid, "net");
    c.own_pidns = nsDiffers(pid, "pid") or nsDiffers(pid, "pid_for_children");
    return c;
}

fn nsIno(path: Z) ?u64 {
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &st)) != .SUCCESS) return null;
    return st.ino;
}

fn nsDiffers(pid: linux.pid_t, comptime kind: []const u8) bool {
    var b1: [64]u8 = undefined;
    const theirs = std.fmt.bufPrintZ(&b1, "/proc/{d}/ns/" ++ kind, .{pid}) catch return false;
    const a = nsIno(theirs) orelse return false;
    const mine = nsIno("/proc/self/ns/" ++ kind) orelse return false;
    return a != mine;
}

// ------------------------------------------------------------ one helper

fn run(arena: std.mem.Allocator, h: *const Helper, op: Op, l: Launch) Error!Child {
    var sp = try spawnHelper(arena, h, op, l);
    errdefer sp.fail(l.cgroup_fd);
    sys.close(sp.ctl_child);
    sp.ctl_child = -1;
    const req = encodeRequest(arena, op, l) catch return error.OutOfMemory;
    if (sys.sendNoSignal(sp.ctl, req) != .SUCCESS) {
        diagSet(l.diag, "isolation ({s}): the helper closed its control socket before the request", .{h.label});
        return error.SetupFailed;
    }
    var buf: [max_line]u8 = undefined;
    const line = readLine(sp.ctl, &buf, h.timeout_ms) catch |e| {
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
    // The contract, checked by the core: in the cgroup it was given, with
    // the namespaces the verified caps promise.
    if (!inCgroup(l.cgroup_fd, sp.pid)) {
        diagSet(l.diag, "isolation ({s}): the helper is not in the instance cgroup; refused", .{h.label});
        return error.SetupFailed;
    }
    const seen = observe(sp.pid);
    inline for (.{ "own_userns", "own_pidns", "own_mountns", "own_netns" }) |f| {
        if (@field(l.expect, f) and !@field(seen, f)) {
            diagSet(l.diag, "isolation ({s}): the helper's caps say {s} but this process does not have it; refused", .{ h.label, f });
            return error.SetupFailed;
        }
    }
    if (sys.sendNoSignal(sp.ctl, "{\"pelican\":1,\"type\":\"go\"}\n") != .SUCCESS) {
        diagSet(l.diag, "isolation ({s}): the helper exited before go", .{h.label});
        return error.SetupFailed;
    }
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
    try w.writeAll("],\"env\":[");
    for (l.env, 0..) |s, i| {
        if (i > 0) try w.writeByte(',');
        try std.json.Stringify.encodeJsonString(s, .{}, w);
    }
    try w.print("],\"caps\":{{\"own_userns\":{},\"own_pidns\":{},\"own_mountns\":{},\"own_netns\":{}}}}}\n", .{ l.expect.own_userns, l.expect.own_pidns, l.expect.own_mountns, l.expect.own_netns });
    return aw.written();
}

/// `pid` is listed in the cgroup's cgroup.procs.
fn inCgroup(cg: fd_t, pid: linux.pid_t) bool {
    const rc = linux.openat(cg, "cgroup.procs", .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: fd_t = @intCast(rc);
    defer sys.close(fd);
    var buf: [16 * 1024]u8 = undefined;
    const n = sys.readAll(fd, &buf);
    var it = std.mem.tokenizeScalar(u8, buf[0..n], '\n');
    while (it.next()) |t| {
        const p = std.fmt.parseInt(linux.pid_t, t, 10) catch continue;
        if (p == pid) return true;
    }
    return false;
}

fn pidfdAlive(pidfd: fd_t) enum { running, exited } {
    var pfd = [_]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    const r = linux.poll(&pfd, 1, 0);
    if (linux.errno(r) != .SUCCESS) return .exited;
    return if (r == 0) .running else .exited;
}

const ReadErr = error{ Timeout, TooLong, Closed };

/// One '\n'-terminated line from `fd` within `ms`.
fn readLine(fd: fd_t, buf: []u8, ms: u32) ReadErr![]const u8 {
    var n: usize = 0;
    const deadline = nowMs() + ms;
    while (true) {
        if (std.mem.indexOfScalar(u8, buf[0..n], '\n')) |i| return buf[0..i];
        if (n == buf.len) return error.TooLong;
        const left = deadline - nowMs();
        if (left <= 0) return error.Timeout;
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        const pr = linux.poll(&pfd, 1, @intCast(@min(left, 60_000)));
        if (linux.errno(pr) == .INTR) continue;
        if (linux.errno(pr) != .SUCCESS) return error.Closed;
        if (pr == 0) return error.Timeout;
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .INTR or linux.errno(r) == .AGAIN) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) return error.Closed;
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

    /// A refused launch or join: nothing it started may survive.
    fn fail(s: *Spawned, cg: fd_t) void {
        if (cg >= 0) {
            const rc = linux.openat(cg, "cgroup.kill", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
            if (linux.errno(rc) == .SUCCESS) {
                _ = sys.writeAll(@intCast(rc), "1");
                sys.close(@intCast(rc));
            }
        }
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

/// clone3 the helper. Returns with the exec settled (status pipe EOF).
fn spawnHelper(arena: std.mem.Allocator, h: *const Helper, op: Op, l: Launch) Error!Spawned {
    const oom = error.OutOfMemory;
    // argv: the extension command, then the workload argv.
    // A privileged helper (root) gets the workload only in the request:
    // client-chosen argv and env (LD_PRELOAD, PATH) never reach a root
    // process's own argv or environment.
    const argv_s = if (h.privileged) h.argv else std.mem.concat(arena, []const u8, &.{ h.argv, l.argv }) catch return oom;
    var env_l: std.ArrayList([]const u8) = .empty;
    var has_path = false;
    for (if (h.privileged) &[_][]const u8{} else l.env) |kv| {
        if (std.mem.startsWith(u8, kv, "PELICAN_ISOLATION_OP=") or std.mem.startsWith(u8, kv, "PELICAN_EXT_NAME=") or std.mem.startsWith(u8, kv, "PELICAN_PROTOCOL=")) continue;
        if (std.mem.startsWith(u8, kv, "PATH=")) has_path = true;
        env_l.append(arena, kv) catch return oom;
    }
    for (h.env) |kv| env_l.append(arena, kv) catch return oom;
    if (!has_path) env_l.append(arena, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") catch return oom;
    env_l.append(arena, std.fmt.allocPrint(arena, "PELICAN_ISOLATION_OP={s}", .{@tagName(op)}) catch return oom) catch return oom;
    env_l.append(arena, std.fmt.allocPrint(arena, "PELICAN_EXT_NAME={s}", .{h.name}) catch return oom) catch return oom;
    env_l.append(arena, "PELICAN_PROTOCOL=1") catch return oom;
    const exe_z = arena.dupeZ(u8, h.exe) catch return oom;
    const argv = zlist(arena, argv_s) catch return oom;
    const envp = zlist(arena, env_l.items) catch return oom;
    const rel = relCwd(l.workspace, l.cwd) catch {
        diagSet(l.diag, "isolation ({s}): cwd '{s}' leaves the workspace (\"..\"); refused", .{ h.label, l.cwd });
        return error.InvalidSpec;
    };
    const ws_z = arena.dupeZ(u8, l.workspace) catch return oom;
    const rel_z: ?Z = if (rel.len > 0) arena.dupeZ(u8, rel) catch return oom else null;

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
            const p = sys.pipe(true) catch return error.SystemResources;
            // stdin: the child reads p[0]; stdout/stderr: it writes p[1].
            if (i == 0) {
                child_io[i] = p[0];
                parent_io[i] = p[1];
            } else {
                child_io[i] = p[1];
                parent_io[i] = p[0];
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
    if (l.cgroup_fd >= 0) {
        args.flags |= linux.CLONE.INTO_CGROUP;
        args.cgroup = @intCast(l.cgroup_fd);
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
        var hi: [4]fd_t = undefined;
        const src = [4]fd_t{ child_io[0], child_io[1], child_io[2], sv[1] };
        for (src, 0..) |fd, i| {
            const d = linux.fcntl(fd, linux.F.DUPFD, 10);
            if (linux.errno(d) != .SUCCESS) childFail(st, "fd setup", d);
            hi[i] = @intCast(d);
        }
        for (hi, 0..) |fd, i| {
            const d = linux.dup2(fd, @intCast(i));
            if (linux.errno(d) != .SUCCESS) childFail(st, "fd setup", d);
        }
        // Keep the status pipe (cloexec) past close_range: move it to 4.
        const s4 = linux.dup3(st, 4, @as(u32, @bitCast(linux.O{ .CLOEXEC = true })));
        if (linux.errno(s4) != .SUCCESS) childFail(st, "fd setup", s4);
        _ = linux.close_range(5, std.math.maxInt(fd_t), .{ .UNSHARE = false, .CLOEXEC = false });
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
        // Before the uid drop: the data dir above the workspace is the
        // daemon's alone (0700); the workspace itself is the sandbox ids'.
        const cd = linux.chdir(ws_z);
        if (linux.errno(cd) != .SUCCESS) childFail(4, "chdir", cd);
        if (drop) |d| if (linux.geteuid() == 0) {
            const none = [_]linux.gid_t{};
            const g = linux.setgroups(0, &none);
            if (linux.errno(g) != .SUCCESS) childFail(4, "setgroups", g);
            const gi = linux.setresgid(d.gid, d.gid, d.gid);
            if (linux.errno(gi) != .SUCCESS) childFail(4, "setgid", gi);
            const ui = linux.setresuid(d.uid, d.uid, d.uid);
            if (linux.errno(ui) != .SUCCESS) childFail(4, "setuid", ui);
        };
        if (rel_z) |rz| {
            const cr = linux.chdir(rz);
            if (linux.errno(cr) != .SUCCESS) childFail(4, "chdir", cr);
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
    // Exec status: EOF = exec'd; 3 bytes = a setup step failed.
    var msg: [3]u8 = undefined;
    const n = sys.readAll(xp[0], &msg);
    if (n == 3) {
        const step = if (msg[0] < steps.len) steps[msg[0]] else "?";
        const e: u16 = @as(u16, msg[1]) | (@as(u16, msg[2]) << 8);
        diagSet(l.diag, "isolation ({s}): helper setup failed at {s}: {s}", .{ h.label, step, @tagName(@as(linux.E, @enumFromInt(e))) });
        parent_io = .{ null, null, null };
        sv_live = false;
        sp.fail(l.cgroup_fd);
        return error.SetupFailed;
    }
    parent_io = .{ null, null, null };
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
