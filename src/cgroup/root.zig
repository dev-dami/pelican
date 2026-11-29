//! cgroup: cgroup v2 tree (§3).
//!
//!   <base>/runtime   the daemon itself (no-internal-process rule)
//!   <base>/i-<id>    one leaf per instance
//!
//! Base: root -> `Options.root_path` (default /sys/fs/cgroup/pelican).
//! Rootless -> the delegated cgroup we already sit in (from /proc/self/cgroup,
//! e.g. a systemd --user scope/service with Delegate=yes), if we can write it.
//! Otherwise `probe` says `.unavailable` with a reason: callers keep running
//! with no limits.
//!
//! All files are read and written with raw syscalls into fixed buffers, so
//! the module allocates only for group paths.
const std = @import("std");
const linux = std.os.linux;
pub const fs = @import("fs.zig");
pub const parse = @import("parse.zig");

/// Default parent group name under /sys/fs/cgroup.
pub const name = "pelican";
pub const runtime_child = "runtime";
/// Instance leaf prefix: `<base>/i-<id>`.
pub const instance_prefix = "i-";
pub const default_root_path = "/sys/fs/cgroup/" ++ name;

pub const Psi = parse.Psi;
pub const PsiLine = parse.PsiLine;

pub const Error = error{
    NotImplemented,
    NoCgroup2,
    NotDelegated,
    OutOfMemory,
    AccessDenied,
    NotFound,
    Busy,
    InvalidArgument,
    InvalidId,
    Unsupported,
    NameTooLong,
    NoSpace,
    Timeout,
    InvalidFormat,
    /// A requested limit needs a controller that is not enabled on the
    /// group (not offered by the parent, or not delegated). Nothing was
    /// written.
    ControllerUnavailable,
    /// The cgroup exists but is not ours (root base without the ownership
    /// marker, or a group outside our base, or the base/runtime itself).
    NotOwned,
    Unexpected,
};

/// Controllers enabled in the base's subtree_control (and so usable on
/// runtime and instance groups).
pub const Controllers = struct {
    memory: bool = true,
    cpu: bool = true,
    pids: bool = true,
    io: bool = false,
};

pub const IoMax = struct {
    major: u32,
    minor: u32,
    /// null = "max".
    rbps: ?u64 = null,
    wbps: ?u64 = null,
    riops: ?u64 = null,
    wiops: ?u64 = null,
};

/// Desired limits. `setLimits` writes every field, so a null resets that
/// knob to its kernel default. Write the whole struct to update live.
pub const Limits = struct {
    /// memory.max in bytes; null = "max".
    memory_max: ?u64 = null,
    /// memory.high in bytes; null = "max".
    memory_high: ?u64 = null,
    /// memory.low in bytes; null = 0.
    memory_low: ?u64 = null,
    /// memory.swap.max in bytes; null = "max". Skipped when the kernel has
    /// no swap accounting.
    swap_max: ?u64 = null,
    /// cpu.max as CPUs (3.0 = 300000/100000); null = "max".
    cpu: ?f64 = null,
    cpu_period_us: u32 = 100_000,
    /// cpu.weight 1..10000; null = 100.
    cpu_weight: ?u32 = null,
    /// pids.max; null = "max".
    pids_max: ?u32 = null,
    /// io.max rules; written only when the io controller is enabled. Empty
    /// leaves io.max untouched.
    io_max: []const IoMax = &.{},
};

/// PSI from memory.pressure: "some"/"full" avg10 in percent.
pub const Pressure = struct { some_avg10: f32 = 0, full_avg10: f32 = 0 };

pub const Group = struct {
    /// Absolute path under /sys/fs/cgroup.
    path: []const u8,
    ctl: Controllers = .{},
};

pub const Mode = enum {
    /// Root: we create and own `root_path`.
    root,
    /// Rootless: our own delegated cgroup.
    delegated,
};

pub const Options = struct {
    /// Base used as root. Tests use /sys/fs/cgroup/pelican-test-<card>.
    root_path: []const u8 = default_root_path,
    /// cgroup2 mount point.
    mount: []const u8 = "/sys/fs/cgroup",
    proc_self_cgroup: []const u8 = "/proc/self/cgroup",
    /// Override detection (tests). null = by effective uid.
    mode: ?Mode = null,
};

pub const Base = struct {
    path: []const u8,
    mode: Mode,
    /// cgroup2 mount the root-mode base must sit inside.
    mount: []const u8 = "/sys/fs/cgroup",
};

/// statfs f_type of cgroup2 (include/uapi/linux/magic.h).
pub const cgroup2_super_magic: u32 = 0x63677270;
/// Ownership marker on a root-mode base. cgroupfs (kernfs) stores trusted.*
/// xattrs in memory; only CAP_SYS_ADMIN can set or read them, so a marker
/// cannot be forged by an unprivileged user. It lives as long as the
/// directory (lost on reboot, together with the cgroup).
pub const owner_xattr = "trusted.pelican.owner";
pub const owner_value = "pelican";

fn fsMagic(path: []const u8) ?u32 {
    var pb: [fs.max_path]u8 = undefined;
    const p = fs.join(&pb, path, "") catch return null;
    var buf: [128]u8 align(8) = undefined;
    const r = linux.syscall2(.statfs, @intFromPtr(p.ptr), @intFromPtr(&buf));
    if (linux.errno(r) != .SUCCESS) return null;
    // struct statfs starts with `long f_type` on 64-bit Linux.
    const v = std.mem.readInt(usize, buf[0..@sizeOf(usize)], @import("builtin").cpu.arch.endian());
    return @truncate(v);
}

fn isSymlink(path: []const u8) Error!bool {
    var pb: [fs.max_path]u8 = undefined;
    const p = try fsE(fs.join(&pb, path, ""));
    var st: linux.Statx = undefined;
    const r = linux.statx(linux.AT.FDCWD, p.ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &st);
    switch (linux.errno(r)) {
        .SUCCESS => return st.mode & linux.S.IFMT == linux.S.IFLNK,
        .NOENT => return false,
        else => |e| return fs.mapErrno(e),
    }
}

/// A root-mode base must be a plain absolute path strictly inside `mount`
/// (no "", ".", ".." components), no component may be a symlink, and its
/// parent must be on cgroup2 (statfs magic). InvalidArgument / NoCgroup2.
pub fn checkBasePath(path: []const u8, mount_in: []const u8) Error!void {
    const mount = std.mem.trimEnd(u8, mount_in, "/");
    if (mount.len == 0 or mount[0] != '/') return error.InvalidArgument;
    if (path.len <= mount.len + 1 or !std.mem.startsWith(u8, path, mount) or path[mount.len] != '/')
        return error.InvalidArgument;
    var it = std.mem.splitScalar(u8, path[1..], '/');
    while (it.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return error.InvalidArgument;
    }
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            if (try isSymlink(path[0..i])) return error.InvalidArgument;
        }
    }
    const parent = std.fs.path.dirname(path) orelse return error.InvalidArgument;
    if (fsMagic(parent) != cgroup2_super_magic) return error.NoCgroup2;
}

fn isOwned(path: []const u8) bool {
    var pb: [fs.max_path]u8 = undefined;
    const p = fs.join(&pb, path, "") catch return false;
    var v: [32]u8 = undefined;
    const r = linux.getxattr(p.ptr, owner_xattr, &v, v.len);
    if (linux.errno(r) != .SUCCESS) return false;
    return std.mem.eql(u8, v[0..r], owner_value);
}

/// Create the root-mode base exclusively and mark it, or adopt it only if
/// it already carries our marker. Anything else is NotOwned.
fn claimBase(path: []const u8) Error!void {
    if (!try mkdirE(path)) {
        if (isOwned(path)) return;
        return error.NotOwned;
    }
    var pb: [fs.max_path]u8 = undefined;
    const p = try fsE(fs.join(&pb, path, ""));
    const r = linux.setxattr(p.ptr, owner_xattr, owner_value, owner_value.len, 1); // XATTR_CREATE
    const e = linux.errno(r);
    if (e != .SUCCESS) {
        fs.rmdir(path) catch {};
        return fs.mapErrno(e);
    }
}

/// The calling process's cgroup as an absolute path under `mount`.
fn selfCgroupPath(buf: []u8, mount: []const u8) ?[]const u8 {
    var tb: [4096]u8 = undefined;
    const text = fs.read("/proc/self/cgroup", "", &tb) catch return null;
    const rel = std.mem.trimEnd(u8, parse.selfCgroupV2(text) orelse return null, "\n");
    return std.fmt.bufPrint(buf, "{s}{s}", .{ mount, rel }) catch null;
}

/// removeWait guard: `path` must be a direct child of our base (a root base
/// carrying the marker, or the delegated base whose runtime we sit in) and
/// must not be the base or runtime themselves.
fn checkRemovable(path: []const u8) Error!void {
    var it = std.mem.splitScalar(u8, if (path.len > 0) path[1..] else path, '/');
    while (it.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return error.InvalidArgument;
    }
    if (path.len == 0 or path[0] != '/') return error.InvalidArgument;
    const parent = std.fs.path.dirname(path) orelse return error.NotOwned;
    if (std.mem.eql(u8, std.fs.path.basename(path), runtime_child)) return error.NotOwned;
    if (isOwned(path)) return error.NotOwned; // a base itself
    if (isOwned(parent)) return;
    var sb: [fs.max_path]u8 = undefined;
    if (selfCgroupPath(&sb, "/sys/fs/cgroup")) |self| {
        if (std.mem.startsWith(u8, self, parent) and std.mem.eql(u8, self[parent.len..], "/" ++ runtime_child)) return;
    }
    return error.NotOwned;
}

pub const Probe = union(enum) {
    available: Base,
    /// Why: shown by doctor/status. Limits are off, everything else works.
    unavailable: []const u8,
};

/// Find the base this process may use. Never fails hard: problems come
/// back as `.unavailable` with a reason.
pub fn probe(arena: std.mem.Allocator, opts: Options) Probe {
    if (!fs.exists(opts.mount, "cgroup.controllers"))
        return .{ .unavailable = "no cgroup v2 mounted at /sys/fs/cgroup" };
    const mode = opts.mode orelse (if (linux.geteuid() == 0) Mode.root else Mode.delegated);
    switch (mode) {
        .root => {
            checkBasePath(opts.root_path, opts.mount) catch |e| return .{ .unavailable = switch (e) {
                error.NoCgroup2 => "cgroup root is not on a cgroup2 filesystem",
                else => "cgroup root must be a plain path (no .., no symlinks) inside the cgroup2 mount",
            } };
            const parent = std.fs.path.dirname(opts.root_path) orelse return .{ .unavailable = "bad cgroup root path" };
            if (!fs.writable(parent, ""))
                return .{ .unavailable = "cgroup root parent is not writable" };
            return .{ .available = .{ .path = opts.root_path, .mode = .root, .mount = opts.mount } };
        },
        .delegated => {
            var buf: [4096]u8 = undefined;
            const text = fs.read(opts.proc_self_cgroup, "", &buf) catch return .{ .unavailable = "cannot read /proc/self/cgroup" };
            const rel = parse.selfCgroupV2(text) orelse return .{ .unavailable = "no cgroup v2 entry in /proc/self/cgroup" };
            if (std.mem.eql(u8, rel, "/")) return .{ .unavailable = "rootless process sits in the root cgroup" };
            const path = std.fmt.allocPrint(arena, "{s}{s}", .{ opts.mount, std.mem.trimEnd(u8, rel, "\n") }) catch return .{ .unavailable = "out of memory" };
            if (!fs.writable(path, "") or !fs.writable(path, "cgroup.procs") or !fs.writable(path, "cgroup.subtree_control"))
                return .{ .unavailable = "own cgroup is not delegated (run under systemd --user with Delegate=yes)" };
            return .{ .available = .{ .path = path, .mode = .delegated } };
        },
    }
}

pub const Tree = struct {
    mode: Mode,
    base: Group,
    runtime: Group,

    /// `<base>/i-<id>` group handle (does not create it).
    pub fn instance(t: Tree, arena: std.mem.Allocator, id: []const u8) Error!Group {
        try validateId(id);
        const p = try std.fmt.allocPrint(arena, "{s}/" ++ instance_prefix ++ "{s}", .{ t.base.path, id });
        return .{ .path = p, .ctl = t.base.ctl };
    }

    /// Create (or adopt) `<base>/i-<id>`.
    pub fn createInstance(t: Tree, arena: std.mem.Allocator, id: []const u8) Error!Group {
        const g = try t.instance(arena, id);
        _ = try mkdirE(g.path);
        return g;
    }

    /// Remove an instance group of this tree (see `removeWait`).
    pub fn removeInstance(t: Tree, g: Group, timeout_ms: u32) Error!void {
        const dir = std.fs.path.dirname(g.path) orelse return error.NotOwned;
        if (!std.mem.eql(u8, dir, t.base.path)) return error.NotOwned;
        return removeWait(g, timeout_ms);
    }

    /// Remove the whole root-mode tree (uninstall, tests). Refuses in
    /// delegated mode, on an unmarked base, and when the caller sits inside.
    pub fn destroy(t: Tree, timeout_ms: u32) Error!void {
        if (t.mode != .root) return error.Unsupported;
        if (!fs.exists(t.base.path, "")) return;
        if (!isOwned(t.base.path)) return error.NotOwned;
        var sb: [fs.max_path]u8 = undefined;
        if (selfCgroupPath(&sb, "/sys/fs/cgroup")) |self| {
            if (std.mem.startsWith(u8, self, t.base.path) and (self.len == t.base.path.len or self[t.base.path.len] == '/'))
                return error.Busy;
        }
        return removeUnchecked(t.base, timeout_ms, .{});
    }

    /// Move the calling process into `<base>/runtime`.
    pub fn moveSelfToRuntime(t: Tree) Error!void {
        try addPid(t.runtime, linux.getpid());
    }
};

/// Instance ids: 1..64 of [A-Za-z0-9_.-], not starting with '.'.
pub fn validateId(id: []const u8) Error!void {
    if (id.len == 0 or id.len > 64 or id[0] == '.') return error.InvalidId;
    for (id) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '_', '-', '.' => {},
        else => return error.InvalidId,
    };
}

/// Build the tree on `base`: create it (root mode), create runtime, move any
/// processes sitting in base into runtime, enable +memory +cpu +pids (+io if
/// offered) in subtree_control, and apply `host` limits to the base.
/// Root mode does not move the caller; call `Tree.moveSelfToRuntime`.
///
/// Root mode never takes over a cgroup it did not make: the base must pass
/// `checkBasePath`, and is created exclusively and marked with the
/// `owner_xattr` xattr, or adopted only when it already has that marker.
/// Otherwise NotOwned, before anything is moved or written. A crash between
/// mkdir and marking leaves an unmarked dir: remove it by hand (rmdir).
pub fn setup(arena: std.mem.Allocator, base: Base, host: Limits) Error!Tree {
    if (base.mode == .root) {
        try checkBasePath(base.path, base.mount);
        try claimBase(base.path);
    }
    // Refuse before changing anything if the host limits cannot be applied.
    try checkControllers(baseOwnControllers(base), host);
    const rt_path = try std.fmt.allocPrint(arena, "{s}/" ++ runtime_child, .{base.path});
    _ = try mkdirE(rt_path);

    // No-internal-process rule: base must hold no processes before its
    // subtree_control can enable controllers.
    var round: u32 = 0;
    while (round < 8) : (round += 1) {
        var buf: [16 * 1024]u8 = undefined;
        const listed = try readE(base.path, "cgroup.procs", &buf);
        var it = std.mem.tokenizeScalar(u8, listed, '\n');
        var moved: u32 = 0;
        while (it.next()) |s| {
            const pid = std.fmt.parseInt(linux.pid_t, s, 10) catch continue;
            writePid(rt_path, pid) catch |e| switch (e) {
                error.NotFound => continue, // exited meanwhile
                else => return e,
            };
            moved += 1;
        }
        if (moved == 0) break;
    }

    var cbuf: [512]u8 = undefined;
    const offered = try readE(base.path, "cgroup.controllers", &cbuf);
    var ctl: Controllers = .{
        .memory = parse.hasWord(offered, "memory"),
        .cpu = parse.hasWord(offered, "cpu"),
        .pids = parse.hasWord(offered, "pids"),
        .io = parse.hasWord(offered, "io"),
    };
    var line_buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&line_buf);
    if (ctl.memory) w.writeAll("+memory ") catch unreachable;
    if (ctl.cpu) w.writeAll("+cpu ") catch unreachable;
    if (ctl.pids) w.writeAll("+pids ") catch unreachable;
    if (ctl.io) w.writeAll("+io ") catch unreachable;
    const line = std.mem.trimEnd(u8, w.buffered(), " ");
    if (line.len > 0) {
        fs.write(base.path, "cgroup.subtree_control", line) catch |e| {
            // io may be offered but refused (e.g. delegation lists only some):
            // retry without it.
            if (!ctl.io) return e;
            ctl.io = false;
            const no_io = std.mem.trimEnd(u8, line[0 .. line.len - "+io".len], " ");
            if (no_io.len > 0) try writeE(base.path, "cgroup.subtree_control", no_io);
        };
    }

    const t: Tree = .{
        .mode = base.mode,
        .base = .{ .path = base.path, .ctl = ctl },
        .runtime = .{ .path = rt_path, .ctl = ctl },
    };
    try setHostLimits(t, host);
    return t;
}

fn baseOwnControllers(base: Base) Controllers {
    return .{
        .memory = fs.writable(base.path, "memory.max"),
        .cpu = fs.writable(base.path, "cpu.max"),
        .pids = fs.writable(base.path, "pids.max"),
        .io = fs.writable(base.path, "io.max"),
    };
}

/// Apply [host] limits to the base (at setup and on live update). The
/// base's own limit files belong to its parent's controllers and are used
/// only if this process may write them. In delegated mode systemd owns
/// them, so a non-default host limit returns ControllerUnavailable (see
/// `hostLimitsSettable`).
pub fn setHostLimits(t: Tree, host: Limits) Error!void {
    try applyLimits(.{ .path = t.base.path, .ctl = baseOwnControllers(.{ .path = t.base.path, .mode = t.mode }) }, host);
}

/// True when the base's memory.max is writable (host budget enforceable).
pub fn hostLimitsSettable(t: Tree) bool {
    return fs.writable(t.base.path, "memory.max");
}

/// Write every limit in `limits` on `g`. A non-default limit for a
/// controller not enabled on `g` is error.ControllerUnavailable.
pub fn setLimits(io: std.Io, g: Group, limits: Limits) Error!void {
    _ = io;
    try applyLimits(g, limits);
}

/// What an update did not apply (only set by `applyLimitsSoft`).
pub const Applied = struct {
    /// A lower memory.max was not written; memory.high was capped to it
    /// instead. The caller (governor) decides later whether to write max.
    memory_max_deferred: bool = false,
};

pub const ApplyMode = enum {
    /// Write everything, including a lower memory.max.
    full,
    /// Never lower memory.max: cap memory.high instead and report it.
    soft,
};

pub const max_io_rules = 16;

const Op = struct {
    file: []const u8,
    buf: [128]u8 = undefined,
    len: usize = 0,
    /// ENOENT on this file is fine (memory.swap.max without swap accounting).
    optional: bool = false,

    pub fn value(op: *const Op) []const u8 {
        return op.buf[0..op.len];
    }
};

/// Every write an update will make, validated and formatted, in the order
/// it will be made.
pub const Plan = struct {
    ops: [8 + max_io_rules]Op = undefined,
    n: usize = 0,
    applied: Applied = .{},

    fn add(p: *Plan, file: []const u8, comptime fmt: []const u8, args: anytype) void {
        var op: Op = .{ .file = file };
        op.len = (std.fmt.bufPrint(&op.buf, fmt, args) catch unreachable).len;
        p.ops[p.n] = op;
        p.n += 1;
    }
    fn addMax(p: *Plan, file: []const u8, v: ?u64) void {
        if (v) |x| p.add(file, "{d}", .{x}) else p.add(file, "max", .{});
    }
};

/// ControllerUnavailable if `limits` asks for anything (a non-default
/// value) that needs a controller `ctl` lacks.
pub fn checkControllers(ctl: Controllers, limits: Limits) Error!void {
    const mem = limits.memory_max != null or limits.memory_high != null or limits.memory_low != null or limits.swap_max != null;
    const cpu = limits.cpu != null or limits.cpu_weight != null;
    if ((mem and !ctl.memory) or (cpu and !ctl.cpu) or (limits.pids_max != null and !ctl.pids) or
        (limits.io_max.len > 0 and !ctl.io)) return error.ControllerUnavailable;
}

/// a < b where null means "max".
fn lessMax(a: ?u64, b: ?u64) bool {
    const x = a orelse return false;
    const y = b orelse return true;
    return x < y;
}

/// Build the write plan for `limits` on `g`. Pure, no I/O; every field is
/// validated here, before anything is written. `cur_max` is the group's
/// current memory.max (null = "max"). Order:
///  - lowering memory.max: memory.high first, then memory.max, so the soft
///    limit throttles before the hard limit can reclaim or OOM-kill;
///  - raising: memory.max first, then memory.high.
pub fn planLimits(g: Group, limits: Limits, cur_max: ?u64, mode: ApplyMode) Error!Plan {
    var p: Plan = .{};
    var cpu_buf: [64]u8 = undefined;
    const cpu_line = try fmtCpuMax(&cpu_buf, limits.cpu, limits.cpu_period_us);
    const weight = limits.cpu_weight orelse 100;
    if (weight < 1 or weight > 10000) return error.InvalidArgument;
    if (limits.io_max.len > max_io_rules) return error.InvalidArgument;
    try checkControllers(g.ctl, limits);

    if (g.ctl.memory) {
        const lowering = lessMax(limits.memory_max, cur_max);
        if (lowering and mode == .soft) {
            const high = if (lessMax(limits.memory_max, limits.memory_high)) limits.memory_max else limits.memory_high;
            p.addMax("memory.high", high);
            p.applied.memory_max_deferred = true;
        } else if (lowering) {
            p.addMax("memory.high", limits.memory_high);
            p.addMax("memory.max", limits.memory_max);
        } else {
            p.addMax("memory.max", limits.memory_max);
            p.addMax("memory.high", limits.memory_high);
        }
        p.add("memory.low", "{d}", .{limits.memory_low orelse 0});
        p.addMax("memory.swap.max", limits.swap_max);
        p.ops[p.n - 1].optional = true;
    }
    if (g.ctl.cpu) {
        p.add("cpu.weight", "{d}", .{weight});
        p.add("cpu.max", "{s}", .{cpu_line});
    }
    if (g.ctl.pids) p.addMax("pids.max", if (limits.pids_max) |x| @as(u64, x) else null);
    if (g.ctl.io) for (limits.io_max) |r| {
        var b: [128]u8 = undefined;
        p.add("io.max", "{s}", .{fmtIoMax(&b, r)});
    };
    return p;
}

/// Apply `limits` to `g`: validate every field first (a bad field writes
/// nothing), then write in a safe order (see `planLimits`). Updates to one
/// group are serialised with flock(2) on the group directory, across
/// threads and processes.
///
/// Warning: a memory.max below current usage makes the kernel reclaim
/// synchronously inside this call and, if it cannot free enough, OOM-kill
/// in the group. `applyLimitsSoft` is the non-blocking alternative.
pub fn applyLimits(g: Group, limits: Limits) Error!void {
    _ = try applyMode(g, limits, .full);
}

/// Like `applyLimits` but never lowers memory.max: it caps memory.high at
/// the new max instead (throttle and reclaim, never OOM) and reports
/// `memory_max_deferred`, leaving the governor to write max later.
/// A memory.high write may still reclaim briefly inside the call.
pub fn applyLimitsSoft(g: Group, limits: Limits) Error!Applied {
    return applyMode(g, limits, .soft);
}

const lock_ex = 2;
const lock_un = 8;

fn applyMode(g: Group, limits: Limits, mode: ApplyMode) Error!Applied {
    const lock = try fsE(fs.openAt(g.path, "", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }));
    defer fs.close(lock);
    while (true) {
        const e = linux.errno(linux.flock(lock, lock_ex));
        if (e == .SUCCESS) break;
        if (e != .INTR) return fs.mapErrno(e);
    }
    defer _ = linux.flock(lock, lock_un);

    var cur: ?u64 = null;
    if (g.ctl.memory) {
        var b: [64]u8 = undefined;
        cur = try parse.maxOrNum(try readE(g.path, "memory.max", &b));
    }
    const plan = try planLimits(g, limits, cur, mode);
    for (plan.ops[0..plan.n]) |*op| {
        fs.write(g.path, op.file, op.value()) catch |e| switch (e) {
            error.NotFound => if (!op.optional) return e,
            else => return e,
        };
    }
    return plan.applied;
}

fn fmtNum(b: []u8, v: u64) []const u8 {
    return std.fmt.bufPrint(b, "{d}", .{v}) catch unreachable;
}

fn fmtMax(b: []u8, v: ?u64) []const u8 {
    return if (v) |x| fmtNum(b, x) else "max";
}

/// Kernel limits for cpu.max (kernel/sched/core.c): quota >= 1ms, period
/// 1ms..1s.
pub const cpu_quota_min_us = 1000;
pub const cpu_period_max_us = 1_000_000;

/// cpu.max line from cores: "<quota> <period>" or "max <period>".
/// The quota is never rounded up past the request: when cores*period falls
/// under the 1000us kernel minimum, the period is scaled up instead
/// (quota 1000, period ceil(1000/cores)), so the cap is at most `cores`.
/// Below 0.001 cores (1000us per 1s) it returns InvalidArgument.
pub fn fmtCpuMax(b: []u8, cores: ?f64, period_us: u32) Error![]const u8 {
    if (period_us < 1000 or period_us > cpu_period_max_us) return error.InvalidArgument;
    const c = cores orelse return std.fmt.bufPrint(b, "max {d}", .{period_us}) catch unreachable;
    if (!(c > 0) or c > 1_000_000) return error.InvalidArgument;
    const exact = c * @as(f64, @floatFromInt(period_us));
    if (exact >= cpu_quota_min_us) {
        // Floor (with a tiny epsilon for float noise) so the cap never grows.
        const q: u64 = @intFromFloat(@floor(exact + 1e-6));
        return std.fmt.bufPrint(b, "{d} {d}", .{ q, period_us }) catch unreachable;
    }
    const p = @ceil(@as(f64, cpu_quota_min_us) / c - 1e-9);
    if (p > cpu_period_max_us) return error.InvalidArgument;
    return std.fmt.bufPrint(b, "{d} {d}", .{ @as(u64, cpu_quota_min_us), @as(u64, @intFromFloat(p)) }) catch unreachable;
}

fn fmtIoMax(b: []u8, r: IoMax) []const u8 {
    var tb: [4][24]u8 = undefined;
    return std.fmt.bufPrint(b, "{d}:{d} rbps={s} wbps={s} riops={s} wiops={s}", .{
        r.major,                  r.minor,
        fmtMax(&tb[0], r.rbps),   fmtMax(&tb[1], r.wbps),
        fmtMax(&tb[2], r.riops),  fmtMax(&tb[3], r.wiops),
    }) catch unreachable;
}

/// Snapshot of a group's usage. Missing optional files read as 0/null.
pub const Stats = struct {
    memory_current: u64 = 0,
    /// memory.peak (kernel >= 5.19); null if absent.
    memory_peak: ?u64 = null,
    anon: u64 = 0,
    file: u64 = 0,
    events_high: u64 = 0,
    events_max: u64 = 0,
    events_oom: u64 = 0,
    events_oom_kill: u64 = 0,
    memory_pressure: Psi = .{},
    cpu_pressure: Psi = .{},
    cpu_usage_usec: u64 = 0,
    pids_current: u64 = 0,
};

pub fn stats(g: Group) Error!Stats {
    var s: Stats = .{};
    var b: [8192]u8 = undefined;
    if (g.ctl.memory) {
        s.memory_current = try readNum(g, "memory.current");
        s.memory_peak = readNum(g, "memory.peak") catch |e| switch (e) {
            error.NotFound => null,
            else => return e,
        };
        const st = try readE(g.path, "memory.stat", &b);
        s.anon = parse.keyed(st, "anon") orelse 0;
        s.file = parse.keyed(st, "file") orelse 0;
        const ev = try readE(g.path, "memory.events", &b);
        s.events_high = parse.keyed(ev, "high") orelse 0;
        s.events_max = parse.keyed(ev, "max") orelse 0;
        s.events_oom = parse.keyed(ev, "oom") orelse 0;
        s.events_oom_kill = parse.keyed(ev, "oom_kill") orelse 0;
    }
    s.memory_pressure = try readPsi(g, .memory);
    s.cpu_pressure = try readPsi(g, .cpu);
    const cs = try readE(g.path, "cpu.stat", &b);
    s.cpu_usage_usec = parse.keyed(cs, "usage_usec") orelse 0;
    if (g.ctl.pids) s.pids_current = try readNum(g, "pids.current");
    return s;
}

fn readNum(g: Group, file: []const u8) Error!u64 {
    var b: [64]u8 = undefined;
    return (try parse.maxOrNum(try readE(g.path, file, &b))) orelse std.math.maxInt(u64);
}

pub const Resource = enum {
    memory,
    cpu,
    io,
    fn file(r: Resource) []const u8 {
        return switch (r) {
            .memory => "memory.pressure",
            .cpu => "cpu.pressure",
            .io => "io.pressure",
        };
    }
};

pub fn readPsi(g: Group, r: Resource) Error!Psi {
    var b: [512]u8 = undefined;
    return parse.psi(try readE(g.path, r.file(), &b));
}

pub fn readPressure(io: std.Io, g: Group) Error!Pressure {
    _ = io;
    const p = try readPsi(g, .memory);
    return .{ .some_avg10 = p.some.avg10, .full_avg10 = p.full.avg10 };
}

/// memory.current in bytes.
pub fn memoryCurrent(io: std.Io, g: Group) Error!u64 {
    _ = io;
    return readNum(g, "memory.current");
}

pub const TriggerKind = enum { some, full };

/// Open a PSI trigger: the returned fd raises POLLPRI when stall time over
/// `window_us` exceeds `stall_us` (e.g. some 150000 1000000). The event loop
/// polls it; close with `closeTrigger`. Unprivileged callers need a window
/// that is a multiple of 2s (kernel rule), else InvalidArgument.
pub fn openPsiTrigger(g: Group, r: Resource, kind: TriggerKind, stall_us: u32, window_us: u32) Error!i32 {
    const fd = try fsE(fs.openAt(g.path, r.file(), .{ .ACCMODE = .RDWR, .NONBLOCK = true }));
    errdefer fs.close(fd);
    var b: [64]u8 = undefined;
    const line = std.fmt.bufPrintZ(&b, "{s} {d} {d}", .{ @tagName(kind), stall_us, window_us }) catch unreachable;
    // The kernel wants the trailing NUL included.
    const rc = linux.write(fd, line.ptr, line.len + 1);
    const e = linux.errno(rc);
    if (e != .SUCCESS) return fs.mapErrno(e);
    return fd;
}

pub fn closeTrigger(fd: i32) void {
    fs.close(fd);
}

/// Wait up to timeout_ms for POLLPRI on a trigger fd. true = pressure event,
/// false = timeout or EINTR. POLLNVAL (fd not open) -> InvalidArgument;
/// POLLERR/POLLHUP (group removed, trigger dead) -> NotFound. Neither is
/// ever reported as "no event".
pub fn waitTrigger(fd: i32, timeout_ms: i32) Error!bool {
    var p = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.PRI, .revents = 0 }};
    const rc = linux.poll(&p, 1, timeout_ms);
    const e = linux.errno(rc);
    if (e == .INTR) return false;
    if (e != .SUCCESS) return fs.mapErrno(e);
    if (p[0].revents & linux.POLL.NVAL != 0) return error.InvalidArgument;
    if (p[0].revents & (linux.POLL.ERR | linux.POLL.HUP) != 0) return error.NotFound; // group gone
    return rc > 0 and p[0].revents & linux.POLL.PRI != 0;
}

/// Move pid into the group (cgroup.procs).
pub fn addProcess(io: std.Io, g: Group, pid: std.posix.pid_t) Error!void {
    _ = io;
    try addPid(g, pid);
}

pub fn addPid(g: Group, pid: linux.pid_t) Error!void {
    try writePid(g.path, pid);
}

fn writePid(dir: []const u8, pid: linux.pid_t) Error!void {
    if (pid <= 0) return error.InvalidArgument;
    var b: [24]u8 = undefined;
    try writeE(dir, "cgroup.procs", std.fmt.bufPrint(&b, "{d}", .{pid}) catch unreachable);
}

/// Pids in the group (not descendants), up to out.len.
pub fn procs(g: Group, out: []linux.pid_t) Error![]linux.pid_t {
    var b: [16 * 1024]u8 = undefined;
    const t = try readE(g.path, "cgroup.procs", &b);
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, t, '\n');
    while (it.next()) |s| {
        if (n == out.len) break;
        out[n] = std.fmt.parseInt(linux.pid_t, s, 10) catch continue;
        n += 1;
    }
    return out[0..n];
}

fn eventsKey(g: Group, key: []const u8) Error!u64 {
    var b: [256]u8 = undefined;
    const t = try readE(g.path, "cgroup.events", &b);
    return parse.keyed(t, key) orelse error.InvalidFormat;
}

/// Monotonic milliseconds (CLOCK_MONOTONIC: immune to wall-clock jumps).
fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

fn waitEvent(g: Group, key: []const u8, want: u64, timeout_ms: u32) Error!void {
    const deadline = nowMs() + timeout_ms;
    while (true) {
        if (try eventsKey(g, key) == want) return;
        if (nowMs() >= deadline) return error.Timeout;
        fs.sleepMs(5);
    }
}

/// Freeze every process in the group (Suspend level); waits until frozen.
/// On timeout the freeze is undone (cgroup.freeze = 0) and Timeout is
/// returned, so a failed freeze never leaves the group half-frozen.
pub fn freeze(g: Group, timeout_ms: u32) Error!void {
    return freezeWith(g, timeout_ms, waitFrozen);
}

pub const WaitFn = *const fn (g: Group, timeout_ms: u32) Error!void;

fn waitFrozen(g: Group, timeout_ms: u32) Error!void {
    return waitEvent(g, "frozen", 1, timeout_ms);
}

/// `freeze` with a custom wait step (tests inject a timeout).
pub fn freezeWith(g: Group, timeout_ms: u32, wait: WaitFn) Error!void {
    try writeE(g.path, "cgroup.freeze", "1");
    wait(g, timeout_ms) catch |e| {
        writeE(g.path, "cgroup.freeze", "0") catch {};
        return e;
    };
}

pub fn thaw(g: Group, timeout_ms: u32) Error!void {
    try writeE(g.path, "cgroup.freeze", "0");
    try waitEvent(g, "frozen", 0, timeout_ms);
}

pub fn isPopulated(g: Group) Error!bool {
    return try eventsKey(g, "populated") != 0;
}

/// SIGKILL every process in the group and its descendants (cgroup.kill).
pub fn killAll(g: Group) Error!void {
    try writeE(g.path, "cgroup.kill", "1");
}

pub const RemoveOptions = struct {
    /// false forces the fallback (tests): SIGKILL each pid listed in
    /// cgroup.procs of the group and every descendant.
    use_cgroup_kill: bool = true,
};

/// Kill all, wait until empty, remove descendants and the group, retrying
/// kill -> rmdir until the directory is gone or `timeout_ms` (monotonic
/// clock) passes (Timeout). Kernels without cgroup.kill (< 5.14) get
/// SIGKILL per pid. A missing group counts as removed.
/// Only direct children of our base are accepted (NotOwned otherwise, and
/// always for the base and runtime groups themselves).
pub fn removeWait(g: Group, timeout_ms: u32) Error!void {
    return removeWaitWith(g, timeout_ms, .{});
}

pub fn removeWaitWith(g: Group, timeout_ms: u32, opts: RemoveOptions) Error!void {
    if (!fs.exists(g.path, "")) return;
    try checkRemovable(g.path);
    return removeUnchecked(g, timeout_ms, opts);
}

fn removeUnchecked(g: Group, timeout_ms: u32, opts: RemoveOptions) Error!void {
    const deadline = nowMs() + timeout_ms;
    var use_kill = opts.use_cgroup_kill;
    while (fs.exists(g.path, "")) {
        if (use_kill) {
            killAll(g) catch |e| switch (e) {
                // Dir present but no cgroup.kill: old kernel.
                error.NotFound => use_kill = false,
                else => return e,
            };
        }
        if (!use_kill) try killPidsTree(g.path);
        rmTreeOnce(g.path) catch |e| switch (e) {
            error.Busy => {}, // tasks still exiting
            else => return e,
        };
        if (!fs.exists(g.path, "")) return;
        if (nowMs() >= deadline) return error.Timeout;
        fs.sleepMs(5);
    }
}

/// SIGKILL every pid in cgroup.procs of `path` and its descendants.
fn killPidsTree(path: []const u8) Error!void {
    const Ctx = struct {
        parent: []const u8,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            var pb: [fs.max_path]u8 = undefined;
            killPidsTree(try fs.join(&pb, c.parent, child)) catch |e| return toFs(e);
        }
    };
    var b: [16 * 1024]u8 = undefined;
    const listed = fs.read(path, "cgroup.procs", &b) catch |e| switch (e) {
        error.NotFound => return,
        // More pids than fit: kill what we read; the caller loops.
        error.NoSpace => b[0..],
        else => return fsE(@as(fs.Error!void, e)),
    };
    var it = std.mem.tokenizeScalar(u8, listed, '\n');
    while (it.next()) |s| {
        const pid = std.fmt.parseInt(linux.pid_t, s, 10) catch continue;
        if (pid > 0) _ = linux.kill(pid, .KILL);
    }
    fsE(fs.eachSubdir(path, Ctx{ .parent = path }, Ctx.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
}

fn toFs(e: Error) fs.Error {
    return switch (e) {
        error.AccessDenied => error.AccessDenied,
        error.NotFound => error.NotFound,
        error.Busy => error.Busy,
        error.InvalidArgument => error.InvalidArgument,
        error.Unsupported => error.Unsupported,
        error.NameTooLong => error.NameTooLong,
        error.NoSpace => error.NoSpace,
        else => error.Unexpected,
    };
}

/// One pass: rmdir descendants depth-first, then `path`. Busy if any is
/// still populated. A missing dir counts as removed.
fn rmTreeOnce(path: []const u8) Error!void {
    const Ctx = struct {
        parent: []const u8,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            var pb: [fs.max_path]u8 = undefined;
            rmTreeOnce(try fs.join(&pb, c.parent, child)) catch |e| return toFs(e);
        }
    };
    fsE(fs.eachSubdir(path, Ctx{ .parent = path }, Ctx.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
    fs.rmdir(path) catch |e| switch (e) {
        error.NotFound => return,
        else => return fsE(@as(fs.Error!void, e)),
    };
}

// ---- Legacy entry points (pre-card signatures, kept for callers). ----

/// Base this process may use (see `probe`): root -> /sys/fs/cgroup/pelican,
/// rootless -> own delegated cgroup.
pub fn findBase(arena: std.mem.Allocator, io: std.Io) Error![]const u8 {
    _ = io;
    return switch (probe(arena, .{})) {
        .available => |b| b.path,
        .unavailable => error.NotDelegated,
    };
}

/// Set up the tree at `base` (as returned by findBase) and return the base group.
pub fn ensureParent(arena: std.mem.Allocator, io: std.Io, base: []const u8, limits: Limits) Error!Group {
    _ = io;
    const mode: Mode = if (linux.geteuid() == 0) .root else .delegated;
    const t = try setup(arena, .{ .path = base, .mode = mode }, limits);
    return t.base;
}

/// Create (or adopt) `<parent>/<child>`.
pub fn createChild(arena: std.mem.Allocator, io: std.Io, parent: Group, child: []const u8) Error!Group {
    _ = io;
    try validateId(child);
    const p = try std.fmt.allocPrint(arena, "{s}/{s}", .{ parent.path, child });
    _ = try mkdirE(p);
    return .{ .path = p, .ctl = parent.ctl };
}

/// Kill all procs and rmdir (waits up to 5 s).
pub fn remove(io: std.Io, g: Group) Error!void {
    _ = io;
    try removeWait(g, 5000);
}

// ---- error plumbing ----

fn fsE(r: anytype) Error!@typeInfo(@TypeOf(r)).error_union.payload {
    return r catch |e| switch (e) {
        inline else => |x| @errorCast(x),
    };
}
fn readE(dir: []const u8, file: []const u8, buf: []u8) Error![]const u8 {
    return fsE(fs.read(dir, file, buf));
}
fn writeE(dir: []const u8, file: []const u8, data: []const u8) Error!void {
    return fsE(fs.write(dir, file, data));
}
fn mkdirE(dir: []const u8) Error!bool {
    return fsE(fs.mkdir(dir));
}

// ---- tests ----

test "group name is pelican" {
    try std.testing.expectEqualStrings("pelican", name);
    const l: Limits = .{};
    try std.testing.expect(l.memory_max == null);
}

test "cpu.max from cores" {
    var b: [64]u8 = undefined;
    try std.testing.expectEqualStrings("300000 100000", try fmtCpuMax(&b, 3.0, 100_000));
    try std.testing.expectEqualStrings("50000 100000", try fmtCpuMax(&b, 0.5, 100_000));
    // Under the 1000us kernel minimum the period grows instead of the
    // quota, so the cap never loosens.
    try std.testing.expectEqualStrings("1000 1000000", try fmtCpuMax(&b, 0.001, 100_000));
    try std.testing.expectEqualStrings("1000 200000", try fmtCpuMax(&b, 0.005, 100_000));
    try std.testing.expectEqualStrings("1000 333334", try fmtCpuMax(&b, 0.003, 100_000));
    try std.testing.expectError(error.InvalidArgument, fmtCpuMax(&b, 0.0009, 100_000));
    try std.testing.expectEqualStrings("max 100000", try fmtCpuMax(&b, null, 100_000));
    try std.testing.expectError(error.InvalidArgument, fmtCpuMax(&b, -1, 100_000));
    try std.testing.expectError(error.InvalidArgument, fmtCpuMax(&b, std.math.nan(f64), 100_000));
    try std.testing.expectError(error.InvalidArgument, fmtCpuMax(&b, 1, 10));
}

test "waitTrigger on a dead fd is an error, not 'no event'" {
    var fds: [2]i32 = undefined;
    try std.testing.expect(linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) == .SUCCESS);
    _ = linux.close(fds[0]);
    _ = linux.close(fds[1]);
    // POLLNVAL.
    try std.testing.expectError(error.InvalidArgument, waitTrigger(fds[0], 10));
}

test "memory write order: lowering writes high first, raising writes max first" {
    const lower = try planLimits(.{ .path = "/x" }, .{ .memory_max = 32 * 1024 * 1024, .memory_high = 16 * 1024 * 1024 }, 64 * 1024 * 1024, .full);
    try std.testing.expectEqualStrings("memory.high", lower.ops[0].file);
    try std.testing.expectEqualStrings("memory.max", lower.ops[1].file);
    const raise = try planLimits(.{ .path = "/x" }, .{ .memory_max = 128 * 1024 * 1024, .memory_high = 96 * 1024 * 1024 }, 64 * 1024 * 1024, .full);
    try std.testing.expectEqualStrings("memory.max", raise.ops[0].file);
    try std.testing.expectEqualStrings("memory.high", raise.ops[1].file);
    try std.testing.expectEqualStrings("134217728", raise.ops[0].value());
    // From "max" (null) to a number is a lowering.
    const from_max = try planLimits(.{ .path = "/x" }, .{ .memory_max = 1 << 20 }, null, .full);
    try std.testing.expectEqualStrings("memory.high", from_max.ops[0].file);
}

test "soft plan defers a memory.max lowering and caps high instead" {
    const p = try planLimits(.{ .path = "/x" }, .{ .memory_max = 32 * 1024 * 1024 }, 64 * 1024 * 1024, .soft);
    try std.testing.expect(p.applied.memory_max_deferred);
    try std.testing.expectEqualStrings("memory.high", p.ops[0].file);
    try std.testing.expectEqualStrings("33554432", p.ops[0].value());
    for (p.ops[0..p.n]) |op| try std.testing.expect(!std.mem.eql(u8, op.file, "memory.max"));
    // Raising is never deferred.
    const r = try planLimits(.{ .path = "/x" }, .{ .memory_max = 128 * 1024 * 1024 }, 64 * 1024 * 1024, .soft);
    try std.testing.expect(!r.applied.memory_max_deferred);
}

test "plan validates every field before anything is written" {
    try std.testing.expectError(error.InvalidArgument, planLimits(.{ .path = "/x" }, .{ .memory_max = 1 << 20, .cpu_weight = 0 }, null, .full));
    try std.testing.expectError(error.InvalidArgument, planLimits(.{ .path = "/x" }, .{ .memory_max = 1 << 20, .cpu = -1 }, null, .full));
}

test "a limit whose controller is not enabled is an error, not a silent skip" {
    const no_mem: Group = .{ .path = "/x", .ctl = .{ .memory = false } };
    try std.testing.expectError(error.ControllerUnavailable, planLimits(no_mem, .{ .memory_max = 1 << 20 }, null, .full));
    try std.testing.expectError(error.ControllerUnavailable, planLimits(no_mem, .{ .swap_max = 0 }, null, .full));
    const no_cpu: Group = .{ .path = "/x", .ctl = .{ .cpu = false } };
    try std.testing.expectError(error.ControllerUnavailable, planLimits(no_cpu, .{ .cpu = 1.0 }, null, .full));
    try std.testing.expectError(error.ControllerUnavailable, planLimits(no_cpu, .{ .cpu_weight = 50 }, null, .full));
    const no_pids: Group = .{ .path = "/x", .ctl = .{ .pids = false } };
    try std.testing.expectError(error.ControllerUnavailable, planLimits(no_pids, .{ .pids_max = 5 }, null, .full));
    const no_io: Group = .{ .path = "/x", .ctl = .{ .io = false } };
    try std.testing.expectError(error.ControllerUnavailable, planLimits(no_io, .{ .io_max = &.{.{ .major = 8, .minor = 0, .rbps = 1 }} }, null, .full));
    // Defaults (nulls) need no controller.
    const none: Group = .{ .path = "/x", .ctl = .{ .memory = false, .cpu = false, .pids = false } };
    const p = try planLimits(none, .{}, null, .full);
    try std.testing.expectEqual(@as(usize, 0), p.n);
}

test "root base path must sit inside the cgroup2 mount" {
    const m = "/sys/fs/cgroup";
    try std.testing.expectError(error.InvalidArgument, checkBasePath("/sys/fs/cgroup/a/../b", m));
    try std.testing.expectError(error.InvalidArgument, checkBasePath("/sys/fs/cgroup/./b", m));
    try std.testing.expectError(error.InvalidArgument, checkBasePath("/sys/fs/cgroup//b", m));
    try std.testing.expectError(error.InvalidArgument, checkBasePath("/sys/fs/cgroup", m));
    try std.testing.expectError(error.InvalidArgument, checkBasePath("/sys/fs/cgroupx/b", m));
    try std.testing.expectError(error.InvalidArgument, checkBasePath("relative/b", m));
    try std.testing.expectError(error.InvalidArgument, checkBasePath("/tmp/pelican-c2-x", m));
}

test "probe root refuses a mount that is not cgroup2" {
    // A fake "mount" with a cgroup.controllers file but tmpfs/ext4 magic.
    const d = "/tmp/pelican-c2-fakemount";
    _ = linux.mkdir(d, 0o700);
    defer _ = linux.rmdir(d);
    const f = d ++ "/cgroup.controllers";
    const fd: i32 = @intCast(linux.open(f, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600));
    _ = linux.close(fd);
    defer _ = linux.unlink(f);
    const p = probe(std.testing.allocator, .{ .mode = .root, .mount = d, .root_path = d ++ "/x" });
    try std.testing.expect(p == .unavailable);
    try std.testing.expectEqualStrings("cgroup root is not on a cgroup2 filesystem", p.unavailable);
    const q = probe(std.testing.allocator, .{ .mode = .root, .root_path = "/sys/fs/cgroup/../../tmp/pelican-c2-x" });
    try std.testing.expect(q == .unavailable);
}

test "io.max line" {
    var b: [128]u8 = undefined;
    try std.testing.expectEqualStrings("8:0 rbps=1048576 wbps=max riops=max wiops=100", fmtIoMax(&b, .{ .major = 8, .minor = 0, .rbps = 1 << 20, .wiops = 100 }));
}

test "validateId" {
    try validateId("abc-1_2.x");
    try std.testing.expectError(error.InvalidId, validateId(""));
    try std.testing.expectError(error.InvalidId, validateId(".."));
    try std.testing.expectError(error.InvalidId, validateId("a/b"));
    try std.testing.expectError(error.InvalidId, validateId("x" ** 65));
}

test "probe without cgroup2 is unavailable" {
    const p = probe(std.testing.allocator, .{ .mount = "/nonexistent-pelican-c2" });
    try std.testing.expect(p == .unavailable);
}

test "probe delegated from a fake /proc/self/cgroup" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const f = "/tmp/pelican-c2-fake-proc-cgroup";
    defer _ = linux.unlink(f);
    const cases = [_]struct { text: []const u8, want: []const u8 }{
        .{ .text = "0::/\n", .want = "rootless process sits in the root cgroup" },
        .{ .text = "1:name=systemd:/x\n", .want = "no cgroup v2 entry in /proc/self/cgroup" },
        .{ .text = "0::/pelican-c2-no-such-group\n", .want = "own cgroup is not delegated (run under systemd --user with Delegate=yes)" },
    };
    for (cases) |c| {
        const fd: i32 = @intCast(linux.open(f, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600));
        _ = linux.write(fd, c.text.ptr, c.text.len);
        _ = linux.close(fd);
        const p = probe(a, .{ .mode = .delegated, .proc_self_cgroup = f });
        try std.testing.expect(p == .unavailable);
        try std.testing.expectEqualStrings(c.want, p.unavailable);
    }
    const r = probe(a, .{ .mode = .root, .root_path = "/nonexistent-pelican-c2/x" });
    try std.testing.expect(r == .unavailable);
}

test {
    std.testing.refAllDecls(@This());
    _ = fs;
    _ = parse;
    _ = @import("live_test.zig");
}
