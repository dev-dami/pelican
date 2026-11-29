//! cgroup: cgroup v2 tree (§3).
//!
//!   <base>/runtime   the daemon itself (no-internal-process rule)
//!   <base>/i-<id>    one leaf per instance
//!
//! Base: root -> `Options.root_path` (default /sys/fs/cgroup/pelican).
//! Rootless -> a management subtree `<delegated>/pelican` that `setup`
//! creates exclusively inside the delegated cgroup we already sit in (from
//! /proc/self/cgroup, e.g. a systemd --user scope/service with
//! Delegate=yes), if we can write it. Otherwise `probe` says `.unavailable`
//! with a reason: callers keep running with no limits.
//!
//! Path safety: the cgroup2 mount is opened once (fstatfs magic checked on
//! the fd) and every group is reached by walking one component at a time
//! with openat(O_DIRECTORY|O_NOFOLLOW). Handles (`Base`, `Group`, `Tree`)
//! hold those dir fds, and every mkdir, control-file open, xattr, write and
//! rmdir is made relative to a held fd. Paths in handles are for display and
//! for /proc/<pid>/cgroup comparison only; they are never re-resolved.
//! Handles own their fds: call `deinit`/`close`.
//!
//! Ownership is explicit: a `Group` may be removed only when its handle says
//! `owned` and its held parent is the tree's base. Nothing is inferred from
//! names. Root mode: owned = created exclusively, or marked with trusted.*
//! (only CAP_SYS_ADMIN can set it). Rootless: a user.* marker can be forged
//! by anyone who can write the delegated cgroup, so it is never enough:
//! owned = created exclusively by this `Tree` (kept in memory by cgroup
//! inode), and a management subtree left by an earlier run is reused only
//! after it was removed while empty (a populated one is NotOwned).
const std = @import("std");
const linux = std.os.linux;
pub const fs = @import("fs.zig");
pub const parse = @import("parse.zig");

/// Default parent group name under /sys/fs/cgroup.
pub const name = "pelican";
pub const runtime_child = "runtime";
/// Rootless management subtree inside the delegated cgroup.
pub const managed_child = name;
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
    /// A requested limit needs a controller (or control file, e.g.
    /// memory.swap.max) that the group does not have. Nothing was written.
    ControllerUnavailable,
    /// The cgroup exists but is not ours (no ownership marker, not a child
    /// of our base, or the base/runtime itself).
    NotOwned,
    /// A failed freeze could not be undone: the group may stay frozen.
    ThawFailed,
    Exists,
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
    /// memory.swap.max in bytes; null = "max". The null reset is skipped
    /// when the kernel has no swap accounting; an explicit value there is
    /// ControllerUnavailable.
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

/// A cgroup directory handle. Owns `fd` and `parent_fd`.
pub const Group = struct {
    /// Absolute path (display, and /proc/<pid>/cgroup checks via `rel`).
    path: []const u8,
    /// Index in `path` where the mount-relative cgroup path starts.
    rel_start: usize = 0,
    /// O_RDONLY|O_DIRECTORY fd of the group itself.
    fd: i32 = -1,
    /// Held parent dir (instances only; -1 for base/runtime/opened groups).
    parent_fd: i32 = -1,
    /// Leaf name in parent.
    leaf: []const u8 = "",
    ctl: Controllers = .{},
    /// We created this group exclusively, or adopted it by its marker: it
    /// may be removed.
    owned: bool = false,

    /// The cgroup path as /proc/<pid>/cgroup shows it ("/a/b").
    pub fn rel(g: Group) []const u8 {
        return g.path[g.rel_start..];
    }

    pub fn close(g: *Group) void {
        fs.close(g.fd);
        fs.close(g.parent_fd);
        g.fd = -1;
        g.parent_fd = -1;
    }
};

pub const Mode = enum {
    /// Root: we create and own `root_path`.
    root,
    /// Rootless: our own delegated cgroup.
    delegated,
};

pub const Options = struct {
    /// Base used as root. Tests use /sys/fs/cgroup/pelican-test-<card>*.
    root_path: []const u8 = default_root_path,
    /// cgroup2 mount point.
    mount: []const u8 = "/sys/fs/cgroup",
    proc_self_cgroup: []const u8 = "/proc/self/cgroup",
    /// Override detection (tests). null = by effective uid.
    mode: ?Mode = null,
};

/// A verified place for the tree. Owns `dir_fd`.
pub const Base = struct {
    /// Absolute path of the base.
    path: []const u8,
    mode: Mode,
    /// cgroup2 mount the base sits inside.
    mount: []const u8 = "/sys/fs/cgroup",
    /// root: the base's PARENT dir (the base may not exist yet), on cgroup2.
    /// delegated: the base dir itself (our own delegated cgroup).
    dir_fd: i32 = -1,

    pub fn deinit(b: *Base) void {
        fs.close(b.dir_fd);
        b.dir_fd = -1;
    }

    fn leaf(b: Base) []const u8 {
        return std.fs.path.basename(b.path);
    }
};

/// Ownership marker. Root: trusted.* (cgroupfs keeps it in memory; only
/// CAP_SYS_ADMIN can set or read it, so it cannot be forged by a user).
/// Rootless: user.* (supported by cgroupfs since 5.7; settable only by
/// whoever may write the dir, i.e. the delegated user). Lives as long as the
/// directory.
pub const owner_xattr = "trusted.pelican.owner";
pub const owner_xattr_user = "user.pelican.owner";
pub const owner_value = "pelican";

fn markerName(mode: Mode) [:0]const u8 {
    return if (mode == .root) owner_xattr else owner_xattr_user;
}

fn hasMarker(fd: i32, mode: Mode) bool {
    var v: [32]u8 = undefined;
    const got = fs.getXattr(fd, markerName(mode), &v) catch return false;
    return std.mem.eql(u8, got, owner_value);
}

/// `path` relative to `mount`: plain components strictly inside it.
/// Returns the part after "<mount>/". InvalidArgument otherwise.
pub fn relInside(path: []const u8, mount_in: []const u8) Error![]const u8 {
    const mount = std.mem.trimEnd(u8, mount_in, "/");
    if (mount_in.len == 0 or mount_in[0] != '/') return error.InvalidArgument;
    if (path.len <= mount.len + 1 or !std.mem.startsWith(u8, path, mount) or path[mount.len] != '/')
        return error.InvalidArgument;
    const rel = path[mount.len + 1 ..];
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |c| if (!fs.validName(c)) return error.InvalidArgument;
    return rel;
}

/// Open the cgroup2 mount root; NoCgroup2 unless its fd is on cgroup2.
pub fn openMount(mount: []const u8) Error!i32 {
    const fd = fs.openAbsDir(mount) catch |e| return switch (e) {
        error.NotFound => error.NoCgroup2,
        else => errE(e),
    };
    if (!fs.isCgroup2(fd)) {
        fs.close(fd);
        return error.NoCgroup2;
    }
    return fd;
}

/// Walk `rel` ("a/b/c") from `start_fd` one component at a time with
/// O_NOFOLLOW; every step must stay on cgroup2. Returns a new fd.
pub fn walk(start_fd: i32, rel: []const u8) Error!i32 {
    var cur = try fsE(fs.reopenDir(start_fd));
    errdefer fs.close(cur);
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |c| {
        if (c.len == 0) continue;
        const next = try fsE(fs.openDir(cur, c));
        fs.close(cur);
        cur = next;
        if (!fs.isCgroup2(cur)) return error.NoCgroup2;
    }
    return cur;
}

/// The checks `probe` makes on a root-mode base path, without keeping fds:
/// plain absolute path strictly inside `mount`, no symlink component, parent
/// on cgroup2. InvalidArgument / NoCgroup2.
pub fn checkBasePath(path: []const u8, mount: []const u8) Error!void {
    var b = try openRootBase(path, mount);
    b.deinit();
}

fn openRootBase(path: []const u8, mount: []const u8) Error!Base {
    const rel = try relInside(path, mount);
    const mfd = try openMount(mount);
    defer fs.close(mfd);
    const parent_rel = std.fs.path.dirname(rel) orelse "";
    const pfd = walk(mfd, parent_rel) catch |e| return switch (e) {
        error.NoCgroup2 => error.NoCgroup2,
        error.InvalidArgument => error.InvalidArgument, // symlink on the way
        else => e,
    };
    // A symlink as the leaf itself is refused too.
    if (fs.ident(pfd, std.fs.path.basename(rel))) |_| {
        const leaf_fd = fs.openDir(pfd, std.fs.path.basename(rel)) catch |e| {
            fs.close(pfd);
            return errE(e);
        };
        fs.close(leaf_fd);
    } else |_| {}
    return .{ .path = path, .mode = .root, .mount = mount, .dir_fd = pfd };
}

pub const Probe = union(enum) {
    available: Base,
    /// Why: shown by doctor/status. Limits are off, everything else works.
    unavailable: []const u8,
};

/// Find the base this process may use. Never fails hard: problems come
/// back as `.unavailable` with a reason. `.available` holds an fd: deinit it.
pub fn probe(arena: std.mem.Allocator, opts: Options) Probe {
    const mode = opts.mode orelse (if (linux.geteuid() == 0) Mode.root else Mode.delegated);
    const mfd = openMount(opts.mount) catch |e| return .{ .unavailable = switch (e) {
        error.NoCgroup2 => if (mode == .root and fsExistsAbs(opts.mount)) "cgroup root is not on a cgroup2 filesystem" else "no cgroup v2 mounted at the configured mount",
        else => "cannot open the cgroup2 mount",
    } };
    defer fs.close(mfd);
    switch (mode) {
        .root => {
            var b = openRootBase(opts.root_path, opts.mount) catch |e| return .{ .unavailable = switch (e) {
                error.NoCgroup2 => "cgroup root is not on a cgroup2 filesystem",
                else => "cgroup root must be a plain path (no .., no symlinks) inside the cgroup2 mount",
            } };
            if (!fs.writable(b.dir_fd, "")) {
                b.deinit();
                return .{ .unavailable = "cgroup root parent is not writable" };
            }
            return .{ .available = b };
        },
        .delegated => {
            var buf: [4096]u8 = undefined;
            const text = readAbs(opts.proc_self_cgroup, &buf) catch return .{ .unavailable = "cannot read /proc/self/cgroup" };
            const rel_raw = parse.selfCgroupV2(text) orelse return .{ .unavailable = "no cgroup v2 entry in /proc/self/cgroup" };
            const rel = std.mem.trimEnd(u8, rel_raw, "\n");
            if (std.mem.eql(u8, rel, "/")) return .{ .unavailable = "rootless process sits in the root cgroup" };
            const not_delegated = "own cgroup is not delegated (run under systemd --user with Delegate=yes)";
            const fd = walk(mfd, rel) catch return .{ .unavailable = not_delegated };
            if (!fs.writable(fd, "") or !fs.writable(fd, "cgroup.procs") or !fs.writable(fd, "cgroup.subtree_control")) {
                fs.close(fd);
                return .{ .unavailable = not_delegated };
            }
            const path = std.fmt.allocPrint(arena, "{s}{s}", .{ std.mem.trimEnd(u8, opts.mount, "/"), rel }) catch {
                fs.close(fd);
                return .{ .unavailable = "out of memory" };
            };
            return .{ .available = .{ .path = path, .mode = .delegated, .mount = opts.mount, .dir_fd = fd } };
        },
    }
}

fn fsExistsAbs(p: []const u8) bool {
    const fd = fs.openAbsDir(p) catch return false;
    fs.close(fd);
    return true;
}

/// Read a small absolute file (procfs).
fn readAbs(p: []const u8, buf: []u8) Error![]const u8 {
    const dir = std.fs.path.dirname(p) orelse return error.InvalidArgument;
    const dfd = try fsE(fs.openAbsDir(dir));
    defer fs.close(dfd);
    return fsE(fs.read(dfd, std.fs.path.basename(p), buf));
}

/// Instance groups a Tree created itself, by cgroup inode (kernfs ids are
/// not reused). Lives in the arena given to `setup`. One thread at a time.
pub const OwnedSet = struct {
    gpa: std.mem.Allocator,
    ids: std.ArrayList(fs.Ident) = .empty,

    pub fn has(s: *const OwnedSet, id: fs.Ident) bool {
        for (s.ids.items) |x| if (fs.sameIdent(x, id)) return true;
        return false;
    }
    fn add(s: *OwnedSet, id: fs.Ident) Error!void {
        if (s.has(id)) return;
        try s.ids.append(s.gpa, id);
    }
    fn remove(s: *OwnedSet, id: fs.Ident) void {
        for (s.ids.items, 0..) |x, i| if (fs.sameIdent(x, id)) {
            _ = s.ids.swapRemove(i);
            return;
        };
    }
};

pub const Tree = struct {
    mode: Mode,
    mount: []const u8,
    base: Group,
    runtime: Group,
    /// Held parent of the base: root mode the dir holding `root_path`
    /// (for `destroy`), rootless the delegated cgroup; else -1.
    base_parent_fd: i32 = -1,
    /// Instances this tree created (rootless adoption needs this; root mode
    /// also accepts the trusted.* marker).
    owned_set: ?*OwnedSet = null,

    pub fn deinit(t: *Tree) void {
        t.base.close();
        t.runtime.close();
        fs.close(t.base_parent_fd);
        t.base_parent_fd = -1;
    }

    /// Create `<base>/i-<id>` exclusively and mark it as ours. If it
    /// already exists it is adopted only when this tree created it (any
    /// mode) or, as root, when it carries the trusted.* marker. A rootless
    /// user.* marker alone is never enough: NotOwned.
    /// The returned handle owns fds: `close` it.
    pub fn createInstance(t: Tree, arena: std.mem.Allocator, id: []const u8) Error!Group {
        try validateId(id);
        const leaf = try std.fmt.allocPrint(arena, instance_prefix ++ "{s}", .{id});
        const path = try std.fmt.allocPrint(arena, "{s}/{s}", .{ t.base.path, leaf });
        const parent = try fsE(fs.dup(t.base.fd));
        errdefer fs.close(parent);
        const created = try fsE(fs.mkdirAt(parent, leaf));
        errdefer if (created) fs.rmdirAt(parent, leaf) catch {};
        const fd = try fsE(fs.openDir(parent, leaf));
        errdefer fs.close(fd);
        if (!fs.isCgroup2(fd)) return error.NoCgroup2;
        const id_fd = try fsE(fs.ident(fd, ""));
        // Swapped between mkdirat and open? What we made is fresh.
        if (created and (try eventsKey(fd, "populated") != 0 or try hasSubdir(fd))) return error.NotOwned;
        if (created) {
            fs.setXattrCreate(fd, markerName(t.mode), owner_value) catch |e| switch (e) {
                // Rootless the marker is informational only (ownership is
                // the in-memory set), so any failure there is fine.
                else => if (t.mode == .root) return errE(e),
            };
            if (t.owned_set) |set| try set.add(id_fd);
        } else {
            const mine = if (t.owned_set) |set| set.has(id_fd) else false;
            if (!mine and !(t.mode == .root and hasMarker(fd, .root))) return error.NotOwned;
        }
        return .{
            .path = path,
            .rel_start = t.base.rel_start,
            .fd = fd,
            .parent_fd = parent,
            .leaf = leaf,
            .ctl = t.base.ctl,
            .owned = true,
        };
    }

    /// Remove an instance group of this tree (see `removeWait`).
    pub fn removeInstance(t: Tree, g: Group, timeout_ms: u32) Error!void {
        if (!g.owned or g.parent_fd < 0) return error.NotOwned;
        const a = try fsE(fs.ident(g.parent_fd, ""));
        const b = try fsE(fs.ident(t.base.fd, ""));
        if (!fs.sameIdent(a, b)) return error.NotOwned;
        const self_id = try fsE(fs.ident(g.fd, ""));
        try removeWait(g, timeout_ms);
        if (t.owned_set) |set| set.remove(self_id);
    }

    /// Remove the whole root-mode tree (uninstall, tests). Refuses in
    /// delegated mode, on an unmarked base, and when the caller sits inside.
    /// Kills everything inside; never moves a process anywhere.
    pub fn destroy(t: Tree, timeout_ms: u32) Error!void {
        if (t.mode != .root or t.base_parent_fd < 0) return error.Unsupported;
        if (!hasMarker(t.base.fd, .root)) return error.NotOwned;
        var sb: [fs.max_path]u8 = undefined;
        if (selfCgroupRel(&sb)) |self| {
            const r = t.base.rel();
            if (std.mem.startsWith(u8, self, r) and (self.len == r.len or self[r.len] == '/'))
                return error.Busy;
        }
        var g = t.base;
        g.parent_fd = t.base_parent_fd;
        g.leaf = std.fs.path.basename(t.base.path);
        return removeLocked(g, timeout_ms, .{});
    }

    /// Move the calling process into `<base>/runtime`.
    pub fn moveSelfToRuntime(t: Tree) Error!void {
        try addPid(t.runtime, linux.getpid());
    }
};

/// The calling process's cgroup path ("/a/b") from /proc/self/cgroup.
fn selfCgroupRel(buf: []u8) ?[]const u8 {
    var tb: [4096]u8 = undefined;
    const text = readAbs("/proc/self/cgroup", &tb) catch return null;
    const rel = std.mem.trimEnd(u8, parse.selfCgroupV2(text) orelse return null, "\n");
    if (rel.len > buf.len) return null;
    @memcpy(buf[0..rel.len], rel);
    return buf[0..rel.len];
}

/// Instance ids: 1..64 of [A-Za-z0-9_.-], not starting with '.'.
pub fn validateId(id: []const u8) Error!void {
    if (id.len == 0 or id.len > 64 or id[0] == '.') return error.InvalidId;
    for (id) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '_', '-', '.' => {},
        else => return error.InvalidId,
    };
}

/// Open an existing group by absolute path (walked from the mount with
/// O_NOFOLLOW). The handle is not owned: it can be read, limited and have
/// processes moved in, but never removed.
pub fn openGroup(arena: std.mem.Allocator, mount: []const u8, path: []const u8) Error!Group {
    const rel = try relInside(path, mount);
    const mfd = try openMount(mount);
    defer fs.close(mfd);
    const fd = try walk(mfd, rel);
    errdefer fs.close(fd);
    const m = std.mem.trimEnd(u8, mount, "/");
    return .{ .path = try arena.dupe(u8, path), .rel_start = m.len, .fd = fd, .ctl = readEnabled(fd) };
}

fn readEnabled(fd: i32) Controllers {
    return .{
        .memory = fs.exists(fd, "memory.max"),
        .cpu = fs.exists(fd, "cpu.max"),
        .pids = fs.exists(fd, "pids.max"),
        .io = fs.exists(fd, "io.max"),
    };
}

/// Build the tree on `base`: create it, create runtime, move any processes
/// sitting in the parent-to-be (root: the base; rootless: the delegated
/// cgroup) into runtime, enable +memory +cpu +pids (+io if offered) in
/// subtree_control, and apply `host` limits to the base.
/// Root mode does not move the caller; call `Tree.moveSelfToRuntime`.
/// `base` keeps its own fd; the Tree gets its own (deinit both). `arena`
/// must outlive the Tree (paths and the owned set live there).
///
/// Root mode never takes over a cgroup it did not make: the base is created
/// exclusively (mkdirat on the held parent fd), opened O_NOFOLLOW and marked
/// with `owner_xattr` through that fd, or adopted only when it already has
/// that marker. Otherwise NotOwned, before anything is moved or written. A
/// crash between mkdir and marking leaves an unmarked dir: rmdir it by hand.
///
/// Rootless: the tree base is `<delegated>/pelican`, created exclusively.
/// If one exists (earlier run) it is removed first, but only while nothing
/// runs in it; populated -> NotOwned, nothing moved or written.
pub fn setup(arena: std.mem.Allocator, base: Base, host: Limits) Error!Tree {
    if (base.dir_fd < 0) return error.InvalidArgument;
    const m = std.mem.trimEnd(u8, base.mount, "/");
    _ = try relInside(base.path, base.mount);
    // Every fd below is closed exactly once: by these errdefers on failure,
    // by Tree.deinit on success.
    var base_fd: i32 = -1;
    var parent_fd: i32 = -1;
    var rt_fd: i32 = -1;
    errdefer fs.close(rt_fd);
    errdefer fs.close(base_fd);
    errdefer fs.close(parent_fd);
    parent_fd = try fsE(fs.dup(base.dir_fd));
    var base_path = base.path;
    // Where processes sit that must move to runtime before controllers can
    // be enabled.
    var src_fd: i32 = undefined;
    if (base.mode == .root) {
        base_fd = try claimBase(parent_fd, base.leaf());
        // Refuse before changing anything if the host limits cannot be applied.
        try checkControllers(readEnabled(base_fd), host);
        src_fd = base_fd;
    } else {
        // The management subtree gets what the delegated cgroup offers.
        var cb: [512]u8 = undefined;
        try checkControllers(offeredControllers(try fsE(fs.read(parent_fd, "cgroup.controllers", &cb))), host);
        base_fd = try claimManaged(parent_fd);
        base_path = try std.fmt.allocPrint(arena, "{s}/" ++ managed_child, .{base.path});
        src_fd = parent_fd;
    }
    const set = try arena.create(OwnedSet);
    set.* = .{ .gpa = arena };
    const rt_path = try std.fmt.allocPrint(arena, "{s}/" ++ runtime_child, .{base_path});
    _ = try fsE(fs.mkdirAt(base_fd, runtime_child));
    rt_fd = try fsE(fs.openDir(base_fd, runtime_child));

    // No-internal-process rule: the parent must hold no processes before its
    // subtree_control can enable controllers. (Moves stay inside the tree.)
    try moveAll(src_fd, rt_fd);
    if (base.mode == .delegated) _ = try enableControllers(parent_fd);
    const ctl = try enableControllers(base_fd);

    const t: Tree = .{
        .mode = base.mode,
        .mount = base.mount,
        .base = .{ .path = base_path, .rel_start = m.len, .fd = base_fd, .ctl = ctl },
        .runtime = .{ .path = rt_path, .rel_start = m.len, .fd = rt_fd, .ctl = ctl },
        .base_parent_fd = parent_fd,
        .owned_set = set,
    };
    try setHostLimits(t, host);
    return t;
}

fn offeredControllers(text: []const u8) Controllers {
    return .{
        .memory = parse.hasWord(text, "memory"),
        .cpu = parse.hasWord(text, "cpu"),
        .pids = parse.hasWord(text, "pids"),
        .io = parse.hasWord(text, "io"),
    };
}

/// Move every process in `from_fd`'s cgroup.procs into `to_fd` (a few
/// rounds, for processes forked meanwhile).
fn moveAll(from_fd: i32, to_fd: i32) Error!void {
    var round: u32 = 0;
    while (round < 8) : (round += 1) {
        const Mv = struct {
            to: i32,
            moved: *u32,
            err: *?Error,
            fn each(c: @This(), line: []const u8) void {
                const pid = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
                writePidFd(c.to, pid) catch |e| switch (e) {
                    error.NotFound => return, // exited meanwhile
                    else => {
                        c.err.* = e;
                        return;
                    },
                };
                c.moved.* += 1;
            }
        };
        var moved: u32 = 0;
        var err: ?Error = null;
        try fsE(fs.eachLine(from_fd, "cgroup.procs", Mv{ .to = to_fd, .moved = &moved, .err = &err }, Mv.each));
        if (err) |e| return e;
        if (moved == 0) return;
    }
}

/// Enable every offered controller of memory/cpu/pids/io in `fd`'s
/// subtree_control; io is dropped if refused. Returns what is enabled.
fn enableControllers(fd: i32) Error!Controllers {
    var cbuf: [512]u8 = undefined;
    var ctl = offeredControllers(try fsE(fs.read(fd, "cgroup.controllers", &cbuf)));
    var line_buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&line_buf);
    if (ctl.memory) w.writeAll("+memory ") catch unreachable;
    if (ctl.cpu) w.writeAll("+cpu ") catch unreachable;
    if (ctl.pids) w.writeAll("+pids ") catch unreachable;
    if (ctl.io) w.writeAll("+io ") catch unreachable;
    const line = std.mem.trimEnd(u8, w.buffered(), " ");
    if (line.len > 0) {
        fs.write(fd, "cgroup.subtree_control", line) catch |e| {
            // io may be offered but refused (e.g. delegation lists only some):
            // retry without it.
            if (!ctl.io) return errE(e);
            ctl.io = false;
            const no_io = std.mem.trimEnd(u8, line[0 .. line.len - "+io".len], " ");
            if (no_io.len > 0) try fsE(fs.write(fd, "cgroup.subtree_control", no_io));
        };
    }
    return ctl;
}

/// Create the root-mode base exclusively and mark it through its own
/// O_NOFOLLOW fd, or adopt it only if it already carries our marker.
fn claimBase(parent_fd: i32, leaf: []const u8) Error!i32 {
    const created = try fsE(fs.mkdirAt(parent_fd, leaf));
    errdefer if (created) fs.rmdirAt(parent_fd, leaf) catch {};
    const fd = try fsE(fs.openDir(parent_fd, leaf));
    errdefer fs.close(fd);
    if (!fs.isCgroup2(fd)) return error.NoCgroup2;
    if (!created) {
        if (hasMarker(fd, .root)) return fd;
        return error.NotOwned;
    }
    try fsE(fs.setXattrCreate(fd, owner_xattr, owner_value));
    return fd;
}

/// Rootless: create `<delegated>/pelican` exclusively. One left by an
/// earlier run is never adopted by its marker: it is removed while empty
/// (no process anywhere below), else NotOwned.
fn claimManaged(parent_fd: i32) Error!i32 {
    if (!try fsE(fs.mkdirAt(parent_fd, managed_child))) {
        try reclaimEmpty(parent_fd, managed_child);
        if (!try fsE(fs.mkdirAt(parent_fd, managed_child))) return error.NotOwned; // raced
    }
    errdefer fs.rmdirAt(parent_fd, managed_child) catch {};
    const fd = try fsE(fs.openDir(parent_fd, managed_child));
    errdefer fs.close(fd);
    if (!fs.isCgroup2(fd)) return error.NoCgroup2;
    // Swapped between mkdirat and open? Ours is fresh: empty, unpopulated.
    if (try eventsKey(fd, "populated") != 0 or try hasSubdir(fd)) return error.NotOwned;
    // Informational only (see `OwnedSet`).
    fs.setXattrCreate(fd, owner_xattr_user, owner_value) catch {};
    return fd;
}

/// Remove `leaf` and its descendants only if no process runs anywhere in
/// it; rmdir never kills or moves anything. NotOwned if populated.
fn reclaimEmpty(parent_fd: i32, leaf: []const u8) Error!void {
    const fd = try fsE(fs.openDir(parent_fd, leaf));
    defer fs.close(fd);
    if (!fs.isCgroup2(fd)) return error.NoCgroup2;
    if (try eventsKey(fd, "populated") != 0) return error.NotOwned;
    rmChildren(fd) catch |e| return switch (e) {
        error.Busy => error.NotOwned,
        else => e,
    };
    fs.rmdirAt(parent_fd, leaf) catch |e| return switch (e) {
        error.Busy => error.NotOwned,
        error.NotFound => {},
        else => errE(e),
    };
}

fn hasSubdir(fd: i32) Error!bool {
    const C = struct {
        fn each(_: void, _: []const u8) fs.Error!void {
            return error.Exists;
        }
    };
    fs.eachSubdir(fd, {}, C.each) catch |e| return switch (e) {
        error.Exists => true,
        else => errE(e),
    };
    return false;
}

/// Apply [host] limits to the base (at setup and on live update). The
/// base's own limit files belong to its parent's controllers and are used
/// only if this process may write them. In delegated mode systemd owns
/// them, so a non-default host limit returns ControllerUnavailable (see
/// `hostLimitsSettable`).
pub fn setHostLimits(t: Tree, host: Limits) Error!void {
    var g = t.base;
    g.ctl = .{
        .memory = fs.writable(t.base.fd, "memory.max"),
        .cpu = fs.writable(t.base.fd, "cpu.max"),
        .pids = fs.writable(t.base.fd, "pids.max"),
        .io = fs.writable(t.base.fd, "io.max"),
    };
    try applyLimits(g, host);
}

/// True when the base's memory.max is writable (host budget enforceable).
pub fn hostLimitsSettable(t: Tree) bool {
    return fs.writable(t.base.fd, "memory.max");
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
const max_ops = 8 + max_io_rules;

/// Default bound on waiting for another updater's group lock.
pub const default_lock_timeout_ms: u32 = 5000;

pub const ApplyOptions = struct {
    mode: ApplyMode = .full,
    lock_timeout_ms: u32 = default_lock_timeout_ms,
};

/// What an apply did, also on failure. Writes are made one control file at
/// a time; the kernel has no transaction, so a later write failing (EBUSY,
/// EINVAL from the kernel, ENOMEM) leaves the earlier ones in place.
///
/// Recovery: `committed()` names the files already written with the new
/// values and `failed` the one that was refused; the files after it still
/// hold their old values. Every write is idempotent, so re-applying the
/// last known-good `Limits` (whole struct) restores a consistent state, or
/// re-applying the new `Limits` after fixing the cause completes it.
pub const ApplyReport = struct {
    memory_max_deferred: bool = false,
    files: [max_ops][]const u8 = undefined,
    n_committed: usize = 0,
    /// Optional writes that were not made because the file does not exist
    /// (the default memory.swap.max reset without swap accounting). Never
    /// listed in `committed()`.
    skipped_files: [max_ops][]const u8 = undefined,
    n_skipped: usize = 0,
    /// The write the kernel refused (null on success or a pre-write error).
    failed: ?[]const u8 = null,

    pub fn committed(r: *const ApplyReport) []const []const u8 {
        return r.files[0..r.n_committed];
    }
    pub fn skipped(r: *const ApplyReport) []const []const u8 {
        return r.skipped_files[0..r.n_skipped];
    }
};

const Op = struct {
    file: []const u8,
    buf: [128]u8 = undefined,
    len: usize = 0,
    /// ENOENT on this file is fine (default memory.swap.max reset without
    /// swap accounting).
    optional: bool = false,

    pub fn value(op: *const Op) []const u8 {
        return op.buf[0..op.len];
    }
};

/// Every write an update will make, validated and formatted, in the order
/// it will be made.
pub const Plan = struct {
    ops: [max_ops]Op = undefined,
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
        // Only the default reset may be skipped when the file is missing.
        p.ops[p.n - 1].optional = limits.swap_max == null;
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
/// threads and processes (bounded wait, then Timeout).
///
/// Warning: a memory.max below current usage makes the kernel reclaim
/// synchronously inside this call and, if it cannot free enough, OOM-kill
/// in the group. `applyLimitsSoft` is the non-blocking alternative.
pub fn applyLimits(g: Group, limits: Limits) Error!void {
    var r: ApplyReport = .{};
    try applyLimitsWith(g, limits, .{}, &r);
}

/// Like `applyLimits` but never lowers memory.max: it caps memory.high at
/// the new max instead (throttle and reclaim, never OOM) and reports
/// `memory_max_deferred`, leaving the governor to write max later.
/// A memory.high write may still reclaim briefly inside the call.
pub fn applyLimitsSoft(g: Group, limits: Limits) Error!Applied {
    var r: ApplyReport = .{};
    try applyLimitsWith(g, limits, .{ .mode = .soft }, &r);
    return .{ .memory_max_deferred = r.memory_max_deferred };
}

/// The full form: `report` says what was committed, also on error (see
/// `ApplyReport` for recovery).
pub fn applyLimitsWith(g: Group, limits: Limits, opts: ApplyOptions, report: *ApplyReport) Error!void {
    report.* = .{};
    const lk = try lockGroup(g, opts.lock_timeout_ms);
    defer unlockGroup(lk);

    var cur: ?u64 = null;
    if (g.ctl.memory) {
        var b: [64]u8 = undefined;
        cur = try parse.maxOrNum(try fsE(fs.read(lk, "memory.max", &b)));
    }
    const plan = try planLimits(g, limits, cur, opts.mode);
    if (g.ctl.io) try checkIoDevices(limits.io_max);
    // memory.swap.max: an explicit value on a kernel without it is refused
    // before any write.
    if (limits.swap_max != null and g.ctl.memory and !fs.exists(lk, "memory.swap.max"))
        return error.ControllerUnavailable;
    report.memory_max_deferred = plan.applied.memory_max_deferred;
    try applyPlan(lk, &plan, report);
}

/// Make the plan's writes in order relative to `dfd`, recording each in
/// `report`: committed only when the write happened.
fn applyPlan(dfd: i32, plan: *const Plan, report: *ApplyReport) Error!void {
    for (plan.ops[0..plan.n]) |*op| {
        fs.write(dfd, op.file, op.value()) catch |e| switch (e) {
            error.NotFound => if (op.optional) {
                report.skipped_files[report.n_skipped] = op.file;
                report.n_skipped += 1;
                continue;
            } else {
                report.failed = op.file;
                return error.ControllerUnavailable;
            },
            else => {
                report.failed = op.file;
                return errE(e);
            },
        };
        report.files[report.n_committed] = op.file;
        report.n_committed += 1;
    }
}

/// io.max rules must name an existing block device (/sys/dev/block/M:m),
/// checked before any write. InvalidArgument otherwise.
pub fn checkIoDevices(rules: []const IoMax) Error!void {
    const dfd = fs.openAbsDir("/sys/dev/block") catch return error.Unsupported;
    defer fs.close(dfd);
    for (rules) |r| {
        var b: [32]u8 = undefined;
        const n = std.fmt.bufPrint(&b, "{d}:{d}", .{ r.major, r.minor }) catch unreachable;
        if (!fs.exists(dfd, n)) return error.InvalidArgument;
    }
}

const lock_ex = 2;
const lock_nb = 4;
const lock_un = 8;

/// flock the group dir through a fresh open file description (so two
/// users of the same handle also exclude each other), retrying LOCK_NB
/// until `timeout_ms` passes (Timeout). Returns the locked dir fd: do the
/// group's I/O relative to it.
fn lockGroup(g: Group, timeout_ms: u32) Error!i32 {
    if (g.fd < 0) return error.InvalidArgument;
    const fd = try fsE(fs.reopenDir(g.fd));
    errdefer fs.close(fd);
    const deadline = fs.nowMs() + timeout_ms;
    while (true) {
        const e = linux.errno(linux.flock(fd, lock_ex | lock_nb));
        switch (e) {
            .SUCCESS => return fd,
            .AGAIN, .INTR => {},
            else => return fs.mapErrno(e),
        }
        if (fs.nowMs() >= deadline) return error.Timeout;
        fs.sleepMs(2);
    }
}

fn unlockGroup(fd: i32) void {
    _ = linux.flock(fd, lock_un);
    fs.close(fd);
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
/// The quota is the largest integer q with q/period <= cores (compared as
/// a ratio, no bias), so the cap never exceeds the request. When that is
/// under the 1000us kernel minimum, the period is scaled up instead (quota
/// 1000, the smallest period with 1000/period <= cores). Below 0.001 cores
/// (1000us per 1s) it returns InvalidArgument.
pub fn fmtCpuMax(b: []u8, cores: ?f64, period_us: u32) Error![]const u8 {
    if (period_us < 1000 or period_us > cpu_period_max_us) return error.InvalidArgument;
    const c = cores orelse return std.fmt.bufPrint(b, "max {d}", .{period_us}) catch unreachable;
    if (!(c > 0) or c > 1_000_000) return error.InvalidArgument;
    // Below 1000us per 1s nothing is expressible; refuse before any
    // float -> int conversion (a tiny c would overflow it).
    if (c * @as(f64, cpu_period_max_us) < @as(f64, cpu_quota_min_us)) return error.InvalidArgument;
    const per: f64 = @floatFromInt(period_us);
    var q: u64 = @intFromFloat(@floor(c * per));
    // Fix float noise on either side, judged by the ratio itself.
    while (q > 0 and @as(f64, @floatFromInt(q)) / per > c) q -= 1;
    while (@as(f64, @floatFromInt(q + 1)) / per <= c) q += 1;
    if (q >= cpu_quota_min_us) return std.fmt.bufPrint(b, "{d} {d}", .{ q, period_us }) catch unreachable;
    const qmin: f64 = cpu_quota_min_us;
    var p: u64 = @intFromFloat(@ceil(qmin / c));
    while (qmin / @as(f64, @floatFromInt(p)) > c) p += 1;
    while (p > 1 and qmin / @as(f64, @floatFromInt(p - 1)) <= c) p -= 1;
    if (p > cpu_period_max_us) return error.InvalidArgument;
    return std.fmt.bufPrint(b, "{d} {d}", .{ @as(u64, cpu_quota_min_us), p }) catch unreachable;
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
        const st = try fsE(fs.read(g.fd, "memory.stat", &b));
        s.anon = parse.keyed(st, "anon") orelse 0;
        s.file = parse.keyed(st, "file") orelse 0;
        const ev = try fsE(fs.read(g.fd, "memory.events", &b));
        s.events_high = parse.keyed(ev, "high") orelse 0;
        s.events_max = parse.keyed(ev, "max") orelse 0;
        s.events_oom = parse.keyed(ev, "oom") orelse 0;
        s.events_oom_kill = parse.keyed(ev, "oom_kill") orelse 0;
    }
    s.memory_pressure = try readPsi(g, .memory);
    s.cpu_pressure = try readPsi(g, .cpu);
    const cs = try fsE(fs.read(g.fd, "cpu.stat", &b));
    s.cpu_usage_usec = parse.keyed(cs, "usage_usec") orelse 0;
    if (g.ctl.pids) s.pids_current = try readNum(g, "pids.current");
    return s;
}

fn readNum(g: Group, file: []const u8) Error!u64 {
    var b: [64]u8 = undefined;
    return (try parse.maxOrNum(try fsE(fs.read(g.fd, file, &b)))) orelse std.math.maxInt(u64);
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
    return parse.psi(try fsE(fs.read(g.fd, r.file(), &b)));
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
    const fd = try fsE(fs.openFile(g.fd, r.file(), .RDWR, true));
    errdefer fs.close(fd);
    var b: [64]u8 = undefined;
    const line = std.fmt.bufPrintZ(&b, "{s} {d} {d}", .{ @tagName(kind), stall_us, window_us }) catch unreachable;
    // The kernel wants the trailing NUL included.
    const rc = linux.write(fd, line.ptr, line.len + 1);
    const e = linux.errno(rc);
    if (e != .SUCCESS) return errE(fs.mapErrno(e));
    return fd;
}

pub fn closeTrigger(fd: i32) void {
    fs.close(fd);
}

/// Wait up to timeout_ms for POLLPRI on a trigger fd. true = pressure event,
/// false = timeout or EINTR. A negative fd or POLLNVAL (fd not open) ->
/// InvalidArgument; POLLERR/POLLHUP (group removed, trigger dead) ->
/// NotFound. Neither is ever reported as "no event".
pub fn waitTrigger(fd: i32, timeout_ms: i32) Error!bool {
    // poll(2) silently ignores negative fds: that would read as "no event".
    if (fd < 0) return error.InvalidArgument;
    var p = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.PRI, .revents = 0 }};
    const rc = linux.poll(&p, 1, timeout_ms);
    const e = linux.errno(rc);
    if (e == .INTR) return false;
    if (e != .SUCCESS) return errE(fs.mapErrno(e));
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
    try writePidFd(g.fd, pid);
}

fn writePidFd(dfd: i32, pid: linux.pid_t) Error!void {
    if (pid <= 0) return error.InvalidArgument;
    var b: [24]u8 = undefined;
    try fsE(fs.write(dfd, "cgroup.procs", std.fmt.bufPrint(&b, "{d}", .{pid}) catch unreachable));
}

/// Pids in the group (not descendants), up to out.len. The whole file is
/// read; only complete records are parsed.
pub fn procs(g: Group, out: []linux.pid_t) Error![]linux.pid_t {
    const C = struct {
        out: []linux.pid_t,
        n: *usize,
        fn each(c: @This(), line: []const u8) void {
            if (c.n.* == c.out.len) return;
            c.out[c.n.*] = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
            c.n.* += 1;
        }
    };
    var n: usize = 0;
    try fsE(fs.eachLine(g.fd, "cgroup.procs", C{ .out = out, .n = &n }, C.each));
    return out[0..n];
}

fn eventsKey(dfd: i32, key: []const u8) Error!u64 {
    var b: [256]u8 = undefined;
    const t = try fsE(fs.read(dfd, "cgroup.events", &b));
    return parse.keyed(t, key) orelse error.InvalidFormat;
}

fn waitEvent(dfd: i32, key: []const u8, want: u64, deadline: u64) Error!void {
    while (true) {
        if (try eventsKey(dfd, key) == want) return;
        if (fs.nowMs() >= deadline) return error.Timeout;
        fs.sleepMs(5);
    }
}

/// Freeze every process in the group (Suspend level); waits until frozen.
/// On timeout the freeze is undone (cgroup.freeze = 0) and Timeout is
/// returned, so a failed freeze never leaves the group half-frozen; if the
/// undo itself fails, ThawFailed. Freeze, thaw and removal of one group are
/// serialised by the group lock, so a timed-out freeze cannot undo another
/// caller's freeze.
///
/// Refuses (Busy, nothing written) when the calling process sits in `g` or
/// below it: a frozen caller could never thaw itself.
pub fn freeze(g: Group, timeout_ms: u32) Error!void {
    return freezeWith(g, timeout_ms, waitFrozen);
}

/// Is cgroup path `cur` ("/a/b") `rel` itself or below it?
pub fn relWithin(cur: []const u8, rel: []const u8) bool {
    const r = std.mem.trimEnd(u8, rel, "/");
    if (r.len == 0) return cur.len > 0 and cur[0] == '/';
    if (!std.mem.startsWith(u8, cur, r)) return false;
    return cur.len == r.len or cur[r.len] == '/';
}

/// Busy if `self_rel` (the caller's cgroup) is `g` or below it. An
/// unknown caller cgroup (null) fails closed.
fn refuseSelf(g: Group, self_rel: ?[]const u8) Error!void {
    const self = self_rel orelse return error.Unexpected;
    if (relWithin(self, g.rel())) return error.Busy;
}

/// Wait step: `dfd` is the locked group dir; `deadline` is monotonic ms.
pub const WaitFn = *const fn (dfd: i32, deadline: u64) Error!void;

fn waitFrozen(dfd: i32, deadline: u64) Error!void {
    return waitEvent(dfd, "frozen", 1, deadline);
}

/// `freeze` with a custom wait step (tests inject a timeout).
pub fn freezeWith(g: Group, timeout_ms: u32, wait: WaitFn) Error!void {
    var sb: [fs.max_path]u8 = undefined;
    return freezeAs(g, timeout_ms, wait, selfCgroupRel(&sb));
}

/// `freezeWith` judged as if the caller sat in `self_rel` (tests).
pub fn freezeAs(g: Group, timeout_ms: u32, wait: WaitFn, self_rel: ?[]const u8) Error!void {
    try refuseSelf(g, self_rel);
    const deadline = fs.nowMs() + timeout_ms;
    const lk = try lockGroup(g, timeout_ms);
    defer unlockGroup(lk);
    try fsE(fs.write(lk, "cgroup.freeze", "1"));
    wait(lk, deadline) catch |e| {
        fs.write(lk, "cgroup.freeze", "0") catch return error.ThawFailed;
        return e;
    };
}

pub fn thaw(g: Group, timeout_ms: u32) Error!void {
    const deadline = fs.nowMs() + timeout_ms;
    const lk = try lockGroup(g, timeout_ms);
    defer unlockGroup(lk);
    try fsE(fs.write(lk, "cgroup.freeze", "0"));
    try waitEvent(lk, "frozen", 0, deadline);
}

pub fn isPopulated(g: Group) Error!bool {
    return try eventsKey(g.fd, "populated") != 0;
}

/// SIGKILL every process in the group and its descendants (cgroup.kill).
pub fn killAll(g: Group) Error!void {
    try fsE(fs.write(g.fd, "cgroup.kill", "1"));
}

pub const RemoveOptions = struct {
    /// false forces the fallback (tests): freeze, then SIGKILL each pid of
    /// the group and every descendant through a pidfd, after re-checking
    /// its membership.
    use_cgroup_kill: bool = true,
    /// Fallback only: confirms the freeze before any pid is signalled
    /// (tests inject a timeout).
    wait_frozen: WaitFn = waitFrozen,
};

/// Kill all, wait until empty, remove descendants and the group, retrying
/// kill -> rmdir until the directory is gone or `timeout_ms` (monotonic
/// clock) passes (Timeout). cgroup.kill is used whenever present; kernels
/// without it (< 5.14) get the pidfd fallback. A group already removed
/// counts as removed. Only owned instance handles are accepted (NotOwned
/// otherwise, always for base and runtime). The handle stays open: close it.
/// Processes are killed, never moved anywhere.
pub fn removeWait(g: Group, timeout_ms: u32) Error!void {
    return removeWaitWith(g, timeout_ms, .{});
}

pub fn removeWaitWith(g: Group, timeout_ms: u32, opts: RemoveOptions) Error!void {
    if (!g.owned or g.parent_fd < 0 or g.leaf.len == 0) return error.NotOwned;
    return removeLocked(g, timeout_ms, opts);
}

/// Is `g.leaf` in `g.parent_fd` still the very dir `g.fd` holds?
fn stillLinked(g: Group) Error!bool {
    const a = fs.ident(g.parent_fd, g.leaf) catch |e| switch (e) {
        error.NotFound => return false,
        else => return errE(e),
    };
    const b = try fsE(fs.ident(g.fd, ""));
    if (!fs.sameIdent(a, b)) return error.NotOwned; // replaced under us
    return true;
}

fn removeLocked(g: Group, timeout_ms: u32, opts: RemoveOptions) Error!void {
    const deadline = fs.nowMs() + timeout_ms;
    var sb: [fs.max_path]u8 = undefined;
    // Never kill the caller's own subtree.
    try refuseSelf(g, selfCgroupRel(&sb));
    if (!try stillLinked(g)) return;
    const lk = try lockGroup(g, timeout_ms);
    defer unlockGroup(lk);
    var use_kill = opts.use_cgroup_kill and fs.exists(lk, "cgroup.kill");
    var rel_buf: [fs.max_path]u8 = undefined;
    const rel = g.rel();
    if (rel.len > rel_buf.len) return error.NameTooLong;
    @memcpy(rel_buf[0..rel.len], rel);
    while (true) {
        if (!try stillLinked(g)) return;
        if (use_kill) {
            fs.write(lk, "cgroup.kill", "1") catch |e| switch (e) {
                error.NotFound => use_kill = false,
                else => return errE(e),
            };
        }
        if (!use_kill) {
            // Freeze first so membership cannot change (no forks) while we
            // walk the pids; SIGKILL still reaches frozen tasks. The walk
            // runs only once the kernel confirms frozen=1: a failed or
            // unconfirmed freeze is an error, never a racy kill.
            try freezeConfirmed(lk, deadline, opts.wait_frozen);
            try killPidsTree(lk, &rel_buf, rel.len);
        }
        rmChildren(lk) catch |e| switch (e) {
            error.Busy => {}, // tasks still exiting
            else => return e,
        };
        if (fs.rmdirAt(g.parent_fd, g.leaf)) |_| {
            return;
        } else |e| switch (e) {
            error.NotFound => return,
            error.Busy => {},
            else => return errE(e),
        }
        if (fs.nowMs() >= deadline) return error.Timeout;
        fs.sleepMs(5);
    }
}

/// Write cgroup.freeze=1 on the locked dir and wait for frozen=1. On any
/// failure the freeze is undone (best effort) and the error returned.
fn freezeConfirmed(lk: i32, deadline: u64, wait: WaitFn) Error!void {
    try fsE(fs.write(lk, "cgroup.freeze", "1"));
    wait(lk, deadline) catch |e| {
        fs.write(lk, "cgroup.freeze", "0") catch return error.ThawFailed;
        return e;
    };
}

/// SIGKILL every pid in cgroup.procs of `dfd` and its descendants. Each pid
/// is pinned with pidfd_open, its membership re-checked in
/// /proc/<pid>/cgroup against `rel_buf[0..rel_len]`, then signalled via
/// pidfd_send_signal, so a reused pid is never hit.
fn killPidsTree(dfd: i32, rel_buf: *[fs.max_path]u8, rel_len: usize) Error!void {
    const K = struct {
        rel: []const u8,
        fn each(c: @This(), line: []const u8) void {
            const pid = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
            if (pid > 0) killVerified(pid, c.rel);
        }
    };
    fsE(fs.eachLine(dfd, "cgroup.procs", K{ .rel = rel_buf[0..rel_len] }, K.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
    const D = struct {
        dfd: i32,
        rel_buf: *[fs.max_path]u8,
        rel_len: usize,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            const n = c.rel_len + 1 + child.len;
            if (n > c.rel_buf.len) return error.NameTooLong;
            c.rel_buf[c.rel_len] = '/';
            @memcpy(c.rel_buf[c.rel_len + 1 ..][0..child.len], child);
            const cfd = try fs.openDir(c.dfd, child);
            defer fs.close(cfd);
            killPidsTree(cfd, c.rel_buf, n) catch |e| return toFs(e);
        }
    };
    fsE(fs.eachSubdir(dfd, D{ .dfd = dfd, .rel_buf = rel_buf, .rel_len = rel_len }, D.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
}

fn killVerified(pid: linux.pid_t, rel: []const u8) void {
    const r = linux.pidfd_open(pid, 0);
    if (linux.errno(r) != .SUCCESS) return; // gone
    const pfd: i32 = @intCast(r);
    defer fs.close(pfd);
    var pb: [32]u8 = undefined;
    const dir = std.fmt.bufPrint(&pb, "/proc/{d}", .{pid}) catch return;
    const dfd = fs.openAbsDir(dir) catch return;
    defer fs.close(dfd);
    var b: [4096]u8 = undefined;
    const text = fs.read(dfd, "cgroup", &b) catch return;
    const cur = std.mem.trimEnd(u8, parse.selfCgroupV2(text) orelse return, "\n");
    if (!std.mem.eql(u8, cur, rel)) return; // moved away or pid reused
    _ = linux.pidfd_send_signal(pfd, .KILL, null, 0);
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

/// One pass: rmdir every descendant of `dfd` depth-first, all relative to
/// held fds. Busy if any is still populated.
fn rmChildren(dfd: i32) Error!void {
    const C = struct {
        dfd: i32,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            const cfd = fs.openDir(c.dfd, child) catch |e| switch (e) {
                error.NotFound => return,
                else => return e,
            };
            defer fs.close(cfd);
            rmChildren(cfd) catch |e| return toFs(e);
            fs.rmdirAt(c.dfd, child) catch |e| switch (e) {
                error.NotFound => {},
                else => return e,
            };
        }
    };
    fsE(fs.eachSubdir(dfd, C{ .dfd = dfd }, C.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
}

/// A process named by pid or by pidfd.
pub const PidRef = union(enum) { pid: linux.pid_t, pidfd: i32 };

/// Is the process in `base` or any group below it? For daemon peer checks
/// (e.g. SO_PEERCRED / SO_PEERPIDFD): reject peers that run inside the
/// instance tree. Reads /proc/<pid>/cgroup, and the pid is verified
/// through a pidfd: a pid is pinned with pidfd_open first, a pidfd is
/// mapped to its pid via /proc/self/fdinfo, and after the read the pidfd
/// must still name a live (unreaped) process, so a reused pid is never
/// judged. Callers must treat any error as "reject":
///  - NotFound: exited/reaped, or not visible in our pid namespace;
///  - InvalidArgument: bad pid, fd not a pidfd, or `base` is the root.
/// A pid given as a number can still be reused before this call pins it;
/// prefer a pidfd (SO_PEERPIDFD) when the kernel has one.
pub fn pidInSubtree(who: PidRef, base: Group) Error!bool {
    const rel = base.rel();
    if (rel.len < 2 or rel[0] != '/') return error.InvalidArgument;
    var own: i32 = -1;
    defer fs.close(own);
    var pfd: i32 = -1;
    var pid: linux.pid_t = 0;
    switch (who) {
        .pid => |p| {
            if (p <= 0) return error.InvalidArgument;
            const r = linux.pidfd_open(p, 0);
            const e = linux.errno(r);
            if (e != .SUCCESS) return errE(fs.mapErrno(e));
            own = @intCast(r);
            pfd = own;
            pid = p;
        },
        .pidfd => |fd| {
            if (fd < 0) return error.InvalidArgument;
            pfd = fd;
            pid = try pidOfPidfd(fd);
        },
    }
    var pb: [40]u8 = undefined;
    const path = std.fmt.bufPrint(&pb, "/proc/{d}/cgroup", .{pid}) catch unreachable;
    var b: [4096]u8 = undefined;
    const text = try readAbs(path, &b);
    // Still the same process? (a reaped one gives ESRCH; its pid may be
    // someone else's by now.)
    if (linux.errno(linux.pidfd_send_signal(pfd, @enumFromInt(0), null, 0)) != .SUCCESS) return error.NotFound;
    const cur = std.mem.trimEnd(u8, parse.selfCgroupV2(text) orelse return error.InvalidFormat, "\n");
    return relWithin(cur, rel);
}

/// The pid a pidfd refers to, from /proc/self/fdinfo/<fd> ("Pid:").
fn pidOfPidfd(fd: i32) Error!linux.pid_t {
    var pb: [48]u8 = undefined;
    const path = std.fmt.bufPrint(&pb, "/proc/self/fdinfo/{d}", .{fd}) catch unreachable;
    var b: [1024]u8 = undefined;
    const text = try readAbs(path, &b);
    const v = parsePidLine(text) orelse return error.InvalidArgument; // not a pidfd
    // -1: exited; 0: not in our pid namespace.
    if (v <= 0) return error.NotFound;
    return v;
}

fn parsePidLine(text: []const u8) ?linux.pid_t {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "Pid:")) continue;
        return std.fmt.parseInt(linux.pid_t, std.mem.trim(u8, line[4..], " \t"), 10) catch null;
    }
    return null;
}

// ---- error plumbing ----

fn errE(e: fs.Error) Error {
    return e;
}

fn fsE(r: anytype) Error!@typeInfo(@TypeOf(r)).error_union.payload {
    return r catch |e| switch (e) {
        inline else => |x| @errorCast(x),
    };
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

fn cpuQuota(c: f64, period: u32) !struct { q: u64, p: u64 } {
    var b: [64]u8 = undefined;
    const s = try fmtCpuMax(&b, c, period);
    var it = std.mem.splitScalar(u8, s, ' ');
    return .{ .q = try std.fmt.parseInt(u64, it.next().?, 10), .p = try std.fmt.parseInt(u64, it.next().?, 10) };
}

test "cpu.max rounding: both sides of integer boundaries, never above the request" {
    const period: u32 = 100_000;
    const per: f64 = period;
    // Exactly representable boundaries and their float neighbours.
    var k: u64 = 1000;
    while (k <= 400_000) : (k += 997) {
        const exact = @as(f64, @floatFromInt(k)) / per;
        const below = std.math.nextAfter(f64, exact, 0);
        const above = std.math.nextAfter(f64, exact, std.math.inf(f64));
        const e = try cpuQuota(exact, period);
        try std.testing.expectEqual(k, e.q); // hits the boundary itself
        const bl = try cpuQuota(below, period);
        // Never above the request, whichever branch (period scaling at k=1000).
        try std.testing.expect(@as(f64, @floatFromInt(bl.q)) / @as(f64, @floatFromInt(bl.p)) <= below);
        if (bl.p == period) try std.testing.expect(bl.q == k or bl.q == k - 1);
        const ab = try cpuQuota(above, period);
        try std.testing.expectEqual(k, ab.q);
    }
    // Classic float-noise values.
    for ([_]f64{ 0.29, 0.57, 0.7, 1.1, 2.3, 0.07 }) |c| {
        const r = try cpuQuota(c, period);
        try std.testing.expect(@as(f64, @floatFromInt(r.q)) / per <= c);
        try std.testing.expect(@as(f64, @floatFromInt(r.q + 1)) / per > c);
    }
    try std.testing.expectEqual(@as(u64, 29000), (try cpuQuota(0.29, period)).q);
    // Period-scaling branch: 1000/p <= cores and 1000/(p-1) > cores.
    for ([_]f64{ 0.003, 0.0011, 0.0099, 0.007 }) |c| {
        const r = try cpuQuota(c, period);
        try std.testing.expectEqual(@as(u64, 1000), r.q);
        try std.testing.expect(1000.0 / @as(f64, @floatFromInt(r.p)) <= c);
        try std.testing.expect(1000.0 / @as(f64, @floatFromInt(r.p - 1)) > c);
    }
}

test "waitTrigger on a dead or negative fd is an error, not 'no event'" {
    var fds: [2]i32 = undefined;
    try std.testing.expect(linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) == .SUCCESS);
    _ = linux.close(fds[0]);
    _ = linux.close(fds[1]);
    // POLLNVAL.
    try std.testing.expectError(error.InvalidArgument, waitTrigger(fds[0], 10));
    try std.testing.expectError(error.InvalidArgument, waitTrigger(-1, 10));
    try std.testing.expectError(error.InvalidArgument, waitTrigger(-42, 10));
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

test "swap: only the default reset may be skipped when memory.swap.max is missing" {
    const d = try planLimits(.{ .path = "/x" }, .{}, null, .full);
    const e = try planLimits(.{ .path = "/x" }, .{ .swap_max = 0 }, null, .full);
    for (d.ops[0..d.n]) |op| if (std.mem.eql(u8, op.file, "memory.swap.max")) try std.testing.expect(op.optional);
    for (e.ops[0..e.n]) |op| if (std.mem.eql(u8, op.file, "memory.swap.max")) try std.testing.expect(!op.optional);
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

test "io.max devices are validated up front" {
    try std.testing.expectError(error.InvalidArgument, checkIoDevices(&.{.{ .major = 4095, .minor = 1048575 }}));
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
    try std.testing.expectError(error.InvalidArgument, relInside("/sys/fs/cgroup/a/../b", m));
    try std.testing.expectError(error.InvalidArgument, relInside("/sys/fs/cgroup/./b", m));
    try std.testing.expectError(error.InvalidArgument, relInside("/sys/fs/cgroup//b", m));
    try std.testing.expectError(error.InvalidArgument, relInside("/sys/fs/cgroup", m));
    try std.testing.expectError(error.InvalidArgument, relInside("/sys/fs/cgroupx/b", m));
    try std.testing.expectError(error.InvalidArgument, relInside("relative/b", m));
    try std.testing.expectError(error.InvalidArgument, relInside("/tmp/pelican-c2-x", m));
    try std.testing.expectEqualStrings("a/b", try relInside("/sys/fs/cgroup/a/b", m));
}

fn tmpName(buf: []u8, comptime tag: []const u8) [:0]const u8 {
    return std.fmt.bufPrintZ(buf, "/tmp/pelican-c2-" ++ tag ++ "-{d}", .{linux.getpid()}) catch unreachable;
}

test "probe root refuses a mount that is not cgroup2" {
    // A fake "mount" with a cgroup.controllers file but tmpfs/ext4 magic.
    var db: [64]u8 = undefined;
    const d = tmpName(&db, "fakemount");
    try std.testing.expect(linux.errno(linux.mkdir(d, 0o700)) == .SUCCESS);
    defer _ = linux.rmdir(d);
    var xb: [96]u8 = undefined;
    const x = std.fmt.bufPrint(&xb, "{s}/x", .{d}) catch unreachable;
    const p = probe(std.testing.allocator, .{ .mode = .root, .mount = d, .root_path = x });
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

test "removeWait refuses handles that are not owned instances" {
    try std.testing.expectError(error.NotOwned, removeWait(.{ .path = "/sys/fs/cgroup/x" }, 10));
    try std.testing.expectError(error.NotOwned, removeWait(.{ .path = "/sys/fs/cgroup/x", .owned = true }, 10));
}

test "probe delegated from a fake /proc/self/cgroup" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var fb: [64]u8 = undefined;
    const f = tmpName(&fb, "fake-proc-cgroup");
    defer _ = linux.unlink(f);
    const cases = [_]struct { text: []const u8, want: []const u8 }{
        .{ .text = "0::/\n", .want = "rootless process sits in the root cgroup" },
        .{ .text = "1:name=systemd:/x\n", .want = "no cgroup v2 entry in /proc/self/cgroup" },
        .{ .text = "0::/pelican-c2-no-such-group\n", .want = "own cgroup is not delegated (run under systemd --user with Delegate=yes)" },
        .{ .text = "0::/../../tmp\n", .want = "own cgroup is not delegated (run under systemd --user with Delegate=yes)" },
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

test "cpu.max: cores below 0.001 are refused before any int conversion (no overflow)" {
    var b: [64]u8 = undefined;
    for ([_]f64{ 1e-300, 5e-324, std.math.floatMin(f64), 0.000999, 0.0009999999 }) |c|
        try std.testing.expectError(error.InvalidArgument, fmtCpuMax(&b, c, 100_000));
    try std.testing.expectEqualStrings("1000 1000000", try fmtCpuMax(&b, 0.001, 1000));
}

test "ApplyReport: a skipped optional write is reported as skipped, not committed" {
    var db: [64]u8 = undefined;
    const d = tmpName(&db, "report");
    try std.testing.expect(linux.errno(linux.mkdir(d, 0o700)) == .SUCCESS);
    defer _ = linux.rmdir(d);
    const dfd = try fsE(fs.openAbsDir(d));
    defer fs.close(dfd);
    // memory.high exists, memory.swap.max does not (no swap accounting).
    const ffd = linux.openat(dfd, "memory.high", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600);
    try std.testing.expect(linux.errno(ffd) == .SUCCESS);
    _ = linux.close(@intCast(ffd));
    defer _ = linux.unlinkat(dfd, "memory.high", 0);

    var p: Plan = .{};
    p.add("memory.high", "{d}", .{4096});
    p.addMax("memory.swap.max", null);
    p.ops[p.n - 1].optional = true;
    var r: ApplyReport = .{};
    try applyPlan(dfd, &p, &r);
    try std.testing.expectEqual(@as(usize, 1), r.committed().len);
    try std.testing.expectEqualStrings("memory.high", r.committed()[0]);
    try std.testing.expectEqual(@as(usize, 1), r.skipped().len);
    try std.testing.expectEqualStrings("memory.swap.max", r.skipped()[0]);
    try std.testing.expect(r.failed == null);

    // A required write to a missing file fails and is not committed.
    var q: Plan = .{};
    q.add("memory.high", "{d}", .{8192});
    q.addMax("memory.swap.max", 0);
    var r2: ApplyReport = .{};
    try std.testing.expectError(error.ControllerUnavailable, applyPlan(dfd, &q, &r2));
    try std.testing.expectEqual(@as(usize, 1), r2.committed().len);
    try std.testing.expectEqual(@as(usize, 0), r2.skipped().len);
    try std.testing.expectEqualStrings("memory.swap.max", r2.failed.?);
}

test "relWithin and refuseSelf: own group or below is refused, prefixes are not" {
    try std.testing.expect(relWithin("/a/b", "/a/b"));
    try std.testing.expect(relWithin("/a/b/c", "/a/b"));
    try std.testing.expect(relWithin("/a/b/c", "/a/b/"));
    try std.testing.expect(!relWithin("/a/bc", "/a/b"));
    try std.testing.expect(!relWithin("/a", "/a/b"));
    try std.testing.expect(relWithin("/x", "/"));
    const g: Group = .{ .path = "/sys/fs/cgroup/a/b", .rel_start = "/sys/fs/cgroup".len };
    try std.testing.expectError(error.Busy, refuseSelf(g, "/a/b"));
    try std.testing.expectError(error.Busy, refuseSelf(g, "/a/b/runtime"));
    try refuseSelf(g, "/a/bc");
    try refuseSelf(g, "/a");
    // Unknown caller cgroup: fail closed.
    try std.testing.expectError(error.Unexpected, refuseSelf(g, null));
    // freeze writes nothing when refused (the group path does not even exist).
    try std.testing.expectError(error.Busy, freezeAs(g, 10, waitFrozen, "/a/b/c"));
}

test "parsePidLine" {
    try std.testing.expectEqual(@as(?linux.pid_t, 42), parsePidLine("pos:\t0\nflags:\t02000002\nPid:\t42\nNSpid:\t42\n"));
    try std.testing.expectEqual(@as(?linux.pid_t, -1), parsePidLine("Pid:\t-1\n"));
    try std.testing.expectEqual(@as(?linux.pid_t, null), parsePidLine("pos:\t0\nflags:\t02\n"));
}

/// The test process's own cgroup ("/a/b"), or null when unknown/root.
fn ownRel(buf: []u8) ?[]const u8 {
    const r = selfCgroupRel(buf) orelse return null;
    if (r.len < 2) return null;
    return r;
}

fn groupAt(buf: []u8, rel: []const u8) Group {
    const m = "/sys/fs/cgroup";
    const p = std.fmt.bufPrint(buf, m ++ "{s}", .{rel}) catch unreachable;
    return .{ .path = p, .rel_start = m.len };
}

test "openGroup closes its fd when allocation fails" {
    var sb: [fs.max_path]u8 = undefined;
    const own = ownRel(&sb) orelse return error.SkipZigTest;
    var pb: [fs.max_path + 32]u8 = undefined;
    const g = groupAt(&pb, own);
    const before = fs.countOpenFds();
    var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, openGroup(fa.allocator(), "/sys/fs/cgroup", g.path));
    try std.testing.expectEqual(before, fs.countOpenFds());
}

test "pidInSubtree: by pid and pidfd, ancestors, siblings, prefixes, reaped and bad refs" {
    var sb: [fs.max_path]u8 = undefined;
    const own = ownRel(&sb) orelse return error.SkipZigTest;
    var pb: [fs.max_path + 32]u8 = undefined;
    const g = groupAt(&pb, own);
    const me = linux.getpid();
    try std.testing.expect(try pidInSubtree(.{ .pid = me }, g));
    // An ancestor contains us.
    if (std.fs.path.dirname(own)) |parent| if (parent.len > 1) {
        var qb: [fs.max_path + 32]u8 = undefined;
        try std.testing.expect(try pidInSubtree(.{ .pid = me }, groupAt(&qb, parent)));
    };
    // A sibling that merely shares a name prefix does not.
    var xb: [fs.max_path + 32]u8 = undefined;
    try std.testing.expect(!try pidInSubtree(.{ .pid = me }, groupAt(&xb, own[0 .. own.len - 1])));
    var yb: [fs.max_path + 32]u8 = undefined;
    try std.testing.expect(!try pidInSubtree(.{ .pid = me }, groupAt(&yb, "/pelican-c2-no-such-group")));
    // By pidfd.
    const pfd_r = linux.pidfd_open(me, 0);
    try std.testing.expect(linux.errno(pfd_r) == .SUCCESS);
    const pfd: i32 = @intCast(pfd_r);
    defer fs.close(pfd);
    try std.testing.expect(try pidInSubtree(.{ .pidfd = pfd }, g));
    // Not a pidfd.
    const nfd = try fsE(fs.openAbsDir("/proc"));
    defer fs.close(nfd);
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pidfd = nfd }, g));
    // Bad refs and the root as base.
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pid = 0 }, g));
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pidfd = -1 }, g));
    var rb: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pid = me }, groupAt(&rb, "/")));
    // A reaped child's pidfd is refused, never judged by a reused pid.
    const io = std.testing.io;
    var child = try std.process.spawn(io, .{ .argv = &.{"true"}, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const cfd_r = linux.pidfd_open(child.id.?, 0);
    if (linux.errno(cfd_r) != .SUCCESS) {
        child.kill(io);
        return error.TestUnexpectedResult;
    }
    const cfd: i32 = @intCast(cfd_r);
    defer fs.close(cfd);
    _ = try child.wait(io);
    try std.testing.expectError(error.NotFound, pidInSubtree(.{ .pidfd = cfd }, g));
}

test {
    std.testing.refAllDecls(@This());
    _ = fs;
    _ = parse;
    _ = @import("live_test.zig");
}
