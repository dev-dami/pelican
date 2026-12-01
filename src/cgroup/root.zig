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
//! rmdir is made relative to a held fd. Paths in handles are for display
//! only; no decision compares path strings. Membership questions ("is this
//! process inside that group?") are answered by identity: see
//! `pidInSubtree`. Handles own their fds: call `deinit`/`close`.
//!
//! Ownership is explicit: a `Group` may be removed only when its handle says
//! `owned` and its held parent is the tree's base. Nothing is inferred from
//! names. A marker on an instance dir is never enough rootless (the user.*
//! marker can be forged). Ownership is durable and verified instead:
//!  - one writer: a live `Tree` holds an exclusive flock on `<base>/runtime`
//!    for its whole life, so a second daemon gets Busy and a crashed one
//!    releases it with its last fd;
//!  - records: every instance group this tree creates is recorded as an
//!    xattr on the base dir, `<prefix>i.<id>` = its cgroup inode (kernfs ids
//!    are never reused within a boot). Root: trusted.* (CAP_SYS_ADMIN only).
//!    Rootless: user.* on the management subtree `<delegated>/pelican`,
//!    which only the delegated uid can write and which instances never see
//!    (they run in `i-<id>` below it, behind their own cgroup namespace);
//!  - after a crash, `Tree.adoptOrKill` re-adopts or cgroup.kills exactly the
//!    groups whose inode matches their record, and leaves anything else
//!    alone.
const std = @import("std");
const linux = std.os.linux;
pub const fs = @import("fs.zig");
pub const parse = @import("parse.zig");
/// Park helpers (c4-park): memory.reclaim, swap readings, prefetch.
pub const park = @import("park.zig");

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
    /// Absolute path (display only; `path[0..rel_start]` is the mount).
    path: []const u8,
    /// Index in `path` where the mount-relative cgroup path starts.
    rel_start: usize = 0,
    /// O_RDONLY|O_DIRECTORY fd of the group itself.
    fd: i32 = -1,
    /// Held cgroup2 mount root (tree base and `openGroup` handles; -1 for
    /// instances, whose checks reopen the mount from `path[0..rel_start]`).
    mount_fd: i32 = -1,
    /// Held parent dir (instances only; -1 for base/runtime/opened groups).
    parent_fd: i32 = -1,
    /// Leaf name in parent.
    leaf: []const u8 = "",
    ctl: Controllers = .{},
    /// We created this group exclusively, or adopted it by its marker: it
    /// may be removed.
    owned: bool = false,

    /// The cgroup path as /proc/<pid>/cgroup shows it in the daemon's own
    /// cgroup namespace ("/a/b"). For a tree base and runtime, `setup`
    /// verified that this path, opened under the held mount fd, is the very
    /// directory `fd` holds and that the mount is this process's cgroupns
    /// view (`verifyView`). Display and logs only: membership checks use
    /// `pidInSubtree`, never this string.
    pub fn rel(g: Group) []const u8 {
        return g.path[g.rel_start..];
    }

    pub fn close(g: *Group) void {
        fs.close(g.fd);
        fs.close(g.parent_fd);
        fs.close(g.mount_fd);
        g.fd = -1;
        g.parent_fd = -1;
        g.mount_fd = -1;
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
    /// Rootless: the delegated cgroup was inferred from a restart inside
    /// `<delegated>/pelican/runtime` (see `delegatedFromSelf`). `setup` then
    /// accepts the existing tree only if its deployment marker equals
    /// `deployment`; nothing is moved or adopted otherwise.
    inferred: bool = false,
    /// Rootless: this daemon's deployment identity (its data dir). Recorded
    /// on `<delegated>/pelican` as `deployment_xattr` when the tree is made
    /// (or first claimed); an existing tree with another marker is refused.
    deployment: []const u8 = "",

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
/// Rootless: which deployment (data dir) owns `<delegated>/pelican`.
pub const deployment_xattr = "user.pelican.deployment";

fn markerName(mode: Mode) [:0]const u8 {
    return if (mode == .root) owner_xattr else owner_xattr_user;
}

fn hasMarker(fd: i32, mode: Mode) bool {
    var v: [32]u8 = undefined;
    const got = fs.getXattr(fd, markerName(mode), &v) catch return false;
    return std.mem.eql(u8, got, owner_value);
}

/// Ownership records live on the tree's base dir: `<prefix><id>` = the
/// instance group's cgroup inode in decimal. Root: trusted.* (only
/// CAP_SYS_ADMIN can write or read it). Rootless: user.* on the management
/// subtree (only the delegated uid can write it; instances never see it).
pub const record_prefix_root = "trusted.pelican.i.";
pub const record_prefix_user = "user.pelican.i.";

fn recordPrefix(mode: Mode) []const u8 {
    return if (mode == .root) record_prefix_root else record_prefix_user;
}

const RecordName = [96]u8;

fn recordName(buf: *RecordName, mode: Mode, id: []const u8) [:0]const u8 {
    // ids are validated (<= 64 bytes), so this always fits.
    return std.fmt.bufPrintZ(buf, "{s}{s}", .{ recordPrefix(mode), id }) catch unreachable;
}

fn writeRecord(base_fd: i32, mode: Mode, id: []const u8, ino: u64) Error!void {
    var nb: RecordName = undefined;
    var vb: [24]u8 = undefined;
    try fsE(fs.setXattr(base_fd, recordName(&nb, mode, id), std.fmt.bufPrint(&vb, "{d}", .{ino}) catch unreachable));
}

/// The recorded inode for `id`, or null (none, unreadable or malformed).
fn recordedIno(base_fd: i32, mode: Mode, id: []const u8) ?u64 {
    var nb: RecordName = undefined;
    var vb: [32]u8 = undefined;
    const v = fs.getXattr(base_fd, recordName(&nb, mode, id), &vb) catch return null;
    return std.fmt.parseInt(u64, v, 10) catch null;
}

/// Drop `id`'s record if it still names `ino` (never another group's).
fn dropRecord(base_fd: i32, mode: Mode, id: []const u8, ino: u64) void {
    if (recordedIno(base_fd, mode, id) != ino) return;
    var nb: RecordName = undefined;
    fs.removeXattr(base_fd, recordName(&nb, mode, id)) catch {};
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

/// Rootless: the delegated cgroup for a process sitting at `rel`. A daemon
/// restarted after a crash cannot rejoin its delegated cgroup (it has
/// controllers enabled and children: EBUSY), so a supervisor starts it in
/// the tree's own leaf `<delegated>/pelican/runtime`; that leaf names the
/// delegated cgroup two levels up, whose subtree it then re-adopts.
fn delegatedFromSelf(rel: []const u8) []const u8 {
    const suffix = "/" ++ managed_child ++ "/" ++ runtime_child;
    if (rel.len > suffix.len and std.mem.endsWith(u8, rel, suffix)) return rel[0 .. rel.len - suffix.len];
    return rel;
}

test "checkDeployment: inferred restarts need a matching marker; another deployment is refused" {
    // Any dir with user xattrs works for the marker logic (tmpfs does).
    var pb: [96]u8 = undefined;
    const dir = try std.fmt.bufPrintZ(&pb, "/dev/shm/pelican-a2-lightnet-dep-{d}", .{linux.getpid()});
    if (!fs_ok(linux.mkdirat(linux.AT.FDCWD, dir, 0o700))) return error.SkipZigTest;
    defer _ = linux.unlinkat(linux.AT.FDCWD, dir, linux.AT.REMOVEDIR);
    const fd: i32 = @intCast(linux.open(dir, .{ .DIRECTORY = true, .CLOEXEC = true }, 0));
    defer fs.close(fd);
    // No marker yet: an inferred restart cannot prove anything.
    try std.testing.expectError(error.NotOwned, checkDeployment(fd, "/srv/a", true, false));
    // A normal start claims it (records /srv/a), unless xattrs are missing.
    checkDeployment(fd, "/srv/a", false, false) catch |e| return if (e == error.Unsupported) error.SkipZigTest else e;
    var vb: [64]u8 = undefined;
    const got = fs.getXattr(fd, deployment_xattr, &vb) catch return error.SkipZigTest;
    try std.testing.expectEqualStrings("/srv/a", got);
    // Same deployment: accepted (normal and inferred).
    try checkDeployment(fd, "/srv/a", true, false);
    try checkDeployment(fd, "/srv/a", false, false);
    // A second deployment under the same uid: refused either way.
    try std.testing.expectError(error.NotOwned, checkDeployment(fd, "/srv/b", true, false));
    try std.testing.expectError(error.NotOwned, checkDeployment(fd, "/srv/b", false, false));
    // An inferred restart without an identity: refused.
    try std.testing.expectError(error.NotOwned, checkDeployment(fd, "", true, false));
}

fn fs_ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

test "delegatedFromSelf: a restart in <delegated>/pelican/runtime names <delegated>" {
    try std.testing.expectEqualStrings("/user.slice/x.service", delegatedFromSelf("/user.slice/x.service/pelican/runtime"));
    try std.testing.expectEqualStrings("/user.slice/x.service", delegatedFromSelf("/user.slice/x.service"));
    try std.testing.expectEqualStrings("/pelican/runtime", delegatedFromSelf("/pelican/runtime"));
    try std.testing.expectEqualStrings("/a/xpelican/runtime", delegatedFromSelf("/a/xpelican/runtime"));
}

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
            const own = std.mem.trimEnd(u8, rel_raw, "\n");
            const rel = delegatedFromSelf(own);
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
            return .{ .available = .{ .path = path, .mode = .delegated, .mount = opts.mount, .dir_fd = fd, .inferred = rel.len != own.len } };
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
    /// Instances this tree created or adopted in this run.
    owned_set: ?*OwnedSet = null,
    /// Exclusive flock on `<base>/runtime`, held for the Tree's life: the
    /// one-writer guarantee. Released by `deinit`, or by the kernel when
    /// the process dies.
    lock_fd: i32 = -1,

    pub fn deinit(t: *Tree) void {
        t.base.close();
        t.runtime.close();
        fs.close(t.base_parent_fd);
        t.base_parent_fd = -1;
        fs.close(t.lock_fd);
        t.lock_fd = -1;
    }

    /// Is `fd` (instance `id` under the base) provably ours? Created or
    /// adopted by this tree, or its inode matches the durable record, or
    /// (root mode, trees from before records) it has the trusted.* marker.
    fn provenOwned(t: Tree, id: []const u8, fd: i32, id_fd: fs.Ident) bool {
        if (t.owned_set) |set| if (set.has(id_fd)) return true;
        if (recordedIno(t.base.fd, t.mode, id) == id_fd.ino) return true;
        return t.mode == .root and hasMarker(fd, .root);
    }

    /// Create `<base>/i-<id>` exclusively, mark it, and record its inode
    /// on the base. If it already exists it is adopted only when it is
    /// provably ours (`provenOwned`; a rootless user.* marker alone is never
    /// enough: NotOwned). One left populated by an earlier run is Busy:
    /// `adoptOrKill` decides about those.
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
                // the record), so any failure there is fine.
                else => if (t.mode == .root) return errE(e),
            };
        } else {
            if (!t.provenOwned(id, fd, id_fd)) return error.NotOwned;
            const this_run = if (t.owned_set) |set| set.has(id_fd) else false;
            if (!this_run and try eventsKey(fd, "populated") != 0) return error.Busy;
        }
        try writeRecord(t.base.fd, t.mode, id, id_fd.ino);
        if (t.owned_set) |set| try set.add(id_fd);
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

    /// Remove `<base>/i-<id>` when it is EMPTY (no process, no child
    /// group), whoever marked it. For a daemon killed between mkdir and
    /// marking/recording the group (it is then "not provably ours"
    /// forever). Call only for an id the store has a row for. An empty
    /// cgroup holds nothing to kill, and the kernel's rmdir refuses one
    /// that gained a process or child meanwhile, so this can never stop a
    /// workload. true = removed, false = absent or not empty.
    pub fn reclaimEmpty(t: Tree, id: []const u8) Error!bool {
        try validateId(id);
        var buf: [instance_prefix.len + 128]u8 = undefined;
        const leaf = std.fmt.bufPrint(&buf, instance_prefix ++ "{s}", .{id}) catch return error.InvalidId;
        const fd = fs.openDir(t.base.fd, leaf) catch |e| switch (e) {
            error.NotFound => return false,
            else => return errE(e),
        };
        defer fs.close(fd);
        if (!fs.isCgroup2(fd)) return false;
        if (try eventsKey(fd, "populated") != 0 or try hasSubdir(fd)) return false;
        fs.rmdirAt(t.base.fd, leaf) catch |e| switch (e) {
            error.NotFound => return false,
            error.Busy => return false,
            else => return errE(e),
        };
        return true;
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
        if (std.mem.startsWith(u8, g.leaf, instance_prefix))
            dropRecord(t.base.fd, t.mode, g.leaf[instance_prefix.len..], self_id.ino);
    }

    /// Crash recovery: settle what an earlier daemon left under the base.
    /// Call once after `setup` (the tree lock proves no other daemon is
    /// live). For every child `i-<id>`:
    ///  - provably ours (`provenOwned`: inode matches its record, or root's
    ///    trusted.* marker) and `id` is in `keep`: re-adopted, returned in
    ///    `adopted` as an owned handle (the caller closes it);
    ///  - provably ours, not kept: cgroup.kill, wait, rmdir (`removeWait`),
    ///    record dropped; listed in `killed` (or `failed` with its error);
    ///  - anything else (no or mismatching record, other names): left
    ///    untouched and listed in `foreign`.
    /// Records whose group is gone or replaced are dropped (`stale_records`).
    /// `runtime` is never touched.
    pub fn adoptOrKill(t: Tree, arena: std.mem.Allocator, keep: []const []const u8, timeout_ms: u32) Error!Recovery {
        var rec: Recovery = .{};
        var adopted: std.ArrayList(Group) = .empty;
        errdefer for (adopted.items) |*g| g.close();
        var killed: std.ArrayList([]const u8) = .empty;
        var emptied: std.ArrayList([]const u8) = .empty;
        var failed: std.ArrayList(Recovery.Failure) = .empty;
        var foreign: std.ArrayList([]const u8) = .empty;
        const names = try subdirNames(arena, t.base.fd);
        for (names) |leaf| {
            if (std.mem.eql(u8, leaf, runtime_child)) continue;
            const id = if (std.mem.startsWith(u8, leaf, instance_prefix)) leaf[instance_prefix.len..] else "";
            validateId(id) catch {
                try foreign.append(arena, leaf);
                continue;
            };
            const fd = fs.openDir(t.base.fd, leaf) catch |e| switch (e) {
                error.NotFound => continue, // removed meanwhile
                else => return errE(e),
            };
            var g: Group = .{
                .path = try std.fmt.allocPrint(arena, "{s}/{s}", .{ t.base.path, leaf }),
                .rel_start = t.base.rel_start,
                .fd = fd,
                .leaf = leaf,
                .ctl = t.base.ctl,
            };
            errdefer g.close();
            const id_fd = try fsE(fs.ident(fd, ""));
            if (!fs.isCgroup2(fd) or !t.provenOwned(id, fd, id_fd)) {
                g.close();
                try foreign.append(arena, leaf);
                continue;
            }
            g.parent_fd = try fsE(fs.dup(t.base.fd));
            g.owned = true;
            if (contains(keep, id)) {
                try writeRecord(t.base.fd, t.mode, id, id_fd.ino);
                if (t.owned_set) |set| try set.add(id_fd);
                try adopted.append(arena, g);
                continue;
            }
            // Nothing ran there: a removal, not a kill (logged apart).
            const populated = isPopulated(g) catch true;
            removeWait(g, timeout_ms) catch |e| {
                g.close();
                try failed.append(arena, .{ .leaf = leaf, .err = e });
                continue;
            };
            g.close();
            dropRecord(t.base.fd, t.mode, id, id_fd.ino);
            try (if (populated) &killed else &emptied).append(arena, leaf);
        }
        rec.stale_records = try t.dropStaleRecords(arena);
        rec.adopted = adopted.items;
        rec.killed = killed.items;
        rec.emptied = emptied.items;
        rec.failed = failed.items;
        rec.foreign = foreign.items;
        return rec;
    }

    /// Drop every record on the base whose `i-<id>` is gone or is not the
    /// recorded inode. Returns how many were dropped.
    fn dropStaleRecords(t: Tree, arena: std.mem.Allocator) Error!u32 {
        const buf = try arena.alloc(u8, 64 * 1024);
        const list = try fsE(fs.listXattr(t.base.fd, buf));
        const pfx = recordPrefix(t.mode);
        var n: u32 = 0;
        var it = std.mem.splitScalar(u8, list, 0);
        while (it.next()) |nm| {
            if (!std.mem.startsWith(u8, nm, pfx)) continue;
            const id = nm[pfx.len..];
            var lb: [80]u8 = undefined;
            const leaf = std.fmt.bufPrint(&lb, instance_prefix ++ "{s}", .{id}) catch continue;
            const want = recordedIno(t.base.fd, t.mode, id);
            const have: ?u64 = if (fs.ident(t.base.fd, leaf)) |x| x.ino else |_| null;
            if (want != null and have != null and want.? == have.?) continue;
            var nb: RecordName = undefined;
            const name_z = std.fmt.bufPrintZ(&nb, "{s}", .{nm}) catch continue;
            fs.removeXattr(t.base.fd, name_z) catch continue;
            n += 1;
        }
        return n;
    }

    /// Remove the whole root-mode tree (uninstall, tests). Refuses in
    /// delegated mode, on an unmarked base, and when the caller sits inside.
    /// Kills everything inside; never moves a process anywhere.
    pub fn destroy(t: Tree, timeout_ms: u32) Error!void {
        if (t.mode != .root or t.base_parent_fd < 0) return error.Unsupported;
        if (!hasMarker(t.base.fd, .root)) return error.NotOwned;
        try refuseSelf(t.base, .{ .pid = linux.getpid() });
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

/// What `Tree.adoptOrKill` did. Slices live in the arena given to it.
pub const Recovery = struct {
    pub const Failure = struct { leaf: []const u8, err: Error };
    /// Re-adopted, owned handles (close them).
    adopted: []Group = &.{},
    /// Leaves that had processes: killed and removed.
    killed: []const []const u8 = &.{},
    /// Leaves that were empty (no process): removed, nothing killed.
    emptied: []const []const u8 = &.{},
    /// Provably ours, not kept, but removal failed (left in place).
    failed: []const Failure = &.{},
    /// Not provably ours: left untouched.
    foreign: []const []const u8 = &.{},
    stale_records: u32 = 0,
};

fn contains(list: []const []const u8, x: []const u8) bool {
    for (list) |y| if (std.mem.eql(u8, x, y)) return true;
    return false;
}

/// Names of `fd`'s subdirectories (copied into `arena`).
fn subdirNames(arena: std.mem.Allocator, fd: i32) Error![]const []const u8 {
    const C = struct {
        a: std.mem.Allocator,
        list: *std.ArrayList([]const u8),
        oom: *bool,
        fn each(c: @This(), nm: []const u8) fs.Error!void {
            const d = c.a.dupe(u8, nm) catch {
                c.oom.* = true;
                return error.NoSpace;
            };
            c.list.append(c.a, d) catch {
                c.oom.* = true;
                return error.NoSpace;
            };
        }
    };
    var list: std.ArrayList([]const u8) = .empty;
    var oom = false;
    fs.eachSubdir(fd, C{ .a = arena, .list = &list, .oom = &oom }, C.each) catch |e| {
        if (oom) return error.OutOfMemory;
        return errE(e);
    };
    return list.items;
}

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
    errdefer fs.close(mfd);
    const fd = try walk(mfd, rel);
    errdefer fs.close(fd);
    const m = std.mem.trimEnd(u8, mount, "/");
    return .{ .path = try arena.dupe(u8, path), .rel_start = m.len, .fd = fd, .mount_fd = mfd, .ctl = readEnabled(fd) };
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
/// Rootless: the tree base is the management subtree `<delegated>/pelican`.
/// A fresh one is created exclusively; one left by an earlier run is reused
/// (it sits inside our own delegated cgroup, which only our uid may write).
///
/// Both modes then take the tree lock (exclusive flock on `runtime`): a
/// live second tree on the same base is Busy, before anything is moved or
/// written. Groups an earlier (crashed) run left behind stay as they are
/// until `Tree.adoptOrKill`. Finally the handle strings are checked
/// against the held fds (`verifyView`): Unsupported if the cgroup2 mount is
/// not this process's cgroup-namespace view.
pub fn setup(arena: std.mem.Allocator, base: Base, host: Limits) Error!Tree {
    if (base.dir_fd < 0) return error.InvalidArgument;
    const m = std.mem.trimEnd(u8, base.mount, "/");
    _ = try relInside(base.path, base.mount);
    // Every fd below is closed exactly once: by these errdefers on failure,
    // by Tree.deinit on success.
    var base_fd: i32 = -1;
    var parent_fd: i32 = -1;
    var rt_fd: i32 = -1;
    var lock_fd: i32 = -1;
    var mount_fd: i32 = -1;
    errdefer fs.close(mount_fd);
    errdefer fs.close(lock_fd);
    errdefer fs.close(rt_fd);
    errdefer fs.close(base_fd);
    errdefer fs.close(parent_fd);
    parent_fd = try fsE(fs.dup(base.dir_fd));
    mount_fd = try openMount(base.mount);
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
        base_fd = try claimManaged(parent_fd, base.deployment, base.inferred);
        base_path = try std.fmt.allocPrint(arena, "{s}/" ++ managed_child, .{base.path});
        src_fd = parent_fd;
    }
    const set = try arena.create(OwnedSet);
    set.* = .{ .gpa = arena };
    const rt_path = try std.fmt.allocPrint(arena, "{s}/" ++ runtime_child, .{base_path});
    _ = try fsE(fs.mkdirAt(base_fd, runtime_child));
    rt_fd = try fsE(fs.openDir(base_fd, runtime_child));
    if (!fs.isCgroup2(rt_fd)) return error.NoCgroup2;
    lock_fd = try lockTree(rt_fd);

    // No-internal-process rule: the parent must hold no processes before its
    // subtree_control can enable controllers. (Moves stay inside the tree.)
    try moveAll(src_fd, rt_fd);
    if (base.mode == .delegated) _ = try enableControllers(parent_fd);
    const ctl = try enableControllers(base_fd);

    const t: Tree = .{
        .mode = base.mode,
        .mount = base.mount,
        .base = .{ .path = base_path, .rel_start = m.len, .fd = base_fd, .mount_fd = mount_fd, .ctl = ctl },
        .runtime = .{ .path = rt_path, .rel_start = m.len, .fd = rt_fd, .ctl = ctl },
        .base_parent_fd = parent_fd,
        .owned_set = set,
        .lock_fd = lock_fd,
    };
    try verifyView(t.base);
    try verifyView(t.runtime);
    try setHostLimits(t, host);
    return t;
}

/// Take the tree lock: an exclusive, non-blocking flock on a fresh open
/// file description of `rt_fd`. Busy if another live tree holds it.
fn lockTree(rt_fd: i32) Error!i32 {
    const fd = try fsE(fs.reopenDir(rt_fd));
    errdefer fs.close(fd);
    while (true) {
        const e = linux.errno(linux.flock(fd, lock_ex | lock_nb));
        switch (e) {
            .SUCCESS => return fd,
            .INTR => continue,
            .AGAIN => return error.Busy,
            else => return errE(fs.mapErrno(e)),
        }
    }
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

/// Rootless: the management subtree `<delegated>/pelican`. A fresh one is
/// created exclusively and must still be empty when opened; one left by an
/// earlier run is reused as is (its leftovers are `adoptOrKill`'s job, and
/// the tree lock taken next proves no live tree uses it).
fn claimManaged(parent_fd: i32, deployment: []const u8, inferred: bool) Error!i32 {
    // An inferred restart only re-enters an existing tree, never makes one.
    const created = if (inferred) false else try fsE(fs.mkdirAt(parent_fd, managed_child));
    errdefer if (created) fs.rmdirAt(parent_fd, managed_child) catch {};
    const fd = try fsE(fs.openDir(parent_fd, managed_child));
    errdefer fs.close(fd);
    if (!fs.isCgroup2(fd)) return error.NoCgroup2;
    if (created) {
        // Swapped between mkdirat and open? Ours is fresh: empty, unpopulated.
        if (try eventsKey(fd, "populated") != 0 or try hasSubdir(fd)) return error.NotOwned;
        // Informational only (ownership is the tree lock plus records).
        fs.setXattrCreate(fd, owner_xattr_user, owner_value) catch {};
    }
    try checkDeployment(fd, deployment, inferred, created);
    return fd;
}

/// The deployment marker on `<delegated>/pelican` (`fd`) must name this
/// daemon. Fresh tree: recorded now. Existing tree with a marker: it must
/// match. Existing tree without one (made before markers): claimed and
/// recorded on a normal start, refused on an inferred restart (nothing
/// proves it is ours). An inferred restart with no identity, or on a
/// kernel without cgroupfs user xattrs, is refused too. Every refusal is
/// NotOwned, returned before any process is moved or group adopted.
fn checkDeployment(fd: i32, deployment: []const u8, inferred: bool, created: bool) Error!void {
    if (deployment.len == 0) {
        if (inferred) return error.NotOwned;
        return;
    }
    var vb: [4096]u8 = undefined;
    if (!created) {
        if (fs.getXattr(fd, deployment_xattr, &vb)) |got| {
            if (!std.mem.eql(u8, got, deployment)) return error.NotOwned;
            return;
        } else |e| switch (e) {
            error.Unsupported, error.NotFound => if (inferred) return error.NotOwned,
            else => return errE(e),
        }
    }
    fs.setXattrCreate(fd, deployment_xattr, deployment) catch |e| {
        if (inferred) return error.NotOwned;
        if (e != error.Unsupported) return errE(e);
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

/// The [host] limits a live reload writes on the base (memory is the
/// governor's job: it raises or stages the parent's memory.max itself).
pub const HostLive = struct {
    /// cpu.max as CPUs; null = "max".
    cpu: ?f64 = null,
    cpu_period_us: u32 = 100_000,
    /// pids.max; null = "max".
    pids_max: ?u32 = null,
    /// memory.swap.max in bytes; null = "max".
    swap_max: ?u64 = null,
};

/// One [host] field a live apply could not write, and why.
pub const LiveMiss = struct {
    /// Config key, e.g. "host.cpu".
    key: []const u8,
    /// Why, for the operator (allocated in the arena passed in).
    reason: []const u8,
};

/// Tasks a host pids cap must leave free above the current count: the
/// daemon's own runtime/ group sits under the same cap.
pub const host_pids_headroom = 64;

/// Write `want` on the base's cpu.max, pids.max and memory.swap.max. A
/// controller missing on the base is enabled in the parent only when
/// Pelican owns the parent (rootless: the delegated cgroup) and it offers
/// the controller; in root mode the parent (e.g. /sys/fs/cgroup) is never
/// written. Nothing is enabled for a limit that is "max". A pids cap below
/// the running tasks plus `host_pids_headroom` is refused. Every field is
/// tried; the ones not live are returned (empty = all live).
pub fn applyHostLive(arena: std.mem.Allocator, t: Tree, want: HostLive) error{OutOfMemory}![]const LiveMiss {
    var miss: std.ArrayList(LiveMiss) = .empty;
    const parent = std.fs.path.dirname(t.base.path) orelse t.base.path;
    var cb: [64]u8 = undefined;
    if (fmtCpuMax(&cb, want.cpu, want.cpu_period_us)) |line| {
        if (try liveWrite(arena, t, parent, "cpu", "cpu.max", line, want.cpu == null)) |why| try miss.append(arena, .{ .key = "host.cpu", .reason = why });
    } else |_| try miss.append(arena, .{ .key = "host.cpu", .reason = "invalid value" });
    var pb: [24]u8 = undefined;
    const pids_line = if (want.pids_max) |p| std.fmt.bufPrint(&pb, "{d}", .{p}) catch unreachable else "max";
    const pids_refused: ?[]const u8 = blk: {
        const cap = want.pids_max orelse break :blk null;
        var rb: [32]u8 = undefined;
        const cur = std.fmt.parseInt(u64, std.mem.trim(u8, fs.read(t.base.fd, "pids.current", &rb) catch break :blk null, " \n"), 10) catch break :blk null;
        if (cap >= cur + host_pids_headroom) break :blk null;
        break :blk try std.fmt.allocPrint(arena, "refused: {d} tasks run in {s} now and the cap is {d}; the daemon's runtime/ sits under this cap too, so it must be at least {d} (current + {d})", .{ cur, t.base.path, cap, cur + host_pids_headroom, host_pids_headroom });
    };
    if (pids_refused) |why| try miss.append(arena, .{ .key = "host.pids_max", .reason = why }) else if (try liveWrite(arena, t, parent, "pids", "pids.max", pids_line, want.pids_max == null)) |why| try miss.append(arena, .{ .key = "host.pids_max", .reason = why });
    // memory.swap.max: missing only without swap accounting (the caller
    // reports that as not enforceable).
    var sb: [24]u8 = undefined;
    const swap_line = if (want.swap_max) |sw| std.fmt.bufPrint(&sb, "{d}", .{sw}) catch unreachable else "max";
    if (fs.exists(t.base.fd, "memory.swap.max")) fs.write(t.base.fd, "memory.swap.max", swap_line) catch |e|
        try miss.append(arena, .{ .key = "host.swap", .reason = try std.fmt.allocPrint(arena, "cannot write {s}/memory.swap.max ({s})", .{ t.base.path, @errorName(e) }) });
    return miss.items;
}

/// Write `file` on the base (see `applyHostLive`). null = written, or
/// nothing to do (`unlimited` and the controller is off).
fn liveWrite(arena: std.mem.Allocator, t: Tree, parent: []const u8, comptime ctl: []const u8, comptime file: []const u8, line: []const u8, unlimited: bool) error{OutOfMemory}!?[]const u8 {
    if (!fs.exists(t.base.fd, file)) {
        if (unlimited) return null;
        if (t.mode == .root or t.base_parent_fd < 0)
            return try std.fmt.allocPrint(arena, ctl ++ " controller not enabled on {s}, which Pelican does not own; enable it yourself: echo +" ++ ctl ++ " > {s}/cgroup.subtree_control (and in every parent above it); see INSTALL.md \"cgroup delegation\"", .{ parent, parent });
        var buf: [512]u8 = undefined;
        const offered = fs.read(t.base_parent_fd, "cgroup.controllers", &buf) catch |e|
            return try std.fmt.allocPrint(arena, "cannot read {s}/cgroup.controllers ({s})", .{ parent, @errorName(e) });
        if (!parse.hasWord(offered, ctl))
            return try std.fmt.allocPrint(arena, ctl ++ " controller not delegated to {s} (missing from its cgroup.controllers); restart won't help; see INSTALL.md \"cgroup delegation\"", .{parent});
        fs.write(t.base_parent_fd, "cgroup.subtree_control", "+" ++ ctl) catch |e|
            return try std.fmt.allocPrint(arena, "cannot enable " ++ ctl ++ " in {s}/cgroup.subtree_control ({s}); see INSTALL.md \"cgroup delegation\"", .{ parent, @errorName(e) });
        if (!fs.exists(t.base.fd, file))
            return try std.fmt.allocPrint(arena, "enabled " ++ ctl ++ " in {s} but {s}/{s} did not appear", .{ parent, t.base.path, file });
    }
    fs.write(t.base.fd, file, line) catch |e|
        return try std.fmt.allocPrint(arena, "cannot write {s}/{s} ({s})", .{ t.base.path, file, @errorName(e) });
    return null;
}

/// Enable `ctl` ("pids", "memory") for the instances: in the base's own
/// cgroup.subtree_control (the base is Pelican's). null = enabled (or
/// already on); else why not.
pub fn enableForInstances(arena: std.mem.Allocator, t: Tree, comptime ctl: []const u8) error{OutOfMemory}!?[]const u8 {
    var buf: [512]u8 = undefined;
    const on = fs.read(t.base.fd, "cgroup.subtree_control", &buf) catch |e|
        return try std.fmt.allocPrint(arena, "cannot read {s}/cgroup.subtree_control ({s})", .{ t.base.path, @errorName(e) });
    if (parse.hasWord(on, ctl)) return null;
    const offered = fs.read(t.base.fd, "cgroup.controllers", &buf) catch |e|
        return try std.fmt.allocPrint(arena, "cannot read {s}/cgroup.controllers ({s})", .{ t.base.path, @errorName(e) });
    if (!parse.hasWord(offered, ctl)) {
        const parent = std.fs.path.dirname(t.base.path) orelse t.base.path;
        return try std.fmt.allocPrint(arena, ctl ++ " controller not available in {s}: {s} does not enable it for its children; enable it there yourself (echo +" ++ ctl ++ " > {s}/cgroup.subtree_control); see INSTALL.md \"cgroup delegation\"", .{ t.base.path, parent, parent });
    }
    fs.write(t.base.fd, "cgroup.subtree_control", "+" ++ ctl) catch |e|
        return try std.fmt.allocPrint(arena, "cannot enable " ++ ctl ++ " in {s}/cgroup.subtree_control ({s})", .{ t.base.path, @errorName(e) });
    return null;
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
        r.major,                 r.minor,
        fmtMax(&tb[0], r.rbps),  fmtMax(&tb[1], r.wbps),
        fmtMax(&tb[2], r.riops), fmtMax(&tb[3], r.wiops),
    }) catch unreachable;
}

/// Snapshot of a group's usage. Missing optional files read as 0/null.
pub const Stats = struct {
    memory_current: u64 = 0,
    /// memory.peak (kernel >= 5.19); null if absent.
    memory_peak: ?u64 = null,
    anon: u64 = 0,
    file: u64 = 0,
    /// memory.current less clean, droppable page cache
    /// (`parse.committed`); what admission and the governor count as used.
    committed: u64 = 0,
    events_high: u64 = 0,
    events_max: u64 = 0,
    events_oom: u64 = 0,
    events_oom_kill: u64 = 0,
    memory_pressure: Psi = .{},
    cpu_pressure: Psi = .{},
    cpu_usage_usec: u64 = 0,
    /// cpu.stat user_usec: CPU spent in user space (system time includes
    /// the kernel reclaiming on the cgroup's behalf).
    cpu_user_usec: u64 = 0,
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
        s.committed = parse.committed(s.memory_current, st);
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
    s.cpu_user_usec = parse.keyed(cs, "user_usec") orelse 0;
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

/// Committed memory in bytes: memory.current less reclaimable page cache
/// (`parse.committed`). memory.stat that cannot be read leaves
/// memory.current as is (fail safe).
pub fn memoryCommitted(g: Group) Error!u64 {
    const cur = try readNum(g, "memory.current");
    var b: [8192]u8 = undefined;
    const st = fs.read(g.fd, "memory.stat", &b) catch return cur;
    return parse.committed(cur, st);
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

/// Busy if process `self` (normally the caller) sits in `g` or below it,
/// judged by identity (`pidInSubtree`). Any doubt fails closed with its
/// error.
fn refuseSelf(g: Group, self: PidRef) Error!void {
    if (try pidInSubtree(self, g)) return error.Busy;
}

/// Wait step: `dfd` is the locked group dir; `deadline` is monotonic ms.
pub const WaitFn = *const fn (dfd: i32, deadline: u64) Error!void;

fn waitFrozen(dfd: i32, deadline: u64) Error!void {
    return waitEvent(dfd, "frozen", 1, deadline);
}

/// `freeze` with a custom wait step (tests inject a timeout).
pub fn freezeWith(g: Group, timeout_ms: u32, wait: WaitFn) Error!void {
    return freezeAs(g, timeout_ms, wait, .{ .pid = linux.getpid() });
}

/// `freezeWith` judged as if the caller were process `self` (tests).
pub fn freezeAs(g: Group, timeout_ms: u32, wait: WaitFn, self: PidRef) Error!void {
    try refuseSelf(g, self);
    const deadline = fs.nowMs() + timeout_ms;
    const lk = try lockGroup(g, timeout_ms);
    defer unlockGroup(lk);
    try fsE(fs.write(lk, "cgroup.freeze", "1"));
    wait(lk, deadline) catch |e| {
        fs.write(lk, "cgroup.freeze", "0") catch return error.ThawFailed;
        return e;
    };
}

/// Ask for a freeze without waiting (a caller on an event loop): writes
/// cgroup.freeze=1 under the group lock, taken only if free at once (Timeout
/// otherwise; retry later). `isFrozen` says when it took effect; until then
/// the caller must not treat the group as stopped. Busy when the caller
/// sits in `g`.
pub fn freezeStart(g: Group) Error!void {
    try refuseSelf(g, .{ .pid = linux.getpid() });
    const lk = try lockGroup(g, 0);
    defer unlockGroup(lk);
    try fsE(fs.write(lk, "cgroup.freeze", "1"));
}

/// Undo a freeze without waiting for the tasks to run again (the kernel
/// thaws them on its own once cgroup.freeze is 0). Timeout when the group
/// lock is held; retry later.
pub fn thawStart(g: Group) Error!void {
    const lk = try lockGroup(g, 0);
    defer unlockGroup(lk);
    try fsE(fs.write(lk, "cgroup.freeze", "0"));
}

/// cgroup.events frozen=1: every task of the group is frozen.
pub fn isFrozen(g: Group) Error!bool {
    return try eventsKey(g.fd, "frozen") != 0;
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

/// Process leaves of an instance group (ADR 0002 §1, dx-env). Every
/// process the daemon starts in an instance lives in one leaf, started
/// there with CLONE_INTO_CGROUP, so one process's whole tree can be
/// stopped with that leaf's cgroup.kill (membership follows descendants
/// across setsid/double-fork and names no pid: no reuse race):
///   `p-<name>`            named processes (services, terminals)
///   `x-<seq>`             execs (v0.2 `exec-<seq>`, jf2-root2)
///   `t-<session>-<seq>`   agent turns
///   `init`                the namespace anchor (pelican-init)
/// A v0.2 program stays in the instance group itself. No controller is
/// enabled in an instance's subtree_control (the flat layout: per-process
/// limits are not offered yet), so the no-internal-process rule does not
/// apply; the instance's limits (memory, pids, cpu, freeze, kill) are
/// hierarchical and cover every leaf.
pub const exec_prefix = "x-";
/// The v0.2 name of exec leaves; still swept (an upgrade leaves them).
pub const legacy_exec_prefix = "exec-";
pub const proc_prefix = "p-";
pub const turn_prefix = "t-";
pub const anchor_leaf = "init";

/// Make `<g>/x-<seq>` (the next free seq at or after `seq.*`, which is
/// advanced) and return its dir fd (caller closes). Empty exec groups of
/// earlier execs are removed first, so they never pile up.
pub fn createExecGroup(g: Group, seq: *u64) Error!i32 {
    sweepLeaves(g.fd, exec_prefix);
    sweepLeaves(g.fd, legacy_exec_prefix);
    return createSeqLeaf(g.fd, exec_prefix, seq);
}

/// Make `<dfd>/<prefix><seq>` at the next free seq at or after `seq.*`
/// (advanced) and return its dir fd (caller closes). An existing dir is
/// never reused: it may hold another process.
pub fn createSeqLeaf(dfd: i32, prefix: []const u8, seq: *u64) Error!i32 {
    var tries: u32 = 0;
    while (tries < 16) : (tries += 1) {
        var b: [96]u8 = undefined;
        const leaf = std.fmt.bufPrint(&b, "{s}{d}", .{ prefix, seq.* }) catch return error.InvalidId;
        seq.* +%= 1;
        if (!try fsE(fs.mkdirAt(dfd, leaf))) continue;
        return fsE(fs.openDir(dfd, leaf)) catch |e| {
            fs.rmdirAt(dfd, leaf) catch {};
            return e;
        };
    }
    return error.Exists;
}

/// Open `<dfd>/<leaf>`, creating it; an existing leaf is reused only when
/// it is empty (error.Busy otherwise). Returns its dir fd (caller closes).
pub fn openLeaf(dfd: i32, leaf: []const u8) Error!i32 {
    if (leaf.len == 0 or leaf.len > 64 or std.mem.indexOfScalar(u8, leaf, '/') != null or leaf[0] == '.') return error.InvalidId;
    _ = try fsE(fs.mkdirAt(dfd, leaf));
    const fd = try fsE(fs.openDir(dfd, leaf));
    if (isPopulated(.{ .path = "", .fd = fd }) catch false) {
        fs.close(fd);
        return error.Busy;
    }
    return fd;
}

/// rmdir `<dfd>/<leaf>` if it is unpopulated (best effort).
pub fn removeLeaf(dfd: i32, leaf: []const u8) void {
    fs.rmdirAt(dfd, leaf) catch {};
}

/// Back-compat name of `sweepLeaves(dfd, exec_prefix)`.
pub fn sweepExecGroups(dfd: i32) void {
    sweepLeaves(dfd, exec_prefix);
    sweepLeaves(dfd, legacy_exec_prefix);
}

/// rmdir every unpopulated child of `dfd` whose name starts with `prefix`
/// (the kernel refuses a populated one: Busy, left alone). Best effort.
pub fn sweepLeaves(dfd: i32, prefix: []const u8) void {
    const C = struct {
        d: i32,
        p: []const u8,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            if (!std.mem.startsWith(u8, child, c.p)) return;
            fs.rmdirAt(c.d, child) catch {};
        }
    };
    fs.eachSubdir(dfd, C{ .d = dfd, .p = prefix }, C.each) catch {};
}

/// Whether any child of `dfd` whose name starts with `prefix` holds a
/// process. Unreadable children count as populated (fail safe).
pub fn leavesPopulated(dfd: i32, prefix: []const u8) bool {
    const C = struct {
        d: i32,
        p: []const u8,
        hit: *bool,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            if (!std.mem.startsWith(u8, child, c.p)) return;
            const cfd = fs.openDir(c.d, child) catch |e| switch (e) {
                error.NotFound => return,
                else => {
                    c.hit.* = true;
                    return;
                },
            };
            defer fs.close(cfd);
            if (isPopulated(.{ .path = "", .fd = cfd }) catch true) c.hit.* = true;
        }
    };
    var hit = false;
    fs.eachSubdir(dfd, C{ .d = dfd, .p = prefix, .hit = &hit }, C.each) catch return true;
    return hit;
}

/// cgroup.kill every child of `dfd` whose name starts with `prefix`
/// (best effort).
pub fn killLeaves(dfd: i32, prefix: []const u8) void {
    const C = struct {
        d: i32,
        p: []const u8,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            if (!std.mem.startsWith(u8, child, c.p)) return;
            const cfd = fs.openDir(c.d, child) catch return;
            defer fs.close(cfd);
            killGroupFd(cfd) catch {};
        }
    };
    fs.eachSubdir(dfd, C{ .d = dfd, .p = prefix }, C.each) catch {};
}

/// Whether the instance group `dfd` holds a process outside the anchor
/// leaf: in the group itself or in any other leaf.
pub fn populatedBesides(dfd: i32, leaf: []const u8) bool {
    var b: [1]linux.pid_t = undefined;
    if ((procs(.{ .path = "", .fd = dfd }, &b) catch return true).len > 0) return true;
    const C = struct {
        d: i32,
        skip: []const u8,
        hit: *bool,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            if (std.mem.eql(u8, child, c.skip)) return;
            const cfd = fs.openDir(c.d, child) catch |e| switch (e) {
                error.NotFound => return,
                else => {
                    c.hit.* = true;
                    return;
                },
            };
            defer fs.close(cfd);
            if (isPopulated(.{ .path = "", .fd = cfd }) catch true) c.hit.* = true;
        }
    };
    var hit = false;
    fs.eachSubdir(dfd, C{ .d = dfd, .skip = leaf, .hit = &hit }, C.each) catch return true;
    return hit;
}

/// SIGKILL every process of an exec group and its descendants: cgroup.kill,
/// or (kernel < 5.14) each pid pinned by a pidfd and re-checked as a member
/// before the signal.
pub fn killGroupFd(dfd: i32) Error!void {
    fs.write(dfd, "cgroup.kill", "1") catch |e| switch (e) {
        error.NotFound => return killPidsTree(dfd),
        else => return errE(e),
    };
}

/// f(ctx, line) for every line of cgroup.procs in the group `dfd` and in
/// every group below it (exec groups included). Best effort.
pub fn eachProcTree(dfd: i32, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8) void) void {
    fs.eachLine(dfd, "cgroup.procs", ctx, f) catch {};
    const D = struct {
        parent: i32,
        c: @TypeOf(ctx),
        fn each(d: @This(), child: []const u8) fs.Error!void {
            const cfd = fs.openDir(d.parent, child) catch return;
            defer fs.close(cfd);
            eachProcTree(cfd, d.c, f);
        }
    };
    fs.eachSubdir(dfd, D{ .parent = dfd, .c = ctx }, D.each) catch {};
}

/// Pids in the group and every group below it (exec groups included), up
/// to out.len.
pub fn procsTree(g: Group, out: []linux.pid_t) Error![]linux.pid_t {
    var n: usize = (try procs(g, out)).len;
    const D = struct {
        parent: i32,
        out: []linux.pid_t,
        n: *usize,
        fn each(c: @This(), child: []const u8) fs.Error!void {
            const cfd = fs.openDir(c.parent, child) catch |e| switch (e) {
                error.NotFound => return,
                else => return e,
            };
            defer fs.close(cfd);
            const sub: Group = .{ .path = "", .fd = cfd };
            const got = procsTree(sub, c.out[c.n.*..]) catch |e| return toFs(e);
            c.n.* += got.len;
        }
    };
    fsE(fs.eachSubdir(g.fd, D{ .parent = g.fd, .out = out, .n = &n }, D.each)) catch |e| switch (e) {
        error.NotFound => {},
        else => return e,
    };
    return out[0..n];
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
    if (!try stillLinked(g)) return;
    // Never kill the caller's own subtree.
    try refuseSelf(g, .{ .pid = linux.getpid() });
    const lk = try lockGroup(g, timeout_ms);
    defer unlockGroup(lk);
    var use_kill = opts.use_cgroup_kill and fs.exists(lk, "cgroup.kill");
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
            try killPidsTree(lk);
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
/// is pinned with pidfd_open, then must still be listed in that very
/// group's cgroup.procs (held fd, no path), then is signalled via
/// pidfd_send_signal, so a reused pid is never hit.
fn killPidsTree(dfd: i32) Error!void {
    const K = struct {
        dfd: i32,
        fn each(c: @This(), line: []const u8) void {
            const pid = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
            if (pid > 0) killVerified(c.dfd, pid);
        }
    };
    fsE(fs.eachLine(dfd, "cgroup.procs", K{ .dfd = dfd }, K.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
    const D = struct {
        fn each(parent: i32, child: []const u8) fs.Error!void {
            const cfd = try fs.openDir(parent, child);
            defer fs.close(cfd);
            killPidsTree(cfd) catch |e| return toFs(e);
        }
    };
    fsE(fs.eachSubdir(dfd, dfd, D.each)) catch |e| switch (e) {
        error.NotFound => return,
        else => return e,
    };
}

fn killVerified(dfd: i32, pid: linux.pid_t) void {
    const r = linux.pidfd_open(pid, 0);
    if (linux.errno(r) != .SUCCESS) return; // gone
    const pfd: i32 = @intCast(r);
    defer fs.close(pfd);
    // Pinned now: if `pid` is still a member, it is this process.
    if (!(procsContains(dfd, pid) catch return)) return; // moved away or reused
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
/// (SO_PEERPIDFD) and the self-freeze/self-kill refusals. Identity only, no
/// path-string comparison:
///  1. the process is pinned by a pidfd (`pidfd_open` for a pid; a given
///     pidfd is mapped to its pid through /proc/self/fdinfo, after checking
///     that /proc is this process's own pid namespace);
///  2. /proc/<pid>/cgroup is read (it shows the path in OUR cgroupns);
///  3. that path is opened one component at a time under the held cgroup2
///     mount fd (no prefix stripping), comparing every directory's inode
///     with `base.fd`'s: a match means `base` is that group or an ancestor;
///  4. the process must be listed in the reached group's cgroup.procs (so
///     the path really named its cgroup in this mount and pid namespace),
///  5. and the pidfd must still name the same live pid afterwards.
/// Any doubt is an error, never `false`: callers must treat every error as
/// "reject". NotFound: exited/reaped, not visible to us, moved meanwhile,
/// or its cgroup is " (deleted)"; InvalidArgument: bad pid, not a pidfd,
/// `base` is the mount root or has no fd; InvalidFormat: a path that is not
/// plain components (e.g. outside our cgroupns, "/../x"); Unsupported:
/// /proc belongs to another pid namespace.
/// A pid given as a number can still be reused before this call pins it;
/// prefer a pidfd (SO_PEERPIDFD) when the kernel has one.
pub fn pidInSubtree(who: PidRef, base: Group) Error!bool {
    return pidInSubtreeWith(who, base, null);
}

/// A sorted pid list read once from a group (see `memberSet`): lets a
/// pass over N members check each against the list instead of re-reading
/// cgroup.procs N times (quadratic for a large group).
pub const MemberSet = struct {
    sorted: []const linux.pid_t,
    pub fn contains(s: MemberSet, pid: linux.pid_t) bool {
        return std.sort.binarySearch(linux.pid_t, s.sorted, pid, struct {
            fn order(k: linux.pid_t, v: linux.pid_t) std.math.Order {
                return std.math.order(k, v);
            }
        }.order) != null;
    }
};

/// Sort `pids` in place and view it as a set.
pub fn memberSet(pids: []linux.pid_t) MemberSet {
    std.mem.sort(linux.pid_t, pids, {}, std.sort.asc(linux.pid_t));
    return .{ .sorted = pids };
}

/// `pidInSubtree` with the final "listed in cgroup.procs" step (4) answered
/// from `set` (read once, by the caller, from `base`'s subtree) instead of
/// re-reading the file. Steps 1, 2, 3 and 5 are unchanged: the pidfd pin, the
/// /proc/<pid>/cgroup walk by inode identity and the post-check that the
/// pidfd still names the same live pid. A pid absent from the set is
/// NotFound (it joined after the set was read, or left).
pub fn pidInSubtreeWith(who: PidRef, base: Group, set: ?MemberSet) Error!bool {
    if (base.fd < 0) return error.InvalidArgument;
    var own_m: i32 = -1;
    defer fs.close(own_m);
    const mfd = try mountOf(base, &own_m);
    const base_id = try fsE(fs.ident(base.fd, ""));
    if (fs.sameIdent(base_id, try fsE(fs.ident(mfd, "")))) return error.InvalidArgument;
    var pin = try Pinned.open(who);
    defer pin.deinit();
    return pin.within(mfd, base_id, set);
}

/// A process pinned by a pidfd (owned only when we opened it).
const Pinned = struct {
    pfd: i32,
    own: i32 = -1,
    pid: linux.pid_t,

    fn open(who: PidRef) Error!Pinned {
        try procIsOurPidns();
        switch (who) {
            .pid => |p| {
                if (p <= 0) return error.InvalidArgument;
                const r = linux.pidfd_open(p, 0);
                const e = linux.errno(r);
                if (e != .SUCCESS) return errE(fs.mapErrno(e));
                const fd: i32 = @intCast(r);
                return .{ .pfd = fd, .own = fd, .pid = p };
            },
            .pidfd => |fd| {
                if (fd < 0) return error.InvalidArgument;
                return .{ .pfd = fd, .pid = try pidOfPidfd(fd) };
            },
        }
    }

    fn deinit(p: *Pinned) void {
        fs.close(p.own);
        p.own = -1;
    }

    /// Still the very process (not reaped, so its pid is not reused)? The
    /// fdinfo Pid of a pidfd turns -1 once the task is released; no signal
    /// is sent, so another uid's process (EPERM) is judged the same way.
    fn alive(p: Pinned) Error!void {
        if (try pidOfPidfd(p.pfd) != p.pid) return error.NotFound;
    }

    /// Steps 2-5 of `pidInSubtree`.
    fn within(p: Pinned, mfd: i32, base_id: fs.Ident, set: ?MemberSet) Error!bool {
        var pb: [40]u8 = undefined;
        const path = std.fmt.bufPrint(&pb, "/proc/{d}/cgroup", .{p.pid}) catch unreachable;
        var b: [fs.max_path + 64]u8 = undefined;
        const text = try readAbs(path, &b);
        const cur = std.mem.trimEnd(u8, parse.selfCgroupV2(text) orelse return error.InvalidFormat, "\n");
        return p.judgeWith(cur, mfd, base_id, set);
    }

    /// Steps 3-5 for the cgroup path `cur` as /proc showed it.
    fn judge(p: Pinned, cur: []const u8, mfd: i32, base_id: fs.Ident) Error!bool {
        return p.judgeWith(cur, mfd, base_id, null);
    }

    fn judgeWith(p: Pinned, cur: []const u8, mfd: i32, base_id: fs.Ident, set: ?MemberSet) Error!bool {
        // A removed cgroup: its name may now belong to another group.
        if (std.mem.endsWith(u8, cur, " (deleted)")) return error.NotFound;
        if (cur.len == 0 or cur[0] != '/') return error.InvalidFormat;
        var dir = try fsE(fs.reopenDir(mfd));
        defer fs.close(dir);
        var inside = false;
        if (cur.len > 1) {
            var it = std.mem.splitScalar(u8, cur[1..], '/');
            while (it.next()) |c| {
                if (!fs.validName(c)) return error.InvalidFormat;
                const next = try fsE(fs.openDir(dir, c));
                fs.close(dir);
                dir = next;
                if (!fs.isCgroup2(dir)) return error.NoCgroup2;
                if (!inside and fs.sameIdent(try fsE(fs.ident(dir, "")), base_id)) inside = true;
            }
        }
        const listed = if (set) |s| s.contains(p.pid) else try procsContains(dir, p.pid);
        if (!listed) return error.NotFound;
        try p.alive();
        return inside;
    }
};

/// Is `pid` (in our pid namespace) listed in `dfd`'s cgroup.procs?
fn procsContains(dfd: i32, pid: linux.pid_t) Error!bool {
    const C = struct {
        pid: linux.pid_t,
        found: *bool,
        fn each(c: @This(), line: []const u8) void {
            const v = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
            if (v == c.pid) c.found.* = true;
        }
    };
    var found = false;
    try fsE(fs.eachLine(dfd, "cgroup.procs", C{ .pid = pid, .found = &found }, C.each));
    return found;
}

/// /proc must be this process's pid namespace: /proc/self names getpid().
/// Otherwise fdinfo and /proc/<pid> would speak of other processes' pids.
fn procIsOurPidns() Error!void {
    var b: [32]u8 = undefined;
    const r = linux.readlinkat(linux.AT.FDCWD, "/proc/self", &b, b.len);
    if (linux.errno(r) != .SUCCESS) return error.Unsupported;
    const v = std.fmt.parseInt(linux.pid_t, b[0..r], 10) catch return error.Unsupported;
    if (v != linux.getpid()) return error.Unsupported;
}

/// The mount fd `g`'s checks use: its held one, else a fresh open of
/// `path[0..rel_start]` (returned in `own`, close it).
fn mountOf(g: Group, own: *i32) Error!i32 {
    if (g.mount_fd >= 0) return g.mount_fd;
    if (g.rel_start == 0) return error.InvalidArgument;
    own.* = try openMount(g.path[0..g.rel_start]);
    return own.*;
}

/// `setup`'s check that the handle strings mean what they say: the mount is
/// this process's cgroupns view (our own /proc/self/cgroup, opened under
/// it, lists us) and `g.rel()` opened under it is the very dir `g.fd`.
fn verifyView(g: Group) Error!void {
    var own_m: i32 = -1;
    defer fs.close(own_m);
    const mfd = try mountOf(g, &own_m);
    const gid = try fsE(fs.ident(g.fd, ""));
    var pin = try Pinned.open(.{ .pid = linux.getpid() });
    defer pin.deinit();
    _ = pin.within(mfd, gid, null) catch |e| return switch (e) {
        error.OutOfMemory, error.AccessDenied => e,
        else => error.Unsupported,
    };
    const fd = walk(mfd, g.rel()) catch return error.Unsupported;
    defer fs.close(fd);
    if (!fs.sameIdent(try fsE(fs.ident(fd, "")), gid)) return error.Unsupported;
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

/// Our own cgroup, opened (held fds; close it), or null when unknown/root.
fn ownGroup(a: std.mem.Allocator, buf: []u8) ?Group {
    const own = ownRel(buf) orelse return null;
    const p = std.fmt.allocPrint(a, "/sys/fs/cgroup{s}", .{own}) catch return null;
    return openGroup(a, "/sys/fs/cgroup", p) catch null;
}

/// A top-level group that does not contain us (opened), or null.
fn strangerGroup(a: std.mem.Allocator, own: []const u8) ?Group {
    const m = openMount("/sys/fs/cgroup") catch return null;
    defer fs.close(m);
    const names = subdirNames(a, m) catch return null;
    for (names) |n| {
        if (std.mem.startsWith(u8, own[1..], n) and (own.len == n.len + 1 or own[n.len + 1] == '/')) continue;
        const p = std.fmt.allocPrint(a, "/sys/fs/cgroup/{s}", .{n}) catch return null;
        return openGroup(a, "/sys/fs/cgroup", p) catch continue;
    }
    return null;
}

test "openGroup closes its fds when allocation fails" {
    var sb: [fs.max_path]u8 = undefined;
    const own = ownRel(&sb) orelse return error.SkipZigTest;
    var pb: [fs.max_path + 32]u8 = undefined;
    const p = try std.fmt.bufPrint(&pb, "/sys/fs/cgroup{s}", .{own});
    const before = fs.countOpenFds();
    var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, openGroup(fa.allocator(), "/sys/fs/cgroup", p));
    try std.testing.expectEqual(before, fs.countOpenFds());
}

test "pidInSubtree: identity by held fds, ancestors, strangers, reaped and bad refs" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sb: [fs.max_path]u8 = undefined;
    var g = ownGroup(a, &sb) orelse return error.SkipZigTest;
    defer g.close();
    const own = g.rel();
    const me = linux.getpid();
    try std.testing.expect(try pidInSubtree(.{ .pid = me }, g));
    // Without a held mount fd the mount is reopened from the path.
    var nomount = g;
    nomount.mount_fd = -1;
    try std.testing.expect(try pidInSubtree(.{ .pid = me }, nomount));
    // An ancestor contains us.
    if (std.fs.path.dirname(own)) |parent| if (parent.len > 1) {
        var anc = try openGroup(a, "/sys/fs/cgroup", try std.fmt.allocPrint(a, "/sys/fs/cgroup{s}", .{parent}));
        defer anc.close();
        try std.testing.expect(try pidInSubtree(.{ .pid = me }, anc));
    };
    // A group that does not contain us: false, not an error.
    if (strangerGroup(a, own)) |x| {
        var st = x;
        defer st.close();
        try std.testing.expect(!try pidInSubtree(.{ .pid = me }, st));
    }
    // Another uid's process (no signal is sent, so no EPERM): judged.
    _ = try pidInSubtree(.{ .pid = 1 }, g);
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
    // Bad refs, no fd, and the mount root as base.
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pid = 0 }, g));
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pidfd = -1 }, g));
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pid = me }, .{ .path = g.path, .rel_start = g.rel_start }));
    const root: Group = .{ .path = "/sys/fs/cgroup", .rel_start = "/sys/fs/cgroup".len, .fd = g.mount_fd };
    try std.testing.expectError(error.InvalidArgument, pidInSubtree(.{ .pid = me }, root));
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

test "b3-ux: MemberSet answers membership for a 4096+ pid list without re-reading" {
    var pids: [5000]linux.pid_t = undefined;
    // Descending, odd pids only: unsorted input, gaps everywhere.
    for (&pids, 0..) |*p, i| p.* = @intCast((5000 - i) * 2 - 1);
    const s = memberSet(&pids);
    try std.testing.expectEqual(@as(linux.pid_t, 1), s.sorted[0]);
    for (1..5001) |k| {
        try std.testing.expect(s.contains(@intCast(k * 2 - 1)));
        try std.testing.expect(!s.contains(@intCast(k * 2)));
    }
    try std.testing.expect(!s.contains(0));
    try std.testing.expect(!(MemberSet{ .sorted = &.{} }).contains(7));
}

test "pidInSubtree judge: denies deleted, non-plain and mismatching paths instead of answering" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sb: [fs.max_path]u8 = undefined;
    var g = ownGroup(a, &sb) orelse return error.SkipZigTest;
    defer g.close();
    var pin = try Pinned.open(.{ .pid = linux.getpid() });
    defer pin.deinit();
    const gid = try fsE(fs.ident(g.fd, ""));
    try std.testing.expect(try pin.judge(g.rel(), g.mount_fd, gid));
    // " (deleted)": the name may belong to a new group by now.
    try std.testing.expectError(error.NotFound, pin.judge(try std.fmt.allocPrint(a, "{s} (deleted)", .{g.rel()}), g.mount_fd, gid));
    // Outside our cgroupns, relative, or with empty components.
    try std.testing.expectError(error.InvalidFormat, pin.judge("/../x", g.mount_fd, gid));
    try std.testing.expectError(error.InvalidFormat, pin.judge("x/y", g.mount_fd, gid));
    try std.testing.expectError(error.InvalidFormat, pin.judge("", g.mount_fd, gid));
    try std.testing.expectError(error.InvalidFormat, pin.judge(try std.fmt.allocPrint(a, "{s}//", .{g.rel()}), g.mount_fd, gid));
    // A path that names some other group (e.g. a cgroupns or mount view
    // mismatch, or a wrongly stripped prefix): the process is not listed
    // there, so the answer is "deny", never "outside".
    if (std.fs.path.dirname(g.rel())) |parent| {
        try std.testing.expectError(error.NotFound, pin.judge(parent, g.mount_fd, gid));
    }
    try std.testing.expectError(error.NotFound, pin.judge("/pelican-c2-no-such-group", g.mount_fd, gid));
}

test "refuseSelf: the caller's own group and its ancestors are refused, by identity" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sb: [fs.max_path]u8 = undefined;
    var g = ownGroup(a, &sb) orelse return error.SkipZigTest;
    defer g.close();
    const me: PidRef = .{ .pid = linux.getpid() };
    try std.testing.expectError(error.Busy, refuseSelf(g, me));
    // Even when the handle's path string lies, the fd decides.
    var lying = g;
    lying.path = try std.fmt.allocPrint(a, "/sys/fs/cgroup/pelican-c2-elsewhere-{d}", .{linux.getpid()});
    try std.testing.expectError(error.Busy, refuseSelf(lying, me));
    if (strangerGroup(a, g.rel())) |x| {
        var st = x;
        defer st.close();
        try refuseSelf(st, me);
    }
    // Unknown process: fail closed with its error.
    try std.testing.expectError(error.InvalidArgument, refuseSelf(g, .{ .pid = 0 }));
}

test {
    std.testing.refAllDecls(@This());
    _ = fs;
    _ = parse;
    _ = @import("live_test.zig");
}
