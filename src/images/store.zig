//! Image store on disk: `<data_dir>/images/<name>/{layer/, manifest.json}`.
//! Manifests, listing, removal, and the layer/bind resolution isolation uses.
const std = @import("std");
const Io = std.Io;
const Dir = std.Io.Dir;
const fsx = @import("fsx.zig");

pub const kind_base = "base";
pub const kind_host_bind = "host-bind";
pub const kind_layer = "layer";

pub const max_name_len = 63;

/// Builds stage in `images/.staging-<name>-<pid>`; rm moves an image to
/// `images/.staging-rm-<name>-<pid>` before deleting it. Any such dir found
/// while taking the store lock is stale (its owner held the lock) and is
/// removed.
pub const staging_prefix = ".staging-";
pub const lock_name = ".lock";

/// flock on `<data_dir>/images/.lock`. `dir` is the pinned images dir fd:
/// staging, publish and rm are relative to it.
pub const Lock = struct {
    fd: fsx.Fd,
    dir: fsx.Fd,
    /// Stale staging dirs that could not be removed (exclusive lock only).
    warning: ?[]const u8 = null,

    pub fn release(self: *Lock) void {
        fsx.close(self.dir);
        fsx.close(self.fd); // closing drops the flock
    }
};

pub const LockMode = enum { exclusive, shared };

pub const LockError = error{
    /// images/ is not owned by us or is group/other-writable.
    UntrustedStore,
    /// images/.lock is not a regular 0600 file with one link owned by us.
    UntrustedLock,
};

/// Take the exclusive store lock (blocking) and clean stale staging dirs.
pub fn lock(arena: std.mem.Allocator, io: Io, data_dir: []const u8) !Lock {
    return lockMode(arena, io, data_dir, .exclusive);
}

/// Take the store lock. The images dir is opened with no symlink in its
/// realpath, must be owned by us and not group/other-writable, and stays
/// pinned as `Lock.dir`. `.lock` is opened O_NOFOLLOW relative to it and
/// must be a regular file, nlink 1, owned by us, mode 0600.
pub fn lockMode(arena: std.mem.Allocator, io: Io, data_dir: []const u8, mode: LockMode) !Lock {
    const root = try imagesDir(arena, data_dir);
    try Dir.cwd().createDirPath(io, root);
    const real = try Dir.cwd().realPathFileAlloc(io, root, arena);
    const dir = try fsx.openNoLinks(real, true);
    errdefer fsx.close(dir);
    const dst = try fsx.fstat(dir);
    if (!dst.isDir() or dst.uid != std.os.linux.geteuid() or dst.mode & 0o022 != 0) return error.UntrustedStore;
    const fd = try openLockFile(dir);
    errdefer fsx.close(fd);
    switch (mode) {
        .exclusive => try fsx.flockEx(fd),
        .shared => try fsx.flockSh(fd),
    }
    var l: Lock = .{ .fd = fd, .dir = dir };
    if (mode == .shared) return l;
    var failed: std.ArrayList(u8) = .empty;
    for (try fsx.listDir(arena, dir)) |n| {
        if (!std.mem.startsWith(u8, n, staging_prefix) and !std.mem.startsWith(u8, n, ".tmp-")) continue;
        fsx.deleteTreeAt(arena, dir, n) catch |e| {
            if (failed.items.len < 512) try failed.print(arena, "{s}{s}/{s} ({s})", .{ if (failed.items.len == 0) "" else ", ", real, n, @errorName(e) });
        };
    }
    if (failed.items.len > 0) l.warning = try std.fmt.allocPrint(arena, "cannot remove stale staging dir(s): {s}", .{failed.items});
    return l;
}

fn openLockFile(dir: fsx.Fd) !fsx.Fd {
    const fd = blk: {
        const f = fsx.createExcl(dir, lock_name, 0o600) catch |e| switch (e) {
            error.Exists => break :blk try fsx.openFileAt(dir, lock_name), // O_NOFOLLOW
            else => return e,
        };
        fsx.fchmod(f, 0o600) catch {}; // umask-proof
        break :blk f;
    };
    errdefer fsx.close(fd);
    const st = try fsx.fstat(fd);
    if (!st.isReg() or st.nlink != 1 or st.uid != std.os.linux.geteuid() or st.mode & 0o7777 != 0o600) return error.UntrustedLock;
    return fd;
}

/// A held reference to an image for instance creation (c4). While held,
/// the store is locked shared: no build publishes and no rm runs. The
/// caller writes its durable reference (instances/<id>/meta.json naming
/// the image) before `release`; rm takes the lock exclusively and scans
/// references under it, so it either sees that meta.json or ran first (and
/// then acquireRef fails with NotFound).
pub const Ref = struct {
    lock: Lock,
    name: []const u8,
    manifest: Manifest,
    layers: Layers,

    pub fn release(self: *Ref) void {
        self.lock.release();
    }
};

/// Lock the store shared and check `name` exists with every layer present.
/// Do not build or rm images (exclusive lock) from the same process while
/// holding a Ref: that would deadlock.
pub fn acquireRef(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8) !Ref {
    if (!validName(name)) return error.InvalidName;
    var l = try lockMode(arena, io, data_dir, .shared);
    errdefer l.release();
    const m = try readManifest(arena, io, data_dir, name);
    const lay = try layersFor(arena, io, data_dir, name);
    return .{ .lock = l, .name = name, .manifest = m, .layers = lay };
}

/// A read-only bind mount from the host into the rootfs. Always read-only.
/// Mount in list order (parents before children).
pub const Bind = struct {
    src: []const u8,
    dst: []const u8,
    /// Single-file bind (dst is a file mountpoint in the layer).
    file: bool = false,
};

pub const Manifest = struct {
    version: u32 = 1,
    name: []const u8,
    /// "base" (minimal), "host-bind" (zero-copy host dirs) or "layer" (extend).
    kind: []const u8,
    parent: ?[]const u8 = null,
    /// Image names whose `layer/` dirs stack into the rootfs, lowest first;
    /// the last one is this image.
    layers: []const []const u8,
    /// Host paths requested for binding (host-bind images).
    paths: []const []const u8 = &.{},
    /// Every bind (inherited ones first), mount in order.
    binds: []const Bind = &.{},
    /// `--with` specs that built this layer.
    with: []const []const u8 = &.{},
    /// Regular files in layer/ are chmod a-w.
    readonly: bool = true,
    size_bytes: u64 = 0,
    created_s: i64 = 0,
};

/// What isolation needs to assemble a rootfs.
pub const Layers = struct {
    /// Absolute layer dirs, lowest first (overlay `lowerdir=` wants the
    /// reverse: top first, colon separated).
    lower: []const []const u8,
    binds: []const Bind,
};

/// Mount flags for a bind. Every pelican bind is read-only, nosuid, nodev.
pub const BindFlags = struct {
    readonly: bool = true,
    nosuid: bool = true,
    nodev: bool = true,
};

/// A bind ready for isolation to mount (see `openBinds`).
pub const OpenBind = struct {
    /// O_PATH|O_NOFOLLOW fd of the host source, opened component by
    /// component with no symlink and fstat-checked (dir, or regular file
    /// when `file`). Privileged callers also get a trusted chain: every
    /// component root-owned and not group/other-writable.
    src_fd: fsx.Fd,
    /// For messages only; never re-resolve it.
    src: []const u8,
    /// Destination relative to the merged root ("usr/lib/x"), no "..".
    dst_rel: []const u8,
    file: bool,
    flags: BindFlags = .{},
};

pub const OpenBindError = error{ BadBind, BindSourceMismatch } || fsx.Error || error{OutOfMemory};

/// Open and validate every bind source. On error, fds opened so far are
/// closed and `failed` (if given) names the bad entry.
pub fn openBinds(arena: std.mem.Allocator, binds: []const Bind, failed: ?*[]const u8) OpenBindError![]OpenBind {
    const out = try arena.alloc(OpenBind, binds.len);
    var n: usize = 0;
    errdefer closeBinds(out[0..n]);
    const privileged = std.os.linux.geteuid() == 0;
    for (binds) |b| {
        if (failed) |f| f.* = b.src;
        if (!validAbs(b.src) or !validAbs(b.dst) or std.mem.eql(u8, b.dst, "/")) return error.BadBind;
        const fd = try fsx.openTrusted(b.src, .path, privileged);
        const st = fsx.fstat(fd) catch |e| {
            fsx.close(fd);
            return e;
        };
        if (if (b.file) !st.isReg() else !st.isDir()) {
            fsx.close(fd);
            return error.BindSourceMismatch;
        }
        out[n] = .{ .src_fd = fd, .src = b.src, .dst_rel = std.mem.trimStart(u8, b.dst, "/"), .file = b.file };
        n += 1;
    }
    return out;
}

pub fn closeBinds(list: []const OpenBind) void {
    for (list) |b| fsx.close(b.src_fd);
}

/// Absolute, every component valid (no "", ".", "..").
fn validAbs(p: []const u8) bool {
    if (p.len == 0 or p[0] != '/') return false;
    var it = std.mem.splitScalar(u8, p[1..], '/');
    while (it.next()) |c| {
        if (c.len == 0 and p.len == 1) return true;
        if (!fsx.validComponent(c)) return false;
    }
    return true;
}

pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > max_name_len) return false;
    if (name[0] == '.' or name[0] == '-') return false;
    for (name) |c| switch (c) {
        'a'...'z', '0'...'9', '-', '_', '.' => {},
        else => return false,
    };
    return true;
}

pub fn imagesDir(arena: std.mem.Allocator, data_dir: []const u8) ![]const u8 {
    return std.fs.path.join(arena, &.{ data_dir, "images" });
}

pub fn imageDir(arena: std.mem.Allocator, data_dir: []const u8, name: []const u8) ![]const u8 {
    return std.fs.path.join(arena, &.{ data_dir, "images", name });
}

pub fn layerDir(arena: std.mem.Allocator, data_dir: []const u8, name: []const u8) ![]const u8 {
    return std.fs.path.join(arena, &.{ data_dir, "images", name, "layer" });
}

pub fn exists(io: Io, arena: std.mem.Allocator, data_dir: []const u8, name: []const u8) bool {
    if (!validName(name)) return false;
    const p = std.fs.path.join(arena, &.{ data_dir, "images", name, "manifest.json" }) catch return false;
    Dir.cwd().access(io, p, .{}) catch return false;
    return true;
}

pub const ReadError = error{ NotFound, InvalidName, BadManifest, OutOfMemory };

pub fn readManifest(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8) ReadError!Manifest {
    if (!validName(name)) return error.InvalidName;
    const p = try std.fs.path.join(arena, &.{ data_dir, "images", name, "manifest.json" });
    const text = Dir.cwd().readFileAlloc(io, p, arena, .limited(1 << 20)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound, error.NotDir => return error.NotFound,
        else => return error.BadManifest,
    };
    const m = std.json.parseFromSliceLeaky(Manifest, arena, text, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return error.BadManifest;
    if (m.layers.len == 0 or !std.mem.eql(u8, m.name, name)) return error.BadManifest;
    for (m.layers) |l| if (!validName(l)) return error.BadManifest;
    return m;
}

pub fn writeManifest(arena: std.mem.Allocator, io: Io, dir_path: []const u8, m: Manifest) !void {
    var aw: Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(m, .{ .whitespace = .indent_2 }, &aw.writer);
    try aw.writer.writeByte('\n');
    const p = try std.fs.path.join(arena, &.{ dir_path, "manifest.json" });
    const f = try Dir.cwd().createFile(io, p, .{ .permissions = .fromMode(0o444) });
    defer f.close(io);
    try f.writeStreamingAll(io, aw.written());
}

/// Image names in the store, sorted. Missing store = empty list.
pub fn listNames(arena: std.mem.Allocator, io: Io, data_dir: []const u8) ![]const []const u8 {
    const root = try imagesDir(arena, data_dir);
    var d = Dir.cwd().openDir(io, root, .{ .iterate = true }) catch |e| switch (e) {
        error.FileNotFound => return &.{},
        else => return e,
    };
    defer d.close(io);
    var names: std.ArrayList([]const u8) = .empty;
    var it = d.iterate();
    while (try it.next(io)) |ent| {
        if (ent.kind != .directory or !validName(ent.name)) continue;
        if (!exists(io, arena, data_dir, ent.name)) continue;
        try names.append(arena, try arena.dupe(u8, ent.name));
    }
    std.mem.sort([]const u8, names.items, {}, lessStr);
    return names.items;
}

fn lessStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

/// Ordered lower dirs plus bind list for `name`. Checks every layer exists.
pub fn layersFor(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8) (ReadError || error{MissingLayer})!Layers {
    const m = try readManifest(arena, io, data_dir, name);
    const lower = try arena.alloc([]const u8, m.layers.len);
    for (m.layers, 0..) |l, i| {
        lower[i] = try layerDir(arena, data_dir, l);
        Dir.cwd().access(io, lower[i], .{}) catch return error.MissingLayer;
    }
    return .{ .lower = lower, .binds = m.binds };
}

/// Who uses an image. The daemon's instance registry backs this; tests fake it.
pub const Users = struct {
    ptr: *anyopaque,
    /// Instance ids using `image` (arena-allocated).
    usersOf: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, image: []const u8) anyerror![]const []const u8,

    pub const none: Users = .{ .ptr = undefined, .usersOf = noUsers };
    fn noUsers(_: *anyopaque, _: std.mem.Allocator, _: []const u8) anyerror![]const []const u8 {
        return &.{};
    }
};

/// Images whose layer stack includes `name` (other than itself).
pub fn dependents(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (try listNames(arena, io, data_dir)) |other| {
        if (std.mem.eql(u8, other, name)) continue;
        const m = readManifest(arena, io, data_dir, other) catch continue;
        for (m.layers) |l| if (std.mem.eql(u8, l, name)) {
            try out.append(arena, other);
            break;
        };
    }
    return out.items;
}

pub const RemoveError = error{ NotFound, InvalidName, InUse, HasDependents };

pub const RemoveResult = union(enum) {
    removed,
    in_use: []const []const u8,
    has_dependents: []const []const u8,
};

/// Delete an image unless an instance or another image uses it. Holds the
/// store lock; the image dir is first renamed aside so a crash mid-delete
/// leaves only a stale staging dir, never a half image.
/// `warning` (optional) receives stale-cleanup failures from the lock.
pub fn remove(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, users: Users, warning: ?*?[]const u8) !RemoveResult {
    if (!validName(name)) return error.InvalidName;
    var l = try lock(arena, io, data_dir);
    defer l.release();
    if (warning) |w| w.* = l.warning;
    if (!exists(io, arena, data_dir, name)) return error.NotFound;
    const u = try users.usersOf(users.ptr, arena, name);
    if (u.len > 0) return .{ .in_use = u };
    const deps = try dependents(arena, io, data_dir, name);
    if (deps.len > 0) return .{ .has_dependents = deps };
    const aside = try std.fmt.allocPrint(arena, "{s}rm-{s}-{d}", .{ staging_prefix, name, std.os.linux.getpid() });
    try fsx.renameNoReplaceAt(l.dir, name, l.dir, aside);
    try fsx.deleteTreeAt(arena, l.dir, aside);
    return .removed;
}

/// `Users` read from instance metadata on disk: every
/// `<data_dir>/instances/<id>/meta.json` (also half-created `.new-<id>`)
/// whose `image` field names the image. Read only; works with no daemon.
/// Dirs without a readable meta.json are skipped (store repair keeps them
/// as `.orphan-*`); `.trash-*` dirs are being destroyed.
pub const MetaUsers = struct {
    io: Io,
    data_dir: []const u8,

    pub fn users(self: *MetaUsers) Users {
        return .{ .ptr = self, .usersOf = usersOf };
    }

    fn usersOf(ptr: *anyopaque, arena: std.mem.Allocator, image: []const u8) anyerror![]const []const u8 {
        const self: *MetaUsers = @ptrCast(@alignCast(ptr));
        const root = try std.fs.path.join(arena, &.{ self.data_dir, "instances" });
        var d = Dir.cwd().openDir(self.io, root, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return &.{},
            else => return e,
        };
        defer d.close(self.io);
        var out: std.ArrayList([]const u8) = .empty;
        var it = d.iterate();
        while (try it.next(self.io)) |ent| {
            if (ent.kind != .directory) continue;
            if (std.mem.startsWith(u8, ent.name, ".trash-") or std.mem.startsWith(u8, ent.name, ".orphan-")) continue;
            const p = try std.fs.path.join(arena, &.{ ent.name, "meta.json" });
            const text = d.readFileAlloc(self.io, p, arena, .limited(64 * 1024)) catch continue;
            if (metaImageIs(arena, text, image)) try out.append(arena, try arena.dupe(u8, ent.name));
        }
        return out.items;
    }
};

/// Does instance meta JSON `text` have `"image": "<image>"` and a state
/// other than destroyed? Only those two fields are looked at.
pub fn metaImageIs(arena: std.mem.Allocator, text: []const u8, image: []const u8) bool {
    const M = struct { image: []const u8 = "", state: []const u8 = "" };
    const m = std.json.parseFromSliceLeaky(M, arena, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return false;
    return std.mem.eql(u8, m.image, image) and !std.mem.eql(u8, m.state, "destroyed");
}

/// chmod a-w every regular file under `path` (symlinks and dirs untouched:
/// dir modes must survive overlay copy-up, e.g. /tmp 1777). Fails on the
/// first chmod error.
pub fn lockTree(gpa: std.mem.Allocator, io: Io, path: []const u8) !void {
    var d = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer d.close(io);
    var w = try d.walk(gpa);
    defer w.deinit();
    while (try w.next(io)) |e| {
        if (e.kind != .file) continue;
        const fd = try fsx.openFileAt(e.dir.handle, e.basename);
        defer fsx.close(fd);
        const st = try fsx.fstat(fd);
        if (!st.isReg()) continue;
        try fsx.fchmod(fd, st.mode & 0o7777 & ~@as(u32, 0o222));
    }
}

/// Real disk use under `path`: st_blocks * 512 of every entry (files, dirs,
/// symlinks), like `du -s`. Hard links are counted once per name.
pub fn treeSize(gpa: std.mem.Allocator, io: Io, path: []const u8) !u64 {
    var d = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer d.close(io);
    var total: u64 = (try fsx.fstat(d.handle)).blocks * 512;
    var w = try d.walk(gpa);
    defer w.deinit();
    while (try w.next(io)) |e| {
        const st = fsx.lstatAt(e.dir.handle, e.basename) catch continue;
        total += st.blocks * 512;
    }
    return total;
}

/// Sum of `size_bytes` over every image in the store.
pub fn totalSize(arena: std.mem.Allocator, io: Io, data_dir: []const u8) !u64 {
    var total: u64 = 0;
    for (try listNames(arena, io, data_dir)) |n| {
        const m = readManifest(arena, io, data_dir, n) catch continue;
        total += m.size_bytes;
    }
    return total;
}

test "metaImageIs" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    try std.testing.expect(metaImageIs(a.allocator(), "{\"v\":1,\"id\":\"a\",\"image\":\"host\",\"state\":\"running\"}", "host"));
    try std.testing.expect(!metaImageIs(a.allocator(), "{\"image\":\"host\",\"state\":\"destroyed\"}", "host"));
    try std.testing.expect(!metaImageIs(a.allocator(), "{\"image\":\"hostx\"}", "host"));
    try std.testing.expect(!metaImageIs(a.allocator(), "not json", "host"));
}

test "validName" {
    try std.testing.expect(validName("minimal"));
    try std.testing.expect(validName("host-node.v2"));
    try std.testing.expect(!validName(""));
    try std.testing.expect(!validName(".tmp"));
    try std.testing.expect(!validName("a/b"));
    try std.testing.expect(!validName("../x"));
    try std.testing.expect(!validName("Upper"));
}
