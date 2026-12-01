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

/// Open `<data_dir>/images` anchored: its realpath is walked from "/" with
/// O_NOFOLLOW and every ancestor must be owned by root or us and not
/// group/other-writable (sticky ancestors like /tmp allowed), so no other
/// user can rename or swap a component under us (fsx.openAnchored). The
/// images dir itself must be owned by us (`own`) or, for read-only use, by
/// root or us; never group/other-writable. Every manifest read, staging
/// dir, publish and layer open is then relative to this pinned fd.
/// `create` makes missing dirs (data_dir included) during that same walk,
/// each with mkdirat on its already validated parent fd, so nothing is
/// created under an untrusted ancestor; otherwise a missing store is
/// NotFound.
pub fn openStore(arena: std.mem.Allocator, io: Io, data_dir: []const u8, create: bool, own: bool) !fsx.Fd {
    const root = try imagesDir(arena, data_dir);
    const real = if (create) try existingPrefixReal(arena, io, root) else Dir.cwd().realPathFileAlloc(io, root, arena) catch |e| switch (e) {
        error.FileNotFound, error.NotDir => return error.NotFound,
        else => return e,
    };
    const opened = if (create) fsx.openAnchoredCreate(real, 0o755) else fsx.openAnchored(real);
    const dir = opened catch |e| switch (e) {
        error.UntrustedAncestor => return error.UntrustedStore,
        else => return e,
    };
    errdefer fsx.close(dir);
    const dst = try fsx.fstat(dir);
    if (own and dst.uid != std.os.linux.geteuid()) return error.UntrustedStore;
    return dir;
}

/// realpath of the longest existing prefix of `p`, followed by the missing
/// components (for `openAnchoredCreate`). Nothing is created here.
fn existingPrefixReal(arena: std.mem.Allocator, io: Io, p: []const u8) ![]const u8 {
    // The cwd is consulted only for a relative path: it may be unreadable
    // (runuser from a root-only dir) while an absolute data_dir is fine.
    const abs = if (std.fs.path.isAbsolute(p))
        try std.fs.path.resolve(arena, &.{p})
    else
        try std.fs.path.resolve(arena, &.{ try Dir.cwd().realPathFileAlloc(io, ".", arena), p });
    var head: []const u8 = abs;
    while (true) {
        const r = Dir.cwd().realPathFileAlloc(io, head, arena) catch |e| switch (e) {
            error.FileNotFound => {
                head = std.fs.path.dirname(head) orelse return e;
                continue;
            },
            else => return e,
        };
        return std.fs.path.join(arena, &.{ r, abs[head.len..] });
    }
}

/// Take the store lock. The images dir is opened anchored (`openStore`),
/// must be owned by us and not group/other-writable, and stays pinned as
/// `Lock.dir`. `.lock` is opened O_NOFOLLOW relative to it and must be a
/// regular file, nlink 1, owned by us, mode 0600.
pub fn lockMode(arena: std.mem.Allocator, io: Io, data_dir: []const u8, mode: LockMode) !Lock {
    const real = try imagesDir(arena, data_dir);
    const dir = try openStore(arena, io, data_dir, true, true);
    errdefer fsx.close(dir);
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
    const m = try readManifestAt(arena, l.dir, name);
    const lay = try layersForAt(arena, l.dir, data_dir, m);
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
    /// Sealed for `unix_sockets` (dx-net): at publish this image's own
    /// layer held no socket, fifo or device node and no group/other-
    /// writable dir (but the top-level tmp and workspace, which a launch
    /// always covers with a tmpfs and the instance's own dir), and the
    /// image binds no host dir. Older manifests lack it (false).
    socket_free: bool = false,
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

/// Read-only open of the store for the data_dir-based helpers below.
fn openStoreRead(arena: std.mem.Allocator, io: Io, data_dir: []const u8) ReadError!fsx.Fd {
    return openStore(arena, io, data_dir, false, false) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotFound => error.NotFound,
        error.UntrustedStore => error.UntrustedStore,
        else => error.BadManifest,
    };
}

pub fn exists(io: Io, arena: std.mem.Allocator, data_dir: []const u8, name: []const u8) bool {
    if (!validName(name)) return false;
    const sdir = openStoreRead(arena, io, data_dir) catch return false;
    defer fsx.close(sdir);
    return existsAt(sdir, name);
}

/// `images/<name>/manifest.json` is a regular file, reached from the pinned
/// store fd without following any symlink; the image dir and the manifest
/// pass `entryTrusted`.
pub fn existsAt(sdir: fsx.Fd, name: []const u8) bool {
    if (!validName(name)) return false;
    const idir = openImageDirAt(sdir, name) catch return false;
    defer fsx.close(idir);
    const st = fsx.lstatAt(idir, "manifest.json") catch return false;
    return st.isReg() and entryTrusted(sdir, st);
}

/// `images/<name>` is there as a real dir (trusted or not): what rm needs
/// to remove a bad image.
fn presentAt(sdir: fsx.Fd, name: []const u8) bool {
    if (!validName(name)) return false;
    const st = fsx.lstatAt(sdir, name) catch return false;
    return st.isDir();
}

/// An entry inside the store (image dir, manifest, layer root), checked on
/// its opened fd: owned by the store dir's owner and not group/other-
/// writable, so no other user can have planted or can rewrite it.
pub fn entryTrusted(sdir: fsx.Fd, st: fsx.Stat) bool {
    const sst = fsx.fstat(sdir) catch return false;
    return st.uid == sst.uid and st.mode & 0o022 == 0;
}

/// Open `<name>` relative to the pinned store fd (O_DIRECTORY|O_NOFOLLOW)
/// and require `entryTrusted` on the opened fd.
fn openImageDirAt(sdir: fsx.Fd, name: []const u8) fsx.Error!fsx.Fd {
    if (!validName(name)) return error.BadPath;
    const idir = try fsx.openDirAt(sdir, name);
    errdefer fsx.close(idir);
    if (!entryTrusted(sdir, try fsx.fstat(idir))) return error.Untrusted;
    return idir;
}

pub const ReadError = error{
    NotFound,
    InvalidName,
    BadManifest,
    OutOfMemory,
    UntrustedStore,
    /// The image dir, its manifest or a layer root is not owned by the
    /// store's owner, or is group/other-writable (or the manifest has
    /// extra hard links).
    UntrustedImage,
};

pub fn readManifest(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8) ReadError!Manifest {
    if (!validName(name)) return error.InvalidName;
    const sdir = try openStoreRead(arena, io, data_dir);
    defer fsx.close(sdir);
    return readManifestAt(arena, sdir, name);
}

const max_manifest = 1 << 20;

/// Read `<name>/manifest.json` relative to the pinned store fd: the image
/// dir and the file are opened O_NOFOLLOW, the file must be regular, and
/// both pass `entryTrusted` on their opened fds (the manifest also nlink 1).
pub fn readManifestAt(arena: std.mem.Allocator, sdir: fsx.Fd, name: []const u8) ReadError!Manifest {
    if (!validName(name)) return error.InvalidName;
    const idir = openImageDirAt(sdir, name) catch |e| switch (e) {
        error.NotFound, error.NotDir, error.SymlinkInPath => return error.NotFound,
        error.Untrusted => return error.UntrustedImage,
        else => return error.BadManifest,
    };
    defer fsx.close(idir);
    const f = fsx.openFileAt(idir, "manifest.json") catch |e| switch (e) {
        error.NotFound => return error.NotFound,
        else => return error.BadManifest,
    };
    defer fsx.close(f);
    const st = fsx.fstat(f) catch return error.BadManifest;
    if (!st.isReg()) return error.BadManifest;
    if (!entryTrusted(sdir, st) or st.nlink != 1) return error.UntrustedImage;
    const text = readSmallFd(arena, f, max_manifest) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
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

/// Whole content of regular file `f`, at most `max` - 1 bytes. Reads one
/// byte past the fstat size: a file that grows meanwhile is refused.
fn readSmallFd(arena: std.mem.Allocator, f: fsx.Fd, max: u64) error{ TooBig, ReadFailed, OutOfMemory }![]const u8 {
    const st = fsx.fstat(f) catch return error.ReadFailed;
    if (st.size >= max) return error.TooBig;
    const buf = try arena.alloc(u8, @as(usize, @intCast(st.size)) + 1);
    var n: usize = 0;
    while (n < buf.len) {
        const r = std.os.linux.read(f, buf[n..].ptr, buf.len - n);
        if (std.os.linux.errno(r) == .INTR) continue;
        if (std.os.linux.errno(r) != .SUCCESS) return error.ReadFailed;
        if (r == 0) break;
        n += r;
    }
    if (n >= buf.len) return error.TooBig;
    return buf[0..n];
}

/// Write `manifest.json` (0444) into open dir `dir`, created O_EXCL|
/// O_NOFOLLOW: nothing already there is followed or replaced.
pub fn writeManifestAt(arena: std.mem.Allocator, dir: fsx.Fd, m: Manifest) !void {
    var aw: Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(m, .{ .whitespace = .indent_2 }, &aw.writer);
    try aw.writer.writeByte('\n');
    const f = try fsx.createExcl(dir, "manifest.json", 0o444);
    defer fsx.close(f);
    try fsx.writeAll(f, aw.written());
    try fsx.fchmod(f, 0o444);
}

/// Image names in the store, sorted. Missing store = empty list.
pub fn listNames(arena: std.mem.Allocator, io: Io, data_dir: []const u8) ![]const []const u8 {
    const sdir = openStoreRead(arena, io, data_dir) catch |e| switch (e) {
        error.NotFound => return &.{},
        else => return e,
    };
    defer fsx.close(sdir);
    return listNamesAt(arena, sdir);
}

pub fn listNamesAt(arena: std.mem.Allocator, sdir: fsx.Fd) ![]const []const u8 {
    var names: std.ArrayList([]const u8) = .empty;
    for (try fsx.listDir(arena, sdir)) |n| {
        if (!validName(n) or !existsAt(sdir, n)) continue;
        try names.append(arena, n);
    }
    std.mem.sort([]const u8, names.items, {}, lessStr);
    return names.items;
}

fn lessStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

/// Ordered lower dirs plus bind list for `name`. Checks every layer exists.
pub fn layersFor(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8) (ReadError || error{MissingLayer})!Layers {
    const sdir = try openStoreRead(arena, io, data_dir);
    defer fsx.close(sdir);
    return layersForAt(arena, sdir, data_dir, try readManifestAt(arena, sdir, name));
}

/// `layersFor` for manifest `m` relative to the pinned store fd. The paths
/// returned are for messages and `inspect`; mount from `openLowersAt` fds.
pub fn layersForAt(arena: std.mem.Allocator, sdir: fsx.Fd, data_dir: []const u8, m: Manifest) (ReadError || error{MissingLayer})!Layers {
    const lower = try arena.alloc([]const u8, m.layers.len);
    for (m.layers, 0..) |l, i| {
        lower[i] = try layerDir(arena, data_dir, l);
        const fd = openLayerAt(sdir, l) catch |e| return if (e == error.Untrusted) error.UntrustedImage else error.MissingLayer;
        fsx.close(fd);
    }
    return .{ .lower = lower, .binds = m.binds };
}

/// Open `<name>/layer` relative to the pinned store fd, O_DIRECTORY|
/// O_NOFOLLOW at each step; the image dir and the layer root must pass
/// `entryTrusted` on their opened fds (else Untrusted).
pub fn openLayerAt(sdir: fsx.Fd, name: []const u8) fsx.Error!fsx.Fd {
    const idir = try openImageDirAt(sdir, name);
    defer fsx.close(idir);
    const lfd = try fsx.openDirAt(idir, "layer");
    errdefer fsx.close(lfd);
    if (!entryTrusted(sdir, try fsx.fstat(lfd))) return error.Untrusted;
    return lfd;
}

/// A pinned lower layer dir: mount from `fd` (overlay
/// `lowerdir=/proc/self/fd/<fd>`), `path` is for messages only.
pub const LowerLayer = struct { fd: fsx.Fd, path: []const u8 };

/// Open every layer of `m` (lowest first) relative to the pinned store fd.
/// On error the fds opened so far are closed.
pub fn openLowersAt(arena: std.mem.Allocator, sdir: fsx.Fd, data_dir: []const u8, m: Manifest) (error{ MissingLayer, UntrustedImage, OutOfMemory })![]LowerLayer {
    const out = try arena.alloc(LowerLayer, m.layers.len);
    var n: usize = 0;
    errdefer closeLowers(out[0..n]);
    for (m.layers) |l| {
        const path = try layerDir(arena, data_dir, l);
        const fd = openLayerAt(sdir, l) catch |e| return if (e == error.Untrusted) error.UntrustedImage else error.MissingLayer;
        out[n] = .{ .fd = fd, .path = path };
        n += 1;
    }
    return out;
}

pub fn closeLowers(list: []const LowerLayer) void {
    for (list) |l| fsx.close(l.fd);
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
    const sdir = try openStoreRead(arena, io, data_dir);
    defer fsx.close(sdir);
    return dependentsAt(arena, sdir, name);
}

pub fn dependentsAt(arena: std.mem.Allocator, sdir: fsx.Fd, name: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (try listNamesAt(arena, sdir)) |other| {
        if (std.mem.eql(u8, other, name)) continue;
        const m = readManifestAt(arena, sdir, other) catch continue;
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
    // Present is enough: an untrusted image can still be removed.
    if (!presentAt(l.dir, name)) return error.NotFound;
    const u = try users.usersOf(users.ptr, arena, name);
    if (u.len > 0) return .{ .in_use = u };
    const deps = try dependentsAt(arena, l.dir, name);
    if (deps.len > 0) return .{ .has_dependents = deps };
    const aside = try std.fmt.allocPrint(arena, "{s}rm-{s}-{d}", .{ staging_prefix, name, std.os.linux.getpid() });
    try fsx.renameNoReplaceAt(l.dir, name, l.dir, aside);
    try fsx.deleteTreeAt(arena, l.dir, aside);
    return .removed;
}

/// `Users` read from instance metadata on disk: every
/// `<data_dir>/instances/<id>/meta.json` (also half-created `.new-<id>`)
/// whose `image` field names the image. Read only; works with no daemon.
/// The walk is fd-anchored: data_dir is opened from "/" with no symlink
/// and every component checked (`fsx.openAnchored`), `instances/` must be
/// owned by root or us and not group/other-writable, and each instance dir
/// and meta.json is opened O_NOFOLLOW relative to it (a symlink is
/// skipped, never followed). Dirs without a readable meta.json are skipped
/// (store repair keeps them as `.orphan-*`); `.trash-*` dirs are being
/// destroyed.
pub const MetaUsers = struct {
    io: Io,
    data_dir: []const u8,

    pub const max_meta = 64 * 1024;

    pub fn users(self: *MetaUsers) Users {
        return .{ .ptr = self, .usersOf = usersOf };
    }

    fn usersOf(ptr: *anyopaque, arena: std.mem.Allocator, image: []const u8) anyerror![]const []const u8 {
        const self: *MetaUsers = @ptrCast(@alignCast(ptr));
        const real = Dir.cwd().realPathFileAlloc(self.io, self.data_dir, arena) catch |e| switch (e) {
            error.FileNotFound => return &.{},
            else => return e,
        };
        const dd = fsx.openAnchored(real) catch |e| switch (e) {
            error.UntrustedAncestor => return error.UntrustedStore,
            else => return e,
        };
        defer fsx.close(dd);
        const idir = fsx.openDirAt(dd, "instances") catch |e| switch (e) {
            error.NotFound => return &.{},
            else => return e,
        };
        defer fsx.close(idir);
        if (!fsx.anchoredOk(try fsx.fstat(idir), true)) return error.UntrustedStore;
        var out: std.ArrayList([]const u8) = .empty;
        var it = fsx.DirIter.init(idir);
        while (try it.next()) |name| {
            if (!fsx.validComponent(name)) continue;
            if (std.mem.startsWith(u8, name, ".trash-") or std.mem.startsWith(u8, name, ".orphan-")) continue;
            const sub = fsx.openDirAt(idir, name) catch continue; // not a dir, or a symlink
            defer fsx.close(sub);
            const f = fsx.openFileAt(sub, "meta.json") catch continue;
            defer fsx.close(f);
            const st = fsx.fstat(f) catch continue;
            if (!st.isReg()) continue;
            const text = readSmallFd(arena, f, max_meta) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => continue,
            };
            if (metaImageIs(arena, text, image)) try out.append(arena, try arena.dupe(u8, name));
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

/// chmod a-w every regular file under open dir `dir` (symlinks and dirs
/// untouched: dir modes must survive overlay copy-up, e.g. /tmp 1777).
/// fd-relative and no-follow throughout; fails on the first error.
pub fn lockTreeFd(dir: fsx.Fd) fsx.Error!void {
    return lockTreeDepth(dir, 0);
}

fn lockTreeDepth(dir: fsx.Fd, depth: u32) fsx.Error!void {
    if (depth > 512) return error.TooDeep;
    const d = try fsx.reopenDir(dir);
    defer fsx.close(d);
    var it = fsx.DirIter.init(d);
    while (try it.next()) |n| {
        const st = try fsx.lstatAt(d, n);
        if (st.isDir()) {
            const sub = try fsx.openDirAt(d, n);
            defer fsx.close(sub);
            try lockTreeDepth(sub, depth + 1);
        } else if (st.isReg()) {
            const fd = try fsx.openFileAt(d, n);
            defer fsx.close(fd);
            const fst = try fsx.fstat(fd);
            if (!fst.isReg()) continue;
            try fsx.fchmod(fd, fst.mode & 0o7777 & ~@as(u32, 0o222));
        }
    }
}

/// Real disk use under open dir `dir`: st_blocks * 512 of every entry
/// (files, dirs, symlinks), like `du -s`. Hard links are counted once per
/// name. fd-relative, no-follow, streaming.
pub fn treeSizeFd(dir: fsx.Fd) fsx.Error!u64 {
    return treeSizeDepth(dir, 0);
}

fn treeSizeDepth(dir: fsx.Fd, depth: u32) fsx.Error!u64 {
    if (depth > 512) return error.TooDeep;
    var total: u64 = (try fsx.fstat(dir)).blocks * 512;
    const d = try fsx.reopenDir(dir);
    defer fsx.close(d);
    var it = fsx.DirIter.init(d);
    while (try it.next()) |n| {
        const st = fsx.lstatAt(d, n) catch continue;
        if (st.isDir()) {
            const sub = fsx.openDirAt(d, n) catch continue;
            defer fsx.close(sub);
            total += try treeSizeDepth(sub, depth + 1);
        } else total += st.blocks * 512;
    }
    return total;
}

/// `treeSizeFd` of a path (realpath'd, opened with no symlink).
pub fn treeSize(gpa: std.mem.Allocator, io: Io, path: []const u8) !u64 {
    const fd = try fsx.openNoLinks(try Dir.cwd().realPathFileAlloc(io, path, gpa), true);
    defer fsx.close(fd);
    return treeSizeFd(fd);
}

/// Sum of `size_bytes` over every image in the store.
pub fn totalSize(arena: std.mem.Allocator, io: Io, data_dir: []const u8) !u64 {
    const sdir = try openStoreRead(arena, io, data_dir);
    defer fsx.close(sdir);
    return totalSizeAt(arena, sdir);
}

pub fn totalSizeAt(arena: std.mem.Allocator, sdir: fsx.Fd) !u64 {
    var total: u64 = 0;
    for (try listNamesAt(arena, sdir)) |n| {
        const m = readManifestAt(arena, sdir, n) catch continue;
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

// ---------------------------------------------------------------- bind policy

/// Host paths a `bind:` source may never be, lie under, or contain
/// (ancestor): kernel/runtime trees and secrets. Binds exist to expose
/// tool install dirs (claude's versions dir, codex's vendor dir, /usr).
pub const bind_deny_trees = [_][]const u8{ "/proc", "/sys", "/dev", "/run", "/var/run", "/etc/ssh", "/etc/sudoers.d" };
/// Files a source may not be or contain.
pub const bind_deny_files = [_][]const u8{ "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/shadow-", "/etc/gshadow-" };
/// Dirs a source may not be or contain, though their subdirs are fine
/// (`/root/.local/share/claude/versions` yes, `/root` or `/home/u` no).
pub const bind_deny_exact = [_][]const u8{ "/", "/root", "/home" };
/// Path components that mark credential stores; a source containing one
/// in its path is refused.
pub const bind_deny_components = [_][]const u8{ ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".netrc", ".config", ".claude", ".codex" };

fn under(p: []const u8, dir: []const u8) bool {
    if (std.mem.eql(u8, dir, "/")) return p.len > 1;
    return std.mem.startsWith(u8, p, dir) and p.len > dir.len and p[dir.len] == '/';
}

/// Why host path `real` (a realpath) may not be a bind source, or null.
/// `deny_roots`: pelican's own config, data and run dirs (no equal, under
/// or ancestor).
pub fn bindSourceRefusal(real: []const u8, deny_roots: []const []const u8) ?[]const u8 {
    if (real.len == 0 or real[0] != '/') return "not an absolute path";
    for (bind_deny_exact) |d| if (std.mem.eql(u8, real, d)) return "a whole home or the root dir";
    // /home/<user>: a whole home dir.
    if (under(real, "/home") and std.mem.indexOfScalar(u8, real["/home/".len..], '/') == null) return "a whole home dir";
    for (bind_deny_trees) |d| if (std.mem.eql(u8, real, d) or under(real, d) or under(d, real)) return "a kernel, runtime or secrets tree (or a dir containing one)";
    for (bind_deny_files) |f| if (std.mem.eql(u8, real, f) or under(f, real)) return "a password/sudo file (or a dir containing one)";
    for (deny_roots) |d| if (d.len > 0 and (std.mem.eql(u8, real, d) or under(real, d) or under(d, real))) return "pelican's own config, data or run dir (or a dir containing one)";
    var it = std.mem.tokenizeScalar(u8, real, '/');
    while (it.next()) |c| for (bind_deny_components) |bad| if (std.mem.eql(u8, c, bad)) return "a credential/config dir (.ssh, .config, .claude, ...)";
    return null;
}

/// Walk the tree under open dir `dir` (never following links) and fail
/// with `error.SocketFound` at the first unix socket, `error.TooBig` past
/// `budget` entries or 32 levels. Fifos and devices count as sockets
/// (nothing a read-only tool dir needs).
pub fn noSocketsIn(dir: fsx.Fd, budget: *u64, depth: u32) !void {
    if (depth > 32) return error.TooBig;
    const rd = try fsx.reopenDir(dir);
    defer fsx.close(rd);
    var it = fsx.DirIter.init(rd);
    while (try it.next()) |name| {
        if (budget.* == 0) return error.TooBig;
        budget.* -= 1;
        const st = try fsx.lstatAt(rd, name);
        switch (st.mode & std.os.linux.S.IFMT) {
            std.os.linux.S.IFSOCK, std.os.linux.S.IFIFO, std.os.linux.S.IFCHR, std.os.linux.S.IFBLK => return error.SocketFound,
            std.os.linux.S.IFDIR => {
                var nb: [256]u8 = undefined;
                const n = std.fmt.bufPrint(&nb, "{s}", .{name}) catch return error.TooBig;
                const sub = try fsx.openDirAt(rd, n);
                defer fsx.close(sub);
                try noSocketsIn(sub, budget, depth + 1);
            },
            else => {},
        }
    }
}

/// Top-level layer dirs every full-rung launch covers with its own mount
/// (a fresh tmpfs, the instance's own workspace): what another user might
/// put there is never visible inside an instance.
pub const covered_top_dirs = [_][]const u8{ "tmp", "workspace", "dev", "proc" };

/// The publish-time seal scan of a layer (`Manifest.socket_free`): true
/// when the tree under `dir` holds no socket, fifo or device node and no
/// dir writable by group or other (apart from `covered_top_dirs` at the
/// top), within `bind_scan`-style bounds. Any error or bound: false.
pub fn sealScan(dir: fsx.Fd, budget: *u64) bool {
    sealWalk(dir, budget, 0) catch return false;
    return true;
}

fn sealWalk(dir: fsx.Fd, budget: *u64, depth: u32) !void {
    if (depth > 64) return error.TooBig;
    const rd = try fsx.reopenDir(dir);
    defer fsx.close(rd);
    var it = fsx.DirIter.init(rd);
    while (try it.next()) |name| {
        if (budget.* == 0) return error.TooBig;
        budget.* -= 1;
        const st = try fsx.lstatAt(rd, name);
        switch (st.mode & std.os.linux.S.IFMT) {
            std.os.linux.S.IFSOCK, std.os.linux.S.IFIFO, std.os.linux.S.IFCHR, std.os.linux.S.IFBLK => return error.SocketFound,
            std.os.linux.S.IFDIR => {
                const covered = depth == 0 and for (covered_top_dirs) |c| {
                    if (std.mem.eql(u8, name, c)) break true;
                } else false;
                if (st.mode & 0o022 != 0 and !covered) return error.Writable;
                if (covered) continue;
                var nb: [256]u8 = undefined;
                const n = std.fmt.bufPrint(&nb, "{s}", .{name}) catch return error.TooBig;
                const sub = try fsx.openDirAt(rd, n);
                defer fsx.close(sub);
                try sealWalk(sub, budget, depth + 1);
            },
            else => {},
        }
    }
}

/// Why `fd` (a pinned dir of the image store, from the layer up to the
/// store root) cannot back a sealed launch: not owned by root or the
/// daemon's uid, or writable by group/other. null = fine.
pub fn sealedDirRefusal(fd: fsx.Fd) ?[]const u8 {
    const st = fsx.fstat(fd) catch return "cannot be checked";
    if (st.uid != 0 and st.uid != std.os.linux.geteuid()) return "is not owned by root or the daemon's user";
    if (st.mode & 0o022 != 0) return "is writable by group or other";
    return null;
}

/// unix_sockets launches (dx-net): every layer of `m` must be sealed. Each
/// layer's own manifest must record `socket_free` (scanned once, at
/// publish), and the pinned layer dir, its image dir and the store dir
/// must pass `sealedDirRefusal`. Returns the offending image name and why,
/// or null when every layer is sealed.
/// `lowers`: the pinned layer fds the launch mounts (from openLowersAt).
pub fn unsealedLayer(arena: std.mem.Allocator, sdir: fsx.Fd, m: Manifest, lowers: []const LowerLayer) ?struct { image: []const u8, why: []const u8 } {
    if (sealedDirRefusal(sdir)) |why| return .{ .image = m.name, .why = std.fmt.allocPrint(arena, "the image store dir {s}", .{why}) catch why };
    if (m.binds.len > 0) return .{ .image = m.name, .why = "it binds live host dirs (a host-bind image, or one built on it)" };
    if (lowers.len != m.layers.len) return .{ .image = m.name, .why = "its layers are not pinned" };
    for (m.layers, lowers) |l, low| {
        const lm = readManifestAt(arena, sdir, l) catch return .{ .image = l, .why = "its manifest cannot be read" };
        if (!lm.socket_free) return .{ .image = l, .why = "its manifest does not record a socket-free layer (built by an older pelican, or the layer held a socket, fifo, device node or a group/other-writable dir; rebuild it)" };
        const idir = openImageDirAt(sdir, l) catch return .{ .image = l, .why = "its image dir cannot be opened" };
        defer fsx.close(idir);
        if (sealedDirRefusal(idir)) |why| return .{ .image = l, .why = std.fmt.allocPrint(arena, "its image dir {s}", .{why}) catch why };
        if (sealedDirRefusal(low.fd)) |why| return .{ .image = l, .why = std.fmt.allocPrint(arena, "its layer dir {s}", .{why}) catch why };
    }
    return null;
}

test "bindSourceRefusal: tool dirs yes, homes/secrets/runtime/pelican dirs no" {
    const t = std.testing;
    const deny = [_][]const u8{ "/var/lib/pelican", "/run/pelican", "/etc/pelican" };
    for ([_][]const u8{ "/root/.local/share/claude/versions", "/usr", "/usr/lib/x86_64-linux-gnu", "/opt/codex/vendor", "/home/u/.local/lib/node_modules/@openai/codex/vendor", "/etc/ssl" }) |ok| {
        if (bindSourceRefusal(ok, &deny)) |why| {
            std.debug.print("{s}: {s}\n", .{ ok, why });
            return error.TestUnexpectedResult;
        }
    }
    for ([_][]const u8{ "/", "/root", "/home", "/home/u", "/etc", "/etc/shadow", "/etc/gshadow", "/proc", "/proc/1", "/sys", "/dev", "/run", "/run/user/0", "/var/run", "/var", "/var/lib", "/var/lib/pelican", "/var/lib/pelican/images", "/etc/pelican", "/etc/ssh", "/root/.ssh", "/home/u/.config/x", "/root/.claude" }) |bad| {
        try t.expect(bindSourceRefusal(bad, &deny) != null);
    }
}

test "sealScan: covered tmp/workspace may be world-writable; any other writable dir, socket or fifo unseals" {
    const linux = std.os.linux;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const d = tmp.dir.handle;
    const mk = struct {
        fn dir(at: i32, p: [*:0]const u8, mode: u32) !void {
            if (linux.errno(linux.mkdirat(at, p, mode)) != .SUCCESS) return error.Mkdir;
            if (linux.errno(linux.fchmodat(at, p, mode)) != .SUCCESS) return error.Chmod;
        }
    };
    try mk.dir(d, "tmp", 0o1777);
    try mk.dir(d, "workspace", 0o777);
    try mk.dir(d, "usr", 0o755);
    try mk.dir(d, "usr/bin", 0o755);
    var budget: u64 = 1000;
    try std.testing.expect(sealScan(d, &budget));
    // A fifo inside the covered tmp is not walked (a tmpfs covers it).
    if (linux.errno(linux.mknodat(d, "tmp/f", linux.S.IFIFO | 0o600, 0)) != .SUCCESS) return error.Mknod;
    budget = 1000;
    try std.testing.expect(sealScan(d, &budget));
    // A world-writable dir elsewhere: anyone could plant a socket later.
    try mk.dir(d, "usr/share", 0o777);
    budget = 1000;
    try std.testing.expect(!sealScan(d, &budget));
    _ = linux.fchmodat(d, "usr/share", 0o755);
    budget = 1000;
    try std.testing.expect(sealScan(d, &budget));
    // A fifo in a sealed dir.
    if (linux.errno(linux.mknodat(d, "usr/bin/p", linux.S.IFIFO | 0o600, 0)) != .SUCCESS) return error.Mknod;
    budget = 1000;
    try std.testing.expect(!sealScan(d, &budget));
    _ = linux.unlinkat(d, "usr/bin/p", 0);
    // The budget: too big to scan is unsealed.
    budget = 1;
    try std.testing.expect(!sealScan(d, &budget));
    // A store dir writable by others refuses.
    try mk.dir(d, "open", 0o777);
    const ofd: i32 = @intCast(linux.openat(d, "open", .{ .DIRECTORY = true, .CLOEXEC = true }, 0));
    defer _ = linux.close(ofd);
    try std.testing.expect(sealedDirRefusal(ofd) != null);
}
