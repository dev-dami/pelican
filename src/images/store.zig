//! Image store on disk: `<data_dir>/images/<name>/{layer/, manifest.json}`.
//! Manifests, listing, removal, and the layer/bind resolution isolation uses.
const std = @import("std");
const Io = std.Io;
const Dir = std.Io.Dir;

pub const kind_base = "base";
pub const kind_host_bind = "host-bind";
pub const kind_layer = "layer";

pub const max_name_len = 63;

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

/// Delete an image unless an instance or another image uses it.
pub fn remove(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, users: Users) !RemoveResult {
    if (!validName(name)) return error.InvalidName;
    if (!exists(io, arena, data_dir, name)) return error.NotFound;
    const u = try users.usersOf(users.ptr, arena, name);
    if (u.len > 0) return .{ .in_use = u };
    const deps = try dependents(arena, io, data_dir, name);
    if (deps.len > 0) return .{ .has_dependents = deps };
    const p = try imageDir(arena, data_dir, name);
    try Dir.cwd().deleteTree(io, p);
    return .removed;
}

/// chmod a-w every regular file under `path` (symlinks and dirs untouched:
/// dir modes must survive overlay copy-up, e.g. /tmp 1777). Best effort.
pub fn lockTree(gpa: std.mem.Allocator, io: Io, path: []const u8) !void {
    var d = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer d.close(io);
    var w = try d.walk(gpa);
    defer w.deinit();
    while (try w.next(io)) |e| {
        if (e.kind != .file) continue;
        const st = e.dir.statFile(io, e.basename, .{ .follow_symlinks = false }) catch continue;
        const mode = st.permissions.toMode() & ~@as(std.posix.mode_t, 0o222);
        e.dir.setFilePermissions(io, e.basename, .fromMode(mode), .{}) catch {};
    }
}

/// Sum of regular file sizes under `path`.
pub fn treeSize(gpa: std.mem.Allocator, io: Io, path: []const u8) !u64 {
    var d = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer d.close(io);
    var w = try d.walk(gpa);
    defer w.deinit();
    var total: u64 = 0;
    while (try w.next(io)) |e| {
        if (e.kind != .file) continue;
        const st = e.dir.statFile(io, e.basename, .{ .follow_symlinks = false }) catch continue;
        total += st.size;
    }
    return total;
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
