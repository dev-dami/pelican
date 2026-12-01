//! images: read-only rootfs layers under `<data_dir>/images` (§7) and the
//! `pelican image` command (create, extend, list, inspect, rm).
//!
//! Store layout: `<data_dir>/images/<name>/{layer/, manifest.json}`. Regular
//! files in a layer are chmod a-w; layers are shared by every instance. The
//! manifest records the stacking order (`layers`, lowest first) and the
//! read-only host binds (`binds`). Isolation calls `layersFor`.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;
const platform = @import("../platform/root.zig");
const config = @import("../config/root.zig");
const instance = @import("../instance/root.zig");

pub const store = @import("store.zig");
pub const builder = @import("builder.zig");
pub const elf = @import("elf.zig");
pub const fsx = @import("fsx.zig");

pub const Bind = store.Bind;
pub const Manifest = store.Manifest;
pub const Layers = store.Layers;
pub const Users = store.Users;
pub const Ref = store.Ref;
pub const OpenBind = store.OpenBind;
pub const BindFlags = store.BindFlags;
pub const Options = builder.Options;
pub const Diag = builder.Diag;

pub const Error = error{
    NotImplemented,
    NotFound,
    Exists,
    OutOfMemory,
    InvalidName,
    BadManifest,
    MissingLayer,
    BusyboxMissing,
    BusyboxNotStatic,
    BadSpec,
    RuntimeMissing,
    BinaryMissing,
    LibMissing,
    BuildFailed,
    /// The store dir or an ancestor is replaceable by another user.
    UntrustedStore,
    /// An image dir, manifest or layer root inside the store is not owned
    /// by the store's owner or is group/other-writable.
    UntrustedImage,
};

pub const Image = struct {
    name: []const u8,
    /// Layer dirs, lowest first; feed isolation.Rootfs.lower.
    layers: []const []const u8,
    /// "base", "host-bind" or "layer".
    kind: []const u8 = store.kind_base,
    /// Read-only host binds to mount over the rootfs, in order.
    binds: []const Bind = &.{},
};

fn toImage(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, m: Manifest) Error!Image {
    const l = try layersFor(arena, io, data_dir, m.name);
    return .{ .name = m.name, .layers = l.lower, .kind = m.kind, .binds = l.binds };
}

/// Build a base image: `minimal` (static busybox), `host` (zero-copy binds)
/// or `agent` (busybox + bash + git + certs + ssh/rg, copied; for agent turns).
pub fn create(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) Error!Image {
    var d: Diag = .{};
    const m = try createWith(arena, io, data_dir, name, name, .{}, &d);
    return toImage(arena, io, data_dir, m);
}

/// `kind` is "minimal", "host" or "agent"; the image is stored as `name`.
pub fn createWith(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, kind: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!Manifest {
    if (std.mem.eql(u8, kind, "minimal")) return builder.createMinimal(arena, io, data_dir, name, opts, diag);
    if (std.mem.eql(u8, kind, "host")) return builder.createHost(arena, io, data_dir, name, opts, diag);
    if (std.mem.eql(u8, kind, "agent")) return builder.createAgent(arena, io, data_dir, name, opts, diag);
    diag.set("unknown base '{s}': use 'minimal', 'host' or 'agent'", .{kind});
    return error.BadSpec;
}

/// Add a layer (`--with node`) on `base`, named `<base>-<slug>`.
pub fn extend(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, base: []const u8, with: []const u8) Error!Image {
    var d: Diag = .{};
    const name = try defaultExtendName(arena, base, &.{with});
    const m = try builder.extend(arena, io, data_dir, base, name, &.{with}, .{}, &d);
    return toImage(arena, io, data_dir, m);
}

/// `minimal` + {`dir:/opt/x`, `host:git`} -> `minimal-x-git`.
pub fn defaultExtendName(arena: std.mem.Allocator, base: []const u8, withs: []const []const u8) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, base);
    for (withs) |w| {
        const colon = std.mem.indexOfScalar(u8, w, ':');
        const v = if (colon) |c| w[c + 1 ..] else w;
        const slug = std.fs.path.basename(v);
        try out.append(arena, '-');
        for (slug) |c| try out.append(arena, switch (c) {
            'a'...'z', '0'...'9', '.', '_' => c,
            'A'...'Z' => c + 32,
            else => '-',
        });
    }
    if (out.items.len > store.max_name_len) out.items.len = store.max_name_len;
    while (out.items.len > 0 and out.items[out.items.len - 1] == '-') out.items.len -= 1;
    return out.items;
}

pub fn open(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) Error!Image {
    const m = try store.readManifest(arena, io, data_dir, name);
    return toImage(arena, io, data_dir, m);
}

pub fn list(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8) Error![]const Image {
    const names = store.listNames(arena, io, data_dir) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotFound,
    };
    var out: std.ArrayList(Image) = .empty;
    for (names) |n| {
        const img = open(arena, io, data_dir, n) catch continue;
        try out.append(arena, img);
    }
    return out.items;
}

/// For isolation. Contract (c3 owns the mounting):
/// - `lower`: absolute layer dirs, bottom -> top (overlay `lowerdir=` takes
///   them reversed, top first, colon separated). All are read-only.
/// - `binds`: host paths to bind read-only over the assembled rootfs, in
///   list order (parents before children). `file = true` binds a single
///   file onto an empty file mountpoint the layer already has; otherwise
///   the layer has the directory mountpoint. The list is complete: a
///   rootfs is runnable only with every bind mounted (host images bind
///   /usr etc.; node/python layers bind the interpreter, its lib dirs and
///   stdlib/module dirs, including /usr/local layouts).
pub fn layersFor(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) Error!Layers {
    return store.layersFor(arena, io, data_dir, name);
}

/// Hold a reference to image `name` while creating an instance (c4).
/// Locks `<data_dir>/images/.lock` shared and checks the image and all its
/// layers exist. While the Ref is held, write the instance's durable
/// reference (instances/<id>/meta.json with `"image": name`), then call
/// `Ref.release()`. rm locks exclusively and re-scans meta.json under the
/// lock, so it can never delete an image between the check and the write.
pub fn acquireRef(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) !Ref {
    return store.acquireRef(arena, io, data_dir, name);
}

/// Every lower layer and every bind of an image, opened for mounting.
pub const Unsealed = struct { image: []const u8, why: []const u8 };

pub const OpenedLayers = struct {
    /// Pinned layer dir fds, lowest first, opened relative to the anchored
    /// store fd with O_DIRECTORY|O_NOFOLLOW at each step. Mount FROM these
    /// fds: overlay `lowerdir=/proc/self/fd/<top>:...:/proc/self/fd/<bottom>`
    /// (top first), or a bind of `/proc/self/fd/<fd>` for a single layer.
    /// `path` is for messages only; never re-resolve it.
    lower: []store.LowerLayer,
    /// dx-net: why this image cannot back a `unix_sockets` launch (a layer
    /// not recorded socket-free at publish, a store dir not root/daemon-
    /// owned or writable by others, host binds); null = sealed.
    unsealed: ?Unsealed = null,
    binds: []OpenBind,
};

/// `layersFor` plus every lower layer and bind opened for mounting
/// (isolation, c3/c6). Call it while holding a `Ref`, or after the
/// instance's meta.json naming the image is durable (rm then refuses).
///
/// Lower layers: see `OpenedLayers.lower`.
///
/// Contract for each `OpenBind`:
/// - `src_fd` is O_PATH|O_NOFOLLOW, opened from "/" one component at a time
///   with no symlink anywhere and fstat-checked (dir, or regular file when
///   `file`); as root every component is root-owned and not
///   group/other-writable. Mount FROM THIS FD (open_tree(src_fd, "",
///   OPEN_TREE_CLONE|AT_EMPTY_PATH) + move_mount, or mount(2) with source
///   "/proc/self/fd/<src_fd>"); never re-resolve `src`.
/// - `dst_rel` is relative to the merged root. Resolve it with
///   openat2(root_fd, dst_rel, O_PATH, RESOLVE_IN_ROOT|
///   RESOLVE_NO_MAGICLINKS) (every symlink, the last one included, stays
///   inside the root) and mount ONTO that fd (move_mount with
///   MOVE_MOUNT_T_EMPTY_PATH, or target "/proc/self/fd/<dst_fd>"). Never
///   join it onto a host path: an instance-writable upper could make a
///   component a symlink to a host dir.
/// - `flags`: always readonly+nosuid+nodev. Apply them WITHOUT resolving
///   dst again: clone the source with open_tree(src_fd, "",
///   OPEN_TREE_CLONE|AT_EMPTY_PATH), set the flags on that detached mount
///   with mount_setattr(tree_fd, "", AT_EMPTY_PATH, {MOUNT_ATTR_RDONLY|
///   NOSUID|NODEV}), then move_mount(tree_fd, "", dst_fd, "",
///   MOVE_MOUNT_F_EMPTY_PATH|MOVE_MOUNT_T_EMPTY_PATH). The destination fd
///   from the single openat2 is the only one ever used; never reopen dst
///   for a remount (a second resolution can land somewhere else, and
///   /proc/self/fd/<dst_fd> names the covered dir, not the new mount).
/// - Mount in list order; `closeLayers` when done. tests/e2e/t_c7_images.sh
///   (assemble.py) is a working reference, including a symlinked-dst case.
pub fn openLayers(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8, failed: ?*[]const u8) !OpenedLayers {
    return openLayersFor(arena, io, data_dir, name, failed, false);
}

/// Live bind-source scans done by `openLayers` (test observation: a launch
/// refused for unix_sockets must not walk any host tree).
pub var bind_scans: usize = 0;

/// `openLayers`; with `unix` (a unix_sockets launch) an image that records
/// any host bind is refused (`error.UnixHostBind`, `failed` = the first
/// source) right after its manifest is read: before any bind source or
/// layer is opened, and before any live tree is scanned.
pub fn openLayersFor(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8, failed: ?*[]const u8, unix: bool) !OpenedLayers {
    const sdir = try store.openStore(arena, io, data_dir, false, false);
    defer fsx.close(sdir);
    const m = try store.readManifestAt(arena, sdir, name);
    // Re-check every bind source against the policy at launch (a manifest
    // from an older build, or a host that changed since).
    for (m.binds) |b| if (store.bindSourceRefusal(b.src, &.{data_dir}) != null) {
        if (failed) |f| f.* = b.src;
        return error.BadBind;
    };
    if (unix and m.binds.len > 0) {
        if (failed) |f| f.* = m.binds[0].src;
        return error.UnixHostBind;
    }
    const lower = try store.openLowersAt(arena, sdir, data_dir, m);
    errdefer store.closeLowers(lower);
    const binds = try store.openBinds(arena, m.binds, failed);
    errdefer store.closeBinds(binds);
    // A custom `bind:` dir is scanned again at every launch, mounts below
    // it included: a socket, fifo or device that appeared since the build
    // refuses the launch. (The host image's system dirs are not walked;
    // their submounts are vetted by isolation at launch.)
    for (binds) |b| {
        if (b.file or isDefaultHostPath(b.src)) continue;
        var budget: u64 = builder.bind_scan_max_entries;
        bind_scans += 1;
        store.noSocketsIn(b.src_fd, &budget, 0) catch |e| {
            if (failed) |f| f.* = b.src;
            return switch (e) {
                error.SocketFound => error.BindSourceHasSocket,
                error.TooBig => error.BindSourceTooBig,
                else => error.BindSourceUnreadable,
            };
        };
    }
    const us: ?Unsealed = if (store.unsealedLayer(arena, sdir, m, lower)) |u| .{ .image = u.image, .why = u.why } else null;
    return .{ .lower = lower, .binds = binds, .unsealed = us };
}

fn isDefaultHostPath(p: []const u8) bool {
    for (builder.default_host_paths) |h| if (std.mem.eql(u8, p, h)) return true;
    return false;
}

pub const closeBinds = store.closeBinds;

pub fn closeLayers(l: OpenedLayers) void {
    store.closeLowers(l.lower);
    store.closeBinds(l.binds);
}

/// Image to use when the caller names none: `host` if built, else `minimal`.
pub fn defaultImage(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8) ?[]const u8 {
    if (store.exists(io, arena, data_dir, "host")) return "host";
    if (store.exists(io, arena, data_dir, "minimal")) return "minimal";
    return null;
}

/// Image for an agent instance (`spawn --agent`) when the caller names
/// none: `agent` if built, else `host` (both carry bash, git and the glibc
/// the CLIs need). Never `minimal`: a turn cannot run there.
pub fn defaultAgentImage(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8) ?[]const u8 {
    if (store.exists(io, arena, data_dir, "agent")) return "agent";
    if (store.exists(io, arena, data_dir, "host")) return "host";
    return null;
}

/// Why an agent turn cannot work on image `name`, built by an older
/// pelican: an `agent` base image without /bin/bash (claude's Bash tool
/// needs it). null when fine or not an agent image.
pub const agent_predates_bash = "the agent image predates bash (claude's Bash tool needs it): rebuild it with `pelican image rm agent && pelican image create agent` (instances using it must be destroyed first)";

pub fn agentImageProblem(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, name: []const u8) ?[]const u8 {
    if (!std.mem.eql(u8, name, "agent")) return null;
    if (!store.exists(io, arena, data_dir, name)) return null;
    const layer = store.layerDir(arena, data_dir, name) catch return null;
    const lz = arena.dupeZ(u8, layer) catch return null;
    const rc = std.os.linux.open(lz, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return null;
    const fd: fsx.Fd = @intCast(rc);
    defer fsx.close(fd);
    return if (fsx.existsInRoot(fd, "bin/bash")) null else agent_predates_bash;
}

/// `Users` backed by the instance registry. A stub registry
/// (NotImplemented) counts as no users.
pub fn registryUsers(reg: *instance.Registry) Users {
    return .{ .ptr = reg, .usersOf = registryUsersOf };
}

fn registryUsersOf(ptr: *anyopaque, arena: std.mem.Allocator, image: []const u8) anyerror![]const []const u8 {
    const reg: *instance.Registry = @ptrCast(@alignCast(ptr));
    const ids = reg.list(arena) catch |e| switch (e) {
        error.NotImplemented => return &.{},
        else => return e,
    };
    var out: std.ArrayList([]const u8) = .empty;
    for (ids) |id| {
        const m = reg.get(id) catch continue;
        if (m.state == .destroyed) continue;
        if (std.mem.eql(u8, m.image[0..m.image_len], image)) try out.append(arena, id);
    }
    return out.items;
}

const usage =
    \\usage: pelican image <command> [--data-dir DIR]
    \\  create minimal|host|agent [--name NAME]
    \\         build a base image (alias: build; or build --base KIND)
    \\         agent: busybox + bash + git + CA certs (+ ssh, rg), copied from the
    \\         host with their libraries; claude/codex are bound at turn
    \\         time under /opt/pelican/agents/<kind>
    \\  extend BASE --with SPEC... [--name NAME]
    \\         SPEC: dir:/abs/path | host:<binary> | node | python | zig
    \\               | bind:/host/dir:/abs/dst  (read-only bind at launch)
    \\  list                                 images, kind, size, layers
    \\  inspect NAME                         manifest and resolved layers
    \\  rm NAME                              refuses while in use
    \\env: PELICAN_IMAGE_BUDGET_MB=N  warn when the image store would exceed N MiB
    \\
;

/// `pelican image <create|extend|list|inspect|rm> ...`.
/// Without a daemon handle, rm checks instance metadata on disk
/// (`<data_dir>/instances/*/meta.json`), so it is safe offline too.
pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    return cmdWith(ctx, args, null);
}

/// `cmd` with an explicit users source (tests, daemon); null = meta.json scan.
pub fn cmdWith(ctx: *Ctx, args: []const []const u8, users_opt: ?Users) anyerror!u8 {
    const a = ctx.arena;
    var data_dir: ?[]const u8 = null;
    var name: ?[]const u8 = null;
    var base: ?[]const u8 = null;
    var withs: std.ArrayList([]const u8) = .empty;
    var pos: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const s = args[i];
        const flag = for ([_][]const u8{ "--data-dir", "--name", "--with", "--base" }) |f| {
            if (std.mem.eql(u8, s, f)) break f;
        } else null;
        if (flag) |f| {
            if (i + 1 >= args.len) {
                try ctx.err.print("pelican image: {s} needs a value\n", .{f});
                return exit.usage;
            }
            i += 1;
            const v = args[i];
            if (std.mem.eql(u8, f, "--data-dir")) data_dir = v else if (std.mem.eql(u8, f, "--name")) name = v else if (std.mem.eql(u8, f, "--base")) base = v else try withs.append(a, v);
        } else if (std.mem.eql(u8, s, "-h") or std.mem.eql(u8, s, "--help")) {
            try ctx.out.writeAll(usage);
            return exit.ok;
        } else if (s.len > 1 and s[0] == '-') {
            try ctx.err.print("pelican image: unknown flag '{s}'\n{s}", .{ s, usage });
            return exit.usage;
        } else try pos.append(a, s);
    }
    if (pos.items.len == 0) {
        try ctx.err.writeAll(usage);
        return exit.usage;
    }
    // Same order as the daemon: --data-dir > PELICAN_DATA_DIR > runtime.data_dir > default.
    const dd = config.dataDir(a, ctx.io, ctx.env, data_dir) catch {
        try ctx.err.writeAll("pelican image: cannot find a data dir (set HOME or pass --data-dir)\n");
        return exit.failure;
    };
    const sub = pos.items[0];
    const rest = pos.items[1..];
    var opts: Options = .{};
    if (ctx.env.get("PATH")) |p| opts.path_env = p;
    // claude/codex lookup: configured [agents] paths first; as root no
    // HOME search and only root- (or SUDO_UID-) owned files.
    var lookup = platform.agents.Lookup.forProcess(ctx.env);
    var deny: std.ArrayList([]const u8) = .empty;
    if (platform.resolvePaths(a, platform.detectMode(), ctx.env)) |ps| {
        try deny.appendSlice(a, &.{ ps.config_dir, ps.data_dir, ps.run_dir });
    } else |_| {}
    try deny.append(a, dd);
    if (config.resolvePath(a, ctx.env, null)) |cp| {
        var cd: config.Diag = .{};
        if (config.loadFile(a, ctx.io, cp, &cd)) |cfg| {
            lookup.claude_path = cfg.agents.claude;
            lookup.codex_path = cfg.agents.codex;
        } else |_| {}
        if (std.fs.path.dirname(cp)) |d| try deny.append(a, d);
    } else |_| {}
    opts.agents_lookup = lookup;
    opts.deny_bind_roots = deny.items;
    if (ctx.env.get("PELICAN_IMAGE_BUDGET_MB")) |b| {
        const mb = std.fmt.parseInt(u64, b, 10) catch {
            try ctx.err.print("pelican image: PELICAN_IMAGE_BUDGET_MB must be a whole number of MiB, got '{s}'\n", .{b});
            return exit.usage;
        };
        opts.store_budget_bytes = std.math.mul(u64, mb, 1024 * 1024) catch std.math.maxInt(u64);
    }
    var meta_users: store.MetaUsers = .{ .io = ctx.io, .data_dir = dd };
    const users = users_opt orelse meta_users.users();
    var diag: Diag = .{};

    if (base != null and !(std.mem.eql(u8, sub, "create") or std.mem.eql(u8, sub, "build")))
        return usageErr(ctx, "--base goes with create/build");
    if (std.mem.eql(u8, sub, "create") or std.mem.eql(u8, sub, "build")) {
        var kinds: std.ArrayList([]const u8) = .empty;
        try kinds.appendSlice(a, rest);
        if (base) |b| try kinds.append(a, b);
        if (kinds.items.len != 1) return usageErr(ctx, "create takes one base: minimal, host or agent");
        const kind = kinds.items[0];
        const m = createWith(a, ctx.io, dd, kind, name orelse kind, opts, &diag) catch |e| return fail(ctx, &diag, e);
        try ctx.out.print("created {s} ({s}, {d} bytes, {d}.{d} MiB on disk)\n", .{ m.name, m.kind, m.size_bytes, m.size_bytes >> 20, ((m.size_bytes & 0xfffff) * 10) >> 20 });
        try warnDiag(ctx, &diag);
        return exit.ok;
    }
    if (std.mem.eql(u8, sub, "extend")) {
        if (rest.len != 1) return usageErr(ctx, "extend takes one base image");
        if (withs.items.len == 0) return usageErr(ctx, "extend needs --with SPEC");
        const n = name orelse try defaultExtendName(a, rest[0], withs.items);
        const m = builder.extend(a, ctx.io, dd, rest[0], n, withs.items, opts, &diag) catch |e| return fail(ctx, &diag, e);
        try ctx.out.print("created {s} (layer on {s}, {d} bytes, {d} binds)\n", .{ m.name, rest[0], m.size_bytes, m.binds.len });
        try warnDiag(ctx, &diag);
        return exit.ok;
    }
    if (std.mem.eql(u8, sub, "list")) {
        if (rest.len != 0) return usageErr(ctx, "list takes no arguments");
        const names = store.listNames(a, ctx.io, dd) catch |e| switch (e) {
            error.UntrustedStore => return untrusted(ctx, dd),
            else => return e,
        };
        const def = defaultImage(a, ctx.io, dd);
        try ctx.out.print("{s:<24} {s:<10} {s:>10}  {s}\n", .{ "NAME", "KIND", "SIZE", "LAYERS" });
        for (names) |n| {
            const m = store.readManifest(a, ctx.io, dd, n) catch continue;
            const mark: []const u8 = if (def != null and std.mem.eql(u8, def.?, n)) " (default)" else "";
            try ctx.out.print("{s:<24} {s:<10} {d:>10}  ", .{ n, m.kind, m.size_bytes });
            for (m.layers, 0..) |l, k| try ctx.out.print("{s}{s}", .{ if (k == 0) "" else ",", l });
            try ctx.out.print("{s}\n", .{mark});
        }
        return exit.ok;
    }
    if (std.mem.eql(u8, sub, "inspect")) {
        if (rest.len != 1) return usageErr(ctx, "inspect takes one image name");
        const m = store.readManifest(a, ctx.io, dd, rest[0]) catch |e| return notFound(ctx, rest[0], e);
        const l = store.layersFor(a, ctx.io, dd, rest[0]) catch |e| return notFound(ctx, rest[0], e);
        const View = struct { manifest: Manifest, lower: []const []const u8, binds: []const Bind };
        try std.json.Stringify.value(View{ .manifest = m, .lower = l.lower, .binds = l.binds }, .{ .whitespace = .indent_2 }, ctx.out);
        try ctx.out.writeByte('\n');
        return exit.ok;
    }
    if (std.mem.eql(u8, sub, "rm")) {
        if (rest.len != 1) return usageErr(ctx, "rm takes one image name");
        var rm_warn: ?[]const u8 = null;
        const r = store.remove(a, ctx.io, dd, rest[0], users, &rm_warn) catch |e| return notFound(ctx, rest[0], e);
        if (rm_warn) |w| try ctx.err.print("pelican image: warning: {s}\n", .{w});
        switch (r) {
            .removed => {
                try ctx.out.print("removed {s}\n", .{rest[0]});
                return exit.ok;
            },
            .in_use => |ids| {
                try ctx.err.print("pelican image: {s} is in use by {d} instance(s):", .{ rest[0], ids.len });
                for (ids) |id| try ctx.err.print(" {s}", .{id});
                try ctx.err.writeAll("; destroy them first\n");
                return exit.failure;
            },
            .has_dependents => |deps| {
                try ctx.err.print("pelican image: {s} is a base of:", .{rest[0]});
                for (deps) |d| try ctx.err.print(" {s}", .{d});
                try ctx.err.writeAll("; remove those first\n");
                return exit.failure;
            },
        }
    }
    try ctx.err.print("pelican image: unknown command '{s}'\n{s}", .{ sub, usage });
    return exit.usage;
}

fn warnDiag(ctx: *Ctx, diag: *const Diag) !void {
    if (diag.warning()) |w| try ctx.err.print("pelican image: warning: {s}\n", .{w});
}

fn usageErr(ctx: *Ctx, msg: []const u8) !u8 {
    try ctx.err.print("pelican image: {s}\n{s}", .{ msg, usage });
    return exit.usage;
}

fn fail(ctx: *Ctx, diag: *const Diag, e: anyerror) !u8 {
    if (diag.len > 0) try ctx.err.print("pelican image: {s}\n", .{diag.msg()}) else try ctx.err.print("pelican image: {s}\n", .{@errorName(e)});
    return exit.failure;
}

fn untrusted(ctx: *Ctx, dd: []const u8) !u8 {
    try ctx.err.print("pelican image: {s}/images or one of its parent dirs is not owned by root or you, or is group/other-writable (UntrustedStore); fix its ownership or mode\n", .{dd});
    return exit.failure;
}

fn notFound(ctx: *Ctx, name: []const u8, e: anyerror) !u8 {
    switch (e) {
        error.UntrustedStore => try ctx.err.print("pelican image: {s}: the image store or one of its parent dirs is not owned by root or you, or is group/other-writable (UntrustedStore)\n", .{name}),
        error.UntrustedImage => try ctx.err.print("pelican image: {s}: its dir, manifest or layer is not owned by the store's owner, or is group/other-writable (UntrustedImage); remove it with pelican image rm\n", .{name}),
        error.NotFound => try ctx.err.print("pelican image: no image '{s}' (pelican image list)\n", .{name}),
        error.InvalidName => try ctx.err.print("pelican image: invalid image name '{s}'\n", .{name}),
        error.BadManifest => try ctx.err.print("pelican image: {s}: corrupt manifest.json\n", .{name}),
        error.MissingLayer => try ctx.err.print("pelican image: {s}: a layer it stacks on is missing\n", .{name}),
        else => try ctx.err.print("pelican image: {s}: {s}\n", .{ name, @errorName(e) }),
    }
    return exit.failure;
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
