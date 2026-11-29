//! Building image layers: `minimal` (static busybox), `host` (zero-copy
//! read-only binds of host dirs) and `extend` (a new layer over a base).
//! Every build is staged in `images/.tmp-<name>-<pid>` and renamed into place.
const std = @import("std");
const Io = std.Io;
const Dir = std.Io.Dir;
const store = @import("store.zig");
const elf = @import("elf.zig");

/// Human-readable reason for the last failure.
pub const Diag = struct {
    buf: [768]u8 = undefined,
    len: usize = 0,

    pub fn set(self: *Diag, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.buf, fmt, args) catch blk: {
            break :blk self.buf[0..];
        };
        self.len = s.len;
    }
    pub fn msg(self: *const Diag) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Error = error{
    Exists,
    NotFound,
    InvalidName,
    BusyboxMissing,
    BusyboxNotStatic,
    BadSpec,
    RuntimeMissing,
    BinaryMissing,
    LibMissing,
    BuildFailed,
    OutOfMemory,
};

pub const Options = struct {
    busybox: []const u8 = "/usr/bin/busybox",
    /// PATH used to find `host:<binary>` and runtimes.
    path_env: []const u8 = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    /// Host paths the `host` image binds read-only.
    host_paths: []const []const u8 = &default_host_paths,
};

pub const default_host_paths = [_][]const u8{ "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/alternatives" };

const passwd =
    \\root:x:0:0:root:/root:/bin/sh
    \\agent:x:1000:1000:agent:/home/agent:/bin/sh
    \\nobody:x:65534:65534:nobody:/nonexistent:/bin/false
    \\
;
const group =
    \\root:x:0:
    \\agent:x:1000:
    \\nobody:x:65534:
    \\
;
const hosts =
    \\127.0.0.1 localhost pelican
    \\::1 localhost ip6-localhost
    \\
;
const resolv_conf =
    \\# pelican stub. Network is denied by default; the runtime rewrites this
    \\# file when an instance is granted network access.
    \\nameserver 127.0.0.1
    \\
;
const nsswitch =
    \\passwd: files
    \\group: files
    \\hosts: files dns
    \\
;

/// Staging area for one build. `finish` moves it into the store.
const Stage = struct {
    arena: std.mem.Allocator,
    io: Io,
    data_dir: []const u8,
    name: []const u8,
    root: []const u8, // images/.tmp-<name>-<pid>
    layer: []const u8, // root/layer

    fn begin(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, diag: *Diag) Error!Stage {
        if (!store.validName(name)) {
            diag.set("invalid image name '{s}': use 1-63 chars of [a-z0-9._-], not starting with '.' or '-'", .{name});
            return error.InvalidName;
        }
        if (store.exists(io, arena, data_dir, name)) {
            diag.set("image '{s}' already exists (pelican image rm {s} first)", .{ name, name });
            return error.Exists;
        }
        const images = try store.imagesDir(arena, data_dir);
        const tmp = try std.fmt.allocPrint(arena, ".tmp-{s}-{d}", .{ name, std.os.linux.getpid() });
        const root = try std.fs.path.join(arena, &.{ images, tmp });
        const layer = try std.fs.path.join(arena, &.{ root, "layer" });
        Dir.cwd().deleteTree(io, root) catch {};
        Dir.cwd().createDirPath(io, layer) catch |e| {
            diag.set("cannot create {s}: {s}", .{ layer, @errorName(e) });
            return error.BuildFailed;
        };
        // A leftover final dir without a manifest (crashed build) is garbage.
        const final = try store.imageDir(arena, data_dir, name);
        Dir.cwd().deleteTree(io, final) catch {};
        return .{ .arena = arena, .io = io, .data_dir = data_dir, .name = name, .root = root, .layer = layer };
    }

    fn abort(self: *Stage) void {
        Dir.cwd().deleteTree(self.io, self.root) catch {};
    }

    /// Absolute path inside the layer for absolute rootfs path `p`.
    fn at(self: *Stage, p: []const u8) ![]const u8 {
        return std.fs.path.join(self.arena, &.{ self.layer, std.mem.trimStart(u8, p, "/") });
    }

    fn mkdir(self: *Stage, p: []const u8, mode: std.posix.mode_t) !void {
        const full = try self.at(p);
        try Dir.cwd().createDirPath(self.io, full);
        try Dir.cwd().setFilePermissions(self.io, full, .fromMode(mode), .{});
    }

    fn writeFile(self: *Stage, p: []const u8, data: []const u8, mode: std.posix.mode_t) !void {
        const full = try self.at(p);
        if (std.fs.path.dirname(full)) |d| try Dir.cwd().createDirPath(self.io, d);
        const f = try Dir.cwd().createFile(self.io, full, .{ .permissions = .fromMode(mode) });
        defer f.close(self.io);
        try f.writeStreamingAll(self.io, data);
        try f.setPermissions(self.io, .fromMode(mode));
    }

    fn symlink(self: *Stage, target: []const u8, p: []const u8) !void {
        const full = try self.at(p);
        if (std.fs.path.dirname(full)) |d| try Dir.cwd().createDirPath(self.io, d);
        Dir.cwd().symLink(self.io, target, full, .{}) catch |e| switch (e) {
            error.PathAlreadyExists => {},
            else => return e,
        };
    }

    fn finish(self: *Stage, m: store.Manifest, diag: *Diag) Error!store.Manifest {
        var man = m;
        man.size_bytes = store.treeSize(self.arena, self.io, self.layer) catch 0;
        man.created_s = Io.Clock.real.now(self.io).toSeconds();
        store.writeManifest(self.arena, self.io, self.root, man) catch |e| {
            diag.set("cannot write manifest: {s}", .{@errorName(e)});
            return error.BuildFailed;
        };
        store.lockTree(self.arena, self.io, self.layer) catch {};
        const final = try store.imageDir(self.arena, self.data_dir, self.name);
        Dir.rename(Dir.cwd(), self.root, Dir.cwd(), final, self.io) catch |e| {
            diag.set("cannot move build into {s}: {s}", .{ final, @errorName(e) });
            return error.BuildFailed;
        };
        return man;
    }
};

/// Dirs and /etc files every base image has.
fn skeleton(st: *Stage) !void {
    for ([_][]const u8{ "dev", "proc", "sys", "etc", "root", "run", "home" }) |d| try st.mkdir(d, 0o755);
    try st.mkdir("root", 0o700);
    try st.mkdir("tmp", 0o1777);
    // Mountpoints the runtime fills; world-writable so uid 1000 can use them
    // even when nothing is mounted over them.
    try st.mkdir("workspace", 0o777);
    try st.mkdir("runtime", 0o755);
    try st.mkdir("home/agent", 0o755);
    try st.writeFile("etc/passwd", passwd, 0o644);
    try st.writeFile("etc/group", group, 0o644);
    try st.writeFile("etc/hosts", hosts, 0o644);
    try st.writeFile("etc/resolv.conf", resolv_conf, 0o644);
    try st.writeFile("etc/hostname", "pelican\n", 0o644);
    try st.writeFile("etc/nsswitch.conf", nsswitch, 0o644);
}

/// `pelican image create minimal`: static busybox + applet symlinks.
pub fn createMinimal(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!store.Manifest {
    const info = elf.inspectFile(io, opts.busybox) catch |e| switch (e) {
        error.FileNotFound => {
            diag.set("no busybox at {s}; install a static busybox (Ubuntu: apt install busybox-static)", .{opts.busybox});
            return error.BusyboxMissing;
        },
        else => {
            diag.set("{s} is not a readable ELF binary ({s})", .{ opts.busybox, @errorName(e) });
            return error.BusyboxNotStatic;
        },
    };
    if (!info.static) {
        diag.set("{s} is dynamically linked; the minimal image needs a static busybox (Ubuntu: apt install busybox-static)", .{opts.busybox});
        return error.BusyboxNotStatic;
    }
    const applets = listApplets(arena, io, opts.busybox) catch |e| {
        diag.set("cannot run '{s} --list': {s}", .{ opts.busybox, @errorName(e) });
        return error.BuildFailed;
    };

    var st = try Stage.begin(arena, io, data_dir, name, diag);
    errdefer st.abort();
    buildMinimal(&st, opts.busybox, applets) catch |e| {
        if (diag.len == 0) diag.set("building minimal layer failed: {s}", .{@errorName(e)});
        return error.BuildFailed;
    };
    return st.finish(.{
        .name = name,
        .kind = store.kind_base,
        .layers = try arena.dupe([]const u8, &.{name}),
    }, diag);
}

fn buildMinimal(st: *Stage, busybox: []const u8, applets: []const []const u8) !void {
    try skeleton(st);
    try st.mkdir("bin", 0o755);
    try st.mkdir("usr/bin", 0o755);
    try st.symlink("bin", "sbin");
    try st.symlink("../bin", "usr/sbin");
    const dst = try st.at("bin/busybox");
    try Dir.cwd().copyFile(busybox, Dir.cwd(), dst, st.io, .{ .permissions = .fromMode(0o755) });
    for (applets) |a| {
        if (std.mem.eql(u8, a, "busybox")) continue;
        const p = try std.fmt.allocPrint(st.arena, "bin/{s}", .{a});
        try st.symlink("busybox", p);
    }
    // `#!/usr/bin/env` scripts.
    try st.symlink("/bin/busybox", "usr/bin/env");
}

/// Applet names from `busybox --list`, validated as plain file names.
pub fn listApplets(arena: std.mem.Allocator, io: Io, busybox: []const u8) ![]const []const u8 {
    const r = try std.process.run(arena, io, .{ .argv = &.{ busybox, "--list" }, .stdout_limit = .limited(1 << 20) });
    switch (r.term) {
        .exited => |c| if (c != 0) return error.BusyboxListFailed,
        else => return error.BusyboxListFailed,
    }
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, r.stdout, " \t\r\n");
    while (it.next()) |a| {
        if (a.len == 0 or a.len > 64 or std.mem.indexOfScalar(u8, a, '/') != null or a[0] == '.') continue;
        try out.append(arena, a);
    }
    if (out.items.len == 0) return error.BusyboxListFailed;
    return out.items;
}

/// `pelican image create host`: zero-copy rootfs. The layer holds only the
/// skeleton plus mountpoints; host dirs are bound read-only at launch.
pub fn createHost(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!store.Manifest {
    var st = try Stage.begin(arena, io, data_dir, name, diag);
    errdefer st.abort();
    var binds: std.ArrayList(store.Bind) = .empty;
    var paths: std.ArrayList([]const u8) = .empty;
    buildHost(&st, opts.host_paths, &binds, &paths) catch |e| {
        if (diag.len == 0) diag.set("building host layer failed: {s}", .{@errorName(e)});
        return error.BuildFailed;
    };
    if (binds.items.len == 0) {
        diag.set("none of the host paths exist as directories; cannot build a host image", .{});
        return error.BuildFailed;
    }
    return st.finish(.{
        .name = name,
        .kind = store.kind_host_bind,
        .layers = try arena.dupe([]const u8, &.{name}),
        .paths = paths.items,
        .binds = binds.items,
    }, diag);
}

fn buildHost(st: *Stage, host_paths: []const []const u8, binds: *std.ArrayList(store.Bind), paths: *std.ArrayList([]const u8)) !void {
    try skeleton(st);
    for (host_paths) |p| {
        const kind = lkind(st.io, p) orelse continue;
        try paths.append(st.arena, p);
        switch (kind) {
            // Ubuntu merged-usr: /bin -> usr/bin. Same link in the layer, no bind.
            .sym_link => {
                var buf: [4096]u8 = undefined;
                const n = try Dir.cwd().readLink(st.io, p, &buf);
                try st.symlink(try st.arena.dupe(u8, buf[0..n]), p);
            },
            .directory => {
                try st.mkdir(p, 0o755);
                try binds.append(st.arena, .{ .src = p, .dst = p });
            },
            else => {},
        }
    }
}

fn lkind(io: Io, p: []const u8) ?std.Io.File.Kind {
    const s = Dir.cwd().statFile(io, p, .{ .follow_symlinks = false }) catch return null;
    return s.kind;
}

/// `pelican image extend <base> --with <spec>...`: a new layer named `name`.
pub fn extend(arena: std.mem.Allocator, io: Io, data_dir: []const u8, base: []const u8, name: []const u8, withs: []const []const u8, opts: Options, diag: *Diag) Error!store.Manifest {
    const bm = store.readManifest(arena, io, data_dir, base) catch |e| switch (e) {
        error.NotFound, error.InvalidName => {
            diag.set("base image '{s}' not found (pelican image list)", .{base});
            return error.NotFound;
        },
        error.OutOfMemory => return error.OutOfMemory,
        error.BadManifest => {
            diag.set("base image '{s}' has a corrupt manifest", .{base});
            return error.BuildFailed;
        },
    };
    if (withs.len == 0) {
        diag.set("extend needs at least one --with (dir:/path, host:<binary>, node, python, zig)", .{});
        return error.BadSpec;
    }
    var lowers: std.ArrayList([]const u8) = .empty;
    for (bm.layers) |l| try lowers.append(arena, try store.layerDir(arena, data_dir, l));

    var st = try Stage.begin(arena, io, data_dir, name, diag);
    errdefer st.abort();
    var x: Ext = .{ .st = &st, .lowers = lowers.items, .opts = opts, .diag = diag, .binds = .empty };
    for (bm.binds) |b| try x.binds.append(arena, b);
    const inherited = x.binds.items.len;
    for (withs) |w| x.apply(w) catch |e| {
        if (diag.len == 0) diag.set("--with {s}: {s}", .{ w, @errorName(e) });
        return switch (e) {
            error.BadSpec, error.RuntimeMissing, error.BinaryMissing, error.LibMissing, error.OutOfMemory => |ee| ee,
            else => error.BuildFailed,
        };
    };
    // Parents before children among the new binds.
    std.mem.sort(store.Bind, x.binds.items[inherited..], {}, bindLess);
    var layers: std.ArrayList([]const u8) = .empty;
    try layers.appendSlice(arena, bm.layers);
    try layers.append(arena, name);
    return st.finish(.{
        .name = name,
        .kind = store.kind_layer,
        .parent = base,
        .layers = layers.items,
        .paths = bm.paths,
        .binds = x.binds.items,
        .with = withs,
    }, diag);
}

fn bindLess(_: void, a: store.Bind, b: store.Bind) bool {
    return std.mem.count(u8, a.dst, "/") < std.mem.count(u8, b.dst, "/");
}

const Ext = struct {
    st: *Stage,
    lowers: []const []const u8,
    opts: Options,
    diag: *Diag,
    binds: std.ArrayList(store.Bind),

    fn apply(self: *Ext, w: []const u8) !void {
        if (std.mem.startsWith(u8, w, "dir:")) return self.copyDir(w[4..]);
        if (std.mem.startsWith(u8, w, "host:")) return self.copyBinary(w[5..]);
        if (std.mem.eql(u8, w, "node")) return self.runtime("node", &.{"node"}, &.{ "npm", "npx" });
        if (std.mem.eql(u8, w, "python")) return self.runtime("python", &.{ "python3", "python" }, &.{"pip3"});
        if (std.mem.eql(u8, w, "zig")) return self.runtime("zig", &.{"zig"}, &.{});
        self.diag.set("unknown --with '{s}': use dir:/abs/path, host:<binary>, node, python or zig", .{w});
        return error.BadSpec;
    }

    /// `dir:/path`: copy a host dir into the layer at the same path.
    fn copyDir(self: *Ext, p: []const u8) !void {
        const io = self.st.io;
        if (!std.fs.path.isAbsolute(p)) {
            self.diag.set("dir:{s}: path must be absolute", .{p});
            return error.BadSpec;
        }
        const real = Dir.cwd().realPathFileAlloc(io, p, self.st.arena) catch {
            self.diag.set("dir:{s}: no such directory on the host", .{p});
            return error.BadSpec;
        };
        if (lkind(io, real) != .directory) {
            self.diag.set("dir:{s}: not a directory", .{p});
            return error.BadSpec;
        }
        if (std.mem.eql(u8, real, "/")) {
            self.diag.set("dir:/ would copy the whole host; pick a subdirectory", .{});
            return error.BadSpec;
        }
        try self.mirrorLinks(p);
        try copyTree(self.st.arena, io, real, try self.st.at(real));
    }

    /// `host:<binary>`: copy a binary plus its ldd-resolved libraries.
    fn copyBinary(self: *Ext, b: []const u8) !void {
        const found = self.which(b) orelse {
            self.diag.set("host:{s}: binary not found in PATH ({s})", .{ b, self.opts.path_env });
            return error.BinaryMissing;
        };
        try self.copyFileAt(found);
        for (try self.libsOf(found)) |lib| try self.copyFileAt(lib);
    }

    /// Named runtime: zero-copy read-only binds of the host binary, its libs
    /// and support dirs. Nothing is downloaded.
    fn runtime(self: *Ext, rt: []const u8, names: []const []const u8, links: []const []const u8) !void {
        const io = self.st.io;
        const arena = self.st.arena;
        var found: ?[]const u8 = null;
        for (names) |n| if (self.which(n)) |f| {
            found = f;
            break;
        };
        const bin = found orelse {
            self.diag.set("runtime '{s}' not found on the host (looked for {s} in PATH). " ++
                "Install it on the host, or add files yourself with --with host:<binary> or --with dir:/path. " ++
                "Pelican v0.1 does not download runtimes.", .{ rt, names[0] });
            return error.RuntimeMissing;
        };
        const real = try Dir.cwd().realPathFileAlloc(io, bin, arena);
        if (std.mem.eql(u8, rt, "zig")) {
            // Zig needs its lib/ next to the binary: bind the install dir.
            const dir = std.fs.path.dirname(real) orelse "/";
            try self.bindDir(dir);
            if (!std.mem.eql(u8, bin, real)) try self.st.symlink(real, bin);
            return;
        }
        try self.bindFile(real, real);
        if (!std.mem.eql(u8, bin, real)) try self.bindFile(real, bin);
        for (try self.libsOf(real)) |lib| {
            const dir = std.fs.path.dirname(lib) orelse continue;
            try self.mirrorLinks(lib);
            try self.bindDir(try Dir.cwd().realPathFileAlloc(io, dir, arena));
        }
        if (std.mem.eql(u8, rt, "python")) {
            // Stdlib: /usr/lib/python3.12 for /usr/bin/python3.12.
            const base = std.fs.path.basename(real);
            const lib = try std.fmt.allocPrint(arena, "/usr/lib/{s}", .{base});
            if (lkind(io, lib) == .directory) try self.bindDir(lib);
            if (lkind(io, "/usr/lib/python3") == .directory) try self.bindDir("/usr/lib/python3");
        }
        if (std.mem.eql(u8, rt, "node")) {
            if (lkind(io, "/usr/lib/node_modules") == .directory) try self.bindDir("/usr/lib/node_modules");
            if (lkind(io, "/usr/share/nodejs") == .directory) try self.bindDir("/usr/share/nodejs");
        }
        // npm, npx, pip3: copy the host symlink if it is one (cheap).
        const bindir = std.fs.path.dirname(bin) orelse "/usr/bin";
        for (links) |l| {
            const p = try std.fs.path.join(arena, &.{ bindir, l });
            if (lkind(io, p) != .sym_link) continue;
            var buf: [4096]u8 = undefined;
            const n = Dir.cwd().readLink(io, p, &buf) catch continue;
            try self.st.symlink(try arena.dupe(u8, buf[0..n]), p);
        }
    }

    fn bindDir(self: *Ext, dir: []const u8) !void {
        for (self.binds.items) |b| {
            if (b.file) continue;
            if (std.mem.eql(u8, b.dst, dir)) return;
            // Already visible through a parent bind of the same host dir.
            if (std.mem.eql(u8, b.src, b.dst) and isUnder(dir, b.dst)) return;
        }
        try self.st.mkdir(dir, 0o755);
        try self.binds.append(self.st.arena, .{ .src = dir, .dst = dir });
    }

    fn bindFile(self: *Ext, src: []const u8, dst: []const u8) !void {
        for (self.binds.items) |b| {
            if (std.mem.eql(u8, b.dst, dst)) return;
            if (!b.file and std.mem.eql(u8, b.src, b.dst) and std.mem.eql(u8, src, dst) and isUnder(dst, b.dst)) return;
        }
        try self.st.writeFile(dst, "", 0o755);
        try self.binds.append(self.st.arena, .{ .src = src, .dst = dst, .file = true });
    }

    /// Copy host file `p` (following symlinks) into the layer under its
    /// dir-resolved path, mirroring symlinked dir components like /lib64.
    fn copyFileAt(self: *Ext, p: []const u8) !void {
        const io = self.st.io;
        const arena = self.st.arena;
        try self.mirrorLinks(p);
        const dir = std.fs.path.dirname(p) orelse "/";
        const rdir = try Dir.cwd().realPathFileAlloc(io, dir, arena);
        const dst = try self.st.at(try std.fs.path.join(arena, &.{ rdir, std.fs.path.basename(p) }));
        if (std.fs.path.dirname(dst)) |d| try Dir.cwd().createDirPath(io, d);
        Dir.cwd().copyFile(p, Dir.cwd(), dst, io, .{ .replace = true }) catch |e| {
            self.diag.set("cannot copy {s}: {s}", .{ p, @errorName(e) });
            return e;
        };
    }

    /// For every symlinked dir component of `p` on the host (e.g. /lib64 ->
    /// usr/lib64), create the same link in the layer, unless the path already
    /// exists in the layer or a lower layer (an upper link would hide it).
    fn mirrorLinks(self: *Ext, p: []const u8) !void {
        const io = self.st.io;
        const arena = self.st.arena;
        var end: usize = 1;
        while (end < p.len) {
            const next = std.mem.indexOfScalarPos(u8, p, end, '/') orelse p.len;
            const prefix = p[0..next];
            end = next + 1;
            if (next == p.len) break; // last component is the file itself
            if (lkind(io, prefix) != .sym_link) continue;
            if (self.existsBelow(prefix)) continue;
            var buf: [4096]u8 = undefined;
            const n = try Dir.cwd().readLink(io, prefix, &buf);
            try self.st.symlink(try arena.dupe(u8, buf[0..n]), prefix);
            // Keep walking the resolved path's own links.
            const real = try Dir.cwd().realPathFileAlloc(io, prefix, arena);
            const rest = p[next..];
            return self.mirrorLinks(try std.mem.concat(arena, u8, &.{ real, rest }));
        }
    }

    fn existsBelow(self: *Ext, p: []const u8) bool {
        const io = self.st.io;
        const rel = std.mem.trimStart(u8, p, "/");
        const mine = std.fs.path.join(self.st.arena, &.{ self.st.layer, rel }) catch return false;
        if (lkind(io, mine) != null) return true;
        for (self.lowers) |l| {
            const q = std.fs.path.join(self.st.arena, &.{ l, rel }) catch continue;
            if (lkind(io, q) != null) return true;
        }
        return false;
    }

    fn which(self: *Ext, b: []const u8) ?[]const u8 {
        const io = self.st.io;
        if (std.mem.indexOfScalar(u8, b, '/') != null) {
            if (!std.fs.path.isAbsolute(b)) return null;
            Dir.cwd().access(io, b, .{ .execute = true }) catch return null;
            return b;
        }
        if (b.len == 0) return null;
        var it = std.mem.tokenizeScalar(u8, self.opts.path_env, ':');
        while (it.next()) |d| {
            if (!std.fs.path.isAbsolute(d)) continue;
            const p = std.fs.path.join(self.st.arena, &.{ d, b }) catch return null;
            const s = Dir.cwd().statFile(io, p, .{}) catch continue;
            if (s.kind != .file) continue;
            Dir.cwd().access(io, p, .{ .execute = true }) catch continue;
            return p;
        }
        return null;
    }

    /// Shared libs and loader of a dynamic ELF via ldd. Static/non-ELF: none.
    fn libsOf(self: *Ext, bin: []const u8) ![]const []const u8 {
        const info = elf.inspectFile(self.st.io, bin) catch return &.{};
        if (info.static) return &.{};
        const r = std.process.run(self.st.arena, self.st.io, .{ .argv = &.{ "ldd", bin }, .stdout_limit = .limited(1 << 20) }) catch |e| {
            self.diag.set("cannot run ldd on {s}: {s}", .{ bin, @errorName(e) });
            return error.LibMissing;
        };
        return parseLdd(self.st.arena, r.stdout) catch |e| switch (e) {
            error.LibMissing => {
                self.diag.set("{s} needs a library the host lacks (ldd says 'not found')", .{bin});
                return e;
            },
            else => return e,
        };
    }
};

fn isUnder(p: []const u8, dir: []const u8) bool {
    if (std.mem.eql(u8, dir, "/")) return true;
    return std.mem.startsWith(u8, p, dir) and p.len > dir.len and p[dir.len] == '/';
}

/// Paths from `ldd` output: `libx.so => /path (0x..)` and `/lib64/ld.so (0x..)`.
pub fn parseLdd(arena: std.mem.Allocator, text: []const u8) error{ LibMissing, OutOfMemory }![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0) continue;
        var path: []const u8 = undefined;
        if (std.mem.indexOf(u8, line, "=>")) |i| {
            const rest = std.mem.trim(u8, line[i + 2 ..], " \t");
            if (std.mem.startsWith(u8, rest, "not found")) return error.LibMissing;
            path = rest[0 .. std.mem.indexOf(u8, rest, " (") orelse rest.len];
        } else if (line[0] == '/') {
            path = line[0 .. std.mem.indexOf(u8, line, " (") orelse line.len];
        } else continue;
        if (path.len == 0 or path[0] != '/') continue; // vdso
        try out.append(arena, path);
    }
    return out.items;
}

/// Recursive copy of a host dir: dirs, regular files (mode kept), symlinks.
/// Devices, sockets and fifos are skipped.
pub fn copyTree(gpa: std.mem.Allocator, io: Io, src: []const u8, dst: []const u8) !void {
    try Dir.cwd().createDirPath(io, dst);
    var sd = try Dir.cwd().openDir(io, src, .{ .iterate = true });
    defer sd.close(io);
    var dd = try Dir.cwd().openDir(io, dst, .{});
    defer dd.close(io);
    var w = try sd.walk(gpa);
    defer w.deinit();
    while (try w.next(io)) |e| switch (e.kind) {
        .directory => {
            try dd.createDirPath(io, e.path);
            const s = e.dir.statFile(io, e.basename, .{ .follow_symlinks = false }) catch continue;
            dd.setFilePermissions(io, e.path, s.permissions, .{}) catch {};
        },
        .file => try e.dir.copyFile(e.basename, dd, e.path, io, .{ .replace = true }),
        .sym_link => {
            var buf: [4096]u8 = undefined;
            const n = try e.dir.readLink(io, e.basename, &buf);
            dd.symLink(io, buf[0..n], e.path, .{}) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
        },
        else => {},
    };
}

test "parseLdd" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const text =
        \\    linux-vdso.so.1 (0x00007ffea9af5000)
        \\    libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x00007113ab750000)
        \\    libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007113ab000000)
        \\    /lib64/ld-linux-x86-64.so.2 (0x00007113ab84b000)
        \\
    ;
    const libs = try parseLdd(a.allocator(), text);
    try std.testing.expectEqual(@as(usize, 3), libs.len);
    try std.testing.expectEqualStrings("/lib/x86_64-linux-gnu/libm.so.6", libs[0]);
    try std.testing.expectEqualStrings("/lib64/ld-linux-x86-64.so.2", libs[2]);
    try std.testing.expectError(error.LibMissing, parseLdd(a.allocator(), "libz.so.1 => not found\n"));
}

test "isUnder" {
    try std.testing.expect(isUnder("/usr/lib/x", "/usr"));
    try std.testing.expect(!isUnder("/usrx", "/usr"));
    try std.testing.expect(!isUnder("/usr", "/usr"));
}
