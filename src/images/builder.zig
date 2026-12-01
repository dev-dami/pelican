//! Building image layers: `minimal` (static busybox), `host` (zero-copy
//! read-only binds of host dirs) and `extend` (a new layer over a base).
//!
//! Safety rules (review c7-fix):
//! - A build holds the store's exclusive lock (`images/.lock`) from start to
//!   publish; stale `.staging-*` dirs are removed when the lock is taken.
//! - Every write into the layer is fd-relative to the layer root, creates
//!   with O_EXCL/mkdirat and never follows a symlink: a link where a dir or
//!   file is expected is a conflict and fails the build.
//! - Host sources are opened first (O_NOFOLLOW, or openat2
//!   RESOLVE_NO_SYMLINKS on a realpath) and classified by fstat on the fd.
//! - Symlinks inside a copied dir are copied as symlinks, never followed.
//!   Absolute targets are kept as inert links: they resolve only inside the
//!   instance's own rootfs, and the builder never dereferences them.
//! - setuid/setgid/sticky bits are dropped from copied files and dirs;
//!   regular files are made read-only.
//! - Shared libraries come from the ELF itself (PT_INTERP + DT_NEEDED,
//!   recursively), resolved only in `lib_dirs`; anything whose realpath is
//!   outside those dirs is refused. No ldd, no PATH lookup for tools. The
//!   loader must match the binary's ELF class/machine. Every file is copied
//!   from the fd that was validated, never reopened by path.
//! - RPATH/RUNPATH: modelled, see `rpathDirs` (entries only inside the
//!   allowed lib dirs; `$ORIGIN` supported; other tokens rejected).
//! - Privileged (euid 0) builds import only from trusted chains: every path
//!   component root-owned and not group/other-writable (sticky ancestors
//!   like /tmp allowed), and refuse hard-linked files (nlink > 1) outside
//!   `system_dirs`. Rootless builds read only what the user can read.
//! - Lower layers are looked up from pinned root fds with RESOLVE_IN_ROOT.
//! - Byte and entry limits (`Options.copy_max_*`) are charged during the
//!   copy; passing one aborts the build.
//! - The build is published with renameat2(RENAME_NOREPLACE) relative to
//!   the pinned images dir fd: a competing image is never replaced.
const std = @import("std");
const Io = std.Io;
const Dir = std.Io.Dir;
const store = @import("store.zig");
const elf = @import("elf.zig");
const fsx = @import("fsx.zig");
const platform = @import("../platform/root.zig");
const Fd = fsx.Fd;

/// Human-readable reason for the last failure, plus one optional warning.
pub const Diag = struct {
    buf: [768]u8 = undefined,
    len: usize = 0,
    wbuf: [256]u8 = undefined,
    wlen: usize = 0,

    pub fn set(self: *Diag, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.buf, fmt, args) catch self.buf[0..];
        self.len = s.len;
    }
    pub fn msg(self: *const Diag) []const u8 {
        return self.buf[0..self.len];
    }
    pub fn warn(self: *Diag, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.wbuf, fmt, args) catch self.wbuf[0..];
        self.wlen = s.len;
    }
    pub fn warning(self: *const Diag) ?[]const u8 {
        return if (self.wlen == 0) null else self.wbuf[0..self.wlen];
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
    /// Optional budget for the whole image store (sum of image disk use).
    /// A build that pushes the total past it succeeds with a warning.
    store_budget_bytes: ?u64 = null,
    /// The minimal image must stay under this (§7: < 5 MiB).
    minimal_max_bytes: u64 = minimal_max_bytes,
    /// Hard caps on what one build may copy (bytes of file data, and
    /// entries created). Enforced during the copy: the build aborts as soon
    /// as it would pass either.
    copy_max_bytes: u64 = 4 << 30,
    copy_max_entries: u64 = 500_000,
    /// How the `agent` image finds git, certs and claude (for the libraries
    /// claude needs). null: `path_env`, privileged when euid 0.
    agents_lookup: ?platform.agents.Lookup = null,
    /// pelican's own config, data and run dirs: a `bind:` source may be
    /// none of them, under none of them, and contain none of them.
    deny_bind_roots: []const []const u8 = &.{},
    /// The `agent` image's copied layer must stay under this.
    agent_max_bytes: u64 = agent_max_bytes,
};

/// Host dirs owned by the system package manager. A privileged build only
/// copies a hard-linked file (nlink > 1) from under one of these.
pub const system_dirs = [_][]const u8{ "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc" };

/// Running as root: imports must come from trusted chains (see fsx.trusted).
fn privileged() bool {
    return std.os.linux.geteuid() == 0;
}

/// Remaining copy allowance for one build.
pub const Limits = struct {
    bytes_left: u64,
    entries_left: u64,

    pub const unlimited: Limits = .{ .bytes_left = std.math.maxInt(u64), .entries_left = std.math.maxInt(u64) };

    fn entry(self: *Limits) !void {
        if (self.entries_left == 0) return error.LimitExceeded;
        self.entries_left -= 1;
    }
};

pub const default_host_paths = [_][]const u8{ "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/alternatives" };

/// The only dirs shared libraries and the loader may come from (searched in
/// this order, like ld.so's defaults). Realpaths are checked for containment.
pub const lib_dirs = [_][]const u8{
    "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
    "/lib64",                "/usr/lib64",
    "/usr/local/lib",        "/lib",
    "/usr/lib",
};

/// Entries a `bind:` source dir may hold (scanned for sockets at build).
pub const bind_scan_max_entries: u64 = 200_000;
/// Entries the publish-time seal scan walks (Manifest.socket_free); a
/// bigger layer is published unsealed.
pub const seal_scan_max_entries: u64 = 1_000_000;

/// The minimal image must stay under this (§7).
pub const minimal_max_bytes: u64 = 5 * 1024 * 1024;

/// Hard cap for the `agent` image's layer (target: < 50 MB; on Ubuntu 24.04
/// it is ~35 MB). Passing it means something unexpected got pulled in.
pub const agent_max_bytes: u64 = 128 * 1024 * 1024;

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


/// Staging area for one build, holding the store lock until `end`.
const Stage = struct {
    arena: std.mem.Allocator,
    io: Io,
    data_dir: []const u8,
    name: []const u8,
    diag: *Diag,
    lock: store.Lock,
    root: []const u8, // images/.staging-<name>-<pid> (messages only)
    layer: []const u8, // root/layer (messages only)
    rfd: Fd, // staging dir, pinned relative to lock.dir
    lfd: Fd, // layer dir, every write is relative to it
    tmp: []const u8, // staging dir name inside lock.dir
    limits: Limits,
    published: bool = false,

    fn begin(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!Stage {
        if (!store.validName(name)) {
            diag.set("invalid image name '{s}': use 1-63 chars of [a-z0-9._-], not starting with '.' or '-'", .{name});
            return error.InvalidName;
        }
        var lock = store.lock(arena, io, data_dir) catch |e| {
            diag.set("cannot lock the image store in {s}: {s}", .{ data_dir, @errorName(e) });
            return error.BuildFailed;
        };
        errdefer lock.release();
        if (lock.warning) |w| diag.warn("{s}", .{w});
        if (store.existsAt(lock.dir, name)) {
            diag.set("image '{s}' already exists (pelican image rm {s} first)", .{ name, name });
            return error.Exists;
        }
        const final = try store.imageDir(arena, data_dir, name);
        if (fsx.lstatAt(lock.dir, name)) |_| {
            diag.set("{s} exists but is not a complete image; remove it by hand", .{final});
            return error.Exists;
        } else |_| {}
        const tmp = try std.fmt.allocPrint(arena, "{s}{s}-{d}", .{ store.staging_prefix, name, std.os.linux.getpid() });
        const root = try std.fs.path.join(arena, &.{ try store.imagesDir(arena, data_dir), tmp });
        const layer = try std.fs.path.join(arena, &.{ root, "layer" });
        var rfd: Fd = -1;
        const lfd = blk: {
            fsx.mkdirAt(lock.dir, tmp, 0o755) catch |e| break :blk e;
            rfd = fsx.openDirAt(lock.dir, tmp) catch |e| break :blk e;
            fsx.mkdirAt(rfd, "layer", 0o755) catch |e| break :blk e;
            break :blk fsx.openDirAt(rfd, "layer");
        } catch |e| {
            diag.set("cannot create {s}: {s}", .{ layer, @errorName(e) });
            if (rfd >= 0) fsx.close(rfd);
            fsx.deleteTreeAt(arena, lock.dir, tmp) catch {};
            return error.BuildFailed;
        };
        return .{ .arena = arena, .io = io, .data_dir = data_dir, .name = name, .diag = diag, .lock = lock, .root = root, .layer = layer, .rfd = rfd, .lfd = lfd, .tmp = tmp, .limits = .{ .bytes_left = opts.copy_max_bytes, .entries_left = opts.copy_max_entries } };
    }

    /// Always called (defer): drops the staging dir unless published, unlocks.
    /// A failed cleanup is reported as a warning (the next lock retries it).
    fn end(self: *Stage) void {
        fsx.close(self.lfd);
        fsx.close(self.rfd);
        if (!self.published) fsx.deleteTreeAt(self.arena, self.lock.dir, self.tmp) catch |e| {
            if (self.diag.wlen == 0) self.diag.warn("cannot remove staging dir {s}: {s}", .{ self.root, @errorName(e) });
        };
        self.lock.release();
    }

    /// Turn a LimitExceeded into a clear message.
    fn limitMsg(self: *Stage, e: anyerror, opts: Options) void {
        if (e == error.LimitExceeded and self.diag.len == 0) self.diag.set("build of '{s}' passed its copy limit ({d} bytes / {d} entries); aborted", .{ self.name, opts.copy_max_bytes, opts.copy_max_entries });
    }

    /// Absolute host-style path inside the staging layer (messages, tests).
    fn at(self: *Stage, p: []const u8) ![]const u8 {
        return std.fs.path.join(self.arena, &.{ self.layer, std.mem.trimStart(u8, p, "/") });
    }

    fn conflict(self: *Stage, p: []const u8, e: anyerror) anyerror {
        switch (e) {
            error.SymlinkInPath, error.NotDir, error.Exists => {
                if (self.diag.len == 0) self.diag.set("layer conflict at {s}: something else is already there ({s}); refusing to follow or replace it", .{ p, @errorName(e) });
                return error.Conflict;
            },
            else => return e,
        }
    }

    /// Open dir `p` (absolute rootfs path) in the layer, creating missing
    /// components with mkdirat. A symlink or file in the way is a conflict.
    fn openDirP(self: *Stage, p: []const u8) !Fd {
        var cur = try fsx.openDirAt(self.lfd, ".");
        errdefer fsx.close(cur);
        var it = std.mem.tokenizeScalar(u8, p, '/');
        while (it.next()) |c| {
            if (!fsx.validComponent(c)) {
                self.diag.set("bad path component in {s}", .{p});
                return error.BadPath;
            }
            if (fsx.mkdirAt(cur, c, 0o755)) |_| try self.limits.entry() else |e| if (e != error.Exists) return e;
            const next = fsx.openDirAt(cur, c) catch |e| return self.conflict(p, e);
            fsx.close(cur);
            cur = next;
        }
        return cur;
    }

    fn parent(self: *Stage, p: []const u8) !struct { fd: Fd, base: []const u8 } {
        const t = std.mem.trimEnd(u8, p, "/");
        const base = std.fs.path.basename(t);
        if (!fsx.validComponent(base)) {
            self.diag.set("bad path {s}", .{p});
            return error.BadPath;
        }
        return .{ .fd = try self.openDirP(std.fs.path.dirname(t) orelse "/"), .base = base };
    }

    fn mkdir(self: *Stage, p: []const u8, mode: u32) !void {
        const fd = try self.openDirP(p);
        defer fsx.close(fd);
        try fsx.fchmod(fd, mode);
    }

    fn writeFile(self: *Stage, p: []const u8, data: []const u8, mode: u32) !void {
        const d = try self.parent(p);
        defer fsx.close(d.fd);
        const f = fsx.createExcl(d.fd, d.base, 0o600) catch |e| return self.conflict(p, e);
        defer fsx.close(f);
        try self.limits.entry();
        try fsx.writeAll(f, data);
        try fsx.fchmod(f, mode & 0o1555);
    }

    fn copyFrom(self: *Stage, src: Fd, p: []const u8, mode: u32) !void {
        const d = try self.parent(p);
        defer fsx.close(d.fd);
        const f = fsx.createExcl(d.fd, d.base, 0o600) catch |e| return self.conflict(p, e);
        defer fsx.close(f);
        try self.limits.entry();
        _ = try fsx.copyFdLimit(src, f, &self.limits.bytes_left);
        try fsx.fchmod(f, mode & 0o555);
    }

    /// Create link `p` -> `target`; an identical existing link is fine.
    fn symlink(self: *Stage, target: []const u8, p: []const u8) !void {
        const d = try self.parent(p);
        defer fsx.close(d.fd);
        try self.limits.entry();
        try linkInto(d.fd, d.base, target, p, self.diag);
    }

    fn finish(self: *Stage, m: store.Manifest, max_bytes: ?u64, budget: ?u64) Error!store.Manifest {
        const diag = self.diag;
        var man = m;
        man.size_bytes = store.treeSizeFd(self.lfd) catch |e| {
            diag.set("cannot measure {s}: {s}", .{ self.layer, @errorName(e) });
            return error.BuildFailed;
        };
        if (max_bytes) |mx| if (man.size_bytes >= mx) {
            diag.set("image '{s}' uses {d} bytes on disk; the limit for this image is {d}", .{ self.name, man.size_bytes, mx });
            return error.BuildFailed;
        };
        if (budget) |b| {
            const total = (store.totalSizeAt(self.arena, self.lock.dir) catch 0) + man.size_bytes;
            if (total > b) diag.warn("image store would use {d} bytes, over the {d}-byte budget", .{ total, b });
        }
        man.created_s = Io.Clock.real.now(self.io).toSeconds();
        // dx-net: scanned once here, never per launch. Sealed (usable with
        // unix_sockets = true) only without host binds and with a clean
        // layer; a launch refuses a manifest without it.
        var seal_budget: u64 = seal_scan_max_entries;
        man.socket_free = man.binds.len == 0 and store.sealScan(self.lfd, &seal_budget);
        store.writeManifestAt(self.arena, self.rfd, man) catch |e| {
            diag.set("cannot write manifest: {s}", .{@errorName(e)});
            return error.BuildFailed;
        };
        store.lockTreeFd(self.lfd) catch |e| {
            diag.set("cannot make {s} read-only: {s}", .{ self.layer, @errorName(e) });
            return error.BuildFailed;
        };
        // Still under the lock: the base must not have vanished.
        if (man.parent) |p| if (!store.existsAt(self.lock.dir, p)) {
            diag.set("base image '{s}' was removed during the build", .{p});
            return error.NotFound;
        };
        const final = try store.imageDir(self.arena, self.data_dir, self.name);
        fsx.renameNoReplaceAt(self.lock.dir, self.tmp, self.lock.dir, self.name) catch |e| switch (e) {
            error.Exists => {
                diag.set("image '{s}' was published by someone else meanwhile; kept theirs", .{self.name});
                return error.Exists;
            },
            else => {
                diag.set("cannot move build into {s}: {s}", .{ final, @errorName(e) });
                return error.BuildFailed;
            },
        };
        self.published = true;
        return man;
    }
};

fn linkInto(dir: Fd, base: []const u8, target: []const u8, p: []const u8, diag: ?*Diag) !void {
    fsx.symlinkAt(target, dir, base) catch |e| switch (e) {
        error.Exists => {
            var buf: [4096]u8 = undefined;
            const cur = fsx.readlinkAt(dir, base, &buf) catch "";
            if (std.mem.eql(u8, cur, target)) return;
            if (diag) |d| if (d.len == 0) d.set("layer conflict at {s}: something else is already there", .{p});
            return error.Conflict;
        },
        else => return e,
    };
}

pub const CopyOpts = struct {
    /// Replace existing non-directory entries in the destination (unlinkat,
    /// never followed). Used to merge layers in tests; builds use false.
    overwrite: bool = false,
    max_depth: u32 = 256,
    /// Byte/entry allowance, charged during the copy (null: unlimited).
    limits: ?*Limits = null,
    /// Refuse regular files with nlink > 1 (privileged import from outside
    /// the system dirs: a hard link could expose a file the caller cannot
    /// read, e.g. one planted to point at /etc/shadow).
    refuse_hardlinks: bool = false,
    /// Privileged import: every descendant must pass fsx.trustedStrict
    /// (root-owned, not group/other-writable, no sticky exception). The
    /// import root's own chain is checked by openTrusted before the copy.
    require_trusted: bool = false,
};

/// Copy the tree under open dir `src` into open dir `dst`. Entries are
/// opened O_PATH|O_NOFOLLOW and classified by fstat; dirs and files are
/// re-opened O_NOFOLLOW and must be the same inode. Symlinks are copied as
/// links. Devices, sockets and fifos are skipped. Conflicts fail.
fn copyTreeFd(arena: std.mem.Allocator, src: Fd, dst: Fd, path: []const u8, depth: u32, opts: CopyOpts, diag: ?*Diag) anyerror!void {
    if (depth > opts.max_depth) return error.TooDeep;
    var unl = Limits.unlimited;
    const lim = opts.limits orelse &unl;
    // Stream the dir: every entry read is charged to the entry budget
    // before anything is allocated for it (skipped ones too), so a huge
    // flat dir hits the limit instead of exhausting memory first.
    var it = fsx.DirIter.init(src);
    while (try it.next()) |name| {
        lim.entry() catch |e| {
            if (diag) |d| if (d.len == 0) d.set("copy limit reached under {s}: more than the allowed number of entries", .{path});
            return e;
        };
        if (!fsx.validComponent(name)) continue;
        const sub = try std.fs.path.join(arena, &.{ path, name });
        const pfd = fsx.openPathAt(src, name) catch |e| switch (e) {
            error.NotFound => continue, // vanished
            else => return e,
        };
        defer fsx.close(pfd);
        const st = try fsx.fstat(pfd);
        // Trust first: a foreign-owned fifo/socket/device in a privileged
        // import marks the tree as untrusted even though it is not copied.
        if (opts.require_trusted and !fsx.trustedStrict(st)) {
            if (diag) |d| if (d.len == 0) d.set("{s} is not root-owned or is group/other-writable; a privileged build only imports trusted trees (uid {d}, mode {o})", .{ sub, st.uid, st.mode & 0o7777 });
            return error.Untrusted;
        }
        if (!(st.isLink() or st.isDir() or st.isReg())) continue; // devices, fifos, sockets
        if (opts.overwrite and !st.isDir()) fsx.unlinkAt(dst, name, false) catch {};
        if (st.isLink()) {
            var buf: [4096]u8 = undefined;
            const target = try fsx.readlinkAt(pfd, "", &buf);
            try linkInto(dst, name, target, sub, diag);
        } else if (st.isDir()) {
            const sfd = try fsx.openDirAt(src, name);
            defer fsx.close(sfd);
            if (!st.same(try fsx.fstat(sfd))) return error.SourceChanged;
            fsx.mkdirAt(dst, name, 0o700) catch |e| if (e != error.Exists) return e;
            const dfd = fsx.openDirAt(dst, name) catch |e| {
                if (diag) |d| if (d.len == 0) d.set("layer conflict at {s}: not a directory ({s})", .{ sub, @errorName(e) });
                return error.Conflict;
            };
            defer fsx.close(dfd);
            try copyTreeFd(arena, sfd, dfd, sub, depth + 1, opts, diag);
            try fsx.fchmod(dfd, st.mode & 0o777); // no setuid/setgid/sticky
        } else if (st.isReg()) {
            const sfd = try fsx.openFileAt(src, name);
            defer fsx.close(sfd);
            const fst = try fsx.fstat(sfd);
            if (!st.same(fst)) return error.SourceChanged;
            if (opts.refuse_hardlinks and fst.nlink > 1) {
                if (diag) |d| if (d.len == 0) d.set("{s} has {d} hard links; a privileged build does not import hard-linked files from outside the system dirs", .{ sub, fst.nlink });
                return error.Untrusted;
            }
            const out = fsx.createExcl(dst, name, 0o600) catch |e| {
                if (diag) |d| if (d.len == 0) d.set("layer conflict at {s}: already exists ({s})", .{ sub, @errorName(e) });
                return error.Conflict;
            };
            defer fsx.close(out);
            _ = fsx.copyFdLimit(sfd, out, &lim.bytes_left) catch |e| {
                if (e == error.LimitExceeded) if (diag) |d| if (d.len == 0) d.set("copy limit reached at {s}: more than the allowed bytes", .{sub});
                return e;
            };
            try fsx.fchmod(out, st.mode & 0o777); // no setuid/setgid/sticky
        }
    }
}

/// Copy host dir `src` to `dst` (created if missing). Both paths are
/// realpath'd and opened with no symlink in any component.
pub fn copyTree(arena: std.mem.Allocator, io: Io, src: []const u8, dst: []const u8, opts: CopyOpts) !void {
    try Dir.cwd().createDirPath(io, dst);
    const sfd = try fsx.openNoLinks(try Dir.cwd().realPathFileAlloc(io, src, arena), true);
    defer fsx.close(sfd);
    const dfd = try fsx.openNoLinks(try Dir.cwd().realPathFileAlloc(io, dst, arena), true);
    defer fsx.close(dfd);
    try copyTreeFd(arena, sfd, dfd, "/", 0, opts, null);
}

/// Dirs and /etc files every base image has.
fn skeleton(st: *Stage) !void {
    return skeletonWith(st, passwd);
}

fn skeletonWith(st: *Stage, passwd_text: []const u8) !void {
    for ([_][]const u8{ "dev", "proc", "sys", "etc", "run", "home" }) |d| try st.mkdir(d, 0o755);
    try st.mkdir("root", 0o700);
    try st.mkdir("tmp", 0o1777);
    // Mountpoints the runtime fills; world-writable so uid 1000 can use them
    // even when nothing is mounted over them.
    try st.mkdir("workspace", 0o777);
    try st.mkdir("runtime", 0o755);
    try st.mkdir("home/agent", 0o755);
    try st.writeFile("etc/passwd", passwd_text, 0o644);
    try st.writeFile("etc/group", group, 0o644);
    try st.writeFile("etc/hosts", hosts, 0o644);
    try st.writeFile("etc/resolv.conf", resolv_conf, 0o644);
    try st.writeFile("etc/hostname", "pelican\n", 0o644);
    try st.writeFile("etc/nsswitch.conf", nsswitch, 0o644);
}

/// An open, fstat-verified regular host file.
const HostFile = struct {
    fd: Fd,
    st: fsx.Stat,
    real: []const u8,
};

/// realpath `p`, open it walking from "/" with no symlink in any component
/// (as root: every component root-owned and not group/other-writable),
/// require a regular file. As root a hard-linked file outside the system
/// dirs is refused. Content is only ever read from the returned fd.
fn openHostFile(arena: std.mem.Allocator, io: Io, p: []const u8) !HostFile {
    const real = try Dir.cwd().realPathFileAlloc(io, p, arena);
    const priv = privileged();
    var sticky = false;
    const fd = fsx.openTrustedEx(real, .file, priv, &sticky) catch |e| switch (e) {
        error.BadPath => return error.NotAFile,
        else => return e,
    };
    errdefer fsx.close(fd);
    const st = try fsx.fstat(fd);
    if (!st.isReg()) return error.NotAFile;
    if (priv and st.nlink > 1 and !hardlinkExempt(real, sticky)) return error.HardLinked;
    return .{ .fd = fd, .st = st, .real = real };
}

/// Hard-link exemption list; a test hook may swap it (fault injection).
pub var hardlink_dirs: []const []const u8 = &system_dirs;

/// A privileged build may copy a hard-linked file only from a strictly
/// trusted subtree: under a system dir, reached through a chain with no
/// sticky/writable component (a sticky dir lets any user plant a hard
/// link to a root file there), and with every descendant strictly
/// trusted (`CopyOpts.require_trusted`, enforced by the copy itself).
fn hardlinkExempt(real: []const u8, sticky_in_chain: bool) bool {
    return !sticky_in_chain and underAny(real, hardlink_dirs);
}

fn hostFileMsg(e: anyerror) []const u8 {
    return switch (e) {
        error.Untrusted => "a path component is not root-owned or is group/other-writable; a privileged build only imports from trusted paths",
        error.HardLinked => "it has more than one hard link and lies outside the system dirs; a privileged build refuses it",
        error.SymlinkInPath => "a path component changed into a symlink",
        else => @errorName(e),
    };
}

/// A validated static busybox and its applet list.
const Busybox = struct { hf: HostFile, applets: []const []const u8 };

/// Open `opts.busybox`, require a static ELF, list its applets. The caller
/// closes `hf.fd`.
fn openBusybox(arena: std.mem.Allocator, io: Io, opts: Options, diag: *Diag) Error!Busybox {
    const bb = openHostFile(arena, io, opts.busybox) catch |e| switch (e) {
        error.FileNotFound => {
            diag.set("no busybox at {s}; install a static busybox (Ubuntu: apt install busybox-static)", .{opts.busybox});
            return error.BusyboxMissing;
        },
        else => {
            diag.set("{s} is not a readable regular file ({s})", .{ opts.busybox, hostFileMsg(e) });
            return error.BusyboxNotStatic;
        },
    };
    errdefer fsx.close(bb.fd);
    var hb: [64 * 1024]u8 = undefined;
    const hn = (fsx.FdSource{ .fd = bb.fd }).readAt(&hb, 0) catch 0;
    const info = elf.parse(hb[0..hn]) catch |e| {
        diag.set("{s} is not an ELF binary ({s})", .{ opts.busybox, @errorName(e) });
        return error.BusyboxNotStatic;
    };
    if (!info.static) {
        diag.set("{s} is dynamically linked; the minimal image needs a static busybox (Ubuntu: apt install busybox-static)", .{opts.busybox});
        return error.BusyboxNotStatic;
    }
    const applets = listApplets(arena, io, bb.real) catch |e| {
        diag.set("cannot run '{s} --list': {s}", .{ opts.busybox, @errorName(e) });
        return error.BuildFailed;
    };

    return .{ .hf = bb, .applets = applets };
}

/// `pelican image create minimal`: static busybox + applet symlinks.
pub fn createMinimal(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!store.Manifest {
    const b = try openBusybox(arena, io, opts, diag);
    const bb = b.hf;
    const applets = b.applets;
    defer fsx.close(bb.fd);
    var st = try Stage.begin(arena, io, data_dir, name, opts, diag);
    defer st.end();
    buildMinimal(&st, bb, applets) catch |e| {
        st.limitMsg(e, opts);
        if (diag.len == 0) diag.set("building minimal layer failed: {s}", .{@errorName(e)});
        return error.BuildFailed;
    };
    return st.finish(.{
        .name = name,
        .kind = store.kind_base,
        .layers = try arena.dupe([]const u8, &.{name}),
    }, opts.minimal_max_bytes, opts.store_budget_bytes);
}

fn buildMinimal(st: *Stage, bb: HostFile, applets: []const []const u8) !void {
    return buildMinimalWith(st, bb, applets, passwd);
}

fn buildMinimalWith(st: *Stage, bb: HostFile, applets: []const []const u8, passwd_text: []const u8) !void {
    try skeletonWith(st, passwd_text);
    try st.mkdir("bin", 0o755);
    try st.mkdir("usr/bin", 0o755);
    try st.symlink("bin", "sbin");
    try st.symlink("../bin", "usr/sbin");
    try st.copyFrom(bb.fd, "bin/busybox", 0o755);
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
        if (!fsx.validComponent(a) or a.len > 64 or a[0] == '.') continue;
        try out.append(arena, a);
    }
    if (out.items.len == 0) return error.BusyboxListFailed;
    return out.items;
}

// ---------------------------------------------------------------- agent

/// The agent image's users. Instances run as uid 0 inside their user
/// namespace with HOME=/workspace, so root's home is the workspace.
const agent_passwd =
    \\root:x:0:0:pelican agent:/workspace:/bin/sh
    \\agent:x:1000:1000:agent:/home/agent:/bin/sh
    \\nobody:x:65534:65534:nobody:/nonexistent:/bin/false
    \\
;

/// System git config: an identity (git refuses to commit without one when
/// the hostname has no domain), repos in the workspace accepted whoever
/// owns them (the workspace may belong to another uid than the instance's;
/// only /workspace, its children and the agent home, never `*`), and the CA
/// bundle the image ships.
const agent_gitconfig =
    \\[user]
    \\    name = Pelican Agent
    \\    email = agent@pelican.invalid
    \\[safe]
    \\    directory = /workspace
    \\    directory = /workspace/*
    \\    directory = /home/agent
    \\[init]
    \\    defaultBranch = main
    \\[http]
    \\    sslCAInfo = /etc/ssl/certs/ca-certificates.crt
    \\
;

/// Locale-free UTF-8 defaults and the CA bundle for tools that read env.
/// Shells read /etc/profile; turns may also pass these as env.
pub const agent_env = [_][]const u8{
    "LANG=C.UTF-8",
    "LC_ALL=C.UTF-8",
    "SHELL=/bin/bash",
    "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
    "GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt",
    "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt",
};

/// glibc libraries the agent CLIs' loader expects, copied when the host has
/// them even if no copied tool needs them (claude, a Bun build, needs libm,
/// libdl, librt and libpthread; a later release may be installed after the
/// image was built).
const agent_compat_libs = [_][]const u8{ "libm.so.6", "libdl.so.2", "librt.so.1", "libpthread.so.0", "libgcc_s.so.1", "libstdc++.so.6" };

/// What `createAgent` found on the host (for messages and tests).
pub const AgentReport = struct {
    host: platform.agents.Host = .{},
    /// Optional parts that were not copied, comma separated (warning).
    skipped: []const u8 = "",
};

/// `pelican image create agent`: a small copied userland for agent turns.
/// busybox (static) + git (+ git-remote-http for https remotes) + ssh + rg
/// when present, each with its ELF dependency closure, the CA bundle, the
/// C.UTF-8 locale, a passwd/group with the instance user, /etc/gitconfig
/// and /etc/profile. claude and codex are NOT copied: turns bind them
/// read-only under /opt/pelican/agents/<kind> (dirs made here); the glibc
/// loader and libs claude needs are copied so a bound claude runs. Codex is
/// a static musl binary and needs nothing.
pub fn createAgent(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!store.Manifest {
    var rep: AgentReport = .{};
    return createAgentReport(arena, io, data_dir, name, opts, diag, &rep);
}

pub fn createAgentReport(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag, rep: *AgentReport) Error!store.Manifest {
    const lookup = opts.agents_lookup orelse platform.agents.Lookup{ .path_env = opts.path_env, .privileged = privileged() };
    const host = try platform.agents.find(arena, io, lookup);
    rep.host = host;
    const git = host.git orelse {
        diag.set("the agent image needs git on the host and none is in PATH ({s}); install it (Ubuntu: apt install git)", .{opts.path_env});
        return error.BinaryMissing;
    };
    const bash = host.bash orelse {
        diag.set("the agent image needs bash on the host (claude runs its Bash tool through it) and none is in PATH ({s}); install it (Ubuntu: apt install bash)", .{opts.path_env});
        return error.BinaryMissing;
    };
    const certs = host.certs orelse {
        diag.set("the agent image needs a CA bundle and none was found (/etc/ssl/certs/ca-certificates.crt, ...); install it (Ubuntu: apt install ca-certificates)", .{});
        return error.BinaryMissing;
    };
    const b = try openBusybox(arena, io, opts, diag);
    defer fsx.close(b.hf.fd);
    const cf = openHostFile(arena, io, certs.real) catch |e| {
        diag.set("cannot open the CA bundle {s}: {s}", .{ certs.real, hostFileMsg(e) });
        return error.BuildFailed;
    };
    defer fsx.close(cf.fd);
    // Only a PEM bundle of certificates from the system cert dirs: never
    // copy an arbitrary (or secret) host file into a shared layer.
    if (!platform.agents.certPathAllowed(cf.real)) {
        diag.set("CA bundle {s} is outside /etc/ssl, /usr/share/ca-certificates and /etc/pki; refusing to copy it", .{cf.real});
        return error.BuildFailed;
    }
    const cert_max = 4 * 1024 * 1024;
    if (cf.st.size > cert_max) {
        diag.set("CA bundle {s} is larger than {d} bytes; refusing it", .{ cf.real, cert_max });
        return error.BuildFailed;
    }
    const cert_buf = try arena.alloc(u8, @intCast(cf.st.size));
    const cn = (fsx.FdSource{ .fd = cf.fd }).readAt(cert_buf, 0) catch 0;
    const cert_data = cert_buf[0..cn];
    platform.agents.checkCertPem(cert_data) catch {
        diag.set("CA bundle {s} is not a PEM file of certificates (needs -----BEGIN CERTIFICATE-----, no PRIVATE KEY); refusing it", .{cf.real});
        return error.BuildFailed;
    };

    var st = try Stage.begin(arena, io, data_dir, name, opts, diag);
    defer st.end();
    // The size cap is enforced while copying, not only at publication.
    st.limits.bytes_left = @min(st.limits.bytes_left, opts.agent_max_bytes);
    var x: Ext = .{ .st = &st, .lowers = &.{}, .opts = opts, .diag = diag, .binds = .empty, .copied = .empty };
    var skipped: std.ArrayList(u8) = .empty;
    buildAgent(&x, b, cert_data, git, bash, host, &skipped) catch |e| {
        if (e == error.LimitExceeded and diag.len == 0) diag.set("agent image passed its size cap of {d} bytes during the copy; aborted, nothing published", .{opts.agent_max_bytes});
        st.limitMsg(e, opts);
        if (diag.len == 0) diag.set("building agent layer failed: {s}", .{@errorName(e)});
        return switch (e) {
            error.BinaryMissing, error.LibMissing, error.OutOfMemory => |ee| ee,
            else => error.BuildFailed,
        };
    };
    rep.skipped = skipped.items;
    if (skipped.items.len > 0 and diag.wlen == 0) diag.warn("agent image built without: {s}", .{skipped.items});
    return st.finish(.{
        .name = name,
        .kind = store.kind_base,
        .layers = try arena.dupe([]const u8, &.{name}),
    }, opts.agent_max_bytes, opts.store_budget_bytes);
}

fn buildAgent(x: *Ext, b: Busybox, cert_data: []const u8, git: platform.agents.Tool, bash: platform.agents.Tool, host: platform.agents.Host, skipped: *std.ArrayList(u8)) !void {
    const st = x.st;
    const a = st.arena;
    try buildMinimalWith(st, b.hf, b.applets, agent_passwd);
    try st.writeFile("etc/gitconfig", agent_gitconfig, 0o644);
    var prof: std.ArrayList(u8) = .empty;
    try prof.appendSlice(a, "# pelican agent image defaults\n");
    for (agent_env) |e| try prof.print(a, "export {s}\n", .{e});
    try prof.appendSlice(a, "export PATH=/usr/local/bin:/usr/bin:/bin\n");
    try st.writeFile("etc/profile", prof.items, 0o644);
    var envf: std.ArrayList(u8) = .empty;
    for (agent_env) |e| try envf.print(a, "{s}\n", .{e});
    try st.writeFile("etc/environment", envf.items, 0o644);
    try st.mkdir("etc/ssl", 0o755);
    try st.mkdir("etc/ssl/certs", 0o755);
    try st.writeFile("etc/ssl/certs/ca-certificates.crt", cert_data, 0o444);
    try st.mkdir("opt", 0o755);
    try st.mkdir("opt/pelican", 0o755);
    try st.mkdir("opt/pelican/agents", 0o755);
    try st.mkdir("opt/pelican/agents/claude", 0o755);
    try st.mkdir("opt/pelican/agents/codex", 0o755);
    try st.mkdir("usr/local/bin", 0o755);

    try x.copyBinary(git.real);
    // bash at its realpath (with its libraries), reachable as /bin/bash
    // and /usr/bin/bash: claude looks for bash/zsh via $SHELL and in /bin,
    // /usr/bin and PATH; busybox has no bash applet.
    try x.copyBinary(bash.real);
    for ([_][]const u8{ "/bin/bash", "/usr/bin/bash" }) |l| {
        if (std.mem.eql(u8, l, bash.real)) continue;
        try st.symlink(bash.real, l[1..]);
    }
    if (host.git_remote_http) |rh| {
        try x.copyBinary(rh.real);
        const dir = std.fs.path.dirname(rh.real) orelse "/";
        try st.symlink("git-remote-http", try std.fs.path.join(a, &.{ dir, "git-remote-https" }));
        // `git <cmd>` re-executes git from its exec path.
        try st.symlink(git.real, try std.fs.path.join(a, &.{ dir, "git" }));
    } else try appendSkip(a, skipped, "git-remote-http (https remotes)");
    for ([_]struct { t: ?platform.agents.Tool, n: []const u8 }{ .{ .t = host.ssh, .n = "ssh" }, .{ .t = host.rg, .n = "rg" } }) |o| {
        const t = o.t orelse {
            try appendSkip(a, skipped, o.n);
            continue;
        };
        // Optional: a tool that cannot be imported is skipped, not fatal.
        const saved = x.diag.*;
        x.copyBinary(t.real) catch |e| switch (e) {
            error.OutOfMemory, error.LimitExceeded => return e,
            else => {
                x.diag.* = saved;
                try appendSkip(a, skipped, o.n);
            },
        };
    }
    // C.UTF-8 locale data (glibc 2.35+ ships it as a dir, ~360 KB) and
    // git's init templates (else every `git init` warns).
    for ([_][]const u8{ "/usr/lib/locale/C.utf8", "/usr/lib/locale/C.UTF-8", "/usr/share/git-core/templates" }) |l| {
        if (lkind(st.io, l) != .directory) continue;
        const saved = x.diag.*;
        x.copyDir(l) catch |e| switch (e) {
            error.OutOfMemory, error.LimitExceeded => return e,
            else => x.diag.* = saved,
        };
    }
    // Loader + libs for claude (its own closure when it is installed, plus
    // the glibc compat set either way).
    try x.copyNamedLibs(git.real, &agent_compat_libs);
    if (host.claude) |c| {
        const saved = x.diag.*;
        x.copyLibsOf(c.real) catch |e| switch (e) {
            error.OutOfMemory, error.LimitExceeded => return e,
            else => {
                x.diag.* = saved;
                try appendSkip(a, skipped, "claude's libraries (not readable here)");
            },
        };
    }
}

fn appendSkip(a: std.mem.Allocator, l: *std.ArrayList(u8), what: []const u8) !void {
    if (l.items.len > 0) try l.appendSlice(a, ", ");
    try l.appendSlice(a, what);
}

/// `pelican image create host`: zero-copy rootfs. The layer holds only the
/// skeleton plus mountpoints; host dirs are bound read-only at launch.
pub fn createHost(arena: std.mem.Allocator, io: Io, data_dir: []const u8, name: []const u8, opts: Options, diag: *Diag) Error!store.Manifest {
    var st = try Stage.begin(arena, io, data_dir, name, opts, diag);
    defer st.end();
    var binds: std.ArrayList(store.Bind) = .empty;
    var paths: std.ArrayList([]const u8) = .empty;
    buildHost(&st, opts.host_paths, &binds, &paths) catch |e| {
        st.limitMsg(e, opts);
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
    }, null, opts.store_budget_bytes);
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
    if (withs.len == 0) {
        diag.set("extend needs at least one --with (dir:/path, host:<binary>, node, python, zig)", .{});
        return error.BadSpec;
    }
    var st = try Stage.begin(arena, io, data_dir, name, opts, diag);
    defer st.end();
    // Read the base under the lock: it cannot be removed while we build.
    const bm = store.readManifestAt(arena, st.lock.dir, base) catch |e| switch (e) {
        error.NotFound, error.InvalidName => {
            diag.set("base image '{s}' not found (pelican image list)", .{base});
            return error.NotFound;
        },
        error.OutOfMemory => return error.OutOfMemory,
        error.BadManifest, error.UntrustedStore => {
            diag.set("base image '{s}' has a corrupt manifest", .{base});
            return error.BuildFailed;
        },
        error.UntrustedImage => {
            diag.set("base image '{s}' is not owned by the store's owner or is group/other-writable; refusing to build on it", .{base});
            return error.BuildFailed;
        },
    };
    // Lower layer roots as pinned fds, opened relative to the pinned store
    // fd (no path re-resolution): lookups resolve RESOLVE_IN_ROOT.
    var lowers: std.ArrayList(Fd) = .empty;
    defer for (lowers.items) |fd| fsx.close(fd);
    for (bm.layers) |l| {
        const fd = store.openLayerAt(st.lock.dir, l) catch |e| switch (e) {
            error.NotFound => {
                diag.set("base image '{s}': layer {s} is missing", .{ base, l });
                return error.NotFound;
            },
            else => {
                diag.set("base image '{s}': cannot open layer {s} ({s})", .{ base, l, @errorName(e) });
                return error.BuildFailed;
            },
        };
        lowers.append(arena, fd) catch |e| {
            fsx.close(fd);
            return e;
        };
    }

    var x: Ext = .{ .st = &st, .lowers = lowers.items, .opts = opts, .diag = diag, .binds = .empty, .copied = .empty };
    for (bm.binds) |b| try x.binds.append(arena, b);
    const inherited = x.binds.items.len;
    for (withs) |w| x.apply(w) catch |e| {
        st.limitMsg(e, opts);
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
    }, null, opts.store_budget_bytes);
}

fn bindLess(_: void, a: store.Bind, b: store.Bind) bool {
    return std.mem.count(u8, a.dst, "/") < std.mem.count(u8, b.dst, "/");
}

/// A resolved shared object: `path` as found in a lib dir, `real` its
/// realpath, `dir_real` the realpath of the lib dir it was found in, and
/// `fd` the validated open file (copy from it; never reopen `path`).
pub const Lib = struct { path: []const u8, real: []const u8, dir_real: []const u8, fd: Fd };

pub fn closeLibs(libs: []const Lib) void {
    for (libs) |l| fsx.close(l.fd);
}

const Ext = struct {
    st: *Stage,
    lowers: []const Fd,
    opts: Options,
    diag: *Diag,
    binds: std.ArrayList(store.Bind),
    /// Layer paths already written by a copy (shared libs across specs).
    copied: std.StringHashMapUnmanaged(void),

    fn apply(self: *Ext, w: []const u8) !void {
        if (std.mem.startsWith(u8, w, "dir:")) return self.copyDir(w[4..]);
        if (std.mem.startsWith(u8, w, "host:")) return self.copyBinary(w[5..]);
        if (std.mem.startsWith(u8, w, "bind:")) return self.bindSpec(w[5..]);
        if (std.mem.eql(u8, w, "node")) return self.runtime("node", &.{"node"}, &.{ "npm", "npx" });
        if (std.mem.eql(u8, w, "python")) return self.runtime("python", &.{ "python3", "python" }, &.{"pip3"});
        if (std.mem.eql(u8, w, "zig")) return self.runtime("zig", &.{"zig"}, &.{});
        self.diag.set("unknown --with '{s}': use dir:/abs/path, host:<binary>, bind:/host/path:/dst, node, python or zig", .{w});
        return error.BadSpec;
    }

    /// `dir:/path`: copy a host dir into the layer at its resolved path.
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
        if (std.mem.eql(u8, real, "/")) {
            self.diag.set("dir:/ would copy the whole host; pick a subdirectory", .{});
            return error.BadSpec;
        }
        // As root: a trusted chain (every component root-owned and not
        // group/other-writable) or refuse.
        const priv = privileged();
        var sticky = false;
        const sfd = fsx.openTrustedEx(real, .dir, priv, &sticky) catch |e| {
            self.diag.set("dir:{s}: {s}", .{ p, switch (e) {
                error.Untrusted => "untrusted source: every component must be root-owned and not group/other-writable for a privileged build",
                else => @errorName(e),
            } });
            return error.BadSpec;
        };
        defer fsx.close(sfd);
        const sst = try fsx.fstat(sfd);
        const dfd = try self.st.openDirP(real);
        defer fsx.close(dfd);
        try copyTreeFd(self.st.arena, sfd, dfd, real, 0, .{
            .limits = &self.st.limits,
            .require_trusted = priv,
            .refuse_hardlinks = priv and !hardlinkExempt(real, sticky),
        }, self.diag);
        try fsx.fchmod(dfd, sst.mode & 0o777);
    }

    /// `host:<binary>`: copy a binary plus the libraries its ELF needs.
    fn copyBinary(self: *Ext, b: []const u8) !void {
        const found = self.which(b) orelse {
            self.diag.set("host:{s}: binary not found in PATH ({s})", .{ b, self.opts.path_env });
            return error.BinaryMissing;
        };
        const hf = openHostFile(self.st.arena, self.st.io, found) catch |e| {
            self.diag.set("host:{s}: cannot open {s}: {s}", .{ b, found, hostFileMsg(e) });
            return error.BinaryMissing;
        };
        defer fsx.close(hf.fd);
        const libs = try resolveLibsFd(self.st.arena, self.st.io, found, hf, &lib_dirs, self.diag);
        defer closeLibs(libs);
        // The binary goes in at its realpath, the path its libs were
        // resolved from ($ORIGIN = dirname(realpath), as ld.so computes it
        // from /proc/self/exe). The PATH name becomes a link to it, so the
        // loader in the instance sees the same $ORIGIN as on the host.
        try self.copyFileAt(hf.real, hf, std.fs.path.dirname(hf.real) orelse "/");
        try self.linkAlias(found, hf.real);
        for (libs) |lib| try self.copyFileAt(lib.path, .{ .fd = lib.fd, .st = try fsx.fstat(lib.fd), .real = lib.real }, lib.dir_real);
    }

    /// `bind:/host/path:/dst`: bind a host dir (or file) read-only at `dst`
    /// at launch, e.g. an agent CLI at /opt/pelican/agents/claude. The
    /// source is resolved to its realpath now and must be a dir or a regular
    /// file; as root its whole chain must be root-owned and not
    /// group/other-writable (checked again at every launch).
    fn bindSpec(self: *Ext, v: []const u8) !void {
        const io = self.st.io;
        const sep = if (v.len > 1) std.mem.indexOfScalarPos(u8, v, 1, ':') else null;
        const i = sep orelse {
            self.diag.set("bind:{s}: use bind:/host/path:/dst (both absolute)", .{v});
            return error.BadSpec;
        };
        const src = v[0..i];
        const dst = std.mem.trimEnd(u8, v[i + 1 ..], "/");
        if (!std.fs.path.isAbsolute(src) or dst.len == 0 or !std.fs.path.isAbsolute(dst)) {
            self.diag.set("bind:{s}: both paths must be absolute, and dst not /", .{v});
            return error.BadSpec;
        }
        var it = std.mem.tokenizeScalar(u8, dst, '/');
        while (it.next()) |c| if (!fsx.validComponent(c)) {
            self.diag.set("bind:{s}: bad component '{s}' in dst", .{ v, c });
            return error.BadSpec;
        };
        for ([_][]const u8{ "/proc", "/sys", "/dev", "/workspace", "/runtime" }) |r| if (std.mem.eql(u8, dst, r) or isUnder(dst, r)) {
            self.diag.set("bind:{s}: dst {s} is reserved for the runtime", .{ v, r });
            return error.BadSpec;
        };
        const real = Dir.cwd().realPathFileAlloc(io, src, self.st.arena) catch {
            self.diag.set("bind:{s}: no such file or directory on the host: {s}", .{ v, src });
            return error.BadSpec;
        };
        var roots: std.ArrayList([]const u8) = .empty;
        try roots.appendSlice(self.st.arena, self.opts.deny_bind_roots);
        try roots.append(self.st.arena, self.st.data_dir);
        if (store.bindSourceRefusal(real, roots.items)) |why| {
            self.diag.set("bind:{s}: refusing source {s}: {s}. Bind tool install dirs (e.g. ~/.local/share/claude/versions)", .{ v, real, why });
            return error.BadSpec;
        }
        const fd = fsx.openTrusted(real, .path, privileged()) catch |e| {
            self.diag.set("bind:{s}: {s}", .{ v, switch (e) {
                error.Untrusted => "untrusted source: every component must be root-owned and not group/other-writable for a privileged build",
                else => @errorName(e),
            } });
            return error.BadSpec;
        };
        defer fsx.close(fd);
        const st = try fsx.fstat(fd);
        if (st.isDir()) {
            // No unix socket (or fifo/device) anywhere below: a bound socket
            // would be a door out of the sandbox. Bounded walk.
            const dfd = fsx.openNoLinks(real, true) catch |e| {
                self.diag.set("bind:{s}: cannot open {s}: {s}", .{ v, real, @errorName(e) });
                return error.BadSpec;
            };
            defer fsx.close(dfd);
            var budget: u64 = bind_scan_max_entries;
            store.noSocketsIn(dfd, &budget, 0) catch |e| {
                self.diag.set("bind:{s}: refusing source {s}: {s}", .{ v, real, switch (e) {
                    error.SocketFound => "it contains a socket, fifo or device node",
                    error.TooBig => "it is too large or deep to check for sockets (bind a tool install dir, not a tree like /var)",
                    else => @errorName(e),
                } });
                return error.BadSpec;
            };
            try self.st.mkdir(dst, 0o755);
            try self.binds.append(self.st.arena, .{ .src = real, .dst = try self.st.arena.dupe(u8, dst) });
        } else if (st.isReg()) {
            try self.st.writeFile(dst, "", 0o755);
            try self.binds.append(self.st.arena, .{ .src = real, .dst = try self.st.arena.dupe(u8, dst), .file = true });
        } else {
            self.diag.set("bind:{s}: {s} is neither a directory nor a regular file", .{ v, real });
            return error.BadSpec;
        }
    }

    /// Copy only the loader and libraries `bin` needs (not `bin` itself).
    fn copyLibsOf(self: *Ext, bin: []const u8) !void {
        const hf = openHostFile(self.st.arena, self.st.io, bin) catch |e| {
            self.diag.set("cannot open {s}: {s}", .{ bin, hostFileMsg(e) });
            return error.BinaryMissing;
        };
        defer fsx.close(hf.fd);
        const libs = try resolveLibsFd(self.st.arena, self.st.io, bin, hf, &lib_dirs, self.diag);
        defer closeLibs(libs);
        for (libs) |lib| try self.copyFileAt(lib.path, .{ .fd = lib.fd, .st = try fsx.fstat(lib.fd), .real = lib.real }, lib.dir_real);
    }

    /// Copy each named library (and the libraries it needs directly) found
    /// in `lib_dirs` for the ELF class/machine of `like`; names the host
    /// lacks are skipped.
    fn copyNamedLibs(self: *Ext, like: []const u8, names: []const []const u8) !void {
        const arena = self.st.arena;
        const io = self.st.io;
        const hf = openHostFile(arena, io, like) catch return;
        defer fsx.close(hf.fd);
        const top = elf.deps(arena, fsx.FdSource{ .fd = hf.fd }) catch return;
        var roots: std.ArrayList([]const u8) = .empty;
        for (lib_dirs) |d| {
            const r = Dir.cwd().realPathFileAlloc(io, d, arena) catch continue;
            try roots.append(arena, r);
        }
        for (names) |n| {
            const found = try findLib(arena, io, .{ .name = n, .search = &.{}, .chain = &.{} }, top.class64, top.machine, &lib_dirs, roots.items) orelse continue;
            defer fsx.close(found.lib.fd);
            try self.copyFileAt(found.lib.path, .{ .fd = found.lib.fd, .st = try fsx.fstat(found.lib.fd), .real = found.lib.real }, found.lib.dir_real);
            for (found.deps.needed) |dn| {
                const sub = try findLib(arena, io, .{ .name = dn, .search = &.{}, .chain = &.{} }, top.class64, top.machine, &lib_dirs, roots.items) orelse continue;
                defer fsx.close(sub.lib.fd);
                try self.copyFileAt(sub.lib.path, .{ .fd = sub.lib.fd, .st = try fsx.fstat(sub.lib.fd), .real = sub.lib.real }, sub.lib.dir_real);
            }
        }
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
        const hf = openHostFile(arena, io, real) catch |e| {
            self.diag.set("runtime '{s}': cannot open {s}: {s}", .{ rt, real, hostFileMsg(e) });
            return error.RuntimeMissing;
        };
        defer fsx.close(hf.fd);
        try self.bindFile(real, real);
        // A link, not a second file bind: exec through a bind would make
        // $ORIGIN dirname(bin) while libs were resolved from dirname(real).
        try self.linkAlias(bin, real);
        const libs = try resolveLibsFd(arena, io, real, hf, &lib_dirs, self.diag);
        defer closeLibs(libs);
        for (libs) |lib| {
            try self.mirrorLinks(lib.path);
            // Validated dirs only: the lib dir's realpath, and the dir of the
            // lib's own realpath when the file is a link into another dir.
            try self.bindDir(lib.dir_real);
            const rd = std.fs.path.dirname(lib.real) orelse continue;
            if (!std.mem.eql(u8, rd, lib.dir_real)) try self.bindDir(rd);
        }
        // Support dirs, looked up under the binary's own prefix (/usr,
        // /usr/local, /opt/x) and the two standard prefixes.
        const prefix = std.fs.path.dirname(std.fs.path.dirname(real) orelse "/") orelse "/";
        const prefixes = [_][]const u8{ prefix, "/usr", "/usr/local" };
        for (prefixes, 0..) |pre, k| {
            const dup = for (prefixes[0..k]) |q| {
                if (std.mem.eql(u8, q, pre)) break true;
            } else false;
            if (dup) continue;
            if (std.mem.eql(u8, rt, "python")) {
                // Stdlib: <prefix>/lib/python3.12 for <prefix>/bin/python3.12;
                // dist-packages under /usr/lib/python3 and /usr/local/lib/python3.12.
                const base = std.fs.path.basename(real);
                for ([_][]const u8{ "lib", "lib64" }) |ld| {
                    try self.bindIfDir(try std.fs.path.join(arena, &.{ pre, ld, base }));
                    try self.bindIfDir(try std.fs.path.join(arena, &.{ pre, ld, "python3" }));
                }
            }
            if (std.mem.eql(u8, rt, "node")) {
                try self.bindIfDir(try std.fs.path.join(arena, &.{ pre, "lib", "node_modules" }));
                try self.bindIfDir(try std.fs.path.join(arena, &.{ pre, "share", "nodejs" }));
            }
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

    /// When host path `p` reaches file `real` through links, put link
    /// `<realpath(dirname(p))>/<basename(p)>` -> `real` in the layer (plus
    /// any symlinked dir components of `p`, mirrored).
    fn linkAlias(self: *Ext, p: []const u8, real: []const u8) !void {
        const arena = self.st.arena;
        const pdir = try Dir.cwd().realPathFileAlloc(self.st.io, std.fs.path.dirname(p) orelse "/", arena);
        const at = try std.fs.path.join(arena, &.{ pdir, std.fs.path.basename(p) });
        if (std.mem.eql(u8, at, real)) return;
        try self.mirrorLinks(p);
        try self.st.symlink(real, at);
    }

    fn bindIfDir(self: *Ext, dir: []const u8) !void {
        if (lkind(self.st.io, dir) == .directory) try self.bindDir(dir);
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

    /// Copy host file `p` (its realpath's content, opened with no symlink in
    /// the path and fstat-checked as regular) into the layer under its
    /// dir-resolved path, mirroring symlinked dir components like /lib64.
    /// `hf` is the already validated open file; content comes only from its
    /// fd. `p` and `rdir` only name the destination (`rdir/basename(p)`).
    fn copyFileAt(self: *Ext, p: []const u8, hf: HostFile, rdir: []const u8) !void {
        const arena = self.st.arena;
        try self.mirrorLinks(p);
        const dst = try std.fs.path.join(arena, &.{ rdir, std.fs.path.basename(p) });
        if (self.copied.contains(dst)) return;
        _ = std.os.linux.lseek(hf.fd, 0, std.os.linux.SEEK.SET);
        try self.st.copyFrom(hf.fd, dst, hf.st.mode & 0o777);
        try self.copied.put(arena, dst, {});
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

    /// Each layer is searched from its pinned root fd with RESOLVE_IN_ROOT:
    /// a symlink inside a layer resolves inside that layer, never on the host.
    fn existsBelow(self: *Ext, p: []const u8) bool {
        if (fsx.existsInRoot(self.st.lfd, p)) return true;
        for (self.lowers) |l| if (fsx.existsInRoot(l, p)) return true;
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

};

/// Loader plus every DT_NEEDED library of `bin`, recursively, resolved only
/// inside `dirs` (realpath containment checked). Static or non-ELF: none.
/// Every returned Lib holds its validated open fd: `closeLibs` when done.
pub fn resolveLibs(arena: std.mem.Allocator, io: Io, bin: []const u8, dirs: []const []const u8, diag: *Diag) ![]const Lib {
    const hf = openHostFile(arena, io, bin) catch |e| {
        diag.set("cannot open {s}: {s}", .{ bin, hostFileMsg(e) });
        return error.BinaryMissing;
    };
    defer fsx.close(hf.fd);
    return resolveLibsFd(arena, io, bin, hf, dirs, diag);
}

/// One pending DT_NEEDED name. `search`: dirs searched before the defaults
/// (the asker's RUNPATH, or else the inherited RPATH chain). `chain`: the
/// DT_RPATH dirs of the asker and its whole load chain up to the binary,
/// which the found object inherits unless it has its own DT_RUNPATH.
const Need = struct { name: []const u8, search: []const []const u8, chain: []const []const u8 };

/// Search dirs for the deps of one object, following ld.so: with DT_RUNPATH
/// only its own RUNPATH (its DT_RPATH is ignored); without, its own DT_RPATH
/// then every ancestor's (`parent_chain`). Returns the search list and the
/// chain its own deps inherit.
fn depSearch(arena: std.mem.Allocator, io: Io, who: []const u8, real: []const u8, d: elf.Deps, parent_chain: []const []const u8, roots: []const []const u8, diag: *Diag) !struct { search: []const []const u8, chain: []const []const u8 } {
    if (d.runpath.len > 0) {
        return .{ .search = try rpathDirs(arena, io, who, real, d.runpath, roots, diag), .chain = parent_chain };
    }
    const own = try rpathDirs(arena, io, who, real, d.rpath, roots, diag);
    const chain = try std.mem.concat(arena, []const u8, &.{ own, parent_chain });
    return .{ .search = chain, .chain = chain };
}

/// RPATH/RUNPATH model (decision): entries are honoured only when they
/// resolve inside the allowed lib dirs. `$ORIGIN`/`${ORIGIN}` expands to the
/// object's real dir; an entry that does not exist is skipped (the loader
/// finds nothing there either); an empty entry (ld.so reads it as the
/// process's cwd), any other `$` token, a relative entry, or an existing
/// entry outside the allowed dirs rejects the binary. `depSearch` applies
/// RUNPATH vs inherited-RPATH semantics on top.
fn rpathDirs(arena: std.mem.Allocator, io: Io, who: []const u8, real: []const u8, rpath: []const []const u8, roots: []const []const u8, diag: *Diag) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    const origin = std.fs.path.dirname(real) orelse "/";
    for (rpath) |list| {
        var it = std.mem.splitScalar(u8, list, ':');
        while (it.next()) |raw| {
            if (raw.len == 0) {
                diag.set("{s}: RPATH/RUNPATH '{s}' has an empty entry, which the loader reads as the current directory; refusing", .{ who, list });
                return error.LibMissing;
            }
            const a = try std.mem.replaceOwned(u8, arena, raw, "${ORIGIN}", origin);
            const e = try std.mem.replaceOwned(u8, arena, a, "$ORIGIN", origin);
            if (std.mem.indexOfScalar(u8, e, '$') != null or !std.fs.path.isAbsolute(e)) {
                diag.set("{s}: RPATH/RUNPATH entry '{s}' is not supported (only absolute dirs or $ORIGIN, inside the allowed lib dirs); refusing", .{ who, raw });
                return error.LibMissing;
            }
            const r = Dir.cwd().realPathFileAlloc(io, e, arena) catch continue;
            if (!underAny(r, roots) and !inAny(r, roots)) {
                diag.set("{s}: RPATH/RUNPATH entry '{s}' resolves to {s}, outside the allowed lib dirs; refusing", .{ who, raw, r });
                return error.LibMissing;
            }
            try out.append(arena, r);
        }
    }
    return out.items;
}

fn inAny(p: []const u8, roots: []const []const u8) bool {
    for (roots) |r| if (std.mem.eql(u8, p, r)) return true;
    return false;
}

/// `resolveLibs` over an already open, validated `bin` file.
pub fn resolveLibsFd(arena: std.mem.Allocator, io: Io, bin: []const u8, hf: HostFile, dirs: []const []const u8, diag: *Diag) ![]const Lib {
    const top = elf.deps(arena, fsx.FdSource{ .fd = hf.fd }) catch |e| switch (e) {
        error.NotElf => return &.{}, // script: nothing to resolve
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            diag.set("{s}: cannot read its ELF dependencies ({s})", .{ bin, @errorName(e) });
            return error.LibMissing;
        },
    };
    const interp = top.interp orelse return &.{};
    var roots: std.ArrayList([]const u8) = .empty;
    for (dirs) |d| {
        const r = Dir.cwd().realPathFileAlloc(io, d, arena) catch continue;
        try roots.append(arena, r);
    }
    var out: std.ArrayList(Lib) = .empty;
    errdefer closeLibs(out.items);
    {
        // Containment is checked on the path that was actually opened
        // (openHostFile re-resolves and walks it with no symlink), never on
        // an earlier realpath that could have been swapped since.
        const lf = openHostFile(arena, io, interp) catch |e| switch (e) {
            error.FileNotFound => {
                diag.set("{s}: its loader {s} is missing on the host", .{ bin, interp });
                return error.LibMissing;
            },
            else => {
                diag.set("{s}: cannot open its loader {s}: {s}", .{ bin, interp, hostFileMsg(e) });
                return error.LibMissing;
            },
        };
        errdefer fsx.close(lf.fd);
        const ireal = lf.real;
        if (!underAny(ireal, roots.items)) {
            diag.set("{s}: loader {s} resolves to {s}, outside the allowed lib dirs; refusing to copy it", .{ bin, interp, ireal });
            return error.LibMissing;
        }
        // The loader must match the binary's class and machine.
        const ld = elf.deps(arena, fsx.FdSource{ .fd = lf.fd }) catch |e| {
            diag.set("{s}: its loader {s} is not a readable ELF ({s})", .{ bin, ireal, @errorName(e) });
            return error.LibMissing;
        };
        if (ld.class64 != top.class64 or ld.machine != top.machine) {
            diag.set("{s}: loader {s} is a different ELF class/machine than the binary; refusing", .{ bin, ireal });
            return error.LibMissing;
        }
        const idir = try Dir.cwd().realPathFileAlloc(io, std.fs.path.dirname(interp) orelse "/", arena);
        if (!underAny(idir, roots.items) and !inAny(idir, roots.items)) {
            diag.set("{s}: loader dir {s} resolves to {s}, outside the allowed lib dirs; refusing", .{ bin, std.fs.path.dirname(interp) orelse "/", idir });
            return error.LibMissing;
        }
        try out.append(arena, .{ .path = interp, .real = ireal, .dir_real = idir, .fd = lf.fd });
    }

    var queue: std.ArrayList(Need) = .empty;
    const ts = try depSearch(arena, io, bin, hf.real, top, &.{}, roots.items, diag);
    for (top.needed) |n| try queue.append(arena, .{ .name = n, .search = ts.search, .chain = ts.chain });
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var qi: usize = 0;
    while (qi < queue.items.len) : (qi += 1) {
        const need = queue.items[qi];
        if (seen.contains(need.name)) continue;
        try seen.put(arena, need.name, {});
        if (out.items.len > 512) {
            diag.set("{s}: more than 512 libraries; refusing", .{bin});
            return error.LibMissing;
        }
        const found = try findLib(arena, io, need, top.class64, top.machine, dirs, roots.items) orelse {
            diag.set("{s} needs {s}, which is not in the allowed lib dirs ({s}, ...)", .{ bin, need.name, dirs[0] });
            return error.LibMissing;
        };
        out.append(arena, found.lib) catch |e| {
            fsx.close(found.lib.fd);
            return e;
        };
        const ls = try depSearch(arena, io, found.lib.path, found.lib.real, found.deps, need.chain, roots.items, diag);
        for (found.deps.needed) |n| try queue.append(arena, .{ .name = n, .search = ls.search, .chain = ls.chain });
    }
    return out.items;
}

fn findLib(arena: std.mem.Allocator, io: Io, need: Need, class64: bool, machine: u16, dirs: []const []const u8, roots: []const []const u8) !?struct { lib: Lib, deps: elf.Deps } {
    var k: usize = 0;
    while (k < need.search.len + dirs.len) : (k += 1) {
        const d = if (k < need.search.len) need.search[k] else dirs[k - need.search.len];
        const cand = try std.fs.path.join(arena, &.{ d, need.name });
        const hf = openHostFile(arena, io, cand) catch continue;
        var keep = false;
        defer if (!keep) fsx.close(hf.fd);
        if (!underAny(hf.real, roots)) continue;
        const dd = elf.deps(arena, fsx.FdSource{ .fd = hf.fd }) catch continue;
        if (dd.class64 != class64 or dd.machine != machine) continue; // e.g. i386 libs
        const dir_real = Dir.cwd().realPathFileAlloc(io, d, arena) catch continue;
        if (!underAny(dir_real, roots) and !inAny(dir_real, roots)) continue;
        keep = true;
        return .{ .lib = .{ .path = cand, .real = hf.real, .dir_real = dir_real, .fd = hf.fd }, .deps = dd };
    }
    return null;
}

fn underAny(p: []const u8, roots: []const []const u8) bool {
    for (roots) |r| if (isUnder(p, r)) return true;
    return false;
}

fn isUnder(p: []const u8, dir: []const u8) bool {
    if (std.mem.eql(u8, dir, "/")) return true;
    return std.mem.startsWith(u8, p, dir) and p.len > dir.len and p[dir.len] == '/';
}

test "isUnder" {
    try std.testing.expect(isUnder("/usr/lib/x", "/usr"));
    try std.testing.expect(!isUnder("/usrx", "/usr"));
    try std.testing.expect(!isUnder("/usr", "/usr"));
}

test "resolveLibs: env needs libc and the loader, all inside lib dirs" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    var d: Diag = .{};
    const libs = try resolveLibs(a.allocator(), std.testing.io, "/usr/bin/env", &lib_dirs, &d);
    defer closeLibs(libs);
    if (libs.len == 0) return error.SkipZigTest; // static env
    var libc = false;
    for (libs) |l| {
        libc = libc or std.mem.startsWith(u8, std.fs.path.basename(l.path), "libc.so");
        var roots: [lib_dirs.len][]const u8 = undefined;
        var n: usize = 0;
        for (lib_dirs) |ld| {
            roots[n] = std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, ld, a.allocator()) catch continue;
            n += 1;
        }
        try std.testing.expect(underAny(l.real, roots[0..n]));
    }
    try std.testing.expect(libc);
    // With no allowed dirs the loader is refused, not copied.
    try std.testing.expectError(error.LibMissing, resolveLibs(a.allocator(), std.testing.io, "/usr/bin/env", &.{"/nonexistent"}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "outside the allowed lib dirs") != null);
}

test "rpathDirs: inside allowed dirs kept, missing skipped, outside or tokens rejected" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = std.testing.io;
    var d: Diag = .{};
    const usr_lib = std.Io.Dir.cwd().realPathFileAlloc(io, "/usr/lib", ar) catch return error.SkipZigTest;
    const roots: []const []const u8 = &.{usr_lib};
    const obj = try std.fs.path.join(ar, &.{ usr_lib, "x86_64-linux-gnu", "libfoo.so" });
    std.Io.Dir.cwd().access(io, std.fs.path.dirname(obj).?, .{}) catch return error.SkipZigTest;
    // $ORIGIN/.. is /usr/lib itself: allowed; a missing dir is skipped.
    const ok = try rpathDirs(ar, io, "foo", obj, &.{"$ORIGIN/..:/nonexistent-rpath"}, roots, &d);
    try std.testing.expectEqual(@as(usize, 1), ok.len);
    try std.testing.expectEqualStrings(usr_lib, ok[0]);
    try std.testing.expectError(error.LibMissing, rpathDirs(ar, io, "foo", obj, &.{"/etc"}, roots, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "outside the allowed lib dirs") != null);
    try std.testing.expectError(error.LibMissing, rpathDirs(ar, io, "foo", obj, &.{"$LIB/x"}, roots, &d));
    try std.testing.expectError(error.LibMissing, rpathDirs(ar, io, "foo", obj, &.{"lib"}, roots, &d));
}

test "rpath: empty entries refused; DT_RPATH inherited down the chain, DT_RUNPATH not (h-c7 #3)" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = std.testing.io;
    var d: Diag = .{};
    const usr_lib = std.Io.Dir.cwd().realPathFileAlloc(io, "/usr/lib", ar) catch return error.SkipZigTest;
    const roots: []const []const u8 = &.{usr_lib};
    const obj = try std.fs.path.join(ar, &.{ usr_lib, "x86_64-linux-gnu", "libfoo.so" });
    std.Io.Dir.cwd().access(io, std.fs.path.dirname(obj).?, .{}) catch return error.SkipZigTest;
    // ld.so reads an empty entry as the cwd: "a::b", ":a", "a:" and "".
    for ([_][]const u8{ "$ORIGIN/..::/usr/lib", ":$ORIGIN/..", "$ORIGIN/..:", "" }) |r| {
        d = .{};
        try std.testing.expectError(error.LibMissing, rpathDirs(ar, io, "foo", obj, &.{r}, roots, &d));
        try std.testing.expect(std.mem.indexOf(u8, d.msg(), "empty entry") != null);
    }
    const lib_rpath: elf.Deps = .{ .class64 = true, .machine = 62, .interp = null, .needed = &.{}, .rpath = &.{"$ORIGIN/.."} };
    const parent_chain: []const []const u8 = &.{"/parent/rpath"};
    // No RUNPATH: own RPATH first, then every ancestor's; the chain passes on.
    const s1 = try depSearch(ar, io, "lib", obj, lib_rpath, parent_chain, roots, &d);
    try std.testing.expectEqual(@as(usize, 2), s1.search.len);
    try std.testing.expectEqualStrings(usr_lib, s1.search[0]);
    try std.testing.expectEqualStrings("/parent/rpath", s1.search[1]);
    try std.testing.expectEqual(@as(usize, 2), s1.chain.len);
    // A child without its own paths still searches the inherited chain.
    const leaf: elf.Deps = .{ .class64 = true, .machine = 62, .interp = null, .needed = &.{} };
    const s2 = try depSearch(ar, io, "leaf", obj, leaf, s1.chain, roots, &d);
    try std.testing.expectEqual(@as(usize, 2), s2.search.len);
    // With RUNPATH: only its own RUNPATH; its DT_RPATH and the chain are not
    // searched for its deps, but its children still inherit the chain.
    const run: elf.Deps = .{ .class64 = true, .machine = 62, .interp = null, .needed = &.{}, .rpath = &.{"/etc"}, .runpath = &.{"$ORIGIN"} };
    const s3 = try depSearch(ar, io, "run", obj, run, parent_chain, roots, &d);
    try std.testing.expectEqual(@as(usize, 1), s3.search.len);
    try std.testing.expectEqualStrings(std.fs.path.dirname(obj).?, s3.search[0]);
    try std.testing.expectEqual(@as(usize, 1), s3.chain.len);
    try std.testing.expectEqualStrings("/parent/rpath", s3.chain[0]);
}

test "loader: a loader dir outside the allowed lib dirs is refused even if the loader file is inside (h-c7 #3)" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = std.testing.io;
    const real_ld = std.Io.Dir.cwd().realPathFileAlloc(io, "/lib64/ld-linux-x86-64.so.2", ar) catch return error.SkipZigTest;
    const env = std.Io.Dir.cwd().readFileAlloc(io, "/usr/bin/env", ar, .limited(8 << 20)) catch return error.SkipZigTest;
    // Short scratch dir so the new PT_INTERP fits in the old one.
    const dir = try std.fmt.allocPrint(ar, "/tmp/pc7l-{d}", .{std.os.linux.getpid()});
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    try std.Io.Dir.cwd().createDirPath(io, dir);
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const interp = try std.fmt.allocPrint(ar, "{s}/ld", .{dir});
    try std.Io.Dir.cwd().symLink(io, real_ld, interp, .{});
    // Patch PT_INTERP of a copy of env (ELF64 LE).
    if (env.len < 64 or !std.mem.eql(u8, env[0..4], "\x7fELF") or env[4] != 2) return error.SkipZigTest;
    const phoff = std.mem.readInt(u64, env[0x20..][0..8], .little);
    const phentsize = std.mem.readInt(u16, env[0x36..][0..2], .little);
    const phnum = std.mem.readInt(u16, env[0x38..][0..2], .little);
    var patched = false;
    var i: usize = 0;
    while (i < phnum) : (i += 1) {
        const ph = env[@intCast(phoff + i * phentsize)..][0..56];
        if (std.mem.readInt(u32, ph[0..4], .little) != 3) continue;
        const off: usize = @intCast(std.mem.readInt(u64, ph[8..16], .little));
        const sz: usize = @intCast(std.mem.readInt(u64, ph[32..40], .little));
        if (interp.len + 1 > sz) return error.SkipZigTest;
        @memset(env[off .. off + sz], 0);
        @memcpy(env[off .. off + interp.len], interp);
        patched = true;
    }
    if (!patched) return error.SkipZigTest;
    const bin = try std.fmt.allocPrint(ar, "{s}/bin", .{dir});
    {
        const f = try std.Io.Dir.cwd().createFile(io, bin, .{ .permissions = .fromMode(0o755) });
        defer f.close(io);
        try f.writeStreamingAll(io, env);
    }
    var d: Diag = .{};
    try std.testing.expectError(error.LibMissing, resolveLibs(ar, io, bin, &lib_dirs, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "outside the allowed lib dirs") != null);
}
