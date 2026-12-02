//! The StorageBackend plug in the daemon (card p6-store, ADR 0002 §9):
//! opening the configured backend, and `[storage] offload_after`.
//!
//! Offload: an instance evicted (hibernated, nothing of it running) for
//! `offload_after` has its writable trees (`workspace`, `upper`) archived
//! (store/archive.zig) and put to the backend at
//! `instances/<id>/workspace.tar.zst`; only once the object is stored is
//! the marker `instances/<id>/offloaded.json` written (fsynced) and the
//! local trees emptied. The agent home stays local (it holds the CLI's
//! credential files, which never leave the host). One instance per pass,
//! on the daemon thread.
//!
//! Resume of an offloaded instance (resumeInner, before anything else
//! touches its trees): admission first (the archive's recorded size must
//! fit instance.storage_max and the free part of host.storage), then the
//! archive is downloaded to an unnamed temp file in the data dir,
//! the trees emptied and the archive extracted, the marker removed, and
//! the remote object deleted. A failed download changes nothing locally.
//!
//! Hot paths never go through here: the journal, the live workspace and
//! cgroups stay on local disk.
const std = @import("std");
const linux = std.os.linux;
const store = @import("../store/root.zig");
const egress = @import("../egress/root.zig");
const protocol = @import("../protocol/root.zig");
const modules = @import("modules.zig");
const loop_mod = @import("loop.zig");
const fsx = @import("fsx.zig");
const Modules = modules.Modules;
const snap = store.snapshot;
const sb = store.backend;
const archive = store.archive;

pub const marker = "offloaded.json";
/// The trees an offload moves out (the agent home stays: credentials).
pub const parts = [_][]const u8{ "workspace", "upper" };
/// Offload passes run at most this often.
const pass_every_ms: i64 = 5_000;

fn ok(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}

pub const Open = union(enum) { ok: *sb.Backend, err: []const u8 };

/// The configured backend, opened on first use and kept.
pub fn backend(m: *Modules, a: std.mem.Allocator) Open {
    if (m.plug) |*b| return .{ .ok = b };
    const st = m.cfg.storage;
    if (std.mem.eql(u8, st.backend, "s3")) {
        const creds = s3Creds(m, a) catch |e| return .{ .err = std.fmt.allocPrint(a, "storage.s3 credentials cannot be read ({s}): {s}", .{
            @errorName(e),
            if (st.@"s3.credentials".len > 0) "check the [secrets] entry (value \"<key id>:<secret key>\", file 0600 owned by the daemon user, or from_env)" else "check storage.s3.credentials_file (0600, owned by the daemon user, [default] aws_access_key_id / aws_secret_access_key)",
        }) catch "storage.s3 credentials cannot be read" };
        const x = store.backend.s3.S3.init(m.gpa, .{
            .endpoint = st.@"s3.endpoint",
            .bucket = st.@"s3.bucket",
            .region = st.@"s3.region",
            .prefix = st.@"s3.prefix",
            .path_style = st.@"s3.path_style",
            .part_size = st.@"s3.part_size",
            .creds = creds,
            .io = m.io,
        }) catch return .{ .err = "storage.s3.endpoint is not valid" };
        m.plug = .{ .s3 = x };
    } else {
        const fd = snap.makeDir(m.data_fd, "store", 0o700) catch |e| return .{ .err = std.fmt.allocPrint(a, "cannot open the local store <data_dir>/store ({s})", .{@errorName(e)}) catch "cannot open the local store" };
        m.plug = .{ .local = store.backend.local.Local.init(m.gpa, fd) };
    }
    return .{ .ok = &m.plug.? };
}

/// Keys copied into the daemon's allocator (they live as long as the backend).
fn s3Creds(m: *Modules, a: std.mem.Allocator) !store.backend.s3.Creds {
    const st = m.cfg.storage;
    if (st.@"s3.credentials".len > 0) {
        for (m.cfg.secrets) |s| if (std.mem.eql(u8, s.name, st.@"s3.credentials")) {
            const v = try egress.secrets.readValue(a, s);
            defer std.crypto.secureZero(u8, v);
            const c = store.backend.s3.parseKeyPair(v) orelse return error.BadFormat;
            return .{ .access_key = try m.gpa.dupe(u8, c.access_key), .secret_key = try m.gpa.dupe(u8, c.secret_key) };
        };
        return error.Missing;
    }
    const text = try readPrivate(a, st.@"s3.credentials_file");
    defer std.crypto.secureZero(u8, text);
    const c = store.backend.s3.parseCredentialsFile(text) orelse return error.BadFormat;
    return .{ .access_key = try m.gpa.dupe(u8, c.access_key), .secret_key = try m.gpa.dupe(u8, c.secret_key) };
}

/// A small file that only the daemon user may read (regular, not a
/// symlink, owned by the daemon user, no group/other bits, <= 16 KiB).
fn readPrivate(a: std.mem.Allocator, path: []const u8) ![]u8 {
    const pz = try a.dupeZ(u8, path);
    const r = linux.open(pz, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (!ok(r)) return error.Unreadable;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var stx: linux.Statx = undefined;
    if (!ok(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &stx))) return error.Unreadable;
    if (!linux.S.ISREG(stx.mode) or stx.uid != linux.geteuid() or stx.mode & 0o077 != 0 or stx.size > 16 * 1024) return error.Unsafe;
    const buf = try a.alloc(u8, @intCast(stx.size));
    var n: usize = 0;
    while (n < buf.len) {
        const k = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(k) == .INTR) continue;
        if (!ok(k) or k == 0) break;
        n += k;
    }
    return buf[0..n];
}

/// An unnamed temp file on the data dir's filesystem (O_TMPFILE: gone on
/// close, crash included). Not inside an instance: no quota of its.
pub fn tmpFile(m: *Modules) !i32 {
    const r = linux.openat(m.data_fd, ".", .{ .ACCMODE = .RDWR, .DIRECTORY = true, .TMPFILE = true, .CLOEXEC = true }, 0o600);
    if (!ok(r)) return snap.errOf(r);
    return @intCast(r);
}

pub fn fileSize(fd: i32) u64 {
    var stx: linux.Statx = undefined;
    if (!ok(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stx))) return 0;
    return stx.size;
}

/// "<op> failed: <error>[ (<backend detail>)]".
pub fn plugError(a: std.mem.Allocator, b: *sb.Backend, what: []const u8, e: anyerror) []const u8 {
    const detail = b.lastError();
    return std.fmt.allocPrint(a, "{s}: storage backend {s}: {s}{s}{s}{s}", .{ what, b.name(), @errorName(e), if (detail.len > 0) " (" else "", detail, if (detail.len > 0) ")" else "" }) catch "storage backend failed";
}

fn openInst(m: *Modules, name: []const u8) !i32 {
    var b: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&b, "instances/{s}", .{name}) catch return error.BadPath;
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (!ok(r)) return snap.errOf(r);
    return @intCast(r);
}

pub const Marker = struct {
    key: []const u8,
    /// Bytes the trees took on disk (what a resume needs back).
    bytes: u64,
    archive: u64,
    at_ms: i64,
    backend: []const u8,
};

pub fn readMarker(m: *Modules, a: std.mem.Allocator, name: []const u8) ?Marker {
    const inst = openInst(m, name) catch return null;
    defer snap.closeFd(inst);
    const text = snap.readSmall(a, inst, marker, 4096) orelse return null;
    return std.json.parseFromSliceLeaky(Marker, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch null;
}

pub fn isOffloaded(m: *Modules, name: []const u8) bool {
    const inst = openInst(m, name) catch return false;
    defer snap.closeFd(inst);
    return ok(linux.faccessat(inst, marker, linux.F_OK, linux.AT.SYMLINK_NOFOLLOW));
}

/// Periodic pass (tick): offload one instance that is due.
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    const after = m.cfg.storage.offload_after_ms;
    if (after == 0) return;
    const now = loop_mod.wallMs();
    if (now < m.plug_next_ms) return;
    m.plug_next_ms = now + pass_every_ms;
    const ids = m.st.reg.list(a) catch return;
    for (ids) |id| {
        const meta = m.st.get(id) catch continue;
        if (meta.state != .evicted) continue;
        if (now - meta.state_changed_ms < @as(i64, @intCast(@min(after, std.math.maxInt(i63))))) continue;
        if (m.procs.contains(id) or m.adopted.contains(id) or m.pendingIndex(id) != null) continue;
        if (isOffloaded(m, id)) continue;
        switch (offload(m, a, id)) {
            .done => |bytes| {
                m.say("storage: offloaded {s} ({d} bytes) to the {s} backend", .{ id, bytes, m.cfg.storage.backend });
                return; // one per pass
            },
            .skipped => continue,
            .failed => |why| {
                m.say("storage: offload of {s} failed: {s}", .{ id, why });
                // Retried on a later pass, not in a loop.
                m.plug_next_ms = now + 60_000;
                return;
            },
        }
    }
}

pub const Result = union(enum) { done: u64, skipped, failed: []const u8 };

/// Archive the instance's trees to the backend and free them locally.
pub fn offload(m: *Modules, a: std.mem.Allocator, name: []const u8) Result {
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return .{ .failed = e },
    };
    var kb: [256]u8 = undefined;
    const key = sb.workspaceKey(&kb, name) orelse return .skipped;
    const inst = openInst(m, name) catch return .skipped;
    defer snap.closeFd(inst);
    // What the trees take on disk (the resume's admission).
    var st: snap.Stats = .{};
    for (parts) |p| {
        const pz = a.dupeZ(u8, p) catch return .{ .failed = "out of memory" };
        const d = snap.openDir(inst, pz.ptr) catch continue;
        defer snap.closeFd(d);
        snap.measure(m.gpa, d, .{}, &st) catch |e| return .{ .failed = std.fmt.allocPrint(a, "measure: {s}", .{@errorName(e)}) catch "measure failed" };
    }
    if (st.entries == 0) return .skipped;
    const tmp = tmpFile(m) catch |e| return .{ .failed = std.fmt.allocPrint(a, "temp file in the data dir: {s}", .{@errorName(e)}) catch "temp file failed" };
    defer snap.closeFd(tmp);
    const ps = archive.pack(m.gpa, inst, tmp, .{ .only = &parts }) catch |e| return .{ .failed = std.fmt.allocPrint(a, "archive: {s}", .{@errorName(e)}) catch "archive failed" };
    b.put(key, tmp, ps.archive) catch |e| return .{ .failed = plugError(a, b, "upload", e) };
    const mk: Marker = .{ .key = key, .bytes = st.bytes, .archive = ps.archive, .at_ms = loop_mod.wallMs(), .backend = b.name() };
    const text = std.json.Stringify.valueAlloc(a, mk, .{}) catch return .{ .failed = "out of memory" };
    snap.writeAtomic(inst, marker, text, 0o600) catch |e| {
        b.delete(key) catch {};
        return .{ .failed = std.fmt.allocPrint(a, "marker: {s}", .{@errorName(e)}) catch "marker failed" };
    };
    // The object is stored and the marker durable: free the local copy.
    for (parts) |p| {
        const pz = a.dupeZ(u8, p) catch continue;
        const d = snap.openDir(inst, pz.ptr) catch continue;
        defer snap.closeFd(d);
        snap.clearTree(m.gpa, d) catch |e| m.say("storage: offload {s}: {s} not fully freed ({s}); the archive holds it", .{ name, p, @errorName(e) });
    }
    _ = linux.syncfs(inst);
    m.stor.markDirty(name);
    return .{ .done = ps.archive };
}

/// Bring an offloaded instance's trees back (resume). null = nothing to do
/// or done; otherwise why the resume is refused (code, message).
pub fn restore(m: *Modules, a: std.mem.Allocator, name: []const u8) ?struct { code: []const u8, msg: []const u8 } {
    const mk = readMarker(m, a, name) orelse {
        if (!isOffloaded(m, name)) return null;
        return .{ .code = protocol.code.internal, .msg = std.fmt.allocPrint(a, "instance '{s}' is offloaded but its marker (instances/{s}/{s}) cannot be read", .{ name, name, marker }) catch "offload marker unreadable" };
    };
    // Admission: the trees come back whole.
    const meta = m.st.get(name) catch return null;
    if (meta.storage_max > 0 and mk.bytes > meta.storage_max)
        return .{ .code = protocol.code.limit_reached, .msg = std.fmt.allocPrint(a, "resume refused: the offloaded workspace of '{s}' needs {d} bytes, more than its storage_max ({d})", .{ name, mk.bytes, meta.storage_max }) catch "resume refused: storage_max" };
    const cap = m.cfg.host.storage;
    const used = m.stor.hostUsed();
    if (cap > 0 and used +| mk.bytes > cap)
        return .{ .code = protocol.code.limit_reached, .msg = std.fmt.allocPrint(a, "resume refused: downloading the offloaded workspace of '{s}' needs {d} bytes; host.storage has {d} of {d} free. Free space (destroy instances, remove checkpoints) or raise host.storage", .{ name, mk.bytes, cap -| used, cap }) catch "resume refused: host.storage" };
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return .{ .code = protocol.code.internal, .msg = e },
    };
    const tmp = tmpFile(m) catch |e| return .{ .code = protocol.code.internal, .msg = std.fmt.allocPrint(a, "resume: temp file in the data dir: {s}", .{@errorName(e)}) catch "resume: temp file" };
    defer snap.closeFd(tmp);
    _ = b.get(mk.key, tmp) catch |e| return .{ .code = if (e == error.NotFound) protocol.code.not_found else protocol.code.internal, .msg = plugError(a, b, "resume: downloading the offloaded workspace", e) };
    _ = linux.lseek(tmp, 0, 0);
    const inst = openInst(m, name) catch |e| return .{ .code = protocol.code.internal, .msg = std.fmt.allocPrint(a, "resume: open instance dir: {s}", .{@errorName(e)}) catch "resume: open" };
    defer snap.closeFd(inst);
    for (parts) |p| {
        const pz = a.dupeZ(u8, p) catch continue;
        const d = snap.makeDir(inst, pz.ptr, 0o700) catch continue;
        defer snap.closeFd(d);
        snap.clearTree(m.gpa, d) catch {};
    }
    const room: u64 = if (cap > 0) cap -| used else std.math.maxInt(u64);
    _ = archive.unpack(m.gpa, tmp, inst, .{ .chown = linux.geteuid() == 0, .only = &parts, .max_bytes = room }) catch |e|
        return .{ .code = if (e == error.OverBudget or e == error.NoSpaceLeft) protocol.code.limit_reached else protocol.code.internal, .msg = std.fmt.allocPrint(a, "resume: extracting the offloaded workspace failed ({s}); the archive is kept on the backend and the instance stays offloaded", .{@errorName(e)}) catch "resume: extract failed" };
    _ = linux.syncfs(inst);
    if (!ok(linux.unlinkat(inst, marker, 0))) return .{ .code = protocol.code.internal, .msg = "resume: cannot remove the offload marker" };
    _ = linux.fsync(inst);
    b.delete(mk.key) catch |e| m.say("storage: {s} restored; remote {s} not deleted ({s})", .{ name, mk.key, @errorName(e) });
    m.stor.markDirty(name);
    m.say("storage: restored the offloaded workspace of {s} ({d} bytes)", .{ name, mk.bytes });
    return null;
}

/// destroy: the remote copy of an offloaded workspace goes too (best effort).
pub fn forget(m: *Modules, a: std.mem.Allocator, name: []const u8) void {
    const mk = readMarker(m, a, name) orelse return;
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => return,
    };
    b.delete(mk.key) catch |e| m.say("storage: destroy {s}: remote {s} not deleted ({s})", .{ name, mk.key, @errorName(e) });
}
