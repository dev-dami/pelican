//! The StorageBackend plug in the daemon (card p6-store, ADR 0002 §9):
//! opening the configured backend, and `[storage] offload_after`.
//!
//! Offload: an instance evicted (hibernated, nothing of it running) for
//! `offload_after` has its writable trees (`workspace`, `upper`) archived
//! (store/archive.zig) and put to the backend at
//! `instances/<iid>/workspace.tar.zst` (<iid>: the store identity drawn at
//! spawn, backend.zig); only once the object is stored is the marker
//! `instances/<name>/offloaded.json` written (fsynced, with the archive's
//! size and sha256 and the trees it holds) and the local trees emptied.
//! The agent home stays local (it holds the CLI's credential files, which
//! never leave the host). One instance at a time; the archive and upload
//! run on a worker thread (Job), the instance `transferring` meanwhile.
//!
//! Resume of an offloaded instance (resumeInner, before anything else
//! touches its trees): admission first (the recorded size must fit
//! instance.storage_max and the free part of host.storage), then the
//! object's size is checked (stat) against the marker, it is downloaded
//! (capped at that size) to an unnamed temp file in the data dir and its
//! sha256 checked; only then are the trees emptied and the archive
//! extracted; once that, the marker's removal and the dir are durable, the
//! remote object is deleted. A failed or mismatched download changes
//! nothing locally and keeps the marker.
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
    /// Size and sha256 (hex) of the stored archive: a resume verifies both
    /// before it touches the local trees (review r205).
    archive: u64,
    sha256: []const u8 = "",
    /// The top-level trees the archive holds (a subset of `parts`).
    trees: []const []const u8 = &.{},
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

/// The instance's store identity (backend.zig: keys are scoped by it, never
/// by the reusable name); null = none recorded (spawned before v0.5).
pub fn storeId(m: *Modules, name: []const u8) ?[]const u8 {
    const d = m.idents.get(name) orelse return null;
    return if (sb.validIid(d.iid)) d.iid else null;
}

// ---- transfers off the daemon thread -------------------------------------------------

/// An offload's archive + upload, run on a worker thread so the daemon
/// thread keeps serving. While it runs the instance is `transferring`:
/// resume, destroy, checkpoint ops, exec, turns and processes on it are
/// refused (busy). The worker touches no daemon state: it owns a dup of the
/// instance dir fd, a temp file and a by-value copy of the backend (the
/// S3 client keeps its own error buffer; the allocator is thread-safe).
/// The daemon thread finishes it (marker, freeing the trees) in `tick`.
pub const Job = struct {
    gpa: std.mem.Allocator,
    name: []u8,
    key_buf: [256]u8 = undefined,
    key_len: usize = 0,
    inst: i32,
    tmp: i32,
    b: sb.Backend,
    trees: [parts.len][]const u8 = undefined,
    ntrees: usize = 0,
    // Results (read after `done`).
    bytes: u64 = 0,
    archive: u64 = 0,
    sha: [64]u8 = undefined,
    skipped: bool = false,
    err: ?[]u8 = null,
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn key(j: *const Job) []const u8 {
        return j.key_buf[0..j.key_len];
    }

    fn fail(j: *Job, comptime fmt: []const u8, args: anytype) void {
        j.err = std.fmt.allocPrint(j.gpa, fmt, args) catch null;
        if (j.err == null) j.err = j.gpa.dupe(u8, "out of memory") catch null;
    }

    fn run(j: *Job) void {
        defer j.done.store(true, .release);
        var st: snap.Stats = .{};
        for (parts) |p| {
            var pb: [16]u8 = undefined;
            const pz = std.fmt.bufPrintZ(&pb, "{s}", .{p}) catch continue;
            const d = snap.openDir(j.inst, pz.ptr) catch continue;
            defer snap.closeFd(d);
            j.trees[j.ntrees] = p;
            j.ntrees += 1;
            snap.measure(j.gpa, d, .{}, &st) catch |e| return j.fail("measure: {s}", .{@errorName(e)});
        }
        if (st.entries == 0) {
            j.skipped = true;
            return;
        }
        j.bytes = st.bytes;
        const ps = archive.pack(j.gpa, j.inst, j.tmp, .{ .only = j.trees[0..j.ntrees] }) catch |e| return j.fail("archive: {s}", .{@errorName(e)});
        j.archive = ps.archive;
        j.sha = sb.fileSha256(j.tmp, ps.archive) catch |e| return j.fail("archive checksum: {s}", .{@errorName(e)});
        j.b.put(j.key(), j.tmp, ps.archive) catch |e| {
            const detail = j.b.lastError();
            return j.fail("upload: storage backend {s}: {s}{s}{s}{s}", .{ j.b.name(), @errorName(e), if (detail.len > 0) " (" else "", detail, if (detail.len > 0) ")" else "" });
        };
    }

    fn destroy(j: *Job) void {
        if (j.thread) |th| th.join();
        snap.closeFd(j.inst);
        snap.closeFd(j.tmp);
        if (j.err) |e| j.gpa.free(e);
        j.gpa.free(j.name);
        j.gpa.destroy(j);
    }
};

/// The instance has a transfer running (refuse conflicting ops: busy).
pub fn transferring(m: *Modules, name: []const u8) bool {
    const j = m.xfer orelse return false;
    return std.mem.eql(u8, j.name, name);
}

pub fn busyMessage(a: std.mem.Allocator, name: []const u8) []const u8 {
    return std.fmt.allocPrint(a, "instance '{s}' is transferring to the storage backend (offload running); retry shortly", .{name}) catch "instance is transferring to the storage backend; retry shortly";
}

/// Daemon stop: wait for a running transfer (its upload is kept or not;
/// no marker is written, so nothing local changed).
pub fn shutdown(m: *Modules) void {
    if (m.xfer) |j| {
        j.destroy();
        m.xfer = null;
    }
}

/// Periodic pass (tick): finish a transfer that is done, or start the
/// offload of one instance that is due.
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    if (m.xfer) |j| {
        if (!j.done.load(.acquire)) return;
        finish(m, a, j);
        j.destroy();
        m.xfer = null;
    }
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
        switch (startOffload(m, a, id)) {
            .started => return, // one at a time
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

pub const Start = union(enum) { started, skipped, failed: []const u8 };

/// Start archiving the instance's trees to the backend on a worker thread.
pub fn startOffload(m: *Modules, a: std.mem.Allocator, name: []const u8) Start {
    if (m.xfer != null) return .skipped;
    const iid = storeId(m, name) orelse return .skipped;
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return .{ .failed = e },
    };
    const inst = openInst(m, name) catch return .skipped;
    const tmp = tmpFile(m) catch |e| {
        snap.closeFd(inst);
        return .{ .failed = std.fmt.allocPrint(a, "temp file in the data dir: {s}", .{@errorName(e)}) catch "temp file failed" };
    };
    const j = m.gpa.create(Job) catch {
        snap.closeFd(inst);
        snap.closeFd(tmp);
        return .{ .failed = "out of memory" };
    };
    j.* = .{ .gpa = m.gpa, .name = undefined, .inst = inst, .tmp = tmp, .b = b.* };
    j.name = m.gpa.dupe(u8, name) catch {
        snap.closeFd(inst);
        snap.closeFd(tmp);
        m.gpa.destroy(j);
        return .{ .failed = "out of memory" };
    };
    const k = sb.workspaceKey(&j.key_buf, iid) orelse unreachable; // iid checked
    j.key_len = k.len;
    j.thread = std.Thread.spawn(.{}, Job.run, .{j}) catch |e| {
        j.thread = null;
        j.destroy();
        return .{ .failed = std.fmt.allocPrint(a, "worker thread: {s}", .{@errorName(e)}) catch "worker thread failed" };
    };
    m.xfer = j;
    return .started;
}

/// The daemon-thread half of an offload: the object is stored, so the
/// marker (with its integrity record) is written durably, then the local
/// trees are freed.
fn finish(m: *Modules, a: std.mem.Allocator, j: *Job) void {
    if (j.skipped) return;
    if (j.err) |e| {
        m.say("storage: offload of {s} failed: {s}", .{ j.name, e });
        m.plug_next_ms = loop_mod.wallMs() + 60_000;
        return;
    }
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return m.say("storage: offload of {s}: {s}", .{ j.name, e }),
    };
    const mk: Marker = .{ .key = j.key(), .bytes = j.bytes, .archive = j.archive, .sha256 = &j.sha, .trees = j.trees[0..j.ntrees], .at_ms = loop_mod.wallMs(), .backend = b.name() };
    const text = std.json.Stringify.valueAlloc(a, mk, .{}) catch return;
    snap.writeAtomic(j.inst, marker, text, 0o600) catch |e| {
        b.delete(j.key()) catch {};
        m.say("storage: offload of {s} failed: marker: {s}", .{ j.name, @errorName(e) });
        return;
    };
    // The object is stored and the marker durable: free the local copy.
    for (j.trees[0..j.ntrees]) |p| {
        const pz = a.dupeZ(u8, p) catch continue;
        const d = snap.openDir(j.inst, pz.ptr) catch continue;
        defer snap.closeFd(d);
        snap.clearTree(m.gpa, d) catch |e| m.say("storage: offload {s}: {s} not fully freed ({s}); the archive holds it", .{ j.name, p, @errorName(e) });
    }
    _ = linux.syncfs(j.inst);
    m.stor.markDirty(j.name);
    m.say("storage: offloaded {s} ({d} bytes) to the {s} backend", .{ j.name, j.archive, m.cfg.storage.backend });
}

/// Offload now, on the calling thread (tests and tools; the daemon uses
/// startOffload + tick).
pub fn offloadNow(m: *Modules, a: std.mem.Allocator, name: []const u8) Start {
    const r = startOffload(m, a, name);
    if (r != .started) return r;
    const j = m.xfer.?;
    j.thread.?.join();
    j.thread = null;
    finish(m, a, j);
    j.destroy();
    m.xfer = null;
    return .started;
}

pub const Refusal = struct { code: []const u8, msg: []const u8 };

fn refuse(a: std.mem.Allocator, code: []const u8, comptime fmt: []const u8, args: anytype) Refusal {
    return .{ .code = code, .msg = std.fmt.allocPrint(a, fmt, args) catch "resume refused" };
}

/// Bring an offloaded instance's trees back (resume). null = nothing to do
/// or done; otherwise why the resume is refused (code, message).
///
/// Nothing local is touched until the object is verified: its size (stat,
/// before any download) and then its sha256 must match the marker. The
/// marker and the remote object go only after the extracted trees, the
/// marker's removal and the dir are durable.
pub fn restore(m: *Modules, a: std.mem.Allocator, name: []const u8) ?Refusal {
    if (transferring(m, name)) return .{ .code = protocol.code.busy, .msg = busyMessage(a, name) };
    const mk = readMarker(m, a, name) orelse {
        if (!isOffloaded(m, name)) return null;
        return refuse(a, protocol.code.internal, "instance '{s}' is offloaded but its marker (instances/{s}/{s}) cannot be read", .{ name, name, marker });
    };
    if (mk.sha256.len != 64)
        return refuse(a, protocol.code.internal, "resume refused: the offload marker of '{s}' has no integrity record (sha256); the archive {s} is kept on the backend", .{ name, mk.key });
    // Admission: the trees come back whole.
    const meta = m.st.get(name) catch return null;
    if (meta.storage_max > 0 and mk.bytes > meta.storage_max)
        return refuse(a, protocol.code.limit_reached, "resume refused: the offloaded workspace of '{s}' needs {d} bytes, more than its storage_max ({d})", .{ name, mk.bytes, meta.storage_max });
    const cap = m.cfg.host.storage;
    const used = m.stor.hostUsed();
    if (cap > 0 and used +| mk.bytes > cap)
        return refuse(a, protocol.code.limit_reached, "resume refused: downloading the offloaded workspace of '{s}' needs {d} bytes; host.storage has {d} of {d} free. Free space (destroy instances, remove checkpoints) or raise host.storage", .{ name, mk.bytes, cap -| used, cap });
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return .{ .code = protocol.code.internal, .msg = e },
    };
    const replaced = "resume refused: the offloaded archive of '{s}' on the backend ({s}) does not match the one uploaded ({s}); nothing local was changed and the instance stays offloaded. Restore the original object or destroy the instance";
    // Size first, before any byte is downloaded.
    const so = b.stat(mk.key) catch |e| return .{ .code = protocol.code.internal, .msg = plugError(a, b, "resume: stat of the offloaded workspace", e) };
    const s = so orelse return refuse(a, protocol.code.not_found, "resume refused: the offloaded workspace of '{s}' ({s}) is missing from the {s} backend; the instance stays offloaded", .{ name, mk.key, b.name() });
    if (s.size != mk.archive) return refuse(a, protocol.code.invalid_state, replaced, .{ name, mk.key, std.fmt.allocPrint(a, "size {d}, expected {d}", .{ s.size, mk.archive }) catch "size differs" });
    const tmp = tmpFile(m) catch |e| return refuse(a, protocol.code.internal, "resume: temp file in the data dir: {s}", .{@errorName(e)});
    defer snap.closeFd(tmp);
    const got = b.get(mk.key, tmp, mk.archive) catch |e| return switch (e) {
        error.TooLarge => refuse(a, protocol.code.invalid_state, replaced, .{ name, mk.key, "it grew while downloading" }),
        error.NotFound => .{ .code = protocol.code.not_found, .msg = plugError(a, b, "resume: downloading the offloaded workspace", e) },
        else => .{ .code = protocol.code.internal, .msg = plugError(a, b, "resume: downloading the offloaded workspace", e) },
    };
    if (got != mk.archive) return refuse(a, protocol.code.invalid_state, replaced, .{ name, mk.key, "short download" });
    const sha = sb.fileSha256(tmp, got) catch |e| return refuse(a, protocol.code.internal, "resume: checksum of the download: {s}", .{@errorName(e)});
    if (!std.mem.eql(u8, &sha, mk.sha256)) return refuse(a, protocol.code.invalid_state, replaced, .{ name, mk.key, "sha256 differs" });
    _ = linux.lseek(tmp, 0, 0);
    const inst = openInst(m, name) catch |e| return refuse(a, protocol.code.internal, "resume: open instance dir: {s}", .{@errorName(e)});
    defer snap.closeFd(inst);
    const trees: []const []const u8 = if (mk.trees.len > 0) mk.trees else &parts;
    for (trees) |p| if (!isPart(p)) return refuse(a, protocol.code.internal, "resume refused: the offload marker of '{s}' names an unknown tree '{s}'", .{ name, p[0..@min(p.len, 32)] });
    for (trees) |p| {
        const pz = a.dupeZ(u8, p) catch continue;
        const d = snap.makeDir(inst, pz.ptr, 0o700) catch continue;
        defer snap.closeFd(d);
        snap.clearTree(m.gpa, d) catch {};
    }
    const room: u64 = if (cap > 0) cap -| used else std.math.maxInt(u64);
    // Verified as the archive this host uploaded: its owners and overlay
    // attributes are kept (an upper dir needs trusted.overlay.*); set-id
    // bits and devices never come back (archive.zig).
    _ = archive.unpack(m.gpa, tmp, inst, .{ .chown = linux.geteuid() == 0, .overlay_xattrs = true, .only = trees, .max_bytes = room }) catch |e|
        return refuse(a, if (e == error.OverBudget or e == error.NoSpaceLeft) protocol.code.limit_reached else protocol.code.internal, "resume: extracting the offloaded workspace failed ({s}); the archive is kept on the backend and the instance stays offloaded", .{@errorName(e)});
    // Durable locally before the remote copy may go (r205).
    if (!ok(linux.syncfs(inst))) return refuse(a, protocol.code.internal, "resume: syncing the restored workspace of '{s}' failed; the instance stays offloaded and the archive is kept", .{name});
    if (!ok(linux.unlinkat(inst, marker, 0))) return .{ .code = protocol.code.internal, .msg = "resume: cannot remove the offload marker; the archive is kept on the backend" };
    if (!ok(linux.fsync(inst))) {
        m.say("storage: {s} restored, but the marker removal is not durable (fsync failed); remote {s} kept", .{ name, mk.key });
    } else {
        b.delete(mk.key) catch |e| m.say("storage: {s} restored; remote {s} not deleted ({s})", .{ name, mk.key, @errorName(e) });
    }
    m.stor.markDirty(name);
    m.say("storage: restored the offloaded workspace of {s} ({d} bytes)", .{ name, mk.bytes });
    return null;
}

fn isPart(p: []const u8) bool {
    for (parts) |x| if (std.mem.eql(u8, x, p)) return true;
    return false;
}

/// destroy, before the local state goes: the remote key of an offloaded
/// workspace (copied into `a`), or null.
pub fn remoteKey(m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    const mk = readMarker(m, a, name) orelse return null;
    return mk.key;
}

/// destroy, after the local destroy committed: the remote copy goes too
/// (best effort, logged).
pub fn dropRemote(m: *Modules, a: std.mem.Allocator, name: []const u8, key: []const u8) void {
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return m.say("storage: destroy {s}: remote {s} not deleted ({s})", .{ name, key, e }),
    };
    b.delete(key) catch |e| return m.say("storage: destroy {s}: remote {s} not deleted ({s})", .{ name, key, @errorName(e) });
    m.say("storage: destroy {s}: remote {s} deleted", .{ name, key });
}
