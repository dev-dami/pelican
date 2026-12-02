//! The StorageBackend plug in the daemon (card p6-store, ADR 0002 §9):
//! opening the configured backend, `[storage] offload_after`, and the
//! worker threads every backend transfer runs on.
//!
//! Offload: an instance evicted (hibernated, nothing of it running) for
//! `offload_after` has its writable trees (`workspace`, `upper`) archived
//! (store/archive.zig) and put to the backend at
//! `instances/<iid>/workspace.tar.zst` (<iid>: the store identity drawn at
//! spawn, backend.zig). Before the upload an intent record
//! (`offload-intent.json`, key) is fsynced; once the object is stored and
//! its size checked (stat), the marker `instances/<name>/offloaded.json`
//! is written (file and dir fsynced, with the archive's size and sha256
//! and the trees it holds), the local trees emptied and the intent
//! dropped. An intent found without a marker at start (a crash between the
//! upload and the marker) has its object deleted. The agent home stays
//! local (it holds the CLI's credential files, which never leave the
//! host). One offload at a time.
//!
//! Resume of an offloaded instance (resumeInner, before anything else
//! touches its trees): admission first (the recorded size must fit
//! instance.storage_max and the free part of host.storage), then, on a
//! worker, the object's size is checked (stat) against the marker, it is
//! downloaded (capped at that size) to an unnamed temp file in the data
//! dir and its sha256 checked; only then are the trees emptied and the
//! archive extracted; once that, the marker's removal and the dir are
//! durable, the remote object is deleted. A failed or mismatched download
//! changes nothing locally and keeps the marker. The client's `resume`
//! waits (deferred reply, server.zig) while the daemon thread serves on.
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
const be = @import("backend.zig");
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

/// The configured backend, opened on first use and kept. It owns deep
/// copies of every config string it keeps (review r211: a reload frees the
/// config arena); the storage.* keys are restart keys, so a reload never
/// needs a new one. Workers get their own copy (`Backend.clone`).
pub fn backend(m: *Modules, a: std.mem.Allocator) Open {
    if (m.plug) |*b| return .{ .ok = b };
    const st = m.cfg.storage;
    if (std.mem.eql(u8, st.backend, "s3")) {
        const creds = s3Creds(m, a) catch |e| return .{ .err = std.fmt.allocPrint(a, "storage.s3 credentials cannot be read ({s}): {s}", .{
            @errorName(e),
            if (st.@"s3.credentials".len > 0) "check the [secrets] entry (value \"<key id>:<secret key>\", file 0600 owned by the daemon user, or from_env)" else "check storage.s3.credentials_file (0600, owned by the daemon user, [default] aws_access_key_id / aws_secret_access_key)",
        }) catch "storage.s3 credentials cannot be read" };
        defer {
            std.crypto.secureZero(u8, @constCast(creds.secret_key));
            std.crypto.secureZero(u8, @constCast(creds.access_key));
        }
        const x = store.backend.s3.S3.initOwned(m.gpa, .{
            .endpoint = st.@"s3.endpoint",
            .bucket = st.@"s3.bucket",
            .region = st.@"s3.region",
            .prefix = st.@"s3.prefix",
            .path_style = st.@"s3.path_style",
            .part_size = st.@"s3.part_size",
            .creds = creds,
            .io = m.io,
        }) catch |e| return .{ .err = if (e == error.OutOfMemory) "out of memory" else "storage.s3.endpoint is not valid" };
        m.plug = .{ .s3 = x };
    } else {
        const fd = snap.makeDir(m.data_fd, "store", 0o700) catch |e| return .{ .err = std.fmt.allocPrint(a, "cannot open the local store <data_dir>/store ({s})", .{@errorName(e)}) catch "cannot open the local store" };
        m.plug = .{ .local = store.backend.local.Local.init(m.gpa, fd) };
    }
    return .{ .ok = &m.plug.? };
}

/// Keys copied into `a` (the backend takes its own copies; the caller
/// wipes these).
fn s3Creds(m: *Modules, a: std.mem.Allocator) !store.backend.s3.Creds {
    const st = m.cfg.storage;
    if (st.@"s3.credentials".len > 0) {
        for (m.cfg.secrets) |s| if (std.mem.eql(u8, s.name, st.@"s3.credentials")) {
            const v = try egress.secrets.readValue(a, s);
            defer std.crypto.secureZero(u8, v);
            const c = store.backend.s3.parseKeyPair(v) orelse return error.BadFormat;
            return .{ .access_key = try a.dupe(u8, c.access_key), .secret_key = try a.dupe(u8, c.secret_key) };
        };
        return error.Missing;
    }
    const text = try readPrivate(a, st.@"s3.credentials_file");
    defer std.crypto.secureZero(u8, text);
    const c = store.backend.s3.parseCredentialsFile(text) orelse return error.BadFormat;
    return .{ .access_key = try a.dupe(u8, c.access_key), .secret_key = try a.dupe(u8, c.secret_key) };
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

pub fn openInst(m: *Modules, name: []const u8) !i32 {
    var b: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&b, "instances/{s}", .{name}) catch return error.BadPath;
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (!ok(r)) return snap.errOf(r);
    return @intCast(r);
}

pub const Marker = struct {
    key: []const u8,
    /// Bytes the trees took on disk (allocated blocks).
    bytes: u64,
    /// File data + PAX header bytes in the archive: what the extraction
    /// charges (r215). A resume needs back max(bytes, logical); 0 = a
    /// marker from before this field (bytes is all there is).
    logical: u64 = 0,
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

/// Why an op that touches the workspace or upper dir is refused while the
/// instance is transferring (busy) or offloaded (resume first); null = it
/// may go on (review r211: a write accepted after an offload would be
/// wiped by the resume).
pub fn treeRefusal(m: *Modules, a: std.mem.Allocator, name: []const u8, what: []const u8) ?protocol.ErrorBody {
    if (transferring(m, name)) return .{ .code = protocol.code.busy, .message = busyMessage(a, name) };
    if (isOffloaded(m, name)) return .{ .code = protocol.code.invalid_state, .message = std.fmt.allocPrint(a, "{s} refused: instance '{s}' is offloaded to the storage backend; `pelican resume {s}` brings its workspace back first", .{ what, name, name }) catch "instance offloaded; resume it first" };
    return null;
}

// ---- transfers off the daemon thread -------------------------------------------------

/// A transfer run on a worker thread so the daemon thread keeps serving:
/// an offload (archive + upload), the resume of an offloaded instance
/// (download, verify, extract) and checkpoint export / import
/// (checkpoint.zig). While it runs its instance is `transferring`: resume,
/// destroy, checkpoint ops, exec, read/write, turns and processes on it are
/// refused (busy). The worker touches no daemon state: it owns a dup of the
/// instance dir fd, a temp file and its own deep copy of the backend (a
/// config reload never reaches it; review r211). The daemon thread finishes
/// it, and a job with a `token` answers the client request that waits on
/// it (deferred reply, server.zig).
pub const Job = struct {
    gpa: std.mem.Allocator,
    kind: Kind,
    name: []u8,
    /// The waiting client request (server token); 0 = nobody waits.
    token: u64 = 0,
    inst: i32,
    tmp: i32,
    b: sb.Backend,
    key_buf: [256]u8 = undefined,
    key_len: usize = 0,
    // offload / restore: the trees
    trees: [parts.len][]const u8 = undefined,
    ntrees: usize = 0,
    bytes: u64 = 0,
    /// offload: file data + PAX bytes the archive holds (pack stats).
    logical: u64 = 0,
    /// offload: the instance's storage_max (0 = none): an archive that
    /// would not fit back is never uploaded.
    cap: u64 = 0,
    archive: u64 = 0,
    sha: [64]u8 = undefined,
    /// The instance owner (the per-owner transfer cap counts by it).
    owner: u32 = 0,
    /// restore: host headroom this job reserved (released when it ends).
    reserved: u64 = 0,
    /// offload: nothing to archive; restore: the remote copy was deleted.
    skipped: bool = false,
    // restore: what the marker promises, and the extraction budget
    want_size: u64 = 0,
    want_sha: [64]u8 = undefined,
    room: u64 = std.math.maxInt(u64),
    /// Results (read after `done`). `err_code`: the protocol code of `err`.
    err: ?[]u8 = null,
    err_code: []const u8 = protocol.code.internal,
    /// Daemon stop: the worker stops between parts / entries (review r211).
    cancel: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    efd: i32 = -1,
    /// checkpoint.zig's export / import: its state, worker and finisher.
    ctx: ?*anyopaque = null,
    ext: ?*const Ext = null,

    pub const Kind = enum { offload, restore, export_ck, import_ck };

    /// A transfer kind defined elsewhere (checkpoint export / import).
    pub const Ext = struct {
        run: *const fn (j: *Job) void,
        /// Daemon thread, after `done`: the reply (a deferred one is sent
        /// as is).
        finish: *const fn (j: *Job, m: *Modules, a: std.mem.Allocator) be.Outcome(std.json.Value),
        free: *const fn (j: *Job) void,
    };

    pub fn key(j: *const Job) []const u8 {
        return j.key_buf[0..j.key_len];
    }

    pub fn setKey(j: *Job, k: []const u8) void {
        const n = @min(k.len, j.key_buf.len);
        @memcpy(j.key_buf[0..n], k[0..n]);
        j.key_len = n;
    }

    pub fn canceled(j: *const Job) bool {
        return j.cancel.load(.acquire);
    }

    pub fn fail(j: *Job, code: []const u8, comptime fmt: []const u8, args: anytype) void {
        if (j.err) |e| j.gpa.free(e);
        j.err_code = code;
        j.err = std.fmt.allocPrint(j.gpa, fmt, args) catch null;
        if (j.err == null) j.err = j.gpa.dupe(u8, "out of memory") catch null;
    }

    /// "<what>: storage backend <name>: <error>[ (<detail>)]".
    pub fn failPlug(j: *Job, code: []const u8, what: []const u8, e: anyerror) void {
        const detail = j.b.lastError();
        j.fail(code, "{s}: storage backend {s}: {s}{s}{s}{s}", .{ what, j.b.name(), @errorName(e), if (detail.len > 0) " (" else "", detail, if (detail.len > 0) ")" else "" });
    }

    fn main(j: *Job) void {
        switch (j.kind) {
            .offload => j.runOffload(),
            .restore => j.runRestore(),
            .export_ck, .import_ck => j.ext.?.run(j),
        }
        j.done.store(true, .release);
        if (j.efd >= 0) {
            const one: u64 = 1;
            _ = linux.write(j.efd, std.mem.asBytes(&one), 8);
        }
    }

    fn runOffload(j: *Job) void {
        var st: snap.Stats = .{};
        for (parts) |p| {
            var pb: [16]u8 = undefined;
            const pz = std.fmt.bufPrintZ(&pb, "{s}", .{p}) catch continue;
            const d = snap.openDir(j.inst, pz.ptr) catch continue;
            defer snap.closeFd(d);
            j.trees[j.ntrees] = p;
            j.ntrees += 1;
            snap.measure(j.gpa, d, .{}, &st) catch |e| return j.fail(protocol.code.internal, "measure: {s}", .{@errorName(e)});
        }
        if (st.entries == 0) {
            j.skipped = true;
            return;
        }
        j.bytes = st.bytes;
        // The packer refuses whatever the unpacker would (archive.zig
        // limits): an archive that cannot come back never replaces the trees.
        const ps = archive.pack(j.gpa, j.inst, j.tmp, .{ .only = j.trees[0..j.ntrees], .cancel = &j.cancel }) catch |e| return j.fail(protocol.code.internal, "archive: {s}", .{@errorName(e)});
        j.archive = ps.archive;
        j.logical = ps.data +| ps.meta;
        // What the extraction would charge (data + PAX, not allocated
        // blocks) must fit the instance cap, or the resume could never
        // succeed: refused before anything is uploaded, local trees kept.
        if (!fitsCap(j.cap, j.logical))
            return j.fail(protocol.code.limit_reached, "offload refused: the workspace holds {d} bytes of data and metadata, more than the instance's storage_max ({d}); a resume could not extract it. The local workspace is kept", .{ j.logical, j.cap });
        j.sha = sb.fileSha256(j.tmp, ps.archive) catch |e| return j.fail(protocol.code.internal, "archive checksum: {s}", .{@errorName(e)});
        // The intent first: a crash between the upload and the marker
        // leaves a record of the object, swept at start (review r211).
        writeIntent(j.gpa, j.inst, j.key()) catch |e| return j.fail(protocol.code.internal, "intent record: {s}", .{@errorName(e)});
        j.b.put(j.key(), j.tmp, ps.archive) catch |e| {
            j.failPlug(protocol.code.internal, "upload", e);
            j.dropObject();
            return;
        };
        // Durable on the backend: the object is there, with the size sent.
        const so = j.b.stat(j.key()) catch |e| {
            j.failPlug(protocol.code.internal, "upload check (stat)", e);
            j.dropObject();
            return;
        };
        const sz = if (so) |x| x.size else 0;
        if (so == null or sz != ps.archive) {
            j.fail(protocol.code.internal, "upload check: the stored object is {s} ({d} bytes, {d} sent)", .{ if (so == null) "missing" else "short", sz, ps.archive });
            j.dropObject();
            return;
        }
    }

    /// A failed offload: the remote object goes, then the intent (kept when
    /// the delete fails: the start sweep retries).
    fn dropObject(j: *Job) void {
        j.b.setCancel(null);
        j.b.delete(j.key()) catch return;
        dropIntent(j.inst);
    }

    fn runRestore(j: *Job) void {
        const replaced = "resume refused: the offloaded archive of '{s}' on the backend ({s}) does not match the one uploaded ({s}); nothing local was changed and the instance stays offloaded. Restore the original object or destroy the instance";
        const so = j.b.stat(j.key()) catch |e| return j.failPlug(protocol.code.internal, "resume: stat of the offloaded workspace", e);
        const s = so orelse return j.fail(protocol.code.not_found, "resume refused: the offloaded workspace of '{s}' ({s}) is missing from the {s} backend; the instance stays offloaded", .{ j.name, j.key(), j.b.name() });
        if (s.size != j.want_size) return j.fail(protocol.code.invalid_state, replaced, .{ j.name, j.key(), "size differs" });
        const got = j.b.get(j.key(), j.tmp, j.want_size) catch |e| return switch (e) {
            error.TooLarge => j.fail(protocol.code.invalid_state, replaced, .{ j.name, j.key(), "it grew while downloading" }),
            error.NotFound => j.failPlug(protocol.code.not_found, "resume: downloading the offloaded workspace", e),
            else => j.failPlug(protocol.code.internal, "resume: downloading the offloaded workspace", e),
        };
        if (got != j.want_size) return j.fail(protocol.code.invalid_state, replaced, .{ j.name, j.key(), "short download" });
        const sha = sb.fileSha256(j.tmp, got) catch |e| return j.fail(protocol.code.internal, "resume: checksum of the download: {s}", .{@errorName(e)});
        if (!std.mem.eql(u8, &sha, &j.want_sha)) return j.fail(protocol.code.invalid_state, replaced, .{ j.name, j.key(), "sha256 differs" });
        if (j.canceled()) return j.fail(protocol.code.internal, "resume canceled (daemon stopping); the instance stays offloaded", .{});
        _ = linux.lseek(j.tmp, 0, 0);
        const trees = j.trees[0..j.ntrees];
        for (trees) |p| {
            var pb: [16]u8 = undefined;
            const pz = std.fmt.bufPrintZ(&pb, "{s}", .{p}) catch continue;
            const d = snap.makeDir(j.inst, pz.ptr, 0o700) catch continue;
            defer snap.closeFd(d);
            snap.clearTree(j.gpa, d) catch {};
        }
        // Verified as the archive this host uploaded: its owners and overlay
        // attributes are kept (an upper dir needs trusted.overlay.*); set-id
        // bits and devices never come back (archive.zig). A cancel or a
        // failure leaves the marker: the next resume starts over.
        _ = archive.unpack(j.gpa, j.tmp, j.inst, .{ .chown = linux.geteuid() == 0, .overlay_xattrs = true, .only = trees, .max_bytes = j.room, .cancel = &j.cancel }) catch |e|
            return j.fail(if (e == error.OverBudget or e == error.NoSpaceLeft) protocol.code.limit_reached else protocol.code.internal, "resume: extracting the offloaded workspace failed ({s}); the archive is kept on the backend and the instance stays offloaded", .{@errorName(e)});
        // Durable locally before the remote copy may go (r205).
        if (!ok(linux.syncfs(j.inst))) return j.fail(protocol.code.internal, "resume: syncing the restored workspace of '{s}' failed; the instance stays offloaded and the archive is kept", .{j.name});
        if (!ok(linux.unlinkat(j.inst, marker, 0))) return j.fail(protocol.code.internal, "resume: cannot remove the offload marker; the archive is kept on the backend", .{});
        if (!ok(snap.fsyncDir(j.inst))) return; // restored; the remote copy is kept (logged)
        j.b.setCancel(null);
        j.b.delete(j.key()) catch return;
        j.skipped = true;
    }

    pub fn destroy(j: *Job) void {
        if (j.thread) |th| th.join();
        j.thread = null;
        if (j.ext) |x| x.free(j);
        snap.closeFd(j.inst);
        snap.closeFd(j.tmp);
        j.b.deinit();
        if (j.err) |e| j.gpa.free(e);
        j.gpa.free(j.name);
        j.gpa.destroy(j);
    }
};

pub const NewJob = union(enum) { ok: *Job, err: []const u8 };

/// A new job on `name` (its instance dir dup'd, a temp file, a deep copy
/// of the backend). Not started.
pub fn newJob(m: *Modules, a: std.mem.Allocator, kind: Job.Kind, name: []const u8) NewJob {
    const b = switch (backend(m, a)) {
        .ok => |x| x,
        .err => |e| return .{ .err = e },
    };
    const inst = openInst(m, name) catch |e| return .{ .err = std.fmt.allocPrint(a, "open instance dir: {s}", .{@errorName(e)}) catch "open instance dir failed" };
    const tmp = tmpFile(m) catch |e| {
        snap.closeFd(inst);
        return .{ .err = std.fmt.allocPrint(a, "temp file in the data dir: {s}", .{@errorName(e)}) catch "temp file failed" };
    };
    var bc = b.clone(m.gpa) catch {
        snap.closeFd(inst);
        snap.closeFd(tmp);
        return .{ .err = "out of memory (backend copy)" };
    };
    const nm = m.gpa.dupe(u8, name) catch {
        bc.deinit();
        snap.closeFd(inst);
        snap.closeFd(tmp);
        return .{ .err = "out of memory" };
    };
    const j = m.gpa.create(Job) catch {
        m.gpa.free(nm);
        bc.deinit();
        snap.closeFd(inst);
        snap.closeFd(tmp);
        return .{ .err = "out of memory" };
    };
    j.* = .{ .gpa = m.gpa, .kind = kind, .name = nm, .inst = inst, .tmp = tmp, .b = bc, .efd = m.xfer_efd, .owner = m.owners.get(name) orelse 0 };
    j.b.setCancel(&j.cancel);
    return .{ .ok = j };
}

/// Start `j` on a worker thread and track it (its instance is
/// `transferring` from now on). On failure `j` is freed.
pub fn startJob(m: *Modules, a: std.mem.Allocator, j: *Job) ?[]const u8 {
    // A job a client waits on needs the completion eventfd the server
    // watches (made at server init); never one made later and unwatched.
    if (j.token != 0 and m.xfer_efd < 0) {
        j.destroy();
        return "deferred storage transfers are unavailable (the completion eventfd was not created at start)";
    }
    m.xfers.ensureUnusedCapacity(m.gpa, 1) catch {
        j.destroy();
        return "out of memory";
    };
    j.thread = std.Thread.spawn(.{}, Job.main, .{j}) catch |e| {
        j.thread = null;
        j.destroy();
        return std.fmt.allocPrint(a, "worker thread: {s}", .{@errorName(e)}) catch "worker thread failed";
    };
    m.xfers.appendAssumeCapacity(j);
    return null;
}

/// Run `j` on the calling thread and free it (no deferred reply possible:
/// in-process callers and tests).
pub fn runInline(m: *Modules, a: std.mem.Allocator, j: *Job) be.Outcome(std.json.Value) {
    j.efd = -1;
    Job.main(j);
    const r = finishJob(m, a, j);
    j.destroy();
    return r;
}

/// The eventfd workers ring, made once when the server starts (the
/// server watches it); -1 = it could not be made (the server then fails
/// to start). Jobs never make one of their own (r215).
pub fn eventFd(m: *Modules) i32 {
    if (m.xfer_efd >= 0) return m.xfer_efd;
    const r = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (!ok(r)) return -1;
    m.xfer_efd = @intCast(r);
    return m.xfer_efd;
}

// ---- admission (r215) ----------------------------------------------------------------

/// Why a new transfer is refused (busy), or null: `total` jobs run (cap
/// `max_total`), `of_owner` of them for the instance's owner (cap
/// `max_owner`; an admin owner is exempt from that one).
pub fn admitCheck(a: std.mem.Allocator, total: usize, max_total: u32, of_owner: usize, max_owner: u32, admin: bool) ?[]const u8 {
    if (total >= max_total)
        return std.fmt.allocPrint(a, "too many storage transfers in progress ({d}/{d}); retry shortly", .{ total, max_total }) catch "too many storage transfers in progress";
    if (!admin and of_owner >= max_owner)
        return std.fmt.allocPrint(a, "too many storage transfers in progress ({d}/{d}) for this instance owner; retry shortly", .{ of_owner, max_owner }) catch "too many storage transfers in progress";
    return null;
}

/// Before any work: the busy message when the daemon-wide or per-owner cap
/// is reached for a new transfer on `name`.
pub fn admit(m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    const owner = m.owners.get(name) orelse 0;
    var of_owner: usize = 0;
    for (m.xfers.items) |j| if (j.owner == owner) {
        of_owner += 1;
    };
    return admitCheck(a, m.xfers.items.len, m.cfg.storage.max_transfers, of_owner, m.cfg.storage.max_transfers_per_owner, Modules.isAdmin(owner));
}

/// Host headroom `need` fits beside what is used and what running resumes
/// already reserved (cap 0 = unlimited).
pub fn fitsHost(cap: u64, used: u64, reserved: u64, need: u64) bool {
    return cap == 0 or used +| reserved +| need <= cap;
}

/// An archive that extracts to `logical` bytes fits an instance cap (0 = none).
pub fn fitsCap(cap: u64, logical: u64) bool {
    return cap == 0 or logical <= cap;
}

test "p6-store r215: transfer caps, owner exemption, reservation arithmetic" {
    const t = std.testing;
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try t.expect(admitCheck(a, 1, 4, 1, 2, false) == null);
    // Daemon-wide cap.
    const w = admitCheck(a, 4, 4, 0, 2, false).?;
    try t.expect(std.mem.indexOf(u8, w, "too many storage transfers in progress (4/4)") != null);
    // Per-owner cap; an admin owner is exempt.
    const o = admitCheck(a, 2, 4, 2, 2, false).?;
    try t.expect(std.mem.indexOf(u8, o, "too many storage transfers in progress (2/2)") != null);
    try t.expect(admitCheck(a, 2, 4, 2, 2, true) == null);
    // The daemon-wide cap still binds an admin.
    try t.expect(admitCheck(a, 4, 4, 4, 2, true) != null);
    // Two resumes of 60 on a host with 100 free: the second does not fit
    // beside the first one's reservation.
    var reserved: u64 = 0;
    try t.expect(fitsHost(100, 0, reserved, 60));
    reserved += 60;
    try t.expect(!fitsHost(100, 0, reserved, 60));
    reserved -|= 60; // job ended
    try t.expect(fitsHost(100, 0, reserved, 60));
    try t.expect(fitsHost(0, 1 << 60, 1 << 60, 1 << 60)); // no cap
    // The instance cap against logical (data + PAX) bytes.
    try t.expect(fitsCap(0, 1 << 60));
    try t.expect(fitsCap(1000, 1000));
    try t.expect(!fitsCap(1000, 1001));
}

/// The instance has a transfer running (refuse conflicting ops: busy).
pub fn transferring(m: *Modules, name: []const u8) bool {
    for (m.xfers.items) |j| if (std.mem.eql(u8, j.name, name)) return true;
    return false;
}

fn offloadRunning(m: *Modules) bool {
    for (m.xfers.items) |j| if (j.kind == .offload) return true;
    return false;
}

pub fn busyMessage(a: std.mem.Allocator, name: []const u8) []const u8 {
    return std.fmt.allocPrint(a, "instance '{s}' is transferring to or from the storage backend (offload, resume download or checkpoint export/import running); retry shortly", .{name}) catch "instance is transferring to or from the storage backend; retry shortly";
}

/// Daemon stop: every running transfer is told to stop (between parts,
/// files or archive entries; a multipart upload is aborted) and joined.
/// Nothing local was replaced by an unfinished job: an offload writes its
/// marker and frees the trees only when finished on the daemon thread (its
/// intent makes the next start delete an uploaded object), a resume keeps
/// the marker until its trees are back and durable. A blocked network
/// read ends within the client timeout (30 s).
pub fn shutdown(m: *Modules) void {
    for (m.xfers.items) |j| j.cancel.store(true, .release);
    for (m.xfers.items) |j| j.destroy();
    m.xfers.deinit(m.gpa);
    m.xfers = .empty;
    m.xfer_reserved = 0;
    if (m.xfer_efd >= 0) snap.closeFd(m.xfer_efd);
    m.xfer_efd = -1;
}

/// A finished job's reply, for the server (deferred replies).
pub const Done = be.DeferredDone;

/// Finish the jobs that are done (daemon thread). Those a client waits on
/// are finished only when `out` is given (the server's deferred-reply
/// pass); their replies go there.
pub fn reap(m: *Modules, a: std.mem.Allocator, out: ?*std.ArrayList(Done)) void {
    if (out != null and m.xfer_efd >= 0) {
        var v: u64 = 0;
        _ = linux.read(m.xfer_efd, std.mem.asBytes(&v), 8);
    }
    var i: usize = 0;
    while (i < m.xfers.items.len) {
        const j = m.xfers.items[i];
        if (!j.done.load(.acquire) or (j.token != 0 and out == null)) {
            i += 1;
            continue;
        }
        // Off the list first: the instance is no longer transferring
        // while its finisher runs (a resume continues into resumeInner).
        _ = m.xfers.orderedRemove(i);
        m.xfer_reserved -|= j.reserved;
        j.reserved = 0;
        if (j.thread) |th| th.join();
        j.thread = null;
        const r = finishJob(m, a, j);
        if (j.token != 0) if (out) |o| o.append(a, .{ .token = j.token, .result = r }) catch {};
        j.destroy();
    }
}

fn finishJob(m: *Modules, a: std.mem.Allocator, j: *Job) be.Outcome(std.json.Value) {
    return switch (j.kind) {
        .offload => blk: {
            finishOffload(m, a, j);
            break :blk .{ .ok = .null };
        },
        .restore => finishRestore(m, a, j),
        .export_ck, .import_ck => j.ext.?.finish(j, m, a),
    };
}

/// Periodic pass (tick): finish transfers that are done, sweep crash
/// intents once, or start the offload of one instance that is due.
pub fn tick(m: *Modules, a: std.mem.Allocator) void {
    reap(m, a, null);
    if (!m.intents_swept and m.xfers.items.len == 0) sweepIntents(m, a);
    const after = m.cfg.storage.offload_after_ms;
    if (after == 0) return;
    if (offloadRunning(m)) return;
    const now = loop_mod.wallMs();
    if (now < m.plug_next_ms) return;
    m.plug_next_ms = now + pass_every_ms;
    const ids = m.st.reg.list(a) catch return;
    for (ids) |id| {
        const meta = m.st.get(id) catch continue;
        if (meta.state != .evicted) continue;
        if (now - meta.state_changed_ms < @as(i64, @intCast(@min(after, std.math.maxInt(i63))))) continue;
        if (m.procs.contains(id) or m.adopted.contains(id) or m.pendingIndex(id) != null) continue;
        if (isOffloaded(m, id) or transferring(m, id)) continue;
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

fn offloadJob(m: *Modules, a: std.mem.Allocator, name: []const u8) union(enum) { ok: *Job, skip, err: []const u8 } {
    if (offloadRunning(m) or transferring(m, name)) return .skip;
    // At a cap the pass waits for a slot (not a failure).
    if (admit(m, a, name) != null) return .skip;
    const iid = storeId(m, name) orelse return .skip;
    const j = switch (newJob(m, a, .offload, name)) {
        .ok => |x| x,
        .err => |e| return .{ .err = e },
    };
    const k = sb.workspaceKey(&j.key_buf, iid) orelse unreachable; // iid checked
    j.key_len = k.len;
    j.cap = if (m.st.get(name)) |meta| meta.storage_max else |_| 0;
    return .{ .ok = j };
}

/// Start archiving the instance's trees to the backend on a worker thread.
pub fn startOffload(m: *Modules, a: std.mem.Allocator, name: []const u8) Start {
    const j = switch (offloadJob(m, a, name)) {
        .ok => |x| x,
        .skip => return .skipped,
        .err => |e| return .{ .failed = e },
    };
    if (startJob(m, a, j)) |e| return .{ .failed = e };
    return .started;
}

/// Offload now, on the calling thread (tests and tools; the daemon uses
/// startOffload + tick).
pub fn offloadNow(m: *Modules, a: std.mem.Allocator, name: []const u8) Start {
    const j = switch (offloadJob(m, a, name)) {
        .ok => |x| x,
        .skip => return .skipped,
        .err => |e| return .{ .failed = e },
    };
    _ = runInline(m, a, j);
    return .started;
}

/// The daemon-thread half of an offload: the object is stored and checked
/// (stat), so the marker (with its integrity record) is written durably
/// (file and dir fsynced: writeAtomic fails otherwise), then the local
/// trees are freed and the intent dropped.
fn finishOffload(m: *Modules, a: std.mem.Allocator, j: *Job) void {
    if (j.skipped) return;
    if (j.err) |e| {
        m.say("storage: offload of {s} failed: {s}; the local workspace is kept", .{ j.name, e });
        m.plug_next_ms = loop_mod.wallMs() + 60_000;
        return;
    }
    if (j.canceled()) return; // the intent stays: swept at the next start
    const mk: Marker = .{ .key = j.key(), .bytes = j.bytes, .logical = j.logical, .archive = j.archive, .sha256 = &j.sha, .trees = j.trees[0..j.ntrees], .at_ms = loop_mod.wallMs(), .backend = j.b.name() };
    const text = std.json.Stringify.valueAlloc(a, mk, .{}) catch return j.dropObject();
    snap.writeAtomic(j.inst, marker, text, 0o600) catch |e| {
        // Not durable: the marker goes (the trees are kept), then the object.
        _ = linux.unlinkat(j.inst, marker, 0);
        _ = snap.fsyncDir(j.inst);
        j.dropObject();
        m.say("storage: offload of {s} failed: marker: {s}; the local workspace is kept", .{ j.name, @errorName(e) });
        m.plug_next_ms = loop_mod.wallMs() + 60_000;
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
    dropIntent(j.inst);
    m.stor.markDirty(j.name);
    m.say("storage: offloaded {s} ({d} bytes) to the {s} backend", .{ j.name, j.archive, j.b.name() });
}

// ---- intents (review r211) ---------------------------------------------------------

/// `instances/<name>/offload-intent.json`: written (fsynced) before an
/// offload's upload; gone once the marker is durable or the object
/// deleted. Found without a marker at start (or at destroy): the object
/// may be on the backend with nothing pointing at it, so it is deleted
/// (the local trees are still there).
pub const intent = "offload-intent.json";

const Intent = struct { key: []const u8 };

fn writeIntent(a: std.mem.Allocator, inst: i32, key_: []const u8) !void {
    const text = try std.json.Stringify.valueAlloc(a, Intent{ .key = key_ }, .{});
    defer a.free(text);
    try snap.writeAtomic(inst, intent, text, 0o600);
}

fn dropIntent(inst: i32) void {
    if (ok(linux.unlinkat(inst, intent, 0))) _ = snap.fsyncDir(inst);
}

/// The key an intent of `name` names, if it is the instance's own
/// workspace key (anything else is ignored).
fn intentKey(m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    const inst = openInst(m, name) catch return null;
    defer snap.closeFd(inst);
    const text = snap.readSmall(a, inst, intent, 4096) orelse return null;
    const it = std.json.parseFromSliceLeaky(Intent, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    const iid = storeId(m, name) orelse return null;
    const kb = a.alloc(u8, 256) catch return null;
    const want = sb.workspaceKey(kb, iid) orelse return null;
    return if (std.mem.eql(u8, it.key, want)) it.key else null;
}

/// Once per daemon run (first tick with no transfer): intents without a
/// completed marker have their remote object deleted, then go.
pub fn sweepIntents(m: *Modules, a: std.mem.Allocator) void {
    m.intents_swept = true;
    const ids = m.st.reg.list(a) catch return;
    for (ids) |id| {
        const inst = openInst(m, id) catch continue;
        defer snap.closeFd(inst);
        if (!ok(linux.faccessat(inst, intent, linux.F_OK, linux.AT.SYMLINK_NOFOLLOW))) continue;
        if (isOffloaded(m, id)) {
            dropIntent(inst); // the offload completed: the marker owns the object
            continue;
        }
        if (intentKey(m, a, id)) |k| {
            const b = switch (backend(m, a)) {
                .ok => |x| x,
                .err => |e| {
                    m.say("storage: {s}: the object {s} of an interrupted offload was not deleted ({s}); retried at the next start", .{ id, k, e });
                    continue;
                },
            };
            b.delete(k) catch |e| {
                m.say("storage: {s}: the object {s} of an interrupted offload was not deleted ({s}); retried at the next start", .{ id, k, @errorName(e) });
                continue;
            };
            m.say("storage: {s}: deleted the object {s} of an offload interrupted before its marker", .{ id, k });
        }
        dropIntent(inst);
    }
}

// ---- resume ------------------------------------------------------------------------

pub const Refusal = struct { code: []const u8, msg: []const u8 };

fn refuse(a: std.mem.Allocator, code: []const u8, comptime fmt: []const u8, args: anytype) Refusal {
    return .{ .code = code, .msg = std.fmt.allocPrint(a, fmt, args) catch "resume refused" };
}

pub const RestoreStart = union(enum) { none, started, refused: Refusal };

/// Start bringing an offloaded instance's trees back (resume). `.none` =
/// not offloaded (nothing to do); `.started` = a worker downloads,
/// verifies and extracts (the instance is `transferring`; with `token` the
/// client's reply is deferred, else the caller answers busy); otherwise
/// why the resume is refused.
///
/// Admission runs here (the recorded size must fit instance.storage_max
/// and the free part of host.storage); nothing local is touched until the
/// object is verified on the worker: its size (stat, before any download)
/// and then its sha256 must match the marker. The marker and the remote
/// object go only after the extracted trees, the marker's removal and the
/// dir are durable.
pub fn startRestore(m: *Modules, a: std.mem.Allocator, name: []const u8, token: u64) RestoreStart {
    if (transferring(m, name)) return .{ .refused = .{ .code = protocol.code.busy, .msg = busyMessage(a, name) } };
    if (isOffloaded(m, name)) if (admit(m, a, name)) |why| return .{ .refused = .{ .code = protocol.code.busy, .msg = why } };
    const mk = readMarker(m, a, name) orelse {
        if (!isOffloaded(m, name)) return .none;
        return .{ .refused = refuse(a, protocol.code.internal, "instance '{s}' is offloaded but its marker (instances/{s}/{s}) cannot be read", .{ name, name, marker }) };
    };
    if (mk.sha256.len != 64)
        return .{ .refused = refuse(a, protocol.code.internal, "resume refused: the offload marker of '{s}' has no integrity record (sha256); the archive {s} is kept on the backend", .{ name, mk.key }) };
    const meta = m.st.get(name) catch return .none;
    // The extraction charges file data + PAX bytes, the disk holds
    // allocated blocks: admit the larger of the two (r215).
    const need = @max(mk.bytes, mk.logical);
    if (meta.storage_max > 0 and need > meta.storage_max)
        return .{ .refused = refuse(a, protocol.code.limit_reached, "resume refused: the offloaded workspace of '{s}' needs {d} bytes, more than its storage_max ({d})", .{ name, need, meta.storage_max }) };
    const cap = m.cfg.host.storage;
    const used = m.stor.hostUsed();
    // Resumes already running hold their admitted bytes: two resumes
    // never count the same free space twice.
    const held = m.xfer_reserved;
    if (!fitsHost(cap, used, held, need))
        return .{ .refused = refuse(a, protocol.code.limit_reached, "resume refused: downloading the offloaded workspace of '{s}' needs {d} bytes; host.storage has {d} of {d} free ({d} reserved by resumes in progress). Free space (destroy instances, remove checkpoints) or raise host.storage", .{ name, need, cap -| used -| held, cap, held }) };
    const trees: []const []const u8 = if (mk.trees.len > 0) mk.trees else &parts;
    if (trees.len > parts.len) return .{ .refused = refuse(a, protocol.code.internal, "resume refused: the offload marker of '{s}' names too many trees", .{name}) };
    for (trees) |p| if (partIndex(p) == null) return .{ .refused = refuse(a, protocol.code.internal, "resume refused: the offload marker of '{s}' names an unknown tree '{s}'", .{ name, p[0..@min(p.len, 32)] }) };
    if (!sb.validKey(mk.key) or mk.key.len > 256) return .{ .refused = refuse(a, protocol.code.internal, "resume refused: the offload marker of '{s}' has an invalid key", .{name}) };
    const j = switch (newJob(m, a, .restore, name)) {
        .ok => |x| x,
        .err => |e| return .{ .refused = .{ .code = protocol.code.internal, .msg = e } },
    };
    for (trees) |p| {
        j.trees[j.ntrees] = parts[partIndex(p).?];
        j.ntrees += 1;
    }
    j.setKey(mk.key);
    j.want_size = mk.archive;
    @memcpy(&j.want_sha, mk.sha256[0..64]);
    j.bytes = mk.bytes;
    j.room = if (cap > 0) cap -| used -| held else std.math.maxInt(u64);
    if (meta.storage_max > 0) j.room = @min(j.room, meta.storage_max);
    j.token = token;
    if (startJob(m, a, j)) |e| return .{ .refused = .{ .code = protocol.code.internal, .msg = e } };
    // Held until the job ends (reap): after startJob, so a refused start
    // reserves nothing.
    j.reserved = need;
    m.xfer_reserved +|= need;
    m.say("storage: restoring the offloaded workspace of {s} ({d} bytes) on a worker", .{ name, mk.bytes });
    return .started;
}

pub fn restoringMessage(a: std.mem.Allocator, name: []const u8) []const u8 {
    return std.fmt.allocPrint(a, "instance '{s}' is offloaded; its workspace is being restored from the storage backend; retry shortly (`pelican resume {s}` waits for it)", .{ name, name }) catch "instance workspace is being restored from the storage backend; retry shortly";
}

/// The daemon-thread half of a resume download: on success the trees are
/// back; a waiting client's resume then continues (relaunch).
fn finishRestore(m: *Modules, a: std.mem.Allocator, j: *Job) be.Outcome(std.json.Value) {
    if (j.err) |e| {
        m.say("storage: resume of {s}: {s}", .{ j.name, e });
        return be.fail(std.json.Value, j.err_code, a.dupe(u8, e) catch "resume failed");
    }
    m.stor.markDirty(j.name);
    if (!j.skipped) m.say("storage: {s} restored; remote {s} kept (the marker removal is not durable, or the delete failed)", .{ j.name, j.key() });
    m.say("storage: restored the offloaded workspace of {s} ({d} bytes)", .{ j.name, j.bytes });
    if (j.token == 0) return .{ .ok = .null };
    return m.resumeReply(a, j.name);
}

fn partIndex(p: []const u8) ?usize {
    for (parts, 0..) |x, i| if (std.mem.eql(u8, x, p)) return i;
    return null;
}

/// destroy, before the local state goes: the remote key of an offloaded
/// workspace, or of an offload interrupted between its upload and its
/// marker (copied into `a`); null = none.
pub fn remoteKey(m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    if (readMarker(m, a, name)) |mk| return mk.key;
    return intentKey(m, a, name);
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
