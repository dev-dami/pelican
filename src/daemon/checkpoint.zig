//! User checkpoints, restore and fork (card d5-fork): the daemon side of
//! `pelican checkpoint <inst> [name]`, `checkpoint list|rm`, `restore` and
//! `fork`. The copies and the manifest live in store/snapshot.zig; this
//! file decides when they may run and wires them to the instance's state.
//!
//! - checkpoint: only between turns (a live turn: busy). A running program
//!   is frozen (cgroup.freeze) for the copy only and thawed right after
//!   (the result says how long: frozen_ms). Credential files are left out
//!   (snapshot.credential_files); the copy is syncfs'ed before its
//!   manifest; the budget is checked before and after the copy. The store's
//!   own checkpoint (session + manifest generation) is written first, as
//!   before. Bounded: the instance's live usage + its checkpoints + the new
//!   one must fit instance.storage_max, and all instances + all
//!   checkpoints must fit host.storage.
//! - restore: the instance is stopped (hibernated); the checkpoint is
//!   copied into a stage beside the live trees and swapped in by renames
//!   (snapshot.buildStage / finishRestore: a failed copy changes nothing,
//!   a crash mid-swap is finished by recoverAll at the next start);
//!   agent.json gets the checkpoint's session back (usage counters stay:
//!   they are accounting), and an instance that was running is resumed.
//! - fork: a new instance (the caller owns it) from a checkpoint or the
//!   current state, with its own pool uid (copied files remapped), a fresh
//!   gateway token (minted by its first turn) and a new CLI session
//!   lineage: its first turn resumes the copied session as a fork
//!   (`claude --resume <id> --fork-session`, `codex exec fork <id>`).
//!   Setuid/setgid bits are cleared and no credential file is copied.
//!
//! The copy runs on the daemon thread: a large non-reflink workspace holds
//! the daemon for as long as the copy takes.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const store = @import("../store/root.zig");
const cgroup = @import("../cgroup/root.zig");
const be = @import("backend.zig");
const fsx = @import("fsx.zig");
const modules = @import("modules.zig");
const turn_mod = @import("turn.zig");
const session_mod = @import("session.zig");
const loop_mod = @import("loop.zig");
const offload = @import("offload.zig");
const archive = store.archive;
const Modules = modules.Modules;
const snap = store.snapshot;

/// Entries one copy may hold (a hostile tree is refused past it).
const max_entries: u64 = 1_000_000;
const J = std.json.Value;
const R = be.Outcome(J);

pub fn serve(m: *Modules, a: std.mem.Allocator, req: be.SnapshotRequest) R {
    _ = m.st.get(req.name) catch |e| return be.fromError(J, a, "instance", "lookup", e);
    if (req.checkpoint) |c| if (!snap.validName(c))
        return failf(a, protocol.code.bad_params, "checkpoint name '{s}' is not valid: 1..64 of A-Z a-z 0-9 . _ - (not starting with . or -)", .{c[0..@min(c.len, 64)]});
    // p6-store: an offload transfer holds the instance's trees.
    if (offload.transferring(m, req.name)) return be.fail(J, protocol.code.busy, offload.busyMessage(a, req.name));
    // p6-store: an offloaded instance's trees are on the backend: resume first.
    switch (req.op) {
        .create, .restore, .fork => if (offload.isOffloaded(m, req.name))
            return failf(a, protocol.code.invalid_state, "instance '{s}' is offloaded to the storage backend; `pelican resume {s}` brings its workspace back first", .{ req.name, req.name }),
        else => {},
    }
    return switch (req.op) {
        .@"export" => exportCk(m, a, req.name, req.checkpoint.?, req.caller, req.token),
        .import => importCk(m, a, req.name, req.checkpoint.?, req.caller, req.token),
        .create => create(m, a, req.name, req.checkpoint),
        .list => list(m, a, req.name),
        .rm => remove(m, a, req.name, req.checkpoint.?),
        .restore => restore(m, a, req.name, req.checkpoint.?),
        .fork => fork(m, a, req),
    };
}

fn failf(a: std.mem.Allocator, code: []const u8, comptime fmt: []const u8, args: anytype) R {
    return be.fail(J, code, std.fmt.allocPrint(a, fmt, args) catch "checkpoint failed");
}

fn copyFail(a: std.mem.Allocator, what: []const u8, e: anyerror, st: *const snap.Stats) R {
    const at = st.failedAt();
    return switch (e) {
        error.NoSpaceLeft => failf(a, protocol.code.limit_reached, "{s} failed: no space left on device{s}{s} (free space on the data dir's filesystem and retry)", .{ what, if (at.len > 0) " at " else "", at }),
        error.OverBudget => failf(a, protocol.code.limit_reached, "{s} refused: the copy grew past the storage budget it was given (files changed while copying?)", .{what}),
        error.TooManyEntries, error.TooDeep => failf(a, protocol.code.limit_reached, "{s} refused: {s} (more entries than one copy may hold: {d} or instance.inodes_max, whichever is lower; or nested deeper than 128)", .{ what, @errorName(e), max_entries }),
        else => failf(a, protocol.code.internal, "{s} failed: {s}{s}{s}", .{ what, @errorName(e), if (at.len > 0) " at " else "", at }),
    };
}

/// instances/<name> beneath the data dir (strict: no symlink, no escape).
fn openInst(m: *Modules, name: []const u8) !i32 {
    var b: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&b, "instances/{s}", .{name}) catch return error.BadPath;
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return if (linux.errno(r) == .NOENT) error.NotFound else error.PathEscape;
    return @intCast(r);
}

/// instances/<name>/checkpoints, daemon-owned 0700 (made if `make`).
fn openRoot(inst: i32, make: bool) !?i32 {
    if (!make) return snap.openDir(inst, "checkpoints") catch |e| return if (e == error.NotFound) null else e;
    const fd = try snap.makeDir(inst, "checkpoints", 0o700);
    _ = linux.fchmod(fd, 0o700);
    if (linux.geteuid() == 0) _ = linux.fchown(fd, 0, 0);
    return fd;
}

fn z(a: std.mem.Allocator, s: []const u8) [:0]const u8 {
    return a.dupeZ(u8, s) catch "";
}

// ---- sessions (dx-env) ----------------------------------------------------------

/// Every session of the instance, in a checkpoint: a JSON array of the
/// session files (session.encode), `agent.json` beside it holding the
/// primary one for older daemons.
const sessions_file = "sessions.json";

const NamedMeta = struct { name: []const u8, meta: turn_mod.Meta };

fn sessionsBlob(m: *Modules, a: std.mem.Allocator, name: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(a, '[');
    var first = true;
    for (session_mod.list(m, a, name)) |sn| {
        const meta = session_mod.read(m, a, name, sn) orelse continue;
        if (!first) try out.append(a, ',');
        first = false;
        try out.appendSlice(a, try session_mod.encode(a, sn, meta));
    }
    try out.append(a, ']');
    return out.items;
}

fn liveSessions(m: *Modules, a: std.mem.Allocator, name: []const u8) []const NamedMeta {
    var out: std.ArrayList(NamedMeta) = .empty;
    for (session_mod.list(m, a, name)) |sn| if (session_mod.read(m, a, name, sn)) |x|
        out.append(a, .{ .name = sn, .meta = x }) catch {};
    return out.items;
}

/// A checkpoint's sessions: its sessions.json, else (written by an older
/// daemon) its agent.json as session `default`.
fn ckSessions(a: std.mem.Allocator, cfd: i32, man: snap.Manifest) []const NamedMeta {
    var out: std.ArrayList(NamedMeta) = .empty;
    if (snap.readSmall(a, cfd, sessions_file, 32 * 64 * 1024)) |text| {
        const arr = std.json.parseFromSliceLeaky([]const std.json.Value, a, text, .{}) catch &.{};
        for (arr) |v| {
            if (v != .object) continue;
            const sn = v.object.get("session") orelse continue;
            if (sn != .string) continue;
            const bytes = std.json.Stringify.valueAlloc(a, v, .{}) catch continue;
            const meta = session_mod.decode(a, sn.string, bytes) orelse continue;
            out.append(a, .{ .name = sn.string, .meta = meta }) catch {};
        }
        return out.items;
    }
    if (!man.agent) return &.{};
    const text = snap.readSmall(a, cfd, "agent.json", 64 * 1024) orelse return &.{};
    var meta = std.json.parseFromSliceLeaky(turn_mod.Meta, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return &.{};
    if (meta.session == null) meta.session = man.session;
    out.append(a, .{ .name = session_mod.default_name, .meta = meta }) catch {};
    return out.items;
}

pub const Entry = struct { name: []const u8, manifest: snap.Manifest };

/// The valid checkpoints under `root`, oldest first. Leftovers (a `.tmp-*`
/// build, a dir without a valid manifest) are removed when `gc`.
fn entries(m: *Modules, a: std.mem.Allocator, root: i32, gc: bool) ![]Entry {
    var out: std.ArrayList(Entry) = .empty;
    var junk: std.ArrayList([:0]const u8) = .empty;
    var buf: [8192]u8 = undefined;
    _ = linux.lseek(root, 0, 0);
    while (true) {
        const n = linux.getdents64(root, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS) return error.IoFailed;
        if (n == 0) break;
        var pos: usize = 0;
        while (pos < n) {
            const reclen = std.mem.readInt(u16, buf[pos + 16 ..][0..2], .little);
            const nm = std.mem.span(@as([*:0]const u8, @ptrCast(buf[pos + 19 ..].ptr)));
            pos += reclen;
            if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) continue;
            // A restore's stage: finished or rolled back by finishRestore only.
            if (std.mem.eql(u8, nm, snap.stage_name)) continue;
            const name = try a.dupeZ(u8, nm);
            const man = loadManifest(a, root, name);
            if (man) |mf| try out.append(a, .{ .name = name, .manifest = mf }) else try junk.append(a, name);
        }
    }
    if (gc) for (junk.items) |j| {
        snap.removeTree(m.gpa, root, j.ptr) catch |e| m.say("checkpoint: cannot remove leftover {s}: {s}", .{ j, @errorName(e) });
    };
    std.mem.sort(Entry, out.items, {}, struct {
        fn lt(_: void, x: Entry, y: Entry) bool {
            return x.manifest.created_ms < y.manifest.created_ms or (x.manifest.created_ms == y.manifest.created_ms and std.mem.lessThan(u8, x.name, y.name));
        }
    }.lt);
    return out.items;
}

fn loadManifest(a: std.mem.Allocator, root: i32, name: [:0]const u8) ?snap.Manifest {
    if (!snap.validName(name)) return null;
    const d = snap.openDir(root, name.ptr) catch return null;
    defer snap.closeFd(d);
    const text = snap.readSmall(a, d, "manifest.json", snap.max_manifest) orelse return null;
    return snap.parseManifest(a, text, name);
}

pub const Count = struct { n: u64 = 0, bytes: u64 = 0 };

/// Checkpoints of one instance (count, bytes); zero when none or unreadable.
pub fn countFor(m: *Modules, a: std.mem.Allocator, name: []const u8) Count {
    const inst = openInst(m, name) catch return .{};
    defer snap.closeFd(inst);
    const root = (openRoot(inst, false) catch return .{}) orelse return .{};
    defer snap.closeFd(root);
    var c: Count = .{};
    for (entries(m, a, root, false) catch return .{}) |e| {
        c.n += 1;
        c.bytes +|= e.manifest.bytes;
    }
    return c;
}

/// Checkpoints of every instance.
pub fn countAll(m: *Modules, a: std.mem.Allocator) Count {
    var c: Count = .{};
    const ids = m.st.reg.list(a) catch return c;
    for (ids) |id| {
        const x = countFor(m, a, id);
        c.n += x.n;
        c.bytes +|= x.bytes;
    }
    return c;
}

fn human(b: u64) @import("storage.zig").Human {
    return .{ .b = b };
}

/// Measure the parts of `src` (an instance dir or a checkpoint dir).
fn measureParts(m: *Modules, a: std.mem.Allocator, src: i32, st: *snap.Stats) !void {
    for (snap.parts) |p| {
        const d = snap.openDir(src, z(a, p).ptr) catch |e| if (e == error.NotFound) continue else return e;
        defer snap.closeFd(d);
        try snap.measure(m.gpa, d, partOpts(.{ .max_entries = entryCap(m) }, p), st);
    }
}

/// Storage admission for `bytes` more of checkpoint/fork copies.
fn storageRefusal(m: *Modules, a: std.mem.Allocator, what: []const u8, name: []const u8, live: u64, mine: u64, bytes: u64) ?R {
    const lim = m.cfg.instance.storage_max;
    if (lim > 0 and live +| mine +| bytes > lim)
        return failf(a, protocol.code.limit_reached, "{s} refused: instance '{s}' would pass instance.storage_max ({f} live + {f} in its checkpoints + {f} new > {f}). Remove a checkpoint (pelican checkpoint rm {s} <name>), free space, or raise instance.storage_max", .{ what, name, human(live), human(mine), human(bytes), human(lim), name });
    const cap = m.cfg.host.storage;
    if (cap > 0) {
        const h = hostUsage(m, a);
        if (h.live +| h.checkpoints +| bytes > cap)
            return failf(a, protocol.code.limit_reached, "{s} refused: host.storage would be passed (instances use {f}, checkpoints {f}, {f} new > {f}). Remove checkpoints or instances, or raise host.storage", .{ what, human(h.live), human(h.checkpoints), human(bytes), human(cap) });
    }
    return null;
}

/// Host usage split: the storage scan counts each instance's checkpoints
/// with its trees (storage.trees has "checkpoints"), but a checkpoint
/// taken since its last scan is not in it yet. So per instance: scanned
/// usage minus the checkpoints in it, plus the checkpoints' manifests.
const HostUsage = struct { live: u64 = 0, checkpoints: u64 = 0 };

fn hostUsage(m: *Modules, a: std.mem.Allocator) HostUsage {
    var h: HostUsage = .{};
    const ids = m.st.reg.list(a) catch return .{ .live = m.stor.hostUsed(), .checkpoints = countAll(m, a).bytes };
    for (ids) |id| {
        const c = countFor(m, a, id);
        const used = if (m.stor.get(id)) |i| i.used else 0;
        h.live +|= used -| c.bytes;
        h.checkpoints +|= c.bytes;
    }
    return h;
}

/// Entries one copy may hold: max_entries, and instance.inodes_max (the
/// copy lands in the instance's quota: a checkpoint larger than the whole
/// inode budget is refused, not written).
fn entryCap(m: *Modules) u64 {
    const lim = m.cfg.instance.inodes_max;
    return if (lim > 0) @min(max_entries, lim) else max_entries;
}

fn copyOpts(m: *Modules, remap: ?snap.Remap) snap.Options {
    return .{ .chown = linux.geteuid() == 0, .remap = remap, .max_entries = entryCap(m) };
}

/// The credential files (snapshot.credential_files) are left out of the
/// agent home's copy; other parts are copied whole.
fn partOpts(o: snap.Options, part: []const u8) snap.Options {
    var x = o;
    if (std.mem.eql(u8, part, "agent")) x.exclude = &snap.credential_files;
    return x;
}

/// Everything copied under `fd`'s filesystem on disk (MED: before a
/// manifest or agent.json says the copy is whole).
fn syncCopy(fd: i32) !void {
    if (linux.errno(linux.syncfs(fd)) != .SUCCESS) return error.IoFailed;
}

/// Finish or roll back a restore a crash interrupted (snapshot.finishRestore)
/// for every instance; run at daemon start before anything opens the trees.
pub fn recoverAll(m: *Modules) void {
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const ids = m.st.reg.list(ar.allocator()) catch return;
    for (ids) |id| recoverOne(m, id);
}

fn recoverOne(m: *Modules, name: []const u8) void {
    const inst = openInst(m, name) catch return;
    defer snap.closeFd(inst);
    const root = (openRoot(inst, false) catch return) orelse return;
    defer snap.closeFd(root);
    const r = snap.finishRestore(m.gpa, inst, root, null) catch |e| {
        m.say("restore {s}: an interrupted restore could not be finished: {s}; its stage stays in instances/{s}/checkpoints/{s} (retried at the next start)", .{ name, @errorName(e), name, snap.stage_name });
        return;
    };
    switch (r) {
        .none => {},
        .rolled_back => m.say("restore {s}: an unfinished restore was rolled back (the instance kept its files)", .{name}),
        .finished => {
            m.say("restore {s}: an interrupted restore was finished", .{name});
            m.stor.markDirty(name);
        },
    }
}

// ---- create -----------------------------------------------------------------

fn create(m: *Modules, a: std.mem.Allocator, name: []const u8, want: ?[]const u8) R {
    if (m.turns.map.contains(name))
        return failf(a, protocol.code.busy, "a turn is running on '{s}'; checkpoint it when the turn ends (pelican await '{s}.agent.result')", .{ name, name });
    // The store's own checkpoint (session + manifest generation) first.
    const info = m.st.checkpoint(name, null, null) catch |e| return be.fromError(J, a, "store", "checkpoint", e);
    const inst = openInst(m, name) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);
    const root = (openRoot(inst, true) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)).?;
    defer snap.closeFd(root);
    // Hard mode: the instance's project id (+ PROJINHERIT) on the dir, so
    // every copy below is charged to it (no-op when soft).
    m.stor.tagNew(name, root) catch |e| m.say("checkpoint {s}: cannot tag the checkpoints dir with the instance's project id: {s}", .{ name, @errorName(e) });
    const have = entries(m, a, root, true) catch |e| return be.fromError(J, a, "checkpoint", "list checkpoints", e);
    var names: std.ArrayList([]const u8) = .empty;
    var mine: u64 = 0;
    for (have) |e| {
        names.append(a, e.name) catch {};
        mine +|= e.manifest.bytes;
    }
    var nb: [32]u8 = undefined;
    const auto: ?[]const u8 = if (want == null) snap.autoName(&nb, names.items) else null;
    const ck: []const u8 = want orelse auto orelse
        return failf(a, protocol.code.limit_reached, "instance '{s}': no automatic checkpoint name left (c{d} is the last); give one: pelican checkpoint create {s} <name>", .{ name, snap.max_auto, name });
    for (have) |e| if (std.mem.eql(u8, e.name, ck))
        return failf(a, protocol.code.exists, "instance '{s}' already has a checkpoint '{s}' (pelican checkpoint rm {s} {s} first)", .{ name, ck, name, ck });
    if (have.len >= snap.max_per_instance)
        return failf(a, protocol.code.limit_reached, "instance '{s}' has {d} checkpoints, the most kept; remove one first (pelican checkpoint rm {s} <name>)", .{ name, have.len, name });

    // Measured while it runs on (the copy has slack, and the budget is
    // checked again with what the copy took).
    var ms: snap.Stats = .{};
    measureParts(m, a, inst, &ms) catch |e| return copyFail(a, "checkpoint (measure)", e, &ms);
    if (storageRefusal(m, a, "checkpoint", name, ms.bytes, mine, ms.bytes)) |r| return r;
    const running = m.procs.contains(name) or m.adopted.contains(name);
    const group: ?*cgroup.Group = if (running) (m.groupFor(name) orelse
        return failf(a, protocol.code.invalid_state, "'{s}' runs without an instance cgroup, so it cannot be frozen for a consistent copy; hibernate it first (pelican hibernate {s})", .{ name, name })) else null;

    const tmp = std.fmt.allocPrintSentinel(a, ".tmp-{s}", .{ck}, 0) catch return be.fail(J, protocol.code.internal, "out of memory");
    snap.removeTree(m.gpa, root, tmp.ptr) catch {};
    const tfd = snap.makeDir(root, tmp.ptr, 0o700) catch |e| return be.fromError(J, a, "checkpoint", "create checkpoint dir", e);
    var committed = false;
    defer {
        snap.closeFd(tfd);
        if (!committed) snap.removeTree(m.gpa, root, tmp.ptr) catch {};
    }
    var st: snap.Stats = .{};
    var parts_done: std.ArrayList([]const u8) = .empty;
    var o = copyOpts(m, null);
    // A little slack over the measurement: files the copy finds grown.
    o.max_bytes = ms.bytes +| ms.bytes / 8 +| (1 << 20);
    // A running program is frozen for the copy only (thawed right after
    // it, or on any error); a cgroup already frozen (storage) stays so.
    var frozen: ?*cgroup.Group = null;
    var frozen_ms: i64 = 0;
    var freeze_at: i64 = 0;
    if (group) |g| {
        var fb: [8]u8 = undefined;
        const cur = cgroup.fs.read(g.fd, "cgroup.freeze", &fb) catch "0";
        if (!std.mem.startsWith(u8, cur, "1")) {
            freeze_at = loop_mod.nowMs();
            cgroup.freeze(g.*, 2000) catch |e| return failf(a, protocol.code.internal, "checkpoint {s}: cannot freeze its processes ({s}); retry", .{ name, @errorName(e) });
            frozen = g;
        }
    }
    defer if (frozen) |g| cgroup.thaw(g.*, 2000) catch |e| m.say("checkpoint {s}: thaw failed: {s}", .{ name, @errorName(e) });
    for (snap.parts) |p| {
        const pz = z(a, p);
        const s = snap.openDir(inst, pz.ptr) catch |e| if (e == error.NotFound) continue else return copyFail(a, "checkpoint", e, &st);
        defer snap.closeFd(s);
        const d = snap.makeDir(tfd, pz.ptr, 0o700) catch |e| return copyFail(a, "checkpoint", e, &st);
        defer snap.closeFd(d);
        snap.copyTree(m.gpa, s, d, partOpts(o, p), &st) catch |e| return copyFail(a, "checkpoint", e, &st);
        parts_done.append(a, p) catch {};
    }
    if (frozen) |g| {
        cgroup.thaw(g.*, 2000) catch |e| m.say("checkpoint {s}: thaw failed: {s}", .{ name, @errorName(e) });
        frozen = null;
        frozen_ms = loop_mod.nowMs() - freeze_at;
        m.say("checkpoint {s}: its processes were frozen {d} ms for the copy", .{ name, frozen_ms });
    }
    // The budget again, with what the copy really took (files may have
    // grown between the measurement and the copy).
    if (st.bytes > ms.bytes) if (storageRefusal(m, a, "checkpoint", name, ms.bytes, mine, st.bytes)) |r| return r;
    const am = turn_mod.readMeta(m, a, name);
    if (am) |x| {
        // dx-env: agent.json is the primary session (as older daemons
        // wrote it); sessions.json holds every session.
        const text = turn_mod.metaJson(a, x) catch return be.fail(J, protocol.code.internal, "out of memory");
        snap.writeAtomic(tfd, "agent.json", text, 0o600) catch |e| return copyFail(a, "checkpoint (agent.json)", e, &st);
        const all = sessionsBlob(m, a, name) catch return be.fail(J, protocol.code.internal, "out of memory");
        snap.writeAtomic(tfd, sessions_file, all, 0o600) catch |e| return copyFail(a, "checkpoint (sessions)", e, &st);
    }
    const man: snap.Manifest = .{
        .name = ck,
        .instance = name,
        .created_ms = loop_mod.wallMs(),
        .bytes = st.bytes,
        .entries = st.entries,
        .reflinked = st.reflinked,
        .copied = st.copied,
        .skipped = st.skipped,
        .parts = parts_done.items,
        .agent = am != null,
        .agent_kind = if (am) |x| x.kind else null,
        .session = if (am) |x| x.session else null,
    };
    const text = snap.encodeManifest(a, man) catch return be.fail(J, protocol.code.internal, "out of memory");
    // The copies on disk before the manifest makes them a checkpoint.
    syncCopy(tfd) catch return be.fail(J, protocol.code.internal, "checkpoint: syncfs failed; nothing was kept");
    snap.writeAtomic(tfd, "manifest.json", text, 0o600) catch |e| return copyFail(a, "checkpoint (manifest)", e, &st);
    const ckz = z(a, ck);
    if (linux.errno(linux.renameat(root, tmp.ptr, root, ckz.ptr)) != .SUCCESS) return be.fail(J, protocol.code.internal, "checkpoint: cannot commit (rename)");
    committed = true;
    _ = linux.fsync(root);
    // The storage scan counts checkpoints with the instance's trees.
    m.stor.markDirty(name);
    m.say("checkpoint {s}: {s} ({d} entries, {d} files reflinked, {d} copied)", .{ name, ck, st.entries, st.reflinked, st.copied });

    var ev = protocol.Obj.init(a);
    ev.str(a, "instance", name) catch {};
    ev.str(a, "checkpoint", ck) catch {};
    ev.int(a, "bytes", st.bytes) catch {};
    m.publish("instance.checkpointed", "pelican", ev.value(), name);

    var r = manifestJson(a, man) catch return be.fail(J, protocol.code.internal, "out of memory");
    if (group != null) r.int(a, "frozen_ms", frozen_ms) catch {};
    r.str(a, "state", std.fmt.allocPrint(a, "checkpointed {s} (generation {d})", .{ ck, info.generation }) catch "checkpointed") catch {};
    return .{ .ok = r.value() };
}

fn manifestJson(a: std.mem.Allocator, man: snap.Manifest) !protocol.Obj {
    var o = protocol.Obj.init(a);
    try o.str(a, "name", man.instance);
    try o.str(a, "checkpoint", man.name);
    try o.int(a, "created_ms", man.created_ms);
    try o.int(a, "bytes", man.bytes);
    try o.int(a, "entries", man.entries);
    try o.int(a, "reflinked", man.reflinked);
    try o.int(a, "copied", man.copied);
    if (man.session) |s| try o.str(a, "session", s);
    if (man.agent_kind) |k| try o.str(a, "agent", k);
    return o;
}

// ---- list / rm ----------------------------------------------------------------

fn list(m: *Modules, a: std.mem.Allocator, name: []const u8) R {
    var arr = std.json.Array.init(a);
    var total: u64 = 0;
    const inst = openInst(m, name) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);
    if (openRoot(inst, false) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)) |root| {
        defer snap.closeFd(root);
        for (entries(m, a, root, false) catch |e| return be.fromError(J, a, "checkpoint", "list", e)) |e| {
            const o = manifestJson(a, e.manifest) catch return be.fail(J, protocol.code.internal, "out of memory");
            arr.append(o.value()) catch {};
            total +|= e.manifest.bytes;
        }
    }
    var o = protocol.Obj.init(a);
    o.str(a, "name", name) catch {};
    o.put(a, "checkpoints", .{ .array = arr }) catch {};
    o.int(a, "bytes", total) catch {};
    return .{ .ok = o.value() };
}

fn remove(m: *Modules, a: std.mem.Allocator, name: []const u8, ck: []const u8) R {
    const inst = openInst(m, name) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);
    const root = (openRoot(inst, false) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)) orelse
        return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}'", .{ name, ck });
    defer snap.closeFd(root);
    const ckz = z(a, ck);
    const man = loadManifest(a, root, ckz) orelse return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}'", .{ name, ck });
    // Renamed away first: a crash mid-removal leaves a leftover, never a
    // half-removed checkpoint that still looks valid.
    const tmp = std.fmt.allocPrintSentinel(a, ".tmp-rm-{s}", .{ck}, 0) catch return be.fail(J, protocol.code.internal, "out of memory");
    snap.removeTree(m.gpa, root, tmp.ptr) catch {};
    if (linux.errno(linux.renameat(root, ckz.ptr, root, tmp.ptr)) != .SUCCESS) return be.fail(J, protocol.code.internal, "checkpoint rm: rename failed");
    _ = linux.fsync(root);
    snap.removeTree(m.gpa, root, tmp.ptr) catch |e| m.say("checkpoint rm {s} {s}: leftover not removed ({s}); removed by the next checkpoint", .{ name, ck, @errorName(e) });
    var o = protocol.Obj.init(a);
    o.str(a, "name", name) catch {};
    o.str(a, "checkpoint", ck) catch {};
    o.int(a, "bytes", man.bytes) catch {};
    o.str(a, "state", "removed") catch {};
    return .{ .ok = o.value() };
}

// ---- export / import (p6-store) ---------------------------------------------------

/// Local integrity records of exports: instances/<name>/exports/<ck>.json
/// (store.backend.Record). They go with the instance dir at destroy.
const exports_dir = "exports";

fn storeKeys(m: *Modules, a: std.mem.Allocator, name: []const u8, ck: []const u8, kb: []u8, rb: []u8) union(enum) { ok: struct { iid: []const u8, key: []const u8, rec: []const u8 }, err: R } {
    const iid = offload.storeId(m, name) orelse return .{ .err = failf(a, protocol.code.unsupported, "instance '{s}' has no store identity (spawned before v0.6); export/import needs one: fork it (pelican fork {s} <new>) and use the fork", .{ name, name }) };
    const key = store.backend.checkpointKey(kb, iid, ck) orelse return .{ .err = failf(a, protocol.code.bad_params, "checkpoint key for '{s}' / '{s}' is not valid", .{ name, ck }) };
    const rec = store.backend.checkpointRecordKey(rb, iid, ck) orelse return .{ .err = failf(a, protocol.code.bad_params, "checkpoint key for '{s}' / '{s}' is not valid", .{ name, ck }) };
    return .{ .ok = .{ .iid = iid, .key = key, .rec = rec } };
}

/// Archive checkpoint `ck` to the StorageBackend (it stays local too),
/// with its integrity record (owner uid, size, sha256) beside it and in
/// the instance dir. The checks run here; the archive, checksum, record
/// and uploads run on a worker (offload.Job): with `token` the reply is
/// deferred and the daemon thread serves on (review r211).
fn exportCk(m: *Modules, a: std.mem.Allocator, name: []const u8, ck: []const u8, caller: be.Caller, token: u64) R {
    const inst = openInst(m, name) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);
    const root = (openRoot(inst, false) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)) orelse
        return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}'", .{ name, ck });
    defer snap.closeFd(root);
    const ckz = z(a, ck);
    const man = loadManifest(a, root, ckz) orelse return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}' (pelican checkpoint list {s})", .{ name, ck, name });
    var kb: [256]u8 = undefined;
    var rb: [256]u8 = undefined;
    const ks = switch (storeKeys(m, a, name, ck, &kb, &rb)) {
        .ok => |x| x,
        .err => |e| return e,
    };
    const cfd = snap.openDir(root, ckz.ptr) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoint", e);
    const ed = snap.makeDir(inst, exports_dir, 0o700) catch |e| {
        snap.closeFd(cfd);
        return be.fromError(J, a, "checkpoint", "exports dir", e);
    };
    const x = m.gpa.create(Xfer) catch {
        snap.closeFd(cfd);
        snap.closeFd(ed);
        return be.fail(J, protocol.code.internal, "out of memory");
    };
    x.* = .{ .fd = cfd, .aux = ed, .owner = m.owners.get(name) orelse caller.uid, .entry_cap = entryCap(m), .ck_bytes = man.bytes };
    x.init(m.gpa, ks.iid, ck, ks.rec) catch {
        x.free(m.gpa);
        return be.fail(J, protocol.code.internal, "out of memory");
    };
    return startXfer(m, a, .export_ck, name, ks.key, x, token);
}

/// Fetch instances/<iid>/checkpoints/<ck>.tar.zst from the backend into
/// a new local checkpoint `ck` (refused when one of that name exists).
/// Verified before anything is written: the record's owner is the caller
/// (or an admin asks), the object's size (stat, before the download) is
/// the record's and fits the storage budgets, the download is capped at it
/// and its sha256 matches. Extracted entries belong to the instance's ids,
/// with no set-id bit, no device and only user.* xattrs (archive.zig); the
/// manifest's accounting is recomputed from the extracted bytes. The
/// network part, the verification and the extraction into a stage dir run
/// on a worker (deferred reply with `token`); the stage is checked and
/// renamed into place on the daemon thread.
fn importCk(m: *Modules, a: std.mem.Allocator, name: []const u8, ck: []const u8, caller: be.Caller, token: u64) R {
    const inst = openInst(m, name) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);
    const root = (openRoot(inst, true) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)) orelse
        return be.fail(J, protocol.code.internal, "checkpoint import: no checkpoints dir");
    const ckz = z(a, ck);
    if (okRc(linux.faccessat(root, ckz.ptr, linux.F_OK, linux.AT.SYMLINK_NOFOLLOW))) {
        snap.closeFd(root);
        return failf(a, protocol.code.exists, "instance '{s}' already has a checkpoint '{s}' (pelican checkpoint rm {s} {s} first)", .{ name, ck, name, ck });
    }
    const existing = entries(m, a, root, true) catch &.{};
    if (existing.len >= snap.max_per_instance) {
        snap.closeFd(root);
        return failf(a, protocol.code.limit_reached, "instance '{s}' has {d} checkpoints, the most one instance keeps; remove one first", .{ name, existing.len });
    }
    var kb: [256]u8 = undefined;
    var rb: [256]u8 = undefined;
    const ks = switch (storeKeys(m, a, name, ck, &kb, &rb)) {
        .ok => |x| x,
        .err => |e| {
            snap.closeFd(root);
            return e;
        },
    };
    // Bounded by the storage budgets: what is left of instance.storage_max
    // (live + checkpoints) and of host.storage; admitted before download.
    var room: u64 = std.math.maxInt(u64);
    const lim = m.cfg.instance.storage_max;
    if (lim > 0) {
        const live = if (m.stor.get(name)) |i| i.used else 0;
        room = lim -| live;
    }
    const cap = m.cfg.host.storage;
    if (cap > 0) {
        const h = hostUsage(m, a);
        room = @min(room, cap -| (h.live +| h.checkpoints));
    }
    // Owners: the instance's own ids (root), whatever the archive says.
    var owner: ?snap.Ids = null;
    if (linux.geteuid() == 0) {
        const ids = m.host_ids.get(name) orelse (m.instanceIds(name) catch |e| {
            snap.closeFd(root);
            return be.fromError(J, a, "isolation", "instance ids", e);
        });
        owner = .{ .uid = ids.uid, .gid = ids.gid };
    }
    const x = m.gpa.create(Xfer) catch {
        snap.closeFd(root);
        return be.fail(J, protocol.code.internal, "out of memory");
    };
    x.* = .{ .fd = root, .aux = -1, .owner = caller.uid, .admin = Modules.isAdmin(caller.uid), .entry_cap = entryCap(m), .room = room, .ids = owner };
    x.init(m.gpa, ks.iid, ck, ks.rec) catch {
        x.free(m.gpa);
        return be.fail(J, protocol.code.internal, "out of memory");
    };
    return startXfer(m, a, .import_ck, name, ks.key, x, token);
}

/// The state of an export / import job (offload.Job.ctx).
const Xfer = struct {
    /// export: the checkpoint dir; import: the checkpoints dir.
    fd: i32,
    /// export: the instance's exports dir.
    aux: i32,
    iid: []u8 = &.{},
    ck: []u8 = &.{},
    rec_key: []u8 = &.{},
    /// export: the record's owner; import: the caller.
    owner: u32,
    admin: bool = false,
    entry_cap: u64,
    ck_bytes: u64 = 0,
    room: u64 = std.math.maxInt(u64),
    ids: ?snap.Ids = null,
    // results
    files: u64 = 0,
    data: u64 = 0,
    /// import: the stage dir was made and holds the extraction.
    staged: bool = false,
    /// import: the integrity record came from this host (exports/).
    local: bool = false,

    fn init(x: *Xfer, gpa: std.mem.Allocator, iid: []const u8, ck: []const u8, rec_key: []const u8) !void {
        x.iid = try gpa.dupe(u8, iid);
        x.ck = try gpa.dupe(u8, ck);
        x.rec_key = try gpa.dupe(u8, rec_key);
    }

    fn free(x: *Xfer, gpa: std.mem.Allocator) void {
        snap.closeFd(x.fd);
        if (x.aux >= 0) snap.closeFd(x.aux);
        gpa.free(x.iid);
        gpa.free(x.ck);
        gpa.free(x.rec_key);
        gpa.destroy(x);
    }

    fn of(j: *offload.Job) *Xfer {
        return @ptrCast(@alignCast(j.ctx.?));
    }

    fn stageName(x: *const Xfer, buf: []u8) [:0]const u8 {
        return std.fmt.bufPrintZ(buf, ".tmp-import-{s}", .{x.ck}) catch unreachable; // ck <= 64
    }
};

const xfer_ext: offload.Job.Ext = .{ .run = runXfer, .finish = finishXfer, .free = freeXfer };

fn freeXfer(j: *offload.Job) void {
    const x = Xfer.of(j);
    if (j.kind == .import_ck and x.staged) {
        var sb_: [96]u8 = undefined;
        snap.removeTree(j.gpa, x.fd, x.stageName(&sb_).ptr) catch {};
    }
    x.free(j.gpa);
    j.ctx = null;
}

fn startXfer(m: *Modules, a: std.mem.Allocator, kind: offload.Job.Kind, name: []const u8, key: []const u8, x: *Xfer, token: u64) R {
    // A worker thread is a counted resource: over the daemon-wide or the
    // owner's cap the request is refused before any work (r215).
    if (token != 0) if (offload.admit(m, a, name)) |why| {
        x.free(m.gpa);
        return be.fail(J, protocol.code.busy, why);
    };
    const j =switch (offload.newJob(m, a, kind, name)) {
        .ok => |v| v,
        .err => |e| {
            x.free(m.gpa);
            return be.fail(J, protocol.code.internal, e);
        },
    };
    j.ctx = x;
    j.ext = &xfer_ext;
    j.setKey(key);
    j.token = token;
    if (token == 0) return offload.runInline(m, a, j);
    if (offload.startJob(m, a, j)) |e| return be.fail(J, protocol.code.internal, e);
    return be.deferred(J);
}

fn runXfer(j: *offload.Job) void {
    switch (j.kind) {
        .export_ck => runExport(j),
        .import_ck => runImport(j),
        else => unreachable,
    }
}

/// Worker: archive, checksum, the local record (first: an export the host
/// cannot verify later is not made), the archive and its record uploaded.
fn runExport(j: *offload.Job) void {
    const x = Xfer.of(j);
    const ps = archive.pack(j.gpa, x.fd, j.tmp, .{ .max_entries = x.entry_cap, .cancel = &j.cancel }) catch |e| return j.fail(protocol.code.internal, "checkpoint export: archive failed ({s})", .{@errorName(e)});
    j.archive = ps.archive;
    x.files = ps.files;
    j.sha = store.backend.fileSha256(j.tmp, ps.archive) catch |e| return j.fail(protocol.code.internal, "checkpoint export: checksum failed ({s})", .{@errorName(e)});
    const rec: store.backend.Record = .{ .iid = x.iid, .instance = j.name, .checkpoint = x.ck, .owner_uid = x.owner, .size = ps.archive, .sha256 = &j.sha, .at_ms = loop_mod.wallMs() };
    const text = std.json.Stringify.valueAlloc(j.gpa, rec, .{}) catch return j.fail(protocol.code.internal, "out of memory", .{});
    defer j.gpa.free(text);
    var nb: [96]u8 = undefined;
    const rname = std.fmt.bufPrint(&nb, "{s}.json", .{x.ck}) catch unreachable;
    snap.writeAtomic(x.aux, rname, text, 0o600) catch |e| return j.fail(protocol.code.internal, "checkpoint export: export record: {s}", .{@errorName(e)});
    j.b.put(j.key(), j.tmp, ps.archive) catch |e| return j.failPlug(protocol.code.internal, "checkpoint export", e);
    const mfd: i32 = @intCast(linux.memfd_create("pelican-record", 1));
    defer snap.closeFd(mfd);
    _ = linux.write(mfd, text.ptr, text.len);
    j.b.put(x.rec_key, mfd, text.len) catch |e| return j.failPlug(protocol.code.internal, "checkpoint export (record)", e);
}

/// The integrity record of an export: the local copy (written by this
/// host at export) if present, else the one beside the object. `x.local`
/// says which. Worker thread.
fn loadRecord(j: *offload.Job, a: std.mem.Allocator) ?store.backend.Record {
    const x = Xfer.of(j);
    const opts: std.json.ParseOptions = .{ .ignore_unknown_fields = true, .allocate = .alloc_always };
    if (snap.openDir(j.inst, exports_dir)) |ed| {
        defer snap.closeFd(ed);
        const rname = std.fmt.allocPrintSentinel(a, "{s}.json", .{x.ck}, 0) catch return null;
        if (snap.readSmall(a, ed, rname.ptr, 4096)) |text| {
            x.local = true;
            return std.json.parseFromSliceLeaky(store.backend.Record, a, text, opts) catch null;
        }
    } else |_| {}
    x.local = false;
    const mfd: i32 = @intCast(linux.memfd_create("pelican-record", 1));
    defer snap.closeFd(mfd);
    const n = j.b.get(x.rec_key, mfd, 4096) catch return null;
    const buf = a.alloc(u8, @intCast(n)) catch return null;
    if (linux.pread(mfd, buf.ptr, buf.len, 0) != buf.len) return null;
    return std.json.parseFromSliceLeaky(store.backend.Record, a, buf, opts) catch null;
}

/// Worker: stat, record, verification, download, checksum, extraction
/// into the stage dir (nothing else local is touched).
fn runImport(j: *offload.Job) void {
    const x = Xfer.of(j);
    var ar = std.heap.ArenaAllocator.init(j.gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const key = j.key();
    const so = j.b.stat(key) catch |e| return j.failPlug(protocol.code.internal, "checkpoint import", e);
    const s = so orelse return j.fail(protocol.code.not_found, "the storage backend ({s}) has no {s}", .{ j.b.name(), key });
    const rec = loadRecord(j, a) orelse
        return j.fail(protocol.code.bad_params, "checkpoint import refused: {s} has no readable integrity record (exports/{s}.json or {s}); export it again", .{ key, x.ck, x.rec_key });
    if (!std.mem.eql(u8, rec.iid, x.iid) or !std.mem.eql(u8, rec.checkpoint, x.ck) or rec.sha256.len != 64)
        return j.fail(protocol.code.bad_params, "checkpoint import refused: the integrity record of {s} is for another object", .{key});
    if (rec.owner_uid != x.owner and !x.admin)
        return j.fail(protocol.code.permission_denied, "checkpoint import refused: {s} was exported by uid {d}, not by you (uid {d}); only its owner or an admin may import it", .{ key, rec.owner_uid, x.owner });
    if (s.size != rec.size)
        return j.fail(protocol.code.invalid_state, "checkpoint import refused: {s} on the backend is {d} bytes, its record says {d} (replaced or damaged); nothing was changed", .{ key, s.size, rec.size });
    if (s.size > x.room)
        return j.fail(protocol.code.limit_reached, "checkpoint import refused: {s} is {d} bytes, more than the {d} left of the storage budget (instance.storage_max / host.storage)", .{ key, s.size, x.room });
    const got = j.b.get(key, j.tmp, s.size) catch |e| return switch (e) {
        error.NotFound => j.fail(protocol.code.not_found, "the storage backend ({s}) has no {s}", .{ j.b.name(), key }),
        error.TooLarge => j.fail(protocol.code.invalid_state, "checkpoint import refused: {s} grew while downloading; nothing was changed", .{key}),
        else => j.failPlug(protocol.code.internal, "checkpoint import", e),
    };
    const sha = store.backend.fileSha256(j.tmp, got) catch |e| return j.fail(protocol.code.internal, "checkpoint import: checksum failed ({s})", .{@errorName(e)});
    if (got != rec.size or !std.mem.eql(u8, &sha, rec.sha256))
        return j.fail(protocol.code.invalid_state, "checkpoint import refused: {s} does not match its integrity record (sha256 differs: replaced or damaged); nothing was changed", .{key});
    _ = linux.lseek(j.tmp, 0, 0);
    var sbuf: [96]u8 = undefined;
    const stage = x.stageName(&sbuf);
    snap.removeTree(j.gpa, x.fd, stage.ptr) catch {};
    const sfd = snap.makeDir(x.fd, stage.ptr, 0o700) catch |e| return j.fail(protocol.code.internal, "checkpoint import: stage dir: {s}", .{@errorName(e)});
    defer snap.closeFd(sfd);
    x.staged = true;
    const us = archive.unpack(j.gpa, j.tmp, sfd, .{ .chown = x.ids != null, .owner = x.ids, .overlay_xattrs = x.local, .max_entries = x.entry_cap, .max_bytes = x.room, .cancel = &j.cancel }) catch |e| return switch (e) {
        error.OverBudget, error.NoSpaceLeft => j.fail(protocol.code.limit_reached, "checkpoint import refused: it does not fit the storage budget (instance.storage_max / host.storage) or the disk", .{}),
        error.Corrupt, error.BadPath, error.Refused => j.fail(protocol.code.bad_params, "checkpoint import: {s} is not a valid checkpoint archive ({s})", .{ key, @errorName(e) }),
        else => j.fail(protocol.code.internal, "checkpoint import failed: {s}", .{@errorName(e)}),
    };
    x.files = us.files;
    x.data = us.data;
}

/// Daemon thread: the reply (export), or the stage checked and renamed
/// into place (import).
fn finishXfer(j: *offload.Job, m: *Modules, a: std.mem.Allocator) R {
    const x = Xfer.of(j);
    if (j.err) |e| return be.fail(J, j.err_code, a.dupe(u8, e) catch "checkpoint transfer failed");
    if (j.canceled()) return be.fail(J, protocol.code.internal, "checkpoint transfer canceled (daemon stopping)");
    var o = protocol.Obj.init(a);
    o.str(a, "name", a.dupe(u8, j.name) catch "") catch {};
    o.str(a, "checkpoint", a.dupe(u8, x.ck) catch "") catch {};
    o.str(a, "backend", j.b.name()) catch {};
    o.str(a, "key", a.dupe(u8, j.key()) catch "") catch {};
    if (j.kind == .export_ck) {
        o.str(a, "sha256", a.dupe(u8, &j.sha) catch "") catch {};
        o.int(a, "bytes", j.archive) catch {};
        o.int(a, "files", x.files) catch {};
        o.int(a, "checkpoint_bytes", x.ck_bytes) catch {};
        o.str(a, "state", "exported") catch {};
        return .{ .ok = o.value() };
    }
    const key = j.key();
    var sbuf: [96]u8 = undefined;
    const stage = x.stageName(&sbuf);
    const sfd = snap.openDir(x.fd, stage.ptr) catch |e| return be.fromError(J, a, "checkpoint", "import stage", e);
    defer snap.closeFd(sfd);
    const name = j.name;
    const ck = x.ck;
    const ckz = z(a, ck);
    // Another import (or a create) of the same name may have landed meanwhile.
    if (okRc(linux.faccessat(x.fd, ckz.ptr, linux.F_OK, linux.AT.SYMLINK_NOFOLLOW)))
        return failf(a, protocol.code.exists, "instance '{s}' already has a checkpoint '{s}' (pelican checkpoint rm {s} {s} first)", .{ name, ck, name, ck });
    const text = snap.readSmall(a, sfd, "manifest.json", snap.max_manifest) orelse
        return failf(a, protocol.code.bad_params, "checkpoint import: {s} holds no manifest.json: not a Pelican checkpoint", .{key});
    var man = snap.parseManifest(a, text, ck) orelse return failf(a, protocol.code.bad_params, "checkpoint import: {s} has an invalid manifest.json", .{key});
    // Accounting from what is on disk, never from the archive's claims (r205).
    var st: snap.Stats = .{};
    measureParts(m, a, sfd, &st) catch |e| return failf(a, protocol.code.internal, "checkpoint import: measuring the extracted checkpoint failed ({s})", .{@errorName(e)});
    man.bytes = st.bytes;
    man.entries = st.entries;
    var fixed: std.ArrayList([]const u8) = .empty;
    for (snap.parts) |p| if (okRc(linux.faccessat(sfd, z(a, p).ptr, linux.F_OK, linux.AT.SYMLINK_NOFOLLOW))) fixed.append(a, p) catch {};
    man.parts = fixed.items;
    const mtext = snap.encodeManifest(a, man) catch return be.fail(J, protocol.code.internal, "out of memory");
    snap.writeAtomic(sfd, "manifest.json", mtext, 0o600) catch |e| return be.fromError(J, a, "checkpoint", "import manifest", e);
    if (linux.geteuid() == 0) _ = linux.fchownat(sfd, "manifest.json", 0, 0, linux.AT.SYMLINK_NOFOLLOW);
    if (storageRefusal(m, a, "checkpoint import", name, if (m.stor.get(name)) |i| i.used else 0, 0, st.bytes)) |r| return r;
    syncCopy(sfd) catch {};
    if (!okRc(linux.renameat(x.fd, stage.ptr, x.fd, ckz.ptr))) return be.fail(J, protocol.code.internal, "checkpoint import: rename into place failed");
    x.staged = false;
    _ = snap.fsyncDir(x.fd);
    m.stor.markDirty(name);
    o.int(a, "files", x.files) catch {};
    o.int(a, "bytes", x.data) catch {};
    o.int(a, "checkpoint_bytes", st.bytes) catch {};
    o.str(a, "state", "imported") catch {};
    return .{ .ok = o.value() };
}

fn okRc(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}


// ---- restore ------------------------------------------------------------------

fn restore(m: *Modules, a: std.mem.Allocator, name: []const u8, ck: []const u8) R {
    const inst = openInst(m, name) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);
    const root = (openRoot(inst, false) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)) orelse
        return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}'", .{ name, ck });
    defer snap.closeFd(root);
    const ckz = z(a, ck);
    const man = loadManifest(a, root, ckz) orelse return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}' (pelican checkpoint list {s})", .{ name, ck, name });
    const cfd = snap.openDir(root, ckz.ptr) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoint", e);
    defer snap.closeFd(cfd);
    // Stopped first (a live turn is killed; its token revoked).
    const meta = m.st.get(name) catch |e| return be.fromError(J, a, "instance", "lookup", e);
    const was_running = meta.state != .evicted or m.procs.contains(name) or m.adopted.contains(name);
    switch (m.hibernate(a, name)) {
        .ok => {},
        .fail => |f| return failf(a, f.code, "restore {s}: could not stop it first: {s}", .{ name, f.message }),
    }
    // An earlier restore a crash interrupted: finished (or rolled back)
    // first; buildStage would otherwise drop its stage.
    _ = snap.finishRestore(m.gpa, inst, root, null) catch |e| return failf(a, protocol.code.internal, "restore {s}: an earlier interrupted restore could not be finished ({s}); see the daemon log", .{ name, @errorName(e) });
    // dx-env: the sessions the restored instance gets (written after the
    // swap): each checkpointed session's config and harness session, the
    // live usage counters kept (accounting). A session opened since keeps
    // its config but starts anew (the home that held it is rolled back);
    // one closed since comes back.
    var restored: std.ArrayList(NamedMeta) = .empty;
    if (session_mod.any(m, a, name)) {
        const ck_sess = ckSessions(a, cfd, man);
        for (session_mod.list(m, a, name)) |sn| {
            var nm = session_mod.read(m, a, name, sn) orelse continue;
            nm.session = null;
            nm.fork_session = false;
            for (ck_sess) |c| if (std.mem.eql(u8, c.name, sn)) {
                nm.kind = c.meta.kind;
                nm.session = c.meta.session;
                nm.fork_session = c.meta.fork_session;
                nm.model = c.meta.model;
                nm.tools = c.meta.tools;
                nm.mcp = c.meta.mcp;
                nm.hooks = c.meta.hooks;
                nm.settings = c.meta.settings;
            };
            restored.append(a, .{ .name = sn, .meta = nm }) catch {};
        }
        for (ck_sess) |c| {
            const have = for (restored.items) |r| {
                if (std.mem.eql(u8, r.name, c.name)) break true;
            } else false;
            if (!have) restored.append(a, c) catch {};
        }
    }
    const agent_json: ?[]const u8 = null;
    // Crash-safe: the whole checkpoint is copied into a stage beside the
    // live trees first (a failure here leaves the instance as it was),
    // then swapped in by renames (snapshot.buildStage / finishRestore).
    var st: snap.Stats = .{};
    const marker = std.fmt.allocPrint(a, "{{\"pelican_restore\":1,\"checkpoint\":\"{s}\"}}\n", .{ck}) catch "{}\n";
    snap.buildStage(m.gpa, inst, root, cfd, .{ .ck_parts = man.parts, .agent_json = agent_json, .marker = marker }, copyOpts(m, null), &st) catch |e|
        return copyFail(a, "restore (nothing was changed)", e, &st);
    _ = snap.finishRestore(m.gpa, inst, root, null) catch |e| {
        m.say("restore {s}: swap stopped: {s}; finished at the next daemon start", .{ name, @errorName(e) });
        return failf(a, protocol.code.internal, "restore {s}: the swap stopped ({s}); the daemon finishes it at its next start (or retry the restore)", .{ name, @errorName(e) });
    };
    for (restored.items) |r| session_mod.write(m, a, name, r.name, r.meta) catch |e|
        m.say("restore {s}: session {s} could not be saved: {s}", .{ name, r.name, @errorName(e) });
    m.stor.markDirty(name);
    var state: []const u8 = "evicted";
    if (was_running) switch (m.backend().lifecycle(a, name, .@"resume")) {
        .ok => |s| state = s,
        .fail => |f| {
            m.say("restore {s}: restored, but resume failed: {s}", .{ name, f.message });
            state = std.fmt.allocPrint(a, "evicted (resume failed: {s})", .{f.message}) catch "evicted";
        },
    };
    m.say("restore {s}: {s} ({d} entries)", .{ name, ck, st.entries });
    var ev = protocol.Obj.init(a);
    ev.str(a, "instance", name) catch {};
    ev.str(a, "checkpoint", ck) catch {};
    m.publish("instance.restored", "pelican", ev.value(), name);
    var r = protocol.Obj.init(a);
    r.str(a, "name", name) catch {};
    r.str(a, "checkpoint", ck) catch {};
    r.str(a, "state", state) catch {};
    if (man.session) |s| r.str(a, "session", s) catch {};
    return .{ .ok = r.value() };
}

// ---- fork ---------------------------------------------------------------------

fn fork(m: *Modules, a: std.mem.Allocator, req: be.SnapshotRequest) R {
    const src = req.name;
    const new = req.new_name.?;
    if (!modules.validName(new)) return failf(a, protocol.code.bad_params, "invalid instance name '{s}'", .{new[0..@min(new.len, 64)]});
    if (m.st.get(new)) |_| return failf(a, protocol.code.exists, "instance '{s}' already exists", .{new}) else |_| {}
    if (m.specs.get(src) != null)
        return failf(a, protocol.code.unsupported, "fork of '{s}': instances with a program are not forked in this build; fork agent (--agent) or workspace-only instances, or checkpoint/restore it", .{src});
    const meta = m.st.get(src) catch |e| return be.fromError(J, a, "instance", "lookup", e);
    const inst = openInst(m, src) catch |e| return be.fromError(J, a, "instance", "open instance dir", e);
    defer snap.closeFd(inst);

    // Where the copy comes from: a checkpoint dir, or the instance itself.
    var from = inst;
    var root: i32 = -1;
    var man: ?snap.Manifest = null;
    defer if (from != inst) snap.closeFd(from);
    defer snap.closeFd(root);
    if (req.checkpoint) |ck| {
        root = (openRoot(inst, false) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoints dir", e)) orelse
            return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}'", .{ src, ck });
        const ckz = z(a, ck);
        man = loadManifest(a, root, ckz) orelse return failf(a, protocol.code.not_found, "instance '{s}' has no checkpoint '{s}' (pelican checkpoint list {s})", .{ src, ck, src });
        from = snap.openDir(root, ckz.ptr) catch |e| return be.fromError(J, a, "checkpoint", "open checkpoint", e);
    } else if (m.turns.map.contains(src)) {
        return failf(a, protocol.code.busy, "a turn is running on '{s}'; fork it when the turn ends, or fork a checkpoint (--from)", .{src});
    }
    // dx-env: every session of the source (or of the checkpoint) goes with
    // the fork; the primary one (`default`, else the first) is its spawn's.
    const sess: []const NamedMeta = if (man) |mf| ckSessions(a, from, mf) else liveSessions(m, a, src);
    const primary: ?NamedMeta = if (sess.len == 0) null else blk: {
        for (sess) |x| if (std.mem.eql(u8, x.name, session_mod.default_name)) break :blk x;
        break :blk sess[0];
    };
    const am: ?turn_mod.Meta = if (primary) |x| x.meta else null;

    var ms: snap.Stats = .{};
    measureParts(m, a, from, &ms) catch |e| return copyFail(a, "fork (measure)", e, &ms);
    if (storageRefusal(m, a, "fork", new, 0, 0, ms.bytes)) |r| return r;

    // The new instance: same image, limits and agent config; the caller owns it.
    const image = meta.image[0..meta.image_len];
    const spec: be.SpawnSpec = .{
        .name = new,
        .image = image,
        .memory_max = meta.memory_max,
        .cpu_weight = meta.cpu_weight,
        .caller = req.caller,
        .agent = if (am) |x| .{ .kind = x.kind, .model = x.model, .tools = x.tools } else null,
        .session = if (primary) |x| x.name else null,
    };
    const row = switch (m.backend().spawn(a, spec)) {
        .ok => |r| r,
        .fail => |f| return failf(a, f.code, "fork: cannot create '{s}': {s}", .{ new, f.message }),
    };
    var done = false;
    defer if (!done) switch (m.backend().lifecycle(a, new, .destroy)) {
        .ok => {},
        .fail => |f| m.say("fork {s} -> {s}: failed, and the partial instance could not be destroyed: {s}", .{ src, new, f.message }),
    };

    // Ids: the new instance's own (root + full rung: a pool slot, recorded
    // now so no other instance gets it), files of the source's moved to it.
    var remap: ?snap.Remap = null;
    var new_ids: ?snap.Ids = null;
    if (linux.geteuid() == 0) {
        const sids = m.host_ids.get(src) orelse (m.instanceIds(src) catch |e| return be.fromError(J, a, "isolation", "source instance ids", e));
        m.refreshLaunchRecord(a, new, m.specs.get(new) orelse .{}) catch |e| return be.fromError(J, a, "store", "launch record", e);
        const nids = m.instanceIds(new) catch |e| return be.fromError(J, a, "isolation", "instance ids", e);
        new_ids = .{ .uid = nids.uid, .gid = nids.gid };
        remap = .{ .from = .{ .uid = sids.uid, .gid = sids.gid }, .to = new_ids.? };
    }
    const ninst = openInst(m, new) catch |e| return be.fromError(J, a, "instance", "open new instance dir", e);
    defer snap.closeFd(ninst);
    var st: snap.Stats = .{};
    var o = copyOpts(m, remap);
    o.max_bytes = ms.bytes +| ms.bytes / 8 +| (1 << 20);
    // The uid boundary: no set-id bit and no security.* xattr crosses it
    // (snapshot.xattrAllowed), and no credential file.
    o.strip_setid = true;
    for (snap.parts) |p| {
        const pz = z(a, p);
        const s = snap.openDir(from, pz.ptr) catch |e| if (e == error.NotFound) continue else return copyFail(a, "fork", e, &st);
        defer snap.closeFd(s);
        const d = snap.makeDir(ninst, pz.ptr, 0o700) catch |e| return copyFail(a, "fork", e, &st);
        defer snap.closeFd(d);
        if (std.mem.eql(u8, p, "agent")) if (new_ids) |ids| {
            _ = linux.fchown(d, ids.uid, ids.gid);
        };
        snap.copyTree(m.gpa, s, d, partOpts(o, p), &st) catch |e| return copyFail(a, "fork", e, &st);
    }
    if (st.bytes > ms.bytes) if (storageRefusal(m, a, "fork", new, 0, 0, st.bytes)) |r| return r;
    // The copy on disk before agent.json makes the new instance usable.
    syncCopy(ninst) catch return be.fail(J, protocol.code.internal, "fork: syncfs failed");
    var lineage: []const u8 = "";
    var renamed_claude = false;
    var dropped_codex = false;
    for (sess) |sx| {
        const x = sx.meta;
        var nm: turn_mod.Meta = .{ .kind = x.kind, .model = x.model, .tools = x.tools, .mcp = x.mcp, .hooks = x.hooks, .settings = x.settings, .session = x.session };
        if (x.session != null) {
            nm.fork_session = true;
            if (am != null and std.mem.eql(u8, x.kind, am.?.kind) and lineage.len == 0)
                lineage = if (std.mem.eql(u8, x.kind, "codex")) "codex exec fork" else "claude --resume --fork-session";
            if (std.mem.eql(u8, x.kind, "claude") and m.rung != .full and !renamed_claude) {
                renameClaudeProject(m, a, src, new, ninst);
                renamed_claude = true;
            }
            if (std.mem.eql(u8, x.kind, "codex") and m.rung != .full and !dropped_codex) {
                dropCodexIndex(m, ninst);
                dropped_codex = true;
            }
        }
        session_mod.write(m, a, new, sx.name, nm) catch |e| return be.fromError(J, a, "agent", "write the session files", e);
    }
    m.stor.markDirty(new);
    done = true;
    m.say("fork {s} -> {s}{s}{s} ({d} entries{s}{s})", .{ src, new, if (req.checkpoint != null) " from " else "", req.checkpoint orelse "", st.entries, if (lineage.len > 0) "; session: " else "", lineage });
    var ev = protocol.Obj.init(a);
    ev.str(a, "instance", new) catch {};
    ev.str(a, "from", src) catch {};
    if (req.checkpoint) |ck| ev.str(a, "checkpoint", ck) catch {};
    m.publish("instance.forked", "pelican", ev.value(), new);
    var r = protocol.Obj.init(a);
    r.str(a, "name", new) catch {};
    r.str(a, "from", src) catch {};
    if (req.checkpoint) |ck| r.str(a, "checkpoint", ck) catch {};
    r.str(a, "state", row.state) catch {};
    r.int(a, "bytes", st.bytes) catch {};
    if (new_ids) |ids| r.int(a, "uid", ids.uid) catch {};
    if (lineage.len > 0) r.str(a, "session_fork", lineage) catch {};
    return .{ .ok = r.value() };
}

/// Light / limits_only: codex's thread index (`state_<n>.sqlite*` in
/// CODEX_HOME) records each rollout file by its absolute host path, i.e.
/// in the source's home, which the fork cannot read. Dropped from the
/// copy, codex rebuilds it from the copied `sessions/` on the next turn.
fn dropCodexIndex(m: *Modules, ninst: i32) void {
    const r = fsx.openat2(ninst, "agent/.codex", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return;
    const d: i32 = @intCast(r);
    defer snap.closeFd(d);
    var buf: [8192]u8 = undefined;
    var names: [16][64]u8 = undefined;
    var lens: [16]usize = undefined;
    var k: usize = 0;
    while (k < names.len) {
        const n = linux.getdents64(d, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var pos: usize = 0;
        while (pos < n and k < names.len) {
            const reclen = std.mem.readInt(u16, buf[pos + 16 ..][0..2], .little);
            const nm = std.mem.span(@as([*:0]const u8, @ptrCast(buf[pos + 19 ..].ptr)));
            pos += reclen;
            if (!std.mem.startsWith(u8, nm, "state_") or std.mem.indexOf(u8, nm, ".sqlite") == null or nm.len >= 64) continue;
            @memcpy(names[k][0..nm.len], nm);
            names[k][nm.len] = 0;
            lens[k] = nm.len;
            k += 1;
        }
    }
    for (names[0..k], lens[0..k]) |*nb, len| {
        const nz: [*:0]const u8 = @ptrCast(nb);
        const u = linux.unlinkat(d, nz, 0);
        if (linux.errno(u) != .SUCCESS and linux.errno(u) != .NOENT) m.say("fork: cannot drop the copied codex index {s}: {s}", .{ nb[0..len], @tagName(linux.errno(u)) });
    }
}

/// Light / limits_only: claude's cwd is the host workspace path, which
/// names its project dir; the copied session moves to the new key.
fn renameClaudeProject(m: *Modules, a: std.mem.Allocator, src: []const u8, new: []const u8, ninst: i32) void {
    const sw = std.fmt.allocPrint(a, "{s}/instances/{s}/workspace", .{ m.st.abs_dir, src }) catch return;
    const nw = std.fmt.allocPrint(a, "{s}/instances/{s}/workspace", .{ m.st.abs_dir, new }) catch return;
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    const k1 = snap.claudeProjectKey(&b1, sw) orelse return;
    const k2 = snap.claudeProjectKey(&b2, nw) orelse return;
    // Copied from the source's (instance-writable) home: no symlink followed.
    const pr = fsx.openat2(ninst, "agent/.claude/projects", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(pr) != .SUCCESS) return;
    const proj: i32 = @intCast(pr);
    defer snap.closeFd(proj);
    const r = linux.renameat(proj, z(a, k1).ptr, proj, z(a, k2).ptr);
    if (linux.errno(r) != .SUCCESS and linux.errno(r) != .NOENT) m.say("fork {s} -> {s}: cannot move the claude project dir: {s}", .{ src, new, @tagName(linux.errno(r)) });
}
