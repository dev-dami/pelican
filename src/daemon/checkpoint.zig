//! User checkpoints, restore and fork (card d5-fork): the daemon side of
//! `pelican checkpoint <inst> [name]`, `checkpoint list|rm`, `restore` and
//! `fork`. The copies and the manifest live in store/snapshot.zig; this
//! file decides when they may run and wires them to the instance's state.
//!
//! - checkpoint: only between turns (a live turn: busy). A running program
//!   is frozen (cgroup.freeze) for the copy and thawed after. The store's
//!   own checkpoint (session + manifest generation) is written first, as
//!   before. Bounded: the instance's live usage + its checkpoints + the new
//!   one must fit instance.storage_max, and all instances + all
//!   checkpoints must fit host.storage.
//! - restore: the instance is stopped (hibernated), its upper, workspace
//!   and agent home are replaced by the checkpoint's, agent.json gets the
//!   checkpoint's session back (usage counters stay: they are accounting),
//!   and an instance that was running is resumed.
//! - fork: a new instance (the caller owns it) from a checkpoint or the
//!   current state, with its own pool uid (copied files remapped), a fresh
//!   gateway token (minted by its first turn) and a new CLI session
//!   lineage: its first turn resumes the copied session as a fork
//!   (`claude --resume <id> --fork-session`, `codex exec fork <id>`).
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
const loop_mod = @import("loop.zig");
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
    return switch (req.op) {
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
        error.TooManyEntries, error.TooDeep => failf(a, protocol.code.limit_reached, "{s} refused: {s} (more than {d} entries, or nested deeper than 128)", .{ what, @errorName(e), max_entries }),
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
        try snap.measure(m.gpa, d, .{ .max_entries = max_entries }, st);
    }
}

/// Storage admission for `bytes` more of checkpoint/fork copies.
fn storageRefusal(m: *Modules, a: std.mem.Allocator, what: []const u8, name: []const u8, live: u64, mine: u64, bytes: u64) ?R {
    const lim = m.cfg.instance.storage_max;
    if (lim > 0 and live +| mine +| bytes > lim)
        return failf(a, protocol.code.limit_reached, "{s} refused: instance '{s}' would pass instance.storage_max ({f} live + {f} in its checkpoints + {f} new > {f}). Remove a checkpoint (pelican checkpoint rm {s} <name>), free space, or raise instance.storage_max", .{ what, name, human(live), human(mine), human(bytes), human(lim), name });
    const cap = m.cfg.host.storage;
    if (cap > 0) {
        const all = countAll(m, a).bytes;
        const used = m.stor.hostUsed();
        if (used +| all +| bytes > cap)
            return failf(a, protocol.code.limit_reached, "{s} refused: host.storage would be passed (instances use {f}, checkpoints {f}, {f} new > {f}). Remove checkpoints or instances, or raise host.storage", .{ what, human(used), human(all), human(bytes), human(cap) });
    }
    return null;
}

fn copyOpts(remap: ?snap.Remap) snap.Options {
    return .{ .chown = linux.geteuid() == 0, .remap = remap, .max_entries = max_entries };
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
    const have = entries(m, a, root, true) catch |e| return be.fromError(J, a, "checkpoint", "list checkpoints", e);
    var names: std.ArrayList([]const u8) = .empty;
    var mine: u64 = 0;
    for (have) |e| {
        names.append(a, e.name) catch {};
        mine +|= e.manifest.bytes;
    }
    var nb: [32]u8 = undefined;
    const ck = want orelse snap.autoName(&nb, names.items);
    for (have) |e| if (std.mem.eql(u8, e.name, ck))
        return failf(a, protocol.code.exists, "instance '{s}' already has a checkpoint '{s}' (pelican checkpoint rm {s} {s} first)", .{ name, ck, name, ck });
    if (have.len >= snap.max_per_instance)
        return failf(a, protocol.code.limit_reached, "instance '{s}' has {d} checkpoints, the most kept; remove one first (pelican checkpoint rm {s} <name>)", .{ name, have.len, name });

    // Freeze a running program for the copy (thawed after); a cgroup that
    // was already frozen (storage) stays as it was.
    var frozen: ?*cgroup.Group = null;
    if (m.procs.contains(name) or m.adopted.contains(name)) {
        const g = m.groupFor(name) orelse
            return failf(a, protocol.code.invalid_state, "'{s}' runs without an instance cgroup, so it cannot be frozen for a consistent copy; hibernate it first (pelican hibernate {s})", .{ name, name });
        var fb: [8]u8 = undefined;
        const cur = cgroup.fs.read(g.fd, "cgroup.freeze", &fb) catch "0";
        if (!std.mem.startsWith(u8, cur, "1")) {
            cgroup.freeze(g.*, 2000) catch |e| return failf(a, protocol.code.internal, "checkpoint {s}: cannot freeze its processes ({s}); retry", .{ name, @errorName(e) });
            frozen = g;
        }
    }
    defer if (frozen) |g| cgroup.thaw(g.*, 2000) catch |e| m.say("checkpoint {s}: thaw failed: {s}", .{ name, @errorName(e) });

    var ms: snap.Stats = .{};
    measureParts(m, a, inst, &ms) catch |e| return copyFail(a, "checkpoint (measure)", e, &ms);
    if (storageRefusal(m, a, "checkpoint", name, ms.bytes, mine, ms.bytes)) |r| return r;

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
    var o = copyOpts(null);
    // A little slack over the measurement: files the copy finds grown.
    o.max_bytes = ms.bytes +| ms.bytes / 8 +| (1 << 20);
    for (snap.parts) |p| {
        const pz = z(a, p);
        const s = snap.openDir(inst, pz.ptr) catch |e| if (e == error.NotFound) continue else return copyFail(a, "checkpoint", e, &st);
        defer snap.closeFd(s);
        const d = snap.makeDir(tfd, pz.ptr, 0o700) catch |e| return copyFail(a, "checkpoint", e, &st);
        defer snap.closeFd(d);
        snap.copyTree(m.gpa, s, d, o, &st) catch |e| return copyFail(a, "checkpoint", e, &st);
        parts_done.append(a, p) catch {};
    }
    const am = turn_mod.readMeta(m, a, name);
    if (am != null) {
        const text = snap.readSmall(a, inst, "agent.json", 64 * 1024) orelse return be.fail(J, protocol.code.internal, "checkpoint: cannot read agent.json");
        snap.writeAtomic(tfd, "agent.json", text, 0o600) catch |e| return copyFail(a, "checkpoint (agent.json)", e, &st);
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
    snap.writeAtomic(tfd, "manifest.json", text, 0o600) catch |e| return copyFail(a, "checkpoint (manifest)", e, &st);
    const ckz = z(a, ck);
    if (linux.errno(linux.renameat(root, tmp.ptr, root, ckz.ptr)) != .SUCCESS) return be.fail(J, protocol.code.internal, "checkpoint: cannot commit (rename)");
    committed = true;
    _ = linux.fsync(root);
    m.say("checkpoint {s}: {s} ({d} entries, {d} files reflinked, {d} copied)", .{ name, ck, st.entries, st.reflinked, st.copied });

    var ev = protocol.Obj.init(a);
    ev.str(a, "instance", name) catch {};
    ev.str(a, "checkpoint", ck) catch {};
    ev.int(a, "bytes", st.bytes) catch {};
    m.publish("instance.checkpointed", "pelican", ev.value(), name);

    var r = manifestJson(a, man) catch return be.fail(J, protocol.code.internal, "out of memory");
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
    var st: snap.Stats = .{};
    const o = copyOpts(null);
    for (snap.parts ++ [_][]const u8{"work"}) |p| {
        const pz = z(a, p);
        var in_ck = false;
        for (man.parts) |x| in_ck = in_ck or std.mem.eql(u8, x, p);
        const live = (if (in_ck) snap.makeDir(inst, pz.ptr, 0o700) else snap.openDir(inst, pz.ptr)) catch |e| {
            if (e == error.NotFound) continue;
            return copyFail(a, "restore", e, &st);
        };
        defer snap.closeFd(live);
        snap.clearTree(m.gpa, live) catch |e| return copyFail(a, "restore (clear)", e, &st);
        if (!in_ck) continue;
        const s = snap.openDir(cfd, pz.ptr) catch |e| return copyFail(a, "restore", e, &st);
        defer snap.closeFd(s);
        snap.copyTree(m.gpa, s, live, o, &st) catch |e| return copyFail(a, "restore", e, &st);
    }
    if (turn_mod.readMeta(m, a, name)) |cur| if (man.agent) {
        // The checkpoint's agent config and session; usage stays (accounting).
        const text = snap.readSmall(a, cfd, "agent.json", 64 * 1024) orelse "";
        const old = std.json.parseFromSliceLeaky(turn_mod.Meta, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch null;
        var nm = cur;
        nm.session = if (old) |x| x.session else man.session;
        if (old) |x| {
            nm.model = x.model;
            nm.tools = x.tools;
            nm.fork_session = x.fork_session;
        }
        turn_mod.writeMeta(m, a, name, nm) catch |e| return be.fromError(J, a, "agent", "write agent.json", e);
    } else {
        // Checkpointed before it was an agent with a session: the home that
        // held the session is gone, so the next turn starts a new one.
        var nm = cur;
        nm.session = null;
        nm.fork_session = false;
        turn_mod.writeMeta(m, a, name, nm) catch |e| return be.fromError(J, a, "agent", "write agent.json", e);
    };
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
    const am: ?turn_mod.Meta = if (man) |mf| blk: {
        if (!mf.agent) break :blk null;
        const text = snap.readSmall(a, from, "agent.json", 64 * 1024) orelse break :blk null;
        break :blk std.json.parseFromSliceLeaky(turn_mod.Meta, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch null;
    } else turn_mod.readMeta(m, a, src);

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
    var o = copyOpts(remap);
    o.max_bytes = ms.bytes +| ms.bytes / 8 +| (1 << 20);
    for (snap.parts) |p| {
        const pz = z(a, p);
        const s = snap.openDir(from, pz.ptr) catch |e| if (e == error.NotFound) continue else return copyFail(a, "fork", e, &st);
        defer snap.closeFd(s);
        const d = snap.makeDir(ninst, pz.ptr, 0o700) catch |e| return copyFail(a, "fork", e, &st);
        defer snap.closeFd(d);
        if (std.mem.eql(u8, p, "agent")) if (new_ids) |ids| {
            _ = linux.fchown(d, ids.uid, ids.gid);
        };
        snap.copyTree(m.gpa, s, d, o, &st) catch |e| return copyFail(a, "fork", e, &st);
    }
    var lineage: []const u8 = "";
    if (am) |x| {
        var nm: turn_mod.Meta = .{ .kind = x.kind, .model = x.model, .tools = x.tools, .session = x.session };
        if (x.session != null) {
            nm.fork_session = true;
            lineage = if (std.mem.eql(u8, x.kind, "codex")) "codex exec fork" else "claude --resume --fork-session";
            if (std.mem.eql(u8, x.kind, "claude") and m.rung != .full) renameClaudeProject(m, a, src, new, ninst);
            if (std.mem.eql(u8, x.kind, "codex") and m.rung != .full) dropCodexIndex(m, ninst);
        }
        turn_mod.writeMeta(m, a, new, nm) catch |e| return be.fromError(J, a, "agent", "write agent.json", e);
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
