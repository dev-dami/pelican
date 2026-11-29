//! Store: the durable instance registry. Wraps an in-memory
//! `instance.Registry` with the on-disk layout and the journal.
//!
//! Layout under data_dir:
//!   instances/<id>/{meta.json, workspace/, upper/, work/, session/,
//!                   manifest.txt, delta.txt, checkpoint.json}
//!   instances/.new-<id>/    half-created (removed on open)
//!   instances/.trash-<id>/  half-destroyed (removed on open)
//!   instances/.orphan-<id>-<ms>/  dir with no usable meta (kept for a human)
//!   journal/seg-*.log
//!   images/
//!
//! Startup is lazy: the index is rebuilt by replaying the journal (one
//! sequential read); meta.json is only read for dirs the journal does not
//! know (repair path). Per-instance manifests and sessions are read only on
//! checkpoint/resume.
//!
//! Durability: create fsyncs meta.json + instances/ (the journal record is
//! group-committed; open() adopts from meta.json if it is lost);
//! checkpoint, evict, resume and destroy fsync the journal before returning. Plain transitions are group-committed (lost at
//! most `journal.sync_interval_ms` of them on power loss).
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const instance = @import("../instance/root.zig");
const Metadata = instance.Metadata;
const State = instance.State;
const journal = @import("journal.zig");
const fsutil = @import("fsutil.zig");
const meta = @import("meta.zig");
const ckpt = @import("checkpoint.zig");

pub const Options = struct {
    /// 0 = unlimited.
    max_instances: u32 = 0,
    journal: journal.Options = .{},
    /// host.storage: total bytes of upper+workspace across instances; 0 = off.
    host_storage_max: u64 = 0,
    /// Largest session blob resume will read.
    session_max: usize = 64 * 1024 * 1024,
    /// fsync meta.json and instances/ on create (2 fsyncs). Off only for
    /// bulk loads that can afford to lose recent creates on power failure.
    durable_create: bool = true,
    /// Compact when the journal has this many segments (0 = never auto).
    compact_segments: u32 = 8,
};

pub const RepairStats = struct {
    half_created: u32 = 0,
    half_destroyed: u32 = 0,
    /// Dirs known only from meta.json (journal lost them).
    from_meta: u32 = 0,
    /// Index entries whose dir vanished.
    dropped: u32 = 0,
    /// Dirs with no usable meta.json and no journal entry.
    orphaned: u32 = 0,
    /// meta.json rewritten from the index.
    meta_rewritten: u32 = 0,
    stray_links: u32 = 0,
};

/// Journal payload for `.transition` and `.checkpoint` records.
const Patch = struct {
    id: []const u8,
    state: ?State = null,
    ts: i64 = 0,
    gen: ?u64 = null,
    cursor: ?u64 = null,
};

pub const ResumeInfo = struct {
    id: []const u8,
    name: []const u8,
    image: []const u8,
    memory_max: u64,
    cpu_weight: u32,
    cpu_max_pct: u32,
    pids_max: u32,
    storage_max: u64,
    priority: i8,
    instance_dir: []const u8,
    workspace: []const u8,
    upper: []const u8,
    work: []const u8,
    session_dir: []const u8,
    /// session/session.bin (may not exist if the agent never sent a blob).
    session_file: []const u8,
    has_session: bool,
    /// First event seq the instance has not consumed.
    event_cursor: u64,
    checkpoint_gen: u64,
};

pub const Quota = struct {
    used: u64,
    limit: u64,
    over: bool,
    host_used: u64,
    host_limit: u64,
    host_over: bool,
};

pub const Error = error{
    PathEscape,
    NotCheckpointed,
    QuotaExceeded,
    Corrupt,
};

const subdirs = [_][]const u8{ "workspace", "upper", "work", "session" };

pub const Store = struct {
    gpa: std.mem.Allocator,
    io: Io,
    opts: Options,
    /// Canonical absolute data dir (owned).
    abs_dir: [:0]const u8,
    root: Dir,
    inst: Dir,
    reg: instance.Registry,
    j: journal.Journal,
    repair: RepairStats = .{},

    pub fn open(gpa: std.mem.Allocator, io: Io, data_dir: []const u8, opts: Options) !Store {
        var root = try Dir.cwd().createDirPathOpen(io, data_dir, .{ .open_options = .{ .iterate = true } });
        errdefer root.close(io);
        try root.createDirPath(io, "instances");
        try root.createDirPath(io, "images");
        const abs = try root.realPathFileAlloc(io, ".", gpa);
        errdefer gpa.free(abs);
        var inst = try root.openDir(io, "instances", .{ .iterate = true, .follow_symlinks = false });
        errdefer inst.close(io);
        var j = try journal.Journal.open(gpa, io, abs, opts.journal);
        errdefer j.close();

        var s: Store = .{
            .gpa = gpa,
            .io = io,
            .opts = opts,
            .abs_dir = abs,
            .root = root,
            .inst = inst,
            .reg = instance.Registry.init(gpa, 0),
            .j = j,
        };
        s.reg.io = io;
        errdefer s.reg.deinit();
        try s.j.replay(0, &s);
        try s.reconcile();
        s.reg.max_instances = opts.max_instances;
        try s.j.sync();
        return s;
    }

    pub fn close(self: *Store) void {
        self.j.close();
        self.reg.deinit();
        self.inst.close(self.io);
        self.root.close(self.io);
        self.gpa.free(self.abs_dir);
        self.* = undefined;
    }

    fn now(self: *const Store) i64 {
        return instance.nowMs(self.io);
    }

    // ------------------------------------------------------------ replay

    /// Journal replay callback.
    pub fn onRecord(self: *Store, r: journal.Record) !void {
        switch (r.kind) {
            .meta => {
                const m = meta.decode(self.gpa, r.bytes) catch return; // skip bad
                if (self.reg.get(m.idSlice())) |cur| {
                    const used = cur.storage_used;
                    cur.* = m;
                    cur.storage_used = used;
                } else |_| try self.reg.register(m);
            },
            .transition, .checkpoint => {
                const p = std.json.parseFromSlice(Patch, self.gpa, r.bytes, .{ .ignore_unknown_fields = true }) catch return;
                defer p.deinit();
                const m = self.reg.get(p.value.id) catch return;
                if (p.value.state) |st| {
                    if (st == .destroyed) {
                        self.reg.remove(p.value.id) catch {};
                        return;
                    }
                    if (m.state == .awaiting and st != .awaiting) m.awaiting_topic_len = 0;
                    m.state = st;
                    m.state_changed_ms = p.value.ts;
                    if (st == .active) m.last_active_ms = p.value.ts;
                }
                if (p.value.gen) |g| m.checkpoint_gen = g;
                if (p.value.cursor) |c| m.event_cursor = c;
            },
            .destroy => {
                const p = std.json.parseFromSlice(Patch, self.gpa, r.bytes, .{ .ignore_unknown_fields = true }) catch return;
                defer p.deinit();
                self.reg.remove(p.value.id) catch {};
            },
            else => {},
        }
    }

    /// Make the index and the instances/ dir agree; repair half-done work.
    fn reconcile(self: *Store) !void {
        const io = self.io;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = seen.keyIterator();
            while (kit.next()) |k| self.gpa.free(k.*);
            seen.deinit(self.gpa);
        }
        var junk: std.ArrayList([]u8) = .empty;
        defer {
            for (junk.items) |n| self.gpa.free(n);
            junk.deinit(self.gpa);
        }

        var it = self.inst.iterate();
        while (try it.next(io)) |e| {
            if (e.kind == .sym_link) {
                // Never follow; a link here can only be planted.
                self.inst.deleteFile(io, e.name) catch {};
                self.repair.stray_links += 1;
                continue;
            }
            if (e.kind != .directory) continue;
            if (std.mem.startsWith(u8, e.name, ".new-") or std.mem.startsWith(u8, e.name, ".trash-")) {
                try junk.append(self.gpa, try self.gpa.dupe(u8, e.name));
                continue;
            }
            if (e.name[0] == '.') continue; // .orphan-* and friends
            if (instance.validateId(e.name)) |_| {} else |_| continue;
            try seen.put(self.gpa, try self.gpa.dupe(u8, e.name), {});
        }
        for (junk.items) |n| {
            if (n[1] == 'n') self.repair.half_created += 1 else self.repair.half_destroyed += 1;
            fsutil.removeTreeSafe(io, self.inst, n) catch {};
        }

        // Dirs the index does not know: adopt from meta.json or quarantine.
        var sit = seen.keyIterator();
        while (sit.next()) |k| {
            const id = k.*;
            if (self.reg.get(id)) |m| {
                var pb: [96]u8 = undefined;
                const st = self.inst.statFile(io, try metaPath(&pb, id), .{ .follow_symlinks = false }) catch null;
                if (st == null) {
                    try self.writeMeta(m, .full);
                    self.repair.meta_rewritten += 1;
                }
                continue;
            } else |_| {}
            const loaded = self.loadMetaFile(id) catch null;
            if (loaded) |m| {
                if (std.mem.eql(u8, m.idSlice(), id)) {
                    try self.reg.register(m);
                    const enc = try meta.encode(self.gpa, &m);
                    defer self.gpa.free(enc);
                    _ = try self.j.appendKind(.meta, enc);
                    self.repair.from_meta += 1;
                    continue;
                }
            }
            var nb: [128]u8 = undefined;
            const dst = try std.fmt.bufPrint(&nb, ".orphan-{s}-{d}", .{ id, self.now() });
            Dir.rename(self.inst, id, self.inst, dst, io) catch {};
            self.repair.orphaned += 1;
        }

        // Index entries whose dir is gone: half-created or half-destroyed.
        var gone: std.ArrayList([]const u8) = .empty;
        defer gone.deinit(self.gpa);
        var rit = self.reg.iterator();
        while (rit.next()) |m| {
            if (!seen.contains(m.*.idSlice())) try gone.append(self.gpa, m.*.idSlice());
        }
        for (gone.items) |id| {
            try self.journalPatch(.destroy, .{ .id = id }, false);
            self.reg.remove(id) catch {};
            self.repair.dropped += 1;
        }
    }

    // ------------------------------------------------------------ helpers

    fn metaPath(buf: *[96]u8, id: []const u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "{s}/meta.json", .{id});
    }

    fn loadMetaFile(self: *Store, id: []const u8) !Metadata {
        var pb: [96]u8 = undefined;
        const text = try self.inst.readFileAlloc(self.io, try metaPath(&pb, id), self.gpa, .limited(16 * 1024));
        defer self.gpa.free(text);
        return meta.decode(self.gpa, text);
    }

    fn openInst(self: *Store, id: []const u8) !Dir {
        try instance.validateId(id);
        return self.inst.openDir(self.io, id, .{ .iterate = true, .follow_symlinks = false }) catch |e| switch (e) {
            error.SymLinkLoop, error.NotDir => error.PathEscape,
            else => e,
        };
    }

    fn writeMeta(self: *Store, m: *const Metadata, mode: fsutil.Sync) !void {
        const enc = try meta.encode(self.gpa, m);
        defer self.gpa.free(enc);
        var d = try self.openInst(m.idSlice());
        defer d.close(self.io);
        try fsutil.atomicWriteOpts(self.io, d, "meta.json", enc, mode);
    }

    fn journalPatch(self: *Store, kind: journal.Kind, p: Patch, durable: bool) !void {
        var aw: Io.Writer.Allocating = .init(self.gpa);
        defer aw.deinit();
        try std.json.Stringify.value(p, .{ .emit_null_optional_fields = false }, &aw.writer);
        if (durable) _ = try self.j.appendDurable(kind, aw.written()) else _ = try self.j.appendKind(kind, aw.written());
    }

    fn journalMeta(self: *Store, m: *const Metadata, durable: bool) !void {
        const enc = try meta.encode(self.gpa, m);
        defer self.gpa.free(enc);
        if (durable) _ = try self.j.appendDurable(.meta, enc) else _ = try self.j.appendKind(.meta, enc);
    }

    // ------------------------------------------------------------ API

    pub fn get(self: *Store, id: []const u8) !*Metadata {
        return self.reg.get(id);
    }

    pub fn count(self: *const Store) u32 {
        return self.reg.count();
    }

    /// Register a new instance and lay out its dirs. The dir is built as
    /// `.new-<id>` and renamed into place, so a crash never leaves a
    /// half-made `instances/<id>`.
    pub fn create(self: *Store, m_in: Metadata) !*Metadata {
        const io = self.io;
        const id = m_in.idSlice();
        try instance.validateId(id);
        if (self.reg.get(id)) |_| return error.Exists else |_| {}
        if (self.opts.max_instances != 0 and self.reg.count() >= self.opts.max_instances) return error.LimitReached;
        if (self.inst.statFile(io, id, .{ .follow_symlinks = false })) |_| return error.Exists else |_| {}

        var m = m_in;
        m.state = .created;
        const t = self.now();
        if (m.created_ms == 0) m.created_ms = t;
        m.state_changed_ms = t;

        var nb: [80]u8 = undefined;
        const tmp = try std.fmt.bufPrint(&nb, ".new-{s}", .{id});
        fsutil.removeTreeSafe(io, self.inst, tmp) catch {};
        {
            var d = try self.inst.createDirPathOpen(io, tmp, .{});
            defer d.close(io);
            for (subdirs) |sd| try d.createDir(io, sd, .default_dir);
            const enc = try meta.encode(self.gpa, &m);
            defer self.gpa.free(enc);
            // Written in place: the whole dir appears atomically on rename.
            const f = try d.createFile(io, "meta.json", .{});
            defer f.close(io);
            try f.writeStreamingAll(io, enc);
            if (self.opts.durable_create) try f.sync(io);
        }
        try Dir.rename(self.inst, tmp, self.inst, id, io);
        // meta.json + this dir fsync make the create durable on their own:
        // if the group-committed journal record is lost, open() adopts the
        // instance from meta.json. So the journal record need not fsync.
        if (self.opts.durable_create) fsutil.fsyncDir(self.inst);
        errdefer fsutil.removeTreeSafe(io, self.inst, id) catch {};
        try self.journalMeta(&m, false);
        try self.reg.register(m);
        return self.reg.get(id);
    }

    /// Validated state change, group-committed to the journal.
    pub fn transition(self: *Store, id: []const u8, to: State) !void {
        if (to == .destroyed) return self.destroy(id);
        const t = self.now();
        try self.reg.transitionAt(id, to, t);
        try self.journalPatch(.transition, .{ .id = id, .state = to, .ts = t }, false);
    }

    pub fn setPriority(self: *Store, id: []const u8, priority: i8) !void {
        const m = try self.reg.get(id);
        m.priority = priority;
        try self.journalMeta(m, false);
    }

    /// Record that the instance consumed events up to (excluding) `cursor`.
    pub fn setCursor(self: *Store, id: []const u8, cursor: u64) !void {
        const m = try self.reg.get(id);
        m.event_cursor = cursor;
        try self.journalPatch(.checkpoint, .{ .id = id, .cursor = cursor }, false);
    }

    /// Persist the session (blob, if given, plus whatever the agent wrote
    /// under session/) and an incremental workspace manifest. `cursor` null
    /// keeps the current event cursor.
    pub fn checkpoint(self: *Store, id: []const u8, session: ?[]const u8, cursor: ?u64) !ckpt.Info {
        const info = try self.checkpointInner(id, session, cursor);
        try self.j.sync();
        try self.writeMeta(try self.reg.get(id), .full);
        try self.maybeCompact();
        return info;
    }

    fn checkpointInner(self: *Store, id: []const u8, session: ?[]const u8, cursor: ?u64) !ckpt.Info {
        const m = try self.reg.get(id);
        if (session) |s| if (s.len > self.opts.session_max) return error.QuotaExceeded;
        var d = try self.openInst(id);
        defer d.close(self.io);
        _ = fsutil.cleanTmp(self.io, d) catch 0;
        const gen = m.checkpoint_gen + 1;
        const cur = cursor orelse m.event_cursor;
        const info = try ckpt.write(self.io, self.gpa, d, gen, session, cur, self.now());
        m.checkpoint_gen = gen;
        m.event_cursor = cur;
        try self.journalPatch(.checkpoint, .{ .id = id, .gen = gen, .cursor = cur }, false);
        return info;
    }

    /// Checkpoint, then mark evicted. The caller kills the processes; after
    /// this returns the instance needs 0 process RAM to stay resumable.
    pub fn evict(self: *Store, id: []const u8, session: ?[]const u8) !ckpt.Info {
        const m = try self.reg.get(id);
        if (!(instance.canTransition(m.state, .evicted) catch false)) return error.InvalidTransition;
        const info = try self.checkpointInner(id, session, null);
        const t = self.now();
        try self.reg.transitionAt(id, .evicted, t);
        // One fsync covers the checkpoint record and the transition.
        try self.journalPatch(.transition, .{ .id = id, .state = .evicted, .ts = t }, true);
        try self.writeMeta(m, .full);
        try self.maybeCompact();
        return info;
    }

    /// Everything the caller needs to relaunch an evicted (or never started)
    /// instance; moves it to active. Strings are allocated in `arena`.
    pub fn resumeInstance(self: *Store, arena: std.mem.Allocator, id: []const u8) !ResumeInfo {
        const io = self.io;
        const m = try self.reg.get(id);
        if (m.state != .evicted and m.state != .created) return error.InvalidTransition;
        var d = try self.openInst(id);
        defer d.close(io);
        _ = fsutil.cleanTmp(io, d) catch 0;
        for (subdirs) |sd| d.createDirPath(io, sd) catch {};
        const has_session = if (d.statFile(io, "session/" ++ ckpt.session_file, .{ .follow_symlinks = false })) |_| true else |_| false;

        const base = try std.fmt.allocPrint(arena, "{s}/instances/{s}", .{ self.abs_dir, id });
        const info: ResumeInfo = .{
            .id = try arena.dupe(u8, id),
            .name = try arena.dupe(u8, m.nameSlice()),
            .image = try arena.dupe(u8, m.imageSlice()),
            .memory_max = m.memory_max,
            .cpu_weight = m.cpu_weight,
            .cpu_max_pct = m.cpu_max_pct,
            .pids_max = m.pids_max,
            .storage_max = m.storage_max,
            .priority = m.priority,
            .instance_dir = base,
            .workspace = try std.fmt.allocPrint(arena, "{s}/workspace", .{base}),
            .upper = try std.fmt.allocPrint(arena, "{s}/upper", .{base}),
            .work = try std.fmt.allocPrint(arena, "{s}/work", .{base}),
            .session_dir = try std.fmt.allocPrint(arena, "{s}/session", .{base}),
            .session_file = try std.fmt.allocPrint(arena, "{s}/session/{s}", .{ base, ckpt.session_file }),
            .has_session = has_session,
            .event_cursor = m.event_cursor,
            .checkpoint_gen = m.checkpoint_gen,
        };
        const t = self.now();
        try self.reg.transitionAt(id, .active, t);
        try self.journalPatch(.transition, .{ .id = id, .state = .active, .ts = t }, true);
        try self.writeMeta(m, .none);
        return info;
    }

    /// Session blob of the last checkpoint, allocated with `gpa`.
    pub fn readSession(self: *Store, gpa: std.mem.Allocator, id: []const u8) ![]u8 {
        var d = try self.openInst(id);
        defer d.close(self.io);
        return ckpt.readSession(self.io, gpa, d, self.opts.session_max);
    }

    /// Remove every byte of the instance. Refuses ids that are not plain
    /// names, symlinks, and anything resolving outside data_dir/instances.
    /// The caller must have killed the processes.
    pub fn destroy(self: *Store, id: []const u8) !void {
        const io = self.io;
        try instance.validateId(id);
        const known = if (self.reg.get(id)) |_| true else |_| false;
        const st = self.inst.statFile(io, id, .{ .follow_symlinks = false }) catch |e| switch (e) {
            error.FileNotFound => null,
            else => return e,
        };
        if (st) |s| {
            if (s.kind != .directory) return error.PathEscape;
            try self.checkContained(id);
            var nb: [80]u8 = undefined;
            const trash = try std.fmt.bufPrint(&nb, ".trash-{s}", .{id});
            fsutil.removeTreeSafe(io, self.inst, trash) catch {};
            try Dir.rename(self.inst, id, self.inst, trash, io);
            fsutil.fsyncDir(self.inst);
            if (known) {
                try self.journalPatch(.destroy, .{ .id = id }, true);
                self.reg.remove(id) catch {};
            }
            try fsutil.removeTreeSafe(io, self.inst, trash);
        } else if (known) {
            try self.journalPatch(.destroy, .{ .id = id }, true);
            self.reg.remove(id) catch {};
        } else return error.NotFound;
    }

    fn checkContained(self: *Store, id: []const u8) !void {
        const base = try self.inst.realPathFileAlloc(self.io, ".", self.gpa);
        defer self.gpa.free(base);
        const p = try self.inst.realPathFileAlloc(self.io, id, self.gpa);
        defer self.gpa.free(p);
        const want_prefix = try std.fmt.allocPrint(self.gpa, "{s}/instances/", .{self.abs_dir});
        defer self.gpa.free(want_prefix);
        if (!std.mem.startsWith(u8, p, want_prefix) or !std.mem.startsWith(u8, p, base)) return error.PathEscape;
        if (!std.mem.eql(u8, p[want_prefix.len..], id)) return error.PathEscape;
    }

    /// Measure du(upper + workspace) and compare with storage_max and the
    /// host cap (host total = sum of the last measurement of every instance).
    pub fn quota(self: *Store, id: []const u8) !Quota {
        const m = try self.reg.get(id);
        var d = try self.openInst(id);
        defer d.close(self.io);
        const a = try fsutil.du(self.io, self.gpa, d, "upper");
        const b = try fsutil.du(self.io, self.gpa, d, "workspace");
        m.storage_used = a.bytes + b.bytes;
        var host: u64 = 0;
        var it = self.reg.iterator();
        while (it.next()) |e| host += e.*.storage_used;
        return .{
            .used = m.storage_used,
            .limit = m.storage_max,
            .over = m.storage_max != 0 and m.storage_used > m.storage_max,
            .host_used = host,
            .host_limit = self.opts.host_storage_max,
            .host_over = self.opts.host_storage_max != 0 and host > self.opts.host_storage_max,
        };
    }

    /// quota() that fails with QuotaExceeded when over either cap.
    pub fn checkQuota(self: *Store, id: []const u8) !Quota {
        const q = try self.quota(id);
        if (q.over or q.host_over) return error.QuotaExceeded;
        return q;
    }

    /// Re-measure every instance (walks all trees; for periodic use).
    pub fn refreshUsage(self: *Store) !u64 {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const ids = try self.reg.list(arena.allocator());
        var total: u64 = 0;
        for (ids) |id| total += (self.quota(id) catch continue).used;
        return total;
    }

    /// Append an opaque event (group-committed). Returns its seq.
    pub fn appendEvent(self: *Store, bytes: []const u8) !u64 {
        return self.j.append(bytes);
    }

    pub fn sync(self: *Store) !void {
        return self.j.sync();
    }

    fn maybeCompact(self: *Store) !void {
        if (self.opts.compact_segments != 0 and self.j.stats.segments >= self.opts.compact_segments) try self.compact();
    }

    /// Rewrite the journal as one meta snapshot per instance plus the events
    /// no instance has consumed yet.
    pub fn compact(self: *Store) !void {
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var recs: std.ArrayList(journal.Record) = .empty;
        var keep: u64 = self.j.next_seq;
        var it = self.reg.iterator();
        while (it.next()) |e| {
            keep = @min(keep, e.*.event_cursor);
            try recs.append(arena, .{ .seq = 0, .kind = .meta, .bytes = try meta.encode(arena, e.*) });
        }
        try self.j.compact(keep, recs.items);
    }
};
