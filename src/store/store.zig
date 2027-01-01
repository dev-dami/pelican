//! Store: the durable instance registry. Wraps an in-memory
//! `instance.Registry` with the on-disk layout and the journal.
//!
//! Layout under data_dir:
//!   instances/<id>/{meta.json, workspace/, upper/, work/, session/,
//!                   session.<gen>, manifest.<gen>, delta.<gen>,
//!                   checkpoint.json}
//!   instances/.new-<id>/    half-created (removed on open)
//!   instances/.trash-<id>/  half-destroyed (removed on open)
//!   instances/.orphan-<id>-<ms>/  dir with no usable meta (kept for a human)
//!   journal/{MANIFEST, seg-*.log}
//!   store.lock    flock held by the open Store (one writer per data dir)
//!   FORMAT        data dir format (daemon/fsx.zig openDataDir)
//!   images/
//!
//! Startup is lazy: the index is rebuilt by replaying the journal (one
//! sequential read); meta.json is only read for dirs the journal does not
//! know (repair path). Per-instance manifests and sessions are read only on
//! checkpoint/resume.
//!
//! Durability: create fsyncs the 4 subdirs, meta.json, the instance dir and
//! instances/ (the journal record is group-committed; open() adopts from
//! meta.json if it is lost). Destroy journals durably *before* the dir is
//! renamed away, and repair honours that record over a surviving dir, so a
//! committed destroy is never undone by adoption. Checkpoint, evict and
//! resume fsync the journal before returning. Plain transitions are
//! group-committed (lost at most `journal.sync_interval_ms` of them on
//! power loss).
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
    /// Most files a checkpoint manifest may list; past it the checkpoint
    /// commits as `incomplete` (session only).
    checkpoint_max_entries: u32 = 200_000,
    /// Aggregate path-key bytes a checkpoint manifest may hold (RAM bound).
    checkpoint_max_key_bytes: u64 = 64 * 1024 * 1024,
    /// Inode budget of upper+workspace per instance, dirs included (quota
    /// reports `files_over`; checkQuota fails). 0 = off. It is also the
    /// scan's readdir entry budget (one past it, shared by both trees, every
    /// name charged: hard links and mount points too), so a huge tree costs
    /// no more than the budget. A scan that runs out of budget is
    /// `incomplete`, which fails enforcement.
    inode_max: u64 = 200_000,
    /// Scan cap when `inode_max` is 0: past it quota fails with
    /// TooManyFiles instead of walking on.
    scan_max_entries: u64 = 4_000_000,
    /// Hard-linked inodes a scan remembers for dedup (RAM bound).
    scan_max_links: u32 = 65_536,
    /// Test hook for the scan root (see fsutil.WalkOptions.root_hook).
    scan_root_hook: ?fsutil.WalkHook = null,
};

pub const DestroyOptions = struct {
    /// The caller has killed the instance's processes. Required to destroy
    /// an instance whose state is live (active, idle, awaiting).
    processes_stopped: bool = false,
};

pub const UsageReport = struct {
    /// Sum of du(upper + workspace) over the instances that scanned.
    total: u64 = 0,
    scanned: u32 = 0,
    /// Instances whose scan failed (storage_used unchanged) or ran out of
    /// entry budget (storage_used only raised to the lower bound).
    failed: u32 = 0,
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
    stray_links: u32 = 0,
};

/// Journal payload for `.transition` and `.checkpoint` records.
const Patch = struct {
    id: []const u8,
    state: ?State = null,
    ts: i64 = 0,
    gen: ?u64 = null,
    cursor: ?u64 = null,
    /// Oldest cursor a usable checkpoint may resume from.
    keep: ?u64 = null,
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
    /// Absolute path of the validated session blob (session.<gen>); empty
    /// when has_session is false.
    session_file: []const u8,
    has_session: bool,
    /// First event seq the instance has not consumed.
    event_cursor: u64,
    checkpoint_gen: u64,
};

pub const Quota = struct {
    /// Allocated bytes (st_blocks), so sparse files cost what they occupy.
    used: u64,
    limit: u64,
    over: bool,
    /// Inodes in upper+workspace and the budget (`Options.inode_max`).
    files: u64 = 0,
    files_limit: u64 = 0,
    files_over: bool = false,
    /// The scan ran out of entry budget before the end: `used` and `files`
    /// are lower bounds, so the quota counts as exceeded.
    incomplete: bool = false,
    host_used: u64,
    host_limit: u64,
    host_over: bool,
};

pub const Error = error{
    PathEscape,
    NotCheckpointed,
    QuotaExceeded,
    Corrupt,
    Locked,
    InstanceRunning,
    TooManyFiles,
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
    /// Test-only failure points (journal faults live in `j.faults`).
    faults: fsutil.Faults = .{},
    /// Ids with a journaled destroy whose dir may still exist (owned keys).
    tombstones: std.StringHashMapUnmanaged(void) = .empty,

    /// Takes the data dir's exclusive lock (error.Locked if another Store
    /// or path-only helper holds it; reason in `opts.journal.diag`).
    pub fn open(gpa: std.mem.Allocator, io: Io, data_dir: []const u8, opts: Options) !Store {
        // The journal takes the lock before anything is read or changed.
        var j = try journal.Journal.open(gpa, io, data_dir, opts.journal);
        errdefer j.close();
        var root = try journal.openDataRoot(io, data_dir, opts.journal);
        errdefer root.close(io);
        for ([_][]const u8{ "instances", "images" }) |sub| root.createDirPath(io, sub) catch |e| {
            if (e == error.NoSpaceLeft or e == error.DiskQuota)
                fsutil.diagSet(opts.journal.diag, "no space left on device: cannot create {s}/ in {s} ({d} KiB free); free space there and start again", .{ sub, data_dir, (fsutil.freeBytes(root) orelse 0) / 1024 });
            return e;
        };
        try fsutil.fsyncDir(root);
        const abs = try root.realPathFileAlloc(io, ".", gpa);
        errdefer gpa.free(abs);
        var inst = try root.openDir(io, "instances", .{ .iterate = true, .follow_symlinks = false });
        errdefer inst.close(io);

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
        errdefer s.clearTombstones();
        try s.j.replay(0, &s);
        try s.reconcile();
        s.reg.max_instances = opts.max_instances;
        try s.j.sync();
        return s;
    }

    pub fn close(self: *Store) void {
        self.j.close();
        self.clearTombstones();
        self.reg.deinit();
        self.inst.close(self.io);
        self.root.close(self.io);
        self.gpa.free(self.abs_dir);
        self.* = undefined;
    }

    fn now(self: *const Store) i64 {
        return instance.nowMs(self.io);
    }

    fn clearTombstones(self: *Store) void {
        var kit = self.tombstones.keyIterator();
        while (kit.next()) |k| self.gpa.free(k.*);
        self.tombstones.deinit(self.gpa);
        self.tombstones = .empty;
    }

    fn addTombstone(self: *Store, id: []const u8) !void {
        if (self.tombstones.contains(id)) return;
        const k = try self.gpa.dupe(u8, id);
        errdefer self.gpa.free(k);
        try self.tombstones.put(self.gpa, k, {});
    }

    fn dropTombstone(self: *Store, id: []const u8) void {
        if (self.tombstones.fetchRemove(id)) |kv| self.gpa.free(kv.key);
    }

    // ------------------------------------------------------------ replay

    /// Journal replay callback.
    pub fn onRecord(self: *Store, r: journal.Record) !void {
        switch (r.kind) {
            .meta => {
                // Skip a bad record; out of memory fails the replay.
                const m = meta.decode(self.gpa, r.bytes) catch |e| switch (e) {
                    error.OutOfMemory => return e,
                    else => return,
                };
                self.dropTombstone(m.idSlice());
                if (self.reg.get(m.idSlice())) |cur| {
                    const used = cur.storage_used;
                    cur.* = m;
                    cur.storage_used = used;
                } else |_| try self.reg.register(m);
            },
            .transition, .checkpoint => {
                // A skipped checkpoint record would drop its keep cursor
                // (compaction could prune what resume needs): out of memory
                // fails the replay instead.
                const p = std.json.parseFromSlice(Patch, self.gpa, r.bytes, .{ .ignore_unknown_fields = true }) catch |e| switch (e) {
                    error.OutOfMemory => return e,
                    else => return,
                };
                defer p.deinit();
                const m = self.reg.get(p.value.id) catch return;
                if (p.value.state) |st| {
                    if (st == .destroyed) {
                        self.reg.remove(p.value.id) catch {};
                        try self.addTombstone(p.value.id);
                        return;
                    }
                    if (m.state == .awaiting and st != .awaiting) m.awaiting_topic_len = 0;
                    m.state = st;
                    m.state_changed_ms = p.value.ts;
                    if (st == .active) m.last_active_ms = p.value.ts;
                }
                if (p.value.gen) |g| {
                    m.checkpoint_gen = g;
                    // A checkpoint record without a keep cursor predates
                    // the field: keep every event until one is recorded.
                    if (p.value.keep == null) m.ckpt_keep_cursor = 0;
                }
                if (p.value.cursor) |c| m.event_cursor = c;
                if (p.value.keep) |k| m.ckpt_keep_cursor = k;
            },
            .destroy => {
                const p = std.json.parseFromSlice(Patch, self.gpa, r.bytes, .{ .ignore_unknown_fields = true }) catch |e| switch (e) {
                    error.OutOfMemory => return e,
                    else => return,
                };
                defer p.deinit();
                self.reg.remove(p.value.id) catch {};
                try self.addTombstone(p.value.id);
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
                try junk.ensureUnusedCapacity(self.gpa, 1);
                junk.appendAssumeCapacity(try self.gpa.dupe(u8, e.name));
                continue;
            }
            if (e.name[0] == '.') continue; // .orphan-* and friends
            if (instance.validateId(e.name)) |_| {} else |_| continue;
            try seen.ensureUnusedCapacity(self.gpa, 1);
            seen.putAssumeCapacity(try self.gpa.dupe(u8, e.name), {});
        }
        for (junk.items) |n| {
            if (n[1] == 'n') self.repair.half_created += 1 else self.repair.half_destroyed += 1;
            fsutil.removeTreeSafe(io, self.gpa, self.inst, n) catch {};
        }

        // Dirs the index does not know: finish a journaled destroy, else
        // adopt from meta.json or quarantine.
        var sit = seen.keyIterator();
        while (sit.next()) |k| {
            const id = k.*;
            // Known: nothing to read. A missing meta.json is rewritten lazily
            // by the next checkpoint/resume, keeping open() O(readdir).
            if (self.reg.get(id)) |m| {
                self.rebuildEmptyDirs(m);
                continue;
            } else |_| {}
            if (self.tombstones.contains(id)) {
                // On failure the tombstone stays, so it is retried and never
                // adopted.
                self.removeInstanceDir(id) catch {};
                self.repair.half_destroyed += 1;
                continue;
            }
            const loaded = self.loadMetaFile(id) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => null,
            };
            if (loaded) |m| {
                if (std.mem.eql(u8, m.idSlice(), id)) {
                    try self.reg.register(m);
                    self.rebuildEmptyDirs(&m);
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
        // Keep a tombstone only while its dir still exists (a failed
        // removal); compaction re-journals those. "Absent" counts only once
        // instances/ is synced: an unsynced rename to .trash-<id> can be
        // undone by a crash, and the dir would then be adopted.
        var drop: std.ArrayList([]const u8) = .empty;
        defer drop.deinit(self.gpa);
        var absent = false;
        var tit = self.tombstones.keyIterator();
        while (tit.next()) |k| {
            const known = if (self.reg.get(k.*)) |_| true else |_| false;
            if (known) try drop.append(self.gpa, k.*) else if (!seen.contains(k.*)) absent = true;
        }
        const synced = absent and self.syncInstances();
        if (synced) {
            tit = self.tombstones.keyIterator();
            while (tit.next()) |k| {
                const known = if (self.reg.get(k.*)) |_| true else |_| false;
                if (!known and !seen.contains(k.*)) try drop.append(self.gpa, k.*);
            }
        }
        for (drop.items) |k| self.dropTombstone(k);
    }

    /// A birth (createBirth) does not sync its empty subdirs themselves: put
    /// back any that a crash lost. Only for a never-started instance with no
    /// checkpoints, so no interrupted restore can own a missing tree.
    fn rebuildEmptyDirs(self: *Store, m: *const Metadata) void {
        if (m.state != .created) return;
        var d = self.openInst(m.idSlice()) catch return;
        defer d.close(self.io);
        if (d.statFile(self.io, "checkpoints", .{ .follow_symlinks = false })) |_| return else |_| {}
        for (subdirs) |sd| d.createDir(self.io, sd, .default_dir) catch {};
    }

    /// fsync instances/; false (tombstones stay) on failure.
    fn syncInstances(self: *Store) bool {
        self.faults.hit(.destroy_dirsync) catch return false;
        fsutil.fsyncDir(self.inst) catch return false;
        return true;
    }

    /// Rename `instances/<id>` to `.trash-<id>` (durably), then remove it.
    /// Once renamed it is never adopted again, even if removal fails.
    fn removeInstanceDir(self: *Store, id: []const u8) !void {
        const io = self.io;
        var nb: [80]u8 = undefined;
        const trash = try std.fmt.bufPrint(&nb, ".trash-{s}", .{id});
        try fsutil.removeTreeSafe(io, self.gpa, self.inst, trash);
        try self.faults.hit(.destroy_rename);
        try Dir.rename(self.inst, id, self.inst, trash, io);
        // The tombstone retires only once the rename is durable.
        try self.faults.hit(.destroy_dirsync);
        try fsutil.fsyncDir(self.inst);
        self.dropTombstone(id);
        try fsutil.removeTreeSafe(io, self.gpa, self.inst, trash);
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

    /// The instance's dir (no symlink follow); the caller closes it.
    pub fn openInstance(self: *Store, id: []const u8) !Dir {
        return self.openInst(id);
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
        return self.createWith(m_in, &.{});
    }

    /// A file written into a new instance dir before it appears.
    pub const NewFile = struct { name: []const u8, data: []const u8 };

    /// `create`, with `files` written (mode 0600) inside the instance dir
    /// before its atomic rename: the instance never exists without them.
    pub fn createWith(self: *Store, m_in: Metadata, files: []const NewFile) !*Metadata {
        return self.createStaged(m_in, files, .each);
    }

    /// `createWith` for a peck's birth, with fewer barriers: the empty subdirs
    /// are not synced one by one (the fsync of the staged instance dir holds
    /// their entries, and open() rebuilds a missing one). Every file with
    /// contents, the staged dir and instances/ are still synced, in that order.
    pub fn createBirth(self: *Store, m_in: Metadata, files: []const NewFile) !*Metadata {
        return self.createStaged(m_in, files, .birth);
    }

    fn createStaged(self: *Store, m_in: Metadata, files: []const NewFile, how: enum { each, birth }) !*Metadata {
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
        try fsutil.removeTreeSafe(io, self.gpa, self.inst, tmp);
        {
            errdefer fsutil.removeTreeSafe(io, self.gpa, self.inst, tmp) catch {};
            var d = try self.inst.createDirPathOpen(io, tmp, .{ .open_options = .{ .iterate = true } });
            defer d.close(io);
            const durable = self.opts.durable_create;
            for (subdirs) |sd| {
                try d.createDir(io, sd, .default_dir);
                if (durable and how == .each) {
                    var sdd = try d.openDir(io, sd, .{ .iterate = true, .follow_symlinks = false });
                    defer sdd.close(io);
                    try fsutil.fsyncDir(sdd);
                }
            }
            const enc = try meta.encode(self.gpa, &m);
            defer self.gpa.free(enc);
            // Written in place: the whole dir appears atomically on rename.
            {
                const f = try d.createFile(io, "meta.json", .{});
                defer f.close(io);
                try f.writeStreamingAll(io, enc);
                if (durable) try f.sync(io);
            }
            for (files) |nf| {
                const f = try d.createFile(io, nf.name, .{ .permissions = .fromMode(0o600) });
                defer f.close(io);
                try f.writeStreamingAll(io, nf.data);
                // An empty marker has no contents: the dir fsync holds it.
                if (durable and (how == .each or nf.data.len != 0)) try f.sync(io);
            }
            // The instance dir holds the subdir entries and meta.json.
            if (durable) try fsutil.fsyncDir(d);
            try Dir.rename(self.inst, tmp, self.inst, id, io);
        }
        errdefer fsutil.removeTreeSafe(io, self.gpa, self.inst, id) catch {};
        // The synced tree + this fsync of instances/ make the create durable
        // on their own: if the group-committed journal record is lost,
        // open() adopts the instance from meta.json.
        if (self.opts.durable_create) try fsutil.fsyncDir(self.inst);
        try self.journalMeta(&m, false);
        try self.reg.register(m);
        self.dropTombstone(id);
        return self.reg.get(id);
    }

    /// Validated state change, group-committed to the journal.
    pub fn transition(self: *Store, id: []const u8, to: State) !void {
        if (to == .destroyed) return self.destroy(id, .{});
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
        _ = try fsutil.cleanTmp(self.io, d);
        const cur = cursor orelse m.event_cursor;
        // checkpoint.json is the commit point; the journal record below
        // repeats it. write() picks a generation past both.
        const info = try ckpt.write(self.io, self.gpa, d, m.checkpoint_gen + 1, session, cur, self.now(), .{
            .max_entries = self.opts.checkpoint_max_entries,
            .max_key_bytes = self.opts.checkpoint_max_key_bytes,
            .faults = self.faults,
        });
        try self.faults.hit(.ckpt_journal);
        m.checkpoint_gen = info.generation;
        m.event_cursor = cur;
        m.ckpt_keep_cursor = ckpt.oldestCursor(info);
        try self.journalPatch(.checkpoint, .{ .id = id, .gen = info.generation, .cursor = cur, .keep = m.ckpt_keep_cursor }, false);
        return info;
    }

    /// Make the index agree with checkpoint.json (the commit point): a
    /// crash after the file commit but before the journal record, or a
    /// damaged newest generation, is resolved here and journaled.
    fn adoptCheckpoint(self: *Store, m: *Metadata, d: Dir) !?ckpt.Gen {
        const info = (try ckpt.readInfo(self.io, self.gpa, d)) orelse return null;
        const r = (try ckpt.resolve(self.io, self.gpa, d)) orelse return null;
        const keep = ckpt.oldestCursor(info);
        if (r.gen.generation != m.checkpoint_gen or m.ckpt_keep_cursor == null or m.ckpt_keep_cursor.? != keep) {
            // File newer than the journal, or a fallback: its cursor is the
            // one that matches the session.
            if (r.gen.generation > m.checkpoint_gen or r.fell_back) m.event_cursor = r.gen.cursor;
            m.checkpoint_gen = r.gen.generation;
            m.ckpt_keep_cursor = keep;
            try self.journalPatch(.checkpoint, .{ .id = m.idSlice(), .gen = m.checkpoint_gen, .cursor = m.event_cursor, .keep = keep }, false);
        }
        return r.gen;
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
        _ = try fsutil.cleanTmp(io, d);
        for (subdirs) |sd| try d.createDirPath(io, sd);
        const g = try self.adoptCheckpoint(m, d);
        const session_gen: u64 = if (g) |x| x.session_gen else 0;
        const has_session = session_gen != 0;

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
            .session_file = if (has_session) try std.fmt.allocPrint(arena, "{s}/session.{d}", .{ base, session_gen }) else "",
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
    /// A live instance (active/idle/awaiting) needs `processes_stopped`.
    /// The destroy is journaled durably before the dir is renamed away.
    pub fn destroy(self: *Store, id: []const u8, dopts: DestroyOptions) !void {
        const io = self.io;
        try instance.validateId(id);
        const cur: ?*Metadata = self.reg.get(id) catch null;
        if (cur) |m| switch (m.state) {
            .active, .idle, .awaiting => if (!dopts.processes_stopped) return error.InstanceRunning,
            else => {},
        };
        const st = self.inst.statFile(io, id, .{ .follow_symlinks = false }) catch |e| switch (e) {
            error.FileNotFound => null,
            else => return e,
        };
        if (st) |sv| {
            if (sv.kind != .directory) return error.PathEscape;
            try self.checkContained(id);
        } else if (cur == null) {
            // Retry of a destroy whose rename was not yet durable.
            if (!self.tombstones.contains(id)) return error.NotFound;
            if (!self.syncInstances()) return error.SyncFailed;
            self.dropTombstone(id);
            return;
        }
        if (cur != null) {
            try self.addTombstone(id);
            try self.journalPatch(.destroy, .{ .id = id }, true);
            self.reg.remove(id) catch {};
        }
        if (st != null) {
            try self.removeInstanceDir(id);
        } else {
            if (!self.syncInstances()) return error.SyncFailed;
            self.dropTombstone(id);
        }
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
        const u = try self.measureUsage(id);
        m.storage_used = u.bytes;
        var host: u64 = 0;
        var it = self.reg.iterator();
        while (it.next()) |e| host += e.*.storage_used;
        return .{
            .used = m.storage_used,
            .limit = m.storage_max,
            .over = m.storage_max != 0 and m.storage_used > m.storage_max,
            .files = u.files,
            .files_limit = self.opts.inode_max,
            .files_over = self.opts.inode_max != 0 and (u.files > self.opts.inode_max or u.truncated),
            .incomplete = u.truncated,
            .host_used = host,
            .host_limit = self.opts.host_storage_max,
            .host_over = self.opts.host_storage_max != 0 and host > self.opts.host_storage_max,
        };
    }

    /// quota() that fails with QuotaExceeded when over either cap.
    pub fn checkQuota(self: *Store, id: []const u8) !Quota {
        const q = try self.quota(id);
        if (q.over or q.host_over or q.files_over or q.incomplete) return error.QuotaExceeded;
        return q;
    }

    /// Re-measure every instance in one pass (walks all trees; for periodic
    /// use). Scan failures are counted, not hidden.
    pub fn refreshUsage(self: *Store) !UsageReport {
        var r: UsageReport = .{};
        var it = self.reg.iterator();
        while (it.next()) |e| {
            const m = e.*;
            const u = self.measureUsage(m.idSlice()) catch {
                r.failed += 1;
                continue;
            };
            if (u.truncated) {
                // Incomplete: a lower bound may only raise the last value.
                m.storage_used = @max(m.storage_used, u.bytes);
                r.failed += 1;
                continue;
            }
            m.storage_used = u.bytes;
            r.total += u.bytes;
            r.scanned += 1;
        }
        return r;
    }

    /// Allocated bytes (st_blocks) and inodes of upper + workspace. The
    /// walk has one readdir entry budget for both trees: `inode_max` + 1
    /// (an exhausted scan is `truncated`; quota reports it as incomplete
    /// and files_over), or `scan_max_entries` when the inode budget is off
    /// (error.TooManyFiles).
    fn measureUsage(self: *Store, id: []const u8) !fsutil.Usage {
        var d = try self.openInst(id);
        defer d.close(self.io);
        const cap: u64 = if (self.opts.inode_max != 0) self.opts.inode_max + 1 else self.opts.scan_max_entries;
        var seen: std.AutoHashMapUnmanaged([2]u64, void) = .empty;
        defer seen.deinit(self.gpa);
        var o: fsutil.DuOptions = .{ .max_entries = cap, .max_links = self.opts.scan_max_links, .root_hook = self.opts.scan_root_hook, .seen = &seen };
        const a = try fsutil.duOpts(self.io, self.gpa, d, "upper", o);
        o.max_entries = cap -| a.entries;
        const b: fsutil.Usage = if (a.truncated) .{ .truncated = true } else try fsutil.duOpts(self.io, self.gpa, d, "workspace", o);
        const u: fsutil.Usage = .{ .bytes = a.bytes + b.bytes, .files = a.files + b.files, .entries = a.entries + b.entries, .truncated = a.truncated or b.truncated };
        if (u.truncated and self.opts.inode_max == 0) return error.TooManyFiles;
        return u;
    }

    /// Append an opaque event (group-committed). Returns its seq.
    pub fn appendEvent(self: *Store, bytes: []const u8) !u64 {
        return self.j.append(bytes);
    }

    pub fn sync(self: *Store) !void {
        return self.j.sync();
    }

    fn maybeCompact(self: *Store) !void {
        // Counted from the size the last compaction left, so a journal that
        // legitimately retains many segments is not recompacted every time.
        const n = self.opts.compact_segments;
        if (n != 0 and self.j.stats.segments >= self.j.stats.compacted_segments + n) try self.compact();
    }

    /// Rewrite the journal as one meta snapshot per instance (streamed, one
    /// record in RAM at a time), a destroy record per pending tombstone, and
    /// the events some instance may still need: from the oldest of every
    /// instance's event cursor and its oldest usable checkpoint cursor
    /// (current or predecessor, which resume may fall back to). Cursors are
    /// resolved before anything is pruned: checkpoint.json (the commit
    /// point) is read for every instance, because it can be ahead of the
    /// journal (a crash before the checkpoint record, or a path-only
    /// checkpoint). An unreadable checkpoint.json (I/O error, out of
    /// memory) aborts the compaction; an unparseable one retains every event.
    pub fn compact(self: *Store) !void {
        var keep: u64 = self.j.next_seq;
        var it = self.reg.iterator();
        while (it.next()) |e| {
            keep = @min(keep, e.*.event_cursor);
            if (e.*.ckpt_keep_cursor) |k| keep = @min(keep, k);
            if (try self.diskKeepCursor(e.*.idSlice())) |k| keep = @min(keep, k);
        }
        var src: SnapSource = .{ .s = self, .it = self.reg.iterator(), .tit = self.tombstones.keyIterator() };
        defer src.deinit();
        try self.j.compact(keep, &src);
    }

    /// Oldest resume cursor named by the instance's checkpoint.json; null if
    /// it has none. An uninterpretable checkpoint.json (Corrupt) retains
    /// every event (0): it may be repaired or still name a cursor resume
    /// needs, so pruning is never decided from it. Any other error
    /// (out of memory included) is returned and aborts the compaction.
    fn diskKeepCursor(self: *Store, id: []const u8) !?u64 {
        var d = self.openInst(id) catch |e| switch (e) {
            error.FileNotFound => return null,
            else => return e,
        };
        defer d.close(self.io);
        try self.faults.hit(.compact_ckpt_read);
        const info = ckpt.readInfo(self.io, self.gpa, d) catch |e| switch (e) {
            error.Corrupt => return 0,
            else => return e,
        };
        return if (info) |i| ckpt.oldestCursor(i) else null;
    }

    const SnapSource = struct {
        s: *Store,
        it: std.StringHashMapUnmanaged(*Metadata).ValueIterator,
        tit: std.StringHashMapUnmanaged(void).KeyIterator,
        last: ?[]u8 = null,

        fn deinit(self: *SnapSource) void {
            if (self.last) |b| self.s.gpa.free(b);
            self.last = null;
        }

        pub fn next(self: *SnapSource) !?journal.Record {
            self.deinit();
            if (self.it.next()) |e| {
                self.last = try meta.encode(self.s.gpa, e.*);
                return .{ .seq = 0, .kind = .meta, .bytes = self.last.? };
            }
            if (self.tit.next()) |k| {
                var aw: Io.Writer.Allocating = .init(self.s.gpa);
                errdefer aw.deinit();
                try std.json.Stringify.value(Patch{ .id = k.* }, .{ .emit_null_optional_fields = false }, &aw.writer);
                self.last = try aw.toOwnedSlice();
                return .{ .seq = 0, .kind = .destroy, .bytes = self.last.? };
            }
            return null;
        }
    };
};
