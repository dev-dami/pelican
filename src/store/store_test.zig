//! Tests for store.zig against a real filesystem under /tmp/pelican-c4-*.
const std = @import("std");
const Dir = std.Io.Dir;
const testing = std.testing;
const instance = @import("../instance/root.zig");
const Metadata = instance.Metadata;
const State = instance.State;
const journal = @import("journal.zig");
const meta = @import("meta.zig");
const store = @import("store.zig");
const Store = store.Store;
const RepairStats = store.RepairStats;
const TestDir = journal.TestDir;

fn mk(id: []const u8) Metadata {
    var m = Metadata.init(id, "base", "") catch unreachable;
    m.memory_max = 256 << 20;
    m.storage_max = 1 << 20;
    return m;
}

fn exists(dir: Dir, p: []const u8) bool {
    _ = dir.statFile(testing.io, p, .{ .follow_symlinks = false }) catch return false;
    return true;
}

test "lifecycle: create, run, checkpoint, evict, resume, destroy" {
    var td: TestDir = .{};
    const dd = try td.make("life");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();

    _ = try s.create(mk("agent-1"));
    try testing.expectError(error.Exists, s.create(mk("agent-1")));
    var bad = mk("x");
    bad.id[0] = '.';
    try testing.expectError(error.InvalidId, s.create(bad));
    for ([_][]const u8{ "agent-1/meta.json", "agent-1/workspace", "agent-1/upper", "agent-1/work", "agent-1/session" }) |p|
        try testing.expect(exists(s.inst, p));
    try testing.expect(exists(s.root, "journal"));
    try testing.expect(exists(s.root, "images"));

    // Evict needs a live instance.
    try testing.expectError(error.InvalidTransition, s.evict("agent-1", "x"));
    try s.transition("agent-1", .active);
    try s.transition("agent-1", .idle);
    try testing.expectError(error.InvalidTransition, s.transition("agent-1", .created));

    try s.inst.writeFile(testing.io, .{ .sub_path = "agent-1/workspace/main.c", .data = "int main(){}" });
    const c1 = try s.checkpoint("agent-1", "session-v1", 7);
    try testing.expectEqual(@as(u64, 1), c1.generation);
    const c2 = try s.evict("agent-1", "session-v2");
    try testing.expectEqual(@as(u64, 2), c2.generation);
    try testing.expectEqual(@as(u64, 0), c2.added + c2.removed);
    try testing.expectEqual(@as(u64, 2), c2.session_gen); // new blob written
    const m = try s.get("agent-1");
    try testing.expectEqual(State.evicted, m.state);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try s.resumeInstance(arena.allocator(), "agent-1");
    try testing.expectEqual(@as(u64, 7), r.event_cursor);
    try testing.expectEqual(@as(u64, 2), r.checkpoint_gen);
    try testing.expectEqual(@as(u64, 256 << 20), r.memory_max);
    try testing.expect(r.has_session);
    try testing.expect(std.mem.endsWith(u8, r.workspace, "/instances/agent-1/workspace"));
    try testing.expect(r.session_file[0] == '/');
    try testing.expectEqual(State.active, m.state);
    const sess = try s.readSession(testing.allocator, "agent-1");
    defer testing.allocator.free(sess);
    try testing.expectEqualStrings("session-v2", sess);
    try testing.expectError(error.InvalidTransition, s.resumeInstance(arena.allocator(), "agent-1"));

    try testing.expectError(error.InstanceRunning, s.destroy("agent-1", .{}));
    try s.destroy("agent-1", .{ .processes_stopped = true });
    try testing.expect(!exists(s.inst, "agent-1"));
    try testing.expectError(error.NotFound, s.get("agent-1"));
    try testing.expectError(error.NotFound, s.destroy("agent-1", .{}));
}

test "restart rebuilds the index from the journal" {
    var td: TestDir = .{};
    const dd = try td.make("restart");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("a"));
        _ = try s.create(mk("b"));
        _ = try s.create(mk("c"));
        try s.transition("a", .active);
        try s.setPriority("a", 5);
        try s.transition("b", .active);
        _ = try s.evict("b", "sb");
        try s.destroy("c", .{});
        // Plain transitions are buffered; close() syncs them.
    }
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    try testing.expectEqual(@as(u32, 2), s.count());
    const a = try s.get("a");
    try testing.expectEqual(State.active, a.state);
    try testing.expectEqual(@as(i8, 5), a.priority);
    try testing.expect(a.last_active_ms > 0);
    const b = try s.get("b");
    try testing.expectEqual(State.evicted, b.state);
    try testing.expectEqual(@as(u64, 1), b.checkpoint_gen);
    try testing.expectError(error.NotFound, s.get("c"));
    try testing.expectEqual(RepairStats{}, s.repair);
}

test "open repairs half-written state" {
    var td: TestDir = .{};
    const dd = try td.make("repair");
    defer td.remove();
    const io = testing.io;
    {
        var s = try Store.open(testing.allocator, io, dd, .{});
        defer s.close();
        _ = try s.create(mk("keep"));
        _ = try s.create(mk("vanish"));
        _ = try s.create(mk("nometa"));
        // Crash leftovers.
        try s.inst.createDirPath(io, ".new-half/workspace");
        try s.inst.createDirPath(io, ".trash-old/upper");
        try s.inst.writeFile(io, .{ .sub_path = "keep/meta.json.tmp", .data = "{" });
        // Dir created and meta.json written, journal record lost.
        try s.inst.createDirPath(io, "lost/workspace");
        var lm = mk("lost");
        lm.priority = 3;
        const enc = try meta.encode(testing.allocator, &lm);
        defer testing.allocator.free(enc);
        try s.inst.writeFile(io, .{ .sub_path = "lost/meta.json", .data = enc });
        // Junk dir with no meta, a deleted instance dir, a missing meta.json.
        try s.inst.createDirPath(io, "junk/workspace");
        try s.inst.deleteTree(io, "vanish");
        try s.inst.deleteFile(io, "nometa/meta.json");
        try s.inst.symLink(io, "/etc", "evil", .{});
    }
    var s = try Store.open(testing.allocator, io, dd, .{});
    defer s.close();
    try testing.expectEqual(@as(u32, 1), s.repair.half_created);
    try testing.expectEqual(@as(u32, 1), s.repair.half_destroyed);
    try testing.expectEqual(@as(u32, 1), s.repair.from_meta);
    try testing.expectEqual(@as(u32, 1), s.repair.dropped);
    try testing.expectEqual(@as(u32, 1), s.repair.orphaned);
    try testing.expectEqual(@as(u32, 1), s.repair.stray_links);
    try testing.expect(!exists(s.inst, ".new-half"));
    try testing.expect(!exists(s.inst, ".trash-old"));
    try testing.expect(!exists(s.inst, "evil"));
    try testing.expect(exists(Dir.cwd(), "/etc/hostname"));
    try testing.expect(!exists(s.inst, "nometa/meta.json"));
    _ = try s.checkpoint("nometa", null, null); // rewritten lazily
    try testing.expect(exists(s.inst, "nometa/meta.json"));
    try testing.expectEqual(@as(i8, 3), (try s.get("lost")).priority);
    try testing.expectError(error.NotFound, s.get("vanish"));
    try testing.expectError(error.NotFound, s.get("junk"));
    // .tmp swept lazily on next use of the instance.
    _ = try s.checkpoint("keep", null, null);
    try testing.expect(!exists(s.inst, "keep/meta.json.tmp"));
    // The repair is itself durable: a second open finds nothing to fix.
    s.close();
    s = try Store.open(testing.allocator, io, dd, .{});
    try testing.expectEqual(RepairStats{}, s.repair);
    try testing.expectEqual(@as(u32, 3), s.count());
}

test "destroy refuses symlinks and escapes" {
    var td: TestDir = .{};
    const dd = try td.make("escape");
    defer td.remove();
    var outside: TestDir = .{};
    const od = try outside.make("outside");
    defer outside.remove();
    const io = testing.io;
    var o = try Dir.cwd().openDir(io, od, .{});
    defer o.close(io);
    try o.writeFile(io, .{ .sub_path = "precious", .data = "keep me" });

    var s = try Store.open(testing.allocator, io, dd, .{});
    defer s.close();
    try testing.expectError(error.InvalidId, s.destroy("../outside", .{}));
    try testing.expectError(error.InvalidId, s.destroy("a/b", .{}));
    try testing.expectError(error.InvalidId, s.destroy("", .{}));
    try s.inst.symLink(io, od, "evil", .{});
    try testing.expectError(error.PathEscape, s.destroy("evil", .{}));
    try testing.expectError(error.PathEscape, s.checkpoint("evil", null, null) catch |e| switch (e) {
        error.NotFound => error.PathEscape, // not in the index: also refused
        else => e,
    });
    // A symlink inside an instance is removed, not followed.
    _ = try s.create(mk("box"));
    try s.inst.symLink(io, od, "box/workspace/link", .{});
    try s.destroy("box", .{});
    try testing.expect(exists(o, "precious"));
}

test "storage quota per instance and host" {
    var td: TestDir = .{};
    const dd = try td.make("quota");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{ .host_storage_max = 300 * 1024 });
    defer s.close();
    var m = mk("q1");
    m.storage_max = 200 * 1024;
    _ = try s.create(m);
    _ = try s.create(mk("q2"));
    const io = testing.io;
    const blob = try testing.allocator.alloc(u8, 150 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'z');
    try s.inst.writeFile(io, .{ .sub_path = "q1/upper/f", .data = blob });
    const q = try s.checkQuota("q1");
    try testing.expect(q.used >= 150 * 1024);
    try testing.expect(!q.over);
    try s.inst.writeFile(io, .{ .sub_path = "q1/workspace/g", .data = blob });
    try testing.expectError(error.QuotaExceeded, s.checkQuota("q1"));
    try s.inst.deleteFile(io, "q1/workspace/g");
    _ = try s.checkQuota("q1");
    try s.inst.writeFile(io, .{ .sub_path = "q2/workspace/h", .data = blob });
    const q2 = try s.quota("q2");
    try testing.expect(q2.host_over); // 300 KiB+ across both
    try testing.expect(!q2.over); // q2 storage_max 1 MiB
    try testing.expect((try s.refreshUsage()).total >= 300 * 1024);
}

test "compaction keeps state and unconsumed events" {
    var td: TestDir = .{};
    const dd = try td.make("compact");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("c1"));
        try s.transition("c1", .active);
        _ = try s.appendEvent("ev1");
        const e2 = try s.appendEvent("ev2");
        try s.setCursor("c1", e2);
        try s.compact();
        try s.transition("c1", .idle);
    }
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    const m = try s.get("c1");
    try testing.expectEqual(State.idle, m.state);
    try testing.expectEqual(@as(u32, 1), s.count());
    const Ev = struct {
        n: u32 = 0,
        pub fn onRecord(self: *@This(), r: journal.Record) void {
            if (r.kind == .event) self.n += 1;
        }
    };
    var ev: Ev = .{};
    try s.j.replay(0, &ev);
    try testing.expectEqual(@as(u32, 1), ev.n); // ev1 consumed and dropped
}

test "a committed destroy is not undone by adoption after a crash" {
    var td: TestDir = .{};
    const dd = try td.make("tomb");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("gone"));
        _ = try s.create(mk("stay"));
        // Crash after the durable destroy record, before the rename-away.
        s.faults.point = .destroy_rename;
        try testing.expectError(error.InjectedFault, s.destroy("gone", .{}));
        try testing.expect(exists(s.inst, "gone/meta.json"));
    }
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    try testing.expectError(error.NotFound, s.get("gone"));
    try testing.expect(!exists(s.inst, "gone"));
    try testing.expectEqual(@as(u32, 1), s.repair.half_destroyed);
    try testing.expectEqual(@as(u32, 0), s.repair.from_meta);
    try testing.expectEqual(@as(u32, 1), s.count());
    // Re-creating the id later is a fresh instance, not a ghost.
    _ = try s.create(mk("gone"));
    s.close();
    s = try Store.open(testing.allocator, testing.io, dd, .{});
    try testing.expectEqual(@as(u32, 2), s.count());
    try testing.expectEqual(RepairStats{}, s.repair);
}

test "checkpoint: a crash at every write point leaves old or new, never a mix" {
    const points = [_]@import("fsutil.zig").Fault{ .ckpt_session, .ckpt_manifest, .ckpt_delta, .ckpt_dirsync, .ckpt_commit, .ckpt_gc, .ckpt_journal };
    // Points after the checkpoint.json commit must expose the new gen.
    const committed = [_]bool{ false, false, false, false, false, true, true };
    for (points, committed) |p, is_new| {
        var td: TestDir = .{};
        const dd = try td.make("ckcrash");
        defer td.remove();
        {
            var s = try Store.open(testing.allocator, testing.io, dd, .{});
            defer s.close();
            _ = try s.create(mk("k"));
            try s.transition("k", .active);
            try s.inst.writeFile(testing.io, .{ .sub_path = "k/workspace/a", .data = "1" });
            _ = try s.checkpoint("k", "session-old", 5);
            try s.inst.writeFile(testing.io, .{ .sub_path = "k/workspace/b", .data = "2" });
            s.faults.point = p;
            try testing.expectError(error.InjectedFault, s.evict("k", "session-new"));
            s.faults.point = .none;
        }
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        const m = try s.get("k");
        // The evict transition never happened.
        try testing.expectEqual(State.active, m.state);
        try s.transition("k", .idle);
        _ = try s.evict("k", null); // null keeps whatever session is committed
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const r = try s.resumeInstance(arena.allocator(), "k");
        const sess = try s.readSession(testing.allocator, "k");
        defer testing.allocator.free(sess);
        try testing.expectEqualStrings(if (is_new) "session-new" else "session-old", sess);
        try testing.expect(r.has_session);
        try testing.expect(std.mem.endsWith(u8, r.session_file, if (is_new) "/session.2" else "/session.1"));
        try testing.expectEqual(@as(u64, if (is_new) 3 else 2), r.checkpoint_gen);
        try testing.expectEqual(@as(u64, 5), r.event_cursor);
        // Journal and checkpoint.json agree after a restart.
        s.close();
        s = try Store.open(testing.allocator, testing.io, dd, .{});
        try testing.expectEqual(r.checkpoint_gen, (try s.get("k")).checkpoint_gen);
    }
}

test "resume falls back to the previous checkpoint when the newest blob is damaged" {
    var td: TestDir = .{};
    const dd = try td.make("ckfall");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    _ = try s.create(mk("f"));
    try s.transition("f", .active);
    _ = try s.checkpoint("f", "good", 3);
    _ = try s.evict("f", "newer");
    try s.inst.writeFile(testing.io, .{ .sub_path = "f/session.2", .data = "XXXXX" });
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try s.resumeInstance(arena.allocator(), "f");
    try testing.expectEqual(@as(u64, 1), r.checkpoint_gen);
    try testing.expectEqual(@as(u64, 3), r.event_cursor);
    const sess = try s.readSession(testing.allocator, "f");
    defer testing.allocator.free(sess);
    try testing.expectEqualStrings("good", sess);
}

test "refreshUsage reports scan failures" {
    var td: TestDir = .{};
    const dd = try td.make("usage");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    _ = try s.create(mk("u1"));
    _ = try s.create(mk("u2"));
    try s.inst.writeFile(testing.io, .{ .sub_path = "u1/upper/f", .data = "x" ** 5000 });
    // u2's upper replaced by a symlink: the scan refuses it.
    try s.inst.deleteDir(testing.io, "u2/upper");
    try s.inst.symLink(testing.io, "/etc", "u2/upper", .{});
    const r = try s.refreshUsage();
    try testing.expectEqual(@as(u32, 1), r.scanned);
    try testing.expectEqual(@as(u32, 1), r.failed);
    try testing.expect(r.total >= 5000);
}

test "store journal stays bounded: compaction with many retained events reopens" {
    var td: TestDir = .{};
    const dd = try td.make("bigc");
    defer td.remove();
    const opts: store.Options = .{ .journal = .{ .segment_max = 4096, .sync_bytes = 1024 }, .compact_segments = 0 };
    var payload: [300]u8 = @splat('p');
    {
        var s = try Store.open(testing.allocator, testing.io, dd, opts);
        defer s.close();
        _ = try s.create(mk("e1"));
        for (0..100) |_| _ = try s.appendEvent(&payload); // ~32 KiB, 8+ segments
        try s.compact();
        try testing.expect(s.j.gens.items.len > 3);
    }
    var s = try Store.open(testing.allocator, testing.io, dd, opts);
    defer s.close();
    try testing.expectEqual(@as(u32, 1), s.count());
    const Ev = struct {
        n: u32 = 0,
        pub fn onRecord(self: *@This(), r: journal.Record) void {
            if (r.kind == .event) self.n += 1;
        }
    };
    var ev: Ev = .{};
    try s.j.replay(0, &ev);
    try testing.expectEqual(@as(u32, 100), ev.n);
}

test "destroy: a failed fsync after the trash rename keeps the tombstone through retry, compaction and a lost rename" {
    var td: TestDir = .{};
    const dd = try td.make("tombsync");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("gone"));
        _ = try s.create(mk("stay"));
        s.faults.point = .destroy_dirsync;
        try testing.expectError(error.InjectedFault, s.destroy("gone", .{}));
        try testing.expect(s.tombstones.contains("gone"));
        try testing.expect(exists(s.inst, ".trash-gone"));
        // Retry: the dir is absent, but instances/ is not synced yet.
        try testing.expectError(error.SyncFailed, s.destroy("gone", .{}));
        try testing.expect(s.tombstones.contains("gone"));
        try s.compact();
        // Simulate the crash undoing the unsynced rename.
        try Dir.rename(s.inst, ".trash-gone", s.inst, "gone", testing.io);
    }
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        try testing.expectError(error.NotFound, s.get("gone"));
        try testing.expect(!exists(s.inst, "gone"));
        try testing.expectEqual(@as(u32, 0), s.repair.from_meta);
        try testing.expectEqual(@as(u32, 1), s.count());
        try testing.expectEqual(@as(u32, 0), s.tombstones.count());
    }
    // A successful retry retires the tombstone.
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    _ = try s.create(mk("again"));
    s.faults.point = .destroy_dirsync;
    try testing.expectError(error.InjectedFault, s.destroy("again", .{}));
    s.faults.point = .none;
    try s.destroy("again", .{});
    try testing.expect(!s.tombstones.contains("again"));
}

const EventCount = struct {
    from: u64,
    n: u32 = 0,
    pub fn onRecord(self: *EventCount, r: journal.Record) void {
        if (r.kind == .event and r.seq >= self.from) self.n += 1;
    }
};

test "compaction keeps events back to the oldest usable checkpoint cursor" {
    var td: TestDir = .{};
    const dd = try td.make("ckkeep");
    defer td.remove();
    var first: u64 = 0;
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("k"));
        try s.transition("k", .active);
        var seqs: [5]u64 = undefined;
        for (&seqs) |*q| q.* = try s.appendEvent("ev");
        first = seqs[1];
        _ = try s.checkpoint("k", "s1", seqs[1]);
        _ = try s.checkpoint("k", "s2", seqs[3]);
        // The agent consumed everything since, without a checkpoint.
        try s.setCursor("k", s.j.next_seq);
        try s.compact();
        var c: EventCount = .{ .from = first };
        try s.j.replay(0, &c);
        // Resume may fall back to gen 1 (cursor seqs[1]): events 2..5 stay.
        try testing.expectEqual(@as(u32, 4), c.n);
    }
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    try testing.expectEqual(first, (try s.get("k")).ckpt_keep_cursor);
}

test "evict past the manifest cap commits a session-only checkpoint; resume works" {
    var td: TestDir = .{};
    const dd = try td.make("ckcap");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{ .checkpoint_max_entries = 3, .inode_max = 3 });
    defer s.close();
    _ = try s.create(mk("big"));
    try s.transition("big", .active);
    var d = try s.inst.openDir(testing.io, "big", .{});
    for (0..5) |i| {
        var nb: [32]u8 = undefined;
        try d.writeFile(testing.io, .{ .sub_path = try std.fmt.bufPrint(&nb, "workspace/f{d}", .{i}), .data = "x" });
    }
    // Sparse 1 TiB: costs its allocated blocks, not its length.
    const f = try d.createFile(testing.io, "workspace/sparse", .{});
    try f.setLength(testing.io, 1 << 40);
    f.close(testing.io);
    d.close(testing.io);
    const q = try s.quota("big");
    try testing.expect(!q.over);
    try testing.expect(q.files_over);
    try testing.expectError(error.QuotaExceeded, s.checkQuota("big"));

    const info = try s.evict("big", "the-session");
    try testing.expect(info.incomplete);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try s.resumeInstance(arena.allocator(), "big");
    try testing.expect(r.has_session);
    const sess = try s.readSession(testing.allocator, "big");
    defer testing.allocator.free(sess);
    try testing.expectEqualStrings("the-session", sess);
}

test "h-c4: a checkpoint at cursor 0 keeps every event through compaction" {
    var td: TestDir = .{};
    const dd = try td.make("ck0");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("z"));
        try s.transition("z", .active);
        for (0..3) |_| _ = try s.appendEvent("ev");
        _ = try s.checkpoint("z", "s0", 0);
        try testing.expectEqual(@as(?u64, 0), (try s.get("z")).ckpt_keep_cursor);
        try s.setCursor("z", s.j.next_seq);
        try s.compact();
        var c: EventCount = .{ .from = 0 };
        try s.j.replay(0, &c);
        try testing.expectEqual(@as(u32, 3), c.n);
    }
    // Survives a restart (meta snapshot + replay) and a second compaction.
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    try testing.expectEqual(@as(?u64, 0), (try s.get("z")).ckpt_keep_cursor);
    try s.compact();
    var c: EventCount = .{ .from = 0 };
    try s.j.replay(0, &c);
    try testing.expectEqual(@as(u32, 3), c.n);
}

test "h-c4: a checkpoint committed ahead of its journal record still bounds compaction" {
    var td: TestDir = .{};
    const dd = try td.make("ckahead");
    defer td.remove();
    var first: u64 = 0;
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("a"));
        try s.transition("a", .active);
        first = try s.appendEvent("e1");
        for (0..3) |_| _ = try s.appendEvent("ev");
        // checkpoint.json commits, then the crash point before the journal
        // record: the index still knows no checkpoint.
        s.faults.point = .ckpt_journal;
        try testing.expectError(error.InjectedFault, s.checkpoint("a", "sess", first));
        s.faults.point = .none;
        try testing.expectEqual(@as(?u64, null), (try s.get("a")).ckpt_keep_cursor);
        try s.setCursor("a", s.j.next_seq);
        try s.sync();
    }
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    try s.compact();
    var c: EventCount = .{ .from = first };
    try s.j.replay(0, &c);
    try testing.expectEqual(@as(u32, 4), c.n);
    // Resume adopts the file's cursor, and its events are still there.
    try s.transition("a", .idle);
    _ = try s.evict("a", null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try s.resumeInstance(arena.allocator(), "a");
    try testing.expect(r.has_session);
}

test "h-c4: compaction aborts when a checkpoint.json cannot be read" {
    var td: TestDir = .{};
    const dd = try td.make("ckio");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    _ = try s.create(mk("b"));
    try s.transition("b", .active);
    for (0..3) |_| _ = try s.appendEvent("ev");
    _ = try s.checkpoint("b", "s", 1);
    try s.setCursor("b", s.j.next_seq);
    const gens_before = s.j.gens.items.len;
    const gen_before = s.j.gen;
    s.faults.point = .compact_ckpt_read;
    try testing.expectError(error.InjectedFault, s.compact());
    s.faults.point = .none;
    try testing.expectEqual(gens_before, s.j.gens.items.len);
    try testing.expectEqual(gen_before, s.j.gen);
    var c: EventCount = .{ .from = 0 };
    try s.j.replay(0, &c);
    try testing.expectEqual(@as(u32, 3), c.n);
}

test "h-c4: a legacy checkpoint record without a keep cursor retains every event" {
    var td: TestDir = .{};
    const dd = try td.make("cklegacy");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("l"));
        for (0..3) |_| _ = try s.appendEvent("ev");
        // What an older build journaled: gen + cursor, no keep.
        _ = try s.j.appendDurable(.checkpoint, "{\"id\":\"l\",\"gen\":1,\"cursor\":3}");
    }
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    try testing.expectEqual(@as(?u64, 0), (try s.get("l")).ckpt_keep_cursor);
    try s.compact();
    var c: EventCount = .{ .from = 0 };
    try s.j.replay(0, &c);
    try testing.expectEqual(@as(u32, 3), c.n);
}

test "h-c4: quota scan is bounded; a dir-only tree hits the inode budget" {
    var td: TestDir = .{};
    const dd = try td.make("qscan");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{ .inode_max = 5 });
        defer s.close();
        _ = try s.create(mk("q"));
        var d = try s.inst.openDir(testing.io, "q", .{});
        defer d.close(testing.io);
        for (0..20) |i| {
            var nb: [32]u8 = undefined;
            try d.createDirPath(testing.io, try std.fmt.bufPrint(&nb, "workspace/d{d}", .{i}));
        }
        const q = try s.quota("q");
        try testing.expect(q.files_over);
        // The walk stopped one entry past the budget, not at 20.
        try testing.expectEqual(@as(u64, 6), q.files);
        try testing.expectError(error.QuotaExceeded, s.checkQuota("q"));
    }
    // Inode budget off: the scan cap fails loudly instead of walking on.
    var s = try Store.open(testing.allocator, testing.io, dd, .{ .inode_max = 0, .scan_max_entries = 8 });
    defer s.close();
    try testing.expectError(error.TooManyFiles, s.quota("q"));
    const r = try s.refreshUsage();
    try testing.expectEqual(@as(u32, 1), r.failed);
}

test "h2-c4: hard links share the quota's entry budget; an incomplete scan fails enforcement" {
    var td: TestDir = .{};
    const dd = try td.make("qlinks");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{ .inode_max = 5 });
    defer s.close();
    _ = try s.create(mk("q"));
    var d = try s.inst.openDir(testing.io, "q", .{});
    defer d.close(testing.io);
    try d.writeFile(testing.io, .{ .sub_path = "workspace/a", .data = "x" ** 8192 });
    // One inode, eleven names: every name costs a readdir entry.
    for (0..10) |i| {
        var nb: [32]u8 = undefined;
        try d.hardLink("workspace/a", d, try std.fmt.bufPrint(&nb, "workspace/l{d}", .{i}), testing.io, .{});
    }
    const q = try s.quota("q");
    try testing.expect(q.incomplete);
    try testing.expect(q.files_over);
    try testing.expect(q.files <= 5); // inodes alone would pass
    try testing.expectError(error.QuotaExceeded, s.checkQuota("q"));
    const r = try s.refreshUsage();
    try testing.expectEqual(@as(u32, 1), r.failed);
    try testing.expectEqual(@as(u32, 0), r.scanned);
    // Under the budget the same tree is complete and passes.
    for (0..10) |i| {
        var nb: [32]u8 = undefined;
        try d.deleteFile(testing.io, try std.fmt.bufPrint(&nb, "workspace/l{d}", .{i}));
    }
    const ok = try s.checkQuota("q");
    try testing.expect(!ok.incomplete);
    try testing.expectEqual(@as(u32, 1), (try s.refreshUsage()).scanned);
}

test "h2-c4: an uninterpretable checkpoint.json makes compaction retain every event" {
    var td: TestDir = .{};
    const dd = try td.make("ckbad");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    _ = try s.create(mk("b"));
    try s.transition("b", .active);
    for (0..3) |_| _ = try s.appendEvent("ev");
    _ = try s.checkpoint("b", "s", 1);
    // The index alone would allow pruning everything; only the (damaged)
    // checkpoint.json could say otherwise.
    const m = try s.reg.get("b");
    m.event_cursor = s.j.next_seq;
    m.ckpt_keep_cursor = s.j.next_seq;
    var d = try s.inst.openDir(testing.io, "b", .{});
    try d.writeFile(testing.io, .{ .sub_path = "checkpoint.json", .data = "{\"generation\":" });
    d.close(testing.io);
    try s.compact();
    var c: EventCount = .{ .from = 0 };
    try s.j.replay(0, &c);
    try testing.expectEqual(@as(u32, 3), c.n);
}

test "h2-c4: out of memory during replay fails open, never drops a checkpoint keep cursor" {
    var td: TestDir = .{};
    const dd = try td.make("ckoom");
    defer td.remove();
    {
        var s = try Store.open(testing.allocator, testing.io, dd, .{});
        defer s.close();
        _ = try s.create(mk("l"));
        for (0..3) |_| _ = try s.appendEvent("ev");
        _ = try s.j.appendDurable(.checkpoint, "{\"id\":\"l\",\"gen\":1,\"cursor\":3,\"keep\":2}");
    }
    // Fail exactly one allocation (later ones succeed), at every index in
    // turn: a parse that swallowed OOM would let the open succeed without
    // the keep cursor.
    var failed: usize = 0;
    var i: usize = 0;
    while (i < 4096) : (i += 1) {
        var fa: FailOnce = .{ .n = i };
        // Any failure is fine (an allocating writer reports WriteFailed);
        // what must never happen is an open that succeeds without the keep.
        var s = Store.open(fa.allocator(), testing.io, dd, .{}) catch {
            failed += 1;
            continue;
        };
        defer s.close();
        try testing.expectEqual(@as(?u64, 2), (try s.get("l")).ckpt_keep_cursor);
        if (!fa.hit) break; // past the last allocation
    }
    try testing.expect(failed > 0);
    try testing.expect(i < 4096);
}

/// Fails allocation number `n` only; every other one succeeds.
const FailOnce = struct {
    n: usize,
    count: usize = 0,
    hit: bool = false,

    fn allocator(self: *FailOnce) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *FailOnce = @ptrCast(@alignCast(ctx));
        defer self.count += 1;
        if (self.count == self.n) {
            self.hit = true;
            return null;
        }
        return testing.allocator.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, m: []u8, a: std.mem.Alignment, nl: usize, ra: usize) bool {
        return testing.allocator.rawResize(m, a, nl, ra);
    }
    fn remap(_: *anyopaque, m: []u8, a: std.mem.Alignment, nl: usize, ra: usize) ?[*]u8 {
        return testing.allocator.rawRemap(m, a, nl, ra);
    }
    fn free(_: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, a, ra);
    }
};

test "f-quota: quota counts allocated blocks, a hard link once, never follows a symlink" {
    var td: TestDir = .{};
    const dd = try td.make("fquota");
    defer td.remove();
    var s = try Store.open(testing.allocator, testing.io, dd, .{});
    defer s.close();
    var m = mk("fq");
    m.storage_max = 64 * 1024;
    _ = try s.create(m);
    const io = testing.io;
    // A sparse 1 GiB file occupies (almost) nothing.
    {
        const f = try s.inst.createFile(io, "fq/workspace/sparse", .{});
        defer f.close(io);
        try f.setLength(io, 1 << 30);
    }
    const q0 = try s.checkQuota("fq");
    try testing.expect(q0.used < 64 * 1024);
    // 40 KiB of data, then a hard link to it: charged once.
    const blob = try testing.allocator.alloc(u8, 40 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'q');
    try s.inst.writeFile(io, .{ .sub_path = "fq/workspace/data", .data = blob });
    try s.inst.hardLink("fq/workspace/data", s.inst, "fq/upper/data-link", io, .{});
    const q1 = try s.checkQuota("fq");
    try testing.expect(q1.used >= 40 * 1024 and q1.used < 64 * 1024);
    // A symlink to a big file outside the instance costs only the link.
    const big = try testing.allocator.alloc(u8, 200 * 1024);
    defer testing.allocator.free(big);
    @memset(big, 'b');
    try s.root.writeFile(io, .{ .sub_path = "outside-big", .data = big });
    const target = try s.root.realPathFileAlloc(io, "outside-big", testing.allocator);
    defer testing.allocator.free(target);
    try s.inst.symLink(io, target, "fq/workspace/link", .{});
    const q2 = try s.checkQuota("fq");
    try testing.expect(q2.used < 64 * 1024);
    // Real data past the cap is over.
    try s.inst.writeFile(io, .{ .sub_path = "fq/workspace/more", .data = blob });
    try testing.expectError(error.QuotaExceeded, s.checkQuota("fq"));
}
