//! b3-journal: full-disk COMMIT preallocation, the COMMIT boundary rule
//! under a crash at every write/fsync step, ENOSPC recovery without a
//! restart, the seq floor that survives moving the journal aside, and
//! opening journals written by v0.1.0-alpha.1.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const linux = std.os.linux;
const testing = std.testing;
const fsutil = @import("fsutil.zig");
const jn = @import("journal.zig");
const Journal = jn.Journal;
const TestDir = jn.TestDir;

const gpa = testing.allocator;
const slot_stride = 4096;
const SEEK_HOLE = 4;

fn pathOf(buf: []u8, dd: []const u8, name: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "{s}/{s}", .{ dd, name }) catch unreachable;
}

fn writeFileAt(path: []const u8, bytes: []const u8, off: u64) !void {
    const f = try Dir.cwd().createFile(testing.io, path, .{ .truncate = false });
    defer f.close(testing.io);
    try f.writePositionalAll(testing.io, bytes, off);
}

fn fileLen(path: []const u8) !u64 {
    const f = try Dir.cwd().openFile(testing.io, path, .{});
    defer f.close(testing.io);
    return f.length(testing.io);
}

/// Offset of the first hole in `path` (== its length when it has none).
fn firstHole(path: []const u8) !u64 {
    const f = try Dir.cwd().openFile(testing.io, path, .{});
    defer f.close(testing.io);
    const rc = linux.lseek(f.handle, 0, SEEK_HOLE);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    return rc;
}

const Recs = struct {
    seqs: std.ArrayList(u64) = .empty,
    bad: bool = false,
    pub fn onRecord(self: *Recs, r: jn.Record) !void {
        var b: [32]u8 = undefined;
        const want = std.fmt.bufPrint(&b, "rec-{d}", .{r.seq}) catch unreachable;
        if (r.kind == .event and !std.mem.eql(u8, want, r.bytes)) self.bad = true;
        try self.seqs.append(gpa, r.seq);
    }
    fn deinit(self: *Recs) void {
        self.seqs.deinit(gpa);
    }
};

fn appendRec(j: *Journal) !void {
    var b: [32]u8 = undefined;
    _ = try j.appendKind(.event, try std.fmt.bufPrint(&b, "rec-{d}", .{j.next_seq}));
}

// ------------------------------------------------------------------ 1. prealloc

test "b3: a fresh journal preallocates both COMMIT slots (a later commit needs no new block)" {
    var td: TestDir = .{};
    const dd = try td.make("b3pre");
    defer td.remove();
    var j = try Journal.open(gpa, testing.io, dd, .{});
    j.close();
    var pb: [128]u8 = undefined;
    const p = pathOf(&pb, dd, "journal/COMMIT");
    const len = try fileLen(p);
    try testing.expect(len >= jn.marker_file_max);
    try testing.expect(try firstHole(p) >= len);
}

// ------------------------------------------------------------------ fixtures

const Fixture = struct {
    manifest: []const u8,
    commit: []const u8,
    segs: []const []const u8,
};

const alpha1_fresh: Fixture = .{
    .manifest = @embedFile("testdata/alpha1-fresh/journal/MANIFEST"),
    .commit = @embedFile("testdata/alpha1-fresh/journal/COMMIT"),
    .segs = &.{@embedFile("testdata/alpha1-fresh/journal/seg-0000000000000001.log")},
};
const alpha1_used: Fixture = .{
    .manifest = @embedFile("testdata/alpha1-used/journal/MANIFEST"),
    .commit = @embedFile("testdata/alpha1-used/journal/COMMIT"),
    .segs = &.{
        @embedFile("testdata/alpha1-used/journal/seg-0000000000000001.log"),
        @embedFile("testdata/alpha1-used/journal/seg-0000000000000002.log"),
    },
};

/// Lay a fixture down the way alpha.1 left it on disk: a COMMIT whose
/// slot-0 block was never written stays a hole (sparse file).
fn installFixture(dd: []const u8, fx: Fixture) !void {
    var pb: [160]u8 = undefined;
    try Dir.cwd().createDirPath(testing.io, pathOf(&pb, dd, "journal"));
    try writeFileAt(pathOf(&pb, dd, "journal/MANIFEST"), fx.manifest, 0);
    for (fx.segs, 1..) |s, g| {
        var nb: [64]u8 = undefined;
        const p = pathOf(&pb, dd, try std.fmt.bufPrint(&nb, "journal/seg-{x:0>16}.log", .{g}));
        const f = try Dir.cwd().createFile(testing.io, p, .{ .truncate = true });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, s, 0);
    }
    const cp = pathOf(&pb, dd, "journal/COMMIT");
    if (std.mem.allEqual(u8, fx.commit[0..slot_stride], 0)) {
        try writeFileAt(cp, fx.commit[slot_stride..], slot_stride);
    } else try writeFileAt(cp, fx.commit, 0);
}

test "b3: journals written by v0.1.0-alpha.1 open, replay and keep appending" {
    {
        var td: TestDir = .{};
        const dd = try td.make("b3fxu");
        defer td.remove();
        try installFixture(dd, alpha1_used);
        const want_kinds = [_]jn.Kind{ .event, .meta, .event, .transition, .event };
        const want_bytes = [_][]const u8{ "ev-one", "{\"id\":\"a\"}", "ev-three", "{\"to\":\"idle\"}", "ev-five" };
        const Check = struct {
            n: usize = 0,
            ok: bool = true,
            pub fn onRecord(self: *@This(), r: jn.Record) void {
                if (self.n >= 5 or r.seq != self.n + 1 or r.kind != want_kinds[self.n] or !std.mem.eql(u8, r.bytes, want_bytes[self.n])) self.ok = false;
                self.n += 1;
            }
        };
        {
            var j = try Journal.open(gpa, testing.io, dd, .{ .segment_max = 96 });
            defer j.close();
            var c: Check = .{};
            try j.replay(0, &c);
            try testing.expect(c.ok);
            try testing.expectEqual(@as(usize, 5), c.n);
            try testing.expectEqual(@as(u64, 6), try j.appendDurable(.event, "rec-6"));
        }
        var j = try Journal.open(gpa, testing.io, dd, .{ .segment_max = 96 });
        defer j.close();
        var r: Recs = .{};
        defer r.deinit();
        try j.replay(0, &r);
        try testing.expectEqualSlices(u64, &.{ 1, 2, 3, 4, 5, 6 }, r.seqs.items);
    }
    {
        // A fresh alpha.1 journal (only COMMIT slot 1 allocated) opens without
        // writing, gets its slot-0 block allocated where space allows, and
        // keeps working.
        var td: TestDir = .{};
        const dd = try td.make("b3fxf");
        defer td.remove();
        try installFixture(dd, alpha1_fresh);
        var pb: [128]u8 = undefined;
        const cp = pathOf(&pb, dd, "journal/COMMIT");
        try testing.expectEqual(@as(u64, 0), try firstHole(cp));
        {
            var j = try Journal.open(gpa, testing.io, dd, .{});
            defer j.close();
            try testing.expect(try firstHole(cp) >= jn.marker_file_max);
            try testing.expectEqual(@as(u64, 1), try j.appendDurable(.event, "rec-1"));
        }
        var j = try Journal.open(gpa, testing.io, dd, .{});
        defer j.close();
        var r: Recs = .{};
        defer r.deinit();
        try j.replay(0, &r);
        try testing.expectEqualSlices(u64, &.{1}, r.seqs.items);
    }
}

// ------------------------------------------------------------------ 3. ENOSPC

const Inject = struct {
    point: fsutil.Fault = .none,
    left: u32 = 0,
    hook: fsutil.Faults.Hook = undefined,

    fn hookFn(ctx: *anyopaque, p: fsutil.Fault) fsutil.Faults.Action {
        const self: *Inject = @ptrCast(@alignCast(ctx));
        if (p == self.point and self.left > 0) {
            self.left -= 1;
            return .no_space;
        }
        return .pass;
    }
    fn faults(self: *Inject) fsutil.Faults {
        self.hook = .{ .ctx = self, .f = hookFn };
        return .{ .hook = &self.hook };
    }
};

test "b3: ENOSPC at segment fsync or COMMIT write blocks, then recovers without a restart" {
    for ([_]fsutil.Fault{ .journal_sync, .marker_write, .marker_sync, .journal_write }) |point| {
        var td: TestDir = .{};
        const dd = try td.make("b3nospc");
        defer td.remove();
        var inj: Inject = .{};
        var diag: fsutil.Diag = .{};
        {
            var j = try Journal.open(gpa, testing.io, dd, .{ .faults = inj.faults(), .diag = &diag, .sync_interval_ms = 1 << 30 });
            defer j.close();
            try appendRec(&j);
            try j.sync();
            inj.point = point;
            inj.left = 2;
            try appendRec(&j);
            try testing.expectError(error.NoSpaceLeft, j.sync());
            try testing.expectEqual(jn.Health.blocked, j.healthState());
            try testing.expect(std.mem.indexOf(u8, diag.message(), "no space left") != null);
            // Still full: an append is refused, nothing doubles.
            try testing.expectError(error.JournalFailed, j.appendKind(.event, "never"));
            // Space freed: the next append retries the held batch first.
            try appendRec(&j);
            try testing.expectEqual(jn.Health.ok, j.healthState());
            try j.sync();
            var r: Recs = .{};
            defer r.deinit();
            try j.replay(0, &r);
            try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, r.seqs.items);
            try testing.expect(!r.bad);
        }
        var j = try Journal.open(gpa, testing.io, dd, .{});
        defer j.close();
        var r: Recs = .{};
        defer r.deinit();
        try j.replay(0, &r);
        try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, r.seqs.items);
    }
}

// ------------------------------------------------------------------ 4. seq floor

test "b3: seqs continue above the old ones after the journal is moved aside" {
    var td: TestDir = .{};
    const dd = try td.make("b3seq");
    defer td.remove();
    var last: u64 = 0;
    {
        // A tiny reservation step so the floor is rewritten several times.
        var j = try Journal.open(gpa, testing.io, dd, .{ .seq_reserve = 2 });
        defer j.close();
        for (0..5) |_| last = try j.appendDurable(.event, "x");
        // A seq taken while the journal could not take the event.
        last = try j.takeSeq();
    }
    var a: [128]u8 = undefined;
    var b: [128]u8 = undefined;
    try Dir.rename(Dir.cwd(), pathOf(&a, dd, "journal"), Dir.cwd(), pathOf(&b, dd, "journal.bad"), testing.io);
    var j = try Journal.open(gpa, testing.io, dd, .{});
    defer j.close();
    try testing.expect(try j.appendDurable(.event, "y") > last);
}

// ------------------------------------------------------------------ 2. crash matrix

const File = struct { name: []u8, bytes: []u8 };

const Crash = struct {
    /// Crash at this step (1-based).
    at: u32,
    /// Inject ENOSPC on this segment fsync (1-based; 0 = never).
    nospace_sync: u32 = 0,
    steps: u32 = 0,
    syncs: u32 = 0,
    crashed: bool = false,
    point: fsutil.Fault = .none,
    dd: []const u8,
    j: ?*Journal = null,
    files: std.ArrayList(File) = .empty,
    gen: u64 = 1,
    durable: u64 = 0,
    slot: u64 = 0,
    /// The batch was fully fsynced when the crash hit (COMMIT write pending).
    batch_durable: bool = false,
    /// The crash hit after open returned (`slot` is known).
    had_j: bool = false,
    hook: fsutil.Faults.Hook = undefined,

    fn hookFn(ctx: *anyopaque, p: fsutil.Fault) fsutil.Faults.Action {
        const self: *Crash = @ptrCast(@alignCast(ctx));
        if (p == .seg_synced or p == .marker_synced) return .pass;
        if (self.crashed) return .crash;
        self.steps += 1;
        if (self.steps == self.at) {
            self.crashed = true;
            self.point = p;
            self.snapshot() catch @panic("crash snapshot failed");
            return .crash;
        }
        if (p == .journal_sync) {
            self.syncs += 1;
            if (self.syncs == self.nospace_sync) return .no_space;
        }
        return .pass;
    }

    fn faults(self: *Crash) fsutil.Faults {
        self.hook = .{ .ctx = self, .f = hookFn };
        return .{ .hook = &self.hook };
    }

    fn grab(self: *Crash, dir_path: []const u8, prefix: []const u8) !void {
        try grabInto(&self.files, dir_path, prefix);
    }

    /// What the page cache holds at the crash.
    fn snapshot(self: *Crash) !void {
        if (self.j) |j| {
            self.gen = j.gen;
            self.durable = j.file_off;
            self.slot = ((j.marker_ctr + 1) % 2) * slot_stride;
            self.batch_durable = j.buf.items.len == 0;
            self.had_j = true;
        }
        var pb: [128]u8 = undefined;
        try self.grab(pathOf(&pb, self.dd, "journal"), "journal/");
        try self.grab(self.dd, "");
    }

    fn deinit(self: *Crash) void {
        for (self.files.items) |x| {
            gpa.free(x.name);
            gpa.free(x.bytes);
        }
        self.files.deinit(gpa);
    }

    /// Lay the snapshot down in `dd`; `data` picks how much of the unsynced
    /// segment tail reached the disk (0 none, 1 half, 2 all), `slot` what
    /// became of a COMMIT slot written but not fsynced (0 kept, 1 zeroed,
    /// 2 torn).
    fn restore(self: *Crash, dd: []const u8, data: u2, slot: u2) !void {
        var pb: [160]u8 = undefined;
        try Dir.cwd().createDirPath(testing.io, pathOf(&pb, dd, "journal"));
        var nb: [64]u8 = undefined;
        const seg = try std.fmt.bufPrint(&nb, "journal/seg-{x:0>16}.log", .{self.gen});
        for (self.files.items) |x| {
            if (std.mem.eql(u8, x.name, fsutil.lock_name)) continue;
            var bytes = x.bytes;
            if (std.mem.eql(u8, x.name, seg) and bytes.len > self.durable) {
                const tail = bytes.len - self.durable;
                bytes = bytes[0 .. self.durable + switch (data) {
                    0 => 0,
                    1 => tail * 2 / 3, // never on a frame boundary here
                    else => tail,
                }];
            }
            const p = pathOf(&pb, dd, x.name);
            const f = try Dir.cwd().createFile(testing.io, p, .{ .truncate = true });
            defer f.close(testing.io);
            try f.writePositionalAll(testing.io, bytes, 0);
            if (std.mem.eql(u8, x.name, "journal/COMMIT") and self.point == .marker_sync and self.had_j) switch (slot) {
                0 => {},
                1 => try f.writePositionalAll(testing.io, &([_]u8{0} ** 32), self.slot),
                else => try f.writePositionalAll(testing.io, "\xde\xad\xbe", self.slot + 16),
            };
        }
    }
};

const crash_opts: jn.Options = .{ .segment_max = 128, .sync_interval_ms = 1 << 30, .sync_bytes = 1 << 20 };

/// 6 batches of 2 records, each acknowledged by `sync`; batch 3's segment
/// fsync hits ENOSPC and is retried.
fn workload(j: *Journal, acked: *u64, appended: *u64) !void {
    for (0..6) |_| {
        for (0..2) |_| {
            try appendRec(j);
            appended.* += 1;
        }
        j.sync() catch |e| {
            if (e != error.NoSpaceLeft) return e;
            try j.sync();
        };
        acked.* = appended.*;
    }
}

test "b3: crash at every write/fsync step of append+commit: open always succeeds with a prefix of acked records" {
    var at: u32 = 1;
    var points: u32 = 0;
    while (at < 400) : (at += 1) {
        var td: TestDir = .{};
        const dd = try td.make("b3crash");
        defer td.remove();
        var c: Crash = .{ .at = at, .nospace_sync = 3, .dd = dd };
        defer c.deinit();
        var acked: u64 = 0;
        var appended: u64 = 0;
        if (Journal.open(gpa, testing.io, dd, .{ .faults = c.faults(), .segment_max = crash_opts.segment_max, .sync_interval_ms = crash_opts.sync_interval_ms, .sync_bytes = crash_opts.sync_bytes })) |jv| {
            var j = jv;
            c.j = &j;
            workload(&j, &acked, &appended) catch |e| {
                if (e != error.InjectedFault and e != error.JournalFailed) return e;
            };
            j.close(); // a crash inside close still sees the journal
            c.j = null;
        } else |e| if (!c.crashed) return e;
        if (!c.crashed) break;
        points += 1;
        for (0..3) |data| for (0..3) |slot| {
            var td2: TestDir = .{};
            const d2 = try td2.make("b3crashr");
            defer td2.remove();
            try c.restore(d2, @intCast(data), @intCast(slot));
            var diag: fsutil.Diag = .{};
            var j = Journal.open(gpa, testing.io, d2, .{ .diag = &diag }) catch |e| {
                std.debug.print("crash step {d} ({s}) data={d} slot={d}: open failed: {s}: {s}\n", .{ at, @tagName(c.point), data, slot, @errorName(e), diag.message() });
                return e;
            };
            var r: Recs = .{};
            defer r.deinit();
            try j.replay(0, &r);
            const m = r.seqs.items.len;
            for (r.seqs.items, 1..) |s, want| if (s != want) {
                std.debug.print("crash step {d} ({s}) data={d} slot={d}: seqs {any}\n", .{ at, @tagName(c.point), data, slot, r.seqs.items });
                return error.TestUnexpectedResult;
            };
            try testing.expect(!r.bad);
            // Exactly the acknowledged records: frames past the committed
            // boundary are dropped, never accepted. The one exception is a
            // crash between a fully fsynced batch and its COMMIT fsync: that
            // batch may be kept (slot reached the disk, or was torn and the
            // older boundary is ambiguous), and then it is kept whole.
            const want = if (c.point == .marker_sync and c.batch_durable) appended else acked;
            if (m != want) {
                std.debug.print("crash step {d} ({s}) data={d} slot={d}: {d} records, want {d} (acked {d}, appended {d})\n", .{ at, @tagName(c.point), data, slot, m, want, acked, appended });
                return error.TestUnexpectedResult;
            }
            // Writable, and the next open agrees.
            _ = try j.appendDurable(.event, "after");
            j.close();
            var j2 = try Journal.open(gpa, testing.io, d2, .{});
            var r2: Recs = .{};
            defer r2.deinit();
            try j2.replay(0, &r2);
            j2.close();
            try testing.expectEqual(m + 1, r2.seqs.items.len);
        };
    }
    // Every step was visited (create, 6 commits, a rotation, an ENOSPC retry).
    try testing.expect(points > 30);
}

fn grabInto(list: *std.ArrayList(File), dir_path: []const u8, prefix: []const u8) !void {
    var d = try Dir.cwd().openDir(testing.io, dir_path, .{ .iterate = true });
    defer d.close(testing.io);
    var it = d.iterate();
    while (try it.next(testing.io)) |e| {
        if (e.kind != .file) continue;
        const bytes = try d.readFileAlloc(testing.io, e.name, gpa, .limited(1 << 20));
        errdefer gpa.free(bytes);
        const name = try std.fmt.allocPrint(gpa, "{s}{s}", .{ prefix, e.name });
        try list.append(gpa, .{ .name = name, .bytes = bytes });
    }
}

fn freeFiles(list: *std.ArrayList(File)) void {
    for (list.items) |x| {
        gpa.free(x.name);
        gpa.free(x.bytes);
    }
    list.deinit(gpa);
}

fn putFile(list: *std.ArrayList(File), name: []const u8, bytes: []const u8) !void {
    for (list.items) |*x| if (std.mem.eql(u8, x.name, name)) {
        gpa.free(x.bytes);
        x.bytes = try gpa.dupe(u8, bytes);
        return;
    };
    try list.append(gpa, .{ .name = try gpa.dupe(u8, name), .bytes = try gpa.dupe(u8, bytes) });
}

fn layDown(list: []const File, dd: []const u8) !void {
    var pb: [160]u8 = undefined;
    try Dir.cwd().createDirPath(testing.io, pathOf(&pb, dd, "journal"));
    for (list) |x| {
        if (std.mem.eql(u8, x.name, fsutil.lock_name)) continue;
        const f = try Dir.cwd().createFile(testing.io, pathOf(&pb, dd, x.name), .{ .truncate = true });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, x.bytes, 0);
    }
}

/// A second process on the page cache a crashed one left, then a power
/// loss: only what was fsynced (by either process) survives. `image` is the
/// durable state; fsync notifications from the journal move it.
const PowerLoss = struct {
    dd: []const u8,
    /// Power loss at this step of the second process (1-based).
    at: u32,
    /// Unsynced segment bytes partly reached the disk (torn write).
    torn: bool = false,
    steps: u32 = 0,
    crashed: bool = false,
    image: std.ArrayList(File) = .empty,
    lost: std.ArrayList(File) = .empty,
    hook: fsutil.Faults.Hook = undefined,

    fn hookFn(ctx: *anyopaque, p: fsutil.Fault) fsutil.Faults.Action {
        const self: *PowerLoss = @ptrCast(@alignCast(ctx));
        switch (p) {
            .seg_synced, .marker_synced => {
                if (!self.crashed) self.refresh(p == .seg_synced) catch @panic("refresh");
                return .pass;
            },
            else => {},
        }
        if (self.crashed) return .crash;
        self.steps += 1;
        if (self.steps == self.at) {
            self.crashed = true;
            self.takeLoss() catch @panic("power loss snapshot");
            return .crash;
        }
        return .pass;
    }

    fn faults(self: *PowerLoss) fsutil.Faults {
        self.hook = .{ .ctx = self, .f = hookFn };
        return .{ .hook = &self.hook };
    }

    /// An fsync made the segments (or COMMIT) durable as they are now.
    fn refresh(self: *PowerLoss, segs: bool) !void {
        var cur: std.ArrayList(File) = .empty;
        defer freeFiles(&cur);
        var pb: [128]u8 = undefined;
        try grabInto(&cur, pathOf(&pb, self.dd, "journal"), "journal/");
        for (cur.items) |x| {
            const is_seg = std.mem.startsWith(u8, x.name, "journal/seg-");
            const is_commit = std.mem.eql(u8, x.name, "journal/COMMIT");
            if ((segs and is_seg) or (!segs and is_commit)) try putFile(&self.image, x.name, x.bytes);
        }
    }

    /// The power loss: the durable image; files made since only as what
    /// their creation fsynced (a new segment is empty, MANIFEST and the seq
    /// floor are published with fsync + rename).
    fn takeLoss(self: *PowerLoss) !void {
        for (self.image.items) |x| try putFile(&self.lost, x.name, x.bytes);
        var cur: std.ArrayList(File) = .empty;
        defer freeFiles(&cur);
        var pb: [128]u8 = undefined;
        try grabInto(&cur, pathOf(&pb, self.dd, "journal"), "journal/");
        try grabInto(&cur, self.dd, "");
        for (cur.items) |x| {
            const is_seg = std.mem.startsWith(u8, x.name, "journal/seg-");
            const is_commit = std.mem.eql(u8, x.name, "journal/COMMIT");
            if (is_commit) continue;
            if (is_seg) {
                var have: ?[]const u8 = null;
                for (self.image.items) |y| if (std.mem.eql(u8, y.name, x.name)) {
                    have = y.bytes;
                };
                if (have) |img| {
                    if (self.torn and x.bytes.len > img.len + 3) {
                        const extra = x.bytes.len - img.len;
                        try putFile(&self.lost, x.name, x.bytes[0 .. img.len + extra * 2 / 3]);
                    }
                } else try putFile(&self.lost, x.name, "");
            } else try putFile(&self.lost, x.name, x.bytes);
        }
    }

    fn deinit(self: *PowerLoss) void {
        freeFiles(&self.image);
        freeFiles(&self.lost);
    }
};

fn replaySeqs(dd: []const u8, out: *Recs) !void {
    var diag: fsutil.Diag = .{};
    var j = Journal.open(gpa, testing.io, dd, .{ .diag = &diag }) catch |e| {
        std.debug.print("open failed: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return e;
    };
    defer j.close();
    try j.replay(0, out);
}

test "b3: process crash, reopen + append, then power loss: everything the reopen saw or acknowledged survives" {
    var at: u32 = 1;
    var combos: u32 = 0;
    while (at < 400) : (at += 1) {
        var td: TestDir = .{};
        const dd = try td.make("b3pl1");
        defer td.remove();
        var c: Crash = .{ .at = at, .nospace_sync = 3, .dd = dd };
        defer c.deinit();
        var acked1: u64 = 0;
        var appended1: u64 = 0;
        if (Journal.open(gpa, testing.io, dd, .{ .faults = c.faults(), .segment_max = crash_opts.segment_max, .sync_interval_ms = crash_opts.sync_interval_ms, .sync_bytes = crash_opts.sync_bytes })) |jv| {
            var j = jv;
            c.j = &j;
            workload(&j, &acked1, &appended1) catch {};
            j.close();
            c.j = null;
        } else |e| if (!c.crashed) return e;
        if (!c.crashed) break;
        // The steps that leave unsynced state behind (the others are
        // covered by the single-crash matrix).
        if (c.point != .marker_sync and c.point != .journal_sync and c.point != .journal_cut) continue;
        // What a power loss would keep of the first process: unsynced tail
        // lost or torn, an unsynced COMMIT slot torn or zeroed.
        for ([_][3]u2{ .{ 0, 2, 1 }, .{ 1, 1, 0 }, .{ 0, 1, 1 } }) |v| {
            var p2: u32 = 1;
            while (p2 < 40) : (p2 += 1) {
                var tdi: TestDir = .{};
                const di = try tdi.make("b3pli");
                defer tdi.remove();
                try c.restore(di, v[0], v[1]);
                var tdc: TestDir = .{};
                const d2 = try tdc.make("b3pl2");
                defer tdc.remove();
                try c.restore(d2, 2, 0); // the page cache: everything
                var pl: PowerLoss = .{ .dd = d2, .at = p2, .torn = v[2] == 1 };
                defer pl.deinit();
                {
                    var pbi: [128]u8 = undefined;
                    try grabInto(&pl.image, pathOf(&pbi, di, "journal"), "journal/");
                    try grabInto(&pl.image, di, "");
                }
                var seen: ?usize = null;
                var acked2: u64 = 0;
                if (Journal.open(gpa, testing.io, d2, .{ .faults = pl.faults(), .sync_interval_ms = 1 << 30, .sync_bytes = 1 << 20 })) |jv| {
                    var j = jv;
                    var r: Recs = .{};
                    defer r.deinit();
                    // Records this second process saw (and builds on).
                    if (!pl.crashed) {
                        j.replay(0, &r) catch {};
                        if (!pl.crashed) seen = r.seqs.items.len;
                    }
                    run: {
                        for (0..2) |_| appendRec(&j) catch break :run;
                        j.sync() catch break :run;
                        acked2 = 2;
                    }
                    j.close();
                } else |_| {}
                if (!pl.crashed) try pl.takeLoss();
                var td3: TestDir = .{};
                const d3 = try td3.make("b3pl3");
                defer td3.remove();
                try layDown(pl.lost.items, d3);
                var r3: Recs = .{};
                defer r3.deinit();
                replaySeqs(d3, &r3) catch |e| {
                    std.debug.print("p1 step {d} ({s}) variant {d}/{d}, p2 step {d}: open after power loss failed\n", .{ at, @tagName(c.point), v[0], v[1], p2 });
                    return e;
                };
                try testing.expect(!r3.bad);
                // p1 records: a contiguous 1..m1; p2 records after them,
                // contiguous (the second process may start above a floor).
                const items = r3.seqs.items;
                var m1: usize = 0;
                if (seen) |sn| {
                    m1 = @min(sn, items.len);
                } else while (m1 < items.len and items[m1] == m1 + 1) m1 += 1;
                var prefix_ok = true;
                for (items[0..m1], 1..) |s, want| prefix_ok = prefix_ok and s == want;
                const rest = items[m1..];
                for (rest, 0..) |s, k| prefix_ok = prefix_ok and (k == 0 or s == rest[0] + k);
                const ok = prefix_ok and m1 >= acked1 and rest.len >= acked2 and (seen == null or items.len >= seen.?);
                if (!ok) {
                    std.debug.print("p1 step {d} ({s}) variant {d}/{d}, p2 step {d}: m1={d} (acked1 {d}, seen by p2 {?d}), p2 records {d} (acked2 {d})\n", .{ at, @tagName(c.point), v[0], v[1], p2, m1, acked1, seen, rest.len, acked2 });
                    return error.TestUnexpectedResult;
                }
                combos += 1;
                if (!pl.crashed) break;
            }
        }
    }
    try testing.expect(combos > 50);
}

test "b3: durable_seq moves only when a batch and its COMMIT slot are fsynced; a flush failure keeps the seq" {
    var td: TestDir = .{};
    const dd = try td.make("b3dur");
    defer td.remove();
    var inj: Inject = .{};
    var j = try Journal.open(gpa, testing.io, dd, .{ .faults = inj.faults(), .sync_interval_ms = 1 << 30, .sync_bytes = 1 });
    defer j.close();
    const base = j.durable_seq;
    const s1 = try j.appendKind(.event, "rec");
    // sync_bytes = 1: the append flushed it.
    try testing.expectEqual(s1, j.durable_seq);
    try testing.expect(s1 > base);
    // The flush this append triggers fails: the append still returns the
    // record's seq (it is buffered for good), durable_seq stays behind.
    inj.point = .journal_write;
    inj.left = 1;
    const s2 = try j.appendKind(.event, "rec");
    try testing.expectEqual(s1 + 1, s2);
    try testing.expect(j.durable_seq < s2);
    try testing.expectEqual(jn.Health.blocked, j.healthState());
    try j.sync();
    try testing.expectEqual(s2, j.durable_seq);
}

test "b3: takeSeq never hands out a seq at or above the persisted floor" {
    var td: TestDir = .{};
    const dd = try td.make("b3floor");
    defer td.remove();
    var inj: Inject = .{};
    var j = try Journal.open(gpa, testing.io, dd, .{ .faults = inj.faults(), .seq_reserve = 3 });
    defer j.close();
    // The floor cannot be written from now on.
    inj.point = .seq_floor;
    inj.left = 1 << 30;
    var got: u32 = 0;
    for (0..10) |_| {
        const s = j.takeSeq() catch break;
        try testing.expect(s < j.seq_reserved);
        got += 1;
    }
    try testing.expect(got < 10);
    try testing.expect(j.next_seq <= j.seq_reserved);
    // Appends refuse too (no seq taken).
    const before = j.next_seq;
    try testing.expect(std.meta.isError(j.appendKind(.event, "x")));
    try testing.expectEqual(before, j.next_seq);
    inj.left = 0;
}

test "b3: the seq floor moves in place (no free space needed); a torn slot leaves the newer one" {
    var td: TestDir = .{};
    const dd = try td.make("b3floor2");
    defer td.remove();
    var pb: [128]u8 = undefined;
    const fp = pathOf(&pb, dd, jn.seq_floor_name);
    var top: u64 = 0;
    {
        var j = try Journal.open(gpa, testing.io, dd, .{ .seq_reserve = 4 });
        defer j.close();
        const ino = (try Dir.cwd().statFile(testing.io, fp, .{})).inode;
        for (0..20) |_| top = try j.takeSeq();
        // Moved several times, always in place (same inode, no tmp file).
        try testing.expectEqual(ino, (try Dir.cwd().statFile(testing.io, fp, .{})).inode);
        try testing.expect(j.seq_reserved > top);
        // A torn write of the slot being moved: the other slot stands.
        const older: usize = if (j.seq_slots[0].? < j.seq_slots[1].?) 0 else 1;
        try writeFileAt(fp, "\xde\xad", older * 512 + 20);
    }
    {
        // The clean close wrote the exact floor to both slots; the torn
        // slot is the only damage.
        var j = try Journal.open(gpa, testing.io, dd, .{});
        defer j.close();
        try testing.expect(try j.takeSeq() > top);
    }
    // Both slots torn: refused (it cannot tell how far seqs went).
    try writeFileAt(fp, "\xde\xad", 20);
    try writeFileAt(fp, "\xde\xad", 512 + 20);
    try testing.expectError(error.Corrupt, Journal.open(gpa, testing.io, dd, .{}));
}

test "b3: after an unclean stop, seqs continue above every seq handed out (journaled or not)" {
    var td: TestDir = .{};
    const dd = try td.make("b3unclean");
    defer td.remove();
    var pb: [128]u8 = undefined;
    const fp = pathOf(&pb, dd, jn.seq_floor_name);
    var top: u64 = 0;
    var floor_bytes: []u8 = &.{};
    defer gpa.free(floor_bytes);
    {
        var j = try Journal.open(gpa, testing.io, dd, .{ .seq_reserve = 100 });
        _ = try j.appendDurable(.event, "x");
        // Seqs taken while the journal could not take the events.
        for (0..3) |_| top = try j.takeSeq();
        floor_bytes = try Dir.cwd().readFileAlloc(testing.io, fp, gpa, .limited(4096));
        j.close();
    }
    // A crash leaves the reserved floor (a clean close writes it exactly).
    try writeFileAt(fp, floor_bytes, 0);
    {
        const f = try Dir.cwd().openFile(testing.io, fp, .{ .mode = .read_write });
        defer f.close(testing.io);
        try f.setLength(testing.io, floor_bytes.len);
    }
    var j = try Journal.open(gpa, testing.io, dd, .{});
    defer j.close();
    try testing.expect(try j.appendDurable(.event, "y") > top);
}

test "b3: an out-of-space cut-back keeps the journal retryable; tick pays marker-only debt" {
    for ([_]fsutil.Fault{ .journal_cut, .cut_sync }) |cut_point| {
        var td: TestDir = .{};
        const dd = try td.make("b3cut");
        defer td.remove();
        const Two = struct {
            a: fsutil.Fault,
            b: fsutil.Fault,
            left_a: u32 = 1,
            left_b: u32 = 1,
            hook: fsutil.Faults.Hook = undefined,
            fn f(ctx: *anyopaque, p: fsutil.Fault) fsutil.Faults.Action {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (p == self.a and self.left_a > 0) {
                    self.left_a -= 1;
                    return .no_space;
                }
                if (p == self.b and self.left_b > 0) {
                    self.left_b -= 1;
                    return .no_space;
                }
                return .pass;
            }
        };
        var two: Two = .{ .a = .journal_write, .b = cut_point };
        two.hook = .{ .ctx = &two, .f = Two.f };
        {
            var j = try Journal.open(gpa, testing.io, dd, .{ .faults = .{ .hook = &two.hook }, .sync_interval_ms = 1 << 30, .sync_bytes = 1 << 20 });
            defer j.close();
            try appendRec(&j);
            try testing.expectError(error.NoSpaceLeft, j.sync());
            try testing.expectEqual(jn.Health.blocked, j.healthState());
            try testing.expect(j.cut_owed);
            // Space back: the cut is retried, then the batch.
            try j.sync();
            try testing.expect(!j.cut_owed);
            try testing.expectEqual(jn.Health.ok, j.healthState());
        }
        var j = try Journal.open(gpa, testing.io, dd, .{});
        defer j.close();
        var r: Recs = .{};
        defer r.deinit();
        try j.replay(0, &r);
        try testing.expectEqual(@as(usize, 1), r.seqs.items.len);
    }
    // Marker-only debt (batch durable, COMMIT slot owed): tick pays it
    // with nothing buffered.
    var td: TestDir = .{};
    const dd = try td.make("b3owed");
    defer td.remove();
    var inj: Inject = .{};
    var j = try Journal.open(gpa, testing.io, dd, .{ .faults = inj.faults(), .sync_interval_ms = 1 << 30 });
    defer j.close();
    try appendRec(&j);
    inj.point = .marker_write;
    inj.left = 1;
    try testing.expectError(error.NoSpaceLeft, j.sync());
    try testing.expectEqual(@as(usize, 0), j.pending());
    try testing.expect(j.marker_owed > 0);
    j.opts.sync_interval_ms = 0;
    try j.tick();
    try testing.expectEqual(@as(u8, 0), j.marker_owed);
    try testing.expectEqual(jn.Health.ok, j.healthState());
    try testing.expectEqual(j.next_seq - 1, j.durable_seq);
}

// ------------------------------------------------------------------ b3-store

/// Append complete frames rec-<seq> for `seqs` to `path`, then `tail` bytes;
/// returns the end of the last complete frame.
fn writeFrames(path: []const u8, seqs: []const u64, tail: []const u8) !u64 {
    var off = try fileLen(path);
    for (seqs) |s| {
        var pb: [32]u8 = undefined;
        const p = try std.fmt.bufPrint(&pb, "rec-{d}", .{s});
        var h: [jn.header_len]u8 = undefined;
        jn.encodeHeader(&h, .event, s, p);
        try writeFileAt(path, &h, off);
        try writeFileAt(path, p, off + h.len);
        off += h.len + p.len;
    }
    try writeFileAt(path, tail, off);
    return off;
}

test "b3-store: an all-zero COMMIT slot never authorizes cutting complete frames (alpha.1 slot 0 lost)" {
    // alpha.1 fresh COMMIT: slot 1 = counter 1 (gen 1, offset 0), slot 0 a
    // hole. The first commit wrote counter 2 into slot 0; that block reads
    // zero again (lost). The frames it covered were acknowledged. A torn
    // tail after them (the next, unacknowledged flush) is still cut.
    for ([_][]const u8{ "", "\x2a\x00\x00\x00\xde\xad" }) |tail| {
        var td: TestDir = .{};
        const dd = try td.make("b3zero");
        defer td.remove();
        try installFixture(dd, alpha1_fresh);
        var pb: [128]u8 = undefined;
        const seg = pathOf(&pb, dd, "journal/seg-0000000000000001.log");
        const end = try writeFrames(seg, &.{ 1, 2 }, tail);
        {
            var j = try Journal.open(gpa, testing.io, dd, .{});
            defer j.close();
            var r: Recs = .{};
            defer r.deinit();
            try j.replay(0, &r);
            try testing.expect(!r.bad);
            try testing.expectEqualSlices(u64, &.{ 1, 2 }, r.seqs.items);
            try testing.expectEqual(end, try fileLen(seg));
            try testing.expectEqual(@as(u64, 3), try j.appendDurable(.event, "rec-3"));
        }
        // What was kept is sealed with real slots: no slot reads all-zero.
        var cpb: [128]u8 = undefined;
        var cb: [jn.marker_file_max]u8 = undefined;
        const commit = try Dir.cwd().readFile(testing.io, pathOf(&cpb, dd, "journal/COMMIT"), &cb);
        try testing.expect(!std.mem.allEqual(u8, commit[0..32], 0));
        try testing.expect(jn.parseMarkerState(commit).certain);
        var j = try Journal.open(gpa, testing.io, dd, .{});
        defer j.close();
        var r: Recs = .{};
        defer r.deinit();
        try j.replay(0, &r);
        try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, r.seqs.items);
    }
}

test "b3-store: a brand-new journal on a full disk fails naming the data dir and the space it needs" {
    var td: TestDir = .{};
    const dd = try td.make("b3full");
    defer td.remove();
    var diag: fsutil.Diag = .{};
    var inj: Inject = .{ .point = .marker_write, .left = 1 };
    try testing.expectError(error.NoSpaceLeft, Journal.open(gpa, testing.io, dd, .{ .diag = &diag, .faults = inj.faults() }));
    const msg = diag.message();
    try testing.expect(std.mem.indexOf(u8, msg, "no space left on device") != null);
    try testing.expect(std.mem.indexOf(u8, msg, dd) != null);
    try testing.expect(std.mem.indexOf(u8, msg, "KiB free") != null);
    // Space freed: the same dir starts normally.
    var j = try Journal.open(gpa, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(u64, 1), try j.appendDurable(.event, "rec-1"));
}
