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
        last = j.takeSeq();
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
    hook: fsutil.Faults.Hook = undefined,

    fn hookFn(ctx: *anyopaque, p: fsutil.Fault) fsutil.Faults.Action {
        const self: *Crash = @ptrCast(@alignCast(ctx));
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
        var d = try Dir.cwd().openDir(testing.io, dir_path, .{ .iterate = true });
        defer d.close(testing.io);
        var it = d.iterate();
        while (try it.next(testing.io)) |e| {
            if (e.kind != .file) continue;
            const bytes = try d.readFileAlloc(testing.io, e.name, gpa, .limited(1 << 20));
            errdefer gpa.free(bytes);
            const name = try std.fmt.allocPrint(gpa, "{s}{s}", .{ prefix, e.name });
            try self.files.append(gpa, .{ .name = name, .bytes = bytes });
        }
    }

    /// What the page cache holds at the crash.
    fn snapshot(self: *Crash) !void {
        if (self.j) |j| {
            self.gen = j.gen;
            self.durable = j.file_off;
            self.slot = ((j.marker_ctr + 1) % 2) * slot_stride;
            self.batch_durable = j.buf.items.len == 0;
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
            if (std.mem.eql(u8, x.name, "journal/COMMIT") and self.point == .marker_sync and self.j != null) switch (slot) {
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
            c.j = null;
            j.close();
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
            for (r.seqs.items, 1..) |s, want| try testing.expectEqual(@as(u64, want), s);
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
