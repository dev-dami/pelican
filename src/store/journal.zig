//! Append-only journal under `<data_dir>/journal/`.
//!
//! Segments: `seg-<gen:016x>.log`, replayed in gen order. Each record is
//! framed as
//!     u32 len | u32 crc32 | u8 kind | u64 seq | payload
//! (little endian; len = 9 + payload.len; crc over kind..payload).
//!
//! Group commit: `append` buffers in RAM; one write + one fsync covers every
//! record buffered since the last sync. A sync happens when the buffer
//! reaches `sync_bytes`, when `sync_interval_ms` has passed since the last
//! sync (checked on append and by `tick`), or on an explicit `sync`.
//!
//! Repair: on open, a torn or corrupt tail of the newest segment is cut off.
//! Corruption inside an older segment skips the rest of that segment.
//!
//! Compaction writes one segment holding the retained events plus caller
//! snapshot records, starting with a `compact_base` record that names the
//! first gen it does NOT supersede; older segments are then deleted (and are
//! deleted again on open if a crash interrupted that).
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const fsutil = @import("fsutil.zig");

pub const Kind = enum(u8) {
    /// Opaque event bytes (events module encodes).
    event = 1,
    /// Full instance metadata upsert (JSON).
    meta = 2,
    /// State transition (JSON).
    transition = 3,
    /// Instance destroyed (JSON).
    destroy = 4,
    /// Checkpoint taken (JSON).
    checkpoint = 5,
    /// First record of a compacted segment; payload = u64 LE gen floor.
    compact_base = 6,
    _,
};

pub const Record = struct {
    seq: u64,
    bytes: []const u8,
    kind: Kind = .event,
};

pub const header_len = 17;

pub const Options = struct {
    /// Max time a buffered record waits for fsync (checked on append/tick).
    sync_interval_ms: u32 = 5,
    /// Buffered bytes that force a sync.
    sync_bytes: u32 = 64 * 1024,
    /// Rotate to a new segment past this size.
    segment_max: u32 = 8 * 1024 * 1024,
    /// Max payload of one record.
    record_max: u32 = 1024 * 1024,
};

pub const Stats = struct {
    appended: u64 = 0,
    syncs: u64 = 0,
    segments: u32 = 0,
    /// Bytes cut from a torn tail on open.
    repaired_bytes: u64 = 0,
    /// Segments whose middle was corrupt (rest skipped).
    corrupt_segments: u32 = 0,
    /// Superseded segments deleted on open.
    stale_segments: u32 = 0,
};

pub const Error = error{ Corrupt, RecordTooLarge, OutOfMemory } || anyerror;

pub fn encodeHeader(out: *[header_len]u8, kind: Kind, seq: u64, payload: []const u8) void {
    var crc = std.hash.Crc32.init();
    var ks: [9]u8 = undefined;
    ks[0] = @intFromEnum(kind);
    std.mem.writeInt(u64, ks[1..9], seq, .little);
    crc.update(&ks);
    crc.update(payload);
    std.mem.writeInt(u32, out[0..4], @intCast(9 + payload.len), .little);
    std.mem.writeInt(u32, out[4..8], crc.final(), .little);
    @memcpy(out[8..17], &ks);
}

/// Parse one frame at `buf[off..]`. null = torn/corrupt (or end).
pub fn decodeAt(buf: []const u8, off: usize, record_max: u32) ?struct { rec: Record, next: usize } {
    if (buf.len - off < header_len) return null;
    const len = std.mem.readInt(u32, buf[off..][0..4], .little);
    if (len < 9 or len - 9 > record_max) return null;
    if (buf.len - off - 8 < len) return null;
    const want = std.mem.readInt(u32, buf[off + 4 ..][0..4], .little);
    const body = buf[off + 8 .. off + 8 + len];
    if (std.hash.Crc32.hash(body) != want) return null;
    return .{
        .rec = .{ .kind = @enumFromInt(body[0]), .seq = std.mem.readInt(u64, body[1..9], .little), .bytes = body[9..] },
        .next = off + 8 + len,
    };
}

pub const Journal = struct {
    io: Io,
    gpa: std.mem.Allocator,
    dir: Dir,
    opts: Options,
    file: ?Io.File = null,
    gen: u64 = 0,
    /// Durable length of the active segment.
    file_off: u64 = 0,
    buf: std.ArrayList(u8) = .empty,
    last_sync_ms: i64 = 0,
    next_seq: u64 = 1,
    stats: Stats = .{},

    /// Open or create `<data_dir>/journal`, repair a torn tail, find next seq.
    pub fn open(gpa: std.mem.Allocator, io: Io, data_dir: []const u8, opts: Options) Error!Journal {
        var root = try Dir.cwd().createDirPathOpen(io, data_dir, .{});
        defer root.close(io);
        try root.createDirPath(io, "journal");
        const dir = try root.openDir(io, "journal", .{ .iterate = true, .follow_symlinks = false });
        var j: Journal = .{ .io = io, .gpa = gpa, .dir = dir, .opts = opts };
        errdefer j.dir.close(io);
        _ = fsutil.cleanTmp(io, dir) catch 0;

        const gens = try j.listGens(gpa);
        defer gpa.free(gens);
        // Drop segments superseded by a finished compaction.
        var floor: u64 = 0;
        for (gens) |g| {
            if (try j.compactFloor(g)) |f| floor = @max(floor, f);
        }
        var live: u32 = 0;
        var last: u64 = 0;
        for (gens) |g| {
            if (g < floor) {
                j.deleteGen(g);
                j.stats.stale_segments += 1;
                continue;
            }
            live += 1;
            last = g;
            try j.scanSegment(g, g == gens[gens.len - 1]);
        }
        j.stats.segments = live;
        if (live == 0) {
            try j.startSegment(1);
        } else {
            j.gen = last;
            var nb: [32]u8 = undefined;
            const f = try dir.openFile(io, segName(&nb, last), .{ .mode = .read_write });
            j.file = f;
            j.file_off = try f.length(io);
        }
        j.last_sync_ms = nowMs(io);
        return j;
    }

    pub fn close(self: *Journal) void {
        self.sync() catch {};
        if (self.file) |f| f.close(self.io);
        self.dir.close(self.io);
        self.buf.deinit(self.gpa);
        self.* = undefined;
    }

    fn nowMs(io: Io) i64 {
        return Io.Clock.awake.now(io).toMilliseconds();
    }

    fn segName(buf: *[32]u8, gen: u64) []const u8 {
        return std.fmt.bufPrint(buf, "seg-{x:0>16}.log", .{gen}) catch unreachable;
    }

    fn listGens(self: *Journal, gpa: std.mem.Allocator) Error![]u64 {
        var out: std.ArrayList(u64) = .empty;
        errdefer out.deinit(gpa);
        var it = self.dir.iterate();
        while (try it.next(self.io)) |e| {
            if (e.kind != .file) continue;
            if (!std.mem.startsWith(u8, e.name, "seg-") or !std.mem.endsWith(u8, e.name, ".log")) continue;
            const hex = e.name[4 .. e.name.len - 4];
            const g = std.fmt.parseInt(u64, hex, 16) catch continue;
            try out.append(gpa, g);
        }
        std.mem.sort(u64, out.items, {}, std.sort.asc(u64));
        return out.toOwnedSlice(gpa);
    }

    fn readSegment(self: *Journal, gen: u64) Error![]u8 {
        var nb: [32]u8 = undefined;
        const limit: usize = @as(usize, self.opts.segment_max) * 2 + self.opts.record_max + 4096;
        return self.dir.readFileAlloc(self.io, segName(&nb, gen), self.gpa, .limited(limit));
    }

    fn compactFloor(self: *Journal, gen: u64) Error!?u64 {
        var nb: [32]u8 = undefined;
        const f = self.dir.openFile(self.io, segName(&nb, gen), .{}) catch return null;
        defer f.close(self.io);
        var hb: [header_len + 8]u8 = undefined;
        const n = f.readPositionalAll(self.io, &hb, 0) catch return null;
        const d = decodeAt(hb[0..n], 0, 8) orelse return null;
        if (d.rec.kind != .compact_base or d.rec.bytes.len != 8) return null;
        return std.mem.readInt(u64, d.rec.bytes[0..8], .little);
    }

    fn deleteGen(self: *Journal, gen: u64) void {
        var nb: [32]u8 = undefined;
        self.dir.deleteFile(self.io, segName(&nb, gen)) catch {};
    }

    /// Validate a segment; track max seq; truncate a bad tail if `is_last`.
    fn scanSegment(self: *Journal, gen: u64, is_last: bool) Error!void {
        const data = try self.readSegment(gen);
        defer self.gpa.free(data);
        var off: usize = 0;
        while (decodeAt(data, off, self.opts.record_max)) |d| {
            if (d.rec.seq >= self.next_seq) self.next_seq = d.rec.seq + 1;
            off = d.next;
        }
        if (off == data.len) return;
        if (is_last) {
            var nb: [32]u8 = undefined;
            const f = try self.dir.openFile(self.io, segName(&nb, gen), .{ .mode = .read_write });
            defer f.close(self.io);
            try f.setLength(self.io, off);
            try f.sync(self.io);
            self.stats.repaired_bytes += data.len - off;
        } else {
            self.stats.corrupt_segments += 1;
        }
    }

    fn startSegment(self: *Journal, gen: u64) Error!void {
        if (self.file) |f| f.close(self.io);
        self.file = null;
        var nb: [32]u8 = undefined;
        const f = try self.dir.createFile(self.io, segName(&nb, gen), .{ .truncate = true, .read = true });
        self.file = f;
        self.gen = gen;
        self.file_off = 0;
        fsutil.fsyncDir(self.dir);
    }

    fn frame(self: *Journal, kind: Kind, seq: u64, bytes: []const u8) Error!void {
        if (bytes.len > self.opts.record_max) return error.RecordTooLarge;
        var h: [header_len]u8 = undefined;
        encodeHeader(&h, kind, seq, bytes);
        try self.buf.appendSlice(self.gpa, &h);
        try self.buf.appendSlice(self.gpa, bytes);
    }

    /// Buffer an event record; durable after `sync`. Returns its seq.
    pub fn append(self: *Journal, bytes: []const u8) Error!u64 {
        return self.appendKind(.event, bytes);
    }

    /// Buffer a record of any kind (group commit). Returns its seq.
    pub fn appendKind(self: *Journal, kind: Kind, bytes: []const u8) Error!u64 {
        const seq = self.next_seq;
        try self.frame(kind, seq, bytes);
        self.next_seq += 1;
        self.stats.appended += 1;
        if (self.buf.items.len >= self.opts.sync_bytes) {
            try self.sync();
        } else {
            try self.tick();
        }
        return seq;
    }

    /// Append and fsync before returning.
    pub fn appendDurable(self: *Journal, kind: Kind, bytes: []const u8) Error!u64 {
        const seq = try self.appendKind(kind, bytes);
        try self.sync();
        return seq;
    }

    /// Sync if the group-commit interval has elapsed. Call from a timer.
    pub fn tick(self: *Journal) Error!void {
        if (self.buf.items.len == 0) return;
        if (nowMs(self.io) - self.last_sync_ms >= self.opts.sync_interval_ms) try self.sync();
    }

    pub fn pending(self: *const Journal) usize {
        return self.buf.items.len;
    }

    /// Flush buffered records with one write and one fsync; rotate if big.
    pub fn sync(self: *Journal) Error!void {
        self.last_sync_ms = nowMs(self.io);
        if (self.buf.items.len == 0) return;
        const f = self.file.?;
        f.writePositionalAll(self.io, self.buf.items, self.file_off) catch |e| {
            // Drop the partial write so the next sync starts on a clean frame.
            f.setLength(self.io, self.file_off) catch {};
            return e;
        };
        try f.sync(self.io);
        self.file_off += self.buf.items.len;
        self.buf.clearRetainingCapacity();
        self.stats.syncs += 1;
        if (self.file_off >= self.opts.segment_max) {
            try self.startSegment(self.gen + 1);
            self.stats.segments += 1;
        }
    }

    /// Call `ctx.onRecord(Record)` for each durable record with seq >= from,
    /// in order. Buffered records are synced first.
    pub fn replay(self: *Journal, from: u64, ctx: anytype) Error!void {
        try self.sync();
        const gens = try self.listGens(self.gpa);
        defer self.gpa.free(gens);
        for (gens) |g| {
            const data = try self.readSegment(g);
            defer self.gpa.free(data);
            var off: usize = 0;
            while (decodeAt(data, off, self.opts.record_max)) |d| : (off = d.next) {
                if (d.rec.kind == .compact_base or d.rec.seq < from) continue;
                const r = ctx.onRecord(d.rec);
                if (@typeInfo(@TypeOf(r)) == .error_union) try r;
            }
        }
    }

    /// Rewrite the journal as: retained events (seq >= keep_events_from) +
    /// `snapshot` records, then continue in a fresh segment. Old segments are
    /// deleted once the compacted one is durable.
    pub fn compact(self: *Journal, keep_events_from: u64, snapshot: []const Record) Error!void {
        try self.sync();
        const old_gens = try self.listGens(self.gpa);
        defer self.gpa.free(old_gens);
        const cgen = self.gen + 1;

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        var floor: [8]u8 = undefined;
        std.mem.writeInt(u64, &floor, cgen, .little);
        try appendFrame(self.gpa, &out, .compact_base, 0, &floor);
        for (old_gens) |g| {
            const data = try self.readSegment(g);
            defer self.gpa.free(data);
            var off: usize = 0;
            while (decodeAt(data, off, self.opts.record_max)) |d| : (off = d.next) {
                if (d.rec.kind == .event and d.rec.seq >= keep_events_from)
                    try appendFrame(self.gpa, &out, .event, d.rec.seq, d.rec.bytes);
            }
        }
        for (snapshot) |r| {
            try appendFrame(self.gpa, &out, r.kind, self.next_seq, r.bytes);
            self.next_seq += 1;
        }
        var nb: [32]u8 = undefined;
        try fsutil.atomicWrite(self.io, self.dir, segName(&nb, cgen), out.items);
        try self.startSegment(cgen + 1);
        for (old_gens) |g| self.deleteGen(g);
        fsutil.fsyncDir(self.dir);
        self.stats.segments = 2;
    }
};

fn appendFrame(gpa: std.mem.Allocator, out: *std.ArrayList(u8), kind: Kind, seq: u64, bytes: []const u8) !void {
    var h: [header_len]u8 = undefined;
    encodeHeader(&h, kind, seq, bytes);
    try out.appendSlice(gpa, &h);
    try out.appendSlice(gpa, bytes);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

pub const TestDir = struct {
    buf: [64]u8 = undefined,
    path: []const u8 = "",

    pub fn make(self: *TestDir, tag: []const u8) ![]const u8 {
        const io = testing.io;
        const ns = Io.Clock.real.now(io).toNanoseconds();
        self.path = try std.fmt.bufPrint(&self.buf, "/tmp/pelican-c4-{s}-{x}", .{ tag, @as(u64, @truncate(@as(u96, @bitCast(ns)))) });
        try Dir.cwd().createDirPath(io, self.path);
        return self.path;
    }

    pub fn remove(self: *TestDir) void {
        Dir.cwd().deleteTree(testing.io, self.path) catch {};
    }
};

const Collect = struct {
    seqs: std.ArrayList(u64) = .empty,
    last: [32]u8 = undefined,
    last_len: usize = 0,
    fn onRecord(self: *Collect, r: Record) !void {
        try self.seqs.append(testing.allocator, r.seq);
        self.last_len = @min(r.bytes.len, 32);
        @memcpy(self.last[0..self.last_len], r.bytes[0..self.last_len]);
    }
};

test "frame roundtrip and crc reject" {
    var buf: [64]u8 = undefined;
    encodeHeader(buf[0..header_len], .meta, 7, "hello");
    @memcpy(buf[header_len..][0..5], "hello");
    const d = decodeAt(buf[0 .. header_len + 5], 0, 1024).?;
    try testing.expectEqual(@as(u64, 7), d.rec.seq);
    try testing.expectEqual(Kind.meta, d.rec.kind);
    try testing.expectEqualStrings("hello", d.rec.bytes);
    buf[header_len] ^= 1;
    try testing.expect(decodeAt(buf[0 .. header_len + 5], 0, 1024) == null);
    try testing.expect(decodeAt(buf[0..10], 0, 1024) == null);
}

test "append, reopen, replay; torn tail repaired" {
    var td: TestDir = .{};
    const dd = try td.make("jr");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        try testing.expectEqual(@as(u64, 1), try j.append("a"));
        try testing.expectEqual(@as(u64, 2), try j.append("b"));
        _ = try j.appendDurable(.meta, "c");
    }
    // Simulate a crash mid-write: append half a frame.
    {
        var jd = try Dir.cwd().openDir(testing.io, dd, .{});
        defer jd.close(testing.io);
        const f = try jd.openFile(testing.io, "journal/seg-0000000000000001.log", .{ .mode = .read_write });
        defer f.close(testing.io);
        const n = try f.length(testing.io);
        try f.writePositionalAll(testing.io, "\x40\x00\x00\x00garbage", n);
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(u64, 11), j.stats.repaired_bytes);
    try testing.expectEqual(@as(u64, 4), j.next_seq);
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(2, &c);
    try testing.expectEqualSlices(u64, &.{ 2, 3 }, c.seqs.items);
    try testing.expectEqual(@as(u64, 4), try j.append("d"));
}

test "group commit batches fsyncs; rotation; compaction" {
    var td: TestDir = .{};
    const dd = try td.make("jc");
    defer td.remove();
    var j = try Journal.open(testing.allocator, testing.io, dd, .{ .sync_interval_ms = 60_000, .sync_bytes = 4096, .segment_max = 2048 });
    defer j.close();
    var payload: [100]u8 = @splat('x');
    for (0..100) |_| _ = try j.append(&payload);
    // 100 * 117 B with a 4 KiB group: ~3 syncs, not 100.
    try testing.expect(j.stats.syncs <= 4);
    try j.sync();
    try testing.expect(j.stats.segments > 1);
    try j.compact(95, &.{.{ .seq = 0, .kind = .meta, .bytes = "snap" }});
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    try testing.expectEqualSlices(u64, &.{ 95, 96, 97, 98, 99, 100, 101 }, c.seqs.items);
    try testing.expectEqualStrings("snap", c.last[0..c.last_len]);
    _ = try j.append("after");
    j.close();
    j = try Journal.open(testing.allocator, testing.io, dd, .{});
    try testing.expectEqual(@as(u64, 103), j.next_seq);
}

test "interrupted compaction: stale segments dropped on open" {
    var td: TestDir = .{};
    const dd = try td.make("jx");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        _ = try j.appendDurable(.event, "old");
        // Write a compacted gen 2 by hand but "crash" before deleting gen 1.
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var floor: [8]u8 = undefined;
        std.mem.writeInt(u64, &floor, 2, .little);
        try appendFrame(testing.allocator, &out, .compact_base, 0, &floor);
        try appendFrame(testing.allocator, &out, .meta, 5, "snap");
        try fsutil.atomicWrite(testing.io, j.dir, "seg-0000000000000002.log", out.items);
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(u32, 1), j.stats.stale_segments);
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    try testing.expectEqualSlices(u64, &.{5}, c.seqs.items);
}
