//! Append-only journal under `<data_dir>/journal/`.
//!
//! Exclusive: open takes a non-blocking flock on `<data_dir>/store.lock`
//! before reading or changing anything and holds it until close. A second
//! opener gets `error.Locked` (detail in `Options.diag`).
//!
//! Segments: `seg-<gen:016x>.log`. `MANIFEST` (tmp+fsync+rename+dir fsync)
//! names the active segments in order plus the next-seq high-water mark; a
//! segment file not listed there is superseded garbage and is deleted on
//! open. Each record is framed as
//!     u32 len | u32 crc32 | u8 kind | u64 seq | payload
//! (little endian; len = 9 + payload.len; crc over len ‖ kind ‖ seq ‖ payload).
//!
//! Group commit: `append` buffers in RAM; one write + one fsync covers every
//! record buffered since the last sync. A sync happens when the buffer
//! reaches `sync_bytes`, when `sync_interval_ms` has passed since the last
//! sync (checked on append and by `tick`), or on an explicit `sync`.
//!
//! Recovery: a bad frame in a non-final segment, or one followed by any
//! valid frame, is `error.Corrupt` (segment + offset in the diag). Only a
//! verified incomplete tail at the end of the newest segment (no valid frame
//! after it, within one write batch) is truncated.
//!
//! Compaction streams retained events + caller snapshot records into new
//! segments of at most `segment_max` bytes, fsyncs and re-verifies every one,
//! and only then publishes them through MANIFEST; old segments are deleted
//! after that. Segments are read with a bounded buffer, never whole.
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
    _,
};

pub const Record = struct {
    seq: u64,
    bytes: []const u8,
    kind: Kind = .event,
};

pub const header_len = 17;
pub const manifest_name = "MANIFEST";

pub const Options = struct {
    /// Max time a buffered record waits for fsync (checked on append/tick).
    sync_interval_ms: u32 = 5,
    /// Buffered bytes that force a sync.
    sync_bytes: u32 = 64 * 1024,
    /// A segment is rotated before a write would take it past this size.
    segment_max: u32 = 8 * 1024 * 1024,
    /// Max payload of one record.
    record_max: u32 = 1024 * 1024,
    /// Filled with a human-readable reason on Corrupt / Locked.
    diag: ?*fsutil.Diag = null,
};

pub const Stats = struct {
    appended: u64 = 0,
    syncs: u64 = 0,
    /// Active segments.
    segments: u32 = 0,
    /// Bytes cut from a torn tail on open.
    repaired_bytes: u64 = 0,
    /// Superseded segment files deleted on open.
    stale_segments: u32 = 0,
    /// Active segments right after the last compaction (or open).
    compacted_segments: u32 = 0,
};

pub const Error = error{ Corrupt, RecordTooLarge, OutOfMemory, Locked } || anyerror;

pub fn encodeHeader(out: *[header_len]u8, kind: Kind, seq: u64, payload: []const u8) void {
    std.mem.writeInt(u32, out[0..4], @intCast(9 + payload.len), .little);
    out[8] = @intFromEnum(kind);
    std.mem.writeInt(u64, out[9..17], seq, .little);
    var crc = std.hash.Crc32.init();
    crc.update(out[0..4]);
    crc.update(out[8..17]);
    crc.update(payload);
    std.mem.writeInt(u32, out[4..8], crc.final(), .little);
}

fn frameOk(buf: []const u8, off: usize, len: u32) bool {
    const want = std.mem.readInt(u32, buf[off + 4 ..][0..4], .little);
    var crc = std.hash.Crc32.init();
    crc.update(buf[off..][0..4]);
    crc.update(buf[off + 8 .. off + 8 + len]);
    return crc.final() == want;
}

/// Parse one frame at `buf[off..]`. null = torn/corrupt (or end).
pub fn decodeAt(buf: []const u8, off: usize, record_max: u32) ?struct { rec: Record, next: usize } {
    if (buf.len - off < header_len) return null;
    const len = std.mem.readInt(u32, buf[off..][0..4], .little);
    if (len < 9 or len - 9 > record_max) return null;
    if (buf.len - off - 8 < len) return null;
    if (!frameOk(buf, off, len)) return null;
    const body = buf[off + 8 .. off + 8 + len];
    return .{
        .rec = .{ .kind = @enumFromInt(body[0]), .seq = std.mem.readInt(u64, body[1..9], .little), .bytes = body[9..] },
        .next = off + 8 + len,
    };
}

/// Streams the frames of one segment through a bounded buffer
/// (max(64 KiB, one record)).
const SegReader = struct {
    io: Io,
    gpa: std.mem.Allocator,
    file: Io.File,
    buf: []u8 = &.{},
    start: usize = 0,
    end: usize = 0,
    file_pos: u64 = 0,
    /// File offset of buf[start] (the next frame).
    off: u64 = 0,
    eof: bool = false,

    const Next = union(enum) { rec: Record, end, bad };

    fn deinit(self: *SegReader) void {
        self.gpa.free(self.buf);
    }

    fn fill(self: *SegReader, n: usize) !bool {
        if (self.end - self.start >= n) return true;
        if (self.start > 0) {
            std.mem.copyForwards(u8, self.buf[0 .. self.end - self.start], self.buf[self.start..self.end]);
            self.end -= self.start;
            self.start = 0;
        }
        if (self.buf.len < n) {
            const nl = @max(n, 64 * 1024);
            self.buf = try self.gpa.realloc(self.buf, nl);
        }
        while (self.end < n and !self.eof) {
            const want = self.buf.len - self.end;
            const got = try self.file.readPositionalAll(self.io, self.buf[self.end..], self.file_pos);
            self.end += got;
            self.file_pos += got;
            if (got < want) self.eof = true;
        }
        return self.end - self.start >= n;
    }

    fn next(self: *SegReader, record_max: u32) !Next {
        if (!try self.fill(header_len)) return if (self.end == self.start) .end else .bad;
        const len = std.mem.readInt(u32, self.buf[self.start..][0..4], .little);
        if (len < 9 or len - 9 > record_max) return .bad;
        if (!try self.fill(8 + @as(usize, len))) return .bad;
        if (!frameOk(self.buf, self.start, len)) return .bad;
        const body = self.buf[self.start + 8 .. self.start + 8 + len];
        self.start += 8 + len;
        self.off += 8 + len;
        return .{ .rec = .{ .kind = @enumFromInt(body[0]), .seq = std.mem.readInt(u64, body[1..9], .little), .bytes = body[9..] } };
    }
};

fn segName(buf: *[32]u8, gen: u64) []const u8 {
    return std.fmt.bufPrint(buf, "seg-{x:0>16}.log", .{gen}) catch unreachable;
}

pub const Journal = struct {
    io: Io,
    gpa: std.mem.Allocator,
    dir: Dir,
    lock: fsutil.Lock,
    opts: Options,
    /// Test-only failure points.
    faults: fsutil.Faults = .{},
    file: ?Io.File = null,
    gen: u64 = 0,
    /// Active segments, in replay order (last = `gen`, being appended).
    gens: std.ArrayList(u64) = .empty,
    /// Durable length of the active segment.
    file_off: u64 = 0,
    buf: std.ArrayList(u8) = .empty,
    last_sync_ms: i64 = 0,
    next_seq: u64 = 1,
    stats: Stats = .{},

    /// Lock, then open or create `<data_dir>/journal`, verify it, find the
    /// next seq.
    pub fn open(gpa: std.mem.Allocator, io: Io, data_dir: []const u8, opts: Options) Error!Journal {
        var root = try Dir.cwd().createDirPathOpen(io, data_dir, .{ .open_options = .{ .iterate = true } });
        defer root.close(io);
        var lock = try fsutil.Lock.acquire(root, opts.diag);
        errdefer lock.release();
        try root.createDirPath(io, "journal");
        try fsutil.fsyncDir(root);
        const dir = try root.openDir(io, "journal", .{ .iterate = true, .follow_symlinks = false });
        var j: Journal = .{ .io = io, .gpa = gpa, .dir = dir, .lock = lock, .opts = opts };
        errdefer {
            if (j.file) |f| f.close(io);
            j.gens.deinit(gpa);
            j.dir.close(io);
        }
        _ = try fsutil.cleanTmp(io, dir);

        const on_disk = try j.listGens();
        defer gpa.free(on_disk);
        const have_manifest = try j.loadManifest();
        if (!have_manifest) {
            for (on_disk) |g| {
                var nb: [32]u8 = undefined;
                const st = try dir.statFile(io, segName(&nb, g), .{ .follow_symlinks = false });
                if (st.size > 0) return j.corrupt(g, 0, "segment present but MANIFEST missing");
            }
            for (on_disk) |g| try j.deleteGen(g);
            var nb: [32]u8 = undefined;
            const f = try dir.createFile(io, segName(&nb, 1), .{ .truncate = true, .read = true });
            j.file = f;
            j.gen = 1;
            try fsutil.fsyncDir(dir);
            try j.gens.append(gpa, 1);
            try j.writeManifest(j.gens.items, j.next_seq);
        } else {
            for (on_disk) |g| {
                if (std.mem.indexOfScalar(u64, j.gens.items, g) == null) {
                    try j.deleteGen(g);
                    j.stats.stale_segments += 1;
                }
            }
            if (j.stats.stale_segments > 0) try fsutil.fsyncDir(dir);
            for (j.gens.items, 0..) |g, i| try j.scanSegment(g, i == j.gens.items.len - 1);
            j.gen = j.gens.items[j.gens.items.len - 1];
            var nb: [32]u8 = undefined;
            const f = try dir.openFile(io, segName(&nb, j.gen), .{ .mode = .read_write });
            j.file = f;
            j.file_off = try f.length(io);
        }
        j.stats.segments = @intCast(j.gens.items.len);
        j.stats.compacted_segments = j.stats.segments;
        j.last_sync_ms = nowMs(io);
        return j;
    }

    pub fn close(self: *Journal) void {
        self.sync() catch {};
        if (self.file) |f| f.close(self.io);
        self.dir.close(self.io);
        self.buf.deinit(self.gpa);
        self.gens.deinit(self.gpa);
        self.lock.release();
        self.* = undefined;
    }

    fn nowMs(io: Io) i64 {
        return Io.Clock.awake.now(io).toMilliseconds();
    }

    fn corrupt(self: *Journal, gen: u64, off: u64, why: []const u8) error{Corrupt} {
        fsutil.diagSet(self.opts.diag, "journal corrupt: seg-{x:0>16}.log offset {d}: {s}", .{ gen, off, why });
        return error.Corrupt;
    }

    fn listGens(self: *Journal) Error![]u64 {
        var out: std.ArrayList(u64) = .empty;
        errdefer out.deinit(self.gpa);
        var it = self.dir.iterate();
        while (try it.next(self.io)) |e| {
            if (e.kind != .file) continue;
            if (!std.mem.startsWith(u8, e.name, "seg-") or !std.mem.endsWith(u8, e.name, ".log")) continue;
            const g = std.fmt.parseInt(u64, e.name[4 .. e.name.len - 4], 16) catch continue;
            try out.append(self.gpa, g);
        }
        std.mem.sort(u64, out.items, {}, std.sort.asc(u64));
        return out.toOwnedSlice(self.gpa);
    }

    fn deleteGen(self: *Journal, gen: u64) !void {
        var nb: [32]u8 = undefined;
        self.dir.deleteFile(self.io, segName(&nb, gen)) catch |e| switch (e) {
            error.FileNotFound => {},
            else => return e,
        };
    }

    // ------------------------------------------------------------ manifest

    fn writeManifest(self: *Journal, gens: []const u64, next: u64) !void {
        try self.faults.hit(.manifest_write);
        var aw: Io.Writer.Allocating = .init(self.gpa);
        defer aw.deinit();
        const w = &aw.writer;
        try w.print("pelican-journal 1\nnext {d}\n", .{next});
        for (gens) |g| try w.print("seg {x}\n", .{g});
        try w.print("crc {x}\n", .{std.hash.Crc32.hash(aw.written())});
        try fsutil.atomicWrite(self.io, self.dir, manifest_name, aw.written());
    }

    /// Fills `gens` and raises `next_seq`. false = no MANIFEST.
    fn loadManifest(self: *Journal) !bool {
        const text = self.dir.readFileAlloc(self.io, manifest_name, self.gpa, .limited(16 * 1024 * 1024)) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        defer self.gpa.free(text);
        const bad = "MANIFEST unreadable";
        const at = std.mem.lastIndexOf(u8, text[0 .. text.len -| 1], "\ncrc ") orelse return self.corrupt(0, 0, bad);
        const body = text[0 .. at + 1];
        const crc_s = std.mem.trim(u8, text[at + 5 ..], "\n");
        const crc = std.fmt.parseInt(u32, crc_s, 16) catch return self.corrupt(0, 0, bad);
        if (crc != std.hash.Crc32.hash(body)) return self.corrupt(0, 0, "MANIFEST checksum mismatch");
        var lines = std.mem.splitScalar(u8, body, '\n');
        if (!std.mem.eql(u8, lines.next() orelse "", "pelican-journal 1")) return self.corrupt(0, 0, bad);
        while (lines.next()) |l| {
            if (l.len == 0) continue;
            if (std.mem.startsWith(u8, l, "next ")) {
                const n = std.fmt.parseInt(u64, l[5..], 10) catch return self.corrupt(0, 0, bad);
                self.next_seq = @max(self.next_seq, n);
            } else if (std.mem.startsWith(u8, l, "seg ")) {
                const g = std.fmt.parseInt(u64, l[4..], 16) catch return self.corrupt(0, 0, bad);
                try self.gens.append(self.gpa, g);
            } else return self.corrupt(0, 0, bad);
        }
        if (self.gens.items.len == 0) return self.corrupt(0, 0, "MANIFEST lists no segment");
        return true;
    }

    // ------------------------------------------------------------ recovery

    fn openReader(self: *Journal, gen: u64) !SegReader {
        var nb: [32]u8 = undefined;
        const f = self.dir.openFile(self.io, segName(&nb, gen), .{}) catch |e| switch (e) {
            error.FileNotFound => return self.corrupt(gen, 0, "segment listed in MANIFEST is missing"),
            else => return e,
        };
        return .{ .io = self.io, .gpa = self.gpa, .file = f };
    }

    /// Validate a segment and track the max seq. Only the newest segment may
    /// end in a torn frame, which is cut off.
    fn scanSegment(self: *Journal, gen: u64, is_last: bool) Error!void {
        var r = try self.openReader(gen);
        defer {
            r.file.close(self.io);
            r.deinit();
        }
        while (true) switch (try r.next(self.opts.record_max)) {
            .rec => |rec| {
                if (rec.seq >= self.next_seq) self.next_seq = rec.seq + 1;
            },
            .end => return,
            .bad => break,
        };
        const off = r.off;
        if (!is_last) return self.corrupt(gen, off, "bad frame in a non-final segment");
        const len = try r.file.length(self.io);
        if (!try self.isTornTail(r.file, off, len)) return self.corrupt(gen, off, "bad frame followed by valid data");
        var nb: [32]u8 = undefined;
        const f = try self.dir.openFile(self.io, segName(&nb, gen), .{ .mode = .read_write });
        defer f.close(self.io);
        try f.setLength(self.io, off);
        try f.sync(self.io);
        self.stats.repaired_bytes += len - off;
    }

    /// True if `[off, len)` can only be the remains of one interrupted write
    /// batch: short enough, and no valid frame starts anywhere inside it.
    fn isTornTail(self: *Journal, f: Io.File, off: u64, len: u64) !bool {
        const max_tail: u64 = @as(u64, @max(self.opts.sync_bytes, 64 * 1024)) + self.opts.record_max + header_len;
        const n = len - off;
        if (n > max_tail) return false;
        const tail = try self.gpa.alloc(u8, @intCast(n));
        defer self.gpa.free(tail);
        if (try f.readPositionalAll(self.io, tail, off) != n) return false;
        var i: usize = 1;
        while (i < tail.len) : (i += 1) {
            if (decodeAt(tail, i, self.opts.record_max) != null) return false;
        }
        return true;
    }

    // ------------------------------------------------------------ writing

    /// Open the next segment and publish it in MANIFEST; the current handle
    /// stays in use until both succeeded.
    fn rotate(self: *Journal) Error!void {
        const ng = self.gen + 1;
        try self.faults.hit(.rotate_open);
        try self.gens.ensureUnusedCapacity(self.gpa, 1);
        var nb: [32]u8 = undefined;
        const f = try self.dir.createFile(self.io, segName(&nb, ng), .{ .truncate = true, .read = true });
        var ok = false;
        defer if (!ok) {
            f.close(self.io);
            self.deleteGen(ng) catch {};
        };
        try fsutil.fsyncDir(self.dir);
        self.gens.appendAssumeCapacity(ng);
        self.writeManifest(self.gens.items, self.next_seq) catch |e| {
            _ = self.gens.pop();
            return e;
        };
        ok = true;
        if (self.file) |old| old.close(self.io);
        self.file = f;
        self.gen = ng;
        self.file_off = 0;
        self.stats.segments = @intCast(self.gens.items.len);
    }

    fn frame(self: *Journal, kind: Kind, seq: u64, bytes: []const u8) Error!void {
        if (bytes.len > self.opts.record_max) return error.RecordTooLarge;
        // Reserve the whole frame first: a failed allocation never leaves
        // half a frame in the buffer.
        try self.buf.ensureUnusedCapacity(self.gpa, header_len + bytes.len);
        var h: [header_len]u8 = undefined;
        encodeHeader(&h, kind, seq, bytes);
        self.buf.appendSliceAssumeCapacity(&h);
        self.buf.appendSliceAssumeCapacity(bytes);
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

    /// Flush buffered records with one write and one fsync. Rotates first if
    /// the write would take a non-empty segment past `segment_max`. On
    /// failure the records stay buffered and the segment is cut back to its
    /// last durable length.
    pub fn sync(self: *Journal) Error!void {
        self.last_sync_ms = nowMs(self.io);
        if (self.buf.items.len == 0) return;
        if (self.file_off > 0 and self.file_off + self.buf.items.len > self.opts.segment_max) try self.rotate();
        const f = self.file.?;
        f.writePositionalAll(self.io, self.buf.items, self.file_off) catch |e| {
            f.setLength(self.io, self.file_off) catch {};
            return e;
        };
        f.sync(self.io) catch |e| {
            f.setLength(self.io, self.file_off) catch {};
            return e;
        };
        self.file_off += self.buf.items.len;
        self.buf.clearRetainingCapacity();
        self.stats.syncs += 1;
    }

    /// Call `ctx.onRecord(Record)` for each durable record with seq >= from,
    /// in order. Buffered records are synced first.
    pub fn replay(self: *Journal, from: u64, ctx: anytype) Error!void {
        try self.sync();
        for (self.gens.items) |g| {
            var r = try self.openReader(g);
            defer {
                r.file.close(self.io);
                r.deinit();
            }
            while (true) switch (try r.next(self.opts.record_max)) {
                .rec => |rec| {
                    if (rec.seq < from) continue;
                    const res = ctx.onRecord(rec);
                    if (@typeInfo(@TypeOf(res)) == .error_union) try res;
                },
                .end => break,
                .bad => return self.corrupt(g, r.off, "bad frame during replay"),
            };
        }
    }

    /// Rewrite the journal as: retained events (seq >= keep_events_from) +
    /// the records `src.next()` yields (`fn next(self) !?Record`, each gets a
    /// fresh seq), then continue in a fresh segment. Nothing old is retired
    /// until every new segment is durable and re-verified and MANIFEST names
    /// them. On error the journal is unchanged.
    pub fn compact(self: *Journal, keep_events_from: u64, src: anytype) Error!void {
        try self.sync();
        var w: SegWriter = .{ .j = self, .next_gen = self.gen + 1 };
        defer w.deinit();
        errdefer w.discard();

        for (self.gens.items) |g| {
            var r = try self.openReader(g);
            defer {
                r.file.close(self.io);
                r.deinit();
            }
            while (true) switch (try r.next(self.opts.record_max)) {
                .rec => |rec| if (rec.kind == .event and rec.seq >= keep_events_from) try w.emit(.event, rec.seq, rec.bytes),
                .end => break,
                .bad => return self.corrupt(g, r.off, "bad frame during compaction"),
            };
        }
        while (try src.next()) |rec| {
            try w.emit(rec.kind, self.next_seq, rec.bytes);
            self.next_seq += 1;
        }
        try w.finish();
        if (self.faults.point == .compact_corrupt and w.gens.items.len > 0) {
            var nb: [32]u8 = undefined;
            const f = try self.dir.openFile(self.io, segName(&nb, w.gens.items[0]), .{ .mode = .read_write });
            defer f.close(self.io);
            try f.writePositionalAll(self.io, "\xff", header_len);
        }
        try fsutil.fsyncDir(self.dir);

        // Verify the complete replacement before retiring history.
        var n: u64 = 0;
        for (w.gens.items) |g| {
            var r = try self.openReader(g);
            defer {
                r.file.close(self.io);
                r.deinit();
            }
            while (true) switch (try r.next(self.opts.record_max)) {
                .rec => n += 1,
                .end => break,
                .bad => return self.corrupt(g, r.off, "compacted segment failed verification"),
            };
        }
        if (n != w.count) return self.corrupt(w.next_gen, 0, "compacted record count mismatch");

        // Fresh active segment, then the commit point.
        const ag = w.next_gen;
        try w.gens.ensureUnusedCapacity(self.gpa, 1);
        var nb: [32]u8 = undefined;
        const af = try self.dir.createFile(self.io, segName(&nb, ag), .{ .truncate = true, .read = true });
        w.gens.appendAssumeCapacity(ag);
        var committed = false;
        defer if (!committed) af.close(self.io);
        try fsutil.fsyncDir(self.dir);
        try self.writeManifest(w.gens.items, self.next_seq);
        committed = true;

        if (self.file) |old| old.close(self.io);
        self.file = af;
        self.gen = ag;
        self.file_off = 0;
        const old = self.gens;
        self.gens = w.gens;
        w.gens = .empty;
        var old_list = old;
        defer old_list.deinit(self.gpa);
        // Past the commit point: leftovers are ignored and deleted on open.
        for (old_list.items) |g| self.deleteGen(g) catch {};
        fsutil.fsyncDir(self.dir) catch {};
        self.stats.segments = @intCast(self.gens.items.len);
        self.stats.compacted_segments = self.stats.segments;
    }
};

/// Writes compacted frames into bounded segments through a 64 KiB buffer.
const SegWriter = struct {
    j: *Journal,
    next_gen: u64,
    gens: std.ArrayList(u64) = .empty,
    file: ?Io.File = null,
    off: u64 = 0,
    chunk: std.ArrayList(u8) = .empty,
    count: u64 = 0,

    fn deinit(self: *SegWriter) void {
        if (self.file) |f| f.close(self.j.io);
        self.file = null;
        self.chunk.deinit(self.j.gpa);
        self.gens.deinit(self.j.gpa);
    }

    /// Delete every segment written so far (error path).
    fn discard(self: *SegWriter) void {
        if (self.file) |f| f.close(self.j.io);
        self.file = null;
        for (self.gens.items) |g| self.j.deleteGen(g) catch {};
    }

    fn flushChunk(self: *SegWriter) !void {
        if (self.chunk.items.len == 0) return;
        try self.file.?.writePositionalAll(self.j.io, self.chunk.items, self.off);
        self.off += self.chunk.items.len;
        self.chunk.clearRetainingCapacity();
    }

    fn closeSeg(self: *SegWriter) !void {
        const f = self.file orelse return;
        try self.flushChunk();
        try f.sync(self.j.io);
        f.close(self.j.io);
        self.file = null;
    }

    fn emit(self: *SegWriter, kind: Kind, seq: u64, bytes: []const u8) !void {
        const j = self.j;
        const flen = header_len + bytes.len;
        const used = self.off + self.chunk.items.len;
        if (self.file == null or (used > 0 and used + flen > j.opts.segment_max)) {
            try self.closeSeg();
            try j.faults.hit(.compact_write);
            try self.gens.ensureUnusedCapacity(j.gpa, 2);
            var nb: [32]u8 = undefined;
            self.file = try j.dir.createFile(j.io, segName(&nb, self.next_gen), .{ .truncate = true });
            self.gens.appendAssumeCapacity(self.next_gen);
            self.next_gen += 1;
            self.off = 0;
        }
        try self.chunk.ensureUnusedCapacity(j.gpa, flen);
        var h: [header_len]u8 = undefined;
        encodeHeader(&h, kind, seq, bytes);
        self.chunk.appendSliceAssumeCapacity(&h);
        self.chunk.appendSliceAssumeCapacity(bytes);
        self.count += 1;
        if (self.chunk.items.len >= 64 * 1024) try self.flushChunk();
    }

    fn finish(self: *SegWriter) !void {
        try self.closeSeg();
    }
};

/// Snapshot source over a fixed slice (tests, small callers).
pub const SliceSource = struct {
    recs: []const Record,
    i: usize = 0,
    pub fn next(self: *SliceSource) !?Record {
        if (self.i == self.recs.len) return null;
        self.i += 1;
        return self.recs[self.i - 1];
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// Exclusive scratch dir `/tmp/pelican-c4-<tag>-<random>` (mkdir fails if
/// it exists, so a name is never shared or reused).
pub const TestDir = struct {
    buf: [80]u8 = undefined,
    path: []const u8 = "",

    pub fn make(self: *TestDir, tag: []const u8) ![]const u8 {
        const io = testing.io;
        var tries: u32 = 0;
        while (true) : (tries += 1) {
            var rnd: [8]u8 = undefined;
            io.random(&rnd);
            self.path = try std.fmt.bufPrint(&self.buf, "/tmp/pelican-c4-{s}-{x}", .{ tag, std.mem.readInt(u64, &rnd, .little) });
            Dir.cwd().createDir(io, self.path, .default_dir) catch |e| switch (e) {
                error.PathAlreadyExists => if (tries < 8) continue else return e,
                else => return e,
            };
            return self.path;
        }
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

fn appendFrame(gpa: std.mem.Allocator, out: *std.ArrayList(u8), kind: Kind, seq: u64, bytes: []const u8) !void {
    var h: [header_len]u8 = undefined;
    encodeHeader(&h, kind, seq, bytes);
    try out.appendSlice(gpa, &h);
    try out.appendSlice(gpa, bytes);
}

fn segPath(buf: []u8, dd: []const u8, gen: u64) []const u8 {
    return std.fmt.bufPrint(buf, "{s}/journal/seg-{x:0>16}.log", .{ dd, gen }) catch unreachable;
}

test "frame roundtrip; crc covers the length field" {
    var buf: [64]u8 = undefined;
    encodeHeader(buf[0..header_len], .meta, 7, "hello");
    @memcpy(buf[header_len..][0..5], "hello");
    const d = decodeAt(buf[0 .. header_len + 5], 0, 1024).?;
    try testing.expectEqual(@as(u64, 7), d.rec.seq);
    try testing.expectEqual(Kind.meta, d.rec.kind);
    try testing.expectEqualStrings("hello", d.rec.bytes);
    var crc = std.hash.Crc32.init();
    crc.update(buf[0..4]);
    crc.update(buf[8 .. header_len + 5]);
    try testing.expectEqual(crc.final(), std.mem.readInt(u32, buf[4..8], .little));
    // Shrinking len by one (frame still fits) must fail the crc.
    buf[0] -= 1;
    try testing.expect(decodeAt(buf[0 .. header_len + 5], 0, 1024) == null);
    buf[0] += 1;
    buf[header_len] ^= 1;
    try testing.expect(decodeAt(buf[0 .. header_len + 5], 0, 1024) == null);
    try testing.expect(decodeAt(buf[0..10], 0, 1024) == null);
}

test "second open of the same data dir fails with Locked" {
    var td: TestDir = .{};
    const dd = try td.make("lock");
    defer td.remove();
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    var diag: fsutil.Diag = .{};
    try testing.expectError(error.Locked, Journal.open(testing.allocator, testing.io, dd, .{ .diag = &diag }));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "locked") != null);
    j.close();
    var j2 = try Journal.open(testing.allocator, testing.io, dd, .{});
    j2.close();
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
        var pb: [128]u8 = undefined;
        const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{ .mode = .read_write });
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

test "interior corruption fails recovery with segment and offset" {
    var td: TestDir = .{};
    const dd = try td.make("jbad");
    defer td.remove();
    var pb: [128]u8 = undefined;
    // (a) bad frame followed by valid frames in the newest segment
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..3) |_| _ = try j.appendDurable(.event, "payload!");
    }
    {
        const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{ .mode = .read_write });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, "X", header_len + 2); // first frame's payload
    }
    var diag: fsutil.Diag = .{};
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{ .diag = &diag }));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "seg-0000000000000001.log offset 0") != null);
    // The file was not truncated.
    {
        const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{});
        defer f.close(testing.io);
        try testing.expectEqual(@as(u64, 3 * (header_len + 8)), try f.length(testing.io));
    }
}

test "a bad frame in a non-final segment fails recovery" {
    var td: TestDir = .{};
    const dd = try td.make("jbad2");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{ .segment_max = 64 });
        defer j.close();
        for (0..4) |_| _ = try j.appendDurable(.event, "0123456789abcdef0123456789");
        try testing.expect(j.gens.items.len >= 3);
    }
    var pb: [128]u8 = undefined;
    {
        // Cut the last byte of segment 1: a torn frame, but not in the newest
        // segment.
        const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{ .mode = .read_write });
        defer f.close(testing.io);
        try f.setLength(testing.io, (try f.length(testing.io)) - 1);
    }
    var diag: fsutil.Diag = .{};
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{ .segment_max = 64, .diag = &diag }));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "non-final") != null);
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
    var src: SliceSource = .{ .recs = &.{.{ .seq = 0, .kind = .meta, .bytes = "snap" }} };
    try j.compact(95, &src);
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

test "compaction of > 3 full segments streams into bounded segments and reopens" {
    var td: TestDir = .{};
    const dd = try td.make("jbig");
    defer td.remove();
    const opts: Options = .{ .segment_max = 4096, .sync_bytes = 1024 };
    var payload: [200]u8 = @splat('e');
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, opts);
        defer j.close();
        for (0..200) |_| _ = try j.append(&payload); // ~43 KiB = 10+ segments
        try j.sync();
        try testing.expect(j.gens.items.len > 3);
        var src: SliceSource = .{ .recs = &.{} };
        try j.compact(1, &src);
        try testing.expect(j.gens.items.len > 3);
    }
    var jp: [128]u8 = undefined;
    var it = try Dir.cwd().openDir(testing.io, try std.fmt.bufPrint(&jp, "{s}/journal", .{dd}), .{ .iterate = true });
    defer it.close(testing.io);
    var di = it.iterate();
    while (try di.next(testing.io)) |e| {
        if (!std.mem.startsWith(u8, e.name, "seg-")) continue;
        const st = try it.statFile(testing.io, e.name, .{});
        try testing.expect(st.size <= opts.segment_max);
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, opts);
    defer j.close();
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    try testing.expectEqual(@as(usize, 200), c.seqs.items.len);
}

test "failed or unverifiable compaction leaves history intact" {
    var td: TestDir = .{};
    const dd = try td.make("jcf");
    defer td.remove();
    const opts: Options = .{ .segment_max = 512 };
    var j = try Journal.open(testing.allocator, testing.io, dd, opts);
    defer j.close();
    for (0..20) |_| _ = try j.appendDurable(.event, "0123456789abcdef0123456789abcdef");
    const before = j.gens.items.len;
    for ([_]fsutil.Fault{ .compact_write, .compact_corrupt, .manifest_write }) |p| {
        j.faults.point = p;
        var src: SliceSource = .{ .recs = &.{} };
        if (j.compact(1, &src)) |_| return error.TestExpectedError else |_| {}
        j.faults.point = .none;
        try testing.expectEqual(before, j.gens.items.len);
        var c: Collect = .{};
        defer c.seqs.deinit(testing.allocator);
        try j.replay(0, &c);
        try testing.expectEqual(@as(usize, 20), c.seqs.items.len);
    }
    j.close();
    j = try Journal.open(testing.allocator, testing.io, dd, opts);
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    try testing.expectEqual(@as(usize, 20), c.seqs.items.len);
    try testing.expectEqual(@as(u32, 0), j.stats.stale_segments);
}

test "rotation open failure keeps the current segment; OOM leaves no partial frame" {
    var td: TestDir = .{};
    const dd = try td.make("jrot");
    defer td.remove();
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
    const opts: Options = .{ .segment_max = 100, .sync_interval_ms = 60_000 };
    {
        var j = try Journal.open(fa.allocator(), testing.io, dd, opts);
        defer j.close();
        _ = try j.appendDurable(.event, "first-record-0123456789012345678901234567890123456789");
        j.faults.point = .rotate_open;
        _ = try j.append("second-record-0123456789012345678901234567890123456789");
        try testing.expectError(error.InjectedFault, j.sync());
        try testing.expectEqual(@as(usize, 1), j.gens.items.len);
        j.faults.point = .none;
        try j.sync();
        try testing.expectEqual(@as(usize, 2), j.gens.items.len);

        // Next buffer growth fails: nothing of the frame may be buffered.
        const before = j.buf.items.len;
        const big: [4096]u8 = @splat('b');
        fa.fail_index = fa.alloc_index;
        fa.resize_fail_index = fa.resize_index;
        try testing.expectError(error.OutOfMemory, j.append(&big));
        try testing.expectEqual(before, j.buf.items.len);
        fa.fail_index = std.math.maxInt(usize);
        fa.resize_fail_index = std.math.maxInt(usize);
        _ = try j.appendDurable(.event, "third");
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, opts);
    defer j.close();
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, c.seqs.items);
}

test "superseded segments are ignored and deleted; empty compaction keeps next seq" {
    var td: TestDir = .{};
    const dd = try td.make("jx");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..5) |_| _ = try j.appendDurable(.event, "old");
        var src: SliceSource = .{ .recs = &.{} };
        try j.compact(j.next_seq, &src); // retains nothing
        // A leftover from an interrupted compaction: valid frames, unlisted.
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try appendFrame(testing.allocator, &out, .meta, 99, "stale");
        try fsutil.atomicWrite(testing.io, j.dir, "seg-00000000000000ff.log", out.items);
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(u32, 1), j.stats.stale_segments);
    try testing.expectEqual(@as(u64, 6), j.next_seq);
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    try testing.expectEqual(@as(usize, 0), c.seqs.items.len);
    try testing.expectError(error.FileNotFound, j.dir.statFile(testing.io, "seg-00000000000000ff.log", .{}));
}
