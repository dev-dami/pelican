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
//! Commit boundary: after every successful flush (write + fsync) the
//! durable length of the active segment is written to `COMMIT` and fsynced
//! before `sync` returns, so every acknowledged frame lies inside the
//! durable boundary. COMMIT holds two 32-byte slots
//! ("PJC2" | u64 counter | u64 gen | u64 offset | u32 crc), slot 0 at byte 0
//! and slot 1 at byte 4096 (separate blocks), counter n in slot n % 2,
//! written alternately; recovery uses the valid slot with the highest
//! counter, so a write torn by a crash leaves the previous (still durable)
//! boundary. That boundary is *certain* when the other slot holds the
//! adjacent counter (or was never written), *ambiguous* when only an older
//! slot survives a damaged newest one (see `MarkerState`). A new COMMIT is
//! written whole (both slots, counters 1 and 2, and the zeros between)
//! before MANIFEST exists, so later commits only overwrite allocated blocks
//! and a disk that fills up never fails a COMMIT write for want of a block;
//! older files get their blocks allocated (`fallocate`, keep size) on open
//! where space allows. A legacy single "PJC1" record is read as counter 0
//! in slot 0; the older layout (slot 1 at byte 32) is read while the file
//! is shorter than 4 KiB. The boundary is never ahead of the data: it is
//! written only after the data fsync.
//!
//! Recovery rule (b3), for the newest segment:
//! - certain boundary: everything past it was never acknowledged and is cut
//!   off whatever it holds (complete frames, a torn tail, garbage); never
//!   fatal, never accepted. Open writes nothing else.
//! - ambiguous boundary (or none): complete frames past it are kept (they
//!   were fsynced before the damaged slot was written), fsynced and sealed
//!   with fresh slots so the boundary is certain again; a bad tail fails
//!   closed (Corrupt): no crash leaves that state, only damage.
//! Always Corrupt (segment + offset in the diag): a bad frame in a
//! non-final segment or inside the boundary, a segment shorter than its
//! boundary, a boundary inside a frame, a COMMIT naming a segment newer than
//! MANIFEST. Every referenced segment is verified, and MANIFEST made durable
//! (a dir fsync, never a rewrite, so a full disk cannot stop an open),
//! before any unreferenced segment file is deleted.
//!
//! Out of space (write, segment fsync or COMMIT write): the journal is
//! `blocked`, never half-applied. A failed segment write or out-of-space
//! fsync is cut back (setLength + fsync) to the durable length and the batch
//! stays buffered; a failed COMMIT write leaves the slot owed
//! (`marker_owed`). The next `sync` or append retries, so freeing space
//! resumes writes without a restart. Any other fsync or COMMIT failure makes
//! the journal read-only until reopened.
//!
//! Seq floor: `<data_dir>/journal.seq` (outside `journal/`) holds a value
//! above every seq handed out, moved `seq_reserve` ahead at a time, and set
//! to the exact next seq on a clean close. Every open continues at
//! max(journal, floor), so seqs never go back: not after a crash, not after
//! the journal is moved aside. It has two slots (0 and 512), each a
//! CRC-checked text line; the floor is the larger valid one. A move
//! overwrites the older slot in place (fsync), so it needs no free space
//! once the file exists and a torn write leaves the newer slot standing; a
//! lower value (the exact floor at close) is written to both, older first.
//!
//! MANIFEST publication has three outcomes (`Commit`): committed;
//! not_committed (failed before the rename: the old MANIFEST stands, the new
//! files are rolled back); uncertain (renamed, then the dir fsync failed:
//! either MANIFEST may survive a crash). On uncertain both segment sets are
//! kept on disk and the journal turns read-only (`error.JournalFailed`,
//! reason in the diag); the next open verifies whichever MANIFEST is on
//! disk, makes it durable (dir fsync) and only then deletes unreferenced
//! segments. A failed flush blocks appends (`error.JournalFailed`) until a
//! `sync` succeeds, so the pending buffer cannot grow; a failed segment
//! fsync or a failed cut-back after a failed write makes the journal
//! read-only for good (reopen to recover).
//!
//! Records: a frame never exceeds `segment_max` (larger records fail with
//! `error.RecordTooLarge`), and a flush never takes a segment past it.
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
    /// Filled with a human-readable reason on Corrupt / Locked / JournalFailed.
    diag: ?*fsutil.Diag = null,
    /// Test-only failure points, active from open on.
    faults: fsutil.Faults = .{},
    /// Seqs reserved per write of the seq floor file.
    seq_reserve: u32 = 1024,
    /// The data dir's store lock, already taken by the caller (the daemon
    /// takes it when it checks the data dir's format). The journal owns it
    /// from `open` on, and releases it on close or a failed open.
    held_lock: ?fsutil.Lock = null,
    /// The data dir, already opened and checked by the caller (who keeps
    /// the fd). Set: the path is never opened again, so a dir put in its
    /// place meanwhile is not touched.
    dir_fd: ?std.posix.fd_t = null,
};

/// A new handle on the data dir: "." beneath `opts.dir_fd`, else the dir at
/// `data_dir`, created if missing.
pub fn openDataRoot(io: Io, data_dir: []const u8, opts: Options) !Dir {
    if (opts.dir_fd) |fd| return (Dir{ .handle = fd }).openDir(io, ".", .{ .iterate = true });
    return Dir.cwd().createDirPathOpen(io, data_dir, .{ .open_options = .{ .iterate = true } });
}

/// Outcome of publishing a MANIFEST (see the file comment).
pub const Commit = enum { committed, not_committed, uncertain };

/// ok: writable. blocked: the last flush failed before anything became
/// durable; appends fail until `sync` succeeds. failed: read-only until
/// reopened.
pub const Health = enum { ok, blocked, failed };

pub const commit_name = "COMMIT";
/// Seq floor, in the data dir (outside `journal/`): every seq ever handed
/// out is below it, so a journal recreated after the old one was moved
/// aside continues above the old seqs.
pub const seq_floor_name = "journal.seq";
/// Slot i of journal.seq starts at i * seq_slot_stride.
const seq_slot_stride = 512;
const seq_slot_len = 64;
const seq_file_len = seq_slot_stride + seq_slot_len;

/// The floor in a journal.seq image: the larger valid slot, or the single
/// line an older (one-slot) file holds; null if nothing is valid.
pub fn parseSeqFile(bytes: []const u8) ?[2]?u64 {
    if (bytes.len < seq_file_len) {
        const v = parseSeqFloor(bytes) orelse return null;
        return .{ v, null };
    }
    var out: [2]?u64 = .{ null, null };
    for (0..2) |i| {
        const slot = bytes[i * seq_slot_stride ..][0..seq_slot_len];
        out[i] = parseSeqFloor(slot);
    }
    if (out[0] == null and out[1] == null) return null;
    return out;
}

pub fn formatSeqFloor(buf: []u8, next: u64) []const u8 {
    var body: [48]u8 = undefined;
    const b = std.fmt.bufPrint(&body, "pelican-seq 1\nnext {d}\n", .{next}) catch unreachable;
    return std.fmt.bufPrint(buf, "{s}crc {x}\n", .{ b, std.hash.Crc32.hash(b) }) catch unreachable;
}

pub fn parseSeqFloor(text_in: []const u8) ?u64 {
    const text = std.mem.trimEnd(u8, text_in, " \n\x00");
    const at = std.mem.lastIndexOf(u8, text, "crc ") orelse return null;
    const body = text[0..at];
    const crc = std.fmt.parseInt(u32, std.mem.trim(u8, text[at + 4 ..], "\n"), 16) catch return null;
    if (crc != std.hash.Crc32.hash(body)) return null;
    const pre = "pelican-seq 1\nnext ";
    if (!std.mem.startsWith(u8, body, pre)) return null;
    return std.fmt.parseInt(u64, std.mem.trim(u8, body[pre.len..], "\n"), 10) catch null;
}
const marker_slot = 32;
/// Slot i starts at i * slot_stride: each slot in its own 4 KiB block, so a
/// torn or misdirected block write can damage at most one of them.
const slot_stride = 4096;
/// Bytes of COMMIT that `parseMarkerState` looks at.
pub const marker_file_max = slot_stride + marker_slot;
const legacy_marker_len = 24;

/// A durable commit boundary read from COMMIT.
pub const Boundary = struct { gen: u64, off: u64, ctr: u64 };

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

pub const Error = error{ Corrupt, RecordTooLarge, OutOfMemory, Locked, JournalFailed } || anyerror;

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

pub fn encodeMarker(out: *[marker_slot]u8, ctr: u64, gen: u64, off: u64) void {
    @memcpy(out[0..4], "PJC2");
    std.mem.writeInt(u64, out[4..12], ctr, .little);
    std.mem.writeInt(u64, out[12..20], gen, .little);
    std.mem.writeInt(u64, out[20..28], off, .little);
    std.mem.writeInt(u32, out[28..32], std.hash.Crc32.hash(out[0..28]), .little);
}

/// What a COMMIT file says. `boundary` is the newest valid slot (null if
/// none is valid). `certain` is true only when that slot is provably the
/// newest one ever written: the other slot holds the adjacent counter, or
/// (legacy single PJC1 record, counter 0) there is no other slot. A damaged,
/// lost or zeroed newest slot leaves an older one that is not certain; such
/// a boundary may still bound the committed region (a bad frame before it is
/// Corrupt), but it never authorizes cutting a tail.
///
/// `first`: counter 1 alone, the other slot all-zero. Only a v0.1.0-alpha.1
/// COMMIT looks like that (it allocated slot 1 alone; a newer COMMIT is
/// created with both slots written, so none of its slots is ever all-zero),
/// and it cannot tell "slot 0 never written" from "counter 2 written there,
/// then lost". Zeros never authorize cutting complete frames: they are kept
/// (fsynced before any COMMIT named them), only a torn tail after the last
/// complete frame is cut, and the slots are resealed.
pub const MarkerState = struct { boundary: ?Boundary = null, certain: bool = false, first: bool = false };

/// Bytes of slot `i` in a COMMIT file's contents `b` (up to
/// `marker_file_max`); shorter than a slot when the file ends inside it.
/// Slot 1 sits in its own 4 KiB block; a file that ends before that block is
/// the older layout, whose slot 1 followed slot 0 at byte 32.
fn slotRegion(b: []const u8, i: usize) []const u8 {
    const at: usize = if (i == 0) 0 else if (b.len > slot_stride) slot_stride else marker_slot;
    if (b.len <= at) return &.{};
    return b[at..@min(b.len, at + marker_slot)];
}

fn slotValue(s: []const u8, i: usize) ?Boundary {
    if (s.len == marker_slot and std.mem.eql(u8, s[0..4], "PJC2") and
        std.hash.Crc32.hash(s[0..28]) == std.mem.readInt(u32, s[28..32], .little))
    {
        const c: Boundary = .{
            .ctr = std.mem.readInt(u64, s[4..12], .little),
            .gen = std.mem.readInt(u64, s[12..20], .little),
            .off = std.mem.readInt(u64, s[20..28], .little),
        };
        // Counter n always lives in slot n % 2.
        return if (c.ctr % 2 == i) c else null;
    }
    // Legacy single record (slot 0 only): counter 0.
    if (i == 0 and s.len >= legacy_marker_len and std.mem.eql(u8, s[0..4], "PJC1") and
        std.hash.Crc32.hash(s[0..20]) == std.mem.readInt(u32, s[20..24], .little))
    {
        return .{ .ctr = 0, .gen = std.mem.readInt(u64, s[4..12], .little), .off = std.mem.readInt(u64, s[12..20], .little) };
    }
    return null;
}

/// Parse a COMMIT file's bytes (see `MarkerState`).
pub fn parseMarkerState(b: []const u8) MarkerState {
    const r = [2][]const u8{ slotRegion(b, 0), slotRegion(b, 1) };
    const v = [2]?Boundary{ slotValue(r[0], 0), slotValue(r[1], 1) };
    if (v[0] != null and v[1] != null) {
        const a = v[0].?;
        const c = v[1].?;
        const hi = if (a.ctr > c.ctr) a else c;
        const lo = if (a.ctr > c.ctr) c else a;
        return .{ .boundary = hi, .certain = hi.ctr - lo.ctr == 1 };
    }
    for (0..2) |i| if (v[i]) |c| {
        const other = r[1 - i];
        const pristine = std.mem.allEqual(u8, other, 0);
        return .{ .boundary = c, .certain = c.ctr == 0 and pristine, .first = c.ctr == 1 and pristine };
    };
    return .{};
}

/// Newest valid slot of a COMMIT file's bytes (see `MarkerState`).
pub fn parseMarker(b: []const u8) ?Boundary {
    return parseMarkerState(b).boundary;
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
    faults: fsutil.Faults = .{},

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
            try self.faults.hit(.journal_read);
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
    health: Health = .ok,
    /// `COMMIT` marker file.
    marker: ?Io.File = null,
    /// Counter of the newest COMMIT slot written or read.
    marker_ctr: u64 = 0,
    /// Error behind the last not_committed / uncertain publication.
    last_err: anyerror = error.Unexpected,
    /// COMMIT slot writes still owed before the next batch (a failed marker
    /// write, or an open that found the newest slot damaged).
    marker_owed: u8 = 0,
    /// A failed flush could not be cut back (out of space): the cut is
    /// retried before the next write.
    cut_owed: bool = false,
    /// Highest seq whose frame is fsynced in a segment.
    flushed_seq: u64 = 0,
    /// Highest seq that is acknowledged: fsynced and inside an fsynced
    /// COMMIT boundary. A record with seq <= durable_seq survives a crash.
    durable_seq: u64 = 0,
    /// Seq of the last record in `buf`.
    buf_last_seq: u64 = 0,
    /// The data dir (holds the seq floor file, outside `journal/`).
    root: Dir,
    /// Every seq handed out is below this (persisted in `seq_floor_name`).
    seq_reserved: u64 = 0,
    /// What each journal.seq slot holds (null: invalid or absent); `seq_two`
    /// false until the file has the two-slot layout.
    seq_slots: [2]?u64 = .{ null, null },
    seq_two: bool = false,

    /// Lock, then open or create `<data_dir>/journal`, verify it, find the
    /// next seq.
    pub fn open(gpa: std.mem.Allocator, io: Io, data_dir: []const u8, opts: Options) Error!Journal {
        var held = opts.held_lock;
        errdefer if (held) |*l| l.release();
        var root = try openDataRoot(io, data_dir, opts);
        errdefer root.close(io);
        var lock = if (held) |l| l else try fsutil.Lock.acquire(root, opts.diag);
        held = null;
        errdefer lock.release();
        try root.createDirPath(io, "journal");
        try fsutil.fsyncDir(root);
        const dir = try root.openDir(io, "journal", .{ .iterate = true, .follow_symlinks = false });
        var j: Journal = .{ .io = io, .gpa = gpa, .dir = dir, .root = root, .lock = lock, .opts = opts, .faults = opts.faults };
        errdefer {
            if (j.file) |f| f.close(io);
            if (j.marker) |f| f.close(io);
            j.gens.deinit(gpa);
            j.dir.close(io);
        }
        _ = try fsutil.cleanTmp(io, dir);
        const floor = try j.readSeqFloor();
        j.seq_reserved = floor;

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
            // A fresh journal (first start, or the old one moved aside):
            // seqs continue above every seq handed out before.
            j.next_seq = @max(j.next_seq, floor);
            j.createFresh() catch |e| {
                if (isNoSpace(e)) j.freshNoSpaceDiag(data_dir);
                return e;
            };
        } else {
            try j.openMarker();
            // Older journals left the slot-0 block of COMMIT unallocated;
            // allocate it now if there is room (a full disk is fine: a
            // later commit retries its write).
            j.preallocMarker();
            // What a dead process left may sit only in the page cache (a
            // COMMIT slot written but never fsynced, frames past it). Nothing
            // read here counts until it is durable: fsync every referenced
            // segment, then COMMIT, before the boundary is trusted (else a
            // power loss after this open appends could tear a slot this open
            // treated as certain).
            try j.syncSegments();
            try j.marker.?.sync(io);
            try j.faults.step(.marker_synced);
            const mk = try j.readMarker();
            const boundary = mk.boundary;
            const cut: TailAuth = if (boundary == null) .none else if (mk.certain) .certain else if (mk.first) .first else .ambiguous;
            const last = j.gens.items[j.gens.items.len - 1];
            if (boundary) |b| {
                if (b.gen > last) return j.corrupt(b.gen, b.off, "COMMIT names a segment newer than MANIFEST");
                j.marker_ctr = b.ctr;
            }
            // 1. Verify the whole referenced set (nothing is deleted yet).
            for (j.gens.items) |g| {
                const committed: u64 = if (boundary) |b| (if (b.gen == g) b.off else 0) else 0;
                try j.scanSegment(g, g == last, committed, cut);
            }
            // 2. Make the MANIFEST we verified durable (it may be one whose
            // publication was uncertain: renamed, dir fsync failed). Its
            // bytes were fsynced before the rename, so the dir fsync is all
            // that is missing; rewriting the same segment list would need
            // free space and stop a full-disk daemon from ever starting.
            // `next` in it stays a valid floor: the segments it names still
            // hold every newer seq, and rotation/compaction republish it.
            try fsutil.fsyncDir(dir);
            // 3. Only now retire segments it does not reference.
            for (on_disk) |g| {
                if (std.mem.indexOfScalar(u64, j.gens.items, g) == null) {
                    try j.deleteGen(g);
                    j.stats.stale_segments += 1;
                }
            }
            if (j.stats.stale_segments > 0) try fsutil.fsyncDir(dir);
            j.gen = last;
            var nb: [32]u8 = undefined;
            const f = try dir.openFile(io, segName(&nb, j.gen), .{ .mode = .read_write });
            j.file = f;
            j.file_off = try f.length(io);
            j.flushed_seq = j.next_seq - 1;
            // A certain boundary needs nothing written: what lay past it was
            // cut by the scan. Otherwise seal what was kept with fresh slots
            // (one over a damaged newest slot, two when none was valid) so
            // the boundary is certain again; frames past the old boundary
            // may sit only in the page cache, so fsync them first.
            // An alpha.1 `first` COMMIT with nothing past its boundary needs
            // nothing either (open writes nothing on a full disk); with
            // frames kept past it, one slot (counter 2, into the zeroed one)
            // makes the boundary certain again.
            j.marker_owed = switch (cut) {
                .certain => 0,
                .first => if (j.file_off > boundary.?.off or boundary.?.gen != last) 1 else 0,
                .ambiguous => 1,
                .none => 2,
            };
            if (j.marker_owed > 0) {
                try j.faults.hit(.open_sync);
                try f.sync(io);
                // Reseal before any append: a damaged slot must never be
                // reinterpreted later. If that fails (full disk) the journal
                // is blocked and every append retries the seal first.
                j.payMarkers() catch |e| {
                    j.health = .blocked;
                    blockedDiag(opts.diag, e);
                };
            } else j.durable_seq = j.flushed_seq;
        }
        // Seqs handed out by the previous process but never journaled (taken
        // while the journal was blocked, or buffered when it died) are all
        // below the floor: continue above them. One seq per event, ever.
        j.next_seq = @max(j.next_seq, floor);
        // Keep the seq floor ahead (best effort; appends retry).
        if (j.next_seq >= j.seq_reserved) j.reserveSeqs() catch {};
        j.stats.segments = @intCast(j.gens.items.len);
        j.stats.compacted_segments = j.stats.segments;
        j.last_sync_ms = nowMs(io);
        return j;
    }

    pub fn close(self: *Journal) void {
        // Every marker write is already fsynced with its batch.
        self.sync() catch {};
        // Clean stop: the floor is exactly the next seq, so the next open
        // continues without a jump (after a crash it starts at the reserved
        // floor instead: every seq handed out, journaled or not, is below).
        if (self.health == .ok and self.next_seq < self.seq_reserved) self.writeSeqFloor(self.next_seq) catch {};
        if (self.marker) |m| m.close(self.io);
        if (self.file) |f| f.close(self.io);
        self.dir.close(self.io);
        self.root.close(self.io);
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

    /// A bad MANIFEST names the MANIFEST, not a segment offset.
    fn manifestCorrupt(self: *Journal, why: []const u8) error{Corrupt} {
        fsutil.diagSet(self.opts.diag, "journal corrupt: journal/" ++ manifest_name ++ ": {s}", .{why});
        return error.Corrupt;
    }

    /// Turn read-only for good; every later write fails with JournalFailed.
    fn fail(self: *Journal, why: []const u8, err: anyerror) error{JournalFailed} {
        self.health = .failed;
        fsutil.diagSet(self.opts.diag, "journal is read-only until reopened: {s}: {s}", .{ why, @errorName(err) });
        return error.JournalFailed;
    }

    fn writable(self: *Journal) error{JournalFailed}!void {
        switch (self.health) {
            .ok => {},
            .blocked => {
                // Retry the held batch first (e.g. disk space was freed): a
                // failed write was cut back to the durable length, so the
                // retry rewrites the same range and no record is torn or
                // doubled. Cleared only once a write and fsync succeed.
                self.sync() catch |e| {
                    if (self.health == .blocked) blockedDiag(self.opts.diag, e);
                    return error.JournalFailed;
                };
            },
            .failed => return error.JournalFailed,
        }
    }

    fn blockedDiag(diag: ?*fsutil.Diag, e: anyerror) void {
        if (e == error.NoSpaceLeft or e == error.DiskQuota)
            fsutil.diagSet(diag, "journal blocked: no space left on device; writes resume once space is freed", .{})
        else
            fsutil.diagSet(diag, "journal write failed ({s}); writes are retried on the next change", .{@errorName(e)});
    }

    pub fn healthState(self: *const Journal) Health {
        return self.health;
    }

    // ------------------------------------------------------------ COMMIT marker

    fn openMarker(self: *Journal) !void {
        self.marker = try self.dir.createFile(self.io, commit_name, .{ .truncate = false, .read = true });
    }

    /// The COMMIT slots (see `MarkerState`). Recovery cuts a bad tail only
    /// when the boundary is certain.
    fn readMarker(self: *Journal) !MarkerState {
        var b: [marker_file_max]u8 = undefined;
        const n = try self.marker.?.readPositionalAll(self.io, &b, 0);
        return parseMarkerState(b[0..n]);
    }

    /// A new COMMIT file, written whole and fsynced before MANIFEST exists:
    /// both slots (counters 1 and 2, boundary gen 1 offset 0) and the zeros
    /// between them, so every block a later commit overwrites is already
    /// allocated (a disk that fills up later never fails a COMMIT write for
    /// want of a block) and no slot of a new file is ever all-zero.
    fn writeFreshMarker(self: *Journal) !void {
        const m = self.marker.?;
        var b: [marker_file_max]u8 = @splat(0);
        encodeMarker(b[slot_stride..][0..marker_slot], 1, self.gen, 0);
        encodeMarker(b[0..marker_slot], 2, self.gen, 0);
        try self.faults.step(.marker_write);
        try m.writePositionalAll(self.io, &b, 0);
        try self.faults.step(.marker_sync);
        try m.sync(self.io);
        self.faults.step(.marker_synced) catch {};
        self.marker_ctr = 2;
    }

    /// Lay down a brand-new journal: segment 1, COMMIT (both slots), then
    /// MANIFEST. Out of space leaves nothing a later open trips over (an
    /// empty segment without MANIFEST is deleted, COMMIT rewritten whole).
    fn createFresh(self: *Journal) !void {
        var nb: [32]u8 = undefined;
        self.file = try self.dir.createFile(self.io, segName(&nb, 1), .{ .truncate = true, .read = true });
        self.gen = 1;
        try self.openMarker();
        try self.writeFreshMarker();
        try fsutil.fsyncDir(self.dir);
        try self.gens.append(self.gpa, 1);
        try self.publishOrFail(self.gens.items, self.next_seq);
    }

    /// Free space a brand-new journal needs, with room to spare: COMMIT (two
    /// 4 KiB slot blocks), MANIFEST and its tmp, journal.seq, a few dirs.
    pub const fresh_space_kib = 64;

    fn freshNoSpaceDiag(self: *Journal, data_dir: []const u8) void {
        const free = fsutil.freeBytes(self.root);
        fsutil.diagSet(self.opts.diag, "no space left on device: a new journal in {s} needs about {d} KiB free on that filesystem ({d} KiB free); free space there and start again", .{
            data_dir, fresh_space_kib, (free orelse 0) / 1024,
        });
    }

    /// Best effort: allocate COMMIT's blocks without changing its size (an
    /// older file shorter than 4 KiB keeps its layout).
    fn preallocMarker(self: *Journal) void {
        const m = self.marker orelse return;
        const FALLOC_FL_KEEP_SIZE = 1;
        _ = std.os.linux.fallocate(m.handle, FALLOC_FL_KEEP_SIZE, 0, marker_file_max);
    }

    /// Write the COMMIT slots still owed (see `marker_owed`).
    fn payMarkers(self: *Journal) !void {
        while (self.marker_owed > 0) {
            try self.writeMarker();
            self.marker_owed -= 1;
        }
        self.durable_seq = @max(self.durable_seq, self.flushed_seq);
    }

    /// fsync every referenced segment file.
    fn syncSegments(self: *Journal) !void {
        for (self.gens.items) |g| {
            var nb: [32]u8 = undefined;
            const f = self.dir.openFile(self.io, segName(&nb, g), .{}) catch |e| switch (e) {
                error.FileNotFound => return self.corrupt(g, 0, "segment listed in MANIFEST is missing"),
                else => return e,
            };
            defer f.close(self.io);
            try f.sync(self.io);
        }
        try self.faults.step(.seg_synced);
    }

    fn isNoSpace(e: anyerror) bool {
        return e == error.NoSpaceLeft or e == error.DiskQuota;
    }

    /// A COMMIT write failed after its batch became durable. Out of space:
    /// the slot is owed and the journal blocks until a retry writes it (the
    /// batch is acknowledged then; a crash before drops it). Anything else:
    /// read-only.
    fn markerFailed(self: *Journal, why: []const u8, e: anyerror) anyerror {
        self.marker_owed = @max(self.marker_owed, 1);
        if (!isNoSpace(e)) return self.fail(why, e);
        self.health = .blocked;
        blockedDiag(self.opts.diag, e);
        return e;
    }

    /// Record the durable length of the active segment in the next COMMIT
    /// slot and fsync it. Called only after the data fsync succeeded.
    fn writeMarker(self: *Journal) !void {
        const m = self.marker orelse return;
        const ctr = self.marker_ctr + 1;
        var b: [marker_slot]u8 = undefined;
        encodeMarker(&b, ctr, self.gen, self.file_off);
        try self.faults.step(.marker_write);
        try m.writePositionalAll(self.io, &b, (ctr % 2) * slot_stride);
        try self.faults.step(.marker_sync);
        try m.sync(self.io);
        self.faults.step(.marker_synced) catch {};
        self.marker_ctr = ctr;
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

    // ------------------------------------------------------------ seq floor

    /// The seq floor (`<data_dir>/journal.seq`); 0 when absent.
    fn readSeqFloor(self: *Journal) !u64 {
        var b: [seq_file_len + 64]u8 = undefined;
        const bytes = self.root.readFile(self.io, seq_floor_name, &b) catch |e| switch (e) {
            error.FileNotFound => return 0,
            else => return e,
        };
        const slots = parseSeqFile(bytes) orelse {
            fsutil.diagSet(self.opts.diag, "journal corrupt: {s} unreadable (it only keeps new seqs above old ones: delete it to start anyway)", .{seq_floor_name});
            return error.Corrupt;
        };
        self.seq_two = bytes.len >= seq_file_len;
        self.seq_slots = slots;
        return @max(slots[0] orelse 0, slots[1] orelse 0);
    }

    /// Persist a floor `seq_reserve` above `next_seq` (tmp + fsync + rename
    /// + dir fsync, outside `journal/` so it survives the journal being
    /// moved aside).
    fn reserveSeqs(self: *Journal) !void {
        try self.writeSeqFloor(self.next_seq + @max(self.opts.seq_reserve, 1));
    }

    fn writeSeqFloor(self: *Journal, hw: u64) !void {
        try self.faults.step(.seq_floor);
        var b: [seq_slot_len]u8 = @splat(' ');
        const text = formatSeqFloor(&b, hw);
        @memset(b[text.len..], ' ');
        b[seq_slot_len - 1] = '\n';
        if (!self.seq_two) {
            // First write (or an older one-slot file): tmp + fsync + rename
            // + dir fsync, both slots holding hw.
            var img: [seq_file_len]u8 = @splat(' ');
            img[seq_slot_stride - 1] = '\n';
            @memcpy(img[0..seq_slot_len], &b);
            @memcpy(img[seq_slot_stride..][0..seq_slot_len], &b);
            {
                const f = try self.root.createFile(self.io, seq_floor_name ++ ".tmp", .{ .truncate = true });
                defer f.close(self.io);
                try f.writeStreamingAll(self.io, &img);
                try f.sync(self.io);
            }
            try Dir.rename(self.root, seq_floor_name ++ ".tmp", self.root, seq_floor_name, self.io);
            try fsutil.fsyncDir(self.root);
            self.seq_two = true;
            self.seq_slots = .{ hw, hw };
            self.seq_reserved = hw;
            return;
        }
        // In place: the older (or invalid) slot first; the newer one too
        // when hw is below it (the exact floor at close).
        const s0 = self.seq_slots[0] orelse 0;
        const s1 = self.seq_slots[1] orelse 0;
        const older: usize = if (self.seq_slots[0] == null or (self.seq_slots[1] != null and s0 < s1)) 0 else 1;
        const f = try self.root.openFile(self.io, seq_floor_name, .{ .mode = .read_write });
        defer f.close(self.io);
        try self.writeSeqSlot(f, older, &b, hw);
        if (hw < (self.seq_slots[1 - older] orelse 0)) try self.writeSeqSlot(f, 1 - older, &b, hw);
        self.seq_reserved = hw;
    }

    fn writeSeqSlot(self: *Journal, f: Io.File, i: usize, b: *const [seq_slot_len]u8, hw: u64) !void {
        self.seq_slots[i] = null; // unknown until the fsync lands
        try f.writePositionalAll(self.io, b, i * seq_slot_stride);
        try f.sync(self.io);
        self.seq_slots[i] = hw;
    }

    /// A seq for an event the journal could not take (e.g. disk full). It is
    /// never a seq the journal hands out later, and never one at or above
    /// the persisted floor, so it is not reused after a restart or after the
    /// journal is moved aside. Fails when the floor cannot be moved.
    pub fn takeSeq(self: *Journal) !u64 {
        if (self.next_seq >= self.seq_reserved) try self.reserveSeqs();
        const seq = self.next_seq;
        self.next_seq += 1;
        return seq;
    }

    // ------------------------------------------------------------ manifest

    /// Write MANIFEST.tmp and fsync it (before the commit point).
    fn writeManifestTmp(self: *Journal, gens: []const u64, next: u64) !void {
        try self.faults.step(.manifest_write);
        var aw: Io.Writer.Allocating = .init(self.gpa);
        defer aw.deinit();
        const w = &aw.writer;
        try w.print("pelican-journal 1\nnext {d}\n", .{next});
        for (gens) |g| try w.print("seg {x}\n", .{g});
        try w.print("crc {x}\n", .{std.hash.Crc32.hash(aw.written())});
        const f = try self.dir.createFile(self.io, manifest_name ++ ".tmp", .{ .truncate = true });
        defer f.close(self.io);
        try f.writeStreamingAll(self.io, aw.written());
        try f.sync(self.io);
    }

    /// Publish a MANIFEST naming `gens`. The rename is the commit point;
    /// the error behind a failure is left in `last_err`.
    pub fn publishManifest(self: *Journal, gens: []const u64, next: u64) Commit {
        self.writeManifestTmp(gens, next) catch |e| {
            self.last_err = e;
            return .not_committed;
        };
        Dir.rename(self.dir, manifest_name ++ ".tmp", self.dir, manifest_name, self.io) catch |e| {
            self.last_err = e;
            return .not_committed;
        };
        self.faults.step(.manifest_dirsync) catch |e| {
            self.last_err = e;
            return .uncertain;
        };
        fsutil.fsyncDir(self.dir) catch |e| {
            self.last_err = e;
            return .uncertain;
        };
        return .committed;
    }

    /// publishManifest for open(): anything but committed fails the open.
    fn publishOrFail(self: *Journal, gens: []const u64, next: u64) !void {
        switch (self.publishManifest(gens, next)) {
            .committed => {},
            .not_committed => return self.last_err,
            .uncertain => return self.fail("MANIFEST renamed but the journal dir fsync failed", self.last_err),
        }
    }

    /// Fills `gens` and raises `next_seq`. false = no MANIFEST.
    fn loadManifest(self: *Journal) !bool {
        const text = self.dir.readFileAlloc(self.io, manifest_name, self.gpa, .limited(16 * 1024 * 1024)) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        defer self.gpa.free(text);
        const bad = "MANIFEST unreadable";
        const at = std.mem.lastIndexOf(u8, text[0 .. text.len -| 1], "\ncrc ") orelse return self.manifestCorrupt(bad);
        const body = text[0 .. at + 1];
        const crc_s = std.mem.trim(u8, text[at + 5 ..], "\n");
        const crc = std.fmt.parseInt(u32, crc_s, 16) catch return self.manifestCorrupt(bad);
        if (crc != std.hash.Crc32.hash(body)) return self.manifestCorrupt("MANIFEST checksum mismatch");
        var lines = std.mem.splitScalar(u8, body, '\n');
        if (!std.mem.eql(u8, lines.next() orelse "", "pelican-journal 1")) return self.manifestCorrupt(bad);
        while (lines.next()) |l| {
            if (l.len == 0) continue;
            if (std.mem.startsWith(u8, l, "next ")) {
                const n = std.fmt.parseInt(u64, l[5..], 10) catch return self.manifestCorrupt(bad);
                self.next_seq = @max(self.next_seq, n);
            } else if (std.mem.startsWith(u8, l, "seg ")) {
                const g = std.fmt.parseInt(u64, l[4..], 16) catch return self.manifestCorrupt(bad);
                try self.gens.append(self.gpa, g);
            } else return self.manifestCorrupt(bad);
        }
        if (self.gens.items.len == 0) return self.manifestCorrupt("MANIFEST lists no segment");
        return true;
    }

    // ------------------------------------------------------------ recovery

    fn openReader(self: *Journal, gen: u64) !SegReader {
        var nb: [32]u8 = undefined;
        const f = self.dir.openFile(self.io, segName(&nb, gen), .{}) catch |e| switch (e) {
            error.FileNotFound => return self.corrupt(gen, 0, "segment listed in MANIFEST is missing"),
            else => return e,
        };
        return .{ .io = self.io, .gpa = self.gpa, .file = f, .faults = self.faults };
    }

    /// Cut segment `gen` (now `len` bytes) back to `at` and fsync it.
    fn cutSegment(self: *Journal, gen: u64, at: u64, len: u64) !void {
        if (len == at) return;
        var nb: [32]u8 = undefined;
        const f = try self.dir.openFile(self.io, segName(&nb, gen), .{ .mode = .read_write });
        defer f.close(self.io);
        try f.setLength(self.io, at);
        try f.sync(self.io);
        self.stats.repaired_bytes += len - at;
    }

    /// What the COMMIT file allows recovery to do with a bad tail.
    /// `first`: an alpha.1 COMMIT whose only slot is counter 1 (see
    /// `MarkerState.first`).
    const TailAuth = enum { none, ambiguous, first, certain };

    /// Validate a segment and track the max seq. `committed` is its COMMIT
    /// boundary (0 when COMMIT names another segment).
    ///
    /// The newest segment, under a certain boundary: everything past the
    /// boundary was never acknowledged (the slot naming it is written only
    /// after its data fsync, and the newest slot is known), so it is cut
    /// off whatever it holds: complete frames, a torn tail, garbage. Never
    /// fatal. Under an ambiguous boundary (newest slot damaged, an older one
    /// valid) or none, complete frames past it are kept (they were fsynced
    /// before the damaged slot was written) and a bad tail fails closed: no
    /// crash leaves that state, so it is damage to acknowledged data. Under
    /// a `first` boundary complete frames are kept too, and a bad tail after
    /// them is cut: at most one commit (counter 2) can have landed, so any
    /// frames after the ones it named came from a flush whose COMMIT write
    /// never happened.
    ///
    /// Always Corrupt: a bad frame in a non-final segment or inside the
    /// boundary, a segment shorter than its boundary, a boundary that falls
    /// inside a frame.
    fn scanSegment(self: *Journal, gen: u64, is_last: bool, committed: u64, cut: TailAuth) Error!void {
        var r = try self.openReader(gen);
        defer {
            r.file.close(self.io);
            r.deinit();
        }
        const drop = is_last and cut == .certain;
        var seq_hi: u64 = 0;
        var bad = false;
        while (true) {
            const start = r.off;
            switch (try r.next(self.opts.record_max)) {
                .rec => |rec| {
                    if (start < committed and r.off > committed) return self.corrupt(gen, start, "COMMIT boundary falls inside a frame");
                    if (drop and start >= committed) continue;
                    seq_hi = @max(seq_hi, rec.seq + 1);
                },
                .end => break,
                .bad => {
                    bad = true;
                    break;
                },
            }
        }
        const off = r.off;
        if (off < committed) return self.corrupt(gen, off, if (bad)
            "bad frame inside the committed (fsynced) part of the segment"
        else
            "segment is shorter than its committed (fsynced) length");
        self.next_seq = @max(self.next_seq, seq_hi);
        if (drop) return self.cutSegment(gen, committed, try r.file.length(self.io));
        if (!bad) return;
        if (!is_last) return self.corrupt(gen, off, "bad frame in a non-final segment");
        if (cut == .first) return self.cutSegment(gen, off, try r.file.length(self.io));
        return switch (cut) {
            .none => self.corrupt(gen, off, "bad tail and no valid COMMIT boundary: cannot tell a torn write from a damaged acknowledged frame"),
            else => self.corrupt(gen, off, "bad tail and an ambiguous COMMIT boundary (newest slot damaged or missing, only an older one is valid): cannot tell a torn write from a damaged acknowledged frame"),
        };
    }

    // ------------------------------------------------------------ writing

    /// Open the next segment and publish it in MANIFEST; the current handle
    /// stays in use until both succeeded.
    fn rotate(self: *Journal) Error!void {
        const ng = self.gen + 1;
        try self.faults.step(.rotate_open);
        try self.gens.ensureUnusedCapacity(self.gpa, 1);
        var nb: [32]u8 = undefined;
        const f = try self.dir.createFile(self.io, segName(&nb, ng), .{ .truncate = true, .read = true });
        fsutil.fsyncDir(self.dir) catch |e| {
            f.close(self.io);
            self.deleteGen(ng) catch {};
            return e;
        };
        self.gens.appendAssumeCapacity(ng);
        switch (self.publishManifest(self.gens.items, self.next_seq)) {
            .committed => {},
            .not_committed => {
                // The old MANIFEST stands: roll the new segment back.
                _ = self.gens.pop();
                f.close(self.io);
                self.deleteGen(ng) catch {};
                return self.last_err;
            },
            .uncertain => {
                // Either MANIFEST may survive a crash; both name segments
                // that still exist, so keep the new (empty) one too.
                _ = self.gens.pop();
                f.close(self.io);
                return self.fail("MANIFEST renamed during rotation but the journal dir fsync failed", self.last_err);
            },
        }
        if (self.file) |old| old.close(self.io);
        self.file = f;
        self.gen = ng;
        self.file_off = 0;
        self.stats.segments = @intCast(self.gens.items.len);
        self.writeMarker() catch |e| return self.markerFailed("COMMIT marker update failed after rotation", e);
    }

    fn frame(self: *Journal, kind: Kind, seq: u64, bytes: []const u8) Error!void {
        if (bytes.len > self.opts.record_max or header_len + bytes.len > self.opts.segment_max) return error.RecordTooLarge;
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

    /// Buffer a record of any kind (group commit). Returns its seq: the
    /// record is then journaled (it has that seq for good) and durable once
    /// `durable_seq` reaches it. Fails, taking no seq, while a failed flush
    /// is unresolved or the seq floor cannot be moved. A flush this append
    /// triggers that fails does not fail the append: the record stays
    /// buffered and the next `sync`/`tick` retries it (see `healthState`).
    pub fn appendKind(self: *Journal, kind: Kind, bytes: []const u8) Error!u64 {
        try self.writable();
        if (bytes.len > self.opts.record_max or header_len + bytes.len > self.opts.segment_max) return error.RecordTooLarge;
        // Move the seq floor before a seq at or above it is handed out.
        if (self.next_seq >= self.seq_reserved) self.reserveSeqs() catch |e| {
            fsutil.diagSet(self.opts.diag, "journal blocked: cannot record the seq floor {s} ({s}); writes resume once it can be written", .{ seq_floor_name, @errorName(e) });
            return e;
        };
        // A flush must fit one segment: flush first if this frame would make
        // the buffer larger than an empty segment.
        if (self.buf.items.len > 0 and self.buf.items.len + header_len + bytes.len > self.opts.segment_max) try self.sync();
        const seq = self.next_seq;
        try self.frame(kind, seq, bytes);
        self.buf_last_seq = seq;
        self.next_seq += 1;
        self.stats.appended += 1;
        if (self.buf.items.len >= self.opts.sync_bytes) {
            self.sync() catch {};
        } else {
            self.tick() catch {};
        }
        return seq;
    }

    /// Append and fsync before returning.
    pub fn appendDurable(self: *Journal, kind: Kind, bytes: []const u8) Error!u64 {
        const seq = try self.appendKind(kind, bytes);
        try self.sync();
        return seq;
    }

    /// Sync if the group-commit interval has elapsed and anything is owed
    /// (buffered records, a COMMIT slot, a cut-back). Call from a timer.
    pub fn tick(self: *Journal) Error!void {
        if (!self.owes()) return;
        if (nowMs(self.io) - self.last_sync_ms >= self.opts.sync_interval_ms) try self.sync();
    }

    /// Anything not yet durable: buffered records or write debt.
    pub fn owes(self: *const Journal) bool {
        return self.buf.items.len > 0 or self.marker_owed > 0 or self.cut_owed;
    }

    pub fn pending(self: *const Journal) usize {
        return self.buf.items.len;
    }

    /// Cut the active segment back to its durable length and make the cut
    /// durable, so a crash can never resurrect frames of a failed flush.
    fn cutBack(self: *Journal, f: Io.File) !void {
        self.cut_owed = true;
        try self.faults.step(.journal_cut);
        try f.setLength(self.io, self.file_off);
        try self.faults.step(.cut_sync);
        try f.sync(self.io);
        self.cut_owed = false;
        try self.faults.step(.seg_synced);
    }

    /// A cut-back failed. Out of space: keep the batch, stay blocked, retry
    /// the cut before the next write. Anything else: read-only.
    fn cutFailed(self: *Journal, flush_err: anyerror, cut_err: anyerror) anyerror {
        if (!isNoSpace(cut_err)) return self.fail("cannot cut a failed write back", cut_err);
        self.health = .blocked;
        blockedDiag(self.opts.diag, flush_err);
        return flush_err;
    }

    /// Flush buffered records with one write and one fsync. Rotates first if
    /// the write would take a non-empty segment past `segment_max`. On
    /// failure the records stay buffered and the segment is cut back to its
    /// last durable length.
    ///
    /// Out of space (at write, segment fsync or COMMIT write) the journal is
    /// blocked, never half-applied: the batch stays buffered (or, when only
    /// its COMMIT slot failed, the slot stays owed) and the next `sync` or
    /// append retries it, so freeing space resumes writes without a restart.
    /// Any other fsync failure makes it read-only (after a failed fsync the
    /// page cache state is unknown; a retry could report lost data as
    /// durable).
    pub fn sync(self: *Journal) Error!void {
        if (self.health == .failed) return error.JournalFailed;
        self.last_sync_ms = nowMs(self.io);
        self.payMarkers() catch |e| return self.markerFailed("COMMIT marker update failed; the last batch is durable but was not acknowledged", e);
        if (self.cut_owed) self.cutBack(self.file.?) catch |e| return self.cutFailed(e, e);
        if (self.buf.items.len == 0) {
            self.health = .ok;
            return;
        }
        if (self.file_off > 0 and self.file_off + self.buf.items.len > self.opts.segment_max) {
            self.rotate() catch |e| {
                if (self.health == .ok) {
                    self.health = .blocked;
                    blockedDiag(self.opts.diag, e);
                }
                return e;
            };
        }
        const f = self.file.?;
        const wr = if (self.faults.step(.journal_write)) |_| f.writePositionalAll(self.io, self.buf.items, self.file_off) else |e| e;
        wr catch |e| {
            // Nothing of this batch is durable; cut the segment back so a
            // retry rewrites the same range.
            self.cutBack(f) catch |te| return self.cutFailed(e, te);
            self.health = .blocked;
            blockedDiag(self.opts.diag, e);
            return e;
        };
        const sr = if (self.faults.step(.journal_sync)) |_| f.sync(self.io) else |e| e;
        sr catch |e| {
            if (!isNoSpace(e)) {
                f.setLength(self.io, self.file_off) catch {};
                return self.fail("segment fsync failed", e);
            }
            // Out of space at fsync (delayed allocation): the pages that
            // could not be placed are past the durable length. Cut them off
            // (durably) and keep the batch: the retry writes fresh pages
            // and fsyncs them again.
            self.cutBack(f) catch |te| return self.cutFailed(e, te);
            self.health = .blocked;
            blockedDiag(self.opts.diag, e);
            return e;
        };
        self.faults.step(.seg_synced) catch {};
        self.file_off += self.buf.items.len;
        self.flushed_seq = @max(self.flushed_seq, self.buf_last_seq);
        self.buf.clearRetainingCapacity();
        self.stats.syncs += 1;
        // The batch is durable but not acknowledged until its boundary is.
        self.marker_owed = 1;
        self.payMarkers() catch |e| return self.markerFailed("COMMIT marker update failed; the last batch is durable but was not acknowledged", e);
        self.health = .ok;
    }

    /// Call `ctx.onRecord(Record)` for each durable record with seq >= from,
    /// in order. Buffered records are synced first (a read-only or blocked
    /// journal replays its durable records only).
    pub fn replay(self: *Journal, from: u64, ctx: anytype) Error!void {
        if (self.health == .ok) try self.sync();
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
        try self.writable();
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
        if (self.next_seq >= self.seq_reserved) try self.reserveSeqs();
        self.flushed_seq = self.next_seq - 1;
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
        switch (self.publishManifest(w.gens.items, self.next_seq)) {
            .committed => {},
            // errdefer deletes the new segments; the old MANIFEST stands.
            .not_committed => return self.last_err,
            .uncertain => {
                // Either set may be the one a crash leaves: keep both.
                w.keep = true;
                return self.fail("MANIFEST renamed during compaction but the journal dir fsync failed", self.last_err);
            },
        }
        committed = true;

        if (self.file) |old| old.close(self.io);
        self.file = af;
        self.gen = ag;
        self.file_off = 0;
        var marker_err: ?anyerror = null;
        if (self.writeMarker()) |_| {
            self.durable_seq = self.flushed_seq;
        } else |e| {
            marker_err = self.markerFailed("COMMIT marker update failed after compaction", e);
        }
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
        if (marker_err) |e| return e;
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
    /// Publication was uncertain: the new segments must survive.
    keep: bool = false,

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
        if (self.keep) return;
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
        if (bytes.len > j.opts.record_max or flen > j.opts.segment_max) return error.RecordTooLarge;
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

test {
    _ = @import("journal_b3_test.zig");
}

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

test "a broken MANIFEST is reported as the MANIFEST, not a segment offset" {
    var td: TestDir = .{};
    const dd = try td.make("jman");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        _ = try j.appendDurable(.event, "x");
    }
    {
        var pb: [128]u8 = undefined;
        const p = try std.fmt.bufPrint(&pb, "{s}/journal/" ++ manifest_name, .{dd});
        const f = try Dir.cwd().openFile(testing.io, p, .{ .mode = .read_write });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, "Q", 0);
    }
    var diag: fsutil.Diag = .{};
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{ .diag = &diag }));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "journal/MANIFEST") != null);
    try testing.expect(std.mem.indexOf(u8, diag.message(), "seg-") == null);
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
    // 100 * 117 B: a flush never exceeds one 2 KiB segment, so ~6 syncs,
    // not 100.
    try testing.expect(j.stats.syncs <= 8);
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
        j.opts.segment_max = 1 << 20;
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

fn countRecords(j: *Journal) !usize {
    var c: Collect = .{};
    defer c.seqs.deinit(testing.allocator);
    try j.replay(0, &c);
    return c.seqs.items.len;
}

fn segExists(j: *Journal, gen: u64) bool {
    var nb: [32]u8 = undefined;
    _ = j.dir.statFile(testing.io, segName(&nb, gen), .{}) catch return false;
    return true;
}

test "uncertain MANIFEST during rotation: read-only, both sets kept, reopen republishes" {
    var td: TestDir = .{};
    const dd = try td.make("junc");
    defer td.remove();
    const opts: Options = .{ .segment_max = 100, .sync_interval_ms = 60_000 };
    var diag: fsutil.Diag = .{};
    {
        var o = opts;
        o.diag = &diag;
        var j = try Journal.open(testing.allocator, testing.io, dd, o);
        defer j.close();
        _ = try j.appendDurable(.event, "first-record-0123456789012345678901234567890123456789");
        j.faults.point = .manifest_dirsync;
        _ = try j.append("second-record-0123456789012345678901234567890123456789");
        try testing.expectError(error.JournalFailed, j.sync());
        j.faults.point = .none;
        try testing.expectEqual(Health.failed, j.healthState());
        try testing.expect(std.mem.indexOf(u8, diag.message(), "read-only") != null);
        // Stays read-only: no write path recovers in-process.
        try testing.expectError(error.JournalFailed, j.append("x"));
        try testing.expectError(error.JournalFailed, j.sync());
        var src: SliceSource = .{ .recs = &.{} };
        try testing.expectError(error.JournalFailed, j.compact(1, &src));
        // The new segment the published MANIFEST names was kept.
        try testing.expect(segExists(&j, 1));
        try testing.expect(segExists(&j, 2));
        try testing.expectEqual(@as(usize, 1), try countRecords(&j));
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, opts);
    defer j.close();
    try testing.expectEqual(Health.ok, j.healthState());
    try testing.expectEqual(@as(usize, 1), try countRecords(&j));
    _ = try j.appendDurable(.event, "after");
    try testing.expectEqual(@as(usize, 2), try countRecords(&j));
}

test "reopen does not rewrite an unchanged MANIFEST (a full disk must not stop startup)" {
    var td: TestDir = .{};
    const dd = try td.make("jfull");
    defer td.remove();
    var before: [4096]u8 = undefined;
    var before_len: usize = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        _ = try j.appendDurable(.event, "one");
        _ = try j.appendDurable(.event, "two");
        before_len = (try j.dir.readFile(testing.io, manifest_name, &before)).len;
    }
    // Any MANIFEST write at open fails (as MANIFEST.tmp would on ENOSPC).
    var j = try Journal.open(testing.allocator, testing.io, dd, .{ .faults = .{ .point = .manifest_write } });
    defer j.close();
    try testing.expectEqual(Health.ok, j.healthState());
    try testing.expectEqual(@as(usize, 2), try countRecords(&j));
    var after: [4096]u8 = undefined;
    try testing.expectEqualStrings(before[0..before_len], try j.dir.readFile(testing.io, manifest_name, &after));
}

test "uncertain MANIFEST during compaction keeps both sets; either MANIFEST recovers" {
    var td: TestDir = .{};
    const dd = try td.make("jcunc");
    defer td.remove();
    const opts: Options = .{ .segment_max = 512 };
    var old_manifest: [4096]u8 = undefined;
    var old_len: usize = 0;
    var old_gens: [64]u64 = undefined;
    var n_old: usize = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, opts);
        defer j.close();
        for (0..20) |_| _ = try j.appendDurable(.event, "0123456789abcdef0123456789abcdef");
        old_len = (try j.dir.readFile(testing.io, manifest_name, &old_manifest)).len;
        n_old = j.gens.items.len;
        @memcpy(old_gens[0..n_old], j.gens.items);
        j.faults.point = .manifest_dirsync;
        var src: SliceSource = .{ .recs = &.{.{ .seq = 0, .kind = .meta, .bytes = "snap" }} };
        try testing.expectError(error.JournalFailed, j.compact(15, &src));
        j.faults.point = .none;
        // Old segments are all still there (rotation/compaction deleted nothing).
        for (old_gens[0..n_old]) |g| try testing.expect(segExists(&j, g));
        try testing.expectEqual(@as(usize, 20), try countRecords(&j));
    }
    // (a) A crash lost the rename: the old MANIFEST is what survives.
    {
        var jd = try Dir.cwd().openDir(testing.io, dd, .{});
        defer jd.close(testing.io);
        var sub = try jd.openDir(testing.io, "journal", .{ .iterate = true });
        defer sub.close(testing.io);
        const new_text = try sub.readFileAlloc(testing.io, manifest_name, testing.allocator, .limited(1 << 16));
        defer testing.allocator.free(new_text);
        try fsutil.atomicWrite(testing.io, sub, manifest_name, old_manifest[0..old_len]);
        {
            var j = try Journal.open(testing.allocator, testing.io, dd, opts);
            defer j.close();
            try testing.expectEqual(@as(usize, 20), try countRecords(&j));
            try testing.expect(j.stats.stale_segments > 0); // the new set, after validation
        }
    }
    // (b) The new MANIFEST survives (fresh run of the same failure).
    var td2: TestDir = .{};
    const dd2 = try td2.make("jcunc2");
    defer td2.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd2, opts);
        defer j.close();
        for (0..20) |_| _ = try j.appendDurable(.event, "0123456789abcdef0123456789abcdef");
        j.faults.point = .manifest_dirsync;
        var src: SliceSource = .{ .recs = &.{.{ .seq = 0, .kind = .meta, .bytes = "snap" }} };
        try testing.expectError(error.JournalFailed, j.compact(15, &src));
    }
    var j = try Journal.open(testing.allocator, testing.io, dd2, opts);
    defer j.close();
    try testing.expectEqual(@as(usize, 7), try countRecords(&j)); // events 15..20 + snap
}

test "open validates every referenced segment before deleting unreferenced ones" {
    var td: TestDir = .{};
    const dd = try td.make("jval");
    defer td.remove();
    const opts: Options = .{ .segment_max = 64 };
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, opts);
        defer j.close();
        for (0..4) |_| _ = try j.appendDurable(.event, "0123456789abcdef0123456789");
        // An unreferenced leftover that a broken set might still need.
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        try appendFrame(testing.allocator, &out, .event, 99, "spare");
        try fsutil.atomicWrite(testing.io, j.dir, "seg-00000000000000ff.log", out.items);
        try j.dir.deleteFile(testing.io, "seg-0000000000000002.log"); // referenced
    }
    var diag: fsutil.Diag = .{};
    var o = opts;
    o.diag = &diag;
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, o));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "missing") != null);
    var pb: [128]u8 = undefined;
    _ = try Dir.cwd().statFile(testing.io, segPath(&pb, dd, 0xff), .{});
}

test "records larger than segment_max are rejected; segments never exceed it" {
    var td: TestDir = .{};
    const dd = try td.make("jbig1");
    defer td.remove();
    const opts: Options = .{ .segment_max = 64, .sync_interval_ms = 60_000, .sync_bytes = 1 << 20 };
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, opts);
        defer j.close();
        const big: [64]u8 = @splat('B');
        try testing.expectError(error.RecordTooLarge, j.append(&big));
        try testing.expectError(error.RecordTooLarge, j.append(big[0 .. 64 - header_len + 1]));
        _ = try j.append(big[0 .. 64 - header_len]); // exactly one segment
        for (0..9) |_| _ = try j.append("0123456789abcdef0123456789");
        try j.sync();
        var src: SliceSource = .{ .recs = &.{.{ .seq = 0, .kind = .meta, .bytes = &big }} };
        try testing.expectError(error.RecordTooLarge, j.compact(1, &src));
        try testing.expectEqual(@as(usize, 10), try countRecords(&j));
        var di = j.dir.iterate();
        while (try di.next(testing.io)) |e| {
            if (!std.mem.startsWith(u8, e.name, "seg-")) continue;
            const st = try j.dir.statFile(testing.io, e.name, .{});
            try testing.expect(st.size <= opts.segment_max);
        }
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, opts);
    defer j.close();
    try testing.expectEqual(@as(usize, 10), try countRecords(&j));
}

test "bit flip in the last synced frame is Corrupt, not a torn tail" {
    var td: TestDir = .{};
    const dd = try td.make("jflip");
    defer td.remove();
    var len: u64 = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..3) |_| _ = try j.appendDurable(.event, "payload!");
        len = j.file_off;
    }
    var pb: [128]u8 = undefined;
    {
        const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{ .mode = .read_write });
        defer f.close(testing.io);
        var b: [1]u8 = undefined;
        _ = try f.readPositionalAll(testing.io, &b, len - 1);
        b[0] ^= 0x04; // one bit in the last frame's payload
        try f.writePositionalAll(testing.io, &b, len - 1);
    }
    var diag: fsutil.Diag = .{};
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{ .diag = &diag }));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "committed") != null);
    // Nothing was truncated.
    const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{});
    defer f.close(testing.io);
    try testing.expectEqual(len, try f.length(testing.io));
}

test "a newest segment shorter than its committed length is Corrupt" {
    var td: TestDir = .{};
    const dd = try td.make("jshort");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..3) |_| _ = try j.appendDurable(.event, "payload!");
    }
    var pb: [128]u8 = undefined;
    {
        // Drop exactly the last whole frame: frame-aligned, so only the
        // boundary can tell.
        const f = try Dir.cwd().openFile(testing.io, segPath(&pb, dd, 1), .{ .mode = .read_write });
        defer f.close(testing.io);
        try f.setLength(testing.io, 2 * (header_len + 8));
    }
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{}));
}

test "a failing read is an error, never a torn tail" {
    var td: TestDir = .{};
    const dd = try td.make("jrd");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..3) |_| _ = try j.appendDurable(.event, "payload!");
        j.faults.point = .journal_read;
        try testing.expectError(error.InjectedFault, countRecords(&j));
        j.faults.point = .none;
    }
    try testing.expectError(error.InjectedFault, Journal.open(testing.allocator, testing.io, dd, .{ .faults = .{ .point = .journal_read } }));
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(usize, 3), try countRecords(&j));
    try testing.expectEqual(@as(u64, 0), j.stats.repaired_bytes);
}

test "a failed flush blocks appends until sync succeeds; pending stays bounded" {
    var td: TestDir = .{};
    const dd = try td.make("jwf");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{ .sync_interval_ms = 60_000 });
        defer j.close();
        _ = try j.append("a");
        j.faults.point = .journal_write;
        try testing.expectError(error.InjectedFault, j.sync());
        try testing.expectEqual(Health.blocked, j.healthState());
        const pend = j.pending();
        for (0..100) |_| try testing.expectError(error.JournalFailed, j.append("more"));
        try testing.expectEqual(pend, j.pending());
        j.faults.point = .none;
        try j.sync();
        try testing.expectEqual(Health.ok, j.healthState());
        _ = try j.appendDurable(.event, "b");
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(usize, 2), try countRecords(&j));
}

test "a blocked journal recovers on the next append once the write succeeds (no explicit sync, no restart)" {
    var td: TestDir = .{};
    const dd = try td.make("jwr");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{ .sync_interval_ms = 60_000 });
        defer j.close();
        _ = try j.append("a");
        j.faults.point = .journal_write;
        try testing.expectError(error.InjectedFault, j.sync());
        try testing.expectError(error.JournalFailed, j.append("refused"));
        try testing.expectEqual(Health.blocked, j.healthState());
        // Space freed: the next write retries the held batch, then appends.
        j.faults.point = .none;
        _ = try j.appendDurable(.event, "b");
        try testing.expectEqual(Health.ok, j.healthState());
    }
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    // "a" and "b" exactly once each; the refused append never landed.
    try testing.expectEqual(@as(usize, 2), try countRecords(&j));
}

fn markerBytes(dd: []const u8, out: *[marker_file_max]u8) ![]u8 {
    var pb: [128]u8 = undefined;
    const f = try Dir.cwd().openFile(testing.io, try std.fmt.bufPrint(&pb, "{s}/journal/" ++ commit_name, .{dd}), .{});
    defer f.close(testing.io);
    const n = try f.readPositionalAll(testing.io, out, 0);
    return out[0..n];
}

fn diskMarker(dd: []const u8) !?Boundary {
    var b: [marker_file_max]u8 = undefined;
    return parseMarker(try markerBytes(dd, &b));
}

fn patchFile(path: []const u8, off: u64, bytes: []const u8) !void {
    const f = try Dir.cwd().openFile(testing.io, path, .{ .mode = .read_write });
    defer f.close(testing.io);
    try f.writePositionalAll(testing.io, bytes, off);
}

fn fileLen(path: []const u8) !u64 {
    const f = try Dir.cwd().openFile(testing.io, path, .{});
    defer f.close(testing.io);
    return f.length(testing.io);
}

test "h-c4: every acknowledged batch is inside the fsynced COMMIT boundary" {
    var td: TestDir = .{};
    const dd = try td.make("jack");
    defer td.remove();
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{ .segment_max = 128 });
        defer j.close();
        // A fresh journal already has a durable boundary.
        const b0 = (try diskMarker(dd)).?;
        try testing.expectEqual(@as(u64, 1), b0.gen);
        try testing.expectEqual(@as(u64, 0), b0.off);
        for (0..6) |_| {
            _ = try j.appendDurable(.event, "0123456789abcdef0123456789abcdef");
            const b = (try diskMarker(dd)).?;
            try testing.expectEqual(j.gen, b.gen);
            try testing.expectEqual(j.file_off, b.off);
        }
        try testing.expect(j.gens.items.len > 1); // rotation moved it too
        // A failed marker update is never an acknowledgement.
        j.faults.point = .marker_write;
        try testing.expectError(error.JournalFailed, j.appendDurable(.event, "unacked"));
        try testing.expectEqual(Health.failed, j.healthState());
        j.faults.point = .none;
    }
    // The unacknowledged batch was durable but lies past the certain
    // boundary: reopen drops it (b3: never accepted, never fatal).
    var j = try Journal.open(testing.allocator, testing.io, dd, .{ .segment_max = 128 });
    defer j.close();
    try testing.expectEqual(@as(usize, 6), try countRecords(&j));
    try testing.expectEqual(j.file_off, (try diskMarker(dd)).?.off);
}

test "h-c4: open fsyncs the recovered segment before COMMIT covers it" {
    var td: TestDir = .{};
    const dd = try td.make("jopen");
    defer td.remove();
    var len: u64 = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..2) |_| _ = try j.appendDurable(.event, "payload!");
        len = j.file_off;
    }
    // A process wrote one more frame and died before its fsync.
    var pb: [128]u8 = undefined;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try appendFrame(testing.allocator, &out, .event, 3, "unsynced");
    try patchFile(segPath(&pb, dd, 1), len, out.items);
    // Under a certain boundary that frame was never acknowledged: dropped,
    // nothing fsynced or written to COMMIT.
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{ .faults = .{ .point = .open_sync } });
        defer j.close();
        try testing.expectEqual(@as(usize, 2), try countRecords(&j));
        try testing.expectEqual(@as(u64, out.items.len), j.stats.repaired_bytes);
    }
    // With the newest slot damaged (ambiguous) the frame is kept, and open
    // fsyncs it before a fresh slot covers it.
    try patchFile(segPath(&pb, dd, 1), len, out.items);
    var mp: [128]u8 = undefined;
    const mpath = try std.fmt.bufPrint(&mp, "{s}/journal/" ++ commit_name, .{dd});
    const newest = (try diskMarker(dd)).?;
    try patchFile(mpath, (newest.ctr % 2) * slot_stride + 16, "\xde\xad\xbe");
    len = (try diskMarker(dd)).?.off;
    try testing.expectEqual(@as(u64, 2) * (header_len + 8) - (header_len + 8), len);
    var out1: std.ArrayList(u8) = .empty;
    defer out1.deinit(testing.allocator);
    try appendFrame(testing.allocator, &out1, .event, 2, "payload!");
    try out1.appendSlice(testing.allocator, out.items);
    out.clearRetainingCapacity();
    try out.appendSlice(testing.allocator, out1.items);
    var before: [marker_file_max]u8 = undefined;
    const mb = try testing.allocator.dupe(u8, try markerBytes(dd, &before));
    defer testing.allocator.free(mb);
    // If that fsync fails, open fails and COMMIT does not move.
    try testing.expectError(error.InjectedFault, Journal.open(testing.allocator, testing.io, dd, .{ .faults = .{ .point = .open_sync } }));
    var after: [marker_file_max]u8 = undefined;
    try testing.expectEqualSlices(u8, mb, try markerBytes(dd, &after));
    try testing.expectEqual(len, (try diskMarker(dd)).?.off);
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(len + out.items.len, (try diskMarker(dd)).?.off);
    try testing.expectEqual(@as(usize, 3), try countRecords(&j));
}

test "h-c4: a torn COMMIT slot falls back to the previous one; no valid slot fails closed" {
    var td: TestDir = .{};
    const dd = try td.make("jtorn");
    defer td.remove();
    var len: u64 = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..3) |_| _ = try j.appendDurable(.event, "payload!");
        len = j.file_off;
    }
    var mp: [128]u8 = undefined;
    const mpath = try std.fmt.bufPrint(&mp, "{s}/journal/" ++ commit_name, .{dd});
    var pb: [128]u8 = undefined;
    const spath = segPath(&pb, dd, 1);
    const newest = (try diskMarker(dd)).?;
    // Tear the newest slot: the older slot (the previous batch) is used.
    try patchFile(mpath, (newest.ctr % 2) * slot_stride + 16, "\xde\xad\xbe");
    const older = (try diskMarker(dd)).?;
    try testing.expectEqual(newest.ctr - 1, older.ctr);
    try testing.expect(older.off < len);
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        try testing.expectEqual(@as(usize, 3), try countRecords(&j));
        try testing.expectEqual(@as(u64, 0), j.stats.repaired_bytes);
    }
    // Both slots damaged plus a bad last frame: refuse to truncate.
    try patchFile(mpath, 0, &([_]u8{0xee} ** marker_slot));
    try patchFile(mpath, slot_stride, &([_]u8{0xee} ** marker_slot));
    var b: [1]u8 = undefined;
    {
        const f = try Dir.cwd().openFile(testing.io, spath, .{});
        defer f.close(testing.io);
        _ = try f.readPositionalAll(testing.io, &b, len - 1);
    }
    b[0] ^= 0x10;
    try patchFile(spath, len - 1, &b);
    var diag: fsutil.Diag = .{};
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{ .diag = &diag }));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "no valid COMMIT") != null);
    try testing.expectEqual(len, try fileLen(spath));
    // A clean journal with an unreadable COMMIT still opens and rewrites it.
    b[0] ^= 0x10;
    try patchFile(spath, len - 1, &b);
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(usize, 3), try countRecords(&j));
    try testing.expectEqual(len, (try diskMarker(dd)).?.off);
}

test "h-c4: COMMIT newer than MANIFEST is Corrupt; a legacy PJC1 marker is honoured" {
    var td: TestDir = .{};
    const dd = try td.make("jleg");
    defer td.remove();
    var len: u64 = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..3) |_| _ = try j.appendDurable(.event, "payload!");
        len = j.file_off;
    }
    var mp: [128]u8 = undefined;
    const mpath = try std.fmt.bufPrint(&mp, "{s}/journal/" ++ commit_name, .{dd});
    var slot: [marker_slot]u8 = undefined;
    encodeMarker(&slot, 1000, 9, 0);
    try patchFile(mpath, 0, &slot);
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{}));
    // Legacy single record at the full length: a bit flip in the last frame
    // stays Corrupt (inside the boundary), never a torn tail.
    try setFileLen(mpath, 0);
    try patchFile(mpath, 0, &legacyMarker(1, len));
    const lb = (try diskMarker(dd)).?;
    try testing.expectEqual(len, lb.off);
    var pb: [128]u8 = undefined;
    const spath = segPath(&pb, dd, 1);
    try patchFile(spath, len - 2, "\x7f");
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{}));
    try testing.expectEqual(len, try fileLen(spath));
}

fn setFileLen(path: []const u8, n: u64) !void {
    const f = try Dir.cwd().openFile(testing.io, path, .{ .mode = .read_write });
    defer f.close(testing.io);
    try f.setLength(testing.io, n);
}

fn legacyMarker(gen: u64, off: u64) [legacy_marker_len]u8 {
    var leg: [legacy_marker_len]u8 = undefined;
    @memcpy(leg[0..4], "PJC1");
    std.mem.writeInt(u64, leg[4..12], gen, .little);
    std.mem.writeInt(u64, leg[12..20], off, .little);
    std.mem.writeInt(u32, leg[20..24], std.hash.Crc32.hash(leg[0..20]), .little);
    return leg;
}

fn flipSegByte(path: []const u8, off: u64) !void {
    var b: [1]u8 = undefined;
    {
        const f = try Dir.cwd().openFile(testing.io, path, .{});
        defer f.close(testing.io);
        _ = try f.readPositionalAll(testing.io, &b, off);
    }
    b[0] ^= 0x10;
    try patchFile(path, off, &b);
}

fn diskMarkerState(dd: []const u8) !MarkerState {
    var b: [marker_file_max]u8 = undefined;
    return parseMarkerState(try markerBytes(dd, &b));
}

test "h2-c4: COMMIT slots live in separate 4 KiB blocks; the older 64-byte layout still reads" {
    var td: TestDir = .{};
    const dd = try td.make("jlayout");
    defer td.remove();
    var mp: [128]u8 = undefined;
    const mpath = try std.fmt.bufPrint(&mp, "{s}/journal/" ++ commit_name, .{dd});
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        // Fresh (b3): both slots written (counters 1 and 2), zeros between.
        try testing.expectEqual(@as(u64, marker_file_max), try fileLen(mpath));
        const st = try diskMarkerState(dd);
        try testing.expect(st.certain);
        try testing.expectEqual(@as(u64, 2), st.boundary.?.ctr);
        _ = try j.appendDurable(.event, "x");
        var b: [marker_file_max]u8 = undefined;
        const bytes = try markerBytes(dd, &b);
        try testing.expectEqualStrings("PJC2", bytes[0..4]);
        try testing.expectEqualStrings("PJC2", bytes[slot_stride..][0..4]);
        try testing.expect(std.mem.allEqual(u8, bytes[marker_slot..slot_stride], 0));
        try testing.expect((try diskMarkerState(dd)).certain);
    }
    // Older layout: slot 1 at byte 32 in a 64-byte file.
    var old: [2 * marker_slot]u8 = undefined;
    encodeMarker(old[0..marker_slot], 4, 1, 0);
    var s1: [marker_slot]u8 = undefined;
    encodeMarker(&s1, 5, 1, 0);
    @memcpy(old[marker_slot..], &s1);
    const st = parseMarkerState(&old);
    try testing.expect(st.certain);
    try testing.expectEqual(@as(u64, 5), st.boundary.?.ctr);
    // Non-adjacent counters, or a counter in the wrong slot, are not certain.
    encodeMarker(old[0..marker_slot], 2, 1, 0);
    try testing.expect(!parseMarkerState(&old).certain);
    encodeMarker(old[0..marker_slot], 7, 1, 0);
    try testing.expectEqual(@as(u64, 5), parseMarkerState(&old).boundary.?.ctr);
    try testing.expect(!parseMarkerState(&old).certain);
}

test "h2-c4: damaged newest COMMIT slot + damaged last frame fails closed (older slot never cuts)" {
    var td: TestDir = .{};
    const dd = try td.make("jamb");
    defer td.remove();
    var len: u64 = 0;
    var prev_len: u64 = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..2) |_| _ = try j.appendDurable(.event, "payload!");
        prev_len = j.file_off;
        _ = try j.appendDurable(.event, "acknowledged");
        len = j.file_off;
    }
    var mp: [128]u8 = undefined;
    const mpath = try std.fmt.bufPrint(&mp, "{s}/journal/" ++ commit_name, .{dd});
    var pb: [128]u8 = undefined;
    const spath = segPath(&pb, dd, 1);
    const newest = (try diskMarker(dd)).?;
    try testing.expectEqual(len, newest.off);
    const newest_at = (newest.ctr % 2) * slot_stride;
    var saved: [marker_slot]u8 = undefined;
    {
        var b: [marker_file_max]u8 = undefined;
        @memcpy(&saved, (try markerBytes(dd, &b))[newest_at..][0..marker_slot]);
    }
    // The acknowledged last frame is damaged: inside the boundary, Corrupt.
    try flipSegByte(spath, len - 1);
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{}));
    // Damage the newest slot too: the older slot (boundary = previous batch)
    // would make that frame look like a torn tail. It must not be cut.
    const variants = [_][]const u8{ "\xde\xad\xbe", &([_]u8{0} ** marker_slot) };
    for (variants) |v| {
        try patchFile(mpath, newest_at + if (v.len == marker_slot) @as(u64, 0) else 16, v);
        const st = try diskMarkerState(dd);
        try testing.expectEqual(prev_len, st.boundary.?.off);
        try testing.expect(!st.certain);
        var diag: fsutil.Diag = .{};
        try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{ .diag = &diag }));
        try testing.expect(std.mem.indexOf(u8, diag.message(), "ambiguous COMMIT") != null);
        try testing.expectEqual(len, try fileLen(spath));
        try patchFile(mpath, newest_at, &saved);
    }
    // Ambiguous COMMIT but no bad tail: opens, keeps everything, and leaves
    // both slots valid and adjacent (certain).
    try patchFile(mpath, newest_at + 16, "\xde\xad\xbe");
    try flipSegByte(spath, len - 1);
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        try testing.expectEqual(@as(usize, 3), try countRecords(&j));
    }
    const st = try diskMarkerState(dd);
    try testing.expect(st.certain);
    try testing.expectEqual(len, st.boundary.?.off);
    // A real torn tail under a certain boundary is still repaired.
    try patchFile(spath, len, "\x40\x00\x00\x00garbage");
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(u64, 11), j.stats.repaired_bytes);
    try testing.expectEqual(@as(usize, 3), try countRecords(&j));
}

test "h2-c4: a legacy PJC1 boundary lagging a damaged PJC2 slot fails closed" {
    var td: TestDir = .{};
    const dd = try td.make("jpjc1");
    defer td.remove();
    var len: u64 = 0;
    var prev_len: u64 = 0;
    {
        var j = try Journal.open(testing.allocator, testing.io, dd, .{});
        defer j.close();
        for (0..2) |_| _ = try j.appendDurable(.event, "payload!");
        prev_len = j.file_off;
        _ = try j.appendDurable(.event, "acknowledged");
        len = j.file_off;
    }
    var mp: [128]u8 = undefined;
    const mpath = try std.fmt.bufPrint(&mp, "{s}/journal/" ++ commit_name, .{dd});
    var pb: [128]u8 = undefined;
    const spath = segPath(&pb, dd, 1);
    // An upgraded file: PJC1 (older boundary) in slot 0, the first PJC2
    // write (counter 1, the real boundary) in slot 1.
    try setFileLen(mpath, 0);
    try patchFile(mpath, 0, &legacyMarker(1, prev_len));
    var s1: [marker_slot]u8 = undefined;
    encodeMarker(&s1, 1, 1, len);
    try patchFile(mpath, slot_stride, &s1);
    try testing.expect((try diskMarkerState(dd)).certain);
    try testing.expectEqual(len, (try diskMarker(dd)).?.off);
    // Damage slot 1 and the last frame: PJC1 alone would cut it.
    try patchFile(mpath, slot_stride + 16, "\xde\xad\xbe");
    try flipSegByte(spath, len - 1);
    try testing.expect(!(try diskMarkerState(dd)).certain);
    try testing.expectError(error.Corrupt, Journal.open(testing.allocator, testing.io, dd, .{}));
    try testing.expectEqual(len, try fileLen(spath));
    // A legacy file on its own (nothing in slot 1) is certain: a genuine torn
    // tail past it is still repaired.
    try flipSegByte(spath, len - 1);
    try setFileLen(mpath, 0);
    try patchFile(mpath, 0, &legacyMarker(1, len));
    try testing.expect((try diskMarkerState(dd)).certain);
    try patchFile(spath, len, "\x40\x00\x00\x00garbage");
    var j = try Journal.open(testing.allocator, testing.io, dd, .{});
    defer j.close();
    try testing.expectEqual(@as(u64, 11), j.stats.repaired_bytes);
    try testing.expectEqual(@as(usize, 3), try countRecords(&j));
}
