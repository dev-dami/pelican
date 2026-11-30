//! Checkpoints: session blob + an mtime/size manifest of the instance's
//! session/, workspace/ and upper/ trees. Incremental: each checkpoint diffs
//! the new manifest against the previous one and records only what changed;
//! an unchanged session blob is not rewritten.
//!
//! Generation files are immutable once renamed into place:
//!   session.<gen>    agent session blob (opaque); reused by later gens
//!   manifest.<gen>   "<k> <size> <mtime_ns>\t<path>\n" per entry
//!   delta.<gen>      "+|~|- <path>\n" changes since the previous gen
//!   checkpoint.json  Info: the single commit point (current gen + the
//!                    previous one, each with size+crc of its session,
//!                    manifest and delta files)
//! Write order: blobs (tmp+fsync+rename) -> dir fsync -> checkpoint.json
//! (tmp+fsync+rename+dir fsync) -> GC. Load validates the referenced files
//! (size + crc) and falls back to the previous generation when the current
//! one is damaged. An I/O error while reading the predecessor is returned,
//! never mistaken for "no predecessor". `prev` is always the newest
//! validated generation, and GC deletes only generations older than both
//! the new current one and that predecessor.
//!
//! Hostile trees: entries and the aggregate bytes of their path keys are
//! capped (`max_entries`, `max_key_bytes`). Past either cap the checkpoint
//! still commits, but as `incomplete`: session blob only, an empty
//! manifest/delta, no workspace snapshot. Eviction and resume keep working;
//! the next checkpoint does a full walk. Byte totals count allocated blocks
//! (st_blocks), so a sparse file costs what it occupies.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const fsutil = @import("fsutil.zig");

/// Trees covered by the manifest, relative to the instance dir.
pub const trees = [_][]const u8{ "session", "workspace", "upper" };
pub const info_name = "checkpoint.json";

pub const Options = struct {
    /// Most manifest entries a checkpoint will record (bounds RAM: the
    /// previous manifest is held as a map while the new one streams out).
    max_entries: u32 = 200_000,
    /// Aggregate bytes of the path keys a manifest may hold (RAM bound for
    /// the previous-manifest map).
    max_key_bytes: u64 = 64 * 1024 * 1024,
    faults: fsutil.Faults = .{},
};

/// One committed generation and the checksums of its files.
pub const Gen = struct {
    generation: u64 = 0,
    cursor: u64 = 0,
    /// Generation whose session.<n> holds the blob; 0 = no blob.
    session_gen: u64 = 0,
    session_len: u64 = 0,
    session_crc: u32 = 0,
    manifest_len: u64 = 0,
    manifest_crc: u32 = 0,
    /// delta.<gen> was written with a checksum (v3+).
    delta: bool = false,
    delta_len: u64 = 0,
    delta_crc: u32 = 0,
    /// No workspace snapshot (a cap was hit); session only.
    incomplete: bool = false,
};

pub const Info = struct {
    v: u32 = 3,
    generation: u64 = 0,
    cursor: u64 = 0,
    ts_ms: i64 = 0,
    session_gen: u64 = 0,
    session_len: u64 = 0,
    session_crc: u32 = 0,
    manifest_len: u64 = 0,
    manifest_crc: u32 = 0,
    delta: bool = false,
    delta_len: u64 = 0,
    delta_crc: u32 = 0,
    /// A cap was hit: session blob only, no workspace snapshot.
    incomplete: bool = false,
    files: u64 = 0,
    /// Allocated bytes (st_blocks * 512) of the files in the manifest.
    bytes: u64 = 0,
    added: u64 = 0,
    changed: u64 = 0,
    removed: u64 = 0,
    prev: ?Gen = null,

    pub fn current(self: *const Info) Gen {
        return .{
            .generation = self.generation,
            .cursor = self.cursor,
            .session_gen = self.session_gen,
            .session_len = self.session_len,
            .session_crc = self.session_crc,
            .manifest_len = self.manifest_len,
            .manifest_crc = self.manifest_crc,
            .delta = self.delta,
            .delta_len = self.delta_len,
            .delta_crc = self.delta_crc,
            .incomplete = self.incomplete,
        };
    }
};

/// Oldest cursor a resume may start from: the current generation's or,
/// since resolve can fall back to it, the predecessor's.
pub fn oldestCursor(info: Info) u64 {
    return if (info.prev) |p| @min(info.cursor, p.cursor) else info.cursor;
}

/// The generation `resolve` found intact.
pub const Resolved = struct {
    gen: Gen,
    /// The current generation was damaged; this is the previous one.
    fell_back: bool = false,
};

pub fn genName(buf: []u8, comptime kind: []const u8, gen: u64) []const u8 {
    return std.fmt.bufPrint(buf, kind ++ ".{d}", .{gen}) catch unreachable;
}

fn kindChar(k: fsutil.Kind) u8 {
    return switch (k) {
        .dir => 'd',
        .symlink => 'l',
        .file => 'f',
        .other => 'o',
    };
}

/// Escape '%', '\n', '\t' so a path is one manifest field.
fn writeEscaped(w: *Io.Writer, p: []const u8) !void {
    for (p) |c| switch (c) {
        '%' => try w.writeAll("%25"),
        '\n' => try w.writeAll("%0A"),
        '\t' => try w.writeAll("%09"),
        else => try w.writeByte(c),
    };
}

pub fn readInfo(io: Io, gpa: std.mem.Allocator, inst: Dir) !?Info {
    const text = inst.readFileAlloc(io, info_name, gpa, .limited(64 * 1024)) catch |e| switch (e) {
        error.FileNotFound => return null,
        else => return e,
    };
    defer gpa.free(text);
    // Out of memory is not damage: a caller treats Corrupt as "no usable
    // checkpoint", which must never happen for a readable file.
    const p = std.json.parseFromSlice(Info, gpa, text, .{ .ignore_unknown_fields = true }) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Corrupt,
    };
    defer p.deinit();
    return p.value;
}

/// Length and crc32 of `inst/name`, streamed.
fn fileCrc(io: Io, inst: Dir, name: []const u8, faults: fsutil.Faults) !struct { len: u64, crc: u32 } {
    try faults.hit(.ckpt_read);
    const f = try inst.openFile(io, name, .{});
    defer f.close(io);
    var buf: [64 * 1024]u8 = undefined;
    var crc = std.hash.Crc32.init();
    var off: u64 = 0;
    while (true) {
        const n = try f.readPositionalAll(io, &buf, off);
        crc.update(buf[0..n]);
        off += n;
        if (n < buf.len) break;
    }
    return .{ .len = off, .crc = crc.final() };
}

/// Missing or mismatching files = damaged (false); any other read error is
/// returned, so a transient I/O failure never looks like damage.
fn genIntact(io: Io, inst: Dir, g: Gen, faults: fsutil.Faults) !bool {
    var nb: [48]u8 = undefined;
    if (g.session_gen != 0) {
        const c = fileCrc(io, inst, genName(&nb, "session", g.session_gen), faults) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        if (c.len != g.session_len or c.crc != g.session_crc) return false;
    }
    const m = fileCrc(io, inst, genName(&nb, "manifest", g.generation), faults) catch |e| switch (e) {
        error.FileNotFound => return false,
        else => return e,
    };
    if (m.len != g.manifest_len or m.crc != g.manifest_crc) return false;
    if (g.delta) {
        const d = fileCrc(io, inst, genName(&nb, "delta", g.generation), faults) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        if (d.len != g.delta_len or d.crc != g.delta_crc) return false;
    }
    return true;
}

/// The newest intact generation, or null if never checkpointed.
/// error.Corrupt if checkpoint.json exists but no generation is intact.
pub fn resolve(io: Io, gpa: std.mem.Allocator, inst: Dir) !?Resolved {
    return resolveOpts(io, gpa, inst, .{});
}

pub fn resolveOpts(io: Io, gpa: std.mem.Allocator, inst: Dir, faults: fsutil.Faults) !?Resolved {
    const info = (try readInfo(io, gpa, inst)) orelse return null;
    return try resolveInfo(io, inst, info, faults);
}

fn resolveInfo(io: Io, inst: Dir, info: Info, faults: fsutil.Faults) !Resolved {
    if (try genIntact(io, inst, info.current(), faults)) return .{ .gen = info.current() };
    if (info.prev) |p| if (try genIntact(io, inst, p, faults)) return .{ .gen = p, .fell_back = true };
    return error.Corrupt;
}

/// Session blob of the newest intact checkpoint ("" if none), re-checked
/// against its crc, allocated with `gpa`.
pub fn readSession(io: Io, gpa: std.mem.Allocator, inst: Dir, max: usize) ![]u8 {
    const r = (try resolve(io, gpa, inst)) orelse {
        if (try readInfo(io, gpa, inst) == null) if (try uncommittedSession(io, gpa, inst, max)) |b| return b;
        return gpa.dupe(u8, "");
    };
    return readSessionGen(io, gpa, inst, r.gen, max);
}

/// With no checkpoint.json at all, the newest session.<n> a first
/// checkpoint renamed into place before it was killed short of its commit
/// (spawn persists the launch spec that way). Generation files are
/// tmp+fsync+rename, so a visible one is whole. Null when there is none.
fn uncommittedSession(io: Io, gpa: std.mem.Allocator, inst: Dir, max: usize) !?[]u8 {
    var best: u64 = 0;
    var it = inst.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file or !std.mem.startsWith(u8, e.name, "session.")) continue;
        const g = std.fmt.parseInt(u64, e.name["session.".len..], 10) catch continue;
        best = @max(best, g);
    }
    if (best == 0) return null;
    var nb: [48]u8 = undefined;
    return inst.readFileAlloc(io, genName(&nb, "session", best), gpa, .limited(max)) catch |e| switch (e) {
        error.StreamTooLong => error.QuotaExceeded,
        else => e,
    };
}

pub fn readSessionGen(io: Io, gpa: std.mem.Allocator, inst: Dir, g: Gen, max: usize) ![]u8 {
    if (g.session_gen == 0) return gpa.dupe(u8, "");
    if (g.session_len >= max) return error.QuotaExceeded;
    var nb: [48]u8 = undefined;
    const blob = try inst.readFileAlloc(io, genName(&nb, "session", g.session_gen), gpa, .limited(max));
    errdefer gpa.free(blob);
    if (blob.len != g.session_len or std.hash.Crc32.hash(blob) != g.session_crc) return error.Corrupt;
    return blob;
}

/// Write a generation file: tmp + fsync + rename (dir fsync left to caller).
fn writeGenFile(io: Io, inst: Dir, name: []const u8, bytes: []const u8) !void {
    try fsutil.atomicWriteOpts(io, inst, name, bytes, .file);
}

const Entry = struct { size: u64, mtime: i96, kind: u8 };
const Manifest = std.StringHashMapUnmanaged(Entry);

/// Load a (validated) previous manifest into a map, capped at `max`
/// entries (TooManyFiles) and `max_key_bytes` of keys (TooLarge).
fn loadManifest(io: Io, arena: std.mem.Allocator, inst: Dir, name: []const u8, max: u32, max_key_bytes: u64) !Manifest {
    var m: Manifest = .empty;
    var key_bytes: u64 = 0;
    const f = try inst.openFile(io, name, .{});
    defer f.close(io);
    var rb: [64 * 1024]u8 = undefined;
    var r = f.reader(io, &rb);
    while (r.interface.takeDelimiter('\n') catch |e| switch (e) {
        error.StreamTooLong => return error.Corrupt,
        else => return e,
    }) |line| {
        if (line.len == 0) continue;
        if (m.count() >= max) return error.TooManyFiles;
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return error.Corrupt;
        var it = std.mem.tokenizeScalar(u8, line[0..tab], ' ');
        const k = it.next() orelse return error.Corrupt;
        const size = std.fmt.parseInt(u64, it.next() orelse return error.Corrupt, 10) catch return error.Corrupt;
        const mt = std.fmt.parseInt(i96, it.next() orelse return error.Corrupt, 10) catch return error.Corrupt;
        if (k.len != 1) return error.Corrupt;
        key_bytes += line.len - tab - 1;
        if (key_bytes > max_key_bytes) return error.TooLarge;
        // Keys stay escaped; new entries are compared after escaping too.
        try m.put(arena, try arena.dupe(u8, line[tab + 1 ..]), .{ .size = size, .mtime = mt, .kind = k[0] });
    }
    return m;
}

/// A tmp file written through a buffer, with a running crc.
const OutFile = struct {
    file: Io.File,
    w: Io.File.Writer,
    crc: std.hash.Crc32 = .init(),
    len: u64 = 0,

    fn put(self: *OutFile, bytes: []const u8) !void {
        self.crc.update(bytes);
        self.len += bytes.len;
        self.w.interface.writeAll(bytes) catch |e| return self.cause(e);
    }

    /// The file error behind a generic WriteFailed (ENOSPC reads "no
    /// space left on device", not WriteFailed).
    fn cause(self: *OutFile, e: anyerror) anyerror {
        if (e == error.WriteFailed) if (self.w.err) |fe| return fe;
        return e;
    }

    fn done(self: *OutFile, io: Io) !void {
        self.w.interface.flush() catch |e| return self.cause(e);
        try self.file.sync(io);
    }

    /// Drop everything written so far (incomplete checkpoint).
    fn reset(self: *OutFile, io: Io, buf: []u8) !void {
        self.w.interface.flush() catch |e| return self.cause(e);
        try self.file.setLength(io, 0);
        self.w = self.file.writer(io, buf);
        self.crc = .init();
        self.len = 0;
    }
};

/// Take a checkpoint of the instance dir `inst`. The generation is
/// max(min_generation, previous + 1). `session` null keeps the previous
/// blob. Returns the committed Info.
pub fn write(io: Io, gpa: std.mem.Allocator, inst: Dir, min_generation: u64, session: ?[]const u8, cursor: u64, now_ms: i64, opts: Options) !Info {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A damaged history (Corrupt) just means a full checkpoint; an I/O
    // error is returned, so it never silently drops the predecessor.
    var info_corrupt = false;
    const raw = readInfo(io, gpa, inst) catch |e| switch (e) {
        error.Corrupt => blk: {
            info_corrupt = true;
            break :blk null;
        },
        else => return e,
    };
    const prev: ?Gen = if (raw) |ri| (if (resolveInfo(io, inst, ri, opts.faults)) |r| r.gen else |e| switch (e) {
        error.Corrupt => null,
        else => return e,
    }) else null;
    var generation = min_generation;
    if (raw) |ri| generation = @max(generation, ri.generation + 1);
    if (prev) |p| generation = @max(generation, p.generation + 1);
    var info: Info = .{ .generation = generation, .cursor = cursor, .ts_ms = now_ms, .prev = prev };
    if (prev) |p| {
        info.session_gen = p.session_gen;
        info.session_len = p.session_len;
        info.session_crc = p.session_crc;
    }

    var nb: [48]u8 = undefined;
    // "Keep the previous blob" with nothing committed yet: keep the one an
    // interrupted first checkpoint left (or the spec would be lost). Only when
    // checkpoint.json is absent: a malformed one may hide a committed history
    // whose newer session.<n> was abandoned, which must not be republished
    // (codex r125).
    const orphan: ?[]u8 = if (session == null and raw == null and !info_corrupt) try uncommittedSession(io, arena, inst, std.math.maxInt(u32)) else null;
    if (session orelse orphan) |blob| {
        const crc = std.hash.Crc32.hash(blob);
        const same = prev != null and prev.?.session_gen != 0 and prev.?.session_len == blob.len and prev.?.session_crc == crc;
        if (!same) {
            try opts.faults.hit(.ckpt_session);
            try writeGenFile(io, inst, genName(&nb, "session", generation), blob);
            info.session_gen = generation;
        }
        info.session_len = blob.len;
        info.session_crc = crc;
    }

    var incomplete = false;
    var old: Manifest = .empty;
    if (prev) |p| if (!p.incomplete) {
        old = loadManifest(io, arena, inst, genName(&nb, "manifest", p.generation), opts.max_entries, opts.max_key_bytes) catch |e| switch (e) {
            // Over a cap: this checkpoint would be too, so skip the walk.
            error.TooManyFiles, error.TooLarge => blk: {
                incomplete = true;
                break :blk .empty;
            },
            else => return e,
        };
    };

    try opts.faults.hit(.ckpt_manifest);
    var mb: [64 * 1024]u8 = undefined;
    var db: [16 * 1024]u8 = undefined;
    const mf = try inst.createFile(io, "manifest.tmp", .{ .truncate = true });
    defer mf.close(io);
    const df = try inst.createFile(io, "delta.tmp", .{ .truncate = true });
    defer df.close(io);
    var man: OutFile = .{ .file = mf, .w = mf.writer(io, &mb) };
    var delta: OutFile = .{ .file = df, .w = df.writer(io, &db) };

    var line: [Dir.max_path_bytes * 3 + 128]u8 = undefined;
    var key_bytes: u64 = 0;
    walk: for (trees) |t| {
        if (incomplete) break;
        var w = fsutil.Walker.init(gpa, io, inst, t, .{}) catch |e| switch (e) {
            error.FileNotFound => continue,
            else => return e,
        };
        defer w.deinit();
        while (try w.next()) |e| {
            var kw: Io.Writer = .fixed(&line);
            try kw.print("{s}/", .{t});
            try writeEscaped(&kw, e.path);
            const key = kw.buffered();
            key_bytes += key.len;
            if (info.files >= opts.max_entries or key_bytes > opts.max_key_bytes) {
                incomplete = true;
                break :walk;
            }
            const size: u64 = if (e.stat.kind == .dir) 0 else e.stat.size;
            const kc = kindChar(e.stat.kind);
            var lb: [96]u8 = undefined;
            try man.put(try std.fmt.bufPrint(&lb, "{c} {d} {d}\t", .{ kc, size, e.stat.mtime_ns }));
            try man.put(key);
            try man.put("\n");
            info.files += 1;
            if (e.stat.kind != .dir) info.bytes += e.stat.blocks * 512;
            if (old.fetchRemove(key)) |o| {
                if (o.value.size != size or o.value.mtime != e.stat.mtime_ns or o.value.kind != kc) {
                    info.changed += 1;
                    try delta.put("~ ");
                    try delta.put(key);
                    try delta.put("\n");
                }
            } else {
                info.added += 1;
                try delta.put("+ ");
                try delta.put(key);
                try delta.put("\n");
            }
        }
    }
    if (incomplete) {
        // No partial snapshot: an empty manifest/delta and the session only.
        try man.reset(io, &mb);
        try delta.reset(io, &db);
        info.incomplete = true;
        info.files = 0;
        info.bytes = 0;
        info.added = 0;
        info.changed = 0;
    } else {
        var rit = old.keyIterator();
        while (rit.next()) |k| {
            info.removed += 1;
            try delta.put("- ");
            try delta.put(k.*);
            try delta.put("\n");
        }
    }
    try man.done(io);
    try delta.done(io);
    info.manifest_len = man.len;
    info.manifest_crc = man.crc.final();
    info.delta = true;
    info.delta_len = delta.len;
    info.delta_crc = delta.crc.final();
    try Dir.rename(inst, "manifest.tmp", inst, genName(&nb, "manifest", generation), io);
    try opts.faults.hit(.ckpt_delta);
    try Dir.rename(inst, "delta.tmp", inst, genName(&nb, "delta", generation), io);

    try opts.faults.hit(.ckpt_dirsync);
    try fsutil.fsyncDir(inst);

    var js: Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(info, .{}, &js.writer);
    try opts.faults.hit(.ckpt_commit);
    // The commit point.
    try fsutil.atomicWrite(io, inst, info_name, js.written());

    try opts.faults.hit(.ckpt_gc);
    gc(io, inst, info) catch {};
    return info;
}

/// Delete generation files older than both the current generation and the
/// validated predecessor, unless one of them references them. Anything
/// newer than the predecessor (e.g. a damaged generation we fell back past)
/// stays until a later checkpoint moves the predecessor beyond it.
fn gc(io: Io, inst: Dir, info: Info) !void {
    var keep: [4]u64 = .{ info.generation, info.session_gen, 0, 0 };
    var limit = info.generation;
    if (info.prev) |p| {
        keep[2] = p.generation;
        keep[3] = p.session_gen;
        limit = @min(limit, p.generation);
    }
    var victims: [64][48]u8 = undefined;
    var vl: [64]usize = undefined;
    var nv: usize = 0;
    var it = inst.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file) continue;
        const dot = std.mem.lastIndexOfScalar(u8, e.name, '.') orelse continue;
        const base = e.name[0..dot];
        if (!std.mem.eql(u8, base, "session") and !std.mem.eql(u8, base, "manifest") and !std.mem.eql(u8, base, "delta")) continue;
        const g = std.fmt.parseInt(u64, e.name[dot + 1 ..], 10) catch continue;
        const is_session = std.mem.eql(u8, base, "session");
        const kept = g >= limit or (if (is_session) (g == keep[1] or g == keep[3]) else (g == keep[0] or g == keep[2]));
        if (kept or e.name.len > 48 or nv == victims.len) continue;
        @memcpy(victims[nv][0..e.name.len], e.name);
        vl[nv] = e.name.len;
        nv += 1;
    }
    for (0..nv) |i| inst.deleteFile(io, victims[i][0..vl[i]]) catch {};
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "checkpoint is incremental" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace/src");
    try tmp.dir.createDirPath(io, "upper");
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/src/a.zig", .data = "a" });
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/b%\tc", .data = "bb" });

    const c1 = try write(io, gpa, tmp.dir, 1, "sess-1", 10, 100, .{});
    try testing.expectEqual(@as(u64, 0), c1.changed);
    try testing.expect(c1.added >= 3); // dirs + 2 files

    const c2 = try write(io, gpa, tmp.dir, 2, "sess-1", 11, 200, .{});
    try testing.expectEqual(@as(u64, 0), c2.added + c2.changed + c2.removed);
    try testing.expectEqual(@as(u64, 1), c2.session_gen); // blob reused

    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/src/a.zig", .data = "aaaa" });
    try tmp.dir.deleteFile(io, "workspace/b%\tc");
    try tmp.dir.writeFile(io, .{ .sub_path = "upper/new", .data = "n" });
    const c3 = try write(io, gpa, tmp.dir, 3, null, 12, 300, .{});
    try testing.expectEqual(@as(u64, 1), c3.added);
    try testing.expect(c3.changed >= 1); // a.zig (+ its dir mtime)
    try testing.expectEqual(@as(u64, 1), c3.removed);
    try testing.expectEqual(@as(u64, 6), c3.session_len);

    const r = (try resolve(io, gpa, tmp.dir)).?;
    try testing.expectEqual(@as(u64, 3), r.gen.generation);
    try testing.expectEqual(@as(u64, 12), r.gen.cursor);
    const s = try readSession(io, gpa, tmp.dir, 1 << 20);
    defer gpa.free(s);
    try testing.expectEqualStrings("sess-1", s);
    var buf: [256]u8 = undefined;
    const d = try tmp.dir.readFile(io, "delta.3", &buf);
    try testing.expect(std.mem.indexOf(u8, d, "- workspace/b%25%09c") != null);
    // GC: generation 1's manifest is gone, its session blob (still
    // referenced) stays.
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "manifest.1", .{}));
    _ = try tmp.dir.statFile(io, "manifest.2", .{});
    _ = try tmp.dir.statFile(io, "session.1", .{});
}

test "a first checkpoint killed before its commit keeps its session blob" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    // session.1 is renamed into place, then the commit (checkpoint.json)
    // never happens (daemon killed mid-spawn).
    try testing.expectError(error.InjectedFault, write(io, gpa, tmp.dir, 1, "argv", 0, 100, .{ .faults = .{ .point = .ckpt_commit } }));
    _ = try tmp.dir.statFile(io, "session.1", .{});
    const s = try readSession(io, gpa, tmp.dir, 1 << 20);
    defer gpa.free(s);
    try testing.expectEqualStrings("argv", s);
    // Recovery checkpoints with session=null ("keep the previous blob"):
    // the uncommitted blob is the previous one.
    const c = try write(io, gpa, tmp.dir, 1, null, 0, 200, .{});
    try testing.expect(c.session_gen != 0);
    const s2 = try readSession(io, gpa, tmp.dir, 1 << 20);
    defer gpa.free(s2);
    try testing.expectEqualStrings("argv", s2);
}

test "a malformed checkpoint.json never republishes an abandoned session blob (codex r125)" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    _ = try write(io, gpa, tmp.dir, 1, "old", 0, 100, .{});
    // A newer session blob is renamed into place, then its commit fails.
    try testing.expectError(error.InjectedFault, write(io, gpa, tmp.dir, 1, "abandoned", 0, 200, .{ .faults = .{ .point = .ckpt_commit } }));
    try tmp.dir.writeFile(io, .{ .sub_path = info_name, .data = "{not json" });
    const c = try write(io, gpa, tmp.dir, 1, null, 0, 300, .{});
    if (c.session_gen != 0) {
        const s = try readSession(io, gpa, tmp.dir, 1 << 20);
        defer gpa.free(s);
        try testing.expect(!std.mem.eql(u8, s, "abandoned"));
    }
}

test "damaged current generation falls back to the previous one" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    _ = try write(io, gpa, tmp.dir, 1, "old-session", 5, 1, .{});
    _ = try write(io, gpa, tmp.dir, 2, "new-session", 9, 2, .{});
    // Flip a byte of the newest blob.
    const f = try tmp.dir.openFile(io, "session.2", .{ .mode = .read_write });
    try f.writePositionalAll(io, "N", 0);
    f.close(io);
    const r = (try resolve(io, gpa, tmp.dir)).?;
    try testing.expect(r.fell_back);
    try testing.expectEqual(@as(u64, 1), r.gen.generation);
    try testing.expectEqual(@as(u64, 5), r.gen.cursor);
    const s = try readSession(io, gpa, tmp.dir, 1 << 20);
    defer gpa.free(s);
    try testing.expectEqualStrings("old-session", s);
    // Both damaged: Corrupt, not silently empty.
    const f1 = try tmp.dir.openFile(io, "session.1", .{ .mode = .read_write });
    try f1.writePositionalAll(io, "N", 0);
    f1.close(io);
    try testing.expectError(error.Corrupt, resolve(io, gpa, tmp.dir));
}

test "manifest entry cap" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    for (0..5) |i| {
        var nb: [16]u8 = undefined;
        try tmp.dir.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&nb, "workspace/f{d}", .{i}), .data = "x" });
    }
    // Over the cap: commits, but as an incomplete (session-only) checkpoint.
    const c1 = try write(io, testing.allocator, tmp.dir, 1, "sess", 4, 0, .{ .max_entries = 3 });
    try testing.expect(c1.incomplete);
    try testing.expectEqual(@as(u64, 0), c1.manifest_len);
    const s = try readSession(io, testing.allocator, tmp.dir, 1 << 20);
    defer testing.allocator.free(s);
    try testing.expectEqualStrings("sess", s);
    // Under the cap again: a full walk (every entry added).
    const c2 = try write(io, testing.allocator, tmp.dir, 1, null, 0, 0, .{ .max_entries = 10 });
    try testing.expect(!c2.incomplete);
    try testing.expectEqual(@as(u64, 5), c2.added);
    // The key-bytes budget is a cap too.
    const c3 = try write(io, testing.allocator, tmp.dir, 1, null, 0, 0, .{ .max_key_bytes = 20 });
    try testing.expect(c3.incomplete);
}

test "a failing predecessor read is an error, not prev=null" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/a", .data = "a" });
    _ = try write(io, gpa, tmp.dir, 1, "s1", 1, 1, .{});
    try testing.expectError(error.InjectedFault, write(io, gpa, tmp.dir, 2, "s2", 2, 2, .{ .faults = .{ .point = .ckpt_read } }));
    try testing.expectError(error.InjectedFault, resolveOpts(io, gpa, tmp.dir, .{ .point = .ckpt_read }));
    // Nothing committed; the next checkpoint is still incremental from gen 1.
    const info = (try readInfo(io, gpa, tmp.dir)).?;
    try testing.expectEqual(@as(u64, 1), info.generation);
    const c2 = try write(io, gpa, tmp.dir, 2, "s1", 2, 2, .{});
    try testing.expectEqual(@as(u64, 1), c2.prev.?.generation);
    try testing.expectEqual(@as(u64, 0), c2.added);
}

test "GC keeps the last validated predecessor across a fallback" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    _ = try write(io, gpa, tmp.dir, 1, "one", 1, 1, .{});
    _ = try write(io, gpa, tmp.dir, 2, "two", 2, 2, .{});
    // Damage gen 2: the validated predecessor of gen 3 is gen 1.
    const f = try tmp.dir.openFile(io, "session.2", .{ .mode = .read_write });
    try f.writePositionalAll(io, "X", 0);
    f.close(io);
    const c3 = try write(io, gpa, tmp.dir, 3, "three", 3, 3, .{});
    try testing.expectEqual(@as(u64, 1), c3.prev.?.generation);
    _ = try tmp.dir.statFile(io, "manifest.1", .{});
    _ = try tmp.dir.statFile(io, "session.1", .{});
    // Damage gen 3 now: resolve must still find gen 1.
    const f3 = try tmp.dir.openFile(io, "session.3", .{ .mode = .read_write });
    try f3.writePositionalAll(io, "X", 0);
    f3.close(io);
    const r = (try resolve(io, gpa, tmp.dir)).?;
    try testing.expect(r.fell_back);
    try testing.expectEqual(@as(u64, 1), r.gen.generation);
}

test "delta has a checksum; a damaged delta fails validation" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/a", .data = "a" });
    _ = try write(io, gpa, tmp.dir, 1, "one", 1, 1, .{});
    const c2 = try write(io, gpa, tmp.dir, 2, "two", 2, 2, .{});
    try testing.expect(c2.delta);
    const f = try tmp.dir.openFile(io, "delta.2", .{ .mode = .read_write });
    try f.writePositionalAll(io, "garbage", 0);
    f.close(io);
    const r = (try resolve(io, gpa, tmp.dir)).?;
    try testing.expect(r.fell_back);
}

test "byte totals count allocated blocks: a sparse 1 TiB file costs nothing" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    const f = try tmp.dir.createFile(io, "workspace/sparse", .{});
    try f.setLength(io, 1 << 40);
    f.close(io);
    const c = try write(io, gpa, tmp.dir, 1, null, 0, 0, .{});
    try testing.expect(c.bytes < 1 << 20);
    const u = try fsutil.du(io, gpa, tmp.dir, "workspace");
    try testing.expect(u.bytes < 1 << 20);
}

test "h2-c4: out of memory while parsing checkpoint.json is OutOfMemory, never Corrupt" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace");
    _ = try write(io, gpa, tmp.dir, 1, "one", 1, 1, .{});
    _ = try write(io, gpa, tmp.dir, 2, "two", 5, 2, .{});
    var hit_oom = false;
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = i });
        if (readInfo(io, fa.allocator(), tmp.dir)) |info| {
            try testing.expectEqual(@as(u64, 1), oldestCursor(info.?));
            break;
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            hit_oom = true;
        }
    }
    try testing.expect(hit_oom);
}
