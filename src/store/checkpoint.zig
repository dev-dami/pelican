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
//!                    previous one, each with size+crc of its files)
//! Write order: blobs (tmp+fsync+rename) -> dir fsync -> checkpoint.json
//! (tmp+fsync+rename+dir fsync) -> GC of generations neither current nor
//! previous. Load validates the referenced files (size + crc) and falls back
//! to the previous generation when the current one is damaged.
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
};

pub const Info = struct {
    v: u32 = 2,
    generation: u64 = 0,
    cursor: u64 = 0,
    ts_ms: i64 = 0,
    session_gen: u64 = 0,
    session_len: u64 = 0,
    session_crc: u32 = 0,
    manifest_len: u64 = 0,
    manifest_crc: u32 = 0,
    files: u64 = 0,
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
        };
    }
};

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
    const p = std.json.parseFromSlice(Info, gpa, text, .{ .ignore_unknown_fields = true }) catch return error.Corrupt;
    defer p.deinit();
    return p.value;
}

/// Length and crc32 of `inst/name`, streamed.
fn fileCrc(io: Io, inst: Dir, name: []const u8) !struct { len: u64, crc: u32 } {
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

fn genIntact(io: Io, inst: Dir, g: Gen) bool {
    var nb: [48]u8 = undefined;
    if (g.session_gen != 0) {
        const c = fileCrc(io, inst, genName(&nb, "session", g.session_gen)) catch return false;
        if (c.len != g.session_len or c.crc != g.session_crc) return false;
    }
    const m = fileCrc(io, inst, genName(&nb, "manifest", g.generation)) catch return false;
    return m.len == g.manifest_len and m.crc == g.manifest_crc;
}

/// The newest intact generation, or null if never checkpointed.
/// error.Corrupt if checkpoint.json exists but no generation is intact.
pub fn resolve(io: Io, gpa: std.mem.Allocator, inst: Dir) !?Resolved {
    const info = (try readInfo(io, gpa, inst)) orelse return null;
    if (genIntact(io, inst, info.current())) return .{ .gen = info.current() };
    if (info.prev) |p| if (genIntact(io, inst, p)) return .{ .gen = p, .fell_back = true };
    return error.Corrupt;
}

/// Session blob of the newest intact checkpoint ("" if none), re-checked
/// against its crc, allocated with `gpa`.
pub fn readSession(io: Io, gpa: std.mem.Allocator, inst: Dir, max: usize) ![]u8 {
    const r = (try resolve(io, gpa, inst)) orelse return gpa.dupe(u8, "");
    return readSessionGen(io, gpa, inst, r.gen, max);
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

/// Load a (validated) previous manifest into a map, capped at `max`.
fn loadManifest(io: Io, arena: std.mem.Allocator, inst: Dir, name: []const u8, max: u32) !Manifest {
    var m: Manifest = .empty;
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
        try self.w.interface.writeAll(bytes);
    }

    fn done(self: *OutFile, io: Io) !void {
        try self.w.interface.flush();
        try self.file.sync(io);
    }
};

/// Take a checkpoint of the instance dir `inst`. The generation is
/// max(min_generation, previous + 1). `session` null keeps the previous
/// blob. Returns the committed Info.
pub fn write(io: Io, gpa: std.mem.Allocator, inst: Dir, min_generation: u64, session: ?[]const u8, cursor: u64, now_ms: i64, opts: Options) !Info {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A damaged history just means a full (non-incremental) checkpoint.
    const prev: ?Gen = if (resolve(io, gpa, inst) catch null) |r| r.gen else null;
    const raw = readInfo(io, gpa, inst) catch null;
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
    if (session) |blob| {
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

    var old: Manifest = if (prev) |p|
        try loadManifest(io, arena, inst, genName(&nb, "manifest", p.generation), opts.max_entries)
    else
        .empty;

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
    for (trees) |t| {
        var w = fsutil.Walker.init(gpa, io, inst, t, .{}) catch |e| switch (e) {
            error.FileNotFound => continue,
            else => return e,
        };
        defer w.deinit();
        while (try w.next()) |e| {
            if (info.files >= opts.max_entries) return error.TooManyFiles;
            var kw: Io.Writer = .fixed(&line);
            try kw.print("{s}/", .{t});
            try writeEscaped(&kw, e.path);
            const key = kw.buffered();
            const size: u64 = if (e.stat.kind == .dir) 0 else e.stat.size;
            const kc = kindChar(e.stat.kind);
            var lb: [96]u8 = undefined;
            try man.put(try std.fmt.bufPrint(&lb, "{c} {d} {d}\t", .{ kc, size, e.stat.mtime_ns }));
            try man.put(key);
            try man.put("\n");
            info.files += 1;
            info.bytes += size;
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
    var rit = old.keyIterator();
    while (rit.next()) |k| {
        info.removed += 1;
        try delta.put("- ");
        try delta.put(k.*);
        try delta.put("\n");
    }
    try man.done(io);
    try delta.done(io);
    info.manifest_len = man.len;
    info.manifest_crc = man.crc.final();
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

/// Delete generation files that neither the current nor the previous
/// generation references.
fn gc(io: Io, inst: Dir, info: Info) !void {
    var keep: [4]u64 = .{ info.generation, info.session_gen, 0, 0 };
    if (info.prev) |p| {
        keep[2] = p.generation;
        keep[3] = p.session_gen;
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
        const kept = if (is_session) (g == keep[1] or g == keep[3]) else (g == keep[0] or g == keep[2]);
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
    try testing.expectError(error.TooManyFiles, write(io, testing.allocator, tmp.dir, 1, null, 0, 0, .{ .max_entries = 3 }));
    try testing.expect((try readInfo(io, testing.allocator, tmp.dir)) == null);
    _ = try write(io, testing.allocator, tmp.dir, 1, null, 0, 0, .{ .max_entries = 10 });
}
