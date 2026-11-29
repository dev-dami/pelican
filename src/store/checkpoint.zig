//! Checkpoints: session blob + an mtime/size manifest of the instance's
//! session/, workspace/ and upper/ trees. Incremental: each checkpoint diffs
//! the new manifest against the previous one and records only what changed
//! (delta.txt); unchanged session blobs are not rewritten.
//!
//! Files in an instance dir (all written atomically):
//!   session/session.bin   agent session blob (opaque)
//!   manifest.txt          "<k> <size> <mtime_ns>\t<path>\n" per entry
//!   delta.txt             "+|~|- <path>\n" changes since the last checkpoint
//!   checkpoint.json       Info below (the workspace snapshot marker)
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const fsutil = @import("fsutil.zig");

pub const session_file = "session.bin";
/// Trees covered by the manifest, relative to the instance dir.
pub const trees = [_][]const u8{ "session", "workspace", "upper" };

pub const Info = struct {
    v: u32 = 1,
    generation: u64 = 0,
    cursor: u64 = 0,
    ts_ms: i64 = 0,
    session_len: u64 = 0,
    session_crc: u32 = 0,
    files: u64 = 0,
    bytes: u64 = 0,
    added: u64 = 0,
    changed: u64 = 0,
    removed: u64 = 0,
};

const Entry = struct { size: u64, mtime: i96, kind: u8 };
const Manifest = std.StringHashMapUnmanaged(Entry);

fn kindChar(k: Io.File.Kind) u8 {
    return switch (k) {
        .directory => 'd',
        .sym_link => 'l',
        .file => 'f',
        else => 'o',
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

fn build(io: Io, arena: std.mem.Allocator, inst: Dir) !Manifest {
    var m: Manifest = .empty;
    for (trees) |t| {
        var d = inst.openDir(io, t, .{ .iterate = true, .follow_symlinks = false }) catch |e| switch (e) {
            error.FileNotFound => continue,
            else => return e,
        };
        defer d.close(io);
        var w = try d.walk(arena);
        defer w.deinit();
        while (try w.next(io)) |e| {
            const st = e.dir.statFile(io, e.basename, .{ .follow_symlinks = false }) catch continue;
            const key = try std.fmt.allocPrint(arena, "{s}/{s}", .{ t, e.path });
            const size: u64 = if (e.kind == .directory) 0 else st.size;
            try m.put(arena, key, .{ .size = size, .mtime = st.mtime.toNanoseconds(), .kind = kindChar(e.kind) });
        }
    }
    return m;
}

fn parse(arena: std.mem.Allocator, text: []const u8) !Manifest {
    var m: Manifest = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return error.Corrupt;
        var f = std.mem.tokenizeScalar(u8, line[0..tab], ' ');
        const k = f.next() orelse return error.Corrupt;
        const size = std.fmt.parseInt(u64, f.next() orelse return error.Corrupt, 10) catch return error.Corrupt;
        const mt = std.fmt.parseInt(i96, f.next() orelse return error.Corrupt, 10) catch return error.Corrupt;
        if (k.len != 1) return error.Corrupt;
        // Keys stay escaped; build() keys are compared after escaping too.
        try m.put(arena, line[tab + 1 ..], .{ .size = size, .mtime = mt, .kind = k[0] });
    }
    return m;
}

fn escapeAlloc(arena: std.mem.Allocator, p: []const u8) ![]const u8 {
    if (std.mem.indexOfAny(u8, p, "%\n\t") == null) return p;
    var aw: Io.Writer.Allocating = .init(arena);
    try writeEscaped(&aw.writer, p);
    return aw.written();
}

pub fn readInfo(io: Io, gpa: std.mem.Allocator, inst: Dir) !?Info {
    const text = inst.readFileAlloc(io, "checkpoint.json", gpa, .limited(64 * 1024)) catch |e| switch (e) {
        error.FileNotFound => return null,
        else => return e,
    };
    defer gpa.free(text);
    const p = std.json.parseFromSlice(Info, gpa, text, .{ .ignore_unknown_fields = true }) catch return error.Corrupt;
    defer p.deinit();
    return p.value;
}

/// Take checkpoint `generation` of the instance dir `inst`. `session` null
/// keeps whatever the agent left in session/. Returns the new Info.
pub fn write(io: Io, gpa: std.mem.Allocator, inst: Dir, generation: u64, session: ?[]const u8, cursor: u64, now_ms: i64) !Info {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const prev = try readInfo(io, gpa, inst);
    var info: Info = .{ .generation = generation, .cursor = cursor, .ts_ms = now_ms };
    if (prev) |p| {
        info.session_len = p.session_len;
        info.session_crc = p.session_crc;
    }

    try inst.createDirPath(io, "session");
    if (session) |blob| {
        const crc = std.hash.Crc32.hash(blob);
        const same = prev != null and prev.?.session_len == blob.len and prev.?.session_crc == crc;
        if (!same) {
            var sd = try inst.openDir(io, "session", .{ .follow_symlinks = false });
            defer sd.close(io);
            try fsutil.atomicWriteOpts(io, sd, session_file, blob, .file);
            fsutil.fsyncDir(sd);
        }
        info.session_len = blob.len;
        info.session_crc = crc;
    }

    const old_text = inst.readFileAlloc(io, "manifest.txt", arena, .limited(256 * 1024 * 1024)) catch |e| switch (e) {
        error.FileNotFound => "",
        else => return e,
    };
    var old = parse(arena, old_text) catch Manifest.empty; // corrupt -> full
    const cur = try build(io, arena, inst);

    var man: Io.Writer.Allocating = .init(arena);
    var delta: Io.Writer.Allocating = .init(arena);
    var it = cur.iterator();
    while (it.next()) |kv| {
        const key = try escapeAlloc(arena, kv.key_ptr.*);
        const e = kv.value_ptr.*;
        try man.writer.print("{c} {d} {d}\t{s}\n", .{ e.kind, e.size, e.mtime, key });
        info.files += 1;
        info.bytes += e.size;
        if (old.fetchRemove(key)) |o| {
            if (o.value.size != e.size or o.value.mtime != e.mtime or o.value.kind != e.kind) {
                info.changed += 1;
                try delta.writer.print("~ {s}\n", .{key});
            }
        } else {
            info.added += 1;
            try delta.writer.print("+ {s}\n", .{key});
        }
    }
    var rit = old.keyIterator();
    while (rit.next()) |k| {
        info.removed += 1;
        try delta.writer.print("- {s}\n", .{k.*});
    }

    try fsutil.atomicWriteOpts(io, inst, "manifest.txt", man.written(), .file);
    try fsutil.atomicWriteOpts(io, inst, "delta.txt", delta.written(), .file);
    var js: Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(info, .{}, &js.writer);
    // Marker last: a crash before this leaves the previous checkpoint valid.
    // Its dir fsync also makes the manifest/delta renames durable.
    try fsutil.atomicWrite(io, inst, "checkpoint.json", js.written());
    return info;
}

/// Session blob of the last checkpoint ("" if none), allocated with `gpa`.
pub fn readSession(io: Io, gpa: std.mem.Allocator, inst: Dir, max: usize) ![]u8 {
    return inst.readFileAlloc(io, "session/" ++ session_file, gpa, .limited(max)) catch |e| switch (e) {
        error.FileNotFound => try gpa.dupe(u8, ""),
        else => return e,
    };
}

test "checkpoint is incremental" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "workspace/src");
    try tmp.dir.createDirPath(io, "upper");
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/src/a.zig", .data = "a" });
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/b%\tc", .data = "bb" });

    const c1 = try write(io, gpa, tmp.dir, 1, "sess-1", 10, 100);
    try std.testing.expectEqual(@as(u64, 0), c1.changed);
    try std.testing.expect(c1.added >= 4); // dirs + 2 files + session.bin

    const c2 = try write(io, gpa, tmp.dir, 2, "sess-1", 11, 200);
    try std.testing.expectEqual(@as(u64, 0), c2.added + c2.changed + c2.removed);

    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/src/a.zig", .data = "aaaa" });
    try tmp.dir.deleteFile(io, "workspace/b%\tc");
    try tmp.dir.writeFile(io, .{ .sub_path = "upper/new", .data = "n" });
    const c3 = try write(io, gpa, tmp.dir, 3, null, 12, 300);
    try std.testing.expectEqual(@as(u64, 1), c3.added);
    try std.testing.expect(c3.changed >= 1); // a.zig (+ its dir mtime)
    try std.testing.expectEqual(@as(u64, 1), c3.removed);
    try std.testing.expectEqual(@as(u64, 6), c3.session_len);

    const info = (try readInfo(io, gpa, tmp.dir)).?;
    try std.testing.expectEqual(@as(u64, 3), info.generation);
    try std.testing.expectEqual(@as(u64, 12), info.cursor);
    const s = try readSession(io, gpa, tmp.dir, 1 << 20);
    defer gpa.free(s);
    try std.testing.expectEqualStrings("sess-1", s);
    var buf: [256]u8 = undefined;
    const d = try tmp.dir.readFile(io, "delta.txt", &buf);
    try std.testing.expect(std.mem.indexOf(u8, d, "- workspace/b%25%09c") != null);
}
