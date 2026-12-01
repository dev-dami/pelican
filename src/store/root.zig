//! store: durable state under the data dir. Append-only event journal with
//! batched fsync, per-instance checkpoints (session + workspace), and evict /
//! restore of an instance's on-disk state.
const std = @import("std");

pub const journal = @import("journal.zig");
pub const migrate = @import("migrate.zig");

/// One journal record. `bytes` are opaque to the store for `.event`; the
/// events module encodes them. Other kinds are store-internal lifecycle data.
pub const Record = journal.Record;
pub const RecordKind = journal.Kind;
pub const JournalOptions = journal.Options;

/// Append-only, length+crc32 framed, group-committed journal. See journal.zig.
/// `Journal.open(arena, io, data_dir)` keeps the original signature; it uses
/// a process gpa (not `arena`) for its buffers so a long-lived journal stays
/// bounded. Use `Journal.openOptions` to pick the allocator and options.
pub const Journal = struct {
    inner: journal.Journal,

    pub fn open(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8) journal.Error!Journal {
        _ = arena;
        return openOptions(std.heap.smp_allocator, io, data_dir, .{});
    }

    pub fn openOptions(gpa: std.mem.Allocator, io: std.Io, data_dir: []const u8, opts: JournalOptions) journal.Error!Journal {
        return .{ .inner = try journal.Journal.open(gpa, io, data_dir, opts) };
    }

    /// Buffer a record; durable after `sync` (or the group-commit interval).
    pub fn append(self: *Journal, bytes: []const u8) journal.Error!u64 {
        return self.inner.append(bytes);
    }

    /// Flush buffered records and fsync.
    pub fn sync(self: *Journal) journal.Error!void {
        return self.inner.sync();
    }

    /// Call `ctx.onRecord(Record)` for each record with seq >= from.
    pub fn replay(self: *Journal, from: u64, ctx: anytype) journal.Error!void {
        return self.inner.replay(from, ctx);
    }

    pub fn close(self: *Journal) void {
        self.inner.close();
    }
};

pub const Checkpoint = struct {
    instance_id: []const u8,
    /// Monotonic per instance.
    generation: u64,
    /// Serialized agent session (opaque).
    session: []const u8,
    /// Journal seq of the first event not yet consumed.
    cursor: u64 = 0,
};

/// Errors of the path-only helpers below (no journal, no index). The
/// `Store` methods return the underlying error unchanged.
pub const Error = error{ NotImplemented, Corrupt, NotFound, OutOfMemory, NoSpace, InvalidId, PathEscape, NotCheckpointed, AccessDenied, IoFailed, Locked };

fn mapErr(e: anyerror) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.NoSpaceLeft => error.NoSpace,
        error.FileNotFound => error.NotFound,
        error.AccessDenied, error.PermissionDenied => error.AccessDenied,
        error.InvalidId => error.InvalidId,
        error.PathEscape, error.SymLinkLoop, error.NotDir => error.PathEscape,
        error.Corrupt, error.SyntaxError, error.UnexpectedEndOfInput => error.Corrupt,
        error.NotCheckpointed => error.NotCheckpointed,
        error.Locked => error.Locked,
        else => error.IoFailed,
    };
}

fn openInstance(io: std.Io, data_dir: []const u8, instance_id: []const u8) !std.Io.Dir {
    try instance.validateId(instance_id);
    var root = try std.Io.Dir.cwd().openDir(io, data_dir, .{});
    defer root.close(io);
    var inst = try root.openDir(io, "instances", .{ .follow_symlinks = false });
    defer inst.close(io);
    return inst.openDir(io, instance_id, .{ .iterate = true, .follow_symlinks = false });
}

/// The data dir's store lock, for the path-only mutators: they fail with
/// error.Locked while a Store (daemon) has the data dir open.
fn lockData(io: std.Io, data_dir: []const u8) !fsutil.Lock {
    var root = try std.Io.Dir.cwd().openDir(io, data_dir, .{ .iterate = true });
    defer root.close(io);
    return fsutil.Lock.acquire(root, null);
}

/// Persist session; workspace is snapshotted in place (incremental
/// manifest). Path-only: does not journal. Prefer `Store.checkpoint`.
pub fn saveCheckpoint(io: std.Io, data_dir: []const u8, cp: Checkpoint) Error!void {
    var d = openInstance(io, data_dir, cp.instance_id) catch |e| return mapErr(e);
    defer d.close(io);
    var lk = lockData(io, data_dir) catch |e| return mapErr(e);
    defer lk.release();
    _ = checkpoint.write(io, std.heap.smp_allocator, d, cp.generation, cp.session, cp.cursor, instance.nowMs(io), .{}) catch |e| return mapErr(e);
}

/// Latest checkpoint for an instance; strings allocated in `arena`.
pub fn loadCheckpoint(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, instance_id: []const u8) Error!Checkpoint {
    var d = openInstance(io, data_dir, instance_id) catch |e| return mapErr(e);
    defer d.close(io);
    const r = (checkpoint.resolve(io, arena, d) catch |e| return mapErr(e)) orelse return error.NotFound;
    return .{
        .instance_id = try arena.dupe(u8, instance_id),
        .generation = r.gen.generation,
        .session = checkpoint.readSessionGen(io, arena, d, r.gen, 1 << 30) catch |e| return mapErr(e),
        .cursor = r.gen.cursor,
    };
}

/// Mark an already-checkpointed instance evicted in its meta.json so the
/// caller can kill the processes. Path-only: does not journal; a running
/// daemon should call `Store.evict`, which also checkpoints.
pub fn evict(io: std.Io, data_dir: []const u8, instance_id: []const u8) Error!void {
    const gpa = std.heap.smp_allocator;
    var d = openInstance(io, data_dir, instance_id) catch |e| return mapErr(e);
    defer d.close(io);
    var lk = lockData(io, data_dir) catch |e| return mapErr(e);
    defer lk.release();
    _ = (checkpoint.resolve(io, gpa, d) catch |e| return mapErr(e)) orelse return error.NotCheckpointed;
    const text = d.readFileAlloc(io, "meta.json", gpa, .limited(16 * 1024)) catch |e| return mapErr(e);
    defer gpa.free(text);
    var m = meta.decode(gpa, text) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Corrupt,
    };
    // meta.json may lag the journal (plain transitions are journal-only), so
    // its state is not checked here; Store.evict validates the transition.
    if (m.state != .evicted) {
        m.state = .evicted;
        m.state_changed_ms = instance.nowMs(io);
    }
    const enc = meta.encode(gpa, &m) catch |e| return mapErr(e);
    defer gpa.free(enc);
    fsutil.atomicWrite(io, d, "meta.json", enc) catch |e| return mapErr(e);
}

/// Delete all on-disk state of an instance (symlink-safe). Path-only: does
/// not journal; prefer `Store.destroy`.
pub fn purge(io: std.Io, data_dir: []const u8, instance_id: []const u8) Error!void {
    instance.validateId(instance_id) catch return error.InvalidId;
    var root = std.Io.Dir.cwd().openDir(io, data_dir, .{ .iterate = true }) catch |e| return mapErr(e);
    defer root.close(io);
    var lk = fsutil.Lock.acquire(root, null) catch |e| return mapErr(e);
    defer lk.release();
    var inst = root.openDir(io, "instances", .{ .iterate = true, .follow_symlinks = false }) catch |e| return mapErr(e);
    defer inst.close(io);
    fsutil.removeTreeSafe(io, std.heap.smp_allocator, inst, instance_id) catch |e| return mapErr(e);
}

const instance = @import("../instance/root.zig");
pub const fsutil = @import("fsutil.zig");
pub const meta = @import("meta.zig");
pub const checkpoint = @import("checkpoint.zig");
pub const quota = @import("quota.zig");
/// User checkpoints (card d5-fork): full copies of an instance's writable state.
pub const snapshot = @import("snapshot.zig");
pub const archive = @import("archive.zig");
pub const backend = @import("backend.zig");
pub const store = @import("store.zig");
pub const Store = store.Store;
test {
    _ = @import("store_test.zig");
    _ = @import("bench.zig");
}

test "path-only helpers: save/load checkpoint, evict, purge" {
    const io = std.testing.io;
    try std.testing.expectError(error.NotFound, evict(io, "/nonexistent", "a"));
    try std.testing.expectError(error.InvalidId, purge(io, "/nonexistent", "../a"));
    var td: journal.TestDir = .{};
    const dd = try td.make("paths");
    defer td.remove();
    {
        var s = try Store.open(std.testing.allocator, io, dd, .{});
        defer s.close();
        _ = try s.create(try instance.Metadata.init("p1", "img", ""));
        try s.transition("p1", .active);
        // A running Store holds the lock: path-only mutators refuse.
        try std.testing.expectError(error.Locked, saveCheckpoint(io, dd, .{ .instance_id = "p1", .generation = 1, .session = "x" }));
        try std.testing.expectError(error.Locked, purge(io, dd, "p1"));
        var diag: fsutil.Diag = .{};
        try std.testing.expectError(error.Locked, Store.open(std.testing.allocator, io, dd, .{ .journal = .{ .diag = &diag } }));
        try std.testing.expect(std.mem.indexOf(u8, diag.message(), "locked") != null);
    }
    try std.testing.expectError(error.NotCheckpointed, evict(io, dd, "p1"));
    try saveCheckpoint(io, dd, .{ .instance_id = "p1", .generation = 1, .session = "blob", .cursor = 9 });
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cp = try loadCheckpoint(arena.allocator(), io, dd, "p1");
    try std.testing.expectEqualStrings("blob", cp.session);
    try std.testing.expectEqual(@as(u64, 9), cp.cursor);
    try evict(io, dd, "p1");
    try purge(io, dd, "p1");
    try std.testing.expectError(error.NotFound, loadCheckpoint(arena.allocator(), io, dd, "p1"));
}

test {
    std.testing.refAllDecls(@This());
}
