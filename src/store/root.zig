//! store: durable state under the data dir. Append-only event journal with
//! batched fsync, per-instance checkpoints (session + workspace), and evict /
//! restore of an instance's on-disk state.
const std = @import("std");

pub const Error = error{ NotImplemented, Corrupt, NotFound, OutOfMemory, NoSpace };

pub const journal = @import("journal.zig");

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
};

/// Persist session; workspace is snapshotted in place. Stub.
pub fn saveCheckpoint(io: std.Io, data_dir: []const u8, cp: Checkpoint) Error!void {
    _ = io;
    _ = data_dir;
    _ = cp;
    return error.NotImplemented;
}

/// Latest checkpoint for an instance. Stub.
pub fn loadCheckpoint(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8, instance_id: []const u8) Error!Checkpoint {
    _ = arena;
    _ = io;
    _ = data_dir;
    _ = instance_id;
    return error.NotImplemented;
}

/// Write everything needed to resume, so the caller can kill the processes. Stub.
pub fn evict(io: std.Io, data_dir: []const u8, instance_id: []const u8) Error!void {
    _ = io;
    _ = data_dir;
    _ = instance_id;
    return error.NotImplemented;
}

/// Delete all on-disk state of an instance. Stub.
pub fn purge(io: std.Io, data_dir: []const u8, instance_id: []const u8) Error!void {
    _ = io;
    _ = data_dir;
    _ = instance_id;
    return error.NotImplemented;
}

pub const fsutil = @import("fsutil.zig");
pub const meta = @import("meta.zig");
pub const checkpoint = @import("checkpoint.zig");
pub const store = @import("store.zig");
pub const Store = store.Store;
test {
    _ = @import("store_test.zig");
}

test "store stubs" {
    try std.testing.expectError(error.NotImplemented, evict(std.testing.io, "/nonexistent", "a"));
}

test {
    std.testing.refAllDecls(@This());
}
