//! store: durable state under the data dir. Append-only event journal with
//! batched fsync, per-instance checkpoints (session + workspace), and evict /
//! restore of an instance's on-disk state.
const std = @import("std");

pub const Error = error{ NotImplemented, Corrupt, NotFound, OutOfMemory, NoSpace };

/// One journal record. Opaque bytes to the store; events module encodes.
pub const Record = struct {
    seq: u64,
    bytes: []const u8,
};

pub const Journal = struct {
    io: std.Io,
    next_seq: u64 = 0,

    /// Open or create `<data_dir>/journal`. Stub.
    pub fn open(arena: std.mem.Allocator, io: std.Io, data_dir: []const u8) Error!Journal {
        _ = arena;
        _ = data_dir;
        _ = io;
        return error.NotImplemented;
    }

    /// Buffer a record; durable after `sync`. Returns its seq. Stub.
    pub fn append(self: *Journal, bytes: []const u8) Error!u64 {
        _ = self;
        _ = bytes;
        return error.NotImplemented;
    }

    /// Flush buffered records and fsync. Stub.
    pub fn sync(self: *Journal) Error!void {
        _ = self;
        return error.NotImplemented;
    }

    /// Call `ctx.onRecord(Record)` for each record with seq >= from. Stub.
    pub fn replay(self: *Journal, from: u64, ctx: anytype) Error!void {
        _ = self;
        _ = from;
        _ = ctx;
        return error.NotImplemented;
    }

    pub fn close(self: *Journal) void {
        _ = self;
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

test "store stubs" {
    try std.testing.expectError(error.NotImplemented, evict(std.testing.io, "/nonexistent", "a"));
}

test {
    std.testing.refAllDecls(@This());
}
