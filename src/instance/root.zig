//! instance: the registry of instances, their metadata, and lifecycle states.
//! In-memory and cheap: dormant metadata must stay < 16 KiB (§8).
const std = @import("std");

/// Short, filesystem-safe name: [a-z0-9-], 1..63 bytes.
pub const max_id_len = 63;

pub const State = enum {
    /// Registered, never started.
    created,
    /// Has live processes.
    active,
    /// Live but idle; governor may evict.
    idle,
    /// Waiting on an event; evicted when hibernate_on_await.
    awaiting,
    /// No processes; session + workspace on disk.
    evicted,
    destroyed,
};

pub const Metadata = struct {
    id: [max_id_len]u8 = undefined,
    id_len: u8 = 0,
    image: [max_id_len]u8 = undefined,
    image_len: u8 = 0,
    state: State = .created,
    memory_max: u64 = 0,
    cpu_weight: u32 = 100,
    priority: i8 = 0,
    created_ms: i64 = 0,
    last_active_ms: i64 = 0,
    /// Topic it awaits when state == .awaiting.
    awaiting_topic: [128]u8 = undefined,
    awaiting_topic_len: u8 = 0,

    pub fn idSlice(self: *const Metadata) []const u8 {
        return self.id[0..self.id_len];
    }
};

comptime {
    std.debug.assert(@sizeOf(Metadata) < 16 * 1024);
}

pub const Error = error{ NotImplemented, NotFound, Exists, InvalidId, InvalidTransition, LimitReached, OutOfMemory };

/// Is `from -> to` a legal lifecycle move? Stub.
pub fn canTransition(from: State, to: State) error{NotImplemented}!bool {
    _ = from;
    _ = to;
    return error.NotImplemented;
}

pub const Registry = struct {
    gpa: std.mem.Allocator,

    pub fn init(gpa: std.mem.Allocator, max_instances: u32) Registry {
        _ = max_instances;
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Registry) void {
        _ = self;
    }

    /// Add a dormant instance. Target < 1 ms. Stub.
    pub fn register(self: *Registry, meta: Metadata) Error!void {
        _ = self;
        _ = meta;
        return error.NotImplemented;
    }

    pub fn get(self: *Registry, id: []const u8) Error!*Metadata {
        _ = self;
        _ = id;
        return error.NotImplemented;
    }

    /// Validate and apply a state change. Stub.
    pub fn transition(self: *Registry, id: []const u8, to: State) Error!void {
        _ = self;
        _ = id;
        _ = to;
        return error.NotImplemented;
    }

    pub fn remove(self: *Registry, id: []const u8) Error!void {
        _ = self;
        _ = id;
        return error.NotImplemented;
    }

    /// Caller-owned slice of ids, allocated in `arena`. Stub.
    pub fn list(self: *Registry, arena: std.mem.Allocator) Error![]const []const u8 {
        _ = self;
        _ = arena;
        return error.NotImplemented;
    }
};

test "metadata fits dormant budget; registry stubs" {
    try std.testing.expect(@sizeOf(Metadata) < 16 * 1024);
    var r = Registry.init(std.testing.allocator, 10);
    defer r.deinit();
    try std.testing.expectError(error.NotImplemented, r.register(.{}));
}

test {
    std.testing.refAllDecls(@This());
}
