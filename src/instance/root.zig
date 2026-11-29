//! instance: the registry of instances, their metadata, and lifecycle states.
//! In-memory and cheap: dormant metadata must stay < 16 KiB (§8), and an
//! index entry (Metadata + hash slot) stays well under 1 KiB of RAM.
//! Durability lives in `store`, which wraps a Registry.
const std = @import("std");

/// Short, filesystem-safe name: [a-z0-9-], 1..63 bytes.
pub const max_id_len = 63;
pub const max_name_len = 63;

pub const State = enum {
    /// Registered, never started.
    created,
    /// Has live processes ("running").
    active,
    /// Live but idle; governor may evict.
    idle,
    /// Waiting on an event; evicted when hibernate_on_await.
    awaiting,
    /// No processes; session + workspace on disk. 0 process RAM.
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

    // Added in c4 (all defaulted, so existing struct literals still compile).
    /// Free-form display name (any printable bytes, <= 63).
    name: [max_name_len]u8 = undefined,
    name_len: u8 = 0,
    /// CPU cap in percent of one CPU; 0 = unlimited.
    cpu_max_pct: u32 = 0,
    /// Bytes of upper+workspace allowed; 0 = unlimited (host cap still applies).
    storage_max: u64 = 0,
    /// 0 = unlimited.
    pids_max: u32 = 0,
    /// When `state` last changed.
    state_changed_ms: i64 = 0,
    /// Last checkpoint generation (0 = never checkpointed).
    checkpoint_gen: u64 = 0,
    /// Journal seq of the first event not yet consumed by this instance.
    event_cursor: u64 = 0,
    /// Oldest event cursor a usable checkpoint (current or its validated
    /// predecessor) may resume from; null = no checkpoint known (0 is a
    /// real cursor: keep every event). Journal compaction keeps events from
    /// here on.
    ckpt_keep_cursor: ?u64 = null,
    /// Last measured du(upper+workspace) in bytes (not persisted).
    storage_used: u64 = 0,

    pub fn idSlice(self: *const Metadata) []const u8 {
        return self.id[0..self.id_len];
    }
    pub fn imageSlice(self: *const Metadata) []const u8 {
        return self.image[0..self.image_len];
    }
    pub fn nameSlice(self: *const Metadata) []const u8 {
        return self.name[0..self.name_len];
    }
    pub fn awaitingSlice(self: *const Metadata) []const u8 {
        return self.awaiting_topic[0..self.awaiting_topic_len];
    }

    /// Build a Metadata with validated id/image/name. Name defaults to id.
    pub fn init(id: []const u8, image: []const u8, name: []const u8) error{ InvalidId, InvalidName }!Metadata {
        try validateId(id);
        if (image.len > max_id_len) return error.InvalidName;
        if (name.len > max_name_len) return error.InvalidName;
        for (name) |c| if (c < 0x20 or c == 0x7f) return error.InvalidName;
        var m: Metadata = .{};
        @memcpy(m.id[0..id.len], id);
        m.id_len = @intCast(id.len);
        @memcpy(m.image[0..image.len], image);
        m.image_len = @intCast(image.len);
        const n = if (name.len == 0) id else name;
        @memcpy(m.name[0..n.len], n);
        m.name_len = @intCast(n.len);
        return m;
    }

    pub fn setAwaiting(self: *Metadata, topic: []const u8) error{InvalidName}!void {
        if (topic.len > self.awaiting_topic.len) return error.InvalidName;
        @memcpy(self.awaiting_topic[0..topic.len], topic);
        self.awaiting_topic_len = @intCast(topic.len);
    }
};

comptime {
    std.debug.assert(@sizeOf(Metadata) < 16 * 1024);
    std.debug.assert(@sizeOf(Metadata) < 1024);
}

pub const Error = error{ NotImplemented, NotFound, Exists, InvalidId, InvalidTransition, LimitReached, OutOfMemory };

/// [a-z0-9-], 1..63 bytes, no leading '-', not "." / "..". Safe as a path
/// component and a cgroup name.
pub fn validateId(id: []const u8) error{InvalidId}!void {
    if (id.len == 0 or id.len > max_id_len) return error.InvalidId;
    if (id[0] == '-') return error.InvalidId;
    for (id) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return error.InvalidId,
    };
}

/// Short random id: "i" + 7 base36 chars from `seed` bytes.
pub fn genId(buf: *[8]u8, seed: u64) []const u8 {
    const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
    buf[0] = 'i';
    var x = seed;
    for (buf[1..]) |*c| {
        c.* = alphabet[@intCast(x % 36)];
        x /= 36;
    }
    return buf[0..];
}

/// Is `from -> to` a legal lifecycle move?
/// created -> active; active <-> idle; active|idle -> awaiting -> active;
/// active|idle|awaiting -> evicted -> active; anything live -> destroyed.
pub fn canTransition(from: State, to: State) error{NotImplemented}!bool {
    return switch (from) {
        .created => to == .active or to == .destroyed,
        .active => to == .idle or to == .awaiting or to == .evicted or to == .destroyed,
        .idle => to == .active or to == .awaiting or to == .evicted or to == .destroyed,
        .awaiting => to == .active or to == .evicted or to == .destroyed,
        .evicted => to == .active or to == .destroyed,
        .destroyed => false,
    };
}

fn legal(from: State, to: State) bool {
    return canTransition(from, to) catch unreachable;
}

pub fn nowMs(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

pub const Registry = struct {
    gpa: std.mem.Allocator,
    max_instances: u32 = 0,
    /// Key slices point into the heap Metadata they map to (stable).
    map: std.StringHashMapUnmanaged(*Metadata) = .empty,
    /// Clock for timestamps; null leaves timestamps to the caller (tests).
    io: ?std.Io = null,

    pub fn init(gpa: std.mem.Allocator, max_instances: u32) Registry {
        return .{ .gpa = gpa, .max_instances = max_instances };
    }

    pub fn deinit(self: *Registry) void {
        var it = self.map.valueIterator();
        while (it.next()) |m| self.gpa.destroy(m.*);
        self.map.deinit(self.gpa);
        self.* = undefined;
    }

    pub fn count(self: *const Registry) u32 {
        return self.map.count();
    }

    fn now(self: *const Registry) i64 {
        return if (self.io) |io| nowMs(io) else 0;
    }

    /// Add a dormant instance. O(1) amortised.
    pub fn register(self: *Registry, meta: Metadata) Error!void {
        try validateId(meta.idSlice());
        if (meta.state == .destroyed) return error.InvalidTransition;
        if (self.max_instances != 0 and self.map.count() >= self.max_instances) return error.LimitReached;
        const gop_key = meta.idSlice();
        if (self.map.contains(gop_key)) return error.Exists;
        const m = try self.gpa.create(Metadata);
        errdefer self.gpa.destroy(m);
        m.* = meta;
        if (m.created_ms == 0) m.created_ms = self.now();
        if (m.state_changed_ms == 0) m.state_changed_ms = m.created_ms;
        try self.map.put(self.gpa, m.idSlice(), m);
    }

    pub fn get(self: *Registry, id: []const u8) Error!*Metadata {
        return self.map.get(id) orelse error.NotFound;
    }

    /// Validate and apply a state change, stamping times from `io` if set.
    pub fn transition(self: *Registry, id: []const u8, to: State) Error!void {
        return self.transitionAt(id, to, self.now());
    }

    /// Validate and apply a state change at `now_ms`. Moving to `.destroyed`
    /// removes the entry. Leaving `.awaiting` clears the topic.
    pub fn transitionAt(self: *Registry, id: []const u8, to: State, now_ms: i64) Error!void {
        const m = try self.get(id);
        if (!legal(m.state, to)) return error.InvalidTransition;
        if (to == .destroyed) return self.remove(id);
        if (m.state == .awaiting) m.awaiting_topic_len = 0;
        m.state = to;
        m.state_changed_ms = now_ms;
        if (to == .active) m.last_active_ms = now_ms;
    }

    /// Mark activity without a state change (e.g. an exec on an active instance).
    pub fn touch(self: *Registry, id: []const u8, now_ms: i64) Error!void {
        (try self.get(id)).last_active_ms = now_ms;
    }

    pub fn setPriority(self: *Registry, id: []const u8, priority: i8) Error!void {
        (try self.get(id)).priority = priority;
    }

    pub fn remove(self: *Registry, id: []const u8) Error!void {
        const kv = self.map.fetchRemove(id) orelse return error.NotFound;
        self.gpa.destroy(kv.value);
    }

    /// Caller-owned slice of ids, allocated in `arena`.
    pub fn list(self: *Registry, arena: std.mem.Allocator) Error![]const []const u8 {
        const out = try arena.alloc([]const u8, self.map.count());
        var it = self.map.keyIterator();
        var i: usize = 0;
        while (it.next()) |k| : (i += 1) out[i] = try arena.dupe(u8, k.*);
        return out;
    }

    pub fn iterator(self: *Registry) std.StringHashMapUnmanaged(*Metadata).ValueIterator {
        return self.map.valueIterator();
    }

    /// Estimated RAM per index entry: Metadata + its allocation + hash slot.
    pub fn bytesPerEntry(self: *const Registry) usize {
        const n = self.map.count();
        const slot = @sizeOf([]const u8) + @sizeOf(*Metadata) + 1;
        const table = if (n == 0) slot else (self.map.capacity() * slot + n - 1) / n;
        return @sizeOf(Metadata) + table;
    }
};

const testing = std.testing;

fn mk(id: []const u8) Metadata {
    return Metadata.init(id, "base", "") catch unreachable;
}

test "metadata fits dormant budget" {
    try testing.expect(@sizeOf(Metadata) < 1024);
}

test "id validation" {
    try validateId("review-agent");
    try validateId("a");
    try testing.expectError(error.InvalidId, validateId(""));
    try testing.expectError(error.InvalidId, validateId("-x"));
    try testing.expectError(error.InvalidId, validateId(".."));
    try testing.expectError(error.InvalidId, validateId("a/b"));
    try testing.expectError(error.InvalidId, validateId("UP"));
    try testing.expectError(error.InvalidId, validateId("a" ** 64));
    var b: [8]u8 = undefined;
    try validateId(genId(&b, 0xdeadbeefcafe));
}

test "transition table" {
    try testing.expect(legal(.created, .active));
    try testing.expect(!legal(.created, .evicted));
    try testing.expect(legal(.active, .idle));
    try testing.expect(legal(.idle, .active));
    try testing.expect(legal(.idle, .evicted));
    try testing.expect(legal(.evicted, .active));
    try testing.expect(!legal(.evicted, .idle));
    try testing.expect(!legal(.destroyed, .active));
    try testing.expect(!legal(.active, .active));
    try testing.expect(legal(.evicted, .destroyed));
}

test "registry register/get/transition/remove" {
    var r = Registry.init(testing.allocator, 3);
    defer r.deinit();
    try r.register(mk("a"));
    try testing.expectError(error.Exists, r.register(mk("a")));
    var bad = mk("a");
    bad.id[0] = '/';
    try testing.expectError(error.InvalidId, r.register(bad));
    try r.register(mk("b"));
    try r.register(mk("c"));
    try testing.expectError(error.LimitReached, r.register(mk("d")));

    try testing.expectError(error.InvalidTransition, r.transitionAt("a", .evicted, 5));
    try r.transitionAt("a", .active, 10);
    const m = try r.get("a");
    try testing.expectEqual(State.active, m.state);
    try testing.expectEqual(@as(i64, 10), m.last_active_ms);
    try r.transitionAt("a", .idle, 20);
    try testing.expectEqual(@as(i64, 10), m.last_active_ms);
    try testing.expectEqual(@as(i64, 20), m.state_changed_ms);
    try r.transitionAt("a", .evicted, 30);
    try r.transitionAt("a", .active, 40);
    try r.transitionAt("a", .destroyed, 50);
    try testing.expectError(error.NotFound, r.get("a"));
    try testing.expectEqual(@as(u32, 2), r.count());

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ids = try r.list(arena.allocator());
    try testing.expectEqual(@as(usize, 2), ids.len);
    try testing.expectError(error.NotFound, r.remove("zz"));
}

test "registry holds 10k entries under 1 KiB each" {
    var r = Registry.init(testing.allocator, 0);
    defer r.deinit();
    var buf: [16]u8 = undefined;
    for (0..10_000) |i| {
        const id = std.fmt.bufPrint(&buf, "i{d}", .{i}) catch unreachable;
        try r.register(mk(id));
    }
    try testing.expectEqual(@as(u32, 10_000), r.count());
    const per = r.bytesPerEntry();
    try testing.expect(per < 1024);
}

test {
    std.testing.refAllDecls(@This());
}
