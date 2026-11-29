//! governor: global memory policy (§3). Reads PSI and usage per instance and
//! decides limit changes, admissions and evictions. Pure decisions: the
//! daemon applies them through cgroup and store.
const std = @import("std");

pub const Error = error{ NotImplemented, OutOfMemory };

pub const Budget = struct {
    /// host.memory minus the runtime reserve.
    memory: u64,
    high_watermark: f64 = 0.85,
    low_watermark: f64 = 0.65,
    max_active: u32 = 64,
};

/// One instance as the governor sees it each tick.
pub const Sample = struct {
    id: []const u8,
    memory_current: u64,
    memory_max: u64,
    psi_some_avg10: f32 = 0,
    priority: i8 = 0,
    idle_ms: u64 = 0,
};

pub const Decision = union(enum) {
    set_memory_high: struct { id: []const u8, bytes: u64 },
    evict: []const u8,
    admit: []const u8,
};

pub const Governor = struct {
    budget: Budget,

    pub fn init(budget: Budget) Governor {
        return .{ .budget = budget };
    }

    /// Decisions for this tick, allocated in `arena`. Stub.
    pub fn tick(self: *Governor, arena: std.mem.Allocator, samples: []const Sample) Error![]const Decision {
        _ = self;
        _ = arena;
        _ = samples;
        return error.NotImplemented;
    }

    /// May a new instance of `want` bytes start now? Stub.
    pub fn canAdmit(self: *const Governor, want: u64, samples: []const Sample) Error!bool {
        _ = self;
        _ = want;
        _ = samples;
        return error.NotImplemented;
    }
};

test "governor keeps budget; tick is a stub" {
    var g = Governor.init(.{ .memory = 1 << 30 });
    try std.testing.expectEqual(@as(u64, 1 << 30), g.budget.memory);
    try std.testing.expectError(error.NotImplemented, g.tick(std.testing.allocator, &.{}));
}

test {
    std.testing.refAllDecls(@This());
}
