//! flock: fiber runtime (rt) plus the agent layer built on it (agent).
pub const rt = @import("rt/root.zig");
pub const agent = @import("agent/root.zig");

test {
    _ = @import("rt/root.zig");
    _ = @import("agent/root.zig");
}
