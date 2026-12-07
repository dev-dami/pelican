//! flock agent layer: provider-neutral model types, API clients, sandboxes,
//! tools, the tool loop and the factory (stations and supervision).
pub const util = @import("util.zig");
pub const model = @import("model.zig");
pub const http = @import("http.zig");
pub const anthropic = @import("anthropic.zig");
pub const openai_compat = @import("openai_compat.zig");
pub const mock = @import("mock.zig");
pub const sandbox = @import("sandbox.zig");
pub const tools = @import("tools.zig");
pub const loop = @import("loop.zig");
pub const factory = @import("factory.zig");

test {
    _ = @import("tests.zig");
}
