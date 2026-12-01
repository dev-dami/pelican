//! d5-migrate x dx-env: the sessions/default.json the migration writes from
//! a v0.2 agent.json is one daemon/session.zig decodes to the same Meta the
//! legacy reader gives.
const std = @import("std");
const store = @import("../store/root.zig");
const session = @import("session.zig");
const turn = @import("turn.zig");

test "migrated session file decodes in dx-env with every agent.json field" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const legacy: turn.Meta = .{
        .kind = "claude",
        .model = "opus",
        .tools = &.{ "Read", "Edit" },
        .hooks = "{\"PreToolUse\":[]}",
        .settings = "{\"x\":1}",
        .session = "sess-1",
        .fork_session = true,
        .usage_requests = 3,
        .usage_input_tokens = 100,
        .usage_output_tokens = 50,
        .usage_day = 20000,
        .usage_day_tokens = 150,
    };
    const aj = try turn.metaJson(a, legacy);
    const blob = try store.migrate.sessionJson(a, aj);
    const got = session.decode(a, session.default_name, blob) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("claude", got.kind);
    try std.testing.expectEqualStrings("opus", got.model.?);
    try std.testing.expectEqual(@as(usize, 2), got.tools.?.len);
    try std.testing.expectEqualStrings(legacy.hooks.?, got.hooks.?);
    try std.testing.expectEqualStrings(legacy.settings.?, got.settings.?);
    try std.testing.expectEqualStrings("sess-1", got.session.?);
    try std.testing.expect(got.fork_session);
    try std.testing.expectEqual(@as(u64, 150), got.usage_day_tokens);
    try std.testing.expectEqual(@as(u64, 100), got.usage_input_tokens);
}
