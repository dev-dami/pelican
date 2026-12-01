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

const Modules = @import("modules.zig").Modules;
const linux = std.os.linux;

fn dataModules(tmp: *std.testing.TmpDir) !Modules {
    var m: Modules = undefined; // session.read/remove use only data_fd
    const r = linux.openat(tmp.dir.handle, "data", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.TestUnexpectedResult;
    m.data_fd = @intCast(r);
    return m;
}

test "a mixed tree (sessions step deferred part way) reads correctly; daemon's check accepts the converter's output" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDirPath(io, "data/instances/old/workspace");
    try tmp.dir.createDirPath(io, "data/instances/new/workspace");
    const aj_old = try turn.metaJson(a, .{ .kind = "codex", .session = "old-sess" });
    const aj_new = try turn.metaJson(a, .{ .kind = "claude", .session = "new-sess" });
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/old/agent.json", .data = aj_old });
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/new/agent.json", .data = aj_new });
    var b: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &b);
    const data = try std.fs.path.join(a, &.{ b[0..n], "data" });
    // Format 3 (as a deferral at the sessions step leaves it) with one
    // instance already converted, the other not.
    try tmp.dir.writeFile(io, .{ .sub_path = "data/FORMAT", .data = "format = 3\n" });
    const blob = try store.migrate.sessionJson(a, aj_new);
    try std.testing.expect(session.acceptsMigrated(a, blob));
    try tmp.dir.createDirPath(io, "data/instances/new/sessions");
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/new/sessions/default.json", .data = blob });
    var m = try dataModules(&tmp);
    defer _ = linux.close(m.data_fd);
    try std.testing.expectEqualStrings("old-sess", session.read(&m, a, "old", session.default_name).?.session.?);
    try std.testing.expectEqualStrings("new-sess", session.read(&m, a, "new", session.default_name).?.session.?);
    // The next start finishes the step with the daemon's own check.
    var fail: store.migrate.Fail = .{};
    const rep = try store.migrate.run(a, io, data, .{ .session_check = session.acceptsMigrated, .session_max = session.max_bytes }, &fail);
    try std.testing.expectEqual(@as(u32, 4), rep.to);
    try std.testing.expect(!rep.deferred);
    try std.testing.expectEqualStrings("old-sess", session.read(&m, a, "old", session.default_name).?.session.?);
    try std.testing.expectEqualStrings("new-sess", session.read(&m, a, "new", session.default_name).?.session.?);
    // Closing `default` retires agent.json first: a crash between the two
    // unlinks cannot bring the session back (simulated: agent.json gone,
    // default.json still there reads as the live session, never the
    // legacy one; after both, nothing).
    try std.testing.expect(try session.remove(&m, "old", session.default_name));
    try std.testing.expect(session.read(&m, a, "old", session.default_name) == null);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "data/instances/old/agent.json", .{}));
}

test "closing default: an agent.json that cannot be unlinked stops the close before default.json is touched" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDirPath(io, "data/instances/x/sessions");
    const blob = try store.migrate.sessionJson(a, try turn.metaJson(a, .{ .kind = "claude", .session = "keep-me" }));
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/x/sessions/default.json", .data = blob });
    // agent.json is a non-empty dir: unlinkat(.., 0) fails with EISDIR (not ENOENT).
    try tmp.dir.createDirPath(io, "data/instances/x/agent.json");
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/x/agent.json/inner", .data = "x" });
    var m = try dataModules(&tmp);
    defer _ = linux.close(m.data_fd);
    try std.testing.expectError(error.IoFailed, session.remove(&m, "x", session.default_name));
    _ = try tmp.dir.statFile(io, "data/instances/x/sessions/default.json", .{});
    // Without a legacy agent.json: only default.json goes; closing again is "not there".
    try tmp.dir.deleteTree(io, "data/instances/x/agent.json");
    try std.testing.expect(try session.remove(&m, "x", session.default_name));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "data/instances/x/sessions/default.json", .{}));
    try std.testing.expect(!(try session.remove(&m, "x", session.default_name)));
}

test "closing default: a retry after an instance-dir fsync failure fsyncs again and reports ok only then" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDirPath(io, "data/instances/y/sessions");
    const aj = try turn.metaJson(a, .{ .kind = "claude" });
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/y/agent.json", .data = aj });
    const blob = try store.migrate.sessionJson(a, aj);
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/y/sessions/default.json", .data = blob });
    var m = try dataModules(&tmp);
    defer _ = linux.close(m.data_fd);
    turn.test_dir_fsync_fail = 1;
    defer turn.test_dir_fsync_fail = 0;
    // agent.json unlinked, the instance-dir fsync fails: close is not ok.
    try std.testing.expectError(error.IoFailed, session.remove(&m, "y", session.default_name));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "data/instances/y/agent.json", .{}));
    // Retry: agent.json is already gone (ENOENT) yet the instance dir is fsynced again.
    turn.test_dir_fsync_calls = 0;
    try std.testing.expect(try session.remove(&m, "y", session.default_name));
    try std.testing.expect(turn.test_dir_fsync_calls >= 2); // instance dir, then sessions dir
    // A failing fsync with nothing left to unlink is still returned.
    turn.test_dir_fsync_fail = 1;
    try std.testing.expectError(error.IoFailed, session.remove(&m, "y", session.default_name));
    try std.testing.expect(!(try session.remove(&m, "y", session.default_name)));
}
