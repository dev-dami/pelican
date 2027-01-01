//! Agent sessions of an instance (ADR 0002 §1, card dx-env).
//!
//! An instance holds any number of named agent sessions. Each is one file,
//! `<data>/instances/<n>/sessions/<session>.json` (daemon-owned: tmp +
//! fsync + rename beneath the data dir, never following a symlink), schema
//! `{"v":2,"session","agent","model","tools","harness_session","usage_*",
//! "usage_day","usage_day_tokens"}`. A v0.2 `agent.json` is read as session
//! `default` (`agent` = its `kind`) and moved to `sessions/default.json` on
//! the next save. A turn without `session` means `default`.
//!
//! In memory a session is a `turn.Meta` (its `kind` is the adapter name,
//! `session` the harness's session id) so the turn code is unchanged;
//! `SessionMeta` is the interface dx-harness consumes.
const std = @import("std");
const linux = std.os.linux;
const fsx = @import("fsx.zig");
const turn = @import("turn.zig");
const modules = @import("modules.zig");
const Modules = modules.Modules;

pub const default_name = "default";
/// Sessions per instance at most (each is one small file; `list` reads all).
pub const max_sessions: usize = 32;
/// Largest session file `read` takes.
pub const max_bytes = 64 * 1024;

/// What a turn needs from a session (dx-harness reads `agent` as the
/// adapter name).
pub const SessionMeta = struct {
    session: []const u8,
    agent: []const u8,
    model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null,
    harness_session: ?[]const u8 = null,
};

/// The on-disk form (v2).
const File = struct {
    v: u32 = 2,
    session: []const u8,
    agent: []const u8,
    model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null,
    harness_session: ?[]const u8 = null,
    usage_requests: u64 = 0,
    usage_input_tokens: u64 = 0,
    usage_output_tokens: u64 = 0,
    usage_day: u64 = 0,
    usage_day_tokens: u64 = 0,
};

/// Fields of older files that were removed (`turn.removedState`).
const Removed = struct {
    mcp: ?std.json.Value = null,
    hooks: ?std.json.Value = null,
    settings: ?std.json.Value = null,
    fork_session: bool = false,
};

/// Session names: `[a-z0-9-]{1,32}`, not starting with '-'.
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or s[0] == '-') return false;
    for (s) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

pub fn toSessionMeta(name: []const u8, m: turn.Meta) SessionMeta {
    return .{ .session = name, .agent = m.kind, .model = m.model, .tools = m.tools, .harness_session = m.session };
}

/// The file bytes for session `name` holding `m`.
pub fn encode(a: std.mem.Allocator, name: []const u8, m: turn.Meta) ![]u8 {
    const f: File = .{
        .session = name,
        .agent = m.kind,
        .model = m.model,
        .tools = m.tools,
        .harness_session = m.session,
        .usage_requests = m.usage_requests,
        .usage_input_tokens = m.usage_input_tokens,
        .usage_output_tokens = m.usage_output_tokens,
        .usage_day = m.usage_day,
        .usage_day_tokens = m.usage_day_tokens,
    };
    return std.json.Stringify.valueAlloc(a, f, .{ .emit_null_optional_fields = false });
}

/// Parse a v2 session file; null = malformed, another version, or a name
/// that does not match `name`.
pub fn decode(a: std.mem.Allocator, name: []const u8, bytes: []const u8) ?turn.Meta {
    const opts: std.json.ParseOptions = .{ .ignore_unknown_fields = true, .allocate = .alloc_always };
    const f = std.json.parseFromSliceLeaky(File, a, bytes, opts) catch return null;
    if (f.v != 2 or !std.mem.eql(u8, f.session, name) or !validAgent(f.agent)) return null;
    const old = std.json.parseFromSliceLeaky(Removed, a, bytes, opts) catch return null;
    return .{
        .kind = f.agent,
        .model = f.model,
        .tools = f.tools,
        .session = f.harness_session,
        .refused = turn.removedState(f.agent, old.mcp, old.hooks, old.settings, old.fork_session),
        .usage_requests = f.usage_requests,
        .usage_input_tokens = f.usage_input_tokens,
        .usage_output_tokens = f.usage_output_tokens,
        .usage_day = f.usage_day,
        .usage_day_tokens = f.usage_day_tokens,
    };
}

/// A stored agent name: `[a-z][a-z0-9-]{0,31}` (older pecks have others).
pub fn validAgent(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or s[0] < 'a' or s[0] > 'z') return false;
    for (s) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

fn readAt(m: *Modules, a: std.mem.Allocator, rel: [:0]const u8) ?[]u8 {
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return null;
    if ((st.mode & linux.S.IFMT) != linux.S.IFREG) return null;
    const buf = a.alloc(u8, @min(@as(usize, @intCast(@max(st.size, 0))), max_bytes)) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    return buf[0..n];
}

/// Session `name` of instance `inst`; null = no such session. `default`
/// falls back to a v0.2 `agent.json`.
pub fn read(m: *Modules, a: std.mem.Allocator, inst: []const u8, name: []const u8) ?turn.Meta {
    if (!validName(name)) return null;
    var pb: [192]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/sessions/{s}.json", .{ inst, name }) catch return null;
    var meta = blk: {
        if (readAt(m, a, rel)) |bytes| break :blk decode(a, name, bytes) orelse return null;
        if (!std.mem.eql(u8, name, default_name)) return null;
        break :blk turn.readLegacyMeta(m, a, inst) orelse return null;
    };
    // The refusal names the peck: it is shown away from any request for it.
    if (meta.refused) |why| meta.refused = std.fmt.allocPrint(a, "peck '{s}': {s}", .{ inst, why }) catch why;
    return meta;
}

/// The instance's sessions: names (sorted), at most `max_sessions`.
/// `default` is listed when only the v0.2 `agent.json` holds it.
pub fn list(m: *Modules, a: std.mem.Allocator, inst: []const u8) []const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var pb: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/sessions", .{inst}) catch return &.{};
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) == .SUCCESS) {
        const fd: i32 = @intCast(r);
        defer fsx.closeFd(fd);
        var buf: [4096]u8 align(8) = undefined;
        outer: while (true) {
            const n = linux.getdents64(fd, &buf, buf.len);
            if (linux.errno(n) != .SUCCESS or n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
                const np: [*:0]const u8 = @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")]);
                off += d.reclen;
                const fname = std.mem.span(np);
                if (!std.mem.endsWith(u8, fname, ".json")) continue;
                const s = fname[0 .. fname.len - ".json".len];
                if (!validName(s)) continue;
                out.append(a, a.dupe(u8, s) catch continue) catch continue;
                if (out.items.len >= max_sessions) break :outer;
            }
        }
    }
    var has_default = false;
    for (out.items) |s| if (std.mem.eql(u8, s, default_name)) {
        has_default = true;
    };
    if (!has_default and turn.readLegacyMeta(m, a, inst) != null) out.append(a, default_name) catch {};
    std.mem.sort([]const u8, out.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    return out.items;
}

/// Whether the instance has any agent session (it is an agent instance).
pub fn any(m: *Modules, a: std.mem.Allocator, inst: []const u8) bool {
    return list(m, a, inst).len > 0;
}

/// The session a turn without `session` runs in: `default` when present,
/// else the instance's only session. null = none or ambiguous.
pub fn implicit(m: *Modules, a: std.mem.Allocator, inst: []const u8) ?[]const u8 {
    const names = list(m, a, inst);
    for (names) |s| if (std.mem.eql(u8, s, default_name)) return default_name;
    return if (names.len == 1) names[0] else null;
}

fn ensureDir(m: *Modules, inst: []const u8) !void {
    var pb: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/sessions", .{inst}) catch return error.BadPath;
    const r = linux.mkdirat(m.data_fd, rel, 0o700);
    switch (linux.errno(r)) {
        .SUCCESS, .EXIST => {},
        else => |e| return turn.ioErrPub(e, error.IoFailed),
    }
}

/// Save session `name` atomically (tmp + fsync + rename). Saving
/// `default` retires a v0.2 `agent.json` once the new file is in place.
pub fn write(m: *Modules, a: std.mem.Allocator, inst: []const u8, name: []const u8, meta: turn.Meta) !void {
    if (!validName(name)) return error.BadPath;
    // A refused record stays on disk as it is.
    if (meta.refused != null) return error.RemovedSession;
    try ensureDir(m, inst);
    const blob = try encode(a, name, meta);
    var tb: [200]u8 = undefined;
    var fb: [200]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/sessions/{s}.json.tmp", .{ inst, name }) catch return error.BadPath;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/sessions/{s}.json", .{ inst, name }) catch return error.BadPath;
    try turn.writeFileAtomic(m, tmp, fin, blob);
    if (std.mem.eql(u8, name, default_name)) _ = try turn.retireLegacyMetaDurable(m, inst);
}

/// The instance-wide token count of one UTC day (every session, closed
/// ones included): `instances/<n>/usage.json`. agents.max_tokens_per_day
/// is enforced on it; the sessions' own counts are for display, and
/// closing a session never takes its tokens out of the day's total.
pub const DayUsage = struct { day: u64 = 0, day_tokens: u64 = 0 };

/// Tokens the instance spent on UTC day `today`. Without the file (a data
/// dir from before it), the sum of the sessions' counts of today.
pub fn instDayTokens(m: *Modules, a: std.mem.Allocator, inst: []const u8, today: u64) u64 {
    var pb: [192]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/usage.json", .{inst}) catch return 0;
    if (readAt(m, a, rel)) |bytes| {
        if (std.json.parseFromSliceLeaky(DayUsage, a, bytes, .{ .ignore_unknown_fields = true })) |u|
            return if (u.day == today) u.day_tokens else 0
        else |_| {}
    }
    var sum: u64 = 0;
    for (list(m, a, inst)) |sn| if (read(m, a, inst, sn)) |x| {
        sum +|= turn.dayTokens(x, today);
    };
    return sum;
}

/// Save the instance-wide day count atomically.
pub fn writeInstDay(m: *Modules, a: std.mem.Allocator, inst: []const u8, u: DayUsage) !void {
    const blob = try std.json.Stringify.valueAlloc(a, u, .{});
    var tb: [200]u8 = undefined;
    var fb: [200]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/usage.json.tmp", .{inst}) catch return error.BadPath;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/usage.json", .{inst}) catch return error.BadPath;
    try turn.writeFileAtomic(m, tmp, fin, blob);
}

/// Remove session `name`. false = it did not exist. An unlink that fails
/// for any reason but "not there" is returned and the session stays.
/// `default`: the v0.2 agent.json goes first and its removal is made
/// durable before sessions/default.json is unlinked (and that one fsynced):
/// `read` falls back to agent.json when sessions/default.json is missing,
/// so any other order, or an agent.json that outlives a failed unlink,
/// would bring a closed session back.
pub fn remove(m: *Modules, inst: []const u8, name: []const u8) !bool {
    if (!validName(name)) return false;
    var fb: [200]u8 = undefined;
    var db: [200]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&fb, "instances/{s}/sessions/{s}.json", .{ inst, name }) catch return false;
    var gone = false;
    if (std.mem.eql(u8, name, default_name)) {
        // The instance dir is fsynced after the unlink attempt even when
        // there was nothing to unlink (ENOENT): a retry after an fsync
        // failure must not trust that the earlier unlink is on disk.
        if (try turn.retireLegacyMetaDurable(m, inst)) gone = true;
    }
    const e = linux.errno(linux.unlinkat(m.data_fd, fin, 0));
    switch (e) {
        .SUCCESS => {
            gone = true;
            const sdir = std.fmt.bufPrintZ(&db, "instances/{s}/sessions", .{inst}) catch return error.BadPath;
            try turn.fsyncDirRel(m, sdir);
        },
        .NOENT => {},
        else => return turn.ioErrPub(e, error.IoFailed),
    }
    return gone;
}

test "session names" {
    try std.testing.expect(validName("default"));
    try std.testing.expect(validName("review-2"));
    try std.testing.expect(!validName(""));
    try std.testing.expect(!validName("-x"));
    try std.testing.expect(!validName("Ab"));
    try std.testing.expect(!validName("a/b"));
    try std.testing.expect(!validName("a" ** 33));
    try std.testing.expect(validAgent("claude"));
    try std.testing.expect(validAgent("my-agent2"));
    try std.testing.expect(!validAgent("2x"));
    try std.testing.expect(!validAgent("A"));
}

test "session file round trip and name check" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m: turn.Meta = .{ .kind = "claude", .model = "o4", .session = "abc-1", .usage_requests = 3, .usage_day = 9, .usage_day_tokens = 70 };
    const b = try encode(a, "review", m);
    try std.testing.expect(std.mem.indexOf(u8, b, "\"v\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, b, "\"harness_session\":\"abc-1\"") != null);
    const back = decode(a, "review", b).?;
    try std.testing.expectEqualStrings("claude", back.kind);
    try std.testing.expectEqualStrings("abc-1", back.session.?);
    try std.testing.expectEqual(@as(u64, 70), back.usage_day_tokens);
    try std.testing.expect(back.refused == null);
    // A file renamed to another session's name is refused.
    try std.testing.expect(decode(a, "other", b) == null);
    try std.testing.expect(decode(a, "review", "{\"v\":1,\"session\":\"review\",\"agent\":\"claude\"}") == null);
    try std.testing.expect(decode(a, "review", "not json") == null);
    const sm = toSessionMeta("review", back);
    try std.testing.expectEqualStrings("claude", sm.agent);
    try std.testing.expectEqualStrings("abc-1", sm.harness_session.?);
}

/// `write` and `remove` use only data_fd.
fn dataModules(tmp: *std.testing.TmpDir) !Modules {
    var m: Modules = undefined;
    const r = linux.openat(tmp.dir.handle, "data", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.TestUnexpectedResult;
    m.data_fd = @intCast(r);
    return m;
}

test "closing default: an agent.json that cannot be unlinked stops the close before default.json is touched" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDirPath(io, "data/instances/x/sessions");
    const blob = try encode(a, default_name, .{ .kind = "claude", .session = "keep-me" });
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/x/sessions/default.json", .data = blob });
    // agent.json is a non-empty dir: unlinkat(.., 0) fails with EISDIR (not ENOENT).
    try tmp.dir.createDirPath(io, "data/instances/x/agent.json");
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/x/agent.json/inner", .data = "x" });
    var m = try dataModules(&tmp);
    defer _ = linux.close(m.data_fd);
    try std.testing.expectError(error.IoFailed, remove(&m, "x", default_name));
    _ = try tmp.dir.statFile(io, "data/instances/x/sessions/default.json", .{});
    // Without a legacy agent.json: only default.json goes; closing again is "not there".
    try tmp.dir.deleteTree(io, "data/instances/x/agent.json");
    try std.testing.expect(try remove(&m, "x", default_name));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "data/instances/x/sessions/default.json", .{}));
    try std.testing.expect(!(try remove(&m, "x", default_name)));
}

test "closing default: a retry after an instance-dir fsync failure fsyncs again and reports ok only then" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDirPath(io, "data/instances/y/sessions");
    const meta: turn.Meta = .{ .kind = "claude" };
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/y/agent.json", .data = try turn.metaJson(a, meta) });
    try tmp.dir.writeFile(io, .{ .sub_path = "data/instances/y/sessions/default.json", .data = try encode(a, default_name, meta) });
    var m = try dataModules(&tmp);
    defer _ = linux.close(m.data_fd);
    turn.test_dir_fsync_fail = 1;
    defer turn.test_dir_fsync_fail = 0;
    // agent.json unlinked, the instance-dir fsync fails: close is not ok.
    try std.testing.expectError(error.IoFailed, remove(&m, "y", default_name));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "data/instances/y/agent.json", .{}));
    // Retry: agent.json is already gone (ENOENT) yet the instance dir is fsynced again.
    turn.test_dir_fsync_calls = 0;
    try std.testing.expect(try remove(&m, "y", default_name));
    try std.testing.expect(turn.test_dir_fsync_calls >= 2); // instance dir, then sessions dir
    // A failing fsync with nothing left to unlink is still returned.
    turn.test_dir_fsync_fail = 1;
    try std.testing.expectError(error.IoFailed, remove(&m, "y", default_name));
    try std.testing.expect(!(try remove(&m, "y", default_name)));
}
