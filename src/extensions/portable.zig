//! One portable extension: process state, line framing, the versioned
//! JSON-lines protocol (docs/EXTENSIONS.md), restart backoff.
//! Never blocks: all fds are non-blocking and the host drives I/O via poll.
const std = @import("std");
const linux = std.os.linux;
const proc = @import("proc.zig");
const glob = @import("glob.zig");
const extconfig = @import("extconfig.zig");

/// Protocol version spoken on the wire (`"pelican":1`).
pub const protocol_version: i64 = 1;
/// Longest accepted line from an extension, bytes.
pub const max_line: usize = 1 << 20;
/// Bytes read from one extension's stdout or stderr per pump; then yield.
pub const read_budget: usize = 64 * 1024;
/// Cap on bytes queued towards one extension; events beyond it are dropped.
pub const max_outq: usize = 256 * 1024;
const max_err_line: usize = 4096;

pub const HookKind = enum {
    on_spawn,
    on_sleep,
    on_resume,
    on_destroy,
};

pub const State = enum {
    /// Not running and not scheduled (unloaded or never started).
    stopped,
    /// Running, hello sent, waiting for the reply.
    handshaking,
    ready,
    /// Crashed or hung; restarts at `next_start_ms`.
    backoff,
    /// Disabled in config, or failed in a way a restart cannot fix.
    disabled,
};

pub const ReplyKind = enum { none, hook, command };

pub const Reply = struct {
    /// Hook verdict; null = missing or not a boolean (never approval).
    allow: ?bool = null,
    ok: bool = true,
    /// Owned by the Ext's gpa until taken.
    text: []u8 = &.{},
};

/// Line handed up to the host by `handleLine`.
pub const Emit = struct { topic: []u8, payload: []u8 };

pub const Ext = struct {
    gpa: std.mem.Allocator,
    cfg: extconfig.ExtConfig,
    state: State = .stopped,
    /// Why it is disabled, for `list`.
    why: []const u8 = "",
    child: ?proc.Child = null,
    /// The extension's own cgroup dir (kept across restarts, closed and
    /// removed on stop).
    cgroup_fd: ?linux.fd_t = null,

    inbuf: std.ArrayList(u8) = .empty,
    /// inbuf[0..scanned] holds no '\n'.
    scanned: usize = 0,
    errbuf: std.ArrayList(u8) = .empty,
    outq: std.ArrayList(u8) = .empty,

    /// Registration from the hello reply; reset on each start.
    meta: std.heap.ArenaAllocator,
    version: []const u8 = "",
    subscribe: []const []const u8 = &.{},
    hooks: std.EnumSet(HookKind) = .initEmpty(),
    commands: []const []const u8 = &.{},
    /// Emits the hello claimed (null = none claimed). Only narrows
    /// `cfg.emits`; see `mayEmit`.
    hello_emits: ?[]const []const u8 = null,

    deadline_ms: i64 = 0,
    next_start_ms: i64 = 0,
    ready_since_ms: i64 = 0,
    backoff_ms: u32 = 0,
    restarts: u32 = 0,
    dropped: u64 = 0,
    /// Lines over `max_line` (each one kills and restarts the extension).
    frame_violations: u32 = 0,

    next_id: u64 = 1,
    /// Request id we wait on (0 = none) and its reply once it arrives.
    waiting_id: u64 = 0,
    /// Which reply `waiting_id` expects: a hook_result for a hook, a
    /// command_result for a command. Any other kind is refused.
    waiting_kind: ReplyKind = .none,
    reply: ?Reply = null,

    pub fn init(gpa: std.mem.Allocator, cfg: extconfig.ExtConfig) Ext {
        return .{ .gpa = gpa, .cfg = cfg, .meta = .init(gpa), .state = if (cfg.enabled) .stopped else .disabled, .why = if (cfg.enabled) "" else "disabled in config" };
    }

    pub fn deinit(self: *Ext) void {
        self.inbuf.deinit(self.gpa);
        self.errbuf.deinit(self.gpa);
        self.outq.deinit(self.gpa);
        self.clearReply();
        self.meta.deinit();
        if (self.cgroup_fd) |fd| _ = linux.close(fd);
        self.cgroup_fd = null;
    }

    pub fn running(self: *const Ext) bool {
        return self.child != null;
    }

    pub fn clearReply(self: *Ext) void {
        if (self.reply) |r| self.gpa.free(r.text);
        self.reply = null;
        self.waiting_id = 0;
        self.waiting_kind = .none;
    }

    pub fn resetMeta(self: *Ext) void {
        _ = self.meta.reset(.retain_capacity);
        self.version = "";
        self.subscribe = &.{};
        self.hooks = .initEmpty();
        self.commands = &.{};
        self.hello_emits = null;
    }

    pub const EmitVerdict = enum { ok, reserved, not_granted, not_claimed };

    /// Whether this extension may emit `topic`: never a reserved topic;
    /// the operator's `emits` must match; if the hello listed emits, they
    /// must match too.
    pub fn mayEmit(self: *const Ext, topic: []const u8) EmitVerdict {
        if (reservedTopic(topic)) return .reserved;
        if (!glob.any(self.cfg.emits, topic)) return .not_granted;
        if (self.hello_emits) |h| if (!glob.any(h, topic)) return .not_claimed;
        return .ok;
    }

    /// Close fds and reap after the process is (being) killed.
    pub fn closeChild(self: *Ext) void {
        if (self.child) |*c| proc.closeIo(c);
        self.child = null;
        self.inbuf.clearRetainingCapacity();
        self.scanned = 0;
        self.errbuf.clearRetainingCapacity();
        self.outq.clearRetainingCapacity();
    }

    /// Queue one line (without '\n') and try to write it now. Returns false
    /// (and counts a drop) if the extension is not running or the queue is full.
    pub fn send(self: *Ext, line: []const u8) bool {
        const c = self.child orelse return false;
        if (self.outq.items.len + line.len + 1 > max_outq) {
            self.dropped += 1;
            return false;
        }
        self.outq.ensureUnusedCapacity(self.gpa, line.len + 1) catch {
            self.dropped += 1;
            return false;
        };
        self.outq.appendSliceAssumeCapacity(line);
        self.outq.appendAssumeCapacity('\n');
        _ = c;
        self.flush();
        return true;
    }

    /// Write as much of the queue as the socket takes. Errors are left for
    /// the read side (EOF/HUP) to report.
    pub fn flush(self: *Ext) void {
        const c = self.child orelse return;
        while (self.outq.items.len > 0) {
            const r = linux.sendto(c.sock, self.outq.items.ptr, self.outq.items.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
            if (linux.errno(r) != .SUCCESS or r == 0) return;
            const n: usize = r;
            std.mem.copyForwards(u8, self.outq.items[0 .. self.outq.items.len - n], self.outq.items[n..]);
            self.outq.shrinkRetainingCapacity(self.outq.items.len - n);
        }
    }

    pub const ReadResult = enum { more, eof, overflow };

    /// Read what is available from the socket into `inbuf`, at most
    /// `read_budget` bytes per call (the rest waits for the next pump).
    /// `.overflow` if any line, complete or not, exceeds `max_line`.
    pub fn readSock(self: *Ext) ReadResult {
        const c = self.child orelse return .eof;
        var buf: [16 * 1024]u8 = undefined;
        var budget: usize = read_budget;
        while (budget > 0) {
            const r = linux.read(c.sock, &buf, @min(buf.len, budget));
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .AGAIN, .INTR => return .more,
                else => return .eof,
            }
            if (r == 0) return .eof;
            budget -= r;
            self.inbuf.appendSlice(self.gpa, buf[0..r]) catch return .overflow;
            // `inbuf` starts at a line start (complete lines are consumed
            // after each read), so the first line is the only one that can
            // have grown past the cap; the rest of this call is < budget.
            if (self.nextNewline()) |nl| {
                if (nl > max_line) return .overflow;
            } else if (self.inbuf.items.len > max_line) return .overflow;
        }
        return .more;
    }

    /// Next complete line from `inbuf`, or null. The slice is valid until
    /// `consume` is called.
    pub fn nextLine(self: *Ext) ?[]const u8 {
        const nl = self.nextNewline() orelse return null;
        return std.mem.trimEnd(u8, self.inbuf.items[0..nl], "\r");
    }

    pub fn consume(self: *Ext) void {
        const nl = self.nextNewline() orelse return;
        const rest = self.inbuf.items.len - nl - 1;
        std.mem.copyForwards(u8, self.inbuf.items[0..rest], self.inbuf.items[nl + 1 ..]);
        self.inbuf.shrinkRetainingCapacity(rest);
        self.scanned = 0;
    }

    /// Index of the first '\n' in `inbuf`; remembers how far it looked so
    /// a long line in progress is not rescanned on every read.
    fn nextNewline(self: *Ext) ?usize {
        if (std.mem.indexOfScalarPos(u8, self.inbuf.items, self.scanned, '\n')) |nl| return nl;
        self.scanned = self.inbuf.items.len;
        return null;
    }

    /// Drain stderr, at most `read_budget` bytes per call (a spamming
    /// extension cannot hold the loop); calls `sink(ctx, line)` per line.
    /// Long lines are split.
    pub fn readErr(self: *Ext, ctx: anytype, comptime sink: fn (@TypeOf(ctx), *Ext, []const u8) void) void {
        const c = self.child orelse return;
        var buf: [4096]u8 = undefined;
        var budget: usize = read_budget;
        while (budget > 0) {
            const r = linux.read(c.err, &buf, @min(buf.len, budget));
            if (linux.errno(r) != .SUCCESS or r == 0) break;
            budget -= r;
            for (buf[0..r]) |b| {
                if (b == '\n' or self.errbuf.items.len >= max_err_line) {
                    sink(ctx, self, self.errbuf.items);
                    self.errbuf.clearRetainingCapacity();
                    if (b == '\n') continue;
                }
                self.errbuf.append(self.gpa, b) catch {};
            }
        }
    }
};

// ------------------------------------------------------------ encoding

/// Write `s` as a JSON string.
fn jstr(w: *std.Io.Writer, s: []const u8) !void {
    try std.json.Stringify.encodeJsonString(s, .{}, w);
}

pub fn encodeHello(w: *std.Io.Writer) !void {
    try w.writeAll("{\"pelican\":1,\"type\":\"hello\",\"daemon\":\"pelican\",\"hooks\":[\"on_spawn\",\"on_sleep\",\"on_resume\",\"on_destroy\"]}");
}

pub fn encodeShutdown(w: *std.Io.Writer) !void {
    try w.writeAll("{\"pelican\":1,\"type\":\"shutdown\"}");
}

/// `payload` is JSON text; newlines (only legal as whitespace in valid
/// JSON) are flattened so the message stays one line. Empty = null.
pub fn encodeEvent(w: *std.Io.Writer, topic: []const u8, source: []const u8, seq: u64, payload: []const u8) !void {
    try w.writeAll("{\"pelican\":1,\"type\":\"event\",\"topic\":");
    try jstr(w, topic);
    try w.writeAll(",\"source\":");
    try jstr(w, source);
    try w.print(",\"seq\":{d},\"payload\":", .{seq});
    const p = std.mem.trim(u8, payload, " \t\r\n");
    if (p.len == 0) {
        try w.writeAll("null");
    } else {
        for (p) |b| try w.writeByte(if (b == '\n' or b == '\r') ' ' else b);
    }
    try w.writeAll("}");
}

pub fn encodeHook(w: *std.Io.Writer, id: u64, kind: HookKind, inst_id: []const u8, inst_name: []const u8, memory_max: ?u64) !void {
    try w.print("{{\"pelican\":1,\"type\":\"hook\",\"id\":{d},\"hook\":\"{s}\",\"instance_id\":", .{ id, @tagName(kind) });
    try jstr(w, inst_id);
    try w.writeAll(",\"instance_name\":");
    try jstr(w, inst_name);
    if (memory_max) |m| try w.print(",\"memory_max\":{d}}}", .{m}) else try w.writeAll(",\"memory_max\":null}");
}

pub fn encodeCommand(w: *std.Io.Writer, id: u64, name: []const u8, args: []const []const u8) !void {
    try w.print("{{\"pelican\":1,\"type\":\"command\",\"id\":{d},\"name\":", .{id});
    try jstr(w, name);
    try w.writeAll(",\"args\":[");
    for (args, 0..) |a, i| {
        if (i > 0) try w.writeByte(',');
        try jstr(w, a);
    }
    try w.writeAll("]}");
}

// ------------------------------------------------------------ decoding

pub const Incoming = union(enum) {
    hello,
    emit: struct { topic: []const u8, payload: ?std.json.Value },
    /// `allow` is null when missing or not a boolean.
    hook_result: struct { id: u64, allow: ?bool, reason: []const u8 },
    command_result: struct { id: u64, ok: bool, output: []const u8 },
    log: struct { level: []const u8, msg: []const u8 },
};

pub const DecodeError = error{ BadMessage, VersionMismatch, OutOfMemory };

fn field(obj: std.json.ObjectMap, k: []const u8) ?std.json.Value {
    return obj.get(k);
}

fn fstr(obj: std.json.ObjectMap, k: []const u8) ?[]const u8 {
    const v = obj.get(k) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn fbool(obj: std.json.ObjectMap, k: []const u8, default: bool) bool {
    const v = obj.get(k) orelse return default;
    return switch (v) {
        .bool => |b| b,
        else => default,
    };
}

fn fboolOpt(obj: std.json.ObjectMap, k: []const u8) ?bool {
    const v = obj.get(k) orelse return null;
    return switch (v) {
        .bool => |b| b,
        else => null,
    };
}

fn fid(obj: std.json.ObjectMap) DecodeError!u64 {
    const v = obj.get("id") orelse return error.BadMessage;
    return switch (v) {
        .integer => |n| std.math.cast(u64, n) orelse error.BadMessage,
        else => error.BadMessage,
    };
}

/// Topics only the daemon and instances emit: `pelican.*`, `instance.*`,
/// and `<instance>.completed` / `<instance>.failed`.
pub fn reservedTopic(t: []const u8) bool {
    if (std.mem.startsWith(u8, t, "pelican.") or std.mem.startsWith(u8, t, "instance.") or std.mem.startsWith(u8, t, "host.storage")) return true;
    if (std.mem.eql(u8, t, "pelican") or std.mem.eql(u8, t, "instance")) return true;
    const dot = std.mem.indexOfScalar(u8, t, '.') orelse return false;
    const rest = t[dot + 1 ..];
    return std.mem.eql(u8, rest, "completed") or std.mem.eql(u8, rest, "failed");
}

test "reserved topics" {
    for ([_][]const u8{ "pelican.started", "instance.created", "review.failed", "coding-agent.completed", "pelican" }) |t|
        try std.testing.expect(reservedTopic(t));
    for ([_][]const u8{ "github.push", "github.check_run.completed", "fake.seen", "pelicans.x" }) |t|
        try std.testing.expect(!reservedTopic(t));
}

/// Topics: 1..255 bytes of [A-Za-z0-9._-], no empty segment.
pub fn validTopic(t: []const u8) bool {
    if (t.len == 0 or t.len > 255 or t[0] == '.' or t[t.len - 1] == '.') return false;
    var prev_dot = false;
    for (t) |c| {
        const dot = c == '.';
        if (dot and prev_dot) return false;
        if (!(std.ascii.isAlphanumeric(c) or dot or c == '_' or c == '-')) return false;
        prev_dot = dot;
    }
    return true;
}

/// Parse one line from an extension. Strings point into `root`.
pub fn decode(root: std.json.Value) DecodeError!Incoming {
    const obj = switch (root) {
        .object => |o| o,
        else => return error.BadMessage,
    };
    const ver = obj.get("pelican") orelse return error.BadMessage;
    switch (ver) {
        .integer => |n| if (n != protocol_version) return error.VersionMismatch,
        else => return error.BadMessage,
    }
    const t = fstr(obj, "type") orelse return error.BadMessage;
    const eq = std.mem.eql;
    if (eq(u8, t, "hello")) return .hello;
    if (eq(u8, t, "emit")) {
        const topic = fstr(obj, "topic") orelse return error.BadMessage;
        if (!validTopic(topic)) return error.BadMessage;
        return .{ .emit = .{ .topic = topic, .payload = field(obj, "payload") } };
    }
    if (eq(u8, t, "hook_result")) return .{ .hook_result = .{ .id = try fid(obj), .allow = fboolOpt(obj, "allow"), .reason = fstr(obj, "reason") orelse "" } };
    if (eq(u8, t, "command_result")) return .{ .command_result = .{ .id = try fid(obj), .ok = fbool(obj, "ok", true), .output = fstr(obj, "output") orelse "" } };
    if (eq(u8, t, "log")) return .{ .log = .{ .level = fstr(obj, "level") orelse "info", .msg = fstr(obj, "msg") orelse "" } };
    return error.BadMessage;
}

fn strList(a: std.mem.Allocator, obj: std.json.ObjectMap, k: []const u8) DecodeError![]const []const u8 {
    const v = obj.get(k) orelse return &.{};
    const arr = switch (v) {
        .array => |x| x,
        else => return error.BadMessage,
    };
    if (arr.items.len > 256) return error.BadMessage;
    const out = try a.alloc([]const u8, arr.items.len);
    for (arr.items, 0..) |item, i| out[i] = switch (item) {
        .string => |s| try a.dupe(u8, s),
        else => return error.BadMessage,
    };
    return out;
}

/// Fill the Ext's registration from a hello reply. Unknown hook names are
/// returned in `unknown_hooks` count for logging.
pub fn applyHello(ext: *Ext, root: std.json.Value) DecodeError!usize {
    const obj = root.object;
    ext.resetMeta();
    const a = ext.meta.allocator();
    ext.version = try a.dupe(u8, fstr(obj, "version") orelse "");
    ext.subscribe = try strList(a, obj, "subscribe");
    ext.commands = try strList(a, obj, "commands");
    if (obj.get("emits") != null) ext.hello_emits = try strList(a, obj, "emits");
    var unknown: usize = 0;
    for (try strList(a, obj, "hooks")) |h| {
        if (std.meta.stringToEnum(HookKind, h)) |k| ext.hooks.insert(k) else unknown += 1;
    }
    return unknown;
}

test "encode messages are single JSON lines" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try encodeEvent(&w, "review.failed", "inst-1", 7, "{\n \"a\": \"x\\ny\"\n}");
    const line = w.buffered();
    try std.testing.expect(std.mem.indexOfScalar(u8, line, '\n') == null);
    const p = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, line, .{});
    defer p.deinit();
    try std.testing.expectEqualStrings("x\ny", p.value.object.get("payload").?.object.get("a").?.string);

    w = .fixed(&buf);
    try encodeHook(&w, 3, .on_spawn, "i\"d", "review-agent", 1024);
    const p2 = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, w.buffered(), .{});
    defer p2.deinit();
    try std.testing.expectEqualStrings("i\"d", p2.value.object.get("instance_id").?.string);

    w = .fixed(&buf);
    try encodeCommand(&w, 4, "ping", &.{ "a", "b c" });
    const p3 = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, w.buffered(), .{});
    defer p3.deinit();
    try std.testing.expectEqual(@as(usize, 2), p3.value.object.get("args").?.array.items.len);
}

test "decode checks version, type and topics" {
    const gpa = std.testing.allocator;
    const cases = [_]struct { text: []const u8, err: ?DecodeError }{
        .{ .text = "{\"pelican\":1,\"type\":\"hello\",\"name\":\"x\"}", .err = null },
        .{ .text = "{\"pelican\":2,\"type\":\"hello\"}", .err = error.VersionMismatch },
        .{ .text = "{\"type\":\"hello\"}", .err = error.BadMessage },
        .{ .text = "{\"pelican\":1,\"type\":\"emit\",\"topic\":\"bad topic\"}", .err = error.BadMessage },
        .{ .text = "{\"pelican\":1,\"type\":\"emit\",\"topic\":\"github.push\",\"payload\":{}}", .err = null },
        .{ .text = "{\"pelican\":1,\"type\":\"hook_result\",\"allow\":false}", .err = error.BadMessage },
        .{ .text = "[1]", .err = error.BadMessage },
    };
    for (cases) |c| {
        const p = try std.json.parseFromSlice(std.json.Value, gpa, c.text, .{});
        defer p.deinit();
        if (c.err) |e| {
            try std.testing.expectError(e, decode(p.value));
        } else _ = try decode(p.value);
    }
    try std.testing.expect(validTopic("github.pull_request.opened"));
    try std.testing.expect(!validTopic("a..b"));
    try std.testing.expect(!validTopic(""));
}

test "applyHello registers hooks and lists" {
    var e = Ext.init(std.testing.allocator, .{ .name = "x", .command = &.{"/bin/true"}, .emits = &.{"*"} });
    defer e.deinit();
    const p = try std.json.parseFromSlice(std.json.Value, std.testing.allocator,
        \\{"pelican":1,"type":"hello","name":"x","version":"0.2","subscribe":["github.*"],"hooks":["on_spawn","on_bogus"],"commands":["ping"],"emits":["x.*"]}
    , .{});
    defer p.deinit();
    try std.testing.expectEqual(@as(usize, 1), try applyHello(&e, p.value));
    try std.testing.expect(e.hooks.contains(.on_spawn));
    try std.testing.expect(!e.hooks.contains(.on_sleep));
    try std.testing.expectEqualStrings("github.*", e.subscribe[0]);
    try std.testing.expectEqual(.ok, e.mayEmit("x.done"));
    try std.testing.expectEqual(.not_claimed, e.mayEmit("y.done"));
    try std.testing.expectEqual(.reserved, e.mayEmit("x.failed"));
}
