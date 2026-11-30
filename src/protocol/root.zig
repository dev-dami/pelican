//! protocol: wire format between client, daemon and portable extensions.
//! JSON lines over the unix socket `<run dir>/pelican.sock`: one JSON object
//! per line, UTF-8, '\n' terminated. Every message carries `v` (version).
//! Full description with examples: docs/PROTOCOL.md.
//!
//! Message kinds (told apart by which key is present):
//!   request   {"v":1,"id":7,"method":"spawn","params":{...}}
//!   response  {"v":1,"id":7,"result":{...}} | {"v":1,"id":7,"error":{"code":..,"message":..}}
//!   event     {"v":1,"id":7,"event":{"topic":..,"source":..,"seq":..,"payload":..}}
//!   chunk     {"v":1,"id":7,"chunk":{"stream":"stdout","data":"<base64>"}}
//! Events and chunks are streamed before the final response of request `id`.
const std = @import("std");

/// Bump on any incompatible change. Peers reject other versions.
pub const version: u32 = 1;

/// Longest accepted line, including '\n'. Bigger payloads go by file path
/// or by the raw-with-length write form.
pub const max_line: usize = 1 << 20;

/// Largest binary payload carried in one message (base64 grows it by 4/3).
pub const max_data: usize = 512 * 1024;

/// Largest raw body accepted after a `write` request with `raw_len`.
pub const max_raw: usize = 16 << 20;

/// Request methods. CLI primitives map 1:1 (see src/main.zig routes).
/// Wire names are the tag names, except `config_reload` = "config.reload".
pub const Method = enum {
    spawn,
    exec,
    read,
    write,
    emit,
    await,
    checkpoint,
    hibernate,
    @"resume",
    destroy,
    list,
    status,
    config_reload,
    shutdown,
    ping,
    /// Version handshake; must be the first request on a connection.
    hello,

    pub fn wireName(m: Method) []const u8 {
        return switch (m) {
            .config_reload => "config.reload",
            else => @tagName(m),
        };
    }

    pub fn fromWire(s: []const u8) ?Method {
        if (std.mem.eql(u8, s, "config.reload")) return .config_reload;
        if (std.mem.eql(u8, s, "config_reload")) return null;
        return std.meta.stringToEnum(Method, s);
    }
};

/// Stable error codes carried in ErrorBody.code.
pub const code = struct {
    pub const bad_request = "bad_request";
    pub const bad_params = "bad_params";
    pub const unknown_method = "unknown_method";
    pub const version_mismatch = "version_mismatch";
    pub const handshake_required = "handshake_required";
    pub const line_too_long = "line_too_long";
    pub const not_found = "not_found";
    pub const exists = "exists";
    pub const not_implemented = "not_implemented";
    pub const invalid_state = "invalid_state";
    pub const limit_reached = "limit_reached";
    pub const too_large = "too_large";
    pub const permission_denied = "permission_denied";
    pub const busy = "busy";
    pub const timeout = "timeout";
    pub const internal = "internal";
    pub const shutting_down = "shutting_down";
    /// Not possible on this host or build (e.g. exec with an unknown rung).
    pub const unsupported = "unsupported";
    /// The daemon refused this socket peer itself: it runs inside the
    /// pelican cgroup tree (an instance) or another pid/user namespace, or
    /// its identity could not be verified. Sent at accept, with id 0.
    pub const peer_rejected = "peer_rejected";
    /// exec on an instance that was spawned without a program.
    pub const no_program = "no_program";
};

/// Lifecycle event names the daemon publishes as `<instance>.<verb>`.
pub const lifecycle_verbs = [_][]const u8{ "completed", "failed" };

/// True for `<name>.<verb>` with a lifecycle verb: only the daemon
/// publishes these, whether or not instance `<name>` exists yet.
pub fn isLifecycleTopic(topic: []const u8) bool {
    const dot = std.mem.indexOfScalar(u8, topic, '.') orelse return false;
    if (dot == 0) return false;
    const rest = topic[dot + 1 ..];
    for (lifecycle_verbs) |v| if (std.mem.eql(u8, rest, v)) return true;
    return false;
}

/// The instance-name segment of a topic (`web` in `web.completed`).
pub fn topicHead(topic: []const u8) []const u8 {
    const dot = std.mem.indexOfScalar(u8, topic, '.') orelse return topic;
    return topic[0..dot];
}

/// Client -> daemon. `{"v":1,"id":7,"method":"spawn","params":{...}}`
pub const Request = struct {
    v: u32 = version,
    /// Chosen by the client, echoed in the response.
    id: u64,
    method: Method,
    /// Method-specific object; schema owned by the module serving the method.
    params: ?std.json.Value = null,
};

pub const ErrorBody = struct {
    /// Stable machine code, e.g. "not_found", "not_implemented", "busy".
    code: []const u8,
    message: []const u8 = "",
};

/// Daemon -> client. Exactly one of result / @"error" is set.
pub const Response = struct {
    v: u32 = version,
    id: u64,
    result: ?std.json.Value = null,
    @"error": ?ErrorBody = null,
};

/// Daemon -> client, streamed for an `await` request (`id`), or unsolicited
/// with id 0. `{"v":1,"id":7,"event":{...}}`
pub const EventMsg = struct {
    v: u32 = version,
    topic: []const u8,
    /// Instance that emitted it, empty if external.
    source: []const u8 = "",
    seq: u64 = 0,
    payload: ?std.json.Value = null,
    /// Request this event answers (an `await`); 0 = unsolicited.
    id: u64 = 0,
};

pub const Stream = enum { stdout, stderr };

/// Daemon -> client, streamed output of an `exec` request. `data` is raw
/// bytes here and base64 on the wire, at most `max_data` per chunk.
pub const Chunk = struct {
    v: u32 = version,
    id: u64,
    stream: Stream,
    data: []const u8,
};

/// One line on the wire.
pub const Message = union(enum) {
    request: Request,
    response: Response,
    event: EventMsg,
    chunk: Chunk,
};

pub const Error = error{ NotImplemented, OutOfMemory, BadMessage, VersionMismatch, LineTooLong, WriteFailed };

/// Write `msg` as one JSON line ('\n' terminated). Does not flush.
pub fn encode(w: *std.Io.Writer, msg: Message) Error!void {
    var s: std.json.Stringify = .{ .writer = w, .options = .{ .emit_null_optional_fields = false } };
    s.beginObject() catch return error.WriteFailed;
    encodeBody(&s, msg) catch return error.WriteFailed;
    s.endObject() catch return error.WriteFailed;
    w.writeByte('\n') catch return error.WriteFailed;
}

fn encodeBody(s: *std.json.Stringify, msg: Message) !void {
    switch (msg) {
        .request => |r| {
            try s.objectField("v");
            try s.write(r.v);
            try s.objectField("id");
            try s.write(r.id);
            try s.objectField("method");
            try s.write(r.method.wireName());
            if (r.params) |p| {
                try s.objectField("params");
                try s.write(p);
            }
        },
        .response => |r| {
            try s.objectField("v");
            try s.write(r.v);
            try s.objectField("id");
            try s.write(r.id);
            if (r.@"error") |e| {
                try s.objectField("error");
                try s.write(e);
            } else {
                try s.objectField("result");
                try s.write(r.result orelse std.json.Value{ .object = .empty });
            }
        },
        .event => |e| {
            try s.objectField("v");
            try s.write(e.v);
            try s.objectField("id");
            try s.write(e.id);
            try s.objectField("event");
            try s.beginObject();
            try s.objectField("topic");
            try s.write(e.topic);
            try s.objectField("source");
            try s.write(e.source);
            try s.objectField("seq");
            try s.write(e.seq);
            try s.objectField("payload");
            try s.write(e.payload orelse std.json.Value.null);
            try s.endObject();
        },
        .chunk => |c| {
            try s.objectField("v");
            try s.write(c.v);
            try s.objectField("id");
            try s.write(c.id);
            try s.objectField("chunk");
            try s.beginObject();
            try s.objectField("stream");
            try s.write(@tagName(c.stream));
            try s.objectField("data");
            try s.beginWriteRaw();
            try s.writer.writeByte('"');
            try std.base64.standard.Encoder.encodeWriter(s.writer, c.data);
            try s.writer.writeByte('"');
            s.endWriteRaw();
            try s.endObject();
        },
    }
}

/// Encode into a fresh buffer (line includes '\n').
pub fn encodeAlloc(gpa: std.mem.Allocator, msg: Message) Error![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    encode(&aw.writer, msg) catch |e| switch (e) {
        error.WriteFailed => return error.OutOfMemory,
        else => return e,
    };
    return aw.toOwnedSlice() catch return error.OutOfMemory;
}

/// Why a line could not be decoded, with the request id when it was readable
/// so the daemon can answer that request.
pub const Failure = struct {
    id: u64 = 0,
    code: []const u8,
    message: []const u8,
};

pub const Decoded = union(enum) {
    ok: Message,
    fail: Failure,
};

/// Parse one line (without '\n') and report why it failed, if it did.
pub fn decodeDetailed(arena: std.mem.Allocator, line: []const u8) error{OutOfMemory}!Decoded {
    if (line.len + 1 > max_line) return .{ .fail = .{ .code = code.line_too_long, .message = "line exceeds max_line" } };
    const root = std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .fail = .{ .code = code.bad_request, .message = "not valid JSON" } },
    };
    if (root != .object) return .{ .fail = .{ .code = code.bad_request, .message = "message must be a JSON object" } };
    const obj = root.object;
    const id: u64 = if (obj.get("id")) |v| (asU64(v) orelse return .{ .fail = .{ .code = code.bad_request, .message = "id must be a non-negative integer" } }) else 0;
    const v = obj.get("v") orelse return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "missing protocol version \"v\"" } };
    const ver = asU64(v) orelse return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "\"v\" must be an integer" } };
    if (ver != version) return .{ .fail = .{
        .id = id,
        .code = code.version_mismatch,
        .message = try std.fmt.allocPrint(arena, "peer speaks protocol v{d}, this side speaks v{d}; upgrade the older side", .{ ver, version }),
    } };

    if (obj.get("method")) |m| {
        if (m != .string) return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "method must be a string" } };
        const method = Method.fromWire(m.string) orelse return .{ .fail = .{
            .id = id,
            .code = code.unknown_method,
            .message = try std.fmt.allocPrint(arena, "unknown method '{s}'", .{m.string}),
        } };
        // id 0 is reserved for connection-level errors from the daemon.
        if (obj.get("id") == null or id == 0) return .{ .fail = .{ .code = code.bad_request, .message = "request id must be a positive integer (0 is reserved for connection-level errors)" } };
        const params = obj.get("params");
        if (params) |p| if (p != .object and p != .null) return .{ .fail = .{ .id = id, .code = code.bad_params, .message = "params must be an object" } };
        return .{ .ok = .{ .request = .{ .id = id, .method = method, .params = if (params) |p| (if (p == .null) null else p) else null } } };
    }
    if (obj.get("error")) |e| {
        if (e != .object) return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "error must be an object" } };
        const c = getStr(e, "code") orelse return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "error.code missing" } };
        return .{ .ok = .{ .response = .{ .id = id, .@"error" = .{ .code = c, .message = getStr(e, "message") orelse "" } } } };
    }
    if (obj.get("result")) |r| return .{ .ok = .{ .response = .{ .id = id, .result = r } } };
    if (obj.get("event")) |e| {
        if (e != .object) return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "event must be an object" } };
        const topic = getStr(e, "topic") orelse return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "event.topic missing" } };
        const payload = e.object.get("payload");
        return .{ .ok = .{ .event = .{
            .id = id,
            .topic = topic,
            .source = getStr(e, "source") orelse "",
            .seq = getU64(e, "seq") orelse 0,
            .payload = if (payload) |p| (if (p == .null) null else p) else null,
        } } };
    }
    if (obj.get("chunk")) |c| {
        const bad: Decoded = .{ .fail = .{ .id = id, .code = code.bad_request, .message = "chunk needs stream and base64 data" } };
        if (c != .object) return bad;
        const stream = std.meta.stringToEnum(Stream, getStr(c, "stream") orelse return bad) orelse return bad;
        const b64 = getStr(c, "data") orelse return bad;
        const data = decodeBase64(arena, b64) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return bad,
        };
        return .{ .ok = .{ .chunk = .{ .id = id, .stream = stream, .data = data } } };
    }
    return .{ .fail = .{ .id = id, .code = code.bad_request, .message = "message has none of method, result, error, event, chunk" } };
}

/// Parse one line (without '\n'). Rejects v != version.
pub fn decode(arena: std.mem.Allocator, line: []const u8) Error!Message {
    return switch (try decodeDetailed(arena, line)) {
        .ok => |m| m,
        .fail => |f| if (std.mem.eql(u8, f.code, code.version_mismatch))
            error.VersionMismatch
        else if (std.mem.eql(u8, f.code, code.line_too_long))
            error.LineTooLong
        else
            error.BadMessage,
    };
}

pub fn decodeBase64(arena: std.mem.Allocator, b64: []const u8) error{ OutOfMemory, InvalidBase64 }![]u8 {
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(b64) catch return error.InvalidBase64;
    const out = try arena.alloc(u8, n);
    dec.decode(out, b64) catch return error.InvalidBase64;
    return out;
}

pub fn encodeBase64(arena: std.mem.Allocator, data: []const u8) error{OutOfMemory}![]u8 {
    const enc = std.base64.standard.Encoder;
    const out = try arena.alloc(u8, enc.calcSize(data.len));
    _ = enc.encode(out, data);
    return out;
}

// ---- params helpers (shared by daemon and client) ----

fn asU64(v: std.json.Value) ?u64 {
    return switch (v) {
        .integer => |i| if (i >= 0) @intCast(i) else null,
        else => null,
    };
}

pub fn getStr(obj: ?std.json.Value, key: []const u8) ?[]const u8 {
    const o = obj orelse return null;
    if (o != .object) return null;
    const v = o.object.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

pub fn getU64(obj: ?std.json.Value, key: []const u8) ?u64 {
    const o = obj orelse return null;
    if (o != .object) return null;
    return asU64(o.object.get(key) orelse return null);
}

pub fn getBool(obj: ?std.json.Value, key: []const u8) ?bool {
    const o = obj orelse return null;
    if (o != .object) return null;
    const v = o.object.get(key) orelse return null;
    return if (v == .bool) v.bool else null;
}

pub fn getField(obj: ?std.json.Value, key: []const u8) ?std.json.Value {
    const o = obj orelse return null;
    if (o != .object) return null;
    return o.object.get(key);
}

/// Strings of a JSON array field; null if missing or not all strings.
pub fn getStrArray(arena: std.mem.Allocator, obj: ?std.json.Value, key: []const u8) error{OutOfMemory}!?[]const []const u8 {
    const v = getField(obj, key) orelse return null;
    if (v != .array) return null;
    const out = try arena.alloc([]const u8, v.array.items.len);
    for (v.array.items, 0..) |item, i| {
        if (item != .string) return null;
        out[i] = item.string;
    }
    return out;
}

/// Small builder for JSON objects in an arena.
pub const Obj = struct {
    map: std.json.ObjectMap,

    pub fn init(arena: std.mem.Allocator) Obj {
        _ = arena;
        return .{ .map = .empty };
    }
    pub fn put(self: *Obj, arena: std.mem.Allocator, key: []const u8, v: std.json.Value) error{OutOfMemory}!void {
        try self.map.put(arena, key, v);
    }
    pub fn str(self: *Obj, arena: std.mem.Allocator, key: []const u8, s: []const u8) error{OutOfMemory}!void {
        try self.map.put(arena, key, .{ .string = s });
    }
    pub fn int(self: *Obj, arena: std.mem.Allocator, key: []const u8, i: anytype) error{OutOfMemory}!void {
        try self.map.put(arena, key, .{ .integer = std.math.cast(i64, i) orelse std.math.maxInt(i64) });
    }
    pub fn boolean(self: *Obj, arena: std.mem.Allocator, key: []const u8, b: bool) error{OutOfMemory}!void {
        try self.map.put(arena, key, .{ .bool = b });
    }
    pub fn value(self: Obj) std.json.Value {
        return .{ .object = self.map };
    }
};

// ---- line framing ----

/// Accumulates bytes from a stream and yields complete lines. Never holds
/// more than `max_line` bytes of an unfinished line (LineTooLong otherwise).
/// Also supports taking a raw body of known length after a line.
pub const LineBuffer = struct {
    buf: std.ArrayList(u8) = .empty,
    /// Start of unconsumed data in buf.
    start: usize = 0,
    limit: usize = max_line,

    pub fn deinit(self: *LineBuffer, gpa: std.mem.Allocator) void {
        self.buf.deinit(gpa);
    }

    fn compact(self: *LineBuffer) void {
        if (self.start == 0) return;
        const rest = self.buf.items[self.start..];
        std.mem.copyForwards(u8, self.buf.items[0..rest.len], rest);
        self.buf.items.len = rest.len;
        self.start = 0;
    }

    /// Room to read into, at least `min` bytes (grows the buffer).
    pub fn writable(self: *LineBuffer, gpa: std.mem.Allocator, min: usize) error{OutOfMemory}![]u8 {
        self.compact();
        try self.buf.ensureUnusedCapacity(gpa, min);
        return self.buf.unusedCapacitySlice();
    }

    pub fn commit(self: *LineBuffer, n: usize) void {
        self.buf.items.len += n;
    }

    pub fn append(self: *LineBuffer, gpa: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!void {
        self.compact();
        try self.buf.appendSlice(gpa, bytes);
    }

    pub fn pending(self: *const LineBuffer) usize {
        return self.buf.items.len - self.start;
    }

    /// Next complete line without '\n'. Valid until the next call that
    /// mutates the buffer. Error if an unfinished line exceeds the limit.
    pub fn nextLine(self: *LineBuffer) error{LineTooLong}!?[]const u8 {
        const data = self.buf.items[self.start..];
        if (std.mem.indexOfScalar(u8, data, '\n')) |nl| {
            if (nl + 1 > self.limit) return error.LineTooLong;
            self.start += nl + 1;
            const line = data[0..nl];
            return if (line.len > 0 and line[line.len - 1] == '\r') line[0 .. line.len - 1] else line;
        }
        if (data.len >= self.limit) return error.LineTooLong;
        return null;
    }

    /// Take exactly `n` raw bytes if available.
    pub fn takeRaw(self: *LineBuffer, n: usize) ?[]const u8 {
        const data = self.buf.items[self.start..];
        if (data.len < n) return null;
        self.start += n;
        return data[0..n];
    }
};

/// Does `topic` match subscription `pattern`? Exact, "*" (everything), or a
/// trailing ".*" / "*" prefix match ("review.*" matches "review.failed").
pub fn topicMatches(pattern: []const u8, topic: []const u8) bool {
    if (std.mem.eql(u8, pattern, "*")) return true;
    if (pattern.len > 0 and pattern[pattern.len - 1] == '*')
        return std.mem.startsWith(u8, topic, pattern[0 .. pattern.len - 1]);
    return std.mem.eql(u8, pattern, topic);
}

test "isLifecycleTopic" {
    try std.testing.expect(isLifecycleTopic("web.completed"));
    try std.testing.expect(isLifecycleTopic("x.failed"));
    try std.testing.expect(!isLifecycleTopic("web.completed.x"));
    try std.testing.expect(!isLifecycleTopic(".completed"));
    try std.testing.expect(!isLifecycleTopic("job.done"));
    try std.testing.expectEqualStrings("web", topicHead("web.completed"));
}

/// Valid topic: 1..127 bytes of [A-Za-z0-9._-], optional trailing '*' for patterns.
pub fn validTopic(t: []const u8, allow_pattern: bool) bool {
    if (t.len == 0 or t.len > 127) return false;
    for (t, 0..) |ch, i| {
        const ok = std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-' or
            (allow_pattern and ch == '*' and i == t.len - 1);
        if (!ok) return false;
    }
    return true;
}

// ---- tests ----

const testing = std.testing;

fn roundTrip(arena: std.mem.Allocator, msg: Message) !Message {
    const line = try encodeAlloc(arena, msg);
    try testing.expect(line[line.len - 1] == '\n');
    try testing.expect(std.mem.indexOfScalar(u8, line[0 .. line.len - 1], '\n') == null);
    return decode(arena, line[0 .. line.len - 1]);
}

test "version and method names are stable" {
    try testing.expectEqual(@as(u32, 1), version);
    try testing.expectEqualStrings("resume", @tagName(Method.@"resume"));
    try testing.expectEqualStrings("config.reload", Method.config_reload.wireName());
    try testing.expectEqual(Method.config_reload, Method.fromWire("config.reload").?);
    try testing.expectEqual(Method.await, Method.fromWire("await").?);
    try testing.expect(Method.fromWire("nope") == null);
    const r: Request = .{ .id = 1, .method = .spawn };
    try testing.expectEqual(version, r.v);
}

test "request round trip keeps id, method and params" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var p = Obj.init(a);
    try p.str(a, "name", "web");
    try p.int(a, "memory", 256 << 20);
    const m = try roundTrip(a, .{ .request = .{ .id = 42, .method = .config_reload, .params = p.value() } });
    try testing.expectEqual(@as(u64, 42), m.request.id);
    try testing.expectEqual(Method.config_reload, m.request.method);
    try testing.expectEqualStrings("web", getStr(m.request.params, "name").?);
    try testing.expectEqual(@as(u64, 256 << 20), getU64(m.request.params, "memory").?);
}

test "response, error, event and chunk round trip" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ok = try roundTrip(a, .{ .response = .{ .id = 3, .result = .{ .string = "pong" } } });
    try testing.expectEqualStrings("pong", ok.response.result.?.string);
    const er = try roundTrip(a, .{ .response = .{ .id = 4, .@"error" = .{ .code = code.not_found, .message = "no x" } } });
    try testing.expectEqualStrings("not_found", er.response.@"error".?.code);
    const ev = try roundTrip(a, .{ .event = .{ .id = 5, .topic = "review.failed", .seq = 9, .payload = .{ .integer = 1 } } });
    try testing.expectEqualStrings("review.failed", ev.event.topic);
    try testing.expectEqual(@as(u64, 9), ev.event.seq);
    try testing.expectEqual(@as(u64, 5), ev.event.id);
    const bin = [_]u8{ 0, 1, 2, '\n', 0xff, '"' };
    const ch = try roundTrip(a, .{ .chunk = .{ .id = 6, .stream = .stderr, .data = &bin } });
    try testing.expectEqual(Stream.stderr, ch.chunk.stream);
    try testing.expectEqualSlices(u8, &bin, ch.chunk.data);
}

test "decode rejects other versions with a clear message" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectError(error.VersionMismatch, decode(a, "{\"v\":2,\"id\":1,\"method\":\"ping\"}"));
    const d = try decodeDetailed(a, "{\"v\":2,\"id\":7,\"method\":\"ping\"}");
    try testing.expectEqual(@as(u64, 7), d.fail.id);
    try testing.expectEqualStrings(code.version_mismatch, d.fail.code);
    try testing.expect(std.mem.indexOf(u8, d.fail.message, "v2") != null);
}

test "decode reports bad input without panicking" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const cases = [_][]const u8{ "", "x", "[]", "{}", "{\"v\":1}", "{\"v\":\"1\"}", "{\"v\":1,\"id\":-1,\"method\":\"ping\"}", "{\"v\":1,\"method\":3}", "{\"v\":1,\"method\":\"ping\",\"params\":[1]}", "{\"v\":1,\"chunk\":{\"stream\":\"x\"}}", "{\"v\":1,\"chunk\":{\"stream\":\"stdout\",\"data\":\"!!\"}}" };
    for (cases) |c| try testing.expectError(error.BadMessage, decode(a, c));
    const u = try decodeDetailed(a, "{\"v\":1,\"id\":3,\"method\":\"fly\"}");
    try testing.expectEqualStrings(code.unknown_method, u.fail.code);
    try testing.expectEqual(@as(u64, 3), u.fail.id);
}

test "requests need a positive id; 0 and missing are refused at connection level" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    for ([_][]const u8{ "{\"v\":1,\"method\":\"ping\"}", "{\"v\":1,\"id\":0,\"method\":\"ping\"}" }) |line| {
        const d = try decodeDetailed(a, line);
        try std.testing.expectEqualStrings(code.bad_request, d.fail.code);
        try std.testing.expectEqual(@as(u64, 0), d.fail.id);
    }
    // A response may carry id 0 (connection-level error).
    const r = try decodeDetailed(a, "{\"v\":1,\"id\":0,\"error\":{\"code\":\"busy\",\"message\":\"x\"}}");
    try std.testing.expectEqual(@as(u64, 0), r.ok.response.id);
    try std.testing.expectEqual(@as(u64, 3), (try decodeDetailed(a, "{\"v\":1,\"id\":3,\"method\":\"ping\"}")).ok.request.id);
}

test "line buffer frames lines and enforces max line" {
    const gpa = testing.allocator;
    var lb: LineBuffer = .{ .limit = 16 };
    defer lb.deinit(gpa);
    try lb.append(gpa, "ab\ncd");
    try testing.expectEqualStrings("ab", (try lb.nextLine()).?);
    try testing.expect((try lb.nextLine()) == null);
    try lb.append(gpa, "\r\nRAWBYTES");
    try testing.expectEqualStrings("cd", (try lb.nextLine()).?);
    try testing.expect(lb.takeRaw(9) == null);
    try testing.expectEqualStrings("RAWBYTE", lb.takeRaw(7).?);
    try lb.append(gpa, "0123456789abcdefXYZ");
    try testing.expectError(error.LineTooLong, lb.nextLine());
}

test "topic matching" {
    try testing.expect(topicMatches("a.b", "a.b"));
    try testing.expect(!topicMatches("a.b", "a.bc"));
    try testing.expect(topicMatches("a.*", "a.bc"));
    try testing.expect(topicMatches("*", "x"));
    try testing.expect(validTopic("review.failed", false));
    try testing.expect(!validTopic("a b", false));
    try testing.expect(!validTopic("a.*", false));
    try testing.expect(validTopic("a.*", true));
}

test {
    std.testing.refAllDecls(@This());
}
