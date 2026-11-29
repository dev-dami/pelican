//! protocol: wire format between client, daemon and portable extensions.
//! JSON lines over the unix socket `<run dir>/pelican.sock`: one JSON object
//! per line, UTF-8, '\n' terminated. Every message carries `v` (version).
const std = @import("std");

/// Bump on any incompatible change. Peers reject other versions.
pub const version: u32 = 1;

/// Longest accepted line, including '\n'. Bigger payloads go by file path.
pub const max_line: usize = 1 << 20;

/// Request methods. CLI primitives map 1:1 (see src/main.zig routes).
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
};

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

/// Daemon -> subscribed client, unsolicited. `{"v":1,"event":{...}}`
pub const EventMsg = struct {
    v: u32 = version,
    topic: []const u8,
    /// Instance that emitted it, empty if external.
    source: []const u8 = "",
    seq: u64 = 0,
    payload: ?std.json.Value = null,
};

/// One line on the wire.
pub const Message = union(enum) {
    request: Request,
    response: Response,
    event: EventMsg,
};

pub const Error = error{ NotImplemented, OutOfMemory, BadMessage, VersionMismatch, LineTooLong, WriteFailed };

/// Write `msg` as one JSON line. Stub.
pub fn encode(w: *std.Io.Writer, msg: Message) Error!void {
    _ = w;
    _ = msg;
    return error.NotImplemented;
}

/// Parse one line (without '\n'). Rejects v != version. Stub.
pub fn decode(arena: std.mem.Allocator, line: []const u8) Error!Message {
    _ = arena;
    _ = line;
    return error.NotImplemented;
}

test "version and method names are stable" {
    try std.testing.expectEqual(@as(u32, 1), version);
    try std.testing.expectEqualStrings("resume", @tagName(Method.@"resume"));
    const r: Request = .{ .id = 1, .method = .spawn };
    try std.testing.expectEqual(version, r.v);
}

test {
    std.testing.refAllDecls(@This());
}
