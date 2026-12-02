//! Card p6-api (ADR 0002 section 9): the Orchestration API. An HTTP/1.1
//! front onto the server's v1 protocol dispatch, for an external control
//! plane. This file is the pure part: the strict request-head parser, the
//! bearer-token table, the response framing, the listeners. server.zig
//! owns the connections and feeds each parsed request to the same
//! `onRequest` a socket peer's line reaches, so an API caller has exactly
//! the authority of a socket peer with the token's uid (owner checks are
//! the server's, not repeated here).
//!
//! One request per connection (`Connection: close`). `POST /v1/<method>`
//! with a JSON object body = the request's `params`; the answer is
//! `200 {"result":...}` or a 4xx/5xx `{"error":{"code","message"}}` with
//! the socket's error codes. A streamed method (turn, await, exec,
//! proc.attach) answers `200 application/x-ndjson`: one `{"event":...}` or
//! `{"chunk":...}` object per line (the socket's message with `v` and `id`
//! dropped) and a last `{"result":...}` or `{"error":...}` line.
//! `GET /v1/health` needs no token and returns the version only.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const config = @import("../config/root.zig");
const metrics = @import("metrics.zig");

/// A request head (request line + headers) longer than this is refused (431).
pub const max_head: usize = 8192;
/// Largest request body: one protocol line less its envelope.
pub const max_body: usize = protocol.max_line - 512;
/// The whole request must arrive within this of the connection opening.
pub const request_timeout_ms: i64 = 10_000;
/// Header lines accepted in one request.
pub const max_headers: usize = 64;
/// A bearer token longer than this is refused outright (401).
pub const max_token_len: usize = 256;
/// Entries of the tokens file at most.
pub const max_tokens: usize = 4096;
/// The tokens file at most (bytes).
pub const max_tokens_file: usize = 1 << 20;

// ---- tokens ----

pub const Token = struct {
    /// SHA-256 of the bearer token; the daemon never keeps the token.
    hash: [32]u8,
    uid: u32,
    /// The uid's primary group (/etc/passwd), else the uid.
    gid: u32,
    /// Admin authority (as root / the daemon user), whatever the uid.
    admin: bool,
};

pub fn hashOf(token: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &h, .{});
    return h;
}

pub const Tokens = struct {
    list: []const Token = &.{},

    pub fn deinit(t: *Tokens, gpa: std.mem.Allocator) void {
        gpa.free(t.list);
        t.list = &.{};
    }

    /// The entry whose token `bearer` is. Constant time in the token (it
    /// is hashed first) and in the table (every entry is compared; no
    /// early exit), so neither content nor position leaks through timing.
    pub fn find(t: *const Tokens, bearer: []const u8) ?Token {
        const h = hashOf(bearer);
        var found: ?Token = null;
        for (t.list) |e| {
            if (std.crypto.timing_safe.eql([32]u8, e.hash, h)) found = e;
        }
        return found;
    }
};

/// Does a connection that authenticated as (hash, uid, gid, admin) still
/// hold exactly that identity in `list`? Any difference (token gone, uid,
/// gid or admin flag changed) means it must be dropped on reload.
pub fn identityHeld(list: []const Token, hash: [32]u8, uid: u32, gid: u32, admin: bool) bool {
    for (list) |t| {
        if (std.mem.eql(u8, &t.hash, &hash) and t.uid == uid and t.gid == gid and t.admin == admin) return true;
    }
    return false;
}

/// Connections one token may hold open at once: a quarter of the API
/// slots (at least one), so one ordinary token cannot starve the rest.
pub fn perTokenCap(max_connections: usize) usize {
    return @max(1, max_connections / 4);
}

pub const Diag = struct {
    buf: [220]u8 = undefined,
    len: usize = 0,

    pub fn set(d: *Diag, comptime fmt: []const u8, args: anytype) void {
        d.len = if (std.fmt.bufPrint(&d.buf, fmt, args)) |t| t.len else |_| d.buf.len;
    }
    pub fn text(d: *const Diag) []const u8 {
        return d.buf[0..d.len];
    }
};

/// Parse the tokens file text: `<64 hex: sha256 of the token> <uid>
/// [admin]` per line; blank lines and `#` comments are skipped. Any bad
/// line refuses the whole file (fail closed: a typo never silently drops
/// or widens an entry). `passwd` (the /etc/passwd text) resolves each
/// uid's primary group.
pub fn parseTokens(gpa: std.mem.Allocator, text: []const u8, passwd: []const u8, diag: *Diag) error{ BadTokens, OutOfMemory }!Tokens {
    var list: std.ArrayList(Token) = .empty;
    errdefer list.deinit(gpa);
    var lines = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (lines.next()) |raw| {
        n += 1;
        var line = raw;
        if (std.mem.indexOfScalar(u8, line, '#')) |i| line = line[0..i];
        line = std.mem.trim(u8, line, " \t\r");
        if (line.len == 0) continue;
        var f = std.mem.tokenizeAny(u8, line, " \t");
        const hex = f.next().?;
        const uid_s = f.next() orelse {
            diag.set("line {d}: expected \"<sha256 hex> <uid> [admin]\"", .{n});
            return error.BadTokens;
        };
        const flag = f.next();
        if (f.next() != null or (flag != null and !std.mem.eql(u8, flag.?, "admin"))) {
            diag.set("line {d}: only the word \"admin\" may follow the uid", .{n});
            return error.BadTokens;
        }
        var tok: Token = .{ .hash = undefined, .uid = 0, .gid = 0, .admin = flag != null };
        if (hex.len != 64) {
            diag.set("line {d}: the token field must be the 64 hex digits of its SHA-256 (use: printf %s TOKEN | sha256sum)", .{n});
            return error.BadTokens;
        }
        _ = std.fmt.hexToBytes(&tok.hash, hex) catch {
            diag.set("line {d}: the token field is not hex", .{n});
            return error.BadTokens;
        };
        tok.uid = std.fmt.parseInt(u32, uid_s, 10) catch {
            diag.set("line {d}: uid '{s}' is not a number", .{ n, uid_s[0..@min(uid_s.len, 32)] });
            return error.BadTokens;
        };
        tok.gid = passwdGid(passwd, tok.uid) orelse tok.uid;
        for (list.items) |e| if (std.mem.eql(u8, &e.hash, &tok.hash)) {
            diag.set("line {d}: the same token appears twice", .{n});
            return error.BadTokens;
        };
        if (list.items.len >= max_tokens) {
            diag.set("more than {d} tokens", .{max_tokens});
            return error.BadTokens;
        }
        try list.append(gpa, tok);
    }
    return .{ .list = try list.toOwnedSlice(gpa) };
}

/// Primary gid of `uid` in /etc/passwd text, if listed.
pub fn passwdGid(passwd: []const u8, uid: u32) ?u32 {
    var lines = std.mem.splitScalar(u8, passwd, '\n');
    while (lines.next()) |line| {
        var f = std.mem.splitScalar(u8, line, ':');
        _ = f.next() orelse continue;
        _ = f.next() orelse continue;
        const u = std.fmt.parseInt(u32, f.next() orelse continue, 10) catch continue;
        const g = std.fmt.parseInt(u32, f.next() orelse continue, 10) catch continue;
        if (u == uid) return g;
    }
    return null;
}

/// May a tokens file with this owner and mode be used? Only a regular
/// file owned by the daemon user with no group or other access.
pub fn fileTrusted(is_reg: bool, owner: u32, mode: u32, euid: u32) bool {
    return is_reg and owner == euid and mode & 0o077 == 0;
}

/// Read the tokens file like a credential (O_NOFOLLOW; regular file owned
/// by the daemon user, mode 0600 or tighter, at most 1 MiB) and parse it.
pub fn loadFile(gpa: std.mem.Allocator, path: []const u8, diag: *Diag) error{ Unreadable, Unsafe, BadTokens, OutOfMemory }!Tokens {
    var pb: [4097]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch {
        diag.set("path too long", .{});
        return error.Unreadable;
    };
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .LOOP => {
            diag.set("is a symlink", .{});
            return error.Unsafe;
        },
        else => |e| {
            diag.set("cannot open ({s})", .{@tagName(e)});
            return error.Unreadable;
        },
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &st)) != .SUCCESS) {
        diag.set("cannot stat", .{});
        return error.Unreadable;
    }
    if (!fileTrusted(linux.S.ISREG(st.mode), st.uid, st.mode, linux.geteuid())) {
        diag.set("must be a regular file owned by the daemon user (uid {d}) with mode 0600; it is uid {d} mode {o}", .{ linux.geteuid(), st.uid, st.mode & 0o7777 });
        return error.Unsafe;
    }
    if (st.size > max_tokens_file) {
        diag.set("larger than {d} bytes", .{max_tokens_file});
        return error.Unsafe;
    }
    const text = readFd(gpa, fd, max_tokens_file) orelse {
        diag.set("read failed", .{});
        return error.Unreadable;
    };
    defer gpa.free(text);
    defer std.crypto.secureZero(u8, text);
    const pw = readPath(gpa, "/etc/passwd", 1 << 20) orelse &.{};
    defer if (pw.len > 0) gpa.free(pw);
    return parseTokens(gpa, text, pw, diag);
}

fn readFd(gpa: std.mem.Allocator, fd: i32, max: usize) ?[]u8 {
    var out: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const k = linux.read(fd, &buf, buf.len);
        switch (linux.errno(k)) {
            .SUCCESS => {},
            .INTR => continue,
            else => {
                out.deinit(gpa);
                return null;
            },
        }
        if (k == 0) break;
        if (out.items.len + k > max) {
            out.deinit(gpa);
            return null;
        }
        out.appendSlice(gpa, buf[0..k]) catch {
            out.deinit(gpa);
            return null;
        };
    }
    return out.toOwnedSlice(gpa) catch null;
}

fn readPath(gpa: std.mem.Allocator, path: [:0]const u8, max: usize) ?[]u8 {
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    return readFd(gpa, fd, max);
}

// ---- request head ----

pub const Method = enum { get, post };

pub const Head = struct {
    method: Method,
    /// The request target (origin-form, no query).
    path: []const u8,
    /// The `Authorization: Bearer` credential, if one was sent.
    bearer: ?[]const u8,
    /// null = no Content-Length header.
    content_length: ?usize,
    /// `Expect: 100-continue`: the body is sent after an interim reply.
    expect_continue: bool,
    /// Bytes of the head including the blank line.
    head_len: usize,
};

pub const Reject = struct { status: u16, code: []const u8, msg: []const u8 };

pub const Parsed = union(enum) {
    /// Need more bytes.
    partial,
    reject: Reject,
    head: Head,
};

fn rej(status: u16, code: []const u8, msg: []const u8) Parsed {
    return .{ .reject = .{ .status = status, .code = code, .msg = msg } };
}

fn isTchar(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", ch) != null;
}

/// Parse what arrived of an HTTP/1.x request head. Strict: CRLF line
/// ends, `METHOD SP /target SP HTTP/1.0|1.1`, `name: value` headers with a
/// token name, no control bytes, no query string, one Content-Length and
/// one Authorization at most, no request Transfer-Encoding.
pub fn parseHead(buf: []const u8) Parsed {
    const end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse
        return if (buf.len >= max_head) rej(431, "head_too_large", "request head larger than 8 KiB") else .partial;
    if (end + 4 > max_head) return rej(431, "head_too_large", "request head larger than 8 KiB");
    for (buf[0 .. end + 2]) |ch| {
        if (ch == '\r' or ch == '\n') continue;
        if (ch < 0x20 and ch != '\t' or ch == 0x7f) return rej(400, "bad_request", "control byte in the request head");
    }
    // Each line must end in CRLF: a bare CR or LF is smuggling material.
    var lines = std.mem.splitSequence(u8, buf[0 .. end + 2], "\r\n");
    const rl = lines.next().?;
    for (rl) |ch| if (ch == '\r' or ch == '\n') return rej(400, "bad_request", "bare CR or LF in the request line");
    var parts = std.mem.splitScalar(u8, rl, ' ');
    const m_s = parts.next().?;
    const target = parts.next() orelse return rej(400, "bad_request", "malformed request line");
    const ver = parts.next() orelse return rej(400, "bad_request", "malformed request line");
    if (parts.next() != null) return rej(400, "bad_request", "malformed request line");
    if (!std.mem.eql(u8, ver, "HTTP/1.1") and !std.mem.eql(u8, ver, "HTTP/1.0")) return rej(400, "bad_request", "only HTTP/1.0 and HTTP/1.1");
    const method: Method = if (std.mem.eql(u8, m_s, "GET")) .get else if (std.mem.eql(u8, m_s, "POST")) .post else return rej(405, "method_not_allowed", "use POST /v1/<method> (or GET /v1/health)");
    if (target.len == 0 or target[0] != '/' or target.len > 256) return rej(400, "bad_request", "request target must be an absolute path");
    for (target) |ch| if (ch <= 0x20 or ch >= 0x7f) return rej(400, "bad_request", "bad byte in the request target");
    if (std.mem.indexOfAny(u8, target, "?#") != null) return rej(400, "bad_request", "no query string or fragment: the parameters are the JSON body");
    var h: Head = .{ .method = method, .path = target, .bearer = null, .content_length = null, .expect_continue = false, .head_len = end + 4 };
    var seen_auth = false;
    var count: usize = 0;
    while (lines.next()) |l| {
        if (l.len == 0) continue; // the final empty piece
        count += 1;
        if (count > max_headers) return rej(431, "head_too_large", "too many header lines");
        for (l) |ch| if (ch == '\r' or ch == '\n') return rej(400, "bad_request", "bare CR or LF in a header");
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse return rej(400, "bad_request", "malformed header line");
        const name = l[0..colon];
        if (name.len == 0) return rej(400, "bad_request", "malformed header line");
        for (name) |ch| if (!isTchar(ch)) return rej(400, "bad_request", "malformed header name");
        const value = std.mem.trim(u8, l[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (h.content_length != null) return rej(400, "bad_request", "duplicate Content-Length");
            if (value.len == 0 or value.len > 19) return rej(400, "bad_request", "bad Content-Length");
            for (value) |ch| if (!std.ascii.isDigit(ch)) return rej(400, "bad_request", "bad Content-Length");
            h.content_length = std.fmt.parseInt(usize, value, 10) catch return rej(413, "too_large", "request body too large");
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            return rej(501, "not_implemented", "request Transfer-Encoding is not supported: send a Content-Length body");
        } else if (std.ascii.eqlIgnoreCase(name, "expect")) {
            if (!std.ascii.eqlIgnoreCase(value, "100-continue")) return rej(417, "bad_request", "only Expect: 100-continue is supported");
            h.expect_continue = true;
        } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            if (seen_auth) return rej(400, "bad_request", "duplicate Authorization");
            seen_auth = true;
            const sp = std.mem.indexOfScalar(u8, value, ' ');
            if (sp != null and std.ascii.eqlIgnoreCase(value[0..sp.?], "bearer")) {
                const tok = std.mem.trim(u8, value[sp.? + 1 ..], " ");
                if (tok.len > 0 and tok.len <= max_token_len) h.bearer = tok;
            }
        }
    }
    return .{ .head = h };
}

pub const Route = union(enum) {
    health,
    method: protocol.Method,
    unknown_method: []const u8,
    not_found,
};

/// `/v1/health`, `/v1/<method>` (the wire name: `spawn`, `proc.attach`).
pub fn route(path: []const u8) Route {
    const pre = "/v1/";
    if (!std.mem.startsWith(u8, path, pre)) return .not_found;
    const name = path[pre.len..];
    if (name.len == 0 or name.len > 32) return .not_found;
    if (std.mem.eql(u8, name, "health")) return .health;
    for (name) |ch| if (!(std.ascii.isLower(ch) or ch == '.' or ch == '_')) return .not_found;
    if (protocol.Method.fromWire(name)) |m| return .{ .method = m };
    return .{ .unknown_method = name };
}

// ---- responses ----

pub fn reason(status: u16) []const u8 {
    return switch (status) {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        else => "Error",
    };
}

/// The HTTP status of a protocol error code (the same codes as the socket).
pub fn statusOfCode(code: []const u8) u16 {
    const P = protocol.code;
    const table = [_]struct { c: []const u8, s: u16 }{
        .{ .c = P.bad_request, .s = 400 },
        .{ .c = P.bad_params, .s = 400 },
        .{ .c = P.version_mismatch, .s = 400 },
        .{ .c = P.handshake_required, .s = 400 },
        .{ .c = P.line_too_long, .s = 413 },
        .{ .c = P.too_large, .s = 413 },
        .{ .c = P.permission_denied, .s = 403 },
        .{ .c = P.peer_rejected, .s = 403 },
        .{ .c = P.unknown_method, .s = 404 },
        .{ .c = P.not_found, .s = 404 },
        .{ .c = P.exists, .s = 409 },
        .{ .c = P.invalid_state, .s = 409 },
        .{ .c = P.no_program, .s = 409 },
        .{ .c = P.not_applied, .s = 409 },
        .{ .c = P.apply_pending, .s = 409 },
        .{ .c = P.unsupported, .s = 422 },
        .{ .c = P.limit_reached, .s = 429 },
        .{ .c = P.not_implemented, .s = 501 },
        .{ .c = P.turn_failed, .s = 502 },
        .{ .c = P.busy, .s = 503 },
        .{ .c = P.shutting_down, .s = 503 },
        .{ .c = P.timeout, .s = 504 },
        .{ .c = P.internal, .s = 500 },
    };
    for (table) |e| if (std.mem.eql(u8, e.c, code)) return e.s;
    return 500;
}

/// A complete response with a JSON body; `extra` = extra header lines
/// (each ending in CRLF).
pub fn appendResponse(gpa: std.mem.Allocator, out: *std.ArrayList(u8), status: u16, extra: []const u8, body: []const u8) error{OutOfMemory}!void {
    var hb: [256]u8 = undefined;
    const head = std.fmt.bufPrint(&hb, "HTTP/1.1 {d} {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\nCache-Control: no-store\r\n", .{ status, reason(status), body.len }) catch unreachable;
    try out.ensureUnusedCapacity(gpa, head.len + extra.len + 2 + body.len);
    out.appendSliceAssumeCapacity(head);
    out.appendSliceAssumeCapacity(extra);
    out.appendSliceAssumeCapacity("\r\n");
    out.appendSliceAssumeCapacity(body);
}

/// `{"error":{"code":...,"message":...}}` as a complete response.
pub fn appendError(gpa: std.mem.Allocator, out: *std.ArrayList(u8), status: u16, code: []const u8, msg: []const u8) error{OutOfMemory}!void {
    const extra: []const u8 = if (status == 401) "WWW-Authenticate: Bearer realm=\"pelican\"\r\n" else "";
    const body = try std.json.Stringify.valueAlloc(gpa, .{ .@"error" = protocol.ErrorBody{ .code = code, .message = msg } }, .{});
    defer gpa.free(body);
    try appendResponse(gpa, out, status, extra, body);
}

// ---- connection state and framing ----

pub const Http = struct {
    state: enum { head, body, dispatched, done } = .head,
    /// The response head is out (a streamed answer: later messages are
    /// more ndjson lines).
    streamed: bool = false,
    /// Body bytes still to read, and the method to dispatch.
    need: usize = 0,
    method: protocol.Method = .ping,
    /// An interim `100 Continue` was sent.
    continued: bool = false,
};

const line_head = std.fmt.comptimePrint("{{\"v\":{d},\"id\":", .{protocol.version});

/// `out.items[mark..]` holds one encoded protocol line (`{"v":1,"id":N,
/// "result"|"error"|"event"|"chunk":...}\n`). Rewrite it in place as HTTP:
/// a single `Content-Length` JSON answer, or a line of an ndjson stream.
/// Returns true when it was the final answer (result or error).
pub fn frameTail(h: *Http, gpa: std.mem.Allocator, out: *std.ArrayList(u8), mark: usize) error{OutOfMemory}!bool {
    const line = out.items[mark..];
    if (!std.mem.startsWith(u8, line, line_head)) return false;
    var i: usize = line_head.len;
    while (i < line.len and std.ascii.isDigit(line[i])) i += 1;
    if (i >= line.len or line[i] != ',') return false;
    i += 1; // the rest is `"key":...}\n`
    const rest = line[i..];
    const final = std.mem.startsWith(u8, rest, "\"result\":") or std.mem.startsWith(u8, rest, "\"error\":");
    if (!final and !std.mem.startsWith(u8, rest, "\"event\":") and !std.mem.startsWith(u8, rest, "\"chunk\":")) return false;
    var hb: [320]u8 = undefined;
    var head: []const u8 = "{";
    var hl: [336]u8 = undefined;
    if (!h.streamed) {
        if (final) {
            var status: u16 = 200;
            if (std.mem.startsWith(u8, rest, "\"error\":")) {
                const k = "\"error\":{\"code\":\"";
                status = 500;
                if (std.mem.startsWith(u8, rest, k)) {
                    const code = rest[k.len..];
                    if (std.mem.indexOfScalar(u8, code, '"')) |q| status = statusOfCode(code[0..q]);
                }
            }
            const first = std.fmt.bufPrint(&hb, "HTTP/1.1 {d} {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n", .{ status, reason(status), 1 + rest.len }) catch unreachable;
            head = std.fmt.bufPrint(&hl, "{s}{{", .{first}) catch unreachable;
        } else {
            const first = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n\r\n";
            head = std.fmt.bufPrint(&hl, "{s}{{", .{first}) catch unreachable;
            h.streamed = true;
        }
    }
    try out.replaceRange(gpa, mark, i, head);
    if (final) h.state = .done;
    return final;
}

// ---- listeners ----

/// Bind + listen on `[api] listen`. TCP is loopback only (the config
/// refuses anything else; checked again here). A unix socket is created
/// 0600 under a temporary umask, so it is never briefly looser.
pub fn listen(spec: config.listen.ApiListen) !i32 {
    switch (spec) {
        .tcp => |a| {
            if (!a.loopback()) return error.NotLoopback;
            return metrics.listenTcp(a);
        },
        .unix => |path| return listenUnix(path),
    }
}

fn listenUnix(path: []const u8) !i32 {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.PathTooLong;
    @memcpy(addr.path[0..path.len], path);
    const alen: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    errdefer _ = linux.close(fd);
    const old = linux.syscall1(.umask, 0o177);
    defer _ = linux.syscall1(.umask, old);
    var br = linux.bind(fd, @ptrCast(&addr), alen);
    if (linux.errno(br) == .ADDRINUSE) {
        // A stale socket file from a dead daemon is replaced; a live one is
        // not, and neither is one whose state cannot be told (see probeUnix).
        switch (probeUnix(&addr, alen)) {
            .live => return error.AddressInUse,
            .unknown => return error.StaleProbeFailed,
            .stale => {},
        }
        var zb: [128]u8 = undefined;
        const z = std.fmt.bufPrintZ(&zb, "{s}", .{path}) catch return error.PathTooLong;
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(linux.AT.FDCWD, z, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &st)) != .SUCCESS or !linux.S.ISSOCK(st.mode))
            return error.AddressInUse;
        _ = linux.unlink(z);
        br = linux.bind(fd, @ptrCast(&addr), alen);
    }
    switch (linux.errno(br)) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        .ACCES => return error.AccessDenied,
        else => return error.BindFailed,
    }
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;
    return fd;
}

pub const Probe = enum { live, stale, unknown };

/// What a connect() to an existing unix socket file means. Only
/// ECONNREFUSED (a socket file nobody listens on) and ENOENT (gone) are
/// stale; success and EAGAIN (a full backlog: a live, busy daemon) are
/// live; every other errno (EACCES, EPERM, ...) is unknown and must never
/// lead to an unlink.
pub fn classifyProbe(e: linux.E) Probe {
    return switch (e) {
        .SUCCESS, .AGAIN, .INPROGRESS => .live,
        .CONNREFUSED, .NOENT => .stale,
        else => .unknown,
    };
}

/// Probe a unix socket path with a non-blocking connect, which never waits
/// (a unix connect returns EAGAIN at once when the backlog is full).
pub fn probeUnix(addr: *const linux.sockaddr.un, alen: linux.socklen_t) Probe {
    const probe = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(probe) != .SUCCESS) return .unknown;
    const pfd: i32 = @intCast(probe);
    defer _ = linux.close(pfd);
    return classifyProbe(linux.errno(linux.connect(pfd, @ptrCast(addr), alen)));
}

/// Remove the unix socket file of `spec` (daemon exit).
pub fn cleanup(spec: config.listen.ApiListen) void {
    switch (spec) {
        .tcp => {},
        .unix => |path| {
            var zb: [128]u8 = undefined;
            const z = std.fmt.bufPrintZ(&zb, "{s}", .{path}) catch return;
            _ = linux.unlink(z);
        },
    }
}

// ---- tests ----

const testing = std.testing;

fn hexOf(token: []const u8) [64]u8 {
    return std.fmt.bytesToHex(hashOf(token), .lower);
}

test "parseHead: a POST with token and body length" {
    const req = "POST /v1/spawn HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc123\r\nContent-Length: 17\r\n\r\n{\"name\":\"web\"}";
    const p = parseHead(req);
    try testing.expect(p == .head);
    try testing.expectEqual(Method.post, p.head.method);
    try testing.expectEqualStrings("/v1/spawn", p.head.path);
    try testing.expectEqualStrings("abc123", p.head.bearer.?);
    try testing.expectEqual(@as(?usize, 17), p.head.content_length);
    try testing.expectEqual(std.mem.indexOf(u8, req, "{").?, p.head.head_len);
}

test "parseHead: case-insensitive names, scheme and Expect" {
    const p = parseHead("POST /v1/exec HTTP/1.0\r\nauthorization: bEaReR tok\r\nCONTENT-LENGTH: 0\r\nexpect: 100-Continue\r\n\r\n");
    try testing.expect(p == .head);
    try testing.expectEqualStrings("tok", p.head.bearer.?);
    try testing.expect(p.head.expect_continue);
    try testing.expectEqual(@as(?usize, 0), p.head.content_length);
}

test "parseHead: partial, then too large" {
    try testing.expect(parseHead("POST /v1/spawn HTTP/1.1\r\nHost:") == .partial);
    var big: [max_head]u8 = @splat('a');
    try testing.expectEqual(@as(u16, 431), parseHead(&big).reject.status);
    var hdr: [max_head + 64]u8 = undefined;
    const pre = "GET /v1/health HTTP/1.1\r\nX: ";
    @memcpy(hdr[0..pre.len], pre);
    @memset(hdr[pre.len .. max_head + 8], 'b');
    @memcpy(hdr[max_head + 8 ..][0..4], "\r\n\r\n");
    try testing.expectEqual(@as(u16, 431), parseHead(hdr[0 .. max_head + 12]).reject.status);
}

test "parseHead: strictness" {
    const cases = [_]struct { req: []const u8, status: u16 }{
        .{ .req = "PUT /v1/spawn HTTP/1.1\r\n\r\n", .status = 405 },
        .{ .req = "GET /v1/health HTTP/2\r\n\r\n", .status = 400 },
        .{ .req = "GET v1/health HTTP/1.1\r\n\r\n", .status = 400 },
        .{ .req = "GET /v1/health?x=1 HTTP/1.1\r\n\r\n", .status = 400 },
        .{ .req = "GET  /v1/health HTTP/1.1\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nContent-Length: -1\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", .status = 501 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nAuthorization: Bearer a\r\nauthorization: Bearer b\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nExpect: nope\r\n\r\n", .status = 417 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nBad Name: x\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nNoColon\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nX: a\nContent-Length: 5\r\n\r\n", .status = 400 },
        .{ .req = "POST /v1/x HTTP/1.1\r\nX: a\x01b\r\n\r\n", .status = 400 },
    };
    for (cases) |c| {
        const p = parseHead(c.req);
        try testing.expect(p == .reject);
        try testing.expectEqual(c.status, p.reject.status);
    }
}

test "parseHead: a non-bearer scheme or an oversized token is no credential" {
    const p = parseHead("POST /v1/ping HTTP/1.1\r\nAuthorization: Basic dXNlcjpwdw==\r\n\r\n");
    try testing.expect(p == .head and p.head.bearer == null);
    var b: [max_head]u8 = undefined;
    const req = std.fmt.bufPrint(&b, "POST /v1/ping HTTP/1.1\r\nAuthorization: Bearer {s}\r\n\r\n", .{"a" ** (max_token_len + 1)}) catch unreachable;
    const q = parseHead(req);
    try testing.expect(q == .head and q.head.bearer == null);
}

test "route" {
    try testing.expect(route("/v1/health") == .health);
    try testing.expectEqual(protocol.Method.spawn, route("/v1/spawn").method);
    try testing.expectEqual(protocol.Method.proc_attach, route("/v1/proc.attach").method);
    try testing.expectEqual(protocol.Method.config_reload, route("/v1/config.reload").method);
    try testing.expect(route("/v1/proc_attach") == .unknown_method);
    try testing.expect(route("/v1/nope") == .unknown_method);
    try testing.expect(route("/v2/spawn") == .not_found);
    try testing.expect(route("/v1/") == .not_found);
    try testing.expect(route("/v1/Spawn") == .not_found);
    try testing.expect(route("/v1/spawn/x") == .not_found);
}

test "tokens: parse, find, admin flag, comments" {
    const gpa = testing.allocator;
    var diag: Diag = .{};
    const text = try std.fmt.allocPrint(gpa,
        \\# control plane tokens
        \\{s} 1000
        \\
        \\{s}   0  admin   # root-equivalent
        \\{s}{s}1001
    , .{ hexOf("alpha"), hexOf("beta"), &std.fmt.bytesToHex(hashOf("gamma"), .upper), "\t" });
    defer gpa.free(text);
    var t = try parseTokens(gpa, text, "root:x:0:0::/root:/bin/sh\nalice:x:1000:1500::/home/alice:/bin/sh\n", &diag);
    defer t.deinit(gpa);
    try testing.expectEqual(@as(usize, 3), t.list.len);
    const a = t.find("alpha").?;
    try testing.expectEqual(@as(u32, 1000), a.uid);
    try testing.expectEqual(@as(u32, 1500), a.gid);
    try testing.expect(!a.admin);
    const b = t.find("beta").?;
    try testing.expect(b.admin and b.uid == 0);
    try testing.expectEqual(@as(u32, 1001), t.find("gamma").?.gid); // no passwd row: gid = uid
    try testing.expect(t.find("delta") == null);
    try testing.expect(t.find("") == null);
    try testing.expect(t.find("alph") == null);
}

test "tokens: a bad line refuses the file" {
    const gpa = testing.allocator;
    var diag: Diag = .{};
    const good = hexOf("x");
    const dup = try std.fmt.allocPrint(gpa, "{s} 1\n{s} 2\n", .{ good, good });
    defer gpa.free(dup);
    const bad = [_][]const u8{
        "short 1\n",
        "zz" ++ "0" ** 62 ++ " 1\n",
        "0" ** 64 ++ "\n",
        "0" ** 64 ++ " notanumber\n",
        "0" ** 64 ++ " -1\n",
        "0" ** 64 ++ " 1 root\n",
        "0" ** 64 ++ " 1 admin extra\n",
        dup,
    };
    for (bad) |text| {
        try testing.expectError(error.BadTokens, parseTokens(gpa, text, "", &diag));
        try testing.expect(diag.len > 0);
    }
    var empty = try parseTokens(gpa, "# nothing\n\n", "", &diag);
    defer empty.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), empty.list.len);
}

test "tokens file trust: regular, daemon-owned, 0600" {
    try testing.expect(fileTrusted(true, 1000, 0o100600, 1000));
    try testing.expect(fileTrusted(true, 0, 0o100400, 0));
    try testing.expect(!fileTrusted(true, 1000, 0o100640, 1000));
    try testing.expect(!fileTrusted(true, 1000, 0o100604, 1000));
    try testing.expect(!fileTrusted(true, 1000, 0o100660, 1000));
    try testing.expect(!fileTrusted(true, 1001, 0o100600, 1000));
    try testing.expect(!fileTrusted(false, 1000, 0o040700, 1000));
}

test "statusOfCode covers every protocol error code" {
    try testing.expectEqual(@as(u16, 403), statusOfCode("permission_denied"));
    try testing.expectEqual(@as(u16, 404), statusOfCode("not_found"));
    try testing.expectEqual(@as(u16, 409), statusOfCode("exists"));
    try testing.expectEqual(@as(u16, 413), statusOfCode("too_large"));
    try testing.expectEqual(@as(u16, 429), statusOfCode("limit_reached"));
    try testing.expectEqual(@as(u16, 500), statusOfCode("something_new"));
    inline for (@typeInfo(protocol.code).@"struct".decls) |d| {
        const s = statusOfCode(@field(protocol.code, d.name));
        try testing.expect(s >= 400);
    }
}

fn frameLine(h: *Http, out: *std.ArrayList(u8), msg: protocol.Message) !bool {
    const mark = out.items.len;
    var aw: std.Io.Writer.Allocating = .fromArrayList(testing.allocator, out);
    try protocol.encode(&aw.writer, msg);
    out.* = aw.toArrayList();
    return frameTail(h, testing.allocator, out, mark);
}

test "frame: a plain result is one Content-Length JSON response" {
    var h: Http = .{};
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    var o: std.json.ObjectMap = .empty;
    defer o.deinit(testing.allocator);
    try o.put(testing.allocator, "ok", .{ .bool = true });
    try testing.expect(try frameLine(&h, &out, .{ .response = .{ .id = 1, .result = .{ .object = o } } }));
    try testing.expect(std.mem.startsWith(u8, out.items, "HTTP/1.1 200 OK\r\n"));
    const split = std.mem.indexOf(u8, out.items, "\r\n\r\n").?;
    const body = out.items[split + 4 ..];
    try testing.expectEqualStrings("{\"result\":{\"ok\":true}}\n", body);
    var cl: [48]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, out.items[0..split], try std.fmt.bufPrint(&cl, "Content-Length: {d}", .{body.len})) != null);
    try testing.expect(h.state == .done);
}

test "frame: an error maps its code to a status" {
    var h: Http = .{};
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expect(try frameLine(&h, &out, .{ .response = .{ .id = 3, .@"error" = .{ .code = "permission_denied", .message = "not yours \"x\"" } } }));
    try testing.expect(std.mem.startsWith(u8, out.items, "HTTP/1.1 403 Forbidden\r\n"));
    try testing.expect(std.mem.endsWith(u8, out.items, "{\"error\":{\"code\":\"permission_denied\",\"message\":\"not yours \\\"x\\\"\"}}\n"));
}

test "frame: events and chunks stream as ndjson, then the final line" {
    var h: Http = .{};
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expect(!(try frameLine(&h, &out, .{ .event = .{ .id = 7, .topic = "a.b", .source = "a", .seq = 4 } })));
    try testing.expect(std.mem.startsWith(u8, out.items, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n"));
    try testing.expect(std.mem.indexOf(u8, out.items, "Content-Length") == null);
    try testing.expect(!(try frameLine(&h, &out, .{ .chunk = .{ .id = 7, .stream = .stdout, .data = "hi" } })));
    try testing.expect(try frameLine(&h, &out, .{ .response = .{ .id = 7, .@"error" = .{ .code = "timeout", .message = "t" } } }));
    const split = std.mem.indexOf(u8, out.items, "\r\n\r\n").?;
    const body = out.items[split + 4 ..];
    try testing.expectEqualStrings(
        "{\"event\":{\"topic\":\"a.b\",\"source\":\"a\",\"seq\":4,\"payload\":null}}\n" ++
            "{\"chunk\":{\"stream\":\"stdout\",\"data\":\"aGk=\"}}\n" ++
            "{\"error\":{\"code\":\"timeout\",\"message\":\"t\"}}\n",
        body,
    );
    try testing.expect(h.state == .done);
}

test "appendError: 401 carries WWW-Authenticate; the body is valid JSON" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try appendError(testing.allocator, &out, 401, "unauthorized", "a \"bearer\" token is required");
    try testing.expect(std.mem.startsWith(u8, out.items, "HTTP/1.1 401 Unauthorized\r\n"));
    try testing.expect(std.mem.indexOf(u8, out.items, "WWW-Authenticate: Bearer") != null);
    const body = out.items[std.mem.indexOf(u8, out.items, "\r\n\r\n").? + 4 ..];
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, body, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("unauthorized", parsed.value.object.get("error").?.object.get("code").?.string);
}

test "probeUnix: only a refused connect is stale; EACCES-like errnos never unlink" {
    try testing.expectEqual(Probe.stale, classifyProbe(.CONNREFUSED));
    try testing.expectEqual(Probe.stale, classifyProbe(.NOENT));
    try testing.expectEqual(Probe.live, classifyProbe(.SUCCESS));
    try testing.expectEqual(Probe.live, classifyProbe(.AGAIN));
    try testing.expectEqual(Probe.unknown, classifyProbe(.ACCES));
    try testing.expectEqual(Probe.unknown, classifyProbe(.PERM));
    try testing.expectEqual(Probe.unknown, classifyProbe(.TIMEDOUT));
}

fn testUnixSock(addr: *linux.sockaddr.un, name: []const u8, do_listen: ?u32) !struct { fd: i32, alen: linux.socklen_t } {
    addr.* = .{ .path = @splat(0) };
    @memcpy(addr.path[0..name.len], name);
    const alen: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + name.len + 1);
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    try testing.expect(linux.errno(r) == .SUCCESS);
    const fd: i32 = @intCast(r);
    try testing.expect(linux.errno(linux.bind(fd, @ptrCast(addr), alen)) == .SUCCESS);
    if (do_listen) |b| try testing.expect(linux.errno(linux.listen(fd, b)) == .SUCCESS);
    return .{ .fd = fd, .alen = alen };
}

test "probeUnix: live, stale and a full backlog (which must not block)" {
    var nb: [48]u8 = undefined;
    const base = try std.fmt.bufPrint(&nb, "/tmp/pelican-probe-{d}", .{linux.getpid()});
    var addr: linux.sockaddr.un = undefined;
    var zb: [64]u8 = undefined;
    const z = try std.fmt.bufPrintZ(&zb, "{s}", .{base});
    _ = linux.unlink(z);
    defer _ = linux.unlink(z);
    // Bound, never listened: nobody accepts = stale.
    const dead = try testUnixSock(&addr, base, null);
    try testing.expectEqual(Probe.stale, probeUnix(&addr, dead.alen));
    _ = linux.close(dead.fd);
    _ = linux.unlink(z);
    // Listening with a backlog of 0: one pending connect fits, the next
    // would block a blocking probe forever; the probe says live at once.
    const live = try testUnixSock(&addr, base, 0);
    defer _ = linux.close(live.fd);
    try testing.expectEqual(Probe.live, probeUnix(&addr, live.alen));
    var fillers: [4]i32 = undefined;
    var n: usize = 0;
    defer for (fillers[0..n]) |f| {
        _ = linux.close(f);
    };
    while (n < fillers.len) : (n += 1) {
        const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        fillers[n] = @intCast(r);
        _ = linux.connect(fillers[n], @ptrCast(&addr), live.alen);
    }
    try testing.expectEqual(Probe.live, probeUnix(&addr, live.alen));
}

test "identityHeld: token, uid, gid and admin must all match" {
    const h = hashOf("tok");
    const list = [_]Token{.{ .hash = h, .uid = 1000, .gid = 1000, .admin = false }};
    try testing.expect(identityHeld(&list, h, 1000, 1000, false));
    try testing.expect(!identityHeld(&list, h, 1000, 1001, false)); // group changed
    try testing.expect(!identityHeld(&list, h, 1001, 1000, false));
    try testing.expect(!identityHeld(&list, h, 1000, 1000, true));
    try testing.expect(!identityHeld(&list, hashOf("other"), 1000, 1000, false));
    try testing.expect(!identityHeld(&.{}, h, 1000, 1000, false)); // revoked
}

test "perTokenCap: a quarter of the slots, at least one" {
    try testing.expectEqual(@as(usize, 16), perTokenCap(64));
    try testing.expectEqual(@as(usize, 1), perTokenCap(1));
    try testing.expectEqual(@as(usize, 1), perTokenCap(3));
    try testing.expectEqual(@as(usize, 2), perTokenCap(8));
}
