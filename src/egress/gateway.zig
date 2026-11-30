//! gateway: the agents' credential gateway (card a2-creds). The real
//! provider API key never enters an instance. Each agent turn's CLI gets a
//! random per-instance placeholder token (`mint`) as its API key and a base
//! URL pointing here: an HTTP listener on 127.0.0.1:3129 inside the turn's
//! net namespace (the same SCM_RIGHTS helper as the egress proxy). Requests
//! carrying exactly that token have it swapped for the real key
//! (`x-api-key` or `Authorization: Bearer`) and are forwarded over TLS (std
//! tls.Client, system CA bundle) to the configured upstream; the response is
//! streamed back as it arrives (SSE included, never buffered whole) while
//! the usage fields are counted (`UsageScan`). Anything else gets 401.
//!
//! One request per client connection (`Connection: close` both ways), one
//! thread per connection, every wait on the stop eventfd with a deadline,
//! bounded buffers (one heap `Conn` per connection), the same per-instance
//! and daemon-wide connection caps as the egress proxy. The real key is
//! never logged or echoed; error bodies never repeat request headers.
const std = @import("std");
const linux = std.os.linux;
const proxy = @import("proxy.zig");
const dns = @import("dns.zig");
const IpAddress = std.Io.net.IpAddress;
const fd_t = linux.fd_t;
const tls = std.crypto.tls;
const Certificate = std.crypto.Certificate;

/// Port the gateway listens on inside every turn's net namespace.
pub const default_port: u16 = 3129;
/// URL paths the CLIs are pointed at (base URLs below).
pub const anthropic_prefix = "/anthropic";
pub const openai_prefix = "/openai/v1";

// ---- placeholder tokens -----------------------------------------------------

pub const token_prefix = "sk-pelican-gw-";
/// 256 random bits, hex.
pub const token_len = token_prefix.len + 64;
pub const Token = [token_len]u8;

/// A fresh random token (getrandom, 256 bits).
pub fn mint() error{SystemResources}!Token {
    var raw: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    var off: usize = 0;
    while (off < raw.len) {
        const rc = linux.getrandom(raw[off..].ptr, raw.len - off, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => {},
            else => return error.SystemResources,
        }
    }
    var t: Token = undefined;
    @memcpy(t[0..token_prefix.len], token_prefix);
    const hex = std.fmt.bytesToHex(raw, .lower);
    @memcpy(t[token_prefix.len..], &hex);
    return t;
}

/// Constant-time (for a candidate of the right length) token check.
pub fn verify(expected: *const Token, got: []const u8) bool {
    if (got.len != token_len) return false;
    return std.crypto.timing_safe.eql(Token, expected.*, got[0..token_len].*);
}

// ---- upstreams ----------------------------------------------------------------

pub const Upstream = struct {
    tls: bool,
    /// Host name or IP literal (no brackets).
    host: []const u8,
    port: u16,
    /// Path prefix without a trailing '/' ("" = none).
    prefix: []const u8,
};

pub const UpstreamError = error{ BadUpstream, PlainHttpRefused };

/// `https://host[:port][/prefix]`, or `http://` to a loopback host when
/// `allow_http_loopback` (tests against a local mock). Slices borrow `url`.
pub fn parseUpstream(url: []const u8, allow_http_loopback: bool) UpstreamError!Upstream {
    var rest: []const u8 = undefined;
    var is_tls = true;
    if (std.mem.startsWith(u8, url, "https://")) {
        rest = url["https://".len..];
    } else if (std.mem.startsWith(u8, url, "http://")) {
        rest = url["http://".len..];
        is_tls = false;
    } else return error.BadUpstream;
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const auth = rest[0..slash];
    var prefix = rest[slash..];
    while (prefix.len > 0 and prefix[prefix.len - 1] == '/') prefix = prefix[0 .. prefix.len - 1];
    for (prefix) |c| if (c <= 0x20 or c >= 0x7f or c == '?' or c == '#') return error.BadUpstream;
    if (auth.len == 0 or std.mem.indexOfScalar(u8, auth, '@') != null) return error.BadUpstream;
    var host: []const u8 = auth;
    var port: u16 = if (is_tls) 443 else 80;
    if (auth[0] == '[') {
        const close = std.mem.indexOfScalar(u8, auth, ']') orelse return error.BadUpstream;
        host = auth[1..close];
        const after = auth[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return error.BadUpstream;
            port = std.fmt.parseInt(u16, after[1..], 10) catch return error.BadUpstream;
        }
        _ = IpAddress.parseIp6(host, 0) catch return error.BadUpstream;
    } else if (std.mem.lastIndexOfScalar(u8, auth, ':')) |c| {
        host = auth[0..c];
        port = std.fmt.parseInt(u16, auth[c + 1 ..], 10) catch return error.BadUpstream;
    }
    if (host.len == 0 or host.len > 253 or port == 0) return error.BadUpstream;
    for (host) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '-', ':' => {},
        else => return error.BadUpstream,
    };
    if (!is_tls and !(allow_http_loopback and isLoopbackHost(host))) return error.PlainHttpRefused;
    return .{ .tls = is_tls, .host = host, .port = port, .prefix = prefix };
}

fn isLoopbackHost(h: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(h, "localhost") or std.mem.eql(u8, h, "::1")) return true;
    const a = IpAddress.parseIp4(h, 0) catch return false;
    return a.ip4.bytes[0] == 127;
}

// ---- request head -------------------------------------------------------------

pub const max_head = 16 * 1024;
pub const max_headers = 100;
/// Largest real credential carried in a header.
pub const max_key = 16 * 1024;

pub const Header = struct { name: []const u8, value: []const u8 };

pub const Head = struct {
    method: []const u8,
    target: []const u8,
    headers: []const Header,
    head_len: usize,
};

pub const Status = enum(u16) {
    bad_request = 400,
    unauthorized = 401,
    not_found = 404,
    request_timeout = 408,
    too_large = 431,
    too_many = 429,
    not_implemented = 501,
    bad_gateway = 502,
    unavailable = 503,
    gateway_timeout = 504,

    fn reason(s: Status) []const u8 {
        return switch (s) {
            .bad_request => "Bad Request",
            .unauthorized => "Unauthorized",
            .not_found => "Not Found",
            .request_timeout => "Request Timeout",
            .too_large => "Request Header Fields Too Large",
            .too_many => "Too Many Requests",
            .not_implemented => "Not Implemented",
            .bad_gateway => "Bad Gateway",
            .unavailable => "Service Unavailable",
            .gateway_timeout => "Gateway Timeout",
        };
    }
};

pub const ParseResult = union(enum) {
    ok: Head,
    incomplete,
    bad: []const u8,
};

fn headEnd(buf: []const u8) ?usize {
    const i = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse return null;
    return i + 4;
}

/// Parse an HTTP/1.1 request head; `store` receives the header slices.
pub fn parseHead(buf: []const u8, store: *[max_headers]Header) ParseResult {
    const end = headEnd(buf) orelse return .incomplete;
    var lines = std.mem.splitSequence(u8, buf[0 .. end - 4], "\r\n");
    const first = lines.next() orelse return .{ .bad = "empty request" };
    var parts = std.mem.splitScalar(u8, first, ' ');
    const method = parts.next() orelse return .{ .bad = "bad request line" };
    const target = parts.next() orelse return .{ .bad = "bad request line" };
    const version = parts.next() orelse return .{ .bad = "bad request line" };
    if (parts.next() != null or method.len == 0 or target.len == 0 or target[0] != '/') return .{ .bad = "bad request line" };
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) return .{ .bad = "only HTTP/1.x" };
    for (method) |c| if (!std.ascii.isUpper(c)) return .{ .bad = "bad method" };
    for (target) |c| if (c <= 0x20 or c >= 0x7f) return .{ .bad = "bad request target" };
    var n: usize = 0;
    while (lines.next()) |l| {
        if (n == max_headers) return .{ .bad = "too many header lines" };
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse return .{ .bad = "bad header line" };
        const name = l[0..colon];
        if (name.len == 0) return .{ .bad = "bad header line" };
        for (name) |c| if (c <= 0x20 or c >= 0x7f or c == '(' or c == ')' or c == ',' or c == '"') return .{ .bad = "bad header name" };
        const value = std.mem.trim(u8, l[colon + 1 ..], " \t");
        for (value) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return .{ .bad = "bad header value" };
        store[n] = .{ .name = name, .value = value };
        n += 1;
    }
    return .{ .ok = .{ .method = method, .target = target, .headers = store[0..n], .head_len = end } };
}

fn findHeader(hs: []const Header, name: []const u8) ?[]const u8 {
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    return null;
}

fn countHeader(hs: []const Header, name: []const u8) usize {
    var n: usize = 0;
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) {
        n += 1;
    };
    return n;
}

/// The credential the client presented: `x-api-key`, else `Authorization:
/// Bearer`. Two different ones (or a repeated header) are refused (null).
pub fn presented(hs: []const Header) ?[]const u8 {
    if (countHeader(hs, "x-api-key") > 1 or countHeader(hs, "authorization") > 1) return null;
    const k = findHeader(hs, "x-api-key");
    const b: ?[]const u8 = if (findHeader(hs, "authorization")) |v| blk: {
        if (v.len > 7 and std.ascii.eqlIgnoreCase(v[0..7], "bearer ")) break :blk std.mem.trim(u8, v[7..], " ");
        return null;
    } else null;
    if (k != null and b != null and !std.mem.eql(u8, k.?, b.?)) return null;
    return k orelse b;
}

pub const Provider = enum { anthropic, openai };
pub const AuthStyle = enum { x_api_key, bearer };

pub const Route = struct {
    upstream: Upstream,
    /// The real credential (owned by the Gateway).
    key: []const u8,
    style: AuthStyle,
};

pub const Framing = union(enum) { none, length: u64, chunked, until_eof };

pub const Rewrite = struct { framing: Framing, expect_continue: bool };

/// Which provider a request path belongs to, and the rest of the path
/// after the gateway prefix (starts with '/' or '?', or is "").
pub fn routeOf(target: []const u8) ?struct { provider: Provider, rest: []const u8 } {
    inline for (.{ .{ Provider.anthropic, anthropic_prefix }, .{ Provider.openai, openai_prefix } }) |p| {
        if (std.mem.startsWith(u8, target, p[1])) {
            const rest = target[p[1].len..];
            if (rest.len == 0 or rest[0] == '/' or rest[0] == '?') return .{ .provider = p[0], .rest = rest };
        }
    }
    return null;
}

const hop_headers = [_][]const u8{
    "connection",  "keep-alive", "proxy-connection", "proxy-authorization", "te",  "upgrade",
    "host",        "x-api-key",  "authorization",    "accept-encoding",     "expect", "trailer",
};

fn isDropped(name: []const u8) bool {
    for (hop_headers) |h| if (std.ascii.eqlIgnoreCase(name, h)) return true;
    return false;
}

pub const RewriteError = error{ WriteFailed, BadFraming, Unsupported };

/// Write the upstream request head: method, upstream prefix + `rest`,
/// headers minus hop-by-hop, credentials and Accept-Encoding, plus Host,
/// the real credential, `Accept-Encoding: identity` (usage is read from
/// the body) and `Connection: close`.
pub fn rewriteRequest(w: *std.Io.Writer, head: Head, rest: []const u8, r: Route) RewriteError!Rewrite {
    const te = findHeader(head.headers, "transfer-encoding");
    const cl = findHeader(head.headers, "content-length");
    if (countHeader(head.headers, "transfer-encoding") > 1 or countHeader(head.headers, "content-length") > 1) return error.BadFraming;
    var framing: Framing = .none;
    if (te) |v| {
        if (cl != null) return error.BadFraming;
        if (!std.ascii.eqlIgnoreCase(v, "chunked")) return error.Unsupported;
        framing = .chunked;
    } else if (cl) |v| {
        const n = std.fmt.parseInt(u64, v, 10) catch return error.BadFraming;
        framing = .{ .length = n };
    }
    const path = if (rest.len == 0) "/" else rest;
    const sep: []const u8 = if (path[0] == '?') "/" else "";
    try w.print("{s} {s}{s}{s} HTTP/1.1\r\n", .{ head.method, r.upstream.prefix, sep, path });
    const v6 = std.mem.indexOfScalar(u8, r.upstream.host, ':') != null;
    const std_port: u16 = if (r.upstream.tls) 443 else 80;
    if (v6) try w.print("Host: [{s}]", .{r.upstream.host}) else try w.print("Host: {s}", .{r.upstream.host});
    if (r.upstream.port != std_port) try w.print(":{d}", .{r.upstream.port});
    try w.writeAll("\r\n");
    for (head.headers) |h| {
        if (isDropped(h.name)) continue;
        try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }
    switch (r.style) {
        .x_api_key => try w.print("x-api-key: {s}\r\n", .{r.key}),
        .bearer => try w.print("Authorization: Bearer {s}\r\n", .{r.key}),
    }
    try w.writeAll("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    const expect = if (findHeader(head.headers, "expect")) |e| std.ascii.eqlIgnoreCase(e, "100-continue") else false;
    return .{ .framing = framing, .expect_continue = expect };
}

// ---- response head --------------------------------------------------------------

pub const RespHead = struct { status: u16, framing: Framing, head_len: usize };

/// Parse an upstream response head (status line + headers).
pub fn parseResponse(buf: []const u8, store: *[max_headers]Header, head_request: bool) ?RespHead {
    const end = headEnd(buf) orelse return null;
    var lines = std.mem.splitSequence(u8, buf[0 .. end - 4], "\r\n");
    const first = lines.next() orelse return null;
    if (first.len < 12 or !std.mem.startsWith(u8, first, "HTTP/1.")) return null;
    const status = std.fmt.parseInt(u16, first[9..12], 10) catch return null;
    var n: usize = 0;
    while (lines.next()) |l| {
        if (n == max_headers) return null;
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse return null;
        store[n] = .{ .name = l[0..colon], .value = std.mem.trim(u8, l[colon + 1 ..], " \t") };
        n += 1;
    }
    const hs = store[0..n];
    var framing: Framing = .until_eof;
    if (head_request or status == 204 or status == 304 or (status >= 100 and status < 200)) {
        framing = .none;
    } else if (findHeader(hs, "transfer-encoding")) |te| {
        framing = if (std.ascii.indexOfIgnoreCase(te, "chunked") != null) .chunked else .until_eof;
    } else if (findHeader(hs, "content-length")) |cl| {
        if (countHeader(hs, "content-length") > 1) return null;
        framing = .{ .length = std.fmt.parseInt(u64, cl, 10) catch return null };
    }
    return .{ .status = status, .framing = framing, .head_len = end };
}

/// The response head for the client: hop-by-hop headers dropped,
/// `Connection: close` added (one request per connection).
pub fn rewriteResponse(w: *std.Io.Writer, buf: []const u8, rh: RespHead, hs: []const Header) std.Io.Writer.Error!void {
    const first_end = std.mem.indexOf(u8, buf, "\r\n").?;
    try w.writeAll(buf[0..first_end]);
    try w.writeAll("\r\n");
    _ = rh;
    for (hs) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "connection") or std.ascii.eqlIgnoreCase(h.name, "keep-alive") or
            std.ascii.eqlIgnoreCase(h.name, "proxy-connection")) continue;
        try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }
    try w.writeAll("Connection: close\r\n\r\n");
}

// ---- chunked framing --------------------------------------------------------------

/// Incremental `Transfer-Encoding: chunked` decoder: finds the end of the
/// body and hands the payload to a sink (the raw bytes are relayed as-is).
pub const Dechunk = struct {
    state: enum { size, ext, size_lf, data, data_cr, data_lf, trailer_start, trailer_line, final_lf, done } = .size,
    remaining: u64 = 0,
    digits: u8 = 0,

    pub const Error = error{BadChunk};

    pub fn done(d: *const Dechunk) bool {
        return d.state == .done;
    }

    /// Consume up to the end of the body; returns bytes consumed. `sink`
    /// has `fn payload(self, []const u8) void`.
    pub fn feed(d: *Dechunk, in: []const u8, sink: anytype) Error!usize {
        var i: usize = 0;
        while (i < in.len and d.state != .done) {
            const c = in[i];
            switch (d.state) {
                .data => {
                    const take: usize = @intCast(@min(d.remaining, in.len - i));
                    sink.payload(in[i .. i + take]);
                    d.remaining -= take;
                    i += take;
                    if (d.remaining == 0) d.state = .data_cr;
                    continue;
                },
                .size => {
                    if (std.fmt.charToDigit(c, 16)) |v| {
                        if (d.digits == 15) return error.BadChunk;
                        d.remaining = d.remaining * 16 + v;
                        d.digits += 1;
                    } else |_| {
                        if (d.digits == 0) return error.BadChunk;
                        switch (c) {
                            ';', ' ', '\t' => d.state = .ext,
                            '\r' => d.state = .size_lf,
                            '\n' => d.afterSize(),
                            else => return error.BadChunk,
                        }
                    }
                },
                .ext => switch (c) {
                    '\r' => d.state = .size_lf,
                    '\n' => d.afterSize(),
                    else => {},
                },
                .size_lf => if (c == '\n') d.afterSize() else return error.BadChunk,
                .data_cr => switch (c) {
                    '\r' => d.state = .data_lf,
                    '\n' => d.reset(),
                    else => return error.BadChunk,
                },
                .data_lf => if (c == '\n') d.reset() else return error.BadChunk,
                .trailer_start => switch (c) {
                    '\r' => d.state = .final_lf,
                    '\n' => d.state = .done,
                    else => d.state = .trailer_line,
                },
                .trailer_line => if (c == '\n') {
                    d.state = .trailer_start;
                },
                .final_lf => if (c == '\n') {
                    d.state = .done;
                } else return error.BadChunk,
                .done => unreachable,
            }
            i += 1;
        }
        return i;
    }

    fn afterSize(d: *Dechunk) void {
        d.state = if (d.remaining == 0) .trailer_start else .data;
    }

    fn reset(d: *Dechunk) void {
        d.state = .size;
        d.remaining = 0;
        d.digits = 0;
    }
};

// ---- usage metering ---------------------------------------------------------------

/// Best-effort token counts from a response body (JSON or SSE), streamed:
/// the last `"input_tokens"` / `"output_tokens"` (or `"prompt_tokens"` /
/// `"completion_tokens"`) number seen as a JSON key. Anthropic streams
/// input in `message_start` and the cumulative output in `message_delta`;
/// OpenAI's Responses API sends both in `response.completed`. Escaped
/// quotes (inside strings) never start a key, so model text cannot forge
/// a count.
pub const UsageScan = struct {
    state: enum { idle, key, colon, num } = .idle,
    key_buf: [24]u8 = undefined,
    key_len: u8 = 0,
    which: enum { input, output } = .input,
    num: u64 = 0,
    num_digits: u8 = 0,
    input: u64 = 0,
    output: u64 = 0,

    pub fn payload(s: *UsageScan, bytes: []const u8) void {
        for (bytes) |c| s.byte(c);
    }

    fn byte(s: *UsageScan, c: u8) void {
        switch (s.state) {
            .idle => if (c == '"') {
                s.state = .key;
                s.key_len = 0;
            },
            .key => switch (c) {
                'a'...'z', '_' => {
                    if (s.key_len == s.key_buf.len) {
                        s.state = .idle;
                        return;
                    }
                    s.key_buf[s.key_len] = c;
                    s.key_len += 1;
                },
                '"' => {
                    const k = s.key_buf[0..s.key_len];
                    if (std.mem.eql(u8, k, "input_tokens") or std.mem.eql(u8, k, "prompt_tokens")) {
                        s.which = .input;
                        s.state = .colon;
                    } else if (std.mem.eql(u8, k, "output_tokens") or std.mem.eql(u8, k, "completion_tokens")) {
                        s.which = .output;
                        s.state = .colon;
                    } else {
                        // Not a key we count: this quote may open the next string.
                        s.key_len = 0;
                    }
                },
                else => s.state = .idle,
            },
            .colon => switch (c) {
                ' ', '\t' => {},
                ':' => {
                    s.state = .num;
                    s.num = 0;
                    s.num_digits = 0;
                },
                else => s.state = if (c == '"') .key else .idle,
            },
            .num => switch (c) {
                '0'...'9' => {
                    if (s.num_digits < 18) {
                        s.num = s.num * 10 + (c - '0');
                        s.num_digits += 1;
                    }
                },
                ' ', '\t' => if (s.num_digits > 0) s.commit(),
                else => {
                    if (s.num_digits > 0) s.commit();
                    s.state = if (c == '"') .key else .idle;
                    s.key_len = 0;
                },
            },
        }
    }

    fn commit(s: *UsageScan) void {
        switch (s.which) {
            .input => s.input = s.num,
            .output => s.output = s.num,
        }
        s.state = .idle;
    }
};

// ---- fd-backed std.Io reader / writer (for tls.Client) -------------------------------

const FdIo = struct {
    fd: fd_t,
    stop_fd: fd_t,
    timeout_ms: i32,
    reader: std.Io.Reader,
    writer: std.Io.Writer,
    stopped: bool = false,

    fn init(self: *FdIo, fd: fd_t, stop_fd: fd_t, timeout_ms: i32, rbuf: []u8, wbuf: []u8) void {
        self.* = .{
            .fd = fd,
            .stop_fd = stop_fd,
            .timeout_ms = timeout_ms,
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = rbuf, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = drain }, .buffer = wbuf, .end = 0 },
        };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *FdIo = @alignCast(@fieldParentPtr("reader", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        while (true) {
            const rc = linux.read(self.fd, dest.ptr, dest.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.EndOfStream;
                    w.advance(rc);
                    return rc;
                },
                .INTR => {},
                .AGAIN => switch (proxy.waitIo(self.fd, linux.POLL.IN, self.stop_fd, self.timeout_ms)) {
                    .ready => {},
                    .stop => {
                        self.stopped = true;
                        return error.ReadFailed;
                    },
                    else => return error.ReadFailed,
                },
                else => return error.ReadFailed,
            }
        }
    }

    fn put(self: *FdIo, d: []const u8) bool {
        return proxy.writeAllPoll(self.fd, d, self.stop_fd, self.timeout_ms);
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *FdIo = @alignCast(@fieldParentPtr("writer", w));
        if (!self.put(w.buffer[0..w.end])) return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            if (!self.put(d)) return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            if (!self.put(last)) return error.WriteFailed;
            n += last.len;
        }
        return n;
    }
};

// ---- CA bundle (system path, loaded once per daemon) ---------------------------------

var ca_mutex: std.atomic.Mutex = .unlocked;
var ca_bundle: Certificate.Bundle = .empty;
var ca_loaded: bool = false;
var ca_gpa: ?std.mem.Allocator = null;
var ca_lock: std.Io.RwLock = .init;

fn caLock() void {
    while (!ca_mutex.tryLock()) {
        std.atomic.spinLoopHint();
        _ = linux.syscall0(.sched_yield);
    }
}

/// Load the system CA bundle (first found of std's Linux paths) once.
pub fn loadCa(gpa: std.mem.Allocator, io: std.Io) !void {
    caLock();
    defer ca_mutex.unlock();
    if (ca_loaded) return;
    ca_bundle.rescan(gpa, io, std.Io.Timestamp.now(io, .real)) catch |e| {
        ca_bundle.deinit(gpa);
        ca_bundle = .empty;
        return e;
    };
    if (ca_bundle.map.count() == 0) return error.NoCaCertificates;
    ca_gpa = gpa;
    ca_loaded = true;
}

/// Free the bundle (daemon exit).
pub fn deinitCa() void {
    caLock();
    defer ca_mutex.unlock();
    if (ca_gpa) |g| ca_bundle.deinit(g);
    ca_bundle = .empty;
    ca_loaded = false;
    ca_gpa = null;
}

// ---- the gateway -------------------------------------------------------------------

pub const Options = struct {
    /// The instance's placeholder token (copied).
    token: Token,
    anthropic: ?Route = null,
    openai: ?Route = null,
    max_conns: u16 = 64,
    global_max: u32 = 512,
    header_timeout_ms: i32 = 10_000,
    connect_timeout_ms: i32 = 10_000,
    /// No byte either way for this long ends the request.
    idle_timeout_ms: i32 = 10 * 60_000,
    dns_timeout_ms: u32 = 5000,
    dns_files: dns.Files = .{},
    /// 0 = no daily budget. Otherwise a request is refused (429) once
    /// `day_base + this gateway's tokens` reaches it.
    max_tokens_per_day: u64 = 0,
    day_base: u64 = 0,
    /// For the CA bundle lock (TLS upstreams).
    io: ?std.Io = null,
};

/// Live gateway connections across every gateway in this process.
pub var global_live: std.atomic.Value(u32) = .init(0);

pub const Usage = struct {
    requests: std.atomic.Value(u64) = .init(0),
    input_tokens: std.atomic.Value(u64) = .init(0),
    output_tokens: std.atomic.Value(u64) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
};

const stack_size = 512 * 1024;
const relay_len = 16 * 1024;
const tls_len = tls.Client.min_buffer_len;

/// Per-connection buffers (heap, one per live connection).
const Conn = struct {
    head: [max_head]u8,
    out: [max_head + max_key + 512]u8,
    resp: [max_head]u8,
    relay: [relay_len]u8,
    sock_in: [tls_len]u8,
    sock_out: [tls_len]u8,
    tls_in: [tls_len]u8,
    tls_out: [tls_len]u8,
    hs: [max_headers]Header,
    rhs: [max_headers]Header,
    fdio: FdIo,
    client: tls.Client,
};

pub const Gateway = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    /// Copies of the routes' strings (zeroed on stop).
    arena: std.heap.ArenaAllocator,
    listen_fd: fd_t,
    stop_fd: fd_t,
    acceptor: ?std.Thread = null,
    slots: []proxy.Slot,
    usage: Usage = .{},
    revoked: std.atomic.Value(bool) = .init(false),

    pub const Error = error{ OutOfMemory, SystemResources };

    /// Serve on an already listening socket (taken over, even on error).
    pub fn startOn(gpa: std.mem.Allocator, lfd: fd_t, opts_in: Options) Error!*Gateway {
        errdefer proxy.closeFd(lfd);
        const efd_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(efd_rc) != .SUCCESS) return error.SystemResources;
        const efd: fd_t = @intCast(efd_rc);
        errdefer proxy.closeFd(efd);
        // Accepted sockets inherit nothing; the listener itself must not block.
        const fl = linux.fcntl(lfd, linux.F.GETFL, 0);
        if (linux.errno(fl) == .SUCCESS) _ = linux.fcntl(lfd, linux.F.SETFL, fl | @as(usize, 1 << @bitOffsetOf(linux.O, "NONBLOCK")));
        const g = try gpa.create(Gateway);
        errdefer gpa.destroy(g);
        g.* = .{ .gpa = gpa, .opts = opts_in, .arena = .init(gpa), .listen_fd = lfd, .stop_fd = efd, .slots = &.{} };
        errdefer g.arena.deinit();
        const aa = g.arena.allocator();
        inline for (.{ "anthropic", "openai" }) |f| {
            if (@field(opts_in, f)) |r| {
                var c = r;
                c.key = try aa.dupe(u8, r.key);
                c.upstream.host = try aa.dupe(u8, r.upstream.host);
                c.upstream.prefix = try aa.dupe(u8, r.upstream.prefix);
                @field(g.opts, f) = c;
            }
        }
        g.slots = try gpa.alloc(proxy.Slot, @max(1, opts_in.max_conns));
        errdefer gpa.free(g.slots);
        for (g.slots) |*s| s.* = .{};
        g.acceptor = std.Thread.spawn(.{ .stack_size = 64 * 1024 }, acceptLoop, .{g}) catch return error.SystemResources;
        return g;
    }

    /// From now on every request is refused (the instance stopped).
    pub fn revoke(g: *Gateway) void {
        g.revoked.store(true, .release);
    }

    /// Wake every thread, join them, close every fd, wipe the key, free.
    pub fn stop(g: *Gateway) void {
        _ = g.stopWithUsage();
    }

    pub const Snapshot = struct { requests: u64 = 0, input_tokens: u64 = 0, output_tokens: u64 = 0, refused: u64 = 0 };

    /// `stop`, returning the final counts (every connection thread joined
    /// first, so nothing is counted after the snapshot).
    pub fn stopWithUsage(g: *Gateway) Snapshot {
        g.revoke();
        const one: u64 = 1;
        _ = linux.write(g.stop_fd, std.mem.asBytes(&one), 8);
        if (g.acceptor) |t| t.join();
        const snap: Snapshot = .{
            .requests = g.usage.requests.load(.acquire),
            .input_tokens = g.usage.input_tokens.load(.acquire),
            .output_tokens = g.usage.output_tokens.load(.acquire),
            .refused = g.usage.refused.load(.acquire),
        };
        defer g.gpa.destroy(g);
        defer g.arena.deinit();
        defer std.crypto.secureZero(u8, &g.opts.token);
        defer inline for (.{ "anthropic", "openai" }) |f| {
            if (@field(g.opts, f)) |r| std.crypto.secureZero(u8, @constCast(r.key));
        };
        defer g.gpa.free(g.slots);
        defer proxy.closeFd(g.stop_fd);
        defer proxy.closeFd(g.listen_fd);
        return snap;
    }

    pub fn tokensUsed(g: *Gateway) u64 {
        return g.usage.input_tokens.load(.acquire) + g.usage.output_tokens.load(.acquire);
    }

    fn reap(g: *Gateway) void {
        for (g.slots) |*s| if (s.thread) |t| if (s.done.load(.acquire)) {
            t.join();
            s.thread = null;
            s.busy.store(false, .release);
        };
    }

    fn acceptLoop(g: *Gateway) void {
        defer {
            for (g.slots) |*s| if (s.thread) |t| {
                t.join();
                s.thread = null;
                s.busy.store(false, .release);
            };
        }
        while (true) {
            var pfd = [2]linux.pollfd{
                .{ .fd = g.listen_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = g.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfd, 2, 1000);
            if (linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS) return;
            g.reap();
            if (pfd[1].revents != 0) return;
            if (pfd[0].revents & (linux.POLL.ERR | linux.POLL.NVAL) != 0) return;
            if (pfd[0].revents & linux.POLL.IN == 0) continue;
            const arc = linux.accept4(g.listen_fd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            if (linux.errno(arc) != .SUCCESS) {
                switch (linux.errno(arc)) {
                    .MFILE, .NFILE, .NOBUFS, .NOMEM => if (proxy.waitStop(g.stop_fd, 100)) return,
                    else => {},
                }
                continue;
            }
            const cfd: fd_t = @intCast(arc);
            if (global_live.fetchAdd(1, .acq_rel) >= g.opts.global_max) {
                _ = global_live.fetchSub(1, .acq_rel);
                respond(cfd, .unavailable, "too many gateway connections on this host (security.egress_max_connections)", false);
                proxy.closeFd(cfd);
                continue;
            }
            const slot = for (g.slots) |*s| {
                if (s.thread == null) break s;
            } else null;
            if (slot) |s| {
                s.done.store(false, .release);
                s.busy.store(true, .release);
                s.thread = std.Thread.spawn(.{ .stack_size = stack_size }, serve, .{ g, s, cfd }) catch null;
                if (s.thread != null) continue;
                s.busy.store(false, .release);
            }
            _ = global_live.fetchSub(1, .acq_rel);
            respond(cfd, .unavailable, "too many concurrent gateway connections for this instance", false);
            proxy.closeFd(cfd);
        }
    }

    fn serve(g: *Gateway, slot: *proxy.Slot, cfd: fd_t) void {
        defer slot.done.store(true, .release);
        defer _ = global_live.fetchSub(1, .acq_rel);
        defer proxy.closeFd(cfd);
        const c = g.gpa.create(Conn) catch return respond(cfd, .unavailable, "out of memory", false);
        defer {
            // Cleartext copies of the rewritten head (real key): the head
            // itself, the TLS plaintext buffer, the plain-http socket buffer.
            std.crypto.secureZero(u8, &c.out);
            std.crypto.secureZero(u8, &c.tls_out);
            std.crypto.secureZero(u8, &c.sock_out);
            g.gpa.destroy(c);
        }
        g.handle(c, cfd);
    }

    fn refuse(g: *Gateway, cfd: fd_t, s: Status, why: []const u8, openai: bool) void {
        _ = g.usage.refused.fetchAdd(1, .monotonic);
        respond(cfd, s, why, openai);
    }

    fn handle(g: *Gateway, c: *Conn, cfd: fd_t) void {
        // 1. The request head.
        var n: usize = 0;
        const deadline = proxy.monoNs() + @as(u64, @intCast(g.opts.header_timeout_ms)) * std.time.ns_per_ms;
        const head = while (true) {
            switch (parseHead(c.head[0..n], &c.hs)) {
                .ok => |h| break h,
                .bad => |why| return g.refuse(cfd, .bad_request, why, false),
                .incomplete => {},
            }
            if (n == c.head.len) return g.refuse(cfd, .too_large, "request head over 16 KiB", false);
            const now = proxy.monoNs();
            if (now >= deadline) return g.refuse(cfd, .request_timeout, "request head not complete in time", false);
            switch (proxy.waitIo(cfd, linux.POLL.IN, g.stop_fd, proxy.msUntil(now, deadline))) {
                .ready => {},
                .timeout => return g.refuse(cfd, .request_timeout, "request head not complete in time", false),
                .stop, .err => return,
            }
            const rc = linux.read(cfd, c.head[n..].ptr, c.head.len - n);
            if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return;
            n += rc;
        };
        // 2. Route, token, budget.
        const ro = routeOf(head.target) orelse return g.refuse(cfd, .not_found, "unknown path: use " ++ anthropic_prefix ++ "/... or " ++ openai_prefix ++ "/...", false);
        const is_oai = ro.provider == .openai;
        const route = (if (is_oai) g.opts.openai else g.opts.anthropic) orelse
            return g.refuse(cfd, .not_found, "no credential is configured for this provider", is_oai);
        if (g.revoked.load(.acquire)) return g.refuse(cfd, .unauthorized, "the instance's gateway token was revoked", is_oai);
        const got = presented(head.headers) orelse return g.refuse(cfd, .unauthorized, "missing or invalid gateway token", is_oai);
        if (!verify(&g.opts.token, got)) return g.refuse(cfd, .unauthorized, "missing or invalid gateway token", is_oai);
        if (g.opts.max_tokens_per_day > 0 and g.opts.day_base + g.tokensUsed() >= g.opts.max_tokens_per_day)
            return g.refuse(cfd, .too_many, "the instance's daily token budget ([agents] max_tokens_per_day) is used up; it resets at 00:00 UTC", is_oai);
        var ow: std.Io.Writer = .fixed(&c.out);
        const rw = rewriteRequest(&ow, head, ro.rest, route) catch |e| return switch (e) {
            error.Unsupported => g.refuse(cfd, .not_implemented, "only Transfer-Encoding: chunked is supported", is_oai),
            error.BadFraming => g.refuse(cfd, .bad_request, "conflicting or invalid Content-Length / Transfer-Encoding", is_oai),
            error.WriteFailed => g.refuse(cfd, .too_large, "request head too large", is_oai),
        };
        if (rw.expect_continue) {
            if (!proxy.writeAllPoll(cfd, "HTTP/1.1 100 Continue\r\n\r\n", g.stop_fd, g.opts.idle_timeout_ms)) return;
        }
        // 3. Upstream connection (+ TLS).
        const ufd = g.connectUpstream(route.upstream) catch |e| return switch (e) {
            error.Stopped => {},
            error.Timeout => g.refuse(cfd, .gateway_timeout, "upstream connect or name resolution timed out", is_oai),
            error.Failed => g.refuse(cfd, .bad_gateway, "cannot connect to the upstream API", is_oai),
        };
        defer proxy.closeFd(ufd);
        c.fdio.init(ufd, g.stop_fd, g.opts.idle_timeout_ms, &c.sock_in, &c.sock_out);
        var up_r: *std.Io.Reader = &c.fdio.reader;
        var up_w: *std.Io.Writer = &c.fdio.writer;
        const use_tls = route.upstream.tls;
        if (use_tls) {
            const io = g.opts.io orelse return g.refuse(cfd, .bad_gateway, "TLS upstream without a CA bundle", is_oai);
            if (!ca_loaded) return g.refuse(cfd, .bad_gateway, "TLS upstream without a CA bundle", is_oai);
            var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
            fillEntropy(&entropy);
            c.client = tls.Client.init(&c.fdio.reader, &c.fdio.writer, .{
                .host = .{ .explicit = route.upstream.host },
                .ca = .{ .bundle = .{ .gpa = ca_gpa.?, .io = io, .lock = &ca_lock, .bundle = &ca_bundle } },
                .read_buffer = &c.tls_in,
                .write_buffer = &c.tls_out,
                .entropy = &entropy,
                .realtime_now = std.Io.Timestamp.now(io, .real),
                // Response bodies are framed by Content-Length / chunked.
                .allow_truncation_attacks = true,
            }) catch |e| {
                if (c.fdio.stopped) return;
                return g.refuseFmt(cfd, .bad_gateway, is_oai, "TLS handshake with the upstream failed ({s})", .{@errorName(e)});
            };
            up_r = &c.client.reader;
            up_w = &c.client.writer;
        }
        // 4. Request: head, then the body by its framing.
        const flush = struct {
            fn f(cc: *Conn, w: *std.Io.Writer, t: bool) bool {
                w.flush() catch return false;
                if (t) cc.fdio.writer.flush() catch return false;
                return true;
            }
        }.f;
        up_w.writeAll(ow.buffered()) catch return g.refuse(cfd, .bad_gateway, "upstream write failed", is_oai);
        std.crypto.secureZero(u8, ow.buffered());
        if (!g.sendBody(c, cfd, up_w, rw.framing, c.head[head.head_len..n])) return;
        if (!flush(c, up_w, use_tls)) return g.refuse(cfd, .bad_gateway, "upstream write failed", is_oai);
        // 5. Response head (interim 1xx skipped).
        const head_req = std.mem.eql(u8, head.method, "HEAD");
        const rh = while (true) {
            const h = g.readRespHead(c, up_r, head_req) orelse {
                if (c.fdio.stopped) return;
                return g.refuse(cfd, .bad_gateway, "bad or no response from the upstream API", is_oai);
            };
            if (h.rh.status >= 100 and h.rh.status < 200) {
                if (h.rh.status == 101) return g.refuse(cfd, .bad_gateway, "upstream switched protocols", is_oai);
                continue;
            }
            break h;
        };
        var rw2: std.Io.Writer = .fixed(&c.out);
        rewriteResponse(&rw2, c.resp[0..rh.rh.head_len], rh.rh, rh.hs) catch return g.refuse(cfd, .bad_gateway, "upstream response head too large", is_oai);
        if (!proxy.writeAllPoll(cfd, rw2.buffered(), g.stop_fd, g.opts.idle_timeout_ms)) return;
        _ = g.usage.requests.fetchAdd(1, .monotonic);
        // 6. Response body, streamed and metered.
        var scan: UsageScan = .{};
        defer {
            _ = g.usage.input_tokens.fetchAdd(scan.input, .monotonic);
            _ = g.usage.output_tokens.fetchAdd(scan.output, .monotonic);
        }
        var dc: Dechunk = .{};
        var left: u64 = switch (rh.rh.framing) {
            .length => |l| l,
            else => 0,
        };
        while (true) {
            switch (rh.rh.framing) {
                .none => return,
                .length => if (left == 0) return,
                .chunked => if (dc.done()) return,
                .until_eof => {},
            }
            const avail = up_r.peekGreedy(1) catch return;
            var take = avail.len;
            switch (rh.rh.framing) {
                .length => {
                    take = @intCast(@min(left, avail.len));
                    scan.payload(avail[0..take]);
                    left -= take;
                },
                .chunked => take = dc.feed(avail, &scan) catch return,
                .until_eof => scan.payload(avail),
                .none => unreachable,
            }
            if (!proxy.writeAllPoll(cfd, avail[0..take], g.stop_fd, g.opts.idle_timeout_ms)) return;
            up_r.toss(take);
        }
    }

    fn refuseFmt(g: *Gateway, cfd: fd_t, s: Status, openai: bool, comptime fmt: []const u8, args: anytype) void {
        var b: [256]u8 = undefined;
        g.refuse(cfd, s, std.fmt.bufPrint(&b, fmt, args) catch "upstream error", openai);
    }

    /// Forward the request body: `pre` (bytes read with the head) first.
    fn sendBody(g: *Gateway, c: *Conn, cfd: fd_t, w: *std.Io.Writer, framing: Framing, pre: []const u8) bool {
        const Null = struct {
            pub fn payload(_: @This(), _: []const u8) void {}
        };
        var dc: Dechunk = .{};
        var left: u64 = switch (framing) {
            .length => |l| l,
            .chunked => std.math.maxInt(u64),
            else => 0,
        };
        var chunk = pre;
        while (true) {
            if (left == 0) return true;
            if (chunk.len > 0) {
                const take: usize = switch (framing) {
                    .chunked => dc.feed(chunk, Null{}) catch {
                        g.refuse(cfd, .bad_request, "bad chunked request body", false);
                        return false;
                    },
                    else => @intCast(@min(left, chunk.len)),
                };
                w.writeAll(chunk[0..take]) catch return false;
                if (framing == .chunked) {
                    if (dc.done()) left = 0;
                } else left -= take;
                chunk = &.{};
                continue;
            }
            switch (proxy.waitIo(cfd, linux.POLL.IN, g.stop_fd, g.opts.idle_timeout_ms)) {
                .ready => {},
                .timeout => {
                    g.refuse(cfd, .request_timeout, "request body not complete in time", false);
                    return false;
                },
                .stop, .err => return false,
            }
            const rc = linux.read(cfd, &c.relay, c.relay.len);
            if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return false;
            chunk = c.relay[0..rc];
        }
    }

    fn readRespHead(g: *Gateway, c: *Conn, r: *std.Io.Reader, head_req: bool) ?struct { rh: RespHead, hs: []const Header } {
        _ = g;
        var hn: usize = 0;
        while (true) {
            const avail = r.peekGreedy(1) catch return null;
            const k = @min(avail.len, c.resp.len - hn);
            @memcpy(c.resp[hn..][0..k], avail[0..k]);
            const from = if (hn >= 3) hn - 3 else 0;
            if (std.mem.indexOf(u8, c.resp[from .. hn + k], "\r\n\r\n")) |i| {
                const end = from + i + 4;
                r.toss(end - hn);
                const rh = parseResponse(c.resp[0..end], &c.rhs, head_req) orelse return null;
                var nh: usize = 0;
                var lines = std.mem.splitSequence(u8, c.resp[0 .. end - 4], "\r\n");
                _ = lines.next();
                while (lines.next()) |_| nh += 1;
                return .{ .rh = rh, .hs = c.rhs[0..nh] };
            }
            r.toss(k);
            hn += k;
            if (hn == c.resp.len) return null;
        }
    }

    fn connectUpstream(g: *Gateway, u: Upstream) error{ Stopped, Timeout, Failed }!fd_t {
        var addrs: [16]IpAddress = undefined;
        var got: usize = 0;
        if (IpAddress.parse(u.host, u.port)) |a| {
            addrs[0] = a;
            got = 1;
        } else |_| {
            got = dns.resolve(u.host, u.port, g.stop_fd, g.opts.dns_timeout_ms, g.opts.dns_files, &addrs) catch |e| return switch (e) {
                error.Stopped => error.Stopped,
                error.Timeout => error.Timeout,
                else => error.Failed,
            };
        }
        var timed_out = false;
        for (addrs[0..got]) |a| switch (proxy.connectTo(a, g.stop_fd, g.opts.connect_timeout_ms)) {
            .fd => |f| return f,
            .stop => return error.Stopped,
            .timeout => timed_out = true,
            .failed => {},
        };
        return if (timed_out) error.Timeout else error.Failed;
    }
};

fn fillEntropy(buf: []u8) void {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = linux.getrandom(buf[off..].ptr, buf.len - off, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => {},
            // Never happens after boot; a zero-filled tail would only
            // weaken this one handshake's randomness, so fail loudly.
            else => @panic("getrandom failed"),
        }
    }
}

/// Best effort: a JSON error in the provider's shape, then the caller
/// closes. Never echoes request data.
fn respond(fd: fd_t, s: Status, why: []const u8, openai: bool) void {
    var body_buf: [512]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body_buf);
    if (openai) {
        const code = if (s == .too_many) "insufficient_quota" else if (s == .unauthorized) "invalid_api_key" else "pelican_gateway";
        bw.print("{{\"error\":{{\"message\":\"pelican gateway: {s}\",\"type\":\"{s}\",\"code\":\"{s}\"}}}}", .{ why, code, code }) catch return;
    } else {
        const typ = switch (s) {
            .unauthorized => "authentication_error",
            .too_many => "rate_limit_error",
            .not_found => "not_found_error",
            .bad_request, .too_large, .not_implemented => "invalid_request_error",
            else => "api_error",
        };
        bw.print("{{\"type\":\"error\",\"error\":{{\"type\":\"{s}\",\"message\":\"pelican gateway: {s}\"}}}}", .{ typ, why }) catch return;
    }
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.print("HTTP/1.1 {d} {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nx-should-retry: false\r\nConnection: close\r\n\r\n{s}", .{ @intFromEnum(s), s.reason(), bw.buffered().len, bw.buffered() }) catch return;
    _ = linux.sendto(fd, w.buffered().ptr, w.buffered().len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
}

/// A listening socket on 127.0.0.1, ephemeral port, in the daemon's own
/// net namespace (instances that share the host network). Returns fd+port.
pub fn listenHostLoopback() error{ListenFailed}!struct { fd: fd_t, port: u16 } {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.ListenFailed;
    const fd: fd_t = @intCast(rc);
    errdefer proxy.closeFd(fd);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ListenFailed;
    if (linux.errno(linux.listen(fd, 128)) != .SUCCESS) return error.ListenFailed;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&sa), &len)) != .SUCCESS) return error.ListenFailed;
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, sa.port) };
}

test {
    _ = @import("gateway_test.zig");
}
