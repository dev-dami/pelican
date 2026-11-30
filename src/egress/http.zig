//! Proxy request head parser: `CONNECT host:port HTTP/1.x` and absolute-URI
//! `GET http://host[:port]/path HTTP/1.x`. Pure functions over a byte
//! buffer; the proxy reads at most `max_head` bytes before calling `parse`
//! with the whole buffer seen so far. Nothing here allocates.
const std = @import("std");
const policy = @import("policy.zig");

/// Request heads larger than this are refused (431).
pub const max_head = 8192;
pub const max_header_lines = 100;

pub const Status = enum(u16) {
    ok = 200,
    bad_request = 400,
    forbidden = 403,
    method_not_allowed = 405,
    request_timeout = 408,
    too_large = 431,
    bad_gateway = 502,
    unavailable = 503,
    gateway_timeout = 504,

    pub fn reason(s: Status) []const u8 {
        return switch (s) {
            .ok => "Connection established",
            .bad_request => "Bad Request",
            .forbidden => "Forbidden",
            .method_not_allowed => "Method Not Allowed",
            .request_timeout => "Request Timeout",
            .too_large => "Request Header Fields Too Large",
            .bad_gateway => "Bad Gateway",
            .unavailable => "Service Unavailable",
            .gateway_timeout => "Gateway Timeout",
        };
    }
};

pub const Kind = enum { connect, forward };

pub const Request = struct {
    kind: Kind,
    /// Host name or IP literal (IPv6 without brackets); slice of the buffer.
    host: []const u8,
    port: u16,
    /// Bytes of the head, terminator included; anything after is body or
    /// tunnel data the client already sent.
    head_len: usize,
    /// forward only.
    method: []const u8 = "",
    path: []const u8 = "",
    version: []const u8 = "",
    /// forward only: header lines after the request line, each ending in
    /// "\r\n" or "\n", terminator excluded.
    headers: []const u8 = "",
};

pub const Result = union(enum) {
    /// No complete head yet (and fewer than max_head bytes).
    incomplete,
    ok: Request,
    bad: struct { status: Status, why: []const u8 },
};

fn bad(status: Status, why: []const u8) Result {
    return .{ .bad = .{ .status = status, .why = why } };
}

/// End of the head ("\r\n\r\n" or "\n\n"), as the index past it.
fn headEnd(buf: []const u8) ?usize {
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, buf, i, '\n')) |nl| : (i = nl + 1) {
        const rest = buf[nl + 1 ..];
        if (rest.len >= 1 and rest[0] == '\n') return nl + 2;
        if (rest.len >= 2 and rest[0] == '\r' and rest[1] == '\n') return nl + 3;
    }
    return null;
}

pub fn parse(buf_all: []const u8) Result {
    const buf = buf_all[0..@min(buf_all.len, max_head)];
    const end = headEnd(buf) orelse {
        if (buf_all.len >= max_head) return bad(.too_large, "request head over 8 KiB");
        return .incomplete;
    };
    const head = buf[0..end];
    for (head) |c| if (c == 0 or (c < 0x20 and c != '\r' and c != '\n' and c != '\t') or c == 0x7f) return bad(.bad_request, "control byte in request head");
    const l1_end = std.mem.indexOfScalar(u8, head, '\n').?;
    const line = std.mem.trimEnd(u8, head[0..l1_end], "\r");
    var parts = std.mem.splitScalar(u8, line, ' ');
    const method = parts.next() orelse return bad(.bad_request, "empty request line");
    const target = parts.next() orelse return bad(.bad_request, "no request target");
    const version = parts.next() orelse return bad(.bad_request, "no HTTP version");
    if (parts.next() != null) return bad(.bad_request, "malformed request line");
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) return bad(.bad_request, "only HTTP/1.0 and HTTP/1.1");
    if (method.len == 0 or method.len > 16) return bad(.bad_request, "bad method");
    for (method) |c| if (!std.ascii.isUpper(c)) return bad(.bad_request, "bad method");

    // Header lines: count and shape (name ':' value), no obsolete folding.
    const headers = head[l1_end + 1 .. end];
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, headers, '\n');
    while (it.next()) |raw| {
        const h = std.mem.trimEnd(u8, raw, "\r");
        if (h.len == 0) continue;
        n += 1;
        if (n > max_header_lines) return bad(.too_large, "too many header lines");
        if (h[0] == ' ' or h[0] == '\t') return bad(.bad_request, "folded header line");
        const colon = std.mem.indexOfScalar(u8, h, ':') orelse return bad(.bad_request, "header line without ':'");
        if (colon == 0) return bad(.bad_request, "empty header name");
        for (h[0..colon]) |c| if (c == ' ' or c == '\t') return bad(.bad_request, "space in header name");
    }
    // Header block without the final empty line.
    const hdr_block = blk: {
        var hb = headers;
        if (std.mem.endsWith(u8, hb, "\r\n")) hb = hb[0 .. hb.len - 2] else if (std.mem.endsWith(u8, hb, "\n")) hb = hb[0 .. hb.len - 1];
        break :blk hb;
    };

    if (std.mem.eql(u8, method, "CONNECT")) {
        const hp = splitHostPort(target, null) orelse return bad(.bad_request, "CONNECT target must be host:port");
        return .{ .ok = .{ .kind = .connect, .host = hp.host, .port = hp.port, .head_len = end } };
    }
    const scheme = "http://";
    if (target.len < scheme.len or !std.ascii.eqlIgnoreCase(target[0..scheme.len], scheme)) {
        if (std.ascii.startsWithIgnoreCase(target, "https://")) return bad(.bad_request, "https:// needs CONNECT (set HTTPS_PROXY)");
        return bad(.method_not_allowed, "only CONNECT or an absolute http:// URI");
    }
    const rest = target[scheme.len..];
    const slash = std.mem.indexOfAny(u8, rest, "/?") orelse rest.len;
    const authority = rest[0..slash];
    if (std.mem.indexOfScalar(u8, authority, '@') != null) return bad(.bad_request, "userinfo in URI");
    const hp = splitHostPort(authority, 80) orelse return bad(.bad_request, "bad host in URI");
    // "http://h?q" keeps "?q"; writeForward adds the leading '/'.
    const path = if (slash == rest.len) "/" else rest[slash..];
    return .{ .ok = .{
        .kind = .forward,
        .host = hp.host,
        .port = hp.port,
        .head_len = end,
        .method = method,
        .path = path,
        .version = version,
        .headers = hdr_block,
    } };
}

const HostPort = struct { host: []const u8, port: u16 };

/// "host:port", "[v6]:port", or (with a default port) "host" / "[v6]".
fn splitHostPort(s: []const u8, default_port: ?u16) ?HostPort {
    if (s.len == 0) return null;
    var host: []const u8 = undefined;
    var port_s: ?[]const u8 = null;
    if (s[0] == '[') {
        const rb = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        host = s[1..rb];
        const after = s[rb + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return null;
            port_s = after[1..];
        }
        _ = std.Io.net.IpAddress.parseIp6(host, 0) catch return null;
    } else {
        if (std.mem.lastIndexOfScalar(u8, s, ':')) |c| {
            host = s[0..c];
            port_s = s[c + 1 ..];
        } else host = s;
        if (std.mem.indexOfScalar(u8, host, ':') != null) return null; // bare v6 needs brackets
        if (std.Io.net.IpAddress.parseIp4(host, 0)) |_| {} else |_| if (!policy.validHostName(host)) return null;
    }
    const port: u16 = if (port_s) |p| blk: {
        if (p.len == 0 or p.len > 5) return null;
        const v = std.fmt.parseInt(u16, p, 10) catch return null;
        break :blk v;
    } else default_port orelse return null;
    if (port == 0) return null;
    return .{ .host = host, .port = port };
}

fn hopByHop(name: []const u8) bool {
    for ([_][]const u8{ "connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te", "upgrade" }) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

/// The origin-form request the upstream gets for a `.forward` request:
/// hop-by-hop and proxy headers dropped, one request per connection
/// ("Connection: close"), so a reused client connection cannot reach a
/// second host through the first upstream.
pub fn writeForward(w: *std.Io.Writer, r: Request) std.Io.Writer.Error!void {
    const lead: []const u8 = if (r.path.len > 0 and r.path[0] == '?') "/" else "";
    try w.print("{s} {s}{s} {s}\r\n", .{ r.method, lead, r.path, r.version });
    var it = std.mem.splitScalar(u8, r.headers, '\n');
    while (it.next()) |raw| {
        const h = std.mem.trimEnd(u8, raw, "\r");
        if (h.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, h, ':').?;
        if (hopByHop(h[0..colon])) continue;
        try w.print("{s}\r\n", .{h});
    }
    try w.writeAll("Connection: close\r\n\r\n");
}

/// A short error response; `why` goes in the body for humans and logs.
pub fn writeStatus(w: *std.Io.Writer, s: Status, why: []const u8) std.Io.Writer.Error!void {
    if (s == .ok) return w.writeAll("HTTP/1.1 200 Connection established\r\n\r\n");
    try w.print("HTTP/1.1 {d} {s}\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\npelican egress: {s}\n", .{ @intFromEnum(s), s.reason(), "pelican egress: ".len + why.len + 1, why });
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

test "CONNECT: host:port, v6 literal, head length counts the terminator" {
    const r = parse("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\nTLSDATA").ok;
    try testing.expectEqual(Kind.connect, r.kind);
    try testing.expectEqualStrings("api.anthropic.com", r.host);
    try testing.expectEqual(@as(u16, 443), r.port);
    try testing.expectEqualStrings("TLSDATA", ("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\nTLSDATA")[r.head_len..]);
    const v6 = parse("CONNECT [::1]:22 HTTP/1.0\n\n").ok;
    try testing.expectEqualStrings("::1", v6.host);
    try testing.expectEqual(@as(u16, 22), v6.port);
}

test "forward: absolute URI rewritten to origin form, proxy headers dropped" {
    const r = parse("GET http://example.com:8080/a/b?c=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: x\r\nAccept: */*\r\n\r\n").ok;
    try testing.expectEqual(Kind.forward, r.kind);
    try testing.expectEqualStrings("example.com", r.host);
    try testing.expectEqual(@as(u16, 8080), r.port);
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeForward(&w, r);
    try testing.expectEqualStrings("GET /a/b?c=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n", w.buffered());
    const d = parse("HEAD http://example.com HTTP/1.0\r\n\r\n").ok;
    try testing.expectEqual(@as(u16, 80), d.port);
    try testing.expectEqualStrings("/", d.path);
    const q = parse("GET http://example.com?x HTTP/1.1\r\n\r\n").ok;
    try testing.expectEqualStrings("?x", q.path);
}

test "incomplete until the blank line; over 8 KiB is 431" {
    try testing.expect(parse("CONNECT a.com:443 HTTP/1.1\r\nHost: a") == .incomplete);
    try testing.expect(parse("") == .incomplete);
    var big: [max_head + 10]u8 = undefined;
    @memset(&big, 'a');
    @memcpy(big[0..12], "CONNECT a.co");
    try testing.expectEqual(Status.too_large, parse(&big).bad.status);
    // Exactly at the cap with no terminator: refused, not "incomplete" forever.
    try testing.expectEqual(Status.too_large, parse(big[0..max_head]).bad.status);
}

test "malformed heads are refused with a status, never a crash" {
    const C = struct { []const u8, Status };
    const cases = [_]C{
        .{ "\r\n\r\n", .bad_request },
        .{ "CONNECT\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:443\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:443 HTTP/2\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:443 HTTP/1.1 x\r\n\r\n", .bad_request },
        .{ "CONNECT a.com HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:0 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:65536 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:-1 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT ::1:443 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT [zz]:443 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT a_b..c:443 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:443 HTTP/1.1\r\nbad header\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:443 HTTP/1.1\r\n folded\r\n\r\n", .bad_request },
        .{ "CONNECT a.com:443 HTTP/1.1\r\nX: \x00\r\n\r\n", .bad_request },
        .{ "connect a.com:443 HTTP/1.1\r\n\r\n", .bad_request },
        .{ "GET /local HTTP/1.1\r\n\r\n", .method_not_allowed },
        .{ "GET https://a.com/ HTTP/1.1\r\n\r\n", .bad_request },
        .{ "GET http://user@a.com/ HTTP/1.1\r\n\r\n", .bad_request },
        .{ "GET http:/// HTTP/1.1\r\n\r\n", .bad_request },
    };
    for (cases) |c| {
        const r = parse(c[0]);
        if (r != .bad or r.bad.status != c[1]) {
            std.debug.print("case {s}\n", .{c[0]});
            return error.TestUnexpectedResult;
        }
    }
    // Too many header lines.
    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("CONNECT a.com:443 HTTP/1.1\r\n");
    for (0..max_header_lines + 1) |_| try w.writeAll("X: y\r\n");
    try w.writeAll("\r\n");
    try testing.expectEqual(Status.too_large, parse(w.buffered()).bad.status);
}

test "writeStatus: content length matches body" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeStatus(&w, .forbidden, "no");
    const out = w.buffered();
    const body = out[std.mem.indexOf(u8, out, "\r\n\r\n").? + 4 ..];
    try testing.expectEqualStrings("pelican egress: no\n", body);
    try testing.expect(std.mem.indexOf(u8, out, "Content-Length: 19\r\n") != null);
}
