//! Unit + in-process tests for the credential gateway (card a2-creds).
const std = @import("std");
const linux = std.os.linux;
const gw = @import("gateway.zig");
const proxy = @import("proxy.zig");
const testing = std.testing;
const fd_t = linux.fd_t;

test "mint: 256-bit random tokens, verify is exact" {
    const a = try gw.mint();
    const b = try gw.mint();
    try testing.expect(!std.mem.eql(u8, &a, &b));
    try testing.expect(std.mem.startsWith(u8, &a, gw.token_prefix));
    for (a[gw.token_prefix.len..]) |c| try testing.expect(std.ascii.isHex(c));
    try testing.expect(gw.verify(&a, &a));
    try testing.expect(!gw.verify(&a, &b));
    try testing.expect(!gw.verify(&a, a[0 .. a.len - 1]));
    try testing.expect(!gw.verify(&a, ""));
    var c = a;
    c[c.len - 1] ^= 1;
    try testing.expect(!gw.verify(&a, &c));
    const longer = a ++ "x";
    try testing.expect(!gw.verify(&a, longer[0..]));
}

test "parseUpstream" {
    const u = try gw.parseUpstream("https://api.anthropic.com", false);
    try testing.expect(u.tls and u.port == 443);
    try testing.expectEqualStrings("api.anthropic.com", u.host);
    try testing.expectEqualStrings("", u.prefix);
    const o = try gw.parseUpstream("https://api.openai.com/v1/", false);
    try testing.expectEqualStrings("/v1", o.prefix);
    const p = try gw.parseUpstream("https://h.example:8443/x", false);
    try testing.expect(p.port == 8443);
    const l = try gw.parseUpstream("http://127.0.0.1:9999/v1", true);
    try testing.expect(!l.tls and l.port == 9999);
    const v6 = try gw.parseUpstream("http://[::1]:81", true);
    try testing.expectEqualStrings("::1", v6.host);
    try testing.expectError(error.PlainHttpRefused, gw.parseUpstream("http://127.0.0.1:9999", false));
    try testing.expectError(error.PlainHttpRefused, gw.parseUpstream("http://api.example.com", true));
    try testing.expectError(error.PlainHttpRefused, gw.parseUpstream("http://10.0.0.1", true));
    for ([_][]const u8{ "ftp://x", "https://", "https://u@h", "https://h:0", "https://h:99999", "https://h/a b", "https://h_x", "https://[::1" }) |bad|
        try testing.expectError(error.BadUpstream, gw.parseUpstream(bad, true));
}

fn headOf(text: []const u8, store: *[gw.max_headers]gw.Header) !gw.Head {
    return switch (gw.parseHead(text, store)) {
        .ok => |h| h,
        else => error.TestUnexpectedResult,
    };
}

test "parseHead: incomplete, bad, ok" {
    var st: [gw.max_headers]gw.Header = undefined;
    try testing.expect(gw.parseHead("POST /anthropic/v1/messages HTTP/1.1\r\nHost: x\r\n", &st) == .incomplete);
    try testing.expect(gw.parseHead("GET http://x/ HTTP/1.1\r\n\r\n", &st) == .bad);
    try testing.expect(gw.parseHead("get / HTTP/1.1\r\n\r\n", &st) == .bad);
    try testing.expect(gw.parseHead("GET / HTTP/2\r\n\r\n", &st) == .bad);
    try testing.expect(gw.parseHead("GET / HTTP/1.1\r\nbad\r\n\r\n", &st) == .bad);
    try testing.expect(gw.parseHead("GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n", &st) == .bad);
    const h = try headOf("POST /a HTTP/1.1\r\nHost: 127.0.0.1:3129\r\nX-Y:  z \r\n\r\nBODY", &st);
    try testing.expectEqualStrings("POST", h.method);
    try testing.expectEqual(@as(usize, 2), h.headers.len);
    try testing.expectEqualStrings("z", h.headers[1].value);
    try testing.expectEqual(@as(usize, 52), h.head_len);
}

test "presented: x-api-key or bearer, conflicts refused" {
    var st: [gw.max_headers]gw.Header = undefined;
    try testing.expectEqualStrings("k1", gw.presented((try headOf("GET / HTTP/1.1\r\nx-api-key: k1\r\n\r\n", &st)).headers).?);
    try testing.expectEqualStrings("k2", gw.presented((try headOf("GET / HTTP/1.1\r\nAuthorization: Bearer k2\r\n\r\n", &st)).headers).?);
    try testing.expectEqualStrings("k3", gw.presented((try headOf("GET / HTTP/1.1\r\nx-api-key: k3\r\nauthorization: bearer k3\r\n\r\n", &st)).headers).?);
    try testing.expect(gw.presented((try headOf("GET / HTTP/1.1\r\nx-api-key: a\r\nAuthorization: Bearer b\r\n\r\n", &st)).headers) == null);
    try testing.expect(gw.presented((try headOf("GET / HTTP/1.1\r\nx-api-key: a\r\nx-api-key: a\r\n\r\n", &st)).headers) == null);
    try testing.expect(gw.presented((try headOf("GET / HTTP/1.1\r\nAuthorization: Basic Zm9v\r\n\r\n", &st)).headers) == null);
    try testing.expect(gw.presented((try headOf("GET / HTTP/1.1\r\n\r\n", &st)).headers) == null);
}

test "routeOf" {
    try testing.expect(gw.routeOf("/anthropic/v1/messages").?.provider == .anthropic);
    try testing.expectEqualStrings("/v1/messages?beta=true", gw.routeOf("/anthropic/v1/messages?beta=true").?.rest);
    try testing.expectEqualStrings("/responses", gw.routeOf("/openai/v1/responses").?.rest);
    try testing.expect(gw.routeOf("/anthropicx/v1") == null);
    try testing.expect(gw.routeOf("/openai/v2/responses") == null);
    try testing.expect(gw.routeOf("/") == null);
}

test "rewriteRequest: real key in, placeholder and hop headers out" {
    var st: [gw.max_headers]gw.Header = undefined;
    const h = try headOf("POST /anthropic/v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:3129\r\nx-api-key: sk-pelican-gw-PLACE\r\n" ++
        "Connection: keep-alive\r\nAccept-Encoding: gzip, br\r\nContent-Type: application/json\r\nanthropic-version: 2023-06-01\r\nContent-Length: 12\r\n\r\n", &st);
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const route: gw.Route = .{ .upstream = try gw.parseUpstream("https://api.anthropic.com", false), .key = "sk-ant-REAL", .style = .x_api_key };
    const rw = try gw.rewriteRequest(&w, h, gw.routeOf(h.target).?.rest, route);
    try testing.expect(rw.framing.length == 12);
    const out = w.buffered();
    try testing.expect(std.mem.startsWith(u8, out, "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\n"));
    try testing.expect(std.mem.indexOf(u8, out, "x-api-key: sk-ant-REAL\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, out, "PLACE") == null);
    try testing.expect(std.mem.indexOf(u8, out, "keep-alive") == null);
    try testing.expect(std.mem.indexOf(u8, out, "gzip") == null);
    try testing.expect(std.mem.indexOf(u8, out, "anthropic-version: 2023-06-01\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, out, "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"));

    const h2 = try headOf("POST /openai/v1/responses HTTP/1.1\r\nAuthorization: Bearer sk-pelican-gw-PLACE\r\nTransfer-Encoding: chunked\r\n\r\n", &st);
    w = .fixed(&buf);
    const r2: gw.Route = .{ .upstream = try gw.parseUpstream("http://127.0.0.1:8080/v1", true), .key = "sk-REAL", .style = .bearer };
    const rw2 = try gw.rewriteRequest(&w, h2, gw.routeOf(h2.target).?.rest, r2);
    try testing.expect(rw2.framing == .chunked);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n"));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "Authorization: Bearer sk-REAL\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "PLACE") == null);

    const h3 = try headOf("POST /openai/v1/x HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", &st);
    w = .fixed(&buf);
    try testing.expectError(error.BadFraming, gw.rewriteRequest(&w, h3, "/x", r2));
    const h4 = try headOf("POST /openai/v1/x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", &st);
    w = .fixed(&buf);
    try testing.expectError(error.Unsupported, gw.rewriteRequest(&w, h4, "/x", r2));
    for ([_][]const u8{ "Content-Length: +1\r\n", "Content-Length: 1,1\r\n", "Content-Length: 1\r\nContent-Length: 1\r\n", "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n" }) |fr| {
        var hb: [256]u8 = undefined;
        const h5 = try headOf(try std.fmt.bufPrint(&hb, "POST /openai/v1/responses HTTP/1.1\r\n{s}\r\n", .{fr}), &st);
        w = .fixed(&buf);
        try testing.expectError(error.BadFraming, gw.rewriteRequest(&w, h5, "/responses", r2));
    }
    // Headers nominated by Connection are hop-by-hop too.
    const h6 = try headOf("POST /openai/v1/responses HTTP/1.1\r\nConnection: close, X-Secret-Hop\r\nX-Secret-Hop: 1\r\nX-Keep: 2\r\nContent-Length: 0\r\n\r\n", &st);
    w = .fixed(&buf);
    _ = try gw.rewriteRequest(&w, h6, "/responses", r2);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "X-Secret-Hop") == null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "X-Keep: 2\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "Content-Length: 0\r\n") != null);
}

test "parseResponse + rewriteResponse" {
    var st: [gw.max_headers]gw.Header = undefined;
    const text = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
    const rh = gw.parseResponse(text, &st, false).?;
    try testing.expect(rh.status == 200 and rh.framing == .chunked);
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try gw.rewriteResponse(&w, text, rh, st[0..3], "sk-REAL");
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", w.buffered());
    // Allowlisted headers only, values scrubbed; a Content-Length body is re-chunked.
    const t2 = "HTTP/1.1 429 Too Many\r\nContent-Length: 3\r\nSet-Cookie: s=1\r\nrequest-id: req_1\r\nX-Debug: sk-REAL\r\n" ++
        "anthropic-ratelimit-tokens-remaining: 5\r\nretry-after: 2\r\nx-request-id: oops sk-REAL!\r\nServer: x\r\n\r\n";
    const rh2 = gw.parseResponse(t2, &st, false).?;
    w = .fixed(&buf);
    try gw.rewriteResponse(&w, t2, rh2, st[0..8], "sk-REAL");
    try testing.expectEqualStrings("HTTP/1.1 429 Too Many\r\nrequest-id: req_1\r\nanthropic-ratelimit-tokens-remaining: 5\r\nretry-after: 2\r\n" ++
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n", w.buffered());
    // Ambiguous framing is refused.
    try testing.expect(gw.parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &st, false) == null);
    try testing.expect(gw.parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", &st, false) == null);
    for ([_][]const u8{ "+5", "5,5", "0x5", "-1", "" }) |v| {
        var tb: [128]u8 = undefined;
        const t3 = try std.fmt.bufPrint(&tb, "HTTP/1.1 200 OK\r\nContent-Length: {s}\r\n\r\n", .{v});
        try testing.expect(gw.parseResponse(t3, &st, false) == null);
    }
    try testing.expect(gw.parseResponse("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", &st, false) == null);
    try testing.expect(gw.parseResponse("HTTP/1.1 204 No Content\r\n\r\n", &st, false).?.framing == .none);
    try testing.expect(gw.parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", &st, true).?.framing == .none);
    try testing.expect(gw.parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", &st, false).?.framing.length == 5);
    try testing.expect(gw.parseResponse("HTTP/1.1 200 OK\r\n\r\n", &st, false).?.framing == .until_eof);
    try testing.expect(gw.parseResponse("garbage\r\n\r\n", &st, false) == null);
}

const Collect = struct {
    out: *std.ArrayList(u8),
    pub fn payload(self: Collect, b: []const u8) void {
        self.out.appendSlice(testing.allocator, b) catch unreachable;
    }
};

test "Dechunk: every split, trailers, errors" {
    const body = "5\r\nhello\r\n7;ext=1\r\n, world\r\n0\r\nX-Trailer: 1\r\n\r\nNEXT";
    const end = body.len - 4;
    var step: usize = 1;
    while (step <= body.len) : (step += 1) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var d: gw.Dechunk = .{};
        var i: usize = 0;
        while (i < body.len and !d.done()) {
            const j = @min(body.len, i + step);
            i += try d.feed(body[i..j], Collect{ .out = &out });
        }
        try testing.expect(d.done());
        try testing.expectEqual(end, i);
        try testing.expectEqualStrings("hello, world", out.items);
    }
    var d2: gw.Dechunk = .{};
    var out2: std.ArrayList(u8) = .empty;
    defer out2.deinit(testing.allocator);
    try testing.expectError(error.BadChunk, d2.feed("zz\r\n", Collect{ .out = &out2 }));
    var d3: gw.Dechunk = .{};
    try testing.expectError(error.BadChunk, d3.feed("2\r\nabX", Collect{ .out = &out2 }));
    var d4: gw.Dechunk = .{};
    try testing.expectError(error.BadChunk, d4.feed("1111111111111111\r\n", Collect{ .out = &out2 }));
    // CRLF only.
    var d5: gw.Dechunk = .{};
    try testing.expectError(error.BadChunk, d5.feed("2\nab\r\n", Collect{ .out = &out2 }));
    var d6: gw.Dechunk = .{};
    try testing.expectError(error.BadChunk, d6.feed("2\r\nab\n", Collect{ .out = &out2 }));
    var d7: gw.Dechunk = .{};
    try testing.expectError(error.BadChunk, d7.feed("0\r\nX: 1\n\r\n", Collect{ .out = &out2 }));
    var d8: gw.Dechunk = .{};
    try testing.expectError(error.BadChunk, d8.feed("2 \r\nab\r\n", Collect{ .out = &out2 }));
}

const Emit = struct {
    out: *std.ArrayList(u8),
    pub fn emit(self: Emit, b: []const u8) bool {
        self.out.appendSlice(testing.allocator, b) catch return false;
        return true;
    }
};

test "Scrub: the real key is replaced at every split, nothing else changes" {
    const key = "sk-ant-api03-SECRET";
    const text = "a sk-ant-api03-SECRET b sk-ant-api03-SECRsk-ant-api03-SECRET sk-ant-api03-SECRE";
    const want = "a [REDACTED] b sk-ant-api03-SECR[REDACTED] sk-ant-api03-SECRE";
    var step: usize = 1;
    while (step <= text.len) : (step += 1) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var carry: [64]u8 = undefined;
        var scratch: [256]u8 = undefined;
        var s: gw.Scrub = .{ .secret = key, .carry = &carry };
        var i: usize = 0;
        while (i < text.len) : (i += step) {
            try testing.expect(s.feed(&scratch, text[i..@min(text.len, i + step)], Emit{ .out = &out }));
        }
        try testing.expect(s.finish(Emit{ .out = &out }));
        try testing.expectEqualStrings(want, out.items);
    }
}

test "canonicalPath, allowedCall, validExtraPath, parseLength" {
    for ([_][]const u8{ "/v1/messages", "/v1/models/claude-x", "/responses", "/v1/a%20b" }) |p| try testing.expect(gw.canonicalPath(p));
    for ([_][]const u8{ "", "/", "v1/messages", "/v1//messages", "/v1/messages/", "/v1/./messages", "/v1/../v1/messages", "/v1/x/..", "/v1%2fmessages", "/v1%2Fmessages", "/v1/%2e%2e/files", "/v1\\messages", "/v1/%5cx", "/v1/%00", "/v1/x%2" }) |p|
        try testing.expect(!gw.canonicalPath(p));
    const none: []const []const u8 = &.{};
    try testing.expect(gw.allowedCall(.anthropic, "POST", "/v1/messages", none));
    try testing.expect(gw.allowedCall(.anthropic, "POST", "/v1/messages/count_tokens", none));
    try testing.expect(gw.allowedCall(.anthropic, "GET", "/v1/models", none));
    try testing.expect(gw.allowedCall(.anthropic, "GET", "/v1/models/claude-opus-4", none));
    try testing.expect(!gw.allowedCall(.anthropic, "GET", "/v1/models/a/b", none));
    try testing.expect(!gw.allowedCall(.anthropic, "GET", "/v1/messages", none));
    try testing.expect(!gw.allowedCall(.anthropic, "POST", "/v1/files", none));
    try testing.expect(!gw.allowedCall(.anthropic, "DELETE", "/v1/models/x", none));
    try testing.expect(!gw.allowedCall(.anthropic, "POST", "/v1/messages/batches", none));
    try testing.expect(gw.allowedCall(.openai, "POST", "/responses", none));
    try testing.expect(gw.allowedCall(.openai, "POST", "/responses/compact", none));
    try testing.expect(gw.allowedCall(.openai, "GET", "/models", none));
    try testing.expect(!gw.allowedCall(.openai, "POST", "/v1/messages", none));
    try testing.expect(!gw.allowedCall(.openai, "GET", "/responses/resp_1", none));
    try testing.expect(!gw.allowedCall(.openai, "POST", "/files", none));
    const extra: []const []const u8 = &.{ "POST /anthropic/v1/messages/batches", "GET /openai/v1/responses/x" };
    try testing.expect(gw.allowedCall(.anthropic, "POST", "/v1/messages/batches", extra));
    try testing.expect(!gw.allowedCall(.openai, "POST", "/v1/messages/batches", extra));
    try testing.expect(gw.allowedCall(.openai, "GET", "/responses/x", extra));
    try testing.expect(!gw.allowedCall(.openai, "POST", "/responses/x", extra));
    try testing.expect(gw.validExtraPath("POST /anthropic/v1/messages/batches"));
    try testing.expect(!gw.validExtraPath("GET /openai/v1/files"));
    for ([_][]const u8{ "post /anthropic/v1/x", "POST /v1/x", "POST /anthropic/v1/../x", "POST /anthropic/v1/x?y=1", "POST", " /anthropic/v1/x", "POST /anthropic" }) |x|
        try testing.expect(!gw.validExtraPath(x));
    try testing.expectEqual(@as(?u64, 12), gw.parseLength("12"));
    try testing.expectEqual(@as(?u64, 0), gw.parseLength("0"));
    for ([_][]const u8{ "", "+1", "-1", "1 2", "1,1", "0x1", "99999999999999999999" }) |v| try testing.expect(gw.parseLength(v) == null);
}

test "UsageScan: anthropic SSE, openai responses, chat, forged text, every split" {
    const anth =
        \\event: message_start
        \\data: {"type":"message_start","message":{"usage":{"input_tokens":100,"cache_read_input_tokens":7,"output_tokens":1}}}
        \\
        \\event: content_block_delta
        \\data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"say \"input_tokens\":999 and \"output_tokens\": 5"}}
        \\
        \\event: message_delta
        \\data: {"type":"message_delta","usage":{"output_tokens":50}}
        \\
    ;
    const oai =
        \\data: {"type":"response.created","response":{"usage":null}}
        \\
        \\data: {"type":"response.completed","response":{"usage":{"input_tokens": 120,"input_tokens_details":{"cached_tokens":3},"output_tokens":45,"output_tokens_details":{"reasoning_tokens":2},"total_tokens":165}}}
        \\
    ;
    const chat = "{\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":22}}";
    const cases = [_]struct { t: []const u8, in: u64, out: u64 }{ .{ .t = anth, .in = 100, .out = 50 }, .{ .t = oai, .in = 120, .out = 45 }, .{ .t = chat, .in = 11, .out = 22 } };
    for (cases) |cs| {
        var step: usize = 1;
        while (step <= cs.t.len) : (step += 1) {
            var s: gw.UsageScan = .{};
            var i: usize = 0;
            while (i < cs.t.len) : (i += step) s.payload(cs.t[i..@min(cs.t.len, i + step)]);
            try testing.expectEqual(cs.in, s.input);
            try testing.expectEqual(cs.out, s.output);
        }
    }
    var junk: gw.UsageScan = .{};
    var prng = std.Random.DefaultPrng.init(42);
    var buf: [4096]u8 = undefined;
    prng.random().bytes(&buf);
    junk.payload(&buf); // no crash on random bytes
}

// ---- in-process: gateway on host loopback, mock upstream thread ---------------

const Mock = struct {
    lfd: fd_t,
    port: u16,
    /// What the last request carried.
    seen: [4096]u8 = undefined,
    /// Read the request until this appears (else head + 2 body bytes).
    until: []const u8 = "",
    seen_len: usize = 0,
    requests: std.atomic.Value(u32) = .init(0),
    /// The mock waits for this before its second SSE chunk (streaming proof).
    go_on: std.atomic.Value(bool) = .init(false),
    /// go_on's value at each new connection.
    auto_go: std.atomic.Value(bool) = .init(false),
    quit: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn run(m: *Mock) void {
        while (!m.quit.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{ .fd = m.lfd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&pfd, 1, 50) != 1) continue;
            const rc = linux.accept4(m.lfd, null, null, linux.SOCK.CLOEXEC);
            m.go_on.store(m.auto_go.load(.acquire), .release);
            if (linux.errno(rc) != .SUCCESS) continue;
            const fd: fd_t = @intCast(rc);
            defer proxy.closeFd(fd);
            var n: usize = 0;
            // Head + body (Content-Length 2: "{}").
            while (n < m.seen.len) {
                const r = linux.read(fd, m.seen[n..].ptr, m.seen.len - n);
                if (linux.errno(r) != .SUCCESS or r == 0) break;
                n += r;
                if (m.until.len > 0) {
                    if (std.mem.indexOf(u8, m.seen[0..n], m.until) != null) break;
                } else if (std.mem.indexOf(u8, m.seen[0..n], "\r\n\r\n")) |e| if (n >= e + 4 + 2) break;
            }
            m.seen_len = n;
            _ = m.requests.fetchAdd(1, .acq_rel);
            const h = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\nSet-Cookie: track=1\r\nrequest-id: req_mock\r\nTransfer-Encoding: chunked\r\n\r\n";
            // The real key echoed back, split across the two chunks.
            const e1 = "event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n: echo sk-ant-REAL-";
            const e2 = "test-key\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":50}}\n\n";
            var b: [1024]u8 = undefined;
            const first = std.fmt.bufPrint(&b, "{s}{x}\r\n{s}\r\n", .{ h, e1.len, e1 }) catch unreachable;
            _ = linux.write(fd, first.ptr, first.len);
            var waited: u32 = 0;
            while (!m.go_on.load(.acquire) and waited < 5000) : (waited += 5) {
                const ts: linux.timespec = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
                _ = linux.nanosleep(&ts, null);
            }
            const second = std.fmt.bufPrint(&b, "{x}\r\n{s}\r\n0\r\n\r\n", .{ e2.len, e2 }) catch unreachable;
            _ = linux.write(fd, second.ptr, second.len);
        }
    }
};

fn connectLoop(port: u16) !fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Socket;
    const fd: fd_t = @intCast(rc);
    var sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) {
        proxy.closeFd(fd);
        return error.Connect;
    }
    return fd;
}

fn readUntil(fd: fd_t, buf: []u8, have: usize, needle: []const u8, timeout_ms: i32) usize {
    var n = have;
    while (n < buf.len and std.mem.indexOf(u8, buf[0..n], needle) == null) {
        var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&pfd, 1, timeout_ms) != 1) break;
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    return n;
}

fn request(port: u16, key: []const u8, buf: []u8) ![]const u8 {
    const fd = try connectLoop(port);
    defer proxy.closeFd(fd);
    var rb: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&rb, "POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: {s}\r\nContent-Length: 2\r\n\r\n{{}}", .{key});
    _ = linux.write(fd, req.ptr, req.len);
    const n = readUntil(fd, buf, 0, "\r\n0\r\n\r\n", 3000);
    return buf[0..n];
}

test "gateway in-process: swaps the key, streams SSE, meters, refuses wrong/revoked tokens and over budget" {
    const ml = try gw.listenHostLoopback();
    var mock: Mock = .{ .lfd = ml.fd, .port = ml.port };
    defer proxy.closeFd(ml.fd);
    // The mock's listener is non-blocking; accept4 after poll.
    mock.thread = try std.Thread.spawn(.{}, Mock.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        mock.go_on.store(true, .release);
        mock.thread.?.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .anthropic = .{ .upstream = try gw.parseUpstream(url, true), .key = "sk-ant-REAL-test-key", .style = .x_api_key },
        .max_tokens_per_day = 1000,
        .day_base = 700,
        .default_reserve = 100,
    });
    defer g.stop();

    // 1. Streaming: the first SSE event arrives before the mock sends the rest.
    {
        const fd = try connectLoop(gl.port);
        defer proxy.closeFd(fd);
        var rb: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(&rb, "POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:3129\r\nx-api-key: {s}\r\nAccept-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{{}}", .{&token});
        _ = linux.write(fd, req.ptr, req.len);
        var buf: [4096]u8 = undefined;
        var n = readUntil(fd, &buf, 0, "message_start", 3000);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_start") != null);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_delta") == null);
        try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "Connection: close\r\n") != null);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "keep-alive") == null);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "Set-Cookie") == null);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "request-id: req_mock\r\n") != null);
        mock.go_on.store(true, .release);
        n = readUntil(fd, &buf, n, "\r\n0\r\n\r\n", 3000);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_delta") != null);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "sk-ant-REAL") == null);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "[REDACTED]") != null);
        mock.auto_go.store(true, .release);
        const seen = mock.seen[0..mock.seen_len];
        try testing.expect(std.mem.indexOf(u8, seen, "x-api-key: sk-ant-REAL-test-key\r\n") != null);
        try testing.expect(std.mem.indexOf(u8, seen, gw.token_prefix) == null);
        try testing.expect(std.mem.indexOf(u8, seen, "Accept-Encoding: identity\r\n") != null);
        try testing.expect(std.mem.endsWith(u8, seen, "\r\n\r\n{}"));
    }
    // Usage counted once the response ended.
    var waited: u32 = 0;
    while (g.usage.requests.load(.acquire) < 1 or g.tokensUsed() < 150) : (waited += 10) {
        if (waited > 3000) return error.TestTimeout;
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try testing.expectEqual(@as(u64, 100), g.usage.input_tokens.load(.acquire));
    try testing.expectEqual(@as(u64, 50), g.usage.output_tokens.load(.acquire));

    var buf: [4096]u8 = undefined;
    // 2. Another instance's token / a wrong one: 401, nothing forwarded.
    const before = mock.requests.load(.acquire);
    const other = try gw.mint();
    var r = try request(gl.port, &other, &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 401 "));
    try testing.expect(std.mem.indexOf(u8, r, "sk-ant-REAL") == null);
    r = try request(gl.port, "sk-ant-REAL-test-key", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 401 "));
    try testing.expectEqual(before, mock.requests.load(.acquire));
    // 3. Second request: 700 + 150 < 1000 -> served; then 1000 reached -> 429.
    r = try request(gl.port, &token, &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    waited = 0;
    while (g.tokensUsed() < 300) : (waited += 10) {
        if (waited > 3000) return error.TestTimeout;
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    r = try request(gl.port, &token, &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 429 "));
    try testing.expect(std.mem.indexOf(u8, r, "max_tokens_per_day") != null);
    try testing.expect(std.mem.indexOf(u8, r, "x-should-retry: false") != null);
    // 4. Paths off the allowlist or non-canonical: 403, nothing forwarded.
    {
        const before2 = mock.requests.load(.acquire);
        for ([_][]const u8{ "POST /anthropic/v1/files", "GET /anthropic/v1/messages", "POST /anthropic/v1/x/../messages", "POST /anthropic/v1%2fmessages", "POST /anthropic//v1/messages", "DELETE /anthropic/v1/models/x" }) |rl| {
            const fd = try connectLoop(gl.port);
            defer proxy.closeFd(fd);
            var rb: [512]u8 = undefined;
            const req = try std.fmt.bufPrint(&rb, "{s} HTTP/1.1\r\nx-api-key: {s}\r\nContent-Length: 2\r\n\r\n{{}}", .{ rl, &token });
            _ = linux.write(fd, req.ptr, req.len);
            const n = readUntil(fd, &buf, 0, "}}", 3000);
            try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 403 "));
            try testing.expect(std.mem.indexOf(u8, buf[0..n], "permission_error") != null);
        }
        try testing.expectEqual(before2, mock.requests.load(.acquire));
    }
    // 5. Unknown prefix, then revoked: the listener is gone at once.
    {
        const fd = try connectLoop(gl.port);
        defer proxy.closeFd(fd);
        const req = "GET /etc/passwd HTTP/1.1\r\n\r\n";
        _ = linux.write(fd, req.ptr, req.len);
        const n = readUntil(fd, &buf, 0, "}}", 3000);
        try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 404 "));
    }
    g.revoke();
    if (request(gl.port, &token, &buf)) |rr| {
        try testing.expect(rr.len == 0 or std.mem.startsWith(u8, rr, "HTTP/1.1 401 "));
    } else |_| {}
}

test "gateway: the budget is reserved per request (max_tokens), settled on usage, charged on a cut-off" {
    const ml = try gw.listenHostLoopback();
    var mock: Mock = .{ .lfd = ml.fd, .port = ml.port };
    defer proxy.closeFd(ml.fd);
    mock.auto_go.store(true, .release);
    mock.thread = try std.Thread.spawn(.{}, Mock.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        mock.go_on.store(true, .release);
        mock.thread.?.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .anthropic = .{ .upstream = try gw.parseUpstream(url, true), .key = "sk-ant-REAL-test-key", .style = .x_api_key },
        .max_tokens_per_day = 1000,
        .default_reserve = 10,
    });
    defer g.stop();
    var buf: [4096]u8 = undefined;
    const send = struct {
        fn f(port: u16, tok: []const u8, body: []const u8, out: []u8) ![]const u8 {
            const fd = try connectLoop(port);
            defer proxy.closeFd(fd);
            var rb: [512]u8 = undefined;
            const req = try std.fmt.bufPrint(&rb, "POST /anthropic/v1/messages HTTP/1.1\r\nx-api-key: {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ tok, body.len, body });
            _ = linux.write(fd, req.ptr, req.len);
            return out[0..readUntil(fd, out, 0, "\r\n0\r\n\r\n", 3000)];
        }
    }.f;
    const wait = struct {
        fn f(gg: *gw.Gateway, min_used: u64) !void {
            var w: u32 = 0;
            while (gg.dayUsed() < min_used or gg.reserved != 0) : (w += 10) {
                if (w > 3000) return error.TestTimeout;
                const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
                _ = linux.nanosleep(&ts, null);
            }
        }
    }.f;
    // max_tokens over the whole budget (jf2-chaos2): the reservation is
    // capped at what is left, served, settled at the measured 150.
    var r = try send(gl.port, &token, "{\"max_tokens\": 5000}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try wait(g, 150);
    // ... and the forwarded max_tokens is what is left for output (1000 -
    // 20/4 input), in place, same Content-Length.
    try testing.expect(std.mem.endsWith(u8, mock.seen[0..mock.seen_len], "Content-Length: 20\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{\"max_tokens\": 995 }"));
    try testing.expectEqual(@as(u64, 150), g.dayUsed());
    // Within budget: served, settled at the measured 150, not the 900 reserved.
    r = try send(gl.port, &token, "{\"max_tokens\": 900}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try wait(g, 300);
    try testing.expectEqual(@as(u64, 300), g.dayUsed());
    // Client gone mid-response: charged its reported usage / what was
    // streamed, never the 700 worst case.
    mock.auto_go.store(false, .release);
    {
        const fd = try connectLoop(gl.port);
        const body = "{\"max_tokens\": 700}";
        var rb: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(&rb, "POST /anthropic/v1/messages HTTP/1.1\r\nx-api-key: {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ &token, body.len, body });
        _ = linux.write(fd, req.ptr, req.len);
        _ = readUntil(fd, &buf, 0, "\r\n\r\n", 3000);
        proxy.closeFd(fd);
    }
    mock.go_on.store(true, .release);
    try wait(g, 301);
    const cut = g.dayUsed() - 300;
    try testing.expect(cut > 0 and cut < 700);
    mock.auto_go.store(true, .release);
    // Served while at least the floor is left, then refused (429) with
    // nothing more sent upstream.
    var refused = false;
    var i: u32 = 0;
    while (i < 12 and !refused) : (i += 1) {
        r = try send(gl.port, &token, "{\"max_tokens\": 200}", &buf);
        refused = std.mem.startsWith(u8, r, "HTTP/1.1 429 ");
        if (!refused) try wait(g, 0);
    }
    try testing.expect(refused);
    try testing.expect(1000 -| g.dayUsed() < 100); // less than the floor (a tenth) left
    const sent = mock.requests.load(.acquire);
    r = try send(gl.port, &token, "{\"max_tokens\": 1}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 429 "));
    try testing.expectEqual(sent, mock.requests.load(.acquire));
}

/// The upstream request `seen` by the mock: its head and its body (decoded
/// when chunked).
const Seen = struct {
    b: [4096]u8 = undefined,
    n: usize = 0,
    head: []const u8 = "",
    pub fn payload(k: *@This(), x: []const u8) void {
        @memcpy(k.b[k.n..][0..x.len], x);
        k.n += x.len;
    }
    fn of(k: *@This(), seen_: []const u8) ![]const u8 {
        k.n = 0;
        const e = std.mem.indexOf(u8, seen_, "\r\n\r\n") orelse return error.NoHead;
        k.head = seen_[0 .. e + 4];
        const rest = seen_[e + 4 ..];
        if (std.mem.indexOf(u8, k.head, "Transfer-Encoding: chunked\r\n") != null) {
            var d: gw.Dechunk = .{};
            _ = try d.feed(rest, k);
            try testing.expect(d.done());
            return k.b[0..k.n];
        }
        return rest;
    }
    /// The body went with exactly this Content-Length and no Transfer-Encoding.
    fn expectLength(k: *const @This(), body: []const u8) !void {
        var lb: [64]u8 = undefined;
        try testing.expect(std.mem.indexOf(u8, k.head, try std.fmt.bufPrint(&lb, "\r\nContent-Length: {d}\r\n", .{body.len})) != null);
        try testing.expect(std.mem.indexOf(u8, k.head, "Transfer-Encoding") == null);
    }
};

fn waitSettled(gg: *gw.Gateway, min_used: u64) !void {
    var w: u32 = 0;
    while (gg.dayUsed() < min_used or gg.reserved != 0) : (w += 10) {
        if (w > 3000) return error.TestTimeout;
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
}

/// POST `body` to `path` with `framing` headers ("" = Content-Length).
fn sendTo(port: u16, path: []const u8, auth: []const u8, framing: []const u8, body: []const u8, out: []u8) ![]const u8 {
    const fd = try connectLoop(port);
    defer proxy.closeFd(fd);
    var rb: [1024]u8 = undefined;
    var lb: [64]u8 = undefined;
    const fr = if (framing.len > 0) framing else try std.fmt.bufPrint(&lb, "Content-Length: {d}\r\n", .{body.len});
    const req = try std.fmt.bufPrint(&rb, "POST {s} HTTP/1.1\r\n{s}\r\n{s}\r\n{s}", .{ path, auth, fr, body });
    _ = linux.write(fd, req.ptr, req.len);
    return out[0..readUntil(fd, out, 0, "\r\n0\r\n\r\n", 3000)];
}

test "gateway: under a budget an OpenAI body's max_output_tokens is capped, or inserted when absent (sent with its Content-Length, never chunked)" {
    const ml = try gw.listenHostLoopback();
    // Every body here ends at its only '}'.
    var mock: Mock = .{ .lfd = ml.fd, .port = ml.port, .until = "}" };
    defer proxy.closeFd(ml.fd);
    mock.auto_go.store(true, .release);
    mock.thread = try std.Thread.spawn(.{}, Mock.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        mock.go_on.store(true, .release);
        mock.thread.?.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .openai = .{ .upstream = try gw.parseUpstream(url, true), .key = "sk-oai-REAL-test-key", .style = .bearer },
        .max_tokens_per_day = 1000,
        .max_request_body = 64,
    });
    defer g.stop();
    var buf: [4096]u8 = undefined;
    var ab: [128]u8 = undefined;
    const auth = try std.fmt.bufPrint(&ab, "Authorization: Bearer {s}", .{&token});
    const path = "/openai/v1/responses";
    var seen: Seen = .{};
    // Present and over what is left: rewritten in place (1000 - 40/4 = 990),
    // same Content-Length.
    var r = try sendTo(gl.port, path, auth, "", "{\"model\":\"m\",\"max_output_tokens\":128000}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try waitSettled(g, 1);
    var body = try seen.of(mock.seen[0..mock.seen_len]);
    try testing.expectEqualStrings("{\"model\":\"m\",\"max_output_tokens\":990   }", body);
    try seen.expectLength(body);
    var used = g.dayUsed();
    // Absent: inserted as the last member, what is left minus 13/4 input;
    // the body grew and went with its new Content-Length (jf2-cl).
    r = try sendTo(gl.port, path, auth, "", "{\"model\":\"m\"}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try waitSettled(g, used + 1);
    var want_buf: [64]u8 = undefined;
    var want = try std.fmt.bufPrint(&want_buf, "{{\"model\":\"m\",\"max_output_tokens\":{d}}}", .{1000 - used - 3});
    body = try seen.of(mock.seen[0..mock.seen_len]);
    try testing.expectEqualStrings(want, body);
    try seen.expectLength(body);
    // A chunked client body is buffered whole (the reservation sees all
    // of it, dx-secrets r1) and sent with its Content-Length (field inserted).
    used = g.dayUsed();
    mock.until = "}";
    r = try sendTo(gl.port, path, auth, "Transfer-Encoding: chunked\r\n", "d\r\n{\"model\":\"m\"}\r\n0\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try waitSettled(g, used + 1);
    body = try seen.of(mock.seen[0..mock.seen_len]);
    want = try std.fmt.bufPrint(&want_buf, "{{\"model\":\"m\",\"max_output_tokens\":{d}}}", .{1000 - used - 3});
    try testing.expectEqualStrings(want, body);
    try seen.expectLength(body);
    // Over [agents.gateway] max_request_body: 413, nothing sent upstream.
    const sent = mock.requests.load(.acquire);
    r = try sendTo(gl.port, path, auth, "", "{\"model\":\"m\",\"input\":\"" ++ "x" ** 64 ++ "\"}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 413 "));
    try testing.expect(std.mem.indexOf(u8, r, "max_request_body") != null);
    try testing.expectEqual(sent, mock.requests.load(.acquire));
    try testing.expectEqual(@as(u64, 0), g.reserved);
    // The daemon-wide buffered-body cap is used up (by other gateways):
    // 503 with Retry-After, nothing reserved or sent; served once freed.
    var others: gw.BufferedBytes = .{ .counter = &gw.global_buffered, .cap = std.math.maxInt(u64) };
    try testing.expect(others.take(gw.default_max_buffered_total));
    r = try sendTo(gl.port, path, auth, "", "{\"model\":\"m\"}", &buf);
    others.give();
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 503 "));
    try testing.expect(std.mem.indexOf(u8, r, "\r\nRetry-After: 1\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, r, "gateway busy") != null);
    try testing.expectEqual(sent, mock.requests.load(.acquire));
    try testing.expectEqual(@as(u64, 0), g.reserved);
    mock.until = "}";
    r = try sendTo(gl.port, path, auth, "", "{\"model\":\"m\"}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try waitSettled(g, 1);
    try waitBuffered0();
    // The buffer and its claim are released once the body is upstream,
    // while the response is still streaming (codex r183).
    mock.auto_go.store(false, .release);
    {
        const fd = try connectLoop(gl.port);
        defer proxy.closeFd(fd);
        var rb: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(&rb, "POST {s} HTTP/1.1\r\n{s}\r\nContent-Length: 13\r\n\r\n{{\"model\":\"m\"}}", .{ path, auth });
        _ = linux.write(fd, req.ptr, req.len);
        const n = readUntil(fd, &buf, 0, "message_start", 3000);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_start") != null);
        try waitBuffered0(); // the mock holds the rest of the response
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_delta") == null);
        mock.go_on.store(true, .release);
        _ = readUntil(fd, &buf, n, "\r\n0\r\n\r\n", 3000);
    }
    mock.auto_go.store(true, .release);
    try waitSettled(g, 1);
}

fn waitBuffered0() !void {
    var w: u32 = 0;
    while (gw.global_buffered.load(.acquire) != 0) : (w += 10) {
        if (w > 3000) return error.TestTimeout;
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
}

test "gateway: a buffered body that trickles in past its total deadline gets 408 and frees its claim" {
    const ml = try gw.listenHostLoopback();
    var mock: Mock = .{ .lfd = ml.fd, .port = ml.port, .until = "}" };
    defer proxy.closeFd(ml.fd);
    mock.auto_go.store(true, .release);
    mock.thread = try std.Thread.spawn(.{}, Mock.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        mock.go_on.store(true, .release);
        mock.thread.?.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .openai = .{ .upstream = try gw.parseUpstream(url, true), .key = "sk-oai-REAL-test-key", .style = .bearer },
        .max_tokens_per_day = 1000,
        .body_read_floor_ms = 400,
    });
    defer g.stop();
    const fd = try connectLoop(gl.port);
    defer proxy.closeFd(fd);
    var rb: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&rb, "POST /openai/v1/responses HTTP/1.1\r\nAuthorization: Bearer {s}\r\nContent-Length: 100\r\n\r\n{{\"model\"", .{&token});
    _ = linux.write(fd, req.ptr, req.len);
    // One byte every 100 ms: never idle long enough for the idle timeout.
    const t0 = proxy.monoNs();
    var buf: [2048]u8 = undefined;
    var n: usize = 0;
    var i: u32 = 0;
    while (i < 30) : (i += 1) {
        n = readUntil(fd, &buf, n, "\r\n\r\n", 100);
        if (n > 0) break;
        _ = linux.write(fd, " ", 1);
    }
    n = readUntil(fd, &buf, n, "}}", 1000);
    try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 408 "));
    try testing.expect(proxy.monoNs() - t0 < 2500 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u32, 0), mock.requests.load(.acquire));
    try waitBuffered0();
    try testing.expectEqual(@as(u64, 0), g.reserved);
}

test "gateway: under a budget an Anthropic body's max_tokens is capped in place (buffered, Content-Length kept)" {
    const ml = try gw.listenHostLoopback();
    var mock: Mock = .{ .lfd = ml.fd, .port = ml.port, .until = "}" };
    defer proxy.closeFd(ml.fd);
    mock.auto_go.store(true, .release);
    mock.thread = try std.Thread.spawn(.{}, Mock.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        mock.go_on.store(true, .release);
        mock.thread.?.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .anthropic = .{ .upstream = try gw.parseUpstream(url, true), .key = "sk-ant-REAL-test-key", .style = .x_api_key },
        .max_tokens_per_day = 1000,
    });
    defer g.stop();
    var buf: [4096]u8 = undefined;
    var ab: [128]u8 = undefined;
    const auth = try std.fmt.bufPrint(&ab, "x-api-key: {s}", .{&token});
    var seen: Seen = .{};
    const r = try sendTo(gl.port, "/anthropic/v1/messages", auth, "", "{\"model\":\"m\",\"max_tokens\":64000}", &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
    try waitSettled(g, 1);
    const body = try seen.of(mock.seen[0..mock.seen_len]);
    try testing.expectEqualStrings("{\"model\":\"m\",\"max_tokens\":992  }", body);
    try seen.expectLength(body);
}


test "dx-secrets: chat max_tokens inserted in place (valid JSON, new length)" {
    const body = "{\"model\":\"some/model\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}";
    var buf: [body.len + gw.cap_slack]u8 = undefined;
    @memcpy(buf[0..body.len], body);
    const D = struct {
        pub fn decide(_: *const @This(), v: ?u64) gw.CapDecision {
            return if (v == null) .{ .cap = 99983 } else .keep;
        }
    };
    var cf: gw.CapField = .{ .field = "max_tokens", .insert = true };
    const n = gw.capInPlace(&cf, &buf, body.len, &D{}).?;
    try testing.expectEqualStrings("{\"model\":\"some/model\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"max_tokens\":99983}", buf[0..n]);
}

test "dx-secrets: routes, auth schemes, git calls, model field, multi-key scrub, request budget" {
    const t = testing;
    try t.expect(gw.targetOf("/p/openrouter/chat/completions").?.kind == .api);
    try t.expectEqualStrings("/chat/completions", gw.targetOf("/p/openrouter/chat/completions").?.rest);
    try t.expect(gw.targetOf("/p/anthropic/v1/messages").?.builtin.? == .anthropic);
    try t.expect(gw.targetOf("/anthropic/v1/messages").?.builtin.? == .anthropic);
    const g = gw.targetOf("/git/gh/github.com/o/r.git/info/refs?service=git-upload-pack").?;
    try t.expect(g.kind == .git);
    try t.expectEqualStrings("github.com", g.host);
    try t.expectEqualStrings("/o/r.git/info/refs?service=git-upload-pack", g.rest);
    try t.expect(gw.targetOf("/p/Bad/x") == null);
    try t.expect(gw.targetOf("/git/gh/") == null);
    try t.expect(gw.gitCall("GET", "/o/r.git/info/refs", "?service=git-upload-pack"));
    try t.expect(gw.gitCall("POST", "/o/r.git/git-upload-pack", ""));
    try t.expect(!gw.gitCall("GET", "/o/r.git/objects/ab/cd", ""));
    try t.expect(!gw.gitCall("GET", "/info/refs", "?service=git-upload-pack"));
    try t.expect(!gw.gitCall("GET", "/o/r.git/info/refs", "?service=x"));
    try t.expectEqualStrings("m1", gw.topString("model", "{\"messages\":[{\"model\":\"x\"}],\"model\":\"m1\"}").?);
    try t.expect(gw.topString("model", "{\"a\":{\"model\":\"x\"}}") == null);
    try t.expect(gw.topString("model", "{\"model\":\"a\\\"b\"}") == null);
    try t.expect(gw.queryHas("?a=1&key=2", "key") and !gw.queryHas("?keys=1", "key"));
    // Auth schemes in the rewritten head.
    var store: [gw.max_headers]gw.Header = undefined;
    const h = try headOf("POST /p/x/chat/completions?a=1 HTTP/1.1\r\nAuthorization: Bearer sk-pelican-gw-x\r\nx-goog-api-key: client\r\nContent-Length: 2\r\n\r\n", &store);
    var buf: [2048]u8 = undefined;
    const up = try gw.parseUpstream("https://h.example/v1", false);
    var w: std.Io.Writer = .fixed(&buf);
    _ = try gw.rewriteRequest(&w, h, "/chat/completions?a=1", .{ .upstream = up, .key = "K1", .style = .{ .header = "x-goog-api-key" }, .extra_headers = &.{.{ .name = "HTTP-Referer", .value = "https://p" }} });
    try t.expect(std.mem.indexOf(u8, w.buffered(), "x-goog-api-key: K1\r\n") != null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "client") == null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "HTTP-Referer: https://p\r\n") != null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "sk-pelican-gw-x") == null);
    w = .fixed(&buf);
    _ = try gw.rewriteRequest(&w, h, "/chat/completions?a=1", .{ .upstream = up, .key = "K/2", .style = .{ .query = "key" } });
    try t.expect(std.mem.startsWith(u8, w.buffered(), "POST /v1/chat/completions?a=1&key=K%2F2 HTTP/1.1\r\n"));
    w = .fixed(&buf);
    _ = try gw.rewriteRequest(&w, h, "/o/r.git/git-upload-pack", .{ .upstream = up, .key = "tok", .style = .{ .basic = "x-access-token" } });
    try t.expect(std.mem.indexOf(u8, w.buffered(), "Authorization: Basic eC1hY2Nlc3MtdG9rZW46dG9r\r\n") != null);
    w = .fixed(&buf);
    _ = try gw.rewriteRequest(&w, h, "/x", .{ .upstream = up, .key = "", .style = .none });
    try t.expect(std.mem.indexOf(u8, w.buffered(), "uthorization") == null);
    // Every held key is scrubbed, at any split.
    const E = struct {
        out: std.ArrayList(u8) = .empty,
        pub fn emit(e: *@This(), b: []const u8) bool {
            e.out.appendSlice(testing.allocator, b) catch return false;
            return true;
        }
    };
    const text = "a KEY-ONE b KEY-TWO-LONGER c";
    for (0..text.len + 1) |cut| {
        var carry: [64]u8 = undefined;
        var scratch: [256]u8 = undefined;
        var e: E = .{};
        defer e.out.deinit(testing.allocator);
        var s: gw.Scrub = .{ .secret = "KEY-ONE", .more = &.{ "KEY-TWO-LONGER", "KEY-ONE" }, .carry = &carry };
        try t.expect(s.feed(&scratch, text[0..cut], &e));
        try t.expect(s.feed(&scratch, text[cut..], &e));
        try t.expect(s.finish(&e));
        try t.expectEqualStrings("a [REDACTED] b [REDACTED] c", e.out.items);
    }
    // Requests per day: counted on every scope, the first exhausted refuses.
    var l = gw.Ledger.init(testing.allocator);
    defer l.deinit();
    const p = try l.entry("p:or", "provider or", 0, 0);
    const i = try l.entry("i:web-1:or", "instance web-1 on or", 0, 2);
    const scopes = [_]*gw.Ledger.Entry{ p, i };
    try t.expect(l.takeRequest(&scopes) == null);
    try t.expect(l.takeRequest(&scopes) == null);
    try t.expect(l.takeRequest(&scopes).? == i);
    try t.expectEqual(@as(u64, 2), p.total_requests);
    try t.expect((try l.entry("p:or", "provider or", 5, 0)) == p);
    try t.expectEqual(@as(u64, 5), p.max_tokens);
}

test "gateway: revoke cuts a streaming response at once" {
    const ml = try gw.listenHostLoopback();
    var mock: Mock = .{ .lfd = ml.fd, .port = ml.port };
    defer proxy.closeFd(ml.fd);
    mock.thread = try std.Thread.spawn(.{}, Mock.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        mock.go_on.store(true, .release);
        mock.thread.?.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .anthropic = .{ .upstream = try gw.parseUpstream(url, true), .key = "sk-ant-REAL-test-key", .style = .x_api_key },
    });
    defer g.stop();
    const fd = try connectLoop(gl.port);
    defer proxy.closeFd(fd);
    var rb: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&rb, "POST /anthropic/v1/messages HTTP/1.1\r\nx-api-key: {s}\r\nContent-Length: 2\r\n\r\n{{}}", .{&token});
    _ = linux.write(fd, req.ptr, req.len);
    var buf: [4096]u8 = undefined;
    var n = readUntil(fd, &buf, 0, "message_start", 3000);
    try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_start") != null);
    const t0 = proxy.monoNs();
    g.revoke();
    // The connection ends (EOF) well before the mock would send more.
    while (true) {
        var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&pfd, 1, 2000) != 1) return error.TestTimeout;
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    try testing.expect(proxy.monoNs() - t0 < std.time.ns_per_s);
    try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_delta") == null);
    // New connections: refused, or answered 401.
    if (request(gl.port, &token, &buf)) |rr| {
        try testing.expect(rr.len == 0 or std.mem.startsWith(u8, rr, "HTTP/1.1 401 "));
    } else |_| {}
}

test "gateway: plain http is refused when the name resolves off loopback; pre-auth cap" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "10.255.255.1 localhost\n" });
    var pb: [256]u8 = undefined;
    const hosts = try std.fmt.bufPrint(&pb, ".zig-cache/tmp/{s}/hosts", .{&tmp.sub_path});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .anthropic = .{ .upstream = try gw.parseUpstream("http://localhost:9", true), .key = "k", .style = .x_api_key },
        .dns_files = .{ .hosts = hosts, .resolv = "/nonexistent" },
        .preauth_max = 2,
        .header_timeout_ms = 5000,
    });
    defer g.stop();
    var buf: [4096]u8 = undefined;
    const r = try request(gl.port, &token, &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 502 "));
    try testing.expect(std.mem.indexOf(u8, r, "non-loopback") != null);
    // Two idle unauthenticated connections fill the pre-auth cap: a third is refused.
    const a = try connectLoop(gl.port);
    defer proxy.closeFd(a);
    const b = try connectLoop(gl.port);
    defer proxy.closeFd(b);
    const ts: linux.timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    const c = try connectLoop(gl.port);
    defer proxy.closeFd(c);
    const n = readUntil(c, &buf, 0, "}}", 2000);
    try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 503 "));
    try testing.expect(std.mem.indexOf(u8, buf[0..n], "token check") != null);
}

test "gateway: stop is bounded with a client mid-head" {
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{ .token = token, .header_timeout_ms = 60_000 });
    const fd = try connectLoop(gl.port);
    defer proxy.closeFd(fd);
    _ = linux.write(fd, "POST /anthropic", 15);
    const ts: linux.timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    const t0 = proxy.monoNs();
    g.stop();
    try testing.expect(proxy.monoNs() - t0 < 2 * std.time.ns_per_s);
}

test "gateway TLS: a real https upstream (system CA bundle, host verified); skipped offline" {
    gw.loadCa(testing.allocator, testing.io) catch return error.SkipZigTest;
    defer gw.deinitCa();
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const g = try gw.Gateway.startOn(testing.allocator, gl.fd, .{
        .token = token,
        .anthropic = .{ .upstream = try gw.parseUpstream("https://api.anthropic.com", false), .key = "sk-ant-not-a-real-key", .style = .x_api_key },
        .io = testing.io,
    });
    defer g.stop();
    var buf: [8192]u8 = undefined;
    const fd = try connectLoop(gl.port);
    defer proxy.closeFd(fd);
    var rb: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&rb, "POST /anthropic/v1/messages HTTP/1.1\r\nx-api-key: {s}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\nContent-Length: 2\r\n\r\n{{}}", .{&token});
    _ = linux.write(fd, req.ptr, req.len);
    const n = readUntil(fd, &buf, 0, "}}", 15000);
    const r = buf[0..n];
    if (n == 0 or std.mem.indexOf(u8, r, "cannot connect") != null or std.mem.indexOf(u8, r, "timed out") != null) return error.SkipZigTest;
    // The upstream itself answered (a fake key: 401 authentication_error),
    // not the gateway's TLS failure.
    try testing.expect(std.mem.indexOf(u8, r, "TLS handshake") == null);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 401 "));
    try testing.expect(std.mem.indexOf(u8, r, "pelican gateway") == null);
}

// ---- dx-secrets r1 -------------------------------------------------------------

test "dx-secrets r1: wire forms, query names after percent-decoding, head echo" {
    const t = testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const up = try gw.parseUpstream("https://h.example/v1", false);
    const q = try gw.wireForms(a, .{ .upstream = up, .key = "K/2+x", .style = .{ .query = "key" } });
    try t.expectEqual(@as(usize, 2), q.len);
    try t.expectEqualStrings("K%2F2%2Bx", q[1]);
    const b = try gw.wireForms(a, .{ .upstream = up, .key = "tok", .style = .{ .basic = "x-access-token" } });
    try t.expectEqualStrings("eC1hY2Nlc3MtdG9rZW46dG9r", b[1]);
    try t.expectEqualStrings("Basic eC1hY2Nlc3MtdG9rZW46dG9r", b[2]);
    const br = try gw.wireForms(a, .{ .upstream = up, .key = "sk-1", .style = .bearer });
    try t.expectEqualStrings("Bearer sk-1", br[1]);
    try t.expectEqual(@as(usize, 0), (try gw.wireForms(a, .{ .upstream = up, .key = "", .style = .none })).len);
    try t.expect(gw.queryHas("?%6Bey=1", "key"));
    try t.expect(gw.queryHas("?a=1&K%45Y=2", "key"));
    try t.expect(gw.queryHas("?k%zz=1", "key")); // unreadable: refused as if present
    try t.expect(!gw.queryHas("?keys=1&a=%6Bey", "key"));
    var st: [gw.max_headers]gw.Header = undefined;
    const text = "HTTP/1.1 200 OK\r\nx-request-id: eC1hY2Nlc3MtdG9rZW46dG9r\r\nContent-Length: 1\r\n\r\n";
    const rh = gw.parseResponse(text, &st, false).?;
    try t.expect(gw.headEchoes(text, st[0..2], b));
    try t.expect(!gw.headEchoes(text, st[0..2], br));
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try gw.rewriteResponseAll(&w, text, rh, st[0..2], "", b);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "x-request-id") == null);
}

test "dx-secrets r1: inspectBody parses fully; duplicates, escapes and bad caps refused" {
    const t = testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try t.expectEqualStrings("m1", gw.inspectBody(a, "{\"messages\":[{\"model\":\"x\"}],\"model\":\"m1\"}", "", true).ok.?);
    try t.expectEqualStrings("a\"b", gw.inspectBody(a, "{\"model\":\"a\\\"b\"}", "", true).ok.?);
    // Duplicate top-level keys, also through escapes.
    try t.expect(gw.inspectBody(a, "{\"model\":\"ok\",\"model\":\"evil\"}", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "{\"model\":\"ok\",\"m\\u006fdel\":\"evil\"}", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "{\"a\":1,\"a\":2,\"model\":\"ok\"}", "", true) == .refuse);
    // A nested duplicate is not top-level.
    try t.expect(gw.inspectBody(a, "{\"o\":{\"a\":1,\"a\":2},\"model\":\"ok\"}", "", true) == .ok);
    // Absent, wrong type, not JSON, not an object, trailing garbage.
    try t.expect(gw.inspectBody(a, "{\"messages\":[]}", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "{\"model\":5}", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "model=ok", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "[{\"model\":\"ok\"}]", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "{\"model\":\"ok\"} {\"model\":\"evil\"}", "", true) == .refuse);
    try t.expect(gw.inspectBody(a, "{\"model\":\"ok\"", "", true) == .refuse);
    // Metered: the cap is a plain non-negative integer under a plain name.
    try t.expect(gw.inspectBody(a, "{\"max_tokens\":100}", "max_tokens", false) == .ok);
    for ([_][]const u8{ "-1", "1e3", "1.0", "\"5\"", "null", "[1]", "99999999999999999999" }) |v| {
        var b: [64]u8 = undefined;
        const body = try std.fmt.bufPrint(&b, "{{\"max_tokens\":{s}}}", .{v});
        try t.expect(gw.inspectBody(a, body, "max_tokens", false) == .refuse);
    }
    try t.expect(gw.inspectBody(a, "{\"max_tok\\u0065ns\":100}", "max_tokens", false) == .refuse);
    try t.expect(gw.inspectBody(a, "{\"max_tokens\":1,\"max_tokens\":9}", "max_tokens", false) == .refuse);
    // Not JSON-looking: passes a metered route unread (multipart uploads).
    try t.expect(gw.inspectBody(a, "--boundary\r\n", "max_tokens", false) == .ok);
    try t.expect(gw.inspectBody(a, "{broken", "max_tokens", false) == .refuse);
}

test "dx-secrets r1: Scrub fail mode (git) stops at the first hit, emits nothing after" {
    const E = struct {
        out: std.ArrayList(u8) = .empty,
        pub fn emit(e: *@This(), b: []const u8) bool {
            e.out.appendSlice(testing.allocator, b) catch return false;
            return true;
        }
    };
    var carry: [64]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var e: E = .{};
    defer e.out.deinit(testing.allocator);
    var s: gw.Scrub = .{ .secret = "", .more = &.{"TOKEN-X"}, .carry = &carry, .fail_on_hit = true };
    try testing.expect(s.feed(&scratch, "0032want TOK", &e));
    try testing.expect(!s.feed(&scratch, "EN-X more", &e));
    try testing.expect(s.hit);
    try testing.expect(std.mem.indexOf(u8, e.out.items, "TOKEN-X") == null);
    try testing.expect(std.mem.indexOf(u8, e.out.items, "[REDACTED]") == null);
}

/// An upstream that reflects `form` in a response header (`in_head`) or
/// in the body.
const Reflect = struct {
    lfd: fd_t,
    form: []const u8 = "",
    in_head: bool = false,
    seen: [8192]u8 = undefined,
    seen_len: usize = 0,
    quit: std.atomic.Value(bool) = .init(false),

    fn run(m: *Reflect) void {
        while (!m.quit.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{ .fd = m.lfd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&pfd, 1, 50) != 1) continue;
            const rc = linux.accept4(m.lfd, null, null, linux.SOCK.CLOEXEC);
            if (linux.errno(rc) != .SUCCESS) continue;
            const fd: fd_t = @intCast(rc);
            defer proxy.closeFd(fd);
            var n: usize = 0;
            while (n < m.seen.len) {
                var p2 = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
                if (linux.poll(&p2, 1, 2000) != 1) break;
                const r = linux.read(fd, m.seen[n..].ptr, m.seen.len - n);
                if (linux.errno(r) != .SUCCESS or r == 0) break;
                n += r;
                const e = std.mem.indexOf(u8, m.seen[0..n], "\r\n\r\n") orelse continue;
                var want: usize = 0;
                if (std.ascii.indexOfIgnoreCase(m.seen[0..e], "content-length: ")) |cl| {
                    const v = m.seen[cl + 16 ..];
                    const end = std.mem.indexOf(u8, v, "\r\n") orelse 0;
                    want = std.fmt.parseInt(usize, v[0..end], 10) catch 0;
                }
                if (n >= e + 4 + want) break;
            }
            m.seen_len = n;
            var b: [1024]u8 = undefined;
            const body = std.fmt.bufPrint(&b, "0008NAK\n{s} {s}\n", .{ if (m.in_head) "" else "echo:", if (m.in_head) "" else m.form }) catch unreachable;
            var h: [1024]u8 = undefined;
            const head = std.fmt.bufPrint(&h, "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-result\r\nx-request-id: {s}\r\nContent-Length: {d}\r\n\r\n", .{ if (m.in_head) m.form else "req_1", body.len }) catch unreachable;
            _ = linux.write(fd, head.ptr, head.len);
            _ = linux.write(fd, body.ptr, body.len);
        }
    }
};

test "dx-secrets r1: an upstream reflecting each wire form never reaches the client; git fails instead of altering" {
    const t = testing;
    const ml = try gw.listenHostLoopback();
    defer proxy.closeFd(ml.fd);
    var mock: Reflect = .{ .lfd = ml.fd };
    const th = try std.Thread.spawn(.{}, Reflect.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        th.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1", .{ml.port});
    var host_buf: [32]u8 = undefined;
    const host = try std.fmt.bufPrint(&host_buf, "127.0.0.1:{d}", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const up = try gw.parseUpstream(url, true);
    const g = try gw.Gateway.startOn(t.allocator, gl.fd, .{
        .token = token,
        .providers = &.{
            .{ .name = "qp", .route = .{ .upstream = up, .key = "K/2+x", .style = .{ .query = "key" } }, .meter = false },
            .{ .name = "bp", .route = .{ .upstream = up, .key = "sk-bearer-1", .style = .bearer }, .meter = false },
            .{ .name = "gh", .kind = .git, .calls = .git, .route = .{ .upstream = .{ .tls = false, .host = "", .port = 0, .prefix = "" }, .key = "ghtok", .style = .{ .basic = "x-access-token" } }, .meter = false, .hosts = &.{host} },
        },
    });
    defer g.stop();
    const Case = struct { path: []const u8, form: []const u8, in_head: bool, git: bool };
    var pb: [128]u8 = undefined;
    const git_path = try std.fmt.bufPrint(&pb, "/git/gh/{s}/o/r.git/git-upload-pack", .{host});
    const cases = [_]Case{
        .{ .path = "/p/qp/chat/completions", .form = "K%2F2%2Bx", .in_head = false, .git = false },
        .{ .path = "/p/qp/chat/completions", .form = "K%2F2%2Bx", .in_head = true, .git = false },
        .{ .path = "/p/qp/chat/completions", .form = "K/2+x", .in_head = false, .git = false },
        .{ .path = "/p/bp/chat/completions", .form = "Bearer sk-bearer-1", .in_head = true, .git = false },
        .{ .path = git_path, .form = "eC1hY2Nlc3MtdG9rZW46Z2h0b2s=", .in_head = false, .git = true },
        .{ .path = git_path, .form = "eC1hY2Nlc3MtdG9rZW46Z2h0b2s=", .in_head = true, .git = true },
        .{ .path = git_path, .form = "ghtok", .in_head = false, .git = true },
    };
    for (cases) |cs| {
        mock.form = cs.form;
        mock.in_head = cs.in_head;
        const fd = try connectLoop(gl.port);
        defer proxy.closeFd(fd);
        var rb: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(&rb, "POST {s} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {s}\r\nContent-Length: 2\r\n\r\n{{}}", .{ cs.path, &token });
        _ = linux.write(fd, req.ptr, req.len);
        var buf: [4096]u8 = undefined;
        const n = readUntil(fd, &buf, 0, "\r\n0\r\n\r\n", 3000);
        const got = buf[0..n];
        try t.expect(n > 0);
        try t.expect(std.mem.indexOf(u8, got, cs.form) == null);
        try t.expect(std.mem.indexOf(u8, got, "K/2+x") == null);
        try t.expect(std.mem.indexOf(u8, got, "ghtok") == null);
        if (cs.git and cs.in_head) {
            try t.expect(std.mem.startsWith(u8, got, "HTTP/1.1 502"));
        } else if (cs.git) {
            // Cut, never altered: no [REDACTED] in a pkt-line, no final chunk.
            try t.expect(std.mem.indexOf(u8, got, "[REDACTED]") == null);
            try t.expect(std.mem.indexOf(u8, got, "\r\n0\r\n\r\n") == null);
        } else if (cs.in_head) {
            try t.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
            try t.expect(std.mem.indexOf(u8, got, "x-request-id") == null);
        } else {

            try t.expect(std.mem.indexOf(u8, got, "[REDACTED]") != null);
        }
    }
    try t.expect(std.mem.indexOf(u8, mock.seen[0..mock.seen_len], "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2h0b2s=") != null);
}

test "dx-secrets r1: model allowlist refuses duplicates and missing model; a chunked metered body is buffered and sent with its length" {
    const t = testing;
    const ml = try gw.listenHostLoopback();
    defer proxy.closeFd(ml.fd);
    var mock: Reflect = .{ .lfd = ml.fd, .form = "x" };
    const th = try std.Thread.spawn(.{}, Reflect.run, .{&mock});
    defer {
        mock.quit.store(true, .release);
        th.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1", .{ml.port});
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const up = try gw.parseUpstream(url, true);
    var l = gw.Ledger.init(t.allocator);
    defer l.deinit();
    const pe = try l.entry("p:mp", "provider mp", 100000, 0);
    const g = try gw.Gateway.startOn(t.allocator, gl.fd, .{
        .token = token,
        .ledger = &l,
        .providers = &.{.{ .name = "mp", .route = .{ .upstream = up, .key = "K", .style = .bearer }, .models = &.{"ok-model"}, .cap_field = "max_tokens", .scopes = &.{pe} }},
    });
    defer g.stop();
    const Case = struct { body: []const u8, chunked: bool, status: []const u8 };
    const cases = [_]Case{
        .{ .body = "{\"model\":\"ok-model\",\"model\":\"evil\"}", .chunked = false, .status = "HTTP/1.1 400" },
        .{ .body = "{\"model\":\"ok-model\",\"m\\u006fdel\":\"evil\"}", .chunked = false, .status = "HTTP/1.1 400" },
        .{ .body = "{\"messages\":[]}", .chunked = false, .status = "HTTP/1.1 400" },
        .{ .body = "{\"model\":\"evil\"}", .chunked = true, .status = "HTTP/1.1 403" },
        .{ .body = "{\"model\":\"ok-model\",\"max_tokens\":-5}", .chunked = false, .status = "HTTP/1.1 400" },
        .{ .body = "{\"model\":\"ok-model\",\"max_tokens\":50}", .chunked = true, .status = "HTTP/1.1 200" },
    };
    for (cases) |cs| {
        const fd = try connectLoop(gl.port);
        defer proxy.closeFd(fd);
        var rb: [1024]u8 = undefined;
        const req = if (cs.chunked)
            try std.fmt.bufPrint(&rb, "POST /p/mp/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {s}\r\nTransfer-Encoding: chunked\r\n\r\n{x}\r\n{s}\r\n0\r\n\r\n", .{ &token, cs.body.len, cs.body })
        else
            try std.fmt.bufPrint(&rb, "POST /p/mp/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ &token, cs.body.len, cs.body });
        _ = linux.write(fd, req.ptr, req.len);
        var buf: [4096]u8 = undefined;
        const n = readUntil(fd, &buf, 0, "\r\n0\r\n\r\n", 3000);
        if (!std.mem.startsWith(u8, buf[0..n], cs.status)) std.debug.print("case {s}: {s}\n", .{ cs.body, buf[0..n] });
        try t.expect(std.mem.startsWith(u8, buf[0..n], cs.status));
    }
    const seen = mock.seen[0..mock.seen_len];
    try t.expect(std.mem.indexOf(u8, seen, "Transfer-Encoding") == null);
    try t.expect(std.mem.indexOf(u8, seen, "Content-Length: ") != null);
    try t.expect(std.mem.indexOf(u8, seen, "\"max_tokens\":50") != null);
}

test "dx-secrets r1: an https upstream on a private address is refused unless allowed" {
    const t = testing;
    const token = try gw.mint();
    const gl = try gw.listenHostLoopback();
    const up = try gw.parseUpstream("https://127.0.0.1:9/v1", false);
    const g = try gw.Gateway.startOn(t.allocator, gl.fd, .{
        .token = token,
        .providers = &.{.{ .name = "pp", .route = .{ .upstream = up, .key = "K", .style = .bearer }, .meter = false }},
    });
    defer g.stop();
    const fd = try connectLoop(gl.port);
    defer proxy.closeFd(fd);
    var rb: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&rb, "POST /p/pp/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {s}\r\nContent-Length: 2\r\n\r\n{{}}", .{&token});
    _ = linux.write(fd, req.ptr, req.len);
    var buf: [2048]u8 = undefined;
    const n = readUntil(fd, &buf, 0, "\r\n0\r\n\r\n", 3000);
    try t.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 502"));
    try t.expect(std.mem.indexOf(u8, buf[0..n], "allow_private") != null);
}

/// Fails the `left`th allocation, never resizes, and looks at every block as
/// it is freed (an arena frees its blocks without poisoning them).
const KeySpy = struct {
    left: usize,
    leaked: bool = false,
    const key = "sk-spy-0123456789-must-be-wiped";

    fn allocator(s: *KeySpy) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(p: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *KeySpy = @ptrCast(@alignCast(p));
        if (s.left == 0) return null;
        s.left -= 1;
        const r = std.testing.allocator.rawAlloc(len, al, ra) orelse return null;
        @memset(r[0..len], 0);
        return r;
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(p: *anyopaque, b: []u8, al: std.mem.Alignment, ra: usize) void {
        const s: *KeySpy = @ptrCast(@alignCast(p));
        if (std.mem.indexOf(u8, b, key) != null) s.leaked = true;
        std.testing.allocator.rawFree(b, al, ra);
    }
};

test "gateway: a start that runs out of memory leaves no copied key behind" {
    // The second route is big, so the arena must grow after the first
    // route's key was copied.
    const big = "h" ** 20000;
    const routes = [_]gw.ProviderRoute{
        .{ .name = "one", .route = .{ .upstream = .{ .host = "a.test", .port = 80, .tls = false, .prefix = "" }, .key = KeySpy.key, .style = .bearer } },
        .{ .name = "two", .route = .{ .upstream = .{ .host = big, .port = 80, .tls = false, .prefix = big }, .key = KeySpy.key, .style = .bearer } },
    };
    var i: usize = 0;
    var failures: usize = 0;
    while (i < 64) : (i += 1) {
        var spy: KeySpy = .{ .left = i };
        const l = try gw.listenHostLoopback();
        if (gw.Gateway.startOn(spy.allocator(), l.fd, .{ .token = try gw.mint(), .providers = &routes, .instance = "spy" })) |g| {
            g.stop();
            break;
        } else |_| failures += 1;
        try std.testing.expect(!spy.leaked);
    }
    try std.testing.expect(failures > 2 and i < 64);
}
