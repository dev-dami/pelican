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
}

test "parseResponse + rewriteResponse" {
    var st: [gw.max_headers]gw.Header = undefined;
    const text = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
    const rh = gw.parseResponse(text, &st, false).?;
    try testing.expect(rh.status == 200 and rh.framing == .chunked);
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try gw.rewriteResponse(&w, text, rh, st[0..3]);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", w.buffered());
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
    seen_len: usize = 0,
    requests: std.atomic.Value(u32) = .init(0),
    /// The mock waits for this before its second SSE chunk (streaming proof).
    go_on: std.atomic.Value(bool) = .init(false),
    quit: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn run(m: *Mock) void {
        while (!m.quit.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{ .fd = m.lfd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&pfd, 1, 50) != 1) continue;
            const rc = linux.accept4(m.lfd, null, null, linux.SOCK.CLOEXEC);
            if (linux.errno(rc) != .SUCCESS) continue;
            const fd: fd_t = @intCast(rc);
            defer proxy.closeFd(fd);
            var n: usize = 0;
            // Head + body (Content-Length 2: "{}").
            while (n < m.seen.len) {
                const r = linux.read(fd, m.seen[n..].ptr, m.seen.len - n);
                if (linux.errno(r) != .SUCCESS or r == 0) break;
                n += r;
                if (std.mem.indexOf(u8, m.seen[0..n], "\r\n\r\n")) |e| if (n >= e + 4 + 2) break;
            }
            m.seen_len = n;
            _ = m.requests.fetchAdd(1, .acq_rel);
            const h = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
            const e1 = "event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n";
            const e2 = "event: message_delta\ndata: {\"usage\":{\"output_tokens\":50}}\n\n";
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
        mock.go_on.store(true, .release);
        n = readUntil(fd, &buf, n, "\r\n0\r\n\r\n", 3000);
        try testing.expect(std.mem.indexOf(u8, buf[0..n], "message_delta") != null);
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
    // 4. Unknown path, then revoked.
    {
        const fd = try connectLoop(gl.port);
        defer proxy.closeFd(fd);
        const req = "GET /etc/passwd HTTP/1.1\r\n\r\n";
        _ = linux.write(fd, req.ptr, req.len);
        const n = readUntil(fd, &buf, 0, "}}", 3000);
        try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 404 "));
    }
    g.revoke();
    r = try request(gl.port, &token, &buf);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 401 "));
    try testing.expect(std.mem.indexOf(u8, r, "revoked") != null);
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
