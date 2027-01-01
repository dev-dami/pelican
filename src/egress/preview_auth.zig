//! preview_auth: who may reach a peck's dev server through a preview URL,
//! and which of that browser's requests are safe to pass on.
//!
//! A preview URL logs one browser into exactly one peck. `Gate.issue` mints
//! it; `Gate.admit` judges the buffered bytes of each request on the preview
//! listener. No sockets here: the caller reads, writes and forwards.
//!
//! One thread (the daemon's) owns a Gate. All state is in memory, in fixed
//! slots inside the Gate, so a restart forgets every login. Nothing here
//! logs: tokens and cookies never leave except in the URL and Set-Cookie.
const std = @import("std");
const gateway = @import("gateway.zig");
const relay = @import("relay.zig");
const NsId = @import("proxy.zig").NsId;
const validId = @import("../client/peck.zig").validId;

/// Pecks that can have a preview at once.
pub const max_routes = 32;
/// Unused login links per peck.
pub const max_logins = 8;
/// Signed-in browsers per peck.
pub const max_sessions = 8;
pub const login_ms: u64 = 2 * std.time.ms_per_min;
pub const session_ms: u64 = 8 * std.time.ms_per_hour;
/// Largest request body that is passed on.
pub const max_body: u64 = 16 << 20;

/// Which loopback the dev server listens on inside the peck.
pub const Family = enum { ip4, ip6 };

/// What a preview URL leads to. `issue` copies the strings.
pub const Target = struct {
    /// Public peck id.
    id: []const u8,
    owner: u32,
    /// The peck's network namespace, already verified by the caller.
    ns: NsId,
    /// The dev server's port inside that namespace.
    port: u16,
    family: Family,
    /// Configured preview domain; empty means local `.localhost` URLs.
    domain: []const u8 = "",
    /// The preview listener's own port, part of a local URL.
    listener_port: u16,
};

/// A request that may go to the dev server. Every slice belongs to the
/// allocator given to `admit`.
///
/// Send `head`, then exactly `body_len` bytes of what followed the original
/// head (`buffered[head_len..]` first, then the socket). Send nothing past
/// that unless `ws_key` is set and the server has answered 101: extra bytes
/// would be a second, unchecked request.
pub const Forward = struct {
    id: []const u8,
    owner: u32,
    ns: NsId,
    port: u16,
    family: Family,
    /// The rewritten request head, ending in an empty line.
    head: []const u8,
    /// Length of the head the browser sent.
    head_len: usize,
    body_len: u64,
    /// A HEAD request: its response has no body.
    is_head: bool,
    /// Set for a WebSocket handshake: the key the 101 answer must match.
    ws_key: ?[]const u8,
};

pub const Admit = union(enum) {
    /// The request is not complete yet: read more and call again.
    more,
    /// A complete HTTP response: send it and close.
    reply: []const u8,
    forward: Forward,

    pub fn deinit(r: Admit, a: std.mem.Allocator) void {
        switch (r) {
            .more => {},
            .reply => |bytes| a.free(bytes),
            .forward => |f| {
                a.free(f.id);
                a.free(f.head);
                if (f.ws_key) |k| a.free(k);
            },
        }
    }
};

/// `Full`: no free slot; nothing already issued was dropped to make one.
pub const IssueError = error{ OutOfMemory, BadId, BadDomain, BadTarget, Full };

pub const Gate = struct {
    /// A login URL for `t`, owned by the caller.
    pub fn issue(g: *Gate, a: std.mem.Allocator, t: Target, now_ms: u64) IssueError![]const u8 {
        _ = .{ g, a, t, now_ms, gateway.max_head, relay.token_hex_len, validId };
        return error.Full;
    }

    /// Judge the bytes buffered so far on one connection.
    pub fn admit(g: *Gate, buf: []const u8, a: std.mem.Allocator, now_ms: u64) error{OutOfMemory}!Admit {
        _ = .{ g, buf, a, now_ms };
        return .more;
    }

    /// Revoke everything issued for `id`.
    pub fn drop(g: *Gate, id: []const u8) void {
        _ = .{ g, id };
    }
};

// ---- tests ---------------------------------------------------------------------

const testing = std.testing;

const public_host = "web-1a2b.preview.example.com";
const public_origin = "https://" ++ public_host;

const web: Target = .{ .id = "web-1a2b", .owner = 1000, .ns = .{ .dev = 4, .ino = 77 }, .port = 5173, .family = .ip4, .domain = "example.com", .listener_port = 41000 };
const api: Target = .{ .id = "api-9f", .owner = 1000, .ns = .{ .dev = 4, .ino = 88 }, .port = 3000, .family = .ip6, .listener_port = 41000 };

/// A signed-in browser: where it goes and what it holds.
const Browser = struct { host: []const u8, origin: []const u8, cookie: []const u8, token: []const u8 };

const T = struct {
    arena: std.heap.ArenaAllocator,
    gate: Gate = .{},

    fn init() T {
        return .{ .arena = .init(testing.allocator) };
    }
    fn deinit(t: *T) void {
        t.arena.deinit();
    }
    fn a(t: *T) std.mem.Allocator {
        return t.arena.allocator();
    }
    fn fmt(t: *T, comptime f: []const u8, args: anytype) []const u8 {
        return std.fmt.allocPrint(t.a(), f, args) catch @panic("oom");
    }
    fn url(t: *T, target: Target, now: u64) ![]const u8 {
        return t.gate.issue(t.a(), target, now);
    }
    fn send(t: *T, bytes: []const u8, now: u64) !Admit {
        return t.gate.admit(bytes, t.a(), now);
    }
    /// The status of the reply to `bytes`; 0 for `forward`, 1 for `more`.
    fn status(t: *T, bytes: []const u8, now: u64) !u16 {
        return switch (try t.send(bytes, now)) {
            .more => 1,
            .forward => 0,
            .reply => |r| try std.fmt.parseInt(u16, r["HTTP/1.1 ".len..][0..3], 10),
        };
    }
    fn login(t: *T, host: []const u8, origin: []const u8, token: []const u8) []const u8 {
        return t.fmt("POST /.pelican/login HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 64\r\n\r\n{s}", .{ host, origin, token });
    }
    /// Issue a URL for `target` and redeem it.
    fn signIn(t: *T, target: Target, now: u64) !Browser {
        const u = try t.url(target, now);
        const host_at = std.mem.indexOf(u8, u, "://").? + 3;
        const path_at = std.mem.indexOfPos(u8, u, host_at, "/").?;
        const host = u[host_at..path_at];
        const origin = u[0..path_at];
        const token = u[std.mem.indexOfScalar(u8, u, '#').? + 1 ..];
        const r = switch (try t.send(t.login(host, origin, token), now)) {
            .reply => |r| r,
            else => return error.NoReply,
        };
        if (!std.mem.startsWith(u8, r, "HTTP/1.1 200 ")) return error.NotSignedIn;
        const at = std.mem.indexOf(u8, r, "Set-Cookie: ").? + "Set-Cookie: ".len;
        const end = std.mem.indexOfScalarPos(u8, r, at, ';').?;
        return .{ .host = host, .origin = origin, .cookie = r[at..end], .token = token };
    }
    /// A same-origin GET from `b`.
    fn get(t: *T, b: Browser, path: []const u8) []const u8 {
        return t.fmt("GET {s} HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: same-origin\r\nCookie: {s}\r\n\r\n", .{ path, b.host, b.cookie });
    }
    /// A request with `b`'s cookie and exactly these other lines.
    fn with(t: *T, b: Browser, line: []const u8, headers: []const u8) []const u8 {
        return t.fmt("{s} HTTP/1.1\r\nHost: {s}\r\nCookie: {s}\r\n{s}\r\n", .{ line, b.host, b.cookie, headers });
    }
};

const ws_lines = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

test "preview auth: two hosts keep their own logins" {
    var t = T.init();
    defer t.deinit();
    const web_url = try t.url(web, 1000);
    try testing.expect(std.mem.startsWith(u8, web_url, public_origin ++ "/.pelican/login#"));
    const api_url = try t.url(api, 1000);
    try testing.expect(std.mem.startsWith(u8, api_url, "http://api-9f-"));
    try testing.expect(std.mem.indexOf(u8, api_url, ".localhost:41000/.pelican/login#") != null);
    const web_token = web_url[web_url.len - 64 ..];
    const api_host = api_url["http://".len..std.mem.indexOf(u8, api_url, "/.pelican").?];

    // One peck's link does not open the other.
    try testing.expectEqual(401, try t.status(t.login(api_host, t.fmt("http://{s}", .{api_host}), web_token), 1000));
    const w = try t.signIn(web, 1000);
    const p = try t.signIn(api, 1000);
    try testing.expect(std.mem.startsWith(u8, w.cookie, "__Host-pelican="));
    try testing.expect(std.mem.startsWith(u8, p.cookie, "pelican-local="));
    try testing.expectEqualStrings(api_host, p.host);

    const f = (try t.send(t.get(w, "/"), 2000)).forward;
    try testing.expectEqualStrings("web-1a2b", f.id);
    try testing.expectEqual(1000, f.owner);
    try testing.expect(f.ns.eql(web.ns));
    try testing.expectEqual(5173, f.port);
    try testing.expectEqual(Family.ip4, f.family);
    const g = (try t.send(t.get(p, "/"), 2000)).forward;
    try testing.expectEqualStrings("api-9f", g.id);
    try testing.expectEqual(Family.ip6, g.family);

    try testing.expectEqual(401, try t.status(t.get(.{ .host = w.host, .origin = w.origin, .cookie = p.cookie, .token = "" }, "/"), 2000));
    try testing.expectEqual(401, try t.status(t.get(.{ .host = p.host, .origin = p.origin, .cookie = w.cookie, .token = "" }, "/"), 2000));
}

test "preview auth: a login works once, and expiry and rotation end access" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    // Replay.
    try testing.expectEqual(401, try t.status(t.login(b.host, b.origin, b.token), 1001));

    // A link dies after two minutes.
    const u = try t.url(web, 5000);
    const token = u[u.len - 64 ..];
    try testing.expectEqual(401, try t.status(t.login(b.host, b.origin, token), 5000 + login_ms));

    // A session dies after eight hours; a second device has its own.
    const second = try t.signIn(web, 10_000);
    try testing.expect(!std.mem.eql(u8, b.cookie, second.cookie));
    try testing.expectEqual(0, try t.status(t.get(b, "/"), 1000 + session_ms - 1));
    try testing.expectEqual(401, try t.status(t.get(b, "/"), 1000 + session_ms));
    try testing.expectEqual(0, try t.status(t.get(second, "/"), 1000 + session_ms));

    // Any change of identity or target revokes.
    const changes = [_]Target{
        blk: {
            var c = web;
            c.owner = 1001;
            break :blk c;
        },
        blk: {
            var c = web;
            c.ns.ino = 78;
            break :blk c;
        },
        blk: {
            var c = web;
            c.port = 5174;
            break :blk c;
        },
        blk: {
            var c = web;
            c.family = .ip6;
            break :blk c;
        },
    };
    for (changes) |changed| {
        const now = 2 * session_ms;
        const old = try t.signIn(web, now);
        const pending = try t.url(web, now);
        _ = try t.url(changed, now);
        try testing.expectEqual(401, try t.status(t.get(old, "/"), now));
        try testing.expectEqual(401, try t.status(t.login(old.host, old.origin, pending[pending.len - 64 ..]), now));
        t.gate.drop("web-1a2b");
    }

    // drop forgets the peck entirely.
    const now = 3 * session_ms;
    const last = try t.signIn(web, now);
    t.gate.drop("web-1a2b");
    try testing.expectEqual(404, try t.status(t.get(last, "/"), now));

    // A local peck gets a new random host after drop.
    const first = try t.signIn(api, now);
    t.gate.drop("api-9f");
    const again = try t.signIn(api, now);
    try testing.expect(!std.mem.eql(u8, first.host, again.host));
}

test "preview auth: sibling navigation, forms and websockets are refused" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const sibling = "https://api-9f.preview.example.com";
    const nav = "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";

    // Typed or bookmarked: allowed. The same from a sibling or another site: not.
    try testing.expectEqual(0, try t.status(t.with(b, "GET /", "Sec-Fetch-Site: none\r\n" ++ nav), 2000));
    try testing.expectEqual(0, try t.status(t.with(b, "HEAD /", "Sec-Fetch-Site: none\r\n" ++ nav), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /", "Sec-Fetch-Site: same-site\r\n" ++ nav), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /", "Sec-Fetch-Site: cross-site\r\n" ++ nav), 2000));
    // Missing or half evidence.
    try testing.expectEqual(403, try t.status(t.with(b, "GET /", ""), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /", "Sec-Fetch-Site: none\r\n"), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /", "Sec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n"), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "POST /", "Sec-Fetch-Site: none\r\n" ++ nav ++ "Origin: " ++ public_origin ++ "\r\n"), 2000));

    // A form post needs our exact origin and same-origin metadata.
    const same = "Sec-Fetch-Site: same-origin\r\n";
    try testing.expectEqual(0, try t.status(t.with(b, "POST /f", same ++ "Origin: " ++ public_origin ++ "\r\n"), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "POST /f", same), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "POST /f", "Origin: " ++ public_origin ++ "\r\n"), 2000));
    for ([_][]const u8{ sibling, "null", "https://evil.test", "http://" ++ public_host, public_origin ++ ":443", public_origin ++ "/" }) |o| {
        try testing.expectEqual(403, try t.status(t.with(b, "POST /f", t.fmt("{s}Origin: {s}\r\n", .{ same, o })), 2000));
        try testing.expectEqual(403, try t.status(t.with(b, "GET /f", t.fmt("{s}Origin: {s}\r\n", .{ same, o })), 2000));
        try testing.expectEqual(403, try t.status(t.with(b, "GET /hmr", t.fmt("{s}Origin: {s}\r\n", .{ ws_lines, o })), 2000));
    }

    // WebSocket: the exact origin, with or without metadata.
    try testing.expectEqual(0, try t.status(t.with(b, "GET /hmr", ws_lines ++ "Origin: " ++ public_origin ++ "\r\n"), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /hmr", ws_lines), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /hmr", ws_lines ++ "Sec-Fetch-Site: same-site\r\nOrigin: " ++ public_origin ++ "\r\n"), 2000));

    // The login POST is held to the same rule.
    const u = try t.url(web, 2000);
    const token = u[u.len - 64 ..];
    try testing.expectEqual(403, try t.status(t.login(b.host, sibling, token), 2000));
    try testing.expectEqual(403, try t.status(t.fmt("POST /.pelican/login HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nContent-Length: 64\r\n\r\n{s}", .{ b.host, b.origin, token }), 2000));
    // Refusals did not spend it.
    try testing.expectEqual(200, try t.status(t.login(b.host, b.origin, token), 2000));
}

test "preview auth: duplicate cookies and forged authorities" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const same = "Sec-Fetch-Site: same-origin\r\n";

    for ([_][]const u8{
        t.fmt("{s}Cookie: {s}\r\n", .{ same, b.cookie }),
        t.fmt("{s}Cookie: a=1; __Host-pelican=x\r\n", .{same}),
    }) |extra| try testing.expectEqual(400, try t.status(t.with(b, "GET /", extra), 2000));
    try testing.expectEqual(400, try t.status(t.fmt("GET / HTTP/1.1\r\nHost: {s}\r\n{s}Cookie: {s}; {s}\r\n\r\n", .{ b.host, same, b.cookie, b.cookie }), 2000));
    // The local cookie name means nothing on a public host.
    try testing.expectEqual(401, try t.status(t.fmt("GET / HTTP/1.1\r\nHost: {s}\r\n{s}Cookie: pelican-local={s}\r\n\r\n", .{ b.host, same, b.cookie["__Host-pelican=".len..] }), 2000));

    const req = struct {
        fn f(tt: *T, br: Browser, host: []const u8) []const u8 {
            return tt.fmt("GET / HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: same-origin\r\nCookie: {s}\r\n\r\n", .{ host, br.cookie });
        }
    }.f;
    for ([_][]const u8{ public_host ++ ":443", "WEB-1a2b.Preview.Example.COM" }) |host|
        try testing.expectEqual(0, try t.status(req(&t, b, host), 2000));
    for ([_][]const u8{
        public_host ++ ".",
        public_host ++ ":80",
        public_host ++ ":0443",
        public_host ++ ":",
        public_host ++ ":443:443",
        public_host ++ ":41000",
        "x." ++ public_host,
        public_host ++ ".evil.test",
        "user@" ++ public_host,
        "other.preview.example.com",
        "localhost:5173",
        "",
    }) |host| {
        const code = try t.status(req(&t, b, host), 2000);
        try testing.expect(code == 400 or code == 404);
    }
    // Two Hosts, none, or a forwarded one.
    try testing.expectEqual(400, try t.status(t.with(b, "GET /", same ++ "Host: " ++ public_host ++ "\r\n"), 2000));
    try testing.expectEqual(400, try t.status("GET / HTTP/1.1\r\n\r\n", 2000));
    try testing.expectEqual(404, try t.status(t.fmt("GET / HTTP/1.1\r\nHost: evil.test\r\nX-Forwarded-Host: {s}\r\nForwarded: host={s}\r\n{s}Cookie: {s}\r\n\r\n", .{ b.host, b.host, same, b.cookie }), 2000));
    // Targets that name an authority of their own.
    for ([_][]const u8{ "GET http://evil.test/", "GET //evil.test/", "GET /\\evil.test/", "GET *", "GET evil.test:80" }) |line|
        try testing.expectEqual(400, try t.status(t.with(b, line, same), 2000));

    // A local host is exact too, port included.
    const p = try t.signIn(api, 1000);
    try testing.expectEqual(0, try t.status(t.get(p, "/"), 2000));
    const bare = p.host[0..std.mem.indexOfScalar(u8, p.host, ':').?];
    for ([_][]const u8{ bare, t.fmt("{s}:41001", .{bare}), "api-9f.localhost:41000" }) |host|
        try testing.expectEqual(404, try t.status(req(&t, p, host), 2000));
}

test "preview auth: malformed framing and reserved paths are refused" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const ok = "Sec-Fetch-Site: same-origin\r\nOrigin: " ++ public_origin ++ "\r\n";

    const bad_headers = [_][]const u8{
        "Transfer-Encoding: chunked\r\n",
        "Content-Length: 1\r\nContent-Length: 1\r\n",
        "Content-Length: 1, 1\r\n",
        "Content-Length: -1\r\n",
        "Content-Length: +1\r\n",
        "Expect: 100-continue\r\n",
        "Upgrade: h2c\r\nConnection: Upgrade\r\n",
        "Upgrade: websocket\r\n",
        "Connection: upgrade\r\n",
        "Connection: Host\r\n",
        "Connection: close, content-length\r\n",
        "Connection: Origin\r\n",
        "Connection: a b\r\n",
        "Bad{Name: 1\r\n",
        "X-A : 1\r\n",
        " folded: 1\r\n",
        "Origin: " ++ public_origin ++ "\r\n",
        "Sec-Fetch-Site: same-origin\r\n",
        "Sec-Fetch-Mode: cors\r\nSec-Fetch-Mode: navigate\r\n",
    };
    for (bad_headers) |h| try testing.expectEqual(400, try t.status(t.with(b, "POST /", t.fmt("{s}{s}", .{ ok, h })), 2000));

    // A websocket handshake is all or nothing.
    const origin = "Origin: " ++ public_origin ++ "\r\n";
    for ([_][]const u8{
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n",
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: short\r\n",
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        ws_lines ++ "Content-Length: 5\r\n",
    }) |h| try testing.expectEqual(400, try t.status(t.with(b, "GET /hmr", t.fmt("{s}{s}", .{ origin, h })), 2000));
    try testing.expectEqual(400, try t.status(t.with(b, "POST /hmr", ok ++ ws_lines), 2000));

    try testing.expectEqual(413, try t.status(t.with(b, "POST /", ok ++ "Content-Length: 16777217\r\n"), 2000));
    try testing.expectEqual(0, try t.status(t.with(b, "POST /", ok ++ "Content-Length: 16777216\r\n"), 2000));
    for ([_][]const u8{ "CONNECT /", "TRACE /" }) |line| try testing.expectEqual(405, try t.status(t.with(b, line, ok), 2000));
    try testing.expectEqual(400, try t.status(t.fmt("GET / HTTP/1.0\r\nHost: {s}\r\n\r\n", .{b.host}), 2000));
    for ([_][]const u8{ "GET /a/../b", "GET /a/%2e%2E/b", "GET /..%2f.pelican/login", "GET /a#b", "GET /a\\b" }) |line|
        try testing.expectEqual(400, try t.status(t.with(b, line, ok), 2000));

    // Nothing under /.pelican/ reaches the dev server.
    for ([_][]const u8{ "GET /.pelican", "GET /.pelican/", "GET /.pelican/x", "GET /.PELICAN/login", "GET /%2Epelican/login", "GET /.pelican%2Flogin", "GET /.pelican/login?t=1", "POST /.pelican/x" }) |line|
        try testing.expectEqual(404, try t.status(t.with(b, line, ok), 2000));
    try testing.expectEqual(0, try t.status(t.with(b, "GET /.pelicans?next=/.pelican/", ok), 2000));

    // No service worker, on any path.
    for ([_][]const u8{ "GET /sw.js", "GET /.pelican/login" }) |line| {
        try testing.expectEqual(403, try t.status(t.with(b, line, ok ++ "Service-Worker: script\r\n"), 2000));
        try testing.expectEqual(403, try t.status(t.with(b, line, ok ++ "Sec-Fetch-Dest: serviceworker\r\n"), 2000));
    }

    // The login body is 64 bytes, no more, and may arrive late.
    const u = try t.url(web, 2000);
    const full = t.login(b.host, b.origin, u[u.len - 64 ..]);
    try testing.expectEqual(1, try t.status(full[0..20], 2000));
    try testing.expectEqual(1, try t.status(full[0 .. full.len - 1], 2000));
    try testing.expectEqual(400, try t.status(t.fmt("{s}x", .{full}), 2000));
    for ([_][]const u8{ "064", "65", "0" }) |n|
        try testing.expectEqual(400, try t.status(t.fmt("POST /.pelican/login HTTP/1.1\r\nHost: {s}\r\n{s}Content-Length: {s}\r\n\r\n", .{ b.host, ok, n }), 2000));
    try testing.expectEqual(200, try t.status(full, 2000));

    // A head that never ends is cut off.
    const long = try t.a().alloc(u8, gateway.max_head);
    @memset(long, 'a');
    @memcpy(long[0..5], "GET /");
    try testing.expectEqual(431, try t.status(long, 2000));
    try testing.expectEqual(431, try t.status(t.fmt("GET /{s} HTTP/1.1\r\n\r\n", .{long}), 2000));
}

test "preview auth: the upstream bytes are exact and carry neither secret" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const secret = b.cookie["__Host-pelican=".len..];

    const sent = t.fmt("POST /api/x?q=1&r=%20 HTTP/1.1\r\nHost: {s}:443\r\nOrigin: {s}\r\n" ++
        "Sec-Fetch-Site: same-origin\r\nCookie: theme=dark; {s}\r\nAuthorization: Bearer {s}\r\nProxy-Authorization: Basic eDp5\r\n" ++
        "Referer: {s}/page\r\nForwarded: for=1.2.3.4\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Host: evil.test\r\nX-Real-IP: 1.2.3.4\r\n" ++
        "Via: 1.1 edge\r\nX-Original-URL: /admin\r\nX-Rewrite-URL: /admin\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nTrailer: X\r\n" ++
        "Connection: keep-alive, X-Hop\r\nX-Hop: 1\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n" ++
        "Next-Action: abc123\r\nRSC: 1\r\nAccept: */*\r\n\r\n{{}}", .{ b.host, b.origin, b.cookie, secret, b.origin });
    const f = (try t.send(sent, 2000)).forward;
    try testing.expectEqualStrings("POST /api/x?q=1&r=%20 HTTP/1.1\r\nHost: localhost:5173\r\nOrigin: http://localhost:5173\r\n" ++
        "Sec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n" ++
        "Next-Action: abc123\r\nRSC: 1\r\nAccept: */*\r\nContent-Length: 2\r\nConnection: close\r\n\r\n", f.head);
    try testing.expectEqual(sent.len - 2, f.head_len);
    try testing.expectEqual(2, f.body_len);
    try testing.expect(!f.is_head);
    try testing.expectEqual(null, f.ws_key);
    try testing.expect(std.mem.indexOf(u8, f.head, secret) == null);
    try testing.expect(std.mem.indexOf(u8, f.head, b.token) == null);

    const ws = (try t.send(t.with(b, "GET /hmr?token=app", "Origin: " ++ public_origin ++ "\r\n" ++ ws_lines ++
        "Sec-WebSocket-Protocol: vite-hmr\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"), 2000)).forward;
    try testing.expectEqualStrings("GET /hmr?token=app HTTP/1.1\r\nHost: localhost:5173\r\nOrigin: http://localhost:5173\r\n" ++
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Protocol: vite-hmr\r\nSec-WebSocket-Extensions: permessage-deflate\r\n" ++
        "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n", ws.head);
    try testing.expectEqualStrings("dGhlIHNhbXBsZSBub25jZQ==", ws.ws_key.?);
    try testing.expectEqual(0, ws.body_len);

    const head = (try t.send(t.with(b, "HEAD /", "Sec-Fetch-Site: same-origin\r\n"), 2000)).forward;
    try testing.expect(head.is_head);
    try testing.expectEqualStrings("HEAD / HTTP/1.1\r\nHost: localhost:5173\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n", head.head);
}

test "preview auth: the login page and its cookies" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const nav = "Sec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";
    const page = (try t.send(t.fmt("GET /.pelican/login HTTP/1.1\r\nHost: {s}\r\n{s}\r\n", .{ b.host, nav }), 2000)).reply;
    for ([_][]const u8{
        "HTTP/1.1 200 ",
        "\r\nCache-Control: no-store\r\n",
        "\r\nReferrer-Policy: no-referrer\r\n",
        "default-src 'none'",
        "frame-ancestors 'none'",
        "history.replaceState",
        "location.replace('/')",
        "credentials:'same-origin'",
    }) |want| try testing.expect(std.mem.indexOf(u8, page, want) != null);
    // The page's own script is the only one the policy runs.
    const at = std.mem.indexOf(u8, page, "script-src 'nonce-").? + "script-src 'nonce-".len;
    const nonce = page[at..std.mem.indexOfScalarPos(u8, page, at, '\'').?];
    try testing.expect(nonce.len >= 32);
    try testing.expect(std.mem.indexOf(u8, page, t.fmt("<script nonce=\"{s}\">", .{nonce})) != null);
    const body = page[std.mem.indexOf(u8, page, "\r\n\r\n").? + 4 ..];
    try testing.expect(std.mem.indexOf(u8, body, "http") == null);
    const len_at = std.mem.indexOf(u8, page, "Content-Length: ").? + "Content-Length: ".len;
    try testing.expectEqual(body.len, try std.fmt.parseInt(usize, page[len_at..std.mem.indexOfScalarPos(u8, page, len_at, '\r').?], 10));

    // Only a direct top-level visit gets it.
    for ([_][]const u8{
        "",
        "Sec-Fetch-Site: same-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n",
        "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n",
        "Sec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n",
        "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\n",
    }) |h| try testing.expectEqual(403, try t.status(t.fmt("GET /.pelican/login HTTP/1.1\r\nHost: {s}\r\n{s}\r\n", .{ b.host, h }), 2000));
    try testing.expectEqual(405, try t.status(t.with(b, "PUT /.pelican/login", "Sec-Fetch-Site: same-origin\r\nOrigin: " ++ public_origin ++ "\r\n"), 2000));

    // Cookie attributes.
    const u = try t.url(web, 2000);
    const pub_reply = (try t.send(t.login(b.host, b.origin, u[u.len - 64 ..]), 2000)).reply;
    try testing.expect(std.mem.indexOf(u8, pub_reply, "; Secure; HttpOnly; SameSite=Strict; Path=/\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, pub_reply, "Domain=") == null);
    const lu = try t.url(api, 2000);
    const host = lu["http://".len..std.mem.indexOf(u8, lu, "/.pelican").?];
    const local_reply = (try t.send(t.login(host, lu[0 .. "http://".len + host.len], lu[lu.len - 64 ..]), 2000)).reply;
    try testing.expect(std.mem.indexOf(u8, local_reply, "; HttpOnly; SameSite=Strict; Path=/\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, local_reply, "Secure") == null);
    try testing.expect(std.mem.indexOf(u8, local_reply, "Domain=") == null);
}

test "preview auth: bad names are not minted and full tables refuse" {
    var t = T.init();
    defer t.deinit();
    var c = web;
    for ([_][]const u8{ "", "-a", "a-", "A", "a.b", "a" ** 33 }) |id| {
        c.id = id;
        try testing.expectError(error.BadId, t.url(c, 1));
    }
    c = web;
    for ([_][]const u8{ ".", "a..b", "example.com.", "-a.com", "a-.com", "ex ample.com", "ex_ample.com", "caf\xc3\xa9.com", "a.com:443", "a" ** 64 ++ ".com", ("a" ** 63 ++ ".") ** 4 ++ "com" }) |domain| {
        c.domain = domain;
        try testing.expectError(error.BadDomain, t.url(c, 1));
    }
    c = web;
    c.port = 0;
    try testing.expectError(error.BadTarget, t.url(c, 1));
    c = web;
    c.listener_port = 0;
    try testing.expectError(error.BadTarget, t.url(c, 1));

    // Links per peck.
    for (0..max_logins) |_| _ = try t.url(web, 1);
    try testing.expectError(error.Full, t.url(web, 1));
    // Expired ones free their slot.
    _ = try t.url(web, 1 + login_ms);

    // Browsers per peck; a refused link is not spent.
    t.gate.drop("web-1a2b");
    var first: Browser = undefined;
    for (0..max_sessions) |i| {
        const b = try t.signIn(web, 1000);
        if (i == 0) first = b;
    }
    const u = try t.url(web, 1000);
    const over = t.login(first.host, first.origin, u[u.len - 64 ..]);
    try testing.expectEqual(429, try t.status(over, 1000));
    try testing.expectEqual(429, try t.status(over, 1000));
    try testing.expectEqual(0, try t.status(t.get(first, "/"), 1000));

    // Pecks at once; dead routes free their slot.
    t.gate.drop("web-1a2b");
    c = web;
    for (0..max_routes) |i| {
        c.id = t.fmt("p{d}", .{i});
        _ = try t.url(c, 5000);
    }
    c.id = "one-more";
    try testing.expectError(error.Full, t.url(c, 5000));
    _ = try t.url(c, 5000 + login_ms);
}
