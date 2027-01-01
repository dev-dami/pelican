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
/// A buffer this large always gets an answer from `admit`, not `more` for ever.
pub const max_buffered = gateway.max_head + relay.token_hex_len;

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

const Token = [relay.token_hex_len]u8;
const login_path = "/.pelican/login";
const public_cookie = "__Host-pelican";
const local_cookie = "pelican-local";
/// A dev server's cookie `name` is held by the browser as `<prefix>name`, so
/// whatever it calls one, it is never a session cookie, and only cookies
/// with the prefix go back to it. `__Host-` also keeps parent domains out.
const app_prefix_public = "__Host-pk-";
const app_prefix_local = "pk-";
/// What browsers take of one cookie's name and value, and of one attribute.
const max_cookie_pair = 4096;
const max_cookie_attribute = 1024;
/// Room for any value `rewriteSetCookie` writes.
pub const max_set_cookie = max_cookie_pair + max_cookie_attribute + 256;
/// `<id>.preview.<domain>` at DNS's limit; a local name is far shorter.
const max_name = 253;
/// Hex characters of randomness in a local host name.
const local_random = 16;

/// A pending login or a live session. `expires` 0 is a free slot.
const Entry = struct {
    token: Token = @splat(0),
    expires: u64 = 0,

    fn live(e: Entry, now_ms: u64) bool {
        return now_ms < e.expires;
    }
    fn clear(e: *Entry) void {
        std.crypto.secureZero(u8, &e.token);
        e.expires = 0;
    }
};

/// Everything issued for one peck, under its one host name.
const Route = struct {
    used: bool = false,
    id_buf: [32]u8 = undefined,
    id_len: u8 = 0,
    name_buf: [max_name]u8 = undefined,
    name_len: u8 = 0,
    public: bool = false,
    owner: u32 = 0,
    ns: NsId = .{ .dev = 0, .ino = 0 },
    port: u16 = 0,
    family: Family = .ip4,
    listener_port: u16 = 0,
    logins: [max_logins]Entry = @splat(.{}),
    sessions: [max_sessions]Entry = @splat(.{}),

    fn id(r: *const Route) []const u8 {
        return r.id_buf[0..r.id_len];
    }
    /// The host name, lower case, without a port.
    fn name(r: *const Route) []const u8 {
        return r.name_buf[0..r.name_len];
    }
    /// The name of the session cookie.
    fn cookieName(r: *const Route) []const u8 {
        return if (r.public) public_cookie else local_cookie;
    }
    fn defaultPort(r: *const Route) u16 {
        return if (r.public) 443 else 80;
    }
    /// The port in this route's URL, as a browser writes it.
    fn urlPort(r: *const Route, buf: *[6]u8) []const u8 {
        if (r.public or r.listener_port == 80) return "";
        return std.fmt.bufPrint(buf, ":{d}", .{r.listener_port}) catch unreachable;
    }
    fn scheme(r: *const Route) []const u8 {
        return if (r.public) "https://" else "http://";
    }
    /// Whether a Host header names this route: the exact name, and the
    /// exact port (which may be left out only when it is the default).
    fn matches(r: *const Route, host: []const u8) bool {
        const colon = std.mem.indexOfScalar(u8, host, ':');
        if (!std.ascii.eqlIgnoreCase(host[0 .. colon orelse host.len], r.name())) return false;
        const want: u16 = if (r.public) 443 else r.listener_port;
        const c = colon orelse return want == r.defaultPort();
        var buf: [5]u8 = undefined;
        const text = std.fmt.bufPrint(&buf, "{d}", .{want}) catch unreachable;
        return std.mem.eql(u8, host[c + 1 ..], text);
    }
    /// Whether an Origin header is exactly this route's.
    fn isOrigin(r: *const Route, origin: []const u8) bool {
        var port_buf: [6]u8 = undefined;
        var buf: [max_name + 16]u8 = undefined;
        const want = std.fmt.bufPrint(&buf, "{s}{s}{s}", .{ r.scheme(), r.name(), r.urlPort(&port_buf) }) catch unreachable;
        return std.mem.eql(u8, origin, want);
    }
    fn clear(r: *Route) void {
        for (&r.logins) |*e| e.clear();
        for (&r.sessions) |*e| e.clear();
        r.used = false;
    }
};

pub const Gate = struct {
    routes: [max_routes]Route = @splat(.{}),

    /// A login URL for `t`, owned by the caller. Asking again for the same
    /// peck and target adds a link and keeps who is signed in; any change of
    /// owner, namespace, port, family, domain or listener revokes first.
    pub fn issue(g: *Gate, a: std.mem.Allocator, t: Target, now_ms: u64) IssueError![]const u8 {
        // `validId` allows a trailing hyphen; a DNS label does not.
        if (!validId(t.id) or t.id[t.id.len - 1] == '-') return error.BadId;
        if (t.port == 0 or t.listener_port == 0) return error.BadTarget;
        const public = t.domain.len > 0;
        var name_buf: [max_name]u8 = undefined;
        var name: []const u8 = "";
        if (public) {
            if (!validDomain(t.domain)) return error.BadDomain;
            name = std.fmt.bufPrint(&name_buf, "{s}.preview.{s}", .{ t.id, t.domain }) catch return error.BadDomain;
            _ = std.ascii.lowerString(name_buf[0..name.len], name);
        }

        g.purge(now_ms);
        var route: ?*Route = g.find(t.id);
        if (route) |r| {
            const same = r.public == public and r.owner == t.owner and r.ns.eql(t.ns) and r.port == t.port and
                r.family == t.family and r.listener_port == t.listener_port and
                (!public or std.mem.eql(u8, r.name(), name));
            if (!same) {
                r.clear();
                route = null;
            }
        }
        const fresh = route == null;
        const r = route orelse for (&g.routes) |*slot| {
            if (!slot.used) break slot;
        } else return error.Full;
        const login = freeSlot(&r.logins, now_ms) orelse return error.Full;

        if (fresh and !public) {
            const random = relay.newToken();
            name = std.fmt.bufPrint(&name_buf, "{s}-{s}.localhost", .{ t.id, random[0..local_random] }) catch unreachable;
        } else if (!fresh) {
            name = r.name();
        }
        var token = relay.newToken();
        defer std.crypto.secureZero(u8, &token);
        var next: Route = .{ .public = public, .listener_port = t.listener_port };
        var port_buf: [6]u8 = undefined;
        const url = try std.fmt.allocPrint(a, "{s}{s}{s}" ++ login_path ++ "#{s}", .{ next.scheme(), name, next.urlPort(&port_buf), &token });

        if (fresh) {
            next.used = true;
            next.owner = t.owner;
            next.ns = t.ns;
            next.port = t.port;
            next.family = t.family;
            next.id_len = @intCast(t.id.len);
            @memcpy(next.id_buf[0..t.id.len], t.id);
            next.name_len = @intCast(name.len);
            @memcpy(next.name_buf[0..name.len], name);
            r.* = next;
        }
        login.* = .{ .token = token, .expires = now_ms +| login_ms };
        return url;
    }

    /// Judge the bytes buffered so far on one connection.
    pub fn admit(g: *Gate, buf: []const u8, a: std.mem.Allocator, now_ms: u64) error{OutOfMemory}!Admit {
        g.purge(now_ms);
        var store: [gateway.max_headers]gateway.Header = undefined;
        const head = switch (gateway.parseHead(buf, &store)) {
            .incomplete => return if (buf.len >= gateway.max_head) refuse(a, .head_too_large, false) else .more,
            .bad => return refuse(a, .bad_request, false),
            .ok => |h| h,
        };
        const is_head = std.mem.eql(u8, head.method, "HEAD");
        if (head.head_len > gateway.max_head) return refuse(a, .head_too_large, is_head);
        const req = Request.read(head) catch |err| return refuse(a, switch (err) {
            error.Malformed => .bad_request,
            error.BodyTooLarge => .body_too_large,
            error.Method => .method,
            error.ServiceWorker => .forbidden,
        }, is_head);
        // The request line is what `parseHead` accepted; 1.0 is not enough here.
        const line = buf[0..std.mem.indexOf(u8, buf, "\r\n").?];
        if (!std.mem.endsWith(u8, line, " HTTP/1.1")) return refuse(a, .bad_request, is_head);

        const route = for (&g.routes) |*r| {
            if (r.used and r.matches(req.host)) break r;
        } else return refuse(a, .no_preview, is_head);

        // Anyone else's page, a sibling preview included, is turned away
        // before anything of the request is used. SameSite cookies do not
        // separate siblings.
        if (req.origin) |o| if (!route.isOrigin(o)) return refuse(a, .forbidden, is_head);
        const same_origin = if (req.site) |s| std.mem.eql(u8, s, "same-origin") else false;
        const typed = if (req.site) |s| std.mem.eql(u8, s, "none") else false;
        const is_get = std.mem.eql(u8, head.method, "GET");
        const navigation = req.ws_key == null and eqlOpt(req.mode, "navigate") and eqlOpt(req.dest, "document");
        // A link in webmail or chat is followed from another site. The login
        // page grants nothing by itself: the token stays in the fragment, and
        // only this host's own page can post it.
        const followed = req.site != null and navigation and is_get and std.mem.eql(u8, head.target, login_path);
        if (req.site != null and !same_origin and !typed and !followed) return refuse(a, .forbidden, is_head);
        // Typed, pasted or bookmarked: no page caused it.
        const direct = typed and navigation and (is_head or is_get);

        if (req.reserved) {
            if (!std.mem.eql(u8, head.target, login_path) or req.ws_key != null) return refuse(a, .not_found, is_head);
            if (is_get) {
                if (!followed) return refuse(a, .forbidden, is_head);
                return loginPage(a, !typed and !same_origin);
            }
            if (!std.mem.eql(u8, head.method, "POST")) return refuse(a, .method, is_head);
            if (req.origin == null or !same_origin) return refuse(a, .forbidden, is_head);
            if (!eqlOpt(req.content_length, std.fmt.comptimePrint("{d}", .{relay.token_hex_len}))) return refuse(a, .bad_request, is_head);
            const body = buf[head.head_len..];
            if (body.len < relay.token_hex_len) return .more;
            if (body.len > relay.token_hex_len) return refuse(a, .bad_request, is_head);
            // Two session cookies are nobody's session.
            const held = credential(head.headers, route.cookieName()) catch null;
            return redeem(route, a, body, held orelse "", now_ms);
        }

        if (req.ws_key != null) {
            if (req.origin == null or typed) return refuse(a, .forbidden, is_head);
        } else if (!direct) {
            if (!same_origin) return refuse(a, .forbidden, is_head);
            if (!is_head and !is_get and req.origin == null) return refuse(a, .forbidden, is_head);
        }

        const cookie = credential(head.headers, route.cookieName()) catch return refuse(a, .bad_request, is_head);
        if (liveEntry(&route.sessions, cookie orelse "", now_ms) == null) return refuse(a, .signed_out, is_head);

        const id = try a.dupe(u8, route.id());
        errdefer a.free(id);
        const ws_key = if (req.ws_key) |k| try a.dupe(u8, k) else null;
        errdefer if (ws_key) |k| a.free(k);
        return .{ .forward = .{
            .id = id,
            .owner = route.owner,
            .ns = route.ns,
            .port = route.port,
            .family = route.family,
            .head = try rewrite(a, head, req, route.port, route.public),
            .head_len = head.head_len,
            .body_len = req.body_len,
            .is_head = is_head,
            .ws_key = ws_key,
        } };
    }

    /// Revoke everything issued for `id`.
    pub fn drop(g: *Gate, id: []const u8) void {
        if (g.find(id)) |r| r.clear();
    }

    fn find(g: *Gate, id: []const u8) ?*Route {
        for (&g.routes) |*r| if (r.used and std.mem.eql(u8, r.id(), id)) return r;
        return null;
    }

    /// Forget what has expired, and pecks with nothing left.
    fn purge(g: *Gate, now_ms: u64) void {
        for (&g.routes) |*r| {
            if (!r.used) continue;
            var any = false;
            for ([_][]Entry{ &r.logins, &r.sessions }) |entries| for (entries) |*e| {
                if (e.live(now_ms)) any = true else if (e.expires != 0) e.clear();
            };
            if (!any) r.clear();
        }
    }
};

fn freeSlot(entries: []Entry, now_ms: u64) ?*Entry {
    for (entries) |*e| if (!e.live(now_ms)) return e;
    return null;
}

/// The live entry that holds `presented`. Every slot is compared.
fn liveEntry(entries: []Entry, presented: []const u8, now_ms: u64) ?*Entry {
    if (presented.len != relay.token_hex_len) return null;
    var found: ?*Entry = null;
    for (entries) |*e| {
        const equal = relay.tokenEql(presented, &e.token);
        if (equal and e.live(now_ms)) found = e;
    }
    return found;
}

/// The slot closest to expiry; a free one comes before any live one.
fn soonest(entries: []Entry) *Entry {
    var best = &entries[0];
    for (entries[1..]) |*e| if (e.expires < best.expires) {
        best = e;
    };
    return best;
}

/// Spend a login link: one session, once. A browser that already holds a
/// session for this peck keeps its slot and gets a new cookie; when every
/// slot is taken, the one closest to expiry makes room.
fn redeem(route: *Route, a: std.mem.Allocator, presented: []const u8, cookie_held: []const u8, now_ms: u64) error{OutOfMemory}!Admit {
    const mine = liveEntry(&route.sessions, cookie_held, now_ms);
    const login = liveEntry(&route.logins, presented, now_ms) orelse {
        // Used or expired, but signed in already: the page may go on.
        // Nothing is granted, and the page is told so.
        if (mine != null) return respond(a, "200 OK", "default-src 'none'; ", "", "text/plain", "spent", false);
        return refuse(a, .bad_link, false);
    };
    const session = mine orelse soonest(&route.sessions);
    var token = relay.newToken();
    defer std.crypto.secureZero(u8, &token);
    var cookie_buf: [160]u8 = undefined;
    defer std.crypto.secureZero(u8, &cookie_buf);
    const cookie = std.fmt.bufPrint(&cookie_buf, "Set-Cookie: {s}={s};{s} HttpOnly; SameSite=Strict; Path=/\r\n", .{
        route.cookieName(),
        &token,
        if (route.public) " Secure;" else "",
    }) catch unreachable;
    const out = try respond(a, "200 OK", "default-src 'none'; ", cookie, "text/plain", "", false);
    session.* = .{ .token = token, .expires = now_ms +| session_ms };
    login.clear();
    return out;
}

// ---- request -------------------------------------------------------------------

/// The parts of a well formed head that admission looks at.
const Request = struct {
    host: []const u8,
    origin: ?[]const u8,
    site: ?[]const u8,
    mode: ?[]const u8,
    dest: ?[]const u8,
    content_length: ?[]const u8,
    body_len: u64,
    ws_key: ?[]const u8,
    /// The path is inside `/.pelican/`.
    reserved: bool,

    const ReadError = error{ Malformed, BodyTooLarge, Method, ServiceWorker };

    fn read(head: gateway.Head) ReadError!Request {
        if (std.mem.eql(u8, head.method, "CONNECT") or std.mem.eql(u8, head.method, "TRACE")) return error.Method;
        const hs = head.headers;
        var upgrading = false;
        for (hs) |h| {
            if (!isToken(h.name)) return error.Malformed;
            if (is(h.name, "transfer-encoding") or is(h.name, "expect")) return error.Malformed;
            if (is(h.name, "service-worker")) return error.ServiceWorker;
            if (!is(h.name, "connection")) continue;
            var it = std.mem.splitScalar(u8, h.value, ',');
            while (it.next()) |part| {
                const option = std.mem.trim(u8, part, " \t");
                if (option.len == 0) continue;
                if (!isToken(option) or endToEnd(option)) return error.Malformed;
                if (is(option, "upgrade")) upgrading = true;
            }
        }
        const dest = try one(hs, "sec-fetch-dest");
        if (eqlOpt(dest, "serviceworker")) return error.ServiceWorker;
        const content_length = try one(hs, "content-length");
        const body_len = if (content_length) |v| gateway.parseLength(v) orelse return error.Malformed else 0;
        if (body_len > max_body) return error.BodyTooLarge;
        // Repeats of these would let the dev server read another value.
        _ = try one(hs, "authorization");
        _ = try one(hs, "content-type");
        _ = try one(hs, "content-encoding");
        const version = try one(hs, "sec-websocket-version");
        const key = try one(hs, "sec-websocket-key");
        const upgrade = try one(hs, "upgrade");
        var ws_key: ?[]const u8 = null;
        if (upgrade != null or upgrading) {
            if (!upgrading or !std.ascii.eqlIgnoreCase(upgrade orelse "", "websocket")) return error.Malformed;
            if (!std.mem.eql(u8, head.method, "GET") or body_len != 0 or !eqlOpt(version, "13")) return error.Malformed;
            ws_key = key orelse return error.Malformed;
            if (!validKey(ws_key.?)) return error.Malformed;
        }
        return .{
            .host = try one(hs, "host") orelse return error.Malformed,
            .origin = try one(hs, "origin"),
            .site = try one(hs, "sec-fetch-site"),
            .mode = try one(hs, "sec-fetch-mode"),
            .dest = dest,
            .content_length = content_length,
            .body_len = body_len,
            .ws_key = ws_key,
            .reserved = try reservedPath(head.target),
        };
    }
};

fn is(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

fn eqlOpt(v: ?[]const u8, want: []const u8) bool {
    return std.mem.eql(u8, v orelse return false, want);
}

/// The value of a header that may appear once.
fn one(hs: []const gateway.Header, name: []const u8) error{Malformed}!?[]const u8 {
    var found: ?[]const u8 = null;
    for (hs) |h| {
        if (!is(h.name, name)) continue;
        if (found != null) return error.Malformed;
        found = h.value;
    }
    return found;
}

/// An RFC 9110 token.
fn isToken(s: []const u8) bool {
    for (s) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => {},
        else => return false,
    };
    return s.len > 0;
}

/// Fields that `Connection` has no business marking as hop-by-hop.
fn endToEnd(name: []const u8) bool {
    for ([_][]const u8{ "host", "origin", "cookie", "authorization", "content-length", "content-type", "content-encoding", "transfer-encoding", "expect", "service-worker" }) |n|
        if (is(name, n)) return true;
    return std.ascii.startsWithIgnoreCase(name, "sec-");
}

fn validKey(key: []const u8) bool {
    const Decoder = std.base64.standard.Decoder;
    var raw: [16]u8 = undefined;
    if ((Decoder.calcSizeForSlice(key) catch return false) != raw.len) return false;
    Decoder.decode(&raw, key) catch return false;
    return true;
}

/// Refuse targets that a server could read as another path or authority;
/// say whether the path, percent-decoded, is inside `/.pelican/`.
fn reservedPath(target: []const u8) error{Malformed}!bool {
    if (std.mem.indexOfScalar(u8, target, '#') != null) return error.Malformed;
    const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
    if (std.mem.startsWith(u8, path, "//") or std.mem.indexOfScalar(u8, path, '\\') != null) return error.Malformed;
    var buf: [gateway.max_head]u8 = undefined;
    var n: usize = 0;
    var i: usize = 0;
    while (i < path.len) : (n += 1) {
        const escaped: ?u8 = if (path[i] == '%' and i + 2 < path.len)
            std.fmt.parseInt(u8, path[i + 1 .. i + 3], 16) catch null
        else
            null;
        buf[n] = escaped orelse path[i];
        i += if (escaped != null) 3 else 1;
    }
    const decoded = buf[0..n];
    // A browser resolves dot segments itself, so none arrives honestly.
    var segments = std.mem.splitAny(u8, decoded, "/\\");
    while (segments.next()) |s| {
        if (std.mem.eql(u8, s, ".") or std.mem.eql(u8, s, "..")) return error.Malformed;
    }
    const prefix = "/.pelican";
    return std.ascii.startsWithIgnoreCase(decoded, prefix) and (decoded.len == prefix.len or decoded[prefix.len] == '/');
}

/// Lower or upper case LDH labels; no trailing dot, no port.
fn validDomain(domain: []const u8) bool {
    var labels = std.mem.splitScalar(u8, domain, '.');
    while (labels.next()) |l| {
        if (l.len == 0 or l.len > 63 or l[0] == '-' or l[l.len - 1] == '-') return false;
        for (l) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    }
    return true;
}

/// The one credential cookie, if any. Two of them is an error.
fn credential(hs: []const gateway.Header, name: []const u8) error{Duplicate}!?[]const u8 {
    var found: ?[]const u8 = null;
    for (hs) |h| {
        if (!is(h.name, "cookie")) continue;
        var it = std.mem.splitScalar(u8, h.value, ';');
        while (it.next()) |part| {
            const pair = std.mem.trim(u8, part, " \t");
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            if (!std.mem.eql(u8, pair[0..eq], name)) continue;
            if (found != null) return error.Duplicate;
            found = pair[eq + 1 ..];
        }
    }
    return found;
}

// ---- upstream head -------------------------------------------------------------

/// Never passed on: routing claims, hop-by-hop fields, and the ones written
/// afresh. `Cookie` is one of those: see `appCookie`. `Authorization` is the
/// dev server's own login and does pass.
fn stripped(name: []const u8) bool {
    for ([_][]const u8{
        "host",       "origin",    "cookie",      "cookie2",        "referer",        "forwarded",
        "via",        "x-real-ip", "x-client-ip", "true-client-ip", "x-rewrite-url",  "connection",
        "keep-alive", "te",        "trailer",     "upgrade",        "content-length", "http2-settings",
    }) |n| if (is(name, n)) return true;
    for ([_][]const u8{ "proxy-", "x-forwarded-", "x-original-", "cf-" }) |p|
        if (std.ascii.startsWithIgnoreCase(name, p)) return true;
    return false;
}

fn nominated(hs: []const gateway.Header, name: []const u8) bool {
    for (hs) |h| {
        if (!is(h.name, "connection")) continue;
        var it = std.mem.splitScalar(u8, h.value, ',');
        while (it.next()) |part| if (is(std.mem.trim(u8, part, " \t"), name)) return true;
    }
    return false;
}

/// A fresh head for the dev server, which sees only its own localhost.
fn rewrite(a: std.mem.Allocator, head: gateway.Head, req: Request, port: u16, public: bool) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.print(a, "{s} {s} HTTP/1.1\r\nHost: localhost:{d}\r\n", .{ head.method, head.target, port });
    if (req.origin != null) try out.print(a, "Origin: http://localhost:{d}\r\n", .{port});
    for (head.headers) |h| {
        if (stripped(h.name) or nominated(head.headers, h.name)) continue;
        try out.print(a, "{s}: {s}\r\n", .{ h.name, h.value });
    }
    var cookies = false;
    for (head.headers) |h| {
        if (!is(h.name, "cookie")) continue;
        var it = std.mem.splitScalar(u8, h.value, ';');
        while (it.next()) |part| {
            const pair = appCookie(std.mem.trim(u8, part, " \t"), public) orelse continue;
            try out.appendSlice(a, if (cookies) "; " else "Cookie: ");
            try out.appendSlice(a, pair);
            cookies = true;
        }
    }
    if (cookies) try out.appendSlice(a, "\r\n");
    if (req.content_length != null) try out.print(a, "Content-Length: {d}\r\n", .{req.body_len});
    try out.appendSlice(a, if (req.ws_key != null) "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n" else "Connection: close\r\n\r\n");
    return out.toOwnedSlice(a);
}

// ---- the dev server's cookies --------------------------------------------------

/// Printable ASCII: no control byte gets into a head.
fn printable(s: []const u8) bool {
    for (s) |c| if (c < 0x20 or c > 0x7e) return false;
    return true;
}

/// A cookie's value may hold UTF-8, but no control byte.
fn cookieValue(s: []const u8) bool {
    for (s) |c| if (c < 0x20 or c == 0x7f) return false;
    return true;
}

/// The dev server's own `name=value` in one pair a browser sent, or null for
/// every other cookie, the session's included.
fn appCookie(pair: []const u8, public: bool) ?[]const u8 {
    const prefix = if (public) app_prefix_public else app_prefix_local;
    if (!std.mem.startsWith(u8, pair, prefix)) return null;
    const own = pair[prefix.len..];
    const eq = std.mem.indexOfScalar(u8, own, '=') orelse return null;
    return if (isToken(own[0..eq]) and cookieValue(own[eq + 1 ..])) own else null;
}

/// Whether the request that begins with `head` asked for a local preview,
/// whose name is one label under `.localhost`; a public one has two more.
pub fn isLocalRequest(head: []const u8) bool {
    var store: [gateway.max_headers]gateway.Header = undefined;
    const parsed = switch (gateway.parseHead(head, &store)) {
        .ok => |h| h,
        else => return false,
    };
    const host = (one(parsed.headers, "host") catch return false) orelse return false;
    const name = host[0 .. std.mem.indexOfScalar(u8, host, ':') orelse host.len];
    return std.ascii.endsWithIgnoreCase(name, ".localhost") and std.mem.count(u8, name, ".") == 1;
}

/// A dev server's `Set-Cookie` value as the browser may have it, written into
/// `out`; null drops the cookie. The name gets the reserved prefix, `Domain`
/// goes, and of the other attributes only well formed ones stay.
pub fn rewriteSetCookie(value: []const u8, public: bool, out: *[max_set_cookie]u8) ?[]const u8 {
    var parts = std.mem.splitScalar(u8, value, ';');
    const pair = parts.next().?;
    const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return null;
    const name = std.mem.trim(u8, pair[0..eq], " \t");
    const data = std.mem.trim(u8, pair[eq + 1 ..], " \t");
    const prefix = if (public) app_prefix_public else app_prefix_local;
    if (!isToken(name) or !cookieValue(data) or prefix.len + name.len + data.len > max_cookie_pair) return null;

    var path: ?[]const u8 = null;
    var max_age: ?[]const u8 = null;
    var expires: ?[]const u8 = null;
    var same_site: ?[]const u8 = null;
    // `__Host-` requires Secure.
    var secure = public;
    var http_only = false;
    var partitioned = false;
    while (parts.next()) |part| {
        const at = std.mem.indexOfScalar(u8, part, '=') orelse part.len;
        const key = std.mem.trim(u8, part[0..at], " \t");
        const v = std.mem.trim(u8, part[@min(at + 1, part.len)..], " \t");
        if (v.len > max_cookie_attribute or !printable(v)) continue;
        if (is(key, "secure")) {
            secure = true;
        } else if (is(key, "httponly")) {
            http_only = true;
        } else if (is(key, "partitioned")) {
            partitioned = true;
        } else if (is(key, "path")) {
            if (std.mem.startsWith(u8, v, "/")) path = v;
        } else if (is(key, "max-age")) {
            const digits = v[@intFromBool(std.mem.startsWith(u8, v, "-"))..];
            if (digits.len > 0 and digits.len <= 18 and for (digits) |c| {
                if (!std.ascii.isDigit(c)) break false;
            } else true) max_age = v;
        } else if (is(key, "expires")) {
            if (v.len > 0 and v.len <= 64 and for (v) |c| {
                if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, " ,:-+", c) == null) break false;
            } else true) expires = v;
        } else if (is(key, "samesite")) {
            for ([_][]const u8{ "Strict", "Lax", "None" }) |known| {
                if (is(v, known)) same_site = known;
            }
        }
    }
    // `__Host-` allows no Path but `/`, so with a domain the app's own Path is
    // widened to the whole preview: two of its cookies that differ only by
    // Path become one. Locally its Path stays.
    if (public) path = "/";

    var w: std.Io.Writer = .fixed(out);
    w.print("{s}{s}={s}", .{ prefix, name, data }) catch return null;
    if (path) |v| w.print("; Path={s}", .{v}) catch return null;
    if (secure) w.writeAll("; Secure") catch return null;
    if (http_only) w.writeAll("; HttpOnly") catch return null;
    if (same_site) |v| w.print("; SameSite={s}", .{v}) catch return null;
    if (max_age) |v| w.print("; Max-Age={s}", .{v}) catch return null;
    if (expires) |v| w.print("; Expires={s}", .{v}) catch return null;
    if (partitioned and secure) w.writeAll("; Partitioned") catch return null;
    return w.buffered();
}

// ---- replies -------------------------------------------------------------------

const Refusal = enum {
    bad_request,
    signed_out,
    bad_link,
    forbidden,
    not_found,
    no_preview,
    method,
    body_too_large,
    head_too_large,
};

fn refuse(a: std.mem.Allocator, why: Refusal, is_head: bool) error{OutOfMemory}!Admit {
    const status: []const u8, const text: []const u8 = switch (why) {
        .bad_request => .{ "400 Bad Request", "This preview cannot pass that request on.\n" },
        .signed_out => .{ "401 Unauthorized", "Not signed in to this preview. Open a new preview link.\n" },
        .bad_link => .{ "401 Unauthorized", "This preview link was used or has expired.\n" },
        .forbidden => .{ "403 Forbidden", "Refused. Open the preview address directly.\n" },
        .not_found => .{ "404 Not Found", "Not found.\n" },
        .no_preview => .{ "404 Not Found", "No preview here.\n" },
        .method => .{ "405 Method Not Allowed", "Method not allowed.\n" },
        .body_too_large => .{ "413 Content Too Large", "Request body too large for a preview.\n" },
        .head_too_large => .{ "431 Request Header Fields Too Large", "Request headers too large.\n" },
    };
    return respond(a, status, "default-src 'none'; ", "", "text/plain; charset=utf-8", text, is_head);
}

/// A complete response. Nothing here is cached, framed or referred from.
fn respond(a: std.mem.Allocator, status: []const u8, csp: []const u8, extra: []const u8, content_type: []const u8, body: []const u8, is_head: bool) error{OutOfMemory}!Admit {
    return .{ .reply = try std.fmt.allocPrint(a, "HTTP/1.1 {s}\r\n" ++
        "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n" ++
        "X-Frame-Options: DENY\r\nContent-Security-Policy: {s}frame-ancestors 'none'\r\n{s}" ++
        "Content-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ status, csp, extra, content_type, body.len, if (is_head) "" else body }) };
}

/// The token is in the URL fragment, which the browser never sends: the page
/// removes it from the address bar and posts it. The fetch keeps its default
/// "cors" mode on purpose: in "same-origin" mode, no-referrer would make the
/// browser send `Origin: null`. `away`: another site led here. Any site can
/// do that with a made-up token, so a spent link then waits for a click.
fn loginPage(a: std.mem.Allocator, away: bool) error{OutOfMemory}!Admit {
    const nonce = relay.newToken();
    var csp_buf: [192]u8 = undefined;
    const csp = std.fmt.bufPrint(&csp_buf, "default-src 'none'; script-src 'nonce-{s}'; connect-src 'self'; base-uri 'none'; form-action 'none'; ", .{&nonce}) catch unreachable;
    const body = try std.fmt.allocPrint(a,
        \\<!doctype html>
        \\<meta charset="utf-8">
        \\<meta name="viewport" content="width=device-width,initial-scale=1">
        \\<title>Preview</title>
        \\<p id="s">Opening the preview...</p>
        \\<script nonce="{s}">
        \\(() => {{
        \\  const token = location.hash.slice(1);
        \\  history.replaceState(null, '', location.pathname);
        \\  const away = {};
        \\  const say = text => {{ const s = document.getElementById('s'); s.textContent = text; return s; }};
        \\  const fail = () => say('This preview link did not work. Ask for a new one.');
        \\  const offer = () => {{ const l = document.createElement('a'); l.href = '/'; l.textContent = 'Open the preview'; say('This preview link was used or has expired. You are still signed in. ').append(l); }};
        \\  if (!/^[0-9a-f]{{64}}$/.test(token)) return fail();
        \\  fetch('/.pelican/login', {{method:'POST', credentials:'same-origin', body:token}})
        \\    .then(async r => {{ if (!r.ok) fail(); else if (away && await r.text() === 'spent') offer(); else location.replace('/'); }}, fail);
        \\}})();
        \\</script>
        \\
    , .{ &nonce, away });
    defer a.free(body);
    return respond(a, "200 OK", csp, "", "text/html; charset=utf-8", body, false);
}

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
    /// The login POST of a browser that sends the cookie it already has.
    fn loginWith(t: *T, b: Browser, token: []const u8) []const u8 {
        return t.fmt("POST /.pelican/login HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nSec-Fetch-Site: same-origin\r\nCookie: {s}\r\nContent-Length: 64\r\n\r\n{s}", .{ b.host, b.origin, b.cookie, token });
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

/// The `name=value` a reply sets, if it sets one.
fn cookieOf(reply: []const u8) ?[]const u8 {
    const at = (std.mem.indexOf(u8, reply, "Set-Cookie: ") orelse return null) + "Set-Cookie: ".len;
    return reply[at..std.mem.indexOfScalarPos(u8, reply, at, ';').?];
}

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
    try testing.expect(long.len < max_buffered);
    try testing.expectEqual(431, try t.status(t.fmt("GET /{s} HTTP/1.1\r\n\r\n", .{long[5..]}), 2000));
}

test "preview auth: the upstream bytes are exact and carry neither secret" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const secret = b.cookie["__Host-pelican=".len..];

    const sent = t.fmt("POST /api/x?q=1&r=%20 HTTP/1.1\r\nHost: {s}:443\r\nOrigin: {s}\r\n" ++
        "Sec-Fetch-Site: same-origin\r\nCookie: theme=dark; {s}\r\nAuthorization: Bearer app-token\r\nProxy-Authorization: Basic eDp5\r\n" ++
        "Referer: {s}/page\r\nForwarded: for=1.2.3.4\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Host: evil.test\r\nX-Real-IP: 1.2.3.4\r\n" ++
        "Via: 1.1 edge\r\nX-Original-URL: /admin\r\nX-Rewrite-URL: /admin\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nTrailer: X\r\n" ++
        "Connection: keep-alive, X-Hop\r\nX-Hop: 1\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n" ++
        "Next-Action: abc123\r\nRSC: 1\r\nAccept: */*\r\n\r\n{{}}", .{ b.host, b.origin, b.cookie, b.origin });
    const f = (try t.send(sent, 2000)).forward;
    try testing.expectEqualStrings("POST /api/x?q=1&r=%20 HTTP/1.1\r\nHost: localhost:5173\r\nOrigin: http://localhost:5173\r\n" ++
        "Sec-Fetch-Site: same-origin\r\nAuthorization: Bearer app-token\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n" ++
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

    // Only a top-level visit gets it.
    for ([_][]const u8{
        "",
        "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n",
        "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: document\r\n",
        "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n",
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

test "preview auth: a new link always signs a browser in, however many came before" {
    var t = T.init();
    defer t.deinit();
    // One browser: each login reuses its own slot and ends its old cookie.
    const other = try t.signIn(web, 500);
    var b = try t.signIn(web, 1000);
    for (0..2 * max_sessions) |i| {
        const u = try t.url(web, 2000 + i);
        const r = (try t.send(t.loginWith(b, u[u.len - 64 ..]), 2000 + i)).reply;
        try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
        const old = b;
        b.cookie = cookieOf(r).?;
        try testing.expectEqual(401, try t.status(t.get(old, "/"), 2000 + i));
        try testing.expectEqual(0, try t.status(t.get(b, "/"), 2000 + i));
    }
    // It took no one else's slot.
    try testing.expectEqual(0, try t.status(t.get(other, "/"), 3000));

    // Many browsers: the one closest to expiry makes room.
    t.gate.drop("web-1a2b");
    var all: [max_sessions + 1]Browser = undefined;
    // Slot order is not age order: the oldest is not the first slot.
    for (&all, 0..) |*s, i| s.* = try t.signIn(web, if (i == 3) 1000 else 2000 + i);
    try testing.expectEqual(401, try t.status(t.get(all[3], "/"), 5000));
    for (all, 0..) |s, i| if (i != 3) try testing.expectEqual(0, try t.status(t.get(s, "/"), 5000));
}

test "preview auth: a spent link in a signed-in browser goes on, and grants nothing" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const u = try t.url(web, 2000);
    const expired = u[u.len - 64 ..];
    for ([_][]const u8{ b.token, expired }) |token| {
        const r = (try t.send(t.loginWith(b, token), 2000 + login_ms)).reply;
        try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 200 "));
        try testing.expect(std.mem.endsWith(u8, r, "\r\n\r\nspent"));
        try testing.expectEqual(null, cookieOf(r));
    }
    try testing.expectEqual(0, try t.status(t.get(b, "/"), 2000 + login_ms));
    // Without a live session it is still refused.
    var none = b;
    none.cookie = "__Host-pelican=" ++ "0" ** 64;
    try testing.expectEqual(401, try t.status(t.loginWith(none, b.token), 3000));
    try testing.expectEqual(401, try t.status(t.login(b.host, b.origin, b.token), 3000));
    // Nor an expired one, while another browser keeps the preview open.
    _ = try t.signIn(web, 10_000);
    try testing.expectEqual(401, try t.status(t.loginWith(b, b.token), 1000 + session_ms));
    // Another peck's session does not count.
    const p = try t.signIn(api, 1000);
    var cross = p;
    cross.cookie = b.cookie;
    try testing.expectEqual(401, try t.status(t.loginWith(cross, b.token), 3000));
}

test "preview auth: a link followed from another site opens the login page only" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const nav = "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";
    for ([_][]const u8{ "cross-site", "same-site", "same-origin", "none" }) |site|
        try testing.expectEqual(200, try t.status(t.fmt("GET /.pelican/login HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: {s}\r\n{s}\r\n", .{ b.host, site, nav }), 2000));
    const cross = "Sec-Fetch-Site: cross-site\r\n" ++ nav;
    try testing.expectEqual(403, try t.status(t.with(b, "GET /", cross), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /.pelican/login?x=1", cross), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "HEAD /.pelican/login", cross), 2000));
    try testing.expectEqual(403, try t.status(t.with(b, "GET /.pelican/login", cross ++ "Origin: https://evil.test\r\n"), 2000));
    // The POST stays same-origin only.
    const u = try t.url(web, 2000);
    for ([_][]const u8{ "cross-site", "same-site", "none" }) |site|
        try testing.expectEqual(403, try t.status(t.fmt("POST /.pelican/login HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nSec-Fetch-Site: {s}\r\n{s}Content-Length: 64\r\n\r\n{s}", .{ b.host, b.origin, site, nav, u[u.len - 64 ..] }), 2000));
}

test "preview auth: only the dev server's own cookies reach it, never the session's" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const secret = b.cookie["__Host-pelican=".len..];
    const same = "Sec-Fetch-Site: same-origin\r\n";

    const f = (try t.send(t.fmt("GET / HTTP/1.1\r\nHost: {s}\r\n{s}Cookie: theme=dark; {s}; __Host-pk-sid=a=1; pk-local=2; __host-pk-case=3\r\n" ++
        "Cookie:  __Host-pk-__Host-pelican=mine ; __Host-pk-=empty; __Host-pk-a b=1; __Host-pk-bare; __Host-pk-q=\"x y\"\r\n\r\n", .{ b.host, same, b.cookie }), 2000)).forward;
    try testing.expect(std.mem.indexOf(u8, f.head, "\r\nCookie: sid=a=1; __Host-pelican=mine; q=\"x y\"\r\n") != null);
    try testing.expectEqual(1, std.mem.count(u8, f.head, "Cookie"));
    try testing.expect(std.mem.indexOf(u8, f.head, secret) == null);

    const p = try t.signIn(api, 1000);
    const g = (try t.send(t.fmt("GET / HTTP/1.1\r\nHost: {s}\r\n{s}Cookie: {s}; pk-sid=1; __Host-pk-no=2; other=3; pk-pelican-local=app\r\n\r\n", .{ p.host, same, p.cookie }), 2000)).forward;
    try testing.expect(std.mem.indexOf(u8, g.head, "\r\nCookie: sid=1; pelican-local=app\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, g.head, p.cookie["pelican-local=".len..]) == null);

    // One Authorization, as the dev server would read it.
    try testing.expectEqual(400, try t.status(t.with(b, "GET /", same ++ "Authorization: a\r\nAuthorization: b\r\n"), 2000));
}

test "preview auth: only a login page reached from another site waits for a click" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    const nav = "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";
    for ([_]struct { []const u8, []const u8 }{
        .{ "cross-site", "const away = true;" },
        .{ "same-site", "const away = true;" },
        // A terminal or chat app, a pasted address, the preview's own page.
        .{ "none", "const away = false;" },
        .{ "same-origin", "const away = false;" },
    }) |c| {
        const page = (try t.send(t.fmt("GET /.pelican/login HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: {s}\r\n{s}\r\n", .{ b.host, c[0], nav }), 2000)).reply;
        try testing.expect(std.mem.indexOf(u8, page, c[1]) != null);
        try testing.expect(std.mem.indexOf(u8, page, "away && await r.text() === 'spent'") != null);
    }
    // A link that still works signs in without saying it was spent.
    const u = try t.url(web, 2000);
    const r = (try t.send(t.loginWith(b, u[u.len - 64 ..]), 2000)).reply;
    try testing.expect(std.mem.endsWith(u8, r, "\r\n\r\n"));
}

test "preview auth: UTF-8 in an app cookie's value goes both ways, control bytes do not" {
    var t = T.init();
    defer t.deinit();
    const b = try t.signIn(web, 1000);
    var buf: [max_set_cookie]u8 = undefined;
    try testing.expectEqualStrings("__Host-pk-name=Jos\xc3\xa9 \x80\xff; Path=/; Secure", rewriteSetCookie("name=Jos\xc3\xa9 \x80\xff", true, &buf).?);
    const head = (try t.send(t.fmt("GET / HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: same-origin\r\nCookie: {s}; __Host-pk-name=Jos\xc3\xa9; __Host-pk-n\xc3\xa9=1\r\n\r\n", .{ b.host, b.cookie }), 2000)).forward.head;
    try testing.expect(std.mem.indexOf(u8, head, "\r\nCookie: name=Jos\xc3\xa9\r\n") != null);
    for ([_][]const u8{ "a=\x00", "a=\x1f", "a=\x7f", "a=x\ty", "n\xc3\xa9=1" }) |bad|
        try testing.expectEqual(null, rewriteSetCookie(bad, true, &buf));
}

test "preview auth: a dev server's Set-Cookie is moved out of the session's way" {
    var buf: [max_set_cookie]u8 = undefined;
    const public = [_][2][]const u8{
        .{ "sid=abc; Path=/; HttpOnly; SameSite=lax", "__Host-pk-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax" },
        // `__Host-` allows no other Path and no Domain.
        .{ "sid=abc; Domain=example.com; Path=/app; Max-Age=60", "__Host-pk-sid=abc; Path=/; Secure; Max-Age=60" },
        .{ "sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=-1", "__Host-pk-sid=; Path=/; Secure; Max-Age=-1; Expires=Thu, 01 Jan 1970 00:00:00 GMT" },
        .{ "__Host-pelican=evil; Secure; Path=/", "__Host-pk-__Host-pelican=evil; Path=/; Secure" },
        .{ "  __HOST-PELICAN \t = evil ", "__Host-pk-__HOST-PELICAN=evil; Path=/; Secure" },
        .{ "pelican-local=evil", "__Host-pk-pelican-local=evil; Path=/; Secure" },
        .{ "__Host-pk-sid=1", "__Host-pk-__Host-pk-sid=1; Path=/; Secure" },
        .{ "a=__Host-pelican=x; Partitioned", "__Host-pk-a=__Host-pelican=x; Path=/; Secure; Partitioned" },
        // Bad attributes are left out.
        .{ "a=1; Max-Age=1x; SameSite=Nope; Expires=<script>; Priority=High; Bogus; Path=nope", "__Host-pk-a=1; Path=/; Secure" },
    };
    for (public) |c| try testing.expectEqualStrings(c[1], rewriteSetCookie(c[0], true, &buf).?);
    try testing.expectEqualStrings("pk-sid=1; Path=/app; HttpOnly", rewriteSetCookie("sid=1; Domain=localhost; Path=/app; HttpOnly", false, &buf).?);
    try testing.expectEqualStrings("pk-sid=1", rewriteSetCookie("sid=1", false, &buf).?);
    try testing.expectEqualStrings("pk-sid=1; Secure; SameSite=None", rewriteSetCookie("sid=1; samesite=NONE; secure", false, &buf).?);

    for ([_][]const u8{
        "",                       "=",      "=__Host-pelican=x", "__Host-pelican",
        " =x",                    "a b=1",  "a\tb=1",            "a\x00=1",
        "a=1\r\nSet-Cookie: b=2", "a=\x01", "a=\t1\t2",          "a=\x7f",
        "a(=1",                   "a,b=1",  "\"a\"=1",           "a=" ++ "v" ** 4096,
        "n" ** 4096 ++ "=1",
    }) |bad| for ([_]bool{ true, false }) |is_public|
        try testing.expectEqual(null, rewriteSetCookie(bad, is_public, &buf));
    // The longest that a browser still takes, prefix included.
    const longest = "a=" ++ "v" ** (4096 - "__Host-pk-a".len);
    try testing.expect(rewriteSetCookie(longest ++ "; Path=/" ++ "x" ** 4000 ++ "; SameSite=Strict; HttpOnly; Max-Age=999999999; Expires=Thu, 01 Jan 1970 00:00:00 GMT", false, &buf) != null);
    try testing.expectEqual(null, rewriteSetCookie(longest ++ "v", true, &buf));
}
