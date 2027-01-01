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
const policy = @import("policy.zig");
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
    /// Plain http to this IP literal is allowed (a `local` provider at an
    /// address the operator wrote down; no name, so no DNS rebinding).
    plain_ok: bool = false,
    /// https: the operator allowed a loopback / private / link-local
    /// address (`allow_private = true`); refused otherwise (dx-secrets r1).
    allow_private: bool = false,
};

pub const UpstreamError = error{ BadUpstream, PlainHttpRefused };

/// `https://host[:port][/prefix]`, or `http://` to a loopback host when
/// `allow_http_loopback` (tests against a local mock). Slices borrow `url`.
pub fn parseUpstream(url: []const u8, allow_http_loopback: bool) UpstreamError!Upstream {
    return parseUpstreamWith(url, allow_http_loopback, false);
}

/// `parseUpstream`; `allow_http_literal`: plain http also to an IP
/// literal (dx-secrets `local` providers: only the configured address).
pub fn parseUpstreamWith(url: []const u8, allow_http_loopback: bool, allow_http_literal: bool) UpstreamError!Upstream {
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
    const literal = if (IpAddress.parse(host, port)) |_| true else |_| false;
    if (!is_tls and allow_http_literal and literal) return .{ .tls = false, .host = host, .port = port, .prefix = prefix, .plain_ok = true };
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
/// Longest wire form of a key (percent-encoded: 3 bytes per byte, or a
/// header value with its scheme).
pub const max_form = 3 * max_key + 128;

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
    forbidden = 403,
    not_found = 404,
    request_timeout = 408,
    payload_too_large = 413,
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
            .forbidden => "Forbidden",
            .not_found => "Not Found",
            .request_timeout => "Request Timeout",
            .payload_too_large => "Content Too Large",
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

/// How the real credential goes upstream (dx-secrets: per provider).
pub const AuthStyle = union(enum) {
    /// `x-api-key: <key>` (Anthropic).
    x_api_key,
    /// `Authorization: Bearer <key>`.
    bearer,
    /// No credential (a local endpoint).
    none,
    /// `<Name>: <key>` (e.g. `x-goog-api-key`).
    header: []const u8,
    /// `?<param>=<key>` appended to the query (percent-encoded).
    query: []const u8,
    /// `Authorization: Basic base64(<user>:<key>)` (git over HTTPS).
    basic: []const u8,
};

/// Longest key a `basic` route carries (base64 grows it by a third).
pub const max_basic_key = 4096;

pub const Route = struct {
    upstream: Upstream,
    /// The real credential (owned by the Gateway).
    key: []const u8,
    style: AuthStyle,
    /// Non-secret request headers the operator adds (client copies of the
    /// same names are dropped).
    extra_headers: []const Header = &.{},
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

/// Path and query ("" or "?...") of a route's rest.
pub fn splitQuery(rest: []const u8) struct { path: []const u8, query: []const u8 } {
    const q = std.mem.indexOfScalar(u8, rest, '?') orelse rest.len;
    return .{ .path = rest[0..q], .query = rest[q..] };
}

/// A path matched literally, never normalized: absolute, no empty, "." or
/// ".." segment, no backslash, no percent-encoded '/', '\', '.' or NUL
/// (each would let one spelling reach another endpoint upstream).
pub fn canonicalPath(p: []const u8) bool {
    if (p.len < 2 or p[0] != '/') return false;
    if (std.mem.indexOfScalar(u8, p, '\\') != null) return false;
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, p, i, '%')) |at| : (i = at + 1) {
        if (at + 2 >= p.len) return false;
        const enc = p[at + 1 .. at + 3];
        for ([_][]const u8{ "2f", "5c", "2e", "00" }) |bad| if (std.ascii.eqlIgnoreCase(enc, bad)) return false;
    }
    var it = std.mem.splitScalar(u8, p[1..], '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

const Allowed = struct { method: []const u8, path: []const u8, one_more: bool = false };
/// The calls the CLIs make (Claude Code 2.1, codex 0.171: request logs and
/// the binaries' strings). Paths after the provider prefix.
const anthropic_calls = [_]Allowed{
    .{ .method = "POST", .path = "/v1/messages" },
    .{ .method = "POST", .path = "/v1/messages/count_tokens" },
    .{ .method = "GET", .path = "/v1/models" },
    .{ .method = "GET", .path = "/v1/models", .one_more = true },
};
const openai_calls = [_]Allowed{
    .{ .method = "POST", .path = "/responses" },
    .{ .method = "POST", .path = "/responses/compact" },
    .{ .method = "GET", .path = "/models" },
    .{ .method = "GET", .path = "/models", .one_more = true },
};

/// Whether `method` on the canonical `path` (after the provider prefix) is
/// a call the gateway forwards: the built-in list, or an operator
/// `[agents.gateway] extra_paths` entry ("METHOD /anthropic/<path>" or
/// "METHOD /openai/v1/<path>", exact).
fn allowedList(list: []const Allowed, method: []const u8, path: []const u8) bool {
    for (list) |e| {
        if (!std.mem.eql(u8, method, e.method)) continue;
        if (!e.one_more) {
            if (std.mem.eql(u8, path, e.path)) return true;
        } else if (path.len > e.path.len + 1 and std.mem.startsWith(u8, path, e.path) and path[e.path.len] == '/' and
            std.mem.indexOfScalar(u8, path[e.path.len + 1 ..], '/') == null) return true;
    }
    return false;
}

pub fn allowedCall(provider: Provider, method: []const u8, path: []const u8, extra: []const []const u8) bool {
    const list: []const Allowed = switch (provider) {
        .anthropic => &anthropic_calls,
        .openai => &openai_calls,
    };
    if (allowedList(list, method, path)) return true;
    const prefix = switch (provider) {
        .anthropic => anthropic_prefix,
        .openai => openai_prefix,
    };
    for (extra) |x| {
        const sp = std.mem.indexOfScalar(u8, x, ' ') orelse continue;
        const xp = x[sp + 1 ..];
        if (std.mem.eql(u8, x[0..sp], method) and std.mem.startsWith(u8, xp, prefix) and std.mem.eql(u8, xp[prefix.len..], path)) return true;
    }
    return false;
}

/// An `extra_paths` entry: "METHOD /anthropic/<path>" or "METHOD
/// /openai/v1/<path>", upper-case method, canonical path, no query.
pub fn validExtraPath(x: []const u8) bool {
    const sp = std.mem.indexOfScalar(u8, x, ' ') orelse return false;
    if (sp == 0) return false;
    for (x[0..sp]) |c| if (!std.ascii.isUpper(c)) return false;
    const r = routeOf(x[sp + 1 ..]) orelse return false;
    if (r.provider != .anthropic) return false;
    return std.mem.indexOfScalar(u8, r.rest, '?') == null and canonicalPath(r.rest);
}

// ---- provider table (dx-secrets) ---------------------------------------------

/// The OpenAI chat-completions dialect (OpenRouter, GLM, Gemini's
/// OpenAI-compatible endpoint, local servers).
const chat_calls = [_]Allowed{
    .{ .method = "POST", .path = "/chat/completions" },
    .{ .method = "POST", .path = "/completions" },
    .{ .method = "POST", .path = "/embeddings" },
    .{ .method = "GET", .path = "/models" },
    .{ .method = "GET", .path = "/models", .one_more = true },
};

/// Allowlist presets: the built-in CLIs' calls, the chat dialect, any
/// canonical path, or git smart-HTTP.
pub const Calls = enum { anthropic, openai, openai_chat, any, git };
/// Error bodies the gateway writes: Anthropic's or OpenAI's shape.
pub const ErrStyle = enum { anthropic, openai };
/// `/p/<provider>/`, `/git/<secret>/<host>/`, `/h/<secret>/<host>/`.
pub const RouteKind = enum { api, git, header };

/// One provider (or git / header secret) the gateway serves.
pub const ProviderRoute = struct {
    name: []const u8,
    kind: RouteKind = .api,
    /// git / header: only `tls`, the key and the style are used; the host
    /// comes from the request path (one of `hosts`).
    route: Route,
    calls: Calls = .openai_chat,
    /// More calls, "METHOD /path" after the provider root, exact.
    extra_calls: []const []const u8 = &.{},
    errors: ErrStyle = .openai,
    /// Token usage read from responses (budgets, metering); false: the
    /// requests are counted only.
    meter: bool = true,
    /// The request body's top-level output cap ("" = the provider has
    /// none the gateway knows: token budgets reserve `default_reserve`).
    cap_field: []const u8 = "",
    /// Without the field the provider may produce the model's maximum:
    /// under a budget the field is inserted (jf2-chaos2; a Content-Length
    /// body is buffered and sent with its new length, jf2-cl).
    cap_insert: bool = false,
    /// Allowed top-level "model" values (empty = any).
    models: []const []const u8 = &.{},
    /// git / header: the `host[:port]` a request may name.
    hosts: []const []const u8 = &.{},
    /// Budget and metering scopes (provider, project, instance).
    scopes: []const *Ledger.Entry = &.{},
    /// The v0.2 built-in this is (its `[agents.gateway] extra_paths`).
    builtin: ?Provider = null,
    /// Every wire form of this route's key the gateway itself produces (the
    /// raw key, base64 of a Basic credential, the percent-encoded query
    /// value, the full header value): scrubbed from its responses, set by
    /// the gateway (`wireForms`).
    forms: []const []const u8 = &.{},
};

/// A request target split by route: the provider (or secret) name, the
/// host for git / header routes, and the rest after the route prefix.
pub const Target = struct { kind: RouteKind, name: []const u8, host: []const u8 = "", rest: []const u8, builtin: ?Provider = null };

/// `[a-z][a-z0-9-]{0,31}`: provider and secret names.
pub fn validName(n: []const u8) bool {
    if (n.len == 0 or n.len > 32 or !std.ascii.isLower(n[0])) return false;
    for (n) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-')) return false;
    return true;
}

pub fn targetOf(target: []const u8) ?Target {
    if (routeOf(target)) |r| return .{ .kind = .api, .name = @tagName(r.provider), .rest = r.rest, .builtin = r.provider };
    inline for (.{ .{ "/p/", RouteKind.api }, .{ "/git/", RouteKind.git }, .{ "/h/", RouteKind.header } }) |p| {
        if (std.mem.startsWith(u8, target, p[0])) {
            const after = target[p[0].len..];
            const e = std.mem.indexOfAny(u8, after, "/?") orelse after.len;
            const name = after[0..e];
            if (!validName(name)) return null;
            var rest = after[e..];
            if (p[1] == .api) {
                const bi: ?Provider = if (std.mem.eql(u8, name, "anthropic")) .anthropic else if (std.mem.eql(u8, name, "openai")) .openai else null;
                return .{ .kind = .api, .name = name, .rest = rest, .builtin = bi };
            }
            if (rest.len == 0 or rest[0] != '/') return null;
            rest = rest[1..];
            const he = std.mem.indexOfAny(u8, rest, "/?") orelse rest.len;
            if (he == 0) return null;
            return .{ .kind = p[1], .name = name, .host = rest[0..he], .rest = rest[he..] };
        }
    }
    return null;
}

/// git smart-HTTP: ref discovery and the two pack services, nothing else
/// (no dumb-HTTP object fetches, no LFS).
pub fn gitCall(method: []const u8, path: []const u8, query: []const u8) bool {
    if (std.mem.eql(u8, method, "GET")) {
        const s = "/info/refs";
        if (path.len <= s.len or !std.mem.endsWith(u8, path, s)) return false;
        return std.mem.eql(u8, query, "?service=git-upload-pack") or std.mem.eql(u8, query, "?service=git-receive-pack");
    }
    if (!std.mem.eql(u8, method, "POST") or query.len != 0) return false;
    inline for (.{ "/git-upload-pack", "/git-receive-pack" }) |s| {
        if (path.len > s.len and std.mem.endsWith(u8, path, s)) return true;
    }
    return false;
}

/// Whether this route forwards `method` on the canonical `path` (+ query).
pub fn allowedFor(p: *const ProviderRoute, method: []const u8, path: []const u8, query: []const u8, legacy_extra: []const []const u8) bool {
    switch (p.calls) {
        .anthropic => if (allowedList(&anthropic_calls, method, path)) return true,
        .openai => if (allowedList(&openai_calls, method, path)) return true,
        .openai_chat => if (allowedList(&chat_calls, method, path)) return true,
        .any => return true,
        .git => return gitCall(method, path, query),
    }
    if (p.builtin) |b| if (allowedCall(b, method, path, legacy_extra)) return true;
    for (p.extra_calls) |x| {
        const sp = std.mem.indexOfScalar(u8, x, ' ') orelse continue;
        if (std.mem.eql(u8, x[0..sp], method) and std.mem.eql(u8, x[sp + 1 ..], path)) return true;
    }
    return false;
}

/// A `calls` entry of a provider table: "METHOD /path", upper-case
/// method, canonical path, no query.
pub fn validCall(x: []const u8) bool {
    const sp = std.mem.indexOfScalar(u8, x, ' ') orelse return false;
    if (sp == 0) return false;
    for (x[0..sp]) |c| if (!std.ascii.isUpper(c)) return false;
    const p = x[sp + 1 ..];
    return std.mem.indexOfScalar(u8, p, '?') == null and canonicalPath(p);
}

/// A top-level JSON string member's value (no escapes inside; null when
/// absent, not a string, or escaped: the caller refuses what it cannot
/// read exactly).
pub fn topString(field: []const u8, body: []const u8) ?[]const u8 {
    var depth: u32 = 0;
    var i: usize = 0;
    var expect_key = false;
    while (i < body.len) : (i += 1) {
        const c = body[i];
        switch (c) {
            '{', '[' => {
                depth += 1;
                expect_key = c == '{' and depth == 1;
            },
            '}', ']' => depth -|= 1,
            ',' => expect_key = depth == 1,
            '"' => {
                const start = i + 1;
                var j = start;
                var esc = false;
                while (j < body.len and body[j] != '"') : (j += 1) {
                    if (body[j] == '\\') {
                        esc = true;
                        j += 1;
                    }
                }
                if (j >= body.len) return null;
                const s = body[start..j];
                i = j;
                if (depth == 1 and expect_key) {
                    expect_key = false;
                    if (esc or !std.mem.eql(u8, s, field)) continue;
                    // ':' then the value.
                    var k = j + 1;
                    while (k < body.len and (body[k] == ' ' or body[k] == '\t' or body[k] == '\n' or body[k] == '\r')) k += 1;
                    if (k >= body.len or body[k] != ':') return null;
                    k += 1;
                    while (k < body.len and (body[k] == ' ' or body[k] == '\t' or body[k] == '\n' or body[k] == '\r')) k += 1;
                    if (k >= body.len or body[k] != '"') return null;
                    const vs = k + 1;
                    var ve = vs;
                    while (ve < body.len and body[ve] != '"') : (ve += 1) if (body[ve] == '\\') return null;
                    if (ve >= body.len) return null;
                    return body[vs..ve];
                }
            },
            else => {},
        }
    }
    return null;
}

pub const BodyCheck = union(enum) {
    /// The top-level "model" string (decoded), if any.
    ok: ?[]const u8,
    refuse: []const u8,
};

/// Parse a request body fully as JSON (dx-secrets r1): a model allowlist
/// (`need_model`) needs a top-level object with no duplicate top-level key
/// (escapes decoded, so `"m\u006fdel"` is a duplicate of `"model"`) and a
/// "model" string; a metered route's `cap_field` must be written plainly
/// (no escape in its name) with a plain non-negative integer value. A
/// body that is not JSON is refused under a model allowlist and, on a
/// metered route, when it looks like JSON (starts with '{'); other
/// bodies (multipart uploads) pass a metered route unread.
pub fn inspectBody(a: std.mem.Allocator, body: []const u8, cap_field: []const u8, need_model: bool) BodyCheck {
    const trimmed = std.mem.trimStart(u8, body, " \t\r\n");
    const looks_json = trimmed.len > 0 and trimmed[0] == '{';
    if (!need_model and (!looks_json or cap_field.len == 0)) return .{ .ok = null };
    if (!looks_json) return .{ .refuse = "the body must be a JSON object (a model allowlist reads its top-level \"model\")" };
    var sc = std.json.Scanner.initCompleteInput(a, body);
    defer sc.deinit();
    var keys: std.StringHashMapUnmanaged(void) = .empty;
    var model: ?[]const u8 = null;
    const bad: BodyCheck = .{ .refuse = "the body is not valid JSON" };
    const first = sc.nextAlloc(a, .alloc_if_needed) catch return bad;
    if (first != .object_begin) return .{ .refuse = "the body must be a JSON object" };
    // depth 1: inside the top-level object; want_key: next is a key.
    var depth: usize = 1;
    var want_key = true;
    var cur_key: []const u8 = "";
    while (true) {
        const tok = sc.nextAlloc(a, .alloc_if_needed) catch return bad;
        if (depth == 0) {
            if (tok != .end_of_document) return bad;
            break;
        }
        if (depth == 1 and want_key) {
            const k: []const u8, const escaped = switch (tok) {
                .object_end => {
                    depth = 0;
                    continue;
                },
                .string => |v| .{ v, false },
                .allocated_string => |v| .{ v, true },
                else => return bad,
            };
            const gop = keys.getOrPut(a, k) catch return .{ .refuse = "out of memory reading the body" };
            if (gop.found_existing) return .{ .refuse = "the body repeats a top-level key; refused (a duplicate could carry a different model or cap)" };
            if (cap_field.len > 0 and escaped and std.mem.eql(u8, k, cap_field)) return .{ .refuse = "the output cap's name is written with escapes; write it plainly" };
            cur_key = k;
            want_key = false;
            continue;
        }
        if (depth == 1) {
            // A top-level member's value.
            const is_model = std.mem.eql(u8, cur_key, "model");
            const is_cap = cap_field.len > 0 and std.mem.eql(u8, cur_key, cap_field);
            switch (tok) {
                .object_begin, .array_begin => {
                    if (is_model) return .{ .refuse = "\"model\" must be a string" };
                    if (is_cap) return .{ .refuse = "the output cap must be a plain non-negative integer" };
                    depth = 2;
                    continue;
                },
                .string, .allocated_string => |v| {
                    if (is_cap) return .{ .refuse = "the output cap must be a plain non-negative integer" };
                    if (is_model) model = v;
                },
                .number, .allocated_number => |v| {
                    if (is_model) return .{ .refuse = "\"model\" must be a string" };
                    if (is_cap) {
                        if (v.len == 0 or v.len > 19) return .{ .refuse = "the output cap must be a plain non-negative integer" };
                        for (v) |ch| if (!std.ascii.isDigit(ch)) return .{ .refuse = "the output cap must be a plain non-negative integer" };
                    }
                },
                .true, .false, .null => {
                    if (is_model) return .{ .refuse = "\"model\" must be a string" };
                    if (is_cap) return .{ .refuse = "the output cap must be a plain non-negative integer" };
                },
                else => return bad,
            }
            want_key = true;
            continue;
        }
        // Inside a nested value: only the nesting matters.
        switch (tok) {
            .object_begin, .array_begin => depth += 1,
            .object_end, .array_end => {
                depth -= 1;
                if (depth == 1) want_key = true;
            },
            .end_of_document => return bad,
            else => {},
        }
    }
    if (need_model and model == null) return .{ .refuse = "the body needs a top-level \"model\" string (a model allowlist applies)" };
    return .{ .ok = model };
}

/// Shared budget and metering state of the daemon (every gateway): one
/// entry per scope key ("p:<provider>", "j:<project>:<provider>",
/// "i:<instance>:<provider>"). Entries are never freed while the daemon
/// runs (their count is bounded by providers x (projects + instances)).
pub const Ledger = struct {
    gpa: std.mem.Allocator,
    lock: std.atomic.Mutex = .unlocked,
    map: std.StringHashMapUnmanaged(*Entry) = .empty,

    pub const Entry = struct {
        /// "provider openrouter", "project web on openrouter", ...
        label: []const u8,
        max_tokens: u64 = 0,
        max_requests: u64 = 0,
        day: u64 = 0,
        tokens: u64 = 0,
        reserved: u64 = 0,
        requests: u64 = 0,
        total_requests: u64 = 0,
        total_tokens: u64 = 0,
        refused: u64 = 0,

        fn roll(e: *Entry, today: u64) void {
            if (e.day == today) return;
            e.day = today;
            e.tokens = 0;
            e.requests = 0;
        }
    };

    pub fn init(gpa: std.mem.Allocator) Ledger {
        return .{ .gpa = gpa };
    }

    pub fn deinit(l: *Ledger) void {
        var it = l.map.iterator();
        while (it.next()) |kv| {
            l.gpa.free(kv.value_ptr.*.label);
            l.gpa.destroy(kv.value_ptr.*);
            l.gpa.free(kv.key_ptr.*);
        }
        l.map.deinit(l.gpa);
    }

    /// The entry for `key`, created on first use; its limits are set to
    /// these.
    pub fn entry(l: *Ledger, key: []const u8, label: []const u8, max_tokens: u64, max_requests: u64) error{OutOfMemory}!*Entry {
        spinLock(&l.lock);
        defer l.lock.unlock();
        if (l.map.get(key)) |e| {
            e.max_tokens = max_tokens;
            e.max_requests = max_requests;
            return e;
        }
        const e = try l.gpa.create(Entry);
        errdefer l.gpa.destroy(e);
        const lab = try l.gpa.dupe(u8, label);
        errdefer l.gpa.free(lab);
        const k = try l.gpa.dupe(u8, key);
        errdefer l.gpa.free(k);
        e.* = .{ .label = lab, .max_tokens = max_tokens, .max_requests = max_requests, .day = utcDayNow() };
        try l.map.put(l.gpa, k, e);
        return e;
    }

    pub const Row = struct { key: []const u8, label: []const u8, requests_today: u64, tokens_today: u64, total_requests: u64, total_tokens: u64, refused: u64, max_tokens: u64, max_requests: u64 };

    /// A copy of every entry (strings in `a`), for status and metrics.
    pub fn rows(l: *Ledger, a: std.mem.Allocator) error{OutOfMemory}![]Row {
        spinLock(&l.lock);
        defer l.lock.unlock();
        const out = try a.alloc(Row, l.map.count());
        var it = l.map.iterator();
        var i: usize = 0;
        const today = utcDayNow();
        while (it.next()) |kv| : (i += 1) {
            const e = kv.value_ptr.*;
            e.roll(today);
            out[i] = .{ .key = try a.dupe(u8, kv.key_ptr.*), .label = try a.dupe(u8, e.label), .requests_today = e.requests, .tokens_today = e.tokens +| e.reserved, .total_requests = e.total_requests, .total_tokens = e.total_tokens, .refused = e.refused, .max_tokens = e.max_tokens, .max_requests = e.max_requests };
        }
        return out;
    }

    /// One entry as persisted (dx-secrets r1: day counters survive a
    /// daemon restart; limits come from the config at the next turn).
    pub const Saved = struct { key: []const u8, label: []const u8, day: u64 = 0, tokens: u64 = 0, requests: u64 = 0, total_requests: u64 = 0, total_tokens: u64 = 0, refused: u64 = 0 };

    /// Every entry's counters as JSON (in `a`). Reservations in flight are
    /// counted as spent (a crash mid-request never refunds them).
    pub fn encode(l: *Ledger, a: std.mem.Allocator) error{OutOfMemory}![]u8 {
        spinLock(&l.lock);
        const out = a.alloc(Saved, l.map.count()) catch |e| {
            l.lock.unlock();
            return e;
        };
        var it = l.map.iterator();
        var i: usize = 0;
        while (it.next()) |kv| : (i += 1) {
            const e = kv.value_ptr.*;
            out[i] = .{ .key = kv.key_ptr.*, .label = e.label, .day = e.day, .tokens = e.tokens +| e.reserved, .requests = e.requests, .total_requests = e.total_requests, .total_tokens = e.total_tokens, .refused = e.refused };
        }
        const blob = std.json.Stringify.valueAlloc(a, .{ .pelican_ledger = @as(u32, 1), .entries = out }, .{});
        l.lock.unlock();
        a.free(out);
        return blob catch error.OutOfMemory;
    }

    /// Restore counters saved by `encode` (unknown or bad input ignored);
    /// entries of an earlier day keep their totals and restart their day.
    pub fn decode(l: *Ledger, blob: []const u8) void {
        var arena = std.heap.ArenaAllocator.init(l.gpa);
        defer arena.deinit();
        const V = struct { pelican_ledger: u32, entries: []const Saved = &.{} };
        const v = std.json.parseFromSliceLeaky(V, arena.allocator(), blob, .{ .ignore_unknown_fields = true }) catch return;
        if (v.pelican_ledger != 1) return;
        const today = utcDayNow();
        for (v.entries[0..@min(v.entries.len, 100_000)]) |s| {
            if (s.key.len == 0 or s.key.len > 256 or s.label.len > 256) continue;
            const e = l.entry(s.key, s.label, 0, 0) catch return;
            spinLock(&l.lock);
            defer l.lock.unlock();
            e.total_requests = s.total_requests;
            e.total_tokens = s.total_tokens;
            e.refused = s.refused;
            if (s.day == today) {
                e.day = today;
                e.tokens = s.tokens;
                e.requests = s.requests;
            }
        }
    }

    /// Count one request on every scope; refused (nothing counted) with
    /// the first scope whose requests per day are used up.
    pub fn takeRequest(l: *Ledger, scopes: []const *Entry) ?*Entry {
        if (scopes.len == 0) return null;
        spinLock(&l.lock);
        defer l.lock.unlock();
        const today = utcDayNow();
        for (scopes) |e| {
            e.roll(today);
            if (e.max_requests > 0 and e.requests >= e.max_requests) {
                e.refused += 1;
                return e;
            }
        }
        for (scopes) |e| {
            e.requests += 1;
            e.total_requests += 1;
        }
        return null;
    }
};

const hop_headers = [_][]const u8{
    "connection",  "keep-alive", "proxy-connection", "proxy-authorization", "te",                "upgrade",
    "host",        "x-api-key",  "authorization",    "accept-encoding",     "expect",            "trailer",
    "content-length", "transfer-encoding",
};

/// Named in a Connection header (hop-by-hop by nomination).
fn nominated(name: []const u8, hs: []const Header) bool {
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, "connection")) {
        var it = std.mem.splitScalar(u8, h.value, ',');
        while (it.next()) |t| if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, t, " \t"), name)) return true;
    };
    return false;
}

fn isDropped(name: []const u8, hs: []const Header) bool {
    for (hop_headers) |h| if (std.ascii.eqlIgnoreCase(name, h)) return true;
    return nominated(name, hs);
}

/// Dropped for this route too: its auth header and its extra headers
/// (the gateway writes its own).
fn routeDrops(name: []const u8, r: Route) bool {
    switch (r.style) {
        .header => |h| if (std.ascii.eqlIgnoreCase(name, h)) return true,
        else => {},
    }
    for (r.extra_headers) |x| if (std.ascii.eqlIgnoreCase(name, x.name)) return true;
    return false;
}

/// RFC 3986 unreserved characters pass; everything else is %XX.
fn writePct(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |c| switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => try w.writeByte(c),
        else => try w.print("%{X:0>2}", .{c}),
    };
}

/// Whether `query` ("" or "?...") already names `param` (a client cannot
/// smuggle a second credential next to the gateway's).
pub fn queryHas(query: []const u8, param: []const u8) bool {
    if (query.len < 2) return false;
    var it = std.mem.splitScalar(u8, query[1..], '&');
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse kv.len;
        // Compared after percent-decoding ("%6Bey" is "key"; '+' is a space).
        var buf: [256]u8 = undefined;
        const name = pctDecode(&buf, kv[0..eq]) orelse return true;
        if (std.ascii.eqlIgnoreCase(name, param)) return true;
    }
    return false;
}

/// `s` percent-decoded into `buf`; null when it does not fit or holds a
/// bad escape (the caller refuses what it cannot read exactly).
fn pctDecode(buf: []u8, s: []const u8) ?[]const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (n += 1) {
        if (n == buf.len) return null;
        if (s[i] == '%') {
            if (i + 2 >= s.len) return null;
            const v = std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch return null;
            buf[n] = v;
            i += 3;
        } else {
            buf[n] = if (s[i] == '+') ' ' else s[i];
            i += 1;
        }
    }
    return buf[0..n];
}

/// The wire forms of `r`'s key the gateway writes upstream (see
/// `ProviderRoute.forms`), distinct and non-empty, in `a`.
pub fn wireForms(a: std.mem.Allocator, r: Route) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    if (r.key.len == 0) return out.items;
    // The copies made so far, not the caller's key (items[0]).
    errdefer for (out.items[@min(1, out.items.len)..]) |f| std.crypto.secureZero(u8, @constCast(f));
    try out.append(a, r.key);
    var w: std.Io.Writer.Allocating = .init(a);
    switch (r.style) {
        .bearer => {
            w.writer.print("Bearer {s}", .{r.key}) catch return error.OutOfMemory;
            try out.append(a, try w.toOwnedSlice());
        },
        .query => {
            writePct(&w.writer, r.key) catch return error.OutOfMemory;
            const pct = try w.toOwnedSlice();
            if (!std.mem.eql(u8, pct, r.key)) try out.append(a, pct);
        },
        .basic => |user| {
            const plain = try std.fmt.allocPrint(a, "{s}:{s}", .{ user, r.key });
            defer {
                std.crypto.secureZero(u8, plain);
                a.free(plain);
            }
            const enc = try a.alloc(u8, std.base64.standard.Encoder.calcSize(plain.len));
            _ = std.base64.standard.Encoder.encode(enc, plain);
            try out.append(a, enc);
            try out.append(a, try std.fmt.allocPrint(a, "Basic {s}", .{enc}));
        },
        else => {},
    }
    return out.items;
}

/// Content-Length in its only accepted form: 1-19 ASCII digits.
pub fn parseLength(v: []const u8) ?u64 {
    if (v.len == 0 or v.len > 19) return null;
    for (v) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(u64, v, 10) catch null;
}

pub const RewriteError = error{ WriteFailed, BadFraming, Unsupported };

/// Write the upstream request head: method, upstream prefix + `rest`,
/// headers minus hop-by-hop (also Connection-nominated), credentials,
/// Accept-Encoding and the framing headers, plus Host, the real
/// credential, `Accept-Encoding: identity` (usage is read from the body),
/// the gateway's own framing (bodies are re-framed) and `Connection: close`.
pub fn rewriteRequest(w: *std.Io.Writer, head: Head, rest: []const u8, r: Route) RewriteError!Rewrite {
    return rewriteRequestFramed(w, head, rest, r, null);
}

/// `rewriteRequest`; `body_len`: a Content-Length body goes upstream with
/// this length instead (the gateway buffered and rewrote it: CapField
/// inserted an output cap). Never chunked when the client sent a length.
pub fn rewriteRequestFramed(w: *std.Io.Writer, head: Head, rest: []const u8, r: Route, body_len: ?u64) RewriteError!Rewrite {
    const te = findHeader(head.headers, "transfer-encoding");
    const cl = findHeader(head.headers, "content-length");
    if (countHeader(head.headers, "transfer-encoding") > 1 or countHeader(head.headers, "content-length") > 1) return error.BadFraming;
    var framing: Framing = .none;
    if (te) |v| {
        if (cl != null) return error.BadFraming;
        if (!std.ascii.eqlIgnoreCase(v, "chunked")) return error.Unsupported;
        framing = .chunked;
    } else if (cl) |v| {
        framing = .{ .length = parseLength(v) orelse return error.BadFraming };
    }
    const path = if (rest.len == 0) "/" else rest;
    const sep: []const u8 = if (path[0] == '?') "/" else "";
    try w.print("{s} {s}{s}{s}", .{ head.method, r.upstream.prefix, sep, path });
    switch (r.style) {
        .query => |q| {
            try w.writeByte(if (std.mem.indexOfScalar(u8, path, '?') == null) '?' else '&');
            try writePct(w, q);
            try w.writeByte('=');
            try writePct(w, r.key);
        },
        else => {},
    }
    try w.writeAll(" HTTP/1.1\r\n");
    const v6 = std.mem.indexOfScalar(u8, r.upstream.host, ':') != null;
    const std_port: u16 = if (r.upstream.tls) 443 else 80;
    if (v6) try w.print("Host: [{s}]", .{r.upstream.host}) else try w.print("Host: {s}", .{r.upstream.host});
    if (r.upstream.port != std_port) try w.print(":{d}", .{r.upstream.port});
    try w.writeAll("\r\n");
    for (head.headers) |h| {
        if (isDropped(h.name, head.headers) or routeDrops(h.name, r)) continue;
        try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }
    for (r.extra_headers) |x| try w.print("{s}: {s}\r\n", .{ x.name, x.value });
    switch (r.style) {
        .x_api_key => try w.print("x-api-key: {s}\r\n", .{r.key}),
        .bearer => try w.print("Authorization: Bearer {s}\r\n", .{r.key}),
        .header => |h| try w.print("{s}: {s}\r\n", .{ h, r.key }),
        .none, .query => {},
        .basic => |user| {
            if (user.len + 1 + r.key.len > max_basic_key + 64) return error.WriteFailed;
            var plain: [max_basic_key + 65]u8 = undefined;
            @memcpy(plain[0..user.len], user);
            plain[user.len] = ':';
            @memcpy(plain[user.len + 1 ..][0..r.key.len], r.key);
            const pl = plain[0 .. user.len + 1 + r.key.len];
            defer std.crypto.secureZero(u8, pl);
            var enc: [std.base64.standard.Encoder.calcSize(max_basic_key + 65)]u8 = undefined;
            const e = std.base64.standard.Encoder.encode(&enc, pl);
            defer std.crypto.secureZero(u8, &enc);
            try w.print("Authorization: Basic {s}\r\n", .{e});
        },
    }
    switch (framing) {
        .length => |n| try w.print("Content-Length: {d}\r\n", .{body_len orelse n}),
        .chunked => if (body_len) |n| try w.print("Content-Length: {d}\r\n", .{n}) else try w.writeAll("Transfer-Encoding: chunked\r\n"),
        else => {},
    }
    try w.writeAll("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    const expect = if (findHeader(head.headers, "expect")) |e| std.ascii.eqlIgnoreCase(e, "100-continue") else false;
    return .{ .framing = framing, .expect_continue = expect };
}

// ---- response head --------------------------------------------------------------

pub const RespHead = struct { status: u16, framing: Framing, head_len: usize };

/// Parse an upstream response head. Refused (null): malformed, repeated or
/// non-canonical Content-Length, a Transfer-Encoding other than chunked,
/// or both Transfer-Encoding and Content-Length.
pub fn parseResponse(buf: []const u8, store: *[max_headers]Header, head_request: bool) ?RespHead {
    const end = headEnd(buf) orelse return null;
    var lines = std.mem.splitSequence(u8, buf[0 .. end - 4], "\r\n");
    const first = lines.next() orelse return null;
    if (first.len < 12 or !std.mem.startsWith(u8, first, "HTTP/1.") or first[12 - 3 - 1] != ' ') return null;
    const status = std.fmt.parseInt(u16, first[9..12], 10) catch return null;
    var n: usize = 0;
    while (lines.next()) |l| {
        if (n == max_headers) return null;
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse return null;
        store[n] = .{ .name = l[0..colon], .value = std.mem.trim(u8, l[colon + 1 ..], " \t") };
        n += 1;
    }
    const hs = store[0..n];
    if (countHeader(hs, "transfer-encoding") > 1 or countHeader(hs, "content-length") > 1) return null;
    const te = findHeader(hs, "transfer-encoding");
    const cl = findHeader(hs, "content-length");
    if (te != null and cl != null) return null;
    var framing: Framing = .until_eof;
    if (head_request or status == 204 or status == 304 or (status >= 100 and status < 200)) {
        framing = .none;
    } else if (te) |v| {
        if (!std.ascii.eqlIgnoreCase(v, "chunked")) return null;
        framing = .chunked;
    } else if (cl) |v| {
        framing = .{ .length = parseLength(v) orelse return null };
    }
    return .{ .status = status, .framing = framing, .head_len = end };
}

const resp_exact = [_][]const u8{ "content-type", "request-id", "x-request-id", "retry-after", "retry-after-ms", "x-should-retry", "openai-processing-ms", "openai-version", "cache-control" };
const resp_prefix = [_][]const u8{ "anthropic-ratelimit-", "x-ratelimit-" };

/// Response headers passed to the client (everything else, Set-Cookie
/// included, is dropped).
pub fn forwardedResponseHeader(name: []const u8) bool {
    for (resp_exact) |e| if (std.ascii.eqlIgnoreCase(name, e)) return true;
    for (resp_prefix) |p| if (name.len > p.len and std.ascii.eqlIgnoreCase(name[0..p.len], p)) return true;
    return false;
}

pub const redacted = "[REDACTED]";

/// Whether a response head (status line or any header) carries one of
/// `forms` (git: such a response is failed, never altered).
pub fn headEchoes(buf: []const u8, hs: []const Header, forms: []const []const u8) bool {
    const first_end = std.mem.indexOf(u8, buf, "\r\n") orelse buf.len;
    if (firstSecret(buf[0..first_end], 0, "", forms) != null) return true;
    for (hs) |h| if (firstSecret(h.value, 0, "", forms) != null or firstSecret(h.name, 0, "", forms) != null) return true;
    return false;
}

/// The earliest occurrence of any non-empty secret in `s` at or after
/// `from`: position and length.
const Hit = struct { at: usize, len: usize };
fn firstSecret(s: []const u8, from: usize, secret: []const u8, more: []const []const u8) ?Hit {
    var best: ?Hit = null;
    if (secret.len > 0) if (std.mem.indexOfPos(u8, s, from, secret)) |p| {
        best = .{ .at = p, .len = secret.len };
    };
    for (more) |m| {
        if (m.len == 0) continue;
        if (std.mem.indexOfPos(u8, s, from, m)) |p| {
            if (best == null or p < best.?.at or (p == best.?.at and m.len > best.?.len)) best = .{ .at = p, .len = m.len };
        }
    }
    return best;
}

fn writeScrubbed(w: *std.Io.Writer, s: []const u8, secret: []const u8, more: []const []const u8) std.Io.Writer.Error!void {
    var start: usize = 0;
    while (firstSecret(s, start, secret, more)) |f| {
        try w.writeAll(s[start..f.at]);
        try w.writeAll(redacted);
        start = f.at + f.len;
    }
    try w.writeAll(s[start..]);
}

/// The response head for the client: the status line, the allowlisted
/// headers (values scrubbed of `secret`), the gateway's own framing
/// (chunked; the body is re-framed) and `Connection: close`.
pub fn rewriteResponse(w: *std.Io.Writer, buf: []const u8, rh: RespHead, hs: []const Header, secret: []const u8) std.Io.Writer.Error!void {
    return rewriteResponseAll(w, buf, rh, hs, secret, &.{});
}

/// `rewriteResponse`, scrubbing every secret in `more` as well (dx-secrets:
/// every wire form of the route's key). An allowlisted header whose value
/// echoes any of them is dropped whole (never forwarded altered).
pub fn rewriteResponseAll(w: *std.Io.Writer, buf: []const u8, rh: RespHead, hs: []const Header, secret: []const u8, more: []const []const u8) std.Io.Writer.Error!void {
    const first_end = std.mem.indexOf(u8, buf, "\r\n").?;
    try writeScrubbed(w, buf[0..first_end], secret, more);
    try w.writeAll("\r\n");
    for (hs) |h| {
        if (!forwardedResponseHeader(h.name)) continue;
        if (firstSecret(h.value, 0, secret, more) != null) continue;
        try w.print("{s}: ", .{h.name});
        try w.writeAll(h.value);
        try w.writeAll("\r\n");
    }
    if (rh.framing != .none) try w.writeAll("Transfer-Encoding: chunked\r\n");
    try w.writeAll("Connection: close\r\n\r\n");
}

// ---- chunked framing --------------------------------------------------------------

/// Incremental `Transfer-Encoding: chunked` decoder (CRLF line ends only;
/// trailers are consumed and dropped): finds the end of the body and hands
/// the payload to a sink.
pub const Dechunk = struct {
    state: enum { size, ext, size_lf, data, data_cr, data_lf, trailer_start, trailer_line, trailer_lf, final_lf, done } = .size,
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
                            ';' => d.state = .ext,
                            '\r' => d.state = .size_lf,
                            else => return error.BadChunk,
                        }
                    }
                },
                .ext => switch (c) {
                    '\r' => d.state = .size_lf,
                    '\n', 0 => return error.BadChunk,
                    else => {},
                },
                .size_lf => if (c == '\n') {
                    d.state = if (d.remaining == 0) .trailer_start else .data;
                } else return error.BadChunk,
                .data_cr => if (c == '\r') {
                    d.state = .data_lf;
                } else return error.BadChunk,
                .data_lf => if (c == '\n') {
                    d.state = .size;
                    d.remaining = 0;
                    d.digits = 0;
                } else return error.BadChunk,
                .trailer_start => switch (c) {
                    '\r' => d.state = .final_lf,
                    '\n' => return error.BadChunk,
                    else => d.state = .trailer_line,
                },
                .trailer_line => switch (c) {
                    '\r' => d.state = .trailer_lf,
                    '\n' => return error.BadChunk,
                    else => {},
                },
                .trailer_lf => if (c == '\n') {
                    d.state = .trailer_start;
                } else return error.BadChunk,
                .final_lf => if (c == '\n') {
                    d.state = .done;
                } else return error.BadChunk,
                .done => unreachable,
            }
            i += 1;
        }
        return i;
    }
};

/// Streaming replacement of `secret` in a byte stream, matching across
/// chunk boundaries; at most secret.len - 1 bytes are held back.
pub const Scrub = struct {
    secret: []const u8,
    /// More secrets scrubbed the same way (dx-secrets: every key the
    /// gateway holds, not only the route's own).
    more: []const []const u8 = &.{},
    /// Capacity >= the longest secret.
    carry: []u8,
    carry_len: usize = 0,
    /// git smart-HTTP (pkt-line lengths): a hit fails the stream instead
    /// of a length-changing replacement; `hit` says so.
    fail_on_hit: bool = false,
    hit: bool = false,

    fn longest(s: *const Scrub) usize {
        var n = s.secret.len;
        for (s.more) |m| n = @max(n, m.len);
        return n;
    }

    /// `scratch.len >= carry.len + in.len`; `out.emit([]const u8) bool`.
    pub fn feed(s: *Scrub, scratch: []u8, in: []const u8, out: anytype) bool {
        const longest_len = s.longest();
        if (longest_len == 0) return out.emit(in);
        const win = scratch[0 .. s.carry_len + in.len];
        @memcpy(win[0..s.carry_len], s.carry[0..s.carry_len]);
        @memcpy(win[s.carry_len..], in);
        var start: usize = 0;
        while (firstSecret(win, start, s.secret, s.more)) |f| {
            if (s.fail_on_hit) {
                s.hit = true;
                return false;
            }
            if (f.at > start and !out.emit(win[start..f.at])) return false;
            if (!out.emit(redacted)) return false;
            start = f.at + f.len;
        }
        const keep = @min(longest_len - 1, win.len - start);
        if (win.len - keep > start and !out.emit(win[start .. win.len - keep])) return false;
        std.mem.copyForwards(u8, s.carry[0..keep], win[win.len - keep ..]);
        s.carry_len = keep;
        return true;
    }

    pub fn finish(s: *Scrub, out: anytype) bool {
        defer s.carry_len = 0;
        return s.carry_len == 0 or out.emit(s.carry[0..s.carry_len]);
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
    which: enum { input, output, max } = .input,
    num: u64 = 0,
    num_digits: u8 = 0,
    input: u64 = 0,
    output: u64 = 0,
    /// A request body's max_tokens / max_output_tokens (budget reservations).
    max: u64 = 0,
    max_seen: bool = false,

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
                    } else if (std.mem.eql(u8, k, "max_tokens") or std.mem.eql(u8, k, "max_output_tokens")) {
                        s.which = .max;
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
            .max => {
                s.max = s.num;
                s.max_seen = true;
            },
        }
        s.state = .idle;
    }
};

/// What a CapField sink decides for the request's output cap.
pub const CapDecision = union(enum) {
    /// Forward the value as sent (or insert nothing).
    keep,
    /// Forward this smaller value (or insert it when the field is absent).
    cap: u64,
    /// Stop: the request is refused (the sink answers the client).
    refuse,
};

/// Streams a JSON request body through, rewriting its top-level output cap
/// (`max_tokens` for Anthropic, `max_output_tokens` for the OpenAI
/// Responses API) when the daily budget has less left than it asks for
/// (jf2-chaos2). Only that member of the top-level object is touched:
/// keys inside nested objects and inside strings are not, and every other
/// byte passes through unchanged. A smaller value is written in place and
/// padded with spaces to the same length (JSON whitespace), so a
/// Content-Length body keeps its length. When the field is absent and
/// `insert` is set, the sink's cap is added as the object's last member
/// (`,"max_output_tokens":N` before the closing brace; the body grows: a
/// chunked body stays chunked, a Content-Length one is buffered and run
/// through `capInPlace` so the new length is known before the head goes).
/// A non-integer value is left alone.
///
/// The sink (anytype) has `emit(bytes) void` and `decide(?u64)
/// CapDecision`: the field's value when its number ends, or null at the
/// end when it was absent (asked only when `insert`).
pub const CapField = struct {
    field: []const u8,
    insert: bool = false,
    depth: u32 = 0,
    in_str: bool = false,
    esc: bool = false,
    started: bool = false,
    top: enum { expect_key, in_key, colon, value_start, in_value } = .in_value,
    key_buf: [24]u8 = undefined,
    key_len: u8 = 0,
    key_bad: bool = false,
    matched: bool = false,
    members: bool = false,
    seen: bool = false,
    /// Digits of the field's value, held until the number ends.
    num: [24]u8 = undefined,
    num_len: u8 = 0,
    in_num: bool = false,
    /// The top-level object's closing brace and what follows it, held so
    /// an absent field can go before it.
    tail: [64]u8 = undefined,
    tail_len: u8 = 0,
    in_tail: bool = false,
    /// Stopped: the sink refused, or the value had too many digits.
    stopped: bool = false,
    /// The value had more digits than a u64 (the caller refuses: 400).
    bad: bool = false,

    pub fn feed(s: *CapField, bytes: []const u8, sink: anytype) void {
        var from: usize = 0;
        var i: usize = 0;
        while (i < bytes.len) : (i += 1) {
            if (s.stopped) return;
            const c = bytes[i];
            if (s.in_tail) {
                if (s.tail_len == s.tail.len and isWs(s.tail[1..s.tail_len])) {
                    // Only whitespace after the closing brace so far: it
                    // goes out now, ahead of the held brace (where the
                    // member will be inserted; still the same JSON), so
                    // any amount of trailing whitespace keeps the insert.
                    sink.emit(s.tail[1..s.tail_len]);
                    s.tail_len = 1;
                }
                if (s.tail_len == s.tail.len) {
                    // More after the closing brace than whitespace: forward
                    // as is, insert nothing.
                    sink.emit(s.tail[0..s.tail_len]);
                    s.tail_len = 0;
                    s.insert = false;
                    s.in_tail = false;
                    from = i;
                    continue;
                }
                s.tail[s.tail_len] = c;
                s.tail_len += 1;
                from = i + 1;
                continue;
            }
            if (s.in_num and !(c >= '0' and c <= '9')) {
                // The number ended at c: decide it, then c is read afresh.
                if (i > from) sink.emit(bytes[from..i]);
                from = i;
                s.endNum(sink, c == '.' or c == 'e' or c == 'E');
                if (s.stopped) return;
            }
            if (s.step(c)) {
                if (i > from) sink.emit(bytes[from..i]);
                from = i + 1;
            }
        }
        if (s.stopped) return;
        if (from < bytes.len and !s.in_tail) sink.emit(bytes[from..]);
    }

    /// End of the body: a pending number is decided, the absent field
    /// inserted (when asked), the held tail written.
    pub fn finish(s: *CapField, sink: anytype) void {
        if (s.stopped) return;
        if (s.in_num) s.endNum(sink, false);
        if (s.stopped) return;
        if (s.in_tail and s.insert and !s.seen) switch (sink.decide(null)) {
            .keep => {},
            .cap => |v| {
                var b: [64]u8 = undefined;
                const ins = std.fmt.bufPrint(&b, "{s}\"{s}\":{d}", .{ if (s.members) "," else "", s.field, v }) catch "";
                sink.emit(ins);
            },
            .refuse => {
                s.stopped = true;
                return;
            },
        };
        if (s.tail_len > 0) sink.emit(s.tail[0..s.tail_len]);
        s.tail_len = 0;
    }

    /// One byte; true = held (not to be emitted as is).
    fn step(s: *CapField, c: u8) bool {
        if (s.in_num) {
            if (s.num_len == s.num.len) {
                s.bad = true;
                s.stopped = true;
                return true;
            }
            s.num[s.num_len] = c;
            s.num_len += 1;
            return true;
        }
        if (s.in_str) {
            if (s.esc) {
                s.esc = false;
            } else if (c == '\\') {
                s.esc = true;
                if (s.top == .in_key) s.key_bad = true;
            } else if (c == '"') {
                s.in_str = false;
                if (s.top == .in_key) {
                    s.top = .colon;
                    s.matched = !s.key_bad and std.mem.eql(u8, s.key_buf[0..s.key_len], s.field);
                }
            } else if (s.top == .in_key) {
                if (s.key_len == s.key_buf.len) s.key_bad = true else {
                    s.key_buf[s.key_len] = c;
                    s.key_len += 1;
                }
            }
            return false;
        }
        const ws = c == ' ' or c == '\t' or c == '\r' or c == '\n';
        if (s.depth == 1 and s.top == .value_start and !ws) {
            if (s.matched and c >= '0' and c <= '9') {
                s.in_num = true;
                s.seen = true;
                s.num[0] = c;
                s.num_len = 1;
                return true;
            }
            s.top = .in_value;
        }
        switch (c) {
            '"' => {
                s.in_str = true;
                if (s.depth == 1 and s.top == .expect_key) {
                    s.top = .in_key;
                    s.key_len = 0;
                    s.key_bad = false;
                    s.members = true;
                }
            },
            '{', '[' => {
                if (s.depth == 0 and !s.started) {
                    s.started = true;
                    if (c == '{') s.top = .expect_key;
                }
                s.depth +|= 1;
            },
            '}', ']' => {
                s.depth -|= 1;
                if (s.depth == 0 and c == '}' and s.started and s.insert) {
                    s.in_tail = true;
                    s.tail[0] = c;
                    s.tail_len = 1;
                    return true;
                }
            },
            ',' => if (s.depth == 1) {
                s.top = .expect_key;
            },
            ':' => if (s.depth == 1 and s.top == .colon) {
                s.top = .value_start;
            },
            else => {},
        }
        return false;
    }

    /// The field's number is complete: forward it, or the sink's smaller
    /// cap padded with spaces to the same length. `raw`: not an integer
    /// (a fraction or exponent follows), forwarded as sent.
    fn endNum(s: *CapField, sink: anytype, raw: bool) void {
        s.in_num = false;
        s.top = .in_value;
        const digits = s.num[0..s.num_len];
        if (raw) return sink.emit(digits);
        const v = std.fmt.parseInt(u64, digits, 10) catch {
            s.bad = true;
            s.stopped = true;
            return;
        };
        switch (sink.decide(v)) {
            .keep => sink.emit(digits),
            .cap => |cap| {
                var b: [24]u8 = undefined;
                const nd = std.fmt.bufPrint(&b, "{d}", .{cap}) catch unreachable;
                if (cap >= v or nd.len > digits.len) return sink.emit(digits);
                sink.emit(nd);
                const pad = " " ** 24;
                sink.emit(pad[0 .. digits.len - nd.len]);
            },
            .refuse => s.stopped = true,
        }
    }
};

fn isWs(b: []const u8) bool {
    for (b) |c| if (!(c == ' ' or c == '\t' or c == '\r' or c == '\n')) return false;
    return true;
}

/// A CapField sink that only learns the field's value (nothing emitted).
pub const ProbeSink = struct {
    value: ?u64 = null,
    pub fn emit(_: *ProbeSink, _: []const u8) void {}
    pub fn decide(p: *ProbeSink, v: ?u64) CapDecision {
        if (v) |x| p.value = x;
        return .keep;
    }
};

/// The top-level `field` value of a whole JSON body; null = absent.
pub fn topValue(field: []const u8, body: []const u8) ?u64 {
    var p: ProbeSink = .{};
    var cf: CapField = .{ .field = field };
    cf.feed(body, &p);
    cf.finish(&p);
    return p.value;
}

/// Room a buffered body needs past its own length for an inserted member
/// (`,"max_output_tokens":` plus 20 digits).
pub const cap_slack: usize = 64;

/// Run `cf` over the body `buf[0..len]`, writing the result over it in
/// place; `buf.len >= len + cap_slack`. Safe because CapField never emits
/// more bytes than it has read (held digits come back the same length,
/// the held tail as it was) until `finish`, where the inserted member
/// lands after the last byte read. `decider` has `decide(?u64)
/// CapDecision`. Returns the new length, or null when `cf` stopped (the
/// decider refused, or the value is not a u64: `cf.bad`).
pub fn capInPlace(cf: *CapField, buf: []u8, len: usize, decider: anytype) ?usize {
    std.debug.assert(buf.len >= len + cap_slack);
    const Sink = struct {
        buf: []u8,
        at: usize = 0,
        d: @TypeOf(decider),
        pub fn emit(k: *@This(), b: []const u8) void {
            std.mem.copyForwards(u8, k.buf[k.at..][0..b.len], b);
            k.at += b.len;
        }
        pub fn decide(k: *@This(), v: ?u64) CapDecision {
            return k.d.decide(v);
        }
    };
    var k: Sink = .{ .buf = buf, .d = decider };
    cf.feed(buf[0..len], &k);
    cf.finish(&k);
    if (cf.stopped) return null;
    return k.at;
}

const CapTestSink = struct {
    out: std.ArrayList(u8) = .empty,
    cap: CapDecision,
    asked: ?u64 = 0,
    pub fn emit(k: *CapTestSink, b: []const u8) void {
        k.out.appendSlice(std.testing.allocator, b) catch unreachable;
    }
    pub fn decide(k: *CapTestSink, v: ?u64) CapDecision {
        k.asked = v;
        return k.cap;
    }
};

/// Run `body` through a CapField at every split point; all must agree.
fn capRun(field: []const u8, body: []const u8, cap: CapDecision, insert: bool) ![]u8 {
    var res: ?[]u8 = null;
    errdefer if (res) |r| std.testing.allocator.free(r);
    for (0..body.len + 1) |cut| {
        var k: CapTestSink = .{ .cap = cap };
        defer k.out.deinit(std.testing.allocator);
        var cf: CapField = .{ .field = field, .insert = insert };
        cf.feed(body[0..cut], &k);
        cf.feed(body[cut..], &k);
        cf.finish(&k);
        if (res) |r| {
            try std.testing.expectEqualStrings(r, k.out.items);
        } else res = try std.testing.allocator.dupe(u8, k.out.items);
    }
    return res.?;
}

test "CapField: Anthropic max_tokens rewritten in place (top level only, same length, rest byte-for-byte)" {
    const t = std.testing;
    const body = "{\"model\":\"m\",\"tools\":[{\"input_schema\":{\"max_tokens\":{\"type\":\"integer\"}}}],\"messages\":[{\"content\":\"\\\"max_tokens\\\": 9\"}],\"max_tokens\": 64000,\"stream\":true}";
    const want = "{\"model\":\"m\",\"tools\":[{\"input_schema\":{\"max_tokens\":{\"type\":\"integer\"}}}],\"messages\":[{\"content\":\"\\\"max_tokens\\\": 9\"}],\"max_tokens\": 900  ,\"stream\":true}";
    const a = try capRun("max_tokens", body, .{ .cap = 900 }, false);
    defer t.allocator.free(a);
    try t.expectEqualStrings(want, a);
    try t.expectEqual(body.len, a.len);
    const b = try capRun("max_tokens", body, .keep, false);
    defer t.allocator.free(b);
    try t.expectEqualStrings(body, b);
    // The value the sink was asked about is the top-level one.
    var k: CapTestSink = .{ .cap = .keep };
    defer k.out.deinit(t.allocator);
    var cf: CapField = .{ .field = "max_tokens" };
    cf.feed(body, &k);
    cf.finish(&k);
    try t.expectEqual(@as(?u64, 64000), k.asked);
    // A value with more digits than a u64: refused (bad).
    var k2: CapTestSink = .{ .cap = .keep };
    defer k2.out.deinit(t.allocator);
    var cf2: CapField = .{ .field = "max_tokens" };
    cf2.feed("{\"max_tokens\":123456789012345678901234567}", &k2);
    cf2.finish(&k2);
    try t.expect(cf2.bad);
}

test "CapField: OpenAI max_output_tokens rewritten in place, or inserted when absent" {
    const t = std.testing;
    const a = try capRun("max_output_tokens", "{\"model\":\"gpt\",\"max_output_tokens\":128000,\"input\":[{\"max_output_tokens\":5}]}", .{ .cap = 2048 }, true);
    defer t.allocator.free(a);
    try t.expectEqualStrings("{\"model\":\"gpt\",\"max_output_tokens\":2048  ,\"input\":[{\"max_output_tokens\":5}]}", a);
    const b = try capRun("max_output_tokens", "{\"model\":\"gpt\",\"input\":[{\"max_output_tokens\":5}]}\n", .{ .cap = 2048 }, true);
    defer t.allocator.free(b);
    try t.expectEqualStrings("{\"model\":\"gpt\",\"input\":[{\"max_output_tokens\":5}],\"max_output_tokens\":2048}\n", b);
    const c = try capRun("max_output_tokens", "{}", .{ .cap = 7 }, true);
    defer t.allocator.free(c);
    try t.expectEqualStrings("{\"max_output_tokens\":7}", c);
    const d = try capRun("max_output_tokens", "{\"model\":\"gpt\"}", .keep, true);
    defer t.allocator.free(d);
    try t.expectEqualStrings("{\"model\":\"gpt\"}", d);
    // A non-integer value is forwarded as sent.
    const e = try capRun("max_output_tokens", "{\"max_output_tokens\":1500.0}", .{ .cap = 7 }, true);
    defer t.allocator.free(e);
    try t.expectEqualStrings("{\"max_output_tokens\":1500.0}", e);
    // Any amount of trailing whitespace keeps the insert (codex r183): the
    // whitespace past the held brace goes out ahead of it.
    const ws = " \n" ** 50;
    const f = try capRun("max_output_tokens", "{\"model\":\"gpt\"}" ++ ws, .{ .cap = 7 }, true);
    defer t.allocator.free(f);
    try t.expectEqualStrings("{\"model\":\"gpt\"" ++ ws[0..63] ++ ",\"max_output_tokens\":7}" ++ ws[63..], f);
}

test "capInPlace: same result as a streamed CapField, in the body's own buffer" {
    const t = std.testing;
    const D = struct {
        c: CapDecision,
        pub fn decide(d: *const @This(), _: ?u64) CapDecision {
            return d.c;
        }
    };
    const cases = [_]struct { f: []const u8, body: []const u8, c: CapDecision, ins: bool }{
        .{ .f = "max_output_tokens", .body = "{\"model\":\"gpt\",\"input\":[{\"max_output_tokens\":5}]}\n", .c = .{ .cap = std.math.maxInt(u64) }, .ins = true },
        .{ .f = "max_output_tokens", .body = "{\"model\":\"gpt\",\"max_output_tokens\":128000,\"x\":\"}\"}", .c = .{ .cap = 2048 }, .ins = true },
        .{ .f = "max_output_tokens", .body = "{}", .c = .{ .cap = 7 }, .ins = true },
        .{ .f = "max_tokens", .body = "{\"max_tokens\": 64000,\"stream\":true}", .c = .{ .cap = 900 }, .ins = false },
        .{ .f = "max_output_tokens", .body = "{\"model\":\"gpt\"}", .c = .keep, .ins = true },
        .{ .f = "max_output_tokens", .body = "{\"model\":\"gpt\"}" ++ " \n" ** 50, .c = .{ .cap = 7 }, .ins = true },
    };
    for (cases) |cs| {
        const want = try capRun(cs.f, cs.body, cs.c, cs.ins);
        defer t.allocator.free(want);
        var buf: [256]u8 = undefined;
        @memcpy(buf[0..cs.body.len], cs.body);
        var cf: CapField = .{ .field = cs.f, .insert = cs.ins };
        const n = capInPlace(&cf, &buf, cs.body.len, &D{ .c = cs.c }) orelse return error.Stopped;
        try t.expectEqualStrings(want, buf[0..n]);
    }
    var buf: [128]u8 = undefined;
    const bad = "{\"max_output_tokens\":123456789012345678901234567}";
    @memcpy(buf[0..bad.len], bad);
    var cf: CapField = .{ .field = "max_output_tokens", .insert = true };
    try t.expectEqual(@as(?usize, null), capInPlace(&cf, &buf, bad.len, &D{ .c = .keep }));
    try t.expect(cf.bad);
}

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

/// "daily token budget for instance X reached (max_tokens_per_day=N); resets
/// at 00:00 UTC", in `buf` (cut to fit).
pub fn budgetMessage(buf: []u8, instance: []const u8, max: u64) []const u8 {
    return std.fmt.bufPrint(buf, "daily token budget for instance {s} reached (max_tokens_per_day={d}); resets at 00:00 UTC", .{ instance[0..@min(instance.len, 128)], max }) catch "daily token budget reached (max_tokens_per_day); resets at 00:00 UTC";
}

pub const default_max_request_body: u64 = 8 << 20;

pub const Options = struct {
    /// The instance's placeholder token (copied).
    token: Token,
    anthropic: ?Route = null,
    openai: ?Route = null,
    /// dx-secrets: providers and git / header secrets served besides (or
    /// instead of) the two above (copied; keys wiped on stop).
    providers: []const ProviderRoute = &.{},
    /// Shared budgets and metering (daemon-owned; outlives the gateway).
    ledger: ?*Ledger = null,
    /// Operator additions to the method + path allowlist (copied).
    extra_paths: []const []const u8 = &.{},
    max_conns: u16 = 64,
    /// Connections not yet past the token check, at once (pre-auth cap).
    preauth_max: u16 = 16,
    global_max: u32 = 512,
    /// For the request head, before the token is checked.
    header_timeout_ms: i32 = 10_000,
    connect_timeout_ms: i32 = 10_000,
    /// No byte either way for this long ends the request.
    idle_timeout_ms: i32 = 10 * 60_000,
    dns_timeout_ms: u32 = 5000,
    dns_files: dns.Files = .{},
    /// 0 = no daily budget. Otherwise each request reserves an estimate
    /// before its last byte goes upstream and is refused (429) when
    /// `day_base` + settled + reserved tokens would pass it.
    max_tokens_per_day: u64 = 0,
    /// The instance's name, for budget refusals (copied).
    instance: []const u8 = "",
    /// Tokens the instance already spent on UTC day `day` (agent.json).
    day_base: u64 = 0,
    /// UTC day of `day_base` (0: today).
    day: u64 = 0,
    /// The output part of a reservation when the request body names no
    /// max_tokens / max_output_tokens (the input part is body bytes / 4).
    default_reserve: u64 = 4096,
    /// What an OpenAI Responses request without max_output_tokens may
    /// produce (the provider's default is the model's maximum). Under a
    /// budget such a request reserves this as its output part (capped at
    /// what is left) and, when less is left, gets max_output_tokens
    /// inserted (jf2-chaos2).
    implicit_output: u64 = 128_000,
    /// Largest Content-Length body the gateway buffers to rewrite it with
    /// its new length (an OpenAI body under a budget, which may get
    /// max_output_tokens inserted); past it: 413. Upstream request bodies
    /// are never sent chunked when the client sent a length.
    max_request_body: u64 = default_max_request_body,
    /// All gateways together (`global_buffered`) buffer at most this many
    /// body bytes at once; a request past it gets 503 with Retry-After,
    /// nothing reserved.
    max_buffered_total: u64 = default_max_buffered_total,
    /// A buffered body must arrive whole within this, plus 1 s per MiB.
    body_read_floor_ms: u32 = 30_000,
    /// For the CA bundle lock (TLS upstreams).
    io: ?std.Io = null,
};

/// A request is let through only while at least this much of the daily
/// budget is left (or a tenth of the budget, when that is smaller).
pub const budget_floor: u64 = 1024;

/// Tokens left of a daily budget `max` after `spent` (settled + reserved);
/// null = less than budget_floor left (refused). max 0 = unlimited.
pub fn budgetLeft(max: u64, spent: u64) ?u64 {
    if (max == 0) return std.math.maxInt(u64);
    const left = max -| spent;
    if (left == 0 or left < @min(budget_floor, @max(max / 10, 1))) return null;
    return left;
}

/// What a request cut off mid-response (client gone, turn killed, revoked)
/// costs: the upstream's own usage when it reported any (input known from
/// the stream's start; output at least what was relayed, ~4 bytes a
/// token), else the reservation capped at the input estimate plus what was
/// streamed. Never the full worst case for output nobody received.
fn cutOffCharge(a: Acct) u64 {
    const streamed_out = a.streamed / 4;
    if (a.input > 0) return a.input +| @max(a.output, streamed_out);
    return @min(a.est, a.in_est +| @max(a.output, streamed_out));
}

test "budget: a worst-case reservation is capped at what is left; a floor refuses" {
    try std.testing.expectEqual(@as(?u64, 99_250), budgetLeft(100_000, 750));
    try std.testing.expectEqual(@as(?u64, null), budgetLeft(100_000, 99_500));
    try std.testing.expectEqual(@as(?u64, null), budgetLeft(100_000, 100_000));
    try std.testing.expectEqual(@as(?u64, 500), budgetLeft(500, 0));
    try std.testing.expectEqual(@as(?u64, 60), budgetLeft(500, 440));
    try std.testing.expectEqual(@as(?u64, null), budgetLeft(500, 451));
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), budgetLeft(0, 1 << 40));
}

test "budget: a cut-off request is charged its usage or what was streamed, not the worst case" {
    // Killed before any usage: input estimate + streamed bytes / 4, capped.
    try std.testing.expectEqual(@as(u64, 20_000 + 250), cutOffCharge(.{ .est = 140_298, .in_est = 20_000, .streamed = 1000, .reserved = true, .sent = true }));
    // Usage known from message_start: input + output at least as streamed.
    try std.testing.expectEqual(@as(u64, 3000 + 400), cutOffCharge(.{ .est = 140_298, .in_est = 108_000, .input = 3000, .output = 12, .streamed = 1600, .reserved = true, .sent = true }));
    // Never more than the reservation without upstream usage.
    try std.testing.expectEqual(@as(u64, 5000), cutOffCharge(.{ .est = 5000, .in_est = 5000, .streamed = 1 << 20, .reserved = true, .sent = true }));
}

/// Live gateway connections across every gateway in this process.
pub var global_live: std.atomic.Value(u32) = .init(0);

/// Request body bytes buffered right now across every gateway in this
/// process (the daemon): see `BufferedBytes`.
pub var global_buffered: std.atomic.Value(u64) = .init(0);

/// Daemon-wide cap on buffered request bodies (all gateways together).
pub const default_max_buffered_total: u64 = 64 << 20;

/// A share of the daemon-wide buffered-body budget (`counter`, at most
/// `cap` in all). `take` claims `n` bytes or nothing; `give` returns them.
pub const BufferedBytes = struct {
    counter: *std.atomic.Value(u64),
    cap: u64,
    held: u64 = 0,

    pub fn take(b: *BufferedBytes, n: u64) bool {
        std.debug.assert(b.held == 0);
        const before = b.counter.fetchAdd(n, .acq_rel);
        if (before +| n > b.cap) {
            _ = b.counter.fetchSub(n, .acq_rel);
            return false;
        }
        b.held = n;
        return true;
    }

    pub fn give(b: *BufferedBytes) void {
        if (b.held == 0) return;
        _ = b.counter.fetchSub(b.held, .acq_rel);
        b.held = 0;
    }
};

test "BufferedBytes: one shared cap across holders; refused claims take nothing; returned bytes free room" {
    const t = std.testing;
    var counter: std.atomic.Value(u64) = .init(0);
    var a: BufferedBytes = .{ .counter = &counter, .cap = 100 };
    var b: BufferedBytes = .{ .counter = &counter, .cap = 100 };
    var c: BufferedBytes = .{ .counter = &counter, .cap = 100 };
    try t.expect(a.take(60));
    try t.expect(!b.take(41)); // 60 + 41 > 100
    try t.expectEqual(@as(u64, 60), counter.load(.acquire));
    try t.expect(b.take(40)); // exactly the cap
    try t.expect(!c.take(1));
    a.give();
    a.give(); // idempotent
    try t.expectEqual(@as(u64, 40), counter.load(.acquire));
    try t.expect(c.take(60));
    b.give();
    c.give();
    try t.expectEqual(@as(u64, 0), counter.load(.acquire));
    // Many threads racing: the counter never passes the cap and ends at 0.
    const W = struct {
        fn run(ctr: *std.atomic.Value(u64), peak: *std.atomic.Value(u64)) void {
            for (0..2000) |_| {
                var h: BufferedBytes = .{ .counter = ctr, .cap = 100 };
                if (h.take(30)) {
                    _ = peak.fetchMax(ctr.load(.acquire), .acq_rel);
                    h.give();
                }
            }
        }
    };
    var peak: std.atomic.Value(u64) = .init(0);
    var th: [4]std.Thread = undefined;
    for (&th) |*x| x.* = try std.Thread.spawn(.{}, W.run, .{ &counter, &peak });
    for (th) |x| x.join();
    try t.expectEqual(@as(u64, 0), counter.load(.acquire));
    // Transient over-adds are rolled back; held bytes alone never pass 90.
    try t.expect(peak.load(.acquire) <= 100 + 3 * 30);
}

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
    carry: [max_form]u8,
    scratch: [max_form + tls_len]u8,
    hs: [max_headers]Header,
    rhs: [max_headers]Header,
    fdio: FdIo,
    client: tls.Client,
};

fn spinLock(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) {
        std.atomic.spinLoopHint();
        _ = linux.syscall0(.sched_yield);
    }
}

/// Days since the epoch, UTC, now.
pub fn utcDayNow() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @intCast(@divTrunc(@max(ts.sec, 0), std.time.s_per_day));
}

/// One request's budget account: the reservation, then what it cost.
const Acct = struct {
    est: u64 = 0,
    /// The input part of `est` (body bytes / 4).
    in_est: u64 = 0,
    /// Response body bytes relayed (a cut-off request's output estimate).
    streamed: u64 = 0,
    reserved: bool = false,
    /// false: a git / header route; nothing is reserved or charged.
    metered: bool = true,
    /// Ledger scopes charged too (provider, project, instance).
    scopes: []const *Ledger.Entry = &.{},
    /// Why a reservation was refused: null = the instance's daily budget.
    why: ?*Ledger.Entry = null,
    input: u64 = 0,
    output: u64 = 0,
    status: u16 = 0,
    /// The whole request went upstream (before that, nothing is charged).
    sent: bool = false,
    complete: bool = false,
};

/// Writes the response body to the client re-framed as chunks, counting
/// usage and scrubbing the real key on the way.
const BodyOut = struct {
    g: *Gateway,
    cfd: fd_t,
    scan: *UsageScan,
    scrub: *Scrub,
    scratch: []u8,
    /// false: usage is not read (git / header routes).
    meter: bool = true,
    failed: bool = false,
    bytes: u64 = 0,
    /// Usage already added to the gateway's counters (published live, so
    /// the 5 s save during a turn sees a long stream's input tokens before
    /// it ends, and a daemon kill mid-stream does not lose them).
    pub_in: u64 = 0,
    pub_out: u64 = 0,

    pub fn payload(o: *BodyOut, b: []const u8) void {
        if (o.failed or b.len == 0) return;
        o.bytes +|= b.len;
        if (o.meter) {
            o.scan.payload(b);
            o.publish();
        }
        if (!o.scrub.feed(o.scratch, b, o)) o.failed = true;
    }

    /// Add usage seen since the last call to the gateway's counters.
    pub fn publish(o: *BodyOut) void {
        if (o.scan.input > o.pub_in) {
            _ = o.g.usage.input_tokens.fetchAdd(o.scan.input - o.pub_in, .monotonic);
            o.pub_in = o.scan.input;
        }
        if (o.scan.output > o.pub_out) {
            _ = o.g.usage.output_tokens.fetchAdd(o.scan.output - o.pub_out, .monotonic);
            o.pub_out = o.scan.output;
        }
    }

    pub fn emit(o: *BodyOut, b: []const u8) bool {
        if (b.len == 0) return true;
        var hb: [24]u8 = undefined;
        const h = std.fmt.bufPrint(&hb, "{x}\r\n", .{b.len}) catch unreachable;
        const t = o.g.opts.idle_timeout_ms;
        return proxy.writeAllPoll(o.cfd, h, o.g.stop_fd, t) and proxy.writeAllPoll(o.cfd, b, o.g.stop_fd, t) and
            proxy.writeAllPoll(o.cfd, "\r\n", o.g.stop_fd, t);
    }
};

pub const Gateway = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    /// Copies of the routes' strings and extra_paths (keys zeroed on stop).
    arena: std.heap.ArenaAllocator,
    listen_fd: fd_t,
    stop_fd: fd_t,
    acceptor: ?std.Thread = null,
    slots: []proxy.Slot,
    /// Each slot's upstream socket (-1: none), under `ufd_lock`, so revoke
    /// can shut it down without racing its close.
    ufds: []fd_t,
    ufd_lock: std.atomic.Mutex = .unlocked,
    usage: Usage = .{},
    revoked: std.atomic.Value(bool) = .init(false),
    preauth: std.atomic.Value(u32) = .init(0),
    budget_lock: std.atomic.Mutex = .unlocked,
    /// A request was refused for the daily token budget (jf2-author: the
    /// turn's result then says so instead of the CLI's own 429 text).
    budget_hit: std.atomic.Value(bool) = .init(false),
    day: u64 = 0,
    day_base: u64 = 0,
    /// Tokens charged on `day` by this gateway (measured, or the
    /// reservation when a response carried no usage).
    day_used: u64 = 0,
    reserved: u64 = 0,
    /// Tokens settled above their reservations (since start; settle).
    overshoot: u64 = 0,
    /// Every route the gateway serves (built-ins first), arena copies.
    table: []ProviderRoute = &.{},
    /// Every real key the gateway holds: scrubbed from every response.
    keys: [][]const u8 = &.{},

    pub const Error = error{ OutOfMemory, SystemResources };

    /// Serve on an already listening socket (taken over, even on error).
    pub fn startOn(gpa: std.mem.Allocator, lfd: fd_t, opts_in: Options) Error!*Gateway {
        errdefer proxy.closeFd(lfd);
        const efd_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(efd_rc) != .SUCCESS) return error.SystemResources;
        const efd: fd_t = @intCast(efd_rc);
        errdefer proxy.closeFd(efd);
        const fl = linux.fcntl(lfd, linux.F.GETFL, 0);
        if (linux.errno(fl) == .SUCCESS) _ = linux.fcntl(lfd, linux.F.SETFL, fl | @as(usize, 1 << @bitOffsetOf(linux.O, "NONBLOCK")));
        const g = try gpa.create(Gateway);
        errdefer gpa.destroy(g);
        g.* = .{ .gpa = gpa, .opts = opts_in, .arena = .init(gpa), .listen_fd = lfd, .stop_fd = efd, .slots = &.{}, .ufds = &.{}, .day = if (opts_in.day == 0) utcDayNow() else opts_in.day, .day_base = opts_in.day_base };
        errdefer {
            g.wipeKeys();
            g.arena.deinit();
        }
        const aa = g.arena.allocator();
        g.opts.anthropic = null;
        g.opts.openai = null;
        g.opts.providers = &.{};
        var table: std.ArrayList(ProviderRoute) = .empty;
        if (opts_in.anthropic) |r| try table.append(aa, builtinRoute(.anthropic, r));
        if (opts_in.openai) |r| try table.append(aa, builtinRoute(.openai, r));
        try table.appendSlice(aa, opts_in.providers);
        const keys = try aa.alloc([]const u8, table.items.len);
        for (table.items, keys, 1..) |*p, *k, n| {
            try copyRoute(aa, p);
            k.* = p.route.key;
            // wipeKeys covers this copy from here on, also on an error.
            g.table = table.items[0..n];
        }
        // A built-in's upstream comes with its Route: allow_private stays.
        g.keys = keys;
        const xs = try aa.alloc([]const u8, opts_in.extra_paths.len);
        for (opts_in.extra_paths, xs) |s, *d| d.* = try aa.dupe(u8, s);
        g.opts.extra_paths = xs;
        g.opts.instance = try aa.dupe(u8, opts_in.instance);
        g.slots = try gpa.alloc(proxy.Slot, @max(1, opts_in.max_conns));
        errdefer gpa.free(g.slots);
        for (g.slots) |*s| s.* = .{};
        g.ufds = try gpa.alloc(fd_t, g.slots.len);
        errdefer gpa.free(g.ufds);
        @memset(g.ufds, -1);
        g.acceptor = std.Thread.spawn(.{ .stack_size = 64 * 1024 }, acceptLoop, .{g}) catch return error.SystemResources;
        return g;
    }

    fn wipeKeys(g: *Gateway) void {
        for (g.table) |p| {
            for (p.forms[@min(1, p.forms.len)..]) |f| std.crypto.secureZero(u8, @constCast(f));
            std.crypto.secureZero(u8, @constCast(p.route.key));
        }
        std.crypto.secureZero(u8, &g.opts.token);
    }

    pub fn builtinRoute(b: Provider, r: Route) ProviderRoute {
        return switch (b) {
            .anthropic => .{ .name = "anthropic", .route = r, .calls = .anthropic, .errors = .anthropic, .cap_field = "max_tokens", .builtin = .anthropic },
            .openai => .{ .name = "openai", .route = r, .calls = .openai, .errors = .openai, .cap_field = "max_output_tokens", .cap_insert = true, .builtin = .openai },
        };
    }

    /// Deep copy of a route's strings into the gateway's arena.
    fn copyRoute(aa: std.mem.Allocator, p: *ProviderRoute) error{OutOfMemory}!void {
        p.name = try aa.dupe(u8, p.name);
        p.route.key = try aa.dupe(u8, p.route.key);
        errdefer std.crypto.secureZero(u8, @constCast(p.route.key));
        p.route.upstream.host = try aa.dupe(u8, p.route.upstream.host);
        p.route.upstream.prefix = try aa.dupe(u8, p.route.upstream.prefix);
        switch (p.route.style) {
            .header => |h| p.route.style = .{ .header = try aa.dupe(u8, h) },
            .query => |h| p.route.style = .{ .query = try aa.dupe(u8, h) },
            .basic => |h| p.route.style = .{ .basic = try aa.dupe(u8, h) },
            else => {},
        }
        const hs = try aa.alloc(Header, p.route.extra_headers.len);
        for (p.route.extra_headers, hs) |s, *d| d.* = .{ .name = try aa.dupe(u8, s.name), .value = try aa.dupe(u8, s.value) };
        p.route.extra_headers = hs;
        inline for (.{ "extra_calls", "models", "hosts" }) |f| {
            const xs = try aa.alloc([]const u8, @field(p, f).len);
            for (@field(p, f), xs) |s, *d| d.* = try aa.dupe(u8, s);
            @field(p, f) = xs;
        }
        p.cap_field = try aa.dupe(u8, p.cap_field);
        p.scopes = try aa.dupe(*Ledger.Entry, p.scopes);
        p.forms = try wireForms(aa, p.route);
    }

    fn find(g: *Gateway, kind: RouteKind, name: []const u8) ?*ProviderRoute {
        for (g.table) |*p| if (p.kind == kind and std.mem.eql(u8, p.name, name)) return p;
        return null;
    }

    /// Any token budget applies to requests on `p`.
    fn budgeted(g: *const Gateway, p: *const ProviderRoute) bool {
        if (!p.meter) return false;
        if (g.opts.max_tokens_per_day > 0) return true;
        for (p.scopes) |e| if (e.max_tokens > 0) return true;
        return false;
    }

    /// Budgeted and the provider has an output cap the gateway can rewrite.
    fn capsOutput(g: *const Gateway, p: *const ProviderRoute) bool {
        return p.cap_field.len > 0 and g.budgeted(p);
    }

    /// Effective at once: every later request is refused, the listener is
    /// shut down (new connections are refused by the kernel), the stop
    /// event wakes every wait of every connection thread, and live upstream
    /// sockets are shut down. `stop` still joins and frees.
    pub fn revoke(g: *Gateway) void {
        g.revoked.store(true, .release);
        _ = linux.shutdown(g.listen_fd, linux.SHUT.RDWR);
        const one: u64 = 1;
        _ = linux.write(g.stop_fd, std.mem.asBytes(&one), 8);
        spinLock(&g.ufd_lock);
        defer g.ufd_lock.unlock();
        for (g.ufds) |fd| if (fd >= 0) {
            _ = linux.shutdown(fd, linux.SHUT.RDWR);
        };
    }

    pub fn stop(g: *Gateway) void {
        _ = g.stopWithUsage();
    }

    pub const Snapshot = struct {
        requests: u64 = 0,
        input_tokens: u64 = 0,
        output_tokens: u64 = 0,
        refused: u64 = 0,
        /// UTC day of `day_tokens` (requests after midnight count on the new day).
        day: u64 = 0,
        day_tokens: u64 = 0,
    };

    /// `revoke`, join every thread, then return the final counts (nothing
    /// is counted after the snapshot) and free everything, keys wiped.
    pub fn stopWithUsage(g: *Gateway) Snapshot {
        g.revoke();
        if (g.acceptor) |t| t.join();
        const snap: Snapshot = .{
            .requests = g.usage.requests.load(.acquire),
            .input_tokens = g.usage.input_tokens.load(.acquire),
            .output_tokens = g.usage.output_tokens.load(.acquire),
            .refused = g.usage.refused.load(.acquire),
            .day = g.day,
            .day_tokens = g.day_used,
        };
        proxy.closeFd(g.listen_fd);
        proxy.closeFd(g.stop_fd);
        g.gpa.free(g.slots);
        g.gpa.free(g.ufds);
        g.wipeKeys();
        g.arena.deinit();
        g.gpa.destroy(g);
        return snap;
    }

    /// The counts so far, while it runs (jf2-turn: saved during a turn so
    /// a daemon crash cannot refund spend). `day_tokens` counts in-flight
    /// reservations as spent until they settle: a crash mid-request never
    /// hands the reservation back.
    pub fn snapshot(g: *Gateway) Snapshot {
        spinLock(&g.budget_lock);
        defer g.budget_lock.unlock();
        return .{
            .requests = g.usage.requests.load(.acquire),
            .input_tokens = g.usage.input_tokens.load(.acquire),
            .output_tokens = g.usage.output_tokens.load(.acquire),
            .refused = g.usage.refused.load(.acquire),
            .day = g.day,
            .day_tokens = g.day_used +| g.reserved,
        };
    }

    /// A client connection is being served now. Reads the slots' flags
    /// only, never their threads.
    pub fn busy(g: *const Gateway) bool {
        for (g.slots) |*s| if (s.busy.load(.acquire) and !s.done.load(.acquire)) return true;
        return false;
    }

    /// Measured tokens so far (input + output).
    pub fn tokensUsed(g: *Gateway) u64 {
        return g.usage.input_tokens.load(.acquire) + g.usage.output_tokens.load(.acquire);
    }

    /// Tokens charged today (settled requests).
    pub fn dayUsed(g: *Gateway) u64 {
        spinLock(&g.budget_lock);
        defer g.budget_lock.unlock();
        return g.day_used;
    }

    /// Under budget_lock: a new UTC day starts the day's count again.
    fn rollover(g: *Gateway) void {
        const today = utcDayNow();
        if (today != g.day) {
            g.day = today;
            g.day_base = 0;
            g.day_used = 0;
        }
    }

    /// Any budget left right now (checked before connecting); false sets
    /// `a.why` (null: the instance's own daily budget).
    fn budgetOpen(g: *Gateway, a: *Acct) bool {
        if (!a.metered) return true;
        if (g.opts.max_tokens_per_day > 0) {
            spinLock(&g.budget_lock);
            defer g.budget_lock.unlock();
            g.rollover();
            if (budgetLeft(g.opts.max_tokens_per_day, g.day_base +| g.day_used +| g.reserved) == null) return false;
        }
        if (g.opts.ledger) |l| if (a.scopes.len > 0) {
            spinLock(&l.lock);
            defer l.lock.unlock();
            const today = utcDayNow();
            for (a.scopes) |e| {
                e.roll(today);
                if (e.max_tokens > 0 and budgetLeft(e.max_tokens, e.tokens +| e.reserved) == null) {
                    a.why = e;
                    return false;
                }
            }
        };
        return true;
    }

    /// Reserve `in_est + out_est` tokens, capped at what is left of the
    /// day's budget (a request's worst case can pass the whole budget);
    /// false = less than `budget_floor` left.
    fn reserve(g: *Gateway, a: *Acct, in_est: u64, out_est: u64) bool {
        if (!a.metered) {
            a.reserved = true;
            return true;
        }
        spinLock(&g.budget_lock);
        defer g.budget_lock.unlock();
        g.rollover();
        var est = in_est +| out_est;
        if (g.opts.max_tokens_per_day > 0) {
            // Every in-flight reservation counts, so together they never
            // pass what is left of the day.
            const left = budgetLeft(g.opts.max_tokens_per_day, g.day_base +| g.day_used +| g.reserved) orelse return false;
            // The input alone uses up what is left: no room for output.
            if (out_est > 0 and in_est >= left) return false;
            est = @min(est, left);
        }
        // dx-secrets: the provider / project / instance scopes too; the
        // strictest one bounds the reservation (and so the output cap).
        const l = g.opts.ledger;
        if (l != null and a.scopes.len > 0) spinLock(&l.?.lock);
        defer if (l != null and a.scopes.len > 0) l.?.lock.unlock();
        if (l != null) {
            const today = utcDayNow();
            for (a.scopes) |e| {
                e.roll(today);
                if (e.max_tokens == 0) continue;
                const left = budgetLeft(e.max_tokens, e.tokens +| e.reserved) orelse {
                    a.why = e;
                    e.refused += 1;
                    return false;
                };
                if (out_est > 0 and in_est >= left) {
                    a.why = e;
                    e.refused += 1;
                    return false;
                }
                est = @min(est, left);
            }
            for (a.scopes) |e| e.reserved +|= est;
        }
        g.reserved += est;
        a.est = est;
        a.in_est = @min(in_est, est);
        a.reserved = true;
        return true;
    }

    /// Release the reservation and charge what the request cost. A
    /// response relayed to its end: the measured usage, else the
    /// reservation (a 2xx without usage) or nothing (an error without
    /// usage). Cut off (client gone, upstream gone, revoked): the larger of
    /// the measured usage and the reservation, since the upstream may keep
    /// generating what nobody reads.
    fn settle(g: *Gateway, a: *const Acct) void {
        if (!a.reserved or !a.metered) return;
        const measured = a.input +| a.output;
        const charge = if (!a.sent)
            0
        else if (!a.complete)
            cutOffCharge(a.*)
        else if (measured > 0)
            measured
        else if (a.status >= 200 and a.status < 300)
            a.est
        else
            0;
        spinLock(&g.budget_lock);
        defer g.budget_lock.unlock();
        if (g.opts.ledger) |l| if (a.scopes.len > 0) {
            spinLock(&l.lock);
            defer l.lock.unlock();
            const today = utcDayNow();
            for (a.scopes) |e| {
                e.reserved -|= a.est;
                e.roll(today);
                e.tokens +|= charge;
                e.total_tokens +|= charge;
            }
        };
        g.reserved -|= a.est;
        g.rollover();
        g.day_used +|= charge;
        // Cost more than reserved (the input estimate was low, or the
        // upstream ignored the cap): recorded; budgetOpen refuses until
        // the day's spend is back under the budget (the next UTC day).
        if (charge > a.est) g.overshoot +|= charge - a.est;
    }

    fn setUfd(g: *Gateway, i: usize, fd: fd_t) void {
        spinLock(&g.ufd_lock);
        defer g.ufd_lock.unlock();
        g.ufds[i] = fd;
        // Revoked meanwhile: this socket must not outlive it either.
        if (fd >= 0 and g.revoked.load(.acquire)) _ = linux.shutdown(fd, linux.SHUT.RDWR);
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
            if (pfd[1].revents != 0 or g.revoked.load(.acquire)) return;
            if (pfd[0].revents & (linux.POLL.ERR | linux.POLL.NVAL | linux.POLL.HUP) != 0) return;
            if (pfd[0].revents & linux.POLL.IN == 0) continue;
            const arc = linux.accept4(g.listen_fd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            if (linux.errno(arc) != .SUCCESS) {
                switch (linux.errno(arc)) {
                    .MFILE, .NFILE, .NOBUFS, .NOMEM => if (proxy.waitStop(g.stop_fd, 100)) return,
                    .INVAL => return, // shut down by revoke
                    else => {},
                }
                continue;
            }
            const cfd: fd_t = @intCast(arc);
            if (g.preauth.fetchAdd(1, .acq_rel) >= g.opts.preauth_max) {
                _ = g.preauth.fetchSub(1, .acq_rel);
                respond(cfd, .unavailable, "too many connections waiting for the token check", false);
                proxy.closeFd(cfd);
                continue;
            }
            if (global_live.fetchAdd(1, .acq_rel) >= g.opts.global_max) {
                _ = global_live.fetchSub(1, .acq_rel);
                _ = g.preauth.fetchSub(1, .acq_rel);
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
            _ = g.preauth.fetchSub(1, .acq_rel);
            respond(cfd, .unavailable, "too many concurrent gateway connections for this instance", false);
            proxy.closeFd(cfd);
        }
    }

    fn serve(g: *Gateway, slot: *proxy.Slot, cfd: fd_t) void {
        defer slot.done.store(true, .release);
        defer _ = global_live.fetchSub(1, .acq_rel);
        defer proxy.closeFd(cfd);
        var authed = false;
        defer if (!authed) {
            _ = g.preauth.fetchSub(1, .acq_rel);
        };
        const c = g.gpa.create(Conn) catch return respond(cfd, .unavailable, "out of memory", false);
        defer {
            // Cleartext copies of the rewritten head (real key): the head
            // itself, the TLS plaintext buffer, the plain-http socket buffer.
            std.crypto.secureZero(u8, &c.out);
            std.crypto.secureZero(u8, &c.tls_out);
            std.crypto.secureZero(u8, &c.sock_out);
            g.gpa.destroy(c);
        }
        const idx = (@intFromPtr(slot) - @intFromPtr(g.slots.ptr)) / @sizeOf(proxy.Slot);
        g.handle(c, cfd, idx, &authed);
    }

    fn refuse(g: *Gateway, cfd: fd_t, s: Status, why: []const u8, openai: bool) void {
        _ = g.usage.refused.fetchAdd(1, .monotonic);
        respond(cfd, s, why, openai);
    }

    /// 429 for a daily token budget: names the scope and the limit (the
    /// instance's own budget: `budgetMessage`).
    fn refuseBudget(g: *Gateway, cfd: fd_t, openai: bool, why: ?*Ledger.Entry) void {
        var b: [384]u8 = undefined;
        if (why) |e| {
            const msg = std.fmt.bufPrint(&b, "daily token budget for {s} reached ({d} tokens per day); resets at 00:00 UTC", .{ e.label[0..@min(e.label.len, 200)], e.max_tokens }) catch "daily token budget reached; resets at 00:00 UTC";
            return g.refuse(cfd, .too_many, msg, openai);
        }
        g.budget_hit.store(true, .release);
        g.refuse(cfd, .too_many, budgetMessage(&b, g.opts.instance, g.opts.max_tokens_per_day), openai);
    }

    /// 429 for a requests-per-day budget.
    fn refuseRequests(g: *Gateway, cfd: fd_t, openai: bool, e: *Ledger.Entry) void {
        var b: [384]u8 = undefined;
        const msg = std.fmt.bufPrint(&b, "daily request budget for {s} reached ({d} requests per day); resets at 00:00 UTC", .{ e.label[0..@min(e.label.len, 200)], e.max_requests }) catch "daily request budget reached; resets at 00:00 UTC";
        g.refuse(cfd, .too_many, msg, openai);
    }

    /// True once a request was refused for the daily token budget.
    pub fn budgetHit(g: *const Gateway) bool {
        return g.budget_hit.load(.acquire);
    }

    fn refuseFmt(g: *Gateway, cfd: fd_t, s: Status, openai: bool, comptime fmt: []const u8, args: anytype) void {
        var b: [384]u8 = undefined;
        g.refuse(cfd, s, std.fmt.bufPrint(&b, fmt, args) catch "refused", openai);
    }

    fn handle(g: *Gateway, c: *Conn, cfd: fd_t, slot_i: usize, authed: *bool) void {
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
        // 2. Route, token, allowlist, budget.
        const tg = targetOf(head.target) orelse return g.refuse(cfd, .not_found, "unknown path: use /p/<provider>/..., " ++ anthropic_prefix ++ "/..., " ++ openai_prefix ++ "/..., /git/<secret>/<host>/... or /h/<secret>/<host>/...", false);
        const pe = g.find(tg.kind, tg.name) orelse
            return g.refuseFmt(cfd, .not_found, tg.builtin != .anthropic, "no credential is configured for '{s}' on this instance (not configured, or not granted to it)", .{tg.name});
        const is_oai = pe.errors == .openai;
        var route = pe.route;
        var url_buf: [300]u8 = undefined;
        if (pe.kind != .api) {
            const known = for (pe.hosts) |h| {
                if (std.ascii.eqlIgnoreCase(h, tg.host)) break true;
            } else false;
            if (!known) return g.refuseFmt(cfd, .forbidden, is_oai, "host '{s}' is not one of secret {s}'s hosts", .{ tg.host[0..@min(tg.host.len, 128)], pe.name });
            const url = std.fmt.bufPrint(&url_buf, "{s}://{s}", .{ if (pe.route.upstream.tls) "https" else "http", tg.host }) catch
                return g.refuse(cfd, .bad_request, "host too long", is_oai);
            route.upstream = parseUpstream(url, true) catch return g.refuse(cfd, .bad_request, "bad host in the request path", is_oai);
            route.upstream.allow_private = pe.route.upstream.allow_private;
        }
        if (g.revoked.load(.acquire)) return g.refuse(cfd, .unauthorized, "the instance's gateway token was revoked", is_oai);
        const got = presented(head.headers) orelse return g.refuse(cfd, .unauthorized, "missing or invalid gateway token", is_oai);
        if (!verify(&g.opts.token, got)) return g.refuse(cfd, .unauthorized, "missing or invalid gateway token", is_oai);
        _ = g.preauth.fetchSub(1, .acq_rel);
        authed.* = true;
        const pq = splitQuery(tg.rest);
        if (!canonicalPath(pq.path))
            return g.refuse(cfd, .forbidden, "non-canonical request path (empty, '.' or '..' segments, backslashes and percent-encoded '/', '\\\\', '.' are refused)", is_oai);
        switch (route.style) {
            .query => |q| if (queryHas(pq.query, q)) return g.refuseFmt(cfd, .forbidden, is_oai, "the query names '{s}' itself; the gateway adds the credential", .{q}),
            else => {},
        }
        if (!allowedFor(pe, head.method, pq.path, pq.query, g.opts.extra_paths)) {
            if (pe.builtin) |b| return g.refuseFmt(cfd, .forbidden, is_oai, "{s} {s}{s} is not an API call this gateway forwards (operators can add it to [agents.gateway] extra_paths)", .{ head.method, if (b == .openai) openai_prefix else anthropic_prefix, pq.path });
            return g.refuseFmt(cfd, .forbidden, is_oai, "{s} {s} is not a call the gateway forwards for '{s}' (operators can add \"METHOD /path\" to its calls)", .{ head.method, pq.path[0..@min(pq.path.len, 200)], pe.name });
        }
        var acct: Acct = .{ .metered = pe.meter, .scopes = pe.scopes };
        defer g.settle(&acct);
        if (g.opts.ledger) |l| if (l.takeRequest(pe.scopes)) |e| return g.refuseRequests(cfd, is_oai, e);
        if (!g.budgetOpen(&acct))
            return g.refuseBudget(cfd, is_oai, acct.why);
        var ow: std.Io.Writer = .fixed(&c.out);
        const rw = rewriteRequestFramed(&ow, head, tg.rest, route, null) catch |e| return switch (e) {
            error.Unsupported => g.refuse(cfd, .not_implemented, "only Transfer-Encoding: chunked is supported", is_oai),
            error.BadFraming => g.refuse(cfd, .bad_request, "conflicting, repeated or non-canonical Content-Length / Transfer-Encoding", is_oai),
            error.WriteFailed => g.refuse(cfd, .too_large, "request head too large", is_oai),
        };
        // A model allowlist, or any token budget on the route (metered),
        // reads the whole body first: buffered (a chunked one too, sent on
        // with a Content-Length), parsed fully as JSON (inspectBody), and
        // the reservation sized on all of it (jf2-cl, dx-secrets r1).
        const capping = g.capsOutput(pe);
        const need_model = pe.models.len > 0;
        const metered = g.budgeted(pe);
        const buffering = need_model or metered;
        if (need_model and rw.framing == .none)
            return g.refuseFmt(cfd, .bad_request, is_oai, "'{s}' has a model allowlist: the request needs a JSON body with a top-level \"model\"", .{pe.name});
        // Never more than the daemon-wide cap can hold (else 503 forever).
        const body_max = @min(g.opts.max_request_body, g.opts.max_buffered_total -| cap_slack);
        const chunked_in = buffering and rw.framing == .chunked;
        var buffered_len: u64 = if (buffering) switch (rw.framing) {
            .length => |l| l,
            .chunked => body_max,
            else => 0,
        } else 0;
        if (buffered_len > body_max)
            return g.refuseFmt(cfd, .payload_too_large, is_oai, "request body of {d} bytes is over the gateway's limit of {d} ([agents.gateway] max_request_body)", .{ buffered_len, body_max });
        // Daemon-wide: all gateways together buffer at most
        // max_buffered_total bytes; claimed before anything is reserved.
        var held: BufferedBytes = .{ .counter = &global_buffered, .cap = g.opts.max_buffered_total };
        defer held.give();
        if (buffered_len > 0 and !held.take(buffered_len + cap_slack)) {
            _ = g.usage.refused.fetchAdd(1, .monotonic);
            return respondRetry(cfd, .unavailable, "gateway busy: too many large request bodies buffered on this host at once, retry", is_oai, 1);
        }
        if (rw.expect_continue) {
            if (!proxy.writeAllPoll(cfd, "HTTP/1.1 100 Continue\r\n\r\n", g.stop_fd, g.opts.idle_timeout_ms)) return;
        }
        // The whole body came with the head (the usual case): reserve before
        // connecting at all.
        const pre = c.head[head.head_len..n];
        var body_buf: []u8 = &.{};
        defer if (body_buf.len > 0) g.gpa.free(body_buf);
        var body_len: usize = 0;
        if (buffered_len > 0) {
            body_len = @intCast(buffered_len);
            body_buf = g.gpa.alloc(u8, body_len + cap_slack) catch
                return g.refuse(cfd, .unavailable, "out of memory buffering the request body", is_oai);
            if (chunked_in) {
                body_len = g.readChunked(cfd, body_buf[0..body_len], pre, is_oai) orelse return;
                buffered_len = body_len;
            } else if (!g.readBody(cfd, body_buf[0..body_len], pre, is_oai)) return;
            var ia = std.heap.ArenaAllocator.init(g.gpa);
            defer ia.deinit();
            const chk = inspectBody(ia.allocator(), body_buf[0..body_len], if (metered) pe.cap_field else "", need_model);
            switch (chk) {
                .ok => |model| if (need_model) {
                    const mdl = model orelse
                        return g.refuseFmt(cfd, .bad_request, is_oai, "'{s}' has a model allowlist: the body needs a top-level \"model\" string", .{pe.name});
                    const allowed = for (pe.models) |mm| {
                        if (std.mem.eql(u8, mm, mdl)) break true;
                    } else false;
                    if (!allowed) return g.refuseFmt(cfd, .forbidden, is_oai, "model '{s}' is not allowed on '{s}' (its models list)", .{ mdl[0..@min(mdl.len, 128)], pe.name });
                },
                .refuse => |why| return g.refuseFmt(cfd, .bad_request, is_oai, "'{s}': {s}", .{ pe.name, why }),
            }
            const want0: ?u64 = if (pe.cap_field.len > 0) topValue(pe.cap_field, body_buf[0..body_len]) else null;
            if (!g.reserveFor(&acct, buffered_len, want0, pe))
                return g.refuseBudget(cfd, is_oai, acct.why);
            if (capping) {
                const Grant = struct {
                    g: *Gateway,
                    acct: *Acct,
                    pe: *const ProviderRoute,
                    /// What the reservation left for output; capped there.
                    pub fn decide(d: *const @This(), v: ?u64) CapDecision {
                        const want = d.g.outWant(v, d.pe);
                        const granted = d.acct.est -| d.acct.in_est;
                        return if (granted < want) .{ .cap = granted } else .keep;
                    }
                };
                var cf: CapField = .{ .field = pe.cap_field, .insert = pe.cap_insert };
                body_len = capInPlace(&cf, body_buf, body_len, &Grant{ .g = g, .acct = &acct, .pe = pe }) orelse
                    return g.refuse(cfd, .bad_request, "max_tokens / max_output_tokens is not a number the gateway can meter", is_oai);
            }
            if (body_len != buffered_len or chunked_in) {
                ow = .fixed(&c.out);
                _ = rewriteRequestFramed(&ow, head, tg.rest, route, body_len) catch
                    return g.refuse(cfd, .too_large, "request head too large", is_oai);
            }
        }
        switch (rw.framing) {
            .none, .length => {
                const len: u64 = if (rw.framing == .length) rw.framing.length else 0;
                if (pre.len >= len) {
                    const want: ?u64 = if (pe.cap_field.len > 0) topValue(pe.cap_field, pre[0..@intCast(len)]) else null;
                    if (!g.reserveFor(&acct, len, want, pe))
                        return g.refuseBudget(cfd, is_oai, acct.why);
                }
            },
            else => {},
        }
        // 3. Upstream connection (+ TLS).
        const ufd = g.connectUpstream(route.upstream) catch |e| return switch (e) {
            error.Stopped => {},
            error.Timeout => g.refuse(cfd, .gateway_timeout, "upstream connect or name resolution timed out", is_oai),
            error.Failed => g.refuse(cfd, .bad_gateway, "cannot connect to the upstream API", is_oai),
            error.NotLoopback => g.refuse(cfd, .bad_gateway, "plain-http upstream resolved to a non-loopback address; refused", is_oai),
            error.Private => g.refuse(cfd, .bad_gateway, "https upstream resolved to a loopback, private or link-local address; refused (the operator can set allow_private = true on the provider)", is_oai),
        };
        defer proxy.closeFd(ufd);
        g.setUfd(slot_i, ufd);
        defer g.setUfd(slot_i, -1);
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
        // 4. Request: head, then the body re-framed; the budget is reserved
        // before its last byte leaves (an incomplete request is never run).
        up_w.writeAll(ow.buffered()) catch return g.refuse(cfd, .bad_gateway, "upstream write failed", is_oai);
        std.crypto.secureZero(u8, ow.buffered());
        if (buffered_len > 0 or chunked_in) {
            up_w.writeAll(body_buf[0..body_len]) catch return g.refuse(cfd, .bad_gateway, "upstream write failed", is_oai);
        } else if (!g.sendBody(c, cfd, up_w, rw.framing, pre, &acct, pe)) return;
        up_w.flush() catch return g.refuse(cfd, .bad_gateway, "upstream write failed", is_oai);
        if (use_tls) c.fdio.writer.flush() catch return g.refuse(cfd, .bad_gateway, "upstream write failed", is_oai);
        acct.sent = true;
        // The body is upstream: its buffer and claim go now, not when the
        // (possibly long, streamed) response ends.
        if (body_buf.len > 0) {
            g.gpa.free(body_buf);
            body_buf = &.{};
        }
        held.give();
        // 5. Response head (interim 1xx skipped).
        const head_req = std.mem.eql(u8, head.method, "HEAD");
        const rh = while (true) {
            const h = g.readRespHead(c, up_r, head_req) orelse {
                if (c.fdio.stopped) return;
                return g.refuse(cfd, .bad_gateway, "bad, ambiguous or no response from the upstream API", is_oai);
            };
            if (h.rh.status >= 100 and h.rh.status < 200) {
                if (h.rh.status == 101) return g.refuse(cfd, .bad_gateway, "upstream switched protocols", is_oai);
                continue;
            }
            break h;
        };
        acct.status = rh.rh.status;
        var rw2: std.Io.Writer = .fixed(&c.out);
        const git = pe.kind == .git;
        if (git and headEchoes(c.resp[0..rh.rh.head_len], rh.hs, pe.forms))
            return g.refuse(cfd, .bad_gateway, "the upstream response echoed the credential; refused (git responses are never altered)", is_oai);
        rewriteResponseAll(&rw2, c.resp[0..rh.rh.head_len], rh.rh, rh.hs, "", pe.forms) catch return g.refuse(cfd, .bad_gateway, "upstream response head too large", is_oai);
        if (!proxy.writeAllPoll(cfd, rw2.buffered(), g.stop_fd, g.opts.idle_timeout_ms)) return;
        _ = g.usage.requests.fetchAdd(1, .monotonic);
        // 6. Response body: decoded, metered, scrubbed, re-chunked.
        var scan: UsageScan = .{};
        // Only this route's own key forms: no other key can be in it, and
        // a longer foreign key would hold back SSE bytes for nothing.
        var scrub: Scrub = .{ .secret = "", .more = pe.forms, .carry = &c.carry, .fail_on_hit = git };
        var out: BodyOut = .{ .g = g, .cfd = cfd, .scan = &scan, .scrub = &scrub, .scratch = &c.scratch, .meter = pe.meter };
        defer {
            acct.input = scan.input;
            acct.output = scan.output;
            acct.streamed = out.bytes;
            out.publish();
        }
        if (rh.rh.framing == .none) {
            acct.complete = true;
            return;
        }
        var dc: Dechunk = .{};
        var left: u64 = switch (rh.rh.framing) {
            .length => |l| l,
            else => 0,
        };
        while (true) {
            switch (rh.rh.framing) {
                .length => if (left == 0) break,
                .chunked => if (dc.done()) break,
                else => {},
            }
            const avail = up_r.peekGreedy(1) catch |e| {
                if (e == error.EndOfStream and rh.rh.framing == .until_eof) break;
                return;
            };
            var take = avail.len;
            switch (rh.rh.framing) {
                .length => {
                    take = @intCast(@min(left, avail.len));
                    out.payload(avail[0..take]);
                    left -= take;
                },
                .chunked => take = dc.feed(avail, &out) catch return,
                .until_eof => out.payload(avail),
                .none => unreachable,
            }
            if (out.failed) {
                // git: the body echoed the credential. The head is out, so
                // the stream is cut (no final chunk): git reports a broken
                // transfer instead of reading an altered pkt-line.
                if (scrub.hit) _ = g.usage.refused.fetchAdd(1, .monotonic);
                return;
            }
            up_r.toss(take);
        }
        if (!scrub.finish(&out)) return;
        if (!proxy.writeAllPoll(cfd, "0\r\n\r\n", g.stop_fd, g.opts.idle_timeout_ms)) return;
        acct.complete = true;
    }


    /// The output part a request asks for: its top-level max_tokens /
    /// max_output_tokens (`want`), else what the provider may produce
    /// without one (OpenAI: `implicit_output` under a budget) or
    /// `default_reserve`.
    fn outWant(g: *Gateway, want: ?u64, pe: *const ProviderRoute) u64 {
        if (want) |w| return w;
        return if (pe.cap_insert and g.budgeted(pe)) @max(g.opts.implicit_output, g.opts.default_reserve) else g.opts.default_reserve;
    }

    /// Reserve for the request: body bytes / 4 (input) plus its output
    /// want (outWant).
    fn reserveFor(g: *Gateway, a: *Acct, body_bytes: u64, want: ?u64, pe: *const ProviderRoute) bool {
        if (a.reserved) return true;
        return g.reserve(a, body_bytes / 4, g.outWant(want, pe));
    }

    /// Read a chunked body, decoded, into `dst` (at most its length):
    /// `pre` first, the rest from the client. Its length, or null (the
    /// client was answered or is gone).
    fn readChunked(g: *Gateway, cfd: fd_t, dst: []u8, pre: []const u8, is_oai: bool) ?usize {
        const Sink = struct {
            dst: []u8,
            n: usize = 0,
            over: bool = false,
            pub fn payload(k: *@This(), b: []const u8) void {
                if (k.n + b.len > k.dst.len) {
                    k.over = true;
                    return;
                }
                @memcpy(k.dst[k.n..][0..b.len], b);
                k.n += b.len;
            }
        };
        var sink: Sink = .{ .dst = dst };
        var dc: Dechunk = .{};
        _ = dc.feed(pre, &sink) catch {
            g.refuse(cfd, .bad_request, "bad chunked request body", is_oai);
            return null;
        };
        const deadline = proxy.monoNs() + (@as(u64, g.opts.body_read_floor_ms) + (dst.len >> 20) * 1000) * std.time.ns_per_ms;
        var buf: [16 * 1024]u8 = undefined;
        while (!dc.done()) {
            if (sink.over) break;
            const now = proxy.monoNs();
            if (now >= deadline) {
                g.refuse(cfd, .request_timeout, "request body not complete in time", is_oai);
                return null;
            }
            switch (proxy.waitIo(cfd, linux.POLL.IN, g.stop_fd, @min(g.opts.idle_timeout_ms, proxy.msUntil(now, deadline)))) {
                .ready => {},
                .timeout => {
                    g.refuse(cfd, .request_timeout, "request body not complete in time", is_oai);
                    return null;
                },
                .stop, .err => return null,
            }
            const rc = linux.read(cfd, &buf, buf.len);
            if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return null;
            _ = dc.feed(buf[0..rc], &sink) catch {
                g.refuse(cfd, .bad_request, "bad chunked request body", is_oai);
                return null;
            };
        }
        if (sink.over) {
            g.refuseFmt(cfd, .payload_too_large, is_oai, "request body is over the gateway's limit of {d} bytes ([agents.gateway] max_request_body)", .{dst.len});
            return null;
        }
        return sink.n;
    }

    /// Read a Content-Length body whole into `dst` (its exact length):
    /// `pre` first (bytes read with the head; any past the length are
    /// dropped, as when forwarding), the rest from the client. False: the
    /// client was answered or is gone.
    fn readBody(g: *Gateway, cfd: fd_t, dst: []u8, pre: []const u8, is_oai: bool) bool {
        var got: usize = @min(pre.len, dst.len);
        @memcpy(dst[0..got], pre[0..got]);
        // A total deadline too (the buffer and its share of the daemon-wide
        // cap are held meanwhile): body_read_floor_ms, plus 1 s per MiB.
        const deadline = proxy.monoNs() + (@as(u64, g.opts.body_read_floor_ms) + (dst.len >> 20) * 1000) * std.time.ns_per_ms;
        while (got < dst.len) {
            const now = proxy.monoNs();
            if (now >= deadline) {
                g.refuse(cfd, .request_timeout, "request body not complete in time", is_oai);
                return false;
            }
            switch (proxy.waitIo(cfd, linux.POLL.IN, g.stop_fd, @min(g.opts.idle_timeout_ms, proxy.msUntil(now, deadline)))) {
                .ready => {},
                .timeout => {
                    g.refuse(cfd, .request_timeout, "request body not complete in time", is_oai);
                    return false;
                },
                .stop, .err => return false,
            }
            const rc = linux.read(cfd, dst[got..].ptr, dst.len - got);
            if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return false;
            got += rc;
        }
        return true;
    }

    /// Forward the request body (`pre`: bytes read with the head first):
    /// Content-Length bodies as they are (same length: a cap is rewritten
    /// in place; an OpenAI one under a budget is buffered by the caller
    /// instead: readBody + capInPlace), chunked
    /// ones re-chunked without trailers. The reservation is made before
    /// the last byte (or the final chunk) is written, so a refused request
    /// never completes. Under a daily budget the body's output cap is
    /// rewritten to what the reservation left for output (CapField), so
    /// the upstream cannot spend past the day's budget by more than the
    /// input estimate's error (body bytes / 4; for a chunked body, the
    /// bytes seen when the cap was decided).
    fn sendBody(g: *Gateway, c: *Conn, cfd: fd_t, w: *std.Io.Writer, framing: Framing, pre: []const u8, acct: *Acct, pe: *const ProviderRoute) bool {
        const capping = g.capsOutput(pe);
        const is_oai = pe.errors == .openai;
        const field: []const u8 = pe.cap_field;
        const total: ?u64 = switch (framing) {
            .length => |l| l,
            else => null,
        };
        const Fwd = struct {
            g: *Gateway,
            acct: *Acct,
            w: *std.Io.Writer,
            pe: *const ProviderRoute,
            chunked: bool,
            total: ?u64,
            capping: bool,
            cap: CapField,
            /// The same field found on the raw body (the value before any
            /// rewrite), read ahead of the forwarding pass.
            probe: CapField,
            probe_sink: ProbeSink = .{},
            bytes: u64 = 0,
            failed: bool = false,
            refused: bool = false,

            pub fn payload(f: *@This(), b: []const u8) void {
                if (f.failed or f.refused or b.len == 0) return;
                f.bytes += b.len;
                if (!f.capping) return f.emit(b);
                f.cap.feed(b, f);
                if (f.cap.stopped) f.refused = true;
            }

            /// Body bytes as they go upstream (chunk-framed or raw).
            pub fn emit(f: *@This(), b: []const u8) void {
                if (f.failed or b.len == 0) return;
                if (f.chunked) {
                    f.w.print("{x}\r\n", .{b.len}) catch {
                        f.failed = true;
                        return;
                    };
                }
                f.w.writeAll(b) catch {
                    f.failed = true;
                    return;
                };
                if (f.chunked) f.w.writeAll("\r\n") catch {
                    f.failed = true;
                };
            }

            /// CapField: reserve (if not yet) with the value seen, and
            /// cap the forwarded value at what the reservation left for
            /// output.
            pub fn decide(f: *@This(), v: ?u64) CapDecision {
                const want = f.g.outWant(v, f.pe);
                if (!f.acct.reserved and !f.g.reserve(f.acct, (f.total orelse f.bytes) / 4, want)) return .refuse;
                const granted = f.acct.est -| f.acct.in_est;
                return if (granted < want) .{ .cap = granted } else .keep;
            }

            /// The end of the body: reserve (if not yet) with the value
            /// the probe found; false = refused.
            pub fn end(f: *@This()) bool {
                if (f.capping) {
                    f.cap.finish(f);
                    if (f.cap.stopped) return false;
                }
                return f.g.reserveFor(f.acct, f.total orelse f.bytes, f.probe_sink.value, f.pe);
            }

            /// Raw input, before forwarding: the probe learns the value.
            pub fn look(f: *@This(), b: []const u8) void {
                if (f.capping) f.probe.feed(b, &f.probe_sink);
            }
        };
        var fwd: Fwd = .{
            .g = g,
            .acct = acct,
            .w = w,
            .pe = pe,
            .chunked = framing == .chunked,
            .total = total,
            .capping = capping,
            .cap = .{ .field = field, .insert = pe.cap_insert and framing == .chunked },
            .probe = .{ .field = field },
        };
        const refuseFor = struct {
            fn f(gg: *Gateway, fw: *const Fwd, fd: fd_t, oai: bool) void {
                if (fw.cap.bad) gg.refuse(fd, .bad_request, "max_tokens / max_output_tokens is not a number the gateway can meter", oai) else gg.refuseBudget(fd, oai, fw.acct.why);
            }
        }.f;
        var dc: Dechunk = .{};
        var left: u64 = total orelse 0;
        if (framing == .none or (framing == .length and left == 0)) {
            if (!g.reserveFor(acct, 0, null, pe)) {
                g.refuseBudget(cfd, is_oai, acct.why);
                return false;
            }
            return true;
        }
        var chunk = pre;
        while (true) {
            if (chunk.len > 0) {
                switch (framing) {
                    .chunked => {
                        // Dechunk feeds the forwarding pass; the probe sees
                        // the same decoded bytes first (a second decoder).
                        var dprobe = dc;
                        const Look = struct {
                            f: *Fwd,
                            pub fn payload(l: *@This(), b: []const u8) void {
                                l.f.look(b);
                            }
                        };
                        var lk: Look = .{ .f = &fwd };
                        _ = dprobe.feed(chunk, &lk) catch {};
                        _ = dc.feed(chunk, &fwd) catch {
                            g.refuse(cfd, .bad_request, "bad chunked request body (CRLF line ends only)", is_oai);
                            return false;
                        };
                        if (fwd.failed) return false;
                        if (fwd.refused) {
                            refuseFor(g, &fwd, cfd, is_oai);
                            return false;
                        }
                        if (dc.done()) {
                            if (!fwd.end()) {
                                refuseFor(g, &fwd, cfd, is_oai);
                                return false;
                            }
                            if (fwd.failed) return false;
                            w.writeAll("0\r\n\r\n") catch return false;
                            return true;
                        }
                    },
                    .length => {
                        const take: usize = @intCast(@min(left, chunk.len));
                        const piece = chunk[0..take];
                        left -= take;
                        fwd.look(piece);
                        // The last piece: reserved before any of it goes.
                        if (left == 0 and !g.reserveFor(acct, total.?, fwd.probe_sink.value, pe)) {
                            g.refuseBudget(cfd, is_oai, acct.why);
                            return false;
                        }
                        fwd.payload(piece);
                        if (fwd.failed) return false;
                        if (fwd.refused) {
                            refuseFor(g, &fwd, cfd, is_oai);
                            return false;
                        }
                        if (left == 0) {
                            if (!fwd.end()) {
                                refuseFor(g, &fwd, cfd, is_oai);
                                return false;
                            }
                            if (fwd.failed) return false;
                            if (fwd.chunked) w.writeAll("0\r\n\r\n") catch return false;
                            return true;
                        }
                    },
                    else => unreachable,
                }
                chunk = &.{};
                continue;
            }
            switch (proxy.waitIo(cfd, linux.POLL.IN, g.stop_fd, g.opts.idle_timeout_ms)) {
                .ready => {},
                .timeout => {
                    g.refuse(cfd, .request_timeout, "request body not complete in time", is_oai);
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

    fn isLoopbackAddr(a: IpAddress) bool {
        return switch (a) {
            .ip4 => |x| x.bytes[0] == 127,
            .ip6 => |x| std.mem.eql(u8, &x.bytes, &([_]u8{0} ** 15 ++ [_]u8{1})),
        };
    }

    fn connectUpstream(g: *Gateway, u: Upstream) error{ Stopped, Timeout, Failed, NotLoopback, Private }!fd_t {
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
        var tried = false;
        var private = false;
        for (addrs[0..got]) |a| {
            // Plain http is allowed to loopback only: checked on the
            // resolved address, never just the name.
            if (!u.tls and !u.plain_ok and !isLoopbackAddr(a)) continue;
            // https: never a loopback / private / link-local / metadata
            // address unless the operator allowed it; the address checked
            // is the one connected to (pinned: no second resolve).
            if (u.tls and !u.allow_private and policy.classify(a) != .public) {
                private = true;
                continue;
            }
            tried = true;
            switch (proxy.connectTo(a, g.stop_fd, g.opts.connect_timeout_ms)) {
                .fd => |f| return f,
                .stop => return error.Stopped,
                .timeout => timed_out = true,
                .failed => {},
            }
        }
        if (!tried and got > 0) return if (private) error.Private else error.NotLoopback;
        return if (timed_out) error.Timeout else error.Failed;
    }
};

pub fn fillEntropy(buf: []u8) void {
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
/// `s` as JSON string content (quotes, backslashes, controls escaped).
fn jsonStr(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |c| switch (c) {
        '"', '\\' => try w.print("\\{c}", .{c}),
        0...0x1f, 0x7f => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
}

fn respond(fd: fd_t, s: Status, why: []const u8, openai: bool) void {
    respondRetry(fd, s, why, openai, null);
}

/// `respond`; `retry_secs`: the client may retry (`x-should-retry: true`,
/// `Retry-After`).
fn respondRetry(fd: fd_t, s: Status, why: []const u8, openai: bool, retry_secs: ?u32) void {
    var body_buf: [1536]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body_buf);
    if (openai) {
        const code = switch (s) {
            .too_many => "insufficient_quota",
            .unauthorized => "invalid_api_key",
            .forbidden => "pelican_gateway_forbidden",
            else => "pelican_gateway",
        };
        bw.writeAll("{\"error\":{\"message\":\"pelican gateway: ") catch return;
        jsonStr(&bw, why) catch return;
        bw.print("\",\"type\":\"{s}\",\"code\":\"{s}\"}}}}", .{ code, code }) catch return;
    } else {
        const typ = switch (s) {
            .unauthorized => "authentication_error",
            .forbidden => "permission_error",
            .too_many => "rate_limit_error",
            .not_found => "not_found_error",
            .bad_request, .too_large, .payload_too_large, .not_implemented => "invalid_request_error",
            else => "api_error",
        };
        bw.print("{{\"type\":\"error\",\"error\":{{\"type\":\"{s}\",\"message\":\"pelican gateway: ", .{typ}) catch return;
        jsonStr(&bw, why) catch return;
        bw.writeAll("\"}}") catch return;
    }
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.print("HTTP/1.1 {d} {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n", .{ @intFromEnum(s), s.reason(), bw.buffered().len }) catch return;
    if (retry_secs) |r| w.print("x-should-retry: true\r\nRetry-After: {d}\r\n", .{r}) catch return else w.writeAll("x-should-retry: false\r\n") catch return;
    w.print("Connection: close\r\n\r\n{s}", .{bw.buffered()}) catch return;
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
