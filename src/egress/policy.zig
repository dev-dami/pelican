//! egress policy: which destinations the per-instance proxy may connect to.
//!
//! A destination is a host name (or IP literal) from the client plus the
//! addresses it resolves to on the host. Two checks, both must pass:
//!   1. host: `egress_allow` empty = any host; else the host must match an
//!      entry ("api.anthropic.com" exact, "*.openai.com" any subdomain,
//!      "*" anything, or an IP literal).
//!   2. address: loopback, unspecified, link-local (incl. the metadata IP
//!      169.254.169.254), RFC 1918, CGNAT, ULA, multicast/broadcast and any
//!      address of a host interface are refused, unless the host matched an
//!      EXACT (non-wildcard) entry: the operator named that host on purpose.
//! An address that fails is skipped; a host with no address left is refused.
const std = @import("std");
const IpAddress = std.Io.net.IpAddress;

pub const Match = enum { none, wildcard, exact };

/// Why an address is special (refused without an exact allow entry).
pub const Class = enum {
    public,
    loopback,
    unspecified,
    link_local,
    metadata,
    private,
    cgnat,
    ula,
    multicast,
    broadcast,
    reserved,
    /// An address of a host interface (the daemon's own netns).
    local_interface,
};

pub const max_entries = 256;
pub const max_host = 253;

pub const Policy = struct {
    /// Lowercased, trailing dot removed. Owned by the caller.
    allow: []const []const u8 = &.{},

    /// How `host` matches the allow list (`.wildcard` when the list is empty).
    pub fn match(p: Policy, host: []const u8) Match {
        if (p.allow.len == 0) return .wildcard;
        const h = trimDot(host);
        var best: Match = .none;
        for (p.allow) |e| {
            if (std.mem.eql(u8, e, "*")) {
                if (best == .none) best = .wildcard;
            } else if (std.mem.startsWith(u8, e, "*.")) {
                const suf = e[1..]; // ".openai.com"
                if (h.len > suf.len and std.ascii.endsWithIgnoreCase(h, suf) and best == .none) best = .wildcard;
            } else if (std.ascii.eqlIgnoreCase(h, e)) {
                return .exact;
            }
        }
        return best;
    }

    /// Whether the proxy may connect to `addr` for a host that matched `m`.
    /// `local`: the address belongs to a host interface (see proxy).
    pub fn addressOk(m: Match, addr: IpAddress, local: bool) bool {
        if (m == .none) return false;
        if (m == .exact) return true;
        if (local) return false;
        return classify(addr) == .public;
    }
};

fn trimDot(h: []const u8) []const u8 {
    return if (h.len > 0 and h[h.len - 1] == '.') h[0 .. h.len - 1] else h;
}

pub fn classify(addr: IpAddress) Class {
    return switch (addr) {
        .ip4 => |a| classify4(a.bytes),
        .ip6 => |a| classify6(a.bytes),
    };
}

fn classify4(b: [4]u8) Class {
    if (b[0] == 127) return .loopback;
    if (b[0] == 0) return .unspecified; // 0.0.0.0/8 (0.0.0.0 reaches the host)
    if (b[0] == 169 and b[1] == 254) return if (b[2] == 169 and b[3] == 254) .metadata else .link_local;
    if (b[0] == 10) return .private;
    if (b[0] == 172 and b[1] & 0xf0 == 16) return .private;
    if (b[0] == 192 and b[1] == 168) return .private;
    if (b[0] == 100 and b[1] & 0xc0 == 64) return .cgnat;
    if (b[0] == 192 and b[1] == 0 and b[2] == 0) return .reserved; // 192.0.0.0/24 (IETF)
    if (b[0] == 198 and b[1] & 0xfe == 18) return .reserved; // 198.18.0.0/15 benchmarking
    if (b[0] >= 224 and b[0] <= 239) return .multicast;
    if (b[0] == 255 and b[1] == 255 and b[2] == 255 and b[3] == 255) return .broadcast;
    if (b[0] >= 240) return .reserved;
    return .public;
}

fn classify6(b: [16]u8) Class {
    const zero10 = std.mem.allEqual(u8, b[0..10], 0);
    // IPv4-mapped ::ffff:a.b.c.d and the deprecated IPv4-compatible ::a.b.c.d
    if (zero10 and b[10] == 0xff and b[11] == 0xff) return classify4(b[12..16].*);
    if (std.mem.allEqual(u8, b[0..15], 0)) return if (b[15] == 1) .loopback else .unspecified;
    if (zero10 and b[10] == 0 and b[11] == 0) return classify4(b[12..16].*);
    // NAT64 well-known prefix 64:ff9b::/96 carries an IPv4 address.
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and std.mem.allEqual(u8, b[4..12], 0)) return classify4(b[12..16].*);
    if (b[0] == 0xfe and b[1] & 0xc0 == 0x80) return .link_local; // fe80::/10
    if (b[0] == 0xfe and b[1] & 0xc0 == 0xc0) return .private; // fec0::/10 site-local (deprecated)
    if (b[0] & 0xfe == 0xfc) return .ula; // fc00::/7
    if (b[0] == 0xff) return .multicast;
    // 6to4 2002::/16 embeds an IPv4 address.
    if (b[0] == 0x20 and b[1] == 0x02) return classify4(b[2..6].*);
    // Only global unicast 2000::/3 is public.
    if (b[0] & 0xe0 != 0x20) return .reserved;
    return .public;
}

pub const ParseError = error{ OutOfMemory, InvalidEntry, TooManyEntries };

/// Normalize `egress_allow` entries into `a` (lowercase, no trailing dot).
/// Accepts "host.name", "*.domain", "*", and IPv4/IPv6 literals ("[::1]" or
/// "::1"). `bad` gets the first invalid entry.
pub fn normalize(a: std.mem.Allocator, entries: []const []const u8, bad: *[]const u8) ParseError![]const []const u8 {
    if (entries.len > max_entries) return error.TooManyEntries;
    const out = try a.alloc([]const u8, entries.len);
    for (entries, out) |e, *o| {
        bad.* = e;
        o.* = try normalizeOne(a, e);
    }
    bad.* = "";
    return out;
}

fn normalizeOne(a: std.mem.Allocator, raw: []const u8) ParseError![]const u8 {
    var e = trimDot(std.mem.trim(u8, raw, " \t"));
    if (e.len >= 2 and e[0] == '[' and e[e.len - 1] == ']') e = e[1 .. e.len - 1];
    if (e.len == 0 or e.len > max_host) return error.InvalidEntry;
    if (std.mem.eql(u8, e, "*")) return try a.dupe(u8, e);
    if (IpAddress.parse(e, 0)) |_| return try std.ascii.allocLowerString(a, e) else |_| {}
    const name = if (std.mem.startsWith(u8, e, "*.")) e[2..] else e;
    if (!validHostName(name)) return error.InvalidEntry;
    return try std.ascii.allocLowerString(a, e);
}

/// RFC 1123 host name: labels of [A-Za-z0-9-] (1..63, no leading/trailing
/// '-'), separated by dots; '_' is tolerated (seen in real DNS names).
pub fn validHostName(h0: []const u8) bool {
    const h = trimDot(h0);
    if (h.len == 0 or h.len > max_host) return false;
    var it = std.mem.splitScalar(u8, h, '.');
    while (it.next()) |l| {
        if (l.len == 0 or l.len > 63) return false;
        if (l[0] == '-' or l[l.len - 1] == '-') return false;
        for (l) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return false;
    }
    return true;
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

fn ip(s: []const u8) IpAddress {
    return IpAddress.parse(s, 0) catch unreachable;
}

test "classify: special ranges are refused, public ones pass" {
    const C = struct { []const u8, Class };
    const cases = [_]C{
        .{ "127.0.0.1", .loopback },         .{ "127.255.1.2", .loopback },
        .{ "0.0.0.0", .unspecified },        .{ "0.1.2.3", .unspecified },
        .{ "169.254.169.254", .metadata },   .{ "169.254.1.1", .link_local },
        .{ "10.0.0.1", .private },           .{ "172.16.0.1", .private },
        .{ "172.31.255.255", .private },     .{ "172.32.0.1", .public },
        .{ "192.168.1.1", .private },        .{ "100.64.0.1", .cgnat },
        .{ "100.128.0.1", .public },         .{ "224.0.0.1", .multicast },
        .{ "255.255.255.255", .broadcast },  .{ "240.0.0.1", .reserved },
        .{ "1.1.1.1", .public },             .{ "160.79.104.10", .public },
        .{ "::1", .loopback },               .{ "::", .unspecified },
        .{ "::ffff:127.0.0.1", .loopback },  .{ "::ffff:10.1.2.3", .private },
        .{ "::ffff:8.8.8.8", .public },      .{ "::7f00:1", .loopback },
        .{ "64:ff9b::a9fe:a9fe", .metadata }, .{ "fe80::1", .link_local },
        .{ "fd00::1", .ula },                .{ "fc00::1", .ula },
        .{ "ff02::1", .multicast },          .{ "2002:7f00:1::", .loopback },
        .{ "2606:4700::1111", .public },     .{ "100::1", .reserved },
    };
    for (cases) |c| testing.expectEqual(c[1], classify(ip(c[0]))) catch |e| {
        std.debug.print("classify {s}\n", .{c[0]});
        return e;
    };
}

test "match: empty list = any host (wildcard); exact, suffix, star" {
    const any: Policy = .{};
    try testing.expectEqual(Match.wildcard, any.match("example.com"));
    const p: Policy = .{ .allow = &.{ "api.anthropic.com", "*.openai.com", "10.1.2.3", "::1" } };
    try testing.expectEqual(Match.exact, p.match("api.anthropic.com"));
    try testing.expectEqual(Match.exact, p.match("API.Anthropic.COM."));
    try testing.expectEqual(Match.none, p.match("anthropic.com"));
    try testing.expectEqual(Match.none, p.match("xapi.anthropic.com"));
    try testing.expectEqual(Match.wildcard, p.match("chat.openai.com"));
    try testing.expectEqual(Match.wildcard, p.match("a.b.openai.com"));
    try testing.expectEqual(Match.none, p.match("openai.com")); // apex not covered by *.
    try testing.expectEqual(Match.none, p.match("evilopenai.com"));
    try testing.expectEqual(Match.exact, p.match("10.1.2.3"));
    try testing.expectEqual(Match.exact, p.match("::1"));
    const star: Policy = .{ .allow = &.{"*"} };
    try testing.expectEqual(Match.wildcard, star.match("anything.example"));
}

test "addressOk: special addresses need an exact entry; local interfaces too" {
    try testing.expect(Policy.addressOk(.wildcard, ip("1.1.1.1"), false));
    try testing.expect(!Policy.addressOk(.wildcard, ip("127.0.0.1"), false));
    try testing.expect(!Policy.addressOk(.wildcard, ip("169.254.169.254"), false));
    try testing.expect(!Policy.addressOk(.wildcard, ip("192.168.0.5"), false));
    try testing.expect(!Policy.addressOk(.wildcard, ip("fd12::5"), false));
    try testing.expect(!Policy.addressOk(.wildcard, ip("::ffff:127.0.0.1"), false));
    // A public address the host itself owns (services on 0.0.0.0).
    try testing.expect(!Policy.addressOk(.wildcard, ip("203.0.113.9"), true));
    try testing.expect(Policy.addressOk(.exact, ip("10.0.0.7"), true));
    try testing.expect(!Policy.addressOk(.none, ip("1.1.1.1"), false));
}

test "normalize: lowercases, strips dots and brackets, rejects junk" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var bad: []const u8 = "";
    const out = try normalize(a, &.{ "API.Anthropic.com.", "*.OpenAI.com", "*", "[::1]", "10.0.0.1" }, &bad);
    try testing.expectEqualStrings("api.anthropic.com", out[0]);
    try testing.expectEqualStrings("*.openai.com", out[1]);
    try testing.expectEqualStrings("*", out[2]);
    try testing.expectEqualStrings("::1", out[3]);
    try testing.expectEqualStrings("10.0.0.1", out[4]);
    for ([_][]const u8{ "", "a..b", "-a.com", "a b.com", "*foo.com", "http://x.com", "x.com:443", "a.*.com", "**" }) |j| {
        try testing.expectError(error.InvalidEntry, normalize(a, &.{j}, &bad));
        try testing.expectEqualStrings(j, bad);
    }
    const long = try a.alloc([]const u8, max_entries + 1);
    @memset(long, "a.com");
    try testing.expectError(error.TooManyEntries, normalize(a, long, &bad));
}

/// dx-net: whether CONNECT may reach destination `port`. `ports` null =
/// any port (the v0.2 legacy policy, which has no list); a defined network
/// lists its ports ([443] unless it says otherwise) and an empty list
/// (`ports = []`) allows none.
pub fn portAllowed(ports: ?[]const u16, port: u16) bool {
    const list = ports orelse return true;
    return std.mem.indexOfScalar(u16, list, port) != null;
}

test "portAllowed: null = any (legacy); a list is exact; empty = none" {
    try std.testing.expect(portAllowed(null, 22));
    try std.testing.expect(portAllowed(&.{ 443, 5432 }, 5432));
    try std.testing.expect(!portAllowed(&.{443}, 80));
    try std.testing.expect(!portAllowed(&.{443}, 0));
    try std.testing.expect(!portAllowed(&.{}, 443));
    try std.testing.expect(!portAllowed(&.{}, 22));
}
