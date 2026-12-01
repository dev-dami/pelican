//! Card c4-top: `[metrics] listen = "host:port"` parsing. Numeric
//! addresses only (no DNS in the daemon): `127.0.0.1:9464`,
//! `[::1]:9464`, `0.0.0.0:9464`. Loopback = 127.0.0.0/8 or ::1.
const std = @import("std");

pub const Addr = struct {
    v6: bool,
    /// Network byte order: 4 bytes used for IPv4.
    ip: [16]u8 = @splat(0),
    port: u16,

    pub fn loopback(a: Addr) bool {
        if (!a.v6) return a.ip[0] == 127;
        const one: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        return std.mem.eql(u8, &a.ip, &one);
    }
};

pub fn parse(s: []const u8) ?Addr {
    if (s.len == 0) return null;
    if (s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        if (close + 1 >= s.len or s[close + 1] != ':') return null;
        const port = parsePort(s[close + 2 ..]) orelse return null;
        // Hex digits, ':' and (for a v4-mapped tail) '.': no zone id, no
        // signs or underscores.
        for (s[1..close]) |ch| if (!(std.ascii.isHex(ch) or ch == ':' or ch == '.')) return null;
        const ip6 = std.Io.net.Ip6Address.parse(s[1..close], port) catch return null;
        return .{ .v6 = true, .ip = ip6.bytes, .port = port };
    }
    const colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return null;
    const port = parsePort(s[colon + 1 ..]) orelse return null;
    var out: Addr = .{ .v6 = false, .port = port };
    var it = std.mem.splitScalar(u8, s[0..colon], '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4 or part.len == 0 or part.len > 3 or !allDigits(part)) return null;
        out.ip[i] = std.fmt.parseInt(u8, part, 10) catch return null;
    }
    if (i != 4) return null;
    return out;
}

/// parseInt alone takes "+1" and "1_0": only plain decimal digits here.
fn allDigits(s: []const u8) bool {
    for (s) |ch| if (!std.ascii.isDigit(ch)) return false;
    return true;
}

fn parsePort(s: []const u8) ?u16 {
    if (s.len == 0 or s.len > 5 or !allDigits(s)) return null;
    const p = std.fmt.parseInt(u16, s, 10) catch return null;
    return if (p == 0) null else p;
}

/// `[api] listen`: "" never reaches here. TCP must be loopback (the daemon
/// has no TLS); `unix:` takes an absolute path.
pub const ApiListen = union(enum) { tcp: Addr, unix: []const u8 };
pub const ApiParse = union(enum) { ok: ApiListen, bad, not_loopback };

pub fn parseApi(s: []const u8) ApiParse {
    if (std.mem.startsWith(u8, s, "unix:")) {
        const path = s["unix:".len..];
        if (path.len < 2 or path[0] != '/' or path.len >= 108) return .bad;
        for (path) |ch| if (ch < 0x21 or ch > 0x7e) return .bad;
        return .{ .ok = .{ .unix = path } };
    }
    const a = parse(s) orelse return .bad;
    if (!a.loopback()) return .not_loopback;
    return .{ .ok = .{ .tcp = a } };
}

test "api listen parse" {
    try std.testing.expect(parseApi("127.0.0.1:7070").ok.tcp.port == 7070);
    try std.testing.expect(parseApi("[::1]:7070").ok.tcp.v6);
    try std.testing.expectEqualStrings("/run/p/a.sock", parseApi("unix:/run/p/a.sock").ok.unix);
    try std.testing.expect(parseApi("0.0.0.0:7070") == .not_loopback);
    try std.testing.expect(parseApi("10.1.2.3:7070") == .not_loopback);
    try std.testing.expect(parseApi("[::]:7070") == .not_loopback);
    for ([_][]const u8{ "unix:", "unix:rel", "unix:/", "localhost:7070", "127.0.0.1", "unix:/a b" }) |bad|
        try std.testing.expect(parseApi(bad) == .bad);
}

test "metrics listen parse and loopback" {
    const a = parse("127.0.0.1:9464").?;
    try std.testing.expect(!a.v6 and a.loopback() and a.port == 9464);
    try std.testing.expect(parse("127.9.0.1:1").?.loopback());
    try std.testing.expect(!parse("0.0.0.0:9464").?.loopback());
    try std.testing.expect(!parse("10.0.0.2:80").?.loopback());
    const b = parse("[::1]:9464").?;
    try std.testing.expect(b.v6 and b.loopback());
    try std.testing.expect(!parse("[::]:9464").?.loopback());
    for ([_][]const u8{ "", "localhost:9464", "127.0.0.1", "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:70000", "1.2.3:4", "1.2.3.4.5:6", "256.0.0.1:1", "[::1]9464", "[zz]:1", "127.0.0.1:9_464", "127.0.0.1:+9464", "1_2.0.0.1:1", "+1.0.0.1:1", "127.0.0.1: 9464", "[::1%lo]:9464", "[::1]:94_64", "[::1]:+1" }) |bad|
        try std.testing.expect(parse(bad) == null);
}
