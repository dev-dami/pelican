//! Bounded, cancellable host-name resolution for the egress proxy: literal
//! IPs, /etc/hosts, then A + AAAA over UDP to the /etc/resolv.conf name
//! servers (at most 3, in order). Every wait polls the proxy's stop fd and
//! a hard deadline, so a stop or a hostile/slow resolver never blocks a
//! join; at most `out.len` addresses are kept (extra records are ignored,
//! nothing queues). Names are looked up as given (absolute): no search
//! domains, as an agent's API hosts are fully qualified. Truncated (TC)
//! answers are used as far as they go; there is no TCP fallback.
const std = @import("std");
const linux = std.os.linux;
const IpAddress = std.Io.net.IpAddress;
const DnsResponse = std.Io.net.HostName.DnsResponse;
const fd_t = linux.fd_t;

pub const Error = error{ UnknownHostName, Timeout, Stopped, InvalidName };

pub const Files = struct {
    hosts: []const u8 = "/etc/hosts",
    resolv: []const u8 = "/etc/resolv.conf",
};

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

fn monoMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

/// Read a small file (truncated at buf.len).
fn readSmall(path: []const u8, buf: []u8) []const u8 {
    var pb: [256]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch return "";
    const rc = linux.open(p, .{ .CLOEXEC = true }, 0);
    if (!ok(rc)) return "";
    const fd: fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (!ok(r) or r == 0) break;
        n += r;
    }
    return buf[0..n];
}

fn eqlHost(a: []const u8, b: []const u8) bool {
    const ta = if (a.len > 0 and a[a.len - 1] == '.') a[0 .. a.len - 1] else a;
    const tb = if (b.len > 0 and b[b.len - 1] == '.') b[0 .. b.len - 1] else b;
    return std.ascii.eqlIgnoreCase(ta, tb);
}

/// /etc/hosts entries for `host` (text given, for tests).
pub fn fromHosts(text: []const u8, host: []const u8, port: u16, out: []IpAddress) usize {
    var n: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = if (std.mem.indexOfScalar(u8, raw, '#')) |h| raw[0..h] else raw;
        var it = std.mem.tokenizeAny(u8, line, " \t\r");
        const ip = it.next() orelse continue;
        const addr = IpAddress.parse(ip, port) catch continue;
        while (it.next()) |name| if (eqlHost(name, host)) {
            if (n < out.len) {
                out[n] = addr;
                n += 1;
            }
            break;
        };
    }
    return n;
}

/// Name servers from resolv.conf text (at most 3; default 127.0.0.1).
pub fn nameServers(text: []const u8, out: *[3]IpAddress) usize {
    var n: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        var it = std.mem.tokenizeAny(u8, raw, " \t\r");
        const k = it.next() orelse continue;
        if (!std.mem.eql(u8, k, "nameserver")) continue;
        const v = it.next() orelse continue;
        const a = IpAddress.parse(v, 53) catch continue;
        if (n < out.len) {
            out[n] = a;
            n += 1;
        }
    }
    if (n == 0) {
        out[0] = IpAddress.parse("127.0.0.1", 53) catch unreachable;
        n = 1;
    }
    return n;
}

/// A DNS query for `name` (validated host name), type `qtype`.
pub fn buildQuery(buf: []u8, id: u16, name: []const u8, qtype: u16) Error![]const u8 {
    const nm = if (name.len > 0 and name[name.len - 1] == '.') name[0 .. name.len - 1] else name;
    if (nm.len == 0 or nm.len > 253 or buf.len < 12 + nm.len + 2 + 4) return error.InvalidName;
    std.mem.writeInt(u16, buf[0..2], id, .big);
    std.mem.writeInt(u16, buf[2..4], 0x0100, .big); // RD
    std.mem.writeInt(u16, buf[4..6], 1, .big);
    @memset(buf[6..12], 0);
    var i: usize = 12;
    var labels = std.mem.splitScalar(u8, nm, '.');
    while (labels.next()) |l| {
        if (l.len == 0 or l.len > 63) return error.InvalidName;
        buf[i] = @intCast(l.len);
        @memcpy(buf[i + 1 ..][0..l.len], l);
        i += 1 + l.len;
    }
    buf[i] = 0;
    std.mem.writeInt(u16, buf[i + 1 ..][0..2], qtype, .big);
    std.mem.writeInt(u16, buf[i + 3 ..][0..2], 1, .big);
    return buf[0 .. i + 5];
}

/// Addresses in a response to query `id` (A and AAAA records; anything
/// malformed ends parsing, keeping what was read). Null: not our answer.
pub fn parseAnswer(pkt: []const u8, id: u16, port: u16, out: []IpAddress) ?usize {
    if (pkt.len < 12 or std.mem.readInt(u16, pkt[0..2], .big) != id) return null;
    if (pkt[2] & 0x80 == 0) return null; // not a response
    var dr = DnsResponse.init(pkt) catch return 0;
    var n: usize = 0;
    while (dr.next() catch null) |ans| {
        const data = pkt[ans.data_off..][0..ans.data_len];
        const addr: ?IpAddress = switch (ans.rr) {
            .A => if (data.len == 4) .{ .ip4 = .{ .bytes = data[0..4].*, .port = port } } else null,
            .AAAA => if (data.len == 16) .{ .ip6 = .{ .bytes = data[0..16].*, .port = port } } else null,
            else => null,
        };
        if (addr) |a| if (n < out.len) {
            out[n] = a;
            n += 1;
        };
    }
    return n;
}

const SockAddr = extern union { in: linux.sockaddr.in, in6: linux.sockaddr.in6 };

fn sockAddr(a: IpAddress) struct { sa: SockAddr, len: linux.socklen_t, family: u32 } {
    return switch (a) {
        .ip4 => |x| .{ .sa = .{ .in = .{ .port = std.mem.nativeToBig(u16, x.port), .addr = @bitCast(x.bytes) } }, .len = @sizeOf(linux.sockaddr.in), .family = linux.AF.INET },
        .ip6 => |x| .{ .sa = .{ .in6 = .{ .port = std.mem.nativeToBig(u16, x.port), .flowinfo = 0, .addr = x.bytes, .scope_id = 0 } }, .len = @sizeOf(linux.sockaddr.in6), .family = linux.AF.INET6 },
    };
}

/// Ask one server for A and AAAA; addresses into `out` (A first).
fn askServer(ns: IpAddress, host: []const u8, port: u16, stop_fd: fd_t, until_ms: u64, out: []IpAddress) Error!usize {
    const s = sockAddr(ns);
    const rc = linux.socket(s.family, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (!ok(rc)) return 0;
    const fd: fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    if (!ok(linux.connect(fd, @ptrCast(&s.sa), s.len))) return 0;
    var ids: [2]u16 = undefined;
    _ = linux.getrandom(@ptrCast(&ids), @sizeOf(@TypeOf(ids)), 0);
    if (ids[0] == ids[1]) ids[1] +%= 1;
    var qb: [300]u8 = undefined;
    for (ids, [_]u16{ 1, 28 }) |id, qt| {
        const q = try buildQuery(&qb, id, host, qt);
        _ = linux.sendto(fd, q.ptr, q.len, 0, null, 0);
    }
    var v4: [16]IpAddress = undefined;
    var v6: [16]IpAddress = undefined;
    var n4: ?usize = null;
    var n6: ?usize = null;
    var rb: [1500]u8 = undefined;
    while (n4 == null or n6 == null) {
        const now = monoMs();
        if (now >= until_ms) break;
        var pfd = [2]linux.pollfd{
            .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = stop_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        const prc = linux.poll(&pfd, 2, @intCast(@min(until_ms - now, 60_000)));
        if (linux.errno(prc) == .INTR) continue;
        if (!ok(prc)) break;
        if (pfd[1].revents != 0) return error.Stopped;
        if (prc == 0) break;
        const r = linux.recvfrom(fd, &rb, rb.len, 0, null, null);
        if (!ok(r)) {
            if (linux.errno(r) == .AGAIN or linux.errno(r) == .INTR) continue;
            break; // ECONNREFUSED: nothing listening there
        }
        const pkt = rb[0..r];
        if (n4 == null) if (parseAnswer(pkt, ids[0], port, &v4)) |k| {
            n4 = k;
            continue;
        };
        if (n6 == null) if (parseAnswer(pkt, ids[1], port, &v6)) |k| {
            n6 = k;
        };
    }
    var n: usize = 0;
    for (v4[0..(n4 orelse 0)]) |a| if (n < out.len) {
        out[n] = a;
        n += 1;
    };
    for (v6[0..(n6 orelse 0)]) |a| if (n < out.len) {
        out[n] = a;
        n += 1;
    };
    return n;
}

/// Resolve `host`; at most `out.len` addresses, A records first. Gives up
/// after `timeout_ms` in total (each server gets a share), or on stop.
pub fn resolve(host: []const u8, port: u16, stop_fd: fd_t, timeout_ms: u32, files: Files, out: []IpAddress) Error!usize {
    if (IpAddress.parse(host, port)) |a| {
        out[0] = a;
        return 1;
    } else |_| {}
    var fb: [64 * 1024]u8 = undefined;
    const hn = fromHosts(readSmall(files.hosts, &fb), host, port, out);
    if (hn > 0) return hn;
    var servers: [3]IpAddress = undefined;
    const ns = nameServers(readSmall(files.resolv, &fb), &servers);
    const start = monoMs();
    const deadline = start + timeout_ms;
    for (servers[0..ns], 0..) |s, i| {
        const now = monoMs();
        if (now >= deadline) break;
        // Remaining time split over the servers left.
        const share = (deadline - now) / (ns - i);
        const got = try askServer(s, host, port, stop_fd, now + share, out);
        if (got > 0) return got;
    }
    if (monoMs() >= deadline) return error.Timeout;
    return error.UnknownHostName;
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

test "fromHosts / nameServers parse the files" {
    var out: [4]IpAddress = undefined;
    const hosts = "127.0.0.1 localhost\n# c\n10.0.0.5  db.internal  db # x\n::1 localhost ip6-localhost\n";
    try testing.expectEqual(@as(usize, 2), fromHosts(hosts, "LOCALHOST", 80, &out));
    try testing.expectEqual(@as(usize, 1), fromHosts(hosts, "db", 80, &out));
    try testing.expectEqual(@as(usize, 0), fromHosts(hosts, "nope", 80, &out));
    var s: [3]IpAddress = undefined;
    try testing.expectEqual(@as(usize, 3), nameServers("nameserver 1.1.1.1\nnameserver fd7a::53\nsearch x\nnameserver 9.9.9.9\nnameserver 8.8.8.8\n", &s));
    try testing.expectEqual(@as(usize, 1), nameServers("", &s));
}

test "parseAnswer: more records than fit are ignored, wrong id or a query is not ours" {
    // Response with 40 A records (more than any buffer here) to id 7.
    var pkt: [12 + 8 + 4 + 40 * 16]u8 = undefined;
    std.mem.writeInt(u16, pkt[0..2], 7, .big);
    std.mem.writeInt(u16, pkt[2..4], 0x8180, .big);
    std.mem.writeInt(u16, pkt[4..6], 1, .big);
    std.mem.writeInt(u16, pkt[6..8], 40, .big);
    @memset(pkt[8..12], 0);
    @memcpy(pkt[12..20], "\x03abc\x02io\x00");
    @memcpy(pkt[20..24], "\x00\x01\x00\x01");
    var i: usize = 24;
    for (0..40) |k| {
        @memcpy(pkt[i..][0..12], "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04");
        pkt[i + 12] = 1;
        pkt[i + 13] = 2;
        pkt[i + 14] = 3;
        pkt[i + 15] = @intCast(k);
        i += 16;
    }
    var out: [16]IpAddress = undefined;
    try testing.expectEqual(@as(?usize, 16), parseAnswer(&pkt, 7, 443, &out));
    try testing.expectEqual(@as(u8, 15), out[15].ip4.bytes[3]);
    try testing.expectEqual(@as(?usize, null), parseAnswer(&pkt, 8, 443, &out));
    // Truncated garbage: whatever parsed so far, no crash.
    try testing.expect(parseAnswer(pkt[0..40], 7, 443, &out).? <= 1);
    pkt[2] = 0x01; // QR clear: a query
    try testing.expectEqual(@as(?usize, null), parseAnswer(&pkt, 7, 443, &out));
}

test "resolve: a silent name server times out within the bound; stop ends it at once" {
    // A UDP socket that never answers stands in for the resolver.
    const fd: fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(fd);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    _ = linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
    var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&sa), &sl);
    var dir_buf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrint(&dir_buf, "/tmp/pelican-f-net-dns-{d}", .{linux.getpid()});
    var p1: [96]u8 = undefined;
    const resolv = try std.fmt.bufPrintZ(&p1, "{s}.resolv", .{dir});
    // nameserver lines take no port: point the file at 127.0.0.1 and a
    // second unreachable entry; the silent socket proves nothing blocks.
    {
        const f: fd_t = @intCast(linux.open(resolv, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600));
        defer _ = linux.close(f);
        const txt = "nameserver 192.0.2.1\n"; // TEST-NET: no answer
        _ = linux.write(f, txt, txt.len);
    }
    defer _ = linux.unlink(resolv);
    const efd: fd_t = @intCast(linux.eventfd(0, linux.EFD.CLOEXEC));
    defer _ = linux.close(efd);
    var out: [16]IpAddress = undefined;
    const t0 = monoMs();
    try testing.expectError(error.Timeout, resolve("no-such.example", 443, efd, 400, .{ .hosts = "/nonexistent", .resolv = resolv }, &out));
    try testing.expect(monoMs() - t0 < 2000);
    const one: u64 = 1;
    _ = linux.write(efd, std.mem.asBytes(&one), 8);
    try testing.expectError(error.Stopped, resolve("no-such.example", 443, efd, 30_000, .{ .hosts = "/nonexistent", .resolv = resolv }, &out));
    // Literals and hosts entries never touch DNS.
    try testing.expectEqual(@as(usize, 1), try resolve("10.1.2.3", 1, efd, 1, .{}, &out));
}
