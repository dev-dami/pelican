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
const fd_t = linux.fd_t;

pub const Error = error{ UnknownHostName, Timeout, Stopped, InvalidName };

pub const Files = struct {
    hosts: []const u8 = "/etc/hosts",
    resolv: []const u8 = "/etc/resolv.conf",
    /// Name server port (resolv.conf lines carry none). Tests only.
    dns_port: u16 = 53,
};

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

fn monoMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

/// Read a small line-oriented file. One larger than `buf` is cut at its
/// last complete line: a partial last line is dropped, never parsed.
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
    if (n == buf.len) {
        const nl = std.mem.lastIndexOfScalar(u8, buf[0..n], '\n') orelse return "";
        return buf[0 .. nl + 1];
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
    return nameServersPort(text, 53, out);
}

fn nameServersPort(text: []const u8, port: u16, out: *[3]IpAddress) usize {
    var n: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        var it = std.mem.tokenizeAny(u8, raw, " \t\r");
        const k = it.next() orelse continue;
        if (!std.mem.eql(u8, k, "nameserver")) continue;
        const v = it.next() orelse continue;
        const a = IpAddress.parse(v, port) catch continue;
        if (n < out.len) {
            out[n] = a;
            n += 1;
        }
    }
    if (n == 0) {
        out[0] = IpAddress.parse("127.0.0.1", port) catch unreachable;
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

/// A domain name in wire form: length-prefixed labels (ASCII lowercased)
/// ending in the zero label, at most 255 bytes. Compared byte for byte, so
/// a label containing '.' never equals two labels.
const Name = struct {
    buf: [255]u8 = undefined,
    len: usize = 0,
    fn slice(n: *const Name) []const u8 {
        return n.buf[0..n.len];
    }
    /// Wire form of a dotted host name (one trailing dot allowed).
    fn fromHost(host: []const u8) ?Name {
        const h = if (host.len > 0 and host[host.len - 1] == '.') host[0 .. host.len - 1] else host;
        var n: Name = .{};
        if (h.len == 0) return null;
        var it = std.mem.splitScalar(u8, h, '.');
        while (it.next()) |l| {
            if (l.len == 0 or l.len > 63 or n.len + 1 + l.len + 1 > n.buf.len) return null;
            n.buf[n.len] = @intCast(l.len);
            for (l, 0..) |c, k| n.buf[n.len + 1 + k] = std.ascii.toLower(c);
            n.len += 1 + l.len;
        }
        n.buf[n.len] = 0;
        n.len += 1;
        return n;
    }
};

/// Offsets where a label of a name read so far starts: the only valid
/// compression pointer targets (a pointer into the middle of a label or
/// into record data is refused). Messages are at most 4096 bytes here.
const max_msg = 4096;
const Starts = std.StaticBitSet(max_msg);

/// Read the name at `off` in wire form: labels of 1..63 bytes; compression
/// pointers only to strictly earlier offsets past the header that start a
/// label already read (so no loops, no mid-label landings); reserved
/// label types rejected; 255 bytes at most. Returns the offset just past
/// the name in its original position.
fn readName(pkt: []const u8, off_in: usize, out: *Name, starts: *Starts) ?usize {
    if (pkt.len > max_msg) return null;
    var off = off_in;
    var end: ?usize = null;
    var limit = off_in; // pointers must go strictly backwards from here
    out.len = 0;
    while (true) {
        if (off >= pkt.len) return null;
        const b = pkt[off];
        switch (b & 0xc0) {
            0x00 => {
                if (out.len + 1 + b > out.buf.len) return null;
                if (b == 0) {
                    out.buf[out.len] = 0;
                    out.len += 1;
                    return end orelse off + 1;
                }
                const l: usize = b;
                if (off + 1 + l > pkt.len) return null;
                if (end == null) starts.set(off); // a label of this message
                out.buf[out.len] = b;
                for (pkt[off + 1 ..][0..l], 0..) |c, k| out.buf[out.len + 1 + k] = std.ascii.toLower(c);
                out.len += 1 + l;
                off += 1 + l;
            },
            0xc0 => {
                if (off + 2 > pkt.len) return null;
                const target: usize = (@as(usize, b & 0x3f) << 8) | pkt[off + 1];
                if (target < 12 or target >= limit or !starts.isSet(target)) return null;
                if (end == null) end = off + 2;
                limit = target;
                off = target;
            },
            else => return null, // 0x40 / 0x80: reserved label types
        }
    }
}

const rr_a: u16 = 1;
const rr_cname: u16 = 5;
const rr_aaaa: u16 = 28;
const class_in: u16 = 1;

/// Addresses in a response to our query `id` for `name`/`qtype` (A or
/// AAAA). Null: not our answer (wrong id, not a response, other opcode, or
/// the echoed question is not exactly one question for `name`, `qtype`,
/// class IN). Only records of type `qtype` (full 16-bit type), class IN,
/// whose owner is the queried name or a CNAME target reached from it in
/// order (at most 8 hops) count; anything malformed ends parsing, keeping
/// what was read. A non-zero RCODE yields 0 addresses.
pub fn parseAnswer(pkt: []const u8, id: u16, name: []const u8, qtype: u16, port: u16, out: []IpAddress) ?usize {
    if (pkt.len < 12 or std.mem.readInt(u16, pkt[0..2], .big) != id) return null;
    const flags = std.mem.readInt(u16, pkt[2..4], .big);
    if (flags & 0x8000 == 0) return null; // not a response
    if ((flags >> 11) & 0xf != 0) return null; // opcode is not QUERY
    if (std.mem.readInt(u16, pkt[4..6], .big) != 1) return null;
    const ancount = std.mem.readInt(u16, pkt[6..8], .big);
    const want = Name.fromHost(name) orelse return null;
    var starts = Starts.initEmpty();
    var q: Name = .{};
    var off = readName(pkt, 12, &q, &starts) orelse return null;
    if (off + 4 > pkt.len) return null;
    if (!std.mem.eql(u8, q.slice(), want.slice())) return null;
    if (std.mem.readInt(u16, pkt[off..][0..2], .big) != qtype) return null;
    if (std.mem.readInt(u16, pkt[off + 2 ..][0..2], .big) != class_in) return null;
    off += 4;
    if (flags & 0xf != 0) return 0; // NXDOMAIN, SERVFAIL, ...
    var cur: Name = q;
    var hops: usize = 0;
    var n: usize = 0;
    var i: usize = 0;
    while (i < ancount) : (i += 1) {
        var owner: Name = .{};
        off = readName(pkt, off, &owner, &starts) orelse break;
        if (off + 10 > pkt.len) break;
        const rtype = std.mem.readInt(u16, pkt[off..][0..2], .big);
        const rclass = std.mem.readInt(u16, pkt[off + 2 ..][0..2], .big);
        const rdlen: usize = std.mem.readInt(u16, pkt[off + 8 ..][0..2], .big);
        const data_off = off + 10;
        if (data_off + rdlen > pkt.len) break;
        off = data_off + rdlen;
        if (rclass != class_in or !std.mem.eql(u8, owner.slice(), cur.slice())) continue;
        if (rtype == rr_cname) {
            if (hops == 8) break;
            var target: Name = .{};
            const after = readName(pkt, data_off, &target, &starts) orelse break;
            if (after != data_off + rdlen) break;
            cur = target;
            hops += 1;
            continue;
        }
        if (rtype != qtype) continue;
        const data = pkt[data_off..][0..rdlen];
        const addr: ?IpAddress = switch (rtype) {
            rr_a => if (data.len == 4) .{ .ip4 = .{ .bytes = data[0..4].*, .port = port } } else null,
            rr_aaaa => if (data.len == 16) .{ .ip6 = .{ .bytes = data[0..16].*, .port = port } } else null,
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
    // Unpredictable query ids or no query at all.
    if (linux.getrandom(@ptrCast(&ids), @sizeOf(@TypeOf(ids)), 0) != @sizeOf(@TypeOf(ids))) return 0;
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
        if (n4 == null) if (parseAnswer(pkt, ids[0], host, rr_a, port, &v4)) |k| {
            n4 = k;
            continue;
        };
        if (n6 == null) if (parseAnswer(pkt, ids[1], host, rr_aaaa, port, &v6)) |k| {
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
    const ns = nameServersPort(readSmall(files.resolv, &fb), files.dns_port, &servers);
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
    try testing.expectEqual(@as(?usize, 16), parseAnswer(&pkt, 7, "ABC.io.", rr_a, 443, &out));
    try testing.expectEqual(@as(u8, 15), out[15].ip4.bytes[3]);
    try testing.expectEqual(@as(?usize, null), parseAnswer(&pkt, 8, "abc.io", rr_a, 443, &out));
    // The echoed question must be ours: name, type and class.
    try testing.expectEqual(@as(?usize, null), parseAnswer(&pkt, 7, "abd.io", rr_a, 443, &out));
    try testing.expectEqual(@as(?usize, null), parseAnswer(&pkt, 7, "abc.io", rr_aaaa, 443, &out));
    // Truncated garbage: whatever parsed so far, no crash.
    try testing.expect(parseAnswer(pkt[0..40], 7, "abc.io", rr_a, 443, &out).? <= 1);
    pkt[2] = 0x01; // QR clear: a query
    try testing.expectEqual(@as(?usize, null), parseAnswer(&pkt, 7, "abc.io", rr_a, 443, &out));
}

/// A response builder for parser tests: header + question for abc.io/A.
fn testPkt(buf: []u8, id: u16, ancount: u16, rcode: u4) usize {
    std.mem.writeInt(u16, buf[0..2], id, .big);
    std.mem.writeInt(u16, buf[2..4], 0x8180 | @as(u16, rcode), .big);
    std.mem.writeInt(u16, buf[4..6], 1, .big);
    std.mem.writeInt(u16, buf[6..8], ancount, .big);
    @memset(buf[8..12], 0);
    @memcpy(buf[12..24], "\x03abc\x02io\x00\x00\x01\x00\x01");
    return 24;
}

test "parseAnswer: owner/CNAME chain, full 16-bit type, class, rcode" {
    var out: [8]IpAddress = undefined;
    var pkt: [512]u8 = undefined;
    // 1: A for another owner (injected) -> ignored.
    // 2: type 0x0101 (low byte 1, not A) for abc.io -> ignored.
    // 3: class CH A for abc.io -> ignored.
    // 4: CNAME abc.io -> x.abc.io (pointer to offset 12 for "abc.io").
    // 5: A for x.abc.io -> counted (chain).
    var i = testPkt(&pkt, 9, 5, 0);
    const recs = [_][]const u8{
        "\x04evil\x02io\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01",
        "\xc0\x0c\x01\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x02",
        "\xc0\x0c\x00\x01\x00\x03\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x03",
        "\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x04\x01x\xc0\x0c",
        "\x01x\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04",
    };
    for (recs) |r| {
        @memcpy(pkt[i..][0..r.len], r);
        i += r.len;
    }
    try testing.expectEqual(@as(?usize, 1), parseAnswer(pkt[0..i], 9, "abc.io", rr_a, 1, &out));
    try testing.expectEqual(@as(u8, 4), out[0].ip4.bytes[3]);
    // NXDOMAIN with a record: no addresses.
    i = testPkt(&pkt, 9, 1, 3);
    @memcpy(pkt[i..][0..16], recs[1][0..2] ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x02");
    try testing.expectEqual(@as(?usize, 0), parseAnswer(pkt[0 .. i + 16], 9, "abc.io", rr_a, 1, &out));
}

test "readName: pointer loops, forward pointers, reserved labels and overlong names are refused" {
    var nm: Name = .{};
    var st = Starts.initEmpty();
    var pkt: [600]u8 = undefined;
    @memset(&pkt, 0);
    // Self-pointer at 12 and a forward pointer.
    pkt[12] = 0xc0;
    pkt[13] = 12;
    try testing.expectEqual(@as(?usize, null), readName(pkt[0..14], 12, &nm, &st));
    pkt[13] = 20;
    try testing.expectEqual(@as(?usize, null), readName(pkt[0..30], 12, &nm, &st));
    // Pointer into the header.
    pkt[13] = 2;
    try testing.expectEqual(@as(?usize, null), readName(pkt[0..14], 12, &nm, &st));
    // Reserved label type 0x40.
    pkt[12] = 0x41;
    try testing.expectEqual(@as(?usize, null), readName(pkt[0..20], 12, &nm, &st));
    // 5 labels of 63 bytes: over 255 on the wire.
    var o: usize = 12;
    for (0..5) |_| {
        pkt[o] = 63;
        @memset(pkt[o + 1 ..][0..63], 'a');
        o += 64;
    }
    pkt[o] = 0;
    try testing.expectEqual(@as(?usize, null), readName(pkt[0 .. o + 1], 12, &nm, &st));
}

test "names compare as wire labels; pointers must land on a label start" {
    var out: [4]IpAddress = undefined;
    var pkt: [128]u8 = undefined;
    // Question "abc.io"; answer owner is ONE label "abc.io" (with a dot
    // inside): flattened it would read the same, as wire labels it is not.
    var i = testPkt(&pkt, 5, 1, 0);
    const odd = "\x06abc.io\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x09";
    @memcpy(pkt[i..][0..odd.len], odd);
    try testing.expectEqual(@as(?usize, 0), parseAnswer(pkt[0 .. i + odd.len], 5, "abc.io", rr_a, 1, &out));
    // A pointer into the middle of the question's first label (offset 13,
    // "abc" without its length byte) is refused: parsing stops.
    i = testPkt(&pkt, 5, 1, 0);
    const mid = "\xc0\x0d\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x09";
    @memcpy(pkt[i..][0..mid.len], mid);
    try testing.expectEqual(@as(?usize, 0), parseAnswer(pkt[0 .. i + mid.len], 5, "abc.io", rr_a, 1, &out));
    // To the label start of "io" (offset 16) is a valid suffix pointer, but
    // "io" is not the queried name: not counted, yet no parse error.
    i = testPkt(&pkt, 5, 2, 0);
    const io = "\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x09";
    const ok_rec = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x0a";
    @memcpy(pkt[i..][0..io.len], io);
    @memcpy(pkt[i + io.len ..][0..ok_rec.len], ok_rec);
    try testing.expectEqual(@as(?usize, 1), parseAnswer(pkt[0 .. i + io.len + ok_rec.len], 5, "abc.io", rr_a, 1, &out));
    try testing.expectEqual(@as(u8, 10), out[0].ip4.bytes[3]);
}

test "readSmall: a file larger than the buffer drops its partial last line" {
    var p1: [96]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&p1, "/tmp/pelican-a2-lightnet-hosts-{d}", .{linux.getpid()});
    {
        const f: fd_t = @intCast(linux.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600));
        defer _ = linux.close(f);
        const txt = "10.0.0.1 a\n10.0.0.2 bbbbbbbbbb\n";
        _ = linux.write(f, txt, txt.len);
    }
    defer _ = linux.unlink(path);
    var buf: [20]u8 = undefined; // cuts inside the second line ("...2 bb")
    const t = readSmall(path, &buf);
    try testing.expectEqualStrings("10.0.0.1 a\n", t);
    var out: [2]IpAddress = undefined;
    try testing.expectEqual(@as(usize, 0), fromHosts(t, "bb", 1, &out));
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
    // The silent local socket is the only server (its port via dns_port):
    // no dependence on routing or on what answers elsewhere.
    {
        const f: fd_t = @intCast(linux.open(resolv, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600));
        defer _ = linux.close(f);
        const txt = "nameserver 127.0.0.1\n";
        _ = linux.write(f, txt, txt.len);
    }
    const silent_port = std.mem.bigToNative(u16, sa.port);
    defer _ = linux.unlink(resolv);
    const efd: fd_t = @intCast(linux.eventfd(0, linux.EFD.CLOEXEC));
    defer _ = linux.close(efd);
    var out: [16]IpAddress = undefined;
    const t0 = monoMs();
    try testing.expectError(error.Timeout, resolve("no-such.example", 443, efd, 400, .{ .hosts = "/nonexistent", .resolv = resolv, .dns_port = silent_port }, &out));
    try testing.expect(monoMs() - t0 < 2000);
    const one: u64 = 1;
    _ = linux.write(efd, std.mem.asBytes(&one), 8);
    try testing.expectError(error.Stopped, resolve("no-such.example", 443, efd, 30_000, .{ .hosts = "/nonexistent", .resolv = resolv, .dns_port = silent_port }, &out));
    // Literals and hosts entries never touch DNS.
    try testing.expectEqual(@as(usize, 1), try resolve("10.1.2.3", 1, efd, 1, .{}, &out));
}
