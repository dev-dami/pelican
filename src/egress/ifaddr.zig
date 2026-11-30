//! The host's own interface addresses (daemon netns), from a netlink
//! RTM_GETADDR dump, cached for a few seconds. The egress policy refuses
//! them (a public-looking host address reaches services bound to 0.0.0.0).
//! Any failure fails closed: the address counts as the host's own.
const std = @import("std");
const linux = std.os.linux;
const IpAddress = std.Io.net.IpAddress;
const fd_t = linux.fd_t;

pub const max_addrs = 512;
const refresh_ms = 5000;

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

fn monoMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

const NlMsgHdr = extern struct { len: u32, type: u16, flags: u16, seq: u32, pid: u32 };
const IfAddrMsg = extern struct { family: u8, prefixlen: u8, flags: u8, scope: u8, index: u32 };
const RtAttr = extern struct { len: u16, type: u16 };
const RTM_NEWADDR = 20;
const RTM_GETADDR = 22;
const NLMSG_ERROR = 2;
const NLMSG_DONE = 3;
const NLM_F_REQUEST = 1;
const NLM_F_DUMP = 0x300;
const IFA_ADDRESS = 1;
const IFA_LOCAL = 2;

fn alignUp(n: usize) usize {
    return (n + 3) & ~@as(usize, 3);
}

pub const DumpError = error{ Netlink, TooMany };

/// Every IPv4/IPv6 address on a host interface, into `out`.
pub fn dump(out: []IpAddress) DumpError!usize {
    const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, 0); // NETLINK_ROUTE
    if (!ok(rc)) return error.Netlink;
    const fd: fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const tv: linux.timeval = .{ .sec = 2, .usec = 0 };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));
    const Req = extern struct { h: NlMsgHdr, m: IfAddrMsg };
    const req: Req = .{ .h = .{ .len = @sizeOf(Req), .type = RTM_GETADDR, .flags = NLM_F_REQUEST | NLM_F_DUMP, .seq = 1, .pid = 0 }, .m = .{ .family = 0, .prefixlen = 0, .flags = 0, .scope = 0, .index = 0 } };
    if (!ok(linux.sendto(fd, std.mem.asBytes(&req), @sizeOf(Req), 0, null, 0))) return error.Netlink;
    var buf: [16384]u8 align(4) = undefined;
    var n: usize = 0;
    while (true) {
        const r = linux.recvfrom(fd, &buf, buf.len, 0, null, null);
        if (!ok(r)) {
            if (linux.errno(r) == .INTR) continue;
            return error.Netlink;
        }
        if (r == 0) return error.Netlink;
        var off: usize = 0;
        while (off + @sizeOf(NlMsgHdr) <= r) {
            const h = std.mem.bytesToValue(NlMsgHdr, buf[off..][0..@sizeOf(NlMsgHdr)]);
            if (h.len < @sizeOf(NlMsgHdr) or off + h.len > r) return error.Netlink;
            switch (h.type) {
                NLMSG_DONE => return n,
                NLMSG_ERROR => return error.Netlink,
                RTM_NEWADDR => {
                    const body = buf[off + @sizeOf(NlMsgHdr) .. off + h.len];
                    if (body.len < @sizeOf(IfAddrMsg)) return error.Netlink;
                    const m = std.mem.bytesToValue(IfAddrMsg, body[0..@sizeOf(IfAddrMsg)]);
                    var a: usize = alignUp(@sizeOf(IfAddrMsg));
                    while (a + @sizeOf(RtAttr) <= body.len) {
                        const at = std.mem.bytesToValue(RtAttr, body[a..][0..@sizeOf(RtAttr)]);
                        if (at.len < @sizeOf(RtAttr) or a + at.len > body.len) break;
                        const data = body[a + @sizeOf(RtAttr) .. a + at.len];
                        if (at.type == IFA_ADDRESS or at.type == IFA_LOCAL) {
                            const addr: ?IpAddress = if (m.family == linux.AF.INET and data.len == 4)
                                .{ .ip4 = .{ .bytes = data[0..4].*, .port = 0 } }
                            else if (m.family == linux.AF.INET6 and data.len == 16)
                                .{ .ip6 = .{ .bytes = data[0..16].*, .port = 0 } }
                            else
                                null;
                            if (addr) |x| {
                                if (n == out.len) return error.TooMany;
                                out[n] = x;
                                n += 1;
                            }
                        }
                        a += alignUp(at.len);
                    }
                },
                else => {},
            }
            off += alignUp(h.len);
        }
    }
}

fn sameAddr(a: IpAddress, b: IpAddress) bool {
    return switch (a) {
        .ip4 => |x| b == .ip4 and std.mem.eql(u8, &x.bytes, &b.ip4.bytes),
        .ip6 => |x| b == .ip6 and std.mem.eql(u8, &x.bytes, &b.ip6.bytes),
    };
}

/// Process-wide cache shared by every proxy thread.
pub const Cache = struct {
    lock: std.atomic.Mutex = .unlocked,
    addrs: [max_addrs]IpAddress = undefined,
    n: usize = 0,
    valid: bool = false,
    fetched_ms: u64 = 0,

    fn acquireLock(c: *Cache) void {
        while (!c.lock.tryLock()) {
            std.atomic.spinLoopHint();
            _ = linux.syscall0(.sched_yield);
        }
    }

    /// Whether `a` (IPv4-mapped IPv6 compared as IPv4) is a host address.
    /// True on any error (fail closed).
    pub fn isLocal(c: *Cache, a_in: IpAddress) bool {
        const a = unmap(a_in);
        c.acquireLock();
        defer c.lock.unlock();
        const now = monoMs();
        if (!c.valid or now -% c.fetched_ms >= refresh_ms) {
            c.valid = false;
            c.n = dump(&c.addrs) catch return true;
            c.valid = true;
            c.fetched_ms = now;
        }
        for (c.addrs[0..c.n]) |x| if (sameAddr(unmap(x), a)) return true;
        return false;
    }
};

fn unmap(a: IpAddress) IpAddress {
    if (a == .ip6) {
        const b = a.ip6.bytes;
        if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff) return .{ .ip4 = .{ .bytes = b[12..16].*, .port = 0 } };
    }
    return a;
}

pub var global: Cache = .{};

const testing = std.testing;

test "dump lists the host's addresses: loopback is there, TEST-NET is not" {
    var out: [max_addrs]IpAddress = undefined;
    const n = try dump(&out);
    var lo = false;
    for (out[0..n]) |a| if (a == .ip4 and a.ip4.bytes[0] == 127) {
        lo = true;
    };
    try testing.expect(lo);
    var c: Cache = .{};
    try testing.expect(c.isLocal(try IpAddress.parse("127.0.0.1", 0)));
    try testing.expect(c.isLocal(try IpAddress.parse("::ffff:127.0.0.1", 0)));
    try testing.expect(!c.isLocal(try IpAddress.parse("192.0.2.77", 0)));
    var tiny: [1]IpAddress = undefined;
    try testing.expectError(error.TooMany, dump(&tiny));
}
