//! dx-net relays (ADR 0002 §6): plain TCP relays the daemon runs between a
//! listener and a target, never through the host network namespace for an
//! instance:
//!   - forward: a listener inside the instance netns, the target an
//!     operator-named `host:port` the daemon resolves and dials (like the
//!     egress proxy, from the daemon's namespace);
//!   - project link / port forward: the target is 127.0.0.1:<port> inside
//!     another instance's netns (a socket made there by a forked helper,
//!     `proxy.socketInNetns`, per connection; the daemon never setns()es).
//! Optional per-connection auth for daemon-side listeners:
//!   - token: the client's first line is the forward's 256-bit hex token;
//!   - owner: a loopback peer must belong to the given uid (looked up in
//!     /proc/net/tcp by the connection's address pair).
//! Bandwidth: a shared `Shaper` (token buckets per direction), the same
//! cap as the instance's egress proxy (host.network_bandwidth).
const std = @import("std");
const linux = std.os.linux;
const proxy = @import("proxy.zig");
const dns = @import("dns.zig");
const IpAddress = std.Io.net.IpAddress;
const fd_t = linux.fd_t;

pub const token_hex_len = 64;

pub const Shaper = struct {
    up: proxy.Bucket = .{},
    down: proxy.Bucket = .{},
    pub fn init(rate_bps: u64) Shaper {
        return .{ .up = .{ .rate = rate_bps }, .down = .{ .rate = rate_bps } };
    }
};

pub const Target = union(enum) {
    /// Operator-named endpoint (a `forward` entry: exact, so private and
    /// loopback addresses are allowed, as an exact egress_allow entry).
    host: struct { host: []const u8, port: u16 },
    /// 127.0.0.1:`port` in the namespace of `netns_fd` (dup'ed by start).
    netns: struct { netns_fd: fd_t, userns_fd: fd_t = -1, port: u16 },
};

pub const Auth = union(enum) {
    none,
    token: [token_hex_len]u8,
    owner: u32,
};

pub const Options = struct {
    target: Target,
    auth: Auth = .none,
    max_conns: u16 = 32,
    connect_timeout_ms: i32 = 10_000,
    header_timeout_ms: i32 = 10_000,
    idle_timeout_ms: i32 = 15 * 60_000,
    dns_timeout_ms: u32 = 5000,
    dns_files: dns.Files = .{},
    /// Shared bandwidth cap; null = unlimited. Not owned.
    shaper: ?*Shaper = null,
    /// Daemon-wide cap on relayed connections ([network] max_relay_connections).
    global_max: u32 = 512,
};

pub var global_live: std.atomic.Value(u32) = .init(0);

pub const Error = error{ OutOfMemory, SystemResources };

pub const Stats = struct {
    accepted: std.atomic.Value(u64) = .init(0),
    relayed: std.atomic.Value(u64) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
};

const stack_size = 160 * 1024;
const relay_buf = 16 * 1024;

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

pub const Relay = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    host_copy: []u8 = &.{},
    listen_fd: fd_t,
    stop_fd: fd_t,
    acceptor: ?std.Thread = null,
    slots: []proxy.Slot,
    own_shaper: Shaper = .{},
    stats: Stats = .{},

    /// Serve on a listening socket (taken over, even on error). A netns
    /// target's fds are dup'ed (the caller keeps its own).
    pub fn start(gpa: std.mem.Allocator, lfd: fd_t, opts_in: Options) Error!*Relay {
        errdefer proxy.closeFd(lfd);
        const efd_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (!ok(efd_rc)) return error.SystemResources;
        const efd: fd_t = @intCast(efd_rc);
        errdefer proxy.closeFd(efd);
        const r = try gpa.create(Relay);
        errdefer gpa.destroy(r);
        r.* = .{ .gpa = gpa, .opts = opts_in, .listen_fd = lfd, .stop_fd = efd, .slots = &.{} };
        switch (opts_in.target) {
            .host => |h| {
                r.host_copy = try gpa.dupe(u8, h.host);
                r.opts.target = .{ .host = .{ .host = r.host_copy, .port = h.port } };
            },
            .netns => |n| {
                const d = linux.fcntl(n.netns_fd, linux.F.DUPFD_CLOEXEC, 3);
                if (!ok(d)) return error.SystemResources;
                var u: fd_t = -1;
                if (n.userns_fd >= 0) {
                    const du = linux.fcntl(n.userns_fd, linux.F.DUPFD_CLOEXEC, 3);
                    if (!ok(du)) {
                        proxy.closeFd(@intCast(d));
                        return error.SystemResources;
                    }
                    u = @intCast(du);
                }
                r.opts.target = .{ .netns = .{ .netns_fd = @intCast(d), .userns_fd = u, .port = n.port } };
            },
        }
        errdefer r.closeTarget();
        r.slots = try gpa.alloc(proxy.Slot, @max(1, opts_in.max_conns));
        errdefer gpa.free(r.slots);
        for (r.slots) |*s| s.* = .{};
        if (r.opts.shaper == null) r.opts.shaper = &r.own_shaper;
        r.acceptor = std.Thread.spawn(.{ .stack_size = 64 * 1024 }, acceptLoop, .{r}) catch return error.SystemResources;
        return r;
    }

    fn closeTarget(r: *Relay) void {
        switch (r.opts.target) {
            .host => if (r.host_copy.len > 0) r.gpa.free(r.host_copy),
            .netns => |n| {
                proxy.closeFd(n.netns_fd);
                proxy.closeFd(n.userns_fd);
            },
        }
    }

    pub fn stop(r: *Relay) void {
        const one: u64 = 1;
        _ = linux.write(r.stop_fd, std.mem.asBytes(&one), 8);
        if (r.acceptor) |t| t.join();
        proxy.closeFd(r.listen_fd);
        proxy.closeFd(r.stop_fd);
        r.closeTarget();
        r.gpa.free(r.slots);
        r.gpa.destroy(r);
    }

    pub fn live(r: *Relay) usize {
        var n: usize = 0;
        for (r.slots) |*s| if (s.busy.load(.acquire) and !s.done.load(.acquire)) {
            n += 1;
        };
        return n;
    }

    fn reap(r: *Relay) void {
        for (r.slots) |*s| if (s.thread) |t| if (s.done.load(.acquire)) {
            t.join();
            s.thread = null;
            s.busy.store(false, .release);
        };
    }

    fn acceptLoop(r: *Relay) void {
        defer for (r.slots) |*s| if (s.thread) |t| {
            t.join();
            s.thread = null;
            s.busy.store(false, .release);
        };
        while (true) {
            var pfd = [2]linux.pollfd{
                .{ .fd = r.listen_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = r.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfd, 2, 1000);
            if (linux.errno(rc) == .INTR) continue;
            if (!ok(rc)) return;
            r.reap();
            if (pfd[1].revents != 0) return;
            if (pfd[0].revents & (linux.POLL.ERR | linux.POLL.NVAL) != 0) return;
            if (pfd[0].revents & linux.POLL.IN == 0) continue;
            const arc = linux.accept4(r.listen_fd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            if (!ok(arc)) {
                switch (linux.errno(arc)) {
                    .MFILE, .NFILE, .NOBUFS, .NOMEM => if (proxy.waitStop(r.stop_fd, 100)) return,
                    else => {},
                }
                continue;
            }
            const cfd: fd_t = @intCast(arc);
            _ = r.stats.accepted.fetchAdd(1, .monotonic);
            if (global_live.fetchAdd(1, .acq_rel) >= r.opts.global_max) {
                _ = global_live.fetchSub(1, .acq_rel);
                _ = r.stats.refused.fetchAdd(1, .monotonic);
                proxy.closeFd(cfd);
                continue;
            }
            const slot = for (r.slots) |*s| {
                if (s.thread == null) break s;
            } else null;
            if (slot) |s| {
                s.done.store(false, .release);
                s.busy.store(true, .release);
                s.thread = std.Thread.spawn(.{ .stack_size = stack_size }, serve, .{ r, s, cfd }) catch null;
                if (s.thread != null) continue;
                s.busy.store(false, .release);
            }
            _ = global_live.fetchSub(1, .acq_rel);
            _ = r.stats.refused.fetchAdd(1, .monotonic);
            proxy.closeFd(cfd);
        }
    }

    fn serve(r: *Relay, slot: *proxy.Slot, cfd: fd_t) void {
        defer slot.done.store(true, .release);
        defer _ = global_live.fetchSub(1, .acq_rel);
        defer proxy.closeFd(cfd);
        var head: [token_hex_len + 2]u8 = undefined;
        var extra: []const u8 = &.{};
        switch (r.opts.auth) {
            .none => {},
            .owner => |uid| {
                if (peerUid(cfd) != uid) {
                    _ = r.stats.refused.fetchAdd(1, .monotonic);
                    say(cfd, "pelican: this port forward is private to its owner\n");
                    return;
                }
            },
            .token => |tok| {
                const got = readLine(cfd, &head, r.stop_fd, r.opts.header_timeout_ms) orelse {
                    _ = r.stats.refused.fetchAdd(1, .monotonic);
                    say(cfd, "pelican: send the forward's token as the first line\n");
                    return;
                };
                if (!tokenEql(got.line, &tok)) {
                    _ = r.stats.refused.fetchAdd(1, .monotonic);
                    say(cfd, "pelican: wrong token\n");
                    return;
                }
                extra = head[got.used..got.total];
            },
        }
        const ufd = r.dial() orelse {
            _ = r.stats.refused.fetchAdd(1, .monotonic);
            return;
        };
        defer proxy.closeFd(ufd);
        _ = r.stats.relayed.fetchAdd(1, .monotonic);
        if (extra.len > 0 and !proxy.writeAllPoll(ufd, extra, r.stop_fd, r.opts.idle_timeout_ms)) return;
        r.pipe(cfd, ufd);
    }

    fn dial(r: *Relay) ?fd_t {
        switch (r.opts.target) {
            .host => |h| {
                var addrs: [16]IpAddress = undefined;
                const got = dns.resolve(h.host, h.port, r.stop_fd, r.opts.dns_timeout_ms, r.opts.dns_files, &addrs) catch return null;
                for (addrs[0..got]) |a| switch (proxy.connectTo(a, r.stop_fd, r.opts.connect_timeout_ms)) {
                    .fd => |f| return f,
                    .stop => return null,
                    .timeout, .failed => {},
                };
                return null;
            },
            .netns => |n| {
                const fd = proxy.socketInNetns(n.netns_fd, n.userns_fd, .{ 0, 0, 0, 0 }, 0, null, false) catch return null;
                const sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, n.port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
                const c = linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
                switch (linux.errno(c)) {
                    .SUCCESS => return fd,
                    .INPROGRESS => {},
                    else => {
                        proxy.closeFd(fd);
                        return null;
                    },
                }
                if (proxy.waitIo(fd, linux.POLL.OUT, r.stop_fd, r.opts.connect_timeout_ms) != .ready) {
                    proxy.closeFd(fd);
                    return null;
                }
                var err: i32 = 0;
                var el: linux.socklen_t = @sizeOf(i32);
                if (!ok(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&err), &el)) or err != 0) {
                    proxy.closeFd(fd);
                    return null;
                }
                return fd;
            },
        }
    }

    fn pipe(r: *Relay, cfd: fd_t, ufd: fd_t) void {
        var b_up: [relay_buf]u8 = undefined;
        var b_down: [relay_buf]u8 = undefined;
        var open_up = true;
        var open_down = true;
        const sh = r.opts.shaper.?;
        while (open_up or open_down) {
            var pfd = [3]linux.pollfd{
                .{ .fd = if (open_up) cfd else -1, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = if (open_down) ufd else -1, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = r.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfd, 3, r.opts.idle_timeout_ms);
            if (linux.errno(rc) == .INTR) continue;
            if (!ok(rc) or rc == 0) return;
            if (pfd[2].revents != 0) return;
            if (pfd[0].revents != 0) switch (r.pump(cfd, ufd, &b_up, &sh.up)) {
                .more => {},
                .eof => {
                    open_up = false;
                    _ = linux.shutdown(ufd, linux.SHUT.WR);
                },
                .fail => return,
            };
            if (pfd[1].revents != 0) switch (r.pump(ufd, cfd, &b_down, &sh.down)) {
                .more => {},
                .eof => {
                    open_down = false;
                    _ = linux.shutdown(cfd, linux.SHUT.WR);
                },
                .fail => return,
            };
        }
    }

    fn pump(r: *Relay, from: fd_t, to: fd_t, buf: []u8, bucket: *proxy.Bucket) enum { more, eof, fail } {
        const t = bucket.take(buf.len);
        if (t.n == 0) return if (proxy.waitStop(r.stop_fd, t.wait_ms)) .fail else .more;
        const rc = linux.read(from, buf.ptr, t.n);
        if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) {
            bucket.refund(t.n);
            return .more;
        }
        if (!ok(rc)) return .fail;
        bucket.refund(t.n - rc);
        if (rc == 0) return .eof;
        return if (proxy.writeAllPoll(to, buf[0..rc], r.stop_fd, r.opts.idle_timeout_ms)) .more else .fail;
    }
};

fn say(fd: fd_t, msg: []const u8) void {
    _ = linux.sendto(fd, msg.ptr, msg.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
}

/// Constant-time compare of a presented line with the hex token.
pub fn tokenEql(line: []const u8, tok: *const [token_hex_len]u8) bool {
    var l = line;
    if (l.len > 0 and l[l.len - 1] == '\r') l = l[0 .. l.len - 1];
    if (l.len != token_hex_len) return false;
    var d: u8 = 0;
    for (l, tok) |a, b| d |= a ^ b;
    return d == 0;
}

/// Read until '\n' (at most buf.len bytes) within `timeout_ms`.
fn readLine(fd: fd_t, buf: []u8, stop_fd: fd_t, timeout_ms: i32) ?struct { line: []const u8, used: usize, total: usize } {
    var n: usize = 0;
    const deadline = proxy.monoNs() + @as(u64, @intCast(timeout_ms)) * std.time.ns_per_ms;
    while (true) {
        if (std.mem.indexOfScalar(u8, buf[0..n], '\n')) |i| return .{ .line = buf[0..i], .used = i + 1, .total = n };
        if (n == buf.len) return null;
        const now = proxy.monoNs();
        if (now >= deadline) return null;
        if (proxy.waitIo(fd, linux.POLL.IN, stop_fd, proxy.msUntil(now, deadline)) != .ready) return null;
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) continue;
        if (!ok(rc) or rc == 0) return null;
        n += rc;
    }
}

/// A fresh random token, hex.
pub fn newToken() [token_hex_len]u8 {
    var raw: [32]u8 = undefined;
    var got: usize = 0;
    while (got < raw.len) {
        const rc = linux.getrandom(raw[got..].ptr, raw.len - got, 0);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) @panic("getrandom failed");
        got += rc;
    }
    return std.fmt.bytesToHex(raw, .lower);
}

/// The uid owning the peer end of a loopback IPv4 TCP connection `cfd`
/// (accepted), from /proc/net/tcp of the daemon's own namespace: the row
/// whose local address is our peer and whose remote is our local end.
/// null = not found (not IPv4 loopback, or gone).
pub fn peerUid(cfd: fd_t) ?u32 {
    var loc: linux.sockaddr.in = undefined;
    var rem: linux.sockaddr.in = undefined;
    var ll: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    var rl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (!ok(linux.getsockname(cfd, @ptrCast(&loc), &ll)) or !ok(linux.getpeername(cfd, @ptrCast(&rem), &rl))) return null;
    if (loc.family != linux.AF.INET or rem.family != linux.AF.INET) return null;
    const fd_rc = linux.open("/proc/net/tcp", .{ .CLOEXEC = true }, 0);
    if (!ok(fd_rc)) return null;
    const fd: fd_t = @intCast(fd_rc);
    defer proxy.closeFd(fd);
    var want_l: [13]u8 = undefined;
    var want_r: [13]u8 = undefined;
    _ = std.fmt.bufPrint(&want_l, "{X:0>8}:{X:0>4}", .{ rem.addr, std.mem.bigToNative(u16, rem.port) }) catch return null;
    _ = std.fmt.bufPrint(&want_r, "{X:0>8}:{X:0>4}", .{ loc.addr, std.mem.bigToNative(u16, loc.port) }) catch return null;
    return scanTcp(fd, &want_l, &want_r);
}

/// Stream /proc/net/tcp-format text from `fd` (bounded buffer) for a row
/// with local `l` and remote `r`; its uid column.
fn scanTcp(fd: fd_t, l: []const u8, r: []const u8) ?u32 {
    var buf: [8192]u8 = undefined;
    var n: usize = 0;
    var rows: usize = 0;
    while (rows < 1_000_000) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) return null;
        n += rc;
        var start: usize = 0;
        while (std.mem.indexOfScalarPos(u8, buf[0..n], start, '\n')) |e| {
            rows += 1;
            if (rowUid(buf[start..e], l, r)) |u| return u;
            start = e + 1;
        }
        if (rc == 0) return if (start < n) rowUid(buf[start..n], l, r) else null;
        std.mem.copyForwards(u8, buf[0 .. n - start], buf[start..n]);
        n -= start;
        if (n == buf.len) n = 0; // an absurd line: drop it
    }
    return null;
}

pub fn rowUid(line: []const u8, l: []const u8, r: []const u8) ?u32 {
    var it = std.mem.tokenizeAny(u8, line, " \t");
    _ = it.next() orelse return null; // sl
    const la = it.next() orelse return null;
    const ra = it.next() orelse return null;
    if (!std.ascii.eqlIgnoreCase(la, l) or !std.ascii.eqlIgnoreCase(ra, r)) return null;
    // st, tx:rx, tr:when, retrnsmt, uid
    var i: usize = 0;
    while (i < 4) : (i += 1) _ = it.next() orelse return null;
    return std.fmt.parseInt(u32, it.next() orelse return null, 10) catch null;
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

fn testListen() !struct { fd: fd_t, port: u16 } {
    const fd: fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0));
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    if (!ok(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)))) return error.Bind;
    if (!ok(linux.listen(fd, 16))) return error.Listen;
    var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&sa), &sl);
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, sa.port) };
}

fn testConnect(port: u16) !fd_t {
    const fd: fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    const sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    if (!ok(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)))) return error.Connect;
    const tv: linux.timeval = .{ .sec = 5, .usec = 0 };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));
    return fd;
}

fn readAll(fd: fd_t, buf: []u8) []u8 {
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (!ok(rc) or rc == 0) break;
        n += rc;
    }
    return buf[0..n];
}

/// An upstream that answers "UP:" + what it read on the first read, then closes.
fn echoOnce(fd: fd_t) void {
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    if (linux.poll(&pfd, 1, 5000) != 1) return;
    const c: fd_t = @intCast(linux.accept4(fd, null, null, linux.SOCK.CLOEXEC));
    defer proxy.closeFd(c);
    var b: [64]u8 = undefined;
    const rc = linux.read(c, &b, b.len);
    if (!ok(rc)) return;
    _ = linux.write(c, "UP:", 3);
    _ = linux.write(c, &b, rc);
}

test "relay: forward target with a token; wrong token refused and nothing reaches upstream" {
    const up = try testListen();
    defer proxy.closeFd(up.fd);
    const l = try testListen();
    const tok = newToken();
    const r = try Relay.start(testing.allocator, l.fd, .{ .target = .{ .host = .{ .host = "127.0.0.1", .port = up.port } }, .auth = .{ .token = tok } });
    defer r.stop();
    var buf: [256]u8 = undefined;
    {
        const c = try testConnect(l.port);
        defer proxy.closeFd(c);
        _ = linux.write(c, "0000000000000000000000000000000000000000000000000000000000000000\nhello", 70);
        try testing.expect(std.mem.indexOf(u8, readAll(c, &buf), "wrong token") != null);
    }
    var pfd = [1]linux.pollfd{.{ .fd = up.fd, .events = linux.POLL.IN, .revents = 0 }};
    try testing.expectEqual(@as(usize, 0), linux.poll(&pfd, 1, 50));
    const th = try std.Thread.spawn(.{}, echoOnce, .{up.fd});
    {
        const c = try testConnect(l.port);
        defer proxy.closeFd(c);
        var line: [80]u8 = undefined;
        @memcpy(line[0..64], &tok);
        @memcpy(line[64..70], "\nhello");
        _ = linux.write(c, &line, 70);
        try testing.expectEqualStrings("UP:hello", readAll(c, &buf));
    }
    th.join();
}

test "relay: owner auth looks the loopback peer up in /proc/net/tcp" {
    const l = try testListen();
    const me = linux.getuid();
    // Connect and accept by hand: peerUid on the accepted end is our uid.
    const c = try testConnect(l.port);
    defer proxy.closeFd(c);
    var pfd = [1]linux.pollfd{.{ .fd = l.fd, .events = linux.POLL.IN, .revents = 0 }};
    _ = linux.poll(&pfd, 1, 2000);
    const s: fd_t = @intCast(linux.accept4(l.fd, null, null, linux.SOCK.CLOEXEC));
    defer proxy.closeFd(s);
    try testing.expectEqual(@as(?u32, me), peerUid(s));
    proxy.closeFd(l.fd);
    // A relay owned by someone else refuses us.
    const l2 = try testListen();
    const up = try testListen();
    defer proxy.closeFd(up.fd);
    const r = try Relay.start(testing.allocator, l2.fd, .{ .target = .{ .host = .{ .host = "127.0.0.1", .port = up.port } }, .auth = .{ .owner = me +% 12345 } });
    defer r.stop();
    const c2 = try testConnect(l2.port);
    defer proxy.closeFd(c2);
    var buf: [128]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, readAll(c2, &buf), "private to its owner") != null);
}

test "rowUid / tokenEql" {
    const row = "   3: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1001        0 12345 1 0000000000000000 20 4 30 10 -1";
    try testing.expectEqual(@as(?u32, 1001), rowUid(row, "0100007F:1F90", "0100007F:D431"));
    try testing.expectEqual(@as(?u32, null), rowUid(row, "0100007F:1F91", "0100007F:D431"));
    const t = newToken();
    try testing.expect(tokenEql(&t, &t));
    var bad = t;
    bad[3] ^= 1;
    try testing.expect(!tokenEql(&bad, &t));
    try testing.expect(!tokenEql(t[0..63], &t));
}
