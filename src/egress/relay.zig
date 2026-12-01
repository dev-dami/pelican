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
//!     /proc/net/tcp and tcp6: our own row found by socket inode, exactly
//!     one ESTABLISHED peer row mirroring it, else refused).
//! Capacity: a connection to an authenticated relay first takes a slot of
//! the small pre-auth pool (`preauth_max`, a handshake timeout of a few
//! seconds), never the shared quota; only once authenticated (and for
//! relays without auth, at accept) does it take the global quota and its
//! owner's share (`owner_max`). Relayed connections close after
//! `idle_timeout_ms` without traffic. Dials into a namespace fork a
//! short-lived helper each: a per-target token bucket (`dial_rate`) and a
//! daemon-wide one bound the fork rate.
//! Bandwidth: a shared `Shaper` (token buckets per direction), the same
//! cap as the instance's egress proxy (host.network_bandwidth).
const std = @import("std");
const builtin = @import("builtin");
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
    /// Time an unauthenticated connection has to authenticate.
    header_timeout_ms: i32 = 3000,
    idle_timeout_ms: i32 = 5 * 60_000,
    dns_timeout_ms: u32 = 5000,
    dns_files: dns.Files = .{},
    /// Shared bandwidth cap; null = unlimited. Not owned.
    shaper: ?*Shaper = null,
    /// Daemon-wide cap on relayed connections ([network] max_relay_connections).
    global_max: u32 = 512,
    /// Owner this relay counts against, and its cap (0 = none).
    owner_uid: u32 = 0,
    owner_max: u32 = 0,
    /// Daemon-wide cap on connections still authenticating.
    preauth_max: u32 = 64,
    /// This relay's share of that pool: one forward's silent clients
    /// cannot starve the others' handshakes. Never above `handshakeShare`
    /// of `preauth_max` (so one forward cannot hold the whole pool); 0 =
    /// just that share.
    preauth_per_relay: u32 = 8,
    /// Netns dials: token bucket of the target (not owned); null = only
    /// the daemon-wide one.
    dial_rate: ?*Rate = null,
};

/// Per-forward handshake cap for a daemon-wide pool of `global` slots:
/// min(8, max(1, global / 4)), so one forward never holds the whole pool.
pub fn handshakeShare(global: u32) u32 {
    return @min(8, @max(1, global / 4));
}

/// Authenticated (or auth-less) relayed connections, all relays.
pub var global_live: std.atomic.Value(u32) = .init(0);
/// Connections still authenticating, all relays (a pool apart).
pub var preauth_live: std.atomic.Value(u32) = .init(0);

/// A non-blocking token bucket counting whole events (forks).
pub const Rate = struct {
    lock: std.atomic.Mutex = .unlocked,
    per_s: u32 = 20,
    /// Milli-tokens; starts full (burst = per_s).
    milli: u64 = 0,
    last_ns: u64 = 0,

    pub fn init(per_s: u32) Rate {
        return .{ .per_s = @max(1, per_s) };
    }

    pub fn tryTake(r: *Rate) bool {
        while (!r.lock.tryLock()) std.atomic.spinLoopHint();
        defer r.lock.unlock();
        const cap: u64 = @as(u64, r.per_s) * 1000;
        const now = proxy.monoNs();
        if (r.last_ns == 0) {
            r.last_ns = now;
            r.milli = cap;
        }
        const el: u64 = @min(now -| r.last_ns, 1000 * std.time.ns_per_s);
        const add = el * r.per_s / std.time.ns_per_ms; // milli-tokens
        if (add > 0) {
            r.milli = @min(cap, r.milli + add);
            r.last_ns = now;
        }
        if (r.milli < 1000) return false;
        r.milli -= 1000;
        return true;
    }

    /// Return a token taken by tryTake (the other bucket said no).
    pub fn give(r: *Rate) void {
        while (!r.lock.tryLock()) std.atomic.spinLoopHint();
        defer r.lock.unlock();
        r.milli = @min(@as(u64, r.per_s) * 1000, r.milli + 1000);
    }
};

/// Daemon-wide bound on namespace-dial forks.
pub var global_dials: Rate = .{ .per_s = 200 };

/// Per-owner counts of live relayed connections: a fixed table under a
/// lock. A slot is reclaimed when its count returns to 0, so the table
/// holds only owners with live connections; with every slot held by other
/// owners a new owner is refused (fail closed), never counted with them.
const OwnerSlot = struct { uid: u32 = 0, n: u32 = 0 };
const owner_tab_len = 256;
var owner_tab: [owner_tab_len]OwnerSlot = [_]OwnerSlot{.{}} ** owner_tab_len;
var owner_lock: std.atomic.Mutex = .unlocked;

fn ownerLock() void {
    while (!owner_lock.tryLock()) std.atomic.spinLoopHint();
}

/// The slot counting `uid` (n > 0), else null. Caller holds the lock.
fn ownerFind(uid: u32) ?*OwnerSlot {
    for (&owner_tab) |*s| if (s.n > 0 and s.uid == uid) return s;
    return null;
}

/// Count one owner connection; false = at `max` (0 = no cap) or the
/// table is full of other owners' live connections.
pub fn ownerAcquire(uid: u32, max: u32) bool {
    if (max == 0) return true;
    ownerLock();
    defer owner_lock.unlock();
    const s = ownerFind(uid) orelse for (&owner_tab) |*e| {
        if (e.n == 0) {
            e.uid = uid;
            break e;
        }
    } else return false;
    if (s.n >= max) return false;
    s.n += 1;
    return true;
}

pub fn ownerRelease(uid: u32, max: u32) void {
    if (max == 0) return;
    ownerLock();
    defer owner_lock.unlock();
    if (ownerFind(uid)) |s| s.n -= 1;
}

pub fn ownerLive(uid: u32) u32 {
    ownerLock();
    defer owner_lock.unlock();
    return if (ownerFind(uid)) |s| s.n else 0;
}

/// Owners holding a slot now (tests).
pub fn ownerSlotsUsed() usize {
    ownerLock();
    defer owner_lock.unlock();
    var k: usize = 0;
    for (&owner_tab) |*s| if (s.n > 0) {
        k += 1;
    };
    return k;
}

/// Take the global quota and the owner's share; false = either is full.
fn quotaAcquire(o: *const Options) bool {
    if (global_live.fetchAdd(1, .acq_rel) >= o.global_max) {
        _ = global_live.fetchSub(1, .acq_rel);
        return false;
    }
    if (!ownerAcquire(o.owner_uid, o.owner_max)) {
        _ = global_live.fetchSub(1, .acq_rel);
        return false;
    }
    return true;
}

fn quotaRelease(o: *const Options) void {
    ownerRelease(o.owner_uid, o.owner_max);
    _ = global_live.fetchSub(1, .acq_rel);
}

/// Test hook: Relay.start fails after taking the listener over.
pub var test_fail_start: bool = false;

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
    /// This relay's connections still authenticating (its share of the
    /// pre-auth pool).
    pre_live: std.atomic.Value(u32) = .init(0),

    /// Serve on a listening socket (taken over, even on error). A netns
    /// target's fds are dup'ed (the caller keeps its own).
    pub fn start(gpa: std.mem.Allocator, lfd: fd_t, opts_in: Options) Error!*Relay {
        errdefer proxy.closeFd(lfd);
        if (builtin.is_test and test_fail_start) return error.SystemResources;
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
            // Authenticated relays: the pre-auth pool until the client
            // proves itself (serve moves it to the quota). Others: the
            // quota now.
            const pre = r.opts.auth != .none;
            if (!r.admit(pre)) {
                _ = r.stats.refused.fetchAdd(1, .monotonic);
                if (pre) say(cfd, "pelican: too many unauthenticated connections; retry\n");
                proxy.closeFd(cfd);
                continue;
            }
            const slot = for (r.slots) |*s| {
                if (s.thread == null) break s;
            } else null;
            if (slot) |s| {
                s.done.store(false, .release);
                s.busy.store(true, .release);
                s.thread = std.Thread.spawn(.{ .stack_size = stack_size }, serve, .{ r, s, cfd, pre }) catch null;
                if (s.thread != null) continue;
                s.busy.store(false, .release);
            }
            r.release(pre);
            _ = r.stats.refused.fetchAdd(1, .monotonic);
            proxy.closeFd(cfd);
        }
    }

    fn admit(r: *Relay, pre: bool) bool {
        if (!pre) return quotaAcquire(&r.opts);
        if (r.pre_live.fetchAdd(1, .acq_rel) >= r.preCap()) {
            _ = r.pre_live.fetchSub(1, .acq_rel);
            return false;
        }
        if (preauth_live.fetchAdd(1, .acq_rel) >= r.opts.preauth_max) {
            _ = preauth_live.fetchSub(1, .acq_rel);
            _ = r.pre_live.fetchSub(1, .acq_rel);
            return false;
        }
        return true;
    }

    fn release(r: *Relay, pre: bool) void {
        if (pre) r.preDone() else quotaRelease(&r.opts);
    }

    /// Leave the pre-auth pool (both the relay's share and the global).
    fn preDone(r: *Relay) void {
        _ = preauth_live.fetchSub(1, .acq_rel);
        _ = r.pre_live.fetchSub(1, .acq_rel);
    }

    /// This relay's handshake cap: its own option, never above the share
    /// of the daemon-wide pool.
    fn preCap(r: *const Relay) u32 {
        const share = handshakeShare(r.opts.preauth_max);
        return if (r.opts.preauth_per_relay == 0) share else @min(r.opts.preauth_per_relay, share);
    }

    fn serve(r: *Relay, slot: *proxy.Slot, cfd: fd_t, pre_in: bool) void {
        defer slot.done.store(true, .release);
        // Which pool this connection holds right now.
        var pre = pre_in;
        defer r.release(pre);
        defer proxy.closeFd(cfd);
        var head: [token_hex_len + 2]u8 = undefined;
        var extra: []const u8 = &.{};
        switch (r.opts.auth) {
            .none => {},
            .owner => |uid| {
                // The table scan has the handshake deadline and stops
                // with the relay; any doubt refuses.
                if (peerUidWithin(cfd, r.stop_fd, r.opts.header_timeout_ms) != uid) {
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
        if (pre) {
            // Authenticated: leave the handshake pool for the quota.
            if (!quotaAcquire(&r.opts)) {
                _ = r.stats.refused.fetchAdd(1, .monotonic);
                say(cfd, "pelican: relay connection limit reached ([network] max_relay_connections or its per-owner share)\n");
                return;
            }
            r.preDone();
            pre = false;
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
                // Each dial forks a setns helper: bounded per target and
                // daemon-wide (waits for a token up to the connect timeout).
                if (!r.dialToken()) return null;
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

    fn dialToken(r: *Relay) bool {
        const deadline = proxy.monoNs() + @as(u64, @intCast(@max(0, r.opts.connect_timeout_ms))) * std.time.ns_per_ms;
        while (true) {
            const mine = if (r.opts.dial_rate) |d| d.tryTake() else true;
            if (mine) {
                if (global_dials.tryTake()) return true;
                if (r.opts.dial_rate) |d| d.give();
            }
            if (proxy.monoNs() >= deadline) return false;
            if (proxy.waitStop(r.stop_fd, 20)) return false;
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

/// The uid owning the peer end of a loopback TCP connection `cfd`
/// (accepted on an IPv4 listener), from /proc/net/tcp and /proc/net/tcp6
/// of the daemon's own namespace. Our own row must be present, found by the
/// accepted socket's inode (so the table is the right namespace's and the
/// pair is ours); the peer is the ESTABLISHED row whose local/remote pair
/// mirrors ours, in tcp or (an IPv6 socket on ::ffff:127.0.0.1) in tcp6.
/// More than one such row, or none: null (refused, never guessed).
/// Any scan failure (tcp or tcp6 unreadable, a read error, an over-long
/// line, the row cap, the deadline or the stop fd) refuses: null.
pub fn peerUid(cfd: fd_t) ?u32 {
    return peerUidWithin(cfd, -1, 3000);
}

/// `peerUid` bounded by `timeout_ms` and stopped early by `stop_fd`
/// (-1 = none).
pub fn peerUidWithin(cfd: fd_t, stop_fd: fd_t, timeout_ms: i32) ?u32 {
    const lim: Limit = .{ .stop_fd = stop_fd, .deadline_ns = proxy.monoNs() + @as(u64, @intCast(@max(1, timeout_ms))) * std.time.ns_per_ms };
    var loc: linux.sockaddr.in = undefined;
    var rem: linux.sockaddr.in = undefined;
    var ll: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    var rl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (!ok(linux.getsockname(cfd, @ptrCast(&loc), &ll)) or !ok(linux.getpeername(cfd, @ptrCast(&rem), &rl))) return null;
    if (loc.family != linux.AF.INET or rem.family != linux.AF.INET) return null;
    var stx: linux.Statx = undefined;
    if (!ok(linux.statx(cfd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &stx))) return null;
    var q: PeerQuery = .{ .ino = stx.ino };
    _ = std.fmt.bufPrint(&q.peer4, "{X:0>8}:{X:0>4}", .{ rem.addr, std.mem.bigToNative(u16, rem.port) }) catch return null;
    _ = std.fmt.bufPrint(&q.mine4, "{X:0>8}:{X:0>4}", .{ loc.addr, std.mem.bigToNative(u16, loc.port) }) catch return null;
    _ = std.fmt.bufPrint(&q.peer6, "0000000000000000FFFF0000{X:0>8}:{X:0>4}", .{ rem.addr, std.mem.bigToNative(u16, rem.port) }) catch return null;
    _ = std.fmt.bufPrint(&q.mine6, "0000000000000000FFFF0000{X:0>8}:{X:0>4}", .{ loc.addr, std.mem.bigToNative(u16, loc.port) }) catch return null;
    if (!scanFile("/proc/net/tcp", &q, false, lim)) return null;
    // A loopback peer may be an IPv6 socket on ::ffff:127.0.0.1: without
    // the tcp6 table the answer is unknown, so refuse.
    if (!scanFile("/proc/net/tcp6", &q, true, lim)) return null;
    return q.verdict();
}

pub const PeerQuery = struct {
    ino: u64,
    peer4: [13]u8 = undefined,
    mine4: [13]u8 = undefined,
    peer6: [37]u8 = undefined,
    mine6: [37]u8 = undefined,
    own_found: bool = false,
    matches: u32 = 0,
    uid: u32 = 0,

    fn verdict(q: *const PeerQuery) ?u32 {
        if (!q.own_found or q.matches != 1) return null;
        return q.uid;
    }

    /// One table row (v6: the tcp6 format).
    pub fn feed(q: *PeerQuery, line: []const u8, v6: bool) void {
        const r = parseRow(line) orelse return;
        const peer: []const u8 = if (v6) &q.peer6 else &q.peer4;
        const mine: []const u8 = if (v6) &q.mine6 else &q.mine4;
        if (!v6 and r.inode == q.ino and std.ascii.eqlIgnoreCase(r.local, mine) and std.ascii.eqlIgnoreCase(r.remote, peer)) q.own_found = true;
        if (std.ascii.eqlIgnoreCase(r.local, peer) and std.ascii.eqlIgnoreCase(r.remote, mine) and std.mem.eql(u8, r.state, "01")) {
            q.matches += 1;
            q.uid = r.uid;
        }
    }
};

const Row = struct { local: []const u8, remote: []const u8, state: []const u8, uid: u32, inode: u64 };

fn parseRow(line: []const u8) ?Row {
    var it = std.mem.tokenizeAny(u8, line, " \t");
    _ = it.next() orelse return null; // sl
    const la = it.next() orelse return null;
    const ra = it.next() orelse return null;
    const st = it.next() orelse return null;
    _ = it.next() orelse return null; // tx:rx
    _ = it.next() orelse return null; // tr:when
    _ = it.next() orelse return null; // retrnsmt
    const uid = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    _ = it.next() orelse return null; // timeout
    const ino = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    return .{ .local = la, .remote = ra, .state = st, .uid = uid, .inode = ino };
}

/// Bounds of a table scan.
pub const Limit = struct {
    stop_fd: fd_t = -1,
    deadline_ns: u64 = std.math.maxInt(u64),
    max_rows: usize = 1_000_000,

    fn expired(l: Limit) bool {
        if (proxy.monoNs() >= l.deadline_ns) return true;
        return l.stop_fd >= 0 and proxy.waitStop(l.stop_fd, 0);
    }
};

/// Stream a /proc/net/tcp-format file (bounded buffer) through `q`.
/// false: unreadable, a read error, a line longer than the buffer, more
/// than `lim.max_rows` rows, the deadline or the stop fd.
fn scanFile(path: [*:0]const u8, q: *PeerQuery, v6: bool, lim: Limit) bool {
    const fd_rc = linux.open(path, .{ .CLOEXEC = true }, 0);
    if (!ok(fd_rc)) return false;
    const fd: fd_t = @intCast(fd_rc);
    defer proxy.closeFd(fd);
    var buf: [8192]u8 = undefined;
    var n: usize = 0;
    var rows: usize = 0;
    while (true) {
        if (lim.expired()) return false;
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) return false;
        n += rc;
        var start: usize = 0;
        while (std.mem.indexOfScalarPos(u8, buf[0..n], start, '\n')) |e| {
            rows += 1;
            if (rows > lim.max_rows) return false;
            q.feed(buf[start..e], v6);
            start = e + 1;
        }
        if (rc == 0) {
            if (start < n) q.feed(buf[start..n], v6);
            return true;
        }
        std.mem.copyForwards(u8, buf[0 .. n - start], buf[start..n]);
        n -= start;
        if (n == buf.len) return false; // an absurd line: refuse
    }
}

/// scanFile on a file path (tests).
pub fn scanPathForTest(path: [*:0]const u8, q: *PeerQuery, v6: bool, lim: Limit) bool {
    return scanFile(path, q, v6, lim);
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
    // What arrives within 200 ms of the first byte (the relay may forward
    // the bytes after the token line in more than one write).
    var b: [64]u8 = undefined;
    var n: usize = 0;
    var wait: i32 = 5000;
    while (n < b.len) {
        var p2 = [1]linux.pollfd{.{ .fd = c, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&p2, 1, wait) != 1) break;
        const rc = linux.read(c, b[n..].ptr, b.len - n);
        if (!ok(rc) or rc == 0) break;
        n += rc;
        wait = 200;
    }
    _ = linux.write(c, "UP:", 3);
    _ = linux.write(c, &b, n);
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

test "PeerQuery: own row by inode, one ESTABLISHED mirror row (tcp or v4-mapped tcp6); ambiguous refused" {
    var q: PeerQuery = .{ .ino = 777 };
    @memcpy(&q.peer4, "0100007F:D431");
    @memcpy(&q.mine4, "0100007F:1F90");
    @memcpy(&q.peer6, "0000000000000000FFFF00000100007F:D431");
    @memcpy(&q.mine6, "0000000000000000FFFF00000100007F:1F90");
    const own = "   2: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 777 1 0000000000000000 20 4 30 10 -1";
    const peer = "   3: 0100007F:D431 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1001        0 12345 1 0000000000000000 20 4 30 10 -1";
    const peer_closing = "   4: 0100007F:D431 0100007F:1F90 08 00000000:00000000 00:00000000 00000000  1002        0 12346 1 0000000000000000 20 4 30 10 -1";
    const peer6 = "   0: 0000000000000000FFFF00000100007F:D431 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000  1003        0 999 1 0000000000000000 20 4 30 10 -1";
    // No own row (another namespace's table): refused.
    q.feed(peer, false);
    try testing.expectEqual(@as(?u32, null), q.verdict());
    q.feed(own, false);
    try testing.expectEqual(@as(?u32, 1001), q.verdict());
    // A non-ESTABLISHED row is not a match.
    q.feed(peer_closing, false);
    try testing.expectEqual(@as(?u32, 1001), q.verdict());
    // Another row mirroring the pair (here in tcp6): ambiguous, refused.
    q.feed(peer6, true);
    try testing.expectEqual(@as(?u32, null), q.verdict());
    // A v4-mapped IPv6 peer alone is found in tcp6.
    var q6: PeerQuery = .{ .ino = 777, .peer4 = q.peer4, .mine4 = q.mine4, .peer6 = q.peer6, .mine6 = q.mine6 };
    q6.feed(own, false);
    q6.feed(peer6, true);
    try testing.expectEqual(@as(?u32, 1003), q6.verdict());
}

test "tokenEql" {
    const t = newToken();
    try testing.expect(tokenEql(&t, &t));
    var bad = t;
    bad[3] ^= 1;
    try testing.expect(!tokenEql(&bad, &t));
    try testing.expect(!tokenEql(t[0..63], &t));
}

test "relay: a v4-mapped IPv6 client is matched in tcp6" {
    const l = try testListen();
    defer proxy.closeFd(l.fd);
    const c: fd_t = @intCast(linux.socket(linux.AF.INET6, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer proxy.closeFd(c);
    var sa6: linux.sockaddr.in6 = .{ .port = std.mem.nativeToBig(u16, l.port), .flowinfo = 0, .addr = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff, 127, 0, 0, 1 }, .scope_id = 0 };
    if (!ok(linux.connect(c, @ptrCast(&sa6), @sizeOf(linux.sockaddr.in6)))) return error.SkipZigTest; // no IPv6 here
    var pfd = [1]linux.pollfd{.{ .fd = l.fd, .events = linux.POLL.IN, .revents = 0 }};
    _ = linux.poll(&pfd, 1, 2000);
    const s: fd_t = @intCast(linux.accept4(l.fd, null, null, linux.SOCK.CLOEXEC));
    defer proxy.closeFd(s);
    try testing.expectEqual(@as(?u32, linux.getuid()), peerUid(s));
}

test "relay: unauthenticated clients use the pre-auth pool, never the quota; owner cap" {
    const up = try testListen();
    defer proxy.closeFd(up.fd);
    const l = try testListen();
    const tok = newToken();
    const g0 = global_live.load(.acquire);
    const r = try Relay.start(testing.allocator, l.fd, .{ .target = .{ .host = .{ .host = "127.0.0.1", .port = up.port } }, .auth = .{ .token = tok }, .preauth_max = 8, .preauth_per_relay = 2, .header_timeout_ms = 300, .owner_uid = 4242001, .owner_max = 1 });
    defer r.stop();
    // Two silent clients fill the pre-auth pool; the global quota is untouched.
    const c1 = try testConnect(l.port);
    defer proxy.closeFd(c1);
    const c2 = try testConnect(l.port);
    defer proxy.closeFd(c2);
    var tries: usize = 0;
    while (preauth_live.load(.acquire) < 2 and tries < 200) : (tries += 1) nap();
    try testing.expectEqual(@as(u32, 2), preauth_live.load(.acquire));
    try testing.expectEqual(g0, global_live.load(.acquire));
    var buf: [256]u8 = undefined;
    {
        // A third is refused at once.
        const c3 = try testConnect(l.port);
        defer proxy.closeFd(c3);
        try testing.expect(std.mem.indexOf(u8, readAll(c3, &buf), "unauthenticated") != null);
    }
    // The handshake timeout frees the pool.
    _ = readAll(c1, &buf);
    _ = readAll(c2, &buf);
    tries = 0;
    while (preauth_live.load(.acquire) != 0 and tries < 200) : (tries += 1) nap();
    try testing.expectEqual(@as(u32, 0), preauth_live.load(.acquire));
    // Owner cap 1: one authenticated client holds it; a second is refused
    // after authenticating.
    const hold = try std.Thread.spawn(.{}, acceptHold, .{up.fd});
    const a1 = try testConnect(l.port);
    var line: [65]u8 = undefined;
    @memcpy(line[0..64], &tok);
    line[64] = '\n';
    _ = linux.write(a1, &line, 65);
    tries = 0;
    while (ownerLive(4242001) < 1 and tries < 200) : (tries += 1) nap();
    try testing.expectEqual(@as(u32, 1), ownerLive(4242001));
    {
        const a2 = try testConnect(l.port);
        defer proxy.closeFd(a2);
        _ = linux.write(a2, &line, 65);
        try testing.expect(std.mem.indexOf(u8, readAll(a2, &buf), "limit reached") != null);
    }
    proxy.closeFd(a1);
    hold.join();
}

fn nap() void {
    var ts: linux.timespec = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
}

/// Accept one connection and hold it until the peer closes.
fn acceptHold(fd: fd_t) void {
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    if (linux.poll(&pfd, 1, 5000) != 1) return;
    const c: fd_t = @intCast(linux.accept4(fd, null, null, linux.SOCK.CLOEXEC));
    defer proxy.closeFd(c);
    var b: [64]u8 = undefined;
    while (true) {
        var p2 = [1]linux.pollfd{.{ .fd = c, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&p2, 1, 5000) != 1) return;
        const rc = linux.read(c, &b, b.len);
        if (!ok(rc) or rc == 0) return;
    }
}

test "Rate: burst then refill" {
    var r = Rate.init(3);
    try testing.expect(r.tryTake());
    try testing.expect(r.tryTake());
    try testing.expect(r.tryTake());
    try testing.expect(!r.tryTake());
    r.give();
    try testing.expect(r.tryTake());
    r.last_ns -= std.time.ns_per_s; // a second later
    try testing.expect(r.tryTake());
}

test "relay: start closes the listener exactly once on failure (the caller must not)" {
    const l = try testListen();
    test_fail_start = true;
    defer test_fail_start = false;
    try testing.expectError(error.SystemResources, Relay.start(testing.allocator, l.fd, .{ .target = .{ .host = .{ .host = "127.0.0.1", .port = 1 } } }));
    try testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(l.fd, linux.F.GETFD, 0)));
}

test "relay: per-forward handshake cap is min(8, max(1, global/4))" {
    try testing.expectEqual(@as(u32, 1), handshakeShare(0));
    try testing.expectEqual(@as(u32, 1), handshakeShare(2));
    try testing.expectEqual(@as(u32, 1), handshakeShare(4));
    try testing.expectEqual(@as(u32, 2), handshakeShare(8));
    try testing.expectEqual(@as(u32, 8), handshakeShare(64));
    try testing.expectEqual(@as(u32, 8), handshakeShare(1000));
    // The cap is enforced even when the option asks for more (or 0).
    for ([_]u32{ 2, 4, 64 }) |g| {
        const l = try testListen();
        const r = try Relay.start(testing.allocator, l.fd, .{ .target = .{ .host = .{ .host = "127.0.0.1", .port = 1 } }, .preauth_max = g, .preauth_per_relay = 100 });
        defer r.stop();
        try testing.expectEqual(handshakeShare(g), r.preCap());
        try testing.expect(r.preCap() <= @max(1, g / 4));
        r.opts.preauth_per_relay = 0;
        try testing.expectEqual(handshakeShare(g), r.preCap());
    }
}

test "relay: one forward's silent clients cannot take another forward's handshakes" {
    const up = try testListen();
    defer proxy.closeFd(up.fd);
    const la = try testListen();
    const lb = try testListen();
    const tok = newToken();
    const opts: Options = .{ .target = .{ .host = .{ .host = "127.0.0.1", .port = up.port } }, .auth = .{ .token = tok }, .preauth_max = 64, .preauth_per_relay = 2, .header_timeout_ms = 2000 };
    const ra = try Relay.start(testing.allocator, la.fd, opts);
    defer ra.stop();
    const rb = try Relay.start(testing.allocator, lb.fd, opts);
    defer rb.stop();
    const c1 = try testConnect(la.port);
    defer proxy.closeFd(c1);
    const c2 = try testConnect(la.port);
    defer proxy.closeFd(c2);
    var tries: usize = 0;
    while (ra.pre_live.load(.acquire) < 2 and tries < 200) : (tries += 1) nap();
    try testing.expectEqual(@as(u32, 2), ra.pre_live.load(.acquire));
    var buf: [256]u8 = undefined;
    {
        // A third silent client of forward A is refused at once ...
        const c3 = try testConnect(la.port);
        defer proxy.closeFd(c3);
        try testing.expect(std.mem.indexOf(u8, readAll(c3, &buf), "unauthenticated") != null);
    }
    // ... while forward B still takes a handshake (and authenticates).
    const hold = try std.Thread.spawn(.{}, acceptHold, .{up.fd});
    const b1 = try testConnect(lb.port);
    var line: [65]u8 = undefined;
    @memcpy(line[0..64], &tok);
    line[64] = '\n';
    _ = linux.write(b1, &line, 65);
    tries = 0;
    while (rb.stats.relayed.load(.acquire) < 1 and tries < 400) : (tries += 1) nap();
    try testing.expectEqual(@as(u64, 1), rb.stats.relayed.load(.acquire));
    proxy.closeFd(b1);
    hold.join();
}

test "owner slots are reclaimed at 0 (no exhaustion after many owners); a full table refuses" {
    try testing.expectEqual(@as(usize, 0), ownerSlotsUsed());
    // 1000 owners come and go: each gets a slot, none is left behind.
    var uid: u32 = 5_000_000;
    while (uid < 5_001_000) : (uid += 1) {
        try testing.expect(ownerAcquire(uid, 4));
        try testing.expectEqual(@as(u32, 1), ownerLive(uid));
        ownerRelease(uid, 4);
        try testing.expectEqual(@as(u32, 0), ownerLive(uid));
    }
    try testing.expectEqual(@as(usize, 0), ownerSlotsUsed());
    // Every slot held: a new owner is refused, never counted with another.
    uid = 6_000_000;
    while (uid < 6_000_000 + owner_tab_len) : (uid += 1) try testing.expect(ownerAcquire(uid, 4));
    try testing.expect(!ownerAcquire(7_000_000, 4));
    ownerRelease(6_000_000, 4);
    try testing.expect(ownerAcquire(7_000_000, 4));
    ownerRelease(7_000_000, 4);
    uid = 6_000_001;
    while (uid < 6_000_000 + owner_tab_len) : (uid += 1) ownerRelease(uid, 4);
    try testing.expectEqual(@as(usize, 0), ownerSlotsUsed());
    // The per-owner cap still holds.
    try testing.expect(ownerAcquire(42, 2));
    try testing.expect(ownerAcquire(42, 2));
    try testing.expect(!ownerAcquire(42, 2));
    ownerRelease(42, 2);
    ownerRelease(42, 2);
}

test "peer table scan: any failure refuses (missing table, long line, row cap, deadline, stop)" {
    var q: PeerQuery = .{ .ino = 1 };
    try testing.expect(!scanPathForTest("/proc/net/no-such-table", &q, true, .{}));
    try testing.expect(scanPathForTest("/proc/net/tcp", &q, false, .{}));
    try testing.expect(!scanPathForTest("/proc/net/tcp", &q, false, .{ .max_rows = 0 }));
    try testing.expect(!scanPathForTest("/proc/net/tcp", &q, false, .{ .deadline_ns = 1 }));
    const efd: fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
    defer proxy.closeFd(efd);
    try testing.expect(!scanPathForTest("/proc/net/tcp", &q, false, .{ .stop_fd = efd }));
    // A line longer than the buffer is not skipped: refused.
    const memfd: fd_t = @intCast(linux.memfd_create("long", 0));
    defer proxy.closeFd(memfd);
    const big = [_]u8{'x'} ** 9000;
    _ = linux.write(memfd, &big, big.len);
    var zb: [64]u8 = undefined;
    const pz = try std.fmt.bufPrintZ(&zb, "/proc/self/fd/{d}", .{memfd});
    try testing.expect(!scanPathForTest(pz, &q, false, .{}));
}
