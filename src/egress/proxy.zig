//! Per-instance egress proxy. The listener lives INSIDE the instance's net
//! namespace (127.0.0.1:`port`, created by a short-lived forked helper that
//! setns()es there and passes the socket back over SCM_RIGHTS); connections
//! out are made by the daemon from the host namespace, after the policy.
//!
//! Threads: one acceptor per instance plus one per live connection, capped
//! at `max_conns` (more get 503). Every thread polls an eventfd, so `stop`
//! wakes all of them, joins them and closes every fd it opened. Memory per
//! instance: (1 + max_conns) small-stack threads, buffers on their stacks.
const std = @import("std");
const linux = std.os.linux;
const policy_mod = @import("policy.zig");
const http = @import("http.zig");
const dns = @import("dns.zig");
const ifaddr = @import("ifaddr.zig");
const IpAddress = std.Io.net.IpAddress;
const fd_t = linux.fd_t;
const sys = @import("../isolation/sys.zig");

/// Port the proxy listens on inside every instance (each has its own netns).
pub const default_port: u16 = 3128;

pub const Options = struct {
    port: u16 = default_port,
    max_conns: u16 = 64,
    /// Per direction, bits per second; 0 = unlimited.
    rate_bps: u64 = 0,
    header_timeout_ms: i32 = 10_000,
    connect_timeout_ms: i32 = 10_000,
    /// A tunnel with no traffic either way for this long is closed.
    idle_timeout_ms: i32 = 15 * 60_000,
    /// Normalized egress_allow (policy.normalize); copied by start.
    allow: []const []const u8 = &.{},
    /// Daemon-wide cap on proxied connections (all instances together).
    global_max: u32 = 512,
    /// Name resolution gives up after this long in total.
    dns_timeout_ms: u32 = 5000,
    /// Resolver files (tests point them elsewhere).
    dns_files: dns.Files = .{},
    /// dx-net: destination ports CONNECT may reach; null = any (the v0.2
    /// legacy policy), empty = none. Copied by start.
    ports: ?[]const u16 = null,
    /// `pelican peck allow`: reach only hosts named exactly in `allow` (an
    /// empty list reaches nothing, wildcards never match) and only their
    /// public addresses that are not the host's, on every request.
    public_only: bool = false,
};

/// How a request's host is let through: `.none` = refused. `public_only`
/// turns an exact entry into `.wildcard`, so the address checks still apply.
pub fn hostMatch(allow: []const []const u8, public_only: bool, host: []const u8) policy_mod.Match {
    const pol: policy_mod.Policy = .{ .allow = allow };
    const m = pol.match(host);
    if (!public_only) return m;
    return if (m == .exact) .wildcard else .none;
}

/// A copy of an allow list, ready for `Proxy.swapAllow`.
pub const AllowList = struct {
    arena: std.heap.ArenaAllocator,
    items: []const []const u8,

    pub fn init(gpa: std.mem.Allocator, allow: []const []const u8) error{OutOfMemory}!AllowList {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const aa = arena.allocator();
        const items = try aa.alloc([]const u8, allow.len);
        for (allow, items) |s, *d| d.* = try aa.dupe(u8, s);
        return .{ .arena = arena, .items = items };
    }
};

/// Live proxied connections across every proxy in this process.
pub var global_live: std.atomic.Value(u32) = .init(0);

pub const Error = error{ OutOfMemory, SystemResources, ListenFailed, NamespaceFailed, NamespaceMismatch };

/// A namespace's identity (nsfs device + inode), stable for its lifetime.
pub const NsId = struct {
    dev: u64,
    ino: u64,
    pub fn eql(a: NsId, b: NsId) bool {
        return a.dev == b.dev and a.ino == b.ino;
    }
    /// Of an open namespace fd.
    pub fn ofFd(fd: fd_t) ?NsId {
        return stat(fd, "", linux.AT.EMPTY_PATH);
    }
    /// Of a /proc/<pid>/ns/<x> (or /proc/self/ns/<x>) link.
    pub fn ofPath(path: [*:0]const u8) ?NsId {
        return stat(linux.AT.FDCWD, path, 0);
    }
    fn stat(dfd: fd_t, path: [*:0]const u8, flags: u32) ?NsId {
        var st: linux.Statx = undefined;
        if (!ok(linux.statx(dfd, path, flags, .{ .INO = true }, &st)) or !st.mask.INO) return null;
        return .{ .dev = (@as(u64, st.dev_major) << 32) | st.dev_minor, .ino = st.ino };
    }
};

/// Thread stack: the request buffer (8 KiB), two relay buffers, DNS.
const stack_size = 256 * 1024;
const relay_buf = 16 * 1024;

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

pub fn closeFd(fd: fd_t) void {
    if (fd >= 0) _ = linux.close(fd);
}

pub fn monoNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Token bucket counted in bits (the configured unit, so no rounding ever
/// lifts a rate above its cap), one-second burst but at least one byte so
/// a rate under 8 bit/s still moves a byte every 8/rate seconds. Shared by
/// the connection threads of one instance (one bucket per direction).
pub const Bucket = struct {
    lock: std.atomic.Mutex = .unlocked,
    /// Bits per second; 0 = unlimited.
    rate: u64 = 0,
    /// Bits.
    tokens: u64 = 0,
    last_ns: u64 = 0,

    fn capacity(b: *const Bucket) u64 {
        return @max(b.rate, 8);
    }

    fn acquireLock(b: *Bucket) void {
        while (!b.lock.tryLock()) {
            std.atomic.spinLoopHint();
            _ = linux.syscall0(.sched_yield);
        }
    }

    /// Up to `want` bytes now; 0 = wait (`wait_ms`).
    pub fn take(b: *Bucket, want: usize) struct { n: usize, wait_ms: i32 } {
        if (b.rate == 0) return .{ .n = want, .wait_ms = 0 };
        b.acquireLock();
        defer b.lock.unlock();
        const now = monoNs();
        if (b.last_ns == 0) {
            b.last_ns = now;
            b.tokens = b.capacity();
        }
        // Elapsed time clamped (1000 s fills any bucket: 8 bits at 1 bit/s
        // take 8 s) and multiplied in u128, so a long idle at a high rate
        // never overflows; the result is clamped to the capacity.
        const elapsed: u128 = @min(now -| b.last_ns, 1000 * std.time.ns_per_s);
        const add: u64 = @intCast(@min(elapsed * b.rate / std.time.ns_per_s, b.capacity()));
        if (add > 0) {
            b.tokens = @min(b.capacity(), b.tokens +| add);
            b.last_ns = now;
        }
        if (b.tokens < 8) {
            // Time until one chunk's worth (at least 1 ms, at most 1 s).
            const chunk_bits = @max(@min(@as(u64, want) * 8, b.rate / 50), 8) - b.tokens;
            const ms = chunk_bits * 1000 / b.rate;
            return .{ .n = 0, .wait_ms = @intCast(@max(1, @min(ms, 1000))) };
        }
        const n: usize = @intCast(@min(want, b.tokens / 8));
        b.tokens -= @as(u64, n) * 8;
        return .{ .n = n, .wait_ms = 0 };
    }

    pub fn refund(b: *Bucket, n: usize) void {
        if (b.rate == 0 or n == 0) return;
        b.acquireLock();
        defer b.lock.unlock();
        b.tokens = @min(b.capacity(), b.tokens + @as(u64, n) * 8);
    }
};

/// `thread` is touched only by the acceptor; `busy`/`done` are what other
/// threads may read.
pub const Slot = struct {
    thread: ?std.Thread = null,
    busy: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
};

pub const Stats = struct {
    accepted: std.atomic.Value(u64) = .init(0),
    tunnels: std.atomic.Value(u64) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
    busy: std.atomic.Value(u64) = .init(0),
    backoff: std.atomic.Value(u64) = .init(0),
};

const backoff_ms = 100;

/// Sleep up to `ms`; true when the stop fd fired.
pub fn waitStop(stop_fd: fd_t, ms: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = stop_fd, .events = linux.POLL.IN, .revents = 0 }};
    return linux.poll(&pfd, 1, ms) == 1;
}

pub const Proxy = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    allow_arena: std.heap.ArenaAllocator,
    /// Guards `opts.allow` against `swapAllow` while connections read it.
    allow_lock: std.atomic.Mutex = .unlocked,
    /// The list `swapAllow` installed (else `opts.allow` is in `allow_arena`).
    swapped: ?std.heap.ArenaAllocator = null,
    listen_fd: fd_t,
    stop_fd: fd_t,
    acceptor: ?std.Thread = null,
    slots: []Slot,
    up: Bucket = .{},
    down: Bucket = .{},
    stats: Stats = .{},

    /// Listen on 127.0.0.1:`opts.port` inside the namespace of `netns_fd`
    /// (`userns_fd` >= 0: enter that user namespace first, which a
    /// non-root daemon needs for the setns), then serve until `stop`.
    /// The fds stay the caller's.
    pub fn start(gpa: std.mem.Allocator, netns_fd: fd_t, userns_fd: fd_t, opts: Options) Error!*Proxy {
        const lfd = try listenInNetns(netns_fd, userns_fd, opts.port, null);
        return startOn(gpa, lfd, opts);
    }

    /// Serve on an already listening socket (taken over, even on error).
    pub fn startOn(gpa: std.mem.Allocator, lfd: fd_t, opts_in: Options) Error!*Proxy {
        errdefer closeFd(lfd);
        const efd_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (!ok(efd_rc)) return error.SystemResources;
        const efd: fd_t = @intCast(efd_rc);
        errdefer closeFd(efd);
        const p = try gpa.create(Proxy);
        errdefer gpa.destroy(p);
        p.* = .{ .gpa = gpa, .opts = opts_in, .allow_arena = .init(gpa), .listen_fd = lfd, .stop_fd = efd, .slots = &.{} };
        errdefer p.allow_arena.deinit();
        const aa = p.allow_arena.allocator();
        const allow = try aa.alloc([]const u8, opts_in.allow.len);
        for (opts_in.allow, allow) |s, *d| d.* = try aa.dupe(u8, s);
        p.opts.allow = allow;
        p.opts.ports = if (opts_in.ports) |ps| try aa.dupe(u16, ps) else null;
        p.slots = try gpa.alloc(Slot, @max(1, opts_in.max_conns));
        errdefer gpa.free(p.slots);
        for (p.slots) |*s| s.* = .{};
        p.up.rate = opts_in.rate_bps;
        p.down.rate = opts_in.rate_bps;
        p.acceptor = std.Thread.spawn(.{ .stack_size = 64 * 1024 }, acceptLoop, .{p}) catch return error.SystemResources;
        return p;
    }

    /// Wake every thread, join them, close every fd, free. Bounded by the
    /// threads' poll loops (no blocking call ignores the stop fd).
    pub fn stop(p: *Proxy) void {
        const one: u64 = 1;
        _ = linux.write(p.stop_fd, std.mem.asBytes(&one), 8);
        if (p.acceptor) |t| t.join();
        closeFd(p.listen_fd);
        closeFd(p.stop_fd);
        p.gpa.free(p.slots);
        p.allow_arena.deinit();
        if (p.swapped) |*a| a.deinit();
        p.gpa.destroy(p);
    }

    fn lockAllow(p: *Proxy) void {
        while (!p.allow_lock.tryLock()) {
            std.atomic.spinLoopHint();
            _ = linux.syscall0(.sched_yield);
        }
    }

    /// Replace the allow list of a running proxy (takes `next` over). Open
    /// tunnels and the listener stay; later requests see the new list.
    pub fn swapAllow(p: *Proxy, next: AllowList) void {
        p.lockAllow();
        var old = p.swapped;
        p.swapped = next.arena;
        p.opts.allow = next.items;
        p.allow_lock.unlock();
        if (old) |*a| a.deinit();
    }

    fn matchHost(p: *Proxy, host: []const u8) policy_mod.Match {
        p.lockAllow();
        defer p.allow_lock.unlock();
        return hostMatch(p.opts.allow, p.opts.public_only, host);
    }

    pub fn live(p: *Proxy) usize {
        var n: usize = 0;
        for (p.slots) |*s| if (s.busy.load(.acquire) and !s.done.load(.acquire)) {
            n += 1;
        };
        return n;
    }

    fn reap(p: *Proxy) void {
        for (p.slots) |*s| if (s.thread) |t| if (s.done.load(.acquire)) {
            t.join();
            s.thread = null;
            s.busy.store(false, .release);
        };
    }

    fn acceptLoop(p: *Proxy) void {
        defer {
            for (p.slots) |*s| if (s.thread) |t| {
                t.join();
                s.thread = null;
                s.busy.store(false, .release);
            };
        }
        while (true) {
            var pfd = [2]linux.pollfd{
                .{ .fd = p.listen_fd, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = p.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfd, 2, 1000);
            if (linux.errno(rc) == .INTR) continue;
            if (!ok(rc)) return;
            p.reap();
            if (pfd[1].revents != 0) return;
            if (pfd[0].revents & (linux.POLL.ERR | linux.POLL.NVAL) != 0) return;
            if (pfd[0].revents & linux.POLL.IN == 0) continue;
            const arc = linux.accept4(p.listen_fd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            if (!ok(arc)) {
                switch (linux.errno(arc)) {
                    // Out of fds (or memory): the connection stays queued and
                    // poll would fire again at once; back off instead of spinning.
                    .MFILE, .NFILE, .NOBUFS, .NOMEM => {
                        _ = p.stats.backoff.fetchAdd(1, .monotonic);
                        if (waitStop(p.stop_fd, backoff_ms)) return;
                    },
                    else => {}, // EAGAIN, ECONNABORTED: next poll
                }
                continue;
            }
            const cfd: fd_t = @intCast(arc);
            _ = p.stats.accepted.fetchAdd(1, .monotonic);
            if (global_live.fetchAdd(1, .acq_rel) >= p.opts.global_max) {
                _ = global_live.fetchSub(1, .acq_rel);
                _ = p.stats.busy.fetchAdd(1, .monotonic);
                respond(cfd, .unavailable, "too many proxied connections on this host (security.egress_max_connections)");
                closeFd(cfd);
                continue;
            }
            const slot = for (p.slots) |*s| {
                if (s.thread == null) break s;
            } else null;
            if (slot) |s| {
                s.done.store(false, .release);
                s.busy.store(true, .release);
                s.thread = std.Thread.spawn(.{ .stack_size = stack_size }, serve, .{ p, s, cfd }) catch null;
                if (s.thread != null) continue;
                s.busy.store(false, .release);
            }
            _ = global_live.fetchSub(1, .acq_rel);
            _ = p.stats.busy.fetchAdd(1, .monotonic);
            respond(cfd, .unavailable, "too many concurrent connections for this instance");
            closeFd(cfd);
        }
    }

    fn refuse(p: *Proxy, cfd: fd_t, s: http.Status, why: []const u8) void {
        _ = p.stats.refused.fetchAdd(1, .monotonic);
        respond(cfd, s, why);
    }

    fn serve(p: *Proxy, slot: *Slot, cfd: fd_t) void {
        defer slot.done.store(true, .release);
        defer _ = global_live.fetchSub(1, .acq_rel);
        defer closeFd(cfd);
        var buf: [http.max_head]u8 = undefined;
        var n: usize = 0;
        const deadline = monoNs() + @as(u64, @intCast(p.opts.header_timeout_ms)) * std.time.ns_per_ms;
        const req = while (true) {
            switch (http.parse(buf[0..n])) {
                .ok => |r| break r,
                .bad => |b| return p.refuse(cfd, b.status, b.why),
                .incomplete => {},
            }
            if (n == buf.len) return p.refuse(cfd, .too_large, "request head over 8 KiB");
            const now = monoNs();
            if (now >= deadline) return p.refuse(cfd, .request_timeout, "request head not complete in time");
            switch (waitIo(cfd, linux.POLL.IN, p.stop_fd, msUntil(now, deadline))) {
                .ready => {},
                .stop => return,
                .timeout => return p.refuse(cfd, .request_timeout, "request head not complete in time"),
                .err => return,
            }
            const rc = linux.read(cfd, buf[n..].ptr, buf.len - n);
            if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) continue;
            if (!ok(rc) or rc == 0) return;
            n += rc;
        };
        var hostbuf: [http.max_head]u8 = undefined;
        const host = hostbuf[0..req.host.len];
        @memcpy(host, req.host);
        const m = p.matchHost(host);
        if (m == .none) return p.refuse(cfd, .forbidden, if (p.opts.public_only)
            "this peck may not reach that host (on your computer, in the repo, run: pelican allow <domain>)"
        else
            "host is not in security.egress_allow");
        if (!policy_mod.portAllowed(p.opts.ports, req.port)) return p.refuse(cfd, .forbidden, "destination port is not in the network's ports (allowed_ports)");

        var addrs: [16]IpAddress = undefined;
        const got = dns.resolve(host, req.port, p.stop_fd, p.opts.dns_timeout_ms, p.opts.dns_files, &addrs) catch |e| switch (e) {
            error.Stopped => return,
            error.Timeout => return p.refuse(cfd, .gateway_timeout, "name resolution timed out"),
            else => return p.refuse(cfd, .bad_gateway, "cannot resolve host"),
        };
        var permitted: usize = 0;
        var ufd: fd_t = -1;
        var timed_out = false;
        for (addrs[0..got]) |a| {
            if (!policy_mod.Policy.addressOk(m, a, ifaddr.global.isLocal(a))) continue;
            permitted += 1;
            switch (connectTo(a, p.stop_fd, p.opts.connect_timeout_ms)) {
                .fd => |f| {
                    ufd = f;
                    break;
                },
                .stop => return,
                .timeout => timed_out = true,
                .failed => {},
            }
        }
        if (permitted == 0) return p.refuse(cfd, .forbidden, if (p.opts.public_only)
            "destination is loopback, link-local, private or a host address; pecks reach public addresses only"
        else
            "destination is loopback, link-local, private or a host address (add the exact host to security.egress_allow to permit it)");
        if (ufd < 0) return p.refuse(cfd, if (timed_out) .gateway_timeout else .bad_gateway, "cannot connect to the destination");
        defer closeFd(ufd);
        _ = p.stats.tunnels.fetchAdd(1, .monotonic);
        var w: std.Io.Writer = .fixed(&hostbuf);
        http.writeStatus(&w, .ok, "") catch return;
        if (!writeAllPoll(cfd, w.buffered(), p.stop_fd, p.opts.idle_timeout_ms)) return;
        // Tunnel bytes the client sent along with the head count against
        // the rate cap like any other.
        var extra = buf[req.head_len..n];
        while (extra.len > 0) {
            const t = p.up.take(extra.len);
            if (t.n == 0) {
                if (waitStop(p.stop_fd, t.wait_ms)) return;
                continue;
            }
            if (!writeAllPoll(ufd, extra[0..t.n], p.stop_fd, p.opts.idle_timeout_ms)) return;
            extra = extra[t.n..];
        }
        p.relay(cfd, ufd);
    }

    /// Copy both ways until both sides closed, an error, idle timeout or
    /// stop. Half-close is passed on (shutdown SHUT_WR).
    fn relay(p: *Proxy, cfd: fd_t, ufd: fd_t) void {
        var b_up: [relay_buf]u8 = undefined;
        var b_down: [relay_buf]u8 = undefined;
        var open_up = true; // client -> upstream
        var open_down = true; // upstream -> client
        while (open_up or open_down) {
            var pfd = [3]linux.pollfd{
                .{ .fd = if (open_up) cfd else -1, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = if (open_down) ufd else -1, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = p.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfd, 3, p.opts.idle_timeout_ms);
            if (linux.errno(rc) == .INTR) continue;
            if (!ok(rc) or rc == 0) return; // error or idle
            if (pfd[2].revents != 0) return;
            if (pfd[0].revents != 0) {
                switch (p.pump(cfd, ufd, &b_up, &p.up)) {
                    .more => {},
                    .eof => {
                        open_up = false;
                        _ = linux.shutdown(ufd, linux.SHUT.WR);
                    },
                    .fail => return,
                }
            }
            if (pfd[1].revents != 0) {
                switch (p.pump(ufd, cfd, &b_down, &p.down)) {
                    .more => {},
                    .eof => {
                        open_down = false;
                        _ = linux.shutdown(cfd, linux.SHUT.WR);
                    },
                    .fail => return,
                }
            }
        }
    }

    fn pump(p: *Proxy, from: fd_t, to: fd_t, buf: []u8, bucket: *Bucket) enum { more, eof, fail } {
        const t = bucket.take(buf.len);
        if (t.n == 0) {
            // Over the rate: wait (still waking for stop).
            var pfd = [1]linux.pollfd{.{ .fd = p.stop_fd, .events = linux.POLL.IN, .revents = 0 }};
            _ = linux.poll(&pfd, 1, t.wait_ms);
            return if (pfd[0].revents != 0) .fail else .more;
        }
        const rc = linux.read(from, buf.ptr, t.n);
        if (linux.errno(rc) == .AGAIN or linux.errno(rc) == .INTR) {
            bucket.refund(t.n);
            return .more;
        }
        if (!ok(rc)) return .fail;
        bucket.refund(t.n - rc);
        if (rc == 0) return .eof;
        return if (writeAllPoll(to, buf[0..rc], p.stop_fd, p.opts.idle_timeout_ms)) .more else .fail;
    }
};

pub fn msUntil(now: u64, deadline: u64) i32 {
    if (now >= deadline) return 0;
    return @intCast(@min((deadline - now) / std.time.ns_per_ms + 1, std.math.maxInt(i32)));
}

pub const Wait = enum { ready, stop, timeout, err };

pub fn waitIo(fd: fd_t, events: i16, stop_fd: fd_t, timeout_ms: i32) Wait {
    while (true) {
        var pfd = [2]linux.pollfd{
            .{ .fd = fd, .events = events, .revents = 0 },
            .{ .fd = stop_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        const rc = linux.poll(&pfd, 2, timeout_ms);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) return .err;
        if (rc == 0) return .timeout;
        if (pfd[1].revents != 0) return .stop;
        if (pfd[0].revents & (linux.POLL.NVAL) != 0) return .err;
        return .ready;
    }
}

/// Write all of `data` to a non-blocking socket; false on error, stop or
/// no progress within `timeout_ms`.
pub fn writeAllPoll(fd: fd_t, data: []const u8, stop_fd: fd_t, timeout_ms: i32) bool {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.sendto(fd, data[off..].ptr, data.len - off, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => {},
            .AGAIN => if (waitIo(fd, linux.POLL.OUT, stop_fd, timeout_ms) != .ready) return false,
            else => return false,
        }
    }
    return true;
}

/// Best effort: a status line and short body, then the caller closes.
fn respond(fd: fd_t, s: http.Status, why: []const u8) void {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    http.writeStatus(&w, s, why) catch return;
    _ = linux.sendto(fd, w.buffered().ptr, w.buffered().len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
}

pub const SockAddr = union(enum) {
    in: linux.sockaddr.in,
    in6: linux.sockaddr.in6,

    pub fn of(a: IpAddress, port_override: ?u16) SockAddr {
        return switch (a) {
            .ip4 => |x| .{ .in = .{ .port = std.mem.nativeToBig(u16, port_override orelse x.port), .addr = @bitCast(x.bytes) } },
            .ip6 => |x| .{ .in6 = .{ .port = std.mem.nativeToBig(u16, port_override orelse x.port), .flowinfo = 0, .addr = x.bytes, .scope_id = 0 } },
        };
    }
    pub fn family(s: *const SockAddr) u32 {
        return switch (s.*) {
            .in => linux.AF.INET,
            .in6 => linux.AF.INET6,
        };
    }
    pub fn ptr(s: *const SockAddr) *const linux.sockaddr {
        return switch (s.*) {
            .in => |*x| @ptrCast(x),
            .in6 => |*x| @ptrCast(x),
        };
    }
    pub fn len(s: *const SockAddr) linux.socklen_t {
        return switch (s.*) {
            .in => @sizeOf(linux.sockaddr.in),
            .in6 => @sizeOf(linux.sockaddr.in6),
        };
    }
};

pub fn connectTo(a: IpAddress, stop_fd: fd_t, timeout_ms: i32) union(enum) { fd: fd_t, stop, timeout, failed } {
    const sa = SockAddr.of(a, null);
    const rc = linux.socket(sa.family(), linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (!ok(rc)) return .failed;
    const fd: fd_t = @intCast(rc);
    const c = linux.connect(fd, sa.ptr(), sa.len());
    switch (linux.errno(c)) {
        .SUCCESS => return .{ .fd = fd },
        .INPROGRESS => {},
        else => {
            closeFd(fd);
            return .failed;
        },
    }
    switch (waitIo(fd, linux.POLL.OUT, stop_fd, timeout_ms)) {
        .ready => {},
        .stop => {
            closeFd(fd);
            return .stop;
        },
        .timeout => {
            closeFd(fd);
            return .timeout;
        },
        .err => {
            closeFd(fd);
            return .failed;
        },
    }
    var err: i32 = 0;
    var el: linux.socklen_t = @sizeOf(i32);
    if (!ok(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&err), &el)) or err != 0) {
        closeFd(fd);
        return .failed;
    }
    return .{ .fd = fd };
}

/// A listening TCP socket on 127.0.0.1:`port` in the net namespace of
/// `netns_fd`. A forked helper (single-threaded, raw syscalls only) joins
/// the namespace(s) and sends the socket back over SCM_RIGHTS; the
/// daemon's own threads never change namespace. `expect`: the identity the
/// caller validated for `netns_fd`; the helper re-checks the fd it joins
/// (before and after setns) and refuses on any mismatch.
pub fn listenInNetns(netns_fd: fd_t, userns_fd: fd_t, port: u16, expect: ?NsId) Error!fd_t {
    return socketInNetns(netns_fd, userns_fd, .{ 127, 0, 0, 1 }, port, expect, true);
}

/// dx-net: a TCP socket made in the net namespace of `netns_fd` (the
/// socket keeps that namespace for its lifetime), bound to `addr`:`port`
/// and listening when `do_listen`; else unbound, for the caller to
/// connect (a relay into another instance's loopback).
pub fn socketInNetns(netns_fd: fd_t, userns_fd: fd_t, addr: [4]u8, port: u16, expect: ?NsId, do_listen: bool) Error!fd_t {
    return namespaceSocket(netns_fd, userns_fd, linux.AF.INET, addr, port, expect, do_listen);
}

/// An unbound TCP socket of address family `af` (`AF.INET` or `AF.INET6`)
/// made in the namespace of `netns_fd`, for the caller to connect to that
/// namespace's loopback. The expected identity is required.
pub fn dialSocketInNetns(netns_fd: fd_t, userns_fd: fd_t, af: u32, expect: NsId) Error!fd_t {
    return namespaceSocket(netns_fd, userns_fd, af, .{ 0, 0, 0, 0 }, 0, expect, false);
}

/// `addr` and `port` are used only when `do_listen`, which is IPv4 only.
fn namespaceSocket(netns_fd: fd_t, userns_fd: fd_t, af: u32, addr: [4]u8, port: u16, expect: ?NsId, do_listen: bool) Error!fd_t {
    var sp: [2]i32 = undefined;
    if (!ok(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &sp))) return error.SystemResources;
    defer closeFd(sp[0]);
    const pid_rc = linux.fork();
    if (!ok(pid_rc)) {
        closeFd(sp[1]);
        return error.SystemResources;
    }
    if (pid_rc == 0) {
        // Child: report an errno byte or the fd, then exit.
        var code: u8 = 0;
        const fd = childListen(userns_fd, netns_fd, af, addr, port, expect, do_listen, &code);
        sendFd(sp[1], fd, code);
        linux.exit_group(0);
    }
    closeFd(sp[1]);
    const pid: linux.pid_t = @intCast(pid_rc);
    var code: u8 = 0;
    const fd = recvFd(sp[0], &code);
    var st: u32 = 0;
    while (linux.errno(linux.waitpid(pid, &st, 0)) == .INTR) {}
    if (fd) |f| return f;
    return switch (code) {
        1 => error.NamespaceFailed,
        5 => error.NamespaceMismatch,
        else => error.ListenFailed,
    };
}

fn childListen(userns_fd: fd_t, netns_fd: fd_t, af: u32, addr: [4]u8, port: u16, expect: ?NsId, do_listen: bool, code: *u8) fd_t {
    if (expect) |want| {
        const got = NsId.ofFd(netns_fd) orelse NsId{ .dev = 0, .ino = 0 };
        if (!got.eql(want)) {
            code.* = 5;
            return -1;
        }
    }
    if (userns_fd >= 0 and !ok(linux.setns(userns_fd, linux.CLONE.NEWUSER))) {
        code.* = 1;
        return -1;
    }
    if (!ok(linux.setns(netns_fd, linux.CLONE.NEWNET))) {
        code.* = 1;
        return -1;
    }
    if (expect) |want| {
        const now = NsId.ofPath("/proc/self/ns/net") orelse NsId{ .dev = 0, .ino = 0 };
        if (!now.eql(want)) {
            code.* = 5;
            return -1;
        }
    }
    // A fresh namespace's loopback is down (no 127.0.0.1 to bind) until
    // someone brings it up; the instance does the same, idempotently.
    if (sys.loopbackUp() != .SUCCESS) {
        code.* = 4;
        return -1;
    }
    const rc = linux.socket(af, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (!ok(rc)) {
        code.* = 2;
        return -1;
    }
    const fd: fd_t = @intCast(rc);
    if (!do_listen) return fd;
    const one: i32 = 1;
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&one), 4);
    const sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast(addr) };
    if (!ok(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) or !ok(linux.listen(fd, 64))) {
        code.* = 3;
        return -1;
    }
    return fd;
}

const cmsg_space = 24; // CMSG_SPACE(sizeof(int)) on 64-bit
const Cmsg = extern struct { len: usize, level: i32, type: i32, fd: i32, pad: i32 = 0 };

fn sendFd(sock: fd_t, fd: fd_t, code: u8) void {
    var byte = [1]u8{code};
    var iov = [1]std.posix.iovec_const{.{ .base = &byte, .len = 1 }};
    var cm: Cmsg = .{ .len = 20, .level = linux.SOL.SOCKET, .type = linux.SCM.RIGHTS, .fd = fd };
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = if (fd >= 0) &cm else null, .controllen = if (fd >= 0) cmsg_space else 0, .flags = 0 };
    _ = linux.sendmsg(sock, &msg, linux.MSG.NOSIGNAL);
}

fn recvFd(sock: fd_t, code: *u8) ?fd_t {
    var byte = [1]u8{0xff};
    var iov = [1]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var cm: Cmsg = .{ .len = 0, .level = 0, .type = 0, .fd = -1 };
    var msg: linux.msghdr = .{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cm, .controllen = cmsg_space, .flags = 0 };
    const rc = linux.recvmsg(sock, &msg, linux.MSG.CMSG_CLOEXEC);
    code.* = byte[0];
    if (!ok(rc) or rc == 0) return null;
    if (msg.controllen >= 20 and cm.level == linux.SOL.SOCKET and cm.type == linux.SCM.RIGHTS and cm.fd >= 0) return cm.fd;
    return null;
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

fn openFds() usize {
    var n: usize = 0;
    var buf: [64]u8 = undefined;
    for (0..4096) |i| {
        const p = std.fmt.bufPrintZ(&buf, "/proc/self/fd/{d}", .{i}) catch unreachable;
        var st: [256]u8 = undefined;
        if (ok(linux.readlink(p, &st, st.len))) n += 1;
    }
    return n;
}

/// Plain listener on 127.0.0.1:0 (the test's own netns); returns fd, port.
fn testListen(nonblock: bool) !struct { fd: fd_t, port: u16 } {
    const nb: u32 = if (nonblock) linux.SOCK.NONBLOCK else 0;
    const flags: u32 = linux.SOCK.STREAM | linux.SOCK.CLOEXEC | nb;
    const fd: fd_t = @intCast(linux.socket(linux.AF.INET, flags, 0));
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

fn readSome(fd: fd_t, buf: []u8) []u8 {
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (!ok(rc) or rc == 0) break;
        n += rc;
        if (std.mem.indexOf(u8, buf[0..n], "\r\n\r\n") != null) break;
    }
    return buf[0..n];
}

fn fdLink(fd: fd_t, out: []u8) ![]const u8 {
    var p: [64]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&p, "/proc/self/fd/{d}", .{fd});
    const rc = linux.readlink(path, out.ptr, out.len);
    if (!ok(rc)) return error.Readlink;
    return out[0..rc];
}

test "proxy: loopback destination refused (403), slowloris bounded (408), cap gives 503, stop leaks no fd" {
    const before = openFds();
    const l = try testListen(true);
    const p = try Proxy.startOn(testing.allocator, l.fd, .{ .max_conns = 2, .header_timeout_ms = 300 });
    var buf: [1024]u8 = undefined;
    {
        const c = try testConnect(l.port);
        defer closeFd(c);
        _ = linux.write(c, "CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n", 34);
        const r = readSome(c, &buf);
        try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 403 "));
    }
    {
        const c = try testConnect(l.port);
        defer closeFd(c);
        _ = linux.write(c, "CONNECT localhost:22 HTTP/1.1\r\n\r\n", 34);
        try testing.expect(std.mem.startsWith(u8, readSome(c, &buf), "HTTP/1.1 403 "));
    }
    {
        // Slowloris: a partial head, then silence → 408 within the bound.
        const c = try testConnect(l.port);
        defer closeFd(c);
        _ = linux.write(c, "CONNECT a", 9);
        const t0 = monoNs();
        try testing.expect(std.mem.startsWith(u8, readSome(c, &buf), "HTTP/1.1 408 "));
        try testing.expect(monoNs() - t0 < 3 * std.time.ns_per_s);
    }
    {
        // Two idle clients hold both slots; the third is told 503. Earlier
        // connections must have released their slots first (under load a
        // closing one could still count toward live()).
        var idle: usize = 0;
        while (p.live() > 0 and idle < 400) : (idle += 1) _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
        const c1 = try testConnect(l.port);
        defer closeFd(c1);
        const c2 = try testConnect(l.port);
        defer closeFd(c2);
        var tries: usize = 0;
        while (p.live() < 2 and tries < 200) : (tries += 1) _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
        const c3 = try testConnect(l.port);
        defer closeFd(c3);
        try testing.expect(std.mem.startsWith(u8, readSome(c3, &buf), "HTTP/1.1 503 "));
    }
    // Stop with a connection still mid-head: it is woken and joined.
    const c = try testConnect(l.port);
    _ = linux.write(c, "CONN", 4);
    p.stop();
    closeFd(c);
    try testing.expectEqual(before, openFds());
}

test "proxy: an exact egress_allow entry tunnels to a private address; data flows both ways; rate cap holds" {
    const before = openFds();
    const up = try testListen(false);
    defer closeFd(up.fd);
    const l = try testListen(true);
    // 64 KiB/s per direction (bits/s in config).
    const p = try Proxy.startOn(testing.allocator, l.fd, .{ .allow = &.{"127.0.0.1"}, .rate_bps = 64 * 1024 * 8 });
    const c = try testConnect(l.port);
    var req: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&req, "CONNECT 127.0.0.1:{d} HTTP/1.1\r\n\r\nhello", .{up.port});
    _ = linux.write(c, line.ptr, line.len);
    var buf: [1024]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, readSome(c, &buf), "HTTP/1.1 200 "));
    const s: fd_t = @intCast(linux.accept4(up.fd, null, null, linux.SOCK.CLOEXEC));
    defer closeFd(s);
    var got: [5]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), linux.read(s, &got, 5));
    try testing.expectEqualStrings("hello", &got);
    // 192 KiB down at 64 KiB/s (1 s burst) takes >= ~2 s.
    const big = try testing.allocator.alloc(u8, 192 * 1024);
    defer testing.allocator.free(big);
    @memset(big, 'x');
    const t0 = monoNs();
    const W = struct {
        fn run(fd: fd_t, data: []const u8) void {
            var off: usize = 0;
            while (off < data.len) {
                const rc = linux.write(fd, data[off..].ptr, data.len - off);
                if (!ok(rc)) return;
                off += rc;
            }
        }
    };
    const th = try std.Thread.spawn(.{}, W.run, .{ s, big });
    var total: usize = 0;
    var rb: [16384]u8 = undefined;
    while (total < big.len) {
        const rc = linux.read(c, &rb, rb.len);
        if (!ok(rc) or rc == 0) break;
        total += rc;
    }
    th.join();
    try testing.expectEqual(big.len, total);
    const secs = @as(f64, @floatFromInt(monoNs() - t0)) / std.time.ns_per_s;
    try testing.expect(secs > 1.5 and secs < 10);
    closeFd(c);
    p.stop();
    try testing.expectEqual(before + 2, openFds()); // up.fd and s still open (deferred)
}

test "pecks live: public_only takes exact names and public addresses only" {
    // Without the option an empty list is any host; with it, no host.
    try testing.expectEqual(policy_mod.Match.wildcard, hostMatch(&.{}, false, "example.com"));
    try testing.expectEqual(policy_mod.Match.none, hostMatch(&.{}, true, "example.com"));
    try testing.expectEqual(policy_mod.Match.none, hostMatch(&.{ "*", "*.example.com" }, true, "a.example.com"));
    // An exact entry never skips the address checks.
    const m = hostMatch(&.{"example.com"}, true, "EXAMPLE.com.");
    try testing.expectEqual(policy_mod.Match.wildcard, m);
    for ([_][]const u8{ "127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fd00::1" }) |ip|
        try testing.expect(!policy_mod.Policy.addressOk(m, try IpAddress.parse(ip, 0), false));
    try testing.expect(!policy_mod.Policy.addressOk(m, try IpAddress.parse("1.1.1.1", 0), true));
    try testing.expect(policy_mod.Policy.addressOk(m, try IpAddress.parse("1.1.1.1", 0), false));
}

test "pecks live: a public_only proxy refuses local addresses, also after swapAllow" {
    const l = try testListen(true);
    const p = try Proxy.startOn(testing.allocator, l.fd, .{ .public_only = true });
    defer p.stop();
    const req = "CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n";
    var buf: [1024]u8 = undefined;
    // Twice: the second swap frees the first swapped list.
    for ([_][]const []const u8{ &.{}, &.{"127.0.0.1"}, &.{ "127.0.0.1", "localhost" } }, 0..) |allow, i| {
        if (i > 0) p.swapAllow(try AllowList.init(testing.allocator, allow));
        const c = try testConnect(l.port);
        defer closeFd(c);
        _ = linux.write(c, req, req.len);
        const r = readSome(c, &buf);
        try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.1 403 "));
    }
}

test "proxy: absolute-URI http is refused (CONNECT only); nothing reaches the target" {
    const up = try testListen(true);
    defer closeFd(up.fd);
    const l = try testListen(true);
    const p = try Proxy.startOn(testing.allocator, l.fd, .{ .allow = &.{"127.0.0.1"} });
    defer p.stop();
    const c = try testConnect(l.port);
    defer closeFd(c);
    var req: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&req, "GET http://127.0.0.1:{d}/x HTTP/1.1\r\nHost: evil.example\r\n\r\n", .{up.port});
    _ = linux.write(c, line.ptr, line.len);
    var buf: [512]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, readSome(c, &buf), "HTTP/1.1 405 "));
    try testing.expect(!ok(linux.accept4(up.fd, null, null, linux.SOCK.CLOEXEC)));
}

test "proxy: the daemon-wide cap refuses past it (503) and frees on close" {
    const l = try testListen(true);
    const p = try Proxy.startOn(testing.allocator, l.fd, .{ .global_max = 1, .header_timeout_ms = 2000 });
    defer p.stop();
    var buf: [512]u8 = undefined;
    const c1 = try testConnect(l.port);
    var tries: usize = 0;
    while (global_live.load(.acquire) < 1 and tries < 200) : (tries += 1) _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
    const c2 = try testConnect(l.port);
    defer closeFd(c2);
    try testing.expect(std.mem.startsWith(u8, readSome(c2, &buf), "HTTP/1.1 503 "));
    closeFd(c1);
    tries = 0;
    while (global_live.load(.acquire) > 0 and tries < 400) : (tries += 1) _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
    try testing.expectEqual(@as(u32, 0), global_live.load(.acquire));
}

test "proxy: out of fds, accept backs off instead of spinning (EMFILE)" {
    const l = try testListen(true);
    const p = try Proxy.startOn(testing.allocator, l.fd, .{});
    defer p.stop();
    var old: linux.rlimit = undefined;
    _ = linux.getrlimit(.NOFILE, &old);
    var low = old;
    low.cur = @min(old.cur, 1024);
    _ = linux.setrlimit(.NOFILE, &low);
    defer _ = linux.setrlimit(.NOFILE, &old);
    var dups: std.ArrayList(fd_t) = .empty;
    defer {
        for (dups.items) |d| closeFd(d);
        dups.deinit(testing.allocator);
    }
    while (true) {
        const rc = linux.fcntl(0, linux.F.DUPFD_CLOEXEC, 0);
        if (!ok(rc)) break;
        try dups.append(testing.allocator, @intCast(rc));
    }
    // One slot for the client; its connection then waits in the backlog
    // while every accept fails with EMFILE.
    closeFd(dups.pop().?);
    const c = try testConnect(l.port);
    defer closeFd(c);
    const b0 = p.stats.backoff.load(.monotonic);
    _ = linux.nanosleep(&.{ .sec = 0, .nsec = 450 * std.time.ns_per_ms }, null);
    const n = p.stats.backoff.load(.monotonic) - b0;
    try testing.expect(n >= 1 and n <= 10);
}

test "bucket: a rate under 8 bit/s is still a cap, never rounded up past it" {
    // 1 bit/s: one byte of burst, then the next byte only after 8 s.
    var b: Bucket = .{ .rate = 1 };
    try testing.expectEqual(@as(usize, 1), b.take(100).n);
    const t = b.take(100);
    try testing.expectEqual(@as(usize, 0), t.n);
    try testing.expect(t.wait_ms >= 1);
    // 4 seconds later only 4 bits have accrued: still no byte.
    b.last_ns -= 4 * std.time.ns_per_s;
    try testing.expectEqual(@as(usize, 0), b.take(100).n);
    b.last_ns -= 4 * std.time.ns_per_s;
    try testing.expectEqual(@as(usize, 1), b.take(100).n);
    // 7 bit/s over 8 s moves 7 bytes (56 bits), not 8.
    var c: Bucket = .{ .rate = 7 };
    var moved: usize = c.take(1000).n; // the 1-byte burst
    c.last_ns -= 8 * std.time.ns_per_s;
    moved += c.take(1000).n;
    try testing.expect(moved * 8 <= 8 + 7 * 8);
    // 1 Gbit/s (and the u64 maximum) after a long idle: no overflow, a
    // full one-second bucket.
    for ([_]u64{ 1_000_000_000, std.math.maxInt(u64) }) |rate| {
        var g: Bucket = .{ .rate = rate };
        _ = g.take(1);
        g.last_ns -|= 3600 * std.time.ns_per_s;
        const got = g.take(std.math.maxInt(u32));
        try testing.expect(got.n > 0 and @as(u64, got.n) * 8 <= g.capacity());
    }
    // Unlimited stays unlimited.
    var u: Bucket = .{};
    try testing.expectEqual(@as(usize, 5000), u.take(5000).n);
}

test "listenInNetns: listener lives in a fresh net namespace, not the host's (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    // A helper that sleeps in a new netns supplies the namespace fd.
    const pid_rc = linux.fork();
    if (pid_rc == 0) {
        if (!ok(linux.unshare(linux.CLONE.NEWNET))) linux.exit_group(1);
        _ = linux.nanosleep(&.{ .sec = 30, .nsec = 0 }, null);
        linux.exit_group(0);
    }
    const pid: linux.pid_t = @intCast(pid_rc);
    defer {
        _ = linux.kill(pid, linux.SIG.KILL);
        var st: u32 = 0;
        _ = linux.waitpid(pid, &st, 0);
    }
    var buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&buf, "/proc/{d}/ns/net", .{pid});
    var self_ns: [64]u8 = undefined;
    const own = try std.fmt.bufPrintZ(&self_ns, "/proc/self/ns/net", .{});
    var a: [128]u8 = undefined;
    var b: [128]u8 = undefined;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        const la = linux.readlink(path, &a, a.len);
        const lb = linux.readlink(own, &b, b.len);
        if (ok(la) and ok(lb) and !std.mem.eql(u8, a[0..la], b[0..lb])) break;
        _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
    }
    const nfd: fd_t = @intCast(linux.open(path, .{ .CLOEXEC = true }, 0));
    defer closeFd(nfd);
    // Port 1 on loopback in the host netns: almost surely unused, but the
    // point is the listener is NOT reachable from here.
    // A wrong expected identity (the host's) is refused by the helper.
    try testing.expectError(error.NamespaceMismatch, listenInNetns(nfd, -1, 3128, NsId.ofPath("/proc/self/ns/net").?));
    const lfd = try listenInNetns(nfd, -1, 3128, NsId.ofFd(nfd).?);
    defer closeFd(lfd);
    // From the host netns 127.0.0.1:3128 is not this listener: either
    // refused or someone else's. Check by inode: the socket's netns.
    const nsc = linux.ioctl(lfd, 0x894C, 0); // SIOCGSKNS
    try testing.expect(ok(nsc));
    const skns: fd_t = @intCast(nsc);
    defer closeFd(skns);
    try testing.expectEqualStrings(try fdLink(nfd, &a), try fdLink(skns, &b));
}

test {
    _ = @import("preview_io.zig");
}
