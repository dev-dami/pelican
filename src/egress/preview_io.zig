//! preview_io: carries one authenticated HTTP exchange, or one WebSocket,
//! from a loopback listener to a dev server on a peck's own loopback.
//!
//! `Service.pump` runs on the daemon thread and never blocks: it accepts,
//! buffers request heads, asks the caller what to do with them and hands a
//! `forward` to one thread per stream. That thread dials inside the peck's
//! verified net namespace, never trusts the dev server's framing, and gets
//! no pointer into daemon state.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const proxy = @import("proxy.zig");
const gateway = @import("gateway.zig");
const preview_auth = @import("preview_auth.zig");
const fd_t = linux.fd_t;

pub const Family = enum { ip4, ip6 };

/// One request to carry. The two fds pass to the Service, which closes them
/// on every path. The slices are copied before `pump` returns.
pub const Job = struct {
    /// Bare peck ID.
    id: []const u8,
    netns_fd: fd_t,
    /// -1: no user namespace to enter first.
    userns_fd: fd_t,
    /// Identity the caller verified for `netns_fd`.
    ns: proxy.NsId,
    port: u16,
    family: Family,
    /// The rewritten request head, ending in an empty line.
    head: []const u8,
    /// Length of the client's own head in the bytes given to the callback.
    original_head_len: usize,
    body_len: u64,
    head_only: bool,
    /// `Sec-WebSocket-Key` of an upgrade request.
    ws_key: ?[]const u8,
};

pub const Decision = union(enum) {
    /// The request is not complete yet: call again with more bytes.
    more,
    /// Complete HTTP response bytes; sent, then the connection is closed.
    reply: []const u8,
    forward: Job,
};

/// Runs on the daemon thread with every byte buffered so far.
pub const Decide = *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, bytes: []const u8) Decision;

pub const Limits = struct {
    /// Connections whose request is still being read or answered here. A
    /// newcomer to a full table closes the one answered longest ago, and with
    /// none answered the oldest that has not sent all of its request, which
    /// need take no credentials to hold.
    heads: u16 = max_heads,
    /// Of those, how many may have sent a head and still owe a login body.
    bodies: u16 = 16,
    streams: u16 = max_streams,
    per_peck: u16 = 32,
    /// Streams kept for pecks that have fewer than this many.
    spare_streams: u16 = 8,
    /// Forwards waiting for a stream slot, and how long each may wait.
    queue: u16 = max_queued,
    peck_queue: u16 = 224,
    /// Waiting places kept for pecks that hold fewer than this many.
    spare_queue: u16 = 16,
    queue_ms: u32 = 10_000,
    /// Absolute time for a client to send its request head (and login body).
    header_ms: u32 = 5000,
    /// Time for the dev server's response head, once the body is sent.
    response_ms: u32 = 60_000,
    idle_ms: u32 = 5 * 60_000,
    connect_ms: u32 = 5000,
    /// One pump starts no further batch of accepts after this long.
    pump_ms: u32 = 50,
};

const max_heads = 256;
const max_streams = 64;
const max_queued = 256;
/// A burst waits in the kernel: a full Unix socket refuses at once. The
/// kernel cuts this to `net.core.somaxconn`.
const backlog = 4096;

const head_max = gateway.max_head;
/// A buffered request: the head limit plus room for the login body.
const request_max = head_max + 1024;
const id_max = 32;
/// `Set-Cookie` fields passed on from one response.
const max_cookies = 32;
const reply_max = 64 * 1024;
const accepts_per_batch = 32;
/// Batches in one pump: a flood is taken off the backlog, and the daemon
/// thread, which serves everything else too, still gets back.
const batches_per_pump = 16;
const reply_ms = 5000;
const linger_ms = 1000;
const stack_size = 256 * 1024;
const buf_len = 16 * 1024;
const active_delay = 10;
const waiting_delay = 50;
const stream_delay = 100;
const idle_delay = 200;
/// Forked namespace helpers at once, daemon-wide.
const max_helpers = 4;
const poll_rdhup: i16 = 0x2000;

var helpers: std.atomic.Value(u32) = .init(0);
/// Tests only: dial from the test's own namespace instead of a peck's.
var test_host_socket = false;

/// Headers on every response this module lets through or writes itself.
const isolation_headers = "Cache-Control: no-store\r\n" ++
    "Referrer-Policy: same-origin\r\n" ++
    "Cross-Origin-Resource-Policy: same-origin\r\n" ++
    "Cross-Origin-Opener-Policy: same-origin\r\n" ++
    "Origin-Agent-Cluster: ?1\r\n" ++
    "Permissions-Policy: document-domain=()\r\n";

fn canned(comptime status: []const u8, comptime why: []const u8) []const u8 {
    return "HTTP/1.1 " ++ status ++ "\r\nContent-Type: text/plain\r\nContent-Length: " ++
        std.fmt.comptimePrint("{d}", .{why.len}) ++ "\r\n" ++ isolation_headers ++ "Connection: close\r\n\r\n" ++ why;
}

const timed_out = canned("408 Request Timeout", "pelican: the request took too long\n");
const too_large = canned("413 Content Too Large", "pelican: the request is too large\n");
const head_too_large = canned("431 Request Header Fields Too Large", "pelican: the request head is too large\n");
const busy = canned("503 Service Unavailable", "pelican: too many preview requests at once\n");
const bad_gateway = canned("502 Bad Gateway", "pelican: the dev server sent no usable response\n");
const unreachable_server = canned("502 Bad Gateway", "pelican: the dev server is not reachable\n");
const slow_gateway = canned("504 Gateway Timeout", "pelican: the dev server did not answer in time\n");

/// A connection still on the daemon thread.
const Conn = struct {
    fd: fd_t = -1,
    /// `queued`: a forward waiting for a stream slot.
    state: enum { head, queued, reply, drain } = .head,
    /// `queued`: arrival order, and the peck it waits for.
    seq: u64 = 0,
    id_buf: [id_max]u8 = undefined,
    id_len: u8 = 0,
    /// `queued`: its peck was dropped.
    revoked: bool = false,
    deadline: u64 = 0,
    /// `head`: the head is complete and the login body is not.
    owes_body: bool = false,
    /// The request so far (`head`), or the reply being written (`reply`).
    buf: []u8 = &.{},
    len: usize = 0,
};

/// A forwarded connection. The daemon thread fills a free slot, spawns its
/// thread and touches only `done`, `stop_fd` and `id` until it has joined.
const Stream = struct {
    thread: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),
    stop_fd: fd_t = -1,
    client: fd_t = -1,
    netns_fd: fd_t = -1,
    userns_fd: fd_t = -1,
    ns: proxy.NsId = undefined,
    port: u16 = 0,
    family: Family = .ip4,
    body_len: u64 = 0,
    head_only: bool = false,
    /// Reached under the preview domain, not on `.localhost`.
    public: bool = true,
    limits: Limits = .{},
    /// One allocation behind `id`, `head`, `early` and `ws_key`.
    mem: []u8 = &.{},
    id: []const u8 = "",
    head: []const u8 = "",
    /// Bytes the client sent after its head, as far as they are to be sent on.
    early: []const u8 = "",
    ws_key: ?[]const u8 = null,

    fn stop(st: *Stream) void {
        const one: u64 = 1;
        _ = linux.write(st.stop_fd, std.mem.asBytes(&one), 8);
    }

    fn closeNs(st: *Stream) void {
        proxy.closeFd(st.netns_fd);
        proxy.closeFd(st.userns_fd);
        st.netns_fd = -1;
        st.userns_fd = -1;
    }

    fn run(st: *Stream) void {
        defer st.done.store(true, .release);
        defer {
            linger(st.client, st.stop_fd);
            proxy.closeFd(st.client);
        }
        const one: i32 = 1;
        _ = linux.setsockopt(st.client, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&one), 4);
        const up = st.dial();
        // Not held for the life of the stream: it would keep the namespace.
        st.closeNs();
        const ufd = up orelse return st.fail(unreachable_server);
        defer proxy.closeFd(ufd);
        st.exchange(ufd);
    }

    fn fail(st: *Stream, response: []const u8) void {
        _ = st.write(st.client, response);
    }

    fn write(st: *Stream, fd: fd_t, data: []const u8) bool {
        return proxy.writeAllPoll(fd, data, st.stop_fd, @intCast(st.limits.idle_ms));
    }

    /// A socket connected to the port on the peck's own loopback, or null.
    fn dial(st: *Stream) ?fd_t {
        const addr: std.Io.net.IpAddress = switch (st.family) {
            .ip4 => .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = st.port } },
            .ip6 => .{ .ip6 = .{ .bytes = [_]u8{0} ** 15 ++ [_]u8{1}, .port = st.port } },
        };
        const sa = proxy.SockAddr.of(addr, null);
        const fd = st.socket(sa.family()) orelse return null;
        var connected = false;
        defer if (!connected) proxy.closeFd(fd);
        switch (linux.errno(linux.connect(fd, sa.ptr(), sa.len()))) {
            .SUCCESS => {},
            .INPROGRESS => {
                if (proxy.waitIo(fd, linux.POLL.OUT, st.stop_fd, @intCast(st.limits.connect_ms)) != .ready) return null;
                var err: i32 = 0;
                var el: linux.socklen_t = @sizeOf(i32);
                if (!ok(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&err), &el)) or err != 0) return null;
            },
            else => return null,
        }
        connected = true;
        return fd;
    }

    fn socket(st: *Stream, af: u32) ?fd_t {
        if (builtin.is_test and test_host_socket) {
            const rc = linux.socket(af, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
            return if (ok(rc)) @intCast(rc) else null;
        }
        const deadline = after(st.limits.connect_ms);
        while (helpers.fetchAdd(1, .acq_rel) >= max_helpers) {
            _ = helpers.fetchSub(1, .acq_rel);
            if (proxy.waitStop(st.stop_fd, 5) or proxy.monoNs() >= deadline) return null;
        }
        defer _ = helpers.fetchSub(1, .acq_rel);
        return proxy.dialSocketInNetns(st.netns_fd, st.userns_fd, af, st.ns) catch null;
    }

    /// One request up, one response back.
    fn exchange(st: *Stream, ufd: fd_t) void {
        if (!st.write(ufd, st.head)) return st.fail(bad_gateway);
        var x: Exchange = .{ .st = st, .up = ufd, .pending = st.early, .body_left = st.body_len -| st.early.len };
        // An upgrade has no body: what followed its head is the WebSocket's.
        if (st.ws_key != null) x = .{ .st = st, .up = ufd, .pending = "", .body_left = 0 };

        var buf: [buf_len]u8 = undefined;
        var len: usize = 0;
        var interim: u8 = 0;
        var deadline: ?u64 = null;
        var store: [gateway.max_headers]gateway.Header = undefined;
        const rh, const headers = while (true) {
            if (std.mem.indexOf(u8, buf[0..len], "\r\n\r\n")) |i| {
                const end = i + 4;
                const headers = checkHead(buf[0..end], &store) orelse return st.fail(bad_gateway);
                const rh = gateway.parseResponse(buf[0..end], &store, st.head_only) orelse return st.fail(bad_gateway);
                if (rh.status >= 200 or rh.status == 101) break .{ rh, headers };
                // An interim response (100, 103): drop it and read on.
                if (rh.status < 100 or interim == 4) return st.fail(bad_gateway);
                interim += 1;
                std.mem.copyForwards(u8, buf[0 .. len - end], buf[end..len]);
                len -= end;
                continue;
            }
            if (len == buf.len) return st.fail(bad_gateway);
            if (deadline == null and x.sent()) deadline = after(st.limits.response_ms);
            switch (x.read(buf[len..], deadline orelse after(st.limits.idle_ms))) {
                .n => |n| len += n,
                // The body moved: a fresh wait, or the response deadline.
                .moved => {},
                .timeout => return st.fail(slow_gateway),
                .eof, .fail => return st.fail(bad_gateway),
            }
        };
        const early = buf[rh.head_len..len];

        var out: [head_max + 2048]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        if (rh.status == 101) {
            const key = st.ws_key orelse return st.fail(bad_gateway);
            writeUpgrade(&w, headers, key) catch return st.fail(bad_gateway);
            if (!st.write(st.client, w.buffered())) return;
            return st.pipe(ufd, st.early, early);
        }
        if (rh.status < 200 or rh.status > 599) return st.fail(bad_gateway);
        if (rh.framing == .chunked) {
            // What is already here must decode before anything is sent.
            var probe: gateway.Dechunk = .{};
            var none: NullSink = .{};
            _ = probe.feed(early, &none) catch return st.fail(bad_gateway);
        }
        writeResponseHead(&w, buf[0..rh.head_len], rh, headers, st.head_only, st.port, st.public) catch return st.fail(bad_gateway);
        if (!st.write(st.client, w.buffered())) return;
        switch (rh.framing) {
            .none => {},
            .length => |total| {
                var left = total;
                var data: []const u8 = early;
                while (left > 0) {
                    const take: usize = @intCast(@min(left, data.len));
                    if (take > 0 and !st.write(st.client, data[0..take])) return;
                    left -= take;
                    if (left == 0) break;
                    data = x.body(&buf) orelse return;
                    if (data.len == 0) return;
                }
            },
            // Without the last chunk the client knows the body was cut.
            .chunked => {
                var dec: gateway.Dechunk = .{};
                var sink: Chunker = .{ .st = st };
                var data: []const u8 = early;
                while (true) {
                    _ = dec.feed(data, &sink) catch return;
                    if (sink.failed) return;
                    if (dec.done()) break;
                    data = x.body(&buf) orelse return;
                    if (data.len == 0) return;
                }
                _ = st.write(st.client, "0\r\n\r\n");
            },
            .until_eof => {
                var sink: Chunker = .{ .st = st };
                var data: []const u8 = early;
                while (true) {
                    sink.payload(data);
                    if (sink.failed) return;
                    data = x.body(&buf) orelse return;
                    if (data.len == 0) break;
                }
                _ = st.write(st.client, "0\r\n\r\n");
            },
        }
    }

    /// The accepted WebSocket: bytes both ways, neither direction able to
    /// block the other, until both ends are done, a stop or the idle limit.
    fn pipe(st: *Stream, ufd: fd_t, from_client: []const u8, from_server: []const u8) void {
        var bufs: [2][buf_len]u8 = undefined;
        const fds = [2]fd_t{ st.client, ufd };
        // dir[i] carries what is read from fds[i] to the other end.
        var dir = [2]struct { pending: []const u8, eof: bool = false, shut: bool = false }{
            .{ .pending = from_client },
            .{ .pending = from_server },
        };
        while (true) {
            for (&dir, 0..) |*d, i| if (d.eof and !d.shut and d.pending.len == 0) {
                _ = linux.shutdown(fds[1 - i], linux.SHUT.WR);
                d.shut = true;
            };
            if (dir[0].shut and dir[1].shut) return;
            var pfd: [3]linux.pollfd = undefined;
            for (0..2) |i| {
                var events: i16 = 0;
                if (!dir[i].eof and dir[i].pending.len == 0) events |= linux.POLL.IN;
                if (dir[1 - i].pending.len > 0) events |= linux.POLL.OUT;
                pfd[i] = .{ .fd = if (events == 0) -1 else fds[i], .events = events, .revents = 0 };
            }
            pfd[2] = .{ .fd = st.stop_fd, .events = linux.POLL.IN, .revents = 0 };
            const rc = linux.poll(&pfd, 3, @intCast(st.limits.idle_ms));
            if (linux.errno(rc) == .INTR) continue;
            if (!ok(rc) or rc == 0 or pfd[2].revents != 0) return;
            for (0..2) |i| {
                const re = pfd[i].revents;
                if (re == 0) continue;
                const other = &dir[1 - i];
                if (other.pending.len > 0 and re & (linux.POLL.OUT | linux.POLL.ERR | linux.POLL.HUP) != 0) {
                    const n = sendSome(fds[i], other.pending) orelse return;
                    other.pending = other.pending[n..];
                }
                const d = &dir[i];
                if (!d.eof and d.pending.len == 0 and re & (linux.POLL.IN | linux.POLL.ERR | linux.POLL.HUP) != 0) {
                    switch (recvSome(fds[i], &bufs[i])) {
                        .n => |n| d.pending = bufs[i][0..n],
                        .again => {},
                        .eof => d.eof = true,
                        .fail => return,
                    }
                }
            }
        }
    }
};

/// The response phase of one exchange. Request body still on its way up
/// moves along inside every wait for the dev server.
const Exchange = struct {
    st: *Stream,
    up: fd_t,
    pending: []const u8,
    /// Body bytes not yet read from the client.
    body_left: u64,
    cbuf: [buf_len]u8 = undefined,

    fn sent(x: *const Exchange) bool {
        return x.pending.len == 0 and x.body_left == 0;
    }

    /// `moved`: request body made progress and nothing came back yet.
    fn read(x: *Exchange, dst: []u8, deadline: u64) union(enum) { n: usize, moved, eof, timeout, fail } {
        while (true) {
            const now = proxy.monoNs();
            if (now >= deadline) return .timeout;
            const want_body = x.pending.len == 0 and x.body_left > 0;
            var pfd = [3]linux.pollfd{
                .{ .fd = x.up, .events = linux.POLL.IN | @as(i16, if (x.pending.len > 0) linux.POLL.OUT else 0), .revents = 0 },
                // With the request complete, the client only matters if it leaves.
                .{ .fd = x.st.client, .events = if (want_body) linux.POLL.IN else if (x.sent()) poll_rdhup else 0, .revents = 0 },
                .{ .fd = x.st.stop_fd, .events = linux.POLL.IN, .revents = 0 },
            };
            const rc = linux.poll(&pfd, 3, proxy.msUntil(now, deadline));
            if (linux.errno(rc) == .INTR) continue;
            if (!ok(rc) or pfd[2].revents != 0) return .fail;
            if (rc == 0) return .timeout;
            if (x.pending.len > 0 and pfd[0].revents & linux.POLL.OUT != 0) {
                if (sendSome(x.up, x.pending)) |n| {
                    x.pending = x.pending[n..];
                } else {
                    // It answered without wanting the rest.
                    x.pending = "";
                    x.body_left = 0;
                }
            }
            if (want_body and pfd[1].revents != 0) {
                const max: usize = @intCast(@min(x.body_left, x.cbuf.len));
                switch (recvSome(x.st.client, x.cbuf[0..max])) {
                    .n => |n| {
                        x.pending = x.cbuf[0..n];
                        x.body_left -= n;
                    },
                    .again => {},
                    .eof, .fail => return .fail,
                }
            } else if (pfd[1].revents != 0) return .fail;
            if (pfd[0].revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR) != 0) {
                switch (recvSome(x.up, dst)) {
                    .n => |n| return .{ .n = n },
                    .again => {},
                    .eof => return .eof,
                    .fail => return .fail,
                }
            }
            if (pfd[0].revents & linux.POLL.OUT != 0 or (want_body and pfd[1].revents != 0)) return .moved;
        }
    }

    /// The next bytes of the response body; null when it ends any other
    /// way than a clean EOF, which is an empty slice.
    fn body(x: *Exchange, dst: []u8) ?[]const u8 {
        while (true) switch (x.read(dst, after(x.st.limits.idle_ms))) {
            .n => |n| return dst[0..n],
            .moved => {},
            .eof => return dst[0..0],
            .timeout, .fail => return null,
        };
    }
};

const NullSink = struct {
    pub fn payload(_: *NullSink, _: []const u8) void {}
};

/// Sends each piece of body to the client as a chunk of our own.
const Chunker = struct {
    st: *Stream,
    failed: bool = false,
    buf: [buf_len + 16]u8 = undefined,

    pub fn payload(c: *Chunker, data: []const u8) void {
        var rest = data;
        while (rest.len > 0 and !c.failed) {
            const n = @min(rest.len, buf_len);
            const size = std.fmt.bufPrint(&c.buf, "{x}\r\n", .{n}) catch unreachable;
            @memcpy(c.buf[size.len..][0..n], rest[0..n]);
            @memcpy(c.buf[size.len + n ..][0..2], "\r\n");
            c.failed = !c.st.write(c.st.client, c.buf[0 .. size.len + n + 2]);
            rest = rest[n..];
        }
    }
};

fn after(ms: u32) u64 {
    return proxy.monoNs() + @as(u64, ms) * std.time.ns_per_ms;
}

/// Bytes sent without blocking; null when the socket is dead.
fn sendSome(fd: fd_t, data: []const u8) ?usize {
    const rc = linux.sendto(fd, data.ptr, data.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => 0,
        else => null,
    };
}

fn recvSome(fd: fd_t, buf: []u8) union(enum) { n: usize, again, eof, fail } {
    const rc = linux.recvfrom(fd, buf.ptr, buf.len, linux.MSG.DONTWAIT, null, null);
    return switch (linux.errno(rc)) {
        .SUCCESS => if (rc == 0) .eof else .{ .n = rc },
        .AGAIN, .INTR => .again,
        else => .fail,
    };
}

/// Close our side, then take in what the client still sends for a moment:
/// closing with unread bytes resets the connection and can lose the reply.
fn linger(fd: fd_t, stop_fd: fd_t) void {
    _ = linux.shutdown(fd, linux.SHUT.WR);
    const deadline = after(linger_ms);
    var buf: [1024]u8 = undefined;
    while (proxy.monoNs() < deadline) {
        if (proxy.waitIo(fd, linux.POLL.IN, stop_fd, proxy.msUntil(proxy.monoNs(), deadline)) != .ready) return;
        switch (recvSome(fd, &buf)) {
            .n, .again => {},
            .eof, .fail => return,
        }
    }
}

fn isToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    return true;
}

/// The response head's syntax, which `gateway.parseResponse` does not look
/// at: a status line, then `token: value` lines, no control bytes.
fn checkHead(head: []const u8, store: *[gateway.max_headers]gateway.Header) ?[]const gateway.Header {
    var lines = std.mem.splitSequence(u8, head[0 .. head.len - 4], "\r\n");
    var n: usize = 0;
    var first = true;
    while (lines.next()) |l| {
        for (l) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return null;
        if (first) {
            first = false;
            if (l.len < 12 or !(std.mem.startsWith(u8, l, "HTTP/1.1 ") or std.mem.startsWith(u8, l, "HTTP/1.0 "))) return null;
            for (l[9..12]) |c| if (!std.ascii.isDigit(c)) return null;
            if (l.len > 12 and l[12] != ' ') return null;
            continue;
        }
        if (n == store.len) return null;
        const colon = std.mem.indexOfScalar(u8, l, ':') orelse return null;
        if (!isToken(l[0..colon])) return null;
        store[n] = .{ .name = l[0..colon], .value = std.mem.trim(u8, l[colon + 1 ..], " \t") };
        n += 1;
    }
    const hs = store[0..n];
    // A length is canonical even where it frames nothing (HEAD, 304).
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, "content-length") and gateway.parseLength(h.value) == null) return null;
    // HTTP/1.0 has no chunked coding.
    if (std.mem.startsWith(u8, head, "HTTP/1.0") and headerCount(hs, "transfer-encoding") > 0) return null;
    return hs;
}

fn headerCount(hs: []const gateway.Header, name: []const u8) usize {
    var n: usize = 0;
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) {
        n += 1;
    };
    return n;
}

fn headerValue(hs: []const gateway.Header, name: []const u8) ?[]const u8 {
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    return null;
}

/// Whether any `Connection` header lists `name`.
fn nominated(hs: []const gateway.Header, name: []const u8) bool {
    for (hs) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "connection")) continue;
        var it = std.mem.splitScalar(u8, h.value, ',');
        while (it.next()) |t| if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, t, " \t"), name)) return true;
    }
    return false;
}

/// Response headers that never reach the browser as they are: hop-by-hop,
/// framing, state and grants a peck may not set, and those we set ourselves.
/// `Set-Cookie` is passed on only rewritten.
const dropped = [_][]const u8{
    "connection",                   "keep-alive",                 "proxy-connection",
    "proxy-authenticate",           "proxy-authorization",        "proxy-authentication-info",
    "te",                           "trailer",                    "transfer-encoding",
    "upgrade",                      "http2-settings",             "content-length",
    "set-cookie",                   "set-cookie2",                "clear-site-data",
    "alt-svc",                      "strict-transport-security",  "x-accel-redirect",
    "x-accel-expires",              "x-accel-limit-rate",         "x-accel-charset",
    "x-sendfile",                   "report-to",                  "reporting-endpoints",
    "nel",                          "service-worker-allowed",     "cache-control",
    "pragma",                       "expires",                    "referrer-policy",
    "cross-origin-resource-policy", "cross-origin-opener-policy", "origin-agent-cluster",
    "permissions-policy",           "feature-policy",
};

fn forwarded(hs: []const gateway.Header, name: []const u8) bool {
    for (dropped) |d| if (std.ascii.eqlIgnoreCase(name, d)) return false;
    if (std.ascii.startsWithIgnoreCase(name, "access-control-")) return false;
    if (std.ascii.endsWithIgnoreCase(name, "-report-only")) return false;
    return !nominated(hs, name);
}

/// A redirect to the dev server's own loopback address means nothing to the
/// browser: only its path is kept. Anything else is returned as it came.
fn localRedirect(value: []const u8, port: u16, buf: *[64]u8) struct { []const u8, []const u8 } {
    for ([_][]const u8{ "localhost", "127.0.0.1" }) |host| {
        const origin = std.fmt.bufPrint(buf, "http://{s}:{d}", .{ host, port }) catch unreachable;
        if (!std.ascii.startsWithIgnoreCase(value, origin)) continue;
        const rest = value[origin.len..];
        if (rest.len == 0) return .{ "/", "" };
        switch (rest[0]) {
            // `//host/...` would name another site.
            '/' => if (rest.len == 1 or (rest[1] != '/' and rest[1] != '\\')) return .{ "", rest },
            '?', '#' => return .{ "/", rest },
            else => {},
        }
    }
    return .{ "", value };
}

fn writeResponseHead(w: *std.Io.Writer, head: []const u8, rh: gateway.RespHead, hs: []const gateway.Header, head_only: bool, port: u16, public: bool) std.Io.Writer.Error!void {
    const reason = head[9..std.mem.indexOf(u8, head, "\r\n").?];
    try w.print("HTTP/1.1 {s}{s}\r\n", .{ reason, if (reason.len == 3) " " else "" });
    var cookies: usize = 0;
    for (hs) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "set-cookie")) {
            if (cookies == max_cookies or nominated(hs, h.name)) continue;
            var line: [preview_auth.max_set_cookie]u8 = undefined;
            const value = preview_auth.rewriteSetCookie(h.value, public, &line) orelse continue;
            try w.print("Set-Cookie: {s}\r\n", .{value});
            cookies += 1;
            continue;
        }
        if (!forwarded(hs, h.name)) continue;
        var buf: [64]u8 = undefined;
        const prefix, const value = if (std.ascii.eqlIgnoreCase(h.name, "location")) localRedirect(h.value, port, &buf) else .{ "", h.value };
        try w.print("{s}: {s}{s}\r\n", .{ h.name, prefix, value });
    }
    switch (rh.framing) {
        .length => |n| try w.print("Content-Length: {d}\r\n", .{n}),
        .chunked, .until_eof => try w.writeAll("Transfer-Encoding: chunked\r\n"),
        // HEAD and 304 state the length of the body they leave out.
        .none => if (rh.status != 204 and (head_only or rh.status == 304)) {
            if (headerValue(hs, "content-length")) |v| try w.print("Content-Length: {s}\r\n", .{v});
        },
    }
    try w.writeAll(isolation_headers ++ "Connection: close\r\n\r\n");
}

/// The 101 for the client, if the server's is a valid answer to `key`.
fn writeUpgrade(w: *std.Io.Writer, hs: []const gateway.Header, key: []const u8) error{ BadUpgrade, WriteFailed }!void {
    var sha = std.crypto.hash.Sha1.init(.{});
    sha.update(key);
    sha.update("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var accept_buf: [28]u8 = undefined;
    const accept = std.base64.standard.Encoder.encode(&accept_buf, &sha.finalResult());
    const upgrade = headerValue(hs, "upgrade") orelse return error.BadUpgrade;
    const got = headerValue(hs, "sec-websocket-accept") orelse return error.BadUpgrade;
    if (headerCount(hs, "upgrade") != 1 or !std.ascii.eqlIgnoreCase(upgrade, "websocket") or
        headerCount(hs, "sec-websocket-accept") != 1 or !std.mem.eql(u8, got, accept) or
        !nominated(hs, "upgrade") or headerCount(hs, "content-length") != 0 or
        headerCount(hs, "transfer-encoding") != 0) return error.BadUpgrade;
    try w.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n", .{accept});
    for (hs) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "sec-websocket-protocol") or std.ascii.eqlIgnoreCase(h.name, "sec-websocket-extensions"))
            try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }
    try w.writeAll(isolation_headers ++ "\r\n");
}

fn validId(id: []const u8) bool {
    if (id.len == 0 or id.len > id_max) return false;
    for (id) |c| if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '-') return false;
    return true;
}

pub const Service = struct {
    gpa: std.mem.Allocator,
    listen_fd: fd_t,
    /// May be changed between pumps; `heads` stays capped at 256, `streams` at 64.
    limits: Limits = .{},
    conns: []Conn,
    /// Stable for the Service's life: stream threads point into it.
    slots: []Stream,
    delay: i64 = active_delay,
    /// IDs dropped while the callback ran: its answer may predate the drop.
    deciding: bool = false,
    dropped_ids: [4][id_max]u8 = undefined,
    dropped_lens: [4]usize = undefined,
    dropped_n: usize = 0,
    next_seq: u64 = 0,

    /// `listen_fd` is a non-blocking listening socket, taken over even on error.
    pub fn init(gpa: std.mem.Allocator, listen_fd: fd_t) error{OutOfMemory}!Service {
        errdefer proxy.closeFd(listen_fd);
        const conns = try gpa.alloc(Conn, max_heads + max_queued);
        errdefer gpa.free(conns);
        const slots = try gpa.alloc(Stream, max_streams);
        for (conns) |*c| c.* = .{};
        for (slots) |*s| s.* = .{};
        // Only widens the caller's listen backlog.
        _ = linux.listen(listen_fd, backlog);
        return .{ .gpa = gpa, .listen_fd = listen_fd, .conns = conns, .slots = slots };
    }

    /// Wake every stream, join them and close everything.
    pub fn deinit(s: *Service) void {
        for (s.slots) |*st| if (st.thread != null) st.stop();
        for (s.slots) |*st| s.join(st);
        for (s.conns) |*c| s.close(c);
        proxy.closeFd(s.listen_fd);
        s.gpa.free(s.conns);
        s.gpa.free(s.slots);
        s.* = undefined;
    }

    /// End every stream of `id` and what is queued for it. Does not wait.
    pub fn drop(s: *Service, id: []const u8) void {
        for (s.conns) |*c| if (c.fd >= 0 and c.state == .queued and std.mem.eql(u8, c.id_buf[0..c.id_len], id)) {
            c.revoked = true;
        };
        for (s.slots) |*st| if (st.thread != null and std.mem.eql(u8, st.id, id)) st.stop();
        if (!s.deciding or id.len > id_max) return;
        if (s.dropped_n < s.dropped_ids.len) {
            @memcpy(s.dropped_ids[s.dropped_n][0..id.len], id);
            s.dropped_lens[s.dropped_n] = id.len;
        }
        s.dropped_n +|= 1;
    }

    /// Streams whose thread has not finished.
    pub fn live(s: *const Service) usize {
        var n: usize = 0;
        for (s.slots) |*st| if (st.thread != null and !st.done.load(.acquire)) {
            n += 1;
        };
        return n;
    }

    /// Do what can be done without blocking; returns the ms until the next
    /// call is wanted.
    pub fn pump(s: *Service, ctx: *anyopaque, allocator: std.mem.Allocator, decide: Decide) i64 {
        var streams = false;
        for (s.slots) |*st| if (st.thread != null) {
            if (st.done.load(.acquire)) s.join(st) else streams = true;
        };
        // Queued forwards first, oldest first, and decided afresh: what
        // was allowed when they arrived may not be now.
        var moved = false;
        var after_seq: u64 = 0;
        while (s.nextQueued(after_seq)) |c| {
            after_seq = c.seq;
            if (!s.room(c.id_buf[0..c.id_len])) continue;
            if (s.gone(c)) s.close(c) else s.decideOn(c, ctx, allocator, decide, false);
            if (c.fd < 0 or c.state != .queued) moved = true;
        }
        var waiting = false;
        const enough = after(s.limits.pump_ms);
        // Each batch is read before the next is accepted, so that a newcomer
        // to a full table finds answered connections to replace.
        for (0..batches_per_pump) |_| {
            const taken = s.accept();
            if (taken > 0) moved = true;
            waiting = false;
            for (s.conns) |*c| {
                if (c.fd < 0) continue;
                const before = .{ c.state, c.len };
                s.step(c, ctx, allocator, decide);
                if (c.fd < 0 or c.state != before[0] or c.len != before[1]) moved = true;
                if (c.fd >= 0) waiting = true;
            }
            // A short batch emptied the backlog.
            if (taken < accepts_per_batch or proxy.monoNs() >= enough) break;
        }
        const longest: i64 = if (waiting) waiting_delay else if (streams) stream_delay else idle_delay;
        s.delay = if (moved) active_delay else @min(s.delay * 2, longest);
        return s.delay;
    }

    fn join(s: *Service, st: *Stream) void {
        const t = st.thread orelse return;
        t.join();
        proxy.closeFd(st.stop_fd);
        s.gpa.free(st.mem);
        st.* = .{};
    }

    fn close(s: *Service, c: *Conn) void {
        proxy.closeFd(c.fd);
        s.gpa.free(c.buf);
        c.* = .{};
    }

    /// Take one batch off the backlog; returns how many there were.
    fn accept(s: *Service) usize {
        var taken: usize = 0;
        for (0..accepts_per_batch) |_| {
            const rc = linux.accept4(s.listen_fd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            // EAGAIN, or out of fds: the next pump tries again.
            if (!ok(rc)) break;
            const fd: fd_t = @intCast(rc);
            taken += 1;
            var held: usize = 0;
            var free: ?*Conn = null;
            // The oldest still sending its request, and the oldest answered.
            var unsent: ?*Conn = null;
            var answered: ?*Conn = null;
            for (s.conns) |*c| {
                if (c.fd < 0) {
                    free = free orelse c;
                    continue;
                }
                if (c.state == .queued) continue;
                held += 1;
                if (c.state == .drain and (answered == null or c.deadline < answered.?.deadline)) answered = c;
                if (c.state == .head and (unsent == null or c.deadline < unsent.?.deadline)) unsent = c;
            }
            var conn = if (held < s.limits.heads) free else null;
            // Full: one that has not passed the gate makes room, an answered
            // one first, for an unread one may be a signed-in request.
            if (conn == null) if (answered orelse unsent) |old| {
                s.close(old);
                conn = old;
            };
            const buf: ?[]u8 = if (conn != null) s.gpa.alloc(u8, request_max) catch null else null;
            if (buf) |b| {
                conn.?.* = .{ .fd = fd, .buf = b, .deadline = after(s.limits.header_ms) };
                continue;
            }
            _ = sendSome(fd, busy);
            _ = linux.shutdown(fd, linux.SHUT.WR);
            var waste: [1024]u8 = undefined;
            _ = recvSome(fd, &waste);
            proxy.closeFd(fd);
        }
        return taken;
    }

    fn step(s: *Service, c: *Conn, ctx: *anyopaque, allocator: std.mem.Allocator, decide: Decide) void {
        const expired = proxy.monoNs() >= c.deadline;
        switch (c.state) {
            .head => {
                if (expired) {
                    // A connection opened ahead of need just goes.
                    return if (c.len == 0) s.close(c) else s.reply(c, timed_out);
                }
                s.readRequest(c, ctx, allocator, decide);
            },
            .queued => {
                if (c.revoked or s.gone(c)) return s.close(c);
                if (expired) s.reply(c, busy);
            },
            .reply => {
                if (expired) return s.close(c);
                s.flush(c);
            },
            .drain => {
                var waste: [4096]u8 = undefined;
                for (0..8) |_| switch (recvSome(c.fd, &waste)) {
                    .n => {},
                    .again => break,
                    .eof, .fail => return s.close(c),
                };
                if (expired) s.close(c);
            },
        }
    }

    fn readRequest(s: *Service, c: *Conn, ctx: *anyopaque, allocator: std.mem.Allocator, decide: Decide) void {
        const had = c.len;
        var eof = false;
        while (c.len < c.buf.len) switch (recvSome(c.fd, c.buf[c.len..])) {
            .n => |n| c.len += n,
            .again => break,
            .eof => {
                eof = true;
                break;
            },
            .fail => return s.close(c),
        };
        if (c.len == had) {
            if (eof) s.close(c);
            return;
        }
        const bytes = c.buf[0..c.len];
        const end = std.mem.indexOf(u8, bytes, "\r\n\r\n");
        if (end == null) {
            if (c.len >= head_max) return s.reply(c, head_too_large);
            if (eof) s.close(c);
            return;
        }
        if (end.? + 4 > head_max) return s.reply(c, head_too_large);
        s.decideOn(c, ctx, allocator, decide, eof);
    }

    fn decideOn(s: *Service, c: *Conn, ctx: *anyopaque, allocator: std.mem.Allocator, decide: Decide, eof: bool) void {
        s.dropped_n = 0;
        s.deciding = true;
        const decision = decide(ctx, allocator, c.buf[0..c.len]);
        s.deciding = false;
        switch (decision) {
            .more => {
                // A queued request was complete once; it cannot grow.
                if (c.state == .queued) return s.reply(c, bad_gateway);
                if (c.len == c.buf.len) return s.reply(c, too_large);
                if (eof) return s.close(c);
                c.owes_body = true;
                s.capBodies(c);
            },
            .reply => |r| s.reply(c, r),
            .forward => |job| s.forward(c, job),
        }
    }

    /// Close the oldest connection owing a login body when `newest` makes
    /// one too many.
    fn capBodies(s: *Service, newest: *const Conn) void {
        var owing: usize = 0;
        var oldest: ?*Conn = null;
        for (s.conns) |*c| {
            if (c.fd < 0 or c.state != .head or !c.owes_body) continue;
            owing += 1;
            if (c != newest and (oldest == null or c.deadline < oldest.?.deadline)) oldest = c;
        }
        if (owing > s.limits.bodies) if (oldest) |c| s.close(c);
    }

    /// Answer here and close. `data` is copied.
    fn reply(s: *Service, c: *Conn, data: []const u8) void {
        if (data.len == 0 or data.len > reply_max) return s.close(c);
        const copy = s.gpa.dupe(u8, data) catch return s.close(c);
        s.gpa.free(c.buf);
        c.* = .{ .fd = c.fd, .state = .reply, .buf = copy, .deadline = after(reply_ms) };
        s.flush(c);
    }

    fn flush(s: *Service, c: *Conn) void {
        const n = sendSome(c.fd, c.buf[c.len..]) orelse return s.close(c);
        c.len += n;
        if (c.len < c.buf.len) return;
        _ = linux.shutdown(c.fd, linux.SHUT.WR);
        c.state = .drain;
        c.deadline = after(linger_ms);
    }

    fn dropPending(s: *const Service, id: []const u8) bool {
        if (s.dropped_n > s.dropped_ids.len) return true;
        for (0..s.dropped_n) |i| if (std.mem.eql(u8, s.dropped_ids[i][0..s.dropped_lens[i]], id)) return true;
        return false;
    }

    /// The client closed (or half-closed) while its request waited.
    fn gone(_: *const Service, c: *const Conn) bool {
        var pfd = [1]linux.pollfd{.{ .fd = c.fd, .events = poll_rdhup, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 0);
        return ok(rc) and rc > 0;
    }

    /// Whether a stream for `id` could start now.
    fn room(s: *const Service, id: []const u8) bool {
        var total: usize = 0;
        var peck: usize = 0;
        var free = false;
        for (s.slots) |*st| {
            if (st.thread == null) {
                free = true;
                continue;
            }
            if (st.done.load(.acquire)) continue;
            total += 1;
            if (std.mem.eql(u8, st.id, id)) peck += 1;
        }
        // The last streams go only to pecks that have few.
        return free and total < s.limits.streams and peck < s.limits.per_peck and
            (peck < s.limits.spare_streams or total < s.limits.streams -| s.limits.spare_streams);
    }

    fn nextQueued(s: *Service, after_seq: u64) ?*Conn {
        var best: ?*Conn = null;
        for (s.conns) |*c| {
            if (c.fd < 0 or c.state != .queued or c.revoked or c.seq <= after_seq) continue;
            if (best == null or c.seq < best.?.seq) best = c;
        }
        return best;
    }

    /// Hold a forward until a slot frees. Its namespace fds are not kept.
    fn queue(s: *Service, c: *Conn, id: []const u8) void {
        if (c.state == .queued) return;
        var queued: usize = 0;
        var peck: usize = 0;
        for (s.conns) |*o| {
            if (o.fd < 0 or o.state != .queued) continue;
            queued += 1;
            if (std.mem.eql(u8, o.id_buf[0..o.id_len], id)) peck += 1;
        }
        // Likewise the last waiting places.
        if (queued >= @min(s.limits.queue, max_queued) or peck >= s.limits.peck_queue or
            (peck >= s.limits.spare_queue and queued >= s.limits.queue -| s.limits.spare_queue)) return s.reply(c, busy);
        const copy = s.gpa.dupe(u8, c.buf[0..c.len]) catch return s.reply(c, busy);
        s.gpa.free(c.buf);
        s.next_seq += 1;
        c.* = .{ .fd = c.fd, .state = .queued, .buf = copy, .len = copy.len, .deadline = after(s.limits.queue_ms), .seq = s.next_seq, .id_len = @intCast(id.len) };
        @memcpy(c.id_buf[0..id.len], id);
    }

    /// Hand the connection to a stream thread. The job's fds are ours now:
    /// the thread gets them, or they are closed here.
    fn forward(s: *Service, c: *Conn, job: Job) void {
        var taken = false;
        defer if (!taken) {
            proxy.closeFd(job.netns_fd);
            proxy.closeFd(job.userns_fd);
        };
        const key_len = if (job.ws_key) |k| k.len else 0;
        if (!validId(job.id) or job.port == 0 or job.netns_fd < 0 or job.original_head_len > c.len or
            job.head.len > 2 * head_max or !std.mem.endsWith(u8, job.head, "\r\n\r\n") or key_len > 64 or
            (job.ws_key != null and (job.body_len != 0 or job.head_only))) return s.reply(c, bad_gateway);
        // Dropped while the callback ran.
        if (s.dropPending(job.id)) return s.close(c);

        // A new request does not jump the ones already waiting.
        const behind = c.state != .queued and for (s.conns) |*o| {
            if (o.fd >= 0 and o.state == .queued and !o.revoked and std.mem.eql(u8, o.id_buf[0..o.id_len], job.id)) break true;
        } else false;
        if (behind or !s.room(job.id)) return s.queue(c, job.id);
        const st = for (s.slots) |*slot| {
            if (slot.thread == null) break slot;
        } else unreachable;

        // Past the head: the declared body and no more, or for an upgrade
        // everything the client already sent.
        const rest = c.buf[job.original_head_len..c.len];
        const early = if (job.ws_key != null) rest else rest[0..@intCast(@min(job.body_len, rest.len))];
        const mem = s.gpa.alloc(u8, job.id.len + job.head.len + early.len + key_len) catch return s.reply(c, busy);
        var w: std.Io.Writer = .fixed(mem);
        w.writeAll(job.id) catch unreachable;
        w.writeAll(job.head) catch unreachable;
        w.writeAll(early) catch unreachable;
        w.writeAll(job.ws_key orelse "") catch unreachable;
        const efd = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (!ok(efd)) {
            s.gpa.free(mem);
            return s.reply(c, busy);
        }
        const head_at = job.id.len;
        const early_at = head_at + job.head.len;
        const key_at = early_at + early.len;
        st.* = .{
            .stop_fd = @intCast(efd),
            .client = c.fd,
            .netns_fd = job.netns_fd,
            .userns_fd = job.userns_fd,
            .ns = job.ns,
            .port = job.port,
            .family = job.family,
            .body_len = job.body_len,
            .head_only = job.head_only,
            .public = !preview_auth.isLocalRequest(c.buf[0..job.original_head_len]),
            .limits = s.limits,
            .mem = mem,
            .id = mem[0..head_at],
            .head = mem[head_at..early_at],
            .early = mem[early_at..key_at],
            .ws_key = if (job.ws_key != null) mem[key_at..] else null,
        };
        st.thread = std.Thread.spawn(.{ .stack_size = stack_size }, Stream.run, .{st}) catch {
            proxy.closeFd(st.stop_fd);
            s.gpa.free(mem);
            st.* = .{};
            return s.reply(c, busy);
        };
        taken = true;
        s.gpa.free(c.buf);
        c.* = .{};
    }
};

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

// ------------------------------------------------------------------ tests
const testing = std.testing;

fn openFds() usize {
    var n: usize = 0;
    var buf: [64]u8 = undefined;
    var link: [256]u8 = undefined;
    for (0..4096) |i| {
        const p = std.fmt.bufPrintZ(&buf, "/proc/self/fd/{d}", .{i}) catch unreachable;
        if (ok(linux.readlink(p, &link, link.len))) n += 1;
    }
    return n;
}

fn readable(fd: fd_t, ms: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    return linux.poll(&pfd, 1, ms) == 1;
}

const Listener = struct { fd: fd_t, port: u16 };

fn testListen() !Listener {
    const fd: fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0));
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    if (!ok(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)))) return error.Bind;
    if (!ok(linux.listen(fd, 64))) return error.Listen;
    var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&sa), &sl);
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, sa.port) };
}

fn send(fd: fd_t, data: []const u8) !void {
    if (!proxy.writeAllPoll(fd, data, -1, 2000)) return error.Send;
}

/// The callback: "/login" wants 4 body bytes and replies, "/no" replies,
/// everything else is forwarded to `port` under the ID in "?id=".
const Fake = struct {
    port: u16,
    family: Family = .ip4,
    netns_path: [*:0]const u8 = "/proc/self/ns/net",
    ns: ?proxy.NsId = null,
    /// Dropped from inside the callback, before it answers.
    revoke: ?*Service = null,

    fn decide(ctx: *anyopaque, a: std.mem.Allocator, bytes: []const u8) Decision {
        const f: *Fake = @ptrCast(@alignCast(ctx));
        const end = (std.mem.indexOf(u8, bytes, "\r\n\r\n") orelse return .more) + 4;
        var lines = std.mem.splitSequence(u8, bytes[0 .. end - 4], "\r\n");
        var first = std.mem.splitScalar(u8, lines.next().?, ' ');
        const method = first.next().?;
        const path = first.next().?;
        if (std.mem.eql(u8, path, "/no")) return .{ .reply = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" };
        var body: u64 = 0;
        var key: ?[]const u8 = null;
        while (lines.next()) |l| {
            if (std.mem.startsWith(u8, l, "Content-Length: ")) body = std.fmt.parseInt(u64, l[16..], 10) catch 0;
            if (std.mem.startsWith(u8, l, "Sec-WebSocket-Key: ")) key = l[19..];
        }
        if (std.mem.eql(u8, path, "/login")) {
            if (bytes.len - end < 4) return .more;
            return .{ .reply = std.fmt.allocPrint(a, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{s}", .{bytes[end..][0..4]}) catch return .more };
        }
        const nfd: fd_t = @intCast(linux.open(f.netns_path, .{ .CLOEXEC = true }, 0));
        const id = if (std.mem.indexOf(u8, path, "?id=")) |i| path[i + 4 ..] else "demo";
        if (f.revoke) |svc| svc.drop(id);
        return .{ .forward = .{
            .id = a.dupe(u8, id) catch unreachable,
            .netns_fd = nfd,
            .userns_fd = -1,
            .ns = f.ns orelse proxy.NsId.ofFd(nfd).?,
            .port = f.port,
            .family = f.family,
            .head = std.fmt.allocPrint(a, "{s} {s} HTTP/1.1\r\nHost: localhost:{d}\r\n\r\n", .{ method, path, f.port }) catch unreachable,
            .original_head_len = end,
            .body_len = body,
            .head_only = std.mem.eql(u8, method, "HEAD"),
            .ws_key = key,
        } };
    }
};

/// A Service on a loopback listener plus a loopback "dev server".
const Rig = struct {
    svc: Service,
    fake: Fake,
    up: Listener,
    port: u16,
    arena: std.heap.ArenaAllocator,

    fn init() !Rig {
        const l = try testListen();
        const up = try testListen();
        test_host_socket = true;
        return .{ .svc = try Service.init(testing.allocator, l.fd), .fake = .{ .port = up.port }, .up = up, .port = l.port, .arena = .init(testing.allocator) };
    }

    fn deinit(r: *Rig) void {
        r.svc.deinit();
        proxy.closeFd(r.up.fd);
        r.arena.deinit();
        test_host_socket = false;
    }

    fn pump(r: *Rig) void {
        _ = r.svc.pump(&r.fake, r.arena.allocator(), Fake.decide);
        _ = r.arena.reset(.retain_capacity);
    }

    fn client(r: *Rig, data: []const u8) !fd_t {
        const fd: fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
        const sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, r.port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
        if (!ok(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)))) return error.Connect;
        try send(fd, data);
        return fd;
    }

    /// Pump until `fd` has something to read.
    fn wait(r: *Rig, fd: fd_t) !void {
        for (0..1000) |_| {
            r.pump();
            if (readable(fd, 5)) return;
        }
        return error.TestTimeout;
    }

    fn accept(r: *Rig, lfd: fd_t) !fd_t {
        try r.wait(lfd);
        const rc = linux.accept4(lfd, null, null, linux.SOCK.CLOEXEC);
        if (!ok(rc)) return error.Accept;
        return @intCast(rc);
    }

    /// Read until `needle` has arrived, or with null until EOF.
    fn read(r: *Rig, fd: fd_t, buf: []u8, needle: ?[]const u8) ![]u8 {
        var n: usize = 0;
        while (n < buf.len) {
            try r.wait(fd);
            const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
            if (!ok(rc) or rc == 0) {
                if (needle != null) return error.TestEarlyEof;
                return buf[0..n];
            }
            n += rc;
            if (needle) |want| if (std.mem.indexOf(u8, buf[0..n], want) != null) return buf[0..n];
        }
        return buf[0..n];
    }

    /// One GET answered by `response`; returns all the client received.
    fn exchange(r: *Rig, method: []const u8, response: []const u8, out: []u8) ![]u8 {
        var req: [128]u8 = undefined;
        const c = try r.client(try std.fmt.bufPrint(&req, "{s} / HTTP/1.1\r\n\r\n", .{method}));
        defer proxy.closeFd(c);
        const s = try r.accept(r.up.fd);
        var in: [1024]u8 = undefined;
        _ = try r.read(s, &in, "\r\n\r\n");
        try send(s, response);
        _ = linux.shutdown(s, linux.SHUT.WR);
        defer proxy.closeFd(s);
        return r.read(c, out, null);
    }
};

fn has(hay: []const u8, needle: []const u8) !void {
    if (std.ascii.indexOfIgnoreCase(hay, needle) == null) {
        std.debug.print("missing {s} in:\n{s}\n", .{ needle, hay });
        return error.TestMissing;
    }
}

fn lacks(hay: []const u8, needle: []const u8) !void {
    if (std.ascii.indexOfIgnoreCase(hay, needle) != null) {
        std.debug.print("unexpected {s} in:\n{s}\n", .{ needle, hay });
        return error.TestUnexpected;
    }
}

test "preview io: the declared body goes up exactly, a pipelined request never does" {
    var r = try Rig.init();
    defer r.deinit();
    const c = try r.client("POST /x HTTP/1.1\r\nContent-Length: 10\r\n\r\nhell");
    defer proxy.closeFd(c);
    const s = try r.accept(r.up.fd);
    defer proxy.closeFd(s);
    var in: [1024]u8 = undefined;
    _ = try r.read(s, &in, "hell");
    try send(c, "oworldGET /second HTTP/1.1\r\n\r\n");
    var got: [1024]u8 = undefined;
    var n: usize = 0;
    while (n < 6) n += (try r.read(s, got[n..], "d")).len;
    try testing.expectEqualStrings("oworld", got[0..n]);
    try testing.expect(!readable(s, 50));
    try send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nETag: \"a\"\r\n" ++
        "Set-Cookie: a=1\r\nAccess-Control-Allow-Origin: *\r\nConnection: close, X-Nominated\r\nX-Nominated: 1\r\n" ++
        "Clear-Site-Data: \"*\"\r\nAlt-Svc: h3=\":1\"\r\nX-Accel-Redirect: /etc\r\nService-Worker-Allowed: /\r\n" ++
        "Report-To: {}\r\nCache-Control: public\r\nX-Powered-By: vite\r\n\r\nokEXTRA");
    var out: [4096]u8 = undefined;
    const res = try r.read(c, &out, null);
    try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, res, "\r\n\r\nok"));
    for ([_][]const u8{ "Content-Type: text/plain", "Content-Length: 2\r\n", "ETag: \"a\"", "X-Powered-By: vite", "Cache-Control: no-store", "Referrer-Policy: same-origin", "Cross-Origin-Resource-Policy: same-origin", "Cross-Origin-Opener-Policy: same-origin", "Origin-Agent-Cluster: ?1", "document-domain=()", "Connection: close" }) |want| try has(res, want);
    try has(res, "Set-Cookie: __Host-pk-a=1; Path=/; Secure\r\n");
    for ([_][]const u8{ "Access-Control", "X-Nominated", "Clear-Site-Data", "Alt-Svc", "X-Accel-Redirect", "Service-Worker", "Report-To", "public", "EXTRA" }) |bad| try lacks(res, bad);
    // The upstream connection is closed, with nothing more sent on it.
    try testing.expectEqualStrings("", try r.read(s, &in, null));
}

test "preview io: hostile responses are answered 502, nothing of them relayed" {
    var r = try Rig.init();
    defer r.deinit();
    const ok_head = "HTTP/1.1 200 OK\r\n";
    const hostile = [_][]const u8{
        "ICY 200 OK\r\n\r\nPWN",
        "HTTP/1.1 2000 OK\r\n\r\nPWN",
        "HTTP/1.1 099 no\r\n\r\nPWN",
        "HTTP/1.1 200 O\x01K\r\n\r\nPWN",
        ok_head ++ "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nPWN",
        ok_head ++ "Content-Length: 3\r\nContent-Length: 4\r\n\r\nPWN",
        ok_head ++ "Content-Length: 3, 3\r\n\r\nPWN",
        ok_head ++ "Transfer-Encoding: gzip\r\n\r\nPWN",
        ok_head ++ "X-A : b\r\n\r\nPWN",
        ok_head ++ "X-A: b\r\n folded\r\n\r\nPWN",
        ok_head ++ "X-A: b\nSet-Cookie: x\r\n\r\nPWN",
        ok_head ++ "X-A: b\rc\r\n\r\nPWN",
        ok_head ++ "X-A: b\x00\r\n\r\nPWN",
        ok_head ++ "no-colon\r\n\r\nPWN",
        ok_head ++ "Transfer-Encoding: chunked\r\n\r\nzz\r\nPWN",
        ok_head ++ "X: " ++ "a" ** (17 * 1024) ++ "\r\n\r\nPWN",
        ok_head ++ "X: 1\r\n" ** 101 ++ "\r\nPWN",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nPWN",
        "HTTP/1.1 200 OK\r\n",
    };
    var out: [4096]u8 = undefined;
    for (hostile) |h| {
        const res = try r.exchange("GET", h, &out);
        try has(res, "HTTP/1.1 502 ");
        try lacks(res, "PWN");
        try lacks(res, "Set-Cookie");
    }
}

test "preview io: chunked is reframed, EOF bodies too, HEAD 204 304 carry none" {
    var r = try Rig.init();
    defer r.deinit();
    var out: [4096]u8 = undefined;
    var res = try r.exchange("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Set-Cookie\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nSet-Cookie: t=1\r\n\r\njunk", &out);
    try has(res, "Transfer-Encoding: chunked\r\n");
    try testing.expect(std.mem.endsWith(u8, res, "\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"));
    try lacks(res, "Set-Cookie");
    res = try r.exchange("GET", "HTTP/1.0 200 OK\r\n\r\nplain", &out);
    try testing.expect(std.mem.endsWith(u8, res, "\r\n\r\n5\r\nplain\r\n0\r\n\r\n"));
    // A body cut short is not passed off as complete.
    res = try r.exchange("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", &out);
    try testing.expect(std.mem.endsWith(u8, res, "3\r\nabc\r\n"));
    res = try r.exchange("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nbody", &out);
    try has(res, "Content-Length: 9\r\n");
    try testing.expect(std.mem.endsWith(u8, res, "\r\n\r\n"));
    for ([_][]const u8{ "204 No Content", "304 Not Modified" }) |status| {
        var in: [128]u8 = undefined;
        res = try r.exchange("GET", try std.fmt.bufPrint(&in, "HTTP/1.1 {s}\r\n\r\nbody", .{status}), &out);
        try has(res, status);
        try testing.expect(std.mem.endsWith(u8, res, "\r\n\r\n"));
        try lacks(res, "Transfer-Encoding");
    }
    // An interim response is skipped.
    res = try r.exchange("GET", "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz", &out);
    try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 200 "));
}

test "preview io: server-sent events arrive before EOF, and drop ends the stream" {
    var r = try Rig.init();
    defer r.deinit();
    const c = try r.client("GET /events HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(c);
    const s = try r.accept(r.up.fd);
    defer proxy.closeFd(s);
    var in: [1024]u8 = undefined;
    _ = try r.read(s, &in, "\r\n\r\n");
    try send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n");
    var out: [4096]u8 = undefined;
    _ = try r.read(c, &out, "data: 1\n\n\r\n");
    try send(s, "9\r\ndata: 2\n\n\r\n");
    _ = try r.read(c, &out, "data: 2\n\n\r\n");
    r.svc.drop("other");
    try testing.expect(!readable(c, 50));
    r.svc.drop("demo");
    try testing.expectEqualStrings("", try r.read(c, &out, null));
}

const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
const ws_request = "GET /ws HTTP/1.1\r\nSec-WebSocket-Key: " ++ ws_key ++ "\r\n\r\n";
const ws_accept = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";

test "preview io: websocket pipes both ways, coalesced bytes kept" {
    var r = try Rig.init();
    defer r.deinit();
    const c = try r.client(ws_request ++ "early-frame");
    defer proxy.closeFd(c);
    const s = try r.accept(r.up.fd);
    defer proxy.closeFd(s);
    var in: [1024]u8 = undefined;
    const head = try r.read(s, &in, "\r\n\r\n");
    // Read-ahead waits for the 101.
    try lacks(head, "early-frame");
    try send(s, ws_accept ++ "Sec-WebSocket-Protocol: vite-hmr\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSet-Cookie: a=1\r\n\r\nhello");
    var out: [4096]u8 = undefined;
    const res = try r.read(c, &out, "hello");
    try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 101 "));
    try has(res, "Sec-WebSocket-Protocol: vite-hmr");
    try has(res, "Sec-WebSocket-Extensions: permessage-deflate");
    try has(res, "Upgrade: websocket");
    try lacks(res, "Set-Cookie");
    _ = try r.read(s, &in, "early-frame");
    try send(c, "ping");
    _ = try r.read(s, &in, "ping");
    try send(s, "pong");
    _ = try r.read(c, &out, "pong");
    _ = linux.shutdown(c, linux.SHUT.WR);
    try testing.expectEqualStrings("", try r.read(s, &in, null));
    try send(s, "last");
    _ = linux.shutdown(s, linux.SHUT.WR);
    try testing.expectEqualStrings("last", try r.read(c, &out, null));
}

test "preview io: a websocket upgrade with the wrong accept is refused" {
    var r = try Rig.init();
    defer r.deinit();
    const bad = [_][]const u8{
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAA\r\n\r\nPWN",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nPWN",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nPWN",
    };
    var out: [4096]u8 = undefined;
    for (bad) |response| {
        const c = try r.client(ws_request);
        defer proxy.closeFd(c);
        const s = try r.accept(r.up.fd);
        defer proxy.closeFd(s);
        var in: [1024]u8 = undefined;
        _ = try r.read(s, &in, "\r\n\r\n");
        try send(s, response);
        const res = try r.read(c, &out, null);
        try has(res, "HTTP/1.1 502 ");
        try lacks(res, "PWN");
    }
}

test "preview io: slow, oversized and surplus clients are bounded; deinit leaks no fd" {
    const before = openFds();
    {
        var r = try Rig.init();
        defer r.deinit();
        r.svc.limits.header_ms = 300;
        var out: [4096]u8 = undefined;
        {
            const c = try r.client("GET / HT");
            defer proxy.closeFd(c);
            const t0 = proxy.monoNs();
            try has(try r.read(c, &out, null), "HTTP/1.1 408 ");
            try testing.expect(proxy.monoNs() - t0 < 3 * std.time.ns_per_s);
        }
        {
            const c = try r.client("GET / HTTP/1.1\r\nX: " ++ "a" ** (16 * 1024));
            defer proxy.closeFd(c);
            try has(try r.read(c, &out, null), "HTTP/1.1 431 ");
        }
        {
            const c = try r.client("POST /login HTTP/1.1\r\n\r\nab");
            defer proxy.closeFd(c);
            r.pump();
            try send(c, "cd");
            try testing.expect(std.mem.endsWith(u8, try r.read(c, &out, null), "abcd"));
        }
        {
            const c = try r.client("GET /no HTTP/1.1\r\n\r\n");
            defer proxy.closeFd(c);
            try has(try r.read(c, &out, null), "HTTP/1.1 403 ");
        }
        // One stream per peck: the second is refused, another peck is not.
        r.svc.limits.per_peck = 1;
        r.svc.limits.queue = 0;
        const c1 = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(c1);
        const s1 = try r.accept(r.up.fd);
        defer proxy.closeFd(s1);
        const c2 = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(c2);
        try has(try r.read(c2, &out, null), "HTTP/1.1 503 ");
        const c3 = try r.client("GET /?id=b HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(c3);
        const s3 = try r.accept(r.up.fd);
        defer proxy.closeFd(s3);
        // Streams blocked on the dev server and a half-sent head are all
        // ended by deinit.
        try testing.expectEqual(@as(usize, 2), r.svc.live());
    }
    try testing.expectEqual(before, openFds());
}

test "preview io: dials the peck namespace's own loopback, IPv4 and IPv6 (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ready: [2]i32 = undefined;
    if (!ok(linux.pipe2(&ready, .{ .CLOEXEC = true }))) return error.Pipe;
    const pid_rc = linux.fork();
    if (pid_rc == 0) {
        if (!ok(linux.unshare(linux.CLONE.NEWNET))) linux.exit_group(1);
        _ = linux.write(ready[1], "k", 1);
        _ = linux.nanosleep(&.{ .sec = 30, .nsec = 0 }, null);
        linux.exit_group(0);
    }
    const pid: linux.pid_t = @intCast(pid_rc);
    proxy.closeFd(ready[1]);
    defer {
        proxy.closeFd(ready[0]);
        _ = linux.kill(pid, linux.SIG.KILL);
        var st: u32 = 0;
        _ = linux.waitpid(pid, &st, 0);
    }
    var byte: [1]u8 = undefined;
    if (linux.read(ready[0], &byte, 1) != 1) return error.NoNamespace;
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&path_buf, "/proc/{d}/ns/net", .{pid});
    const ns = proxy.NsId.ofPath(path).?;
    const nfd: fd_t = @intCast(linux.open(path, .{ .CLOEXEC = true }, 0));
    defer proxy.closeFd(nfd);
    var r = try Rig.init();
    defer r.deinit();
    test_host_socket = false;
    r.fake.netns_path = path;
    r.fake.ns = ns;

    const v4 = try proxy.socketInNetns(nfd, -1, .{ 127, 0, 0, 1 }, 5173, ns, true);
    defer proxy.closeFd(v4);
    const v6 = try proxy.dialSocketInNetns(nfd, -1, linux.AF.INET6, ns);
    defer proxy.closeFd(v6);
    var sa6: linux.sockaddr.in6 = .{ .port = std.mem.nativeToBig(u16, 5174), .flowinfo = 0, .addr = [_]u8{0} ** 15 ++ [_]u8{1}, .scope_id = 0 };
    try testing.expect(ok(linux.bind(v6, @ptrCast(&sa6), @sizeOf(linux.sockaddr.in6))));
    try testing.expect(ok(linux.listen(v6, 4)));

    var out: [4096]u8 = undefined;
    for ([_]struct { fd: fd_t, port: u16, family: Family }{ .{ .fd = v4, .port = 5173, .family = .ip4 }, .{ .fd = v6, .port = 5174, .family = .ip6 } }) |t| {
        r.fake.port = t.port;
        r.fake.family = t.family;
        const c = try r.client("GET / HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(c);
        const s = try r.accept(t.fd);
        defer proxy.closeFd(s);
        var in: [512]u8 = undefined;
        _ = try r.read(s, &in, "\r\n\r\n");
        try send(s, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ninside");
        try testing.expect(std.mem.endsWith(u8, try r.read(c, &out, null), "inside"));
    }
    // A namespace that is not the verified one is never dialled; and with no
    // listener inside, the host's own port is not a fallback.
    for ([_]?proxy.NsId{ proxy.NsId.ofPath("/proc/self/ns/net").?, ns }) |want| {
        r.fake.ns = want;
        r.fake.port = r.up.port;
        r.fake.family = .ip4;
        const c = try r.client("GET / HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(c);
        try has(try r.read(c, &out, null), "HTTP/1.1 502 ");
        try testing.expect(!readable(r.up.fd, 0));
    }
}

test "preview io: a silent dev server is answered 504, with or without a request body" {
    var r = try Rig.init();
    defer r.deinit();
    r.svc.limits.response_ms = 300;
    var out: [4096]u8 = undefined;
    for ([_][]const u8{ "GET / HTTP/1.1\r\n\r\n", "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody" }) |request| {
        const c = try r.client(request);
        defer proxy.closeFd(c);
        const s = try r.accept(r.up.fd);
        defer proxy.closeFd(s);
        try has(try r.read(c, &out, null), "HTTP/1.1 504 ");
    }
}

test "preview io: a peck dropped while the callback runs is not dialled" {
    const before = openFds();
    {
        var r = try Rig.init();
        defer r.deinit();
        r.fake.revoke = &r.svc;
        const c = try r.client("GET / HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(c);
        var out: [64]u8 = undefined;
        try testing.expectEqualStrings("", try r.read(c, &out, null));
        try testing.expectEqual(@as(usize, 0), r.svc.live());
        try testing.expect(!readable(r.up.fd, 0));
    }
    try testing.expectEqual(before, openFds());
}

test "preview io: a redirect to the dev server's own loopback keeps only its path" {
    var buf: [64]u8 = undefined;
    for ([_][2][]const u8{
        .{ "http://localhost:5173/a?b=1#c", "/a?b=1#c" },
        .{ "http://127.0.0.1:5173/", "/" },
        .{ "HTTP://LocalHost:5173", "/" },
        .{ "http://localhost:5173?x", "/?x" },
        .{ "http://localhost:5174/a", "http://localhost:5174/a" },
        .{ "http://localhost:51730/a", "http://localhost:51730/a" },
        .{ "https://localhost:5173/a", "https://localhost:5173/a" },
        .{ "http://localhost:5173.evil.test/a", "http://localhost:5173.evil.test/a" },
        .{ "http://localhost:5173@evil.test/a", "http://localhost:5173@evil.test/a" },
        .{ "http://localhost:5173//evil.test/a", "http://localhost:5173//evil.test/a" },
        .{ "http://localhost:5173/\\evil.test", "http://localhost:5173/\\evil.test" },
        .{ "https://example.com/a", "https://example.com/a" },
        .{ "/already/a/path", "/already/a/path" },
    }) |t| {
        const prefix, const rest = localRedirect(t[0], 5173, &buf);
        var out: [128]u8 = undefined;
        try testing.expectEqualStrings(t[1], try std.fmt.bufPrint(&out, "{s}{s}", .{ prefix, rest }));
    }
}

test "preview io: a request over the stream cap waits for a slot, and 503 only after the wait" {
    var r = try Rig.init();
    defer r.deinit();
    r.svc.limits.per_peck = 1;
    var out: [4096]u8 = undefined;
    const c1 = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(c1);
    const s1 = try r.accept(r.up.fd);
    defer proxy.closeFd(s1);
    const c2 = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(c2);
    for (0..20) |_| r.pump();
    try testing.expect(!readable(c2, 0) and !readable(r.up.fd, 0));
    try send(s1, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none");
    try has(try r.read(c1, &out, null), "one");
    const s2 = try r.accept(r.up.fd);
    defer proxy.closeFd(s2);
    // A third waits its time and is refused; a dropped peck's waiter is closed.
    r.svc.limits.queue_ms = 100;
    const c3 = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(c3);
    try has(try r.read(c3, &out, null), "HTTP/1.1 503 ");
    r.svc.limits.queue_ms = 10_000;
    const c4 = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(c4);
    for (0..20) |_| r.pump();
    r.svc.drop("a");
    try testing.expectEqual(@as(usize, 0), (try r.read(c4, &out, null)).len);
}

test "preview io: a dev server's cookies come back prefixed, by the host asked for, and bounded" {
    var r = try Rig.init();
    defer r.deinit();
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: sid=1; Domain=example.com\r\n" ++
        "set-cookie: __Host-pelican=evil; Path=/; Secure\r\nSet-Cookie: =__Host-pelican=x\r\nSet-Cookie2: old=1\r\n\r\nok";
    var out: [16 * 1024]u8 = undefined;
    for ([_][2][]const u8{
        .{ "web.preview.example.com", "__Host-pk-" },
        .{ "web-0123456789abcdef.localhost:41000", "pk-" },
        // Only a local host name is two labels.
        .{ "web.preview.localhost", "__Host-pk-" },
    }) |case| {
        var req: [128]u8 = undefined;
        const c = try r.client(try std.fmt.bufPrint(&req, "GET / HTTP/1.1\r\nHost: {s}\r\n\r\n", .{case[0]}));
        defer proxy.closeFd(c);
        const s = try r.accept(r.up.fd);
        var in: [1024]u8 = undefined;
        _ = try r.read(s, &in, "\r\n\r\n");
        try send(s, response);
        _ = linux.shutdown(s, linux.SHUT.WR);
        defer proxy.closeFd(s);
        const res = try r.read(c, &out, null);
        var want: [64]u8 = undefined;
        try has(res, try std.fmt.bufPrint(&want, "\r\nSet-Cookie: {s}sid=1", .{case[1]}));
        try has(res, try std.fmt.bufPrint(&want, "\r\nSet-Cookie: {s}__Host-pelican=evil", .{case[1]}));
        try testing.expectEqual(2, std.mem.count(u8, res, "Set-Cookie"));
        try lacks(res, "; Domain");
    }
    // Very many are cut off, and the response still arrives.
    const res = try r.exchange("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" ++ "Set-Cookie: a=1\r\n" ** 90 ++ "\r\nok", &out);
    try testing.expectEqual(max_cookies, std.mem.count(u8, res, "Set-Cookie: __Host-pk-a=1"));
    try testing.expect(std.mem.endsWith(u8, res, "\r\n\r\nok"));
}

test "preview io: a full table closes the oldest unanswered connection, not the newcomer" {
    var r = try Rig.init();
    defer r.deinit();
    r.svc.limits.heads = 2;
    var out: [4096]u8 = undefined;
    const silent = try r.client("G");
    defer proxy.closeFd(silent);
    r.pump();
    const half = try r.client("POST /login HTTP/1.1\r\n\r\nab");
    defer proxy.closeFd(half);
    r.pump();
    const new = try r.client("GET /no HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(new);
    try has(try r.read(new, &out, null), "HTTP/1.1 403 ");
    try testing.expectEqualStrings("", try r.read(silent, &out, null));
    try send(half, "cd");
    try has(try r.read(half, &out, null), "abcd");
    // Answered ones that linger make room too.
    r.svc.limits.heads = 1;
    const next = try r.client("GET /no HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(next);
    try has(try r.read(next, &out, null), "HTTP/1.1 403 ");

    // One that passed the gate is never closed for a newcomer.
    r.svc.limits.per_peck = 1;
    const running = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(running);
    const s1 = try r.accept(r.up.fd);
    defer proxy.closeFd(s1);
    const waiting = try r.client("GET /?id=a HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(waiting);
    for (0..20) |_| r.pump();
    for (0..4) |_| {
        const more = try r.client("GET /no HTTP/1.1\r\n\r\n");
        defer proxy.closeFd(more);
        try has(try r.read(more, &out, null), "HTTP/1.1 403 ");
    }
    try testing.expect(!readable(waiting, 0) and !readable(running, 0));
    try testing.expectEqual(@as(usize, 1), r.svc.live());
}

test "preview io: a full table gives up an answered connection before an unread one" {
    var r = try Rig.init();
    defer r.deinit();
    r.svc.limits.heads = 2;
    var out: [4096]u8 = undefined;
    // Two answered whose clients stay, so both linger.
    var old: [2]fd_t = @splat(-1);
    defer for (old) |fd| proxy.closeFd(fd);
    for (&old) |*fd| {
        fd.* = try r.client("GET /no HTTP/1.1\r\n\r\n");
        try has(try r.read(fd.*, &out, null), "HTTP/1.1 403 ");
    }
    // The later slot has the earlier deadline.
    const later = after(60_000);
    r.svc.conns[0].deadline = later;
    r.svc.conns[1].deadline = after(30_000);
    // Two newcomers at once, neither read when the second is accepted.
    var new: [2]fd_t = @splat(-1);
    defer for (new) |fd| proxy.closeFd(fd);
    new[0] = try r.client("GET /no HTTP/1.1\r\n\r\n");
    r.pump();
    try testing.expectEqual(later, r.svc.conns[0].deadline);
    new[1] = try r.client("GET /no HTTP/1.1\r\n\r\n");
    const third = try r.client("GET /no HTTP/1.1\r\n\r\n");
    defer proxy.closeFd(third);
    for ([_]fd_t{ new[0], new[1], third }) |fd| try has(try r.read(fd, &out, null), "HTTP/1.1 403 ");
}

test "preview io: one pump takes a whole backlog, up to sixteen batches" {
    var r = try Rig.init();
    defer r.deinit();
    _ = linux.listen(r.svc.listen_fd, 1024);
    // The count is what is under test here, however slow the machine.
    r.svc.limits.pump_ms = 60_000;
    var open: [16 * 32 + 8]fd_t = @splat(-1);
    defer for (open) |fd| proxy.closeFd(fd);
    for (&open) |*fd| fd.* = try r.client("GET /no HTTP/1.1\r\n\r\n");
    r.pump();
    var out: [1024]u8 = undefined;
    for (open[0 .. 16 * 32]) |fd| {
        try testing.expect(readable(fd, 1000));
        const n = linux.read(fd, &out, out.len);
        try testing.expect(ok(n));
        try has(out[0..n], "HTTP/1.1 403 ");
    }
    // The rest wait for the next one.
    for (open[16 * 32 ..]) |fd| try testing.expect(!readable(fd, 0));
    try has(try r.read(open[open.len - 1], &out, null), "HTTP/1.1 403 ");
}

test "preview io: a pump that has run long enough starts no further batch" {
    var r = try Rig.init();
    defer r.deinit();
    r.svc.limits.pump_ms = 0;
    var open: [40]fd_t = @splat(-1);
    defer for (open) |fd| proxy.closeFd(fd);
    for (&open) |*fd| fd.* = try r.client("GET /no HTTP/1.1\r\n\r\n");
    r.pump();
    for (open[0..32]) |fd| try testing.expect(readable(fd, 1000));
    for (open[32..]) |fd| try testing.expect(!readable(fd, 0));
}

test "preview io: connections waiting for a login body are capped, oldest first" {
    var r = try Rig.init();
    defer r.deinit();
    try testing.expectEqual(16, r.svc.limits.bodies);
    r.svc.limits.bodies = 2;
    var out: [4096]u8 = undefined;
    const head = try r.client("G");
    defer proxy.closeFd(head);
    var c: [3]fd_t = undefined;
    for (&c) |*fd| {
        fd.* = try r.client("POST /login HTTP/1.1\r\n\r\nab");
        for (0..5) |_| r.pump();
    }
    defer for (c) |fd| proxy.closeFd(fd);
    try testing.expectEqualStrings("", try r.read(c[0], &out, null));
    for (c[1..]) |fd| {
        try send(fd, "cd");
        try has(try r.read(fd, &out, null), "abcd");
    }
    // A head still arriving is not one of them.
    try testing.expect(!readable(head, 0));
}

test "preview io: two pecks cannot take every stream and waiting place" {
    // Any two stop short of both tables, whatever the order they fill in.
    const d: Limits = .{};
    try testing.expect(d.per_peck + d.spare_streams <= d.streams - d.spare_streams);
    try testing.expect(d.peck_queue + d.spare_queue <= d.queue - d.spare_queue);

    var r = try Rig.init();
    defer r.deinit();
    r.svc.limits.streams = 4;
    r.svc.limits.per_peck = 2;
    r.svc.limits.spare_streams = 1;
    r.svc.limits.queue = 4;
    r.svc.limits.peck_queue = 2;
    r.svc.limits.spare_queue = 1;
    var out: [4096]u8 = undefined;
    var open: [10]fd_t = @splat(-1);
    var up: [4]fd_t = @splat(-1);
    defer for (open ++ up) |fd| proxy.closeFd(fd);
    var n: usize = 0;
    var streams: usize = 0;
    const Want = enum { stream, wait, refused };
    for ([_]struct { []const u8, Want }{
        .{ "a", .stream }, .{ "a", .stream }, .{ "a", .wait },    .{ "a", .wait },   .{ "a", .refused },
        .{ "b", .stream }, .{ "b", .wait },   .{ "b", .refused },
        // Room is left for a third, running and waiting.
        .{ "c", .stream }, .{ "c", .wait },
    }) |step| {
        var req: [64]u8 = undefined;
        open[n] = try r.client(try std.fmt.bufPrint(&req, "GET /?id={s} HTTP/1.1\r\n\r\n", .{step[0]}));
        switch (step[1]) {
            .stream => {
                up[streams] = try r.accept(r.up.fd);
                streams += 1;
            },
            .wait => {
                for (0..20) |_| r.pump();
                try testing.expect(!readable(open[n], 0) and !readable(r.up.fd, 0));
            },
            .refused => try has(try r.read(open[n], &out, null), "HTTP/1.1 503 "),
        }
        n += 1;
    }
}
