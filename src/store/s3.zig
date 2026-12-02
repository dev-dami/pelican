//! s3: the S3-compatible StorageBackend (card p6-store, ADR 0002 §9).
//! AWS S3, MinIO, R2 and anything else speaking the S3 REST API.
//!
//! - Requests are signed with AWS Signature Version 4 (`sign`, checked
//!   against AWS's published examples in the tests below); the payload
//!   hash is the real SHA-256 of the body (never UNSIGNED-PAYLOAD).
//! - Objects over `part_size` (64 MiB by default) go up as a multipart
//!   upload in `part_size` parts; a failed multipart upload is aborted.
//! - https uses std's TLS client with the system CA bundle (the one the
//!   credential gateway loads); the name is resolved with the egress
//!   resolver (/etc/hosts, then resolv.conf). http:// is accepted only to a
//!   loopback endpoint (config validation): a local MinIO or the test mock.
//! - One connection per request (`Connection: close`), every socket wait
//!   bounded by `timeout_ms`.
//! - Credentials: a `[secrets.<name>]` with kind = "aws-keys" (value
//!   "<access key id>:<secret access key>") or a `credentials_file` in the
//!   AWS shared-credentials format; read when the backend is opened.
const std = @import("std");
const linux = std.os.linux;
const tls = std.crypto.tls;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const dns = @import("../egress/dns.zig");
const proxy = @import("../egress/proxy.zig");
const gateway = @import("../egress/gateway.zig");
const IpAddress = std.Io.net.IpAddress;

pub const Error = error{ OutOfMemory, NotFound, Unreachable, Timeout, Refused, BadResponse, IoFailed, NoSpaceLeft, Tls, BadConfig, TooLarge, Canceled };

pub const Creds = struct {
    access_key: []const u8,
    secret_key: []const u8,
};

// ---- SigV4 -----------------------------------------------------------------------------

pub const Header = struct { name: []const u8, value: []const u8 };

fn hex(out: []u8, in: []const u8) void {
    const digits = "0123456789abcdef";
    for (in, 0..) |b, i| {
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 15];
    }
}

pub fn sha256Hex(data: []const u8) [64]u8 {
    var d: [32]u8 = undefined;
    Sha256.hash(data, &d, .{});
    var out: [64]u8 = undefined;
    hex(&out, &d);
    return out;
}

fn hmac(key: []const u8, msg: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    HmacSha256.create(&out, msg, key);
    return out;
}

/// kSigning = HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), service), "aws4_request").
pub fn signingKey(secret: []const u8, date8: []const u8, region: []const u8, service: []const u8) [32]u8 {
    var kb: [160]u8 = undefined;
    const k0 = std.fmt.bufPrint(&kb, "AWS4{s}", .{secret}) catch unreachable;
    const kd = hmac(k0, date8);
    const kr = hmac(&kd, region);
    const ks = hmac(&kr, service);
    return hmac(&ks, "aws4_request");
}

/// RFC 3986 encoding as SigV4 wants it: unreserved kept, everything else
/// %XX (upper case); '/' kept only when `keep_slash` (an object path).
pub fn uriEncode(list: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8, keep_slash: bool) !void {
    for (s) |c| {
        const unreserved = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~';
        if (unreserved or (keep_slash and c == '/')) try list.append(a, c) else try list.print(a, "%{X:0>2}", .{c});
    }
}

pub const Query = struct { key: []const u8, value: []const u8 };

/// The canonical query string: keys and values encoded, sorted by key.
pub fn canonicalQuery(a: std.mem.Allocator, q: []const Query) ![]u8 {
    const enc = try a.alloc([2][]u8, q.len);
    for (q, 0..) |p, i| {
        var k: std.ArrayList(u8) = .empty;
        try uriEncode(&k, a, p.key, false);
        var v: std.ArrayList(u8) = .empty;
        try uriEncode(&v, a, p.value, false);
        enc[i] = .{ k.items, v.items };
    }
    std.mem.sort([2][]u8, enc, {}, struct {
        fn lt(_: void, x: [2][]u8, y: [2][]u8) bool {
            const o = std.mem.order(u8, x[0], y[0]);
            return o == .lt or (o == .eq and std.mem.lessThan(u8, x[1], y[1]));
        }
    }.lt);
    var out: std.ArrayList(u8) = .empty;
    for (enc, 0..) |kv, i| {
        if (i > 0) try out.append(a, '&');
        try out.print(a, "{s}={s}", .{ kv[0], kv[1] });
    }
    return out.items;
}

pub const Signed = struct {
    /// The full Authorization header value.
    authorization: []u8,
    signature: [64]u8,
    canonical_hash: [64]u8,
};

/// Sign one request. `headers`: lower-case names, trimmed values, every
/// header to be signed (host and x-amz-date at least), any order.
/// `uri`: the encoded path; `query`: the canonical query string.
pub fn sign(a: std.mem.Allocator, creds: Creds, amz_date: []const u8, region: []const u8, service: []const u8, method: []const u8, uri: []const u8, query: []const u8, headers: []const Header, payload_hash: []const u8) !Signed {
    const hs = try a.dupe(Header, headers);
    std.mem.sort(Header, hs, {}, struct {
        fn lt(_: void, x: Header, y: Header) bool {
            return std.mem.lessThan(u8, x.name, y.name);
        }
    }.lt);
    var signed_names: std.ArrayList(u8) = .empty;
    var cr: std.ArrayList(u8) = .empty;
    try cr.print(a, "{s}\n{s}\n{s}\n", .{ method, uri, query });
    for (hs, 0..) |h, i| {
        try cr.print(a, "{s}:{s}\n", .{ h.name, std.mem.trim(u8, h.value, " \t") });
        if (i > 0) try signed_names.append(a, ';');
        try signed_names.appendSlice(a, h.name);
    }
    try cr.print(a, "\n{s}\n{s}", .{ signed_names.items, payload_hash });
    const ch = sha256Hex(cr.items);
    const date8 = amz_date[0..8];
    const scope = try std.fmt.allocPrint(a, "{s}/{s}/{s}/aws4_request", .{ date8, region, service });
    const sts = try std.fmt.allocPrint(a, "AWS4-HMAC-SHA256\n{s}\n{s}\n{s}", .{ amz_date, scope, ch });
    const key = signingKey(creds.secret_key, date8, region, service);
    const sig_raw = hmac(&key, sts);
    var sig: [64]u8 = undefined;
    hex(&sig, &sig_raw);
    const auth = try std.fmt.allocPrint(a, "AWS4-HMAC-SHA256 Credential={s}/{s}, SignedHeaders={s}, Signature={s}", .{ creds.access_key, scope, signed_names.items, sig });
    return .{ .authorization = auth, .signature = sig, .canonical_hash = ch };
}

/// "YYYYMMDDTHHMMSSZ" for a Unix time.
pub fn amzDate(buf: *[16]u8, unix: i64) []const u8 {
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(@max(unix, 0)) };
    const day = es.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}Z", .{ yd.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute() }) catch unreachable;
}

// ---- credentials -----------------------------------------------------------------------

/// "<access key id>:<secret access key>" (the aws-keys secret value).
pub fn parseKeyPair(v: []const u8) ?Creds {
    const c = std.mem.indexOfScalar(u8, v, ':') orelse return null;
    const ak = std.mem.trim(u8, v[0..c], " \t");
    const sk = std.mem.trim(u8, v[c + 1 ..], " \t");
    if (ak.len == 0 or sk.len == 0 or ak.len > 128 or sk.len > 128) return null;
    return .{ .access_key = ak, .secret_key = sk };
}

/// AWS shared-credentials text: the `[default]` (or first) profile's
/// aws_access_key_id / aws_secret_access_key.
pub fn parseCredentialsFile(text: []const u8) ?Creds {
    return profileCreds(text, true) orelse profileCreds(text, false);
}

/// The keys of the `[default]` profile (`want_default`) or of the first
/// profile that has both (keys before any header count as a profile).
fn profileCreds(text: []const u8, want_default: bool) ?Creds {
    var ak: ?[]const u8 = null;
    var sk: ?[]const u8 = null;
    var is_default = false;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#' or line[0] == ';') continue;
        if (line[0] == '[') {
            if (ak != null and sk != null and (!want_default or is_default)) break;
            ak = null;
            sk = null;
            is_default = std.mem.eql(u8, line, "[default]");
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = std.mem.trim(u8, line[0..eq], " \t");
        const v = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (std.mem.eql(u8, k, "aws_access_key_id")) ak = v else if (std.mem.eql(u8, k, "aws_secret_access_key")) sk = v;
    }
    if (want_default and !is_default) return null;
    if (ak == null or sk == null or ak.?.len == 0 or sk.?.len == 0) return null;
    return .{ .access_key = ak.?, .secret_key = sk.? };
}

// ---- endpoint --------------------------------------------------------------------------

pub const Endpoint = struct {
    tls: bool,
    host: []const u8,
    port: u16,
    /// "host" or "host:port" as the Host header carries it.
    authority: []const u8,
};

pub fn parseEndpoint(s: []const u8) ?Endpoint {
    var rest = s;
    var is_tls = true;
    if (std.mem.startsWith(u8, rest, "https://")) {
        rest = rest["https://".len..];
    } else if (std.mem.startsWith(u8, rest, "http://")) {
        rest = rest["http://".len..];
        is_tls = false;
    } else return null;
    while (rest.len > 0 and rest[rest.len - 1] == '/') rest = rest[0 .. rest.len - 1];
    if (rest.len == 0 or std.mem.indexOfAny(u8, rest, "/?#@ \t") != null) return null;
    var host = rest;
    var port: u16 = if (is_tls) 443 else 80;
    if (rest[0] == '[') {
        const close = std.mem.indexOfScalar(u8, rest, ']') orelse return null;
        host = rest[1..close];
        if (close + 1 < rest.len) {
            if (rest[close + 1] != ':') return null;
            port = std.fmt.parseInt(u16, rest[close + 2 ..], 10) catch return null;
        }
    } else if (std.mem.lastIndexOfScalar(u8, rest, ':')) |c| {
        host = rest[0..c];
        port = std.fmt.parseInt(u16, rest[c + 1 ..], 10) catch return null;
    }
    if (host.len == 0 or port == 0) return null;
    return .{ .tls = is_tls, .host = host, .port = port, .authority = rest };
}

pub fn isLoopback(host: []const u8) bool {
    if (std.mem.eql(u8, host, "localhost") or std.mem.eql(u8, host, "::1")) return true;
    return std.mem.startsWith(u8, host, "127.");
}

/// A bucket name S3 accepts (3-63 of a-z 0-9 . -).
pub fn validBucket(b: []const u8) bool {
    if (b.len < 3 or b.len > 63) return false;
    for (b) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '.' or c == '-')) return false;
    return true;
}

// ---- connection --------------------------------------------------------------------------

const FdIo = struct {
    fd: i32,
    timeout_ms: i32,
    reader: std.Io.Reader,
    writer: std.Io.Writer,

    fn init(self: *FdIo, fd: i32, timeout_ms: i32, rbuf: []u8, wbuf: []u8) void {
        self.* = .{
            .fd = fd,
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
                .AGAIN => switch (proxy.waitIo(self.fd, linux.POLL.IN, -1, self.timeout_ms)) {
                    .ready => {},
                    else => return error.ReadFailed,
                },
                else => return error.ReadFailed,
            }
        }
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *FdIo = @alignCast(@fieldParentPtr("writer", w));
        if (!proxy.writeAllPoll(self.fd, w.buffer[0..w.end], -1, self.timeout_ms)) return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            if (!proxy.writeAllPoll(self.fd, d, -1, self.timeout_ms)) return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            if (!proxy.writeAllPoll(self.fd, last, -1, self.timeout_ms)) return error.WriteFailed;
            n += last.len;
        }
        return n;
    }
};

const tls_len = tls.Client.min_buffer_len;

const Conn = struct {
    fd: i32 = -1,
    fdio: FdIo = undefined,
    client: tls.Client = undefined,
    sock_in: [tls_len]u8 = undefined,
    sock_out: [tls_len]u8 = undefined,
    tls_in: [tls_len]u8 = undefined,
    tls_out: [tls_len]u8 = undefined,
    r: *std.Io.Reader = undefined,
    w: *std.Io.Writer = undefined,
};

// ---- the backend ---------------------------------------------------------------------------

pub const Options = struct {
    endpoint: []const u8,
    bucket: []const u8,
    region: []const u8,
    prefix: []const u8 = "",
    path_style: bool = false,
    part_size: u64 = 64 * 1024 * 1024,
    creds: Creds,
    timeout_ms: i32 = 30_000,
    /// For TLS (CA bundle, clock); null: https endpoints fail with error.Tls.
    io: ?std.Io = null,
};

pub const Stat = struct { size: u64 };
pub const Item = struct { key: []const u8, size: u64 };
pub const Page = struct { items: []const Item, next: ?[]const u8 };

pub const S3 = struct {
    gpa: std.mem.Allocator,
    o: Options,
    ep: Endpoint,
    /// Diagnostic of the last failure (status line or S3 error code), for messages.
    last_error: [160]u8 = undefined,
    last_error_len: usize = 0,
    /// The strings of `o` belong to this client (initOwned).
    owned: bool = false,
    /// Set by another thread to stop a transfer between parts (review
    /// r211): the multipart upload is aborted and the call fails Canceled.
    cancel: ?*const std.atomic.Value(bool) = null,

    /// The client set from `o`, whose strings it borrows (the caller keeps
    /// them alive; tests).
    pub fn init(gpa: std.mem.Allocator, o: Options) Error!S3 {
        const ep = parseEndpoint(o.endpoint) orelse return error.BadConfig;
        return .{ .gpa = gpa, .o = o, .ep = ep };
    }

    /// The client with deep copies (in `gpa`) of every string of `o`, the
    /// credentials included: it outlives the config it was built from (a
    /// reload frees the config arena; review r211). `deinit` frees them.
    pub fn initOwned(gpa: std.mem.Allocator, o: Options) Error!S3 {
        if (parseEndpoint(o.endpoint) == null) return error.BadConfig;
        var c = o;
        var done: usize = 0;
        const fields = .{ "endpoint", "bucket", "region", "prefix" };
        errdefer {
            inline for (fields, 0..) |f, i| if (i < done) gpa.free(@field(c, f));
        }
        inline for (fields) |f| {
            @field(c, f) = try gpa.dupe(u8, @field(o, f));
            done += 1;
        }
        const ak = try gpa.dupe(u8, o.creds.access_key);
        errdefer gpa.free(ak);
        const sk = try gpa.dupe(u8, o.creds.secret_key);
        c.creds = .{ .access_key = ak, .secret_key = sk };
        return .{ .gpa = gpa, .o = c, .ep = parseEndpoint(c.endpoint).?, .owned = true };
    }

    /// An independent copy (its own strings and error buffer), for a worker
    /// thread.
    pub fn clone(s: *const S3, gpa: std.mem.Allocator) Error!S3 {
        return initOwned(gpa, s.o);
    }

    pub fn deinit(s: *S3) void {
        if (!s.owned) return;
        std.crypto.secureZero(u8, @constCast(s.o.creds.secret_key));
        s.gpa.free(s.o.creds.access_key);
        s.gpa.free(s.o.creds.secret_key);
        s.gpa.free(s.o.endpoint);
        s.gpa.free(s.o.bucket);
        s.gpa.free(s.o.region);
        s.gpa.free(s.o.prefix);
        s.owned = false;
    }

    fn canceled(s: *const S3) bool {
        const c = s.cancel orelse return false;
        return c.load(.acquire);
    }

    pub fn lastError(s: *const S3) []const u8 {
        return s.last_error[0..s.last_error_len];
    }

    fn setError(s: *S3, comptime fmt: []const u8, args: anytype) void {
        const out = std.fmt.bufPrint(&s.last_error, fmt, args) catch s.last_error[0..0];
        s.last_error_len = out.len;
    }

    fn host(s: *const S3, a: std.mem.Allocator) ![]const u8 {
        if (s.o.path_style) return s.ep.authority;
        return std.fmt.allocPrint(a, "{s}.{s}", .{ s.o.bucket, s.ep.authority });
    }

    /// The encoded request path of `key` ("" = the bucket root).
    fn path(s: *const S3, a: std.mem.Allocator, key: ?[]const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        try out.append(a, '/');
        if (s.o.path_style) {
            try uriEncode(&out, a, s.o.bucket, false);
            if (key != null) try out.append(a, '/');
        }
        if (key) |k| {
            try uriEncode(&out, a, s.o.prefix, true);
            try uriEncode(&out, a, k, true);
        }
        return out.items;
    }

    fn connect(s: *S3, c: *Conn) Error!void {
        const connect_host = if (s.o.path_style) s.ep.host else blk: {
            // Virtual-hosted style resolves <bucket>.<host>.
            break :blk std.fmt.bufPrint(c.tls_out[0..256], "{s}.{s}", .{ s.o.bucket, s.ep.host }) catch return error.BadConfig;
        };
        var hb: [256]u8 = undefined;
        if (connect_host.len > hb.len) return error.BadConfig;
        @memcpy(hb[0..connect_host.len], connect_host);
        const h = hb[0..connect_host.len];
        var addrs: [16]IpAddress = undefined;
        const got = dns.resolve(h, s.ep.port, -1, @intCast(s.o.timeout_ms), .{}, &addrs) catch |e| {
            s.setError("cannot resolve {s} ({s})", .{ h, @errorName(e) });
            return if (e == error.Timeout) error.Timeout else error.Unreachable;
        };
        var timed_out = false;
        for (addrs[0..got]) |ad| {
            // http only to loopback, checked on the address connected to.
            if (!s.ep.tls and !addrIsLoopback(ad)) continue;
            switch (proxy.connectTo(ad, -1, s.o.timeout_ms)) {
                .fd => |f| {
                    c.fd = f;
                    break;
                },
                .timeout => timed_out = true,
                else => {},
            }
        }
        if (c.fd < 0) {
            s.setError("cannot connect to {s}:{d}", .{ h, s.ep.port });
            return if (timed_out) error.Timeout else error.Unreachable;
        }
        c.fdio.init(c.fd, s.o.timeout_ms, &c.sock_in, &c.sock_out);
        c.r = &c.fdio.reader;
        c.w = &c.fdio.writer;
        if (!s.ep.tls) return;
        const io = s.o.io orelse return error.Tls;
        const ca = gateway.caOptions(s.gpa, io) catch {
            s.setError("no system CA bundle for https", .{});
            return error.Tls;
        };
        var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
        gateway.fillEntropy(&entropy);
        c.client = tls.Client.init(&c.fdio.reader, &c.fdio.writer, .{
            .host = .{ .explicit = h },
            .ca = ca,
            .read_buffer = &c.tls_in,
            .write_buffer = &c.tls_out,
            .entropy = &entropy,
            .realtime_now = std.Io.Timestamp.now(io, .real),
            // Every response body is framed (Content-Length / chunked).
            .allow_truncation_attacks = true,
        }) catch |e| {
            s.setError("TLS handshake with {s} failed ({s})", .{ h, @errorName(e) });
            return error.Tls;
        };
        c.r = &c.client.reader;
        c.w = &c.client.writer;
    }

    const Body = union(enum) {
        none,
        bytes: []const u8,
        /// A range of a file.
        file: struct { fd: i32, off: u64, len: u64 },
    };

    const Sink = union(enum) {
        /// Collected (XML answers), capped at 1 MiB.
        mem,
        /// Streamed into a file (GET), at most `max` bytes (more: TooLarge,
        /// refused from Content-Length before any body byte is read).
        file: struct { fd: i32, max: u64 },
    };

    const Resp = struct {
        status: u16,
        body: []const u8 = "",
        etag: []const u8 = "",
        length: ?u64 = null,
        written: u64 = 0,
    };

    fn bodyHash(s: *S3, b: Body) Error![64]u8 {
        _ = s;
        switch (b) {
            .none => return sha256Hex(""),
            .bytes => |x| return sha256Hex(x),
            .file => |f| {
                var h = Sha256.init(.{});
                var buf: [64 * 1024]u8 = undefined;
                var off = f.off;
                var left = f.len;
                while (left > 0) {
                    const want: usize = @intCast(@min(left, buf.len));
                    const r = linux.pread(f.fd, &buf, want, @intCast(off));
                    if (linux.errno(r) == .INTR) continue;
                    if (linux.errno(r) != .SUCCESS or r == 0) return error.IoFailed;
                    h.update(buf[0..r]);
                    off += r;
                    left -= r;
                }
                var d: [32]u8 = undefined;
                h.final(&d);
                var out: [64]u8 = undefined;
                hex(&out, &d);
                return out;
            },
        }
    }

    /// One signed request on a fresh connection.
    fn request(s: *S3, a: std.mem.Allocator, method: []const u8, key: ?[]const u8, q: []const Query, body: Body, sink: Sink, head_only: bool) Error!Resp {
        const uri = try s.path(a, key);
        const query = try canonicalQuery(a, q);
        const hosth = try s.host(a);
        const ph = try s.bodyHash(body);
        var db: [16]u8 = undefined;
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.REALTIME, &ts);
        const date = amzDate(&db, ts.sec);
        const blen: u64 = switch (body) {
            .none => 0,
            .bytes => |x| x.len,
            .file => |f| f.len,
        };
        const hdrs = [_]Header{
            .{ .name = "host", .value = hosth },
            .{ .name = "x-amz-content-sha256", .value = &ph },
            .{ .name = "x-amz-date", .value = date },
        };
        const sg = sign(a, s.o.creds, date, s.o.region, "s3", method, uri, query, &hdrs, &ph) catch return error.OutOfMemory;
        const c = try s.gpa.create(Conn);
        defer s.gpa.destroy(c);
        c.* = .{};
        // Closed on every path, a failed TLS handshake included (r205).
        defer if (c.fd >= 0) {
            _ = linux.close(c.fd);
        };
        try s.connect(c);
        const w = c.w;
        const head = std.fmt.allocPrint(a, "{s} {s}{s}{s} HTTP/1.1\r\nHost: {s}\r\nx-amz-date: {s}\r\nx-amz-content-sha256: {s}\r\nAuthorization: {s}\r\nContent-Length: {d}\r\nUser-Agent: pelican\r\nConnection: close\r\n\r\n", .{
            method, uri, if (query.len > 0) "?" else "", query, hosth, date, ph, sg.authorization, blen,
        }) catch return error.OutOfMemory;
        w.writeAll(head) catch return s.ioFail("send");
        switch (body) {
            .none => {},
            .bytes => |x| w.writeAll(x) catch return s.ioFail("send"),
            .file => |f| {
                var buf: [64 * 1024]u8 = undefined;
                var off = f.off;
                var left = f.len;
                while (left > 0) {
                    const want: usize = @intCast(@min(left, buf.len));
                    const r = linux.pread(f.fd, &buf, want, @intCast(off));
                    if (linux.errno(r) == .INTR) continue;
                    if (linux.errno(r) != .SUCCESS or r == 0) return error.IoFailed;
                    if (s.canceled()) return error.Canceled;
                    w.writeAll(buf[0..r]) catch return s.ioFail("send");
                    off += r;
                    left -= r;
                }
            },
        }
        w.flush() catch return s.ioFail("send");
        if (s.ep.tls) c.fdio.writer.flush() catch return s.ioFail("send");
        return s.response(a, c.r, sink, head_only);
    }

    fn ioFail(s: *S3, what: []const u8) Error {
        s.setError("{s} to {s} failed (connection closed or timed out)", .{ what, s.ep.authority });
        return error.Unreachable;
    }

    fn response(s: *S3, a: std.mem.Allocator, r: *std.Io.Reader, sink: Sink, head_only: bool) Error!Resp {
        const status_line = (r.takeDelimiter('\n') catch return s.ioFail("read")) orelse return s.ioFail("read");
        if (status_line.len < 12 or !std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.BadResponse;
        var resp: Resp = .{ .status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.BadResponse };
        var chunked = false;
        var nhdr: u32 = 0;
        while (true) {
            const raw = (r.takeDelimiter('\n') catch return error.BadResponse) orelse return error.BadResponse;
            const line = std.mem.trimEnd(u8, raw, "\r");
            if (line.len == 0) break;
            nhdr += 1;
            if (nhdr > 100) return error.BadResponse;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = line[0..colon];
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                resp.length = std.fmt.parseInt(u64, val, 10) catch return error.BadResponse;
            } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                chunked = std.ascii.indexOfIgnoreCase(val, "chunked") != null;
            } else if (std.ascii.eqlIgnoreCase(name, "etag")) {
                resp.etag = try a.dupe(u8, val);
            }
        }
        if (head_only or resp.status == 204 or resp.status == 304) return resp;
        // An error answer always goes to memory (its XML says why).
        const to_file: ?i32 = if (resp.status / 100 == 2) switch (sink) {
            .file => |f| f.fd,
            .mem => null,
        } else null;
        var mem: std.ArrayList(u8) = .empty;
        // A file body is capped at what the caller admitted; an answer in
        // memory at 1 MiB.
        const cap: u64 = if (to_file != null) sink.file.max else 1 << 20;
        if (to_file != null) if (resp.length) |l| if (l > cap) {
            s.setError("object is {d} bytes, more than the {d} admitted", .{ l, cap });
            return error.TooLarge;
        };
        var buf: [64 * 1024]u8 = undefined;
        if (chunked) {
            while (true) {
                const lraw = (r.takeDelimiter('\n') catch return error.BadResponse) orelse return error.BadResponse;
                const lt = std.mem.trimEnd(u8, lraw, "\r");
                const semi = std.mem.indexOfScalar(u8, lt, ';') orelse lt.len;
                const n = std.fmt.parseInt(u64, std.mem.trim(u8, lt[0..semi], " "), 16) catch return error.BadResponse;
                if (n == 0) {
                    // Trailers to the blank line.
                    while (true) {
                        const tr = (r.takeDelimiter('\n') catch break) orelse break;
                        if (std.mem.trimEnd(u8, tr, "\r").len == 0) break;
                    }
                    break;
                }
                try s.copyBody(a, r, n, to_file, &mem, cap, &resp, &buf);
                _ = r.takeDelimiter('\n') catch return error.BadResponse;
            }
        } else if (resp.length) |n| {
            try s.copyBody(a, r, n, to_file, &mem, cap, &resp, &buf);
        } else {
            // Read to the close.
            while (true) {
                const n = r.readSliceShort(&buf) catch return s.ioFail("read");
                if (n == 0) break;
                try s.sinkBytes(a, buf[0..n], to_file, &mem, cap, &resp);
            }
        }
        resp.body = mem.items;
        if (resp.status / 100 != 2) {
            const code = xmlTag(resp.body, "Code") orelse "";
            const msg = xmlTag(resp.body, "Message") orelse "";
            s.setError("HTTP {d} {s}{s}{s}", .{ resp.status, code, if (msg.len > 0) ": " else "", msg[0..@min(msg.len, 80)] });
        }
        return resp;
    }

    fn copyBody(s: *S3, a: std.mem.Allocator, r: *std.Io.Reader, n: u64, to_file: ?i32, mem: *std.ArrayList(u8), cap: u64, resp: *Resp, buf: []u8) Error!void {
        var left = n;
        while (left > 0) {
            const want: usize = @intCast(@min(left, buf.len));
            r.readSliceAll(buf[0..want]) catch return s.ioFail("read");
            try s.sinkBytes(a, buf[0..want], to_file, mem, cap, resp);
            left -= want;
        }
    }

    fn sinkBytes(s: *S3, a: std.mem.Allocator, b: []const u8, to_file: ?i32, mem: *std.ArrayList(u8), cap: u64, resp: *Resp) Error!void {
        if (to_file) |fd| {
            if (s.canceled()) return error.Canceled;
            if (resp.written +| b.len > cap) {
                s.setError("object grew past the {d} bytes admitted", .{cap});
                return error.TooLarge;
            }
            var off: usize = 0;
            while (off < b.len) {
                const rc = linux.write(fd, b[off..].ptr, b.len - off);
                if (linux.errno(rc) == .INTR) continue;
                if (linux.errno(rc) == .NOSPC or linux.errno(rc) == .DQUOT) return error.NoSpaceLeft;
                if (linux.errno(rc) != .SUCCESS) return error.IoFailed;
                off += rc;
            }
            resp.written += b.len;
            return;
        }
        if (mem.items.len + b.len > cap) return error.BadResponse;
        try mem.appendSlice(a, b);
    }

    fn statusError(s: *S3, resp: Resp) Error {
        _ = s;
        return switch (resp.status) {
            404 => error.NotFound,
            401, 403 => error.Refused,
            else => error.BadResponse,
        };
    }

    // ---- operations ----

    pub fn put(s: *S3, key: []const u8, fd: i32, size: u64) Error!void {
        var ar = std.heap.ArenaAllocator.init(s.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        if (size <= s.o.part_size) {
            const resp = try s.request(a, "PUT", key, &.{}, .{ .file = .{ .fd = fd, .off = 0, .len = size } }, .mem, false);
            if (resp.status / 100 != 2) return s.statusError(resp);
            return;
        }
        // Multipart.
        const cr = try s.request(a, "POST", key, &.{.{ .key = "uploads", .value = "" }}, .none, .mem, false);
        if (cr.status / 100 != 2) return s.statusError(cr);
        const upload_id = xmlTag(cr.body, "UploadId") orelse return error.BadResponse;
        var etags: std.ArrayList([]const u8) = .empty;
        var off: u64 = 0;
        var part: u32 = 1;
        errdefer {
            var abar = std.heap.ArenaAllocator.init(s.gpa);
            defer abar.deinit();
            _ = s.request(abar.allocator(), "DELETE", key, &.{.{ .key = "uploadId", .value = upload_id }}, .none, .mem, false) catch {};
        }
        while (off < size) : (part += 1) {
            if (part > 10_000) return error.BadConfig;
            // Canceled (daemon stop): the errdefer aborts the upload.
            if (s.canceled()) return error.Canceled;
            const len = @min(s.o.part_size, size - off);
            var pb: [12]u8 = undefined;
            const pn = std.fmt.bufPrint(&pb, "{d}", .{part}) catch unreachable;
            const resp = try s.request(a, "PUT", key, &.{ .{ .key = "partNumber", .value = pn }, .{ .key = "uploadId", .value = upload_id } }, .{ .file = .{ .fd = fd, .off = off, .len = len } }, .mem, false);
            if (resp.status / 100 != 2) return s.statusError(resp);
            if (resp.etag.len == 0) return error.BadResponse;
            try etags.append(a, resp.etag);
            off += len;
        }
        var x: std.ArrayList(u8) = .empty;
        try x.appendSlice(a, "<CompleteMultipartUpload>");
        for (etags.items, 1..) |e, i| try x.print(a, "<Part><PartNumber>{d}</PartNumber><ETag>{s}</ETag></Part>", .{ i, e });
        try x.appendSlice(a, "</CompleteMultipartUpload>");
        const done = try s.request(a, "POST", key, &.{.{ .key = "uploadId", .value = upload_id }}, .{ .bytes = x.items }, .mem, false);
        if (done.status / 100 != 2) return s.statusError(done);
        // S3 may answer 200 with an <Error> body.
        if (std.mem.indexOf(u8, done.body, "<Error>") != null) {
            s.setError("complete multipart: {s}", .{xmlTag(done.body, "Code") orelse "error"});
            return error.BadResponse;
        }
    }

    /// The object's bytes into `fd` (at most `max`: TooLarge); returns how many.
    pub fn get(s: *S3, key: []const u8, fd: i32, max: u64) Error!u64 {
        var ar = std.heap.ArenaAllocator.init(s.gpa);
        defer ar.deinit();
        const resp = try s.request(ar.allocator(), "GET", key, &.{}, .none, .{ .file = .{ .fd = fd, .max = max } }, false);
        if (resp.status / 100 != 2) return s.statusError(resp);
        if (resp.length) |l| if (l != resp.written) return error.BadResponse;
        return resp.written;
    }

    pub fn stat(s: *S3, key: []const u8) Error!?Stat {
        var ar = std.heap.ArenaAllocator.init(s.gpa);
        defer ar.deinit();
        const resp = try s.request(ar.allocator(), "HEAD", key, &.{}, .none, .mem, true);
        if (resp.status == 404) return null;
        if (resp.status / 100 != 2) return s.statusError(resp);
        return .{ .size = resp.length orelse 0 };
    }

    pub fn delete(s: *S3, key: []const u8) Error!void {
        var ar = std.heap.ArenaAllocator.init(s.gpa);
        defer ar.deinit();
        const resp = try s.request(ar.allocator(), "DELETE", key, &.{}, .none, .mem, false);
        if (resp.status == 404 or resp.status / 100 == 2) return;
        return s.statusError(resp);
    }

    /// One page of keys under `prefix` (ListObjectsV2); `a` owns the result.
    pub fn list(s: *S3, a: std.mem.Allocator, prefix: []const u8, cursor: ?[]const u8) Error!Page {
        const full = try std.fmt.allocPrint(a, "{s}{s}", .{ s.o.prefix, prefix });
        var q: std.ArrayList(Query) = .empty;
        try q.append(a, .{ .key = "list-type", .value = "2" });
        try q.append(a, .{ .key = "prefix", .value = full });
        try q.append(a, .{ .key = "max-keys", .value = "1000" });
        if (cursor) |c| try q.append(a, .{ .key = "continuation-token", .value = c });
        const resp = try s.request(a, "GET", null, q.items, .none, .mem, false);
        if (resp.status / 100 != 2) return s.statusError(resp);
        var items: std.ArrayList(Item) = .empty;
        var rest = resp.body;
        while (std.mem.indexOf(u8, rest, "<Contents>")) |i| {
            const end = std.mem.indexOfPos(u8, rest, i, "</Contents>") orelse break;
            const blob = rest[i..end];
            rest = rest[end..];
            const k = xmlTag(blob, "Key") orelse continue;
            const key = try xmlUnescape(a, k);
            if (!std.mem.startsWith(u8, key, s.o.prefix)) continue;
            const size = std.fmt.parseInt(u64, xmlTag(blob, "Size") orelse "0", 10) catch 0;
            try items.append(a, .{ .key = key[s.o.prefix.len..], .size = size });
        }
        const truncated = std.mem.eql(u8, xmlTag(resp.body, "IsTruncated") orelse "false", "true");
        const next: ?[]const u8 = if (truncated) if (xmlTag(resp.body, "NextContinuationToken")) |n| try xmlUnescape(a, n) else null else null;
        return .{ .items = items.items, .next = next };
    }
};

fn addrIsLoopback(a: IpAddress) bool {
    return switch (a) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.eql(u8, &x.bytes, &([_]u8{0} ** 15 ++ [_]u8{1})),
    };
}

/// The text of the first <tag>…</tag> (no nesting, no attributes).
pub fn xmlTag(body: []const u8, tag: []const u8) ?[]const u8 {
    var ob: [64]u8 = undefined;
    var cb: [64]u8 = undefined;
    const open = std.fmt.bufPrint(&ob, "<{s}>", .{tag}) catch return null;
    const close = std.fmt.bufPrint(&cb, "</{s}>", .{tag}) catch return null;
    const i = std.mem.indexOf(u8, body, open) orelse return null;
    const j = std.mem.indexOfPos(u8, body, i + open.len, close) orelse return null;
    return body[i + open.len .. j];
}

fn xmlUnescape(a: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '&') {
            inline for (.{ .{ "&amp;", '&' }, .{ "&lt;", '<' }, .{ "&gt;", '>' }, .{ "&quot;", '"' }, .{ "&apos;", '\'' } }) |e| {
                if (std.mem.startsWith(u8, s[i..], e[0])) {
                    try out.append(a, e[1]);
                    i += e[0].len;
                    break;
                }
            } else {
                try out.append(a, '&');
                i += 1;
            }
            continue;
        }
        try out.append(a, s[i]);
        i += 1;
    }
    return out.items;
}

// ---- tests: AWS's published SigV4 examples -----------------------------------------------

const t = std.testing;

// docs.aws.amazon.com AmazonS3 "Signature Calculations for the Authorization
// Header: Transferring Payload in a Single Chunk" (sig-v4-header-based-auth):
// the example credentials, bucket and date used by every S3 example there.
const s3_ex_creds: Creds = .{ .access_key = "AKIAIOSFODNN7EXAMPLE", .secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" };
const s3_ex_date = "20130524T000000Z";
const empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

test "sigv4: AWS S3 example GET Object (Range header)" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const s = try sign(ar.allocator(), s3_ex_creds, s3_ex_date, "us-east-1", "s3", "GET", "/test.txt", "", &.{
        .{ .name = "host", .value = "examplebucket.s3.amazonaws.com" },
        .{ .name = "range", .value = "bytes=0-9" },
        .{ .name = "x-amz-content-sha256", .value = empty_hash },
        .{ .name = "x-amz-date", .value = s3_ex_date },
    }, empty_hash);
    try t.expectEqualStrings("7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972", &s.canonical_hash);
    try t.expectEqualStrings("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41", &s.signature);
    try t.expectEqualStrings("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41", s.authorization);
}

test "sigv4: AWS S3 example PUT Object" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ph = sha256Hex("Welcome to Amazon S3.");
    try t.expectEqualStrings("44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072", &ph);
    var uri: std.ArrayList(u8) = .empty;
    try uri.append(a, '/');
    try uriEncode(&uri, a, "test$file.text", true);
    try t.expectEqualStrings("/test%24file.text", uri.items);
    const s = try sign(a, s3_ex_creds, s3_ex_date, "us-east-1", "s3", "PUT", uri.items, "", &.{
        .{ .name = "date", .value = "Fri, 24 May 2013 00:00:00 GMT" },
        .{ .name = "host", .value = "examplebucket.s3.amazonaws.com" },
        .{ .name = "x-amz-date", .value = s3_ex_date },
        .{ .name = "x-amz-storage-class", .value = "REDUCED_REDUNDANCY" },
        .{ .name = "x-amz-content-sha256", .value = &ph },
    }, &ph);
    try t.expectEqualStrings("98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd", &s.signature);
}

test "sigv4: AWS S3 example GET Bucket Lifecycle and List Objects" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const hdrs = [_]Header{
        .{ .name = "host", .value = "examplebucket.s3.amazonaws.com" },
        .{ .name = "x-amz-content-sha256", .value = empty_hash },
        .{ .name = "x-amz-date", .value = s3_ex_date },
    };
    const q1 = try canonicalQuery(a, &.{.{ .key = "lifecycle", .value = "" }});
    try t.expectEqualStrings("lifecycle=", q1);
    const s1 = try sign(a, s3_ex_creds, s3_ex_date, "us-east-1", "s3", "GET", "/", q1, &hdrs, empty_hash);
    try t.expectEqualStrings("fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543", &s1.signature);
    const q2 = try canonicalQuery(a, &.{ .{ .key = "prefix", .value = "J" }, .{ .key = "max-keys", .value = "2" } });
    try t.expectEqualStrings("max-keys=2&prefix=J", q2);
    const s2 = try sign(a, s3_ex_creds, s3_ex_date, "us-east-1", "s3", "GET", "/", q2, &hdrs, empty_hash);
    try t.expectEqualStrings("34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7", &s2.signature);
}

test "sigv4: AWS general example (IAM ListUsers) signing key and signature" {
    // docs.aws.amazon.com/general "Examples of the complete Signature Version 4 signing process".
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const key = signingKey("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830", "us-east-1", "iam");
    var kh: [64]u8 = undefined;
    hex(&kh, &key);
    try t.expectEqualStrings("c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9", &kh);
    const s = try sign(ar.allocator(), .{ .access_key = "AKIDEXAMPLE", .secret_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" }, "20150830T123600Z", "us-east-1", "iam", "GET", "/", "Action=ListUsers&Version=2010-05-08", &.{
        .{ .name = "content-type", .value = "application/x-www-form-urlencoded; charset=utf-8" },
        .{ .name = "host", .value = "iam.amazonaws.com" },
        .{ .name = "x-amz-date", .value = "20150830T123600Z" },
    }, empty_hash);
    try t.expectEqualStrings("f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59", &s.canonical_hash);
    try t.expectEqualStrings("5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7", &s.signature);
}

test "s3: endpoint, credentials, dates, xml" {
    const e = parseEndpoint("https://s3.eu-central-1.amazonaws.com/").?;
    try t.expect(e.tls and e.port == 443);
    try t.expectEqualStrings("s3.eu-central-1.amazonaws.com", e.host);
    const l = parseEndpoint("http://127.0.0.1:9000").?;
    try t.expect(!l.tls and l.port == 9000 and isLoopback(l.host));
    try t.expectEqualStrings("127.0.0.1:9000", l.authority);
    try t.expect(parseEndpoint("ftp://x") == null);
    try t.expect(parseEndpoint("https://x/path") == null);
    const c = parseKeyPair("AKID:secret/x+y").?;
    try t.expectEqualStrings("secret/x+y", c.secret_key);
    try t.expect(parseKeyPair("nocolon") == null);
    const f = parseCredentialsFile("[other]\naws_access_key_id = O\naws_secret_access_key = OS\n[default]\naws_access_key_id = AK\naws_secret_access_key = SK\n").?;
    try t.expectEqualStrings("AK", f.access_key);
    try t.expectEqualStrings("SK", f.secret_key);
    var db: [16]u8 = undefined;
    try t.expectEqualStrings("20130524T000000Z", amzDate(&db, 1369353600));
    try t.expectEqualStrings("abc", xmlTag("<a><UploadId>abc</UploadId></a>", "UploadId").?);
    try t.expect(validBucket("pelican-test") and !validBucket("Bad_Bucket"));
}

// ---- r205 regressions: a loopback listener answering one canned reply ------------------

const Canned = struct {
    fd: i32,
    port: u16,
    reply: []const u8,
    th: ?std.Thread = null,

    fn start(reply: []const u8) !Canned {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.Socket;
        const fd: i32 = @intCast(rc);
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.Bind;
        if (linux.errno(linux.listen(fd, 4)) != .SUCCESS) return error.Listen;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        _ = linux.getsockname(fd, @ptrCast(&addr), &len);
        return .{ .fd = fd, .port = std.mem.bigToNative(u16, addr.port), .reply = reply };
    }

    fn serveOne(c: *Canned) void {
        const r = linux.accept4(c.fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(r) != .SUCCESS) return;
        const s: i32 = @intCast(r);
        defer _ = linux.close(s);
        var buf: [8192]u8 = undefined;
        var n: usize = 0;
        while (std.mem.indexOf(u8, buf[0..n], "\r\n\r\n") == null and n < buf.len) {
            const k = linux.read(s, buf[n..].ptr, buf.len - n);
            if (linux.errno(k) != .SUCCESS or k == 0) return;
            n += k;
        }
        var off: usize = 0;
        while (off < c.reply.len) {
            const k = linux.write(s, c.reply[off..].ptr, c.reply.len - off);
            if (linux.errno(k) != .SUCCESS) return;
            off += k;
        }
    }

    fn stop(c: *Canned) void {
        if (c.th) |th| th.join();
        _ = linux.close(c.fd);
    }
};

fn openFds() usize {
    const d = linux.open("/proc/self/fd", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(d) != .SUCCESS) return 0;
    defer _ = linux.close(@intCast(d));
    var buf: [8192]u8 align(8) = undefined;
    var count: usize = 0;
    while (true) {
        const n = linux.getdents64(@intCast(d), &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            count += 1;
            off += reclen;
        }
    }
    return count;
}

test "s3 r205: a failed TLS setup closes the socket" {
    var c = try Canned.start("");
    defer c.stop();
    var eb: [64]u8 = undefined;
    const ep = try std.fmt.bufPrint(&eb, "https://127.0.0.1:{d}", .{c.port});
    // No io: TLS cannot start after the TCP connect succeeded.
    var s = try S3.init(t.allocator, .{ .endpoint = ep, .bucket = "b", .region = "us-east-1", .path_style = true, .creds = .{ .access_key = "a", .secret_key = "s" }, .timeout_ms = 2000 });
    const before = openFds();
    for (0..5) |_| try t.expectError(error.Tls, s.stat("k"));
    try t.expectEqual(before, openFds());
}

test "s3 r205: GET is refused past the admitted size (Content-Length and streamed)" {
    const big = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" ++ ("x" ** 100);
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n" ++ ("y" ** 64) ++ "\r\n40\r\n" ++ ("y" ** 64) ++ "\r\n0\r\n\r\n";
    for ([_][]const u8{ big, chunked }) |reply| {
        var c = try Canned.start(reply);
        c.th = try std.Thread.spawn(.{}, Canned.serveOne, .{&c});
        defer c.stop();
        var eb: [64]u8 = undefined;
        const ep = try std.fmt.bufPrint(&eb, "http://127.0.0.1:{d}", .{c.port});
        var s = try S3.init(t.allocator, .{ .endpoint = ep, .bucket = "b", .region = "us-east-1", .path_style = true, .creds = .{ .access_key = "a", .secret_key = "s" }, .timeout_ms = 2000 });
        const out: i32 = @intCast(linux.memfd_create("get", 0));
        defer _ = linux.close(out);
        try t.expectError(error.TooLarge, s.get("k", out, 50));
        var stx: linux.Statx = undefined;
        _ = linux.statx(out, "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stx);
        try t.expect(stx.size <= 50);
    }
}

test "s3 r211: initOwned / clone keep their own copies of every config string" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    const a = ar.allocator();
    const o: Options = .{
        .endpoint = try a.dupe(u8, "http://127.0.0.1:9000"),
        .bucket = try a.dupe(u8, "bkt"),
        .region = try a.dupe(u8, "us-east-1"),
        .prefix = try a.dupe(u8, "pre/"),
        .creds = .{ .access_key = try a.dupe(u8, "AK"), .secret_key = try a.dupe(u8, "SK") },
    };
    var s = try S3.initOwned(t.allocator, o);
    defer s.deinit();
    var c = try s.clone(t.allocator);
    // The config arena goes (a reload): both clients keep working values.
    @memset(@constCast(o.bucket), 'X');
    ar.deinit();
    c.deinit();
    try t.expectEqualStrings("bkt", s.o.bucket);
    try t.expectEqualStrings("pre/", s.o.prefix);
    try t.expectEqualStrings("127.0.0.1", s.ep.host);
    try t.expectEqualStrings("SK", s.o.creds.secret_key);
    try t.expectError(error.BadConfig, S3.initOwned(t.allocator, .{ .endpoint = "ftp://x", .bucket = "b", .region = "r", .creds = .{ .access_key = "a", .secret_key = "s" } }));
}
