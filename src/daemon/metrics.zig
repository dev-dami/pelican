//! Card c4-top: daemon-side metrics. The Collector keeps O(1) counters fed
//! by the server (turn ended, queue wait at dispatch) and builds a
//! protocol.metrics.Snapshot on demand from backend status + list rows.
//! Nothing here runs per tick: the cost is paid only when a `metrics`
//! request or a scrape arrives (see the 1500-instance bench test).
//! Also: the `[metrics] listen` TCP socket and its tiny HTTP/1.0 parser,
//! host readings (/proc/meminfo, /proc/pressure), and the restart counter.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const config = @import("../config/root.zig");
const be = @import("backend.zig");
const pm = protocol.metrics;

/// Recent queue waits kept for p50/p95.
pub const ring_len = 1024;

const Seen = struct {
    kind: pm.Kind,
    tokens: u64,
    requests: u64,
    /// Wall ms of the last turn end seen by this daemon; 0 = none.
    last_turn_ms: i64,
    gen: u32,
};

pub const Collector = struct {
    gpa: std.mem.Allocator,
    counters: pm.Counters = .{},
    ring: [ring_len]u32 = @splat(0),
    ring_n: usize = 0,
    ring_i: usize = 0,
    /// Per instance name (gpa keys): last gateway totals, so a destroyed
    /// instance's tokens move to `retired` and the totals never go down.
    seen: std.StringHashMapUnmanaged(Seen) = .empty,
    retired_tokens: [pm.n_kinds]u64 = @splat(0),
    retired_requests: [pm.n_kinds]u64 = @splat(0),
    gen: u32 = 0,
    restarts: u64 = 0,
    per_instance: bool = false,

    pub fn init(gpa: std.mem.Allocator) Collector {
        return .{ .gpa = gpa };
    }

    pub fn deinit(c: *Collector) void {
        var it = c.seen.keyIterator();
        while (it.next()) |k| c.gpa.free(k.*);
        c.seen.deinit(c.gpa);
    }

    /// A queued turn started after waiting `waited_ms` (0 for a turn that
    /// started at once).
    pub fn turnStarted(c: *Collector, waited_ms: u64) void {
        var b: usize = pm.wait_buckets_ms.len;
        for (pm.wait_buckets_ms, 0..) |ub, i| if (waited_ms <= ub) {
            b = i;
            break;
        };
        c.counters.wait_buckets[b] += 1;
        c.counters.wait_sum_ms +|= waited_ms;
        c.counters.wait_count += 1;
        c.ring[c.ring_i] = @intCast(@min(waited_ms, std.math.maxInt(u32)));
        c.ring_i = (c.ring_i + 1) % ring_len;
        c.ring_n = @min(c.ring_n + 1, ring_len);
    }

    /// A turn ended. `kind` from its result ("" = unknown: taken from the
    /// last snapshot that saw the instance).
    pub fn turnEnded(c: *Collector, name: []const u8, kind: []const u8, result: pm.TurnResult, wall_ms: i64) void {
        var k: pm.Kind = if (kind.len > 0) pm.Kind.of(kind) else .other;
        if (c.seen.getPtr(name)) |s| {
            if (kind.len == 0) k = s.kind;
            s.last_turn_ms = wall_ms;
        } else if (c.gpa.dupe(u8, name)) |key| {
            c.seen.put(c.gpa, key, .{ .kind = k, .tokens = 0, .requests = 0, .last_turn_ms = wall_ms, .gen = c.gen }) catch c.gpa.free(key);
        } else |_| {}
        c.counters.turns[@intFromEnum(k)][@intFromEnum(result)] += 1;
    }

    /// Classify a finished turn from the server's view and the backend's
    /// final answer.
    pub fn classify(end: be.TurnEnd, result: be.Outcome(std.json.Value)) struct { pm.TurnResult, []const u8 } {
        const kind: []const u8 = switch (result) {
            .ok => |v| protocol.getStr(v, "agent") orelse "",
            .fail => "",
        };
        if (end.timed_out) return .{ .timeout, kind };
        if (end.cancelled) return .{ .cancelled, kind };
        return switch (result) {
            .ok => |v| .{ if (protocol.getBool(v, "ok") orelse false) .ok else .failed, kind },
            .fail => .{ .@"error", kind },
        };
    }

    pub const Input = struct {
        status: be.Status,
        /// All instances (host-wide numbers count every one).
        rows: []const be.InstanceRow,
        /// Parallel to rows: owner uid (null = unknown) and whether the
        /// caller may see the row.
        owners: []const ?u32,
        visible: []const bool,
        /// false: no rows in the snapshot at all (counts only), e.g. the
        /// unauthenticated scrape or `metrics` with rows=false.
        with_rows: bool = true,
        /// host_totals_for_owners = false and a non-admin caller: totals
        /// over the visible rows only, host-wide numbers left out.
        scoped: bool = false,
        /// Instances with a live turn now, and queued turns (name, age).
        live: []const []const u8,
        queued: []const Queued,
        host: pm.Host = .{},
        now_wall_ms: i64,
        uptime_ms: u64,
    };
    pub const Queued = struct { name: []const u8, age_ms: u64 };

    /// Build the snapshot. O(rows + live + queued + ring); allocations in
    /// `a` (the request arena) except the `seen` map.
    pub fn build(c: *Collector, a: std.mem.Allocator, in: Input) error{OutOfMemory}!pm.Snapshot {
        var s = try c.buildAll(a, in);
        if (in.scoped) scope(&s, in);
        return s;
    }

    /// Keep only what the caller's own instances account for.
    fn scope(s: *pm.Snapshot, in: Input) void {
        var own_live: u32 = 0;
        var own_queued: u32 = 0;
        for (in.live) |n| own_live += @intFromBool(visibleName(in, n));
        for (in.queued) |q| own_queued += @intFromBool(visibleName(in, q.name));
        const keep_uptime = s.host.uptime_ms;
        const keep_restarts = s.host.restarts;
        const keep_limit = s.host.turn_limit;
        s.host = .{ .uptime_ms = keep_uptime, .restarts = keep_restarts, .turn_limit = keep_limit, .live_turns = own_live, .queued_turns = own_queued };
        var n: u32 = 0;
        for (in.visible) |v| n += @intFromBool(v);
        s.host.instances = n;
        const tok = s.counters.tokens;
        const req = s.counters.requests;
        s.counters = .{};
        s.counters.tokens = tok;
        s.counters.requests = req;
        s.hidden = 0;
        s.scoped = true;
    }

    fn visibleName(in: Input, name: []const u8) bool {
        for (in.rows, 0..) |r, i| if (std.mem.eql(u8, r.name, name)) return in.visible[i];
        return false;
    }

    fn buildAll(c: *Collector, a: std.mem.Allocator, in: Input) error{OutOfMemory}!pm.Snapshot {
        var s: pm.Snapshot = .{ .now_ms = in.now_wall_ms, .per_instance = c.per_instance };
        s.host = in.host;
        s.host.budget = in.status.budget;
        s.host.used = in.status.used;
        s.host.storage_used = in.status.storage_used;
        s.host.storage_limit = in.status.storage_limit;
        if (in.status.scheduler) |sc| {
            s.sched_policy = sc.policy;
            s.sched_external = sc.external;
            s.sched_accepted = sc.accepted;
            s.sched_refused = sc.refused;
        }
        if (in.status.gc) |g| {
            s.gc_reported = true;
            s.gc_files_total = g.files_total;
            s.gc_bytes_total = g.bytes_total;
            s.gc_last_ms = @intCast(@max(g.last_ms, 0));
        }
        s.host.instances = @intCast(in.rows.len);
        s.host.uptime_ms = in.uptime_ms;
        s.host.restarts = c.restarts;
        s.host.live_turns = @intCast(in.live.len);
        s.host.queued_turns = @intCast(in.queued.len);
        if (in.status.turns) |t| {
            s.host.turn_limit = t.limit;
            s.host.live_turns = @max(s.host.live_turns, t.live);
        }
        // p50/p95: recent dispatches plus the ages of turns still waiting.
        const nq = @min(in.queued.len, ring_len);
        const xs = try a.alloc(u64, c.ring_n + nq);
        for (c.ring[0..c.ring_n], 0..) |x, i| xs[i] = x;
        for (in.queued[0..nq], 0..) |q, i| xs[c.ring_n + i] = q.age_ms;
        s.host.wait_p50_ms = pm.percentile(xs, 50);
        s.host.wait_p95_ms = pm.percentile(xs, 95);

        var busy: std.StringHashMapUnmanaged(pm.State) = .empty;
        try busy.ensureTotalCapacity(a, @intCast(in.live.len + in.queued.len));
        for (in.queued) |q| busy.putAssumeCapacity(q.name, .queued);
        for (in.live) |n| busy.putAssumeCapacity(n, .turn);

        c.gen +%= 1;
        var live_tokens: [pm.n_kinds]u64 = @splat(0);
        var live_requests: [pm.n_kinds]u64 = @splat(0);
        var own_tokens: [pm.n_kinds]u64 = @splat(0);
        var own_requests: [pm.n_kinds]u64 = @splat(0);
        var states: [pm.n_states]u64 = @splat(0);
        var today: u64 = 0;
        var nvis: usize = 0;
        for (in.visible) |v| nvis += @intFromBool(v);
        const rows = try a.alloc(pm.Row, if (in.with_rows) nvis else 0);
        var n: usize = 0;
        for (in.rows, 0..) |r, i| {
            const k = pm.Kind.of(r.agent);
            const tokens = r.agent_input_tokens +| r.agent_output_tokens;
            live_tokens[@intFromEnum(k)] +|= tokens;
            live_requests[@intFromEnum(k)] +|= r.agent_requests;
            const counted = !in.scoped or in.visible[i];
            if (counted) {
                states[@intFromEnum(stateOf(r, busy.get(r.name)))] += 1;
                today +|= r.agent_day_tokens;
                own_tokens[@intFromEnum(k)] +|= tokens;
                own_requests[@intFromEnum(k)] +|= r.agent_requests;
            }
            var last_turn: i64 = r.last_active_ms;
            if (c.seen.getPtr(r.name)) |sn| {
                // Same name, smaller totals: a new instance replaced it.
                if (tokens < sn.tokens or r.agent_requests < sn.requests) c.retire(sn);
                sn.* = .{ .kind = k, .tokens = tokens, .requests = r.agent_requests, .last_turn_ms = sn.last_turn_ms, .gen = c.gen };
                last_turn = @max(last_turn, sn.last_turn_ms);
            } else if (c.gpa.dupe(u8, r.name)) |key| {
                c.seen.put(c.gpa, key, .{ .kind = k, .tokens = tokens, .requests = r.agent_requests, .last_turn_ms = 0, .gen = c.gen }) catch c.gpa.free(key);
            } else |_| {}
            if (!in.visible[i] or !in.with_rows) continue;
            rows[n] = .{
                .name = r.name,
                .owner = in.owners[i] orelse 0,
                .kind = r.agent,
                .state = stateOf(r, busy.get(r.name)),
                .mem = r.memory_current,
                .mem_max = r.memory_max,
                .cpu_usec = r.cpu_usec,
                .storage = r.storage_used,
                .storage_max = r.storage_max,
                .tokens_today = r.agent_day_tokens,
                .tokens_in = r.agent_input_tokens,
                .tokens_out = r.agent_output_tokens,
                .requests = r.agent_requests,
                .last_turn_ms = last_turn,
            };
            n += 1;
        }
        // Instances gone since the last snapshot: keep their totals.
        var it = c.seen.iterator();
        var gone: std.ArrayList([]const u8) = .empty;
        while (it.next()) |e| if (e.value_ptr.gen != c.gen) {
            c.retire(e.value_ptr);
            try gone.append(a, e.key_ptr.*);
        };
        for (gone.items) |key| {
            _ = c.seen.remove(key);
            c.gpa.free(key);
        }
        for (0..pm.n_kinds) |k| {
            // Scoped: the caller's live instances only (retired totals are
            // host-wide history).
            s.counters.tokens[k] = if (in.scoped) own_tokens[k] else c.retired_tokens[k] +| live_tokens[k];
            s.counters.requests[k] = if (in.scoped) own_requests[k] else c.retired_requests[k] +| live_requests[k];
        }
        s.states = states;
        s.tokens_today = today;
        const tok = s.counters.tokens;
        const req = s.counters.requests;
        s.counters = c.counters;
        s.counters.tokens = tok;
        s.counters.requests = req;
        s.rows = rows[0..n];
        s.hidden = @intCast(in.rows.len - nvis);
        return s;
    }

    fn retire(c: *Collector, sn: *Seen) void {
        c.retired_tokens[@intFromEnum(sn.kind)] +|= sn.tokens;
        c.retired_requests[@intFromEnum(sn.kind)] +|= sn.requests;
        sn.tokens = 0;
        sn.requests = 0;
    }
};

/// The state `top` shows: storage stops first (they explain everything
/// else), then a live or queued turn, then the lifecycle state.
pub fn stateOf(r: be.InstanceRow, busy: ?pm.State) pm.State {
    if (std.mem.eql(u8, r.storage_action, "frozen")) return .frozen_storage;
    if (std.mem.eql(u8, r.storage_action, "evicted")) return .evicted;
    if (busy) |b| return b;
    const eq = std.mem.eql;
    if (eq(u8, r.state, "active")) return .running;
    if (eq(u8, r.state, "evicted")) return .hibernated;
    if (eq(u8, r.state, "queued")) return .queued;
    if (eq(u8, r.state, "launch_failed")) return .failed;
    return .idle;
}

// ---- host readings ----

fn readSmall(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const k = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(k) != .SUCCESS or k == 0) break;
        n += k;
    }
    return buf[0..n];
}

/// `Key:   123 kB` from /proc/meminfo, in bytes.
pub fn meminfoKey(text: []const u8, key: []const u8) ?u64 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (!std.mem.startsWith(u8, line, key) or line.len <= key.len or line[key.len] != ':') continue;
        var f = std.mem.tokenizeScalar(u8, line[key.len + 1 ..], ' ');
        const v = std.fmt.parseInt(u64, f.next() orelse return null, 10) catch return null;
        const unit = f.next() orelse "";
        return if (std.mem.eql(u8, unit, "kB")) v * 1024 else v;
    }
    return null;
}

/// `some avg10=1.23 ...` -> 1.23; NaN when absent.
pub fn psiSome(text: []const u8) f64 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (!std.mem.startsWith(u8, line, "some ")) continue;
        const i = std.mem.indexOf(u8, line, "avg10=") orelse return std.math.nan(f64);
        var end = i + 6;
        while (end < line.len and line[end] != ' ') end += 1;
        return std.fmt.parseFloat(f64, line[i + 6 .. end]) catch std.math.nan(f64);
    }
    return std.math.nan(f64);
}

/// Host memory, swap and PSI (4 small /proc reads).
pub fn readHost() pm.Host {
    var h: pm.Host = .{};
    var b: [4096]u8 = undefined;
    if (readSmall("/proc/meminfo", &b)) |t| {
        h.mem_total = meminfoKey(t, "MemTotal") orelse 0;
        h.mem_available = meminfoKey(t, "MemAvailable") orelse 0;
        h.swap_total = meminfoKey(t, "SwapTotal") orelse 0;
        h.swap_used = h.swap_total -| (meminfoKey(t, "SwapFree") orelse h.swap_total);
    }
    var pb: [256]u8 = undefined;
    if (readSmall("/proc/pressure/cpu", &pb)) |t| h.psi_cpu = psiSome(t);
    if (readSmall("/proc/pressure/memory", &pb)) |t| h.psi_mem = psiSome(t);
    if (readSmall("/proc/pressure/io", &pb)) |t| h.psi_io = psiSome(t);
    return h;
}

// ---- restart counter ----

/// The largest daemon.starts accepted (a longer number is a bad file).
const max_starts_digits = 20;

/// Count this start in `<data_dir>/daemon.starts`; returns restarts (starts
/// minus the first). Never blocks startup: the file is opened O_NOFOLLOW |
/// O_NONBLOCK, must be a regular file owned by the daemon user with mode
/// 0600 holding one decimal number; anything else is reset to 1 and
/// `warn` says why. The new count goes to a temp file, fsync, rename.
/// Saturates at maxInt(u64). 0 if the file cannot be kept at all.
pub fn bumpRestarts(data_dir: []const u8, warn: *?[]const u8) u64 {
    warn.* = null;
    var pb: [4096]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "{s}/daemon.starts", .{data_dir}) catch return 0;
    var prev: u64 = 0;
    switch (readStarts(path)) {
        .missing => {},
        .ok => |n| prev = n,
        .bad => |why| warn.* = why,
    }
    const starts = prev +| 1;
    var tb: [4096]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&tb, "{s}/.daemon.starts.tmp", .{data_dir}) catch return starts - 1;
    if (!writeAtomic(tmp, path, starts)) {
        if (warn.* == null) warn.* = "cannot write daemon.starts; the restart counter is not kept";
    }
    return starts - 1;
}

const Starts = union(enum) { missing, ok: u64, bad: []const u8 };

fn readStarts(path: [*:0]const u8) Starts {
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return .missing,
        .LOOP => return .{ .bad = "daemon.starts is a symlink; reset to 1" },
        else => return .{ .bad = "daemon.starts is unreadable; reset to 1" },
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &st)) != .SUCCESS)
        return .{ .bad = "daemon.starts: cannot stat; reset to 1" };
    if (!linux.S.ISREG(st.mode)) return .{ .bad = "daemon.starts is not a regular file; reset to 1" };
    if (st.uid != linux.geteuid()) return .{ .bad = "daemon.starts is not owned by the daemon user; reset to 1" };
    if (st.mode & 0o777 != 0o600) return .{ .bad = "daemon.starts mode is not 0600; reset to 1" };
    if (st.size > max_starts_digits + 2) return .{ .bad = "daemon.starts is too large; reset to 1" };
    var b: [max_starts_digits + 2]u8 = undefined;
    var n: usize = 0;
    while (n < b.len) {
        const k = linux.read(fd, b[n..].ptr, b.len - n);
        switch (linux.errno(k)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return .{ .bad = "daemon.starts: read failed; reset to 1" },
        }
        if (k == 0) break;
        n += k;
    }
    const t = std.mem.trimEnd(u8, b[0..n], "\n");
    if (t.len == 0 or t.len > max_starts_digits) return .{ .bad = "daemon.starts does not hold a number; reset to 1" };
    for (t) |ch| if (!std.ascii.isDigit(ch)) return .{ .bad = "daemon.starts does not hold a number; reset to 1" };
    // 20 digits may still overflow u64: saturate.
    return .{ .ok = std.fmt.parseInt(u64, t, 10) catch std.math.maxInt(u64) };
}

fn writeAtomic(tmp: [*:0]const u8, path: [*:0]const u8, v: u64) bool {
    _ = linux.unlink(tmp);
    const r = linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0o600);
    if (linux.errno(r) != .SUCCESS) return false;
    const fd: i32 = @intCast(r);
    var ok = false;
    defer {
        _ = linux.close(fd);
        if (!ok) _ = linux.unlink(tmp);
    }
    // umask may have narrowed it; 0600 exactly.
    _ = linux.fchmod(fd, 0o600);
    var b: [32]u8 = undefined;
    const text = std.fmt.bufPrint(&b, "{d}\n", .{v}) catch return false;
    var off: usize = 0;
    while (off < text.len) {
        const k = linux.write(fd, text[off..].ptr, text.len - off);
        switch (linux.errno(k)) {
            .SUCCESS => off += k,
            .INTR => continue,
            else => return false,
        }
    }
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return false;
    if (linux.errno(linux.rename(tmp, path)) != .SUCCESS) return false;
    ok = true;
    return true;
}

// ---- scrape token ----

/// Read `[metrics] token_file` like a credential: O_NOFOLLOW, a regular
/// file owned by the daemon user, no group/other access, at most 4 KiB, one
/// non-empty line. Returns its SHA-256: the daemon keeps only the hash and
/// compares hashes in constant time.
pub fn readToken(path: []const u8) error{ TokenUnreadable, TokenUnsafe, TokenEmpty }![32]u8 {
    var pb: [4097]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch return error.TokenUnreadable;
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .LOOP => return error.TokenUnsafe,
        else => return error.TokenUnreadable,
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &st)) != .SUCCESS)
        return error.TokenUnreadable;
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o077 != 0) return error.TokenUnsafe;
    var b: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &b);
    if (st.size > b.len) return error.TokenUnsafe;
    var n: usize = 0;
    while (n < b.len) {
        const k = linux.read(fd, b[n..].ptr, b.len - n);
        switch (linux.errno(k)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.TokenUnreadable,
        }
        if (k == 0) break;
        n += k;
    }
    const t = std.mem.trim(u8, b[0..n], " \t\r\n");
    if (t.len == 0) return error.TokenEmpty;
    for (t) |ch| if (ch < 0x21 or ch > 0x7e) return error.TokenEmpty;
    return tokenHash(t);
}

pub fn tokenHash(t: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(t, &h, .{});
    return h;
}

/// Constant time in the token (both sides hashed to 32 bytes first, so
/// neither content nor length leaks through timing).
pub fn tokenMatches(want: [32]u8, got: []const u8) bool {
    return std.crypto.timing_safe.eql([32]u8, want, tokenHash(got));
}

// ---- the [metrics] listen endpoint ----

/// Bind + listen (non-blocking, CLOEXEC, SO_REUSEADDR) on a parsed
/// `metrics.listen`.
pub fn listenTcp(addr: config.listen.Addr) !i32 {
    const fam: u32 = if (addr.v6) linux.AF.INET6 else linux.AF.INET;
    const r = linux.socket(fam, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    errdefer _ = linux.close(fd);
    const one: c_int = 1;
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&one), @sizeOf(c_int));
    const port_be = std.mem.nativeToBig(u16, addr.port);
    const br = if (addr.v6) blk: {
        var sa: linux.sockaddr.in6 = .{ .port = port_be, .flowinfo = 0, .addr = addr.ip, .scope_id = 0 };
        break :blk linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in6));
    } else blk: {
        var sa: linux.sockaddr.in = .{ .port = port_be, .addr = @bitCast(addr.ip[0..4].*) };
        break :blk linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
    };
    switch (linux.errno(br)) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        .ACCES => return error.AccessDenied,
        .ADDRNOTAVAIL => return error.AddressNotAvailable,
        else => return error.BindFailed,
    }
    if (linux.errno(linux.listen(fd, 16)) != .SUCCESS) return error.ListenFailed;
    return fd;
}

/// Request heads longer than this are refused (431).
pub const max_request = 4096;

pub const HttpReq = union(enum) {
    /// Need more bytes.
    partial,
    /// GET or HEAD /metrics (or /): serve the exposition. `auth` is the
    /// Bearer credential, if any.
    metrics: struct { head: bool, auth: ?[]const u8 },
    /// Answer with this status line and close.
    reject: []const u8,
};

const bad: HttpReq = .{ .reject = "400 Bad Request" };

/// Parse what arrived so far of an HTTP/1.x request head. Strict: lines
/// end in CRLF, the request line is exactly `METHOD SP PATH SP
/// HTTP/1.0|HTTP/1.1` (upper-case method, origin-form path of visible
/// ASCII), every header line is `name: value` with a token name.
pub fn parseHttp(buf: []const u8) HttpReq {
    const end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse
        return if (buf.len >= max_request) .{ .reject = "431 Request Header Fields Too Large" } else .partial;
    var lines = std.mem.splitSequence(u8, buf[0 .. end + 2], "\r\n");
    const line = lines.next() orelse return bad;
    const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse return bad;
    const method = line[0..sp1];
    const rest = line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse return bad;
    const target = rest[0..sp2];
    const ver = rest[sp2 + 1 ..];
    if (method.len == 0 or method.len > 16) return bad;
    for (method) |ch| if (ch < 'A' or ch > 'Z') return bad;
    if (target.len == 0 or target[0] != '/') return bad;
    for (target) |ch| if (ch < 0x21 or ch > 0x7e) return bad;
    if (!std.mem.eql(u8, ver, "HTTP/1.0") and !std.mem.eql(u8, ver, "HTTP/1.1")) return bad;
    var auth: ?[]const u8 = null;
    while (lines.next()) |h| {
        if (h.len == 0) continue; // the split leaves "" after the last CRLF
        const colon = std.mem.indexOfScalar(u8, h, ':') orelse return bad;
        const name = h[0..colon];
        if (name.len == 0) return bad;
        for (name) |ch| if (ch <= 0x20 or ch > 0x7e or ch == ':') return bad;
        for (h[colon + 1 ..]) |ch| if ((ch < 0x20 and ch != '\t') or ch == 0x7f) return bad;
        if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            if (auth != null) return bad; // two credentials: refuse
            const v = std.mem.trim(u8, h[colon + 1 ..], " \t");
            auth = if (v.len > 7 and std.ascii.eqlIgnoreCase(v[0..7], "bearer ")) std.mem.trim(u8, v[7..], " \t") else "";
        }
    }
    const is_head = std.mem.eql(u8, method, "HEAD");
    if (!std.mem.eql(u8, method, "GET") and !is_head) return .{ .reject = "405 Method Not Allowed" };
    const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
    if (std.mem.eql(u8, path, "/metrics") or std.mem.eql(u8, path, "/")) return .{ .metrics = .{ .head = is_head, .auth = auth } };
    return .{ .reject = "404 Not Found" };
}

/// A complete HTTP/1.0 response (Connection: close). `extra` is more
/// header lines, each ending in CRLF.
pub fn httpResponse(a: std.mem.Allocator, status: []const u8, extra: []const u8, body: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "HTTP/1.0 {s}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {d}\r\n{s}Connection: close\r\n\r\n{s}", .{ status, body.len, extra, body });
}

// ---- tests ----

test "host readers parse /proc formats" {
    const mi = "MemTotal:        8131764 kB\nMemFree:  1 kB\nMemAvailable:    3411000 kB\nSwapTotal:       8388604 kB\nSwapFree:        5234000 kB\n";
    try std.testing.expectEqual(@as(?u64, 8131764 * 1024), meminfoKey(mi, "MemTotal"));
    try std.testing.expectEqual(@as(?u64, 3411000 * 1024), meminfoKey(mi, "MemAvailable"));
    try std.testing.expectEqual(@as(?u64, null), meminfoKey(mi, "Mem"));
    try std.testing.expectEqual(@as(f64, 2.5), psiSome("some avg10=2.50 avg60=0.00 avg300=0.00 total=1\nfull avg10=9.00 avg60=0 avg300=0 total=0\n"));
    try std.testing.expect(std.math.isNan(psiSome("full avg10=1.00\n")));
    try std.testing.expect(std.math.isNan(psiSome("some avg10=zz avg60=1\n")));
    // The live host: readable, sane.
    const h = readHost();
    try std.testing.expect(h.mem_total > 0 and h.mem_available <= h.mem_total);
}

test "http request parsing" {
    const m = parseHttp("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
    try std.testing.expect(m == .metrics and !m.metrics.head and m.metrics.auth == null);
    try std.testing.expect(parseHttp("GET /metrics?x=1 HTTP/1.0\r\n\r\n") == .metrics);
    try std.testing.expect(parseHttp("HEAD / HTTP/1.0\r\n\r\n").metrics.head);
    try std.testing.expect(parseHttp("GET /metrics HTTP/1.1\r\nHost: x\r\n") == .partial);
    try std.testing.expectEqualStrings("s3cret", parseHttp("GET /metrics HTTP/1.1\r\nAuthorization: Bearer s3cret\r\n\r\n").metrics.auth.?);
    try std.testing.expectEqualStrings("s3cret", parseHttp("GET /metrics HTTP/1.1\r\nauthorization:   bearer  s3cret \r\n\r\n").metrics.auth.?);
    try std.testing.expectEqualStrings("", parseHttp("GET /metrics HTTP/1.1\r\nAuthorization: Basic eDp5\r\n\r\n").metrics.auth.?);
    try std.testing.expectEqualStrings("404 Not Found", parseHttp("GET /nope HTTP/1.1\r\n\r\n").reject);
    try std.testing.expectEqualStrings("405 Method Not Allowed", parseHttp("POST /metrics HTTP/1.1\r\n\r\n").reject);
    // Strict request line and headers.
    for ([_][]const u8{
        "garbage\r\n\r\n",
        "GET  /metrics HTTP/1.1\r\n\r\n",
        "GET /metrics  HTTP/1.1\r\n\r\n",
        "GET /metrics HTTP/1.1 \r\n\r\n",
        "GET /metrics HTTP/1.2\r\n\r\n",
        "GET /metrics HTTP/2\r\n\r\n",
        "get /metrics HTTP/1.1\r\n\r\n",
        "GET metrics HTTP/1.1\r\n\r\n",
        "GET /met\x01rics HTTP/1.1\r\n\r\n",
        "GET\t/metrics HTTP/1.1\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nno colon\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nBad Name: x\r\n\r\n",
        "GET /metrics HTTP/1.1\r\n: x\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n",
    }) |b| try std.testing.expectEqualStrings("400 Bad Request", parseHttp(b).reject);
    // Bare LF line ends are not CRLF: never complete, refused at the cap.
    try std.testing.expect(parseHttp("GET /metrics HTTP/1.1\n\n") == .partial);
    const big = [_]u8{'a'} ** max_request;
    try std.testing.expectEqualStrings("431 Request Header Fields Too Large", parseHttp(&big).reject);
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const r = try httpResponse(ar.allocator(), "200 OK", "", "x 1\n");
    try std.testing.expect(std.mem.endsWith(u8, r, "Content-Length: 4\r\nConnection: close\r\n\r\nx 1\n"));
    const r2 = try httpResponse(ar.allocator(), "401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "");
    try std.testing.expect(std.mem.indexOf(u8, r2, "\r\nWWW-Authenticate: Bearer\r\nConnection: close\r\n\r\n") != null);
}

test "scrape token: file checks, hash compare" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-c4tok-{d}", .{linux.getpid()});
    const dz = try a.dupeZ(u8, dir);
    _ = linux.mkdir(dz, 0o700);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, dir) catch {};
    const p = try std.fmt.allocPrintSentinel(a, "{s}/tok", .{dir}, 0);
    try writeFile(p, "  s3cret-token\n", 0o600);
    const h = try readToken(p);
    try std.testing.expect(tokenMatches(h, "s3cret-token"));
    try std.testing.expect(!tokenMatches(h, "s3cret-toke"));
    try std.testing.expect(!tokenMatches(h, ""));
    _ = linux.chmod(p, 0o640);
    try std.testing.expectError(error.TokenUnsafe, readToken(p));
    _ = linux.chmod(p, 0o600);
    const l = try std.fmt.allocPrintSentinel(a, "{s}/link", .{dir}, 0);
    _ = linux.symlink(p, l);
    try std.testing.expectError(error.TokenUnsafe, readToken(l));
    try writeFile(p, "\n \n", 0o600);
    try std.testing.expectError(error.TokenEmpty, readToken(p));
    try std.testing.expectError(error.TokenUnreadable, readToken("/nonexistent/pelican-tok"));
}

fn writeFile(p: [*:0]const u8, text: []const u8, mode: u32) !void {
    _ = linux.unlink(p);
    const r = linux.open(p, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, mode);
    if (linux.errno(r) != .SUCCESS) return error.OpenFailed;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    _ = linux.fchmod(fd, mode);
    _ = linux.write(fd, text.ptr, text.len);
}

test "daemon.starts: counts, saturates, resets bad files, atomic" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-c4starts-{d}", .{linux.getpid()});
    _ = linux.mkdir(try a.dupeZ(u8, dir), 0o700);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, dir) catch {};
    const p = try std.fmt.allocPrintSentinel(a, "{s}/daemon.starts", .{dir}, 0);
    var warn: ?[]const u8 = null;
    try std.testing.expectEqual(@as(u64, 0), bumpRestarts(dir, &warn));
    try std.testing.expect(warn == null);
    try std.testing.expectEqual(@as(u64, 1), bumpRestarts(dir, &warn));
    try std.testing.expectEqual(@as(u64, 2), bumpRestarts(dir, &warn));
    try std.testing.expect(warn == null);
    var st: linux.Statx = undefined;
    _ = linux.statx(linux.AT.FDCWD, p, 0, .{ .MODE = true }, &st);
    try std.testing.expectEqual(@as(u32, 0o600), st.mode & 0o777);
    // No temp file left behind.
    const tmp = try std.fmt.allocPrintSentinel(a, "{s}/.daemon.starts.tmp", .{dir}, 0);
    try std.testing.expect(linux.errno(linux.access(tmp, 0)) == .NOENT);
    // Saturation: maxInt and a 20-digit overflow both stay at maxInt.
    try writeFile(p, "18446744073709551615\n", 0o600);
    try std.testing.expectEqual(std.math.maxInt(u64) - 1, bumpRestarts(dir, &warn));
    try writeFile(p, "99999999999999999999\n", 0o600);
    try std.testing.expectEqual(std.math.maxInt(u64) - 1, bumpRestarts(dir, &warn));
    try std.testing.expect(warn == null);
    // Bad files: reset to 1 with a warning, never an error.
    try writeFile(p, "12\n", 0o644);
    try std.testing.expectEqual(@as(u64, 0), bumpRestarts(dir, &warn));
    try std.testing.expect(std.mem.indexOf(u8, warn.?, "0600") != null);
    try writeFile(p, "1_000\n", 0o600);
    try std.testing.expectEqual(@as(u64, 0), bumpRestarts(dir, &warn));
    try std.testing.expect(warn != null);
    _ = linux.unlink(p);
    const fifo = linux.mknodat(linux.AT.FDCWD, p, linux.S.IFIFO | 0o600, 0);
    try std.testing.expect(linux.errno(fifo) == .SUCCESS);
    // A FIFO with no writer: O_NONBLOCK means no hang; replaced by a file.
    try std.testing.expectEqual(@as(u64, 0), bumpRestarts(dir, &warn));
    try std.testing.expect(std.mem.indexOf(u8, warn.?, "regular") != null);
    try std.testing.expectEqual(@as(u64, 1), bumpRestarts(dir, &warn));
    _ = linux.unlink(p);
    const target = try std.fmt.allocPrintSentinel(a, "{s}/elsewhere", .{dir}, 0);
    try writeFile(target, "5\n", 0o600);
    _ = linux.symlink(target, p);
    try std.testing.expectEqual(@as(u64, 0), bumpRestarts(dir, &warn));
    try std.testing.expect(std.mem.indexOf(u8, warn.?, "symlink") != null);
    // The symlink target was not written through.
    var b: [8]u8 = undefined;
    try std.testing.expectEqualStrings("5\n", readSmall(target, &b).?);
}

test "tcp listener binds loopback and refuses a taken port" {
    const fd = try listenTcp(config.listen.parse("127.0.0.1:0") orelse .{ .v6 = false, .ip = .{ 127, 0, 0, 1 } ++ @as([12]u8, @splat(0)), .port = 0 });
    defer _ = linux.close(fd);
    var sa: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expect(linux.errno(linux.getsockname(fd, @ptrCast(&sa), &len)) == .SUCCESS);
    const port = std.mem.bigToNative(u16, sa.port);
    try std.testing.expect(port != 0);
    try std.testing.expectError(error.AddressInUse, listenTcp(.{ .v6 = false, .ip = .{ 127, 0, 0, 1 } ++ @as([12]u8, @splat(0)), .port = port }));
}

test "collector: states, visibility, counters, retired tokens" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var c = Collector.init(std.testing.allocator);
    defer c.deinit();
    c.turnStarted(50);
    c.turnStarted(20_000);
    c.turnEnded("a", "claude", .ok, 1000);
    c.turnEnded("zz", "", .@"error", 1000);
    const rows = [_]be.InstanceRow{
        .{ .name = "a", .state = "active", .agent = "claude", .agent_input_tokens = 10, .agent_output_tokens = 5, .agent_requests = 2 },
        .{ .name = "b", .state = "evicted", .agent = "codex", .agent_input_tokens = 7 },
        .{ .name = "c", .state = "active", .storage_action = "frozen" },
        .{ .name = "d", .state = "idle" },
    };
    const owners = [_]?u32{ 1000, 1000, 0, 0 };
    const vis = [_]bool{ true, true, false, true };
    const st: be.Status = .{ .mode = "root", .rung = "full", .budget = 100, .used = 10, .active = 1, .total = 4 };
    var s = try c.build(a, .{ .status = st, .rows = &rows, .owners = &owners, .visible = &vis, .live = &.{"a"}, .queued = &.{.{ .name = "d", .age_ms = 4000 }}, .now_wall_ms = 5, .uptime_ms = 9 });
    try std.testing.expectEqual(@as(usize, 3), s.rows.len);
    try std.testing.expectEqual(@as(u32, 1), s.hidden);
    try std.testing.expectEqual(pm.State.turn, s.rows[0].state);
    try std.testing.expectEqual(pm.State.hibernated, s.rows[1].state);
    try std.testing.expectEqual(pm.State.queued, s.rows[2].state);
    try std.testing.expectEqual(@as(i64, 1000), s.rows[0].last_turn_ms);
    try std.testing.expectEqual(@as(u64, 1), s.counters.turns[@intFromEnum(pm.Kind.claude)][@intFromEnum(pm.TurnResult.ok)]);
    try std.testing.expectEqual(@as(u64, 1), s.counters.turns[@intFromEnum(pm.Kind.other)][@intFromEnum(pm.TurnResult.@"error")]);
    try std.testing.expectEqual(@as(u64, 15), s.counters.tokens[@intFromEnum(pm.Kind.claude)]);
    try std.testing.expectEqual(@as(u64, 7), s.counters.tokens[@intFromEnum(pm.Kind.codex)]);
    try std.testing.expectEqual(@as(u64, 2), s.counters.wait_count);
    try std.testing.expectEqual(@as(u64, 4000), s.host.wait_p50_ms);
    try std.testing.expectEqual(@as(u64, 20_000), s.host.wait_p95_ms);
    try std.testing.expectEqual(@as(u32, 1), s.host.live_turns);
    try std.testing.expectEqual(pm.State.frozen_storage, stateOf(rows[2], .turn));
    // "a" destroyed: its tokens stay counted; "b" replaced by a fresh
    // same-name instance with fewer tokens: the old ones are retired too.
    const rows2 = [_]be.InstanceRow{.{ .name = "b", .state = "active", .agent = "codex", .agent_input_tokens = 1 }};
    s = try c.build(a, .{ .status = st, .rows = &rows2, .owners = &.{0}, .visible = &.{true}, .live = &.{}, .queued = &.{}, .now_wall_ms = 6, .uptime_ms = 10 });
    try std.testing.expectEqual(@as(u64, 15), s.counters.tokens[@intFromEnum(pm.Kind.claude)]);
    try std.testing.expectEqual(@as(u64, 8), s.counters.tokens[@intFromEnum(pm.Kind.codex)]);
    try std.testing.expectEqual(@as(u32, 1), c.seen.count());
}

test "classify turn results" {
    const ok: be.Outcome(std.json.Value) = .{ .fail = .{ .code = "x", .message = "y" } };
    try std.testing.expectEqual(pm.TurnResult.@"error", Collector.classify(.{ .exited = true }, ok)[0]);
    try std.testing.expectEqual(pm.TurnResult.timeout, Collector.classify(.{ .timed_out = true }, ok)[0]);
    try std.testing.expectEqual(pm.TurnResult.cancelled, Collector.classify(.{ .cancelled = true }, ok)[0]);
}

// Per-request cost at 1500 instances (card c4-top acceptance 3): build the
// snapshot, encode it as the wire JSON, decode it as the client does, and
// render the Prometheus text with per-instance series. Prints the timings
// (ReleaseFast numbers are in the PR report). Nothing of this runs per
// tick: the server's tick does no metrics work at all.
test "bench: metrics snapshot for 1500 instances" {
    const n = 1500;
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const rows = try a.alloc(be.InstanceRow, n);
    const owners = try a.alloc(?u32, n);
    const vis = try a.alloc(bool, n);
    const live = try a.alloc([]const u8, 64);
    const queued = try a.alloc(Collector.Queued, 500);
    for (rows, 0..) |*r, i| {
        r.* = .{ .name = try std.fmt.allocPrint(a, "agent-{d:0>5}", .{i}), .state = if (i % 3 == 0) "active" else "evicted", .agent = if (i % 2 == 0) "claude" else "codex", .memory_current = 40 << 20, .memory_max = 1 << 30, .cpu_usec = i * 1000, .storage_used = 5 << 20, .storage_max = 5 << 30, .agent_input_tokens = i * 10, .agent_output_tokens = i, .agent_requests = i, .agent_day_tokens = i, .last_active_ms = 1_700_000_000_000 };
        owners[i] = @intCast(1000 + i % 20);
        vis[i] = true;
    }
    for (live, 0..) |*l, i| l.* = rows[i * 7].name;
    for (queued, 0..) |*q, i| q.* = .{ .name = rows[i * 3 + 1].name, .age_ms = i * 10 };
    var c = Collector.init(gpa);
    defer c.deinit();
    for (0..ring_len) |i| c.turnStarted(i * 37 % 60_000);
    const st: be.Status = .{ .mode = "root", .rung = "full", .budget = 6 << 30, .used = 3 << 30, .active = 500, .total = n };
    const in: Collector.Input = .{ .status = st, .rows = rows, .owners = owners, .visible = vis, .live = live, .queued = queued, .host = readHost(), .now_wall_ms = 1, .uptime_ms = 1 };

    const rounds = 20;
    var t_build: u64 = 0;
    var t_json: u64 = 0;
    var t_decode: u64 = 0;
    var t_prom: u64 = 0;
    var json_len: usize = 0;
    var prom_len: usize = 0;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    for (0..rounds) |_| {
        var ra = std.heap.ArenaAllocator.init(gpa);
        defer ra.deinit();
        const x = ra.allocator();
        var t0 = nowNs();
        const s = try c.build(x, in);
        t_build += nowNs() - t0;
        t0 = nowNs();
        const text = try std.json.Stringify.valueAlloc(x, try pm.toJson(x, &s), .{});
        t_json += nowNs() - t0;
        json_len = text.len;
        t0 = nowNs();
        const v = try std.json.parseFromSliceLeaky(std.json.Value, x, text, .{});
        const back = try pm.fromJson(x, v);
        t_decode += nowNs() - t0;
        try std.testing.expectEqual(@as(usize, n), back.rows.len);
        out.clearRetainingCapacity();
        t0 = nowNs();
        try pm.writePrometheus(&out.writer, &s, true);
        t_prom += nowNs() - t0;
        prom_len = out.written().len;
    }
    std.debug.print("\n[c4-top bench] {d} instances, mean of {d}: build {d} us, json encode {d} us ({d} bytes), client decode {d} us, prometheus per_instance {d} us ({d} bytes); per tick: 0 (no metrics work in the tick)\n", .{ n, rounds, t_build / rounds / 1000, t_json / rounds / 1000, json_len, t_decode / rounds / 1000, t_prom / rounds / 1000, prom_len });
    // The wire line must fit protocol.max_line with room to spare.
    try std.testing.expect(json_len < protocol.max_line / 2);
    // Bound (debug build, shared host): well under one 1 s tick.
    try std.testing.expect((t_build + t_json) / rounds < 250 * std.time.ns_per_ms);
}

fn nowNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}
