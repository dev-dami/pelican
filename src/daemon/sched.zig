//! Scheduler wiring (card dx-sched, ADR 0002 §5): builds the governor
//! Policy from [scheduler], owns the `reserved` table and the external
//! proposal store, and runs the external proposer exchange (JSON lines over
//! the operator's unix socket, bounded in time and size). The decisions
//! themselves are pure (governor/policy.zig, governor/external.zig).
const std = @import("std");
const linux = std.os.linux;
const config = @import("../config/root.zig");
const governor = @import("../governor/root.zig");
const policy = governor.policy;
const external = governor.external;

/// Queued turns described to the proposer at most (the rest are left out
/// of the snapshot; a proposal can then not rank them: fair-share order).
pub const max_queue_view: usize = 1024;

pub const State = struct {
    gpa: std.mem.Allocator,
    kind: config.Policy = .@"fair-share",
    socket: []const u8 = "",
    timeout_ms: u64 = 200,
    arena: std.heap.ArenaAllocator,
    reserved: policy.Reserved = .{},
    store: external.Store,
    epoch: u64 = 0,
    /// The server's queued turns (copied each tick, bounded).
    queue: std.ArrayList(external.QueuedTurn) = .empty,
    queue_arena: std.heap.ArenaAllocator,
    /// The request waiting for the proposer's reply (async exchange).
    flight: ?Flight = null,
    flight_arena: std.heap.ArenaAllocator,

    pub fn init(gpa: std.mem.Allocator) State {
        return .{ .gpa = gpa, .arena = .init(gpa), .store = .init(gpa), .queue_arena = .init(gpa), .flight_arena = .init(gpa) };
    }

    pub fn deinit(s: *State) void {
        s.cancel();
        s.flight_arena.deinit();
        s.store.deinit();
        s.arena.deinit();
        s.queue.deinit(s.gpa);
        s.queue_arena.deinit();
    }

    /// Take [scheduler] (startup and every reload). The returned Policy
    /// points into `s`, which must not move.
    pub fn configure(s: *State, cfg: *const config.Config) error{OutOfMemory}!policy.Policy {
        s.cancel(); // the socket or timeout may change
        _ = s.arena.reset(.retain_capacity);
        const a = s.arena.allocator();
        s.kind = cfg.scheduler.policy;
        s.socket = try a.dupe(u8, cfg.scheduler.@"external.socket");
        s.timeout_ms = cfg.scheduler.@"external.timeout_ms";
        const es = try a.alloc(policy.Reservation, cfg.scheduler_reserved.len);
        for (cfg.scheduler_reserved, es) |r, *e| e.* = .{
            .name = try a.dupe(u8, r.name),
            .owner = r.owner,
            .profile = try a.dupe(u8, if (r.owner == null and r.profile.len == 0) r.name else r.profile),
            .memory = r.memory,
            .cpu_weight = r.cpu_weight,
        };
        s.reserved = .{ .entries = es };
        if (s.kind != .external) s.store.drop();
        return s.current();
    }

    pub fn current(s: *State) policy.Policy {
        return switch (s.kind) {
            .@"fair-share" => policy.fair_share,
            .priority => policy.priority,
            .deadline => policy.deadline,
            .@"bin-packing" => policy.bin_packing,
            .reserved => policy.reserved(&s.reserved),
            .external => policy.externalPolicy(&s.store),
        };
    }

    /// The server's queue as of now (bounded; called before each tick).
    pub fn setQueue(s: *State, q: []const external.QueuedTurn) void {
        s.queue.clearRetainingCapacity();
        _ = s.queue_arena.reset(.retain_capacity);
        const a = s.queue_arena.allocator();
        for (q[0..@min(q.len, max_queue_view)]) |t| {
            var c = t;
            c.instance = a.dupe(u8, t.instance) catch return;
            s.queue.append(s.gpa, c) catch return;
        }
    }

    /// policy = "external", once per governor tick, never blocking: first
    /// the reply to an earlier tick's snapshot is applied if it has arrived
    /// (a request unanswered for `timeout_ms` is dropped: built-in policy
    /// until the next accepted proposal), then, if none is in flight, this
    /// tick's snapshot is sent. A reply is applied on a later tick, to the
    /// ids of the snapshot it answers; one for another epoch is stale and
    /// dropped (fair-share), a late one never arrives (its connection is
    /// closed at the timeout).
    pub fn exchange(s: *State, a: std.mem.Allocator, snap: *const governor.Snapshot) void {
        _ = a;
        if (s.kind != .external) {
            s.cancel();
            return;
        }
        s.pump(snap.now_ms);
        if (s.flight == null) s.begin(snap);
    }

    /// Abandon the request in flight (a reload, shutdown, or policy change).
    pub fn cancel(s: *State) void {
        const f = s.flight orelse return;
        _ = linux.close(f.fd);
        s.flight = null;
        _ = s.flight_arena.reset(.free_all);
    }

    fn begin(s: *State, snap: *const governor.Snapshot) void {
        s.epoch += 1;
        const fa = s.flight_arena.allocator();
        var known: external.Known = .{};
        const msg = external.encode(fa, s.epoch, snap, s.queue.items, &known) catch {
            _ = s.flight_arena.reset(.free_all);
            return s.store.refuse(.garbage, snap.now_ms);
        };
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) {
            _ = s.flight_arena.reset(.free_all);
            return s.store.refuse(.unreachable_, snap.now_ms);
        }
        const buf = fa.alloc(u8, external.max_reply + 1) catch null;
        const path = fa.dupe(u8, s.socket) catch null;
        if (buf == null or path == null) {
            _ = linux.close(@intCast(rc));
            _ = s.flight_arena.reset(.free_all);
            return s.store.refuse(.garbage, snap.now_ms);
        }
        s.flight = .{ .fd = @intCast(rc), .epoch = s.epoch, .req = msg, .known = known, .buf = buf.?, .started_ms = nowMs(), .path = path.? };
        // Connect and write what fits now; the reply is read on a later tick
        // (never on the tick that asked), the rest of the write goes on then.
        s.advance(snap.now_ms, false);
    }

    fn pump(s: *State, now_wall: i64) void {
        if (s.flight == null) return;
        s.advance(now_wall, true);
    }

    /// Progress the request in flight; applies or drops it when it ends.
    fn advance(s: *State, now_wall: i64, read: bool) void {
        const f = &(s.flight.?);
        const end: ?external.Status = step(f, read);
        if (end == null) {
            if (nowMs() - f.started_ms >= @as(i64, @intCast(s.timeout_ms))) s.finish(.timeout, null, now_wall);
            return;
        }
        if (end.? == .ok) s.finish(.ok, f.buf[0..f.n], now_wall) else s.finish(end.?, null, now_wall);
    }

    fn finish(s: *State, st: external.Status, reply: ?[]const u8, now_wall: i64) void {
        const f = s.flight.?;
        if (reply) |bytes| {
            _ = s.store.accept(bytes, f.epoch, &f.known, now_wall);
        } else s.store.refuse(st, now_wall);
        s.cancel();
    }
};

/// One request in flight to the proposer (owned by State.flight_arena).
const Flight = struct {
    fd: i32,
    epoch: u64,
    req: []u8,
    known: external.Known,
    buf: []u8,
    n: usize = 0,
    sent: usize = 0,
    connected: bool = false,
    started_ms: i64,
    path: []const u8 = "",
};

/// One non-blocking pass: connect, send, read. null = still waiting;
/// .ok = a full reply is in buf[0..n].
fn step(f: *Flight, read: bool) ?external.Status {
    if (!f.connected) {
        var addr: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
        if (f.path.len == 0 or f.path.len >= addr.path.len) return .unreachable_;
        @memcpy(addr.path[0..f.path.len], f.path);
        switch (linux.errno(linux.connect(f.fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)))) {
            .SUCCESS, .ISCONN => f.connected = true,
            .AGAIN, .INPROGRESS, .INTR, .ALREADY => return null,
            else => return .unreachable_,
        }
    }
    while (f.sent < f.req.len) {
        const w = linux.sendto(f.fd, f.req.ptr + f.sent, f.req.len - f.sent, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(w)) {
            .SUCCESS => f.sent += w,
            .AGAIN => return null,
            .INTR => {},
            else => return .unreachable_,
        }
    }
    if (!read) return null;
    while (true) {
        if (std.mem.indexOfScalar(u8, f.buf[0..f.n], '\n')) |nl| {
            f.n = nl;
            return .ok;
        }
        if (f.n > external.max_reply) return .oversized;
        const r = linux.read(f.fd, f.buf.ptr + f.n, f.buf.len - f.n);
        switch (linux.errno(r)) {
            .SUCCESS => {
                if (r == 0) return if (f.n == 0) .unreachable_ else .ok;
                f.n += r;
            },
            .AGAIN => return null,
            .INTR => {},
            else => return .unreachable_,
        }
    }
}

fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

// ---- tests (a fake proposer on a real unix socket) ----------------------------

const testing = std.testing;

const Fake = struct {
    const Mode = enum { good, slow, garbage, hostile, silent_close, stale };
    fd: i32,
    path: [108]u8 = @splat(0),
    path_len: usize = 0,
    mode: Mode,
    thread: std.Thread = undefined,

    fn start(dir: []const u8, mode: Mode) !*Fake {
        const f = try testing.allocator.create(Fake);
        errdefer testing.allocator.destroy(f);
        f.* = .{ .fd = -1, .mode = mode };
        _ = dir; // short path: sun_path holds 107 bytes
        const p = try std.fmt.bufPrint(&f.path, "/tmp/pelican-dxs-{d}-{s}.sock", .{ linux.getpid(), @tagName(mode) });
        var zp: [109]u8 = @splat(0);
        @memcpy(zp[0..p.len], p);
        _ = linux.unlink(@ptrCast(&zp));
        f.path_len = p.len;
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.Socket;
        f.fd = @intCast(rc);
        var addr: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
        @memcpy(addr.path[0..p.len], p);
        if (linux.errno(linux.bind(f.fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))) != .SUCCESS) return error.Bind;
        if (linux.errno(linux.listen(f.fd, 4)) != .SUCCESS) return error.Listen;
        f.thread = try std.Thread.spawn(.{}, serve, .{f});
        return f;
    }

    fn sockPath(f: *const Fake) []const u8 {
        return f.path[0..f.path_len];
    }

    fn serve(f: *Fake) void {
        const r = linux.accept4(f.fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(r) != .SUCCESS) return;
        const c: i32 = @intCast(r);
        defer _ = linux.close(c);
        var buf: [65536]u8 = undefined;
        var n: usize = 0;
        while (std.mem.indexOfScalar(u8, buf[0..n], '\n') == null and n < buf.len) {
            const k = linux.read(c, buf[n..].ptr, buf.len - n);
            if (linux.errno(k) != .SUCCESS or k == 0) return;
            n += k;
        }
        // Answer the epoch it was asked about.
        const v = std.json.parseFromSlice(std.json.Value, testing.allocator, buf[0 .. std.mem.indexOfScalar(u8, buf[0..n], '\n') orelse n], .{}) catch return;
        defer v.deinit();
        const ep = v.value.object.get("epoch").?.integer;
        var out: [512]u8 = undefined;
        switch (f.mode) {
            .good => {
                const s = std.fmt.bufPrint(&out, "{{\"t\":\"sched.propose\",\"epoch\":{d},\"weights\":{{\"b\":7}},\"turn_order\":[\"b\",\"a\"]}}\n", .{ep}) catch return;
                writeAll(c, s);
            },
            .slow => {
                var ts: linux.timespec = .{ .sec = 0, .nsec = 400_000_000 };
                _ = linux.nanosleep(&ts, null);
                const s = std.fmt.bufPrint(&out, "{{\"t\":\"sched.propose\",\"epoch\":{d}}}\n", .{ep}) catch return;
                writeAll(c, s);
            },
            .garbage => writeAll(c, "hello, scheduler\n"),
            .hostile => {
                // More than max_reply bytes without a newline.
                var chunk: [4096]u8 = undefined;
                @memset(&chunk, 'A');
                var sent: usize = 0;
                while (sent <= external.max_reply + 4096) : (sent += chunk.len) {
                    const k = linux.sendto(c, &chunk, chunk.len, linux.MSG.NOSIGNAL, null, 0);
                    if (linux.errno(k) != .SUCCESS) return;
                }
            },
            .silent_close => {},
            .stale => {
                const s = std.fmt.bufPrint(&out, "{{\"t\":\"sched.propose\",\"epoch\":{d}}}\n", .{ep + 5}) catch return;
                writeAll(c, s);
            },
        }
    }

    fn writeAll(c: i32, s: []const u8) void {
        var off: usize = 0;
        while (off < s.len) {
            const k = linux.sendto(c, s[off..].ptr, s.len - off, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(k) != .SUCCESS) return;
            off += k;
        }
    }

    fn stop(f: *Fake) void {
        _ = linux.shutdown(f.fd, linux.SHUT.RDWR);
        f.thread.join();
        _ = linux.close(f.fd);
        var zp: [109]u8 = @splat(0);
        @memcpy(zp[0..f.path_len], f.path[0..f.path_len]);
        _ = linux.unlink(@ptrCast(&zp));
        testing.allocator.destroy(f);
    }
};

fn sleepMs(ms: u64) void {
    var ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = linux.nanosleep(&ts, null);
}

test "dx-sched external proposer over a unix socket: good, slow, garbage, hostile, gone (async)" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", a);
    var s = State.init(testing.allocator);
    defer s.deinit();
    var cfg: config.Config = .{};
    cfg.scheduler.policy = .external;
    cfg.scheduler.@"external.timeout_ms" = 300;
    const insts = [_]governor.Instance{ .{ .id = "a" }, .{ .id = "b" } };
    const snap: governor.Snapshot = .{ .now_ms = 1, .budget = .{ .memory = 1 << 30 }, .instances = &insts };
    s.setQueue(&.{ .{ .id = 1, .instance = "a", .waited_ms = 5 }, .{ .id = 2, .instance = "b", .waited_ms = 1 } });
    // p6-fix: `slow` answers after 400 ms, which is past the 300 ms timeout.
    const want = [_]struct { Fake.Mode, external.Status }{
        .{ .good, .ok },
        .{ .slow, .timeout },
        .{ .garbage, .garbage },
        .{ .hostile, .oversized },
        .{ .silent_close, .unreachable_ },
    };
    for (want) |w| {
        const f = try Fake.start(dir, w[0]);
        defer f.stop();
        cfg.scheduler.@"external.socket" = f.sockPath();
        var pol = try s.configure(&cfg);
        // Tick 1 sends and returns at once, whatever the proposer does.
        const before = s.store.last; // the previous round's outcome stays until this one's reply
        const accepted = s.store.accepted_total;
        const t0 = nowMs();
        s.exchange(a, &snap);
        try testing.expect(nowMs() - t0 < 250);
        try testing.expectEqual(before, s.store.last);
        try testing.expectEqual(accepted, s.store.accepted_total);
        // The reply is applied on a later tick (here after 350 ms).
        sleepMs(350);
        const t1 = nowMs();
        s.exchange(a, &snap);
        try testing.expect(nowMs() - t1 < 250); // never blocks (the slow proposer takes 400 ms)
        // A hostile reply bigger than the socket buffer cannot be classified in
        // one pass (the rest is read on later ticks): oversized, or timed out
        // first. Either way it is dropped for the built-in policy.
        if (w[1] == .oversized) {
            try testing.expect(s.store.last == .oversized or s.store.last == .timeout);
        } else try testing.expectEqual(w[1], s.store.last);
        const ta: policy.TurnReq = .{ .inst = "a" };
        const tb: policy.TurnReq = .{ .inst = "b" };
        if (w[1] == .ok) {
            try testing.expect(pol.turnBefore.?(pol.ctx, &tb, &ta));
            try testing.expectEqual(@as(u64, 7), pol.weight(pol.ctx, &insts[1]));
        } else {
            // Fallback: built-in policy (no turn preference, fair-share weight).
            try testing.expect(!pol.turnBefore.?(pol.ctx, &tb, &ta));
            try testing.expectEqual(@as(u64, 100), pol.weight(pol.ctx, &insts[1]));
        }
        pol = s.current();
    }
    // Nobody listening at all: refused on the sending tick.
    cfg.scheduler.@"external.socket" = "/nonexistent/pelican-sched.sock";
    _ = try s.configure(&cfg);
    s.exchange(a, &snap);
    try testing.expectEqual(external.Status.unreachable_, s.store.last);
    try testing.expectEqual(@as(u64, 1), s.store.accepted_total);
}

test "p6-fix: a reply for another epoch is stale and dropped; a reload abandons the request" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var s = State.init(testing.allocator);
    defer s.deinit();
    var cfg: config.Config = .{};
    cfg.scheduler.policy = .external;
    cfg.scheduler.@"external.timeout_ms" = 1000;
    const insts = [_]governor.Instance{ .{ .id = "a" }, .{ .id = "b" } };
    const snap: governor.Snapshot = .{ .now_ms = 1, .budget = .{ .memory = 1 << 30 }, .instances = &insts };
    const f = try Fake.start("", .stale);
    defer f.stop();
    cfg.scheduler.@"external.socket" = f.sockPath();
    _ = try s.configure(&cfg);
    s.exchange(a, &snap);
    sleepMs(100);
    s.exchange(a, &snap);
    try testing.expectEqual(external.Status.stale, s.store.last);
    try testing.expect(!s.store.active());
    // The next tick sent a new request; a reload drops it.
    try testing.expect(s.flight != null);
    _ = try s.configure(&cfg);
    try testing.expect(s.flight == null);
}
