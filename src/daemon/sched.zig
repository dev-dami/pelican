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

    pub fn init(gpa: std.mem.Allocator) State {
        return .{ .gpa = gpa, .arena = .init(gpa), .store = .init(gpa), .queue_arena = .init(gpa) };
    }

    pub fn deinit(s: *State) void {
        s.store.deinit();
        s.arena.deinit();
        s.queue.deinit(s.gpa);
        s.queue_arena.deinit();
    }

    /// Take [scheduler] (startup and every reload). The returned Policy
    /// points into `s`, which must not move.
    pub fn configure(s: *State, cfg: *const config.Config) error{OutOfMemory}!policy.Policy {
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

    /// policy = "external": one exchange for this tick's snapshot. On any
    /// failure the store falls back to fair-share until the next accepted
    /// proposal. Blocks at most timeout_ms.
    pub fn exchange(s: *State, a: std.mem.Allocator, snap: *const governor.Snapshot) void {
        if (s.kind != .external) return;
        s.epoch += 1;
        var known: external.Known = .{};
        const msg = external.encode(a, s.epoch, snap, s.queue.items, &known) catch return s.store.refuse(.garbage, snap.now_ms);
        const reply = roundTrip(a, s.socket, msg, s.timeout_ms) catch |e| {
            const st: external.Status = switch (e) {
                error.Timeout => .timeout,
                error.TooLong => .oversized,
                else => .unreachable_,
            };
            return s.store.refuse(st, snap.now_ms);
        };
        _ = s.store.accept(reply, s.epoch, &known, snap.now_ms);
    }
};

pub const RoundTripError = error{ Timeout, TooLong, Connect, Io, OutOfMemory };

fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// Connect to `path`, write `req`, read one line (or until EOF) of at most
/// external.max_reply bytes, all within `timeout_ms`.
pub fn roundTrip(a: std.mem.Allocator, path: []const u8, req: []const u8, timeout_ms: u64) RoundTripError![]u8 {
    const deadline = nowMs() + @as(i64, @intCast(timeout_ms));
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Connect;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var addr: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    if (path.len == 0 or path.len >= addr.path.len) return error.Connect;
    @memcpy(addr.path[0..path.len], path);
    const cr = linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un));
    switch (linux.errno(cr)) {
        .SUCCESS => {},
        .INPROGRESS, .AGAIN => try waitFd(fd, linux.POLL.OUT, deadline),
        else => return error.Connect,
    }
    var off: usize = 0;
    while (off < req.len) {
        const w = linux.sendto(fd, req.ptr + off, req.len - off, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(w)) {
            .SUCCESS => off += w,
            .AGAIN => try waitFd(fd, linux.POLL.OUT, deadline),
            .INTR => {},
            else => return error.Io,
        }
    }
    var buf = try a.alloc(u8, external.max_reply + 1);
    var n: usize = 0;
    while (true) {
        if (std.mem.indexOfScalar(u8, buf[0..n], '\n')) |nl| return buf[0..nl];
        if (n > external.max_reply) return error.TooLong;
        const r = linux.read(fd, buf.ptr + n, buf.len - n);
        switch (linux.errno(r)) {
            .SUCCESS => {
                if (r == 0) {
                    if (n == 0) return error.Io;
                    return buf[0..n];
                }
                n += r;
            },
            .AGAIN => try waitFd(fd, linux.POLL.IN, deadline),
            .INTR => {},
            else => return error.Io,
        }
    }
}

fn waitFd(fd: i32, events: i16, deadline: i64) RoundTripError!void {
    while (true) {
        const left = deadline - nowMs();
        if (left <= 0) return error.Timeout;
        var pfd = [1]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const r = linux.poll(&pfd, 1, @intCast(left));
        switch (linux.errno(r)) {
            .SUCCESS => {
                if (r == 0) return error.Timeout;
                if (pfd[0].revents & (linux.POLL.ERR | linux.POLL.NVAL) != 0) return error.Io;
                return;
            },
            .INTR => {},
            else => return error.Io,
        }
    }
}

// ---- tests (a fake proposer on a real unix socket) ----------------------------

const testing = std.testing;

const Fake = struct {
    const Mode = enum { good, slow, garbage, hostile, silent_close };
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

test "dx-sched external proposer over a unix socket: good, slow, garbage, hostile, gone" {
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
    cfg.scheduler.@"external.timeout_ms" = 150;
    const insts = [_]governor.Instance{ .{ .id = "a" }, .{ .id = "b" } };
    const snap: governor.Snapshot = .{ .now_ms = 1, .budget = .{ .memory = 1 << 30 }, .instances = &insts };
    s.setQueue(&.{ .{ .id = 1, .instance = "a", .waited_ms = 5 }, .{ .id = 2, .instance = "b", .waited_ms = 1 } });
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
        const t0 = nowMs();
        s.exchange(a, &snap);
        try testing.expect(nowMs() - t0 < 1000);
        try testing.expectEqual(w[1], s.store.last);
        const ta: policy.TurnReq = .{ .inst = "a" };
        const tb: policy.TurnReq = .{ .inst = "b" };
        if (w[1] == .ok) {
            try testing.expect(pol.turnBefore.?(pol.ctx, &tb, &ta));
            try testing.expectEqual(@as(u64, 7), pol.weight(pol.ctx, &insts[1]));
        } else {
            // Fallback: fair-share (no turn preference, fair-share weight).
            try testing.expect(!pol.turnBefore.?(pol.ctx, &tb, &ta));
            try testing.expectEqual(@as(u64, 100), pol.weight(pol.ctx, &insts[1]));
        }
        pol = s.current();
    }
    // Nobody listening at all.
    cfg.scheduler.@"external.socket" = "/nonexistent/pelican-sched.sock";
    _ = try s.configure(&cfg);
    s.exchange(a, &snap);
    try testing.expectEqual(external.Status.unreachable_, s.store.last);
    try testing.expectEqual(@as(u64, 1), s.store.accepted_total);
}
