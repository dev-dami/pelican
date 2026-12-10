//! Go-style channels and select for flock fibers. One type-erased core
//! (`Raw`) does the work; `Chan(T)` is a thin typed wrapper. Capacity 0 is
//! a rendezvous channel. Waiters live on the parked fiber's stack, so a
//! blocked send or receive allocates nothing.
const std = @import("std");
const rtm = @import("runtime.zig");
const Runtime = rtm.Runtime;
const Fiber = rtm.Fiber;

pub const Error = error{ Closed, Cancelled, Timeout, WouldBlock, SystemResources, OutOfMemory };

const SelState = struct { fired: bool = false, case: u16 = 0 };

const Waiter = struct {
    prev: ?*Waiter = null,
    next: ?*Waiter = null,
    f: *Fiber,
    seq: u32,
    elem: [*]u8,
    sel: *SelState,
    case: u16,
    ok: bool = false,
    queued: bool = false,
};

const WaitQ = struct {
    head: ?*Waiter = null,
    tail: ?*Waiter = null,

    fn push(q: *WaitQ, w: *Waiter) void {
        w.prev = q.tail;
        w.next = null;
        if (q.tail) |t| t.next = w else q.head = w;
        q.tail = w;
        w.queued = true;
    }

    fn remove(q: *WaitQ, w: *Waiter) void {
        if (!w.queued) return;
        if (w.prev) |p| p.next = w.next else q.head = w.next;
        if (w.next) |n| n.prev = w.prev else q.tail = w.prev;
        w.prev = null;
        w.next = null;
        w.queued = false;
    }

    /// Pop the first waiter that can still be completed. Waiters whose
    /// select already fired, or whose fiber woke for another reason
    /// (timeout, cancel), are dropped.
    fn popLive(q: *WaitQ) ?*Waiter {
        while (q.head) |w| {
            q.remove(w);
            if (!w.sel.fired and Runtime.isParkedIn(w.f, w.seq)) return w;
        }
        return null;
    }
};

pub const Raw = struct {
    elem_size: usize,
    cap: usize,
    buf: []u8,
    head: usize = 0,
    len: usize = 0,
    closed: bool = false,
    sendq: WaitQ = .{},
    recvq: WaitQ = .{},

    fn slot(c: *Raw, i: usize) [*]u8 {
        return c.buf.ptr + ((c.head + i) % c.cap) * c.elem_size;
    }

    fn complete(w: *Waiter, ok: bool) void {
        w.ok = ok;
        w.sel.fired = true;
        w.sel.case = w.case;
        rtm.get().wake(w.f, w.seq, .signal);
    }

    const RecvResult = enum { got, closed, empty };
    const SendResult = enum { sent, closed, full };

    fn tryRecv(c: *Raw, dst: [*]u8) RecvResult {
        const n = c.elem_size;
        if (c.len > 0) {
            @memcpy(dst[0..n], c.slot(0)[0..n]);
            c.head = (c.head + 1) % c.cap;
            c.len -= 1;
            if (c.sendq.popLive()) |s| {
                @memcpy(c.slot(c.len)[0..n], s.elem[0..n]);
                c.len += 1;
                complete(s, true);
            }
            return .got;
        }
        if (c.sendq.popLive()) |s| {
            @memcpy(dst[0..n], s.elem[0..n]);
            complete(s, true);
            return .got;
        }
        return if (c.closed) .closed else .empty;
    }

    fn trySend(c: *Raw, src: [*]const u8) SendResult {
        const n = c.elem_size;
        if (c.closed) return .closed;
        if (c.recvq.popLive()) |r| {
            @memcpy(r.elem[0..n], src[0..n]);
            complete(r, true);
            return .sent;
        }
        if (c.len < c.cap) {
            @memcpy(c.slot(c.len)[0..n], src[0..n]);
            c.len += 1;
            return .sent;
        }
        return .full;
    }

    pub fn close(c: *Raw) void {
        if (c.closed) return;
        c.closed = true;
        while (c.recvq.popLive()) |w| complete(w, false);
        while (c.sendq.popLive()) |w| complete(w, false);
    }
};

pub const Dir = enum { send, recv };

pub const max_cases = 16;

/// Wait on several channel operations at once. Build it, add cases, call
/// `wait`. The case index that fired is returned; for a receive, `ok(i)`
/// is false when the channel was closed and drained.
pub const Select = struct {
    ch: [max_cases]*Raw = undefined,
    dir: [max_cases]Dir = undefined,
    elem: [max_cases][*]u8 = undefined,
    oks: [max_cases]bool = undefined,
    n: u16 = 0,
    timeout_ns: ?u64 = null,
    nonblocking: bool = false,
    overflow: bool = false,

    pub fn recv(s: *Select, c: anytype, dst: *@TypeOf(c.*).Elem) u16 {
        return s.add(&c.raw, .recv, @ptrCast(dst));
    }

    pub fn send(s: *Select, c: anytype, src: *const @TypeOf(c.*).Elem) u16 {
        return s.add(&c.raw, .send, @ptrCast(@constCast(src)));
    }

    pub fn timeout(s: *Select, ns: u64) void {
        s.timeout_ns = ns;
    }

    /// Return error.WouldBlock instead of parking (Go's `default:`).
    pub fn orDefault(s: *Select) void {
        s.nonblocking = true;
    }

    pub fn ok(s: *const Select, i: u16) bool {
        return s.oks[i];
    }

    fn add(s: *Select, c: *Raw, d: Dir, e: [*]u8) u16 {
        if (s.n >= max_cases) {
            s.overflow = true;
            return 0;
        }
        const i = s.n;
        s.ch[i] = c;
        s.dir[i] = d;
        s.elem[i] = e;
        s.oks[i] = false;
        s.n += 1;
        return i;
    }

    fn try1(s: *Select, i: u16) Error!bool {
        switch (s.dir[i]) {
            .recv => switch (s.ch[i].tryRecv(s.elem[i])) {
                .got => s.oks[i] = true,
                .closed => s.oks[i] = false,
                .empty => return false,
            },
            .send => switch (s.ch[i].trySend(s.elem[i])) {
                .sent => s.oks[i] = true,
                .closed => return error.Closed,
                .full => return false,
            },
        }
        return true;
    }

    pub fn wait(s: *Select) Error!u16 {
        const rt = rtm.get();
        const f = rt.self();
        if (s.overflow or s.n == 0) return error.SystemResources;
        try rt.checkCancel();
        const n = s.n;
        const start: u16 = @intCast(rt.rotor % n);
        rt.rotor +%= 1;
        var k: u16 = 0;
        while (k < n) : (k += 1) {
            const i = (start + k) % n;
            if (try s.try1(i)) return i;
        }
        if (s.nonblocking) return error.WouldBlock;

        var sel: SelState = .{};
        var ws: [max_cases]Waiter = undefined;
        const seq = f.park_seq;
        for (0..n) |i| {
            ws[i] = .{ .f = f, .seq = seq, .elem = s.elem[i], .sel = &sel, .case = @intCast(i) };
            switch (s.dir[i]) {
                .recv => s.ch[i].recvq.push(&ws[i]),
                .send => s.ch[i].sendq.push(&ws[i]),
            }
        }
        defer {
            for (0..n) |i| switch (s.dir[i]) {
                .recv => s.ch[i].recvq.remove(&ws[i]),
                .send => s.ch[i].sendq.remove(&ws[i]),
            };
        }
        if (s.timeout_ns) |ns| try rt.addTimer(rtm.nowNs() +| ns, f, seq);
        const why = rt.park();
        if (sel.fired) {
            const i = sel.case;
            s.oks[i] = ws[i].ok;
            if (s.dir[i] == .send and !ws[i].ok) return error.Closed;
            return i;
        }
        return switch (why) {
            .cancel => error.Cancelled,
            else => error.Timeout,
        };
    }
};

pub fn Chan(comptime T: type) type {
    return struct {
        const Self = @This();
        pub const Elem = T;
        raw: Raw,

        pub fn init(gpa: std.mem.Allocator, cap: usize) !Self {
            const buf = try gpa.alloc(u8, cap * @sizeOf(T));
            return .{ .raw = .{ .elem_size = @sizeOf(T), .cap = cap, .buf = buf } };
        }

        pub fn deinit(c: *Self, gpa: std.mem.Allocator) void {
            gpa.free(c.raw.buf);
        }

        pub fn send(c: *Self, v: T) Error!void {
            var s: Select = .{};
            _ = s.send(c, &v);
            _ = try s.wait();
        }

        pub fn sendTimeout(c: *Self, v: T, ns: u64) Error!void {
            var s: Select = .{};
            _ = s.send(c, &v);
            s.timeout(ns);
            _ = try s.wait();
        }

        /// Next value, or null once the channel is closed and drained.
        pub fn recv(c: *Self) Error!?T {
            var v: T = undefined;
            var s: Select = .{};
            _ = s.recv(c, &v);
            _ = try s.wait();
            return if (s.ok(0)) v else null;
        }

        pub fn recvTimeout(c: *Self, ns: u64) Error!?T {
            var v: T = undefined;
            var s: Select = .{};
            _ = s.recv(c, &v);
            s.timeout(ns);
            _ = try s.wait();
            return if (s.ok(0)) v else null;
        }

        pub fn trySend(c: *Self, v: T) Error!bool {
            var s: Select = .{};
            _ = s.send(c, &v);
            s.orDefault();
            _ = s.wait() catch |e| switch (e) {
                error.WouldBlock => return false,
                else => return e,
            };
            return true;
        }

        pub fn len(c: *const Self) usize {
            return c.raw.len;
        }

        pub fn close(c: *Self) void {
            c.raw.close();
        }
    };
}
