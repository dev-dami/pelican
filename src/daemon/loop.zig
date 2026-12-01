//! Minimal epoll readiness loop for the daemon. Kept behind this small
//! interface (add / modify / remove / wait) so it can be swapped for
//! events.Loop once that lands, without touching the server.
const std = @import("std");
const linux = std.os.linux;

pub const Ready = struct {
    tag: u64,
    readable: bool,
    writable: bool,
    /// Peer hung up or error; the fd should be drained then closed.
    hangup: bool,
};

pub const Error = error{ LoopFailed, OutOfMemory };

pub const Loop = struct {
    epfd: i32,
    raw: [64]linux.epoll_event = undefined,
    ready: [64]Ready = undefined,

    pub fn init() Error!Loop {
        const r = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(r) != .SUCCESS) return error.LoopFailed;
        return .{ .epfd = @intCast(r) };
    }

    pub fn deinit(self: *Loop) void {
        _ = linux.close(self.epfd);
    }

    fn ctl(self: *Loop, op: u32, fd: i32, tag: u64, want_write: bool) Error!void {
        return self.ctlEx(op, fd, tag, true, want_write);
    }

    fn ctlEx(self: *Loop, op: u32, fd: i32, tag: u64, want_read: bool, want_write: bool) Error!void {
        var ev: linux.epoll_event = .{
            .events = (if (want_read) @as(u32, linux.EPOLL.IN | linux.EPOLL.RDHUP) else 0) | (if (want_write) @as(u32, linux.EPOLL.OUT) else 0),
            .data = .{ .u64 = tag },
        };
        const r = linux.epoll_ctl(self.epfd, op, fd, &ev);
        if (linux.errno(r) != .SUCCESS) return error.LoopFailed;
    }

    pub fn add(self: *Loop, fd: i32, tag: u64, want_write: bool) Error!void {
        return self.ctl(linux.EPOLL.CTL_ADD, fd, tag, want_write);
    }

    pub fn modify(self: *Loop, fd: i32, tag: u64, want_write: bool) Error!void {
        return self.ctl(linux.EPOLL.CTL_MOD, fd, tag, want_write);
    }

    /// Like `modify`, choosing read interest too. A closing connection
    /// drops it: level-triggered EOF would otherwise wake the loop on
    /// every wait until the close deadline.
    pub fn modifyEx(self: *Loop, fd: i32, tag: u64, want_read: bool, want_write: bool) Error!void {
        return self.ctlEx(linux.EPOLL.CTL_MOD, fd, tag, want_read, want_write);
    }

    pub fn remove(self: *Loop, fd: i32) void {
        _ = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, fd, null);
    }

    /// Wait up to `timeout_ms` (-1 = forever). EINTR returns no events.
    pub fn wait(self: *Loop, timeout_ms: i32) Error![]const Ready {
        const r = linux.epoll_wait(self.epfd, &self.raw, self.raw.len, timeout_ms);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => return self.ready[0..0],
            else => return error.LoopFailed,
        }
        for (self.raw[0..r], 0..) |ev, i| {
            self.ready[i] = .{
                .tag = ev.data.u64,
                .readable = ev.events & linux.EPOLL.IN != 0,
                .writable = ev.events & linux.EPOLL.OUT != 0,
                .hangup = ev.events & (linux.EPOLL.HUP | linux.EPOLL.ERR | linux.EPOLL.RDHUP) != 0,
            };
        }
        return self.ready[0..r];
    }
};

/// Monotonic milliseconds.
pub fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// Monotonic microseconds.
pub fn nowUs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1_000_000 + @divTrunc(@as(i64, ts.nsec), 1000);
}

/// Wall-clock milliseconds since the epoch.
pub fn wallMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

test "loop reports a readable pipe" {
    var l = try Loop.init();
    defer l.deinit();
    var fds: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })));
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    try l.add(fds[0], 77, false);
    try std.testing.expectEqual(@as(usize, 0), (try l.wait(0)).len);
    _ = linux.write(fds[1], "x", 1);
    const r = try l.wait(1000);
    try std.testing.expectEqual(@as(usize, 1), r.len);
    try std.testing.expectEqual(@as(u64, 77), r[0].tag);
    try std.testing.expect(r[0].readable);
    try std.testing.expect(nowMs() > 0);
}
