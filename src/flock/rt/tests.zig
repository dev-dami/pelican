const std = @import("std");
const linux = std.os.linux;
const root = @import("root.zig");
const Runtime = root.Runtime;
const Chan = root.Chan;
const Select = root.Select;
const Group = root.Group;
const proc = root.proc;
const gpa = std.testing.allocator;
const ms = std.time.ns_per_ms;

/// Run `body` as the root fiber of a fresh runtime and surface its error.
fn harness(comptime body: fn (*Runtime) anyerror!void) !void {
    var rt = try Runtime.init(gpa, .{ .stack_size = 512 * 1024 });
    defer rt.deinit();
    var result: ?anyerror = null;
    const W = struct {
        fn go(r: *Runtime, out: *?anyerror) void {
            body(r) catch |e| {
                out.* = e;
            };
        }
    };
    _ = try rt.spawn(W.go, .{ &rt, &result });
    try rt.run();
    if (result) |e| return e;
}

test "spawn and join" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn work(x: *u32) void {
                    x.* += 1;
                }
                fn fails() !void {
                    return error.Boom;
                }
            };
            var x: u32 = 0;
            const t = try rt.spawn(S.work, .{&x});
            try std.testing.expect(t.alive());
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(t));
            try std.testing.expectEqual(@as(u32, 1), x);
            const t2 = try rt.spawn(S.fails, .{});
            const e = try rt.join(t2);
            try std.testing.expectEqual(@as(anyerror, error.Boom), e.?);
            // joining a finished task returns at once
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(t));
        }
    }.f);
}

test "yield ordering" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn w(r: *Runtime, log: *std.ArrayList(u8), c: u8) void {
                    for (0..3) |_| {
                        log.append(gpa, c) catch unreachable;
                        r.yield();
                    }
                }
            };
            var log: std.ArrayList(u8) = .empty;
            defer log.deinit(gpa);
            const a = try rt.spawn(S.w, .{ rt, &log, 'a' });
            const b = try rt.spawn(S.w, .{ rt, &log, 'b' });
            _ = try rt.join(a);
            _ = try rt.join(b);
            try std.testing.expectEqualStrings("ababab", log.items);
        }
    }.f);
}

test "sleep timing" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const t0 = root.nowNs();
            try rt.sleep(30 * ms);
            const dt = root.nowNs() - t0;
            try std.testing.expect(dt >= 30 * ms);
            try std.testing.expect(dt < 500 * ms);
        }
    }.f);
}

test "unbuffered chan ping-pong" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var ping = try Chan(u32).init(gpa, 0);
            defer ping.deinit(gpa);
            var pong = try Chan(u32).init(gpa, 0);
            defer pong.deinit(gpa);
            const S = struct {
                fn echo(a: *Chan(u32), b: *Chan(u32)) !void {
                    while (try a.recv()) |v| try b.send(v + 1);
                }
            };
            const t = try rt.spawn(S.echo, .{ &ping, &pong });
            for (0..100) |i| {
                try ping.send(@intCast(i));
                try std.testing.expectEqual(@as(?u32, @intCast(i + 1)), try pong.recv());
            }
            ping.close();
            _ = try rt.join(t);
        }
    }.f);
}

test "buffered chan ping-pong" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var ping = try Chan(u32).init(gpa, 4);
            defer ping.deinit(gpa);
            var pong = try Chan(u32).init(gpa, 4);
            defer pong.deinit(gpa);
            const S = struct {
                fn echo(a: *Chan(u32), b: *Chan(u32)) !void {
                    while (try a.recv()) |v| try b.send(v * 2);
                }
            };
            const t = try rt.spawn(S.echo, .{ &ping, &pong });
            for (0..4) |i| try ping.send(@intCast(i));
            for (0..4) |i| try std.testing.expectEqual(@as(?u32, @intCast(i * 2)), try pong.recv());
            // more than capacity: sender blocks until drained
            const S2 = struct {
                fn feed(c: *Chan(u32)) !void {
                    for (10..30) |i| try c.send(@intCast(i));
                }
            };
            const t2 = try rt.spawn(S2.feed, .{&ping});
            for (10..30) |i| try std.testing.expectEqual(@as(?u32, @intCast(i * 2)), try pong.recv());
            _ = try rt.join(t2);
            ping.close();
            _ = try rt.join(t);
        }
    }.f);
}

test "close drains then null" {
    try harness(struct {
        fn f(_: *Runtime) !void {
            var c = try Chan(u8).init(gpa, 3);
            defer c.deinit(gpa);
            try c.send(1);
            try c.send(2);
            c.close();
            try std.testing.expectEqual(@as(?u8, 1), try c.recv());
            try std.testing.expectEqual(@as(?u8, 2), try c.recv());
            try std.testing.expectEqual(@as(?u8, null), try c.recv());
            try std.testing.expectEqual(@as(?u8, null), try c.recv());
            try std.testing.expectError(error.Closed, c.send(3));
        }
    }.f);
}

test "select over two chans" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var a = try Chan(u32).init(gpa, 0);
            defer a.deinit(gpa);
            var b = try Chan(u32).init(gpa, 0);
            defer b.deinit(gpa);
            const S = struct {
                fn send(c: *Chan(u32), r: *Runtime, v: u32, delay: u64) !void {
                    try r.sleep(delay);
                    try c.send(v);
                }
            };
            const t1 = try rt.spawn(S.send, .{ &a, rt, @as(u32, 7), 5 * ms });
            const t2 = try rt.spawn(S.send, .{ &b, rt, @as(u32, 9), 20 * ms });
            var seen_a = false;
            var seen_b = false;
            for (0..2) |_| {
                var va: u32 = 0;
                var vb: u32 = 0;
                var s: Select = .{};
                const ia = s.recv(&a, &va);
                const ib = s.recv(&b, &vb);
                const i = try s.wait();
                if (i == ia) {
                    try std.testing.expectEqual(@as(u32, 7), va);
                    seen_a = true;
                } else {
                    try std.testing.expectEqual(ib, i);
                    try std.testing.expectEqual(@as(u32, 9), vb);
                    seen_b = true;
                }
            }
            try std.testing.expect(seen_a and seen_b);
            _ = try rt.join(t1);
            _ = try rt.join(t2);
        }
    }.f);
}

test "select timeout and default" {
    try harness(struct {
        fn f(_: *Runtime) !void {
            var a = try Chan(u32).init(gpa, 0);
            defer a.deinit(gpa);
            var v: u32 = 0;
            var s: Select = .{};
            _ = s.recv(&a, &v);
            s.timeout(10 * ms);
            const t0 = root.nowNs();
            try std.testing.expectError(error.Timeout, s.wait());
            try std.testing.expect(root.nowNs() - t0 >= 10 * ms);
            var s2: Select = .{};
            _ = s2.recv(&a, &v);
            s2.orDefault();
            try std.testing.expectError(error.WouldBlock, s2.wait());
            try std.testing.expectError(error.Timeout, a.recvTimeout(5 * ms));
        }
    }.f);
}

test "cancel a sleeping fiber" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn sleeper(r: *Runtime) !void {
                    try r.sleep(60 * std.time.ns_per_s);
                }
            };
            const t = try rt.spawn(S.sleeper, .{rt});
            rt.yield();
            const t0 = root.nowNs();
            rt.cancel(t);
            const e = try rt.join(t);
            try std.testing.expectEqual(@as(anyerror, error.Cancelled), e.?);
            try std.testing.expect(root.nowNs() - t0 < 1000 * ms);
        }
    }.f);
}

test "group wait" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn work(r: *Runtime, n: *u32, d: u64) !void {
                    try r.sleep(d);
                    n.* += 1;
                }
            };
            var n: u32 = 0;
            var g = Group.init(rt);
            defer g.deinit();
            for (1..6) |i| try g.spawn(S.work, .{ rt, &n, @as(u64, i) * ms });
            try std.testing.expectEqual(@as(?anyerror, null), try g.wait());
            try std.testing.expectEqual(@as(u32, 5), n);
        }
    }.f);
}

test "10000 fibers send to one chan" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var c = try Chan(u32).init(gpa, 64);
            defer c.deinit(gpa);
            const S = struct {
                fn s(ch: *Chan(u32), i: u32) !void {
                    try ch.send(i);
                }
            };
            const N = 10_000;
            for (0..N) |i| _ = try rt.spawn(S.s, .{ &c, @as(u32, @intCast(i)) });
            var sum: u64 = 0;
            for (0..N) |_| sum += (try c.recv()).?;
            try std.testing.expectEqual(@as(u64, N * (N - 1) / 2), sum);
        }
    }.f);
}

fn freeResult(r: proc.Result) void {
    gpa.free(r.stdout);
    gpa.free(r.stderr);
}

test "proc echo" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const r = try proc.exec(rt, gpa, &.{ "echo", "hi" }, .{});
            defer freeResult(r);
            try std.testing.expectEqualStrings("hi\n", r.stdout);
            try std.testing.expectEqual(@as(i32, 0), r.code);
            const r2 = try proc.exec(rt, gpa, &.{ "sh", "-c", "echo e >&2; exit 3" }, .{ .env_extra = &.{"X=1"} });
            defer freeResult(r2);
            try std.testing.expectEqualStrings("e\n", r2.stderr);
            try std.testing.expectEqual(@as(i32, 3), r2.code);
            const r3 = try proc.exec(rt, gpa, &.{ "sh", "-c", "echo $FLOCK_X" }, .{ .env_extra = &.{"FLOCK_X=yes"} });
            defer freeResult(r3);
            try std.testing.expectEqualStrings("yes\n", r3.stdout);
            try std.testing.expectError(error.FileNotFound, proc.exec(rt, gpa, &.{"no-such-cmd-flock"}, .{}));
        }
    }.f);
}

test "proc stdin round-trip" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            // large enough to exceed the pipe buffer both ways
            const big = try gpa.alloc(u8, 300_000);
            defer gpa.free(big);
            for (big, 0..) |*b, i| b.* = 'a' + @as(u8, @intCast(i % 26));
            const r = try proc.exec(rt, gpa, &.{"cat"}, .{ .stdin = big });
            defer freeResult(r);
            try std.testing.expectEqualSlices(u8, big, r.stdout);
        }
    }.f);
}

test "proc fd3" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const r = try proc.exec(rt, gpa, &.{ "sh", "-c", "cat <&3" }, .{ .fd3 = "from fd3" });
            defer freeResult(r);
            try std.testing.expectEqualStrings("from fd3", r.stdout);
        }
    }.f);
}

test "proc timeout kills group" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const t0 = root.nowNs();
            try std.testing.expectError(error.Timeout, proc.exec(rt, gpa, &.{ "sleep", "10" }, .{ .timeout_ns = 100 * ms }));
            try std.testing.expect(root.nowNs() - t0 < 3000 * ms);
            // shell with a child: group kill must take both
            try std.testing.expectError(error.Timeout, proc.exec(rt, gpa, &.{ "sh", "-c", "sleep 10; echo x" }, .{ .timeout_ns = 100 * ms }));
        }
    }.f);
}

test "proc cancel" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn run(r: *Runtime) !void {
                    const res = try proc.exec(r, gpa, &.{ "sleep", "10" }, .{});
                    freeResult(res);
                }
            };
            const t = try rt.spawn(S.run, .{rt});
            try rt.sleep(30 * ms);
            rt.cancel(t);
            const e = try rt.join(t);
            try std.testing.expectEqual(@as(anyerror, error.Cancelled), e.?);
        }
    }.f);
}

test "two fibers wait on the same fd, and one call lists an fd twice" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var p: [2]i32 = undefined;
            try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&p, .{ .NONBLOCK = true, .CLOEXEC = true })));
            defer _ = linux.close(p[0]);
            defer _ = linux.close(p[1]);
            const S = struct {
                fn w(r: *Runtime, fd: i32, hits: *u32) !void {
                    _ = try r.waitFd(fd, linux.EPOLL.IN, 2000 * ms);
                    hits.* += 1;
                }
                fn dbl(r: *Runtime, fd: i32, hits: *u32) !void {
                    var it = [2]root.runtime.PollItem{ .{ .fd = fd, .events = linux.EPOLL.IN }, .{ .fd = fd, .events = linux.EPOLL.IN } };
                    try r.waitFds(&it, 2000 * ms);
                    hits.* += 1;
                }
            };
            var hits: u32 = 0;
            const a = try rt.spawn(S.w, .{ rt, p[0], &hits });
            const b = try rt.spawn(S.w, .{ rt, p[0], &hits });
            const c = try rt.spawn(S.dbl, .{ rt, p[0], &hits });
            try rt.sleep(10 * ms);
            _ = linux.write(p[1], "x", 1);
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(a));
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(b));
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(c));
            try std.testing.expectEqual(@as(u32, 3), hits);
        }
    }.f);
}

test "timer heap stays bounded under early-finishing timeouts" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var c = try Chan(u32).init(gpa, 1);
            defer c.deinit(gpa);
            for (0..5000) |i| {
                try c.send(@intCast(i));
                _ = try c.recvTimeout(60 * std.time.ns_per_s);
            }
            try std.testing.expect(rt.timers.items.len < 300);
        }
    }.f);
}

test "select with no cases or too many cases errors" {
    try harness(struct {
        fn f(_: *Runtime) !void {
            var s: Select = .{};
            try std.testing.expectError(error.SystemResources, s.wait());
            var c = try Chan(u32).init(gpa, 1);
            defer c.deinit(gpa);
            var v: u32 = 0;
            var s2: Select = .{};
            for (0..root.chan.max_cases + 1) |_| _ = s2.recv(&c, &v);
            try std.testing.expectError(error.SystemResources, s2.wait());
        }
    }.f);
}
