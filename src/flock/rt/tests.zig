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
            // Every registration the runtime opened on their behalf is gone.
            try std.testing.expectEqual(@as(usize, 0), rt.dups.items.len);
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

test "spawn rejects arguments that do not fit the stack" {
    // 8 KiB stacks with a guard page: a 16 KiB argument tuple cannot be
    // placed above the guard, and spawn must say so instead of faulting.
    var rt = try Runtime.init(gpa, .{ .stack_size = 8 * 1024 });
    defer rt.deinit();
    const S = struct {
        fn big(buf: [16 * 1024]u8) void {
            _ = buf;
        }
        fn small(v: u32, out: *u32) void {
            out.* = v;
        }
    };
    var blob: [16 * 1024]u8 = undefined;
    @memset(blob[0..], 1);
    try std.testing.expectError(error.StackTooSmall, rt.spawn(S.big, .{blob}));
    // The fiber header and its stack went back to the pools, not leaked.
    try std.testing.expectEqual(@as(usize, 0), rt.live);
    try std.testing.expectEqual(@as(usize, 1), rt.stack_cache.items.len);

    var out: u32 = 0;
    _ = try rt.spawn(S.small, .{ 7, &out });
    try rt.run();
    try std.testing.expectEqual(@as(u32, 7), out);
    try std.testing.expectEqual(@as(usize, 0), rt.live);
}

test "join on a finished task returns its error" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn fails() !void {
                    return error.Boom;
                }
                fn ok(x: *u32) void {
                    x.* = 5;
                }
            };
            const t = try rt.spawn(S.fails, .{});
            // Let the fiber run to completion and be recycled before joining,
            // so the header no longer carries its result.
            try rt.sleep(5 * ms);
            try std.testing.expect(!t.alive());
            try std.testing.expectEqual(@as(anyerror, error.Boom), (try rt.join(t)).?);
            // ... and a successful task reports no error.
            var x: u32 = 0;
            const t2 = try rt.spawn(S.ok, .{&x});
            try rt.sleep(5 * ms);
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(t2));
            try std.testing.expectEqual(@as(u32, 5), x);
        }
    }.f);
}

test "proc feeds stdin after the child closes stdout and stderr" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const big = try gpa.alloc(u8, 1024 * 1024);
            defer gpa.free(big);
            @memset(big, 'z');
            // The child closes both output streams up front and then reads all
            // of stdin; the runtime must keep the write end open until it is
            // drained, and the shell's exit status doubles as the byte count
            // check.
            const r = try proc.exec(rt, gpa, &.{ "sh", "-c", "exec >&- 2>&-; [ \"$(cat | wc -c)\" -eq 1048576 ]" }, .{
                .stdin = big,
                .timeout_ns = 30 * std.time.ns_per_s,
            });
            defer freeResult(r);
            try std.testing.expectEqual(@as(usize, 0), r.stdout.len);
            try std.testing.expectEqual(@as(usize, 0), r.stderr.len);
            try std.testing.expectEqual(@as(i32, 0), r.code);
        }
    }.f);
}

test "a child that stops reading stdin raises no fatal SIGPIPE" {
    // A test runner may inherit SIGPIPE ignored or blocked. The runtime has to
    // cope with the disposition a plain program starts with, so pin it to
    // SIG_DFL and unblock it here, and put the old state back afterwards.
    var old_act: linux.Sigaction = undefined;
    _ = linux.sigaction(.PIPE, null, &old_act);
    const dfl: linux.Sigaction = .{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
    _ = linux.sigaction(.PIPE, &dfl, null);
    var pipe_set = linux.sigemptyset();
    linux.sigaddset(&pipe_set, .PIPE);
    var old_mask: linux.sigset_t = undefined;
    _ = linux.sigprocmask(linux.SIG.UNBLOCK, &pipe_set, &old_mask);
    defer {
        _ = linux.sigaction(.PIPE, &old_act, null);
        _ = linux.sigprocmask(linux.SIG.SETMASK, &old_mask, null);
    }
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const big = try gpa.alloc(u8, 1024 * 1024);
            defer gpa.free(big);
            @memset(big, 'q');
            // stdin is closed before the child exits: the writes get EPIPE,
            // and the pending SIGPIPE must be swallowed by the runtime rather
            // than killing the process.
            const r = try proc.exec(rt, gpa, &.{ "sh", "-c", "exec 0<&-; exit 0" }, .{
                .stdin = big,
                .timeout_ns = 30 * std.time.ns_per_s,
            });
            defer freeResult(r);
            try std.testing.expectEqual(@as(i32, 0), r.code);
            // The runtime is still healthy afterwards.
            const r2 = try proc.exec(rt, gpa, &.{ "echo", "alive" }, .{});
            defer freeResult(r2);
            try std.testing.expectEqualStrings("alive\n", r2.stdout);
        }
    }.f);
}

test "runtime deinit closes a registration no fiber unwound" {
    // A fiber that never returns from waitFds cannot run its own cleanup, so
    // the runtime owns the registration and has to close it.
    var rt = try Runtime.init(gpa, .{});
    var p: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&p, .{ .NONBLOCK = true, .CLOEXEC = true })));
    defer _ = linux.close(p[0]);
    defer _ = linux.close(p[1]);
    const d = linux.fcntl(p[0], linux.F.DUPFD_CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(d));
    try rt.dups.append(gpa, @intCast(d));
    rt.deinit();
    try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(@intCast(d), linux.F.GETFD, 0)));
}

test "deadlock unwinds parked select waiters out of channel queues" {
    var rt = try Runtime.init(gpa, .{ .stack_size = 512 * 1024 });
    defer rt.deinit();
    var c = try Chan(u32).init(gpa, 0);
    defer c.deinit(gpa);
    const S = struct {
        fn waiter(ch: *Chan(u32)) void {
            _ = ch.recv() catch {};
        }
    };
    _ = try rt.spawn(S.waiter, .{&c});
    try std.testing.expectError(error.Deadlock, rt.run());
    // Without the unwind the parked fiber's stack-resident waiter would still
    // be linked here when the stacks are unmapped.
    try std.testing.expect(c.raw.recvq.head == null);
    try std.testing.expectEqual(@as(usize, 0), rt.live);
}

test "Group.wait cancelled cancels and joins children before returning" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn child(r: *Runtime, alive: *u32) !void {
                    alive.* += 1;
                    defer alive.* -= 1;
                    // Cleanup that takes a few turns after the cancel.
                    r.sleep(10_000 * ms) catch {};
                    for (0..3) |_| r.yield();
                }
                fn parent(r: *Runtime, alive: *u32, left_with: *u32) !void {
                    var g = Group.init(r);
                    defer g.deinit();
                    try g.spawn(child, .{ r, alive });
                    try g.spawn(child, .{ r, alive });
                    const e = g.wait();
                    left_with.* = alive.*;
                    try std.testing.expectError(error.Cancelled, e);
                }
            };
            var alive: u32 = 0;
            var left_with: u32 = 99;
            const p = try rt.spawn(S.parent, .{ rt, &alive, &left_with });
            try rt.sleep(5 * ms);
            try std.testing.expectEqual(@as(u32, 2), alive);
            rt.cancel(p);
            try std.testing.expectEqual(@as(?anyerror, null), try rt.join(p));
            try std.testing.expectEqual(@as(u32, 0), left_with);
        }
    }.f);
}

test "join of a task evicted from the finish ring is ResultEvicted" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn fails() !void {
                    return error.Boom;
                }
                fn nop() void {}
            };
            const first = try rt.spawn(S.fails, .{});
            for (0..4200) |_| _ = try rt.spawn(S.nop, .{});
            try rt.sleep(20 * ms);
            try std.testing.expectError(error.ResultEvicted, rt.join(first));
        }
    }.f);
}
