//! Dispatch benchmarks over 32 compiled rules with templated argv from a JSON
//! payload. Two checks, both printed:
//! - "c5 bench": CPU-second microbench. One thread emits and calls
//!   `dispatch` directly; the gate is events per CPU-second of that thread
//!   (load-independent), plus p99 latency. It does not exercise the loop.
//! - "c5 loop": loop-driven. Producer threads emit through the bus, the epoll
//!   loop is woken by the bus eventfd and dispatches to a Router; delivery and
//!   plan counts must be exact. Reports wall-clock ev/s, gated at a modest
//!   floor (host load moves it).
//! Fast run: `zig test -OReleaseFast src/main.zig --test-filter "c5 "`.
const std = @import("std");
const builtin = @import("builtin");
const config = @import("../config/root.zig");
const events = @import("../events/root.zig");
const actions = @import("root.zig");

pub const Result = struct {
    p50_ns: u64,
    p99_ns: u64,
    max_ns: u64,
    /// Wall clock: depends on host load.
    events_per_s: u64,
    /// Per CPU-second of this thread: the code's own rate, load-independent.
    events_per_cpu_s: u64,
    plans: u64,
};

const Sink = struct {
    /// argv strings seen (keeps the rendered output live).
    plans: u64 = 0,
    plan_count: u64 = 0,
    fn onPlan(ctx: ?*anyopaque, p: *const actions.Plan, _: *const events.Event) void {
        const s: *Sink = @ptrCast(@alignCast(ctx.?));
        s.plans += p.command.len;
        s.plan_count += 1;
    }
};

fn rules(buf: []config.Action) []config.Action {
    const ons = [_][]const u8{ "github.pull_request.opened", "github.push", "github.*", "review.failed", "ci.*", "deploy.done" };
    const cmd_t = [_][]const u8{ "run", "--pr=${event.payload.number}", "--repo=${event.payload.repo.name}" };
    const cmd_p = [_][]const u8{ "run", "--plain" };
    for (buf, 0..) |*r, i| r.* = .{
        .name = "r",
        .on = ons[i % ons.len],
        .instance = "inst",
        .command = if (i % 2 == 0) &cmd_t else &cmd_p,
    };
    return buf;
}

fn threadCpuNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.THREAD_CPUTIME_ID, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn run(gpa: std.mem.Allocator, n_latency: usize, n_throughput: usize) !Result {
    var rbuf: [32]config.Action = undefined;
    var d = try actions.Dispatcher.init(gpa, rules(&rbuf));
    defer d.deinit(gpa);
    var bus = try events.Bus.init(gpa, .{ .max_pending = 100_000 });
    defer bus.deinit();
    var sink: Sink = .{};
    var router = actions.Router.init(gpa, &d, .{ .ctx = &sink, .on_plan = Sink.onPlan });
    defer router.deinit();
    try bus.subscribe(router.subscriber());
    const payload = "{\"number\":42,\"repo\":{\"name\":\"sail\"},\"action\":\"opened\"}";
    const topics = [_][]const u8{ "github.pull_request.opened", "github.push", "ci.build.ok", "unmatched.topic" };

    // Latency: one event at a time, emit through delivery to the sink.
    const samples = try gpa.alloc(u64, n_latency);
    defer gpa.free(samples);
    for (samples, 0..) |*s, i| {
        const t0 = events.loop.nowNs();
        _ = try bus.emit(.{ .topic = topics[i % topics.len], .payload = payload, .source = "http" });
        _ = bus.dispatch(1);
        s.* = events.loop.nowNs() - t0;
    }
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));

    // Throughput: batches of 256.
    const c0 = threadCpuNs();
    const t0 = events.loop.nowNs();
    var done: usize = 0;
    while (done < n_throughput) {
        const b = @min(256, n_throughput - done);
        for (0..b) |i| _ = try bus.emit(.{ .topic = topics[(done + i) % topics.len], .payload = payload, .source = "http" });
        done += bus.dispatch(b);
    }
    const el = @max(events.loop.nowNs() - t0, 1);
    const cpu = @max(threadCpuNs() - c0, 1);
    return .{
        .p50_ns = samples[samples.len / 2],
        .p99_ns = samples[(samples.len * 99) / 100],
        .max_ns = samples[samples.len - 1],
        .events_per_s = @intCast(@as(u128, n_throughput) * std.time.ns_per_s / el),
        .events_per_cpu_s = @intCast(@as(u128, n_throughput) * std.time.ns_per_s / cpu),
        .plans = sink.plans,
    };
}

pub const LoopResult = struct {
    delivered: u64,
    expected_events: u64,
    plans: u64,
    expected_plans: u64,
    /// Wall clock, emit start to last delivery: depends on host load.
    events_per_s: u64,
    pending_after: u32,
};

/// End-to-end through the real loop: `producers` threads emit `per` events
/// each into the bus (retrying on QueueFull), the epoll loop is woken by the
/// bus eventfd and dispatches in batches to a Router. Counts must be exact.
///
/// Failure path: producers retry only on QueueFull; any other emit error
/// stops that producer and fails the run (error.ProducerFailed). Every exit
/// path, including a failed poll, sets the cancel flag and joins all
/// producers, so a failure never hangs on producers stuck retrying a full
/// queue nobody drains.
pub fn runLoop(producers: usize, per: usize) !LoopResult {
    return runLoopOpts(producers, per, .{});
}

pub const LoopOpts = struct {
    /// Test hook: fail with error.InjectedFailure after this many polls.
    fail_after_polls: ?usize = null,
    /// Test hook: producer 0 emits an invalid topic after this many events.
    bad_emit_after: ?usize = null,
    max_pending: u32 = 10_000,
};

pub fn runLoopOpts(producers: usize, per: usize, opts: LoopOpts) !LoopResult {
    const gpa = std.heap.smp_allocator; // producers allocate concurrently
    var rbuf: [32]config.Action = undefined;
    var d = try actions.Dispatcher.init(gpa, rules(&rbuf));
    defer d.deinit(gpa);
    const payload = "{\"number\":42,\"repo\":{\"name\":\"sail\"},\"action\":\"opened\"}";
    const topics = [_][]const u8{ "github.pull_request.opened", "github.push", "ci.build.ok", "unmatched.topic" };
    // Expected plans per topic, from the dispatcher itself.
    var per_topic: [topics.len]u64 = undefined;
    {
        var a = std.heap.ArenaAllocator.init(gpa);
        defer a.deinit();
        for (topics, &per_topic) |t, *n| n.* = (try d.match(a.allocator(), .{ .topic = t, .payload = payload })).len;
    }
    var loop = try events.loop.Loop.initAlloc(gpa);
    defer loop.deinit();
    var bus = try events.Bus.init(gpa, .{ .max_pending = opts.max_pending });
    defer bus.deinit();
    try bus.attach(&loop);
    var sink: Sink = .{};
    var router = actions.Router.init(gpa, &d, .{ .ctx = &sink, .on_plan = Sink.onPlan });
    defer router.deinit();
    try bus.subscribe(router.subscriber());
    const Counter = struct {
        n: u64 = 0,
        fn on(ctx: ?*anyopaque, _: *const events.Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.n += 1;
        }
    };
    var count: Counter = .{};
    try bus.subscribe(.{ .ctx = &count, .on_event = Counter.on });

    const Ctl = struct {
        cancel: std.atomic.Value(bool) = .init(false),
        failed: std.atomic.Value(bool) = .init(false),
    };
    var ctl: Ctl = .{};
    const P = struct {
        fn run(b: *events.Bus, c: *Ctl, k: usize, n: usize, bad_after: ?usize) void {
            var i: usize = 0;
            while (i < n and !c.cancel.load(.acquire)) {
                const bad = k == 0 and bad_after != null and i == bad_after.?;
                const t = if (bad) "bad topic" else topics[(k + i) % topics.len];
                if (b.emit(.{ .topic = t, .payload = payload, .source = "http" })) |_| {
                    i += 1;
                } else |e| switch (e) {
                    error.QueueFull => _ = std.os.linux.sched_yield(),
                    else => {
                        c.failed.store(true, .release);
                        return;
                    },
                }
            }
        }
    };
    var expected_plans: u64 = 0;
    for (0..producers) |k| for (0..per) |i| {
        expected_plans += per_topic[(k + i) % topics.len];
    };
    const total: u64 = producers * per;
    const threads = try gpa.alloc(std.Thread, producers);
    defer gpa.free(threads);
    const t0 = events.loop.nowNs();
    var spawned: usize = 0;
    // Runs on every exit path: cancel first, so producers spinning on
    // QueueFull stop, then join.
    defer {
        ctl.cancel.store(true, .release);
        for (threads[0..spawned]) |t| t.join();
    }
    for (threads, 0..) |*t, k| {
        t.* = try std.Thread.spawn(.{}, P.run, .{ &bus, &ctl, k, per, opts.bad_emit_after });
        spawned += 1;
    }
    var polls: usize = 0;
    while (count.n < total and events.loop.nowNs() - t0 < 120 * std.time.ns_per_s) {
        if (ctl.failed.load(.acquire)) return error.ProducerFailed;
        if (opts.fail_after_polls) |lim| if (polls >= lim) return error.InjectedFailure;
        _ = try loop.poll({}, 100);
        polls += 1;
    }
    const el = @max(events.loop.nowNs() - t0, 1);
    return .{
        .delivered = count.n,
        .expected_events = total,
        .plans = sink.plan_count,
        .expected_plans = expected_plans,
        .events_per_s = @intCast(@as(u128, count.n) * std.time.ns_per_s / el),
        .pending_after = bus.pendingCount(),
    };
}

test "c5 loop: producers -> bus -> epoll loop -> router, exact counts, wall-clock rate" {
    const fast = builtin.mode != .Debug;
    const producers: usize = if (fast) 4 else 2;
    const per: usize = if (fast) 50_000 else 2_500;
    // Modest floors so a loaded host does not flake; the real number prints.
    const floor: u64 = if (builtin.mode == .ReleaseFast) 20_000 else 200;
    const r = try runLoop(producers, per);
    std.debug.print(
        "\nc5 loop ({s}): delivered={d}/{d} plans={d}/{d} wall={d} ev/s (floor {d})\n",
        .{ @tagName(builtin.mode), r.delivered, r.expected_events, r.plans, r.expected_plans, r.events_per_s, floor },
    );
    try std.testing.expectEqual(r.expected_events, r.delivered);
    try std.testing.expectEqual(r.expected_plans, r.plans);
    try std.testing.expectEqual(@as(u32, 0), r.pending_after);
    try std.testing.expect(r.events_per_s >= floor);
}

test "fix2: loop bench failure paths cancel and join in bounded time" {
    // Consumer fails early while producers are stuck on a tiny full queue.
    const t0 = events.loop.nowNs();
    try std.testing.expectError(error.InjectedFailure, runLoopOpts(4, 1_000_000, .{ .fail_after_polls = 2, .max_pending = 8 }));
    // A producer hits a non-QueueFull error: the run fails, nothing hangs.
    try std.testing.expectError(error.ProducerFailed, runLoopOpts(4, 1_000_000, .{ .bad_emit_after = 10, .max_pending = 8 }));
    try std.testing.expect(events.loop.nowNs() - t0 < 20 * std.time.ns_per_s);
}

test "c5 bench: dispatch latency and throughput" {
    const fast = builtin.mode != .Debug;
    const r = try run(if (fast) std.heap.smp_allocator else std.testing.allocator, if (fast) 100_000 else 5_000, if (fast) 1_000_000 else 50_000);
    std.debug.print(
        "\nc5 bench ({s}, cpu-second microbench): dispatch p50={d}ns p99={d}ns max={d}ns throughput={d} ev/s wall, {d} ev/s per cpu-second (targets: p99<100000ns, >=100000 ev/cpu-s)\n",
        .{ @tagName(builtin.mode), r.p50_ns, r.p99_ns, r.max_ns, r.events_per_s, r.events_per_cpu_s },
    );
    try std.testing.expect(r.plans > 0);
    if (builtin.mode == .ReleaseFast) {
        try std.testing.expect(r.p99_ns < 100_000);
        // CPU-time rate: wall rate on a shared, overloaded host is not the code's.
        try std.testing.expect(r.events_per_cpu_s >= 100_000);
    }
}
