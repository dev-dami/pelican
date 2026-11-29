//! In-memory dispatch benchmark: emit -> bus -> Router (32 compiled rules,
//! templated argv from JSON payload) -> plan sink. Prints numbers.
//! Fast run: `zig test -OReleaseFast src/main.zig --test-filter "c5 bench"`.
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
    plans: u64 = 0,
    fn onPlan(ctx: ?*anyopaque, p: *const actions.Plan, _: *const events.Event) void {
        const s: *Sink = @ptrCast(@alignCast(ctx.?));
        s.plans += p.command.len;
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

test "c5 bench: dispatch latency and throughput" {
    const fast = builtin.mode != .Debug;
    const r = try run(if (fast) std.heap.smp_allocator else std.testing.allocator, if (fast) 100_000 else 5_000, if (fast) 1_000_000 else 50_000);
    std.debug.print(
        "\nc5 bench ({s}): dispatch p50={d}ns p99={d}ns max={d}ns throughput={d} ev/s wall, {d} ev/s per cpu-second (targets: p99<100000ns, >=100000 ev/s)\n",
        .{ @tagName(builtin.mode), r.p50_ns, r.p99_ns, r.max_ns, r.events_per_s, r.events_per_cpu_s },
    );
    try std.testing.expect(r.plans > 0);
    if (builtin.mode == .ReleaseFast) {
        try std.testing.expect(r.p99_ns < 100_000);
        // CPU-time rate: wall rate on a shared, overloaded host is not the code's.
        try std.testing.expect(r.events_per_cpu_s >= 100_000);
    }
}
