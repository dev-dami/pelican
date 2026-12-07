//! flock demo: 100k fibers each sleep 1ms then send to one channel.
const std = @import("std");
const linux = std.os.linux;
const flock = @import("flock/rt/root.zig");

const N = 100_000;

fn worker(rt: *flock.Runtime, c: *flock.Chan(u32), i: u32) !void {
    try rt.sleep(std.time.ns_per_ms);
    try c.send(i);
}

fn collector(c: *flock.Chan(u32), out: *u64) !void {
    var n: u64 = 0;
    while (n < N) : (n += 1) _ = (try c.recv()).?;
    out.* = n;
}

fn rssKb() u64 {
    var buf: [128]u8 = undefined;
    const r = linux.open("/proc/self/statm", .{}, 0);
    if (linux.errno(r) != .SUCCESS) return 0;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    const n = linux.read(fd, &buf, buf.len);
    var it = std.mem.tokenizeScalar(u8, buf[0..n], ' ');
    _ = it.next();
    const pages = std.fmt.parseInt(u64, it.next() orelse "0", 10) catch 0;
    return pages * 4;
}

fn print(comptime fmt: []const u8, args: anytype) void {
    var buf: [256]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    _ = linux.write(1, s.ptr, s.len);
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    const gpa = arena.allocator();
    var rt = try flock.Runtime.init(gpa, .{ .stack_size = 16 * 1024, .guard = false, .stack_cache = N });
    defer rt.deinit();
    var c = try flock.Chan(u32).init(gpa, 1024);
    var got: u64 = 0;
    const t0 = flock.nowNs();
    _ = try rt.spawn(collector, .{ &c, &got });
    for (0..N) |i| _ = try rt.spawn(worker, .{ &rt, &c, @as(u32, @intCast(i)) });
    try rt.run();
    const ms = (flock.nowNs() - t0) / std.time.ns_per_ms;
    print("fibers={d} received={d} elapsed_ms={d} rss_kb={d}\n", .{ N, got, ms, rssKb() });
}
