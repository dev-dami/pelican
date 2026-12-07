//! HTTPS POST through curl, run on the event loop by proc.exec. Headers go
//! over fd 3 (`-H @/dev/fd/3`) so API keys never appear in argv.
const std = @import("std");
const rtp = @import("../rt/root.zig");

pub const Error = error{ CurlFailed } || rtp.proc.Error;

/// Response body. `arena` receives the result bytes.
pub fn post(
    rt: *rtp.Runtime,
    arena: std.mem.Allocator,
    url: []const u8,
    headers: []const u8,
    body: []const u8,
    max_time_s: u32,
) Error![]const u8 {
    const t = std.fmt.allocPrint(arena, "{d}", .{max_time_s}) catch return error.OutOfMemory;
    const argv = [_][]const u8{ "curl", "-sS", "--max-time", t, "-H", "@/dev/fd/3", "--data-binary", "@-", url };
    const r = try rtp.proc.exec(rt, arena, &argv, .{
        .stdin = body,
        .fd3 = headers,
        .timeout_ns = (@as(u64, max_time_s) + 10) * std.time.ns_per_s,
    });
    if (r.code != 0) return error.CurlFailed;
    return r.stdout;
}
