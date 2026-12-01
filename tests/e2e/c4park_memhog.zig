//! c4-park e2e helper: hold N MiB of private memory with a known pattern,
//! then idle (no CPU) and answer wake probes.
//!   memhog <MiB> <dir>
//!   memhog <anything else>   fake agent CLI: sleeps 6 s, prints a result event, exits 0
//! Writes <dir>/ready once the memory is filled. Then polls every 50 ms for
//! <dir>/go.<k> (k = 1, 2, ...); for each, reads every page back, checks the
//! pattern, and writes <dir>/done.<k> = "ok <touch_ms>" or "bad <page>".
//! The poll is a nanosleep + one openat: far under 1% CPU, so the instance
//! counts as idle and gets parked.
const std = @import("std");
const linux = std.os.linux;

const page = 4096;

fn sleepMs(ms: u64) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * std.time.ns_per_ms) };
    _ = linux.nanosleep(&ts, null);
}

fn monoMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

fn writeFile(dir: []const u8, name: []const u8, data: []const u8) void {
    var pb: [512]u8 = undefined;
    const tmp = std.fmt.bufPrintZ(&pb, "{s}/.{s}.tmp", .{ dir, name }) catch return;
    const fd = linux.open(tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
    if (linux.errno(fd) != .SUCCESS) return;
    _ = linux.write(@intCast(fd), data.ptr, data.len);
    _ = linux.close(@intCast(fd));
    var qb: [512]u8 = undefined;
    const dst = std.fmt.bufPrintZ(&qb, "{s}/{s}", .{ dir, name }) catch return;
    _ = linux.rename(tmp, dst);
}

fn exists(dir: []const u8, name: []const u8) bool {
    var pb: [512]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "{s}/{s}", .{ dir, name }) catch return false;
    return linux.errno(linux.access(p, linux.F_OK)) == .SUCCESS;
}

fn pat(i: usize) u64 {
    return @as(u64, i) *% 0x9E3779B97F4A7C15 ^ 0xC4;
}

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    // Fake agent CLI mode (`claude -p ...`): a turn that runs 6 s and exits.
    const mib = if (args.len >= 3) std.fmt.parseInt(usize, args[1], 10) catch null else null;
    if (mib == null) {
        sleepMs(6000);
        // A turn needs a stream-json result event (jf2-turn).
        const line = "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"c4park fake turn\"}\n";
        _ = linux.write(1, line, line.len);
        return 0;
    }
    const dir = args[2];
    const len = mib.? << 20;
    const r = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (linux.errno(r) != .SUCCESS) return 3;
    const mem: [*]u8 = @ptrFromInt(r);
    const pages = len / page;
    var i: usize = 0;
    while (i < pages) : (i += 1) {
        const w: *u64 = @ptrCast(@alignCast(mem + i * page));
        w.* = pat(i);
        // Fill the rest of the page too (no zero-page dedup by the kernel).
        @memset(mem[i * page + 8 .. (i + 1) * page], @truncate(i));
    }
    writeFile(dir, "ready", "ok\n");
    var k: u32 = 1;
    while (true) {
        var nb: [32]u8 = undefined;
        const go = std.fmt.bufPrint(&nb, "go.{d}", .{k}) catch unreachable;
        if (!exists(dir, go)) {
            sleepMs(50);
            continue;
        }
        const t0 = monoMs();
        var bad: ?usize = null;
        i = 0;
        while (i < pages) : (i += 1) {
            const w: *const u64 = @ptrCast(@alignCast(mem + i * page));
            if (w.* != pat(i) or mem[(i + 1) * page - 1] != @as(u8, @truncate(i))) {
                bad = i;
                break;
            }
        }
        const dt = monoMs() - t0;
        var ob: [64]u8 = undefined;
        const out = if (bad) |b| std.fmt.bufPrint(&ob, "bad {d}\n", .{b}) catch unreachable else std.fmt.bufPrint(&ob, "ok {d}\n", .{dt}) catch unreachable;
        var db: [32]u8 = undefined;
        writeFile(dir, std.fmt.bufPrint(&db, "done.{d}", .{k}) catch unreachable, out);
        k += 1;
    }
}
