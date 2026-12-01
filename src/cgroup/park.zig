//! Park helpers (c4-park): push a frozen instance group's memory to swap
//! (memory.reclaim) and pull it back before thaw (process_madvise
//! MADV_WILLNEED over every private writable mapping). Policy lives in
//! governor/park.zig; the daemon wiring in daemon/park.zig.
const std = @import("std");
const linux = std.os.linux;
const root = @import("root.zig");
const fs = @import("fs.zig");

const Group = root.Group;
const Error = root.Error;

pub const Reclaimed = struct {
    /// Bytes memory.current dropped by.
    freed: u64 = 0,
    /// The kernel could not find that much (EAGAIN): little more to take.
    partial: bool = false,
};

/// Ask the kernel to reclaim up to `bytes` from the group (memory.reclaim).
/// One write blocks until the kernel is done with it, so callers keep
/// `bytes` small (daemon/park.zig: a few MiB per write, a time budget per
/// pass). A partial reclaim (EAGAIN) is not an error.
pub fn reclaim(g: Group, bytes: u64) Error!Reclaimed {
    if (bytes == 0) return .{};
    const before = memCurrent(g) catch 0;
    var b: [24]u8 = undefined;
    const s = std.fmt.bufPrint(&b, "{d}", .{bytes}) catch unreachable;
    var partial = false;
    fs.write(g.fd, "memory.reclaim", s) catch |e| switch (e) {
        error.Busy => partial = true, // EAGAIN: reclaimed less than asked
        else => return @errorCast(e),
    };
    const after = memCurrent(g) catch before;
    return .{ .freed = before -| after, .partial = partial };
}

pub fn memCurrent(g: Group) Error!u64 {
    return readU64(g.fd, "memory.current");
}

/// memory.swap.current; 0 when the kernel has no swap accounting.
pub fn swapCurrent(g: Group) u64 {
    return readU64(g.fd, "memory.swap.current") catch 0;
}

/// memory.swap.max; maxInt = "max"; 0 when absent (no swap accounting).
pub fn swapMax(g: Group) u64 {
    var b: [32]u8 = undefined;
    const t = fs.read(g.fd, "memory.swap.max", &b) catch return 0;
    const v = std.mem.trim(u8, t, " \n");
    if (std.mem.eql(u8, v, "max")) return std.math.maxInt(u64);
    return std.fmt.parseInt(u64, v, 10) catch 0;
}

fn readU64(dfd: i32, name: []const u8) Error!u64 {
    var b: [32]u8 = undefined;
    const t = fs.read(dfd, name, &b) catch |e| return @errorCast(e);
    return std.fmt.parseInt(u64, std.mem.trim(u8, t, " \n"), 10) catch error.InvalidFormat;
}

/// Free host swap in bytes (/proc/meminfo SwapFree); 0 = none or unknown.
pub fn hostSwapFree() u64 {
    const fd = fs.openAbsDir("/proc") catch return 0;
    defer fs.close(fd);
    var b: [4096]u8 = undefined;
    const t = fs.read(fd, "meminfo", &b) catch return 0;
    return meminfoKb(t, "SwapFree:") * 1024;
}

pub fn meminfoKb(text: []const u8, key: []const u8) u64 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (!std.mem.startsWith(u8, line, key)) continue;
        var f = std.mem.tokenizeAny(u8, line[key.len..], " \tkB");
        const v = f.next() orelse return 0;
        return std.fmt.parseInt(u64, v, 10) catch 0;
    }
    return 0;
}

pub const Prefetch = struct {
    /// Processes advised, process_madvise calls made, calls that failed.
    procs: u32 = 0,
    calls: u32 = 0,
    errors: u32 = 0,
    /// Pids dropped: gone, or no longer in the group once pinned.
    dropped: u32 = 0,
    /// Bytes of private writable mappings covered.
    bytes: u64 = 0,
    /// First failure's errno (e.g. PERM without CAP_SYS_NICE).
    first_err: linux.E = .SUCCESS,
    /// The deadline passed before every process was advised.
    timed_out: bool = false,

    /// At least one advice call succeeded.
    pub fn advised(p: Prefetch) bool {
        return p.calls > p.errors;
    }
};

const MADV_WILLNEED: usize = 3;
const Iovec = extern struct { base: usize, len: usize };
/// Below IOV_MAX (1024).
const batch = 512;
/// Processes advised per group, at most.
pub const max_procs = 512;

/// process_madvise(MADV_WILLNEED) over every private writable mapping of
/// each process of `g`: swapped-out anon pages are read back into the swap
/// cache asynchronously. Meant for a frozen group, before thaw. Needs
/// CAP_SYS_NICE (kernel rule for another process's mm).
///
/// Every pid is pinned with a pidfd first, then cgroup.procs is read again
/// and a pid no longer listed is dropped, so a pid recycled between the two
/// reads is never advised. `deadline_ms` (fs.nowMs clock) is checked
/// before each process and while its maps are read.
pub fn prefetch(g: Group, deadline_ms: u64) Prefetch {
    var r: Prefetch = .{};
    var listed: [max_procs]linux.pid_t = undefined;
    const pids = root.procs(g, &listed) catch return r;
    var pinned: [max_procs]Pinned = undefined;
    var n: usize = 0;
    for (pids) |pid| {
        const pfd_r = linux.pidfd_open(pid, 0);
        if (linux.errno(pfd_r) != .SUCCESS) {
            r.dropped += 1;
            continue;
        }
        pinned[n] = .{ .pid = pid, .fd = @intCast(pfd_r) };
        n += 1;
    }
    defer for (pinned[0..n]) |p| if (p.fd >= 0) fs.close(p.fd);
    var again: [max_procs]linux.pid_t = undefined;
    const now_listed = root.procs(g, &again) catch &[_]linux.pid_t{};
    r.dropped += keepListed(pinned[0..n], now_listed);
    for (pinned[0..n]) |p| {
        if (p.fd < 0) continue;
        if (fs.nowMs() >= deadline_ms) {
            r.timed_out = true;
            break;
        }
        advise(&r, p.pid, p.fd, deadline_ms);
    }
    return r;
}

pub const Pinned = struct { pid: linux.pid_t, fd: i32 };

/// Close and mark (fd = -1) every pinned pid missing from `listed`.
/// Returns how many were dropped.
pub fn keepListed(pinned: []Pinned, listed: []const linux.pid_t) u32 {
    var dropped: u32 = 0;
    for (pinned) |*p| {
        if (p.fd < 0) continue;
        if (std.mem.indexOfScalar(linux.pid_t, listed, p.pid) != null) continue;
        fs.close(p.fd);
        p.fd = -1;
        dropped += 1;
    }
    return dropped;
}

fn advise(r: *Prefetch, pid: linux.pid_t, pfd: i32, deadline_ms: u64) void {
    var iov: [batch]Iovec = undefined;
    var pb: [32]u8 = undefined;
    const dir = std.fmt.bufPrint(&pb, "/proc/{d}", .{pid}) catch return;
    const dfd = fs.openAbsDir(dir) catch return;
    defer fs.close(dfd);
    r.procs += 1;
    const Ctx = struct {
        iov: *[batch]Iovec,
        n: usize = 0,
        lines: u32 = 0,
        stop: bool = false,
        pfd: i32,
        deadline: u64,
        r: *Prefetch,
        fn flush(c: *@This()) void {
            if (c.n == 0) return;
            const rc = linux.syscall5(.process_madvise, @intCast(c.pfd), @intFromPtr(c.iov), c.n, MADV_WILLNEED, 0);
            c.r.calls += 1;
            const e = linux.errno(rc);
            if (e != .SUCCESS) {
                c.r.errors += 1;
                if (c.r.first_err == .SUCCESS) c.r.first_err = e;
            }
            c.n = 0;
        }
        fn each(c: *@This(), line: []const u8) void {
            if (c.stop) return;
            c.lines += 1;
            if (c.lines % 64 == 0 and fs.nowMs() >= c.deadline) {
                c.stop = true;
                c.r.timed_out = true;
                return;
            }
            const m = privateWritable(line) orelse return;
            c.iov[c.n] = .{ .base = m.lo, .len = m.hi - m.lo };
            c.r.bytes += m.hi - m.lo;
            c.n += 1;
            if (c.n == batch) c.flush();
        }
    };
    var c: Ctx = .{ .iov = &iov, .pfd = pfd, .deadline = deadline_ms, .r = r };
    eachMapLine(dfd, &c) catch {};
    c.flush();
}

/// /proc/<pid>/maps lines can exceed fs.eachLine's 255-byte record cap (long
/// paths), so read in chunks and keep only the first 64 bytes of each line
/// (address range and perms are at the start).
fn eachMapLine(dfd: i32, c: anytype) Error!void {
    const fd = fs.openFile(dfd, "maps", .RDONLY, false) catch |e| return @errorCast(e);
    defer fs.close(fd);
    var buf: [8192]u8 = undefined;
    var head: [64]u8 = undefined;
    var hn: usize = 0;
    var skipping = false;
    while (true) {
        const r = linux.read(fd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS) return error.Unexpected;
        if (r == 0) break;
        for (buf[0..r]) |ch| {
            if (ch == '\n') {
                c.each(head[0..hn]);
                hn = 0;
                skipping = false;
                continue;
            }
            if (skipping) continue;
            if (hn == head.len) {
                skipping = true;
                continue;
            }
            head[hn] = ch;
            hn += 1;
        }
    }
}

const Range = struct { lo: usize, hi: usize };

/// "lo-hi rw?p ..." -> the range, when writable and private.
pub fn privateWritable(line: []const u8) ?Range {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    const addr = it.next() orelse return null;
    const perms = it.next() orelse return null;
    if (perms.len < 4 or perms[1] != 'w' or perms[3] != 'p') return null;
    const dash = std.mem.indexOfScalar(u8, addr, '-') orelse return null;
    const lo = std.fmt.parseInt(usize, addr[0..dash], 16) catch return null;
    const hi = std.fmt.parseInt(usize, addr[dash + 1 ..], 16) catch return null;
    if (hi <= lo) return null;
    return .{ .lo = lo, .hi = hi };
}

test "maps line: private writable only" {
    const r = privateWritable("7f00a000-7f00c000 rw-p 00000000 00:00 0 [heap]").?;
    try std.testing.expectEqual(@as(usize, 0x7f00a000), r.lo);
    try std.testing.expectEqual(@as(usize, 0x7f00c000), r.hi);
    try std.testing.expect(privateWritable("7f00a000-7f00c000 r--p 00000000 00:00 0") == null);
    try std.testing.expect(privateWritable("7f00a000-7f00c000 rw-s 00000000 00:00 0 /dev/shm/x") == null);
    try std.testing.expect(privateWritable("garbage") == null);
    try std.testing.expect(privateWritable("10-5 rw-p") == null);
}

test "meminfo SwapFree parse" {
    const t = "MemTotal:        8131760 kB\nSwapTotal:       8388604 kB\nSwapFree:        6382060 kB\n";
    try std.testing.expectEqual(@as(u64, 6382060), meminfoKb(t, "SwapFree:"));
    try std.testing.expectEqual(@as(u64, 0), meminfoKb(t, "Nope:"));
}

/// Test helper: CAP_SYS_NICE (bit 23) in this process's effective set.
fn hasSysNice() bool {
    const dfd = fs.openAbsDir("/proc/self") catch return false;
    defer fs.close(dfd);
    const fd = fs.openFile(dfd, "status", .RDONLY, false) catch return false;
    defer fs.close(fd);
    var buf: [4096]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return false;
    const s = buf[0..n];
    const at = std.mem.indexOf(u8, s, "CapEff:\t") orelse return false;
    const rest = s[at + "CapEff:\t".len ..];
    const end = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
    const caps = std.fmt.parseInt(u64, rest[0..end], 16) catch return false;
    return caps & (@as(u64, 1) << 23) != 0;
}

test "prefetch on self: own private mappings advised" {
    // Kernel 6.8 asks CAP_SYS_NICE even for the caller's own mm (the
    // same-mm exemption is newer): as root every call succeeds; without
    // the capability (the rootless leg of t_c2_cgroup) every call is EPERM.
    var r: Prefetch = .{};
    const pfd_r = linux.pidfd_open(linux.getpid(), 0);
    try std.testing.expect(linux.errno(pfd_r) == .SUCCESS);
    defer fs.close(@intCast(pfd_r));
    advise(&r, linux.getpid(), @intCast(pfd_r), fs.nowMs() + 10_000);
    try std.testing.expectEqual(@as(u32, 1), r.procs);
    try std.testing.expect(r.calls >= 1);
    try std.testing.expect(r.bytes > 0);
    if (hasSysNice()) {
        try std.testing.expect(r.advised());
    } else if (r.first_err == .PERM) {
        try std.testing.expectEqual(r.calls, r.errors);
    } else {
        // A newer kernel (same-mm exemption): advised without the capability.
        try std.testing.expect(r.advised());
    }
    // A deadline already past: stops inside the maps read, nothing more.
    var late: Prefetch = .{};
    advise(&late, linux.getpid(), @intCast(pfd_r), 0);
    try std.testing.expect(late.timed_out or late.bytes > 0);
}

test "prefetch: advised only when a call succeeded" {
    try std.testing.expect(!(Prefetch{}).advised());
    try std.testing.expect(!(Prefetch{ .calls = 2, .errors = 2 }).advised());
    try std.testing.expect((Prefetch{ .calls = 2, .errors = 1 }).advised());
}

test "prefetch: a pinned pid no longer in the group is dropped" {
    const a = linux.pidfd_open(linux.getpid(), 0);
    const b = linux.pidfd_open(linux.getpid(), 0);
    try std.testing.expect(linux.errno(a) == .SUCCESS and linux.errno(b) == .SUCCESS);
    var pinned = [_]Pinned{ .{ .pid = 100, .fd = @intCast(a) }, .{ .pid = 200, .fd = @intCast(b) } };
    const listed = [_]linux.pid_t{ 200, 300 };
    try std.testing.expectEqual(@as(u32, 1), keepListed(&pinned, &listed));
    try std.testing.expectEqual(@as(i32, -1), pinned[0].fd);
    try std.testing.expect(pinned[1].fd >= 0);
    fs.close(pinned[1].fd);
}
