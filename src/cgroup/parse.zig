//! Pure parsers for cgroup v2 file formats. No I/O.
const std = @import("std");

/// One PSI line: "some avg10=0.00 avg60=0.00 avg300=0.00 total=0".
pub const PsiLine = struct {
    avg10: f32 = 0,
    avg60: f32 = 0,
    avg300: f32 = 0,
    /// Total stall time in microseconds.
    total_us: u64 = 0,
};

pub const Psi = struct {
    some: PsiLine = .{},
    full: PsiLine = .{},
    /// The file had a "full" line (cgroup cpu.pressure has one since 5.13).
    has_full: bool = false,

    /// Admission's stall signal (jf2-admit2): "full" avg10, the share of
    /// time every non-idle task of the group was stalled at once, i.e. the
    /// whole group made no progress. "some" only says one task waited,
    /// which on a shared host is mostly the neighbours' load. A file with
    /// no "full" line (cgroup cpu.pressure before 5.13) falls back to
    /// "some" avg10.
    pub fn stallAvg10(p: Psi) f32 {
        return if (p.has_full) p.full.avg10 else p.some.avg10;
    }
};

pub const ParseError = error{InvalidFormat};

/// Strict: each "some"/"full" line needs avg10, and averages must be
/// percentages (0..100). Anything else is InvalidFormat, which callers
/// treat as unknown pressure, never as zero.
pub fn psi(text: []const u8) ParseError!Psi {
    var out: Psi = .{};
    var seen_some = false;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        const kind = it.next() orelse continue;
        const dst: *PsiLine = if (std.mem.eql(u8, kind, "some")) blk: {
            seen_some = true;
            break :blk &out.some;
        } else if (std.mem.eql(u8, kind, "full")) blk: {
            out.has_full = true;
            break :blk &out.full;
        } else continue;
        var has_avg10 = false;
        while (it.next()) |kv| {
            const eq = std.mem.indexOfScalar(u8, kv, '=') orelse return error.InvalidFormat;
            const k = kv[0..eq];
            const v = kv[eq + 1 ..];
            if (std.mem.eql(u8, k, "total")) {
                dst.total_us = std.fmt.parseInt(u64, v, 10) catch return error.InvalidFormat;
            } else {
                const f = std.fmt.parseFloat(f32, v) catch return error.InvalidFormat;
                if (!(f >= 0 and f <= 100)) return error.InvalidFormat;
                if (std.mem.eql(u8, k, "avg10")) has_avg10 = true;
                if (std.mem.eql(u8, k, "avg10")) dst.avg10 = f else if (std.mem.eql(u8, k, "avg60")) dst.avg60 = f else if (std.mem.eql(u8, k, "avg300")) dst.avg300 = f;
            }
        }
        if (!has_avg10) return error.InvalidFormat;
    }
    if (!seen_some) return error.InvalidFormat;
    return out;
}

/// Value of `key` in a flat-keyed file ("key value\n" lines), e.g.
/// memory.stat, memory.events, cpu.stat, cgroup.events.
pub fn keyed(text: []const u8, key: []const u8) ?u64 {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
        if (!std.mem.eql(u8, line[0..sp], key)) continue;
        return std.fmt.parseInt(u64, std.mem.trim(u8, line[sp + 1 ..], " "), 10) catch null;
    }
    return null;
}

/// Committed memory of a cgroup (jf2-admit2): memory.current less the page
/// cache the kernel can drop at once, without swap or I/O: the file LRUs
/// (active_file + inactive_file) minus their dirty and writeback part
/// (file_dirty + file_writeback), floored at 0. Dirty and writeback pages
/// sit on the file LRUs but cannot be dropped until written out; under a
/// hard memory.max the writer stalls in reclaim (or is OOM-killed) first,
/// so they count as committed. Reclaimable slab (slab_reclaimable:
/// dentries, inodes) stays counted as well: it is freed only through
/// shrinkers, at their pace and not reliably under a cgroup limit, so it
/// is not budgeted as free (deducting half of it would be a guess with no
/// kernel guarantee behind it). Everything else stays counted too: anon,
/// shmem/tmpfs (swap-backed, on the anon LRU, so not in the file LRUs
/// although memory.stat "file" includes it), kernel stacks, page tables,
/// unreclaimable slab, sockets, percpu, vmalloc, and any charge a later
/// kernel adds to memory.current. Subtracting known-reclaimable keys from
/// memory.current (rather than adding anon + kernel) fails safe: a missing
/// LRU key subtracts nothing. active_file counts as reclaimable: under
/// pressure the kernel deactivates and drops it; a workload that needs it
/// back refaults, which shows as memory pressure.
pub fn committed(memory_current: u64, stat: []const u8) u64 {
    const lru = (keyed(stat, "active_file") orelse 0) +| (keyed(stat, "inactive_file") orelse 0);
    const pinned = (keyed(stat, "file_dirty") orelse 0) +| (keyed(stat, "file_writeback") orelse 0);
    return memory_current -| (lru -| pinned);
}

/// Single value file: a number or "max" (null).
pub fn maxOrNum(text: []const u8) ParseError!?u64 {
    const t = std.mem.trim(u8, text, " \n");
    if (std.mem.eql(u8, t, "max")) return null;
    return std.fmt.parseInt(u64, t, 10) catch error.InvalidFormat;
}

/// From /proc/self/cgroup, the v2 path (line "0::<path>").
pub fn selfCgroupV2(text: []const u8) ?[]const u8 {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::")) return line[3..];
    }
    return null;
}

pub fn hasWord(list: []const u8, word: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, list, " \n");
    while (it.next()) |w| if (std.mem.eql(u8, w, word)) return true;
    return false;
}

test "psi parses some and full" {
    const p = try psi("some avg10=1.50 avg60=0.25 avg300=0.00 total=12345\nfull avg10=0.10 avg60=0.00 avg300=0.00 total=99\n");
    try std.testing.expectApproxEqAbs(@as(f32, 1.5), p.some.avg10, 0.001);
    try std.testing.expectApproxEqAbs(@as(f32, 0.25), p.some.avg60, 0.001);
    try std.testing.expectEqual(@as(u64, 12345), p.some.total_us);
    try std.testing.expectEqual(@as(u64, 99), p.full.total_us);
}

test "psi stall signal: full avg10, some when the file has no full line" {
    const p = try psi("some avg10=55.50 avg60=0 avg300=0 total=1\nfull avg10=16.90 avg60=0 avg300=0 total=1\n");
    try std.testing.expect(p.has_full);
    try std.testing.expectApproxEqAbs(@as(f32, 16.9), p.stallAvg10(), 0.001);
    const old = try psi("some avg10=12.00 avg60=0 avg300=0 total=1\n");
    try std.testing.expect(!old.has_full);
    try std.testing.expectApproxEqAbs(@as(f32, 12), old.stallAvg10(), 0.001);
}

test "psi rejects garbage" {
    try std.testing.expectError(error.InvalidFormat, psi(""));
    try std.testing.expectError(error.InvalidFormat, psi("some avg10=x total=1\n"));
    try std.testing.expectError(error.InvalidFormat, psi("some avg10\n"));
    // a2-admit: no avg10, or averages outside 0..100 / not finite = unknown.
    try std.testing.expectError(error.InvalidFormat, psi("some avg60=0.00 avg300=0.00 total=1\n"));
    try std.testing.expectError(error.InvalidFormat, psi("some avg10=101.0 avg60=0 avg300=0 total=1\n"));
    try std.testing.expectError(error.InvalidFormat, psi("some avg10=-1 avg60=0 avg300=0 total=1\n"));
    try std.testing.expectError(error.InvalidFormat, psi("some avg10=nan avg60=0 avg300=0 total=1\n"));
    try std.testing.expectError(error.InvalidFormat, psi("some avg10=1 avg60=0 avg300=0 total=1\nfull avg60=0 total=2\n"));
}

test "keyed finds exact key" {
    const t = "anon 4096\nfile 8192\nanon_thp 0\n";
    try std.testing.expectEqual(@as(?u64, 4096), keyed(t, "anon"));
    try std.testing.expectEqual(@as(?u64, 8192), keyed(t, "file"));
    try std.testing.expectEqual(@as(?u64, null), keyed(t, "kernel"));
    try std.testing.expectEqual(@as(?u64, 3), keyed("low 0\nhigh 3\noom_kill 1\n", "high"));
}

test "committed excludes clean page cache only, keeps shmem, kernel and reclaimable slab" {
    // Shape of a real 6.8 memory.stat: file (3 MiB) includes shmem (1 MiB),
    // which is not on the file LRUs (active 1.5 + inactive 0.5 = 2 MiB).
    const st =
        \\anon 10485760
        \\file 3145728
        \\kernel 2097152
        \\shmem 1048576
        \\inactive_anon 11534336
        \\active_anon 0
        \\inactive_file 524288
        \\active_file 1572864
        \\slab_reclaimable 262144
        \\slab_unreclaimable 131072
        \\
    ;
    const cur: u64 = 10485760 + 3145728 + 2097152;
    // current - (active_file + inactive_file) = anon + shmem + kernel:
    // reclaimable slab (inside kernel) stays counted.
    try std.testing.expectEqual(@as(u64, 10485760 + 1048576 + 2097152), committed(cur, st));
    // Unknown keys subtract nothing (fail safe); never below zero.
    try std.testing.expectEqual(@as(u64, 4096), committed(4096, "anon 4096\n"));
    try std.testing.expectEqual(@as(u64, 4096), committed(4096, ""));
    try std.testing.expectEqual(@as(u64, 0), committed(4096, "active_file 8192\n"));
    try std.testing.expectEqual(@as(u64, 4096), committed(4096, "slab_reclaimable 4096\n"));
}

test "committed counts dirty and writeback page cache" {
    // A writer under a hard limit: 64 MiB of file LRU, 40 MiB of it dirty
    // and 8 MiB under writeback. Only the clean 16 MiB can be dropped.
    const M: u64 = 1 << 20;
    const st =
        \\anon 33554432
        \\file 67108864
        \\file_dirty 41943040
        \\file_writeback 8388608
        \\inactive_file 50331648
        \\active_file 16777216
        \\slab_reclaimable 1048576
        \\
    ;
    const cur: u64 = 32 * M + 64 * M + 2 * M;
    try std.testing.expectEqual(cur - 16 * M, committed(cur, st));
    // The whole file LRU dirty or under writeback: nothing is deducted.
    try std.testing.expectEqual(100 * M, committed(100 * M, "active_file 10485760\ninactive_file 10485760\nfile_dirty 15728640\nfile_writeback 5242880\n"));
    // Dirty plus writeback over the LRUs (counters sampled apart): the
    // deduction floors at 0, it never adds.
    try std.testing.expectEqual(100 * M, committed(100 * M, "active_file 1048576\ninactive_file 1048576\nfile_dirty 8388608\nfile_writeback 8388608\n"));
}

test "maxOrNum" {
    try std.testing.expectEqual(@as(?u64, null), try maxOrNum("max\n"));
    try std.testing.expectEqual(@as(?u64, 42), try maxOrNum("42\n"));
    try std.testing.expectError(error.InvalidFormat, maxOrNum("abc"));
}

test "selfCgroupV2 and hasWord" {
    try std.testing.expectEqualStrings("/user.slice/x.scope", selfCgroupV2("0::/user.slice/x.scope\n").?);
    try std.testing.expect(selfCgroupV2("1:name=systemd:/\n") == null);
    try std.testing.expect(hasWord("cpuset cpu io memory\n", "io"));
    try std.testing.expect(!hasWord("cpuset cpu memory\n", "io"));
}
