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

pub const Psi = struct { some: PsiLine = .{}, full: PsiLine = .{} };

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
        } else if (std.mem.eql(u8, kind, "full")) &out.full else continue;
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
