//! Unit parsing and formatting for config values.
//!   size:     "6GiB", "32MiB", "512M", "10GB", "4096" -> bytes
//!             K/M/G/T and KiB/MiB/GiB/TiB are binary (1024); KB/MB/GB/TB are
//!             decimal (1000), as in cgroup memory.max and docker.
//!   duration: "15s", "100ms", "1.5h", "250us", "10ns" -> nanoseconds
//!   rate:     "100Mbps", "1Gbps", "500kbps", "0" -> bits per second (SI)
//! Units are case-insensitive. Fractions are allowed ("1.5GiB") but the result
//! must be a whole number of base units.
const std = @import("std");

pub const UnitError = error{InvalidUnit};

const Split = struct { num: []const u8, unit: []const u8 };

fn split(s_raw: []const u8) UnitError!Split {
    const s = std.mem.trim(u8, s_raw, " \t");
    var i: usize = 0;
    while (i < s.len and (std.ascii.isDigit(s[i]) or s[i] == '.' or s[i] == '_')) : (i += 1) {}
    if (i == 0) return error.InvalidUnit;
    const unit = std.mem.trim(u8, s[i..], " \t");
    return .{ .num = s[0..i], .unit = unit };
}

/// num * mult, where num may carry a decimal fraction. Exact for integers.
fn scale(num_raw: []const u8, mult: u64) UnitError!u64 {
    var buf: [64]u8 = undefined;
    var n: usize = 0;
    for (num_raw, 0..) |c, idx| {
        if (c == '_') {
            const ok = idx > 0 and idx + 1 < num_raw.len and std.ascii.isDigit(num_raw[idx - 1]) and std.ascii.isDigit(num_raw[idx + 1]);
            if (!ok) return error.InvalidUnit;
            continue;
        }
        if (n == buf.len) return error.InvalidUnit;
        buf[n] = c;
        n += 1;
    }
    const num = buf[0..n];
    if (std.mem.indexOfScalar(u8, num, '.')) |dot| {
        const ip = num[0..dot];
        const fp = num[dot + 1 ..];
        if (ip.len == 0 or fp.len == 0 or std.mem.indexOfScalar(u8, fp, '.') != null) return error.InvalidUnit;
        if (fp.len > 18) return error.InvalidUnit;
        const whole = std.fmt.parseInt(u64, ip, 10) catch return error.InvalidUnit;
        const frac = std.fmt.parseInt(u64, fp, 10) catch return error.InvalidUnit;
        const den = std.math.powi(u64, 10, fp.len) catch return error.InvalidUnit;
        const w = std.math.mul(u64, whole, mult) catch return error.InvalidUnit;
        const f_wide = @as(u128, frac) * mult;
        if (f_wide % den != 0) return error.InvalidUnit; // not a whole number of base units
        const f: u64 = std.math.cast(u64, f_wide / den) orelse return error.InvalidUnit;
        return std.math.add(u64, w, f) catch return error.InvalidUnit;
    }
    const v = std.fmt.parseInt(u64, num, 10) catch return error.InvalidUnit;
    return std.math.mul(u64, v, mult) catch return error.InvalidUnit;
}

fn eqi(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

const KiB: u64 = 1024;

pub fn parseSize(s: []const u8) UnitError!u64 {
    const p = try split(s);
    const u = p.unit;
    const mult: u64 = if (u.len == 0 or eqi(u, "b"))
        1
    else if (eqi(u, "k") or eqi(u, "kib"))
        KiB
    else if (eqi(u, "m") or eqi(u, "mib"))
        KiB * KiB
    else if (eqi(u, "g") or eqi(u, "gib"))
        KiB * KiB * KiB
    else if (eqi(u, "t") or eqi(u, "tib"))
        KiB * KiB * KiB * KiB
    else if (eqi(u, "kb"))
        1000
    else if (eqi(u, "mb"))
        1000_000
    else if (eqi(u, "gb"))
        1000_000_000
    else if (eqi(u, "tb"))
        1000_000_000_000
    else
        return error.InvalidUnit;
    return scale(p.num, mult);
}

pub fn parseDuration(s: []const u8) UnitError!u64 {
    const p = try split(s);
    const u = p.unit;
    const mult: u64 = if (eqi(u, "ns"))
        1
    else if (eqi(u, "us") or std.mem.eql(u8, u, "µs"))
        1000
    else if (eqi(u, "ms"))
        1000_000
    else if (eqi(u, "s"))
        std.time.ns_per_s
    else if (eqi(u, "m") or eqi(u, "min"))
        std.time.ns_per_min
    else if (eqi(u, "h"))
        std.time.ns_per_hour
    else
        return error.InvalidUnit; // a bare number is ambiguous: require a unit
    return scale(p.num, mult);
}

pub fn parseRate(s: []const u8) UnitError!u64 {
    const p = try split(s);
    const u = p.unit;
    const mult: u64 = if (u.len == 0 or eqi(u, "bps"))
        1
    else if (eqi(u, "kbps"))
        1000
    else if (eqi(u, "mbps"))
        1000_000
    else if (eqi(u, "gbps"))
        1000_000_000
    else if (eqi(u, "tbps"))
        1000_000_000_000
    else
        return error.InvalidUnit;
    return scale(p.num, mult);
}

const Step = struct { mult: u64, name: []const u8 };

fn formatSteps(w: *std.Io.Writer, v: u64, steps: []const Step, base: []const u8) std.Io.Writer.Error!void {
    if (v != 0) for (steps) |st| {
        if (v % st.mult == 0) return w.print("{d}{s}", .{ v / st.mult, st.name });
    };
    try w.print("{d}{s}", .{ v, base });
}

pub fn formatSize(w: *std.Io.Writer, bytes: u64) std.Io.Writer.Error!void {
    return formatSteps(w, bytes, &.{
        .{ .mult = KiB * KiB * KiB * KiB, .name = "TiB" },
        .{ .mult = KiB * KiB * KiB, .name = "GiB" },
        .{ .mult = KiB * KiB, .name = "MiB" },
        .{ .mult = KiB, .name = "KiB" },
    }, "B");
}

pub fn formatRate(w: *std.Io.Writer, bps: u64) std.Io.Writer.Error!void {
    return formatSteps(w, bps, &.{
        .{ .mult = 1000_000_000_000, .name = "Tbps" },
        .{ .mult = 1000_000_000, .name = "Gbps" },
        .{ .mult = 1000_000, .name = "Mbps" },
        .{ .mult = 1000, .name = "Kbps" },
    }, "bps");
}

pub fn formatDuration(w: *std.Io.Writer, ns: u64) std.Io.Writer.Error!void {
    return formatSteps(w, ns, &.{
        .{ .mult = std.time.ns_per_hour, .name = "h" },
        .{ .mult = std.time.ns_per_min, .name = "m" },
        .{ .mult = std.time.ns_per_s, .name = "s" },
        .{ .mult = 1000_000, .name = "ms" },
        .{ .mult = 1000, .name = "us" },
    }, "ns");
}

const t = std.testing;

test "sizes" {
    try t.expectEqual(@as(u64, 6 << 30), try parseSize("6GiB"));
    try t.expectEqual(@as(u64, 32 << 20), try parseSize("32MiB"));
    try t.expectEqual(@as(u64, 512 << 20), try parseSize("512M"));
    try t.expectEqual(@as(u64, 512 << 20), try parseSize("512m"));
    try t.expectEqual(@as(u64, 10_000_000_000), try parseSize("10GB"));
    try t.expectEqual(@as(u64, 4096), try parseSize("4096"));
    try t.expectEqual(@as(u64, 4096), try parseSize("4096B"));
    try t.expectEqual(@as(u64, 1536 << 20), try parseSize("1.5GiB"));
    try t.expectEqual(@as(u64, 1 << 40), try parseSize("1 TiB"));
    try t.expectEqual(@as(u64, 1_000_000), try parseSize("1_000_000"));
    try t.expectError(error.InvalidUnit, parseSize("GiB"));
    try t.expectError(error.InvalidUnit, parseSize("6XB"));
    try t.expectError(error.InvalidUnit, parseSize("-1GiB"));
    try t.expectError(error.InvalidUnit, parseSize("1.GiB"));
    try t.expectError(error.InvalidUnit, parseSize("1.0000000001B"));
    try t.expectError(error.InvalidUnit, parseSize("99999999999TiB"));
    try t.expectError(error.InvalidUnit, parseSize(""));
}

test "durations" {
    try t.expectEqual(@as(u64, 15 * std.time.ns_per_s), try parseDuration("15s"));
    try t.expectEqual(@as(u64, 100 * std.time.ns_per_ms), try parseDuration("100ms"));
    try t.expectEqual(@as(u64, 90 * std.time.ns_per_min), try parseDuration("1.5h"));
    try t.expectEqual(@as(u64, 250_000), try parseDuration("250us"));
    try t.expectEqual(@as(u64, 10), try parseDuration("10ns"));
    try t.expectError(error.InvalidUnit, parseDuration("15"));
    try t.expectError(error.InvalidUnit, parseDuration("15d"));
}

test "rates" {
    try t.expectEqual(@as(u64, 100_000_000), try parseRate("100Mbps"));
    try t.expectEqual(@as(u64, 1_000_000_000), try parseRate("1Gbps"));
    try t.expectEqual(@as(u64, 500_000), try parseRate("500kbps"));
    try t.expectEqual(@as(u64, 0), try parseRate("0"));
    try t.expectError(error.InvalidUnit, parseRate("100MiB"));
}

test "format round-trips" {
    var buf: [64]u8 = undefined;
    const cases = [_]struct { v: u64, s: []const u8 }{
        .{ .v = 6 << 30, .s = "6GiB" }, .{ .v = 1536 << 20, .s = "1536MiB" }, .{ .v = 0, .s = "0B" }, .{ .v = 1000, .s = "1000B" },
    };
    for (cases) |c| {
        var w: std.Io.Writer = .fixed(&buf);
        try formatSize(&w, c.v);
        try t.expectEqualStrings(c.s, w.buffered());
        try t.expectEqual(c.v, try parseSize(w.buffered()));
    }
    var w: std.Io.Writer = .fixed(&buf);
    try formatRate(&w, 100_000_000);
    try t.expectEqualStrings("100Mbps", w.buffered());
    w = .fixed(&buf);
    try formatDuration(&w, 15 * std.time.ns_per_s);
    try t.expectEqualStrings("15s", w.buffered());
    w = .fixed(&buf);
    try formatDuration(&w, 1500 * std.time.ns_per_ms);
    try t.expectEqualStrings("1500ms", w.buffered());
}
