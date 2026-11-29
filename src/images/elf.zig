//! Minimal ELF reader: is a file an ELF executable, and is it static
//! (no PT_INTERP, so it runs in a rootfs with no dynamic loader).
const std = @import("std");

pub const Info = struct {
    class64: bool,
    /// No PT_INTERP program header: needs no loader or shared libs.
    static: bool,
};

pub const ParseError = error{ NotElf, Truncated };

const PT_INTERP: u32 = 3;

/// Parse an ELF header plus program headers held in `bytes` (a file prefix).
pub fn parse(bytes: []const u8) ParseError!Info {
    if (bytes.len < 0x34 or !std.mem.eql(u8, bytes[0..4], "\x7fELF")) return error.NotElf;
    const class64 = switch (bytes[4]) {
        1 => false,
        2 => true,
        else => return error.NotElf,
    };
    const endian: std.builtin.Endian = switch (bytes[5]) {
        1 => .little,
        2 => .big,
        else => return error.NotElf,
    };
    var phoff: u64 = undefined;
    var phentsize: u64 = undefined;
    var phnum: u64 = undefined;
    if (class64) {
        if (bytes.len < 0x40) return error.Truncated;
        phoff = std.mem.readInt(u64, bytes[0x20..0x28], endian);
        phentsize = std.mem.readInt(u16, bytes[0x36..0x38], endian);
        phnum = std.mem.readInt(u16, bytes[0x38..0x3a], endian);
    } else {
        phoff = std.mem.readInt(u32, bytes[0x1c..0x20], endian);
        phentsize = std.mem.readInt(u16, bytes[0x2a..0x2c], endian);
        phnum = std.mem.readInt(u16, bytes[0x2c..0x2e], endian);
    }
    if (phentsize < 4) return error.NotElf;
    var static = true;
    var i: u64 = 0;
    while (i < phnum) : (i += 1) {
        const off = std.math.add(u64, phoff, std.math.mul(u64, i, phentsize) catch return error.Truncated) catch return error.Truncated;
        if (off + 4 > bytes.len) return error.Truncated;
        const at: usize = @intCast(off);
        const p_type = std.mem.readInt(u32, bytes[at..][0..4], endian);
        if (p_type == PT_INTERP) static = false;
    }
    return .{ .class64 = class64, .static = static };
}

/// Read the first 64 KiB of `path` and parse it.
pub fn inspectFile(io: std.Io, path: []const u8) !Info {
    const f = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    var buf: [64 * 1024]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    return parse(buf[0..n]);
}

test "rejects non-ELF and truncated input" {
    try std.testing.expectError(error.NotElf, parse("#!/bin/sh\necho hi\n" ++ "x" ** 64));
    try std.testing.expectError(error.NotElf, parse("\x7fELF"));
}

test "synthetic ELF64 with and without PT_INTERP" {
    var b = [_]u8{0} ** (0x40 + 2 * 56);
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 2;
    b[5] = 1;
    std.mem.writeInt(u64, b[0x20..0x28], 0x40, .little);
    std.mem.writeInt(u16, b[0x36..0x38], 56, .little);
    std.mem.writeInt(u16, b[0x38..0x3a], 2, .little);
    std.mem.writeInt(u32, b[0x40..0x44], 1, .little); // PT_LOAD
    std.mem.writeInt(u32, b[0x40 + 56 ..][0..4], 1, .little);
    try std.testing.expect((try parse(&b)).static);
    std.mem.writeInt(u32, b[0x40 + 56 ..][0..4], PT_INTERP, .little);
    try std.testing.expect(!(try parse(&b)).static);
    // phnum pointing past the buffer
    std.mem.writeInt(u16, b[0x38..0x3a], 50, .little);
    try std.testing.expectError(error.Truncated, parse(&b));
}

test "host binaries: busybox static, sh-like dynamic" {
    const io = std.testing.io;
    if (inspectFile(io, "/usr/bin/busybox")) |info| {
        try std.testing.expect(info.static);
    } else |_| {}
    if (inspectFile(io, "/usr/bin/env")) |info| {
        try std.testing.expect(!info.static);
    } else |_| {}
}
