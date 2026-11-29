//! Minimal ELF reader: is a file an ELF executable, is it static (no
//! PT_INTERP), and which loader (PT_INTERP) and libraries (DT_NEEDED) it
//! asks for. Every offset and size read from the file is checked with
//! overflow-safe math against the data actually read; bad input is an
//! error, never a trap.
const std = @import("std");
const fsx = @import("fsx.zig");

pub const Info = struct {
    class64: bool,
    /// No PT_INTERP program header: needs no loader or shared libs.
    static: bool,
};

pub const ParseError = error{ NotElf, Truncated };

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;

/// Caps on what we read from one file (keeps memory bounded).
const max_phdr_bytes: u64 = 1 << 20;
const max_interp: u64 = 4096;
const max_dynamic: u64 = 1 << 20;
const max_strtab: u64 = 4 << 20;
const max_needed: usize = 1024;

/// Fixed-size header fields shared by `parse` and `deps`.
const Header = struct {
    class64: bool,
    endian: std.builtin.Endian,
    machine: u16,
    phoff: u64,
    phentsize: u64,
    phnum: u64,
};

fn header(bytes: []const u8) ParseError!Header {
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
    var h: Header = .{ .class64 = class64, .endian = endian, .machine = std.mem.readInt(u16, bytes[0x12..0x14], endian), .phoff = 0, .phentsize = 0, .phnum = 0 };
    if (class64) {
        if (bytes.len < 0x40) return error.Truncated;
        h.phoff = std.mem.readInt(u64, bytes[0x20..0x28], endian);
        h.phentsize = std.mem.readInt(u16, bytes[0x36..0x38], endian);
        h.phnum = std.mem.readInt(u16, bytes[0x38..0x3a], endian);
    } else {
        h.phoff = std.mem.readInt(u32, bytes[0x1c..0x20], endian);
        h.phentsize = std.mem.readInt(u16, bytes[0x2a..0x2c], endian);
        h.phnum = std.mem.readInt(u16, bytes[0x2c..0x2e], endian);
    }
    if (h.phentsize < (if (class64) @as(u64, 56) else 32)) return error.NotElf;
    return h;
}

/// `bytes[off .. off+len]`, or Truncated when it does not fit (no overflow).
fn slice(bytes: []const u8, off: u64, len: u64) ParseError![]const u8 {
    const end = std.math.add(u64, off, len) catch return error.Truncated;
    if (end > bytes.len) return error.Truncated;
    return bytes[@intCast(off)..@intCast(end)];
}

/// Parse an ELF header plus program headers held in `bytes` (a file prefix).
pub fn parse(bytes: []const u8) ParseError!Info {
    const h = try header(bytes);
    var static = true;
    var i: u64 = 0;
    while (i < h.phnum) : (i += 1) {
        const off = std.math.add(u64, h.phoff, std.math.mul(u64, i, h.phentsize) catch return error.Truncated) catch return error.Truncated;
        const p = try slice(bytes, off, 4);
        if (std.mem.readInt(u32, p[0..4], h.endian) == PT_INTERP) static = false;
    }
    return .{ .class64 = h.class64, .static = static };
}

/// What a dynamic ELF needs at load time.
pub const Deps = struct {
    class64: bool,
    machine: u16,
    /// PT_INTERP path (the dynamic loader); null for static binaries.
    interp: ?[]const u8,
    /// DT_NEEDED sonames (plain file names, never containing '/').
    needed: []const []const u8,
    /// DT_RPATH strings (colon lists, raw). ld.so inherits these down the
    /// load chain and ignores them when the object has DT_RUNPATH.
    rpath: []const []const u8 = &.{},
    /// DT_RUNPATH strings (colon lists, raw): this object's own deps only.
    runpath: []const []const u8 = &.{},
};

pub const DepsError = ParseError || error{ OutOfMemory, ReadFailed, BadName };

/// Read-at source over an in-memory buffer (tests, fuzzing).
pub const SliceSource = struct {
    bytes: []const u8,
    pub fn readAt(self: SliceSource, buf: []u8, off: u64) anyerror!usize {
        if (off >= self.bytes.len) return 0;
        const s = self.bytes[@intCast(off)..];
        const n = @min(s.len, buf.len);
        @memcpy(buf[0..n], s[0..n]);
        return n;
    }
};

/// Read-at source over an open file.
pub const FileSource = struct {
    io: std.Io,
    file: std.Io.File,
    pub fn readAt(self: FileSource, buf: []u8, off: u64) anyerror!usize {
        return self.file.readPositionalAll(self.io, buf, off);
    }
};

fn readExact(arena: std.mem.Allocator, src: anytype, off: u64, len: u64, cap: u64) DepsError![]u8 {
    if (len > cap) return error.Truncated;
    const buf = try arena.alloc(u8, @intCast(len));
    const n = src.readAt(buf, off) catch return error.ReadFailed;
    if (n != buf.len) return error.Truncated;
    return buf;
}

const Phdr = struct { type: u32, offset: u64, vaddr: u64, filesz: u64 };

fn phdrAt(h: Header, table: []const u8, i: u64) ParseError!Phdr {
    const e = h.endian;
    const p = try slice(table, std.math.mul(u64, i, h.phentsize) catch return error.Truncated, if (h.class64) 56 else 32);
    if (h.class64) return .{
        .type = std.mem.readInt(u32, p[0..4], e),
        .offset = std.mem.readInt(u64, p[8..16], e),
        .vaddr = std.mem.readInt(u64, p[16..24], e),
        .filesz = std.mem.readInt(u64, p[32..40], e),
    };
    return .{
        .type = std.mem.readInt(u32, p[0..4], e),
        .offset = std.mem.readInt(u32, p[4..8], e),
        .vaddr = std.mem.readInt(u32, p[8..12], e),
        .filesz = std.mem.readInt(u32, p[16..20], e),
    };
}

/// Loader and DT_NEEDED names of the ELF behind `src` (anything with
/// `readAt(buf, off) !usize`). Reads only the headers, the PT_INTERP string,
/// the dynamic section and its string table, each capped.
pub fn deps(arena: std.mem.Allocator, src: anytype) DepsError!Deps {
    var hb: [0x40]u8 = undefined;
    const hn = src.readAt(&hb, 0) catch return error.ReadFailed;
    const h = try header(hb[0..hn]);
    const table_len = std.math.mul(u64, h.phnum, h.phentsize) catch return error.Truncated;
    const table = try readExact(arena, src, h.phoff, table_len, max_phdr_bytes);

    var interp: ?[]const u8 = null;
    var dyn: ?Phdr = null;
    var i: u64 = 0;
    while (i < h.phnum) : (i += 1) {
        const p = try phdrAt(h, table, i);
        switch (p.type) {
            PT_INTERP => {
                const raw = try readExact(arena, src, p.offset, p.filesz, max_interp);
                const s = raw[0 .. std.mem.indexOfScalar(u8, raw, 0) orelse raw.len];
                if (s.len == 0 or s[0] != '/') return error.BadName;
                interp = s;
            },
            PT_DYNAMIC => dyn = p,
            else => {},
        }
    }
    var needed: std.ArrayList([]const u8) = .empty;
    var rpath: std.ArrayList([]const u8) = .empty;
    var runpath: std.ArrayList([]const u8) = .empty;
    if (dyn) |d| {
        const ent: u64 = if (h.class64) 16 else 8;
        const raw = try readExact(arena, src, d.offset, d.filesz, max_dynamic);
        var offs: std.ArrayList(u64) = .empty;
        var roffs: std.ArrayList(u64) = .empty;
        var runoffs: std.ArrayList(u64) = .empty;
        var strtab: ?u64 = null;
        var strsz: ?u64 = null;
        var k: u64 = 0;
        while (k + ent <= raw.len) : (k += ent) {
            const e = raw[@intCast(k)..][0..@intCast(ent)];
            const tag: u64 = if (h.class64) std.mem.readInt(u64, e[0..8], h.endian) else std.mem.readInt(u32, e[0..4], h.endian);
            const val: u64 = if (h.class64) std.mem.readInt(u64, e[8..16], h.endian) else std.mem.readInt(u32, e[4..8], h.endian);
            switch (tag) {
                DT_NULL => break,
                DT_NEEDED => {
                    if (offs.items.len >= max_needed) return error.Truncated;
                    try offs.append(arena, val);
                },
                DT_RPATH, DT_RUNPATH => {
                    const l = if (tag == DT_RPATH) &roffs else &runoffs;
                    if (l.items.len >= 16) return error.Truncated;
                    try l.append(arena, val);
                },
                DT_STRTAB => strtab = val,
                DT_STRSZ => strsz = val,
                else => {},
            }
        }
        if (offs.items.len > 0 or roffs.items.len > 0 or runoffs.items.len > 0) {
            const va = strtab orelse return error.Truncated;
            // Map the string table's vaddr to a file offset via PT_LOAD.
            var file_off: ?u64 = null;
            var avail: u64 = 0;
            i = 0;
            while (i < h.phnum) : (i += 1) {
                const p = try phdrAt(h, table, i);
                if (p.type != PT_LOAD) continue;
                const end = std.math.add(u64, p.vaddr, p.filesz) catch continue;
                if (va < p.vaddr or va >= end) continue;
                file_off = std.math.add(u64, p.offset, va - p.vaddr) catch return error.Truncated;
                avail = end - va;
                break;
            }
            const off = file_off orelse return error.Truncated;
            const size = @min(strsz orelse avail, avail);
            const strs = try readExact(arena, src, off, size, max_strtab);
            for (offs.items) |o| {
                if (o >= strs.len) return error.Truncated;
                const rest = strs[@intCast(o)..];
                const name = rest[0 .. std.mem.indexOfScalar(u8, rest, 0) orelse return error.Truncated];
                if (name.len == 0 or name.len > 255 or std.mem.indexOfScalar(u8, name, '/') != null or name[0] == '.') return error.BadName;
                try needed.append(arena, name);
            }
            for ([_]*std.ArrayList(u64){ &roffs, &runoffs }, [_]*std.ArrayList([]const u8){ &rpath, &runpath }) |src_offs, dst| {
                for (src_offs.items) |o| {
                    if (o >= strs.len) return error.Truncated;
                    const rest = strs[@intCast(o)..];
                    try dst.append(arena, rest[0 .. std.mem.indexOfScalar(u8, rest, 0) orelse return error.Truncated]);
                }
            }
        }
    }
    return .{ .class64 = h.class64, .machine = h.machine, .interp = interp, .needed = needed.items, .rpath = rpath.items, .runpath = runpath.items };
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

/// Synthetic little-endian ELF64: PT_LOAD over the whole file, PT_INTERP,
/// PT_DYNAMIC with two DT_NEEDED.
fn synth(b: []u8) void {
    @memset(b, 0);
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 2;
    b[5] = 1;
    std.mem.writeInt(u16, b[0x12..0x14], 62, .little);
    std.mem.writeInt(u64, b[0x20..0x28], 0x40, .little);
    std.mem.writeInt(u16, b[0x36..0x38], 56, .little);
    std.mem.writeInt(u16, b[0x38..0x3a], 3, .little);
    const ph = b[0x40..];
    // PT_LOAD: offset 0, vaddr 0x1000, filesz len
    std.mem.writeInt(u32, ph[0..4], PT_LOAD, .little);
    std.mem.writeInt(u64, ph[16..24], 0x1000, .little);
    std.mem.writeInt(u64, ph[32..40], b.len, .little);
    // PT_INTERP at 0x100
    std.mem.writeInt(u32, ph[56..60], PT_INTERP, .little);
    std.mem.writeInt(u64, ph[56 + 8 ..][0..8], 0x100, .little);
    std.mem.writeInt(u64, ph[56 + 32 ..][0..8], 16, .little);
    @memcpy(b[0x100..0x10b], "/lib/ld.so\x00");
    // PT_DYNAMIC at 0x120, 5 entries
    std.mem.writeInt(u32, ph[112..116], PT_DYNAMIC, .little);
    std.mem.writeInt(u64, ph[112 + 8 ..][0..8], 0x120, .little);
    std.mem.writeInt(u64, ph[112 + 32 ..][0..8], 80, .little);
    const dy = b[0x120..];
    const ents = [_][2]u64{ .{ DT_NEEDED, 1 }, .{ DT_NEEDED, 9 }, .{ DT_STRTAB, 0x1000 + 0x180 }, .{ DT_STRSZ, 17 }, .{ DT_NULL, 0 } };
    for (ents, 0..) |e, k| {
        std.mem.writeInt(u64, dy[k * 16 ..][0..8], e[0], .little);
        std.mem.writeInt(u64, dy[k * 16 + 8 ..][0..8], e[1], .little);
    }
    @memcpy(b[0x180..0x191], "\x00libc.so\x00libm.so\x00");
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
    // phoff near u64 max must not overflow (used to trap).
    std.mem.writeInt(u16, b[0x38..0x3a], 2, .little);
    std.mem.writeInt(u64, b[0x20..0x28], std.math.maxInt(u64) - 2, .little);
    try std.testing.expectError(error.Truncated, parse(&b));
}

test "deps: interp and DT_NEEDED from a synthetic ELF" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    var b: [0x200]u8 = undefined;
    synth(&b);
    const d = try deps(a.allocator(), SliceSource{ .bytes = &b });
    try std.testing.expectEqualStrings("/lib/ld.so", d.interp.?);
    try std.testing.expectEqual(@as(usize, 2), d.needed.len);
    try std.testing.expectEqualStrings("libc.so", d.needed[0]);
    try std.testing.expectEqualStrings("libm.so", d.needed[1]);
    // A soname with a slash is refused.
    b[0x181] = '/';
    try std.testing.expectError(error.BadName, deps(a.allocator(), SliceSource{ .bytes = &b }));
}

test "fuzz: random, truncated and mutated input never traps" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    var prng = std.Random.DefaultPrng.init(0xC7);
    const r = prng.random();
    var good: [0x200]u8 = undefined;
    synth(&good);
    var buf: [0x200]u8 = undefined;
    var iter: usize = 0;
    while (iter < 5000) : (iter += 1) {
        _ = a.reset(.retain_capacity);
        switch (iter % 3) {
            0 => r.bytes(&buf), // pure noise
            1 => { // valid ELF with a few random bytes flipped
                buf = good;
                var k: usize = 0;
                while (k < 1 + r.uintLessThan(usize, 8)) : (k += 1) buf[r.uintLessThan(usize, buf.len)] = r.int(u8);
            },
            else => { // valid header, random 64-bit fields
                buf = good;
                const at = r.uintLessThan(usize, buf.len - 8);
                std.mem.writeInt(u64, buf[at..][0..8], r.int(u64), .little);
            },
        }
        const len = r.uintAtMost(usize, buf.len);
        _ = parse(buf[0..len]) catch {};
        _ = deps(a.allocator(), SliceSource{ .bytes = buf[0..len] }) catch {};
    }
}

/// A mktemp-style scratch file: /tmp/pelican-c7-fuzz-<pid>-<random>,
/// created O_EXCL, unlinked right away (the fd keeps it alive).
fn scratchFd() !fsx.Fd {
    var tries: usize = 0;
    while (tries < 16) : (tries += 1) {
        var nb: [64]u8 = undefined;
        var rnd: u64 = undefined;
        _ = std.os.linux.getrandom(std.mem.asBytes(&rnd).ptr, 8, 0);
        const name = try std.fmt.bufPrint(&nb, "pelican-c7-fuzz-{d}-{x}", .{ std.os.linux.getpid(), rnd });
        const dir = try fsx.openTrusted("/tmp", .dir, false);
        defer fsx.close(dir);
        const w = fsx.createExcl(dir, name, 0o600) catch |e| switch (e) {
            error.Exists => continue,
            else => return e,
        };
        fsx.close(w);
        const fd = try fsx.openFileAt(dir, name);
        try fsx.unlinkAt(dir, name, false);
        return fd;
    }
    return error.Exists;
}

fn writeFuzz(path_fd: fsx.Fd, data: []const u8) !void {
    // Same inode via /proc: rewrite from offset 0 and truncate.
    var pb: [64]u8 = undefined;
    const p = try std.fmt.bufPrintZ(&pb, "/proc/self/fd/{d}", .{path_fd});
    const r = std.os.linux.open(p.ptr, .{ .ACCMODE = .WRONLY, .TRUNC = true, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(r) != .SUCCESS) return error.Unexpected;
    const w: fsx.Fd = @intCast(r);
    defer fsx.close(w);
    try fsx.writeAll(w, data);
}

test "FdSource: offsets above i64 max are an error, not a trap" {
    const fd = try scratchFd();
    defer fsx.close(fd);
    var b: [0x200]u8 = undefined;
    synth(&b);
    try writeFuzz(fd, &b);
    var out: [16]u8 = undefined;
    const src = fsx.FdSource{ .fd = fd };
    try std.testing.expectError(error.OutOfRange, src.readAt(&out, std.math.maxInt(u64) - 4));
    try std.testing.expectError(error.OutOfRange, src.readAt(&out, std.math.maxInt(i64) - 4));
    try std.testing.expectError(error.OutOfRange, src.readAt(&out, @as(u64, std.math.maxInt(i64)) + 1));
    try std.testing.expectEqual(@as(usize, 16), try src.readAt(&out, 0));
    // phoff and PT_INTERP offset past i64 max through deps().
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    std.mem.writeInt(u64, b[0x40 + 56 + 8 ..][0..8], std.math.maxInt(u64) - 8, .little);
    try writeFuzz(fd, &b);
    try std.testing.expectError(error.ReadFailed, deps(a.allocator(), src));
    synth(&b);
    std.mem.writeInt(u64, b[0x20..0x28], @as(u64, 1) << 63, .little);
    try writeFuzz(fd, &b);
    try std.testing.expectError(error.ReadFailed, deps(a.allocator(), src));
}

test "fuzz: FdSource over a scratch file never traps" {
    const fd = try scratchFd();
    defer fsx.close(fd);
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    var prng = std.Random.DefaultPrng.init(0xF7);
    const r = prng.random();
    var good: [0x200]u8 = undefined;
    synth(&good);
    var buf: [0x200]u8 = undefined;
    var iter: usize = 0;
    while (iter < 1500) : (iter += 1) {
        _ = a.reset(.retain_capacity);
        buf = good;
        switch (iter % 3) {
            0 => r.bytes(&buf),
            1 => {
                var k: usize = 0;
                while (k < 1 + r.uintLessThan(usize, 8)) : (k += 1) buf[r.uintLessThan(usize, buf.len)] = r.int(u8);
            },
            else => {
                const at = r.uintLessThan(usize, buf.len - 8);
                // Bias toward huge values: the signed-offset edge.
                const v: u64 = if (r.boolean()) r.int(u64) | (@as(u64, 1) << 63) else r.int(u64);
                std.mem.writeInt(u64, buf[at..][0..8], v, .little);
            },
        }
        const len = r.uintAtMost(usize, buf.len);
        try writeFuzz(fd, buf[0..len]);
        _ = deps(a.allocator(), fsx.FdSource{ .fd = fd }) catch {};
    }
}

test "deps: DT_RUNPATH and DT_RPATH strings are reported apart" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    var b: [0x200]u8 = undefined;
    synth(&b);
    // Turn the second DT_NEEDED into DT_RUNPATH pointing at "libm.so".
    std.mem.writeInt(u64, b[0x120 + 16 ..][0..8], DT_RUNPATH, .little);
    const d = try deps(a.allocator(), SliceSource{ .bytes = &b });
    try std.testing.expectEqual(@as(usize, 1), d.needed.len);
    try std.testing.expectEqualStrings("libm.so", d.runpath[0]);
    try std.testing.expectEqual(@as(usize, 0), d.rpath.len);
    std.mem.writeInt(u64, b[0x120 + 16 ..][0..8], DT_RPATH, .little);
    const r = try deps(a.allocator(), SliceSource{ .bytes = &b });
    try std.testing.expectEqualStrings("libm.so", r.rpath[0]);
    try std.testing.expectEqual(@as(usize, 0), r.runpath.len);
}

test "deps of a real dynamic host binary" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const io = std.testing.io;
    const f = std.Io.Dir.cwd().openFile(io, "/usr/bin/env", .{}) catch return error.SkipZigTest;
    defer f.close(io);
    const d = try deps(a.allocator(), FileSource{ .io = io, .file = f });
    if (d.interp == null) return error.SkipZigTest; // static env
    var libc = false;
    for (d.needed) |n| libc = libc or std.mem.startsWith(u8, n, "libc.so");
    try std.testing.expect(libc);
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
