//! Mounts below a bind source (parent side, before the launch forks).
//!
//! A read-only image or CLI bind is recursive (`MS_BIND|MS_REC`): a non-
//! recursive bind of a tree with a locked submount is EINVAL in a user
//! namespace, and systemd's ProtectKernelModules=yes puts one on
//! /usr/lib/modules. A recursive bind brings every submount along, and the
//! kernel locks them in the instance's namespace (they cannot be unmounted
//! there), so each one is vetted here first: a kernel or host-state
//! filesystem (proc, sysfs, cgroup, ...) refuses the launch, and a tmpfs or
//! ramfs must hold no socket, fifo or device node. A writable bind (the
//! agent home, the workspace) is never recursive: any submount refuses it.
//! The child clones the daemon's mount namespace right after this check;
//! only host root can mount in between.
const std = @import("std");
const linux = std.os.linux;

/// Filesystems that expose kernel, process or host state.
pub const sensitive_fstypes = [_][]const u8{
    "proc",      "sysfs",     "devtmpfs", "devpts",   "mqueue",  "cgroup",      "cgroup2",
    "securityfs", "debugfs",  "tracefs",  "bpf",      "configfs", "fusectl",    "efivarfs",
    "pstore",    "binfmt_misc", "hugetlbfs", "autofs", "nsfs",
};

/// Entries the socket walk of one memory-backed submount may visit.
pub const scan_budget: u32 = 20_000;

pub const Mount = struct {
    /// Mountpoint, unescaped (\040 and friends).
    point: []const u8,
    fstype: []const u8,
};

pub const Refusal = struct {
    point: []const u8,
    /// Static reason, completed by the caller's message.
    why: []const u8,
    fstype: []const u8 = "",
};

/// Parse one /proc/<pid>/mountinfo line; null when malformed.
pub fn parseLine(arena: std.mem.Allocator, line: []const u8) !?Mount {
    const sep = std.mem.indexOf(u8, line, " - ") orelse return null;
    var left = std.mem.tokenizeScalar(u8, line[0..sep], ' ');
    var i: usize = 0;
    var point: ?[]const u8 = null;
    while (left.next()) |f| : (i += 1) if (i == 4) {
        point = f;
        break;
    };
    var right = std.mem.tokenizeScalar(u8, line[sep + 3 ..], ' ');
    const fstype = right.next() orelse return null;
    return .{ .point = try unescape(arena, point orelse return null), .fstype = fstype };
}

/// mountinfo escapes space, tab, newline and backslash as \ooo.
pub fn unescape(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, s, '\\') == null) return s;
    var out: std.ArrayList(u8) = .empty;
    var k: usize = 0;
    while (k < s.len) : (k += 1) {
        if (s[k] == '\\' and k + 4 <= s.len) {
            if (std.fmt.parseInt(u8, s[k + 1 .. k + 4], 8)) |c| {
                try out.append(arena, c);
                k += 3;
                continue;
            } else |_| {}
        }
        try out.append(arena, s[k]);
    }
    return out.items;
}

/// `p` strictly below `dir` (both absolute, no trailing slash but "/").
pub fn below(p: []const u8, dir: []const u8) bool {
    if (std.mem.eql(u8, dir, "/")) return p.len > 1;
    return std.mem.startsWith(u8, p, dir) and p.len > dir.len and p[dir.len] == '/';
}

fn isSensitive(fstype: []const u8) bool {
    for (sensitive_fstypes) |s| if (std.mem.eql(u8, fstype, s)) return true;
    return false;
}

/// The first reason the mounts below `src` (per `mountinfo`, the text of
/// /proc/self/mountinfo) make it unfit as a bind source, or null. Memory-
/// backed submounts are walked for sockets with `scan`.
pub fn vet(arena: std.mem.Allocator, mountinfo: []const u8, src: []const u8, writable: bool, scan: *const fn ([]const u8) ScanResult) !?Refusal {
    var lines = std.mem.splitScalar(u8, mountinfo, '\n');
    while (lines.next()) |line| {
        const m = (try parseLine(arena, line)) orelse continue;
        if (!below(m.point, src)) continue;
        if (writable) return .{ .point = m.point, .fstype = m.fstype, .why = "a writable bind carries no mounts below its source; unmount it" };
        if (isSensitive(m.fstype)) return .{ .point = m.point, .fstype = m.fstype, .why = "it exposes kernel or host state" };
        if (std.mem.eql(u8, m.fstype, "tmpfs") or std.mem.eql(u8, m.fstype, "ramfs")) switch (scan(m.point)) {
            .clean => {},
            .special => return .{ .point = m.point, .fstype = m.fstype, .why = "it holds a socket, fifo or device node" },
            .too_big => return .{ .point = m.point, .fstype = m.fstype, .why = "it is too large or deep to check for sockets" },
            .unreadable => return .{ .point = m.point, .fstype = m.fstype, .why = "it cannot be read to check for sockets" },
        };
    }
    return null;
}

pub const ScanResult = enum { clean, special, too_big, unreadable };

/// Walk the tree at `path` (no symlink followed, own mount only for the
/// start; nested mounts are listed and vetted on their own) for a socket,
/// fifo or device node, within `scan_budget` entries and 32 levels.
pub fn scanPath(path: []const u8) ScanResult {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch return .too_big;
    const rc = linux.openat(linux.AT.FDCWD, z, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return .unreadable;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var budget: u32 = scan_budget;
    return walk(fd, &budget, 0);
}

fn walk(dir: i32, budget: *u32, depth: u32) ScanResult {
    if (depth > 32) return .too_big;
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(dir, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS) return .unreadable;
        if (n == 0) return .clean;
        var off: usize = 0;
        while (off < n) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            const dtype = buf[off + 18];
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(buf[off + 19 ..].ptr)), 0);
            off += reclen;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            if (budget.* == 0) return .too_big;
            budget.* -= 1;
            switch (dtype) {
                linux.DT.SOCK, linux.DT.FIFO, linux.DT.CHR, linux.DT.BLK => return .special,
                linux.DT.DIR => {
                    var nb: [256]u8 = undefined;
                    const nz = std.fmt.bufPrintZ(&nb, "{s}", .{name}) catch return .too_big;
                    const rc = linux.openat(dir, nz, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
                    if (linux.errno(rc) != .SUCCESS) return .unreadable;
                    const sub: i32 = @intCast(rc);
                    defer _ = linux.close(sub);
                    const r = walk(sub, budget, depth + 1);
                    if (r != .clean) return r;
                },
                // tmpfs always fills d_type; anything else is not a hazard.
                else => {},
            }
        }
    }
}

const testing = std.testing;

test "parseLine and unescape" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = (try parseLine(a, "36 35 98:0 /mnt1 /usr/lib/mod\\040x rw,noatime master:1 - tmpfs tmpfs rw,mode=000")).?;
    try testing.expectEqualStrings("/usr/lib/mod x", m.point);
    try testing.expectEqualStrings("tmpfs", m.fstype);
    try testing.expect((try parseLine(a, "garbage")) == null);
    try testing.expectEqualStrings("a\\b", try unescape(a, "a\\134b"));
    try testing.expect(below("/usr/lib", "/usr"));
    try testing.expect(!below("/usr", "/usr"));
    try testing.expect(!below("/usrx", "/usr"));
}

fn scanClean(_: []const u8) ScanResult {
    return .clean;
}
fn scanSocket(_: []const u8) ScanResult {
    return .special;
}

test "vet: sensitive fstypes and socket tmpfs refused, an empty tmpfs (ProtectKernelModules) passes, writable refuses any" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const mi =
        \\22 1 0:20 / /usr rw - ext4 /dev/sda1 rw
        \\40 22 0:30 /inaccessible/dir /usr/lib/modules ro - tmpfs tmpfs ro
        \\41 1 0:31 / /usrlocal rw - proc proc rw
    ;
    try testing.expect((try vet(a, mi, "/usr", false, &scanClean)) == null);
    const s = (try vet(a, mi, "/usr", false, &scanSocket)).?;
    try testing.expectEqualStrings("/usr/lib/modules", s.point);
    const w = (try vet(a, mi, "/usr", true, &scanClean)).?;
    try testing.expectEqualStrings("/usr/lib/modules", w.point);
    const p = (try vet(a, mi ++ "\n50 22 0:5 / /usr/x/p rw - proc proc rw", "/usr", false, &scanClean)).?;
    try testing.expectEqualStrings("proc", p.fstype);
    // /usrlocal is not below /usr.
    try testing.expect((try vet(a, mi, "/usr/lib/modules", false, &scanClean)) == null);
}

test "scanPath finds a unix socket in a temp tree" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const dir = try std.fmt.allocPrint(a, "/tmp/pelican-jf2-scan-{d}", .{linux.getpid()});
    defer std.Io.Dir.cwd().deleteTree(testing.io, dir) catch {};
    try std.Io.Dir.cwd().createDirPath(testing.io, try std.fmt.allocPrint(a, "{s}/a/b", .{dir}));
    try testing.expectEqual(ScanResult.clean, scanPath(dir));
    const s: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0));
    defer _ = linux.close(s);
    var sa: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = undefined };
    @memset(&sa.path, 0);
    const sp = try std.fmt.allocPrint(a, "{s}/a/b/sock", .{dir});
    @memcpy(sa.path[0..sp.len], sp);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(s, @ptrCast(&sa), @sizeOf(linux.sockaddr.un))));
    try testing.expectEqual(ScanResult.special, scanPath(dir));
}
