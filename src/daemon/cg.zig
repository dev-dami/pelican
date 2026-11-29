//! The daemon's only cgroup touchpoint. Everything the daemon needs from
//! cgroups goes through this file so moving to c2's final cgroup API is a
//! one-file swap. Until then it writes cgroupfs directly (v2 only).
//!
//! Layout: `<base>/pelican` (host budget) with one `instance-<id>` child.
const std = @import("std");
const linux = std.os.linux;
const cgroup = @import("../cgroup/root.zig");

pub const Limits = struct {
    memory_max: ?u64 = null,
    memory_high: ?u64 = null,
    swap_max: ?u64 = null,
    /// CPUs (1.5 = "150000 100000").
    cpu: ?f64 = null,
    cpu_weight: ?u32 = null,
};

pub const Group = struct {
    /// Absolute cgroupfs path.
    path: []const u8,
};

pub const Error = error{ NoBase, CgroupFailed, OutOfMemory, BadName };

/// The base to create `pelican` under: an explicit override (tests,
/// PELICAN_CGROUP_BASE) or whatever c2 finds.
pub fn findBase(a: std.mem.Allocator, io: std.Io, override: ?[]const u8) Error![]const u8 {
    if (override) |o| return o;
    return cgroup.findBase(a, io) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.NoBase,
    };
}

fn writeFile(a: std.mem.Allocator, dir: []const u8, name: []const u8, data: []const u8) Error!void {
    const p = try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, name }, 0);
    defer a.free(p);
    const r = linux.open(p, .{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.CgroupFailed;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    const w = linux.write(fd, data.ptr, data.len);
    if (linux.errno(w) != .SUCCESS) return error.CgroupFailed;
}

fn readFile(dir: []const u8, name: []const u8, buf: []u8) Error![]const u8 {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "{s}/{s}", .{ dir, name }) catch return error.CgroupFailed;
    const r = linux.open(p, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.CgroupFailed;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    const n = linux.read(fd, buf.ptr, buf.len);
    if (linux.errno(n) != .SUCCESS) return error.CgroupFailed;
    return buf[0..n];
}

fn mkdir(a: std.mem.Allocator, path: []const u8) Error!void {
    const p = try a.dupeZ(u8, path);
    defer a.free(p);
    const r = linux.mkdir(p, 0o755);
    if (linux.errno(r) != .SUCCESS and linux.errno(r) != .EXIST) return error.CgroupFailed;
}

/// Create (or adopt) `<base>/pelican`, enable controllers, set the budget.
pub fn ensureParent(a: std.mem.Allocator, base: []const u8, limits: Limits) Error!Group {
    const path = try std.fmt.allocPrint(a, "{s}/{s}", .{ base, cgroup.name });
    // Best effort: controllers may already be on, or not delegable.
    writeFile(a, base, "cgroup.subtree_control", "+memory +cpu +pids") catch {};
    try mkdir(a, path);
    writeFile(a, path, "cgroup.subtree_control", "+memory +cpu +pids") catch {};
    const g: Group = .{ .path = path };
    setLimits(a, g, limits) catch {};
    return g;
}

pub fn childPath(a: std.mem.Allocator, parent: Group, id: []const u8) Error!Group {
    if (id.len == 0 or std.mem.indexOfAny(u8, id, "/.\x00") != null) return error.BadName;
    return .{ .path = try std.fmt.allocPrint(a, "{s}/instance-{s}", .{ parent.path, id }) };
}

/// Create `<parent>/instance-<id>` with `limits`.
pub fn createChild(a: std.mem.Allocator, parent: Group, id: []const u8, limits: Limits) Error!Group {
    const g = try childPath(a, parent, id);
    try mkdir(a, g.path);
    try setLimits(a, g, limits);
    return g;
}

pub fn setLimits(a: std.mem.Allocator, g: Group, l: Limits) Error!void {
    var buf: [64]u8 = undefined;
    if (l.memory_max) |v| try writeFile(a, g.path, "memory.max", std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable);
    if (l.memory_high) |v| try writeFile(a, g.path, "memory.high", std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable);
    if (l.swap_max) |v| writeFile(a, g.path, "memory.swap.max", std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable) catch {};
    if (l.cpu) |v| try writeFile(a, g.path, "cpu.max", std.fmt.bufPrint(&buf, "{d} 100000", .{@as(u64, @intFromFloat(@max(v, 0.01) * 100000))}) catch unreachable);
    if (l.cpu_weight) |v| try writeFile(a, g.path, "cpu.weight", std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable);
}

/// Dir fd for clone3(CLONE_INTO_CGROUP). Caller closes.
pub fn openFd(g: Group) Error!i32 {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "{s}", .{g.path}) catch return error.CgroupFailed;
    const r = linux.open(p, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.CgroupFailed;
    return @intCast(r);
}

pub fn memoryCurrent(g: Group) Error!u64 {
    var buf: [32]u8 = undefined;
    const s = try readFile(g.path, "memory.current", &buf);
    return std.fmt.parseInt(u64, std.mem.trim(u8, s, " \n"), 10) catch error.CgroupFailed;
}

/// memory.pressure "some avg10", percent.
pub fn pressureSome(g: Group) f32 {
    var buf: [256]u8 = undefined;
    const s = readFile(g.path, "memory.pressure", &buf) catch return 0;
    const i = std.mem.indexOf(u8, s, "avg10=") orelse return 0;
    const rest = s[i + 6 ..];
    const end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    return std.fmt.parseFloat(f32, rest[0..end]) catch 0;
}

/// Kill everything in the group (cgroup.kill), then rmdir (retried while
/// the kernel finishes tearing the processes down).
pub fn remove(a: std.mem.Allocator, g: Group) void {
    writeFile(a, g.path, "cgroup.kill", "1") catch {};
    const p = a.dupeZ(u8, g.path) catch return;
    defer a.free(p);
    var tries: u32 = 0;
    while (tries < 100) : (tries += 1) {
        const r = linux.rmdir(p);
        if (linux.errno(r) == .SUCCESS or linux.errno(r) == .NOENT) return;
        if (linux.errno(r) != .BUSY) return;
        var ts: linux.timespec = .{ .sec = 0, .nsec = 10_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
}

/// True if `pid` sits in `g` (reads /proc/<pid>/cgroup).
pub fn contains(g: Group, pid: i32) bool {
    var pb: [64]u8 = undefined;
    const proc = std.fmt.bufPrint(&pb, "/proc/{d}", .{pid}) catch return false;
    var buf: [512]u8 = undefined;
    const s = readFile(proc, "cgroup", &buf) catch return false;
    const rel = std.mem.trim(u8, s, " \n");
    const want = if (std.mem.startsWith(u8, g.path, "/sys/fs/cgroup")) g.path["/sys/fs/cgroup".len..] else g.path;
    return std.mem.startsWith(u8, rel, "0::") and std.mem.eql(u8, rel[3..], want);
}
