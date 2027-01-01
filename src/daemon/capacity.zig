//! The one capacity check: every peck with a process in it holds a hard
//! memory cap, and the daemon refuses the next one when the caps or the
//! slots run out. Nothing is queued or preempted. The daemon is
//! single-threaded and every launch places its child in the cgroup before it
//! returns, so a check followed by a launch cannot be overtaken.
const std = @import("std");
const linux = std.os.linux;
const cgroup = @import("../cgroup/root.zig");
const instance = @import("../instance/root.zig");
const protocol = @import("../protocol/root.zig");
const modules = @import("modules.zig");
const Modules = modules.Modules;

pub const full_msg = "This server is full. Stop a running peck or wait for one to finish, then try again.";
pub const uncapped_msg = "This server cannot enforce a peck's memory limit. Check cgroup delegation.";

/// What all pecks together may be promised: host.memory, never more than
/// three quarters of the physical (or delegated) RAM, less an eighth of that
/// for the daemon's own group and the runtime.
pub fn poolOf(host_memory: u64, physical: u64) u64 {
    const budget = @min(host_memory, physical - physical / 4);
    return budget - budget / 8;
}

/// MemTotal, less where a cgroup above Pelican's pecks allows less.
fn physicalMemory(m: *Modules) ?u64 {
    var buf: [4096]u8 = undefined;
    const rc = linux.open("/proc/meminfo", .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    var lines = std.mem.tokenizeScalar(u8, buf[0..n], '\n');
    var total: u64 = while (lines.next()) |l| {
        if (!std.mem.startsWith(u8, l, "MemTotal:")) continue;
        var f = std.mem.tokenizeScalar(u8, l["MemTotal:".len..], ' ');
        break (std.fmt.parseInt(u64, f.next() orelse return null, 10) catch return null) * 1024;
    } else return null;
    const t = m.tree orelse return total;
    var path: []const u8 = t.base.path;
    while (path.len > "/sys/fs/cgroup".len) : (path = std.fs.path.dirname(path) orelse break) {
        var pb: [std.fs.max_path_bytes]u8 = undefined;
        const dir = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch return null;
        const drc = linux.open(dir, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(drc) != .SUCCESS) continue;
        const dfd: i32 = @intCast(drc);
        defer _ = linux.close(dfd);
        // No file (no memory controller at this level) limits nothing.
        total = @min(total, modules.readMax(dfd, "memory.max") orelse continue);
    }
    return total;
}

/// The memory pecks may be promised in all; null = unknown.
pub fn pool(m: *Modules) ?u64 {
    return poolOf(m.cfg.host.memory, physicalMemory(m) orelse return null);
}

/// A peck's hard cap: the one it was made with, within today's bound.
pub fn capOf(m: *Modules, meta: *const instance.Metadata) u64 {
    return @min(meta.memory_max, m.cfg.instance.memory_max);
}

/// Why `name` may not get a process under a cap of `want` bytes; null = it
/// may. A group that already holds one needs no new slot or budget. Anything
/// unreadable refuses.
pub fn refusal(m: *Modules, a: std.mem.Allocator, name: []const u8, want: u64) ?[]const u8 {
    if (m.groupFor(name)) |g| if (cgroup.isPopulated(g.*) catch return full_msg) return null;
    // Only a daemon told to run without cgroups (unit tests) may do so.
    if (m.tree == null and m.settings.use_cgroup) return uncapped_msg;
    var slots: u32 = 0;
    var held: u64 = 0;
    var it = m.groups.iterator();
    while (it.next()) |kv| {
        if (std.mem.eql(u8, kv.key_ptr.*, name)) continue;
        if (!(cgroup.isPopulated(kv.value_ptr.*) catch return full_msg)) continue;
        slots += 1;
        held +|= modules.readMax(kv.value_ptr.fd, "memory.max") orelse return full_msg;
    }
    if (slots >= m.maxActive()) return full_msg;
    if (m.tree == null) return null;
    const all = pool(m) orelse return uncapped_msg;
    if (want > all) return std.fmt.allocPrint(a, "This peck's memory limit is {d} MiB, but this server can give pecks {d} MiB in all. Lower instance.memory_default or instance.memory_max, or make the peck again with less memory.", .{ want >> 20, all >> 20 }) catch full_msg;
    if (held +| want > all) return full_msg;
    return null;
}

/// Call before any process is put in `name`'s group: the capacity check,
/// then its cap written and read back. The refusal is left in the launch
/// diagnostic for the caller.
pub fn admit(m: *Modules, a: std.mem.Allocator, name: []const u8) !void {
    const meta = try m.st.get(name);
    const want = capOf(m, meta);
    if (refusal(m, a, name, want)) |why| {
        m.setLaunchDiag("{s}", .{why});
        return if (std.mem.eql(u8, why, uncapped_msg)) error.Uncapped else error.ServerFull;
    }
    const g = try m.ensureGroup(name) orelse return;
    // A group with processes keeps the cap it has: lowering it under them
    // would kill them. One with no cap at all gets one.
    const populated = cgroup.isPopulated(g.*) catch true;
    const now = modules.readMax(g.fd, "memory.max");
    if (populated and now != null and now.? <= m.cfg.instance.memory_max) return;
    enforce(m, g.*, want, meta.cpu_weight) catch {
        m.setLaunchDiag("{s}", .{uncapped_msg});
        return error.Uncapped;
    };
}

fn enforce(m: *Modules, g: cgroup.Group, want: u64, cpu_weight: u32) !void {
    if (!g.ctl.memory) return error.Uncapped;
    try cgroup.setLimits(m.io, g, m.withInstanceCaps(g, .{ .memory_max = want, .cpu_weight = @intCast(cpu_weight) }));
    // The kernel rounds down to a page.
    if ((modules.readMax(g.fd, "memory.max") orelse return error.Uncapped) > want) return error.Uncapped;
}

test "the pool keeps a quarter of the machine and an eighth of the budget free" {
    const G: u64 = 1 << 30;
    try std.testing.expectEqual(3 * G - 3 * G / 8, poolOf(6 * G, 4 * G));
    try std.testing.expectEqual(2 * G - 2 * G / 8, poolOf(2 * G, 64 * G));
}
