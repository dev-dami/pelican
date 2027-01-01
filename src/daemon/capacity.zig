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

/// MemTotal, less where a cgroup above Pelican's own group allows less. That
/// group's own limit is host.memory, not the size of the machine. null = a
/// limit is there and cannot be read.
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
    const mount = std.mem.trimEnd(u8, t.mount, "/");
    var path: []const u8 = t.base.path;
    while (std.fs.path.dirname(path)) |up| {
        if (up.len < mount.len) break;
        path = up;
        var pb: [std.fs.max_path_bytes]u8 = undefined;
        const dir = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch return null;
        const drc = linux.open(dir, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(drc) != .SUCCESS) return null;
        const dfd: i32 = @intCast(drc);
        defer _ = linux.close(dfd);
        var vb: [64]u8 = undefined;
        // No file (the root cgroup, no memory controller) limits nothing.
        const text = cgroup.fs.read(dfd, "memory.max", &vb) catch |e| if (e == error.NotFound) continue else return null;
        const v = std.mem.trim(u8, text, " \n");
        if (std.mem.eql(u8, v, "max")) continue;
        total = @min(total, std.fmt.parseInt(u64, v, 10) catch return null);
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

/// For messages: MiB, rounded up so a shortfall never reads as 0.
fn mib(bytes: u64) u64 {
    return (bytes >> 20) + @intFromBool(bytes & ((1 << 20) - 1) != 0);
}

/// The file pages charged to the tree, which the kernel may be able to give
/// back. null = unreadable.
fn fileCache(base_fd: i32) ?u64 {
    var buf: [8192]u8 = undefined;
    const stat = cgroup.fs.read(base_fd, "memory.stat", &buf) catch return null;
    var cache: u64 = 0;
    var lines = std.mem.tokenizeScalar(u8, stat, '\n');
    while (lines.next()) |l| {
        var f = std.mem.tokenizeScalar(u8, l, ' ');
        const key = f.next() orelse continue;
        if (!std.mem.eql(u8, key, "inactive_file") and !std.mem.eql(u8, key, "active_file")) continue;
        cache +|= std.fmt.parseInt(u64, f.next() orelse continue, 10) catch return null;
    }
    return cache;
}

/// What the tree uses, all of it: not every file page can be given back. If
/// only those are above `want`, the kernel is asked for them first. null =
/// unreadable.
fn usage(base_fd: i32, want: u64) ?u64 {
    const now = modules.readMax(base_fd, "memory.current") orelse return null;
    if (now <= want) return now;
    if (now -| (fileCache(base_fd) orelse return now) > want) return now;
    var b: [24]u8 = undefined;
    // Not there before Linux 5.19; it fails when it cannot free that much.
    cgroup.fs.write(base_fd, "memory.reclaim", std.fmt.bufPrint(&b, "{d}", .{now - want}) catch unreachable) catch {};
    return modules.readMax(base_fd, "memory.current");
}

/// A child of the tree that holds processes and is no tracked peck's group:
/// crash recovery could not match it, so its cap and slot are unknown.
const Stray = struct {
    m: *Modules,
    base_fd: i32,
    name: [255]u8 = undefined,
    len: usize = 0,

    fn each(s: *Stray, leaf: []const u8) cgroup.fs.Error!void {
        if (s.len != 0 or std.mem.eql(u8, leaf, cgroup.runtime_child)) return;
        if (std.mem.startsWith(u8, leaf, "i-") and s.m.groups.contains(leaf[2..])) return;
        const fd = cgroup.fs.openDir(s.base_fd, leaf) catch |e| return if (e == error.NotFound) {} else e;
        defer _ = linux.close(fd);
        if (!(cgroup.isPopulated(.{ .path = "", .fd = fd }) catch true)) return;
        s.len = @min(leaf.len, s.name.len);
        @memcpy(s.name[0..s.len], leaf[0..s.len]);
    }
};

const go_on = " Running pecks go on untouched; nothing new starts until this fits.";

/// The first way today's settings cannot hold what is running; null = they can.
fn misfit(m: *Modules, a: std.mem.Allocator, t: cgroup.Tree) ?[]const u8 {
    var stray: Stray = .{ .m = m, .base_fd = t.base.fd };
    cgroup.fs.eachSubdir(t.base.fd, &stray, Stray.each) catch return "The pecks' cgroups cannot be read." ++ go_on;
    if (stray.len != 0)
        return std.fmt.allocPrint(a, "{s}/{s} holds processes that Pelican cannot match to a peck. Stop them (echo 1 > {s}/{s}/cgroup.kill) or wait for them to end." ++ go_on, .{ t.base.path, stray.name[0..stray.len], t.base.path, stray.name[0..stray.len] }) catch full_msg;
    var slots: u32 = 0;
    var sum: u64 = 0;
    var it = m.groups.iterator();
    while (it.next()) |kv| {
        if (!(cgroup.isPopulated(kv.value_ptr.*) catch true)) continue;
        slots += 1;
        const cap = modules.readMax(kv.value_ptr.fd, "memory.max") orelse std.math.maxInt(u64);
        if (cap == std.math.maxInt(u64))
            return std.fmt.allocPrint(a, "Peck {s} is running without a memory limit. Stop it." ++ go_on, .{kv.key_ptr.*}) catch full_msg;
        sum +|= cap;
    }
    if (slots > m.maxActive())
        return std.fmt.allocPrint(a, "{d} pecks are running, but runtime.max_active_instances allows {d}: {d} too many. Raise it and restart Pelican, or stop a peck." ++ go_on, .{ slots, m.maxActive(), slots - m.maxActive() }) catch full_msg;
    const want = m.cfg.host.memory;
    if (slots > 0) {
        const physical = physicalMemory(m) orelse return "The memory limit above Pelican cannot be read." ++ go_on;
        const all = poolOf(want, physical);
        if (sum > all) {
            // host.memory keeps an eighth back, so it must be this large.
            const need = (std.math.divCeil(u64, sum *| 8, 7) catch unreachable);
            if (need <= physical - physical / 4)
                return std.fmt.allocPrint(a, "The running pecks' memory limits add up to {d} MiB, {d} MiB more than host.memory ({d} MiB) lets pecks have. Raise host.memory to at least {d} MiB and restart Pelican, or stop a peck." ++ go_on, .{ mib(sum), mib(sum - all), want >> 20, mib(need) }) catch full_msg;
            return std.fmt.allocPrint(a, "The running pecks' memory limits add up to {d} MiB, {d} MiB more than this server can give pecks. Stop a peck." ++ go_on, .{ mib(sum), mib(sum - all) }) catch full_msg;
        }
    }
    // Writing a lower limit than what is in use would kill.
    const cur = modules.readMax(t.base.fd, "memory.max") orelse {
        // No such file (no memory controller): there is nothing to lower.
        if (!cgroup.fs.exists(t.base.fd, "memory.max")) return null;
        return "Pelican's memory limit cannot be read, so host.memory is not written." ++ go_on;
    };
    if (want >= cur) return null;
    const used = usage(t.base.fd, want) orelse return "Pelican's memory use cannot be read, so host.memory is not lowered." ++ go_on;
    if (used <= want) return null;
    return std.fmt.allocPrint(a, "Pelican and its pecks use {d} MiB, {d} MiB more than host.memory ({d} MiB). Raise host.memory and restart Pelican, or stop a peck." ++ go_on, .{ mib(used), mib(used - want), want >> 20 }) catch full_msg;
}

/// After a restart: look at what was left running before writing the
/// parent's limits. Returns what does not fit, as `held` does.
pub fn recovered(m: *Modules, a: std.mem.Allocator) ?[]const u8 {
    m.limits_pending = true;
    return held(m, a);
}

/// Why nothing new may start: pecks an earlier daemon left running do not fit
/// today's settings. Once they do, the parent's limits are written.
pub fn held(m: *Modules, a: std.mem.Allocator) ?[]const u8 {
    if (!m.limits_pending) return null;
    const t = m.tree orelse return null;
    if (misfit(m, a, t)) |why| return why;
    cgroup.setHostLimits(t, m.hostLimits()) catch |e|
        return std.fmt.allocPrint(a, "host.memory cannot be set on {s} ({s}). Check cgroup delegation.", .{ t.base.path, @errorName(e) }) catch uncapped_msg;
    m.limits_pending = false;
    return null;
}

/// Why `name` may not get a process under a cap of `want` bytes; null = it
/// may. A group that already holds one needs no new slot or budget. Anything
/// unreadable refuses.
pub fn refusal(m: *Modules, a: std.mem.Allocator, name: []const u8, want: u64) ?[]const u8 {
    if (held(m, a)) |why| return why;
    if (m.groupFor(name)) |g| if (cgroup.isPopulated(g.*) catch return full_msg) return null;
    // Only a daemon told to run without cgroups (unit tests) may do so.
    if (m.tree == null and m.settings.use_cgroup) return uncapped_msg;
    var slots: u32 = 0;
    var promised: u64 = 0;
    var it = m.groups.iterator();
    while (it.next()) |kv| {
        if (std.mem.eql(u8, kv.key_ptr.*, name)) continue;
        if (!(cgroup.isPopulated(kv.value_ptr.*) catch return full_msg)) continue;
        slots += 1;
        promised +|= modules.readMax(kv.value_ptr.fd, "memory.max") orelse return full_msg;
    }
    if (slots >= m.maxActive()) return full_msg;
    if (m.tree == null) return null;
    const all = pool(m) orelse return uncapped_msg;
    if (want > all) return std.fmt.allocPrint(a, "This peck's memory limit is {d} MiB, but this server can give pecks {d} MiB in all. Lower instance.memory_default or instance.memory_max, or make the peck again with less memory.", .{ want >> 20, all >> 20 }) catch full_msg;
    if (promised +| want > all) return full_msg;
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
    // A group with processes keeps the cap it has: writing one under them
    // could kill them. One with processes and no cap gets no more.
    if (cgroup.isPopulated(g.*) catch true) {
        const now = modules.readMax(g.fd, "memory.max") orelse std.math.maxInt(u64);
        if (now != std.math.maxInt(u64)) return;
        m.setLaunchDiag("{s}", .{uncapped_msg});
        return error.Uncapped;
    }
    enforce(m, g.*, want, meta.cpu_weight) catch {
        m.setLaunchDiag("{s}", .{uncapped_msg});
        return error.Uncapped;
    };
    if (m.cg_info.getPtr(name)) |ci| ci.cap = want;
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

const Fake = struct {
    ar: std.heap.ArenaAllocator,
    m: *Modules = undefined,
    root: []const u8 = "",

    fn init(toml: []const u8) !*Fake {
        const f = try std.testing.allocator.create(Fake);
        f.* = .{ .ar = .init(std.testing.allocator) };
        const a = f.ar.allocator();
        f.m = try modules.testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
        f.root = std.fs.path.dirname(f.m.paths.data_dir).?;
        return f;
    }

    /// A stand-in cgroup dir `rel` holding `files`.
    fn group(f: *Fake, rel: []const u8, files: []const [2][]const u8) !cgroup.Group {
        const a = f.ar.allocator();
        const g = try modules.fakeGroup(a, f.root, rel, 0);
        for (files) |file| try f.put(g, file[0], file[1]);
        var out = g;
        out.ctl = .{ .memory = true, .cpu = true, .pids = true };
        return out;
    }

    fn put(f: *Fake, g: cgroup.Group, name: []const u8, data: []const u8) !void {
        const p = try std.fs.path.join(f.ar.allocator(), &.{ g.path, name });
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = p, .data = data });
    }

    fn get(f: *Fake, g: cgroup.Group, name: []const u8) ![]const u8 {
        const p = try std.fs.path.join(f.ar.allocator(), &.{ g.path, name });
        return std.Io.Dir.cwd().readFileAlloc(std.testing.io, p, f.ar.allocator(), .limited(256));
    }

    /// Pretend `base` is the tree's base, under the mount at `root`.
    fn tree(f: *Fake, base: cgroup.Group) void {
        var b = base;
        b.rel_start = f.root.len;
        f.m.tree = .{ .mode = .root, .mount = f.root, .base = b, .runtime = b };
    }

    fn deinit(f: *Fake) void {
        var it = f.m.groups.valueIterator();
        while (it.next()) |g| g.close();
        f.m.groups.clearRetainingCapacity();
        if (f.m.tree) |t| _ = linux.close(t.base.fd);
        f.m.tree = null;
        modules.dropTestModules(f.m);
        f.ar.deinit();
        std.testing.allocator.destroy(f);
    }
};

const base_files = [_][2][]const u8{ .{ "cpu.max", "max 100000\n" }, .{ "cpu.weight", "100\n" }, .{ "pids.max", "max\n" }, .{ "memory.low", "0\n" }, .{ "memory.swap.max", "max\n" } };
const busy = [2][]const u8{ "cgroup.events", "populated 1\nfrozen 0\n" };

fn memTotal() !u64 {
    var buf: [4096]u8 = undefined;
    const fd: i32 = @intCast(linux.open("/proc/meminfo", .{ .CLOEXEC = true }, 0));
    defer _ = linux.close(fd);
    const t = buf[0..linux.read(fd, &buf, buf.len)];
    var it = std.mem.tokenizeAny(u8, t[std.mem.indexOf(u8, t, "MemTotal:").? + 9 ..], " \n");
    return try std.fmt.parseInt(u64, it.next().?, 10) * 1024;
}

test "capacity: only limits above Pelican's own group count as the machine's size" {
    const f = try Fake.init("");
    defer f.deinit();
    const a = f.ar.allocator();
    const parent = try f.group("up", &.{});
    // The tree's base carries host.memory; it is not the size of the machine.
    const base = try f.group("up/pelican", &.{.{ "memory.max", "268435456\n" }});
    f.tree(base);
    const total = try memTotal();
    try std.Io.Dir.cwd().deleteFile(std.testing.io, try std.fs.path.join(a, &.{ parent.path, "memory.max" }));
    try std.testing.expectEqual(@as(?u64, poolOf(f.m.cfg.host.memory, total)), pool(f.m));
    // A smaller limit further up does.
    try f.put(parent, "memory.max", "1073741824\n");
    try std.testing.expectEqual(@as(?u64, poolOf(f.m.cfg.host.memory, 1 << 30)), pool(f.m));
    // One that is there and cannot be read: nothing is known.
    try f.put(parent, "memory.max", "garbage\n");
    try std.testing.expectEqual(@as(?u64, null), pool(f.m));
    var pg = parent;
    pg.close();
}

test "capacity: a running peck's limit is never written again, and one without a limit gets none" {
    const f = try Fake.init("[instance]\nmemory_max = \"1GiB\"\nmemory_default = \"1GiB\"\n");
    defer f.deinit();
    const a = f.ar.allocator();
    try std.testing.expect(f.m.backend().spawn(a, .{ .name = "big" }) == .ok);
    f.tree(try f.group("base", &base_files));
    const g = try f.group("i-big", &(base_files ++ .{ busy, .{ "memory.max", "2147483648\n" } }));
    try f.m.trackGroup("big", g);
    try admit(f.m, a, "big");
    try std.testing.expectEqualStrings("2147483648\n", try f.get(g, "memory.max"));
    try f.put(g, "memory.max", "max\n");
    try std.testing.expectError(error.Uncapped, admit(f.m, a, "big"));
    try std.testing.expectEqualStrings("max\n", (try f.get(g, "memory.max"))[0..4]);
}

const MiB = 1 << 20;
const two_pecks = "[host]\nmemory = \"256MiB\"\n[instance]\nmemory_default = \"64MiB\"\nmemory_max = \"256MiB\"\n[runtime]\nmax_active_instances = ";

test "capacity: pecks left running that today's settings cannot hold stop new launches, and lose nothing" {
    // slots = 1: one peck too many. slots = 2: 256 MiB held, 224 MiB to give.
    for ([_][2][]const u8{ .{ "1", "max_active_instances" }, .{ "2", "host.memory" } }) |case| {
        const toml = try std.mem.concat(std.testing.allocator, u8, &.{ two_pecks, case[0], "\n" });
        defer std.testing.allocator.free(toml);
        const f = try Fake.init(toml);
        defer f.deinit();
        const a = f.ar.allocator();
        const base = try f.group("base", &(base_files ++ .{.{ "memory.max", "1073741824\n" }}));
        f.tree(base);
        var running: [2]cgroup.Group = undefined;
        for ([_][]const u8{ "one", "two" }, &running) |name, *g| {
            g.* = try f.group(name, &.{ busy, .{ "memory.max", "134217728\n" } });
            try f.m.trackGroup(name, g.*);
        }
        const why = recovered(f.m, a).?;
        try std.testing.expect(std.mem.indexOf(u8, why, case[1]) != null);
        // Nothing new, also in a peck that runs; the parent's limit stays.
        try std.testing.expect(refusal(f.m, a, "one", 64 * MiB) != null);
        try std.testing.expect(refusal(f.m, a, "three", 64 * MiB) != null);
        try std.testing.expectEqualStrings("1073741824\n", try f.get(base, "memory.max"));
        // One ends: it fits, and the new limit is written.
        try f.put(running[1], "cgroup.events", "populated 0\nfrozen 0\n");
        try std.testing.expectEqual(@as(?[]const u8, null), refusal(f.m, a, "one", 64 * MiB));
        try std.testing.expect(std.mem.startsWith(u8, try f.get(base, "memory.max"), "268435456"));
    }
}

test "capacity: the parent's limit is not lowered below what the running pecks use" {
    const f = try Fake.init(two_pecks ++ "2\n");
    defer f.deinit();
    const a = f.ar.allocator();
    const base = try f.group("base", &(base_files ++ .{
        .{ "memory.max", "1073741824\n" },
        .{ "memory.current", "314572800\n" },
        .{ "memory.stat", "anon 314572800\ninactive_file 0\nactive_file 0\n" },
    }));
    f.tree(base);
    const why = recovered(f.m, a).?;
    try std.testing.expect(std.mem.indexOf(u8, why, "host.memory") != null);
    try std.testing.expect(std.mem.indexOf(u8, why, "44 MiB") != null);
    try std.testing.expectEqualStrings("1073741824\n", try f.get(base, "memory.max"));
    // Once the use is below it, that fits.
    try f.put(base, "memory.current", "4096\n");
    try std.testing.expectEqual(@as(?[]const u8, null), recovered(f.m, a));
}

test "capacity: file cache counts as used until the kernel has given it back" {
    const f = try Fake.init(two_pecks ++ "2\n");
    defer f.deinit();
    const a = f.ar.allocator();
    // 280 MiB charged, 40 MiB of it file pages that will not go.
    const base = try f.group("base", &(base_files ++ .{
        .{ "memory.max", "1073741824\n" },
        .{ "memory.current", "293601280\n" },
        .{ "memory.stat", "anon 251658240\ninactive_file 41943040\nactive_file 0\n" },
    }));
    f.tree(base);
    // No memory.reclaim (an older kernel): nothing is assumed to come back.
    try std.testing.expect(std.mem.indexOf(u8, recovered(f.m, a).?, "24 MiB more than") != null);
    try std.testing.expectEqualStrings("1073741824\n", try f.get(base, "memory.max"));
    // Asked for, and looked at again: these pages stayed.
    try f.put(base, "memory.reclaim", "");
    try std.testing.expect(held(f.m, a) != null);
    try std.testing.expectEqualStrings("25165824", try f.get(base, "memory.reclaim"));
    try std.testing.expectEqualStrings("1073741824\n", try f.get(base, "memory.max"));
    // Process memory in the way: reclaiming cache cannot help, so none is asked.
    try f.put(base, "memory.reclaim", "");
    try f.put(base, "memory.stat", "anon 293601280\ninactive_file 0\nactive_file 0\n");
    try std.testing.expect(held(f.m, a) != null);
    try std.testing.expectEqualStrings("", try f.get(base, "memory.reclaim"));
    // A use or a limit that cannot be read does not fit.
    try f.put(base, "memory.current", "garbage\n");
    try std.testing.expect(held(f.m, a) != null);
    try f.put(base, "memory.current", "4096\n");
    try f.put(base, "memory.max", "garbage\n");
    try std.testing.expect(std.mem.indexOf(u8, held(f.m, a).?, "cannot be read") != null);
    try f.put(base, "memory.max", "1073741824\n");
    try std.testing.expectEqual(@as(?[]const u8, null), held(f.m, a));
    try std.testing.expect(std.mem.startsWith(u8, try f.get(base, "memory.max"), "268435456"));
}

test "capacity: a group recovery could not match to a peck holds the limit and new launches" {
    const f = try Fake.init(two_pecks ++ "2\n");
    defer f.deinit();
    const a = f.ar.allocator();
    const base = try f.group("base", &(base_files ++ .{.{ "memory.max", "1073741824\n" }}));
    f.tree(base);
    var stray = try f.group("base/i-ghost", &.{ busy, .{ "memory.max", "134217728\n" } });
    defer stray.close();
    const why = recovered(f.m, a).?;
    try std.testing.expect(std.mem.indexOf(u8, why, "base/i-ghost/cgroup.kill") != null);
    try std.testing.expect(refusal(f.m, a, "three", 64 * MiB) != null);
    try std.testing.expectEqualStrings("1073741824\n", try f.get(base, "memory.max"));
    // Empty: nothing left to account for.
    try f.put(stray, "cgroup.events", "populated 0\nfrozen 0\n");
    try std.testing.expectEqual(@as(?[]const u8, null), refusal(f.m, a, "three", 64 * MiB));
    try std.testing.expect(std.mem.startsWith(u8, try f.get(base, "memory.max"), "268435456"));
}

test "capacity: the out-of-memory report and status name the limit that was in force" {
    const f = try Fake.init("[instance]\nmemory_max = \"1GiB\"\nmemory_default = \"1GiB\"\n");
    defer f.deinit();
    const a = f.ar.allocator();
    try std.testing.expect(f.m.backend().spawn(a, .{ .name = "big" }) == .ok);
    // Made with 1 GiB, running under the 512 MiB it was given today.
    var g = try f.group("i-big", &.{.{ "memory.max", "536870912\n" }});
    g.ctl = .{ .memory = true, .cpu = false, .pids = false };
    try f.m.trackGroup("big", g);
    for (f.m.backend().list(a).ok) |row| try std.testing.expectEqual(@as(u64, 512 * MiB), row.memory_max);
    try f.put(g, "memory.events", "oom 1\noom_kill 1\n");
    try std.testing.expect(std.mem.indexOf(u8, f.m.oomNotice(a, "big", 0).?, "512 MiB") != null);
}
