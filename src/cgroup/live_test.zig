//! Real-kernel tests. As root they build a tree under
//! /sys/fs/cgroup/pelican-test-c2 and remove it again. Set
//! PELICAN_C2_ROOTLESS=1 to run the delegated test (run it inside
//! `systemd-run --user --scope -p Delegate=yes`, see tests/e2e/t_c2_cgroup.sh).
//! Skipped when the host does not allow them.
const std = @import("std");
const linux = std.os.linux;
const cg = @import("root.zig");

const test_root = "/sys/fs/cgroup/pelican-test-c2";
const MiB = 1024 * 1024;
const lock_ex = 2; // flock LOCK_EX
const lock_un = 8; // flock LOCK_UN

fn rootOrSkip() !cg.Base {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    if (std.testing.environ.getPosix("PELICAN_C2_ROOTLESS") != null) return error.SkipZigTest;
    if (std.testing.environ.getPosix("PELICAN_C2_EXPECT_UNAVAILABLE") != null) return error.SkipZigTest;
    return switch (cg.probe(std.testing.allocator, .{ .root_path = test_root, .mode = .root })) {
        .available => |b| b,
        .unavailable => error.SkipZigTest,
    };
}

fn readTrim(dir: []const u8, file: []const u8, buf: []u8) ![]const u8 {
    return std.mem.trim(u8, try cg.fs.read(dir, file, buf), " \n");
}

fn expectFile(dir: []const u8, file: []const u8, want: []const u8) !void {
    var b: [256]u8 = undefined;
    try std.testing.expectEqualStrings(want, try readTrim(dir, file, &b));
}

fn spawnSleep(io: std.Io) !std.process.Child {
    return std.process.spawn(io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
}

/// Marker the e2e counts: every root case must print it, so a run where
/// root cases were skipped fails there.
fn done(case: []const u8) void {
    if (std.testing.environ.getPosix("PELICAN_C2_MARKERS") == null) return;
    std.debug.print("c2-root-case ok: {s}\n", .{case});
}

fn cleanupBase(t: cg.Tree) void {
    t.destroy(5000) catch |e| std.debug.print("cleanup {s}: {s}\n", .{ t.base.path, @errorName(e) });
}

test "live root: tree, host limits, instance limits, move, freeze, remove" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;

    const t = try cg.setup(a, base, .{ .memory_max = 512 * MiB, .memory_high = 448 * MiB, .cpu = 2.0, .pids_max = 200 });
    defer cleanupBase(t);
    try std.testing.expect(cg.hostLimitsSettable(t));
    try expectFile(t.base.path, "memory.max", "536870912");
    try expectFile(t.base.path, "memory.high", "469762048");
    try expectFile(t.base.path, "cpu.max", "200000 100000");
    try expectFile(t.base.path, "pids.max", "200");
    var b: [256]u8 = undefined;
    const sub = try readTrim(t.base.path, "cgroup.subtree_control", &b);
    inline for (.{ "memory", "cpu", "pids" }) |c| try std.testing.expect(cg.parse.hasWord(sub, c));
    try std.testing.expect(cg.fs.exists(t.runtime.path, "cgroup.procs"));

    // Live host update.
    try cg.setHostLimits(t, .{ .memory_max = 768 * MiB, .cpu = 1.5 });
    try expectFile(t.base.path, "memory.max", "805306368");
    try expectFile(t.base.path, "cpu.max", "150000 100000");
    try expectFile(t.base.path, "pids.max", "max");

    const g = try t.createInstance(a, "live1");
    try std.testing.expect(std.mem.endsWith(u8, g.path, "/i-live1"));
    try cg.setLimits(io, g, .{ .memory_max = 64 * MiB, .memory_high = 48 * MiB, .memory_low = 1 * MiB, .swap_max = 0, .cpu = 0.5, .cpu_weight = 50, .pids_max = 16 });
    try expectFile(g.path, "memory.max", "67108864");
    try expectFile(g.path, "memory.high", "50331648");
    try expectFile(g.path, "memory.low", "1048576");
    try expectFile(g.path, "memory.swap.max", "0");
    try expectFile(g.path, "cpu.max", "50000 100000");
    try expectFile(g.path, "cpu.weight", "50");
    try expectFile(g.path, "pids.max", "16");
    // Update live, shrinking high below the old value.
    try cg.setLimits(io, g, .{ .memory_max = 32 * MiB, .memory_high = 16 * MiB });
    try expectFile(g.path, "memory.max", "33554432");
    try expectFile(g.path, "memory.high", "16777216");
    try expectFile(g.path, "cpu.weight", "100");

    var child = try spawnSleep(io);
    defer if (child.id != null) child.kill(io);
    const pid = child.id.?;
    try cg.addProcess(io, g, pid);
    var pb: [8]linux.pid_t = undefined;
    const ps = try cg.procs(g, &pb);
    try std.testing.expectEqual(@as(usize, 1), ps.len);
    try std.testing.expectEqual(pid, ps[0]);
    try std.testing.expect(try cg.isPopulated(g));

    const s = try cg.stats(g);
    try std.testing.expectEqual(@as(u64, 1), s.pids_current);
    // Pages charged before the move stay with the old group (cgroup v2), so
    // memory_current may be 0 here; just check the read worked.
    try std.testing.expect(s.memory_current < 32 * MiB);
    try std.testing.expect(s.memory_peak != null);
    _ = try cg.readPressure(io, g);
    _ = try cg.readPsi(t.base, .cpu);

    try cg.freeze(g, 2000);
    try expectFile(g.path, "cgroup.freeze", "1");
    try cg.thaw(g, 2000);

    try cg.remove(io, g);
    try std.testing.expect(!cg.fs.exists(g.path, ""));
    const term = try child.wait(io);
    child.id = null;
    try std.testing.expect(term == .signal);
    // Removing again is a no-op.
    try cg.remove(io, g);
    done("tree-host-limits-instance-limits-move-fr");
}

test "live root: pids.max is enforced" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "pids");
    try cg.applyLimits(g, .{ .pids_max = 3 });

    var child = try std.process.spawn(io, .{
        .argv = &.{ "sh", "-c", "sleep 0.3; for i in 1 2 3 4 5 6; do sleep 5 & done; wait" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer if (child.id != null) child.kill(io);
    try cg.addPid(g, child.id.?);
    cg.fs.sleepMs(1200);
    var b: [128]u8 = undefined;
    const ev = try cg.fs.read(g.path, "pids.events", &b);
    try std.testing.expect((cg.parse.keyed(ev, "max") orelse 0) > 0);
    const s = try cg.stats(g);
    try std.testing.expect(s.pids_current <= 3);
    try cg.removeWait(g, 5000);
    _ = try child.wait(io);
    child.id = null;
    done("pids-max-is-enforced");
}

test "live root: PSI trigger fd" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "psi");
    const fd = try cg.openPsiTrigger(g, .memory, .some, 150_000, 1_000_000);
    defer cg.closeTrigger(fd);
    try std.testing.expect(fd >= 0);
    // Idle group: no event within 50 ms.
    try std.testing.expect(!try cg.waitTrigger(fd, 50));
    try std.testing.expectError(error.InvalidArgument, cg.openPsiTrigger(g, .memory, .some, 2_000_000, 1_000_000));
    const p = try cg.readPsi(g, .memory);
    try std.testing.expect(p.some.avg10 >= 0);
    done("psi-trigger-fd");
}

test "live root: PSI trigger fires under memory.high pressure" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "psi-hot");
    // No swap here, so anon memory over memory.high cannot be reclaimed:
    // the kernel throttles the allocator, which counts as memory stall.
    try cg.applyLimits(g, .{ .memory_high = 4 * MiB });
    const fd = try cg.openPsiTrigger(g, .memory, .some, 20_000, 500_000);
    defer cg.closeTrigger(fd);
    var child = try std.process.spawn(io, .{
        .argv = &.{ "sh", "-c", "sleep 0.2; x=$(head -c 48000000 /dev/zero | tr '\\0' a); sleep 5" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer if (child.id != null) child.kill(io);
    try cg.addPid(g, child.id.?);
    var fired = false;
    var i: u32 = 0;
    while (i < 30 and !fired) : (i += 1) fired = try cg.waitTrigger(fd, 500);
    try std.testing.expect(fired);
    try cg.removeWait(g, 5000);
    _ = try child.wait(io);
    child.id = null;
    done("psi-trigger-fires-under-memory-high-pres");
}

test "live root: a bad field leaves every limit untouched" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "atomic");
    try cg.applyLimits(g, .{ .memory_max = 64 * MiB, .memory_high = 48 * MiB, .pids_max = 10 });
    try std.testing.expectError(error.InvalidArgument, cg.applyLimits(g, .{ .memory_max = 32 * MiB, .memory_high = 16 * MiB, .pids_max = 5, .cpu_weight = 0 }));
    try expectFile(g.path, "memory.max", "67108864");
    try expectFile(g.path, "memory.high", "50331648");
    try expectFile(g.path, "pids.max", "10");
    done("a-bad-field-leaves-every-limit-untouched");
}

test "live root: updates to one group are serialised (flock on the group dir)" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "serial");
    const dfd: i32 = @intCast(linux.open(@ptrCast((try a.dupeZ(u8, g.path)).ptr), .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0));
    defer _ = linux.close(dfd);
    try std.testing.expect(linux.errno(linux.flock(dfd, lock_ex)) == .SUCCESS);
    const T = struct {
        fn run(gg: cg.Group, res: *?anyerror) void {
            cg.applyLimits(gg, .{ .pids_max = 7 }) catch |e| {
                res.* = e;
            };
        }
    };
    var res: ?anyerror = null;
    const th = try std.Thread.spawn(.{}, T.run, .{ g, &res });
    cg.fs.sleepMs(200);
    // Still blocked behind our lock.
    try expectFile(g.path, "pids.max", "max");
    _ = linux.flock(dfd, lock_un);
    th.join();
    try std.testing.expect(res == null);
    try expectFile(g.path, "pids.max", "7");
    done("updates-to-one-group-are-serialised-floc");
}

test "live root: soft update defers lowering memory.max" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "soft");
    try cg.applyLimits(g, .{ .memory_max = 64 * MiB });
    const r = try cg.applyLimitsSoft(g, .{ .memory_max = 32 * MiB });
    try std.testing.expect(r.memory_max_deferred);
    try expectFile(g.path, "memory.max", "67108864");
    try expectFile(g.path, "memory.high", "33554432");
    done("soft-update-defers-lowering-memory-max");
}

test "live root: teardown without cgroup.kill kills a forking group and removes it" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "nokill");
    // Nested group with a process, plus a parent that keeps forking.
    const sub = try cg.createChild(a, io, g, "sub");
    var child = try std.process.spawn(io, .{
        .argv = &.{ "sh", "-c", "sleep 0.1; while :; do sleep 30 & sleep 0.01; done" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer if (child.id != null) child.kill(io);
    try cg.addPid(sub, child.id.?);
    cg.fs.sleepMs(300);
    try cg.removeWaitWith(g, 5000, .{ .use_cgroup_kill = false });
    try std.testing.expect(!cg.fs.exists(g.path, ""));
    _ = try child.wait(io);
    child.id = null;
    done("teardown-without-cgroup-kill");
}

test "live root: freeze timeout thaws the group and returns Timeout" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const g = try t.createInstance(a, "frz");
    var child = try std.process.spawn(io, .{
        .argv = &.{ "sh", "-c", "for i in 1 2 3 4 5 6 7 8; do (while :; do :; done) & done; wait" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer if (child.id != null) child.kill(io);
    try cg.addPid(g, child.id.?);
    cg.fs.sleepMs(100);
    // A waiter that always times out makes the timeout path deterministic;
    // the freeze/undo writes still go to the real kernel.
    const W = struct {
        fn never(_: cg.Group, _: u32) cg.Error!void {
            return error.Timeout;
        }
    };
    try std.testing.expectError(error.Timeout, cg.freezeWith(g, 100, W.never));
    try expectFile(g.path, "cgroup.freeze", "0");
    var b: [256]u8 = undefined;
    try std.testing.expectEqual(@as(?u64, 0), cg.parse.keyed(try cg.fs.read(g.path, "cgroup.events", &b), "frozen"));
    // The real waiter still freezes and thaws.
    try cg.freeze(g, 2000);
    try cg.thaw(g, 2000);
    try cg.removeWait(g, 5000);
    _ = try child.wait(io);
    child.id = null;
    done("freeze-timeout-thaws");
}

const foreign = "/sys/fs/cgroup/pelican-test-c2-foreign";

test "live root: setup refuses an existing cgroup it does not own" {
    const base = try rootOrSkip();
    _ = base;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    _ = try cg.fs.mkdir(foreign);
    defer cg.fs.rmdir(foreign) catch {};
    var child = try spawnSleep(io);
    defer if (child.id != null) child.kill(io);
    try cg.addPid(.{ .path = foreign }, child.id.?);
    var b: [64]u8 = undefined;
    const before = try readTrim(foreign, "memory.max", &b);
    try std.testing.expectError(error.NotOwned, cg.setup(a, .{ .path = foreign, .mode = .root }, .{ .memory_max = 64 * MiB }));
    // Nothing moved, nothing created, no limit written.
    var pb: [8]linux.pid_t = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try cg.procs(.{ .path = foreign }, &pb)).len);
    try std.testing.expect(!cg.fs.exists(foreign, "runtime"));
    var b2: [64]u8 = undefined;
    try std.testing.expectEqualStrings(before, try readTrim(foreign, "memory.max", &b2));
    // removeWait refuses it too (not inside a pelican base).
    try std.testing.expectError(error.NotOwned, cg.removeWait(.{ .path = foreign }, 1000));
    try std.testing.expect(child.id != null);
    child.kill(io);
    child.id = null;
    done("setup-refuses-foreign-cgroup");
}

test "live root: setup re-adopts its own marked base; removeWait guards base and runtime" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    const t2 = try cg.setup(a, base, .{});
    try std.testing.expectEqualStrings(t.base.path, t2.base.path);
    try std.testing.expectError(error.NotOwned, cg.removeWait(t.base, 1000));
    try std.testing.expectError(error.NotOwned, cg.removeWait(t.runtime, 1000));
    try std.testing.expect(cg.fs.exists(t.runtime.path, ""));
    const g = try t.createInstance(a, "guard");
    try cg.removeWait(g, 5000);
    try std.testing.expect(!cg.fs.exists(g.path, ""));
    done("re-adopt-and-guard");
}

test "live root: bad input is an error, not a panic" {
    const base = try rootOrSkip();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = try cg.setup(a, base, .{});
    defer cleanupBase(t);
    try std.testing.expectError(error.InvalidId, t.createInstance(a, "../escape"));
    const g = try t.createInstance(a, "bad");
    try std.testing.expectError(error.InvalidArgument, cg.applyLimits(g, .{ .cpu_weight = 0 }));
    try std.testing.expectError(error.InvalidArgument, cg.addPid(g, -5));
    try std.testing.expectError(error.NotFound, cg.addPid(g, 0x3fffffff));
    done("bad-input-is-an-error-not-a-panic");
}

test "live rootless: delegated cgroup from /proc/self/cgroup" {
    if (std.testing.environ.getPosix("PELICAN_C2_ROOTLESS") == null) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    const p = cg.probe(a, .{});
    if (p == .unavailable) {
        std.debug.print("rootless probe: {s}\n", .{p.unavailable});
        return error.TestUnexpectedResult;
    }
    try std.testing.expectEqual(cg.Mode.delegated, p.available.mode);
    // The host budget lives in the base's own memory.max, which systemd
    // keeps for itself under Delegate=yes: asking for it must fail loudly.
    const t = cg.setup(a, p.available, .{ .memory_max = 256 * MiB }) catch |e| switch (e) {
        error.ControllerUnavailable => blk: {
            std.debug.print("rootless host limit refused: ControllerUnavailable\n", .{});
            break :blk try cg.setup(a, p.available, .{});
        },
        else => return e,
    };
    // We moved ourselves into runtime.
    var b: [4096]u8 = undefined;
    const self = cg.parse.selfCgroupV2(try cg.fs.read("/proc/self/cgroup", "", &b)).?;
    try std.testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, self, "\n"), "/runtime"));

    const g = try t.createInstance(a, "rl1");
    try cg.setLimits(io, g, .{ .memory_max = 64 * MiB, .pids_max = 8, .cpu = 0.5 });
    try expectFile(g.path, "memory.max", "67108864");
    try expectFile(g.path, "pids.max", "8");
    var child = try spawnSleep(io);
    defer if (child.id != null) child.kill(io);
    try cg.addPid(g, child.id.?);
    const s = try cg.stats(g);
    try std.testing.expectEqual(@as(u64, 1), s.pids_current);
    try cg.freeze(g, 2000);
    try cg.thaw(g, 2000);
    const fd = try cg.openPsiTrigger(g, .memory, .some, 150_000, 2_000_000);
    cg.closeTrigger(fd);
    try cg.removeWait(g, 5000);
    _ = try child.wait(io);
    child.id = null;
    std.debug.print("rootless ok: base={s} host_limits_settable={}\n", .{ t.base.path, cg.hostLimitsSettable(t) });
}

test "live rootless: no delegation reports unavailable" {
    if (std.testing.environ.getPosix("PELICAN_C2_EXPECT_UNAVAILABLE") == null) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const p = cg.probe(arena_state.allocator(), .{});
    try std.testing.expect(p == .unavailable);
    std.debug.print("unavailable: {s}\n", .{p.unavailable});
}
