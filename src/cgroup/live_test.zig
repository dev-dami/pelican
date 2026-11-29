//! Real-kernel tests. As root they build a tree under
//! $PELICAN_C2_TEST_ROOT (default /sys/fs/cgroup/pelican-test-c2-<pid>)
//! and remove it again. Set PELICAN_C2_ROOTLESS=1 to run the delegated test
//! (inside `systemd-run --user --scope -p Delegate=yes`, see
//! tests/e2e/t_c2_cgroup.sh). Skipped when the host does not allow them.
//!
//! Child-process hygiene: every helper is started through `Helper`, which
//! moves it into its test cgroup BEFORE it can fork (it blocks on a stdin
//! read until the move is done), runs it in its own process group, and puts
//! a per-test marker in every helper's argv. `Helper.stop` (always run via
//! defer) writes cgroup.kill on the group, SIGKILLs the process group and
//! reaps the child. Nothing is ever moved into the caller's cgroup.
const std = @import("std");
const linux = std.os.linux;
const cg = @import("root.zig");

const MiB = 1024 * 1024;
const lock_ex = 2; // flock LOCK_EX
const lock_un = 8; // flock LOCK_UN
const mount = "/sys/fs/cgroup";

var root_buf: [256]u8 = undefined;

fn testRoot() []const u8 {
    if (std.testing.environ.getPosix("PELICAN_C2_TEST_ROOT")) |r| return r;
    return std.fmt.bufPrint(&root_buf, mount ++ "/pelican-test-c2-{d}", .{linux.getpid()}) catch unreachable;
}

fn rootOrSkip() !cg.Base {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    if (std.testing.environ.getPosix("PELICAN_C2_ROOTLESS") != null) return error.SkipZigTest;
    if (std.testing.environ.getPosix("PELICAN_C2_EXPECT_UNAVAILABLE") != null) return error.SkipZigTest;
    return switch (cg.probe(std.testing.allocator, .{ .root_path = testRoot(), .mode = .root })) {
        .available => |b| b,
        .unavailable => error.SkipZigTest,
    };
}

fn readTrim(dfd: i32, file: []const u8, buf: []u8) ![]const u8 {
    return std.mem.trim(u8, try cg.fs.read(dfd, file, buf), " \n");
}

fn expectFile(g: cg.Group, file: []const u8, want: []const u8) !void {
    var b: [256]u8 = undefined;
    try std.testing.expectEqualStrings(want, try readTrim(g.fd, file, &b));
}

/// Marker the e2e counts: every root case must print it, so a run where
/// root cases were skipped fails there.
fn done(case: []const u8) void {
    if (std.testing.environ.getPosix("PELICAN_C2_MARKERS") == null) return;
    std.debug.print("c2-root-case ok: {s}\n", .{case});
}

fn cleanupTree(t: *cg.Tree) void {
    t.destroy(5000) catch |e| std.debug.print("cleanup {s}: {s}\n", .{ t.base.path, @errorName(e) });
    t.deinit();
}

/// "pelican-c2-<tag>-<pid>": unique per test and per run.
fn marker(buf: []u8, comptime tag: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "pelican-c2-" ++ tag ++ "-{d}", .{linux.getpid()}) catch unreachable;
}

const Helper = struct {
    child: std.process.Child,
    /// Our own fd of the group the helper lives in (cgroup.kill target).
    gfd: i32,
    stopped: bool = false,

    /// Run `script` under bash with `mark` as $0. `s N` sleeps N seconds as
    /// a process whose argv[0] is the marker, so every helper is visible to
    /// `pgrep -f <marker>`.
    fn start(io: std.Io, g: cg.Group, mark: []const u8, script: []const u8) !Helper {
        var sb: [1024]u8 = undefined;
        const full = try std.fmt.bufPrint(&sb, "read -r _; s() {{ exec -a \"$0\" sleep \"$@\"; }}; {s}", .{script});
        var child = try std.process.spawn(io, .{
            .argv = &.{ "bash", "-c", full, mark },
            .stdin = .pipe,
            .stdout = .ignore,
            .stderr = .ignore,
            .pgid = 0,
        });
        errdefer {
            _ = linux.kill(-child.id.?, .KILL);
            child.kill(io);
        }
        const gfd = try cg.fs.dup(g.fd);
        errdefer cg.fs.close(gfd);
        // Into the test group before the script can fork anything.
        try cg.addPid(g, child.id.?);
        var in = child.stdin.?;
        child.stdin = null;
        defer in.close(io);
        try in.writeStreamingAll(io, "\n");
        return .{ .child = child, .gfd = gfd };
    }

    fn pid(h: *const Helper) linux.pid_t {
        return h.child.id.?;
    }

    /// Reap the direct child (after the group was killed).
    fn wait(h: *Helper, io: std.Io) !std.process.Child.Term {
        const t = try h.child.wait(io);
        h.child.id = null;
        return t;
    }

    /// Kill the whole helper tree on every exit path and reap.
    fn stop(h: *Helper, io: std.Io) void {
        if (h.stopped) return;
        h.stopped = true;
        cg.fs.write(h.gfd, "cgroup.kill", "1") catch {};
        if (h.child.id) |p| {
            // The leader is unreaped, so the pgid cannot have been reused.
            _ = linux.kill(-p, .KILL);
            h.child.kill(io);
        }
        cg.fs.close(h.gfd);
        h.gfd = -1;
    }
};

/// Live processes whose argv contains `mark` (zombies have no cmdline).
fn countMarker(mark: []const u8) usize {
    const pfd = cg.fs.openAbsDir("/proc") catch return 0;
    defer cg.fs.close(pfd);
    var n: usize = 0;
    var buf: [8192]u8 align(8) = undefined;
    while (true) {
        const r = linux.getdents64(pfd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        var off: usize = 0;
        while (off < r) {
            const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            const nm = std.mem.span(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])));
            off += d.reclen;
            _ = std.fmt.parseInt(u32, nm, 10) catch continue;
            const dfd = cg.fs.openDir(pfd, nm) catch continue;
            defer cg.fs.close(dfd);
            const fd = cg.fs.openFile(dfd, "cmdline", .RDONLY, false) catch continue;
            defer cg.fs.close(fd);
            var cb: [4096]u8 = undefined;
            const got = linux.read(fd, &cb, cb.len);
            if (linux.errno(got) != .SUCCESS) continue;
            if (std.mem.indexOf(u8, cb[0..got], mark) != null) n += 1;
        }
    }
    return n;
}

/// Poll until no process carries `mark` (killed helpers may take a moment
/// to be reaped by init).
fn expectNoSurvivor(mark: []const u8) !void {
    var i: u32 = 0;
    while (countMarker(mark) != 0 and i < 200) : (i += 1) cg.fs.sleepMs(10);
    try std.testing.expectEqual(@as(usize, 0), countMarker(mark));
}

test "live root: tree, host limits, instance limits, move, freeze, remove" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;

    var t = try cg.setup(a, base, .{ .memory_max = 512 * MiB, .memory_high = 448 * MiB, .cpu = 2.0, .pids_max = 200 });
    defer cleanupTree(&t);
    try std.testing.expect(cg.hostLimitsSettable(t));
    try expectFile(t.base, "memory.max", "536870912");
    try expectFile(t.base, "memory.high", "469762048");
    try expectFile(t.base, "cpu.max", "200000 100000");
    try expectFile(t.base, "pids.max", "200");
    var b: [256]u8 = undefined;
    const sub = try readTrim(t.base.fd, "cgroup.subtree_control", &b);
    inline for (.{ "memory", "cpu", "pids" }) |c| try std.testing.expect(cg.parse.hasWord(sub, c));
    try std.testing.expect(cg.fs.exists(t.runtime.fd, "cgroup.procs"));
    // Ownership marker went on through the base fd.
    var xb: [32]u8 = undefined;
    try std.testing.expectEqualStrings(cg.owner_value, try cg.fs.getXattr(t.base.fd, cg.owner_xattr, &xb));

    // Live host update.
    try cg.setHostLimits(t, .{ .memory_max = 768 * MiB, .cpu = 1.5 });
    try expectFile(t.base, "memory.max", "805306368");
    try expectFile(t.base, "cpu.max", "150000 100000");
    try expectFile(t.base, "pids.max", "max");

    var g = try t.createInstance(a, "live1");
    defer g.close();
    try std.testing.expect(std.mem.endsWith(u8, g.path, "/i-live1"));
    try std.testing.expect(g.owned);
    try cg.setLimits(io, g, .{ .memory_max = 64 * MiB, .memory_high = 48 * MiB, .memory_low = 1 * MiB, .cpu = 0.5, .cpu_weight = 50, .pids_max = 16 });
    try expectFile(g, "memory.max", "67108864");
    try expectFile(g, "memory.high", "50331648");
    try expectFile(g, "memory.low", "1048576");
    try expectFile(g, "cpu.max", "50000 100000");
    try expectFile(g, "cpu.weight", "50");
    try expectFile(g, "pids.max", "16");
    // swap: explicit value works with swap accounting, else is refused loudly.
    if (cg.fs.exists(g.fd, "memory.swap.max")) {
        try cg.applyLimits(g, .{ .memory_max = 64 * MiB, .swap_max = 0 });
        try expectFile(g, "memory.swap.max", "0");
    } else try std.testing.expectError(error.ControllerUnavailable, cg.applyLimits(g, .{ .swap_max = 0 }));
    // Update live, shrinking high below the old value.
    try cg.setLimits(io, g, .{ .memory_max = 32 * MiB, .memory_high = 16 * MiB });
    try expectFile(g, "memory.max", "33554432");
    try expectFile(g, "memory.high", "16777216");
    try expectFile(g, "cpu.weight", "100");

    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "main");
    var h = try Helper.start(io, g, mark, "s 30");
    defer h.stop(io);
    var pb: [8]linux.pid_t = undefined;
    const ps = try cg.procs(g, &pb);
    try std.testing.expectEqual(@as(usize, 1), ps.len);
    try std.testing.expectEqual(h.pid(), ps[0]);
    try std.testing.expect(try cg.isPopulated(g));

    const s = try cg.stats(g);
    try std.testing.expectEqual(@as(u64, 1), s.pids_current);
    try std.testing.expect(s.memory_current < 32 * MiB);
    try std.testing.expect(s.memory_peak != null);
    _ = try cg.readPressure(io, g);
    _ = try cg.readPsi(t.base, .cpu);

    try cg.freeze(g, 2000);
    try expectFile(g, "cgroup.freeze", "1");
    try cg.thaw(g, 2000);

    try t.removeInstance(g, 5000);
    try std.testing.expect(!cg.fs.exists(t.base.fd, "i-live1"));
    const term = try h.wait(io);
    try std.testing.expect(term == .signal);
    // Removing again is a no-op.
    try cg.removeWait(g, 1000);
    try expectNoSurvivor(mark);
    done("tree-host-limits-instance-limits-move-fr");
}

test "live root: pids.max is enforced" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "pids");
    defer g.close();
    try cg.applyLimits(g, .{ .pids_max = 3 });

    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "pids");
    var h = try Helper.start(io, g, mark, "for i in 1 2 3 4 5 6; do (s 5) & done; wait");
    defer h.stop(io);
    cg.fs.sleepMs(500);
    var b: [128]u8 = undefined;
    const ev = try cg.fs.read(g.fd, "pids.events", &b);
    try std.testing.expect((cg.parse.keyed(ev, "max") orelse 0) > 0);
    const s = try cg.stats(g);
    try std.testing.expect(s.pids_current <= 3);
    try cg.removeWait(g, 5000);
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("pids-max-is-enforced");
}

test "live root: PSI trigger fd" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "psi");
    defer g.close();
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
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "psi-hot");
    defer g.close();
    // No swap here, so anon memory over memory.high cannot be reclaimed:
    // the kernel throttles the allocator, which counts as memory stall.
    try cg.applyLimits(g, .{ .memory_high = 4 * MiB });
    const fd = try cg.openPsiTrigger(g, .memory, .some, 20_000, 500_000);
    defer cg.closeTrigger(fd);
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "psihot");
    var h = try Helper.start(io, g, mark, "x=$(head -c 48000000 /dev/zero | tr '\\0' a); s 5");
    defer h.stop(io);
    var fired = false;
    var i: u32 = 0;
    while (i < 30 and !fired) : (i += 1) fired = try cg.waitTrigger(fd, 500);
    try std.testing.expect(fired);
    try cg.removeWait(g, 5000);
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("psi-trigger-fires-under-memory-high-pres");
}

test "live root: a bad field leaves every limit untouched" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "atomic");
    defer g.close();
    try cg.applyLimits(g, .{ .memory_max = 64 * MiB, .memory_high = 48 * MiB, .pids_max = 10 });
    try std.testing.expectError(error.InvalidArgument, cg.applyLimits(g, .{ .memory_max = 32 * MiB, .memory_high = 16 * MiB, .pids_max = 5, .cpu_weight = 0 }));
    // An io.max rule naming no block device is refused before any write.
    var gi = g;
    gi.ctl.io = true;
    try std.testing.expectError(error.InvalidArgument, cg.applyLimits(gi, .{ .memory_max = 32 * MiB, .io_max = &.{.{ .major = 4095, .minor = 1048575, .rbps = 1 }} }));
    try expectFile(g, "memory.max", "67108864");
    try expectFile(g, "memory.high", "50331648");
    try expectFile(g, "pids.max", "10");
    done("a-bad-field-leaves-every-limit-untouched");
}

test "live root: a partial apply reports what was committed" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "partial");
    defer g.close();
    // A child with only the memory controller: cpu.weight is missing, so the
    // kernel refuses the first cpu write after the memory writes went in.
    try cg.fs.write(g.fd, "cgroup.subtree_control", "+memory");
    _ = try cg.fs.mkdirAt(g.fd, "sub");
    var sub = try cg.openGroup(a, mount, try std.fmt.allocPrint(a, "{s}/sub", .{g.path}));
    defer sub.close();
    try std.testing.expect(sub.ctl.memory and !sub.ctl.cpu);
    sub.ctl.cpu = true; // stale view of the controllers
    var rep: cg.ApplyReport = .{};
    try std.testing.expectError(error.ControllerUnavailable, cg.applyLimitsWith(sub, .{ .memory_max = 32 * MiB, .cpu_weight = 50 }, .{}, &rep));
    try std.testing.expectEqualStrings("cpu.weight", rep.failed.?);
    var saw_max = false;
    for (rep.committed()) |f| {
        if (std.mem.eql(u8, f, "memory.max")) saw_max = true;
        try std.testing.expect(std.mem.startsWith(u8, f, "memory."));
    }
    try std.testing.expect(saw_max);
    try expectFile(sub, "memory.max", "33554432");
    done("partial-apply-reports-committed");
}

test "live root: updates to one group are serialised (bounded flock on the group dir)" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "serial");
    defer g.close();
    const dfd = try cg.fs.reopenDir(g.fd);
    defer cg.fs.close(dfd);
    try std.testing.expect(linux.errno(linux.flock(dfd, lock_ex)) == .SUCCESS);
    var locked = true;
    defer if (locked) {
        _ = linux.flock(dfd, lock_un);
    };
    // Bounded: a held lock gives Timeout, not a hang.
    var rep: cg.ApplyReport = .{};
    try std.testing.expectError(error.Timeout, cg.applyLimitsWith(g, .{ .pids_max = 9 }, .{ .lock_timeout_ms = 100 }, &rep));
    try std.testing.expectError(error.Timeout, cg.freeze(g, 100));
    const T = struct {
        fn run(gg: cg.Group, res: *?anyerror) void {
            cg.applyLimits(gg, .{ .pids_max = 7 }) catch |e| {
                res.* = e;
            };
        }
    };
    var res: ?anyerror = null;
    const th = try std.Thread.spawn(.{}, T.run, .{ g, &res });
    var joined = false;
    // Unlock first, then join: on every exit path, so the thread never
    // waits on a lock nobody will release.
    defer if (!joined) {
        if (locked) _ = linux.flock(dfd, lock_un);
        locked = false;
        th.join();
    };
    cg.fs.sleepMs(200);
    // Still blocked behind our lock.
    try expectFile(g, "pids.max", "max");
    _ = linux.flock(dfd, lock_un);
    locked = false;
    th.join();
    joined = true;
    try std.testing.expect(res == null);
    try expectFile(g, "pids.max", "7");
    done("updates-to-one-group-are-serialised-floc");
}

test "live root: soft update defers lowering memory.max" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "soft");
    defer g.close();
    try cg.applyLimits(g, .{ .memory_max = 64 * MiB });
    const r = try cg.applyLimitsSoft(g, .{ .memory_max = 32 * MiB });
    try std.testing.expect(r.memory_max_deferred);
    try expectFile(g, "memory.max", "67108864");
    try expectFile(g, "memory.high", "33554432");
    done("soft-update-defers-lowering-memory-max");
}

test "live root: teardown without cgroup.kill kills a forking group and removes it" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "nokill");
    defer g.close();
    // Nested group with a process that keeps forking.
    _ = try cg.fs.mkdirAt(g.fd, "sub");
    var sub = try cg.openGroup(a, mount, try std.fmt.allocPrint(a, "{s}/sub", .{g.path}));
    defer sub.close();
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "nokill");
    var h = try Helper.start(io, sub, mark, "while :; do (s 30) & sleep 0.01; done");
    defer h.stop(io);
    cg.fs.sleepMs(300);
    try std.testing.expect(countMarker(mark) > 3);
    try cg.removeWaitWith(g, 5000, .{ .use_cgroup_kill = false });
    try std.testing.expect(!cg.fs.exists(t.base.fd, "i-nokill"));
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("teardown-without-cgroup-kill");
}

test "live root: freeze timeout thaws the group and returns Timeout" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "frz");
    defer g.close();
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "frz");
    var h = try Helper.start(io, g, mark, "for i in 1 2 3 4 5 6 7 8; do (s 30) & done; wait");
    defer h.stop(io);
    cg.fs.sleepMs(100);
    // A waiter that always times out makes the timeout path deterministic;
    // the freeze/undo writes still go to the real kernel.
    const W = struct {
        fn never(_: i32, _: u64) cg.Error!void {
            return error.Timeout;
        }
    };
    try std.testing.expectError(error.Timeout, cg.freezeWith(g, 100, W.never));
    try expectFile(g, "cgroup.freeze", "0");
    var b: [256]u8 = undefined;
    try std.testing.expectEqual(@as(?u64, 0), cg.parse.keyed(try cg.fs.read(g.fd, "cgroup.events", &b), "frozen"));
    // The real waiter still freezes and thaws.
    try cg.freeze(g, 2000);
    try cg.thaw(g, 2000);
    try cg.removeWait(g, 5000);
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("freeze-timeout-thaws");
}

/// Starts helpers in `g`, then fails on purpose, as a test body would.
fn startThenFail(io: std.Io, g: cg.Group, mark: []const u8) !void {
    var h = try Helper.start(io, g, mark, "for i in 1 2 3 4; do (s 30) & done; (while :; do :; done) & wait");
    defer h.stop(io);
    var i: u32 = 0;
    while (countMarker(mark) < 6 and i < 200) : (i += 1) cg.fs.sleepMs(10);
    try std.testing.expect(countMarker(mark) >= 6);
    return error.PlannedFailure;
}

test "live root: a test that fails mid-way leaves no helper behind" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "midway");
    defer g.close();
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "midway");
    try std.testing.expectError(error.PlannedFailure, startThenFail(io, g, mark));
    try expectNoSurvivor(mark);
    // And nothing is left in the group either (no removeWait ran).
    var i: u32 = 0;
    while ((try cg.isPopulated(g)) and i < 200) : (i += 1) cg.fs.sleepMs(10);
    try std.testing.expect(!try cg.isPopulated(g));
    done("fails-mid-way-no-survivor");
}

test "live root: setup refuses an existing cgroup it does not own" {
    var base0 = try rootOrSkip();
    base0.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    const foreign = try std.fmt.allocPrint(a, "{s}-foreign", .{testRoot()});
    const parent = std.fs.path.dirname(foreign).?;
    const mfd = if (std.mem.eql(u8, parent, mount)) try cg.openMount(mount) else (try cg.openGroup(a, mount, parent)).fd;
    defer cg.fs.close(mfd);
    const leaf = std.fs.path.basename(foreign);
    // Ours to remove only if this run made it.
    try std.testing.expect(try cg.fs.mkdirAt(mfd, leaf));
    defer {
        var i: u32 = 0;
        while (i < 200) : (i += 1) {
            cg.fs.rmdirAt(mfd, leaf) catch {
                cg.fs.sleepMs(10);
                continue;
            };
            break;
        }
    }
    var fg = try cg.openGroup(a, mount, foreign);
    defer fg.close();
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "foreign");
    var h = try Helper.start(io, fg, mark, "s 30");
    defer h.stop(io);
    var b: [64]u8 = undefined;
    const before = try a.dupe(u8, try readTrim(fg.fd, "memory.max", &b));
    var fb = switch (cg.probe(a, .{ .root_path = foreign, .mode = .root })) {
        .available => |x| x,
        .unavailable => return error.TestUnexpectedResult,
    };
    defer fb.deinit();
    try std.testing.expectError(error.NotOwned, cg.setup(a, fb, .{ .memory_max = 64 * MiB }));
    // Nothing moved, nothing created, no limit written.
    var pb: [8]linux.pid_t = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try cg.procs(fg, &pb)).len);
    try std.testing.expect(!cg.fs.exists(fg.fd, "runtime"));
    try expectFile(fg, "memory.max", before);
    // An opened (not owned) handle can never be removed.
    try std.testing.expectError(error.NotOwned, cg.removeWait(fg, 1000));
    var forged = fg;
    forged.owned = true; // still no held parent/leaf
    try std.testing.expectError(error.NotOwned, cg.removeWait(forged, 1000));
    try std.testing.expectEqual(@as(usize, 1), countMarker(mark));
    h.stop(io);
    try expectNoSurvivor(mark);
    done("setup-refuses-foreign-cgroup");
}

test "live root: re-adopt marked base and instances, refuse unmarked ones, guard base and runtime" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var t2 = try cg.setup(a, base, .{});
    defer t2.deinit();
    try std.testing.expectEqualStrings(t.base.path, t2.base.path);
    try std.testing.expectError(error.NotOwned, cg.removeWait(t.base, 1000));
    try std.testing.expectError(error.NotOwned, cg.removeWait(t.runtime, 1000));
    try std.testing.expect(cg.fs.exists(t.runtime.fd, ""));
    // An unmarked child squatting on an instance name is refused.
    _ = try cg.fs.mkdirAt(t.base.fd, "i-squat");
    try std.testing.expectError(error.NotOwned, t.createInstance(a, "squat"));
    try std.testing.expect(cg.fs.exists(t.base.fd, "i-squat"));
    // A marked one (ours, e.g. after a restart) is adopted.
    var g = try t.createInstance(a, "guard");
    defer g.close();
    var g2 = try t2.createInstance(a, "guard");
    defer g2.close();
    try std.testing.expect(g2.owned);
    // removeInstance only takes groups whose held parent is this base.
    var other = g2;
    other.parent_fd = t.runtime.fd;
    try std.testing.expectError(error.NotOwned, t.removeInstance(other, 1000));
    try t.removeInstance(g, 5000);
    try std.testing.expect(!cg.fs.exists(t.base.fd, "i-guard"));
    done("re-adopt-and-guard");
}

test "live root: bad input is an error, not a panic" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    try std.testing.expectError(error.InvalidId, t.createInstance(a, "../escape"));
    var g = try t.createInstance(a, "bad");
    defer g.close();
    try std.testing.expectError(error.InvalidArgument, cg.applyLimits(g, .{ .cpu_weight = 0 }));
    try std.testing.expectError(error.InvalidArgument, cg.addPid(g, -5));
    try std.testing.expectError(error.NotFound, cg.addPid(g, 0x3fffffff));
    try std.testing.expectError(error.InvalidArgument, cg.openGroup(a, mount, "/sys/fs/cgroup/../etc"));
    done("bad-input-is-an-error-not-a-panic");
}

test "live rootless: delegated cgroup from /proc/self/cgroup" {
    if (std.testing.environ.getPosix("PELICAN_C2_ROOTLESS") == null) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var p = cg.probe(a, .{});
    if (p == .unavailable) {
        std.debug.print("rootless probe: {s}\n", .{p.unavailable});
        return error.TestUnexpectedResult;
    }
    defer p.available.deinit();
    try std.testing.expectEqual(cg.Mode.delegated, p.available.mode);
    // The host budget lives in the base's own memory.max, which systemd
    // keeps for itself under Delegate=yes: asking for it must fail loudly.
    var t = cg.setup(a, p.available, .{ .memory_max = 256 * MiB }) catch |e| switch (e) {
        error.ControllerUnavailable => blk: {
            std.debug.print("rootless host limit refused: ControllerUnavailable\n", .{});
            break :blk try cg.setup(a, p.available, .{});
        },
        else => return e,
    };
    defer t.deinit();
    try std.testing.expectError(error.Unsupported, t.destroy(1000));
    // We moved ourselves into runtime.
    var b: [4096]u8 = undefined;
    const pfd = try cg.fs.openAbsDir("/proc/self");
    defer cg.fs.close(pfd);
    const self = cg.parse.selfCgroupV2(try cg.fs.read(pfd, "cgroup", &b)).?;
    try std.testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, self, "\n"), "/runtime"));

    var g = try t.createInstance(a, "rl1");
    defer g.close();
    // user.* marker, so a restart can re-adopt it; an unmarked squatter not.
    var xb: [32]u8 = undefined;
    try std.testing.expectEqualStrings(cg.owner_value, try cg.fs.getXattr(g.fd, cg.owner_xattr_user, &xb));
    var again = try t.createInstance(a, "rl1");
    again.close();
    _ = try cg.fs.mkdirAt(t.base.fd, "i-squat");
    try std.testing.expectError(error.NotOwned, t.createInstance(a, "squat"));
    try cg.fs.rmdirAt(t.base.fd, "i-squat");

    try cg.setLimits(io, g, .{ .memory_max = 64 * MiB, .pids_max = 8, .cpu = 0.5 });
    try expectFile(g, "memory.max", "67108864");
    try expectFile(g, "pids.max", "8");
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "rootless");
    var h = try Helper.start(io, g, mark, "s 30");
    defer h.stop(io);
    const s = try cg.stats(g);
    try std.testing.expectEqual(@as(u64, 1), s.pids_current);
    try cg.freeze(g, 2000);
    try cg.thaw(g, 2000);
    const fd = try cg.openPsiTrigger(g, .memory, .some, 150_000, 2_000_000);
    cg.closeTrigger(fd);
    try t.removeInstance(g, 5000);
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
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
