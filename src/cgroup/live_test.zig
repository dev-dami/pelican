//! Real-kernel tests. As root they build a tree under
//! $PELICAN_C2_TEST_ROOT (default /sys/fs/cgroup/pelican-test-c2-<pid>)
//! and remove it again. Set PELICAN_C2_ROOTLESS=1 to run the delegated test
//! (inside `systemd-run --user --scope -p Delegate=yes`, see
//! tests/e2e/t_c2_cgroup.sh). Skipped when the host does not allow them.
//!
//! Child-process hygiene: every helper is started through `Helper`, which
//! moves it into its test cgroup BEFORE it can fork (it blocks on a stdin
//! gate until the move is done; EOF or anything but the go word makes it
//! exit without running its payload), runs it in its own process group,
//! and puts a per-test, per-run marker in every helper's argv. Loops in
//! helper scripts are bounded by `alive` (hard lifetime). `Helper.stop`
//! (always run via defer) writes cgroup.kill on the group, SIGKILLs the
//! process group and reaps the child. Nothing is ever moved into the
//! caller's cgroup.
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

/// "pelican-c2-<tag>-<run>": unique per test and per run. <run> is
/// $PELICAN_C2_RUN_ID (the e2e scopes its survivor scan to it), else the pid.
fn marker(buf: []u8, comptime tag: []const u8) []const u8 {
    if (std.testing.environ.getPosix("PELICAN_C2_RUN_ID")) |r|
        return std.fmt.bufPrint(buf, "pelican-c2-" ++ tag ++ "-{s}", .{r}) catch unreachable;
    return std.fmt.bufPrint(buf, "pelican-c2-" ++ tag ++ "-{d}", .{linux.getpid()}) catch unreachable;
}

/// Seconds any helper (loops and sleeps alike) may run, whatever the test
/// does.
const helper_lifetime_s = 60;
/// Seconds a helper waits for its gate word before giving up.
const helper_gate_s = 10;
const gate_word = "go";

/// The helper script: wait up to `gate_s` seconds for the gate word on
/// stdin (timeout, EOF or anything else exits 1 before the payload runs),
/// then run `body`. `s N` sleeps N seconds, capped at what is left of
/// `lifetime_s`, as a process whose argv[0] is the marker ($0); `alive` is
/// true for the first `lifetime_s` seconds of the helper, to bound loops.
fn gateScript(buf: []u8, gate_s: u32, lifetime_s: u32, body: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "IFS= read -r -t {d} g || exit 1; [ \"$g\" = " ++ gate_word ++
        " ] || exit 1; alive() {{ [ $SECONDS -lt {d} ]; }}; s() {{ r=$(({d} - SECONDS)); [ $r -gt 0 ] || exit 0; n=$1; [ \"$n\" -gt $r ] && n=$r; exec -a \"$0\" sleep \"$n\"; }}; {s}", .{ gate_s, lifetime_s, lifetime_s, body });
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
        const full = try gateScript(&sb, helper_gate_s, helper_lifetime_s, script);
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
        try in.writeStreamingAll(io, gate_word ++ "\n");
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
/// to be reaped by init). A process inside execve can briefly show an empty
/// cmdline, so 0 must hold on several reads in a row.
fn expectNoSurvivor(mark: []const u8) !void {
    var i: u32 = 0;
    var zeros: u32 = 0;
    while (zeros < 3 and i < 400) : (i += 1) {
        if (countMarker(mark) == 0) zeros += 1 else zeros = 0;
        cg.fs.sleepMs(10);
    }
    try std.testing.expect(zeros >= 3);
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
    var h = try Helper.start(io, sub, mark, "while alive; do (s 30) & sleep 0.01; done");
    defer h.stop(io);
    cg.fs.sleepMs(300);
    try std.testing.expect(countMarker(mark) > 3);
    try cg.removeWaitWith(g, 5000, .{ .use_cgroup_kill = false });
    try std.testing.expect(!cg.fs.exists(t.base.fd, "i-nokill"));
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("teardown-without-cgroup-kill");
}

test "live root: jf2-root2 exec group: cgroup.kill takes a setsid child, the instance's own process lives, empty groups are swept" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "exg");
    defer g.close();
    // The instance's main program, in the instance group itself.
    var mb0: [64]u8 = undefined;
    const main_mark = marker(&mb0, "exgmain");
    // `s` ends in `exec`, which replaces the shell it runs in: a bare
    // `while alive; do s 1; done` was one 1 s sleep, so under load the main
    // program and the exec helper were already gone when the test looked
    // (the "flake"). `(s 1)` runs it in a subshell: the loop lives until killed.
    var main = try Helper.start(io, g, main_mark, "while alive; do (s 1); done");
    defer main.stop(io);
    var seq: u64 = 7;
    const efd = try cg.createExecGroup(g, &seq);
    defer cg.fs.close(efd);
    try std.testing.expectEqual(@as(u64, 8), seq);
    try std.testing.expect(cg.fs.exists(g.fd, "x-7"));
    var eg = try cg.openGroup(a, mount, try std.fmt.allocPrint(a, "{s}/x-7", .{g.path}));
    defer eg.close();
    // An exec whose child leaves the session (setsid) and keeps writing.
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "exgsetsid");
    var h = try Helper.start(io, eg, mark, "setsid bash -c 'while :; do echo x; sleep 0.05; done' \"$0\" >/dev/null & while alive; do (s 1); done");
    defer h.stop(io);
    var tries: u32 = 0;
    while (countMarker(mark) < 2 and tries < 200) : (tries += 1) cg.fs.sleepMs(10);
    try std.testing.expect(countMarker(mark) >= 2);
    try cg.killGroupFd(efd);
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    // The instance's own program is untouched.
    try std.testing.expect(countMarker(main_mark) >= 1);
    // The next exec group sweeps the now-empty x-7 away.
    tries = 0;
    while ((cg.isPopulated(eg) catch true) and tries < 200) : (tries += 1) cg.fs.sleepMs(10);
    const efd2 = try cg.createExecGroup(g, &seq);
    defer cg.fs.close(efd2);
    try std.testing.expect(!cg.fs.exists(g.fd, "x-7"));
    try std.testing.expect(cg.fs.exists(g.fd, "x-8"));
    var pb: [16]linux.pid_t = undefined;
    try std.testing.expect((try cg.procsTree(g, &pb)).len >= 1);
    done("exec-group-setsid");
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
    var h = try Helper.start(io, g, mark, "for i in 1 2 3 4; do (s 30) & done; (while alive; do :; done) & wait");
    defer h.stop(io);
    var i: u32 = 0;
    while (countMarker(mark) < 6 and i < 1000) : (i += 1) cg.fs.sleepMs(10);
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
    // Still alive in its own group (judged by cgroup membership: a marker
    // count can read 0 while the helper is inside execve).
    const left = try cg.procs(fg, &pb);
    try std.testing.expectEqual(@as(usize, 1), left.len);
    try std.testing.expectEqual(h.pid(), left[0]);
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
    var t1 = try cg.setup(a, base, .{});
    // One writer: a second live tree on the same base is refused.
    try std.testing.expectError(error.Busy, cg.setup(a, base, .{}));
    var g1 = try t1.createInstance(a, "guard");
    g1.close();
    // A restart: the first tree goes away (no cleanup), a second adopts.
    t1.deinit();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    try std.testing.expectError(error.NotOwned, cg.removeWait(t.base, 1000));
    try std.testing.expectError(error.NotOwned, cg.removeWait(t.runtime, 1000));
    try std.testing.expect(cg.fs.exists(t.runtime.fd, ""));
    // An unmarked child squatting on an instance name is refused.
    _ = try cg.fs.mkdirAt(t.base.fd, "i-squat");
    try std.testing.expectError(error.NotOwned, t.createInstance(a, "squat"));
    try std.testing.expect(cg.fs.exists(t.base.fd, "i-squat"));
    // A recorded one (ours, from before the restart) is adopted.
    var g = try t.createInstance(a, "guard");
    defer g.close();
    try std.testing.expect(g.owned);
    // removeInstance only takes groups whose held parent is this base.
    var other = g;
    other.parent_fd = t.runtime.fd;
    try std.testing.expectError(error.NotOwned, t.removeInstance(other, 1000));
    try t.removeInstance(g, 5000);
    try std.testing.expect(!cg.fs.exists(t.base.fd, "i-guard"));
    // Its record went with it.
    var xb: [32]u8 = undefined;
    try std.testing.expectError(error.Unsupported, cg.fs.getXattr(t.base.fd, cg.record_prefix_root ++ "guard", &xb));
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

fn flagExists(p: [:0]const u8) bool {
    return linux.errno(linux.faccessat(linux.AT.FDCWD, p, linux.F_OK, 0)) == .SUCCESS;
}

/// Spawn the gate script in its own process group (no cgroup needed).
fn spawnGated(io: std.Io, full: []const u8, mark: []const u8) !std.process.Child {
    return std.process.spawn(io, .{
        .argv = &.{ "bash", "-c", full, mark },
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
        .pgid = 0,
    });
}

fn killGroupOf(io: std.Io, child: *std.process.Child) void {
    if (child.id) |p| {
        _ = linux.kill(-p, .KILL);
        child.kill(io);
    }
}

test "helper gate: EOF or a wrong word never runs the payload" {
    const io = std.testing.io;
    var fb: [96]u8 = undefined;
    const flag = std.fmt.bufPrintZ(&fb, "/tmp/pelican-c2-gate-{d}", .{linux.getpid()}) catch unreachable;
    defer _ = linux.unlink(flag);
    var bb: [160]u8 = undefined;
    const body = try std.fmt.bufPrint(&bb, "touch {s}", .{flag});
    var sb: [1024]u8 = undefined;
    const full = try gateScript(&sb, 5, 5, body);
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "gate");
    for ([_][]const u8{ "", "nope\n", gate_word ++ "\n" }) |input| {
        var child = try spawnGated(io, full, mark);
        defer killGroupOf(io, &child);
        var in = child.stdin.?;
        child.stdin = null;
        if (input.len > 0) try in.writeStreamingAll(io, input);
        in.close(io);
        const term = try child.wait(io);
        child.id = null;
        const ran = input.len > 0 and std.mem.eql(u8, input, gate_word ++ "\n");
        try std.testing.expect(term == .exited);
        try std.testing.expectEqual(@as(u8, if (ran) 0 else 1), term.exited);
        try std.testing.expectEqual(ran, flagExists(flag));
    }
}

test "helper gate: loops stop at the hard lifetime" {
    const io = std.testing.io;
    var sb: [1024]u8 = undefined;
    const full = try gateScript(&sb, 5, 1, "while alive; do :; done");
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "life");
    var child = try spawnGated(io, full, mark);
    defer killGroupOf(io, &child);
    var in = child.stdin.?;
    child.stdin = null;
    try in.writeStreamingAll(io, gate_word ++ "\n");
    in.close(io);
    const pid = child.id.?;
    const start = cg.fs.nowMs();
    var status: u32 = 0;
    while (true) {
        const r = linux.wait4(pid, &status, linux.W.NOHANG, null);
        if (linux.errno(r) == .SUCCESS and r == @as(usize, @intCast(pid))) break;
        // SECONDS counts whole seconds, so the loop may run up to ~2s.
        if (cg.fs.nowMs() - start > 6000) return error.TestUnexpectedResult; // defer kills it
        cg.fs.sleepMs(20);
    }
    child.id = null;
    try std.testing.expect(linux.W.IFEXITED(status));
    try expectNoSurvivor(mark);
}

/// Wait (bounded) for `child` to exit on its own; true if it did within
/// `max_ms`. The caller's defer kills it otherwise.
fn exitsWithin(child: *std.process.Child, max_ms: u64) bool {
    const pid = child.id.?;
    const start = cg.fs.nowMs();
    var status: u32 = 0;
    while (cg.fs.nowMs() - start <= max_ms) {
        const r = linux.wait4(pid, &status, linux.W.NOHANG, null);
        if (linux.errno(r) == .SUCCESS and r == @as(usize, @intCast(pid))) {
            child.id = null;
            return true;
        }
        cg.fs.sleepMs(20);
    }
    return false;
}

test "helper gate: a gate that never gets its word exits at its deadline" {
    const io = std.testing.io;
    var sb: [1024]u8 = undefined;
    const full = try gateScript(&sb, 1, 5, "s 30");
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "gatedl");
    var child = try spawnGated(io, full, mark);
    defer killGroupOf(io, &child);
    // stdin stays open and silent: no EOF ever comes.
    defer if (child.stdin) |*in| in.close(io);
    try std.testing.expect(exitsWithin(&child, 4000));
    try expectNoSurvivor(mark);
}

test "helper gate: a sleep never outlives the hard lifetime" {
    const io = std.testing.io;
    var sb: [1024]u8 = undefined;
    // A 30s sleep started right at the end of a 2s lifetime.
    const full = try gateScript(&sb, 5, 2, "while alive; do :; done; s 30");
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "sleepcap");
    var child = try spawnGated(io, full, mark);
    defer killGroupOf(io, &child);
    var in = child.stdin.?;
    child.stdin = null;
    try in.writeStreamingAll(io, gate_word ++ "\n");
    in.close(io);
    try std.testing.expect(exitsWithin(&child, 6000));
    try expectNoSurvivor(mark);
}

test "live root: kill fallback runs only after a confirmed freeze" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "unconf");
    defer g.close();
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "unconf");
    var h = try Helper.start(io, g, mark, "for i in 1 2 3; do (s 30) & done; wait");
    defer h.stop(io);
    var pb: [16]linux.pid_t = undefined;
    var i: u32 = 0;
    while ((try cg.procs(g, &pb)).len < 4 and i < 300) : (i += 1) cg.fs.sleepMs(10);
    try std.testing.expectEqual(@as(usize, 4), (try cg.procs(g, &pb)).len);
    // The freeze is never confirmed: no pid may be signalled, and the
    // freeze is undone.
    const W = struct {
        fn never(_: i32, _: u64) cg.Error!void {
            return error.Timeout;
        }
    };
    try std.testing.expectError(error.Timeout, cg.removeWaitWith(g, 200, .{ .use_cgroup_kill = false, .wait_frozen = W.never }));
    try std.testing.expect(cg.fs.exists(t.base.fd, "i-unconf"));
    try expectFile(g, "cgroup.freeze", "0");
    cg.fs.sleepMs(50);
    try std.testing.expectEqual(@as(usize, 4), (try cg.procs(g, &pb)).len);
    // With a confirmed freeze the fallback kills and removes.
    try cg.removeWaitWith(g, 5000, .{ .use_cgroup_kill = false });
    try std.testing.expect(!cg.fs.exists(t.base.fd, "i-unconf"));
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("kill-fallback-needs-confirmed-freeze");
}

test "live root: setup failure closes each fd exactly once" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const fds0 = cg.fs.countOpenFds();
    const bad0 = cg.fs.bad_closes.load(.monotonic);
    // cpu.weight 0 passes the controller check and fails in setHostLimits,
    // after every fd of the tree is open.
    try std.testing.expectError(error.InvalidArgument, cg.setup(a, base, .{ .cpu_weight = 0 }));
    try std.testing.expectEqual(fds0, cg.fs.countOpenFds());
    try std.testing.expectEqual(bad0, cg.fs.bad_closes.load(.monotonic));
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    done("setup-failure-closes-fds-once");
}

test "live root: freeze refuses the caller's own subtree and writes nothing" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var t = try cg.setup(a, base, .{});
    defer cleanupTree(&t);
    var g = try t.createInstance(a, "selffrz");
    defer g.close();
    const W = struct {
        fn never(_: i32, _: u64) cg.Error!void {
            return error.Timeout;
        }
    };
    const io = std.testing.io;
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "selffrz");
    var h = try Helper.start(io, g, mark, "s 30");
    defer h.stop(io);
    // Judged as if the helper inside `g` were the caller: by identity.
    const who: cg.PidRef = .{ .pid = h.pid() };
    try std.testing.expectError(error.Busy, cg.freezeAs(g, 100, W.never, who));
    try std.testing.expectError(error.Busy, cg.freezeAs(t.base, 100, W.never, who));
    // A handle whose path string lies is still judged by its fd.
    var lying = g;
    lying.path = t.runtime.path;
    try std.testing.expectError(error.Busy, cg.freezeAs(lying, 100, W.never, who));
    try expectFile(g, "cgroup.freeze", "0");
    try expectFile(t.base, "cgroup.freeze", "0");
    // runtime does not hold the helper: not refused (and it thaws again).
    cg.freezeAs(t.runtime, 2000, W.never, who) catch |e| switch (e) {
        error.Timeout => {}, // our injected wait; the freeze was undone
        else => return e,
    };
    try expectFile(t.runtime, "cgroup.freeze", "0");
    h.stop(io);
    try expectNoSurvivor(mark);
    done("freeze-refuses-own-subtree");
}

/// Kill everything in `parent_fd`/`leaf` and remove it depth-first (test
/// cleanup of groups this test created).
fn killAndRemove(parent_fd: i32, leaf: []const u8) void {
    const fd = cg.fs.openDir(parent_fd, leaf) catch return;
    cg.fs.write(fd, "cgroup.kill", "1") catch {};
    const C = struct {
        fn each(dfd: i32, child: []const u8) cg.fs.Error!void {
            killAndRemove(dfd, child);
        }
    };
    cg.fs.eachSubdir(fd, fd, C.each) catch {};
    cg.fs.close(fd);
    var i: u32 = 0;
    while (i < 200) : (i += 1) {
        cg.fs.rmdirAt(parent_fd, leaf) catch |e| switch (e) {
            error.NotFound => return,
            else => {
                cg.fs.sleepMs(10);
                continue;
            },
        };
        return;
    }
}

test "live root: rootless layout: exclusive management subtree, a marker alone never adopts" {
    var base0 = try rootOrSkip();
    base0.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    // A stand-in for the delegated cgroup, made by this run.
    const deleg = try std.fmt.allocPrint(a, "{s}-deleg", .{testRoot()});
    const parent = std.fs.path.dirname(deleg).?;
    const pfd = if (std.mem.eql(u8, parent, mount)) try cg.openMount(mount) else (try cg.openGroup(a, mount, parent)).fd;
    defer cg.fs.close(pfd);
    const leaf = std.fs.path.basename(deleg);
    try std.testing.expect(try cg.fs.mkdirAt(pfd, leaf));
    defer killAndRemove(pfd, leaf);
    var dg = try cg.openGroup(a, mount, deleg);
    defer dg.close();

    var b: cg.Base = .{ .path = deleg, .mode = .delegated, .mount = mount, .dir_fd = try cg.fs.dup(dg.fd) };
    defer b.deinit();
    var t = try cg.setup(a, b, .{ .memory_max = 256 * MiB });
    defer t.deinit();
    try std.testing.expect(std.mem.endsWith(u8, t.base.path, "-deleg/" ++ cg.managed_child));
    try std.testing.expect(std.mem.endsWith(u8, t.runtime.path, "-deleg/" ++ cg.managed_child ++ "/runtime"));
    // The host budget is enforceable on the management subtree.
    try expectFile(t.base, "memory.max", "268435456");

    // A sibling forged by anyone who can write the delegated cgroup, with
    // the user.* (and even the trusted.*) marker, is never adopted.
    _ = try cg.fs.mkdirAt(t.base.fd, "i-forged");
    const ff = try cg.fs.openDir(t.base.fd, "i-forged");
    try cg.fs.setXattrCreate(ff, cg.owner_xattr_user, cg.owner_value);
    try cg.fs.setXattrCreate(ff, cg.owner_xattr, cg.owner_value);
    cg.fs.close(ff);
    try std.testing.expectError(error.NotOwned, t.createInstance(a, "forged"));
    try cg.fs.rmdirAt(t.base.fd, "i-forged");

    // What this tree created, it may adopt again.
    var g = try t.createInstance(a, "mine");
    defer g.close();
    var g2 = try t.createInstance(a, "mine");
    g2.close();

    var mb: [64]u8 = undefined;
    const mark = marker(&mb, "deleg");
    var h = try Helper.start(io, g, mark, "s 30");
    defer h.stop(io);
    // Peer check helper: inside the tree, not in runtime; we are outside.
    try std.testing.expect(try cg.pidInSubtree(.{ .pid = h.pid() }, t.base));
    try std.testing.expect(try cg.pidInSubtree(.{ .pid = h.pid() }, g));
    try std.testing.expect(!try cg.pidInSubtree(.{ .pid = h.pid() }, t.runtime));
    try std.testing.expect(!try cg.pidInSubtree(.{ .pid = linux.getpid() }, t.base));

    // A second live tree (a second daemon) is refused: one writer.
    var b2: cg.Base = .{ .path = deleg, .mode = .delegated, .mount = mount, .dir_fd = try cg.fs.dup(dg.fd) };
    defer b2.deinit();
    try std.testing.expectError(error.Busy, cg.setup(a, b2, .{}));
    try std.testing.expect(cg.fs.exists(t.base.fd, "i-mine"));
    var pb: [8]linux.pid_t = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try cg.procs(g, &pb)).len);
    try t.removeInstance(g, 5000);
    _ = try h.wait(io);
    try expectNoSurvivor(mark);
    done("rootless-layout-exclusive-subtree");
}

/// A crash and restart on base `b`: the first tree dies holding a kept and
/// a doomed instance (both running) plus an unrecorded squatter and a stale
/// record; the restarted tree must re-adopt exactly the kept one, kill the
/// doomed one, leave the squatter alone and drop the stale record.
fn crashRecovery(a: std.mem.Allocator, b: cg.Base, comptime mtag: []const u8) !void {
    const io = std.testing.io;
    var t1 = try cg.setup(a, b, .{});
    var t1_live = true;
    defer if (t1_live) t1.deinit();
    var keep = try t1.createInstance(a, "keep");
    defer keep.close();
    var doomed = try t1.createInstance(a, "doomed");
    defer doomed.close();
    var mb: [64]u8 = undefined;
    const mark = marker(&mb, mtag);
    var hk = try Helper.start(io, keep, mark, "s 30");
    defer hk.stop(io);
    var hd = try Helper.start(io, doomed, mark, "s 30");
    defer hd.stop(io);
    // Unrecorded squatter carrying both markers; a record for a group that
    // no longer exists.
    _ = try cg.fs.mkdirAt(t1.base.fd, "i-squat");
    defer cg.fs.rmdirAt(t1.base.fd, "i-squat") catch {};
    {
        const sq = try cg.fs.openDir(t1.base.fd, "i-squat");
        defer cg.fs.close(sq);
        cg.fs.setXattrCreate(sq, cg.owner_xattr_user, cg.owner_value) catch {};
        if (b.mode == .delegated) cg.fs.setXattrCreate(sq, cg.owner_xattr, cg.owner_value) catch {};
    }
    var nb: [3][64]u8 = undefined;
    const pfx = if (b.mode == .root) cg.record_prefix_root else cg.record_prefix_user;
    const ghost = try std.fmt.bufPrintZ(&nb[0], "{s}ghost", .{pfx});
    const keep_rec = try std.fmt.bufPrintZ(&nb[1], "{s}keep", .{pfx});
    try cg.fs.setXattr(t1.base.fd, ghost, "1");
    const base_id = try cg.fs.ident(t1.base.fd, "");

    // Crash: the tree's fds go away, its processes keep running.
    t1.deinit();
    t1_live = false;
    var t2 = try cg.setup(a, b, .{});
    defer t2.deinit();
    // Same base, not replaced.
    try std.testing.expect(cg.fs.sameIdent(base_id, try cg.fs.ident(t2.base.fd, "")));
    // A leftover that still runs is not handed out by createInstance.
    try std.testing.expectError(error.Busy, t2.createInstance(a, "doomed"));
    try std.testing.expectError(error.NotOwned, t2.createInstance(a, "squat"));

    const rec = try t2.adoptOrKill(a, &.{"keep"}, 5000);
    defer for (rec.adopted) |*g| g.close();
    try std.testing.expectEqual(@as(usize, 1), rec.adopted.len);
    try std.testing.expectEqualStrings("i-keep", rec.adopted[0].leaf);
    try std.testing.expectEqual(@as(usize, 1), rec.killed.len);
    try std.testing.expectEqualStrings("i-doomed", rec.killed[0]);
    try std.testing.expectEqual(@as(usize, 0), rec.failed.len);
    try std.testing.expectEqual(@as(usize, 1), rec.foreign.len);
    try std.testing.expectEqualStrings("i-squat", rec.foreign[0]);
    try std.testing.expectEqual(@as(u32, 1), rec.stale_records);
    // The doomed helper died with its group; the kept one still runs.
    _ = try hd.wait(io);
    try std.testing.expect(!cg.fs.exists(t2.base.fd, "i-doomed"));
    var pb: [8]linux.pid_t = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try cg.procs(rec.adopted[0], &pb)).len);
    try std.testing.expectEqual(hk.pid(), pb[0]);
    try std.testing.expect(cg.fs.exists(t2.base.fd, "i-squat"));
    // The adopted handle is fully ours: removable, record dropped.
    try t2.removeInstance(rec.adopted[0], 5000);
    _ = try hk.wait(io);
    var xb: [32]u8 = undefined;
    try std.testing.expectError(error.Unsupported, cg.fs.getXattr(t2.base.fd, keep_rec, &xb));
    try std.testing.expectError(error.Unsupported, cg.fs.getXattr(t2.base.fd, ghost, &xb));
    try expectNoSurvivor(mark);
}

test "live root: crash recovery (root mode): adoptOrKill re-adopts or kills recorded groups only" {
    var base = try rootOrSkip();
    defer base.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try crashRecovery(a, base, "crashroot");
    var t = try cg.setup(a, base, .{});
    cleanupTree(&t);
    done("crash-recovery-root");
}

test "live root: crash recovery (rootless layout): a populated management subtree is recovered" {
    var base0 = try rootOrSkip();
    base0.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const deleg = try std.fmt.allocPrint(a, "{s}-deleg2", .{testRoot()});
    const parent = std.fs.path.dirname(deleg).?;
    var pg: ?cg.Group = null;
    defer if (pg) |*x| x.close();
    const pfd = if (std.mem.eql(u8, parent, mount)) try cg.openMount(mount) else blk: {
        pg = try cg.openGroup(a, mount, parent);
        break :blk try cg.fs.dup(pg.?.fd);
    };
    defer cg.fs.close(pfd);
    const leaf = std.fs.path.basename(deleg);
    try std.testing.expect(try cg.fs.mkdirAt(pfd, leaf));
    defer killAndRemove(pfd, leaf);
    var dg = try cg.openGroup(a, mount, deleg);
    defer dg.close();
    var b: cg.Base = .{ .path = deleg, .mode = .delegated, .mount = mount, .dir_fd = try cg.fs.dup(dg.fd) };
    defer b.deinit();
    try crashRecovery(a, b, "crashdeleg");
    done("crash-recovery-rootless-layout");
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
    // The host budget lives in the management subtree's memory.max, which
    // we own once the delegated cgroup enables memory for its children.
    var t = try cg.setup(a, p.available, .{ .memory_max = 256 * MiB });
    defer t.deinit();
    try expectFile(t.base, "memory.max", "268435456");
    try std.testing.expect(std.mem.endsWith(u8, t.base.path, "/" ++ cg.managed_child));
    try std.testing.expectError(error.Unsupported, t.destroy(1000));
    // We moved ourselves into <delegated>/pelican/runtime.
    var b: [4096]u8 = undefined;
    const pfd = try cg.fs.openAbsDir("/proc/self");
    defer cg.fs.close(pfd);
    const self = cg.parse.selfCgroupV2(try cg.fs.read(pfd, "cgroup", &b)).?;
    try std.testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, self, "\n"), "/" ++ cg.managed_child ++ "/runtime"));
    try std.testing.expect(try cg.pidInSubtree(.{ .pid = linux.getpid() }, t.runtime));

    var g = try t.createInstance(a, "rl1");
    defer g.close();
    // user.* marker is informational; this tree may adopt what it made.
    var xb: [32]u8 = undefined;
    try std.testing.expectEqualStrings(cg.owner_value, try cg.fs.getXattr(g.fd, cg.owner_xattr_user, &xb));
    var again = try t.createInstance(a, "rl1");
    again.close();
    // A squatter forged with our user.* marker is refused.
    _ = try cg.fs.mkdirAt(t.base.fd, "i-squat");
    const sq = try cg.fs.openDir(t.base.fd, "i-squat");
    cg.fs.setXattrCreate(sq, cg.owner_xattr_user, cg.owner_value) catch {};
    cg.fs.close(sq);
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
    // A second daemon is refused while this tree lives.
    try std.testing.expectError(error.Busy, cg.setup(a, p.available, .{}));
    // Crash and restart with the instance still running: setup succeeds
    // on the populated management subtree, and adoptOrKill kills exactly
    // the recorded instance.
    t.deinit();
    var t2 = try cg.setup(a, p.available, .{});
    defer t2.deinit();
    try std.testing.expectError(error.Busy, t2.createInstance(a, "rl1"));
    const rec = try t2.adoptOrKill(a, &.{}, 5000);
    try std.testing.expectEqual(@as(usize, 1), rec.killed.len);
    try std.testing.expectEqualStrings("i-rl1", rec.killed[0]);
    try std.testing.expectEqual(@as(usize, 0), rec.adopted.len);
    _ = try h.wait(io);
    try std.testing.expect(!cg.fs.exists(t2.base.fd, "i-rl1"));
    try expectNoSurvivor(mark);
    std.debug.print("rootless ok: base={s} host_limits_settable={} recovered={d}\n", .{ t2.base.path, cg.hostLimitsSettable(t2), rec.killed.len });
}

test "live rootless: no delegation reports unavailable" {
    if (std.testing.environ.getPosix("PELICAN_C2_EXPECT_UNAVAILABLE") == null) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const p = cg.probe(arena_state.allocator(), .{});
    try std.testing.expect(p == .unavailable);
    std.debug.print("unavailable: {s}\n", .{p.unavailable});
}

test "f-reload live root: applyHostLive never writes a parent it does not own; names the field; refuses a pids cap below usage" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    if (std.testing.environ.getPosix("PELICAN_C2_ROOTLESS") != null) return error.SkipZigTest;
    if (std.testing.environ.getPosix("PELICAN_C2_EXPECT_UNAVAILABLE") != null) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // outer (enables nothing) / mid (offers nothing, enables nothing) / base.
    var ob: [128]u8 = undefined;
    const outer_leaf = try std.fmt.bufPrint(&ob, "pelican-test-f-reload-u{d}", .{linux.getpid()});
    const mfd = try cg.openMount(mount);
    defer cg.fs.close(mfd);
    if (!(cg.fs.mkdirAt(mfd, outer_leaf) catch return error.SkipZigTest)) return error.SkipZigTest;
    defer cg.fs.rmdirAt(mfd, outer_leaf) catch {};
    const ofd = try cg.fs.openDir(mfd, outer_leaf);
    defer cg.fs.close(ofd);
    _ = try cg.fs.mkdirAt(ofd, "mid");
    defer cg.fs.rmdirAt(ofd, "mid") catch {};
    const midfd = try cg.fs.openDir(ofd, "mid");
    defer cg.fs.close(midfd);
    const base_path = try std.fmt.allocPrint(a, mount ++ "/{s}/mid/base", .{outer_leaf});
    var b = switch (cg.probe(a, .{ .root_path = base_path, .mode = .root })) {
        .available => |x| x,
        .unavailable => return error.SkipZigTest,
    };
    var t = try cg.setup(a, b, .{});
    b.deinit();
    defer cleanupTree(&t);
    try std.testing.expect(!cg.fs.exists(t.base.fd, "cpu.max"));
    // "max" everywhere with the controllers off: nothing to do.
    try std.testing.expectEqual(@as(usize, 0), (try cg.applyHostLive(a, t, .{})).len);
    const want: cg.HostLive = .{ .cpu = 1.5, .pids_max = 321 };
    const m1 = try cg.applyHostLive(a, t, want);
    var saw = [2]bool{ false, false };
    for (m1) |m| {
        if (std.mem.eql(u8, m.key, "host.cpu")) saw[0] = std.mem.indexOf(u8, m.reason, "cpu controller not enabled on") != null and std.mem.indexOf(u8, m.reason, "enable it yourself") != null;
        if (std.mem.eql(u8, m.key, "host.pids_max")) saw[1] = std.mem.indexOf(u8, m.reason, "Pelican does not own") != null;
    }
    try std.testing.expect(saw[0] and saw[1]);
    // The parent was not touched.
    try expectFile(.{ .path = "", .fd = midfd }, "cgroup.subtree_control", "");
    // The operator enables them above; now the writes go through.
    try cg.fs.write(ofd, "cgroup.subtree_control", "+cpu +pids");
    try cg.fs.write(midfd, "cgroup.subtree_control", "+cpu +pids");
    const m2 = try cg.applyHostLive(a, t, want);
    for (m2) |m| if (!std.mem.eql(u8, m.key, "host.swap")) {
        std.debug.print("unexpected miss {s}: {s}\n", .{ m.key, m.reason });
        return error.TestUnexpectedResult;
    };
    try expectFile(t.base, "cpu.max", "150000 100000");
    try expectFile(t.base, "pids.max", "321");
    // A cap below current tasks + headroom is refused and not written.
    const m3 = try cg.applyHostLive(a, t, .{ .cpu = 1.5, .pids_max = 10 });
    try std.testing.expect(m3.len >= 1 and std.mem.indexOf(u8, m3[0].reason, "refused:") != null);
    try expectFile(t.base, "pids.max", "321");
    _ = try cg.applyHostLive(a, t, .{});
    try expectFile(t.base, "cpu.max", "max 100000");
    try expectFile(t.base, "pids.max", "max");
    // Instances: pids is offered to base now, so it can be enabled there.
    try std.testing.expect((try cg.enableForInstances(a, t, "pids")) == null);
    try std.testing.expect(cg.fs.exists(t.runtime.fd, "pids.max"));
}
