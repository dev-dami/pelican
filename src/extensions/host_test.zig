//! Host tests against real processes: fake extensions written in POSIX sh
//! into /tmp/pelican-c9-*. As root they also run dropped to uid 65534.
const std = @import("std");
const linux = std.os.linux;
const Host = @import("host.zig").Host;
const extconfig = @import("extconfig.zig");
const proc = @import("proc.zig");

const fake_ext =
    \\#!/bin/sh
    \\# Fake portable extension for host tests. $OUT is a writable dir.
    \\echo start >> "$OUT/starts"
    \\IFS= read -r hello
    \\case "$hello" in *'"type":"hello"'*) ;; *) exit 9 ;; esac
    \\echo "$MODE" | grep -q badver && { echo '{"pelican":2,"type":"hello","name":"fake"}'; sleep 5; exit 0; }
    \\echo "$MODE" | grep -q silent && { sleep 30; exit 0; }
    \\echo 'not json, ignored'
    \\em='["fake.*"]'; echo "$MODE" | grep -q emitres && em='["*"]'
    \\hk='["on_spawn","on_destroy"]'; echo "$MODE" | grep -q nospawnhook && hk='["on_destroy"]'
    \\printf '{"pelican":1,"type":"hello","name":"fake","version":"1.2.3","subscribe":["t.*"],"hooks":%s,"commands":["ping"],"emits":%s}\n' "$hk" "$em"
    \\echo "fake stderr line" >&2
    \\if echo "$MODE" | grep -q escape; then
    \\  setsid sleep 3171 </dev/null >/dev/null 2>&1 &
    \\  echo $! > "$OUT/escaped"
    \\fi
    \\if echo "$MODE" | grep -q spam; then
    \\  ( while :; do echo "spam spam spam spam spam spam spam spam spam spam spam spam spam spam"; done ) >&2 &
    \\fi
    \\if echo "$MODE" | grep -q big && [ ! -e "$OUT/big-done" ]; then
    \\  : > "$OUT/big-done"
    \\  p='{"pelican":1,"type":"emit","topic":"fake.big","payload":"'
    \\  printf '%s' "$p"; head -c $((1048576 - 1 - ${#p})) /dev/zero | tr '\0' a; printf '"}\n'
    \\fi
    \\while IFS= read -r line; do
    \\  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    \\  case "$line" in
    \\    *'"topic":"t.crash"'*) exit 3 ;;
    \\    *'"type":"event"'*)
    \\      printf '%s\n' "$line" >> "$OUT/events"
    \\      echo '{"pelican":1,"type":"emit","topic":"fake.seen","payload":{"n":1}}'
    \\      echo '{"pelican":1,"type":"emit","topic":"other.nope"}'
    \\      echo '{"pelican":1,"type":"emit","topic":"pelican.boom"}'
    \\      echo '{"pelican":1,"type":"emit","topic":"x.failed"}' ;;
    \\    *'"type":"hook"'*'hang-me'*) sleep 30 ;;
    \\    *'"type":"hook"'*'deny-me'*) printf '{"pelican":1,"type":"hook_result","id":%s,"allow":false,"reason":"fake says no"}\n' "$id" ;;
    \\    *'"type":"hook"'*)
    \\      if echo "$MODE" | grep -q noallow; then printf '{"pelican":1,"type":"hook_result","id":%s}\n' "$id"
    \\      elif echo "$MODE" | grep -q strallow; then printf '{"pelican":1,"type":"hook_result","id":%s,"allow":"yes"}\n' "$id"
    \\      else printf '{"pelican":1,"type":"hook_result","id":%s,"allow":true}\n' "$id"; fi ;;
    \\    *'"type":"command"'*) printf '{"pelican":1,"type":"command_result","id":%s,"ok":true,"output":"pong"}\n' "$id" ;;
    \\    *'"type":"shutdown"'*) exit 0 ;;
    \\  esac
    \\done
    \\
;

/// Host slowness factor (>= 1), measured when each fixture starts: every
/// time budget in these tests (extension timeouts, pump deadlines, elapsed
/// bounds, backoff floors) is multiplied by it, so a loaded host stretches
/// the budgets in proportion instead of failing them. Conditions are still
/// polled (event-driven); the factor only moves the give-up point.
var slow: u32 = 1;

/// Scaled budget in ms.
fn ms(x: u32) u32 {
    return x *| slow;
}

/// Median wall time of a fork+exec of a small sh pipeline (what the fake
/// does per message), against an unloaded reference of ~10 ms.
fn measureSlowness() u32 {
    var t: [5]i64 = undefined;
    for (&t) |*x| {
        const t0 = proc.nowMs();
        if (std.process.run(std.testing.allocator, std.testing.io, .{ .argv = &.{ "/bin/sh", "-c", "echo x | grep -q x; printf y | sed -n p >/dev/null" } })) |r| {
            std.testing.allocator.free(r.stdout);
            std.testing.allocator.free(r.stderr);
        } else |_| {}
        x.* = proc.nowMs() - t0;
    }
    std.mem.sort(i64, &t, {}, std.sort.asc(i64));
    const f = @divFloor(t[2], 10) + 1;
    return @intCast(std.math.clamp(f, 1, 30));
}

const Fixture = struct {
    dir: []const u8,
    buf: [128]u8 = undefined,
    log_buf: std.Io.Writer.Allocating,

    fn init(self: *Fixture, tag: []const u8) !void {
        self.dir = try std.fmt.bufPrint(&self.buf, "/tmp/pelican-c9-{s}-{d}", .{ tag, linux.getpid() });
        self.log_buf = .init(std.testing.allocator);
        slow = measureSlowness();
        var zb: [160]u8 = undefined;
        const z = try std.fmt.bufPrintZ(&zb, "{s}", .{self.dir});
        _ = linux.mkdir(z, 0o777);
        _ = linux.chmod(z, 0o777);
        try self.write("fake.sh", fake_ext, 0o755);
    }

    fn write(self: *Fixture, name: []const u8, data: []const u8, mode: linux.mode_t) !void {
        var pb: [256]u8 = undefined;
        const p = try std.fmt.bufPrintZ(&pb, "{s}/{s}", .{ self.dir, name });
        const io = std.testing.io;
        const f = try std.Io.Dir.cwd().createFile(io, p, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, data);
        _ = linux.chmod(p, mode);
    }

    fn read(self: *Fixture, name: []const u8) []u8 {
        var pb: [256]u8 = undefined;
        const p = std.fmt.bufPrint(&pb, "{s}/{s}", .{ self.dir, name }) catch return &.{};
        return std.Io.Dir.cwd().readFileAlloc(std.testing.io, p, std.testing.allocator, .limited(1 << 20)) catch &.{};
    }

    fn count(self: *Fixture, name: []const u8) usize {
        const d = self.read(name);
        defer std.testing.allocator.free(d);
        return std.mem.count(u8, d, "\n");
    }

    fn cfg(self: *Fixture, a: std.mem.Allocator, name: []const u8, mode: []const u8, timeout_ms: u32) !extconfig.ExtConfig {
        const env = try a.alloc(extconfig.EnvVar, 2);
        env[0] = .{ .key = "OUT", .value = self.dir };
        env[1] = .{ .key = "MODE", .value = mode };
        const cmd = try a.alloc([]const u8, 1);
        cmd[0] = try std.fmt.allocPrint(a, "{s}/fake.sh", .{self.dir});
        return .{ .name = name, .command = cmd, .env = env, .timeout_ms = ms(timeout_ms), .emits = &.{"fake.*"} };
    }

    fn deinit(self: *Fixture) void {
        self.log_buf.deinit();
        const r = std.process.run(std.testing.allocator, std.testing.io, .{ .argv = &.{ "rm", "-rf", self.dir } }) catch return;
        std.testing.allocator.free(r.stdout);
        std.testing.allocator.free(r.stderr);
    }

    fn logHas(self: *Fixture, needle: []const u8) bool {
        return std.mem.indexOf(u8, self.log_buf.written(), needle) != null;
    }
};

fn openDir(path: [*:0]const u8) !linux.fd_t {
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.OpenFailed;
    return @intCast(r);
}

fn enableControllers(parent: []const u8) void {
    var sb: [160]u8 = undefined;
    const sc = std.fmt.bufPrintZ(&sb, "{s}/cgroup.subtree_control", .{parent}) catch return;
    const fd = linux.open(sc, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return;
    _ = linux.write(@intCast(fd), "+memory +pids", 13);
    _ = linux.close(@intCast(fd));
}

/// Pump until `cond` holds or `budget_ms` (scaled by `slow`) pass.
fn pumpUntil(h: *Host, budget_ms: u32, ctx: anytype, comptime cond: fn (@TypeOf(ctx)) bool) bool {
    const end = proc.nowMs() + ms(budget_ms);
    while (proc.nowMs() < end) {
        if (cond(ctx)) return true;
        h.pump(20);
    }
    return cond(ctx);
}

test "handshake, events, emit, hooks, command, list" {
    var fx: Fixture = undefined;
    try fx.init("rt");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer });
    defer h.deinit();
    try h.load(.{
        .extensions = &.{try fx.cfg(a, "fake", "", 2000)},
        .policies = &.{.{ .name = "cap", .match = "review-*", .memory_max = 1 << 30 }},
    });

    const infos = try h.list(a);
    try std.testing.expectEqual(@as(usize, 2), infos.len);
    try std.testing.expectEqual(.ready, infos[0].state);
    try std.testing.expectEqualStrings("1.2.3", infos[0].version);
    try std.testing.expectEqualStrings("t.*", infos[0].subscribe[0]);
    try std.testing.expectEqual(.declarative, infos[1].kind);

    h.dispatchEvent(.{ .topic = "t.one", .source = "inst-1", .payload = "{\"k\":\"v\"}" });
    h.dispatchEvent(.{ .topic = "unsubscribed.topic" });
    const Ctx = struct {
        h: *Host,
        fn got(c: @This()) bool {
            return c.h.outbox.items.len >= 1;
        }
    };
    try std.testing.expect(pumpUntil(&h, 3000, Ctx{ .h = &h }, Ctx.got));
    h.pump(50);
    const evs = try h.takeEvents(a);
    try std.testing.expectEqual(@as(usize, 1), evs.len); // other.nope was rejected
    try std.testing.expectEqualStrings("fake.seen", evs[0].topic);
    try std.testing.expectEqualStrings("ext:fake", evs[0].source);
    try std.testing.expectEqualStrings("{\"n\":1}", evs[0].payload);
    try std.testing.expectEqual(@as(usize, 1), fx.count("events"));
    {
        const d = fx.read("events");
        defer std.testing.allocator.free(d);
        try std.testing.expect(std.mem.indexOf(u8, d, "\"payload\":{\"k\":\"v\"}") != null);
    }

    const ok = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i1", .name = "review-agent" }, .memory_max = 2 << 30 });
    try std.testing.expect(ok.allow);
    try std.testing.expectEqual(@as(?u64, 1 << 30), ok.memory_max);
    const no = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i2", .name = "deny-me" } });
    try std.testing.expect(!no.allow);
    try std.testing.expect(std.mem.indexOf(u8, no.reason, "fake says no") != null);
    // Not registered for on_sleep: no round trip, allowed.
    try std.testing.expect((try h.callHook(a, .on_sleep, .{ .instance = .{ .id = "deny-me" } })).allow);

    try std.testing.expectEqualStrings("pong", try h.callCommand(a, "ping", &.{"x"}));
    try std.testing.expectError(error.NotFound, h.callCommand(a, "nope", &.{}));

    try std.testing.expect(fx.logHas("fake: stderr: fake stderr line"));
    try std.testing.expect(fx.logHas("not JSON"));
    try std.testing.expect(fx.logHas("emit of other.nope rejected"));

    try h.unload("fake");
    try std.testing.expectError(error.NotFound, h.unload("fake"));
}

test "emit rights come from the operator config; the hello only narrows; reserved topics never" {
    var fx: Fixture = undefined;
    try fx.init("emits");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer });
    defer h.deinit();
    // wide: config grants everything, hello claims "*".
    var wide = try fx.cfg(a, "wide", "emitres", 2000);
    wide.emits = &.{"*"};
    // narrow: config grants everything, hello claims only fake.*.
    var narrow = try fx.cfg(a, "narrow", "", 2000);
    narrow.emits = &.{"*"};
    // none: hello claims "*" but the operator granted nothing.
    var none = try fx.cfg(a, "none", "emitres", 2000);
    none.emits = &.{};
    try h.load(.{ .extensions = &.{ wide, narrow, none } });
    h.dispatchEvent(.{ .topic = "t.go" });
    const Ctx = struct {
        h: *Host,
        fx: *Fixture,
        fn got(c: @This()) bool {
            return c.h.outbox.items.len >= 3 and c.fx.logHas("none: emit of fake.seen") and c.fx.logHas("x.failed rejected");
        }
    };
    _ = pumpUntil(&h, 3000, Ctx{ .h = &h, .fx = &fx }, Ctx.got);
    h.pump(100);
    var seen: std.ArrayList([]const u8) = .empty;
    for (try h.takeEvents(a)) |ev| try seen.append(a, try std.fmt.allocPrint(a, "{s} {s}", .{ ev.source, ev.topic }));
    const want = [_][]const u8{ "ext:wide fake.seen", "ext:wide other.nope", "ext:narrow fake.seen" };
    try std.testing.expectEqual(want.len, seen.items.len);
    for (want) |w| {
        var found = false;
        for (seen.items) |s| found = found or std.mem.eql(u8, s, w);
        try std.testing.expect(found);
    }
    try std.testing.expect(fx.logHas("wide: emit of pelican.boom rejected: reserved topic"));
    try std.testing.expect(fx.logHas("wide: emit of x.failed rejected: reserved topic"));
    try std.testing.expect(fx.logHas("narrow: emit of other.nope rejected: not in its hello emits"));
    try std.testing.expect(fx.logHas("none: emit of fake.seen rejected: not in [extensions.none] emits"));
}

test "a crash leads to a restart with backoff" {
    var fx: Fixture = undefined;
    try fx.init("crash");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = 100 });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 2000)} });
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    const pid1 = h.exts.items[0].child.?.pid;

    h.dispatchEvent(.{ .topic = "t.crash" });
    const Ctx = struct {
        h: *Host,
        pid: i32,
        fn back(c: @This()) bool {
            const e = c.h.exts.items[0];
            return e.state == .ready and e.restarts >= 1 and e.child != null and e.child.?.pid != c.pid;
        }
    };
    try std.testing.expect(pumpUntil(&h, 5000, Ctx{ .h = &h, .pid = pid1 }, Ctx.back));
    try std.testing.expectEqual(@as(usize, 2), fx.count("starts"));
    try std.testing.expect(fx.logHas("restarting in 100 ms"));
    // The old process is gone.
    try std.testing.expect(linux.errno(linux.kill(pid1, @enumFromInt(0))) == .SRCH);
    // And it still works.
    try std.testing.expectEqualStrings("pong", try h.callCommand(a, "ping", &.{}));
}

test "a hung hook times out without blocking and the ext is restarted" {
    var fx: Fixture = undefined;
    try fx.init("hang");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = 50 });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 300)} });

    const t0 = proc.nowMs();
    const o = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "x", .name = "hang-me" } });
    const took = proc.nowMs() - t0;
    try std.testing.expect(o.allow); // fail-open
    try std.testing.expect(took >= ms(250) and took < ms(1500));
    try std.testing.expect(fx.logHas("hook timed out"));
    try std.testing.expectEqual(.backoff, h.exts.items[0].state);
    const Ctx = struct {
        h: *Host,
        fn ready(c: @This()) bool {
            return c.h.exts.items[0].state == .ready;
        }
    };
    try std.testing.expect(pumpUntil(&h, 3000, Ctx{ .h = &h }, Ctx.ready));
}

test "a stderr flood cannot stall the loop" {
    var fx: Fixture = undefined;
    try fx.init("spam");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var dbuf: [256]u8 = undefined;
    var discard: std.Io.Writer.Discarding = .init(&dbuf);
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &discard.writer });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "spam", 2000)} });
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    var worst: i64 = 0;
    var i: u32 = 0;
    while (i < 50) : (i += 1) {
        const t0 = proc.nowMs();
        h.pump(0);
        worst = @max(worst, proc.nowMs() - t0);
    }
    try std.testing.expect(worst < ms(200));
    const t0 = proc.nowMs();
    try std.testing.expectEqualStrings("pong", try h.callCommand(a, "ping", &.{}));
    try std.testing.expect(proc.nowMs() - t0 < ms(1500));
}

test "a terminated line over 1 MiB is refused, counted, and the ext restarted" {
    var fx: Fixture = undefined;
    try fx.init("frame");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = 50 });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "big", 2000)} });
    const Ctx = struct {
        h: *Host,
        fn back(c: @This()) bool {
            const e = c.h.exts.items[0];
            return e.frame_violations >= 1 and e.state == .ready;
        }
    };
    try std.testing.expect(pumpUntil(&h, 5000, Ctx{ .h = &h }, Ctx.back));
    for (try h.takeEvents(a)) |ev| try std.testing.expect(!std.mem.eql(u8, ev.topic, "fake.big"));
    try std.testing.expectEqual(@as(u32, 1), (try h.list(a))[0].frame_violations);
    try std.testing.expect(fx.logHas("line longer than 1 MiB"));
    try std.testing.expectEqualStrings("pong", try h.callCommand(a, "ping", &.{}));
}

test "required on_spawn hooks fail closed; non-required fail open; policies stay authoritative" {
    var fx: Fixture = undefined;
    try fx.init("req");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    var req = try fx.cfg(a, "req", "", 300);
    req.required = true;
    try h.load(.{
        .extensions = &.{ req, try fx.cfg(a, "opt", "", 300) },
        .policies = &.{.{ .name = "no", .match = "banned-*", .deny_spawn = true }},
    });
    // Both answer: allowed.
    try std.testing.expect((try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "ok" } })).allow);
    // Policy denial stands even though both extensions allow.
    try std.testing.expect(!(try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "banned-1" } })).allow);
    // Timeout: the required one denies, naming itself.
    const o = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "hang-me" } });
    try std.testing.expect(!o.allow);
    try std.testing.expect(std.mem.indexOf(u8, o.reason, "req: required hook gave no answer") != null);
    // Both are now in backoff (5 s). Down: required denies, optional is skipped.
    try std.testing.expectEqual(.backoff, h.exts.items[0].state);
    const d = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "ok" } });
    try std.testing.expect(!d.allow);
    try std.testing.expect(std.mem.indexOf(u8, d.reason, "req: required extension is backoff") != null);
    // Other hook kinds still fail open.
    try std.testing.expect((try h.callHook(a, .on_destroy, .{ .instance = .{ .id = "i", .name = "ok" } })).allow);
    // Without the required one, the same downtime fails open.
    try h.unload("req");
    try std.testing.expect((try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "ok" } })).allow);
}

test "silent ext: handshake timeout; bad version: disabled; missing command: disabled" {
    var fx: Fixture = undefined;
    try fx.init("bad");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    var missing = try fx.cfg(a, "missing", "", 200);
    missing.command = &.{"/nonexistent/pelican-ext"};
    const t0 = proc.nowMs();
    try h.load(.{ .extensions = &.{ try fx.cfg(a, "silent", "silent", 200), try fx.cfg(a, "badver", "badver", 1000), missing } });
    try std.testing.expect(proc.nowMs() - t0 < ms(1500));
    try std.testing.expectEqual(.backoff, h.exts.items[0].state);
    try std.testing.expect(fx.logHas("silent: handshake timed out"));
    try std.testing.expectEqual(.disabled, h.exts.items[1].state);
    try std.testing.expect(fx.logHas("version mismatch"));
    try std.testing.expectEqual(.disabled, h.exts.items[2].state);
    try std.testing.expectEqualStrings("command not found", h.exts.items[2].why);
}

test "loadAll reads extensions.d; reload keeps the old set on a bad config" {
    var fx: Fixture = undefined;
    try fx.init("dir");
    defer fx.deinit();
    // The config dir must pass the trusted walk (no group/other-writable
    // ancestor), so it sits beside the 0777 fixture dir, not inside it.
    var cb: [256]u8 = undefined;
    const cfg_dir = try std.fmt.bufPrint(&cb, "{s}-cfg", .{fx.dir});
    var zb: [256]u8 = undefined;
    _ = linux.mkdir(try std.fmt.bufPrintZ(&zb, "{s}", .{cfg_dir}), 0o755);
    _ = linux.mkdir(try std.fmt.bufPrintZ(&zb, "{s}/extensions.d", .{cfg_dir}), 0o755);
    defer if (std.process.run(std.testing.allocator, std.testing.io, .{ .argv = &.{ "rm", "-rf", cfg_dir } })) |r| {
        std.testing.allocator.free(r.stdout);
        std.testing.allocator.free(r.stderr);
    } else |_| {};
    var nb: [256]u8 = undefined;
    var tb: [512]u8 = undefined;
    const toml = try std.fmt.bufPrint(&tb,
        \\[extensions.fake]
        \\command = ["{s}/fake.sh"]
        \\timeout = "{d}ms"
        \\env = {{ OUT = "{s}" }}
        \\
    , .{ fx.dir, ms(2000), fx.dir });
    try fx.write(try std.fmt.bufPrint(&nb, "../{s}-cfg/extensions.d/10-fake.toml", .{std.fs.path.basename(fx.dir)}), toml, 0o644);
    try fx.write(try std.fmt.bufPrint(&nb, "../{s}-cfg/pelican.toml", .{std.fs.path.basename(fx.dir)}), "[policies.p]\nmatch = \"*\"\nmemory_max = \"1GiB\"\n", 0o644);

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer });
    defer h.deinit();
    try h.loadAll(std.testing.io, cfg_dir);
    try std.testing.expectEqual(@as(usize, 1), h.exts.items.len);
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    try std.testing.expectEqual(@as(usize, 1), h.policies.len);

    try fx.write(try std.fmt.bufPrint(&nb, "../{s}-cfg/extensions.d/20-bad.toml", .{std.fs.path.basename(fx.dir)}), "[extensions.bad]\ncomand = [\"x\"]\n", 0o644);
    try std.testing.expectError(error.UnknownKey, h.reload(std.testing.io, cfg_dir));
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    try std.testing.expectEqual(@as(usize, 2), h.diag.line);

    try fx.write(try std.fmt.bufPrint(&nb, "../{s}-cfg/extensions.d/20-bad.toml", .{std.fs.path.basename(fx.dir)}), "# fixed\n", 0o644);
    try h.reload(std.testing.io, cfg_dir);
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    _ = a;
}

test "root: runs as uid 65534 inside its own cgroup with memory.max" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var fx: Fixture = undefined;
    try fx.init("cg");
    defer fx.deinit();
    var pb: [128]u8 = undefined;
    const parent = try std.fmt.bufPrintZ(&pb, "/sys/fs/cgroup/pelican-test-c9-{d}", .{linux.getpid()});
    if (linux.errno(linux.mkdir(parent, 0o755)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.rmdir(parent);
    {
        var sb: [160]u8 = undefined;
        const sc = try std.fmt.bufPrintZ(&sb, "{s}/cgroup.subtree_control", .{parent});
        const fd = linux.open(sc, .{ .ACCMODE = .WRONLY }, 0);
        if (linux.errno(fd) == .SUCCESS) {
            _ = linux.write(@intCast(fd), "+memory +pids", 13);
            _ = linux.close(@intCast(fd));
        }
    }
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const pfd = try openDir(parent);
    defer _ = linux.close(pfd);
    var h = Host.init(std.testing.allocator, .{ .log = &fx.log_buf.writer, .cgroup_parent_fd = pfd });
    defer h.deinit();
    var c = try fx.cfg(a, "fake", "", 2000);
    c.memory_max = 64 << 20;
    try h.load(.{ .extensions = &.{c} });
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    const pid = h.exts.items[0].child.?.pid;

    var buf: [128]u8 = undefined;
    var sbuf: [4096]u8 = undefined;
    const status = readRaw(try std.fmt.bufPrint(&buf, "/proc/{d}/status", .{pid}), &sbuf);
    try std.testing.expect(std.mem.indexOf(u8, status, "Uid:\t65534\t65534\t65534") != null);
    try std.testing.expect(std.mem.indexOf(u8, status, "NoNewPrivs:\t1") != null);
    var cbuf: [1024]u8 = undefined;
    const cg = readRaw(try std.fmt.bufPrint(&buf, "/proc/{d}/cgroup", .{pid}), &cbuf);
    try std.testing.expect(std.mem.indexOf(u8, cg, "/ext-fake") != null);
    var mbuf: [64]u8 = undefined;
    const mm = readRaw(try std.fmt.bufPrint(&buf, "{s}/ext-fake/memory.max", .{parent}), &mbuf);
    try std.testing.expectEqualStrings("67108864\n", mm);
    try h.unload("fake"); // removes ext-fake so the parent rmdir succeeds
}

/// Read a /proc or cgroupfs file (size 0 in stat, so no readFileAlloc).
fn readRaw(path: []const u8, buf: []u8) []const u8 {
    var zb: [256]u8 = undefined;
    const z = std.fmt.bufPrintZ(&zb, "{s}", .{path}) catch return "";
    const fd = linux.open(z, .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(fd) != .SUCCESS) return "";
    defer _ = linux.close(@intCast(fd));
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(@intCast(fd), buf[n..].ptr, buf.len - n);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    return buf[0..n];
}

fn copyExample(fx: *Fixture, name: []const u8) !bool {
    var pb: [128]u8 = undefined;
    const src = try std.fmt.bufPrint(&pb, "examples/extensions/{s}", .{name});
    const data = std.Io.Dir.cwd().readFileAlloc(std.testing.io, src, std.testing.allocator, .limited(1 << 20)) catch return false;
    defer std.testing.allocator.free(data);
    try fx.write(name, data, 0o755);
    return true;
}

test "shipped examples through the host: echo-logger logs, github-webhook emits" {
    var fx: Fixture = undefined;
    try fx.init("ex");
    defer fx.deinit();
    if (!try copyExample(&fx, "echo-logger") or !try copyExample(&fx, "github-webhook")) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const port = 20000 + @as(u32, @intCast(@mod(linux.getpid(), 20000)));
    const log_path = try std.fmt.allocPrint(a, "{s}/events.log", .{fx.dir});
    const port_s = try std.fmt.allocPrint(a, "{d}", .{port});
    // 0644 only because the test ext runs as uid 65534 here; real ones: 0600, owned by its uid.
    try fx.write("secret", "k\n", 0o644);
    const secret_path = try std.fmt.allocPrint(a, "{s}/secret", .{fx.dir});
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer });
    defer h.deinit();
    try h.load(.{ .extensions = &.{
        .{ .name = "echo-logger", .command = &.{try std.fmt.allocPrint(a, "{s}/echo-logger", .{fx.dir})}, .env = &.{.{ .key = "ECHO_LOGGER_FILE", .value = log_path }} },
        .{ .name = "github-webhook", .emits = &.{"github.*"}, .command = &.{try std.fmt.allocPrint(a, "{s}/github-webhook", .{fx.dir})}, .env = &.{ .{ .key = "GITHUB_WEBHOOK_PORT", .value = port_s }, .{ .key = "TMPDIR", .value = fx.dir }, .{ .key = "GITHUB_WEBHOOK_SECRET_FILE", .value = secret_path } } },
    } });
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    try std.testing.expectEqual(.ready, h.exts.items[1].state);

    h.dispatchEvent(.{ .topic = "review.failed", .source = "i1", .payload = "{\"pr\":7}" });
    try std.testing.expectEqualStrings(log_path, try h.callCommand(a, "echo-logger.path", &.{}));
    try std.testing.expectEqual(@as(usize, 1), fx.count("events.log"));

    // POST a signed webhook with busybox nc; retry while the listener comes up.
    const script = try std.fmt.allocPrint(a,
        \\command -v openssl >/dev/null || exit 1
        \\body='{{"action":"opened","number":7,"pull_request":{{"number":7}}}}'
        \\sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac k | awk '{{print $NF}}')
        \\for i in 1 2 3 4 5 6 7 8 9 10; do
        \\  out=$(printf 'POST / HTTP/1.1\r\nX-GitHub-Event: pull_request\r\nX-GitHub-Delivery: d-'"$i"'\r\nX-Hub-Signature-256: sha256=%s\r\nContent-Length: %d\r\n\r\n%s' "$sig" "${{#body}}" "$body" | timeout 5 busybox nc 127.0.0.1 {d} 2>/dev/null | head -1)
        \\  case "$out" in *202*) exit 0 ;; esac
        \\  sleep 0.2
        \\done
        \\exit 1
    , .{port});
    const r = try std.process.run(std.testing.allocator, std.testing.io, .{ .argv = &.{ "sh", "-c", script } });
    std.testing.allocator.free(r.stdout);
    std.testing.allocator.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) return error.SkipZigTest; // no busybox nc or openssl here
    const Ctx = struct {
        h: *Host,
        fn got(c: @This()) bool {
            return c.h.outbox.items.len >= 1;
        }
    };
    try std.testing.expect(pumpUntil(&h, 3000, Ctx{ .h = &h }, Ctx.got));
    const evs = try h.takeEvents(a);
    try std.testing.expectEqualStrings("github.pull_request.opened", evs[0].topic);
    try std.testing.expectEqualStrings("ext:github-webhook", evs[0].source);
    // Feeding it back: echo-logger (subscribed to *) logs it too.
    h.dispatchEvent(evs[0]);
    _ = try h.callCommand(a, "echo-logger.path", &.{});
    try std.testing.expectEqual(@as(usize, 2), fx.count("events.log"));
}

test "a required extension without on_spawn fails its handshake and spawns stay denied" {
    var fx: Fixture = undefined;
    try fx.init("nospawn");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    var req = try fx.cfg(a, "req", "nospawnhook", 1000);
    req.required = true;
    try h.load(.{ .extensions = &.{ req, try fx.cfg(a, "opt", "nospawnhook", 1000) } });
    // The optional one without on_spawn is fine; the required one is not.
    try std.testing.expectEqual(.backoff, h.exts.items[0].state);
    try std.testing.expectEqual(.ready, h.exts.items[1].state);
    try std.testing.expect(fx.logHas("required extension did not register on_spawn"));
    const o = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "ok" } });
    try std.testing.expect(!o.allow);
    try std.testing.expect(std.mem.indexOf(u8, o.reason, "req: required extension is backoff") != null);
}

test "a hook reply without a boolean allow: required denies, optional is ignored" {
    var fx: Fixture = undefined;
    try fx.init("noallow");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    for ([_][]const u8{ "noallow", "strallow" }) |mode| {
        var req = try fx.cfg(a, "req", mode, 1000);
        req.required = true;
        try h.load(.{ .extensions = &.{req} });
        const o = try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "ok" } });
        try std.testing.expect(!o.allow);
        try std.testing.expect(std.mem.indexOf(u8, o.reason, "req: required hook reply has no boolean \"allow\"") != null);
        try h.unload("req");
        try h.load(.{ .extensions = &.{try fx.cfg(a, "opt", mode, 1000)} });
        try std.testing.expect((try h.callHook(a, .on_spawn, .{ .instance = .{ .id = "i", .name = "ok" } })).allow);
        try h.unload("opt");
    }
    try std.testing.expect(fx.logHas("opt: hook reply has no boolean \"allow\"; ignored"));
}

test "a reply read after the extension's deadline is rejected at receipt" {
    var fx: Fixture = undefined;
    try fx.init("late");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 1000)} });
    const e = h.exts.items[0];
    try std.testing.expectEqual(.ready, e.state);
    // Ask by hand, then let the deadline pass before the reply is read.
    var line: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer line.deinit();
    try @import("portable.zig").encodeHook(&line.writer, 77, .on_spawn, "i", "ok", null);
    try std.testing.expect(e.send(line.written()));
    e.waiting_id = 77;
    e.waiting_kind = .hook;
    e.deadline_ms = proc.nowMs() + 1;
    // Wait for the answer to be readable (event, not a fixed sleep); nothing
    // has read it yet, so its receipt is past the deadline.
    var pfd = [_]linux.pollfd{.{ .fd = e.child.?.sock, .events = linux.POLL.IN, .revents = 0 }};
    _ = linux.poll(&pfd, 1, @intCast(ms(5000)));
    try std.testing.expect(pfd[0].revents & linux.POLL.IN != 0);
    proc.sleepMs(2); // past the 1 ms deadline even if the reply was instant
    h.pump(0);
    try std.testing.expect(e.reply == null);
    try std.testing.expect(fx.logHas("fake: reply id 77 arrived after its deadline; rejected"));
    e.clearReply();
}

test "an exec failure is seen by the pump, not by a blocking spawn" {
    var fx: Fixture = undefined;
    try fx.init("noexec");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // Executable bit but no #! and not ELF: execve fails with ENOEXEC.
    try fx.write("bad.bin", "\x00\x01\x02garbage", 0o755);
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    var c = try fx.cfg(a, "bad", "", 2000);
    c.command = &.{try std.fmt.allocPrint(a, "{s}/bad.bin", .{fx.dir})};
    const t0 = proc.nowMs();
    try h.load(.{ .extensions = &.{c} });
    try std.testing.expect(proc.nowMs() - t0 < ms(1500)); // not the 2 s handshake timeout
    try std.testing.expectEqual(.backoff, h.exts.items[0].state);
    try std.testing.expect(fx.logHas("bad: child setup failed at exec (errno 8), seen on the exec-status pipe"));
}

test "root: a grandchild that left the process group dies with its extension (cgroup.kill)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var fx: Fixture = undefined;
    try fx.init("tree");
    defer fx.deinit();
    var pb: [128]u8 = undefined;
    const parent = try std.fmt.bufPrintZ(&pb, "/sys/fs/cgroup/pelican-test-c9-tree-{d}", .{linux.getpid()});
    if (linux.errno(linux.mkdir(parent, 0o755)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.rmdir(parent);
    enableControllers(parent);
    const pfd = try openDir(parent);
    defer _ = linux.close(pfd);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .log = &fx.log_buf.writer, .cgroup_parent_fd = pfd, .backoff_min_ms = 50 });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "escape", 2000)} });
    try std.testing.expectEqual(.ready, h.exts.items[0].state);
    const Ctx = struct {
        fx: *Fixture,
        fn has(c: @This()) bool {
            return c.fx.count("escaped") >= 1;
        }
    };
    try std.testing.expect(pumpUntil(&h, 2000, Ctx{ .fx = &fx }, Ctx.has));
    const pid = blk: {
        const d = fx.read("escaped");
        defer std.testing.allocator.free(d);
        break :blk try std.fmt.parseInt(i32, std.mem.trim(u8, d, " \n"), 10);
    };
    // It really left the extension's process group.
    try std.testing.expect(alive(pid));
    defer if (alive(pid)) {
        _ = linux.kill(pid, .KILL);
    };
    // Crash the extension: the host kills the tree, cgroup.kill included.
    h.dispatchEvent(.{ .topic = "t.crash", .source = "test", .payload = "" });
    const Gone = struct {
        pid: i32,
        fn gone(c: @This()) bool {
            return !alive(c.pid);
        }
    };
    try std.testing.expect(pumpUntil(&h, 2000, Gone{ .pid = pid }, Gone.gone));
    try h.unload("fake"); // removes ext-fake so the parent rmdir succeeds
}

/// True while `pid` exists and is not a zombie.
fn alive(pid: i32) bool {
    var b: [64]u8 = undefined;
    var sb: [512]u8 = undefined;
    const st = readRaw(std.fmt.bufPrint(&b, "/proc/{d}/stat", .{pid}) catch return false, &sb);
    if (st.len == 0) return false;
    const rp = std.mem.lastIndexOfScalar(u8, st, ')') orelse return false;
    return !(st.len > rp + 2 and (st[rp + 2] == 'Z' or st[rp + 2] == 'X'));
}

test "h-c5c9: containment is required: no handle or a non-cgroup handle disables, never runs" {
    var fx: Fixture = undefined;
    try fx.init("nocg");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    {
        var h = Host.init(std.testing.allocator, .{ .log = &fx.log_buf.writer });
        defer h.deinit();
        try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 2000)} });
        try std.testing.expectEqual(.disabled, h.exts.items[0].state);
        try std.testing.expect(std.mem.indexOf(u8, h.exts.items[0].why, "no verified cgroup handle") != null);
    }
    {
        // A plain directory is not a cgroup: refused, not used as one.
        var zb: [160]u8 = undefined;
        const dfd = try openDir(try std.fmt.bufPrintZ(&zb, "{s}", .{fx.dir}));
        defer _ = linux.close(dfd);
        var h = Host.init(std.testing.allocator, .{ .log = &fx.log_buf.writer, .cgroup_parent_fd = dfd });
        defer h.deinit();
        try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 2000)} });
        try std.testing.expectEqual(.disabled, h.exts.items[0].state);
        try std.testing.expect(std.mem.indexOf(u8, h.exts.items[0].why, "not a cgroup v2 directory") != null);
    }
    // Nothing ever started.
    try std.testing.expectEqual(@as(usize, 0), fx.count("starts"));
}

test "h-c5c9: root: a cgroup that cannot be limited, or a failed cgroup.kill, disables the extension" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var fx: Fixture = undefined;
    try fx.init("cgfail");
    defer fx.deinit();
    var pb: [128]u8 = undefined;
    const parent = try std.fmt.bufPrintZ(&pb, "/sys/fs/cgroup/pelican-test-c9-cgfail-{d}", .{linux.getpid()});
    if (linux.errno(linux.mkdir(parent, 0o755)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.rmdir(parent);
    const pfd = try openDir(parent);
    defer _ = linux.close(pfd);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    {
        // No controllers enabled in the parent: memory.max does not exist.
        var h = Host.init(std.testing.allocator, .{ .log = &fx.log_buf.writer, .cgroup_parent_fd = pfd });
        defer h.deinit();
        try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 2000)} });
        try std.testing.expectEqual(.disabled, h.exts.items[0].state);
        try std.testing.expect(fx.logHas("cannot write ext-fake/memory.max"));
        try std.testing.expectEqual(@as(usize, 0), fx.count("starts"));
    }
    enableControllers(parent);
    {
        var h = Host.init(std.testing.allocator, .{ .log = &fx.log_buf.writer, .cgroup_parent_fd = pfd, .backoff_min_ms = 50 });
        defer h.deinit();
        try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 2000)} });
        try std.testing.expectEqual(.ready, h.exts.items[0].state);
        // Crash it while cgroup.kill fails: disabled, not restarted.
        @import("host.zig").test_fail_kill = true;
        h.dispatchEvent(.{ .topic = "t.crash" });
        const Ctx = struct {
            h: *Host,
            fn down(c: @This()) bool {
                return c.h.exts.items[0].state == .disabled;
            }
        };
        const ok = pumpUntil(&h, 3000, Ctx{ .h = &h }, Ctx.down);
        @import("host.zig").test_fail_kill = false;
        try std.testing.expect(ok);
        try std.testing.expect(fx.logHas("cgroup.kill failed: injected; containment lost"));
        try std.testing.expect(std.mem.indexOf(u8, h.exts.items[0].why, "containment lost") != null);
        h.pump(ms(200));
        try std.testing.expectEqual(.disabled, h.exts.items[0].state);
        try std.testing.expectEqual(@as(usize, 1), fx.count("starts"));
    }
}

test "h-c5c9: a reply of the wrong kind is rejected; a late hello never makes an ext ready" {
    var fx: Fixture = undefined;
    try fx.init("kind");
    defer fx.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var h = Host.init(std.testing.allocator, .{ .allow_uncontained = true, .log = &fx.log_buf.writer, .backoff_min_ms = ms(5000) });
    defer h.deinit();
    try h.load(.{ .extensions = &.{try fx.cfg(a, "fake", "", 1000)} });
    const e = h.exts.items[0];
    try std.testing.expectEqual(.ready, e.state);
    // Ask a command by hand but mark the wait as a hook: the fake's
    // command_result must not count as the hook's answer.
    var line: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer line.deinit();
    try line.writer.writeAll("{\"pelican\":1,\"type\":\"command\",\"id\":91,\"name\":\"ping\",\"args\":[]}");
    try std.testing.expect(e.send(line.written()));
    e.waiting_id = 91;
    e.waiting_kind = .hook;
    e.deadline_ms = proc.nowMs() + ms(5000);
    const Ctx = struct {
        fx: *Fixture,
        fn got(c: @This()) bool {
            return c.fx.logHas("reply id 91 is a command_result but a hook_result was asked for; rejected");
        }
    };
    try std.testing.expect(pumpUntil(&h, 3000, Ctx{ .fx = &fx }, Ctx.got));
    try std.testing.expect(e.reply == null);
    e.clearReply();
    // Late hello: a hello read after the handshake deadline fails the
    // handshake (checked at receipt), it never marks the extension ready.
    e.state = .handshaking;
    e.deadline_ms = proc.nowMs() - 1;
    h.handleLine(e, "{\"pelican\":1,\"type\":\"hello\",\"name\":\"fake\",\"version\":\"9\"}");
    try std.testing.expectEqual(.backoff, e.state);
    try std.testing.expect(fx.logHas("hello arrived after the deadline"));
}
