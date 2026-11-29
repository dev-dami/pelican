//! actions: user-defined `[actions.*]` rules (§5). Compiles rules into a
//! matcher table (exact topics hashed, `a.b.*` prefixes, `*`), turns each
//! match into a run plan with templated argv and event env, and offers a
//! bus subscriber (`Router`) plus interval schedules (`Scheduler`).
//!
//! Chains: the daemon emits `events.exitEvent(<instance>, code)` when an
//! instance exits, so `on = "review.failed"` fires after `review` fails.
const std = @import("std");
const config = @import("../config/root.zig");
const events = @import("../events/root.zig");
pub const template = @import("template.zig");

pub const Error = error{ NotImplemented, OutOfMemory, InvalidAction };

pub const EnvVar = struct { name: []const u8, value: []const u8 };

/// What the daemon should do for one matched action.
pub const Plan = struct {
    action: *const config.Action,
    instance: []const u8,
    /// Templated argv, allocated in the arena passed to `match`.
    command: []const []const u8,
    /// Per-action override; null = inherit instance.memory_max.
    memory_max: ?u64,
    hibernate_after: bool,
    /// PELICAN_EVENT_TOPIC, _ID, _SOURCE, and _PAYLOAD (a file path, only when
    /// `Dispatcher.payload_dir` is set; the daemon writes it with `writePayloadFile`).
    env: []const EnvVar = &.{},
    event_id: u64 = 0,
};

/// Why an action was rejected at compile time or skipped at match time.
pub const Diag = struct {
    action: []const u8 = "",
    reason: []const u8 = "",
};

pub const Failure = struct { action: []const u8, err: template.RenderError };

const Compiled = struct {
    argv: []const template.Template,
    uses_payload: bool,
};

pub const Dispatcher = struct {
    rules: []const config.Action,
    arena: std.heap.ArenaAllocator,
    compiled: []const Compiled = &.{},
    exact: std.StringHashMapUnmanaged([]const u32) = .empty,
    prefixes: []const PrefixRule = &.{},
    star: []const u32 = &.{},
    /// Directory where payload files live; empty = no PELICAN_EVENT_PAYLOAD.
    payload_dir: []const u8 = "",

    const PrefixRule = struct { prefix: []const u8, idx: u32 };

    /// Compile and index rules. `rules` must outlive the dispatcher.
    pub fn init(gpa: std.mem.Allocator, rules: []const config.Action) Error!Dispatcher {
        return compile(gpa, rules, null);
    }

    /// Like `init`; on error.InvalidAction fills `diag` with the culprit.
    pub fn compile(gpa: std.mem.Allocator, rules: []const config.Action, diag: ?*Diag) Error!Dispatcher {
        var d: Dispatcher = .{ .rules = rules, .arena = .init(gpa) };
        errdefer d.arena.deinit();
        const ar = d.arena.allocator();
        const compiled = try ar.alloc(Compiled, rules.len);
        var exact: std.StringHashMapUnmanaged(std.ArrayList(u32)) = .empty;
        var prefixes: std.ArrayList(PrefixRule) = .empty;
        var star: std.ArrayList(u32) = .empty;
        for (rules, 0..) |*r, i| {
            const idx: u32 = @intCast(i);
            const fail = struct {
                fn f(dg: ?*Diag, name: []const u8, why: []const u8) Error {
                    if (dg) |p| p.* = .{ .action = name, .reason = why };
                    return error.InvalidAction;
                }
            }.f;
            if (!events.validPattern(r.on)) return fail(diag, r.name, "invalid 'on' topic pattern");
            if (r.instance.len == 0) return fail(diag, r.name, "empty 'instance'");
            if (r.command.len == 0) return fail(diag, r.name, "empty 'command'");
            const argv = try ar.alloc(template.Template, r.command.len);
            var uses = false;
            for (r.command, argv) |arg, *t| {
                t.* = template.compile(ar, arg) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidTemplate => return fail(diag, r.name, "invalid ${...} in 'command'"),
                };
                uses = uses or t.uses_payload;
            }
            compiled[i] = .{ .argv = argv, .uses_payload = uses };
            if (std.mem.eql(u8, r.on, "*")) {
                try star.append(ar, idx);
            } else if (std.mem.endsWith(u8, r.on, ".*")) {
                try prefixes.append(ar, .{ .prefix = r.on[0 .. r.on.len - 1], .idx = idx });
            } else {
                const gop = try exact.getOrPut(ar, r.on);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.append(ar, idx);
            }
        }
        var it = exact.iterator();
        while (it.next()) |e| try d.exact.put(ar, e.key_ptr.*, e.value_ptr.items);
        d.compiled = compiled;
        d.prefixes = prefixes.items;
        d.star = star.items;
        return d;
    }

    pub fn deinit(self: *Dispatcher, gpa: std.mem.Allocator) void {
        _ = gpa;
        self.arena.deinit();
    }

    /// Indexes of rules matching `topic`, ascending (config order).
    pub fn matchIndexes(self: *const Dispatcher, arena: std.mem.Allocator, topic: []const u8) Error![]u32 {
        var out: std.ArrayList(u32) = .empty;
        if (self.exact.get(topic)) |l| try out.appendSlice(arena, l);
        for (self.prefixes) |p| if (topic.len > p.prefix.len and std.mem.startsWith(u8, topic, p.prefix)) try out.append(arena, p.idx);
        try out.appendSlice(arena, self.star);
        std.mem.sort(u32, out.items, {}, std.sort.asc(u32));
        return out.items;
    }

    /// Plans for every rule whose `on` matches `ev.topic`. Rules whose
    /// templates fail (missing field, bad JSON) are skipped; use `matchReport`
    /// to see them.
    pub fn match(self: *const Dispatcher, arena: std.mem.Allocator, ev: events.Event) Error![]const Plan {
        return self.matchReport(arena, ev, null);
    }

    pub fn matchReport(self: *const Dispatcher, arena: std.mem.Allocator, ev: events.Event, failures: ?*std.ArrayList(Failure)) Error![]const Plan {
        const idxs = try self.matchIndexes(arena, ev.topic);
        if (idxs.len == 0) return &.{};
        var payload: ?std.json.Value = null;
        var payload_err: ?template.RenderError = null;
        const env = try self.eventEnv(arena, &ev);
        var plans: std.ArrayList(Plan) = .empty;
        for (idxs) |i| {
            const r = &self.rules[i];
            const c = self.compiled[i];
            if (c.uses_payload and payload == null and payload_err == null) {
                payload = template.parsePayload(arena, ev.payload) catch |e| blk: {
                    payload_err = e;
                    break :blk null;
                };
            }
            const argv = renderArgv(arena, c, &ev, payload, payload_err) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failures) |f| try f.append(arena, .{ .action = r.name, .err = e });
                    continue;
                },
            };
            try plans.append(arena, .{
                .action = r,
                .instance = r.instance,
                .command = argv,
                .memory_max = r.memory_max,
                .hibernate_after = r.hibernate_after,
                .env = env,
                .event_id = ev.id,
            });
        }
        return plans.items;
    }

    fn renderArgv(arena: std.mem.Allocator, c: Compiled, ev: *const events.Event, payload: ?std.json.Value, perr: ?template.RenderError) template.RenderError![]const []const u8 {
        if (c.uses_payload) if (perr) |e| return e;
        const argv = try arena.alloc([]const u8, c.argv.len);
        for (c.argv, argv) |t, *out| out.* = try template.render(arena, t, ev, payload);
        return argv;
    }

    fn eventEnv(self: *const Dispatcher, arena: std.mem.Allocator, ev: *const events.Event) Error![]const EnvVar {
        var env: std.ArrayList(EnvVar) = .empty;
        try env.append(arena, .{ .name = "PELICAN_EVENT_TOPIC", .value = ev.topic });
        try env.append(arena, .{ .name = "PELICAN_EVENT_ID", .value = try std.fmt.allocPrint(arena, "{d}", .{ev.id}) });
        try env.append(arena, .{ .name = "PELICAN_EVENT_SOURCE", .value = ev.source });
        if (self.payload_dir.len > 0) {
            try env.append(arena, .{ .name = "PELICAN_EVENT_PAYLOAD", .value = try payloadPath(arena, self.payload_dir, ev.id) });
        }
        return env.items;
    }
};

pub fn payloadPath(arena: std.mem.Allocator, dir: []const u8, id: u64) error{OutOfMemory}![]const u8 {
    return std.fmt.allocPrint(arena, "{s}/event-{d}.json", .{ dir, id });
}

/// Write the event payload to `payloadPath(dir, ev.id)`, mode 0600.
pub fn writePayloadFile(io: std.Io, arena: std.mem.Allocator, dir: []const u8, ev: *const events.Event) ![]const u8 {
    const path = try payloadPath(arena, dir, ev.id);
    const f = try std.Io.Dir.cwd().createFile(io, path, .{ .permissions = .fromMode(0o600) });
    defer f.close(io);
    try f.writeStreamingAll(io, ev.payload);
    return path;
}

/// Receives plans from a `Router`. Pointers are valid only during the call.
pub const PlanSink = struct {
    ctx: ?*anyopaque = null,
    on_plan: *const fn (ctx: ?*anyopaque, plan: *const Plan, ev: *const events.Event) void,
    on_failure: ?*const fn (ctx: ?*anyopaque, f: Failure, ev: *const events.Event) void = null,
};

/// Bus subscriber: matches each dispatched event and hands plans to `sink`.
/// Uses one scratch arena, reset per event, so memory stays bounded.
pub const Router = struct {
    dispatcher: *const Dispatcher,
    sink: PlanSink,
    scratch: std.heap.ArenaAllocator,
    oom: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, d: *const Dispatcher, sink: PlanSink) Router {
        return .{ .dispatcher = d, .sink = sink, .scratch = .init(gpa) };
    }

    pub fn deinit(self: *Router) void {
        self.scratch.deinit();
    }

    pub fn subscriber(self: *Router) events.Subscriber {
        return .{ .ctx = self, .on_event = onEvent };
    }

    fn onEvent(ctx: ?*anyopaque, ev: *const events.Event) void {
        const self: *Router = @ptrCast(@alignCast(ctx.?));
        defer _ = self.scratch.reset(.{ .retain_with_limit = 64 * 1024 });
        const ar = self.scratch.allocator();
        var fails: std.ArrayList(Failure) = .empty;
        const plans = self.dispatcher.matchReport(ar, ev.*, &fails) catch {
            self.oom += 1;
            return;
        };
        for (plans) |*p| self.sink.on_plan(self.sink.ctx, p, ev);
        if (self.sink.on_failure) |f| for (fails.items) |x| f(self.sink.ctx, x, ev);
    }
};

// ---- schedules ----

/// "30s", "5m", "2h", "1d", "500ms" -> milliseconds. Minimum 1s.
pub fn parseEvery(s: []const u8) error{InvalidDuration}!u64 {
    var end: usize = 0;
    while (end < s.len and std.ascii.isDigit(s[end])) end += 1;
    if (end == 0 or end > 12) return error.InvalidDuration;
    const n = std.fmt.parseInt(u64, s[0..end], 10) catch return error.InvalidDuration;
    const unit = s[end..];
    const mult: u64 = if (std.mem.eql(u8, unit, "ms")) 1 else if (std.mem.eql(u8, unit, "s")) 1000 else if (std.mem.eql(u8, unit, "m")) 60_000 else if (std.mem.eql(u8, unit, "h")) 3_600_000 else if (std.mem.eql(u8, unit, "d")) 86_400_000 else return error.InvalidDuration;
    const ms = std.math.mul(u64, n, mult) catch return error.InvalidDuration;
    if (ms < 1000) return error.InvalidDuration;
    return ms;
}

pub const Schedule = struct {
    /// Emits topic `schedule.<name>`; match it with `on = "schedule.<name>"`.
    name: []const u8,
    every_ms: u64,
};

/// Interval schedules on the loop's timer heap, emitting into the bus with
/// source "schedule". A full queue drops the tick (counted by the bus).
pub const Scheduler = struct {
    gpa: std.mem.Allocator,
    loop: *events.loop.Loop,
    bus: *events.Bus,
    entries: []Entry = &.{},

    const Entry = struct {
        owner: *Scheduler,
        topic: []u8,
        timer: events.loop.TimerId = 0,
    };

    pub fn init(gpa: std.mem.Allocator, loop: *events.loop.Loop, bus: *events.Bus) Scheduler {
        return .{ .gpa = gpa, .loop = loop, .bus = bus };
    }

    /// Arms every schedule. `self` must not move afterwards.
    pub fn start(self: *Scheduler, schedules: []const Schedule) !void {
        self.stop();
        const entries = try self.gpa.alloc(Entry, schedules.len);
        var n: usize = 0;
        errdefer {
            for (entries[0..n]) |e| {
                _ = self.loop.cancelTimer(e.timer);
                self.gpa.free(e.topic);
            }
            self.gpa.free(entries);
        }
        for (schedules) |s| {
            const topic = try std.fmt.allocPrint(self.gpa, "schedule.{s}", .{s.name});
            if (!events.validTopic(topic) or s.every_ms == 0) {
                self.gpa.free(topic);
                return error.InvalidSchedule;
            }
            entries[n] = .{ .owner = self, .topic = topic };
            const ns = s.every_ms * std.time.ns_per_ms;
            entries[n].timer = self.loop.addTimer(ns, ns, &entries[n], onTick) catch |e| {
                self.gpa.free(topic);
                return e;
            };
            n += 1;
        }
        self.entries = entries;
    }

    pub fn stop(self: *Scheduler) void {
        for (self.entries) |e| {
            _ = self.loop.cancelTimer(e.timer);
            self.gpa.free(e.topic);
        }
        if (self.entries.len > 0) self.gpa.free(self.entries);
        self.entries = &.{};
    }

    fn onTick(ctx: ?*anyopaque, _: *events.loop.Loop, _: events.loop.TimerId) void {
        const e: *Entry = @ptrCast(@alignCast(ctx.?));
        _ = e.owner.bus.emit(.{ .topic = e.topic, .source = "schedule" }) catch |err|
            std.log.warn("actions: schedule tick {s} dropped: {s}", .{ e.topic, @errorName(err) });
    }
};

pub const bench = @import("bench.zig");

// ---- tests ----

const testing = std.testing;

const test_rules = [_]config.Action{
    .{ .name = "review", .on = "github.pull_request.opened", .instance = "reviewer", .command = &.{ "review", "--pr=${event.payload.number}" }, .memory_max = 512 * 1024 * 1024 },
    .{ .name = "audit", .on = "github.*", .instance = "auditor", .command = &.{"audit"} },
    .{ .name = "log", .on = "*", .instance = "logger", .command = &.{ "log", "${event.topic}" } },
    .{ .name = "fix", .on = "review.failed", .instance = "fixer", .command = &.{ "fix", "--code=${event.payload.exit_code}" }, .hibernate_after = true },
    .{ .name = "review2", .on = "github.pull_request.opened", .instance = "reviewer2", .command = &.{"r2"} },
};

test "matching: exact, prefix, star, config order" {
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    try testing.expectEqualSlices(u32, &.{ 0, 1, 2, 4 }, try d.matchIndexes(ar, "github.pull_request.opened"));
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, try d.matchIndexes(ar, "github.push"));
    try testing.expectEqualSlices(u32, &.{2}, try d.matchIndexes(ar, "github"));
    try testing.expectEqualSlices(u32, &.{2}, try d.matchIndexes(ar, "githubx.push"));
    try testing.expectEqualSlices(u32, &.{ 2, 3 }, try d.matchIndexes(ar, "review.failed"));
}

test "plans: templated argv, env, overrides, failures reported" {
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    d.payload_dir = "/run/pelican/events";
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const ev: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 9, .payload = "{\"number\":42}" };
    const plans = try d.match(ar, ev);
    try testing.expectEqual(@as(usize, 4), plans.len);
    try testing.expectEqualStrings("reviewer", plans[0].instance);
    try testing.expectEqualStrings("--pr=42", plans[0].command[1]);
    try testing.expectEqual(@as(?u64, 512 * 1024 * 1024), plans[0].memory_max);
    try testing.expectEqualStrings("github.pull_request.opened", plans[2].command[1]);
    try testing.expectEqual(@as(?u64, null), plans[1].memory_max);
    const env = plans[0].env;
    try testing.expectEqualStrings("PELICAN_EVENT_TOPIC", env[0].name);
    try testing.expectEqualStrings("github.pull_request.opened", env[0].value);
    try testing.expectEqualStrings("9", env[1].value);
    try testing.expectEqualStrings("/run/pelican/events/event-9.json", env[3].value);

    // Missing field: that rule is skipped and reported; others still plan.
    var fails: std.ArrayList(Failure) = .empty;
    const ev2: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 10, .payload = "{}" };
    const p2 = try d.matchReport(ar, ev2, &fails);
    try testing.expectEqual(@as(usize, 3), p2.len);
    try testing.expectEqual(@as(usize, 1), fails.items.len);
    try testing.expectEqualStrings("review", fails.items[0].action);
    try testing.expectEqual(template.RenderError.MissingField, fails.items[0].err);
    // Bad JSON fails only rules that read the payload.
    fails.clearRetainingCapacity();
    const ev3: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .payload = "{bad" };
    try testing.expectEqual(@as(usize, 3), (try d.matchReport(ar, ev3, &fails)).len);
    try testing.expectEqual(template.RenderError.InvalidPayload, fails.items[0].err);
}

test "compile rejects bad rules with a diagnostic" {
    var diag: Diag = .{};
    const bad_on = [_]config.Action{.{ .name = "x", .on = "a.*.b", .instance = "i", .command = &.{"c"} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &bad_on, &diag));
    try testing.expectEqualStrings("x", diag.action);
    const bad_cmd = [_]config.Action{.{ .name = "y", .on = "a", .instance = "i", .command = &.{"${event.payload"} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &bad_cmd, &diag));
    try testing.expectEqualStrings("y", diag.action);
    const no_cmd = [_]config.Action{.{ .name = "z", .on = "a", .instance = "i", .command = &.{} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &no_cmd, &diag));
}

const Collect = struct {
    names: [16][]const u8 = undefined,
    argv1: [16][64]u8 = undefined,
    n: usize = 0,
    fails: usize = 0,
    fn onPlan(ctx: ?*anyopaque, p: *const Plan, _: *const events.Event) void {
        const s: *Collect = @ptrCast(@alignCast(ctx.?));
        s.names[s.n] = p.action.name;
        const a = if (p.command.len > 1) p.command[1] else "";
        @memcpy(s.argv1[s.n][0..a.len], a);
        s.argv1[s.n][a.len] = 0;
        s.n += 1;
    }
    fn onFail(ctx: ?*anyopaque, _: Failure, _: *const events.Event) void {
        const s: *Collect = @ptrCast(@alignCast(ctx.?));
        s.fails += 1;
    }
};

test "chain: instance exit event routes review.failed to fix through the bus" {
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    var bus = try events.Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var col: Collect = .{};
    var router = Router.init(testing.allocator, &d, .{ .ctx = &col, .on_plan = Collect.onPlan, .on_failure = Collect.onFail });
    defer router.deinit();
    try bus.subscribe(router.subscriber());
    var buf: [256]u8 = undefined;
    const ex = try events.exitEvent(&buf, "review", 2);
    _ = try bus.emit(.{ .topic = ex.topic, .source = ex.source, .payload = ex.payload });
    _ = bus.dispatch(16);
    try testing.expectEqual(@as(usize, 2), col.n);
    try testing.expectEqualStrings("log", col.names[0]);
    try testing.expectEqualStrings("fix", col.names[1]);
    try testing.expectEqualStrings("--code=2", std.mem.sliceTo(&col.argv1[1], 0));
    try testing.expectEqual(@as(usize, 0), col.fails);
}

test "payload file is written 0600 at the env path" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = testing.io;
    const dir = try tmp.dir.realPathFileAlloc(io, ".", ar);
    const ev: events.Event = .{ .topic = "a.b", .id = 5, .payload = "{\"k\":1}" };
    const path = try writePayloadFile(io, ar, dir, &ev);
    try testing.expect(std.mem.endsWith(u8, path, "/event-5.json"));
    const got = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1024));
    try testing.expectEqualStrings("{\"k\":1}", got);
    const st = try std.Io.Dir.cwd().statFile(io, path, .{});
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
}

test "parseEvery" {
    try testing.expectEqual(@as(u64, 300_000), try parseEvery("5m"));
    try testing.expectEqual(@as(u64, 30_000), try parseEvery("30s"));
    try testing.expectEqual(@as(u64, 7_200_000), try parseEvery("2h"));
    try testing.expectEqual(@as(u64, 86_400_000), try parseEvery("1d"));
    try testing.expectEqual(@as(u64, 1500), try parseEvery("1500ms"));
    for ([_][]const u8{ "", "5", "m", "5x", "500ms", "0s", "-1m", "99999999999999d" }) |s|
        try testing.expectError(error.InvalidDuration, parseEvery(s));
}

test "scheduler emits schedule.<name> on the loop timer and drives actions" {
    var loop = try events.loop.Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try events.Bus.init(testing.allocator, .{});
    defer bus.deinit();
    try bus.attach(&loop);
    const rules = [_]config.Action{.{ .name = "tick", .on = "schedule.fast", .instance = "cron", .command = &.{ "run", "${event.source}" } }};
    var d = try Dispatcher.init(testing.allocator, &rules);
    defer d.deinit(testing.allocator);
    var col: Collect = .{};
    var router = Router.init(testing.allocator, &d, .{ .ctx = &col, .on_plan = Collect.onPlan });
    defer router.deinit();
    try bus.subscribe(router.subscriber());
    var sched = Scheduler.init(testing.allocator, &loop, &bus);
    defer sched.stop();
    // Bypass parseEvery's 1s floor for test speed.
    try sched.start(&.{.{ .name = "fast", .every_ms = 10 }});
    const t0 = events.loop.nowNs();
    while (col.n < 3 and events.loop.nowNs() - t0 < 10 * std.time.ns_per_s) _ = try loop.poll({}, 100);
    try testing.expect(col.n >= 3);
    try testing.expectEqualStrings("tick", col.names[0]);
    try testing.expectEqualStrings("schedule", std.mem.sliceTo(&col.argv1[0], 0));
    try testing.expectError(error.InvalidSchedule, sched.start(&.{.{ .name = "bad name", .every_ms = 10 }}));
}

test {
    std.testing.refAllDecls(@This());
}
