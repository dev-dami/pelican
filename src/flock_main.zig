//! flock CLI: `bench` (100k fiber demo), `run` (one agent task) and
//! `factory-demo` (plan -> do -> review pipeline on a mock model).
const std = @import("std");
const linux = std.os.linux;
const flock = @import("flock/root.zig");
const rtp = flock.rt;
const agent = flock.agent;

const N = 100_000;

fn worker(rt: *rtp.Runtime, c: *rtp.Chan(u32), i: u32) !void {
    try rt.sleep(std.time.ns_per_ms);
    try c.send(i);
}

fn collector(c: *rtp.Chan(u32), out: *u64) !void {
    var n: u64 = 0;
    while (n < N) : (n += 1) _ = (try c.recv()).?;
    out.* = n;
}

fn rssKb() u64 {
    var buf: [128]u8 = undefined;
    const r = linux.open("/proc/self/statm", .{}, 0);
    if (linux.errno(r) != .SUCCESS) return 0;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    const n = linux.read(fd, &buf, buf.len);
    var it = std.mem.tokenizeScalar(u8, buf[0..n], ' ');
    _ = it.next();
    const pages = std.fmt.parseInt(u64, it.next() orelse "0", 10) catch 0;
    return pages * 4;
}

fn write(fd: i32, s: []const u8) void {
    _ = linux.write(fd, s.ptr, s.len);
}

/// Write all of `s` to `fd`, finishing partial writes and retrying EINTR, and
/// report a write that cannot finish instead of dropping the output.
fn writeAll(fd: i32, s: []const u8) !void {
    var off: usize = 0;
    while (off < s.len) {
        const r = linux.write(fd, s.ptr + off, s.len - off);
        switch (linux.errno(r)) {
            .SUCCESS => {
                if (r == 0) return error.WriteFailed;
                off += r;
            },
            .INTR => {},
            else => return error.WriteFailed,
        }
    }
}

fn print(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeAll(1, s) catch return;
}

/// A warning on stderr, before anything has run.
fn warn(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeAll(2, s) catch return;
}

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch "error\n";
    write(2, s);
    linux.exit_group(2);
}

fn bench(gpa: std.mem.Allocator) !void {
    var rt = try rtp.Runtime.init(gpa, .{ .stack_size = 16 * 1024, .guard = false, .stack_cache = N });
    defer rt.deinit();
    var c = try rtp.Chan(u32).init(gpa, 1024);
    var got: u64 = 0;
    const t0 = rtp.nowNs();
    _ = try rt.spawn(collector, .{ &c, &got });
    for (0..N) |i| _ = try rt.spawn(worker, .{ &rt, &c, @as(u32, @intCast(i)) });
    try rt.run();
    const ms = (rtp.nowNs() - t0) / std.time.ns_per_ms;
    print("fibers={d} received={d} elapsed_ms={d} rss_kb={d}\n", .{ N, got, ms, rssKb() });
}

// ------------------------------------------------------------------- run

const RunOpts = struct {
    model: []const u8 = "mock",
    sandbox: ?[]const u8 = null,
    desktop: ?[]const u8 = null,
    script: ?[]const u8 = null,
    /// Tool commands (chosen by the model) run on this host: an explicit opt-out
    /// of the sandbox, with a warning and a system prompt that says so.
    unsafe_host: bool = false,
    task: []const u8 = "",
};

const RunJob = struct {
    rt: *rtp.Runtime,
    gpa: std.mem.Allocator,
    opts: RunOpts,
    err: ?anyerror = null,
};

fn runFiber(job: *RunJob) void {
    runInner(job) catch |e| {
        job.err = e;
    };
}

fn runInner(job: *RunJob) !void {
    const gpa = job.gpa;
    const rt = job.rt;
    const o = job.opts;

    var anth: agent.anthropic.Anthropic = undefined;
    var oai: agent.openai_compat.OpenAi = undefined;
    var mk: agent.mock.Mock = undefined;
    const mock_script = [_]agent.model.Response{
        .{ .blocks = &.{.{ .tool_use = .{ .id = "m1", .name = "shell", .input_json = "{\"command\":\"echo hello from the mock model\"}" } }}, .stop_reason = .tool_use },
        .{ .blocks = &.{.{ .text = "mock run finished" }} },
    };
    const model_override = try agent.util.getenv(gpa, "FLOCK_MODEL");
    var mdl: agent.model.Model = undefined;
    if (std.mem.eql(u8, o.model, "mock")) {
        var script: []const agent.model.Response = &mock_script;
        if (o.script) |path| {
            const text = (try agent.util.readFile(gpa, path, 1024 * 1024)) orelse fail("no script file {s}\n", .{path});
            script = agent.mock.parseScript(gpa, text) catch |e| fail("bad script {s}: {s}\n", .{ path, @errorName(e) });
        }
        mk = .{ .gpa = gpa, .script = script };
        mdl = mk.model();
    } else if (std.mem.eql(u8, o.model, "anthropic")) {
        const home = (try agent.util.getenv(gpa, "HOME")) orelse "";
        const keyfile = try std.fmt.allocPrint(gpa, "{s}/.config/flock/anthropic.key", .{home});
        const key = try agent.util.loadKey(gpa, "ANTHROPIC_API_KEY", keyfile);
        anth = .{ .rt = rt, .cfg = .{ .api_key = key } };
        if (model_override) |mo| anth.cfg.model = mo;
        mdl = anth.model();
    } else if (std.mem.eql(u8, o.model, "deepseek")) {
        const home = (try agent.util.getenv(gpa, "HOME")) orelse "";
        const keyfile = try std.fmt.allocPrint(gpa, "{s}/.config/flock/deepseek.key", .{home});
        const key = try agent.util.loadKey(gpa, "DEEPSEEK_API_KEY", keyfile);
        oai = .{ .rt = rt, .cfg = .{ .api_key = key } };
        if (model_override) |mo| oai.cfg.model = mo;
        mdl = oai.model();
    } else fail("unknown --model {s} (mock|anthropic|deepseek)\n", .{o.model});

    var pel: agent.sandbox.PelicanCli = undefined;
    var loc: agent.sandbox.Local = .{ .rt = rt };
    const sb = if (o.sandbox) |name| blk: {
        pel = .{ .rt = rt, .instance = name };
        break :blk pel.sandbox();
    } else loc.sandbox();

    const tool_list = if (o.desktop != null)
        try std.mem.concat(gpa, agent.tools.Tool, &.{ &agent.tools.builtin, &agent.tools.computer })
    else
        try gpa.dupe(agent.tools.Tool, &agent.tools.builtin);

    const out = try agent.loop.runAgent(rt, gpa, .{
        .model = mdl,
        .sandbox = sb,
        .tools = tool_list,
        .task = o.task,
        // The system text has to match where the tools really run: an agent told
        // it is sandboxed runs commands that are not.
        .system = if (o.sandbox != null)
            "You are an agent working in a sandbox. Use the tools, then answer concisely."
        else
            "You are an agent whose tools run DIRECTLY ON THE OPERATOR'S HOST, as their " ++
                "user, with NO sandbox or isolation: every command you run is real and " ++
                "unsandboxed. Prefer read-only commands, and answer concisely.",
        .desktop_name = o.desktop,
    });
    // The answer can be any length, so it does not share print()'s 1024-byte
    // buffer with the counters; a failed write is an error, not a silent drop.
    try writeAll(1, out.final_text);
    try writeAll(1, "\n");
    print("steps={d} input_tokens={d} output_tokens={d}\n", .{ out.steps, out.usage.input, out.usage.output });
}

fn run(gpa: std.mem.Allocator, argv: []const []const u8) !void {
    var o: RunOpts = .{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (std.mem.eql(u8, a, "--unsafe-host")) {
            o.unsafe_host = true;
        } else if (std.mem.eql(u8, a, "--model") or std.mem.eql(u8, a, "--sandbox") or std.mem.eql(u8, a, "--desktop") or std.mem.eql(u8, a, "--script")) {
            i += 1;
            if (i >= argv.len) fail("{s} needs a value\n", .{a});
            if (std.mem.eql(u8, a, "--model")) o.model = argv[i] else if (std.mem.eql(u8, a, "--sandbox")) o.sandbox = argv[i] else if (std.mem.eql(u8, a, "--desktop")) o.desktop = argv[i] else o.script = argv[i];
        } else if (o.task.len == 0) {
            o.task = a;
        } else fail("unexpected argument {s}\n", .{a});
    }
    if (o.task.len == 0) fail("usage: flock-agent run --model mock|anthropic|deepseek (--sandbox NAME | --unsafe-host) [--desktop NAME] [--script FILE] TASK\n", .{});
    // The builtin shell tool runs whatever the model asks for. Without a
    // sandbox that is this host, as this user, so refuse unless the operator
    // said out loud that they want it.
    if (o.sandbox == null and !o.unsafe_host) fail(
        "flock-agent run: refusing to run model-chosen commands on this host.\n" ++
            "  --sandbox NAME   run every tool command inside the Pelican instance NAME\n" ++
            "  --unsafe-host    run them here, as you, with no isolation (the model is told)\n",
        .{},
    );
    if (o.unsafe_host) warn(
        "flock-agent run: --unsafe-host: NOT SANDBOXED. Every command the model chooses runs on this host as you.\n",
        .{},
    );
    var rt = try rtp.Runtime.init(gpa, .{ .stack_size = 1024 * 1024 });
    defer rt.deinit();
    var job: RunJob = .{ .rt = &rt, .gpa = gpa, .opts = o };
    _ = try rt.spawn(runFiber, .{&job});
    try rt.run();
    if (job.err) |e| fail("run failed: {s}\n", .{@errorName(e)});
}

// --------------------------------------------------------------- factory

const Job = struct { id: u32, score: u32 };

const Plant = struct {
    model: agent.model.Model,
    arena_gpa: std.mem.Allocator,
    stage: []const u8,
    calls: u64 = 0,

    /// One model call per job per stage; the reply text length feeds the score.
    fn step(self: *Plant, job: Job) anyerror!Job {
        var arena = std.heap.ArenaAllocator.init(self.arena_gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const text = try std.fmt.allocPrint(a, "{s} job {d}", .{ self.stage, job.id });
        const blocks = try a.alloc(agent.model.Block, 1);
        blocks[0] = .{ .text = text };
        const msgs = try a.alloc(agent.model.Message, 1);
        msgs[0] = .{ .role = .user, .blocks = blocks };
        const resp = try self.model.complete(a, .{ .messages = msgs });
        self.calls += 1;
        return .{ .id = job.id, .score = job.score + @as(u32, @intCast(resp.blocks[0].text.len)) };
    }
};

const PlanSt = agent.factory.Station(Job, Job, Plant, Plant.step);

fn producer(c: *rtp.Chan(Job), n: u32) !void {
    for (0..n) |i| try c.send(.{ .id = @intCast(i), .score = 0 });
    c.close();
}

const Sink = struct { n: u32 = 0, sum: u64 = 0 };

fn sink(c: *rtp.Chan(Job), s: *Sink) !void {
    while (try c.recv()) |j| {
        s.n += 1;
        s.sum += j.score;
    }
}

fn factoryDemo(gpa: std.mem.Allocator) !void {
    const jobs = 1000;
    var rt = try rtp.Runtime.init(gpa, .{ .stack_size = 256 * 1024 });
    defer rt.deinit();
    var mk: agent.mock.Mock = .{
        .gpa = gpa,
        .script = &.{},
        .repeat = .{ .blocks = &.{.{ .text = "ok" }} },
        .record = false,
        .latency_ns = std.time.ns_per_ms, // pretend each model call takes 1 ms
        .rt = &rt,
    };
    var plan: Plant = .{ .model = mk.model(), .arena_gpa = gpa, .stage = "plan" };
    var do: Plant = .{ .model = mk.model(), .arena_gpa = gpa, .stage = "do" };
    var review: Plant = .{ .model = mk.model(), .arena_gpa = gpa, .stage = "review" };

    var line = agent.factory.Line.init(gpa);
    defer line.deinit();
    const c0 = try line.chan(Job, 64);
    const c1 = try line.chan(Job, 64);
    const c2 = try line.chan(Job, 64);
    const c3 = try line.chan(Job, 64);
    var s1: PlanSt = .{ .rt = &rt, .in = c0, .out = c1, .ctx = &plan, .lanes = 16 };
    var s2: PlanSt = .{ .rt = &rt, .in = c1, .out = c2, .ctx = &do, .lanes = 16 };
    var s3: PlanSt = .{ .rt = &rt, .in = c2, .out = c3, .ctx = &review, .lanes = 16 };
    var result: Sink = .{};

    const Root = struct {
        fn go(r: *rtp.Runtime, a: *PlanSt, b: *PlanSt, c: *PlanSt, in: *rtp.Chan(Job), out: *rtp.Chan(Job), res: *Sink) !void {
            try agent.factory.Line.startAll(.{ a, b, c });
            _ = try r.spawn(producer, .{ in, @as(u32, jobs) });
            const st = try r.spawn(sink, .{ out, res });
            if (try r.join(st)) |e| return e;
            try agent.factory.Line.waitAll(.{ a, b, c });
        }
    };
    const t0 = rtp.nowNs();
    const root = try rt.spawn(Root.go, .{ &rt, &s1, &s2, &s3, c0, c3, &result });
    try rt.run();
    // run() returns cleanly only once every fiber is finished, so the root's
    // result is available here: a failed start must not look like a demo.
    if (try rt.join(root)) |e| return e;
    const el = rtp.nowNs() - t0;
    const per_s = @as(u64, result.n) * std.time.ns_per_s / @max(el, 1);
    print("jobs={d} stages=3 lanes=16 model_calls={d} jobs_per_s={d} elapsed_ms={d} rss_kb={d}\n", .{
        result.n, plan.calls + do.calls + review.calls, per_s, el / std.time.ns_per_ms, rssKb(),
    });
}

pub fn main() !void {
    const gpa = std.heap.smp_allocator;
    const argv = try agent.util.args(gpa);
    const cmd = if (argv.len > 0) argv[0] else "bench";
    if (std.mem.eql(u8, cmd, "bench")) return bench(gpa);
    if (std.mem.eql(u8, cmd, "run")) return run(gpa, argv[1..]);
    if (std.mem.eql(u8, cmd, "factory-demo")) return factoryDemo(gpa);
    fail("usage: flock-agent bench | run ... | factory-demo\n", .{});
}
