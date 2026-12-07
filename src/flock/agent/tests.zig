const std = @import("std");
const linux = std.os.linux;
const rtp = @import("../rt/root.zig");
const Runtime = rtp.Runtime;
const model = @import("model.zig");
const mock = @import("mock.zig");
const sandbox = @import("sandbox.zig");
const tools = @import("tools.zig");
const loop = @import("loop.zig");
const factory = @import("factory.zig");
const anthropic = @import("anthropic.zig");
const openai = @import("openai_compat.zig");
const gpa = std.testing.allocator;
const ms = std.time.ns_per_ms;

fn harness(comptime body: fn (*Runtime) anyerror!void) !void {
    var rt = try Runtime.init(gpa, .{ .stack_size = 1024 * 1024 });
    defer rt.deinit();
    var result: ?anyerror = null;
    const W = struct {
        fn go(r: *Runtime, out: *?anyerror) void {
            body(r) catch |e| {
                out.* = e;
            };
        }
    };
    _ = try rt.spawn(W.go, .{ &rt, &result });
    try rt.run();
    if (result) |e| return e;
}

fn use(id: []const u8, cmd_json: []const u8) model.Block {
    return .{ .tool_use = .{ .id = id, .name = "shell", .input_json = cmd_json } };
}

fn tmpPath(buf: []u8, tag: []const u8) []u8 {
    return std.fmt.bufPrint(buf, "/tmp/flock-agent-test-{d}-{s}", .{ linux.getpid(), tag }) catch unreachable;
}

fn unlinkPath(p: []const u8) void {
    var b: [256]u8 = undefined;
    const z = std.fmt.bufPrintZ(&b, "{s}", .{p}) catch return;
    _ = linux.unlink(z.ptr);
}

test "tool loop runs shell and returns final text" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const script = [_]model.Response{
                .{ .blocks = &.{use("t1", "{\"command\":\"echo hello-from-shell\"}")}, .stop_reason = .tool_use, .usage = .{ .input = 10, .output = 5 } },
                .{ .blocks = &.{.{ .text = "all done" }}, .usage = .{ .input = 20, .output = 3 } },
            };
            var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
            defer mk.deinit();
            var local: sandbox.Local = .{ .rt = rt };
            const out = try loop.runAgent(rt, gpa, .{
                .model = mk.model(),
                .sandbox = local.sandbox(),
                .tools = &tools.builtin,
                .task = "say hello",
            });
            defer out.deinit(gpa);
            try std.testing.expectEqualStrings("all done", out.final_text);
            try std.testing.expectEqual(@as(u32, 2), out.steps);
            try std.testing.expectEqual(@as(u64, 30), out.usage.input);
            try std.testing.expectEqual(@as(usize, 2), mk.requests.items.len);
            try std.testing.expect(std.mem.indexOf(u8, mk.requests.items[1], "hello-from-shell") != null);
        }
    }.f);
}

test "two tool_use blocks run concurrently in one result message" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const script = [_]model.Response{
                .{ .blocks = &.{ use("a", "{\"command\":\"sleep 0.3\"}"), use("b", "{\"command\":\"sleep 0.3\"}") }, .stop_reason = .tool_use },
                .{ .blocks = &.{.{ .text = "ok" }} },
            };
            var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
            defer mk.deinit();
            var local: sandbox.Local = .{ .rt = rt };
            const t0 = rtp.nowNs();
            const out = try loop.runAgent(rt, gpa, .{ .model = mk.model(), .sandbox = local.sandbox(), .tools = &tools.builtin, .task = "x" });
            defer out.deinit(gpa);
            const el = rtp.nowNs() - t0;
            try std.testing.expect(el >= 280 * ms);
            try std.testing.expect(el < 500 * ms);
            // one user message with both results
            const j = mk.requests.items[1];
            try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, j, "\"type\":\"tool_result\""));
            try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, j, "\"role\":\"user\""));
        }
    }.f);
}

test "checkpoint resume after abort mid-run" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var pb: [128]u8 = undefined;
            const ckpt = tmpPath(&pb, "ckpt.json");
            var cb: [128]u8 = undefined;
            const counter = tmpPath(&cb, "counter");
            unlinkPath(ckpt);
            unlinkPath(counter);
            defer unlinkPath(ckpt);
            defer unlinkPath(counter);
            var cmd_buf: [200]u8 = undefined;
            const cmd = try std.fmt.bufPrint(&cmd_buf, "{{\"command\":\"echo x >> {s}\"}}", .{counter});

            var local: sandbox.Local = .{ .rt = rt };
            // Run 1: the script ends after step 1, so step 2 fails (the abort).
            {
                const script = [_]model.Response{.{ .blocks = &.{use("t1", cmd)}, .stop_reason = .tool_use }};
                var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
                defer mk.deinit();
                const r = loop.runAgent(rt, gpa, .{ .model = mk.model(), .sandbox = local.sandbox(), .tools = &tools.builtin, .task = "go", .checkpoint_path = ckpt });
                try std.testing.expectError(error.ScriptExhausted, r);
            }
            // Run 2: resumes from the checkpoint, does not repeat step 1.
            const script = [_]model.Response{.{ .blocks = &.{.{ .text = "resumed" }} }};
            var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
            defer mk.deinit();
            const out = try loop.runAgent(rt, gpa, .{ .model = mk.model(), .sandbox = local.sandbox(), .tools = &tools.builtin, .task = "go", .checkpoint_path = ckpt });
            defer out.deinit(gpa);
            try std.testing.expectEqualStrings("resumed", out.final_text);
            try std.testing.expectEqual(@as(u32, 2), out.steps);
            // first request of run 2 already holds user, assistant, tool_result
            try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, mk.requests.items[0], "\"role\":\"user\""));
            try std.testing.expect(std.mem.indexOf(u8, mk.requests.items[0], "\"role\":\"assistant\"") != null);
            const c = (try @import("util.zig").readFile(gpa, counter, 1024)).?;
            defer gpa.free(c);
            try std.testing.expectEqualStrings("x\n", c);
            // finished checkpoint resumes straight to the answer
            var mk3: mock.Mock = .{ .gpa = gpa, .script = &.{} };
            defer mk3.deinit();
            const again = try loop.runAgent(rt, gpa, .{ .model = mk3.model(), .sandbox = local.sandbox(), .tools = &tools.builtin, .task = "go", .checkpoint_path = ckpt });
            defer again.deinit(gpa);
            try std.testing.expectEqualStrings("resumed", again.final_text);
            try std.testing.expectEqual(@as(u64, 0), mk3.calls);
        }
    }.f);
}

const Flaky = struct {
    var attempts: u32 = 0;
    var succeed_at: u32 = 0;
    fn run() !void {
        attempts += 1;
        if (attempts < succeed_at) return error.Boom;
    }
};

test "supervisor restarts a failing fiber then gives up" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const pol: factory.Policy = .{ .max_restarts = 3, .window_ns = 10 * std.time.ns_per_s, .backoff_ns = 2 * ms, .max_backoff_ns = 8 * ms };
            // recovers on the 3rd attempt
            Flaky.attempts = 0;
            Flaky.succeed_at = 3;
            try factory.supervise(rt, pol, Flaky.run, .{});
            try std.testing.expectEqual(@as(u32, 3), Flaky.attempts);
            // never recovers: first run + 3 restarts, then TooManyRestarts
            Flaky.attempts = 0;
            Flaky.succeed_at = 1000;
            const t0 = rtp.nowNs();
            try std.testing.expectError(error.TooManyRestarts, factory.supervise(rt, pol, Flaky.run, .{}));
            try std.testing.expectEqual(@as(u32, 4), Flaky.attempts);
            // backoff 2 + 4 + 8 ms between attempts
            try std.testing.expect(rtp.nowNs() - t0 >= 14 * ms);
        }
    }.f);
}

test "supervisor stops on cancel" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const S = struct {
                fn forever(r: *Runtime) !void {
                    try r.sleep(60 * std.time.ns_per_s);
                }
                fn sup(r: *Runtime, out: *?anyerror) void {
                    factory.supervise(r, .{}, forever, .{r}) catch |e| {
                        out.* = e;
                    };
                }
            };
            var res: ?anyerror = null;
            const t = try rt.spawn(S.sup, .{ rt, &res });
            try rt.sleep(5 * ms);
            rt.cancel(t);
            _ = try rt.join(t);
            try std.testing.expectEqual(@as(anyerror, error.Cancelled), res.?);
        }
    }.f);
}

const Doubler = struct {
    fn h(_: *Doubler, x: u32) anyerror!u32 {
        try rtp.get().sleep(100_000); // 0.1 ms of "work"
        return x * 2;
    }
};
const DoublerStation = factory.Station(u32, u32, Doubler, Doubler.h);

test "station with 4 lanes processes 1000 items and propagates close" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var line = factory.Line.init(gpa);
            defer line.deinit();
            const in = try line.chan(u32, 16);
            const out = try line.chan(u32, 16);
            var d: Doubler = .{};
            var st: DoublerStation = .{ .rt = rt, .in = in, .out = out, .ctx = &d, .lanes = 4 };
            try factory.Line.startAll(.{&st});
            const P = struct {
                fn produce(c: *rtp.Chan(u32)) !void {
                    for (0..1000) |i| try c.send(@intCast(i));
                    c.close();
                }
            };
            _ = try rt.spawn(P.produce, .{in});
            var sum: u64 = 0;
            var n: u32 = 0;
            while (try out.recv()) |v| {
                sum += v;
                n += 1;
            }
            try std.testing.expectEqual(@as(u32, 1000), n);
            try std.testing.expectEqual(@as(u64, 999 * 1000), sum); // 2 * (0..999)
            try factory.Line.waitAll(.{&st});
            try std.testing.expectEqual(@as(u64, 1000), st.processed);
        }
    }.f);
}

const sample_req: model.Request = .{
    .system = "sys",
    .max_tokens = 100,
    .messages = &.{
        .{ .role = .user, .blocks = &.{.{ .text = "hi" }} },
        .{ .role = .assistant, .blocks = &.{.{ .tool_use = .{ .id = "t1", .name = "shell", .input_json = "{\"command\":\"ls\"}" } }} },
        .{ .role = .user, .blocks = &.{.{ .tool_result = .{ .tool_use_id = "t1", .content = "out", .image = "QUJD" } }} },
    },
    .tools = &.{.{ .name = "shell", .description = "d", .input_schema_json = "{\"type\":\"object\"}" }},
};

test "anthropic request body snapshot" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const body = try anthropic.buildBody(arena.allocator(), .{ .api_key = "k" }, sample_req);
    try std.testing.expectEqualStrings(
        \\{"model":"claude-opus-5-5","max_tokens":100,"system":"sys","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"shell","input":{"command":"ls"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"out"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"QUJD"}}]}]}],"tools":[{"name":"shell","description":"d","input_schema":{"type":"object"}}],"fallbacks":"default"}
    , body);
    // key never in the body
    try std.testing.expect(std.mem.indexOf(u8, body, "\"k\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, body, "temperature") == null);
}

test "openai-compatible request body snapshot" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const body = try openai.buildBody(arena.allocator(), .{ .api_key = "k", .model = "deepseek-chat" }, sample_req);
    try std.testing.expectEqualStrings(
        \\{"model":"deepseek-chat","max_tokens":100,"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"},{"role":"assistant","content":null,"tool_calls":[{"id":"t1","type":"function","function":{"name":"shell","arguments":"{\"command\":\"ls\"}"}}]},{"role":"tool","tool_call_id":"t1","content":"out"},{"role":"user","content":[{"type":"text","text":"(image)"},{"type":"image_url","image_url":{"url":"data:image/png;base64,QUJD"}}]}],"tools":[{"type":"function","function":{"name":"shell","description":"d","parameters":{"type":"object"}}}]}
    , body);
}

test "response parsing and refusal mapping" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const r1 = try anthropic.parseResponse(a, "{\"content\":[{\"type\":\"text\",\"text\":\"x\"},{\"type\":\"tool_use\",\"id\":\"i\",\"name\":\"shell\",\"input\":{\"command\":\"ls\"}}],\"stop_reason\":\"tool_use\",\"usage\":{\"input_tokens\":7,\"output_tokens\":9}}");
    try std.testing.expectEqual(model.StopReason.tool_use, r1.stop_reason);
    try std.testing.expectEqualStrings("{\"command\":\"ls\"}", r1.blocks[1].tool_use.input_json);
    try std.testing.expectEqual(@as(u64, 9), r1.usage.output);
    const r2 = try anthropic.parseResponse(a, "{\"content\":[],\"stop_reason\":\"refusal\"}");
    try std.testing.expectEqual(model.StopReason.refusal, r2.stop_reason);
    try std.testing.expectError(error.ApiError, anthropic.parseResponse(a, "{\"type\":\"error\",\"error\":{\"message\":\"x\"}}"));
    const r3 = try openai.parseResponse(a, "{\"choices\":[{\"message\":{\"content\":null,\"tool_calls\":[{\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"ls\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4}}");
    try std.testing.expectEqual(model.StopReason.tool_use, r3.stop_reason);
    try std.testing.expectEqualStrings("{\"command\":\"ls\"}", r3.blocks[0].tool_use.input_json);
}

test "neutral message json round trips" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const j = try model.messagesToJson(a, sample_req.messages);
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, j, .{});
    const back = try model.parseMessages(a, v);
    const j2 = try model.messagesToJson(a, back);
    try std.testing.expectEqualStrings(j, j2);
}
