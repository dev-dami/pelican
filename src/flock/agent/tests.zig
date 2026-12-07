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

test "computer-use tools reject coordinates off the 1280x800 screen" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const script = [_]model.Response{
                .{ .blocks = &.{.{ .tool_use = .{ .id = "c1", .name = "click", .input_json = "{\"x\":1280,\"y\":10}" } }}, .stop_reason = .tool_use },
                .{ .blocks = &.{.{ .text = "done" }} },
            };
            var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
            defer mk.deinit();
            var local: sandbox.Local = .{ .rt = rt };
            const out = try loop.runAgent(rt, gpa, .{ .model = mk.model(), .sandbox = local.sandbox(), .tools = &tools.computer, .task = "x", .desktop_name = "nope" });
            defer out.deinit(gpa);
            try std.testing.expect(std.mem.indexOf(u8, mk.requests.items[1], "outside the 1280x800 screen") != null);
        }
    }.f);
}

test "mock script file parses" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const r = try mock.parseScript(arena.allocator(), "[{\"tools\":[{\"name\":\"shell\",\"input\":{\"command\":\"ls\"}}]},{\"text\":\"fin\"}]");
    try std.testing.expectEqual(@as(usize, 2), r.len);
    try std.testing.expectEqual(model.StopReason.tool_use, r[0].stop_reason);
    try std.testing.expectEqualStrings("{\"command\":\"ls\"}", r[0].blocks[0].tool_use.input_json);
    try std.testing.expectEqualStrings("fin", r[1].blocks[0].text);
}

/// Every `"image":"<b64>"` in a request's neutral JSON, decoded.
fn decodeImages(arena: std.mem.Allocator, json: []const u8) ![][]u8 {
    var list: std.ArrayList([]u8) = .empty;
    const key = "\"image\":\"";
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, json, pos, key)) |i| {
        const start = i + key.len;
        const end = std.mem.indexOfScalarPos(u8, json, start, '"') orelse return error.BadJson;
        const dec = std.base64.standard.Decoder;
        const buf = try arena.alloc(u8, try dec.calcSizeForSlice(json[start..end]));
        try dec.decode(buf, json[start..end]);
        try list.append(arena, buf);
        pos = end;
    }
    return list.items;
}

test "e2e: scripted agent drives a real foot terminal on desk1" {
    const flag = try @import("util.zig").getenv(gpa, "FLOCK_E2E");
    defer if (flag) |f| gpa.free(f);
    if (flag == null or !std.mem.eql(u8, flag.?, "1")) return error.SkipZigTest;
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var arena_s = std.heap.ArenaAllocator.init(gpa);
            defer arena_s.deinit();
            const arena = arena_s.allocator();
            const util = @import("util.zig");
            const text = (try util.readFile(arena, "contrib/desktop/e2e-script.json", 1 << 20)).?;
            const script = try mock.parseScript(arena, text);
            var mk: mock.Mock = .{ .gpa = gpa, .script = script };
            defer mk.deinit();
            var pel: sandbox.PelicanCli = .{ .rt = rt, .instance = "desk1" };
            // a clean slate: no file from an earlier run
            _ = try pel.exec(arena, &.{ "rm", "-f", "/workspace/e2e.txt" }, null);
            const tl = try std.mem.concat(arena, tools.Tool, &.{ &tools.builtin, &tools.computer });
            const out = try loop.runAgent(rt, gpa, .{
                .model = mk.model(),
                .sandbox = pel.sandbox(),
                .tools = tl,
                .task = "open a terminal and write flock-e2e-ok to /workspace/e2e.txt",
                .desktop_name = "desk1",
            });
            defer out.deinit(gpa);
            try std.testing.expectEqualStrings("e2e ok: terminal wrote flock-e2e-ok", out.final_text);
            try std.testing.expectEqual(@as(u32, @intCast(script.len)), out.steps);

            const imgs = try decodeImages(arena, mk.requests.items[mk.requests.items.len - 1]);
            try std.testing.expectEqual(@as(usize, 2), imgs.len);
            for (imgs) |png| {
                try std.testing.expect(png.len > 1000);
                try std.testing.expectEqualSlices(u8, "\x89PNG\r\n\x1a\n", png[0..8]);
            }
            // keep the final frame for the README
            try util.writeFileAtomic(gpa, "contrib/desktop/e2e.png", imgs[1]);

            const r = try pel.exec(arena, &.{ "cat", "/workspace/e2e.txt" }, null);
            try std.testing.expect(r.code == 0);
            try std.testing.expectEqualStrings("flock-e2e-ok\n", r.stdout);
        }
    }.f);
}

/// Models the daemon's `pelican exec`: the remote command's stdin is /dev/null,
/// so any stdin a tool passes is dropped.
const NoStdin = struct {
    inner: *sandbox.Local,
    saw_stdin: bool = false,
    pub fn exec(self: *NoStdin, arena: std.mem.Allocator, argv: []const []const u8, stdin: ?[]const u8) anyerror!rtp.proc.Result {
        if (stdin != null) self.saw_stdin = true;
        return self.inner.exec(arena, argv, null);
    }
};

fn runWriteFile(rt: *Runtime, sb: sandbox.Sandbox, arena: std.mem.Allocator, path: []const u8, content: []const u8) !tools.Output {
    var ctx: tools.ToolCtx = .{ .rt = rt, .arena = arena, .sandbox = sb };
    var jb: std.ArrayList(u8) = .empty;
    var w: std.Io.Writer.Allocating = .fromArrayList(arena, &jb);
    var jw: std.json.Stringify = .{ .writer = &w.writer };
    try jw.beginObject();
    try model.field(&jw, "path", path);
    try model.field(&jw, "content", content);
    try jw.endObject();
    const body = try w.toOwnedSlice();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{});
    return tools.write_file_tool.run(&ctx, v);
}

test "write_file delivers content without stdin (daemon exec has stdin=/dev/null), small and chunked" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var arena_s = std.heap.ArenaAllocator.init(gpa);
            defer arena_s.deinit();
            const arena = arena_s.allocator();
            var local: sandbox.Local = .{ .rt = rt };
            var ns: NoStdin = .{ .inner = &local };
            const sb = sandbox.Sandbox.init(NoStdin, &ns);
            var pb: [256]u8 = undefined;
            const dir = tmpPath(&pb, "wf");
            const path = try std.fmt.allocPrint(arena, "{s}/sub/file.txt", .{dir});
            defer {
                _ = local.exec(arena, &.{ "rm", "-rf", "--", dir }, null) catch {};
            }
            // Quotes, newlines, a dollar sign, a NUL and an emoji.
            const small = "it's \"quoted\"\n$HOME `x`\x00 \u{1F600} end";
            var out = try runWriteFile(rt, sb, arena, path, small);
            try std.testing.expect(!out.is_error);
            try std.testing.expect(!ns.saw_stdin);
            const got = (try @import("util.zig").readFile(arena, path, 1 << 20)).?;
            try std.testing.expectEqualStrings(small, got);
            // Larger than one argv chunk.
            const big = try arena.alloc(u8, 150 * 1024 + 7);
            for (big, 0..) |*b, i| b.* = if (i % 61 == 60) '\n' else @as(u8, @intCast(33 + (i *% 31) % 90));
            out = try runWriteFile(rt, sb, arena, path, big);
            try std.testing.expect(!out.is_error);
            try std.testing.expect(!ns.saw_stdin);
            const got2 = (try @import("util.zig").readFile(arena, path, 1 << 22)).?;
            try std.testing.expectEqualSlices(u8, big, got2);
            // Empty content truncates.
            out = try runWriteFile(rt, sb, arena, path, "");
            try std.testing.expect(!out.is_error);
            try std.testing.expectEqual(@as(usize, 0), (try @import("util.zig").readFile(arena, path, 1 << 20)).?.len);
        }
    }.f);
}

test "getInt rejects out-of-range and non-finite floats instead of panicking" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), "{\"a\":1e100,\"b\":-1e100,\"c\":12.0,\"d\":7}", .{});
    const o = model.getObj(v).?;
    try std.testing.expectEqual(@as(?i64, null), model.getInt(o, "a"));
    try std.testing.expectEqual(@as(?i64, null), model.getInt(o, "b"));
    try std.testing.expectEqual(@as(?i64, 12), model.getInt(o, "c"));
    try std.testing.expectEqual(@as(?i64, 7), model.getInt(o, "d"));
}

test "malformed tool input is wrapped, never written raw" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const msgs: []const model.Message = &.{.{ .role = .assistant, .blocks = &.{.{ .tool_use = .{ .id = "t", .name = "shell", .input_json = "{\"command\":\"ls" } }} }};
    const j = try model.messagesToJson(a, msgs);
    _ = try std.json.parseFromSliceLeaky(std.json.Value, a, j, .{});
    try std.testing.expect(std.mem.indexOf(u8, j, "_invalid_input") != null);
}

test "tool output clip keeps UTF-8 whole and the exit code" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var arena_s = std.heap.ArenaAllocator.init(gpa);
            defer arena_s.deinit();
            const arena = arena_s.allocator();
            var local: sandbox.Local = .{ .rt = rt };
            var ctx: tools.ToolCtx = .{ .rt = rt, .arena = arena, .sandbox = local.sandbox() };
            // 'a' then 3-byte characters, so the 30000th byte lands mid-character.
            const v = try std.json.parseFromSliceLeaky(std.json.Value, arena, "{\"command\":\"printf a; i=0; while [ $i -lt 20000 ]; do printf '\\u20ac'; i=$((i+1)); done; exit 3\"}", .{});
            const out = try tools.shell_tool.run(&ctx, v);
            try std.testing.expect(std.unicode.utf8ValidateSlice(out.text));
            try std.testing.expect(std.mem.indexOf(u8, out.text, "[truncated") != null);
            try std.testing.expect(std.mem.endsWith(u8, out.text, "[exit code 3]"));
            try std.testing.expect(out.is_error);
        }
    }.f);
}

test "startAll rolls back started stations when a later one fails; lanes=0 rejected" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var line = factory.Line.init(gpa);
            defer line.deinit();
            const in = try line.chan(u32, 4);
            const mid = try line.chan(u32, 4);
            const out = try line.chan(u32, 4);
            var d: Doubler = .{};
            var s1: DoublerStation = .{ .rt = rt, .in = in, .out = mid, .ctx = &d, .lanes = 2 };
            var s2: DoublerStation = .{ .rt = rt, .in = mid, .out = out, .ctx = &d, .lanes = 0 };
            try std.testing.expectError(error.NoLanes, factory.Line.startAll(.{ &s1, &s2 }));
            // s1's lanes were cancelled and joined: nothing of them is live.
            try std.testing.expectEqual(@as(usize, 1), rt.live); // only this root fiber
        }
    }.f);
}

test "waitAll returns a lane error instead of discarding it" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var line = factory.Line.init(gpa);
            defer line.deinit();
            const in = try line.chan(u32, 4);
            const out = try line.chan(u32, 4);
            var d: Doubler = .{};
            var st: DoublerStation = .{ .rt = rt, .in = in, .out = out, .ctx = &d, .lanes = 1 };
            try factory.Line.startAll(.{&st});
            // Closing `out` first makes the lane stop; an error from recv on a
            // cancelled lane is a lane error. Cancel the lane via the group.
            try rt.sleep(2 * ms);
            st.group.cancelAll();
            try std.testing.expectError(error.Cancelled, factory.Line.waitAll(.{&st}));
        }
    }.f);
}

test "openai refusal field maps to a refusal" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const r = try openai.parseResponse(arena.allocator(), "{\"choices\":[{\"message\":{\"content\":null,\"refusal\":\"no\"},\"finish_reason\":\"stop\"}]}");
    try std.testing.expectEqual(model.StopReason.refusal, r.stop_reason);
}

test "loadKey uses only the first line of the key file" {
    var pb: [256]u8 = undefined;
    const p = tmpPath(&pb, "key");
    const util = @import("util.zig");
    try util.writeFileAtomic(gpa, p, "  sk-first  \nsecond line\n");
    defer {
        unlinkPath(p);
    }
    const k = try util.loadKey(gpa, "FLOCK_TEST_NO_SUCH_ENV", p);
    defer gpa.free(k);
    try std.testing.expectEqualStrings("sk-first", k);
}

test "a max_tokens reply is an error, not a success" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            const script = [_]model.Response{
                .{ .blocks = &.{.{ .text = "cut off" }}, .stop_reason = .max_tokens },
            };
            var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
            defer mk.deinit();
            var local: sandbox.Local = .{ .rt = rt };
            try std.testing.expectError(error.MaxTokens, loop.runAgent(rt, gpa, .{
                .model = mk.model(),
                .sandbox = local.sandbox(),
                .tools = &tools.builtin,
                .task = "x",
            }));
        }
    }.f);
}

test "checkpoint with an out-of-range counter is BadCheckpoint, not a panic" {
    try harness(struct {
        fn f(rt: *Runtime) !void {
            var pb: [256]u8 = undefined;
            const p = tmpPath(&pb, "badck");
            defer unlinkPath(p);
            try @import("util.zig").writeFileAtomic(gpa, p, "{\"version\":1,\"steps\":1e100,\"messages\":[]}");
            const script = [_]model.Response{.{ .blocks = &.{.{ .text = "x" }} }};
            var mk: mock.Mock = .{ .gpa = gpa, .script = &script };
            defer mk.deinit();
            var local: sandbox.Local = .{ .rt = rt };
            try std.testing.expectError(error.BadCheckpoint, loop.runAgent(rt, gpa, .{
                .model = mk.model(),
                .sandbox = local.sandbox(),
                .tools = &tools.builtin,
                .task = "x",
                .checkpoint_path = p,
            }));
        }
    }.f);
}
