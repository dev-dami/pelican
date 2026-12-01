// t_a2_agent_live.sh helper: run one turn with exactly src/agents' argv, env and home
// files, feed stdout through agents.Parser in 512-byte reads, print one line per event.
// usage: probe <claude|codex> <bin> <home> <base_url> <prompt> [session]
// Built with: zig build-exe --dep agents -Mroot=a2_agent_probe.zig -Magents=src/agents/root.zig
const std = @import("std");
const agents = @import("agents");

const Sink = struct {
    out: *std.Io.Writer,
    session: ?[]u8 = null,
    gpa: std.mem.Allocator,
    pub fn event(self: *Sink, e: agents.Event) !void {
        switch (e) {
            .session => |s| {
                try self.out.print("EV session {s}\n", .{s});
                if (self.session == null) self.session = try self.gpa.dupe(u8, s);
            },
            .text => |s| try self.out.print("EV text {d}B\n", .{s.len}),
            .text_delta => |s| try self.out.print("EV delta {d}B\n", .{s.len}),
            .tool_use => |u| try self.out.print("EV tool_use {s} {s}\n", .{ u.name, u.input }),
            .tool_result => |r| try self.out.print("EV tool_result err={} {d}B\n", .{ r.is_error, r.output.len }),
            .usage => |u| try self.out.print("EV usage in={d} out={d}\n", .{ u.input_tokens, u.output_tokens }),
            .result => |r| try self.out.print("EV result ok={} {s}\n", .{ r.ok, r.message }),
            .notice => |s| try self.out.print("EV notice {s}\n", .{s}),
            .progress => |s| try self.out.print("EV progress {s}\n", .{s}),
            .unknown => |s| try self.out.print("EV unknown {d}B\n", .{s.len}),
            .overlong => |n| try self.out.print("EV overlong {d}\n", .{n}),
        }
    }
};

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    var buf: [4096]u8 = undefined;
    var fw = std.Io.File.stdout().writer(io, &buf);
    const out = &fw.interface;
    const kind = agents.Kind.parse(args[1]).?;
    const spec: agents.TurnSpec = .{
        .kind = kind,
        .prompt = args[5],
        .session = if (args.len > 6) args[6] else null,
        .base_url = args[4],
        // PROBE_SANDBOXED=0 keeps codex's own sandbox (the limits_only case).
        .sandboxed = !std.mem.eql(u8, init.environ_map.get("PROBE_SANDBOXED") orelse "1", "0"),
        .max_turns = 4,
        .partial = true,
    };
    const pl = try agents.plan(a, spec, .{ .bin = args[2], .home = args[3] }, .{ .api_key = "sk-mock-not-real" });
    const home = try std.Io.Dir.cwd().openDir(io, args[3], .{});
    for (pl.files) |f| {
        if (std.fs.path.dirname(f.path)) |d| try home.createDirPath(io, d);
        const fh = try home.createFile(io, f.path, .{});
        defer fh.close(io);
        try fh.writeStreamingAll(io, f.contents);
    }
    var envmap = std.process.Environ.Map.init(a);
    try envmap.put("PATH", "/usr/local/bin:/usr/bin:/bin");
    for (pl.env) |v| try envmap.put(v.name, v.value);
    for (pl.argv) |s| try out.print("ARG {s}\n", .{s});
    try out.flush();
    var child = try std.process.spawn(io, .{
        .argv = pl.argv,
        .environ_map = &envmap,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    var p = try agents.Parser.init(init.gpa, agents.protocolOf(kind), agents.default_max_line);
    defer p.deinit();
    var sink: Sink = .{ .out = out, .gpa = a };
    var rb: [512]u8 = undefined; // small reads: exercise chunk boundaries
    while (true) {
        const n = child.stdout.?.readStreaming(io, &.{&rb}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        try p.feed(rb[0..n], &sink);
        try out.flush();
    }
    try p.finish(&sink);
    const term = try child.wait(io);
    try out.print("EXIT {any}\n", .{term});
    try out.flush();
    return 0;
}
