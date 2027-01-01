//! Card dx-env: `pelican term <instance> [proc] [-- cmd...]`, an
//! interactive terminal in an instance (feature `pty`).
//!
//! Two connections: one streams `proc.attach` (the pty's output goes
//! straight to this terminal), the other carries `proc.input` (keys, read
//! in raw mode by a second thread) and `proc.resize` (the local window
//! size, checked between reads). The process ending ends the command with
//! its exit code; Ctrl-] detaches (the process runs on).
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");
const root = @import("root.zig");
const Client = root.Client;
/// `pelican peck live` / `allow` (shares the helpers below).
pub const live = @import("live.zig");

const usage = "pelican term <name> [<proc>] [-- <command> [args...]]";
/// Ctrl-]: detach.
const detach_key: u8 = 0x1d;

pub fn connect(ctx: *Ctx, a: std.mem.Allocator) !?Client {
    const socks = try root.socketCandidates(a, ctx.env);
    var denied: ?[]const u8 = null;
    var rej: Client.Rejection = .{};
    for (socks) |s| {
        return Client.connectWith(ctx.io, s, &rej) catch |e| switch (e) {
            error.DaemonNotRunning => continue,
            error.PermissionDenied => {
                if (denied == null) denied = s;
                continue;
            },
            error.PeerRejected => {
                try ctx.err.print("pelican term: the daemon at {s} rejected this process: {s}\n", .{ s, rej.message() });
                return null;
            },
            else => {
                try ctx.err.print("pelican term: talking to the daemon at {s}: {s}\n", .{ s, @errorName(e) });
                return null;
            },
        };
    }
    try root.explainNoDaemon(ctx, a, socks[0], denied);
    return null;
}

pub const Size = struct { rows: u16, cols: u16 };

pub fn winSize(fd: i32) ?Size {
    var ws: std.posix.winsize = undefined;
    if (linux.errno(linux.ioctl(fd, linux.T.IOCGWINSZ, @intFromPtr(&ws))) != .SUCCESS or ws.row == 0 or ws.col == 0) return null;
    return .{ .rows = @min(ws.row, 1000), .cols = @min(ws.col, 1000) };
}

pub const Raw = struct {
    saved: linux.termios,
    pub fn enter() ?Raw {
        var t: linux.termios = undefined;
        if (linux.errno(linux.tcgetattr(0, &t)) != .SUCCESS) return null;
        const saved = t;
        // cfmakeraw
        t.iflag.IGNBRK = false;
        t.iflag.BRKINT = false;
        t.iflag.PARMRK = false;
        t.iflag.ISTRIP = false;
        t.iflag.INLCR = false;
        t.iflag.IGNCR = false;
        t.iflag.ICRNL = false;
        t.iflag.IXON = false;
        t.oflag.OPOST = false;
        t.lflag.ECHO = false;
        t.lflag.ECHONL = false;
        t.lflag.ICANON = false;
        t.lflag.ISIG = false;
        t.lflag.IEXTEN = false;
        t.cflag.PARENB = false;
        t.cflag.CSIZE = .CS8;
        t.cc[@intFromEnum(linux.V.MIN)] = 1;
        t.cc[@intFromEnum(linux.V.TIME)] = 0;
        if (linux.errno(linux.tcsetattr(0, .NOW, &t)) != .SUCCESS) return null;
        return .{ .saved = saved };
    }
    pub fn leave(r: *const Raw) void {
        _ = linux.tcsetattr(0, .NOW, &r.saved);
    }
};

pub const Input = struct {
    c: *Client,
    gpa: std.mem.Allocator,
    inst: []const u8,
    proc: []const u8,
    /// The attach connection: shut down to detach.
    attach_fd: i32,
    tty: bool,
    detached: std.atomic.Value(bool) = .init(false),
    /// The local end going away (EOF, HUP, a lost daemon) only detaches:
    /// the process gets no end of input and runs on (`pelican peck live`).
    detach_only: bool = false,
    /// With `detach_only`: the daemon connection was lost.
    lost: std.atomic.Value(bool) = .init(false),
    /// With `detach_only`: the window size already sent.
    sent_size: ?Size = null,
    /// Set by the owner to end the thread before joining it.
    stop: std.atomic.Value(bool) = .init(false),
    in_fd: i32 = 0,

    fn detach(in: *Input) void {
        in.detached.store(true, .release);
        _ = linux.shutdown(in.attach_fd, linux.SHUT.RDWR);
    }

    fn send(in: *Input, a: std.mem.Allocator, data: []const u8, eof: bool) bool {
        var o = protocol.Obj.init(a);
        o.str(a, "instance", in.inst) catch return false;
        o.str(a, "proc", in.proc) catch return false;
        const enc = std.base64.standard.Encoder;
        const buf = a.alloc(u8, enc.calcSize(data.len)) catch return false;
        o.str(a, "data", enc.encode(buf, data)) catch return false;
        if (eof) o.boolean(a, "eof", true) catch return false;
        const r = in.c.call(a, .proc_input, o.value()) catch return false;
        return r.@"error" == null;
    }

    pub fn resize(in: *Input, a: std.mem.Allocator, rows: u16, cols: u16) void {
        var o = protocol.Obj.init(a);
        o.str(a, "instance", in.inst) catch return;
        o.str(a, "proc", in.proc) catch return;
        o.int(a, "rows", rows) catch return;
        o.int(a, "cols", cols) catch return;
        _ = in.c.call(a, .proc_resize, o.value()) catch {};
    }

    /// Monotonic milliseconds.
    fn nowMs() i64 {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
    }

    pub fn run(in: *Input) void {
        if (in.detach_only) return in.runDetachOnly();
        var last = if (in.tty) winSize(0) else null;
        var buf: [4096]u8 = undefined;
        // The input connection carries nothing while nobody types: ping it
        // well inside the daemon's idle_connection_ms, or the daemon closes
        // it and the session ends mid-run.
        var last_call = nowMs();
        while (true) {
            var ar = std.heap.ArenaAllocator.init(in.gpa);
            defer ar.deinit();
            const a = ar.allocator();
            if (in.tty) if (winSize(0)) |ws| if (last == null or ws.rows != last.?.rows or ws.cols != last.?.cols) {
                last = ws;
                in.resize(a, ws.rows, ws.cols);
            };
            var pfd = [1]linux.pollfd{.{ .fd = 0, .events = linux.POLL.IN, .revents = 0 }};
            const pr = linux.poll(&pfd, 1, 250);
            if (linux.errno(pr) != .SUCCESS or pr == 0) {
                if (nowMs() - last_call >= keepalive_ms) {
                    _ = in.c.call(a, .ping, protocol.Obj.init(a).value()) catch {};
                    last_call = nowMs();
                }
                continue;
            }
            last_call = nowMs();
            const n = linux.read(0, &buf, buf.len);
            if (linux.errno(n) == .INTR) continue;
            if (linux.errno(n) != .SUCCESS or n == 0) {
                // Local end of input: the terminal gets its EOF, then this
                // side only waits for the process.
                _ = in.send(a, "", true);
                return;
            }
            const data = buf[0..n];
            if (in.tty) if (std.mem.indexOfScalar(u8, data, detach_key)) |k| {
                if (k > 0) _ = in.send(a, data[0..k], false);
                in.detached.store(true, .release);
                _ = linux.shutdown(in.attach_fd, linux.SHUT.RDWR);
                return;
            };
            if (!in.send(a, data, false)) return;
        }
    }

    /// One `proc.input`: how many bytes of `data` the pty took now.
    /// error.Refused: the daemon said no (the process has ended).
    fn sendSome(in: *Input, a: std.mem.Allocator, data: []const u8) !usize {
        var o = protocol.Obj.init(a);
        try o.str(a, "instance", in.inst);
        try o.str(a, "proc", in.proc);
        const enc = std.base64.standard.Encoder;
        try o.str(a, "data", enc.encode(try a.alloc(u8, enc.calcSize(data.len)), data));
        const r = try in.c.call(a, .proc_input, o.value());
        if (r.@"error" != null) return error.Refused;
        const written = protocol.getU64(r.result orelse return data.len, "written") orelse return data.len;
        return @intCast(@min(written, data.len));
    }

    /// `run` for `detach_only`. Bytes the pty has no room for yet wait here, so
    /// Ctrl-] is still read while the process is not reading.
    fn runDetachOnly(in: *Input) void {
        var last = in.sent_size;
        var buf: [16 * 1024]u8 = undefined;
        var len: usize = 0;
        var refused = false;
        var last_call = nowMs();
        while (!in.stop.load(.acquire)) {
            var ar = std.heap.ArenaAllocator.init(in.gpa);
            defer ar.deinit();
            const a = ar.allocator();
            if (in.tty) if (winSize(in.in_fd)) |ws| if (last == null or ws.rows != last.?.rows or ws.cols != last.?.cols) {
                last = ws;
                in.resize(a, ws.rows, ws.cols);
            };
            var stalled = false;
            if (len > 0) {
                const n = in.sendSome(a, buf[0..len]) catch |e| switch (e) {
                    // The attach stream reports how it ended.
                    error.Refused => blk: {
                        refused = true;
                        break :blk len;
                    },
                    else => return in.loseDaemon(),
                };
                std.mem.copyForwards(u8, buf[0 .. len - n], buf[n..len]);
                len -= n;
                stalled = len > 0;
                last_call = nowMs();
            } else if (nowMs() - last_call >= keepalive_ms) {
                _ = in.c.call(a, .ping, protocol.Obj.init(a).value()) catch return in.loseDaemon();
                last_call = nowMs();
            }
            var pfd = [1]linux.pollfd{.{ .fd = in.in_fd, .events = if (len < buf.len) linux.POLL.IN else 0, .revents = 0 }};
            const pr = linux.poll(&pfd, 1, if (stalled) 20 else 250);
            if (linux.errno(pr) != .SUCCESS or pr == 0) continue;
            if (pfd[0].revents & linux.POLL.IN == 0) return in.detach();
            const n = linux.read(in.in_fd, buf[len..].ptr, buf.len - len);
            if (linux.errno(n) == .INTR or linux.errno(n) == .AGAIN) continue;
            if (linux.errno(n) != .SUCCESS or n == 0) return in.detach();
            if (in.tty) if (std.mem.indexOfScalar(u8, buf[len..][0..n], detach_key)) |k| {
                if (len + k > 0 and !refused) _ = in.sendSome(a, buf[0 .. len + k]) catch {};
                return in.detach();
            };
            if (!refused) len += n;
        }
    }

    fn loseDaemon(in: *Input) void {
        // `stop` means the owner shut this connection down on purpose.
        if (in.stop.load(.acquire)) return;
        in.lost.store(true, .release);
        in.detach();
    }
};

/// Below every idle_connection_ms a deployment would plausibly set (default 60 s).
const keepalive_ms: i64 = 15_000;

pub fn onChunk(_: ?*anyopaque, m: protocol.Message) void {
    switch (m) {
        .chunk => |c| {
            var off: usize = 0;
            while (off < c.data.len) {
                const r = linux.write(1, c.data[off..].ptr, c.data.len - off);
                if (linux.errno(r) == .INTR) continue;
                if (linux.errno(r) != .SUCCESS) return;
                off += r;
            }
        },
        else => {},
    }
}

pub fn cmdTerm(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    const a = ctx.arena;
    var pos: std.ArrayList([]const u8) = .empty;
    var cmd: []const []const u8 = &.{};
    for (args, 0..) |x, i| {
        if (std.mem.eql(u8, x, "--")) {
            cmd = args[i + 1 ..];
            break;
        }
        if (std.mem.eql(u8, x, "--help") or std.mem.eql(u8, x, "-h")) {
            try ctx.out.print("usage: {s}\n", .{usage});
            return 0;
        }
        if (x.len > 0 and x[0] == '-') {
            try ctx.err.print("pelican term: unknown flag {s}\nusage: {s}\n", .{ x, usage });
            return 64;
        }
        try pos.append(a, x);
    }
    if (pos.items.len < 1 or pos.items.len > 2 or (pos.items.len == 2 and cmd.len > 0)) {
        try ctx.err.print("pelican term: bad arguments\nusage: {s}\n", .{usage});
        return 64;
    }
    const inst = pos.items[0];
    const tty = blk: {
        var t: linux.termios = undefined;
        break :blk linux.errno(linux.tcgetattr(0, &t)) == .SUCCESS;
    };
    var ca = (try connect(ctx, a)) orelse return 1;
    defer ca.close();
    var cb = (try connect(ctx, a)) orelse return 1;
    defer cb.close();
    var proc: []const u8 = if (pos.items.len == 2) pos.items[1] else "";
    if (proc.len == 0) {
        // A new terminal process.
        const ws = winSize(0) orelse winSize(1);
        var o = protocol.Obj.init(a);
        try o.str(a, "instance", inst);
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.REALTIME, &ts);
        const ms: u64 = @as(u64, @intCast(@max(0, ts.sec))) * 1000 + @as(u64, @intCast(@max(0, ts.nsec))) / 1_000_000;
        proc = try std.fmt.allocPrint(a, "term-{d}", .{ms % 100000});
        try o.str(a, "name", proc);
        const argv: []const []const u8 = if (cmd.len > 0) cmd else &.{"sh"};
        var arr: std.json.Array = .init(a);
        for (argv) |s| try arr.append(.{ .string = s });
        try o.put(a, "argv", .{ .array = arr });
        var t = protocol.Obj.init(a);
        try t.int(a, "rows", if (ws) |w| w.rows else 24);
        try t.int(a, "cols", if (ws) |w| w.cols else 80);
        try o.put(a, "pty", t.value());
        const r = try ca.call(a, .proc_start, o.value());
        if (r.@"error") |e| {
            try ctx.err.print("pelican term: {s} ({s})\n", .{ e.message, e.code });
            return 1;
        }
    }
    try ctx.out.flush();
    if (tty) try ctx.err.print("[pelican term: {s}/{s}; Ctrl-] detaches]\r\n", .{ inst, proc });
    const raw = if (tty) Raw.enter() else null;
    defer if (raw) |*r| r.leave();
    var in: Input = .{ .c = &cb, .gpa = ctx.gpa, .inst = inst, .proc = proc, .attach_fd = ca.fd, .tty = tty };
    const th = try std.Thread.spawn(.{}, Input.run, .{&in});
    th.detach();
    var o = protocol.Obj.init(a);
    try o.str(a, "instance", inst);
    try o.str(a, "proc", proc);
    const r = ca.callStream(a, .proc_attach, o.value(), null, onChunk) catch |e| {
        if (raw) |*rr| rr.leave();
        if (in.detached.load(.acquire)) {
            try ctx.err.print("\r\n[pelican term: detached; reattach with: pelican term {s} {s}]\n", .{ inst, proc });
            return 0;
        }
        try ctx.err.print("\r\npelican term: {s}\n", .{@errorName(e)});
        return 1;
    };
    if (raw) |*rr| rr.leave();
    if (r.@"error") |e| {
        try ctx.err.print("pelican term: {s} ({s})\n", .{ e.message, e.code });
        return 1;
    }
    const res = r.result orelse return 0;
    const code = protocol.getU64(res, "exit_code") orelse 0;
    return @intCast(@min(code, 255));
}

test {
    _ = live;
}
