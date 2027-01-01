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

/// Modes a full-screen program may have turned on in the terminal: kitty
/// keyboard, modifyOtherKeys, alternate screen, mouse, focus reports,
/// bracketed paste, hidden cursor.
const restore_modes = "\x1b[<u\x1b[>4;0m\x1b[?1047l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1004l\x1b[?2004l\x1b[?25h";

const fatal_signals = [_]linux.SIG{ .HUP, .INT, .QUIT, .TERM };

/// What a fatal signal puts back (one raw terminal per process).
var on_fatal: struct { saved: linux.termios = undefined, out: i32 = -1 } = .{};

/// Runs on whatever thread got the signal, however stuck the others are.
fn fatalSignal(sig: linux.SIG) callconv(.c) void {
    _ = linux.tcsetattr(0, .NOW, &on_fatal.saved);
    if (on_fatal.out >= 0) _ = linux.write(on_fatal.out, restore_modes, restore_modes.len);
    // SA_RESETHAND: this ends the process as the signal would have.
    _ = linux.tkill(linux.gettid(), sig);
}

/// A second, non-blocking opening of a terminal or pipe (the shared one is
/// left as the shell has it); -1 = not one of those, or not openable.
fn reopenNonblock(fd: i32) i32 {
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st)) != .SUCCESS) return -1;
    const kind = st.mode & linux.S.IFMT;
    if (kind != linux.S.IFCHR and kind != linux.S.IFIFO) return -1;
    var b: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&b, "/proc/self/fd/{d}", .{fd}) catch return -1;
    const r = linux.open(path, .{ .ACCMODE = .WRONLY, .NONBLOCK = true, .NOCTTY = true, .CLOEXEC = true }, 0);
    return if (linux.errno(r) == .SUCCESS) @intCast(r) else -1;
}

pub fn writable(fd: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
    return linux.errno(linux.poll(&pfd, 1, 0)) == .SUCCESS and pfd[0].revents & linux.POLL.OUT != 0;
}

pub const Raw = struct {
    saved: linux.termios,
    /// Stdout when it is a terminal (for `restore_modes`), else -1.
    out: i32 = -1,
    caught: [fatal_signals.len]bool = @splat(false),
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
        var r: Raw = .{ .saved = saved };
        var probe: linux.termios = undefined;
        if (linux.errno(linux.tcgetattr(1, &probe)) == .SUCCESS) r.out = reopenNonblock(1);
        // Caught before raw mode starts: no signal finds it unguarded.
        on_fatal = .{ .saved = saved, .out = r.out };
        const act: linux.Sigaction = .{ .handler = .{ .handler = fatalSignal }, .mask = linux.sigemptyset(), .flags = linux.SA.RESETHAND };
        for (fatal_signals, &r.caught) |sig, *caught| {
            var old: linux.Sigaction = undefined;
            if (linux.errno(linux.sigaction(sig, null, &old)) != .SUCCESS or old.handler.handler != linux.SIG.DFL) continue;
            caught.* = linux.errno(linux.sigaction(sig, &act, null)) == .SUCCESS;
        }
        if (linux.errno(linux.tcsetattr(0, .NOW, &t)) != .SUCCESS) {
            r.leave();
            return null;
        }
        return r;
    }
    pub fn leave(r: *const Raw) void {
        _ = linux.tcsetattr(0, .NOW, &r.saved);
        const dfl: linux.Sigaction = .{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
        for (fatal_signals, r.caught) |sig, caught| {
            if (caught) _ = linux.sigaction(sig, &dfl, null);
        }
        on_fatal.out = -1;
        if (r.out >= 0) {
            _ = linux.write(r.out, restore_modes, restore_modes.len);
            _ = linux.close(r.out);
        }
    }
};

/// Finds a typed Ctrl-] in terminal input read in pieces: the byte, or the
/// CSI form a terminal sends once the program asked for it (kitty keyboard,
/// modifyOtherKeys). Inside a bracketed paste it is only data.
pub const Detach = struct {
    pasting: bool = false,
    /// The escape sequence being read.
    seq: [16]u8 = undefined,
    n: usize = 0,

    /// Where the key starts in `data` (what is before it is input), or null.
    pub fn find(d: *Detach, data: []const u8) ?usize {
        for (data, 0..) |c, i| {
            if (c == 0x1b) {
                d.seq[0] = c;
                d.n = 1;
                continue;
            }
            if (c == detach_key and !d.pasting) return i;
            if (d.n == 0) continue;
            if (d.n == d.seq.len or (d.n == 1 and c != '[')) {
                d.n = 0;
                continue;
            }
            d.seq[d.n] = c;
            d.n += 1;
            if (d.n == 2 or c < 0x40 or c > 0x7e) continue;
            const len = d.n;
            const body = d.seq[2..len];
            d.n = 0;
            if (std.mem.eql(u8, body, "200~")) {
                d.pasting = true;
            } else if (std.mem.eql(u8, body, "201~")) {
                d.pasting = false;
            } else if (!d.pasting and isDetachSequence(body)) return (i + 1) -| len;
        }
        return null;
    }

    /// "27;5;93~", or "93;<1+modifiers>u" with Ctrl alone (lock keys aside).
    fn isDetachSequence(body: []const u8) bool {
        if (std.mem.eql(u8, body, "27;5;93~")) return true;
        if (!std.mem.startsWith(u8, body, "93;") or body[body.len - 1] != 'u') return false;
        var mods = body[3 .. body.len - 1];
        if (std.mem.endsWith(u8, mods, ":1")) mods = mods[0 .. mods.len - 2];
        const m = std.fmt.parseInt(u16, mods, 10) catch return false;
        return m >= 1 and (m - 1) & ~@as(u16, 64 | 128) == 4;
    }
};

/// The record under process name `proc` now (`proc.list`); 0 = none.
pub fn procSerial(a: std.mem.Allocator, c: *Client, inst: []const u8, proc: []const u8) u64 {
    var o = protocol.Obj.init(a);
    o.str(a, "instance", inst) catch return 0;
    const r = c.call(a, .proc_list, o.value()) catch return 0;
    const rows = protocol.getField(r.result orelse return 0, "procs") orelse return 0;
    if (rows != .array) return 0;
    for (rows.array.items) |row| {
        if (std.mem.eql(u8, protocol.getStr(row, "name") orelse continue, proc)) return protocol.getU64(row, "serial") orelse 0;
    }
    return 0;
}

pub const Input = struct {
    c: *Client,
    gpa: std.mem.Allocator,
    inst: []const u8,
    proc: []const u8,
    /// The record attached to (0 = none known): input and resizes name it,
    /// so they never reach another process that took the name.
    serial: u64 = 0,
    /// The attach connection: shut down to detach.
    attach_fd: i32,
    tty: bool,
    detached: std.atomic.Value(bool) = .init(false),
    /// The local end going away (EOF, HUP, a lost daemon) only detaches:
    /// the process gets no end of input and runs on (`pelican peck live`).
    detach_only: bool = false,
    /// The daemon connection was lost.
    lost: std.atomic.Value(bool) = .init(false),
    /// The window size already sent.
    sent_size: ?Size = null,
    /// Set by the owner to end the thread before joining it.
    stop: std.atomic.Value(bool) = .init(false),
    in_fd: i32 = 0,
    /// Bytes read that the daemon would not take. Read only once `detached`
    /// is, or once the thread is joined.
    unsent: usize = 0,
    /// The thread has reported `unsent` itself. Read as `unsent` is.
    told: bool = false,
    /// Where it reports that.
    err_fd: i32 = 2,
    /// How long to wait before asking again after the daemon refused input
    /// before taking any byte (Claude had not woken yet, or its process had
    /// gone): a second, so a passing refusal is not a busy loop.
    retry_ms: i64 = 1000,

    fn detach(in: *Input) void {
        in.detached.store(true, .release);
        _ = linux.shutdown(in.attach_fd, linux.SHUT.RDWR);
    }

    fn params(in: *const Input, a: std.mem.Allocator) !protocol.Obj {
        var o = protocol.Obj.init(a);
        try o.str(a, "instance", in.inst);
        try o.str(a, "proc", in.proc);
        if (in.serial != 0) try o.int(a, "serial", in.serial);
        return o;
    }

    fn sendEof(in: *Input, a: std.mem.Allocator) void {
        var o = in.params(a) catch return;
        o.str(a, "data", "") catch return;
        o.boolean(a, "eof", true) catch return;
        _ = in.c.call(a, .proc_input, o.value()) catch {};
    }

    pub fn resize(in: *Input, a: std.mem.Allocator, rows: u16, cols: u16) void {
        var o = in.params(a) catch return;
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

    /// One `proc.input`: how many bytes of `data` the daemon took.
    /// error.Refused: it said no before taking any byte (Claude has not woken
    /// yet, or the process is about to be restarted); the bytes are still wanted.
    /// error.Gone: the process takes no more input, ever (it is gone, or its
    /// stdin is), so nothing more is sent.
    /// error.Unclear: any other refusal. The bytes may have been taken, so
    /// they cannot go again, and typing on past them would lose input.
    fn sendSome(in: *Input, a: std.mem.Allocator, data: []const u8) !usize {
        var o = try in.params(a);
        const enc = std.base64.standard.Encoder;
        const part = data[0..@min(data.len, send_max)];
        try o.str(a, "data", enc.encode(try a.alloc(u8, enc.calcSize(part.len)), part));
        const r = try in.c.call(a, .proc_input, o.value());
        if (r.@"error") |e| {
            if (beforeAnyByte(e.code)) return error.Refused;
            if (std.mem.eql(u8, e.code, protocol.code.not_found)) return error.Gone;
            return error.Unclear;
        }
        const written = protocol.getU64(r.result orelse return part.len, "written") orelse return part.len;
        return @intCast(@min(written, part.len));
    }

    /// Before a detach: what was typed goes to the daemon, which holds what
    /// the process has not read yet. Stops when no more is taken.
    fn flush(in: *Input, data: []const u8) void {
        var off: usize = 0;
        while (off < data.len) {
            var ar = std.heap.ArenaAllocator.init(in.gpa);
            defer ar.deinit();
            const n = in.sendSome(ar.allocator(), data[off..]) catch break;
            if (n == 0) break;
            off += n;
        }
        in.unsent += data.len - off;
    }

    /// For piped input, which may have no detach to be told at: the attach
    /// stays open for as long as the process runs.
    fn tellUnsent(in: *Input) void {
        if (in.unsent == 0 or !writable(in.err_fd)) return;
        var buf: [128]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "pelican term: {d} bytes were not sent: the process takes no more input.\r\n", .{in.unsent}) catch return;
        _ = linux.write(in.err_fd, line.ptr, line.len);
        in.told = true;
    }

    /// The input thread. Typed input is always read, however far behind the
    /// process is, so Ctrl-] is always seen.
    pub fn run(in: *Input) void {
        var last = in.sent_size;
        var pending: std.ArrayList(u8) = .empty;
        defer pending.deinit(in.gpa);
        var off: usize = 0;
        var key: Detach = .{};
        var refused = false;
        // Local input ended (`pelican term` passes that on).
        var ended = false;
        // When the daemon refused input for now: nothing goes again before
        // that, but typing is still read, so Ctrl-] is still seen at once.
        var again_at: ?i64 = null;
        // The input connection carries nothing while nobody types: ping it
        // well inside the daemon's idle_connection_ms, or the daemon closes
        // it and the session ends mid-run.
        var last_call = nowMs();
        while (!in.stop.load(.acquire)) {
            var ar = std.heap.ArenaAllocator.init(in.gpa);
            defer ar.deinit();
            const a = ar.allocator();
            if (in.tty) if (winSize(in.in_fd)) |ws| if (last == null or ws.rows != last.?.rows or ws.cols != last.?.cols) {
                last = ws;
                in.resize(a, ws.rows, ws.cols);
            };
            var wait: i32 = 250;
            if (off < pending.items.len and (again_at == null or nowMs() >= again_at.?)) {
                again_at = null;
                if (in.sendSome(a, pending.items[off..])) |n| {
                    off += n;
                    wait = if (n > 0) 0 else 20;
                } else |e| switch (e) {
                    // It said no before taking any byte: the bytes stay, in
                    // order, and go again after a pause instead of being
                    // dropped.
                    error.Refused => again_at = nowMs() + in.retry_ms,
                    // From here on input is read only to be counted.
                    error.Gone => {
                        refused = true;
                        in.unsent += pending.items.len - off;
                        off = pending.items.len;
                    },
                    // A lost daemon, or an answer that does not say whether
                    // the bytes arrived: the user sees the session end, and
                    // attaches again to see what got there.
                    else => {
                        // The request in flight may have been taken; what is
                        // queued behind it was not.
                        off += @min(pending.items.len - off, send_max);
                        in.loseDaemon();
                        break;
                    },
                }
                last_call = nowMs();
                if (off == pending.items.len) {
                    pending.clearRetainingCapacity();
                    off = 0;
                    wait = 250;
                } else if (off >= send_max) {
                    pending.replaceRangeAssumeCapacity(0, off, &.{});
                    off = 0;
                }
            } else if (ended and off == pending.items.len) {
                // The end of input goes once what was held has been taken.
                if (!refused) return in.sendEof(a);
                if (!in.tty) in.tellUnsent();
                return;
            } else if (nowMs() - last_call >= keepalive_ms) {
                _ = in.c.call(a, .ping, protocol.Obj.init(a).value()) catch {
                    in.loseDaemon();
                    break;
                };
                last_call = nowMs();
            }
            // Wakes in time for the next attempt, and no later than a ping.
            if (again_at) |t| wait = @intCast(@max(1, @min(wait, t - nowMs())));
            // Piped input waits for room; typed input never does, so that
            // Ctrl-] is always seen.
            const held = pending.items.len - off;
            const room = !ended and (in.tty or held < @as(usize, if (again_at != null) held_max else send_max));
            var pfd = [1]linux.pollfd{.{ .fd = if (room) in.in_fd else -1, .events = linux.POLL.IN, .revents = 0 }};
            const pr = linux.poll(&pfd, 1, wait);
            if (linux.errno(pr) != .SUCCESS or pr == 0) continue;
            var buf: [16 * 1024]u8 = undefined;
            var n: usize = 0;
            if (pfd[0].revents & linux.POLL.IN != 0) {
                n = linux.read(in.in_fd, &buf, buf.len);
                if (linux.errno(n) == .INTR or linux.errno(n) == .AGAIN) continue;
                if (linux.errno(n) != .SUCCESS) n = 0;
            }
            if (n == 0) {
                if (!in.detach_only) {
                    ended = true;
                    continue;
                }
                in.flush(pending.items[off..]);
                return in.detach();
            }
            const typed = if (in.tty) key.find(buf[0..n]) else null;
            const got = buf[0 .. typed orelse n];
            if (refused) in.unsent += got.len else pending.appendSlice(in.gpa, got) catch return in.loseDaemon();
            if (typed != null) {
                in.flush(pending.items[off..]);
                return in.detach();
            }
            // While the daemon refuses it, what is typed cannot pile up without
            // end, and leaving it unread would lose Ctrl-] too: the session
            // ends, and says how much was not sent.
            if (in.tty and again_at != null and pending.items.len - off >= held_max) {
                in.unsent = pending.items.len - off;
                return in.detach();
            }
        }
        // The owner stopped the thread, as the process's exit does: what is
        // still queued never left here.
        if (in.stop.load(.acquire)) in.unsent += pending.items.len - off;
    }

    fn loseDaemon(in: *Input) void {
        // `stop` means the owner shut this connection down on purpose.
        if (in.stop.load(.acquire)) return;
        in.lost.store(true, .release);
        in.detach();
    }
};

/// Most input bytes in one request.
const send_max = 16 * 1024;

/// Most typed bytes held while the daemon is refusing them: as much as a slow
/// process would have waiting, so a refusal cannot grow the client without end.
const held_max = 256 * 1024;

/// Whether the daemon answers `code` before it takes any of the bytes, so the
/// same bytes may be sent again. `invalid_state` is what may pass: a failed
/// wake, or a service about to be restarted (what is for good is `not_found`).
/// `internal` can come after the bytes were taken, so sending again could type
/// the line twice.
fn beforeAnyByte(code: []const u8) bool {
    return std.mem.eql(u8, code, protocol.code.invalid_state);
}

/// Below every idle_connection_ms a deployment would plausibly set (default 60 s).
const keepalive_ms: i64 = 15_000;

/// This terminal's output. Writing never blocks past a detach, so a stuck
/// terminal or pipe cannot hold the client.
pub const Output = struct {
    fd: i32,
    owned: bool,
    /// Set on detach: what is left to write is dropped.
    stop: *const std.atomic.Value(bool),
    /// The program is on the alternate screen, so the screen from before it
    /// (and the cursor there) can be brought back.
    alt: bool = false,

    pub fn open(fd: i32, stop: *const std.atomic.Value(bool)) Output {
        const own = reopenNonblock(fd);
        return .{ .fd = if (own >= 0) own else fd, .owned = own >= 0, .stop = stop };
    }

    pub fn close(o: *const Output) void {
        if (o.owned) _ = linux.close(o.fd);
    }

    pub fn write(o: *const Output, data: []const u8) void {
        var off: usize = 0;
        while (off < data.len and !o.stop.load(.acquire)) {
            var pfd = [1]linux.pollfd{.{ .fd = o.fd, .events = linux.POLL.OUT, .revents = 0 }};
            const pr = linux.poll(&pfd, 1, 100);
            if (linux.errno(pr) != .SUCCESS or pr == 0) continue;
            const r = linux.write(o.fd, data[off..].ptr, @min(data.len - off, 4096));
            switch (linux.errno(r)) {
                .SUCCESS => off += r,
                .INTR, .AGAIN => continue,
                else => return,
            }
        }
    }
};

/// Whether the terminal is on the alternate screen after `data`.
fn onAlternate(was: bool, data: []const u8) bool {
    const on = std.mem.lastIndexOf(u8, data, "\x1b[?1049h");
    const off = std.mem.lastIndexOf(u8, data, "\x1b[?1049l");
    if (on) |i| return off == null or i > off.?;
    return was and off == null;
}

/// `proc.attach` chunks go to the `*Output` in `ctx`.
pub fn onChunk(ctx: ?*anyopaque, m: protocol.Message) void {
    const o: *Output = @ptrCast(@alignCast(ctx.?));
    switch (m) {
        .chunk => |c| {
            o.alt = onAlternate(o.alt, c.data);
            o.write(c.data);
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
    var serial: u64 = 0;
    if (proc.len != 0) serial = procSerial(a, &ca, inst, proc);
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
        serial = protocol.getU64(r.result orelse .null, "serial") orelse 0;
    }
    try ctx.out.flush();
    if (tty) try ctx.err.print("[pelican term: {s}/{s}; Ctrl-] detaches]\r\n", .{ inst, proc });
    var raw = if (tty) Raw.enter() else null;
    defer if (raw) |*r| r.leave();
    var in: Input = .{ .c = &cb, .gpa = ctx.gpa, .inst = inst, .proc = proc, .serial = serial, .attach_fd = ca.fd, .tty = tty, .sent_size = winSize(0) };
    var out = Output.open(1, &in.detached);
    defer out.close();
    var th: ?std.Thread = try std.Thread.spawn(.{}, Input.run, .{&in});
    // `in` and `cb` live on this frame: the thread is gone before they are.
    defer stopInput(&in, cb.fd, &th);
    var o = protocol.Obj.init(a);
    try o.str(a, "instance", inst);
    try o.str(a, "proc", proc);
    if (serial != 0) try o.int(a, "serial", serial);
    const res_ = ca.callStream(a, .proc_attach, o.value(), &out, onChunk);
    if (raw) |*rr| rr.leave();
    raw = null;
    const r = res_ catch |e| {
        if (in.detached.load(.acquire) and !in.lost.load(.acquire)) {
            if (writable(2)) try ctx.err.print("\r\n[pelican term: detached; reattach with: pelican term {s} {s}]\n", .{ inst, proc });
            if (in.unsent > 0 and !in.told and writable(2)) try ctx.err.print("pelican term: the last {d} bytes you typed were not sent.\n", .{in.unsent});
            return 0;
        }
        try ctx.err.print("\r\npelican term: {s}\n", .{@errorName(e)});
        return 1;
    };
    if (r.@"error") |e| {
        try ctx.err.print("pelican term: {s} ({s})\n", .{ e.message, e.code });
        return 1;
    }
    const res = r.result orelse return 0;
    const code = protocol.getU64(res, "exit_code") orelse 0;
    // The count is the thread's until it has ended.
    stopInput(&in, cb.fd, &th);
    if (in.unsent > 0 and !in.told and writable(2)) try ctx.err.print("pelican term: {d} bytes were not sent: the process takes no more input.\n", .{in.unsent});
    return @intCast(@min(code, 255));
}

fn stopInput(in: *Input, fd: i32, th: *?std.Thread) void {
    const t = th.* orelse return;
    in.stop.store(true, .release);
    _ = linux.shutdown(fd, linux.SHUT.RDWR);
    t.join();
    th.* = null;
}

test "pecks term: the alternate screen is tracked, so a detach can leave it" {
    try std.testing.expect(onAlternate(false, "a\x1b[?1049hb"));
    try std.testing.expect(onAlternate(true, "plain"));
    try std.testing.expect(!onAlternate(true, "x\x1b[?1049l"));
    try std.testing.expect(!onAlternate(false, "\x1b[?1049h\x1b[?1049l"));
    try std.testing.expect(onAlternate(false, "\x1b[?1049l\x1b[?1049h"));
    try std.testing.expect(!onAlternate(false, "plain"));
}

test "pecks term: Ctrl-] is a key when typed and data when pasted, across reads" {
    var d: Detach = .{};
    try std.testing.expectEqual(@as(?usize, 2), d.find("ab\x1d"));
    // A paste whose markers are split between reads.
    for ([_][]const u8{ "\x1b[2", "00~x\x1d", "\x1b[93;5u\x1b[20", "1~y" }) |part| try std.testing.expectEqual(@as(?usize, null), d.find(part));
    try std.testing.expectEqual(@as(?usize, 1), d.find("z\x1d"));
    // The encoded forms; lock keys do not matter, Shift and Alt do.
    for ([_][]const u8{ "\x1b[93;5u", "\x1b[93;69u", "\x1b[93;197u", "\x1b[93;5:1u", "\x1b[27;5;93~" }) |key| {
        var k: Detach = .{};
        try std.testing.expectEqual(@as(?usize, 0), k.find(key));
    }
    for ([_][]const u8{ "\x1b[93;6u", "\x1b[93;7u", "\x1b[93u", "\x1b[93;5:3u", "\x1b[A", "]" }) |other| {
        var k: Detach = .{};
        try std.testing.expectEqual(@as(?usize, null), k.find(other));
    }
    // Split in the middle: nothing of this read is input.
    var s: Detach = .{};
    try std.testing.expectEqual(@as(?usize, null), s.find("\x1b[93"));
    try std.testing.expectEqual(@as(?usize, 0), s.find(";5u"));
}

fn writeAllTest(fd: i32, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const r = linux.write(fd, bytes[off..].ptr, bytes.len - off);
        if (linux.errno(r) != .SUCCESS) return;
        off += r;
    }
}

/// A fake daemon on the far end of a socketpair: it answers `ping` and
/// `proc.input` for one test, and can refuse the input that carries bytes
/// with an error code of the test's choosing.
const FakeInput = struct {
    fd: i32,
    /// The code its refusals carry; null = it takes every byte.
    refuse_code: ?[]const u8 = null,
    /// Refusals left before it takes input.
    refusals: usize = 0,
    /// The code it answers for the one request that carries bytes after
    /// taking them: the answer was lost, the bytes were not (a daemon that
    /// failed to build its reply). Cleared, so a test cannot hang on it.
    lie_code: ?[]const u8 = null,
    /// The bytes it took, in the order it took them.
    got: std.ArrayList(u8) = .empty,
    /// Requests that carried bytes (one carrying only `eof` carries none).
    data_requests: usize = 0,
    /// Once the refusals are spent, a request with bytes gets no answer.
    mute: bool = false,

    /// Waits, from the test's thread, for the `n`th request with bytes.
    fn awaitRequests(f: *const FakeInput, n: usize) !void {
        const until = Input.nowMs() + 10_000;
        while (@atomicLoad(usize, &f.data_requests, .acquire) < n) {
            if (Input.nowMs() > until) return error.NoRequest;
            var none: [0]linux.pollfd = .{};
            _ = linux.poll(&none, 0, 5);
        }
    }

    fn serve(f: *FakeInput) void {
        var buf: [64 * 1024]u8 = undefined;
        var used: usize = 0;
        while (used < buf.len) {
            const r = linux.read(f.fd, buf[used..].ptr, buf.len - used);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .INTR, .AGAIN => continue,
                else => return,
            }
            if (r == 0) return;
            used += r;
            while (std.mem.indexOfScalar(u8, buf[0..used], '\n')) |end| {
                f.answer(buf[0..end]);
                std.mem.copyForwards(u8, buf[0 .. used - end - 1], buf[end + 1 .. used]);
                used -= end + 1;
            }
        }
    }

    fn answer(f: *FakeInput, line: []const u8) void {
        var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer ar.deinit();
        const a = ar.allocator();
        const m = std.json.parseFromSliceLeaky(std.json.Value, a, line, .{}) catch return;
        const id = protocol.getU64(m, "id") orelse return;
        const method = protocol.getStr(m, "method") orelse return;
        var out: []const u8 = undefined;
        if (std.mem.eql(u8, method, "proc.input")) {
            const params = protocol.getField(m, "params");
            const data = protocol.decodeBase64(a, protocol.getStr(params, "data") orelse "") catch return;
            if (data.len == 0) {
                out = std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"result\":{{\"written\":0}}}}\n", .{id}) catch return;
            } else if (f.refusals > 0 and f.refuse_code != null) {
                f.refusals -= 1;
                _ = @atomicRmw(usize, &f.data_requests, .Add, 1, .release);
                out = std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"error\":{{\"code\":\"{s}\",\"message\":\"not now\"}}}}\n", .{ id, f.refuse_code.? }) catch return;
            } else if (f.mute) {
                _ = @atomicRmw(usize, &f.data_requests, .Add, 1, .release);
                return;
            } else {
                f.data_requests += 1;
                f.got.appendSlice(std.testing.allocator, data) catch return;
                const lie = f.lie_code;
                f.lie_code = null;
                out = if (lie) |code|
                    std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"error\":{{\"code\":\"{s}\",\"message\":\"taken, then the reply failed\"}}}}\n", .{ id, code }) catch return
                else
                    std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"result\":{{\"written\":{d}}}}}\n", .{ id, data.len }) catch return;
            }
        } else {
            out = std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"result\":{{}}}}\n", .{id}) catch return;
        }
        writeAllTest(f.fd, out);
    }
};

test "pecks term: a refused keystroke is sent again, not dropped" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    var d: FakeInput = .{ .fd = sv[1], .refuse_code = protocol.code.invalid_state, .refusals = 1 };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    const typed = "claude, wake up\x03";
    var pv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pv, .{ .CLOEXEC = true })));
    defer _ = linux.close(pv[0]);
    writeAllTest(pv[1], typed);
    _ = linux.close(pv[1]);
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "claude", .serial = 7, .attach_fd = sv[0], .tty = false, .in_fd = pv[0] };
    in.retry_ms = 20;
    const started = Input.nowMs();
    Input.run(&in);
    const took = Input.nowMs() - started;
    // Refused once, then taken: sent twice, and the bytes arrived once, whole,
    // in the order they were typed.
    try std.testing.expectEqual(@as(usize, 0), d.refusals);
    try std.testing.expectEqual(@as(usize, 2), d.data_requests);
    try std.testing.expectEqualStrings(typed, d.got.items);
    // It waited before asking again instead of hammering.
    try std.testing.expect(took >= in.retry_ms);
    try std.testing.expectEqual(@as(usize, 0), in.unsent);
}

test "pecks term: a stop counts the bytes a refusal left queued" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    var d: FakeInput = .{ .fd = sv[1], .refuse_code = protocol.code.invalid_state, .refusals = 1 };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    const typed = "typed during a restart";
    var pv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pv, .{ .CLOEXEC = true })));
    defer _ = linux.close(pv[0]);
    defer _ = linux.close(pv[1]);
    writeAllTest(pv[1], typed);
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "claude", .serial = 7, .attach_fd = sv[0], .tty = false, .in_fd = pv[0] };
    // The refused bytes are still waiting when the process's exit stops the thread.
    in.retry_ms = 60_000;
    const th = try std.Thread.spawn(.{}, Input.run, .{&in});
    const seen = d.awaitRequests(1);
    in.stop.store(true, .release);
    th.join();
    try seen;
    try std.testing.expectEqual(@as(usize, typed.len), in.unsent);
}

test "pecks term: a stop leaves the request in flight out of the count" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    var d: FakeInput = .{ .fd = sv[1], .refuse_code = protocol.code.invalid_state, .refusals = 1, .mute = true };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    const total = 3 * send_max;
    const rc = linux.memfd_create("piped", linux.MFD.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const in_fd: i32 = @intCast(rc);
    defer _ = linux.close(in_fd);
    writeAllTest(in_fd, &([_]u8{'x'} ** total));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.lseek(in_fd, 0, linux.SEEK.SET)));
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "claude", .serial = 7, .attach_fd = sv[0], .tty = false, .in_fd = in_fd };
    // Long enough for all of it to be queued behind the refusal.
    in.retry_ms = 500;
    const th = try std.Thread.spawn(.{}, Input.run, .{&in});
    const seen = d.awaitRequests(2);
    in.stop.store(true, .release);
    _ = linux.shutdown(sv[0], linux.SHUT.RDWR);
    th.join();
    try seen;
    // The unanswered request may have been taken; what is behind it was not.
    try std.testing.expectEqual(@as(usize, total - send_max), in.unsent);
}

test "pecks term: a not-found refusal still stops sending" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    var d: FakeInput = .{ .fd = sv[1], .refuse_code = protocol.code.not_found, .refusals = 1 };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    var pv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pv, .{ .CLOEXEC = true })));
    defer _ = linux.close(pv[0]);
    writeAllTest(pv[1], "gone");
    _ = linux.close(pv[1]);
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "claude", .serial = 7, .attach_fd = sv[0], .tty = false, .in_fd = pv[0] };
    in.retry_ms = 20;
    Input.run(&in);
    // The process is gone: what was typed is dropped, and nothing is asked
    // again (the attach stream reports how it ended).
    try std.testing.expectEqual(@as(usize, 1), d.data_requests);
    try std.testing.expectEqual(@as(usize, 0), d.got.items.len);
    try std.testing.expect(!in.lost.load(.acquire));
}

test "pecks term: stdin gone for good drains piped input and counts what was not sent" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    var d: FakeInput = .{ .fd = sv[1], .refuse_code = protocol.code.not_found, .refusals = 1 };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    // More than is ever held, so that it must all be read to reach the end.
    const rc = linux.memfd_create("piped", linux.MFD.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const total = held_max + 2 * send_max;
    for (0..total / 16) |_| writeAllTest(fd, "sixteen bytes..\n");
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.lseek(fd, 0, linux.SEEK.SET)));
    var pv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pv, .{ .CLOEXEC = true })));
    defer _ = linux.close(pv[0]);
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "svc", .serial = 7, .attach_fd = sv[0], .tty = false, .in_fd = fd, .err_fd = pv[1] };
    in.retry_ms = 5;
    Input.run(&in);
    _ = linux.close(pv[1]);
    // Asked once, and every byte accounted for, without ending the session.
    try std.testing.expectEqual(@as(usize, 1), d.data_requests);
    try std.testing.expectEqual(@as(usize, total), in.unsent);
    try std.testing.expect(!in.detached.load(.acquire));
    try std.testing.expect(!in.lost.load(.acquire));
    var said: [128]u8 = undefined;
    const n = linux.read(pv[0], &said, said.len);
    var want: [128]u8 = undefined;
    try std.testing.expectEqualStrings(try std.fmt.bufPrint(&want, "pelican term: {d} bytes were not sent: the process takes no more input.\r\n", .{total}), said[0..n]);
}

test "pecks term: typed input that cannot be held any longer ends the session" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    // Refuses for about two seconds, then takes everything: a client that only
    // stopped reading would send it all, and fail here instead of hanging.
    var d: FakeInput = .{ .fd = sv[1], .refuse_code = protocol.code.invalid_state, .refusals = 400 };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    // A file is always readable, unlike a pipe, which would block the writer.
    const rc = linux.memfd_create("typed", linux.MFD.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    for (0..(held_max + 2 * send_max) / 16) |_| writeAllTest(fd, "sixteen bytes..\n");
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.lseek(fd, 0, linux.SEEK.SET)));
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "claude", .serial = 7, .attach_fd = sv[0], .tty = true, .in_fd = fd };
    in.retry_ms = 5;
    Input.run(&in);
    try std.testing.expect(in.detached.load(.acquire));
    try std.testing.expect(!in.lost.load(.acquire));
    try std.testing.expectEqual(@as(usize, held_max), in.unsent);
    try std.testing.expectEqual(@as(usize, 0), d.got.items.len);
}

test "pecks term: an internal answer loses the connection, and nothing is sent twice" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[1]);
    // The daemon took the line and then failed to build its answer.
    var d: FakeInput = .{ .fd = sv[1], .lie_code = protocol.code.internal };
    defer d.got.deinit(std.testing.allocator);
    const dh = try std.Thread.spawn(.{}, FakeInput.serve, .{&d});
    defer dh.join();
    var c: Client = .{ .io = std.testing.io, .fd = sv[0], .buf_gpa = std.testing.allocator };
    defer c.close();
    const typed = "run the tests\\n";
    var pv: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pv, .{ .CLOEXEC = true })));
    defer _ = linux.close(pv[0]);
    writeAllTest(pv[1], typed);
    _ = linux.close(pv[1]);
    var in: Input = .{ .c = &c, .gpa = std.testing.allocator, .inst = "w", .proc = "claude", .serial = 7, .attach_fd = sv[0], .tty = false, .in_fd = pv[0] };
    in.retry_ms = 20;
    Input.run(&in);
    // `internal` can come after the daemon took the bytes, so the line stays
    // asked for once: asking again would type it twice.
    try std.testing.expectEqual(@as(usize, 1), d.data_requests);
    try std.testing.expectEqualStrings(typed, d.got.items);
    // Nothing more could be typed safely, so the session ends where the user
    // sees it, instead of swallowing what they type next.
    try std.testing.expect(in.lost.load(.acquire));
    try std.testing.expect(in.detached.load(.acquire));
}

test {
    _ = live;
}
