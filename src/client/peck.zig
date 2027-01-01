//! peck: the server plumbing behind `pelican run` (one sandbox per repo),
//! the embedded client script, and the launcher every public peck command
//! runs through.
//!
//! Verbs (`peck open|put|get|list|rm`) are plumbing: they are not in
//! `pelican --help`. `peck live` and `peck allow` are handed to the engine
//! (`live.zig`). Git runs inside the peck only; the host hands bytes
//! over stdin/stdout and never lets a peck's files run on the host.
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;
const protocol = @import("../protocol/root.zig");
const client_mod = @import("root.zig");
const images = @import("../images/root.zig");

const Client = client_mod.Client;

/// The one POSIX sh script (P1 owns `src/client/pecks.sh`). The binary
/// embeds exactly this file and runs it, so a laptop and the server share
/// one implementation.
pub const script: []const u8 = @embedFile("pecks.sh");

pub const prefix = "peck-";
pub const host_image = "host";
pub const agent_kind = "claude";
pub const max_id_len = 32;

/// Bundle paths used by the in-peck git steps (workspace-relative for the
/// write/read verbs).
pub const put_bundle_rel = ".git/peck-in.bundle";
pub const get_bundle_rel = ".git/peck-out.bundle";

/// Public id: `[a-z0-9-]{1,32}`, no leading hyphen (the daemon rejects that
/// internally, hence the `peck-` prefix on its own names).
pub fn validId(id: []const u8) bool {
    if (id.len == 0 or id.len > max_id_len) return false;
    if (id[0] == '-') return false;
    for (id) |c| switch (c) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

/// The daemon's name for a public id: `peck-<id>`.
pub fn daemonName(a: std.mem.Allocator, id: []const u8) error{OutOfMemory}![]const u8 {
    return std.fmt.allocPrint(a, "{s}{s}", .{ prefix, id });
}

/// The public id of a daemon name, or null when the row is not a peck.
pub fn publicId(name: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, name, prefix)) return null;
    const id = name[prefix.len..];
    return if (validId(id)) id else null;
}

fn isPeck(row: std.json.Value) bool {
    return publicId(protocol.getStr(row, "name") orelse "") != null;
}

/// Rows of pecks only, from a `list` result. Plumbing JSON never shows
/// unrelated instances.
pub fn peckRows(a: std.mem.Allocator, instances: []const std.json.Value) error{OutOfMemory}![]const std.json.Value {
    var out: std.ArrayList(std.json.Value) = .empty;
    for (instances) |row| if (isPeck(row)) try out.append(a, row);
    return out.items;
}

/// A copy of `row` whose NAME is the public id, for the existing table
/// renderer.
pub fn publicRow(a: std.mem.Allocator, row: std.json.Value) error{OutOfMemory}!std.json.Value {
    if (row != .object) return row;
    var copy: std.json.ObjectMap = .empty;
    var it = row.object.iterator();
    while (it.next()) |e| try copy.put(a, e.key_ptr.*, e.value_ptr.*);
    const id = publicId(protocol.getStr(row, "name") orelse "") orelse protocol.getStr(row, "name") orelse "";
    try copy.put(a, "name", .{ .string = id });
    return .{ .object = copy };
}

/// One compact line: `{"id":"<id>","new":true,"state":"<state>"}`.
pub fn writeOpened(w: *std.Io.Writer, id: []const u8, new: bool, state: []const u8) !void {
    try w.print("{{\"id\":\"{s}\",\"new\":{s},\"state\":\"{s}\"}}\n", .{ id, if (new) "true" else "false", state });
}

/// `peck list --json`: `[{"id":"<id>","state":"<state>"}]`, `[]` when empty.
pub fn writeListJson(w: *std.Io.Writer, rows: []const std.json.Value) !void {
    try w.writeByte('[');
    for (rows, 0..) |row, i| {
        if (i > 0) try w.writeByte(',');
        const id = publicId(protocol.getStr(row, "name") orelse "") orelse "?";
        try w.print("{{\"id\":\"{s}\",\"state\":\"{s}\"}}", .{ id, protocol.getStr(row, "state") orelse "?" });
    }
    try w.writeAll("]\n");
}

/// `peck list` in words: the existing table columns, public ids as NAME.
pub fn writeListTable(a: std.mem.Allocator, w: *std.Io.Writer, rows: []const std.json.Value, now_ms: i64) !void {
    const views = try a.alloc(std.json.Value, rows.len);
    for (rows, 0..) |row, i| views[i] = try publicRow(a, row);
    try client_mod.writeTable(w, views, now_ms);
}

fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

// ---- failures ----

/// One failure: a plain `pelican: ...` line on stderr and exit 1.
pub const Failure = error{PeckFailed};

fn die(ctx: *Ctx, comptime fmt: []const u8, args: anytype) Failure {
    ctx.err.print("pelican: " ++ fmt ++ "\n", args) catch {};
    return error.PeckFailed;
}

fn dieText(ctx: *Ctx, text: []const u8) Failure {
    ctx.err.print("{s}\n", .{text}) catch {};
    return error.PeckFailed;
}

const not_found_msg = "pelican: peck not found";
const has_work_msg = "pelican: peck already has work";
const bad_id_msg = "pelican: invalid peck id";

// ---- connection ----

/// Connect to the daemon the way every other client command does, with the
/// same diagnostics.
fn connect(ctx: *Ctx) anyerror!Client {
    const a = ctx.arena;
    const socks = try client_mod.socketCandidates(a, ctx.env);
    var denied: ?[]const u8 = null;
    for (socks) |s| {
        const c = Client.connect(ctx.io, s) catch |e| switch (e) {
            error.DaemonNotRunning => continue,
            error.PermissionDenied => {
                if (denied == null) denied = s;
                continue;
            },
            error.UntrustedDaemon => return die(ctx, "refusing the daemon at {s}: it runs as another user (not root, not you)", .{s}),
            error.PeerRejected => return die(ctx, "the daemon at {s} rejected this process (peer_rejected)", .{s}),
            error.DaemonBusy => return die(ctx, "the daemon at {s} is busy; retry shortly", .{s}),
            error.VersionMismatch => return die(ctx, "protocol version mismatch with the daemon at {s}: restart the daemon with this pelican build", .{s}),
            error.ConnectionClosed => return die(ctx, "lost connection to the daemon at {s}", .{s}),
            else => return die(ctx, "talking to the daemon at {s}: {s}", .{ s, @errorName(e) }),
        };
        return c;
    }
    try client_mod.explainNoDaemon(ctx, a, socks[0], denied);
    return error.PeckFailed;
}

/// One request whose error means the verb failed: the daemon's code and
/// message go to stderr, never to stdout.
fn callOk(ctx: *Ctx, c: *Client, method: protocol.Method, params: ?std.json.Value) anyerror!std.json.Value {
    const resp = c.call(ctx.arena, method, params) catch |e| switch (e) {
        error.ConnectionClosed => return die(ctx, "lost connection to the daemon (it stopped or restarted)", .{}),
        else => return die(ctx, "{s}: {s}", .{ verbName(method), @errorName(e) }),
    };
    if (resp.@"error") |err| {
        if (std.mem.eql(u8, err.code, protocol.code.not_found)) return dieText(ctx, not_found_msg);
        return die(ctx, "{s}: {s} ({s})", .{ verbName(method), err.message, err.code });
    }
    return resp.result orelse std.json.Value.null;
}

fn verbName(method: protocol.Method) []const u8 {
    return switch (method) {
        .proc_start => "proc start",
        else => method.wireName(),
    };
}

// ---- state and image ----

/// States in which a peck cannot run anything until it is woken.
fn sleeps(state: []const u8) bool {
    const sleeping = [_][]const u8{ "evicted", "offloaded", "transferring", "hibernated", "parked", "reclaimed", "stopped", "stopping" };
    for (sleeping) |s| if (std.mem.eql(u8, state, s)) return true;
    return false;
}

fn rowNamed(result: std.json.Value, name: []const u8) ?std.json.Value {
    const v = protocol.getField(result, "instances") orelse return null;
    if (v != .array) return null;
    for (v.array.items) |row| {
        if (std.mem.eql(u8, protocol.getStr(row, "name") orelse "", name)) return row;
    }
    return null;
}

const Status = struct {
    data_dir: []const u8,
    rung: []const u8,
};

fn daemonStatus(ctx: *Ctx, c: *Client) anyerror!Status {
    const r = try callOk(ctx, c, .status, null);
    return .{
        .data_dir = protocol.getStr(r, "data_dir") orelse "",
        .rung = protocol.getStr(r, "rung") orelse "",
    };
}

/// Sandbox execution needs the full rung; anything less is refused plainly.
fn requireFull(ctx: *Ctx, st: Status) Failure!void {
    if (std.mem.eql(u8, st.rung, "full")) return;
    return die(ctx, "this daemon runs at rung '{s}'; a peck needs full isolation (see `pelican doctor`)", .{if (st.rung.len == 0) "?" else st.rung});
}

/// Make sure the `host` image exists, creating it only when it is absent.
/// A broken image is never rebuilt: a daemon that cannot open it says why.
fn ensureHostImage(ctx: *Ctx, st: Status) anyerror!void {
    if (st.data_dir.len == 0) return die(ctx, "the daemon did not report its data dir, so the {s} image cannot be checked", .{host_image});
    const a = ctx.arena;
    // The client script runs us with umask 077. An image made that way is
    // closed to the peck's own uid, and every command in the peck fails.
    const mask = linux.syscall1(.umask, 0o022);
    defer _ = linux.syscall1(.umask, mask);
    _ = images.open(a, ctx.io, st.data_dir, host_image) catch |e| switch (e) {
        error.NotFound => {
            _ = images.create(a, ctx.io, st.data_dir, host_image) catch |e2| switch (e2) {
                // Another `run` created it at the same moment.
                error.Exists => {
                    _ = images.open(a, ctx.io, st.data_dir, host_image) catch |e3|
                        return die(ctx, "the {s} image exists but cannot be opened: {s}", .{ host_image, @errorName(e3) });
                },
                else => return die(ctx, "cannot create the {s} image: {s}", .{ host_image, @errorName(e2) }),
            };
        },
        else => return die(ctx, "the {s} image cannot be opened: {s}", .{ host_image, @errorName(e) }),
    };
}

/// Wake a peck that is asleep (evicted, offloaded, parked, reclaimed) and
/// report the state it is in afterwards. Prose from a resume that had to
/// wait is not an error: the row we read back decides.
fn wake(ctx: *Ctx, c: *Client, name: []const u8, state: []const u8) anyerror![]const u8 {
    if (!sleeps(state)) return state;
    var p = protocol.Obj.init(ctx.arena);
    try p.str(ctx.arena, "name", name);
    _ = c.call(ctx.arena, .@"resume", p.value()) catch null;
    const r = try callOk(ctx, c, .list, null);
    if (rowNamed(r, name)) |row| return protocol.getStr(row, "state") orelse "?";
    return "?";
}

// ---- verbs ----

pub fn cmd(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    return runVerb(ctx, args) catch |e| switch (e) {
        // `die` has already said why on stderr.
        error.PeckFailed => exit.failure,
        else => e,
    };
}

fn runVerb(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    if (args.len == 0) return usage(ctx);
    const verb = args[0];
    const rest = args[1..];
    const names = [_][]const u8{ "open", "put", "get", "rm" };
    for (names) |n| if (std.mem.eql(u8, verb, n)) {
        const id = idArg(ctx, rest) catch |e| switch (e) {
            error.NoId => return usage(ctx),
            else => return e,
        };
        if (std.mem.eql(u8, n, "open")) return openPeck(ctx, id);
        if (std.mem.eql(u8, n, "put")) return put(ctx, id);
        if (std.mem.eql(u8, n, "get")) return get(ctx, id);
        return remove(ctx, id);
    };
    if (std.mem.eql(u8, verb, "list")) return list(ctx, rest);
    if (std.mem.eql(u8, verb, "live")) return client_mod.term.live.cmdLive(ctx, rest);
    if (std.mem.eql(u8, verb, "allow")) return client_mod.term.live.cmdAllow(ctx, rest);
    return usage(ctx);
}

fn usage(ctx: *Ctx) anyerror!u8 {
    try ctx.err.writeAll("usage: pelican peck open|put|get|list|rm|live|allow <id>\n");
    return exit.usage;
}

fn idArg(ctx: *Ctx, rest: []const []const u8) anyerror![]const u8 {
    if (rest.len < 1) return error.NoId;
    const id = rest[0];
    if (!validId(id)) return dieText(ctx, bad_id_msg);
    return id;
}

/// Create the peck if it is missing, wake it if asleep. `open` is the only
/// verb that creates, and only a successful create reports `new: true`.
pub fn openPeck(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    const st = try daemonStatus(ctx, &c);
    try requireFull(ctx, st);
    if (rowNamed(try callOk(ctx, &c, .list, null), name)) |row| {
        try checkPeckRow(ctx, row, name);
        const state = try wake(ctx, &c, name, protocol.getStr(row, "state") orelse "?");
        try writeOpened(ctx.out, id, false, state);
        return exit.ok;
    }
    try ensureHostImage(ctx, st);
    var p = protocol.Obj.init(a);
    try p.str(a, "name", name);
    try p.str(a, "image", host_image);
    try p.str(a, "agent", agent_kind);
    const spawned = c.call(a, .spawn, p.value()) catch |e| switch (e) {
        error.ConnectionClosed => return die(ctx, "lost connection to the daemon (it stopped or restarted)", .{}),
        else => return die(ctx, "spawn: {s}", .{@errorName(e)}),
    };
    if (spawned.@"error") |err| {
        // Someone else created it between the list and here: reopen, and do
        // not report a create.
        if (std.mem.eql(u8, err.code, protocol.code.exists)) {
            const again = rowNamed(try callOk(ctx, &c, .list, null), name) orelse return dieText(ctx, not_found_msg);
            try checkPeckRow(ctx, again, name);
            const state = try wake(ctx, &c, name, protocol.getStr(again, "state") orelse "?");
            try writeOpened(ctx.out, id, false, state);
            return exit.ok;
        }
        return die(ctx, "spawn: {s} ({s})", .{ err.message, err.code });
    }
    const state = protocol.getStr(spawned.result, "state") orelse "created";
    try writeOpened(ctx.out, id, true, state);
    return exit.ok;
}

/// A row that is not this peck's shape (another image, another agent) is
/// never operated on.
fn checkPeckRow(ctx: *Ctx, row: std.json.Value, name: []const u8) Failure!void {
    const image = protocol.getStr(row, "image") orelse "";
    const agent = protocol.getStr(row, "agent") orelse "";
    if (image.len > 0 and !std.mem.eql(u8, image, host_image))
        return die(ctx, "'{s}' exists with image '{s}', not '{s}'; it is not a peck", .{ name, image, host_image });
    if (protocol.getField(row, "agent") != null and !std.mem.eql(u8, agent, agent_kind))
        return die(ctx, "'{s}' exists with agent '{s}', not '{s}'; it is not a peck", .{ name, agent, agent_kind });
}

/// The peck's row, checked and woken, or "peck not found". `get` and `put`
/// never create.
fn existing(ctx: *Ctx, c: *Client, name: []const u8) anyerror![]const u8 {
    const row = rowNamed(try callOk(ctx, c, .list, null), name) orelse return dieText(ctx, not_found_msg);
    try checkPeckRow(ctx, row, name);
    return wake(ctx, c, name, protocol.getStr(row, "state") orelse "?");
}

const ExecOut = struct {
    gpa: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,
    cap: usize = 8 * 1024,

    fn handle(p: ?*anyopaque, m: protocol.Message) void {
        const self: *ExecOut = @ptrCast(@alignCast(p.?));
        switch (m) {
            .chunk => |ch| {
                if (self.buf.items.len + ch.data.len > self.cap) return;
                self.buf.appendSlice(self.gpa, ch.data) catch {};
            },
            else => {},
        }
    }
};

pub const ExecDone = struct { code: u8, output: []const u8 };

/// Run `/bin/sh -c SCRIPT` inside the peck. Its stdin is /dev/null, so every
/// step is fixed text: nothing the peck wrote is ever interpreted by the
/// host shell.
fn execShell(ctx: *Ctx, c: *Client, name: []const u8, shell: []const u8) anyerror!ExecDone {
    const a = ctx.arena;
    var p = protocol.Obj.init(a);
    try p.str(a, "name", name);
    var arr = std.json.Array.init(a);
    for ([_][]const u8{ "/bin/sh", "-c", shell }) |w| try arr.append(.{ .string = w });
    try p.put(a, "argv", .{ .array = arr });
    var sink: ExecOut = .{ .gpa = a };
    const resp = c.callStream(a, .exec, p.value(), &sink, ExecOut.handle) catch |e| switch (e) {
        error.ConnectionClosed => return die(ctx, "lost connection to the daemon while running in the peck", .{}),
        else => return die(ctx, "running in the peck: {s}", .{@errorName(e)}),
    };
    if (resp.@"error") |err| {
        if (std.mem.eql(u8, err.code, protocol.code.not_found)) return dieText(ctx, not_found_msg);
        return die(ctx, "running in the peck: {s} ({s})", .{ err.message, err.code });
    }
    const r = resp.result orelse std.json.Value.null;
    const code: u8 = if (protocol.getField(r, "exit_code")) |v|
        (if (v == .integer) @intCast(std.math.clamp(v.integer, 0, 255)) else 1)
    else
        1;
    return .{ .code = code, .output = sink.buf.items };
}

/// Largest body one `write` may carry (the daemon's raw body limit).
pub fn writeChunk(c: *const Client) usize {
    const raw: usize = @intCast(@min(c.max_raw, 8 << 20));
    return @max(@as(usize, 64 * 1024), raw);
}

/// Largest body one `read` may carry (base64 grows it by 4/3).
pub fn readChunk() usize {
    return protocol.max_data / 2;
}

/// `put <id>`: a git bundle on stdin becomes the peck's /workspace, checked
/// out on branch `pelican`. Refuses a peck that already has work.
pub fn put(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    const st = try daemonStatus(ctx, &c);
    try requireFull(ctx, st);
    _ = try existing(ctx, &c, name);
    // 1. /workspace must be empty, dotfiles included; claim .git with one
    //    mkdir so two puts cannot both win.
    const claim = try execShell(ctx, &c, name, claim_script);
    switch (claim.code) {
        0 => {},
        4 => return dieText(ctx, has_work_msg),
        else => {
            const why = if (claim.output.len > 0) claim.output else "the workspace could not be claimed";
            return die(ctx, "put: {s}", .{std.mem.trimEnd(u8, why, "\r\n")});
        },
    }
    // 2. Stage the bundle under .git, one bounded chunk at a time.
    try stage(ctx, &c, name);
    // 3. Git runs inside only: fetch the one advertised ref, check it out.
    const r = try execShell(ctx, &c, name, put_script);
    if (r.code != 0) {
        try ctx.err.print("{s}\n", .{std.mem.trimEnd(u8, r.output, "\r\n")});
        return dieText(ctx, "pelican: put: git in the peck refused this bundle");
    }
    return exit.ok;
}

/// Chunked `.write` with append: bounded memory, and a written count that
/// has to match what we sent.
fn stage(ctx: *Ctx, c: *Client, name: []const u8) anyerror!void {
    const a = ctx.arena;
    const chunk = writeChunk(c);
    const buf = try a.alloc(u8, chunk);
    var first = true;
    var total: usize = 0;
    while (true) {
        const n = readStdin(buf) catch |e| return die(ctx, "put: reading stdin: {s}", .{@errorName(e)});
        if (n == 0) break;
        try writePiece(ctx, c, name, buf[0..n], !first);
        first = false;
        total += n;
    }
    if (total == 0) return die(ctx, "put: no git bundle on stdin", .{});
}

fn writePiece(ctx: *Ctx, c: *Client, name: []const u8, data: []const u8, append: bool) anyerror!void {
    const a = ctx.arena;
    var p = protocol.Obj.init(a);
    try p.str(a, "name", name);
    try p.str(a, "path", put_bundle_rel);
    try p.int(a, "raw_len", @as(u64, data.len));
    try p.boolean(a, "append", append);
    const id = c.send(a, .write, p.value()) catch |e| switch (e) {
        error.ConnectionClosed => return die(ctx, "lost connection to the daemon while sending the bundle", .{}),
        else => return die(ctx, "sending the bundle: {s}", .{@errorName(e)}),
    };
    c.sendBytes(data) catch return die(ctx, "lost connection to the daemon while sending the bundle", .{});
    const resp = c.wait(a, id, null, nop) catch return die(ctx, "lost connection to the daemon while sending the bundle", .{});
    if (resp.@"error") |err| return die(ctx, "sending the bundle: {s} ({s})", .{ err.message, err.code });
    const written = protocol.getU64(resp.result orelse .null, "written") orelse 0;
    if (written != data.len) return die(ctx, "sending the bundle: wrote {d} of {d} bytes", .{ written, data.len });
}

fn nop(_: ?*anyopaque, _: protocol.Message) void {}

/// Read stdin until EOF (or the buffer is full).
fn readStdin(buf: []u8) !usize {
    var got: usize = 0;
    while (got < buf.len) {
        const r = linux.read(0, buf[got..].ptr, buf.len - got);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReadFailed,
        }
        if (r == 0) break;
        got += r;
    }
    return got;
}

/// `get <id>`: commit Claude's leftover work inside the peck and write a
/// bundle of branch `pelican` to stdout. Wakes the peck; never creates it.
pub fn get(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    const st = try daemonStatus(ctx, &c);
    try requireFull(ctx, st);
    _ = try existing(ctx, &c, name);
    const r = try execShell(ctx, &c, name, get_script);
    if (r.code != 0) {
        try ctx.err.print("{s}\n", .{std.mem.trimEnd(u8, r.output, "\r\n")});
        return dieText(ctx, "pelican: get: git in the peck could not prepare a bundle");
    }
    _ = try readOut(ctx, &c, name);
    const clean = try execShell(ctx, &c, name, cleanup_script);
    if (clean.code != 0) try ctx.err.writeAll("pelican: get: the bundle left inside the peck was not removed\n");
    return exit.ok;
}

/// Copy the staged bundle out by offset, base64 at a time, checking that it
/// makes progress and matches the size the daemon reports.
fn readOut(ctx: *Ctx, c: *Client, name: []const u8) anyerror!u64 {
    const a = ctx.arena;
    const chunk = readChunk();
    var offset: u64 = 0;
    var got: u64 = 0;
    var want: ?u64 = null;
    while (true) {
        var p = protocol.Obj.init(a);
        try p.str(a, "name", name);
        try p.str(a, "path", get_bundle_rel);
        try p.int(a, "offset", offset);
        try p.int(a, "length", @as(u64, chunk));
        const r = try callOk(ctx, c, .read, p.value());
        const size = protocol.getU64(r, "size") orelse 0;
        if (want == null) {
            want = size;
            if (size == 0) return die(ctx, "get: the peck produced an empty bundle", .{});
        } else if (want.? != size) return die(ctx, "get: the bundle changed while it was being read", .{});
        const data = try protocol.decodeBase64(a, protocol.getStr(r, "data") orelse "");
        if (data.len == 0) {
            if (protocol.getBool(r, "eof") orelse true) break;
            return die(ctx, "get: the peck stopped answering at byte {d} of {d}", .{ offset, size });
        }
        try ctx.out.writeAll(data);
        offset += data.len;
        got += data.len;
        if (offset >= size) break;
    }
    if (got == 0) return die(ctx, "get: the peck produced an empty bundle", .{});
    try ctx.out.flush();
    return got;
}

/// `rm <id>`: destroy the peck. Empty stdout on success.
pub fn remove(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    if (rowNamed(try callOk(ctx, &c, .list, null), name) == null) return dieText(ctx, not_found_msg);
    var p = protocol.Obj.init(a);
    try p.str(a, "name", name);
    _ = try callOk(ctx, &c, .destroy, p.value());
    return exit.ok;
}

/// `peck list [--json]`: pecks only, public ids.
pub fn list(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var as_json = false;
    for (args) |x| {
        if (std.mem.eql(u8, x, "--json")) {
            as_json = true;
            continue;
        }
        if (std.mem.eql(u8, x, "--")) break;
        return usage(ctx);
    }
    var c = try connect(ctx);
    defer c.close();
    const r = try callOk(ctx, &c, .list, null);
    const all = if (protocol.getField(r, "instances")) |v| (if (v == .array) v.array.items else &.{}) else &.{};
    const rows = try peckRows(ctx.arena, all);
    if (as_json) try writeListJson(ctx.out, rows) else try writeListTable(ctx.arena, ctx.out, rows, nowMs());
    return exit.ok;
}

// ---- the embedded script ----

/// `pelican client`: the script, byte for byte.
pub fn cmdClient(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    if (args.len > 0) {
        try ctx.err.writeAll("usage: pelican client\n");
        return exit.usage;
    }
    try ctx.out.writeAll(script);
    return exit.ok;
}

/// Absolute path of this executable (`$0` for the script), or "".
fn selfExe(a: std.mem.Allocator) []const u8 {
    var buf: [4096]u8 = undefined;
    const n = linux.readlink("/proc/self/exe", &buf, buf.len);
    if (linux.errno(n) != .SUCCESS or n == 0 or n >= buf.len) return "";
    const p = buf[0..n];
    if (p[0] != '/' or std.mem.endsWith(u8, p, " (deleted)")) return "";
    return a.dupe(u8, p) catch "";
}

/// The prelude that puts this binary's absolute path in PELICAN_BIN, so the
/// script's local calls are `"$PELICAN_BIN" peck ...`.
pub const prelude = "PELICAN_BIN=$0\nexport PELICAN_BIN\n";

/// Run the embedded script with `verb` as `$1` and `args` untouched. Used by
/// the public commands (run, diff, apply, login, logout, list, rm, allow).
pub fn runScript(ctx: *Ctx, verb: []const u8, args: []const []const u8) anyerror!u8 {
    const a = ctx.arena;
    const exe = selfExe(a);
    const bin = if (exe.len > 0) exe else "pelican";
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(a, "/bin/sh");
    try argv.append(a, "-c");
    try argv.append(a, try std.mem.concat(a, u8, &.{ prelude, script }));
    try argv.append(a, bin);
    try argv.append(a, verb);
    for (args) |x| try argv.append(a, x);
    var child = std.process.spawn(ctx.io, .{ .argv = argv.items }) catch |e| {
        try ctx.err.print("pelican: {s}: cannot start /bin/sh: {s}\n", .{ verb, @errorName(e) });
        return exit.failure;
    };
    const term = child.wait(ctx.io) catch |e| {
        try ctx.err.print("pelican: {s}: waiting for the script: {s}\n", .{ verb, @errorName(e) });
        return exit.failure;
    };
    return termCode(term);
}

/// Exit status of a finished child: its code, or 128+signal.
pub fn termCode(term: std.process.Child.Term) u8 {
    return switch (term) {
        .exited => |code| @intCast(std.math.clamp(code, 0, 255)),
        .signal => |sig| @intCast(@min(128 + @as(u32, @intFromEnum(sig)), 255)),
        else => 1,
    };
}

// ---- in-peck git steps ----
//
// Every step is fixed text: the peck supplies files, never commands. Git
// runs with system and global config off, a config we write ourselves, a
// fixed identity, an empty hooks dir and an empty template, so nothing in
// the workspace (config, hooks, fsmonitor, filters, signing, helpers) can
// run a program.

const git_env =
    \\export GIT_CONFIG_NOSYSTEM=1
    \\export GIT_CONFIG_GLOBAL=/dev/null
    \\export GIT_TERMINAL_PROMPT=0
    \\export GIT_ASKPASS=/bin/false
    \\export GIT_DIR=/workspace/.git
    \\export GIT_WORK_TREE=/workspace
    \\export GIT_AUTHOR_NAME=pelican
    \\export GIT_AUTHOR_EMAIL=pelican@peck
    \\export GIT_COMMITTER_NAME=pelican
    \\export GIT_COMMITTER_EMAIL=pelican@peck
    \\export HOME=/workspace/.git/peck-home
    \\mkdir -p /workspace/.git/peck-home
    \\
;

/// `/workspace` empty (dotfiles included), then `.git` claimed by one mkdir:
/// exit 4 means the peck already has work, anything else non-zero is a real
/// failure.
const claim_script =
    \\set -u
    \\if [ -e /workspace ] && [ ! -d /workspace ]; then echo "put: /workspace is not a directory"; exit 5; fi
    \\mkdir -p /workspace || exit 5
    \\for f in /workspace/* /workspace/.[!.]* /workspace/..?*; do
    \\  if [ -e "$f" ] || [ -h "$f" ]; then echo "put: workspace is not empty: $f"; exit 4; fi
    \\done
    \\mkdir /workspace/.git || exit 4
    \\exit 0
    \\
;

const put_script = git_env ++
    \\set -eu
    \\B=/workspace/.git/peck-in.bundle
    \\N=/workspace/.git/peck-nohooks
    \\F=/workspace/.git/peck-config
    \\mkdir -p "$N"
    \\: > "$N/empty-attributes"
    \\{
    \\  echo '[core]'
    \\  echo '  repositoryformatversion = 0'
    \\  echo '  bare = false'
    \\  echo '  hooksPath = /workspace/.git/peck-nohooks'
    \\  echo '  fsmonitor = false'
    \\  echo '  untrackedCache = false'
    \\  echo '  splitIndex = false'
    \\  echo '  attributesFile = /workspace/.git/peck-nohooks/empty-attributes'
    \\  echo '[gc]'
    \\  echo '  auto = 0'
    \\} > "$F"
    \\git init -q --template= /workspace
    \\cp "$F" /workspace/.git/config
    \\rm -f "$F"
    \\# Only refs/heads/pelican may come over: no other ref is accepted.
    \\git bundle list-heads "$B" > "$N/heads" || { echo "put: not a git bundle"; exit 6; }
    \\if [ ! -s "$N/heads" ]; then echo "put: the bundle advertises no ref"; exit 6; fi
    \\while read -r sha ref; do
    \\  case "$ref" in
    \\    refs/heads/pelican) ;;
    \\    *) echo "put: the bundle advertises $ref, not refs/heads/pelican"; exit 7 ;;
    \\  esac
    \\done < "$N/heads"
    \\git fetch -q --no-tags --no-write-fetch-head "$B" 'refs/heads/pelican:refs/heads/pelican'
    \\git checkout -q -f -B pelican refs/heads/pelican
    \\rm -f "$B" "$N/heads"
    \\exit 0
    \\
;

const get_script = git_env ++
    \\set -eu
    \\G=/workspace/.git
    \\N="$G/peck-nohooks"
    \\B="$G/peck-out.bundle"
    \\# Fresh each time: the peck may have filled it with hooks.
    \\rm -rf "$N"
    \\mkdir -p "$N"
    \\: > "$N/empty-attributes"
    \\rm -f "$B"
    \\if [ -f "$G/config" ]; then cp "$G/config" "$G/peck-config.bak"; fi
    \\# Claude's own config goes back however this ends.
    \\trap 'if [ -f "$G/peck-config.bak" ]; then mv "$G/peck-config.bak" "$G/config"; fi' EXIT
    \\{
    \\  echo '[core]'
    \\  echo '  repositoryformatversion = 0'
    \\  echo '  bare = false'
    \\  echo '  hooksPath = /workspace/.git/peck-nohooks'
    \\  echo '  fsmonitor = false'
    \\  echo '  untrackedCache = false'
    \\  echo '  splitIndex = false'
    \\  echo '  attributesFile = /workspace/.git/peck-nohooks/empty-attributes'
    \\  echo '[gc]'
    \\  echo '  auto = 0'
    \\} > "$G/config"
    \\git rev-parse --git-dir >/dev/null 2>&1 || { echo "get: no git repository in the peck"; exit 8; }
    \\# Claude's leftover work: tracked, deleted and untracked, never ignored.
    \\# An empty snapshot is skipped, so no empty commit is made.
    \\git add -A -- . >/dev/null 2>&1 || { echo "get: could not snapshot the workspace"; exit 9; }
    \\if ! git diff --cached --quiet -- ; then
    \\  git commit -q -m 'pelican: snapshot of work in the peck' || { echo "get: could not commit the snapshot"; exit 10; }
    \\fi
    \\# Not `branch -f`: git refuses that for the checked-out branch.
    \\git update-ref refs/heads/pelican HEAD >/dev/null 2>&1 || { echo "get: could not point pelican at the work"; exit 11; }
    \\git bundle create "$B" refs/heads/pelican >/dev/null 2>&1 || { echo "get: could not write the bundle"; exit 12; }
    \\chmod 0644 "$B"
    \\exit 0
    \\
;

const cleanup_script =
    \\set -u
    \\rm -f /workspace/.git/peck-out.bundle
    \\rm -rf /workspace/.git/peck-nohooks /workspace/.git/peck-home
    \\rm -f /workspace/.git/peck-config.bak
    \\exit 0
    \\
;

// ---- tests ----

const testing = std.testing;

test "peck: ids are [a-z0-9-]{1,32} and never lead with a hyphen" {
    try testing.expect(validId("repo"));
    try testing.expect(validId("my-repo-2"));
    try testing.expect(validId("a"));
    try testing.expect(validId("x" ** 32));
    try testing.expect(!validId(""));
    try testing.expect(!validId("-repo")); // the daemon rejects a leading hyphen internally
    try testing.expect(!validId("Repo"));
    try testing.expect(!validId("re po"));
    try testing.expect(!validId("re/po"));
    try testing.expect(!validId("x" ** 33));
}

test "peck: daemon names carry the prefix, public ids drop it" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqualStrings("peck-web", try daemonName(a, "web"));
    try testing.expectEqualStrings("web", publicId("peck-web").?);
    try testing.expect(publicId("web") == null);
    try testing.expect(publicId("peck-") == null);
    try testing.expect(publicId("peck-Bad") == null);
}

test "peck: the open line is one compact JSON line with a real boolean" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeOpened(&w, "web", true, "created");
    try testing.expectEqualStrings("{\"id\":\"web\",\"new\":true,\"state\":\"created\"}\n", w.buffered());
    var w2: std.Io.Writer = .fixed(&buf);
    try writeOpened(&w2, "web", false, "active");
    try testing.expectEqualStrings("{\"id\":\"web\",\"new\":false,\"state\":\"active\"}\n", w2.buffered());
}

test "peck: list --json shows pecks only, and [] when there are none" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"peck-web\",\"state\":\"active\"},{\"name\":\"build\",\"state\":\"idle\"},{\"name\":\"peck-api\",\"state\":\"evicted\"}]", .{});
    const rows = try peckRows(a, v.array.items);
    try testing.expectEqual(@as(usize, 2), rows.len);
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeListJson(&w, rows);
    try testing.expectEqualStrings("[{\"id\":\"web\",\"state\":\"active\"},{\"id\":\"api\",\"state\":\"evicted\"}]\n", w.buffered());
    var w2: std.Io.Writer = .fixed(&buf);
    try writeListJson(&w2, &.{});
    try testing.expectEqualStrings("[]\n", w2.buffered());
}

test "peck: the human table keeps its columns and shows public ids" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"peck-web\",\"state\":\"active\",\"agent\":\"claude\",\"memory_current\":1048576,\"memory_max\":268435456,\"last_active_ms\":1000}]", .{});
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeListTable(a, &w, v.array.items, 6000);
    const out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "NAME") != null);
    try testing.expect(std.mem.indexOf(u8, out, "STATE") != null);
    try testing.expect(std.mem.indexOf(u8, out, "peck-web") == null);
    try testing.expect(std.mem.indexOf(u8, out, "web") != null);
    try testing.expect(std.mem.indexOf(u8, out, "1MiB/256MiB") != null);
}

test "peck: a bundle may advertise nothing but refs/heads/pelican" {
    try testing.expect(std.mem.indexOf(u8, put_script, "refs/heads/pelican:refs/heads/pelican") != null);
    try testing.expect(std.mem.indexOf(u8, put_script, "bundle list-heads") != null);
    try testing.expect(std.mem.indexOf(u8, put_script, "git init -q --template=") != null);
    try testing.expect(std.mem.indexOf(u8, claim_script, "mkdir /workspace/.git") != null);
    // The emptiness check sees dotfiles too.
    try testing.expect(std.mem.indexOf(u8, claim_script, "/workspace/.[!.]*") != null);
}

test "peck: git in the peck runs with our config, never the workspace's" {
    for ([_][]const u8{ put_script, get_script }) |s| {
        try testing.expect(std.mem.indexOf(u8, s, "GIT_CONFIG_NOSYSTEM=1") != null);
        try testing.expect(std.mem.indexOf(u8, s, "GIT_CONFIG_GLOBAL=/dev/null") != null);
        try testing.expect(std.mem.indexOf(u8, s, "hooksPath = /workspace/.git/peck-nohooks") != null);
        try testing.expect(std.mem.indexOf(u8, s, "fsmonitor = false") != null);
        try testing.expect(std.mem.indexOf(u8, s, "pelican@peck") != null);
    }
    // get writes its own config and puts Claude's back afterwards.
    try testing.expect(std.mem.indexOf(u8, get_script, "mv \"$G/peck-config.bak\" \"$G/config\"") != null);
}

test "peck: chunks stay inside the daemon's raw body and line limits" {
    var c: Client = .{ .io = testing.io };
    try testing.expect(writeChunk(&c) >= 64 * 1024);
    try testing.expect(writeChunk(&c) <= 16 << 20);
    c.max_raw = 1 << 20;
    try testing.expectEqual(@as(usize, 1 << 20), writeChunk(&c));
    try testing.expect(readChunk() * 4 / 3 <= protocol.max_line);
    try testing.expect(readChunk() <= protocol.max_data);
}

test "peck: every verb needs a valid id; a bad one is refused before any call" {
    var ob: [1024]u8 = undefined;
    var eb: [1024]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PELICAN_SOCKET", "/tmp/pelican-p2-nonexistent/pelican.sock");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = ar.allocator();
    for ([_][]const u8{ "open", "put", "get", "rm" }) |verb| {
        err.end = 0;
        try testing.expectEqual(@as(u8, 1), cmd(&ctx, &.{ verb, "bad_id" }) catch 1);
        try testing.expectEqualStrings("pelican: invalid peck id\n", err.buffered());
    }
    err.end = 0;
    try testing.expectEqual(exit.usage, try cmd(&ctx, &.{}));
    err.end = 0;
    try testing.expectEqual(exit.usage, try cmd(&ctx, &.{"open"}));
    err.end = 0;
    try testing.expectEqual(exit.usage, try cmd(&ctx, &.{"live"}));
    err.end = 0;
    try testing.expectEqual(exit.usage, try cmd(&ctx, &.{"allow"}));
    err.end = 0;
    try testing.expectEqual(exit.usage, try cmd(&ctx, &.{ "list", "--bogus" }));
}

test "peck: no daemon is reported plainly, not as an unknown error" {
    var ob: [1024]u8 = undefined;
    var eb: [1024]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PELICAN_SOCKET", "/tmp/pelican-p2-nonexistent/pelican.sock");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = ar.allocator();
    try testing.expectEqual(@as(u8, 1), cmd(&ctx, &.{ "open", "web" }) catch 1);
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "daemon is not running") != null);
}

test "peck: the launcher gives the script PELICAN_BIN, the verb and its argv" {
    try testing.expect(std.mem.startsWith(u8, prelude, "PELICAN_BIN=$0"));
    try testing.expectEqual(@as(u8, 0), termCode(.{ .exited = 0 }));
    try testing.expectEqual(@as(u8, 64), termCode(.{ .exited = 64 }));
    try testing.expectEqual(@as(u8, 130), termCode(.{ .signal = @enumFromInt(2) }));
}

test "peck: client prints the embedded script unchanged" {
    var ob: [64 * 1024]u8 = undefined;
    var eb: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = ar.allocator();
    try testing.expectEqual(exit.ok, try cmdClient(&ctx, &.{}));
    try testing.expectEqualStrings(script, out.buffered());
    out.end = 0;
    try testing.expectEqual(exit.usage, try cmdClient(&ctx, &.{"x"}));
}
