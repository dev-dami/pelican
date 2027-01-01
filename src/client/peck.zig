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

/// The largest bundle `get` will copy out of a peck.
pub const max_bundle: u64 = 2 << 30;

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

/// The daemon says which rows are pecks (net.isPeck). The name alone proves
/// nothing: an unrelated instance may be called `peck-web`, and no verb may
/// touch it.
fn isPeck(row: std.json.Value) bool {
    return publicId(protocol.getStr(row, "name") orelse "") != null and protocol.getBool(row, "peck") orelse false;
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

/// One compact line: `{"id":"<id>","new":true,"state":"<state>","base":""}`.
/// `base` is the commit a peck with work was given, as the peck tells it.
pub fn writeOpened(w: *std.Io.Writer, id: []const u8, new: bool, state: []const u8, base: []const u8) !void {
    try w.print("{{\"id\":\"{s}\",\"new\":{s},\"state\":\"{s}\",\"base\":\"{s}\"}}\n", .{ id, if (new) "true" else "false", state, base });
}

/// The peck wrote this, so only a whole object id is passed on.
fn objectId(text: []const u8) []const u8 {
    if (text.len != 40 and text.len != 64) return "";
    for (text) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return "",
    };
    return text;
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

/// `peck list` in words: the existing table columns; a peck's NAME is its
/// public id, any other instance keeps its own name.
pub fn writeListTable(a: std.mem.Allocator, w: *std.Io.Writer, rows: []const std.json.Value, now_ms: i64) !void {
    const views = try a.alloc(std.json.Value, rows.len);
    for (rows, 0..) |row, i| views[i] = if (isPeck(row)) try publicRow(a, row) else row;
    try client_mod.writeTable(w, views, now_ms);
}

/// What `peck list` prints from the daemon's rows. The table shows every
/// instance, so nothing the user has seems to be gone. `--json` stays pecks
/// only: the script's `login` and `rm` checks read it.
pub fn writeList(a: std.mem.Allocator, w: *std.Io.Writer, all: []const std.json.Value, as_json: bool, now_ms: i64) !void {
    if (as_json) try writeListJson(w, try peckRows(a, all)) else try writeListTable(a, w, all, now_ms);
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

const not_found_msg = "pelican: peck not found; `pelican run` makes one";
const has_work_msg = "pelican: peck already has work";
const bad_id_msg = "pelican: invalid peck id";

/// A daemon's refusal as the user of peck `id` can read it: no error code, no
/// `peck-` name, and "peck" for what the daemon calls an instance.
pub fn plainMessage(a: std.mem.Allocator, id: []const u8, err: protocol.ErrorBody) error{OutOfMemory}![]const u8 {
    const name = try daemonName(a, id);
    const named = std.mem.indexOf(u8, err.message, name) != null;
    if (named and std.mem.eql(u8, err.code, protocol.code.not_found))
        return "this repo has no peck yet; run `pelican run` first";
    var text = err.message;
    for ([_][2][]const u8{
        .{ try std.fmt.allocPrint(a, "instance '{s}'", .{name}), try std.fmt.allocPrint(a, "peck {s}", .{id}) },
        .{ name, id },
        .{ "the instance", "the peck" },
        .{ "instance", "peck" },
    }) |pair| text = try std.mem.replaceOwned(u8, a, text, pair[0], pair[1]);
    return text;
}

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
    return callIn(ctx, ctx.arena, c, method, params);
}

fn callIn(ctx: *Ctx, a: std.mem.Allocator, c: *Client, method: protocol.Method, params: ?std.json.Value) anyerror!std.json.Value {
    const resp = c.call(a, method, params) catch |e| switch (e) {
        error.ConnectionClosed => return die(ctx, "lost connection to the daemon (it stopped or restarted)", .{}),
        else => return die(ctx, "{s}: {s}", .{ verbName(method), @errorName(e) }),
    };
    if (resp.@"error") |err| {
        if (std.mem.eql(u8, err.code, protocol.code.not_found)) return dieText(ctx, not_found_msg);
        const name = if (params) |p| protocol.getStr(p, "instance") orelse protocol.getStr(p, "name") else null;
        const id = publicId(name orelse "") orelse "";
        return die(ctx, "{s}", .{try plainMessage(a, id, err)});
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

/// What is in the peck's /workspace: nothing worth keeping (new, or a first
/// copy that did not finish), or work.
const Workspace = union(enum) {
    empty,
    /// The commit the peck was given, or "" when the peck cannot say.
    work: []const u8,
};

/// Look at the workspace. This is also the first thing run in a peck, so a
/// peck whose network the daemon refuses stops here with the daemon's reason.
fn inspect(ctx: *Ctx, c: *Client, name: []const u8) anyerror!Workspace {
    const r = try execShell(ctx, c, name, inspect_script);
    if (r.code != 0) {
        try printPeck(ctx, r.output);
        return die(ctx, "cannot look at the peck's workspace", .{});
    }
    return workspace(r.output);
}

/// What `inspect_script` printed.
fn workspace(output: []const u8) Workspace {
    var lines = std.mem.splitScalar(u8, output, '\n');
    if (std.mem.eql(u8, lines.first(), "empty")) return .empty;
    return .{ .work = objectId(lines.next() orelse "") };
}

/// Text that came out of a peck, with control characters spelled out so it
/// cannot drive a terminal.
fn writePlain(w: *std.Io.Writer, text: []const u8) !void {
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        const ch = text[i];
        if (ch == 0xc2 and i + 1 < text.len and text[i + 1] >= 0x80 and text[i + 1] <= 0x9f) {
            i += 1;
            try w.print("\\x{x:0>2}", .{text[i]});
        } else if ((ch < 0x20 and ch != '\n' and ch != '\t') or ch == 0x7f) {
            try w.print("\\x{x:0>2}", .{ch});
        } else try w.writeByte(ch);
    }
}

fn printPeck(ctx: *Ctx, output: []const u8) !void {
    const text = std.mem.trimEnd(u8, output, "\r\n");
    if (text.len == 0) return;
    try writePlain(ctx.err, text);
    try ctx.err.writeByte('\n');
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
    const resumed = c.call(ctx.arena, .@"resume", p.value()) catch null;
    const r = try callOk(ctx, c, .list, null);
    const now = if (rowNamed(r, name)) |row| protocol.getStr(row, "state") orelse "?" else "?";
    // Still asleep: say why (a full server), not what the next step would say.
    if (sleeps(now)) if (resumed) |x| if (x.@"error") |e| return die(ctx, "{s}", .{e.message});
    return now;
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
    if (std.mem.eql(u8, verb, "preview")) return preview(ctx, rest);
    return usage(ctx);
}

fn usage(ctx: *Ctx) anyerror!u8 {
    try ctx.err.writeAll("usage: pelican peck open|put|get|list|rm|live|allow|preview <id>\n");
    return exit.usage;
}

fn idArg(ctx: *Ctx, rest: []const []const u8) anyerror![]const u8 {
    if (rest.len < 1) return error.NoId;
    const id = rest[0];
    if (!validId(id)) return dieText(ctx, bad_id_msg);
    return id;
}

/// A port as a person types it: digits only, 1 to 65535.
pub fn parsePort(text: []const u8) ?u16 {
    for (text) |c| if (!std.ascii.isDigit(c)) return null;
    const port = std.fmt.parseInt(u16, text, 10) catch return null;
    return if (port == 0) null else port;
}

/// `preview <id> [port]`: one line, a login link to the dev server in the
/// peck. The link holds a token, so it goes to stdout and nowhere else.
fn preview(ctx: *Ctx, rest: []const []const u8) anyerror!u8 {
    if (rest.len < 1 or rest.len > 2) return usage(ctx);
    const id = rest[0];
    if (!validId(id)) return dieText(ctx, bad_id_msg);
    const port: ?u16 = if (rest.len == 2) parsePort(rest[1]) orelse return usage(ctx) else null;
    const a = ctx.arena;
    var c = try connect(ctx);
    defer c.close();
    var p = protocol.Obj.init(a);
    try p.str(a, "instance", try daemonName(a, id));
    if (port) |n| try p.put(a, "port", .{ .integer = n });
    const r = try callOk(ctx, &c, .peck_preview, p.value());
    const url = protocol.getStr(r, "url") orelse return die(ctx, "the daemon sent no preview link", .{});
    try ctx.out.print("{s}\n", .{url});
    return exit.ok;
}

/// Create the peck if it is missing, wake it if asleep. `open` is the only
/// verb that creates. `new` means the repo still has to be copied in.
pub fn openPeck(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    const st = try daemonStatus(ctx, &c);
    try requireFull(ctx, st);
    if (rowNamed(try callOk(ctx, &c, .list, null), name)) |row| return reopen(ctx, &c, id, name, row);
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
        // Someone else created it between the list and here.
        if (std.mem.eql(u8, err.code, protocol.code.exists)) {
            const again = rowNamed(try callOk(ctx, &c, .list, null), name) orelse return dieText(ctx, not_found_msg);
            return reopen(ctx, &c, id, name, again);
        }
        return die(ctx, "cannot make the peck: {s}", .{try plainMessage(a, id, err)});
    }
    // A look that fails leaves the peck where it is. Another run may have
    // found it by now, copied a repo in and started Claude, so removing it by
    // name could destroy that work. The next `open` looks again.
    _ = try inspect(ctx, &c, name);
    const state = protocol.getStr(spawned.result, "state") orelse "created";
    try writeOpened(ctx.out, id, true, state, "");
    return exit.ok;
}

fn reopen(ctx: *Ctx, c: *Client, id: []const u8, name: []const u8, row: std.json.Value) anyerror!u8 {
    try checkPeckRow(ctx, row, name);
    const state = try wake(ctx, c, name, protocol.getStr(row, "state") orelse "?");
    const look = try inspect(ctx, c, name);
    try writeOpened(ctx.out, id, look == .empty, state, switch (look) {
        .empty => "",
        .work => |base| base,
    });
    return exit.ok;
}

/// A row that only has a peck's name is never operated on.
fn checkPeckRow(ctx: *Ctx, row: std.json.Value, name: []const u8) Failure!void {
    if (!isPeck(row)) return die(ctx, "'{s}' exists but is not a peck; it was left alone", .{name});
}

/// The peck's row, checked and woken, or "peck not found". `get`, `put` and
/// `live` never create.
pub fn existing(ctx: *Ctx, c: *Client, name: []const u8) anyerror!void {
    const st = try daemonStatus(ctx, c);
    try requireFull(ctx, st);
    const row = rowNamed(try callOk(ctx, c, .list, null), name) orelse return dieText(ctx, not_found_msg);
    try checkPeckRow(ctx, row, name);
    _ = try wake(ctx, c, name, protocol.getStr(row, "state") orelse "?");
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

/// Random hex naming one request's staging file, so that two requests never
/// share one.
fn nonce(ctx: *Ctx) Failure![16]u8 {
    var raw: [8]u8 = undefined;
    if (linux.getrandom(&raw, raw.len, 0) != raw.len) return die(ctx, "cannot read random bytes", .{});
    return std.fmt.bytesToHex(raw, .lower);
}

/// `put <id>`: a git bundle on stdin becomes the peck's /workspace, checked
/// out on branch `pelican`. Refuses a peck that already has work; a copy that
/// did not finish is done again.
pub fn put(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    try existing(ctx, &c, name);
    // No look first: claiming is a command in the peck too, so a network the
    // daemon refuses stops here just the same.
    // 1. Mark the copy as started, before a byte lands.
    const claim = try execShell(ctx, &c, name, claim_script);
    switch (claim.code) {
        0 => {},
        4 => return dieText(ctx, has_work_msg),
        else => {
            try printPeck(ctx, claim.output);
            return die(ctx, "put: the workspace could not be claimed", .{});
        },
    }
    // 2. Stage the bundle under .git, one bounded chunk at a time.
    const tag = try nonce(ctx);
    try stage(ctx, &c, name, try std.fmt.allocPrint(a, ".git/peck-in-{s}.bundle", .{tag}));
    // 3. Git runs inside only: fetch the one advertised ref, check it out.
    const r = try execShell(ctx, &c, name, try std.fmt.allocPrint(a, "N={s}\n{s}", .{ tag, put_script }));
    if (r.code == 4) return dieText(ctx, has_work_msg);
    if (r.code != 0) {
        try printPeck(ctx, r.output);
        return dieText(ctx, "pelican: put: git in the peck refused this bundle");
    }
    return exit.ok;
}

/// Chunked `.write` with append: bounded memory, and a written count that
/// has to match what we sent.
fn stage(ctx: *Ctx, c: *Client, name: []const u8, path: []const u8) anyerror!void {
    const a = ctx.arena;
    const chunk = writeChunk(c);
    const buf = try a.alloc(u8, chunk);
    var first = true;
    var total: usize = 0;
    while (true) {
        const n = readStdin(buf) catch |e| return die(ctx, "put: reading stdin: {s}", .{@errorName(e)});
        if (n == 0) break;
        try writePiece(ctx, c, name, path, buf[0..n], !first);
        first = false;
        total += n;
    }
    if (total == 0) return die(ctx, "put: no git bundle on stdin", .{});
}

fn writePiece(ctx: *Ctx, c: *Client, name: []const u8, path: []const u8, data: []const u8, append: bool) anyerror!void {
    const a = ctx.arena;
    var p = protocol.Obj.init(a);
    try p.str(a, "name", name);
    try p.str(a, "path", path);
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

/// `get <id>`: write a bundle of branch `pelican` holding all of Claude's work
/// to stdout, changing nothing Claude can see. Wakes the peck; never creates it.
pub fn get(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    try existing(ctx, &c, name);
    _ = try inspect(ctx, &c, name);
    const tag = try nonce(ctx);
    const path = try std.fmt.allocPrint(a, ".git/peck-out-{s}.bundle", .{tag});
    // Removed however this ends: a failed step, a lost daemon or a reader that
    // went away.
    defer _ = execShell(ctx, &c, name, std.fmt.allocPrint(a, "rm -f /workspace/{s}", .{path}) catch "true") catch {};
    const r = try execShell(ctx, &c, name, try std.fmt.allocPrint(a, "N={s}\n{s}", .{ tag, get_script }));
    if (r.code != 0) {
        try printPeck(ctx, r.output);
        return dieText(ctx, "pelican: get: git in the peck could not prepare a bundle");
    }
    try readOut(ctx, &c, name, path);
    return exit.ok;
}

/// Copy the staged bundle out by offset, base64 at a time. Memory is bounded
/// by one chunk, and exactly the advertised size comes out.
fn readOut(ctx: *Ctx, c: *Client, name: []const u8, path: []const u8) anyerror!void {
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    var offset: u64 = 0;
    var size: u64 = 0;
    while (offset == 0 or offset < size) {
        _ = scratch.reset(.retain_capacity);
        const a = scratch.allocator();
        var p = protocol.Obj.init(a);
        try p.str(a, "name", name);
        try p.str(a, "path", path);
        try p.int(a, "offset", offset);
        try p.int(a, "length", @as(u64, readChunk()));
        const r = try callIn(ctx, a, c, .read, p.value());
        const now = protocol.getU64(r, "size") orelse 0;
        if (offset == 0) {
            size = now;
            if (size == 0) return die(ctx, "get: the peck produced an empty bundle", .{});
            if (size > max_bundle) return die(ctx, "get: the peck's work is {d} bytes, over the limit of {d}", .{ size, max_bundle });
        } else if (now != size) return die(ctx, "get: the bundle changed while it was being read", .{});
        const data = try protocol.decodeBase64(a, protocol.getStr(r, "data") orelse "");
        if (data.len == 0 or data.len > size - offset)
            return die(ctx, "get: the peck stopped at byte {d} of {d}", .{ offset, size });
        try ctx.out.writeAll(data);
        offset += data.len;
    }
    try ctx.out.flush();
}

/// `rm <id>`: destroy the peck. Empty stdout on success.
pub fn remove(ctx: *Ctx, id: []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = try daemonName(a, id);
    var c = try connect(ctx);
    defer c.close();
    const row = rowNamed(try callOk(ctx, &c, .list, null), name) orelse return dieText(ctx, not_found_msg);
    try checkPeckRow(ctx, row, name);
    var p = protocol.Obj.init(a);
    try p.str(a, "name", name);
    _ = try callOk(ctx, &c, .destroy, p.value());
    try ctx.out.print("removed peck {s}, with any work you had not applied\n", .{id});
    return exit.ok;
}

/// `peck list [--json]`: see `writeList`.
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
    try writeList(ctx.arena, ctx.out, all, as_json, nowMs());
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
// Every step is fixed text: the peck supplies files, never commands. Git runs
// with system and global config off and hooks disabled. `put` writes into a
// workspace nobody has worked in; `get` works on a private copy of the git
// metadata, so the peck's own config never runs and nothing of Claude's moves.

/// One line: whether the workspace holds work. Work is followed by the commit
/// `put` recorded, if the peck still has it. The whole look holds the lock that
/// `claim_script` and `put_script` take, so a copy still being written is never
/// called work. The wait is bounded: a program in the peck can take it too.
const inspect_script =
    \\set -u
    \\mkdir -p /workspace || exit 5
    \\exec 9</workspace && flock -w 120 9 || { echo "the workspace stayed locked; try again"; exit 5; }
    \\if [ -e /workspace/.git/peck-partial ] || [ -z "$(find /workspace -mindepth 1 ! -path /workspace/.git 2>/dev/null | head -n 1)" ]; then
    \\  echo empty
    \\else
    \\  echo work
    \\  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
    \\    --git-dir=/workspace/.git rev-parse -q --verify refs/peck/base 2>/dev/null || true
    \\fi
    \\
;

/// `.git/peck-partial` is there from the first byte of a copy to its last step,
/// and only then. Exit 4 means the peck already has work.
const claim_script =
    \\set -u
    \\mkdir -p /workspace || exit 5
    \\exec 9</workspace && flock 9 || exit 5
    \\if [ ! -e /workspace/.git/peck-partial ]; then
    \\  [ -z "$(find /workspace -mindepth 1 ! -path /workspace/.git | head -n 1)" ] || exit 4
    \\  mkdir -p /workspace/.git && : > /workspace/.git/peck-partial || exit 5
    \\fi
    \\exit 0
    \\
;

const put_script =
    \\set -eu
    \\G=/workspace/.git
    \\B="$G/peck-in-$N.bundle"
    \\cd /workspace
    \\# One at a time; the second finds the first one's work and stops.
    \\exec 9</workspace
    \\flock 9
    \\[ -e "$G/peck-partial" ] || { rm -f "$B"; exit 4; }
    \\# Whatever an unfinished copy left goes.
    \\find /workspace -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
    \\find "$G" -mindepth 1 -maxdepth 1 ! -name peck-partial ! -name 'peck-in-*' -exec rm -rf {} +
    \\export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
    \\g() {
    \\  git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c gc.auto=0 \
    \\    -c protocol.allow=never -c protocol.file.allow=always \
    \\    -c transfer.fsckObjects=true -c fetch.fsckObjects=true "$@"
    \\}
    \\g init -q --template= .
    \\# Only refs/heads/pelican may come over: no other ref is accepted.
    \\heads=$(g bundle list-heads "$B") || { echo "put: not a git bundle"; exit 6; }
    \\[ "${heads#* }" = refs/heads/pelican ] || { echo "put: the bundle must advertise refs/heads/pelican and nothing else"; exit 7; }
    \\g fetch -q --no-tags --no-write-fetch-head "$B" refs/heads/pelican:refs/heads/pelican
    \\# Creating files is most of a copy, and it scales with more writers (git
    \\# 2.32). The cache limit bounds what eight of them can hold in a small peck.
    \\g -c checkout.workers=8 -c core.deltaBaseCacheLimit=32m checkout -q -f -B pelican refs/heads/pelican
    \\# What was sent stays reachable, whatever is rewritten later.
    \\g update-ref refs/peck/base HEAD
    \\# The copied commit carries the user's identity; Claude commits as them.
    \\who=$(g log -1 --format=%an)
    \\mail=$(g log -1 --format=%ae)
    \\g config -- user.name "$who"
    \\g config -- user.email "$mail"
    \\rm -f "$G"/peck-in-*.bundle "$G/peck-partial"
    \\exit 0
    \\
;

/// HEAD, the refs, the index and the exclude list are copied into a throwaway
/// repository that borrows the objects. The tip is the work tree as it stands,
/// with HEAD and every other branch, stash and the sent commit behind it.
const get_script =
    \\set -eu
    \\L=/workspace/.git
    \\[ ! -e "$L/peck-partial" ] || { echo "get: the first copy to this peck did not finish; run \`pelican run\` again"; exit 13; }
    \\[ -f "$L/HEAD" ] && [ -d "$L/objects" ] || { echo "get: no git repository in the peck"; exit 8; }
    \\find "$L" -maxdepth 1 -name 'peck-out-*' -mmin +60 -exec rm -f {} +
    \\P=$(mktemp -d /tmp/peck-get.XXXXXX)
    \\trap 'rm -rf "$P"' EXIT
    \\export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_OPTIONAL_LOCKS=0
    \\export GIT_AUTHOR_NAME=Pelican GIT_AUTHOR_EMAIL=pelican@localhost
    \\export GIT_COMMITTER_NAME=Pelican GIT_COMMITTER_EMAIL=pelican@localhost
    \\R="$P/repo"
    \\git init -q --bare --template= "$R"
    \\cp "$L/HEAD" "$R/HEAD"
    \\[ ! -f "$L/packed-refs" ] || cp "$L/packed-refs" "$R/packed-refs"
    \\[ ! -d "$L/refs" ] || cp -R "$L/refs/." "$R/refs/"
    \\echo "$L/objects" > "$R/objects/info/alternates"
    \\# -p keeps the index's time, which git needs to notice same-second edits.
    \\[ ! -f "$L/index" ] || cp -p "$L/index" "$P/index"
    \\for f in "$L"/sharedindex.*; do [ ! -f "$f" ] || cp -p "$f" "$R/"; done
    \\[ ! -f "$L/info/exclude" ] || { mkdir -p "$R/info"; cp "$L/info/exclude" "$R/info/exclude"; }
    \\export GIT_DIR="$R" GIT_WORK_TREE=/workspace GIT_INDEX_FILE="$P/index"
    \\cd /workspace
    \\g() { git -c core.bare=false -c core.hooksPath=/dev/null -c core.fsmonitor=false -c gc.auto=0 "$@"; }
    \\head=$(g rev-parse -q --verify 'HEAD^{commit}') || head=
    \\[ -f "$P/index" ] || [ -z "$head" ] || g read-tree "$head"
    \\g add -A -- . >"$P/log" 2>&1 || { cat "$P/log"; echo "get: could not snapshot the workspace"; exit 9; }
    \\nested=$(g ls-files --stage | grep '^160000 ' | cut -f2-) || nested=
    \\[ -z "$nested" ] || { echo "get: the peck holds a nested git repository, whose files cannot be returned: $nested"; echo "Ask Claude to remove its .git, then try again."; exit 14; }
    \\tree=$(g write-tree)
    \\tips=$(g for-each-ref --format='%(objectname)' refs/heads refs/stash refs/peck)
    \\parents=
    \\[ -z "$head" ] || parents="-p $head"
    \\if [ -n "$head$tips" ]; then
    \\  for t in $(g merge-base --independent $head $tips); do
    \\    [ "$t" = "$head" ] || parents="$parents -p $t"
    \\  done
    \\fi
    \\# No empty commit when HEAD already says it all.
    \\if [ -z "$head" ] || [ "$parents" != "-p $head" ] || [ "$tree" != "$(g rev-parse "$head^{tree}")" ]; then
    \\  # Dated like its parent: the same work is the same commit every time, so
    \\  # applying it again finds the branch already there.
    \\  when=0
    \\  [ -z "$head" ] || when=$(g log -1 --format=%ct "$head")
    \\  export GIT_AUTHOR_DATE="@$when +0000" GIT_COMMITTER_DATE="@$when +0000"
    \\  head=$(g commit-tree "$tree" $parents -m 'pelican: snapshot of work in the peck')
    \\fi
    \\g update-ref --no-deref refs/heads/pelican "$head"
    \\g bundle create "$L/peck-out-$N.bundle" refs/heads/pelican >/dev/null 2>&1 || { echo "get: could not write the bundle"; exit 12; }
    \\chmod 0644 "$L/peck-out-$N.bundle"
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

test "peck: a daemon refusal reaches the user with the public name and no code" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const missing = try plainMessage(a, "web", .{ .code = protocol.code.not_found, .message = "no instance 'peck-web'" });
    try std.testing.expectEqualStrings("this repo has no peck yet; run `pelican run` first", missing);
    const busy = try plainMessage(a, "web", .{ .code = protocol.code.busy, .message = "instance 'peck-web' is busy; peck-web waits" });
    try std.testing.expectEqualStrings("peck web is busy; web waits", busy);
    const other = try plainMessage(a, "web", .{ .code = protocol.code.not_found, .message = "claude is missing" });
    try std.testing.expectEqualStrings("claude is missing", other);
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
    try writeOpened(&w, "web", true, "created", "");
    try testing.expectEqualStrings("{\"id\":\"web\",\"new\":true,\"state\":\"created\",\"base\":\"\"}\n", w.buffered());
    var w2: std.Io.Writer = .fixed(&buf);
    try writeOpened(&w2, "web", false, "active", "0123456789012345678901234567890123456789");
    try testing.expectEqualStrings("{\"id\":\"web\",\"new\":false,\"state\":\"active\",\"base\":\"0123456789012345678901234567890123456789\"}\n", w2.buffered());
}

test "peck: list --json shows pecks only, and [] when there are none" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"peck-web\",\"peck\":true,\"image\":\"host\",\"agent\":\"claude\",\"state\":\"active\"},{\"name\":\"build\",\"image\":\"host\",\"agent\":\"claude\",\"state\":\"idle\"},{\"name\":\"peck-legacy\",\"image\":\"host\",\"state\":\"idle\"},{\"name\":\"peck-other\",\"image\":\"agent\",\"agent\":\"claude\",\"state\":\"idle\"},{\"name\":\"peck-api\",\"peck\":true,\"image\":\"host\",\"agent\":\"claude\",\"state\":\"evicted\"}]", .{});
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
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"peck-web\",\"peck\":true,\"image\":\"host\",\"state\":\"active\",\"agent\":\"claude\",\"memory_current\":1048576,\"memory_max\":268435456,\"last_active_ms\":1000}]", .{});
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

test "peck: the human table shows every instance, and only pecks by public id" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"peck-web\",\"peck\":true,\"image\":\"host\",\"agent\":\"claude\",\"state\":\"active\"},{\"name\":\"w1\",\"image\":\"minimal\",\"state\":\"idle\"},{\"name\":\"peck-legacy\",\"image\":\"host\",\"state\":\"evicted\"}]", .{});
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeList(a, &w, v.array.items, false, 0);
    var lines = std.mem.splitScalar(u8, w.buffered(), '\n');
    for ([_][]const u8{ "NAME ", "web ", "w1 ", "peck-legacy " }) |start|
        try testing.expect(std.mem.startsWith(u8, lines.next().?, start));
    try testing.expectEqualStrings("", lines.rest());
    var w2: std.Io.Writer = .fixed(&buf);
    try writeList(a, &w2, v.array.items, true, 0);
    try testing.expectEqualStrings("[{\"id\":\"web\",\"state\":\"active\"}]\n", w2.buffered());
}

test "peck: only a whole object id from a peck is passed on" {
    const sha1 = "0123456789abcdef0123456789abcdef01234567";
    const sha256 = sha1 ++ "0123456789abcdef01234567";
    try testing.expectEqualStrings(sha1, workspace("work\n" ++ sha1 ++ "\n").work);
    try testing.expectEqualStrings(sha256, workspace("work\n" ++ sha256 ++ "\n").work);
    for ([_][]const u8{ "", "abc", sha1[1..], sha1 ++ "0", "A" ++ sha1[1..], "\"" ++ sha1[1..], "g" ++ sha1[1..] }) |bad| {
        var buf: [128]u8 = undefined;
        try testing.expectEqualStrings("", workspace(try std.fmt.bufPrint(&buf, "work\n{s}\n", .{bad})).work);
    }
    try testing.expectEqualStrings("", workspace("work\n").work);
    try testing.expect(workspace("empty\n") == .empty);
}

test "peck: a bundle may advertise nothing but refs/heads/pelican" {
    try testing.expect(std.mem.indexOf(u8, put_script, "refs/heads/pelican:refs/heads/pelican") != null);
    try testing.expect(std.mem.indexOf(u8, put_script, "bundle list-heads") != null);
    try testing.expect(std.mem.indexOf(u8, put_script, "g init -q --template=") != null);
    // Only the file transport, and every object checked.
    for ([_][]const u8{ "protocol.allow=never", "protocol.file.allow=always", "transfer.fsckObjects=true", "fetch.fsckObjects=true" }) |set|
        try testing.expect(std.mem.indexOf(u8, put_script, set) != null);
}

test "peck: the look waits, for a bounded time, on the lock a copy holds" {
    const lock = std.mem.indexOf(u8, inspect_script, "flock -w 120 9").?;
    try testing.expect(lock < std.mem.indexOf(u8, inspect_script, "peck-partial").?);
    for ([_][]const u8{ claim_script, put_script }) |s| try testing.expect(std.mem.indexOf(u8, s, "exec 9</workspace") != null);
}

test "peck: git in the peck never reads system, global or hook settings" {
    for ([_][]const u8{ inspect_script, put_script, get_script }) |s| {
        try testing.expect(std.mem.indexOf(u8, s, "GIT_CONFIG_NOSYSTEM=1") != null);
        try testing.expect(std.mem.indexOf(u8, s, "GIT_CONFIG_GLOBAL=/dev/null") != null);
        try testing.expect(std.mem.indexOf(u8, s, "core.hooksPath=/dev/null") != null);
        try testing.expect(std.mem.indexOf(u8, s, "core.fsmonitor=false") != null);
    }
    // get works on a copy: it never writes the live config or index.
    try testing.expect(std.mem.indexOf(u8, get_script, "GIT_DIR=\"$R\"") != null);
    try testing.expect(std.mem.indexOf(u8, get_script, "GIT_INDEX_FILE=\"$P/index\"") != null);
    try testing.expect(std.mem.indexOf(u8, get_script, "$L/config") == null);
}

test "peck: text from a peck cannot drive a terminal" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writePlain(&w, "a\x1b[31m\tb\r\x07\x7f\xc2\x9b\xc3\xa9\n");
    try testing.expectEqualStrings("a\\x1b[31m\tb\\x0d\\x07\\x7f\\x9b\xc3\xa9\n", w.buffered());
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

test "preview: a port is plain digits from 1 to 65535" {
    try std.testing.expectEqual(@as(?u16, 1), parsePort("1"));
    try std.testing.expectEqual(@as(?u16, 65535), parsePort("65535"));
    for ([_][]const u8{ "", "0", "65536", "99999999999999999999", "+80", "-80", "8_0", "0x50", "80 ", "80a" }) |bad|
        try std.testing.expectEqual(@as(?u16, null), parsePort(bad));
}

test "preview: a bad id or port is refused before the daemon is asked" {
    var out_buf: [512]u8 = undefined;
    var err_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var err: std.Io.Writer = .fixed(&err_buf);
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    for ([_][]const []const u8{
        &.{"preview"},
        &.{ "preview", "web", "0" },
        &.{ "preview", "web", "+80" },
        &.{ "preview", "web", "80", "81" },
    }) |argv| try std.testing.expectEqual(exit.usage, try cmd(&ctx, argv));
    try std.testing.expectEqual(exit.failure, try cmd(&ctx, &.{ "preview", "-web" }));
    try std.testing.expectEqualStrings("", out.buffered());
}
