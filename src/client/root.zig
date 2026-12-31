//! client: connects to the daemon socket, sends one protocol Request per CLI
//! primitive, prints the Response. Owns argv -> params for each Method.
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");
const platform = @import("../platform/root.zig");
const cli_version = @import("../cli/root.zig").version;
const help = @import("../cli/root.zig").help;
const cfg_units = @import("../config/root.zig").units;

pub const top = @import("top.zig");
pub const term = @import("term.zig");

pub const Client = struct {
    io: std.Io,
    next_id: u64 = 1,
    fd: i32 = -1,
    lb: protocol.LineBuffer = .{},
    /// Owns the line buffer.
    buf_gpa: std.mem.Allocator = std.heap.page_allocator,
    /// Last error the daemon sent (code + message), copied here.
    err_code: [32]u8 = undefined,
    err_code_len: usize = 0,
    err_msg: [512]u8 = undefined,
    err_msg_len: usize = 0,
    /// The daemon's raw-body limit from hello (`max_raw`; limits.max_raw_write).
    max_raw: u64 = protocol.max_raw,
    /// Ids sent and not yet answered.
    pending: std.ArrayList(u64) = .empty,
    /// Lines that arrived for another pending id while waiting on one id;
    /// handed out when that id is waited on (replies may come out of order).
    stash: std.ArrayList(Stashed) = .empty,
    stash_bytes: usize = 0,

    const Stashed = struct { id: u64, line: []u8 };
    const max_stash_bytes: usize = 16 << 20;

    pub const Error = error{ NotImplemented, DaemonNotRunning, OutOfMemory, PermissionDenied, ConnectionClosed, DaemonError, UntrustedDaemon, PeerRejected, DaemonBusy } || protocol.Error;

    /// Why the daemon refused this process (code peer_rejected).
    pub const Rejection = struct {
        buf: [256]u8 = undefined,
        len: usize = 0,
        pub fn message(r: *const Rejection) []const u8 {
            return r.buf[0..r.len];
        }
    };

    /// Connect to `socket_path` and do the version handshake.
    pub fn connect(io: std.Io, socket_path: []const u8) Error!Client {
        return connectWith(io, socket_path, null);
    }

    /// `connect`; on error.PeerRejected the daemon's reason goes to `rej`.
    pub fn connectWith(io: std.Io, socket_path: []const u8, rej: ?*Rejection) Error!Client {
        var c: Client = .{ .io = io };
        c.fd = connectUnix(socket_path) catch |e| return switch (e) {
            error.AccessDenied => error.PermissionDenied,
            error.UntrustedDaemon => error.UntrustedDaemon,
            else => error.DaemonNotRunning,
        };
        errdefer c.close();
        var ab: [4096]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&ab);
        const a = fba.allocator();
        var p = protocol.Obj.init(a);
        try p.int(a, "version", protocol.version);
        try p.str(a, "client", "pelican " ++ cli_version);
        const r = c.call(a, .hello, p.value()) catch |e| switch (e) {
            // Refused at accept: the daemon may close before our hello
            // lands (EPIPE on send); its id-0 error is still readable.
            error.ConnectionClosed => c.wait(a, 0, null, struct {
                fn f(_: ?*anyopaque, _: protocol.Message) void {}
            }.f) catch return e,
            else => return e,
        };
        if (r.@"error") |e| {
            if (std.mem.eql(u8, e.code, protocol.code.version_mismatch)) return error.VersionMismatch;
            if (std.mem.eql(u8, e.code, protocol.code.permission_denied)) return error.PermissionDenied;
            if (std.mem.eql(u8, e.code, protocol.code.peer_rejected)) {
                if (rej) |out| {
                    out.len = @min(e.message.len, out.buf.len);
                    @memcpy(out.buf[0..out.len], e.message[0..out.len]);
                }
                return error.PeerRejected;
            }
            if (std.mem.eql(u8, e.code, protocol.code.busy)) {
                // Refused at accept: the daemon's connection cap (a2-e2e).
                if (rej) |out| {
                    out.len = @min(e.message.len, out.buf.len);
                    @memcpy(out.buf[0..out.len], e.message[0..out.len]);
                }
                return error.DaemonBusy;
            }
            return error.DaemonError;
        }
        if (protocol.getU64(r.result orelse .null, "max_raw")) |m| c.max_raw = m;
        return c;
    }

    /// Send one request, wait for its response. Streamed events and chunks
    /// for it are skipped; use `callStream` to see them.
    pub fn call(self: *Client, arena: std.mem.Allocator, method: protocol.Method, params: ?std.json.Value) Error!protocol.Response {
        return self.callStream(arena, method, params, null, struct {
            fn f(_: ?*anyopaque, _: protocol.Message) void {}
        }.f);
    }

    pub const Handler = *const fn (ctx: ?*anyopaque, msg: protocol.Message) void;

    /// Like `call`, handing every event/chunk for this request to `on`.
    pub fn callStream(self: *Client, arena: std.mem.Allocator, method: protocol.Method, params: ?std.json.Value, hctx: ?*anyopaque, on: Handler) Error!protocol.Response {
        const id = try self.send(arena, method, params);
        return self.wait(arena, id, hctx, on);
    }

    pub fn send(self: *Client, arena: std.mem.Allocator, method: protocol.Method, params: ?std.json.Value) Error!u64 {
        const id = self.next_id;
        self.next_id += 1;
        const line = try protocol.encodeAlloc(arena, .{ .request = .{ .id = id, .method = method, .params = params } });
        if (line.len > protocol.max_line) return error.LineTooLong;
        try self.pending.append(self.buf_gpa, id);
        try self.sendBytes(line);
        return id;
    }

    pub fn sendBytes(self: *Client, bytes: []const u8) Error!void {
        var off: usize = 0;
        while (off < bytes.len) {
            const r = linux.sendto(self.fd, bytes[off..].ptr, bytes.len - off, linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(r)) {
                .SUCCESS => off += r,
                .INTR => continue,
                else => return error.ConnectionClosed,
            }
        }
    }

    /// Read until the response to `id`. Messages for other pending ids are
    /// kept for their own `wait`, not dropped. Stream messages are decoded
    /// in a scratch arena reset per message (a long turn streams for hours;
    /// memory stays bounded); only the final response lives in `arena`.
    pub fn wait(self: *Client, arena: std.mem.Allocator, id: u64, hctx: ?*anyopaque, on: Handler) Error!protocol.Response {
        var scratch = std.heap.ArenaAllocator.init(self.buf_gpa);
        defer scratch.deinit();
        // Stashed lines for this id first, in arrival order.
        if (try self.drainStashed(arena, &scratch, id, hctx, on)) |r| return r;
        while (true) {
            _ = scratch.reset(.{ .retain_with_limit = 256 * 1024 });
            const raw = try self.recvLine();
            const line = try scratch.allocator().dupe(u8, raw);
            const m = try self.decodeLine(scratch.allocator(), line);
            const mid = msgId(m);
            if (mid != id and mid != 0 and std.mem.indexOfScalar(u64, self.pending.items, mid) != null) {
                if (self.stash_bytes + line.len > max_stash_bytes) return error.LineTooLong;
                const copy = try self.buf_gpa.dupe(u8, line);
                self.stash.append(self.buf_gpa, .{ .id = mid, .line = copy }) catch |e| {
                    self.buf_gpa.free(copy);
                    return e;
                };
                self.stash_bytes += copy.len;
                continue;
            }
            if (try self.handleLine(arena, line, m, id, hctx, on)) |r| return r;
        }
    }

    /// Hand the stashed lines for `id` to `on` (or return its response)
    /// without reading the socket: messages that arrived while another
    /// request was waited on.
    pub fn drainStashed(self: *Client, arena: std.mem.Allocator, scratch: *std.heap.ArenaAllocator, id: u64, hctx: ?*anyopaque, on: Handler) Error!?protocol.Response {
        var i: usize = 0;
        while (i < self.stash.items.len) {
            if (self.stash.items[i].id != id) {
                i += 1;
                continue;
            }
            _ = scratch.reset(.{ .retain_with_limit = 256 * 1024 });
            const st = self.stash.orderedRemove(i);
            self.stash_bytes -= st.line.len;
            defer self.buf_gpa.free(st.line);
            const line = try scratch.allocator().dupe(u8, st.line);
            const m = try self.decodeLine(scratch.allocator(), line);
            if (try self.handleLine(arena, line, m, id, hctx, on)) |r| return r;
        }
        return null;
    }

    /// `m` (decoded from `line` in scratch memory): a response that ends
    /// the wait is decoded again into `arena` (it outlives the scratch).
    fn handleLine(self: *Client, arena: std.mem.Allocator, line: []const u8, m: protocol.Message, id: u64, hctx: ?*anyopaque, on: Handler) Error!?protocol.Response {
        if (m == .response and (m.response.id == id or m.response.id == 0)) {
            const keep = try self.decodeLine(arena, try arena.dupe(u8, line));
            return self.handle(keep, id, hctx, on);
        }
        return self.handle(m, id, hctx, on);
    }

    fn msgId(m: protocol.Message) u64 {
        return switch (m) {
            .response => |r| r.id,
            .event => |e| e.id,
            .chunk => |c| c.id,
            .request => 0,
        };
    }

    /// The response that ends `wait(id)`, or null after passing a stream
    /// message to `on`.
    fn handle(self: *Client, m: protocol.Message, id: u64, hctx: ?*anyopaque, on: Handler) ?protocol.Response {
        switch (m) {
            .response => |r| {
                if (r.@"error") |e| self.keepError(e);
                // id 0 = connection-level error (e.g. permission denied).
                if (r.id == id or r.id == 0) {
                    if (std.mem.indexOfScalar(u64, self.pending.items, r.id)) |k| _ = self.pending.swapRemove(k);
                    return r;
                }
            },
            .event => |e| if (e.id == id) on(hctx, m),
            .chunk => |c| if (c.id == id) on(hctx, m),
            .request => {},
        }
        return null;
    }

    fn keepError(self: *Client, e: protocol.ErrorBody) void {
        self.err_code_len = @min(e.code.len, self.err_code.len);
        @memcpy(self.err_code[0..self.err_code_len], e.code[0..self.err_code_len]);
        self.err_msg_len = @min(e.message.len, self.err_msg.len);
        @memcpy(self.err_msg[0..self.err_msg_len], e.message[0..self.err_msg_len]);
    }

    pub fn lastError(self: *const Client) protocol.ErrorBody {
        return .{ .code = self.err_code[0..self.err_code_len], .message = self.err_msg[0..self.err_msg_len] };
    }

    fn decodeLine(self: *Client, arena: std.mem.Allocator, line: []const u8) Error!protocol.Message {
        const d = try protocol.decodeDetailed(arena, line);
        switch (d) {
            .ok => |m| return m,
            .fail => |f| {
                self.keepError(.{ .code = f.code, .message = f.message });
                return if (std.mem.eql(u8, f.code, protocol.code.version_mismatch)) error.VersionMismatch else error.BadMessage;
            },
        }
    }

    /// Next line from the socket; valid until the next read.
    fn recvLine(self: *Client) Error![]const u8 {
        while (true) {
            if (self.lb.nextLine() catch return error.LineTooLong) |line| return line;
            const room = try self.lb.writable(self.buf_gpa, 64 * 1024);
            const r = linux.read(self.fd, room.ptr, room.len);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return error.ConnectionClosed,
            }
            if (r == 0) return error.ConnectionClosed;
            self.lb.commit(r);
        }
    }

    pub fn close(self: *Client) void {
        if (self.fd >= 0) _ = linux.close(self.fd);
        self.fd = -1;
        self.lb.deinit(self.buf_gpa);
        self.lb = .{};
        for (self.stash.items) |st| self.buf_gpa.free(st.line);
        self.stash.deinit(self.buf_gpa);
        self.stash_bytes = 0;
        self.pending.deinit(self.buf_gpa);
    }
};

fn connectUnix(path: []const u8) !i32 {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    const r = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    const c = linux.connect(fd, &addr, @sizeOf(linux.sockaddr.un));
    switch (linux.errno(c)) {
        .SUCCESS => {
            // Nothing is sent before the server proves it is root or us.
            const uid = peerUid(fd) orelse {
                _ = linux.close(fd);
                return error.UntrustedDaemon;
            };
            if (!peerTrusted(uid, linux.geteuid())) {
                _ = linux.close(fd);
                return error.UntrustedDaemon;
            }
            return fd;
        },
        .ACCES, .PERM => {
            _ = linux.close(fd);
            return error.AccessDenied;
        },
        else => {
            _ = linux.close(fd);
            return error.ConnectFailed;
        },
    }
}

const Ucred = extern struct { pid: i32, uid: u32, gid: u32 };

/// uid of the process on the other end of a connected unix socket.
pub fn peerUid(fd: i32) ?u32 {
    var cred: Ucred = undefined;
    var len: linux.socklen_t = @sizeOf(Ucred);
    const r = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len);
    if (linux.errno(r) != .SUCCESS or len != @sizeOf(Ucred)) return null;
    return cred.uid;
}

pub const Peer = struct { pid: i32, uid: u32 };

/// The trusted daemon listening on `socket_path` (SO_PEERCRED of a
/// connection that sends nothing), or why there is none.
pub fn daemonPeer(socket_path: []const u8) error{ AccessDenied, NoDaemon, UntrustedDaemon }!Peer {
    const fd = connectUnix(socket_path) catch |e| return switch (e) {
        error.AccessDenied => error.AccessDenied,
        error.UntrustedDaemon => error.UntrustedDaemon,
        else => error.NoDaemon,
    };
    defer _ = linux.close(fd);
    var cred: Ucred = undefined;
    var len: linux.socklen_t = @sizeOf(Ucred);
    const r = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len);
    if (linux.errno(r) != .SUCCESS or len != @sizeOf(Ucred) or cred.pid <= 0) return error.NoDaemon;
    return .{ .pid = cred.pid, .uid = cred.uid };
}

/// A daemon is trusted only if it runs as root or as the client's own euid.
pub fn peerTrusted(server_uid: u32, my_euid: u32) bool {
    return server_uid == 0 or server_uid == my_euid;
}

/// Socket to use: $PELICAN_SOCKET, else $PELICAN_RUN_DIR/pelican.sock, else
/// the platform path for this user's mode. A rootless user falls back to the
/// system socket only when their own socket is absent and the system one
/// exists (a socket-group member of a root daemon); otherwise only their
/// own run dir is tried.
pub fn socketCandidates(arena: std.mem.Allocator, env: *const std.process.Environ.Map) ![]const []const u8 {
    if (nonEmpty(env.get("PELICAN_SOCKET"))) |s| return arena.dupe([]const u8, &.{s});
    if (nonEmpty(env.get("PELICAN_RUN_DIR"))) |d| return arena.dupe([]const u8, &.{try std.fs.path.join(arena, &.{ d, platform.socket_name })});
    const mode = platform.detectMode();
    const own = (try platform.resolvePaths(arena, mode, env)).socket;
    if (mode == .root) return arena.dupe([]const u8, &.{own});
    const sys = (try platform.resolvePaths(arena, .root, env)).socket;
    if (pathExists(arena, own) or !pathExists(arena, sys)) return arena.dupe([]const u8, &.{own});
    return arena.dupe([]const u8, &.{ own, sys });
}

/// The path resolves for us (exists and every directory on the way is
/// searchable).
fn pathExists(a: std.mem.Allocator, path: []const u8) bool {
    const z = a.dupeZ(u8, path) catch return false;
    return linux.errno(linux.access(z, 0)) == .SUCCESS;
}

/// systemd unit locations, system and user.
const system_units = [_][]const u8{ "/etc/systemd/system/pelican.service", "/usr/lib/systemd/system/pelican.service", "/lib/systemd/system/pelican.service" };
const user_units_global = [_][]const u8{ "/etc/systemd/user/pelican.service", "/usr/lib/systemd/user/pelican.service" };

/// How to start the daemon this client looks for: systemctl when a
/// pelican.service unit is installed for this mode, else `pelican daemon`.
pub fn startAdvice(rootless: bool, unit_installed: bool) []const u8 {
    if (!unit_installed) return "pelican daemon";
    return if (rootless) "systemctl --user start pelican" else "systemctl start pelican";
}

fn unitInstalled(a: std.mem.Allocator, env: *const std.process.Environ.Map, rootless: bool) bool {
    if (!rootless) {
        for (system_units) |u| if (pathExists(a, u)) return true;
        return false;
    }
    for (user_units_global) |u| if (pathExists(a, u)) return true;
    const cfg_home = nonEmpty(env.get("XDG_CONFIG_HOME")) orelse blk: {
        const home = nonEmpty(env.get("HOME")) orelse return false;
        break :blk std.fs.path.join(a, &.{ home, ".config" }) catch return false;
    };
    const p = std.fs.path.join(a, &.{ cfg_home, "systemd/user/pelican.service" }) catch return false;
    return pathExists(a, p);
}

/// Where the caller stands with the group that owns a socket.
pub const GroupStanding = enum { in_session, listed_not_in_session, not_member };

/// `in_session`: gid is our egid or a supplementary group of this process.
/// `listed`: /etc/group names the user as a member (added after login).
pub fn groupStanding(gid: u32, egid: u32, groups: []const u32, listed: bool) GroupStanding {
    if (gid == egid) return .in_session;
    for (groups) |g| if (g == gid) return .in_session;
    return if (listed) .listed_not_in_session else .not_member;
}

/// Group name and whether `user` is listed in it, from /etc/group.
fn groupEntry(a: std.mem.Allocator, io: std.Io, gid: u32, user: []const u8) struct { name: []const u8, listed: bool } {
    const text = std.Io.Dir.cwd().readFileAlloc(io, "/etc/group", a, .limited(1 << 20)) catch return .{ .name = "", .listed = false };
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var f = std.mem.splitScalar(u8, line, ':');
        const name = f.next() orelse continue;
        _ = f.next();
        const id = std.fmt.parseInt(u32, f.next() orelse continue, 10) catch continue;
        if (id != gid) continue;
        var listed = false;
        var mem = std.mem.splitScalar(u8, f.next() orelse "", ',');
        while (mem.next()) |m| listed = listed or (user.len > 0 and std.mem.eql(u8, m, user));
        return .{ .name = name, .listed = listed };
    }
    return .{ .name = "", .listed = false };
}

/// The gid that guards `sock`: the socket's group, else its directory's.
fn socketGid(a: std.mem.Allocator, sock: []const u8) ?u32 {
    for ([_][]const u8{ sock, std.fs.path.dirname(sock) orelse "/" }) |p| {
        const z = a.dupeZ(u8, p) catch return null;
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(linux.AT.FDCWD, z, 0, .{ .GID = true }, &st)) == .SUCCESS) return st.gid;
    }
    return null;
}

/// Why no daemon could be reached, with the advice that fits.
pub fn explainNoDaemon(ctx: anytype, a: std.mem.Allocator, own: []const u8, denied: ?[]const u8) !void {
    const env = ctx.env;
    const pinned = nonEmpty(env.get("PELICAN_SOCKET")) != null or nonEmpty(env.get("PELICAN_RUN_DIR")) != null;
    const rootless = linux.geteuid() != 0;
    if (denied) |path| {
        try ctx.err.print("pelican: permission denied on the daemon socket ({s}).", .{path});
        const gid = socketGid(a, path) orelse {
            try ctx.err.print(" Run as root, or as the daemon's user.\n", .{});
            return;
        };
        var gbuf: [256]u32 = undefined;
        const n = linux.getgroups(gbuf.len, &gbuf);
        const groups: []const u32 = if (linux.errno(n) == .SUCCESS) gbuf[0..n] else &.{};
        const user = nonEmpty(env.get("USER")) orelse nonEmpty(env.get("LOGNAME")) orelse "";
        const ge = groupEntry(a, ctx.io, gid, user);
        const gname = if (ge.name.len > 0) ge.name else std.fmt.allocPrint(a, "{d}", .{gid}) catch "?";
        switch (groupStanding(gid, linux.getegid(), groups, ge.listed)) {
            .in_session => try ctx.err.print(" You are in group '{s}', so the socket's mode refuses the group: set security.socket_group = \"{s}\" and restart the daemon (a reload does not change the socket).\n", .{ gname, gname }),
            .listed_not_in_session => try ctx.err.print(" You were added to group '{s}' after this login: log out and back in (or run `newgrp {s}`).\n", .{ gname, gname }),
            .not_member => try ctx.err.print(" You are not in group '{s}': run as root, or have an admin run `usermod -aG {s} {s}` and log in again.\n", .{ gname, gname, if (user.len > 0) user else "<user>" }),
        }
        return;
    }
    const adv = startAdvice(rootless and !pinned, !pinned and unitInstalled(a, env, rootless));
    if (rootless and !pinned) {
        try ctx.err.print("pelican: no daemon running for this user (the daemon is not running: no socket at {s}).\nStart it with: {s}\n", .{ own, adv });
    } else {
        try ctx.err.print("pelican: the daemon is not running (no socket at {s}).\nStart it with: {s}\n", .{ own, adv });
    }
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const v = s orelse return null;
    return if (v.len == 0) null else v;
}

// ---- argument parsing ----

pub const ArgError = error{ NotImplemented, OutOfMemory, BadArgs };

/// "256MiB", "512M", "1G", "1.5GiB", "1048576" -> bytes. The same grammar as
/// sizes in pelican.toml (config.units): K/M/G/T = KiB/MiB/GiB/TiB, KB/MB/GB
/// are decimal.
pub fn parseSize(s: []const u8) ?u64 {
    return cfg_units.parseSize(s) catch null;
}

/// "30s", "500ms", "2m", "1h", "10" (seconds) -> milliseconds.
pub fn parseDuration(s: []const u8) ?u64 {
    var end: usize = 0;
    while (end < s.len and std.ascii.isDigit(s[end])) end += 1;
    if (end == 0) return null;
    const n = std.fmt.parseInt(u64, s[0..end], 10) catch return null;
    const u = s[end..];
    const mult: u64 = if (u.len == 0 or std.mem.eql(u8, u, "s"))
        1000
    else if (std.mem.eql(u8, u, "ms"))
        1
    else if (std.mem.eql(u8, u, "m"))
        60_000
    else if (std.mem.eql(u8, u, "h"))
        3_600_000
    else
        return null;
    return std.math.mul(u64, n, mult) catch null;
}

/// `turn --deadline`: start within a duration ("90s", "5m") or by an RFC 3339
/// instant ("2026-12-01T10:00:00Z", "...+02:00", optional fraction), as the
/// protocol's relative `deadline_ms`. An instant already past is 0 (due now).
pub fn deadlineMs(s: []const u8, now_ms: i64) ?u64 {
    if (parseDuration(s)) |d| return d;
    const at = parseRfc3339Ms(s) orelse return null;
    return @intCast(@max(0, at - now_ms));
}

/// RFC 3339 `date-time` to unix milliseconds (UTC); null if malformed.
pub fn parseRfc3339Ms(s: []const u8) ?i64 {
    if (s.len < 20) return null;
    const num = struct {
        fn f(t: []const u8) ?i64 {
            if (t.len == 0) return null;
            for (t) |ch| if (!std.ascii.isDigit(ch)) return null;
            return std.fmt.parseInt(i64, t, 10) catch null;
        }
    }.f;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't') or s[13] != ':' or s[16] != ':') return null;
    const y = num(s[0..4]) orelse return null;
    const mo = num(s[5..7]) orelse return null;
    const d = num(s[8..10]) orelse return null;
    const hh = num(s[11..13]) orelse return null;
    const mi = num(s[14..16]) orelse return null;
    const ss = num(s[17..19]) orelse return null;
    if (mo < 1 or mo > 12 or d < 1 or d > 31 or hh > 23 or mi > 59 or ss > 60) return null;
    var i: usize = 19;
    var frac_ms: i64 = 0;
    if (s[i] == '.') {
        i += 1;
        const st = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == st) return null;
        var scale: i64 = 100;
        for (s[st..@min(i, st + 3)]) |ch| {
            frac_ms += @as(i64, ch - '0') * scale;
            scale = @divTrunc(scale, 10);
        }
    }
    if (i >= s.len) return null;
    var off_min: i64 = 0;
    if (s[i] == 'Z' or s[i] == 'z') {
        if (i + 1 != s.len) return null;
    } else if (s[i] == '+' or s[i] == '-') {
        if (s.len != i + 6 or s[i + 3] != ':') return null;
        const oh = num(s[i + 1 .. i + 3]) orelse return null;
        const om = num(s[i + 4 .. i + 6]) orelse return null;
        if (oh > 23 or om > 59) return null;
        off_min = (oh * 60 + om) * (if (s[i] == '-') @as(i64, -1) else 1);
    } else return null;
    // days from civil (Howard Hinnant)
    const yy = if (mo <= 2) y - 1 else y;
    const era = @divFloor(yy, 400);
    const yoe = yy - era * 400;
    const mp = @mod(mo + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return ((days * 24 + hh) * 60 + mi - off_min) * 60_000 + ss * 1000 + frac_ms;
}

/// Splits `args` into positionals, `--flag value` pairs (for names in
/// `valued`), boolean flags, and everything after `--`.
const Parsed = struct {
    pos: std.ArrayList([]const u8) = .empty,
    flags: std.StringHashMapUnmanaged([]const u8) = .empty,
    rest: []const []const u8 = &.{},
    has_dashdash: bool = false,
    /// d5-mcp: every `--mcp` value, in order (the only repeatable flag).
    mcp: std.ArrayList([]const u8) = .empty,

    fn get(self: *const Parsed, name: []const u8) ?[]const u8 {
        return self.flags.get(name);
    }
};

fn parseArgs(a: std.mem.Allocator, args: []const []const u8, valued: []const []const u8, booleans: []const []const u8) ArgError!Parsed {
    var p: Parsed = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--")) {
            p.rest = args[i + 1 ..];
            p.has_dashdash = true;
            break;
        }
        if (std.mem.startsWith(u8, arg, "--") and arg.len > 2) {
            var name = arg[2..];
            var val: ?[]const u8 = null;
            if (std.mem.indexOfScalar(u8, name, '=')) |eq| {
                val = name[eq + 1 ..];
                name = name[0..eq];
            }
            if (inList(valued, name)) {
                if (val == null) {
                    if (i + 1 >= args.len) return error.BadArgs;
                    i += 1;
                    val = args[i];
                }
                try p.flags.put(a, name, val.?);
                if (std.mem.eql(u8, name, "mcp")) try p.mcp.append(a, val.?);
            } else if (inList(booleans, name)) {
                if (val) |v| if (!std.mem.eql(u8, v, "true")) return error.BadArgs;
                try p.flags.put(a, name, "true");
            } else return error.BadArgs;
            continue;
        }
        try p.pos.append(a, arg);
    }
    return p;
}

fn inList(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

fn strArray(a: std.mem.Allocator, items: []const []const u8) !std.json.Value {
    var arr = std.json.Array.init(a);
    for (items) |s| try arr.append(.{ .string = s });
    return .{ .array = arr };
}

/// Flags each primitive's parser accepts: `valued` take an argument,
/// `booleans` do not. paramsFromArgs uses this table, and a test checks every
/// `pelican help <cmd>` usage line against it.
pub const FlagSpec = struct { valued: []const []const u8 = &.{}, booleans: []const []const u8 = &.{} };

pub fn flagSpec(method: protocol.Method) FlagSpec {
    return switch (method) {
        .spawn => .{ .valued = &.{ "image", "memory", "cpu-weight", "profile", "network", "lifecycle", "project", "agent", "model", "tools", "mcp", "hooks", "settings", "instructions", "session" } },
        .turn => .{ .valued = &.{ "prompt-file", "timeout", "session", "deadline" }, .booleans = &.{ "wake", "json", "detach" } },
        .exec => .{ .valued = &.{"name"}, .booleans = &.{ "detach", "wake" } },
        .upload_begin => .{ .valued = &.{"resume"} },
        .proc_start => .{ .valued = &.{ "restart", "cwd", "env", "rows", "cols" }, .booleans = &.{"tty"} },
        .proc_list, .session_list => .{ .booleans = &.{"json"} },
        .gc => .{ .booleans = &.{ "dry-run", "json" } },
        .proc_attach => .{ .valued = &.{"since"} },
        .proc_input => .{ .booleans = &.{"eof"} },
        .proc_signal => .{ .valued = &.{"signal"} },
        .session_open => .{ .valued = &.{ "agent", "model", "tools" } },
        .read => .{ .valued = &.{ "offset", "length" } },
        .write => .{ .booleans = &.{ "append", "home" } },
        .emit => .{},
        .await => .{ .valued = &.{ "timeout", "count", "until" }, .booleans = &.{"json"} },
        .list, .status => .{ .booleans = &.{"json"} },
        .checkpoint => .{ .booleans = &.{"json"} },
        .fork => .{ .valued = &.{"from"} },
        .port_forward => .{ .valued = &.{"auth"}, .booleans = &.{ "private", "json" } },
        .port_close => .{},
        .port_list => .{ .booleans = &.{"json"} },
        else => .{},
    };
}

fn parseFor(a: std.mem.Allocator, method: protocol.Method, args: []const []const u8) ArgError!Parsed {
    const f = flagSpec(method);
    return parseArgs(a, args, f.valued, f.booleans);
}

/// Build `params` for `method` from CLI args.
pub fn paramsFromArgs(arena: std.mem.Allocator, method: protocol.Method, args: []const []const u8) error{ NotImplemented, OutOfMemory, BadArgs }!?std.json.Value {
    const a = arena;
    // Only spawn and exec take a command after `--` (status takes its name
    // there too); anything else trailing is an error, not silently dropped.
    switch (method) {
        .spawn, .exec, .status, .proc_start => {},
        else => if ((try parseFor(a, method, args)).rest.len > 0) return error.BadArgs,
    }
    var o = protocol.Obj.init(a);
    switch (method) {
        .port_forward, .port_close => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            const port = std.fmt.parseInt(u16, p.pos.items[1], 10) catch return error.BadArgs;
            if (port == 0) return error.BadArgs;
            try o.int(a, "port", port);
            if (method == .port_forward) {
                const priv = p.get("private") != null;
                const auth = p.get("auth") orelse (if (priv) "private" else "token");
                if (priv and !std.mem.eql(u8, auth, "private")) return error.BadArgs;
                if (!std.mem.eql(u8, auth, "token") and !std.mem.eql(u8, auth, "private")) return error.BadArgs;
                try o.str(a, "auth", auth);
            }
        },
        .port_list => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len > 1) return error.BadArgs;
            if (p.pos.items.len == 1) try o.str(a, "instance", p.pos.items[0]);
        },
        .spawn => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 1) return error.BadArgs;
            try o.str(a, "name", p.pos.items[0]);
            if (p.get("image")) |v| try o.str(a, "image", v);
            if (p.get("memory")) |v| try o.int(a, "memory_max", parseSize(v) orelse return error.BadArgs);
            if (p.get("cpu-weight")) |v| try o.int(a, "cpu_weight", std.fmt.parseInt(u32, v, 10) catch return error.BadArgs);
            if (p.get("profile")) |v| try o.str(a, "profile", v);
            if (p.get("network")) |v| try o.str(a, "network", v);
            if (p.get("lifecycle")) |v| try o.str(a, "lifecycle", v);
            if (p.get("project")) |v| try o.str(a, "project", v);
            if (p.rest.len > 0) try o.put(a, "argv", try strArray(a, p.rest));
            if (p.get("agent")) |v| try o.str(a, "agent", v);
            if (p.get("model")) |v| try o.str(a, "model", v);
            if (p.get("tools")) |v| {
                var list: std.ArrayList([]const u8) = .empty;
                var it = std.mem.tokenizeScalar(u8, v, ',');
                while (it.next()) |t| try list.append(a, std.mem.trim(u8, t, " "));
                try o.put(a, "tools", try strArray(a, list.items));
            }
            // d5-mcp: agent-only; the files are read by `run` (the caller's
            // own rights) and sent as their contents.
            const agent_only = p.mcp.items.len > 0 or p.get("hooks") != null or p.get("settings") != null or p.get("instructions") != null or p.get("session") != null;
            if (agent_only and p.get("agent") == null) return error.BadArgs;
            if (p.get("session")) |v| try o.str(a, "session", v);
            if (p.mcp.items.len > 0) try o.put(a, "mcp", try strArray(a, p.mcp.items));
            if (p.get("hooks")) |v| try o.str(a, "hooks_file", v);
            if (p.get("settings")) |v| try o.str(a, "settings_file", v);
            if (p.get("instructions")) |v| try o.str(a, "instructions_file", v);
        },
        .turn => {
            const p = try parseFor(a, method, args);
            // `--prompt-file F`: `cmd` reads F (client-side key prompt_file).
            const want: usize = if (p.get("prompt-file") != null) 1 else 2;
            if (p.pos.items.len != want or p.pos.items[0].len == 0) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            if (p.get("prompt-file")) |f| {
                if (f.len == 0) return error.BadArgs;
                try o.str(a, "prompt_file", f);
            } else {
                if (p.pos.items[1].len == 0) return error.BadArgs;
                try o.str(a, "prompt", p.pos.items[1]);
            }
            if (p.get("timeout")) |v| try o.int(a, "timeout_s", @max(1, (parseDuration(v) orelse return error.BadArgs) / 1000));
            if (p.get("deadline")) |v| try o.int(a, "deadline_ms", deadlineMs(v, wallMs()) orelse return error.BadArgs);
            if (p.get("wake") != null) try o.boolean(a, "wake", true);
            if (p.get("detach") != null) try o.boolean(a, "detach", true);
            if (p.get("session")) |v| try o.str(a, "session", v);
        },
        .proc_start => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2 or p.rest.len == 0) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            try o.str(a, "name", p.pos.items[1]);
            try o.put(a, "argv", try strArray(a, p.rest));
            if (p.get("restart")) |v| try o.str(a, "restart", v);
            if (p.get("tty") != null or p.get("rows") != null or p.get("cols") != null) {
                var t = protocol.Obj.init(a);
                try t.int(a, "rows", std.fmt.parseInt(u16, p.get("rows") orelse "24", 10) catch return error.BadArgs);
                try t.int(a, "cols", std.fmt.parseInt(u16, p.get("cols") orelse "80", 10) catch return error.BadArgs);
                try o.put(a, "pty", t.value());
            }
            if (p.get("cwd")) |v| try o.str(a, "cwd", v);
            if (p.get("env")) |v| {
                var list: std.ArrayList([]const u8) = .empty;
                var it = std.mem.tokenizeScalar(u8, v, ',');
                while (it.next()) |t| try list.append(a, t);
                try o.put(a, "env", try strArray(a, list.items));
            }
        },
        .proc_list, .session_list => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 1) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
        },
        .gc => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len > 1) return error.BadArgs;
            if (p.pos.items.len == 1) try o.str(a, "instance", p.pos.items[0]);
            if (p.get("dry-run") != null) try o.boolean(a, "dry_run", true);
        },
        .proc_attach => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            try o.str(a, "proc", p.pos.items[1]);
            if (p.get("since")) |v| try o.int(a, "since", std.fmt.parseInt(u64, v, 10) catch return error.BadArgs);
        },
        .proc_input => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len < 2 or p.pos.items.len > 3) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            try o.str(a, "proc", p.pos.items[1]);
            const text = if (p.pos.items.len == 3) p.pos.items[2] else "";
            const enc = std.base64.standard.Encoder;
            const buf = try a.alloc(u8, enc.calcSize(text.len));
            try o.str(a, "data", enc.encode(buf, text));
            if (p.get("eof") != null) try o.boolean(a, "eof", true);
        },
        .proc_signal => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            try o.str(a, "proc", p.pos.items[1]);
            try o.str(a, "signal", p.get("signal") orelse "TERM");
        },
        .session_open => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            try o.str(a, "session", p.pos.items[1]);
            try o.str(a, "agent", p.get("agent") orelse return error.BadArgs);
            if (p.get("model")) |v| try o.str(a, "model", v);
            if (p.get("tools")) |v| {
                var list: std.ArrayList([]const u8) = .empty;
                var it = std.mem.tokenizeScalar(u8, v, ',');
                while (it.next()) |t| try list.append(a, std.mem.trim(u8, t, " "));
                try o.put(a, "tools", try strArray(a, list.items));
            }
        },
        .session_close => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "instance", p.pos.items[0]);
            try o.str(a, "session", p.pos.items[1]);
        },
        .exec => {
            const p = try parseFor(a, method, args);
            if (p.has_dashdash) {
                if (p.pos.items.len != 1 or p.rest.len == 0) return error.BadArgs;
                try o.str(a, "name", p.pos.items[0]);
                try o.put(a, "argv", try strArray(a, p.rest));
            } else {
                if (p.pos.items.len < 2) return error.BadArgs;
                try o.str(a, "name", p.pos.items[0]);
                try o.put(a, "argv", try strArray(a, p.pos.items[1..]));
            }
            // dx-limits: durable processes and auto-wake.
            if (p.get("detach") != null) try o.boolean(a, "detach", true);
            if (p.get("name")) |v| try o.str(a, "proc", v);
            if (p.get("wake") != null) try o.boolean(a, "wake", true);
        },
        // upload <inst> <local> <path> [--resume U]: `cmd` opens <local>
        // (client-side key local_file) and drives upload.raw/commit.
        .upload_begin => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 3) return error.BadArgs;
            for (p.pos.items) |x| if (x.len == 0) return error.BadArgs;
            try o.str(a, "local_file", p.pos.items[1]);
            if (p.get("resume")) |u| {
                if (u.len == 0) return error.BadArgs;
                try o.str(a, "resume", u);
            } else {
                try o.str(a, "purpose", "file");
                try o.str(a, "instance", p.pos.items[0]);
                try o.str(a, "path", p.pos.items[2]);
            }
        },
        .read => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "name", p.pos.items[0]);
            try o.str(a, "path", p.pos.items[1]);
            if (p.get("offset")) |v| try o.int(a, "offset", std.fmt.parseInt(u64, v, 10) catch return error.BadArgs);
            if (p.get("length")) |v| try o.int(a, "length", std.fmt.parseInt(u64, v, 10) catch return error.BadArgs);
        },
        .write => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "name", p.pos.items[0]);
            try o.str(a, "path", p.pos.items[1]);
            if (p.get("append") != null) try o.boolean(a, "append", true);
            if (p.get("home") != null) try o.boolean(a, "home", true);
        },
        .emit => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len < 1 or p.pos.items.len > 2) return error.BadArgs;
            if (!protocol.validTopic(p.pos.items[0], false)) return error.BadArgs;
            try o.str(a, "topic", p.pos.items[0]);
            if (p.pos.items.len == 2) {
                const v = std.json.parseFromSliceLeaky(std.json.Value, a, p.pos.items[1], .{}) catch return error.BadArgs;
                try o.put(a, "payload", v);
            }
        },
        .await => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 1) return error.BadArgs;
            if (p.get("until")) |u| {
                // `await --until result NAME`: follow NAME's turn to its end
                // (client side: topic NAME.*, stream, stop at the result).
                if (!std.mem.eql(u8, u, "result") or p.get("count") != null) return error.BadArgs;
                const inst = p.pos.items[0];
                if (inst.len == 0 or std.mem.indexOfAny(u8, inst, ".*") != null) return error.BadArgs;
                try o.str(a, "topic", try std.fmt.allocPrint(a, "{s}.*", .{inst}));
                try o.int(a, "count", 0);
                try o.str(a, "until", inst);
                if (p.get("timeout")) |v| try o.int(a, "timeout_ms", parseDuration(v) orelse return error.BadArgs);
                return o.value();
            }
            if (!protocol.validTopic(p.pos.items[0], true)) return error.BadArgs;
            try o.str(a, "topic", p.pos.items[0]);
            if (p.get("timeout")) |v| try o.int(a, "timeout_ms", parseDuration(v) orelse return error.BadArgs);
            if (p.get("count")) |v| try o.int(a, "count", std.fmt.parseInt(u32, v, 10) catch return error.BadArgs);
        },
        .hibernate, .@"resume", .destroy => {
            const p = try parseArgs(a, args, &.{}, &.{});
            if (p.pos.items.len != 1) return error.BadArgs;
            try o.str(a, "name", p.pos.items[0]);
        },
        // checkpoint create <name> [<ck>] | checkpoint list|ls <name> |
        // checkpoint rm <name> <ck> | checkpoint <name> [<ck>]. The short
        // form takes any instance name; for an instance named list, ls, rm
        // or create, use `checkpoint create <name> [<ck>]`.
        .checkpoint => {
            const p = try parseFor(a, method, args);
            const pos = p.pos.items;
            if (pos.len >= 1 and std.mem.eql(u8, pos[0], "create")) {
                if (pos.len < 2 or pos.len > 3) return error.BadArgs;
                try o.str(a, "op", "create");
                try o.str(a, "name", pos[1]);
                if (pos.len == 3) try o.str(a, "checkpoint", pos[2]);
            } else if (pos.len == 2 and (std.mem.eql(u8, pos[0], "list") or std.mem.eql(u8, pos[0], "ls"))) {
                try o.str(a, "op", "list");
                try o.str(a, "name", pos[1]);
            } else if (pos.len == 3 and (std.mem.eql(u8, pos[0], "export") or std.mem.eql(u8, pos[0], "import"))) {
                try o.str(a, "op", pos[0]);
                try o.str(a, "name", pos[1]);
                try o.str(a, "checkpoint", pos[2]);
            } else if (pos.len == 3 and std.mem.eql(u8, pos[0], "rm")) {
                try o.str(a, "op", "rm");
                try o.str(a, "name", pos[1]);
                try o.str(a, "checkpoint", pos[2]);
            } else if (pos.len == 1 or pos.len == 2) {
                try o.str(a, "name", pos[0]);
                if (pos.len == 2) try o.str(a, "checkpoint", pos[1]);
            } else return error.BadArgs;
        },
        .restore => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "name", p.pos.items[0]);
            try o.str(a, "checkpoint", p.pos.items[1]);
        },
        .fork => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 2) return error.BadArgs;
            try o.str(a, "name", p.pos.items[0]);
            try o.str(a, "new", p.pos.items[1]);
            if (p.get("from")) |v| try o.str(a, "checkpoint", v);
        },
        .list => {
            const p = try parseFor(a, method, args);
            if (p.pos.items.len != 0) return error.BadArgs;
            return null;
        },
        .status => {
            // `status <name>`: {"name"} for the CLI, which answers it from
            // `list`; the daemon's status takes no params.
            const p = try parseFor(a, method, args);
            if (p.pos.items.len + p.rest.len > 1) return error.BadArgs;
            if (p.pos.items.len == 1) try o.str(a, "name", p.pos.items[0]) else if (p.rest.len == 1) try o.str(a, "name", p.rest[0]) else return null;
            return o.value();
        },
        .config_reload, .ping, .shutdown, .hello, .metrics, .proc_resize => {
            if (args.len != 0) return error.BadArgs;
            return null;
        },
        // Protocol-only steps of an upload (driven by `pelican upload`).
        .upload_data, .upload_raw, .upload_commit, .upload_abort, .peck_allow => return error.NotImplemented,
    }
    return o.value();
}

/// The CLI words of a method (`proc.list` is `proc ls`).
pub fn cliName(method: protocol.Method) []const u8 {
    return switch (method) {
        .config_reload => "config reload",
        .proc_start => "proc start",
        .proc_list => "proc ls",
        .proc_attach => "proc attach",
        .proc_input => "proc input",
        .proc_signal => "proc kill",
        .session_open => "session open",
        .session_list => "session ls",
        .session_close => "session close",
        .upload_begin => "upload",
        .port_forward, .port_close, .port_list => "port",
        else => method.wireName(),
    };
}

/// Usage line from the `pelican help` table, so `--help`, a bad-arguments
/// error and `pelican help <cmd>` print the same text.
fn usageFor(method: protocol.Method) []const u8 {
    const name: []const u8 = switch (method) {
        .config_reload => "config reload",
        .shutdown => "daemon",
        .ping, .hello => "help",
        else => cliName(method),
    };
    var it = std.mem.tokenizeScalar(u8, name, ' ');
    var words: [2][]const u8 = undefined;
    var n: usize = 0;
    while (it.next()) |w| : (n += 1) words[n] = w;
    const c = help.find(words[0..n]) orelse return "pelican help";
    return c.usage;
}

// ---- output formatting ----

pub fn fmtBytes(buf: []u8, n: u64) []const u8 {
    const units = [_][]const u8{ "B", "KiB", "MiB", "GiB", "TiB" };
    var v: f64 = @floatFromInt(n);
    var i: usize = 0;
    while (v >= 1024 and i + 1 < units.len) : (i += 1) v /= 1024;
    if (i == 0) return std.fmt.bufPrint(buf, "{d}B", .{n}) catch "?";
    if (v == @floor(v)) return std.fmt.bufPrint(buf, "{d}{s}", .{ @as(u64, @intFromFloat(v)), units[i] }) catch "?";
    return std.fmt.bufPrint(buf, "{d:.1}{s}", .{ v, units[i] }) catch "?";
}

pub fn fmtAgo(buf: []u8, then_ms: i64, now_ms: i64) []const u8 {
    if (then_ms <= 0) return "never";
    const s = @divTrunc(@max(0, now_ms - then_ms), 1000);
    if (s < 60) return std.fmt.bufPrint(buf, "{d}s ago", .{s}) catch "?";
    if (s < 3600) return std.fmt.bufPrint(buf, "{d}m ago", .{@divTrunc(s, 60)}) catch "?";
    if (s < 86400) return std.fmt.bufPrint(buf, "{d}h ago", .{@divTrunc(s, 3600)}) catch "?";
    return std.fmt.bufPrint(buf, "{d}d ago", .{@divTrunc(s, 86400)}) catch "?";
}

fn wallMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// The `list` table: NAME STATE MEM LAST ACTIVE.
/// STATE as `list` shows it: an agent instance between turns is `idle`
/// (the daemon says created or active for that same state), `running`
/// during a turn, `queued` while one waits; hibernated stays as it is.
pub fn shownState(row: std.json.Value) []const u8 {
    const st = protocol.getStr(row, "state") orelse "?";
    // p6-store: its trees are on the storage backend (or going there).
    if (protocol.getStr(row, "offload")) |o| if (o.len > 0) return o;
    // A program killed by the kernel OOM killer is not merely idle.
    if (std.mem.eql(u8, st, "idle") and std.mem.eql(u8, protocol.getStr(row, "last_exit") orelse "", "oom")) return "oom-killed";
    const turn = protocol.getStr(row, "turn") orelse return st;
    if (std.mem.eql(u8, st, "created") or std.mem.eql(u8, st, "active")) return turn;
    return st;
}

pub fn writeTable(w: *std.Io.Writer, instances: []const std.json.Value, now_ms: i64) !void {
    try w.print("{s:<24} {s:<10} {s:<7} {s:<10} {s:<22} {s}\n", .{ "NAME", "STATE", "AGENT", "PROFILE", "MEM", "LAST ACTIVE" });
    for (instances) |row| {
        var b1: [32]u8 = undefined;
        var b2: [32]u8 = undefined;
        var b3: [64]u8 = undefined;
        var b4: [32]u8 = undefined;
        const cur = fmtBytes(&b1, protocol.getU64(row, "memory_current") orelse 0);
        const max = fmtBytes(&b2, protocol.getU64(row, "memory_max") orelse 0);
        const mem = std.fmt.bufPrint(&b3, "{s}/{s}", .{ cur, max }) catch "?";
        const last: i64 = if (protocol.getField(row, "last_active_ms")) |v| (if (v == .integer) v.integer else 0) else 0;
        try w.print("{s:<24} {s:<10} {s:<7} {s:<10} {s:<22} {s}\n", .{
            protocol.getStr(row, "name") orelse "?",
            shownState(row),
            protocol.getStr(row, "agent") orelse "-",
            protocol.getStr(row, "profile") orelse "-",
            mem,
            fmtAgo(&b4, last, now_ms),
        });
    }
}

pub fn writeStatus(w: *std.Io.Writer, r: std.json.Value) !void {
    const d = protocol.getField(r, "daemon");
    var b1: [32]u8 = undefined;
    var b2: [32]u8 = undefined;
    try w.print("daemon:  running (pid {d}, pelican {s}, up {d}s)\n", .{
        protocol.getU64(d, "pid") orelse 0,
        protocol.getStr(d, "version") orelse "?",
        (protocol.getU64(d, "uptime_ms") orelse 0) / 1000,
    });
    try w.print("socket:  {s}\n", .{protocol.getStr(d, "socket") orelse "?"});
    try w.print("mode:    {s}\n", .{protocol.getStr(r, "mode") orelse "?"});
    const rung = protocol.getStr(r, "rung") orelse "?";
    try w.print("rung:    {s}{s}\n", .{ rung, if (std.mem.eql(u8, rung, "limits_only")) " (NOT a security boundary)" else "" });
    try w.print("budget:  {s}\n", .{fmtBytes(&b1, protocol.getU64(r, "budget") orelse 0)});
    try w.print("used:    {s}\n", .{fmtBytes(&b2, protocol.getU64(r, "used") orelse 0)});
    try w.print("active:  {d}/{d}\n", .{ protocol.getU64(r, "active") orelse 0, protocol.getU64(r, "total") orelse 0 });
    if (protocol.getField(r, "degraded")) |dg| if (dg == .array and dg.array.items.len > 0) {
        try w.writeAll("degraded:\n");
        for (dg.array.items) |x| if (x == .string) try w.print("  - {s}\n", .{x.string});
    };
    // Journal health, governor capacity, queue, rung warnings.
    if (protocol.getField(r, "details")) |dt| if (dt == .array) {
        for (dt.array.items) |x| if (x == .string) try w.print("{s}\n", .{x.string});
    };
}

/// `status <name>`: one instance's detail from its `list` row.
pub fn writeInstance(w: *std.Io.Writer, row: std.json.Value, now_ms: i64) !void {
    var b1: [32]u8 = undefined;
    var b2: [32]u8 = undefined;
    var b3: [32]u8 = undefined;
    const image = protocol.getStr(row, "image") orelse "";
    const last: i64 = if (protocol.getField(row, "last_active_ms")) |v| (if (v == .integer) v.integer else 0) else 0;
    try w.print("name:    {s}\n", .{protocol.getStr(row, "name") orelse "?"});
    try w.print("state:   {s}\n", .{shownState(row)});
    try w.print("image:   {s}\n", .{if (image.len == 0) "(default)" else image});
    try w.print("memory:  {s} used, {s} max (memory.max)\n", .{
        fmtBytes(&b1, protocol.getU64(row, "memory_current") orelse 0),
        fmtBytes(&b2, protocol.getU64(row, "memory_max") orelse 0),
    });
    try w.print("active:  {s}\n", .{fmtAgo(&b3, last, now_ms)});
    if (protocol.getStr(row, "profile")) |pf| try w.print("profile: {s}\n", .{pf});
    if (protocol.getStr(row, "lifecycle")) |lc| {
        try w.print("lifecycle: {s} ({s})", .{ lc, protocol.getStr(row, "lifecycle_mode") orelse "?" });
        if (protocol.getStr(row, "next_transition")) |nx| {
            try w.print(", next: {s}", .{nx});
            if (protocol.getU64(row, "next_transition_ms")) |at| {
                var ts: std.os.linux.timespec = undefined;
                _ = std.os.linux.clock_gettime(.REALTIME, &ts);
                const now: i64 = @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
                const d = @as(i64, @intCast(at)) - now;
                if (d > 0) try w.print(" in {d}s", .{@divTrunc(d + 999, 1000)}) else try w.writeAll(" now");
            }
        }
        try w.writeByte('\n');
    }
    if (protocol.getStr(row, "instance_id")) |v| try w.print("id:      {s}\n", .{v});
    if (protocol.getStr(row, "project")) |v| try w.print("project: {s}\n", .{v});
    if (protocol.getStr(row, "storage_mode")) |mode| {
        var b4: [32]u8 = undefined;
        var b5: [32]u8 = undefined;
        var b6: [32]u8 = undefined;
        const at: i64 = if (protocol.getField(row, "storage_scanned_ms")) |v| (if (v == .integer) v.integer else 0) else 0;
        const lim = protocol.getU64(row, "storage_max") orelse 0;
        const over = protocol.getBool(row, "storage_exceeded") orelse false;
        try w.print("storage: {s} / {s} ({s}, scanned {s})", .{
            fmtBytes(&b4, protocol.getU64(row, "storage_used") orelse 0),
            if (lim == 0) "unlimited" else fmtBytes(&b5, lim),
            mode,
            fmtAgo(&b6, at, now_ms),
        });
        if (over) {
            const action = protocol.getStr(row, "storage_action") orelse "";
            const reason = protocol.getStr(row, "storage_reason") orelse "";
            if (action.len == 0) {
                try w.writeAll(" AT LIMIT");
            } else try w.print(" OVER LIMIT: {s}, exec refused", .{action});
            if (reason.len > 0) try w.print(" ({s})", .{reason});
        }
        try w.writeAll("\n");
    }
    if (protocol.getBool(row, "has_program")) |hp| if (!hp) {
        if (protocol.getStr(row, "agent") != null)
            try w.writeAll("program: agent instance (per-turn): the CLI runs only during a turn\n")
        else
            try w.writeAll("program: none (spawned without a command)\n");
    };
    {
        const np = protocol.getU64(row, "procs") orelse 0;
        const ns = protocol.getU64(row, "sessions") orelse 0;
        if (np > 0 or ns > 1 or protocol.getBool(row, "anchor") != null)
            try w.print("env:     {d} process(es){s}, {d} session(s) (pelican proc ls / session ls {s})\n", .{ np, if (protocol.getBool(row, "anchor") orelse false) " + namespace anchor" else "", ns, protocol.getStr(row, "name") orelse "?" });
    }
    if (protocol.getStr(row, "offload")) |off| if (off.len > 0) {
        var b8: [32]u8 = undefined;
        if (std.mem.eql(u8, off, "transferring"))
            try w.writeAll("offload: transferring to the storage backend (exec, turns and resume wait for it)\n")
        else
            try w.print("offload: offloaded to the {s} backend ({s} archive); `pelican resume {s}` brings it back\n", .{ protocol.getStr(row, "offload_backend") orelse "storage", fmtBytes(&b8, protocol.getU64(row, "offload_bytes") orelse 0), protocol.getStr(row, "name") orelse "?" });
    };
    if (protocol.getU64(row, "checkpoints")) |n| {
        var b7: [32]u8 = undefined;
        try w.print("checkpoints: {d} ({s}; pelican checkpoint list {s})\n", .{ n, fmtBytes(&b7, protocol.getU64(row, "checkpoint_bytes") orelse 0), protocol.getStr(row, "name") orelse "?" });
    }
    if (protocol.getStr(row, "agent")) |ag| {
        const u = protocol.getField(row, "agent_usage");
        const g = struct {
            fn f(v: ?std.json.Value, k: []const u8) u64 {
                return if (v) |x| protocol.getU64(x, k) orelse 0 else 0;
            }
        }.f;
        try w.print("agent:   {s}; gateway usage: {d} requests, {d} input + {d} output tokens; today {d}", .{
            ag, g(u, "requests"), g(u, "input_tokens"), g(u, "output_tokens"), g(u, "day_tokens"),
        });
        const max = g(u, "max_tokens_per_day");
        if (max > 0) try w.print(" of {d} (max_tokens_per_day)", .{max});
        try w.writeAll("\n");
    }
    if (protocol.getField(row, "last_result")) |lr| if (lr == .object) {
        var b7: [32]u8 = undefined;
        const at: i64 = if (protocol.getField(lr, "ended_ms")) |v| (if (v == .integer) v.integer else 0) else 0;
        const ok = protocol.getBool(lr, "ok") orelse false;
        const code = protocol.getStr(lr, "code") orelse "";
        const msg = protocol.getStr(lr, "message") orelse "";
        try w.print("{s}: {s}", .{ if (protocol.getStr(row, "agent") != null) "last turn" else "last exit", if (ok) "ok" else "failed" });
        if (!ok and code.len > 0) try w.print(" ({s})", .{code});
        try w.print(", {s}", .{fmtAgo(&b7, at, now_ms)});
        if (!ok and msg.len > 0) try w.print(": {s}", .{msg});
        try w.writeAll("\n");
    };
    if (protocol.getStr(row, "warning")) |wr| if (wr.len > 0)
        try w.print("warning: {s}\n", .{wr});
}

/// `--json` rows say the STATE the text shows (shownState: an agent
/// instance between turns is `idle`); the daemon's own value moves to
/// `instance_state`. Rows are edited in place (arena-owned).
fn agreeState(a: std.mem.Allocator, row: *std.json.Value) void {
    if (row.* != .object) return;
    const st = protocol.getStr(row.*, "state") orelse return;
    const shown = shownState(row.*);
    if (std.mem.eql(u8, st, shown)) return;
    row.object.put(a, "instance_state", .{ .string = st }) catch return;
    row.object.put(a, "state", .{ .string = shown }) catch return;
}

test "b3-proc: an OOM-killed idle program instance shows oom-killed" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const row = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"name\":\"p\",\"state\":\"idle\",\"last_exit\":\"oom\"}", .{});
    try testing.expectEqualStrings("oom-killed", shownState(row));
    const hib = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"state\":\"hibernated\",\"last_exit\":\"oom\"}", .{});
    try testing.expectEqualStrings("hibernated", shownState(hib));
}

test "p6-store r1: list/status show an offloaded instance as offloaded" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const row = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"name\":\"w\",\"state\":\"evicted\",\"offload\":\"offloaded\",\"offload_bytes\":4096,\"offload_backend\":\"s3\"}", .{});
    try testing.expectEqualStrings("offloaded", shownState(row));
    var aw: std.Io.Writer.Allocating = .init(a);
    try writeTable(&aw.writer, &.{row}, 0);
    try testing.expect(std.mem.indexOf(u8, aw.written(), "offloaded") != null);
}

test "agreeState: --json rows say idle like the text, the daemon's state kept apart" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var v = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"instances\":[{\"name\":\"c\",\"state\":\"active\",\"agent\":\"claude\",\"turn\":\"idle\"}]}", .{});
    agreeState(a, findRowPtr(&v, "c").?);
    const row = findRow(v, "c").?;
    try testing.expectEqualStrings("idle", protocol.getStr(row, "state").?);
    try testing.expectEqualStrings("active", protocol.getStr(row, "instance_state").?);
}

/// `findRow`, for editing the row in place.
fn findRowPtr(r: *std.json.Value, name: []const u8) ?*std.json.Value {
    if (r.* != .object) return null;
    const v = r.object.getPtr("instances") orelse return null;
    if (v.* != .array) return null;
    for (v.array.items) |*row| {
        if (std.mem.eql(u8, protocol.getStr(row.*, "name") orelse "", name)) return row;
    }
    return null;
}

/// The row named `name` in a `list` result.
fn findRow(r: std.json.Value, name: []const u8) ?std.json.Value {
    const v = protocol.getField(r, "instances") orelse return null;
    if (v != .array) return null;
    for (v.array.items) |row| {
        if (std.mem.eql(u8, protocol.getStr(row, "name") orelse "", name)) return row;
    }
    return null;
}

/// Daemon messages that print sizes as raw byte counts ("between 33554432
/// and 4294967296 bytes") are rewritten with units ("between 32MiB and
/// 4GiB"). Other messages pass through unchanged.
pub fn humanizeBytes(a: std.mem.Allocator, msg: []const u8) ![]const u8 {
    if (std.mem.indexOf(u8, msg, " bytes") == null) return msg;
    var out: std.Io.Writer.Allocating = .init(a);
    var i: usize = 0;
    var changed = false;
    while (i < msg.len) {
        if (std.ascii.isDigit(msg[i]) and (i == 0 or !std.ascii.isAlphanumeric(msg[i - 1]))) {
            var j = i;
            while (j < msg.len and std.ascii.isDigit(msg[j])) j += 1;
            const n = std.fmt.parseInt(u64, msg[i..j], 10) catch 0;
            // "A and B bytes": both numbers are sizes.
            const tail = msg[j..];
            const is_size = n >= 1024 and (std.mem.startsWith(u8, tail, " bytes") or
                (std.mem.startsWith(u8, tail, " and ") and std.mem.indexOf(u8, tail, " bytes") != null and
                    std.mem.indexOf(u8, tail[0..std.mem.indexOf(u8, tail, " bytes").?], "(") == null));
            if (is_size) {
                try cfg_units.formatSize(&out.writer, n);
                changed = true;
                i = j;
                if (std.mem.startsWith(u8, msg[i..], " bytes")) i += " bytes".len;
                continue;
            }
            try out.writer.writeAll(msg[i..j]);
            i = j;
            continue;
        }
        try out.writer.writeByte(msg[i]);
        i += 1;
    }
    return if (changed) out.written() else msg;
}

/// Exec found nothing to enter. The advice depends on why: queued (wait),
/// hibernated (resume), no program (spawn a new instance with a command).
/// `code` is the daemon's error code (`no_program` once the daemon sends
/// it), `state`/`has_program` come from the instance's list row when known.
/// Never suggests destroy: the instance may hold work or a saved command.
pub fn writeNoProgram(w: *std.Io.Writer, name: []const u8, code: []const u8, state: ?[]const u8, has_program: ?bool) !void {
    const st = state orelse "";
    if (std.mem.eql(u8, st, "queued"))
        return w.print("pelican exec: instance '{s}' is queued; it starts when capacity frees\n", .{name});
    if (std.mem.eql(u8, st, "evicted") or std.mem.eql(u8, st, "hibernated"))
        return w.print("pelican exec: instance '{s}' is hibernated; resume it: pelican resume {s}\n", .{ name, name });
    if (std.mem.eql(u8, code, "no_program") or (has_program != null and !has_program.?))
        return w.print("pelican exec: instance '{s}' has no program: spawn a new instance with -- <command>, e.g. pelican spawn <name> -- <command> [args...]\n", .{name});
    try w.print("pelican exec: instance '{s}' has no running process{s}{s}{s}; if it was spawned without a command, spawn a new instance with -- <command>\n", .{
        name, if (st.len > 0) " (state " else "", st, if (st.len > 0) ")" else "",
    });
}

/// True for the daemon's "nothing to enter" exec errors: the `no_program`
/// code, or (before that code exists) invalid_state "has no running process".
fn isNoProgramError(code: []const u8, message: []const u8) bool {
    if (std.mem.eql(u8, code, "no_program")) return true;
    return std.mem.eql(u8, code, protocol.code.invalid_state) and std.mem.indexOf(u8, message, "has no running process") != null;
}

/// After an exec: "out of memory" only when the daemon says reason=oom;
/// a signal death names the signal (daemon field `signal`); a plain exit
/// code (even 137) prints nothing. Returns whether it wrote a line.
pub fn writeKilled(w: *std.Io.Writer, name: []const u8, reason: ?[]const u8, signal: ?u64, memory_max: ?u64) !bool {
    var b: [32]u8 = undefined;
    if (reason) |rs| if (std.mem.eql(u8, rs, "oom")) {
        const cap: []const u8 = if (memory_max) |m| (if (m > 0) fmtBytes(&b, m) else "?") else "?";
        try w.print("pelican: {s} was killed: out of memory (memory.max {s}); raise with --memory\n", .{ name, cap });
        return true;
    };
    if (signal) |sig| {
        const sname: []const u8 = switch (sig) {
            9 => " (SIGKILL)",
            15 => " (SIGTERM)",
            6 => " (SIGABRT)",
            11 => " (SIGSEGV)",
            else => "",
        };
        try w.print("pelican: {s}: the command was killed by signal {d}{s}\n", .{ name, sig, sname });
        return true;
    }
    return false;
}

fn writeJson(w: *std.Io.Writer, v: std.json.Value) !void {
    try std.json.Stringify.value(v, .{}, w);
    try w.writeByte('\n');
}

// ---- command entry ----

const exit_timeout: u8 = 124;
/// `await --until result`: no turn runs or waits and the daemon keeps no
/// last result for the instance (restarted since, or no turn ran yet).
pub const exit_result_unknown: u8 = 3;

/// `await --until result NAME` when no turn runs or waits: the result is
/// one that already arrived for the await (stashed while `list` was
/// asked), else the daemon's kept last result (row `last_result`), else
/// unknown (exit_result_unknown).
fn untilEnded(ctx: *Ctx, client: *Client, a: std.mem.Allocator, id: u64, sc: *StreamCtx, row: std.json.Value, inst: []const u8) !u8 {
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    _ = try client.drainStashed(a, &scratch, id, sc, onStream);
    if (sc.done) return if (sc.done_ok) 0 else 1;
    const lr = protocol.getField(row, "last_result") orelse {
        try ctx.err.print("pelican await: no turn is running or queued on '{s}', and it has no recorded turn result\n", .{inst});
        return exit_result_unknown;
    };
    const ok = protocol.getBool(lr, "ok") orelse false;
    const msg = protocol.getStr(lr, "message") orelse "";
    if (sc.json) {
        try writeJson(ctx.out, lr);
    } else {
        const ago = @divTrunc(@max(0, wallMs() - (if (protocol.getField(lr, "ended_ms")) |v| (if (v == .integer) v.integer else 0) else 0)), 1000);
        try ctx.err.print("[result] ok={} (the turn on '{s}' ended {d} s before this await began)\n", .{ ok, inst, ago });
        if (!ok) try ctx.err.print("pelican await: the turn failed: {s}{s}{s}{s}\n", .{ msg, if (protocol.getStr(lr, "code") != null) " (" else "", protocol.getStr(lr, "code") orelse "", if (protocol.getStr(lr, "code") != null) ")" else "" });
    }
    return if (ok) 0 else 1;
}

/// `turn --prompt-file`: inline up to the v0.2 prompt limit (one argv
/// element, protocol default `limits.max_prompt`), by upload past it.
const inline_prompt_max: usize = 124 * 1024;
/// Largest prompt file read (the daemon's ceiling is limits.max_prompt_upload).
const max_prompt_file: usize = 64 << 20;

fn noopHandler(_: ?*anyopaque, _: protocol.Message) void {}

const UploadSrc = union(enum) { fd: i32, mem: []const u8 };

/// Sends bytes [from, size) of `src` to upload `id` as `upload.raw`
/// chunks. False (the reason printed) when the daemon or the file fails.
fn sendUpload(ctx: *Ctx, client: *Client, cmd_name: []const u8, id: []const u8, src: UploadSrc, from: u64, size: u64) !bool {
    const pa = std.heap.page_allocator;
    const chunk: usize = @intCast(std.math.clamp(client.max_raw, 4096, 4 << 20));
    const buf: []u8 = if (src == .fd) try pa.alloc(u8, chunk) else &.{};
    defer if (src == .fd) pa.free(buf);
    var scratch = std.heap.ArenaAllocator.init(pa);
    defer scratch.deinit();
    var off = from;
    while (off < size) {
        _ = scratch.reset(.retain_capacity);
        const sa = scratch.allocator();
        const n: usize = @intCast(@min(size - off, chunk));
        const bytes: []const u8 = switch (src) {
            .mem => |m| m[@intCast(off)..][0..n],
            .fd => |fd| blk: {
                var got: usize = 0;
                while (got < n) {
                    const r = linux.pread(fd, buf[got..n].ptr, n - got, @intCast(off + got));
                    switch (linux.errno(r)) {
                        .SUCCESS => {},
                        .INTR => continue,
                        else => |e| {
                            try ctx.err.print("pelican {s}: reading the local file at byte {d}: {s}\n", .{ cmd_name, off + got, @tagName(e) });
                            return false;
                        },
                    }
                    if (r == 0) {
                        try ctx.err.print("pelican {s}: the local file shrank to {d} bytes while uploading\n", .{ cmd_name, off + got });
                        return false;
                    }
                    got += r;
                }
                break :blk buf[0..n];
            },
        };
        var p = protocol.Obj.init(sa);
        try p.str(sa, "upload", id);
        try p.int(sa, "offset", off);
        try p.int(sa, "raw_len", n);
        const rid = try client.send(sa, .upload_raw, p.value());
        try client.sendBytes(bytes);
        const resp = try client.wait(sa, rid, null, noopHandler);
        if (resp.@"error") |e| {
            try ctx.err.print("pelican {s}: {s} ({s})\n", .{ cmd_name, try humanizeBytes(sa, e.message), e.code });
            return false;
        }
        off += n;
    }
    return true;
}

/// `pelican upload`: begin (or resume), stream the rest, commit.
fn runUpload(ctx: *Ctx, client: *Client, a: std.mem.Allocator, params: std.json.Value, fd: i32, size: u64) !u8 {
    const resp = try client.call(a, .upload_begin, params);
    if (resp.@"error") |e| {
        try ctx.err.print("pelican upload: {s} ({s})\n", .{ try humanizeBytes(a, e.message), e.code });
        return if (std.mem.eql(u8, e.code, protocol.code.unknown_method)) 2 else 1;
    }
    const r = resp.result orelse std.json.Value.null;
    const id = protocol.getStr(r, "upload") orelse {
        try ctx.err.print("pelican upload: the daemon sent no upload id\n", .{});
        return 1;
    };
    const from = protocol.getU64(r, "offset") orelse 0;
    const want = protocol.getU64(r, "size") orelse size;
    if (want != size) {
        try ctx.err.print("pelican upload: upload {s} is {d} bytes but the local file has {d}: not the same file\n", .{ id, want, size });
        return 1;
    }
    if (protocol.getStr(params, "resume") != null)
        try ctx.err.print("pelican upload: resuming {s} at byte {d} of {d}\n", .{ id, from, size })
    else
        try ctx.err.print("pelican upload: upload {s} started ({d} bytes); if it is cut off, rerun with --resume {s}\n", .{ id, size, id });
    try ctx.err.flush();
    if (!try sendUpload(ctx, client, "upload", id, .{ .fd = fd }, from, size)) return 1;
    var p = protocol.Obj.init(a);
    try p.str(a, "upload", id);
    const cr = try client.call(a, .upload_commit, p.value());
    if (cr.@"error") |e| {
        try ctx.err.print("pelican upload: commit: {s} ({s})\n", .{ try humanizeBytes(a, e.message), e.code });
        return 1;
    }
    const res = cr.result orelse std.json.Value.null;
    try ctx.err.print("pelican upload: {d} bytes to {s}:{s}\n", .{ protocol.getU64(res, "size") orelse size, protocol.getStr(res, "instance") orelse "?", protocol.getStr(res, "path") orelse "?" });
    return 0;
}

/// `turn --prompt-file` past the inline limit: a prompt upload; its id, or
/// null with the reason printed.
fn uploadPrompt(ctx: *Ctx, client: *Client, a: std.mem.Allocator, data: []const u8) !?[]const u8 {
    var p = protocol.Obj.init(a);
    try p.str(a, "purpose", "prompt");
    try p.int(a, "size", data.len);
    const resp = try client.call(a, .upload_begin, p.value());
    if (resp.@"error") |e| {
        if (std.mem.eql(u8, e.code, protocol.code.unknown_method))
            try ctx.err.print("pelican turn: the prompt is {d} bytes and this daemon takes at most {d} inline (no prompt uploads: it predates v0.3)\n", .{ data.len, inline_prompt_max })
        else
            try ctx.err.print("pelican turn: prompt upload: {s} ({s})\n", .{ try humanizeBytes(a, e.message), e.code });
        return null;
    }
    const id = protocol.getStr(resp.result orelse std.json.Value.null, "upload") orelse {
        try ctx.err.print("pelican turn: the daemon sent no upload id\n", .{});
        return null;
    };
    if (!try sendUpload(ctx, client, "turn", id, .{ .mem = data }, 0, data.len)) return null;
    var c = protocol.Obj.init(a);
    try c.str(a, "upload", id);
    const cr = try client.call(a, .upload_commit, c.value());
    if (cr.@"error") |e| {
        try ctx.err.print("pelican turn: prompt upload: {s} ({s})\n", .{ try humanizeBytes(a, e.message), e.code });
        return null;
    }
    return id;
}

fn readAllFd(a: std.mem.Allocator, fd: i32, limit: usize) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    while (true) {
        try list.ensureUnusedCapacity(a, 64 * 1024);
        const room = list.unusedCapacitySlice();
        const r = linux.read(fd, room.ptr, room.len);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReadFailed,
        }
        if (r == 0) break;
        list.items.len += r;
        if (list.items.len > limit) return error.TooLarge;
    }
    return list.items;
}

/// A local file named on the command line (spawn --hooks etc.).
fn readLocalFile(a: std.mem.Allocator, path: []const u8, limit: usize) ![]u8 {
    const z = try a.dupeZ(u8, path);
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return error.FileNotFound,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.OpenFailed,
    }
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    return readAllFd(a, fd, limit);
}

const StreamCtx = struct {
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    json: bool = false,
    events: u32 = 0,
    /// `pelican turn`: events are agent output.
    turn: bool = false,
    /// The turn waited in the admission queue.
    queued: bool = false,
    streamed: bool = false,
    /// Streamed text ended without a newline: one goes to stdout before
    /// the next stderr line or the end, so `>log 2>&1` keeps lines apart.
    mid_line: bool = false,
    /// `await --until result NAME`: NAME; its result (or turn error) ends
    /// the wait: the socket's read side is shut (fd) and `done` set.
    until: ?[]const u8 = null,
    fd: i32 = -1,
    done: bool = false,
    done_ok: bool = false,
};

/// `await --until result`: `<name>.agent.result` or `<name>.turn.error`.
fn untilEnd(s: *StreamCtx, e: protocol.EventMsg) void {
    const name = s.until orelse return;
    if (!std.mem.startsWith(u8, e.topic, name) or e.topic.len <= name.len or e.topic[name.len] != '.') return;
    const rest = e.topic[name.len + 1 ..];
    const is_result = std.mem.eql(u8, rest, "agent.result");
    if (!is_result and !std.mem.eql(u8, rest, "turn.error")) return;
    s.done = true;
    s.done_ok = is_result and (protocol.getBool(e.payload, "ok") orelse false);
    if (!s.json) {
        if (is_result) {
            endLine(s);
            s.out.flush() catch {};
            s.err.print("[result] ok={}\n", .{s.done_ok}) catch {};
            if (!s.done_ok) s.err.print("pelican await: the agent reported an error: {s}\n", .{protocol.getStr(e.payload, "message") orelse "?"}) catch {};
        } else s.err.print("pelican await: the turn failed: {s} ({s})\n", .{ protocol.getStr(e.payload, "message") orelse "?", protocol.getStr(e.payload, "code") orelse "?" }) catch {};
        s.err.flush() catch {};
    }
    if (s.fd >= 0) _ = linux.shutdown(s.fd, linux.SHUT.RD);
}

/// `pelican turn` without --json: the agent's text to stdout, the rest
/// (session, tool calls, notices, usage) as short lines on stderr.
/// End streamed text's line before a stderr line (both may be one file).
fn endLine(s: *StreamCtx) void {
    if (!s.mid_line) return;
    s.out.writeByte('\n') catch {};
    s.mid_line = false;
}

fn turnHuman(s: *StreamCtx, e: protocol.EventMsg) void {
    const topic = e.topic;
    // Admission (a2-admit): `<inst>.turn.queued` / `.started`.
    if (std.mem.indexOf(u8, topic, ".turn.")) |td| {
        const what = topic[td + ".turn.".len ..];
        const pl = e.payload;
        if (std.mem.eql(u8, what, "queued")) {
            const upd = protocol.getBool(pl, "update") orelse false;
            s.err.print("[queued] {s}position {d} of {d}; live turns {d}/{d} ({s})\n", .{ if (upd) "now " else "", protocol.getU64(pl, "position") orelse 0, protocol.getU64(pl, "queued") orelse 0, protocol.getU64(pl, "live") orelse 0, protocol.getU64(pl, "limit") orelse 0, protocol.getStr(pl, "why") orelse "?" }) catch {};
            s.queued = true;
        } else if (std.mem.eql(u8, what, "started") and s.queued) {
            const ms = protocol.getU64(pl, "waited_ms") orelse 0;
            s.err.print("[started] after {d}.{d:0>1} s in the queue\n", .{ ms / 1000, ms % 1000 / 100 }) catch {};
        }
        s.err.flush() catch {};
        return;
    }
    const dot = std.mem.indexOf(u8, topic, ".agent.") orelse return;
    const what = topic[dot + ".agent.".len ..];
    const pl = e.payload;
    if (std.mem.eql(u8, what, "text_delta")) {
        const t = protocol.getStr(pl, "text") orelse "";
        s.out.writeAll(t) catch {};
        if (t.len > 0) s.mid_line = t[t.len - 1] != '\n';
        s.streamed = true;
    } else if (std.mem.eql(u8, what, "text")) {
        // Whole blocks repeat what deltas already streamed.
        if (!s.streamed) s.out.print("{s}\n", .{protocol.getStr(pl, "text") orelse ""}) catch {};
        endLine(s);
        s.streamed = false;
    } else if (std.mem.eql(u8, what, "tool_use")) {
        // input is a JSON object (PROTOCOL); first 200 bytes of it.
        var ib: [200]u8 = undefined;
        var iw: std.Io.Writer = .fixed(&ib);
        if (protocol.getField(pl, "input")) |v| std.json.Stringify.value(v, .{}, &iw) catch {};
        endLine(s);
        s.out.flush() catch {};
        s.err.print("[tool] {s} {s}\n", .{ protocol.getStr(pl, "name") orelse "?", iw.buffered() }) catch {};
    } else if (std.mem.eql(u8, what, "session")) {
        const resumed = protocol.getBool(pl, "resumed") orelse false;
        endLine(s);
        s.out.flush() catch {};
        s.err.print("[session] {s}{s}\n", .{ protocol.getStr(pl, "session") orelse "?", if (resumed) " (resumed)" else "" }) catch {};
    } else if (std.mem.eql(u8, what, "notice") or std.mem.eql(u8, what, "error")) {
        endLine(s);
        s.out.flush() catch {};
        s.err.print("[{s}] {s}\n", .{ what, protocol.getStr(pl, "message") orelse "" }) catch {};
    }
    s.out.flush() catch {};
    s.err.flush() catch {};
}

fn onStream(p: ?*anyopaque, m: protocol.Message) void {
    const s: *StreamCtx = @ptrCast(@alignCast(p.?));
    if (s.until != null and m == .event) {
        if (s.done) return;
        defer untilEnd(s, m.event);
        if (!s.json) return turnHuman(s, m.event);
    }
    if (s.turn and !s.json) if (m == .event) return turnHuman(s, m.event);
    switch (m) {
        .chunk => |c| {
            const w = if (c.stream == .stdout) s.out else s.err;
            w.writeAll(c.data) catch {};
            w.flush() catch {};
        },
        .event => |e| {
            s.events += 1;
            var js: std.json.Stringify = .{ .writer = s.out };
            js.beginObject() catch return;
            js.objectField("topic") catch return;
            js.write(e.topic) catch return;
            js.objectField("source") catch return;
            js.write(e.source) catch return;
            js.objectField("seq") catch return;
            js.write(e.seq) catch return;
            js.objectField("payload") catch return;
            js.write(e.payload orelse std.json.Value.null) catch return;
            js.endObject() catch return;
            s.out.writeByte('\n') catch {};
            s.out.flush() catch {};
        },
        else => {},
    }
}

/// Entry for every CLI primitive routed through the daemon.
/// After `config set` wrote `args[0]`: reload a running daemon (its
/// outcome and exit code) when that is the file the daemon reads (status
/// `config_path`). Exit 1 when it reads another file (not reloaded); 0
/// with a note when no daemon runs.
pub fn reloadAfterSet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    const written = if (args.len > 0) args[0] else "";
    const socks = try socketCandidates(ctx.arena, ctx.env);
    for (socks) |s| {
        var c = Client.connectWith(ctx.io, s, null) catch |e| switch (e) {
            error.DaemonNotRunning => continue,
            else => return cmd(ctx, .config_reload, &.{}), // let `cmd` explain it
        };
        defer c.close();
        const resp = c.call(ctx.arena, .status, null) catch return cmd(ctx, .config_reload, &.{});
        const daemon_path = if (resp.result) |r| protocol.getStr(r, "config_path") orelse "" else "";
        if (daemon_path.len > 0 and !samePath(ctx.arena, daemon_path, written)) {
            try ctx.err.print("pelican: config set: saved {s}, but the daemon reads {s}: not reloaded\n", .{ written, daemon_path });
            return 1;
        }
        return cmd(ctx, .config_reload, &.{});
    }
    try ctx.err.writeAll("pelican: config set: saved; the daemon is not running, so the new config applies when it starts\n");
    return 0;
}

/// Same file: equal strings, or equal after resolving both.
fn samePath(a: std.mem.Allocator, x: []const u8, y: []const u8) bool {
    if (std.mem.eql(u8, x, y)) return true;
    const rx = std.fs.path.resolve(a, &.{x}) catch return false;
    const ry = std.fs.path.resolve(a, &.{y}) catch return false;
    return std.mem.eql(u8, rx, ry);
}

/// `pelican port <instance> <port> [--auth token|--private]`,
/// `pelican port close <instance> <port>`, `pelican port list [instance]`.
pub fn cmdPort(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    if (args.len > 0 and std.mem.eql(u8, args[0], "close")) return cmd(ctx, .port_close, args[1..]);
    if (args.len > 0 and std.mem.eql(u8, args[0], "list")) return cmd(ctx, .port_list, args[1..]);
    return cmd(ctx, .port_forward, args);
}

pub fn cmd(ctx: *Ctx, method: protocol.Method, args: []const []const u8) anyerror!u8 {
    const a = ctx.arena;
    const name = method.wireName();
    _ = name;
    const cmd_name: []const u8 = cliName(method);
    for (args) |x| {
        if (std.mem.eql(u8, x, "--")) break;
        if (std.mem.eql(u8, x, "--help") or std.mem.eql(u8, x, "-h")) {
            try ctx.out.print("usage: pelican {s}\n", .{usageFor(method)});
            return 0;
        }
    }
    // The daemon assigns an event's source; a client-chosen one was ignored.
    if (method == .emit) for (args) |x| {
        if (std.mem.eql(u8, x, "--")) break;
        if (std.mem.eql(u8, x, "--source") or std.mem.startsWith(u8, x, "--source=")) {
            try ctx.err.print("pelican emit: --source is not accepted: the daemon records the source itself (uid:<n> of the caller)\n", .{});
            return 64;
        }
    };
    // emit TOPIC @file: payload from a file.
    var eff_args = args;
    if (method == .emit and args.len >= 2 and args[1].len > 1 and args[1][0] == '@') {
        const text = std.Io.Dir.cwd().readFileAlloc(ctx.io, args[1][1..], a, .limited(protocol.max_line / 2)) catch |e| {
            try ctx.err.print("pelican emit: cannot read {s}: {s}\n", .{ args[1][1..], @errorName(e) });
            return 1;
        };
        const copy = try a.dupe([]const u8, args);
        copy[1] = text;
        eff_args = copy;
    }
    var params = paramsFromArgs(a, method, eff_args) catch |e| switch (e) {
        error.BadArgs => {
            try ctx.err.print("pelican {s}: bad arguments\nusage: pelican {s}\n", .{ cmd_name, usageFor(method) });
            return 64;
        },
        else => return e,
    };
    const json_out = for (args) |x| {
        if (std.mem.eql(u8, x, "--")) break false;
        if (std.mem.eql(u8, x, "--json") or std.mem.eql(u8, x, "--json=true")) break true;
    } else false;
    // `status <name>` is answered from `list`; the name comes from the one
    // parse above (params), never from a second scan of argv.
    const status_name: ?[]const u8 = if (method == .status) protocol.getStr(params, "name") else null;
    // `await --until result NAME`: client side only.
    const until: ?[]const u8 = if (method == .await) protocol.getStr(params, "until") else null;
    if (until != null) _ = params.?.object.orderedRemove("until");
    if (method == .status and status_name != null) params = null;

    // d5-mcp: spawn --hooks/--settings/--instructions name local files,
    // read here with the caller's rights; hooks and settings travel as
    // their contents, instructions are written after the spawn.
    var instructions: ?[]const u8 = null;
    if (method == .spawn) {
        const files = [_][2][]const u8{ .{ "hooks_file", "hooks" }, .{ "settings_file", "settings" }, .{ "instructions_file", "" } };
        for (files) |f| {
            const path = protocol.getStr(params, f[0]) orelse continue;
            _ = params.?.object.orderedRemove(f[0]);
            const data = readLocalFile(a, path, if (f[1].len == 0) protocol.max_raw else 64 * 1024) catch |e| {
                try ctx.err.print("pelican spawn: cannot read {s}: {s}\n", .{ path, if (e == error.TooLarge) "too large" else @errorName(e) });
                return 1;
            };
            if (f[1].len == 0) instructions = data else try params.?.object.put(a, f[1], .{ .string = data });
        }
    }

    // write: body from stdin, sent raw after the request line.
    var raw: ?[]const u8 = null;
    if (method == .write) {
        raw = readAllFd(a, 0, protocol.max_raw) catch |e| {
            try ctx.err.print("pelican write: reading stdin: {s} (limit {d} bytes)\n", .{ if (e == error.TooLarge) "too large" else @errorName(e), protocol.max_raw });
            return 1;
        };
        try params.?.object.put(a, "raw_len", .{ .integer = @intCast(raw.?.len) });
    }

    // dx-limits: `upload` streams a local file; `turn --prompt-file` reads
    // its prompt here and sends one over the inline limit by upload.
    var up_fd: i32 = -1;
    defer if (up_fd >= 0) {
        _ = linux.close(up_fd);
    };
    var up_size: u64 = 0;
    if (method == .upload_begin) {
        const path = protocol.getStr(params, "local_file").?;
        _ = params.?.object.orderedRemove("local_file");
        const z = try a.dupeZ(u8, path);
        const r = linux.open(z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) {
            try ctx.err.print("pelican upload: cannot open {s}: {s}\n", .{ path, @tagName(linux.errno(r)) });
            return 1;
        }
        up_fd = @intCast(r);
        const end = linux.lseek(up_fd, 0, linux.SEEK.END);
        if (linux.errno(end) != .SUCCESS) {
            try ctx.err.print("pelican upload: {s} is not a regular file ({s}); upload needs a file it can read by offset\n", .{ path, @tagName(linux.errno(end)) });
            return 1;
        }
        up_size = end;
        if (protocol.getStr(params, "resume") == null) try params.?.object.put(a, "size", .{ .integer = @intCast(up_size) });
    }
    var prompt_upload: ?[]const u8 = null;
    if (method == .turn) if (protocol.getStr(params, "prompt_file")) |pf| {
        _ = params.?.object.orderedRemove("prompt_file");
        const data = readLocalFile(a, pf, max_prompt_file) catch |e| {
            try ctx.err.print("pelican turn: cannot read {s}: {s}\n", .{ pf, if (e == error.TooLarge) "too large (over 64 MiB)" else @errorName(e) });
            return 1;
        };
        if (data.len == 0) {
            try ctx.err.print("pelican turn: {s} is empty; a prompt needs at least 1 byte\n", .{pf});
            return 1;
        }
        if (data.len <= inline_prompt_max) try params.?.object.put(a, "prompt", .{ .string = data }) else prompt_upload = data;
    };

    const socks = try socketCandidates(a, ctx.env);
    var client: Client = undefined;
    var connected = false;
    var denied: ?[]const u8 = null;
    var rej: Client.Rejection = .{};
    for (socks) |s| {
        client = Client.connectWith(ctx.io, s, &rej) catch |e| switch (e) {
            error.DaemonNotRunning => continue,
            error.PermissionDenied => {
                if (denied == null) denied = s;
                continue;
            },
            error.UntrustedDaemon => {
                try ctx.err.print("pelican: refusing the daemon at {s}: it runs as another user (not root, not you)\n", .{s});
                return 1;
            },
            error.PeerRejected => {
                try ctx.err.print("pelican: the daemon at {s} rejected this process: {s} ({s})\n", .{ s, rej.message(), protocol.code.peer_rejected });
                return 1;
            },
            error.DaemonBusy => {
                try ctx.err.print("pelican: the daemon at {s} is busy: {s} ({s}); retry later, or follow long turns with `pelican turn --detach` and `pelican await`\n", .{ s, rej.message(), protocol.code.busy });
                return 1;
            },
            error.VersionMismatch => {
                try ctx.err.print("pelican: protocol version mismatch with the daemon at {s}: this client speaks v{d}. Restart the daemon with this pelican build.\n", .{ s, protocol.version });
                return 1;
            },
            error.ConnectionClosed => {
                try ctx.err.print("pelican {s}: lost connection to the daemon at {s} (it stopped or restarted)\n", .{ cmd_name, s });
                return 1;
            },
            else => {
                try ctx.err.print("pelican: talking to the daemon at {s}: {s}\n", .{ s, @errorName(e) });
                return 1;
            },
        };
        connected = true;
        break;
    }
    if (!connected) {
        try explainNoDaemon(ctx, a, socks[0], denied);
        return 1;
    }
    defer client.close();
    if (method == .upload_begin) return runUpload(ctx, &client, a, params.?, up_fd, up_size);
    if (prompt_upload) |data| {
        const id = (try uploadPrompt(ctx, &client, a, data)) orelse return 1;
        try params.?.object.put(a, "prompt_upload", .{ .string = id });
    }

    var sc: StreamCtx = .{ .out = ctx.out, .err = ctx.err, .json = json_out, .turn = method == .turn, .until = until, .fd = client.fd };
    const resp_or = if (method == .write) blk: {
        const id = try client.send(a, method, params);
        try client.sendBytes(raw.?);
        break :blk client.wait(a, id, &sc, onStream);
    } else if (status_name != null)
        client.call(a, .list, null)
    else if (until) |inst| blk: {
        // The await is registered before the list answers, so a turn
        // that ends after the check is seen; one that ended before is not
        // followed (there is nothing left to wait for).
        const id = try client.send(a, method, params);
        const lr = try client.call(a, .list, null);
        const row = if (lr.result) |res| findRow(res, inst) else null;
        if (row == null) {
            try ctx.err.print("pelican await: no instance named '{s}' (see `pelican list`)\n", .{inst});
            return 1;
        }
        const turn = protocol.getStr(row.?, "turn") orelse {
            try ctx.err.print("pelican await: '{s}' is not an agent instance; --until result follows agent turns\n", .{inst});
            return 64;
        };
        if (std.mem.eql(u8, turn, "idle") or std.mem.eql(u8, turn, "finishing"))
            return untilEnded(ctx, &client, a, id, &sc, row.?, inst);
        break :blk client.wait(a, id, &sc, onStream);
    } else client.callStream(a, method, params, &sc, onStream);
    if (sc.done) return if (sc.done_ok) 0 else 1;
    // The follow ended without the turn's result: a timeout (even after
    // progress was shown) or the daemon ending the await.
    if (until) |inst| {
        const ended_ok: ?protocol.Response = resp_or catch null;
        if (ended_ok) |r| if (r.@"error" == null) {
            try ctx.out.flush();
            if (protocol.getBool(r.result orelse .null, "timed_out") orelse false) {
                try ctx.err.print("pelican await: timed out before the turn on '{s}' ended (it may still be running: pelican status {s})\n", .{ inst, inst });
                return exit_timeout;
            }
            try ctx.err.print("pelican await: the await ended before the turn on '{s}' did\n", .{inst});
            return 1;
        };
    }
    const resp = resp_or catch |e| switch (e) {
        error.ConnectionClosed => {
            // Streamed text cut mid-line: end it first, so the error gets
            // its own line (jf2-root2: daemon kill -9 during a turn).
            endLine(&sc);
            try ctx.out.flush();
            if (method == .turn or until != null) {
                const inst = protocol.getStr(params, "instance") orelse until orelse "?";
                try ctx.err.print("pelican {s}: lost connection to the daemon (it stopped or restarted); the turn's state: check `pelican status {s}`\n", .{ cmd_name, inst });
            } else try ctx.err.print("pelican {s}: lost connection to the daemon (it stopped or restarted)\n", .{cmd_name});
            return 1;
        },
        else => return e,
    };

    if (resp.@"error") |e| {
        if (method == .exec and isNoProgramError(e.code, e.message)) {
            const name_ = protocol.getStr(params, "name") orelse "?";
            // State and has_program from the list row, when the daemon has them.
            var state: ?[]const u8 = null;
            var has_program: ?bool = null;
            if (client.call(a, .list, null)) |lr| {
                if (lr.result) |res| if (findRow(res, name_)) |row| {
                    state = protocol.getStr(row, "state");
                    has_program = protocol.getBool(row, "has_program");
                };
            } else |_| {}
            try writeNoProgram(ctx.err, name_, e.code, state, has_program);
            return 1;
        }
        try ctx.err.print("pelican {s}: {s} ({s})\n", .{ cmd_name, try humanizeBytes(a, e.message), e.code });
        if (std.mem.eql(u8, e.code, protocol.code.not_implemented)) return 2;
        if (method == .turn and std.mem.eql(u8, e.code, protocol.code.timeout)) return exit_timeout;
        // A reload whose settings are pending (nothing failed): 3.
        if (std.mem.eql(u8, e.code, protocol.code.apply_pending)) return 3;
        return 1;
    }
    const r = resp.result orelse std.json.Value.null;
    // Reduced isolation (spawn, exec): actionable, so always on stderr.
    if (protocol.getStr(r, "warning")) |w| if (w.len > 0)
        try ctx.err.print("pelican {s}: warning: reduced isolation: {s}\n", .{ cmd_name, w });
    switch (method) {
        .port_forward, .port_list => if (json_out) try writeJson(ctx.out, r) else {
            const items = if (protocol.getField(r, "forwards")) |v| (if (v == .array) v.array.items else &.{}) else &.{};
            for (items) |row| {
                try ctx.out.print("{s}:{d} -> {s} ({s}{s})\n", .{ protocol.getStr(row, "instance") orelse "?", protocol.getU64(row, "port") orelse 0, protocol.getStr(row, "address") orelse "?", protocol.getStr(row, "auth") orelse "?", if (protocol.getBool(row, "listening") orelse true) "" else ", not listening: instance stopped" });
                if (protocol.getStr(row, "token")) |t| try ctx.out.print("token: {s}\n(send it as the first line of each connection)\n", .{t});
            }
        },
        .port_close => {},
        .list => {
            const items = if (protocol.getField(r, "instances")) |v| (if (v == .array) v.array.items else &.{}) else &.{};
            if (json_out) {
                if (protocol.getField(r, "instances")) |v| if (v == .array) for (v.array.items) |*row| agreeState(a, row);
                try writeJson(ctx.out, r);
            } else try writeTable(ctx.out, items, wallMs());
        },
        .status => if (status_name) |sn| {
            const row = findRow(r, sn) orelse {
                try ctx.err.print("pelican status: no instance named '{s}' (see `pelican list`)\n", .{sn});
                return 1;
            };
            if (json_out) {
                var rr = r;
                const rp = findRowPtr(&rr, sn) orelse return 1;
                agreeState(a, rp);
                try writeJson(ctx.out, rp.*);
            } else try writeInstance(ctx.out, row, wallMs());
        } else if (json_out) try writeJson(ctx.out, r) else try writeStatus(ctx.out, r),
        .proc_attach => {
            if (sc.mid_line) try ctx.out.writeByte('\n');
            if (protocol.getStr(r, "ended")) |why| {
                try ctx.err.print("pelican attach: instance {s} was {s}; the attach ended\n", .{ protocol.getStr(params, "instance") orelse "?", why });
                return 1;
            }
            if (protocol.getBool(r, "detached") orelse false) {
                try ctx.err.print("pelican attach: another client took the process over (at output byte {d})\n", .{protocol.getU64(r, "offset") orelse 0});
                return 0;
            }
            _ = try writeKilled(ctx.err, protocol.getStr(params, "instance") orelse "?", protocol.getStr(r, "reason"), protocol.getU64(r, "signal"), protocol.getU64(r, "memory_max"));
            if (protocol.getField(r, "exit_code")) |c| if (c == .integer) return @intCast(std.math.clamp(c.integer, 0, 255));
            return if (protocol.getU64(r, "signal") != null) 1 else 0;
        },
        .exec => {
            // exec --detach: running on as a durable process; print its name.
            if (protocol.getField(r, "exit_code") == null) if (protocol.getStr(r, "proc")) |pn| {
                const inst = protocol.getStr(params, "name") orelse "?";
                try ctx.out.print("{s}\n", .{pn});
                try ctx.err.print("pelican exec: running as durable process '{s}' on {s}; follow it with: pelican attach {s} {s}\n", .{ pn, inst, inst, pn });
                return 0;
            };
            const code = protocol.getField(r, "exit_code");
            const reason = protocol.getStr(r, "reason");
            const oom = reason != null and std.mem.eql(u8, reason.?, "oom");
            const name_ = protocol.getStr(params, "name") orelse "?";
            var cap = protocol.getU64(r, "memory_max");
            if (oom) {
                if (cap == null) {
                    // The cap comes from the instance's list row.
                    if (client.call(a, .list, null)) |lr| {
                        if (lr.result) |res| if (findRow(res, name_)) |row| {
                            cap = protocol.getU64(row, "memory_max");
                        };
                    } else |_| {}
                }
            }
            _ = try writeKilled(ctx.err, name_, reason, protocol.getU64(r, "signal"), cap);
            if (code) |c| if (c == .integer) return @intCast(std.math.clamp(c.integer, 0, 255));
            return 1;
        },
        .read => {
            // First chunk came back; fetch the rest until eof.
            var res = r;
            var offset: u64 = protocol.getU64(params, "offset") orelse 0;
            const limit = protocol.getU64(params, "length");
            var got: u64 = 0;
            while (true) {
                const data = try protocol.decodeBase64(a, protocol.getStr(res, "data") orelse "");
                try ctx.out.writeAll(data);
                got += data.len;
                offset += data.len;
                if (protocol.getBool(res, "eof") orelse true or data.len == 0) break;
                if (limit) |l| if (got >= l) break;
                try params.?.object.put(a, "offset", .{ .integer = @intCast(offset) });
                const next = try client.call(a, .read, params);
                if (next.@"error") |e| {
                    try ctx.err.print("pelican read: {s} ({s})\n", .{ e.message, e.code });
                    return 1;
                }
                res = next.result orelse break;
            }
        },
        .await => {
            const n = protocol.getU64(r, "events") orelse 0;
            if ((protocol.getBool(r, "timed_out") orelse false) and n == 0) {
                try ctx.err.print("pelican await: timed out waiting for {s}\n", .{protocol.getStr(params, "topic") orelse "?"});
                return exit_timeout;
            }
        },
        .emit => try ctx.out.print("emitted {s} seq={d} delivered={d}{s}\n", .{
            protocol.getStr(params, "topic") orelse "?",
            protocol.getU64(r, "seq") orelse 0,
            protocol.getU64(r, "delivered") orelse 0,
            if (protocol.getBool(r, "durable") orelse false) "" else " (not durable)",
        }),
        .spawn => {
            try ctx.out.print("{s} {s}\n", .{ protocol.getStr(r, "name") orelse "?", protocol.getStr(r, "state") orelse "?" });
            if (protocol.getField(params, "argv") == null and protocol.getField(params, "agent") == null)
                try ctx.err.print("pelican spawn: note: '{s}' has no program (no `-- <command>` given); exec needs one: pelican spawn <name> -- <command>\n", .{protocol.getStr(r, "name") orelse "?"});
            if (instructions) |data| {
                // d5-mcp: the project instructions file each CLI reads from its cwd.
                const file = if (std.mem.eql(u8, protocol.getStr(params, "agent") orelse "", "codex")) "AGENTS.md" else "CLAUDE.md";
                var wo = protocol.Obj.init(a);
                try wo.str(a, "name", protocol.getStr(params, "name") orelse "");
                try wo.str(a, "path", file);
                try wo.int(a, "raw_len", data.len);
                const wp: std.json.Value = .{ .object = wo.map };
                const id = try client.send(a, .write, wp);
                try client.sendBytes(data);
                const wr = try client.wait(a, id, &sc, onStream);
                if (wr.@"error") |e| {
                    try ctx.err.print("pelican spawn: the instance exists, but writing {s} failed: {s} ({s}); retry with: pelican write {s} {s} < FILE\n", .{ file, e.message, e.code, protocol.getStr(params, "name") orelse "?", file });
                    return 1;
                }
                try ctx.out.print("wrote {s} ({d} bytes)\n", .{ file, data.len });
            }
        },
        .checkpoint => if (json_out) try writeJson(ctx.out, r) else if (protocol.getField(r, "checkpoints")) |cks| {
            var b1: [32]u8 = undefined;
            var b2: [32]u8 = undefined;
            const items = if (cks == .array) cks.array.items else &.{};
            if (items.len == 0) try ctx.out.print("{s}: no checkpoints\n", .{protocol.getStr(r, "name") orelse "?"});
            if (items.len > 0) try ctx.out.print("{s:<24} {s:>10} {s:>10}  {s}\n", .{ "CHECKPOINT", "BYTES", "CREATED", "SESSION" });
            for (items) |it| {
                const at: i64 = if (protocol.getField(it, "created_ms")) |v| (if (v == .integer) v.integer else 0) else 0;
                try ctx.out.print("{s:<24} {s:>10} {s:>10}  {s}\n", .{ protocol.getStr(it, "checkpoint") orelse "?", fmtBytes(&b1, protocol.getU64(it, "bytes") orelse 0), fmtAgo(&b2, at, wallMs()), protocol.getStr(it, "session") orelse "-" });
            }
        } else {
            var b1: [32]u8 = undefined;
            try ctx.out.print("{s} {s}", .{ protocol.getStr(r, "name") orelse "?", protocol.getStr(r, "state") orelse "?" });
            if (protocol.getU64(r, "bytes")) |n| try ctx.out.print(" ({s})", .{fmtBytes(&b1, n)});
            try ctx.out.writeAll("\n");
        },
        .restore => try ctx.out.print("{s} restored to {s}; {s}\n", .{ protocol.getStr(r, "name") orelse "?", protocol.getStr(r, "checkpoint") orelse "?", protocol.getStr(r, "state") orelse "?" }),
        .fork => {
            try ctx.out.print("{s} forked from {s}{s}{s}; {s}\n", .{ protocol.getStr(r, "name") orelse "?", protocol.getStr(r, "from") orelse "?", if (protocol.getStr(r, "checkpoint") != null) " checkpoint " else "", protocol.getStr(r, "checkpoint") orelse "", protocol.getStr(r, "state") orelse "?" });
            if (protocol.getStr(r, "session_fork")) |sf| try ctx.err.print("pelican fork: its next turn forks the copied session ({s}): a new session id\n", .{sf});
        },
        .hibernate, .@"resume", .destroy => {
            try ctx.out.print("{s} {s}\n", .{ protocol.getStr(r, "name") orelse "?", protocol.getStr(r, "state") orelse "?" });
            if (method == .@"resume") if (protocol.getBool(r, "has_program")) |hp| if (!hp) {
                const rn = protocol.getStr(r, "name") orelse "?";
                var is_agent = false;
                if (client.call(a, .list, null)) |lr| {
                    if (lr.result) |res| if (findRow(res, rn)) |row| {
                        is_agent = protocol.getStr(row, "agent") != null;
                    };
                } else |_| {}
                if (is_agent)
                    try ctx.err.print("pelican resume: '{s}' is an agent instance (per-turn): nothing runs until its next turn\n", .{rn})
                else
                    try ctx.err.print("pelican resume: note: '{s}' has no program (it was spawned without a command); nothing is running in it\n", .{rn});
            };
        },
        .write => try ctx.out.print("wrote {d} bytes\n", .{protocol.getU64(r, "written") orelse 0}),
        .proc_start => try ctx.out.print("{s}/{s} {s}\n", .{ protocol.getStr(r, "instance") orelse "?", protocol.getStr(r, "proc") orelse "?", protocol.getStr(r, "state") orelse "?" }),
        .proc_list => if (json_out) try writeJson(ctx.out, r) else {
            const items = if (protocol.getField(r, "procs")) |v| (if (v == .array) v.array.items else &.{}) else &.{};
            try ctx.out.print("{s:<20} {s:<9} {s:<10} {s:>8} {s:>6}\n", .{ "NAME", "KIND", "STATE", "PID", "EXIT" });
            for (items) |row| {
                var pb: [16]u8 = undefined;
                var eb: [16]u8 = undefined;
                const pid = if (protocol.getU64(row, "pid")) |x| std.fmt.bufPrint(&pb, "{d}", .{x}) catch "?" else "-";
                const ex = if (protocol.getU64(row, "exit_code")) |x| std.fmt.bufPrint(&eb, "{d}", .{x}) catch "?" else if (protocol.getU64(row, "signal")) |x| std.fmt.bufPrint(&eb, "sig{d}", .{x}) catch "?" else "-";
                try ctx.out.print("{s:<20} {s:<9} {s:<10} {s:>8} {s:>6}\n", .{ protocol.getStr(row, "name") orelse "?", protocol.getStr(row, "kind") orelse "?", protocol.getStr(row, "state") orelse "?", pid, ex });
            }
        },
        .proc_input => try ctx.out.print("wrote {d} bytes\n", .{protocol.getU64(r, "written") orelse 0}),
        .proc_signal, .session_close => {},
        .gc => if (json_out) try writeJson(ctx.out, r) else {
            const dry = protocol.getBool(r, "dry_run") orelse false;
            const items = if (protocol.getField(r, "instances")) |v| (if (v == .array) v.array.items else &.{}) else &.{};
            for (items) |row| {
                const inst = protocol.getStr(row, "instance") orelse "?";
                if (protocol.getStr(row, "skipped")) |why| {
                    try ctx.out.print("{s}: skipped ({s})\n", .{ inst, why });
                    continue;
                }
                const nf = protocol.getU64(row, "files") orelse 0;
                try ctx.out.print("{s}: {s} {d} file(s), {d} bytes ({d} transcript(s) seen, {d} live kept)\n", .{ inst, if (dry) "would remove" else "removed", nf, protocol.getU64(row, "bytes") orelse 0, protocol.getU64(row, "seen") orelse 0, protocol.getU64(row, "live") orelse 0 });
                var listed: u64 = 0;
                if (protocol.getField(row, "removed")) |rv| if (rv == .array) for (rv.array.items) |x| {
                    listed += 1;
                    try ctx.out.print("  {s} {s} ({d} bytes; {s})\n", .{ if (dry) "would remove" else "removed", protocol.getStr(x, "path") orelse "?", protocol.getU64(x, "bytes") orelse 0, protocol.getStr(x, "reason") orelse "?" });
                };
                if (nf > listed) try ctx.out.print("  ... and {d} more\n", .{nf - listed});
                if (protocol.getBool(row, "truncated") orelse false)
                    try ctx.err.print("pelican gc: {s}: very large session tree; only part was read (the byte cap was not applied)\n", .{inst});
                if (protocol.getU64(row, "failed")) |nfail| if (nfail > 0)
                    try ctx.err.print("pelican gc: {s}: {d} file(s) could not be removed (changed or in use); run it again\n", .{ inst, nfail });
            }
            try ctx.out.print("{s} {d} file(s), {d} bytes {s}\n", .{ if (dry) "dry run: would remove" else "removed", protocol.getU64(r, "files") orelse 0, protocol.getU64(r, "bytes") orelse 0, if (dry) "(nothing was deleted)" else "freed" });
        },
        .session_open => try ctx.out.print("{s}/{s} open\n", .{ protocol.getStr(r, "instance") orelse "?", protocol.getStr(r, "session") orelse "?" }),
        .session_list => if (json_out) try writeJson(ctx.out, r) else {
            const items = if (protocol.getField(r, "sessions")) |v| (if (v == .array) v.array.items else &.{}) else &.{};
            try ctx.out.print("{s:<20} {s:<10} {s:<10} {s}\n", .{ "SESSION", "AGENT", "TURN", "HARNESS SESSION" });
            for (items) |row| try ctx.out.print("{s:<20} {s:<10} {s:<10} {s}\n", .{ protocol.getStr(row, "session") orelse "?", protocol.getStr(row, "agent") orelse "?", protocol.getStr(row, "turn") orelse "?", protocol.getStr(row, "harness_session") orelse "-" });
        },
        .turn => {
            if (protocol.getBool(r, "detached") orelse false) {
                if (json_out) try writeJson(ctx.out, r) else {
                    const inst = protocol.getStr(r, "instance") orelse "?";
                    if (protocol.getU64(r, "position")) |n|
                        try ctx.out.print("{s}: turn queued (position {d}), detached\n", .{ inst, n })
                    else
                        try ctx.out.print("{s}: turn started, detached\n", .{inst});
                    try ctx.err.print("pelican turn: follow it to its end with: pelican await --until result {s}\n", .{inst});
                }
                return 0;
            }
            const ok = protocol.getBool(r, "ok") orelse false;
            if (json_out) try writeJson(ctx.out, r) else {
                if (sc.mid_line) try ctx.out.writeByte('\n');
                try ctx.out.flush();
                try ctx.err.print("[result] ok={} session={s} {d} ms\n", .{ ok, protocol.getStr(r, "session") orelse "?", protocol.getU64(r, "duration_ms") orelse 0 });
                if (!ok) try ctx.err.print("pelican turn: the agent reported an error: {s}\n", .{protocol.getStr(r, "message") orelse "?"});
            }
            return if (ok) 0 else 1;
        },
        .config_reload => {
            try ctx.out.writeAll("config reloaded\n");
            if (protocol.getStr(r, "note")) |n| try ctx.err.print("pelican config reload: note: {s}\n", .{n});
        },
        else => try writeJson(ctx.out, r),
    }
    return 0;
}

// ---- tests ----

const testing = std.testing;

test "paramsFromArgs: spawn with flags and command" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const p = (try paramsFromArgs(ar.allocator(), .spawn, &.{ "web", "--image", "base", "--memory", "256MiB", "--cpu-weight=50", "--", "sleep", "9" })).?;
    try testing.expectEqualStrings("web", protocol.getStr(p, "name").?);
    try testing.expectEqualStrings("base", protocol.getStr(p, "image").?);
    try testing.expectEqual(@as(u64, 256 << 20), protocol.getU64(p, "memory_max").?);
    try testing.expectEqual(@as(u64, 50), protocol.getU64(p, "cpu_weight").?);
    const argv = (try protocol.getStrArray(ar.allocator(), p, "argv")).?;
    try testing.expectEqualStrings("sleep", argv[0]);
    try testing.expectError(error.BadArgs, paramsFromArgs(ar.allocator(), .spawn, &.{}));
    try testing.expectError(error.BadArgs, paramsFromArgs(ar.allocator(), .spawn, &.{ "web", "--memory", "lots" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(ar.allocator(), .spawn, &.{ "web", "--bogus" }));
}

test "paramsFromArgs: exec, emit, await, read, list" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ex = (try paramsFromArgs(a, .exec, &.{ "web", "--", "ls", "-la" })).?;
    try testing.expectEqualStrings("-la", (try protocol.getStrArray(a, ex, "argv")).?[1]);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .exec, &.{ "web", "--" }));
    const em = (try paramsFromArgs(a, .emit, &.{ "review.failed", "{\"pr\":7}" })).?;
    try testing.expectEqual(@as(u64, 7), protocol.getU64(protocol.getField(em, "payload"), "pr").?);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .emit, &.{ "t", "{not json" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .emit, &.{"bad topic"}));
    const aw = (try paramsFromArgs(a, .await, &.{ "review.*", "--timeout", "2s" })).?;
    try testing.expectEqual(@as(u64, 2000), protocol.getU64(aw, "timeout_ms").?);
    const rd = (try paramsFromArgs(a, .read, &.{ "web", "/etc/x", "--offset", "4" })).?;
    try testing.expectEqual(@as(u64, 4), protocol.getU64(rd, "offset").?);
    try testing.expect((try paramsFromArgs(a, .list, &.{"--json"})) == null);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .list, &.{"x"}));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .config_reload, &.{"x"}));
    // d5-fork: checkpoint forms; an instance named "list" via `create`.
    const cl = (try paramsFromArgs(a, .checkpoint, &.{ "ls", "web" })).?;
    try testing.expectEqualStrings("list", protocol.getStr(cl, "op").?);
    const cc = (try paramsFromArgs(a, .checkpoint, &.{ "create", "list", "c9" })).?;
    try testing.expectEqualStrings("create", protocol.getStr(cc, "op").?);
    try testing.expectEqualStrings("list", protocol.getStr(cc, "name").?);
    try testing.expectEqualStrings("c9", protocol.getStr(cc, "checkpoint").?);
    const cs = (try paramsFromArgs(a, .checkpoint, &.{ "web", "before" })).?;
    try testing.expectEqualStrings("web", protocol.getStr(cs, "name").?);
    try testing.expect(protocol.getStr(cs, "op") == null);
    const c1 = (try paramsFromArgs(a, .checkpoint, &.{"list"})).?;
    try testing.expectEqualStrings("list", protocol.getStr(c1, "name").?);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .checkpoint, &.{"create"}));
}

test "size and duration parsing" {
    try testing.expectEqual(@as(u64, 256 << 20), parseSize("256MiB").?);
    try testing.expectEqual(@as(u64, 1 << 30), parseSize("1G").?);
    try testing.expectEqual(@as(u64, 1536 << 20), parseSize("1.5gib").?);
    try testing.expectEqual(@as(u64, 42), parseSize("42").?);
    try testing.expect(parseSize("MiB") == null);
    try testing.expect(parseSize("5x") == null);
    try testing.expectEqual(@as(u64, 30_000), parseDuration("30s").?);
    try testing.expectEqual(@as(u64, 250), parseDuration("250ms").?);
    try testing.expectEqual(@as(u64, 120_000), parseDuration("2m").?);
    try testing.expectEqual(@as(u64, 5000), parseDuration("5").?);
    try testing.expect(parseDuration("soon") == null);
}

test "list table and status rendering" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"web\",\"state\":\"active\",\"memory_current\":1048576,\"memory_max\":268435456,\"last_active_ms\":1000}]", .{});
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeTable(&w, v.array.items, 6000);
    const out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "NAME") != null);
    try testing.expect(std.mem.indexOf(u8, out, "web") != null);
    try testing.expect(std.mem.indexOf(u8, out, "1MiB/256MiB") != null);
    try testing.expect(std.mem.indexOf(u8, out, "5s ago") != null);
    const st = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"daemon\":{\"pid\":9},\"mode\":\"root\",\"rung\":\"limits_only\",\"budget\":1073741824,\"used\":0,\"active\":1,\"total\":3}", .{});
    var w2: std.Io.Writer = .fixed(&buf);
    try writeStatus(&w2, st);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "active:  1/3") != null);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "NOT a security boundary") != null);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "budget:  1GiB") != null);
}

test "jf-judge: start advice follows the installed unit; group standing uses the real groups" {
    try testing.expectEqualStrings("pelican daemon", startAdvice(true, false));
    try testing.expectEqualStrings("pelican daemon", startAdvice(false, false));
    try testing.expectEqualStrings("systemctl --user start pelican", startAdvice(true, true));
    try testing.expectEqualStrings("systemctl start pelican", startAdvice(false, true));
    try testing.expectEqual(GroupStanding.in_session, groupStanding(990, 990, &.{}, false));
    try testing.expectEqual(GroupStanding.in_session, groupStanding(990, 1000, &.{ 4, 990 }, false));
    try testing.expectEqual(GroupStanding.listed_not_in_session, groupStanding(990, 1000, &.{4}, true));
    try testing.expectEqual(GroupStanding.not_member, groupStanding(990, 1000, &.{4}, false));
}

test "jf-judge: emit --source is refused with a clear message" {
    var ob: [512]u8 = undefined;
    var eb: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PELICAN_SOCKET", "/tmp/pelican-jf-judge-nonexistent/pelican.sock");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = ar.allocator();
    for ([_][]const []const u8{ &.{ "t.x", "--source", "me" }, &.{ "t.x", "--source=me" } }) |args| {
        err.end = 0;
        try testing.expectEqual(@as(u8, 64), try cmd(&ctx, .emit, args));
        try testing.expect(std.mem.indexOf(u8, err.buffered(), "--source is not accepted") != null);
    }
    try testing.expectError(error.BadArgs, paramsFromArgs(ar.allocator(), .emit, &.{ "t.x", "--source", "me" }));
}

test "friendly message when the daemon is not running" {
    var ob: [512]u8 = undefined;
    var eb: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PELICAN_SOCKET", "/tmp/pelican-c6-nonexistent/pelican.sock");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = ar.allocator();
    try testing.expectEqual(@as(u8, 1), try cmd(&ctx, .list, &.{}));
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "daemon is not running") != null);
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "pelican daemon") != null);
    try testing.expectError(error.DaemonNotRunning, Client.connect(testing.io, "/tmp/pelican-c6-nonexistent/x.sock"));
    err.end = 0;
    try testing.expectEqual(@as(u8, 64), try cmd(&ctx, .spawn, &.{}));
}

test "client keeps out-of-order replies for their own wait" {
    var sv: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    var c: Client = .{ .io = testing.io, .fd = sv[0], .buf_gpa = testing.allocator };
    defer c.close();
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const id1 = try c.send(a, .ping, null);
    const id2 = try c.send(a, .status, null);
    // Server answers 2 before 1 (plus a stray id it never sent), then hangs up.
    const reply = try std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"result\":{{\"n\":2}}}}\n{{\"v\":1,\"id\":77,\"result\":{{}}}}\n{{\"v\":1,\"id\":{d},\"result\":{{\"n\":1}}}}\n", .{ id2, id1 });
    _ = linux.write(sv[1], reply.ptr, reply.len);
    _ = linux.close(sv[1]);
    const nop = struct {
        fn f(_: ?*anyopaque, _: protocol.Message) void {}
    }.f;
    const r1 = try c.wait(a, id1, null, nop);
    try testing.expectEqual(id1, r1.id);
    try testing.expectEqual(@as(u64, 1), protocol.getU64(r1.result, "n").?);
    const r2 = try c.wait(a, id2, null, nop);
    try testing.expectEqual(id2, r2.id);
    try testing.expectEqual(@as(u64, 2), protocol.getU64(r2.result, "n").?);
    try testing.expectEqual(@as(usize, 0), c.pending.items.len);
    try testing.expectEqual(@as(usize, 0), c.stash.items.len);
}

fn writeAllTest(fd: i32, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const r = linux.write(fd, bytes[off..].ptr, bytes.len - off);
        if (linux.errno(r) != .SUCCESS) return;
        off += r;
    }
}

test "jf2-author r1: a long stream is decoded per event; the caller's arena keeps only the response" {
    var sv: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    var c: Client = .{ .io = testing.io, .fd = sv[0], .buf_gpa = testing.allocator };
    defer c.close();
    // 64 KiB for the caller: 4 MB of events would never fit in it.
    var fb: [64 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&fb);
    const id = try c.send(fba.allocator(), .await, null);
    const Writer = struct {
        fn run(fd: i32, rid: u64) void {
            var lb: [1200]u8 = undefined;
            const pad = "x" ** 1024;
            for (0..4000) |i| {
                const line = std.fmt.bufPrint(&lb, "{{\"v\":1,\"id\":{d},\"event\":{{\"topic\":\"n.agent.text_delta\",\"source\":\"pelican\",\"seq\":{d},\"payload\":{{\"text\":\"{s}\"}}}}}}\n", .{ rid, i + 1, pad }) catch return;
                writeAllTest(fd, line);
            }
            const end = std.fmt.bufPrint(&lb, "{{\"v\":1,\"id\":{d},\"result\":{{\"events\":4000,\"timed_out\":true}}}}\n", .{rid}) catch return;
            writeAllTest(fd, end);
            _ = linux.close(fd);
        }
    };
    const th = try std.Thread.spawn(.{}, Writer.run, .{ sv[1], id });
    defer th.join();
    var seen: u32 = 0;
    const r = try c.wait(fba.allocator(), id, &seen, struct {
        fn f(p: ?*anyopaque, m: protocol.Message) void {
            const n: *u32 = @ptrCast(@alignCast(p.?));
            if (m == .event) n.* += 1;
        }
    }.f);
    try testing.expectEqual(@as(u32, 4000), seen);
    try testing.expectEqual(@as(u64, 4000), protocol.getU64(r.result, "events").?);
}

test "jf2-author r1: await --until result: a result stashed while `list` was asked ends the wait" {
    var sv: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    var c: Client = .{ .io = testing.io, .fd = sv[0], .buf_gpa = testing.allocator };
    defer c.close();
    defer _ = linux.close(sv[1]);
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const aw = try c.send(a, .await, null);
    const ls = try c.send(a, .list, null);
    // The turn ended between the await and the list: its result comes first.
    const lines = try std.fmt.allocPrint(a, "{{\"v\":1,\"id\":{d},\"event\":{{\"topic\":\"n.agent.result\",\"source\":\"pelican\",\"seq\":9,\"payload\":{{\"ok\":false,\"message\":\"boom\"}}}}}}\n{{\"v\":1,\"id\":{d},\"result\":{{\"instances\":[]}}}}\n", .{ aw, ls });
    writeAllTest(sv[1], lines);
    _ = try c.wait(a, ls, null, struct {
        fn f(_: ?*anyopaque, _: protocol.Message) void {}
    }.f);
    var ob: [512]u8 = undefined;
    var eb: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var sc: StreamCtx = .{ .out = &out, .err = &err, .until = "n" };
    var scratch = std.heap.ArenaAllocator.init(testing.allocator);
    defer scratch.deinit();
    try testing.expect((try c.drainStashed(a, &scratch, aw, &sc, onStream)) == null);
    try testing.expect(sc.done);
    try testing.expect(!sc.done_ok);
    try testing.expect(std.mem.indexOf(u8, err.buffered(), "[result] ok=false") != null);
}

test "client refuses a daemon that is neither root nor us" {
    try testing.expect(peerTrusted(0, 1000));
    try testing.expect(peerTrusted(1000, 1000));
    try testing.expect(!peerTrusted(65534, 1000));
    try testing.expect(!peerTrusted(65534, 0));
    // Real socket: a listener owned by uid 65534 (forked child, root only).
    if (linux.geteuid() != 0) return;
    var pb: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&pb, "/tmp/pelican-c6-peer-{d}.sock", .{linux.getpid()});
    var zb: [97]u8 = undefined;
    const zp = try std.fmt.bufPrintZ(&zb, "{s}", .{path});
    _ = linux.unlink(zp);
    defer _ = linux.unlink(zp);
    var sync: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&sync, .{ .CLOEXEC = true })));
    const pid = linux.fork();
    if (pid == 0) {
        _ = linux.close(sync[0]);
        if (linux.errno(linux.setresgid(65534, 65534, 65534)) != .SUCCESS) linux.exit(1);
        if (linux.errno(linux.setresuid(65534, 65534, 65534)) != .SUCCESS) linux.exit(1);
        var addr: linux.sockaddr.un = .{ .path = @splat(0) };
        @memcpy(addr.path[0..path.len], path);
        const fd: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0));
        // /tmp is world-writable, so uid 65534 can bind there.
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))) != .SUCCESS) linux.exit(2);
        _ = linux.chmod(zp, 0o666);
        _ = linux.listen(fd, 4);
        _ = linux.write(sync[1], "1", 1);
        const cfd = linux.accept4(fd, null, null, 0);
        var b: [16]u8 = undefined;
        // Exit 3 if the client sent anything before giving up.
        const n = linux.read(@intCast(cfd), &b, b.len);
        linux.exit(if (linux.errno(n) == .SUCCESS and n > 0) 3 else 0);
    }
    _ = linux.close(sync[1]);
    var b: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), linux.read(sync[0], &b, 1));
    _ = linux.close(sync[0]);
    try testing.expectError(error.UntrustedDaemon, Client.connect(testing.io, path));
    var status: u32 = 0;
    _ = linux.waitpid(@intCast(pid), &status, 0);
    try testing.expectEqual(@as(u32, 0), status);
}

test {
    std.testing.refAllDecls(@This());
}

fn busyOnce(fd: i32) void {
    const c = linux.accept4(fd, null, null, linux.SOCK.CLOEXEC);
    if (linux.errno(c) != .SUCCESS) return;
    const line = "{\"v\":1,\"id\":0,\"error\":{\"code\":\"busy\",\"message\":\"too many connections\"}}\n";
    _ = linux.write(@intCast(c), line, line.len);
    _ = linux.close(@intCast(c));
}

test "a2-e2e client: a busy refusal at accept is DaemonBusy with the daemon's reason, not a bare DaemonError" {
    var pb: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&pb, "/tmp/pelican-a2e2e-busy-{d}.sock", .{linux.getpid()});
    var zb: [97]u8 = undefined;
    const zp = try std.fmt.bufPrintZ(&zb, "{s}", .{path});
    _ = linux.unlink(zp);
    defer _ = linux.unlink(zp);
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..path.len], path);
    const fd: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(fd);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))));
    _ = linux.listen(fd, 4);
    const th = try std.Thread.spawn(.{}, busyOnce, .{fd});
    var rej: Client.Rejection = .{};
    try testing.expectError(error.DaemonBusy, Client.connectWith(testing.io, path, &rej));
    th.join();
    try testing.expect(std.mem.indexOf(u8, rej.message(), "too many connections") != null);
}

fn rejectOnce(fd: i32) void {
    const c = linux.accept4(fd, null, null, linux.SOCK.CLOEXEC);
    if (linux.errno(c) != .SUCCESS) return;
    const line = "{\"v\":1,\"id\":0,\"error\":{\"code\":\"peer_rejected\",\"message\":\"sandboxed peers may not use the pelican daemon: test\"}}\n";
    _ = linux.write(@intCast(c), line, line.len);
    _ = linux.close(@intCast(c));
}

test "client: peer_rejected at accept is reported with the daemon's reason" {
    var pb: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&pb, "/tmp/pelican-i1fix-rej-{d}.sock", .{linux.getpid()});
    var zb: [97]u8 = undefined;
    const zp = try std.fmt.bufPrintZ(&zb, "{s}", .{path});
    _ = linux.unlink(zp);
    defer _ = linux.unlink(zp);
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..path.len], path);
    const fd: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(fd);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))));
    _ = linux.listen(fd, 4);
    for (0..3) |_| {
        const th = try std.Thread.spawn(.{}, rejectOnce, .{fd});
        var rej: Client.Rejection = .{};
        try testing.expectError(error.PeerRejected, Client.connectWith(testing.io, path, &rej));
        th.join();
        try testing.expect(std.mem.indexOf(u8, rej.message(), "sandboxed") != null);
    }
}

/// Flags named on a help usage line: "--memory SIZE" is valued (an
/// upper-case word or <placeholder> follows), "--json" is boolean.
const UsageFlag = struct { name: []const u8, valued: bool };

fn usageFlags(a: std.mem.Allocator, usage: []const u8) ![]UsageFlag {
    var out: std.ArrayList(UsageFlag) = .empty;
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, usage, i, "--")) |at| {
        var j = at + 2;
        while (j < usage.len and (std.ascii.isAlphanumeric(usage[j]) or usage[j] == '-')) j += 1;
        i = j;
        if (j == at + 2) continue; // bare "--" separator
        const valued = j + 1 < usage.len and usage[j] == ' ' and (std.ascii.isUpper(usage[j + 1]) or usage[j + 1] == '<');
        try out.append(a, .{ .name = usage[at + 2 .. j], .valued = valued });
    }
    return out.items;
}

test "dx-limits CLI: upload, attach, exec --detach/--name/--wake, turn --prompt-file/--wake" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const u = (try paramsFromArgs(a, .upload_begin, &.{ "p1", "./big.bin", "data/big.bin" })).?;
    try testing.expectEqualStrings("file", protocol.getStr(u, "purpose").?);
    try testing.expectEqualStrings("p1", protocol.getStr(u, "instance").?);
    try testing.expectEqualStrings("data/big.bin", protocol.getStr(u, "path").?);
    try testing.expectEqualStrings("./big.bin", protocol.getStr(u, "local_file").?);
    const ur = (try paramsFromArgs(a, .upload_begin, &.{ "p1", "./big.bin", "data/big.bin", "--resume", "u3" })).?;
    try testing.expectEqualStrings("u3", protocol.getStr(ur, "resume").?);
    try testing.expect(protocol.getStr(ur, "purpose") == null);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .upload_begin, &.{ "p1", "./big.bin" }));
    const at = (try paramsFromArgs(a, .proc_attach, &.{ "p1", "job", "--since", "7" })).?;
    try testing.expectEqualStrings("job", protocol.getStr(at, "proc").?);
    try testing.expectEqual(@as(u64, 7), protocol.getU64(at, "since").?);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .proc_attach, &.{ "p1", "job", "--since", "x" }));
    const e = (try paramsFromArgs(a, .exec, &.{ "p1", "--detach", "--name", "build", "--wake", "--", "make", "--all" })).?;
    try testing.expect(protocol.getBool(e, "detach").?);
    try testing.expect(protocol.getBool(e, "wake").?);
    try testing.expectEqualStrings("build", protocol.getStr(e, "proc").?);
    try testing.expectEqual(@as(usize, 2), protocol.getField(e, "argv").?.array.items.len);
    const e2 = (try paramsFromArgs(a, .exec, &.{ "p1", "--", "ls", "--detach" })).?;
    try testing.expect(protocol.getBool(e2, "detach") == null); // after `--`: the command's own
    const t1 = (try paramsFromArgs(a, .turn, &.{ "c1", "--prompt-file", "p.txt", "--wake" })).?;
    try testing.expectEqualStrings("p.txt", protocol.getStr(t1, "prompt_file").?);
    try testing.expect(protocol.getStr(t1, "prompt") == null);
    try testing.expect(protocol.getBool(t1, "wake").?);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .turn, &.{ "c1", "hi", "--prompt-file", "p.txt" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .turn, &.{"c1"}));
}

test "p6-fix: turn --deadline takes a duration or an RFC 3339 instant" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // 2026-12-01T10:00:00Z = 1796119200 s
    try testing.expectEqual(@as(i64, 1796119200_000), parseRfc3339Ms("2026-12-01T10:00:00Z").?);
    try testing.expectEqual(@as(i64, 1796119200_500), parseRfc3339Ms("2026-12-01T12:00:00.5+02:00").?);
    try testing.expectEqual(@as(i64, 0), parseRfc3339Ms("1970-01-01T00:00:00Z").?);
    try testing.expectEqual(@as(i64, 951782400_000), parseRfc3339Ms("2000-02-29T00:00:00Z").?);
    try testing.expect(parseRfc3339Ms("2026-12-01 10:00:00Z") == null);
    try testing.expect(parseRfc3339Ms("2026-13-01T10:00:00Z") == null);
    try testing.expect(parseRfc3339Ms("2026-12-01T10:00:00") == null);
    try testing.expectEqual(@as(u64, 90_000), deadlineMs("90s", 5).?);
    try testing.expectEqual(@as(u64, 60_000), deadlineMs("2026-12-01T10:01:00Z", 1796119200_000).?);
    try testing.expectEqual(@as(u64, 0), deadlineMs("2026-12-01T09:00:00Z", 1796119200_000).?);
    try testing.expect(deadlineMs("soon", 0) == null);
    const t = (try paramsFromArgs(a, .turn, &.{ "c1", "hi", "--deadline", "5m" })).?;
    try testing.expectEqual(@as(u64, 300_000), protocol.getU64(t, "deadline_ms").?);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .turn, &.{ "c1", "hi", "--deadline", "later" }));
    const far = (try paramsFromArgs(a, .turn, &.{ "c1", "hi", "--deadline", "2999-01-01T00:00:00Z" })).?;
    try testing.expect(protocol.getU64(far, "deadline_ms").? > 1_000_000_000);
}

test "every help usage line names exactly the flags the parser takes" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const methods = [_]protocol.Method{ .upload_begin, .proc_attach, .spawn, .exec, .turn, .read, .write, .emit, .await, .checkpoint, .restore, .fork, .hibernate, .@"resume", .destroy, .list, .status, .config_reload, .gc };
    for (methods) |m| {
        const usage = usageFor(m);
        const spec = flagSpec(m);
        const flags = try usageFlags(a, usage);
        // Each usage flag is accepted, in the same valued/boolean form.
        for (flags) |f| {
            const ok = if (f.valued) inList(spec.valued, f.name) else inList(spec.booleans, f.name);
            if (!ok) std.debug.print("help '{s}': --{s} (valued={}) not in the parser\n", .{ usage, f.name, f.valued });
            try testing.expect(ok);
        }
        // Each parser flag is documented.
        for ([_][]const []const u8{ spec.valued, spec.booleans }) |names| for (names) |n| {
            const found = for (flags) |f| {
                if (std.mem.eql(u8, f.name, n)) break true;
            } else false;
            if (!found) std.debug.print("help '{s}': parser flag --{s} undocumented\n", .{ usage, n });
            try testing.expect(found);
        };
    }
}

test "jf2-author: await --until result NAME; agent rows show idle/running and an AGENT column" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const p = (try paramsFromArgs(a, .await, &.{ "helper", "--until", "result" })).?;
    try testing.expectEqualStrings("helper.*", protocol.getStr(p, "topic").?);
    try testing.expectEqual(@as(u64, 0), protocol.getU64(p, "count").?);
    try testing.expectEqualStrings("helper", protocol.getStr(p, "until").?);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .await, &.{ "helper", "--until", "text" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .await, &.{ "helper.*", "--until", "result" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .await, &.{ "helper", "--until", "result", "--count", "2" }));
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "[{\"name\":\"h\",\"state\":\"created\",\"agent\":\"claude\",\"turn\":\"idle\",\"has_program\":false},{\"name\":\"g\",\"state\":\"active\",\"agent\":\"codex\",\"turn\":\"running\"},{\"name\":\"z\",\"state\":\"evicted\",\"agent\":\"claude\",\"turn\":\"idle\"},{\"name\":\"w\",\"state\":\"active\"}]", .{});
    var b: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&b);
    try writeTable(&w, v.array.items, 0);
    const o = w.buffered();
    try testing.expect(std.mem.indexOf(u8, o, "AGENT") != null);
    try testing.expect(std.mem.indexOf(u8, o, "idle       claude") != null);
    try testing.expect(std.mem.indexOf(u8, o, "running    codex") != null);
    try testing.expect(std.mem.indexOf(u8, o, "evicted    claude") != null);
    try testing.expect(std.mem.indexOf(u8, o, "active     -") != null);
    var b2: [2048]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&b2);
    try writeInstance(&w2, v.array.items[0], 0);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "state:   idle\n") != null);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "agent instance (per-turn)") != null);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "no program") == null);
}

test "help usage forms parse: spawn -- cmd, await TOPIC, status NAME" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expect(std.mem.indexOf(u8, usageFor(.spawn), "[-- <command> [args...]]") != null);
    try testing.expect(std.mem.startsWith(u8, usageFor(.await), "await <topic> "));
    try testing.expect(std.mem.startsWith(u8, usageFor(.status), "status [<name>]"));
    const sp = (try paramsFromArgs(a, .spawn, &.{ "web", "--memory", "512M", "--", "sleep", "9" })).?;
    try testing.expectEqual(@as(u64, 512 << 20), protocol.getU64(sp, "memory_max").?);
    _ = try paramsFromArgs(a, .await, &.{ "review.done", "--timeout", "10m", "--count", "2", "--json" });
    // status: one parse gives the name, however it is spelled.
    for ([_][]const []const u8{ &.{"web"}, &.{ "web", "--json" }, &.{ "--json", "web" }, &.{ "--", "web" }, &.{ "--json=true", "web" } }) |args| {
        const sp2 = (try paramsFromArgs(a, .status, args)).?;
        try testing.expectEqualStrings("web", protocol.getStr(sp2, "name").?);
    }
    try testing.expect((try paramsFromArgs(a, .status, &.{"--json"})) == null);
    try testing.expect((try paramsFromArgs(a, .status, &.{})) == null);
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .status, &.{ "a", "b" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .status, &.{ "a", "--", "b" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .status, &.{ "--json=no", "web" }));
    // Trailing args after `--` are refused where no command is taken.
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .list, &.{ "--", "x" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .destroy, &.{ "web", "--", "x" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .read, &.{ "web", "f", "--", "x" }));
    try testing.expectError(error.BadArgs, paramsFromArgs(a, .await, &.{ "t", "--", "x" }));
}

test "status <name> renders one instance row" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"instances\":[{\"name\":\"a\",\"state\":\"idle\"},{\"name\":\"web\",\"state\":\"active\",\"image\":\"\",\"memory_current\":1048576,\"memory_max\":268435456,\"last_active_ms\":1000,\"has_program\":false}]}", .{});
    try testing.expect(findRow(v, "nope") == null);
    const row = findRow(v, "web").?;
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeInstance(&w, row, 6000);
    const o = w.buffered();
    try testing.expect(std.mem.indexOf(u8, o, "name:    web\n") != null);
    try testing.expect(std.mem.indexOf(u8, o, "state:   active\n") != null);
    try testing.expect(std.mem.indexOf(u8, o, "1MiB used, 256MiB max") != null);
    try testing.expect(std.mem.indexOf(u8, o, "5s ago") != null);
    try testing.expect(std.mem.indexOf(u8, o, "program: none") != null);
    // f-quota: the storage line.
    const v2 = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"name\":\"q\",\"state\":\"active\",\"storage_used\":1288490188,\"storage_max\":5368709120,\"storage_mode\":\"soft\",\"storage_scanned_ms\":3000,\"storage_exceeded\":true,\"storage_reason\":\"storage_max\",\"storage_action\":\"frozen\"}", .{});
    var w2: std.Io.Writer = .fixed(&buf);
    try writeInstance(&w2, v2, 6000);
    try testing.expect(std.mem.indexOf(u8, w2.buffered(), "storage: 1.2GiB / 5GiB (soft, scanned 3s ago) OVER LIMIT: frozen, exec refused (storage_max)\n") != null);
}

test "killed exec: oom only with reason=oom; signal from the daemon; a plain exit 137 is just a code" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(try writeKilled(&w, "web", "oom", 9, 268435456));
    try testing.expectEqualStrings("pelican: web was killed: out of memory (memory.max 256MiB); raise with --memory\n", w.buffered());
    var w2: std.Io.Writer = .fixed(&buf);
    try testing.expect(try writeKilled(&w2, "web", null, 9, 268435456));
    try testing.expectEqualStrings("pelican: web: the command was killed by signal 9 (SIGKILL)\n", w2.buffered());
    var w3: std.Io.Writer = .fixed(&buf);
    // `exit 137` from the command itself: no signal field, nothing printed.
    try testing.expect(!try writeKilled(&w3, "web", null, null, 268435456));
    try testing.expectEqual(@as(usize, 0), w3.buffered().len);
}

test "nothing-to-enter exec: advice per state, never destroy" {
    const Case = struct { code: []const u8, state: ?[]const u8, hp: ?bool, want: []const u8 };
    const cases = [_]Case{
        .{ .code = "invalid_state", .state = "queued", .hp = null, .want = "is queued; it starts when capacity frees" },
        .{ .code = "invalid_state", .state = "evicted", .hp = true, .want = "resume it: pelican resume web" },
        .{ .code = "no_program", .state = "active", .hp = null, .want = "has no program: spawn a new instance with -- <command>" },
        .{ .code = "invalid_state", .state = "active", .hp = false, .want = "has no program: spawn a new instance with -- <command>" },
        .{ .code = "invalid_state", .state = "active", .hp = null, .want = "has no running process (state active)" },
        .{ .code = "invalid_state", .state = null, .hp = null, .want = "has no running process;" },
    };
    for (cases) |cs| {
        var buf: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeNoProgram(&w, "web", cs.code, cs.state, cs.hp);
        const o = w.buffered();
        if (std.mem.indexOf(u8, o, cs.want) == null) std.debug.print("got: {s}\n", .{o});
        try testing.expect(std.mem.indexOf(u8, o, cs.want) != null);
        try testing.expect(std.mem.indexOf(u8, o, "destroy") == null);
        try testing.expect(std.mem.indexOf(u8, o, "resume it first") == null);
    }
    try testing.expect(isNoProgramError("no_program", "x"));
    try testing.expect(isNoProgramError("invalid_state", "instance 'w' has no running process (state active); resume it first"));
    try testing.expect(!isNoProgramError("invalid_state", "instance 'w' is hibernated; resume it first"));
}

test "daemon byte counts are shown with units" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqualStrings("memory must be between 32MiB and 4GiB (instance.memory_min/max)", try humanizeBytes(a, "memory must be between 33554432 and 4294967296 bytes (instance.memory_min/max)"));
    try testing.expectEqualStrings("no such instance 'web'", try humanizeBytes(a, "no such instance 'web'"));
    try testing.expectEqualStrings("wrote 12 bytes", try humanizeBytes(a, "wrote 12 bytes"));
}

test "sizes use the config grammar: 512M and 1G are binary, MB decimal" {
    try testing.expectEqual(@as(u64, 512 << 20), parseSize("512M").?);
    try testing.expectEqual(@as(u64, 1 << 30), parseSize("1G").?);
    try testing.expectEqual(@as(u64, 512_000_000), parseSize("512MB").?);
}
