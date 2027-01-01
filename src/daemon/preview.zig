//! preview: lets a peck's owner open its running dev server in a browser.
//!
//! `peck.preview` registers the port with `preview_auth` (who may reach it)
//! and one daemon-owned listener, carried by `preview_io`. The gate's routes
//! are the only registry, and all of it is in memory.
//!
//! With a preview domain the listener is a Unix socket for the TLS edge, made
//! when the daemon starts, in a directory only the daemon's user can write, so
//! no other user can ever hold its name. Without one it is a free loopback TCP
//! port, made at the first preview.
//!
//! Everything here runs on the daemon thread. Only a request the gate says to
//! forward may wake or enter a peck, and only after its owner, marker, launch
//! check, holder and namespace are all looked at again.
const std = @import("std");
const linux = std.os.linux;
const egress = @import("../egress/root.zig");
const preview_io = @import("../egress/preview_io.zig");
const client_peck = @import("../client/peck.zig");
const fsx = @import("fsx.zig");
const rundir = @import("rundir.zig");
const be = @import("backend.zig");
const protocol = @import("../protocol/root.zig");
const net_mod = @import("net.zig");
const park_mod = @import("park.zig");
const interactive = @import("interactive.zig");
const loop_mod = @import("loop.zig");
const Modules = @import("modules.zig").Modules;

const auth = egress.preview_auth;
const NsId = egress.proxy.NsId;

/// The socket a TLS edge talks to when a preview domain is set.
pub const socket_name = "preview.sock";
/// What the gate records as the port of a domain's link: browsers reach the
/// edge on 443, and the socket behind it has no port.
const public_port: u16 = 443;
/// The most a Unix socket's address holds, less its NUL.
const socket_path_max = @typeInfo(@FieldType(linux.sockaddr.un, "path")).array.len - 1;
/// Dev servers' usual ports: the tie-break when several ports listen.
const dev_ports = [_]u16{ 3000, 4173, 5173, 8000, 8080 };
/// Pelican's own listeners inside a peck are never previewed.
const reserved_ports = [_]u16{ egress.default_port, egress.gateway.default_port };
/// Most of a `/proc/<pid>/net/tcp` table that is read. Listeners come first.
const table_max = 256 * 1024;
const idle_ms = 1000;
const prefix = "peck-";

pub const WakeFn = *const fn (m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8;

pub const State = struct {
    /// `PELICAN_PREVIEW_DOMAIN` (gpa-owned); empty = local `.localhost` URLs.
    domain: []u8 = &.{},
    /// It was set to something that is not a domain: no previews.
    bad_domain: bool = false,
    /// Made at startup with a domain, else by the first registration.
    run: ?*Run = null,
    wake: WakeFn = wakePeck,
};

const Run = struct {
    gate: auth.Gate = .{},
    service: preview_io.Service,
    port: u16,
    /// The Unix socket the service listens on; null for a loopback port.
    socket: ?Socket = null,
    /// Beside each gate route: when its first session runs out.
    watch: [auth.max_routes]Watch = @splat(.{}),
};

/// The directory the socket was bound in, and the inode to remove from it.
const Socket = struct {
    dir: i32,
    id: rundir.Identity,

    fn remove(s: Socket) void {
        _ = rundir.unlinkIfOurs(s.dir, socket_name, s.id);
        fsx.closeFd(s.dir);
    }
};

const Watch = struct {
    id_buf: [32]u8 = undefined,
    id_len: u8 = 0,
    expires: u64 = 0,
};

// ---- setup and teardown --------------------------------------------------------

/// Take the startup environment's domain and make its socket. A domain that is
/// not a domain name turns previews off; either way the daemon runs on.
pub fn configure(m: *Modules, domain: []const u8) void {
    const s = &m.net.preview;
    if (domain.len == 0) return;
    if (validDomain(m.gpa, domain)) {
        if (m.gpa.dupe(u8, domain)) |d| {
            s.domain = d;
            var ar = std.heap.ArenaAllocator.init(m.gpa);
            defer ar.deinit();
            var why: []const u8 = "out of memory";
            _ = start(m, ar.allocator(), &why) catch
                m.say("preview: ERROR: preview links will not work: cannot listen on {s}", .{why});
            return;
        } else |_| {}
    }
    s.bad_domain = true;
    m.say("preview: {s}; previews are off", .{bad_domain_why});
}

const bad_domain_why = "PELICAN_PREVIEW_DOMAIN is not a domain name (give a separate domain that hosts nothing else, not a subdomain of your site, and leave out preview.)";

/// Asks the gate itself, with the longest peck ID there can be.
pub fn validDomain(gpa: std.mem.Allocator, domain: []const u8) bool {
    const g = gpa.create(auth.Gate) catch return false;
    defer gpa.destroy(g);
    g.* = .{};
    const url = g.issue(gpa, .{ .id = "a" ** 32, .owner = 0, .ns = .{ .dev = 0, .ino = 0 }, .port = 1, .family = .ip4, .domain = domain, .listener_port = public_port }, 0) catch return false;
    gpa.free(url);
    return true;
}

pub fn deinit(m: *Modules) void {
    const s = &m.net.preview;
    if (s.run) |r| {
        r.service.deinit();
        if (r.socket) |k| k.remove();
        m.gpa.destroy(r);
    }
    m.gpa.free(s.domain);
    s.* = .{};
}

/// Forget what leads into `name` and end its streams.
pub fn revoke(m: *Modules, name: []const u8) void {
    const r = m.net.preview.run orelse return;
    const id = peckId(name) orelse return;
    r.gate.drop(id);
    r.service.drop(id);
}

fn peckId(name: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, name, prefix)) return null;
    const id = name[prefix.len..];
    return if (client_peck.validId(id)) id else null;
}

// ---- the holder ----------------------------------------------------------------

/// The live process that holds `name`'s namespaces, as this daemon launched
/// it. Its pidfd pins it: a bare or reused PID is never trusted.
const Holder = struct { pid: linux.pid_t, pidfd: i32, ns: NsId };

fn holderOf(m: *Modules, name: []const u8) ?Holder {
    const info = m.holderInfo(name) orelse return null;
    const p = m.procs.get(name) orelse return null;
    const ns = m.holderNetId(name) orelse return null;
    if (!alive(p.child.pidfd)) return null;
    return .{ .pid = info.pid, .pidfd = p.child.pidfd, .ns = ns };
}

fn alive(pidfd: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&pfd, 1, 0);
    return linux.errno(rc) == .SUCCESS and rc == 0;
}

/// Owner and namespace are still the registered ones.
fn current(m: *Modules, name: []const u8, owner: u32, ns: NsId) bool {
    if (m.owners.get(name) != owner) return false;
    const h = holderOf(m, name) orelse return false;
    return h.ns.eql(ns);
}

/// Fresh fds of the holder's namespaces, only if they are still `want`.
fn openNs(h: Holder, want: NsId) ?net_mod.Netns {
    if (!h.ns.eql(want)) return null;
    const fds = net_mod.openHolderNetns(h.pid, want) orelse return null;
    // Still the same process after the /proc lookups.
    if (alive(h.pidfd)) return fds;
    fsx.closeFd(fds.netns);
    fsx.closeFd(fds.userns);
    return null;
}

// ---- listening ports -----------------------------------------------------------

pub const Found = struct { port: u16, family: auth.Family };

/// Distinct ports a loopback dial can reach; IPv4 wins where both listen.
pub const Ports = struct {
    buf: [64]Found = undefined,
    len: usize = 0,

    pub fn items(p: *const Ports) []const Found {
        return p.buf[0..p.len];
    }

    pub fn find(p: *const Ports, port: u16) ?Found {
        for (p.items()) |f| if (f.port == port) return f;
        return null;
    }

    fn add(p: *Ports, port: u16, family: auth.Family) void {
        if (port == 0 or std.mem.indexOfScalar(u16, &reserved_ports, port) != null) return;
        for (p.buf[0..p.len]) |*f| if (f.port == port) {
            if (family == .ip4) f.family = .ip4;
            return;
        };
        if (p.len == p.buf.len) return;
        p.buf[p.len] = .{ .port = port, .family = family };
        p.len += 1;
    }

    /// Add the LISTEN rows of a `/proc/<pid>/net/tcp` (or `tcp6`) table that
    /// are on a loopback or wildcard address.
    pub fn parse(p: *Ports, table: []const u8) void {
        var lines = std.mem.splitScalar(u8, table, '\n');
        while (lines.next()) |line| {
            var cols = std.mem.tokenizeScalar(u8, line, ' ');
            _ = cols.next() orelse continue;
            const local = cols.next() orelse continue;
            _ = cols.next() orelse continue;
            if (!std.mem.eql(u8, cols.next() orelse continue, "0A")) continue;
            const colon = std.mem.indexOfScalar(u8, local, ':') orelse continue;
            const port = std.fmt.parseInt(u16, local[colon + 1 ..], 16) catch continue;
            p.add(port, reach(local[0..colon]) orelse continue);
        }
    }
};

/// Which loopback reaches a listener on this hex address; null = neither. The
/// kernel prints each 32 bits of an address as one native-order number.
fn reach(hex: []const u8) ?auth.Family {
    var raw: [16]u8 = undefined;
    if (hex.len != 8 and hex.len != 32) return null;
    var i: usize = 0;
    while (i < hex.len) : (i += 8) {
        const word = std.fmt.parseInt(u32, hex[i..][0..8], 16) catch return null;
        @memcpy(raw[i / 2 ..][0..4], std.mem.asBytes(&word));
    }
    const any: [4]u8 = .{ 0, 0, 0, 0 };
    const local: [4]u8 = .{ 127, 0, 0, 1 };
    if (hex.len == 8) {
        return if (std.mem.eql(u8, raw[0..4], &any) or std.mem.eql(u8, raw[0..4], &local)) .ip4 else null;
    }
    if (std.mem.allEqual(u8, raw[0..15], 0) and raw[15] <= 1) return .ip6;
    // ::ffff:127.0.0.1 and ::ffff:0.0.0.0 are IPv4 listeners.
    const mapped = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff };
    if (std.mem.eql(u8, raw[0..12], &mapped) and
        (std.mem.eql(u8, raw[12..], &any) or std.mem.eql(u8, raw[12..], &local))) return .ip4;
    return null;
}

pub const Choice = union(enum) { ok: Found, fail: []const u8 };

/// The port to preview: the one asked for, else the only one, else the only
/// usual dev-server one.
pub fn choose(a: std.mem.Allocator, ports: *const Ports, want: ?u16) error{OutOfMemory}!Choice {
    if (want) |w| {
        if (std.mem.indexOfScalar(u16, &reserved_ports, w) != null)
            return .{ .fail = try std.fmt.allocPrint(a, "port {d} is pelican's own and cannot be previewed", .{w}) };
        if (ports.find(w)) |f| return .{ .ok = f };
        return .{ .fail = try std.fmt.allocPrint(a, "nothing in this peck listens on localhost port {d}; start the dev server and try again", .{w}) };
    }
    if (ports.len == 0) return .{ .fail = "no dev server is listening in this peck; start one and try again" };
    if (ports.len == 1) return .{ .ok = ports.buf[0] };
    var usual: ?Found = null;
    var n: usize = 0;
    for (ports.items()) |f| if (std.mem.indexOfScalar(u16, &dev_ports, f.port) != null) {
        usual = f;
        n += 1;
    };
    if (n == 1) return .{ .ok = usual.? };
    var list: std.ArrayList(u8) = .empty;
    for (ports.items(), 0..) |f, i| try list.print(a, "{s}{d}", .{ if (i == 0) "" else ", ", f.port });
    return .{ .fail = try std.fmt.allocPrint(a, "several ports are listening ({s}); say which: pelican preview PORT", .{list.items}) };
}

fn readTable(a: std.mem.Allocator, pid: linux.pid_t, file: []const u8) ?[]const u8 {
    var pb: [64]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/net/{s}", .{ pid, file }) catch return null;
    const rc = linux.open(path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer fsx.closeFd(fd);
    const buf = a.alloc(u8, table_max) catch return null;
    var len: usize = 0;
    while (len < buf.len) {
        const n = linux.read(fd, buf[len..].ptr, buf.len - len);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return null,
        }
        if (n == 0) break;
        len += n;
    }
    return buf[0..len];
}

// ---- registration --------------------------------------------------------------

const R = be.Outcome([]const u8);

fn refuse(comptime code: []const u8, message: []const u8) R {
    return be.fail([]const u8, code, message);
}

/// `peck.preview` (the server checked ownership): a login URL for the dev
/// server `name` runs. Nothing is created, resumed or granted.
pub fn register(m: *Modules, a: std.mem.Allocator, name: []const u8, want: ?u16) R {
    return registerInner(m, a, name, want) catch refuse(protocol.code.internal, "out of memory");
}

fn registerInner(m: *Modules, a: std.mem.Allocator, name: []const u8, want: ?u16) error{OutOfMemory}!R {
    const s = &m.net.preview;
    if (s.bad_domain) return refuse(protocol.code.unsupported, bad_domain_why ++ "; fix it and restart pelican");
    const id = peckId(name) orelse return refuse(protocol.code.bad_params, "preview works only for a peck (peck-<id>)");
    _ = m.st.get(name) catch return refuse(protocol.code.not_found, try std.fmt.allocPrint(a, "no instance '{s}'", .{name}));
    if (!net_mod.isPeck(m, name)) return refuse(protocol.code.invalid_state, try std.fmt.allocPrint(a, "'{s}' is not a Claude peck", .{name}));
    const owner = m.owners.get(name) orelse return refuse(protocol.code.invalid_state, "this peck has no known owner, so it cannot be previewed");
    m.peckGate(name) catch return refuse(protocol.code.invalid_state, net_mod.peckRefusal(m, name) orelse "this peck may not run now; try again");
    const h = holderOf(m, name) orelse return refuse(protocol.code.invalid_state, if (m.adopted.contains(name))
        "this peck was taken back after a server restart, so its dev server cannot be checked; exit Claude, then `pelican run` and start the dev server again"
    else
        "nothing is running in this peck; `pelican run`, start the dev server and try again");
    const unverified = "this peck's network namespace could not be verified; exit Claude, then `pelican run` and try again";
    const fds = openNs(h, h.ns) orelse return refuse(protocol.code.invalid_state, unverified);
    defer {
        fsx.closeFd(fds.netns);
        fsx.closeFd(fds.userns);
    }
    var ports: Ports = .{};
    const v4 = readTable(a, h.pid, "tcp") orelse return refuse(protocol.code.internal, "the peck's listening ports could not be read");
    ports.parse(v4);
    // A host without IPv6 has no tcp6 table.
    if (readTable(a, h.pid, "tcp6")) |v6| ports.parse(v6);
    // The tables were read by PID: it must still be the same process.
    if (!alive(h.pidfd)) return refuse(protocol.code.invalid_state, unverified);
    const found = switch (try choose(a, &ports, want)) {
        .ok => |f| f,
        .fail => |why| return refuse(protocol.code.invalid_state, why),
    };

    var why: []const u8 = "";
    const run = s.run orelse start(m, a, &why) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Failed => {
            m.say("preview: cannot listen on {s}", .{why});
            return refuse(protocol.code.internal, try std.fmt.allocPrint(a, "the preview listener could not be opened on {s}", .{why}));
        },
    };
    // The gate revokes a changed target's logins; its streams go here.
    for (&run.gate.routes) |*route| {
        if (!route.used or !std.mem.eql(u8, route.id_buf[0..route.id_len], id)) continue;
        if (route.owner != owner or !route.ns.eql(h.ns) or route.port != found.port or route.family != found.family)
            run.service.drop(id);
    }
    const url = run.gate.issue(a, .{ .id = id, .owner = owner, .ns = h.ns, .port = found.port, .family = found.family, .domain = s.domain, .listener_port = run.port }, now()) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.Full => refuse(protocol.code.limit_reached, "too many previews or unused preview links; use one, or wait two minutes"),
        error.BadId => refuse(protocol.code.bad_params, "this peck's name ends in '-', which a web address cannot"),
        error.BadDomain, error.BadTarget => refuse(protocol.code.internal, "the preview address could not be made"),
    };
    return .{ .ok = url };
}

const Listener = struct { fd: i32, port: u16, socket: ?Socket = null };
const ListenError = error{ Failed, OutOfMemory };

/// Make the one listener: the socket with a domain, else a free loopback port.
/// `why` (in `a`) names what could not be listened on. A failure is tried
/// again by the next registration.
fn start(m: *Modules, a: std.mem.Allocator, why: *[]const u8) ListenError!*Run {
    const l = if (m.net.preview.domain.len > 0) try openSocket(m, a, why) else try openPort(a, why);
    errdefer if (l.socket) |k| k.remove();
    const run = m.gpa.create(Run) catch |e| {
        fsx.closeFd(l.fd);
        return e;
    };
    errdefer m.gpa.destroy(run);
    // `init` owns the fd, even on error.
    run.* = .{ .service = try preview_io.Service.init(m.gpa, l.fd), .port = l.port, .socket = l.socket };
    m.net.preview.run = run;
    return run;
}

fn openPort(a: std.mem.Allocator, why: *[]const u8) ListenError!Listener {
    var port: u16 = 0;
    const fd = net_mod.listenLoopback(&port) catch |e| {
        why.* = try std.fmt.allocPrint(a, "127.0.0.1: {s}", .{@errorName(e)});
        return error.Failed;
    };
    return .{ .fd = fd, .port = port };
}

/// Where the socket goes. A web server runs as another user: in the daemon's
/// run dir when others can enter that, else in a directory of its own beside it.
pub fn socketPath(a: std.mem.Allocator, run_dir: []const u8, others_enter: bool) error{OutOfMemory}![]u8 {
    if (others_enter) return std.fs.path.join(a, &.{ run_dir, socket_name });
    return std.fmt.allocPrint(a, "{s}-preview/" ++ socket_name, .{std.mem.trimEnd(u8, run_dir, "/")});
}

/// Anyone may connect (the login decides who gets in); only the daemon's user
/// can write the directory, so only it can put something at that name.
fn openSocket(m: *Modules, a: std.mem.Allocator, why: *[]const u8) ListenError!Listener {
    const st = fsx.fstat(m.run_fd) catch {
        why.* = try std.fmt.allocPrint(a, "a socket: the run dir {s} cannot be checked", .{m.paths.run_dir});
        return error.Failed;
    };
    const beside = st.mode & 0o001 != 0;
    const path = try socketPath(a, m.paths.run_dir, beside);
    var reason: []const u8 = "";
    const bound = bindAt(m, path, beside, &reason) catch {
        why.* = try std.fmt.allocPrint(a, "{s}: {s}", .{ path, reason });
        return error.Failed;
    };
    if (closedAncestor(path)) |dir|
        m.say("preview: WARNING: a web server running as another user cannot reach {s}: {s} is closed to it", .{ path, dir });
    return bound;
}

fn bindAt(m: *Modules, path: []const u8, beside: bool, why: *[]const u8) error{Failed}!Listener {
    if (path.len > socket_path_max) {
        why.* = "longer than a Unix socket's name may be; use a shorter run directory";
        return error.Failed;
    }
    const dir = if (beside) dup: {
        const rc = linux.fcntl(m.run_fd, linux.F.DUPFD_CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) {
            why.* = "out of file descriptors";
            return error.Failed;
        }
        break :dup @as(i32, @intCast(rc));
    } else fsx.openTrustedDir(std.fs.path.dirname(path).?, 0o755, true, why) catch return error.Failed;
    errdefer fsx.closeFd(dir);
    const bound = rundir.bindSocketAs(dir, socket_name, 0o666, null) catch |e| {
        why.* = switch (e) {
            error.SocketPathTaken => "something that is not a socket has that name; remove it",
            error.AlreadyRunning => "another program already answers on it",
            else => @errorName(e),
        };
        return error.Failed;
    };
    return .{ .fd = bound.listen_fd, .port = public_port, .socket = .{ .dir = dir, .id = bound.socket } };
}

/// The nearest directory above `path` that other users cannot enter, if any.
fn closedAncestor(path: []const u8) ?[]const u8 {
    var next = std.fs.path.dirname(path);
    while (next) |dir| : (next = std.fs.path.dirname(dir)) {
        var buf: [socket_path_max + 1]u8 = undefined;
        const z = std.fmt.bufPrintZ(&buf, "{s}", .{dir}) catch return null;
        const st = (fsx.lstatAt(linux.AT.FDCWD, z) catch return null) orelse return null;
        if (st.mode & 0o001 == 0) return dir;
    }
    return null;
}

// ---- serving -------------------------------------------------------------------

fn now() u64 {
    return @intCast(loop_mod.nowMs());
}

/// One round of the listener; returns the ms until the next one is wanted.
pub fn pump(m: *Modules, a: std.mem.Allocator) i64 {
    const run = m.net.preview.run orelse return idle_ms;
    sweep(m, run);
    const ms = run.service.pump(m, a, decide);
    var any = false;
    const t = now();
    for (&run.gate.routes, &run.watch) |*route, *w| {
        if (route.used) any = true;
        // Run out since the sweep: kept, so the next one ends its streams.
        if (w.expires != 0 and w.expires <= t) continue;
        var first: u64 = 0;
        if (route.used) for (&route.sessions) |*e| if (e.expires > t and (first == 0 or e.expires < first)) {
            first = e.expires;
        };
        w.* = .{ .id_buf = route.id_buf, .id_len = route.id_len, .expires = first };
    }
    return if (any or run.service.live() > 0) ms else idle_ms;
}

/// End streams whose session ran out, and revoke what no longer has the
/// owner or namespace it was registered with.
fn sweep(m: *Modules, run: *Run) void {
    const t = now();
    // An expired session does not say which streams were its: all go.
    for (&run.watch) |*w| if (w.expires != 0 and t >= w.expires) {
        run.service.drop(w.id_buf[0..w.id_len]);
        w.expires = 0;
    };
    for (&run.gate.routes) |*route| {
        if (!route.used) continue;
        var nb: [prefix.len + 32]u8 = undefined;
        const name = std.fmt.bufPrint(&nb, prefix ++ "{s}", .{route.id_buf[0..route.id_len]}) catch unreachable;
        if (!current(m, name, route.owner, route.ns)) revoke(m, name);
    }
}

fn canned(comptime status: []const u8) preview_io.Decision {
    const body = "pelican: this preview is not available\n";
    return .{ .reply = "HTTP/1.1 " ++ status ++ "\r\nContent-Type: text/plain\r\nContent-Length: " ++
        std.fmt.comptimePrint("{d}", .{body.len}) ++ "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" ++ body };
}

const forbidden = canned("403 Forbidden");
const unavailable = canned("503 Service Unavailable");

/// Runs inside `Service.pump` on the buffered bytes of one request.
fn decide(ctx: *anyopaque, a: std.mem.Allocator, bytes: []const u8) preview_io.Decision {
    const m: *Modules = @ptrCast(@alignCast(ctx));
    const run = m.net.preview.run orelse return unavailable;
    const got = run.gate.admit(bytes, a, now()) catch return unavailable;
    return switch (got) {
        .more => .more,
        .reply => |r| .{ .reply = r },
        .forward => |f| forward(m, a, f),
    };
}

/// An authenticated request: look at everything again, wake, then hand over
/// namespaces opened just now.
fn forward(m: *Modules, a: std.mem.Allocator, f: auth.Forward) preview_io.Decision {
    var nb: [prefix.len + 32]u8 = undefined;
    const name = std.fmt.bufPrint(&nb, prefix ++ "{s}", .{f.id}) catch return forbidden;
    if (!net_mod.isPeck(m, name) or !current(m, name, f.owner, f.ns)) {
        revoke(m, name);
        return forbidden;
    }
    m.peckGate(name) catch return forbidden;
    if (m.net.preview.wake(m, a, name)) |why| {
        m.say("preview {s}: not woken: {s}", .{ name, why });
        return unavailable;
    }
    // The wake may have ended or replaced what was just checked.
    if (!current(m, name, f.owner, f.ns)) return unavailable;
    const h = holderOf(m, name) orelse return unavailable;
    const fds = openNs(h, f.ns) orelse return unavailable;
    return .{ .forward = .{
        .id = f.id,
        .netns_fd = fds.netns,
        .userns_fd = fds.userns,
        .ns = f.ns,
        .port = f.port,
        .family = switch (f.family) {
            .ip4 => .ip4,
            .ip6 => .ip6,
        },
        .head = f.head,
        .original_head_len = f.head_len,
        .body_len = f.body_len,
        .head_only = f.is_head,
        .ws_key = f.ws_key,
    } };
}

/// Wake what is frozen before a dial: an idle Claude and a parked group.
/// Null, or why not (a storage freeze, say).
fn wakePeck(m: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
    if (interactive.wake(m, a, name)) |why| return why;
    // `wake` looks only when a Claude is live; a dev server can outlast it.
    if (m.groupFor(name) != null) return park_mod.ensureLaunchable(m, a, name, "preview");
    return null;
}

// ---- tests ---------------------------------------------------------------------

const testing = std.testing;
const modules = @import("modules.zig");

const head_line = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n";

fn row(comptime local: []const u8, comptime state: []const u8) []const u8 {
    return "   0: " ++ local ++ " 00000000:0000 " ++ state ++ " 00000000:00000000 00:00000000 00000000     0        0 1 1\n";
}

test "preview daemon: only loopback and wildcard LISTEN rows count, IPv4 and IPv6" {
    var p: Ports = .{};
    p.parse(comptime (head_line ++
        row("0100007F:1435", "0A") ++ // 127.0.0.1:5173
        row("00000000:0BB8", "0A") ++ // 0.0.0.0:3000
        row("0500007F:0050", "0A") ++ // 127.0.0.5: not dialled
        row("0202000A:0051", "0A") ++ // 10.0.2.2: not loopback
        row("0100007F:1F90", "01") ++ // established
        row("0100007F:0C38", "0A") ++ // 3128, the egress proxy
        row("0100007F:0C39", "0A") ++ // 3129, the gateway
        "garbage\n"));
    p.parse(comptime (head_line ++
        row("00000000000000000000000001000000:104D", "0A") ++ // [::1]:4173
        row("00000000000000000000000000000000:1F40", "0A") ++ // [::]:8000
        row("00000000000000000000000000000000:0BB8", "0A") ++ // 3000 again: IPv4 stays
        row("0000000000000000FFFF00000100007F:1F90", "0A") ++ // mapped 127.0.0.1:8080
        row("000080FE000000000000000001000000:0052", "0A"))); // link local
    try testing.expectEqualSlices(Found, &.{
        .{ .port = 5173, .family = .ip4 }, .{ .port = 3000, .family = .ip4 }, .{ .port = 4173, .family = .ip6 },
        .{ .port = 8000, .family = .ip6 }, .{ .port = 8080, .family = .ip4 },
    }, p.items());
}

test "preview daemon: reserved ports are refused and an ambiguous choice lists the ports" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var p: Ports = .{};
    try testing.expect((try choose(a, &p, null)) == .fail);
    p.add(3128, .ip4);
    p.add(3129, .ip4);
    try testing.expectEqual(@as(usize, 0), p.len);
    p.add(9000, .ip4);
    try testing.expectEqual(@as(u16, 9000), (try choose(a, &p, null)).ok.port);
    p.add(5173, .ip6);
    try testing.expectEqual(@as(u16, 5173), (try choose(a, &p, null)).ok.port);
    try testing.expectEqual(@as(u16, 9000), (try choose(a, &p, 9000)).ok.port);
    for ([_]u16{ 3128, 3129 }) |w| try testing.expect(std.mem.indexOf(u8, (try choose(a, &p, w)).fail, "own") != null);
    try testing.expect(std.mem.indexOf(u8, (try choose(a, &p, 1234)).fail, "1234") != null);
    p.add(3000, .ip4);
    const why = (try choose(a, &p, null)).fail;
    try testing.expect(std.mem.indexOf(u8, why, "9000, 5173, 3000") != null);
    try testing.expect(std.mem.indexOf(u8, why, "pelican preview PORT") != null);
}

test "preview daemon: a domain that is not one turns previews off" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false, .preview_domain = "https://example.com" });
    defer modules.dropTestModules(m);
    try testing.expect(m.net.preview.bad_domain);
    const got = register(m, a, "peck-x", null);
    try testing.expectEqualStrings(protocol.code.unsupported, got.fail.code);
    try testing.expect(std.mem.indexOf(u8, got.fail.message, "PELICAN_PREVIEW_DOMAIN") != null);
    try testing.expect(validDomain(testing.allocator, "example.com"));
    for ([_][]const u8{ "a..b", "example.com.", "ex ample.com", "x:1", "a" ** 250 }) |d| try testing.expect(!validDomain(testing.allocator, d));
}

test "preview daemon: the socket goes in the run dir if others can enter it, else beside it" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqualStrings("/run/pelican/preview.sock", try socketPath(a, "/run/pelican", true));
    try testing.expectEqualStrings("/run/user/7/pelican-preview/preview.sock", try socketPath(a, "/run/user/7/pelican/", false));
}

test "preview daemon: a domain listens on a Unix socket at startup, no domain on nothing yet" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const opts: modules.Settings = .{ .probe_rung = false, .use_cgroup = false };
    {
        const m = try modules.testModules(a, "", opts);
        defer modules.dropTestModules(m);
        try testing.expect(m.net.preview.run == null);
        try testing.expect(try statOf(try ownSocketPath(a, m)) == null);
    }
    var with = opts;
    with.preview_domain = "dev.test";
    const m = try modules.testModules(a, "", with);
    defer modules.dropTestModules(m);
    const run = m.net.preview.run.?;
    try testing.expect(run.socket != null);
    const path = try ownSocketPath(a, m);
    const sock = (try statOf(path)).?;
    try testing.expect(linux.S.ISSOCK(sock.mode));
    try testing.expectEqual(@as(u32, 0o666), sock.mode & 0o7777);
    const dir = (try statOf(try a.dupeZ(u8, std.fs.path.dirname(path).?))).?;
    try testing.expectEqual(@as(u32, 0o755), dir.mode & 0o7777);
    try testing.expectEqual(linux.geteuid(), dir.uid);

    // It answers before any preview was asked for.
    const c = try connectUnix(path);
    defer fsx.closeFd(c);
    const req = "GET / HTTP/1.1\r\nHost: x.preview.dev.test\r\n\r\n";
    try testing.expectEqual(req.len, linux.write(c, req, req.len));
    for (0..2000) |_| {
        _ = pump(m, a);
        if (readable(c, 2)) break;
    }
    var buf: [512]u8 = undefined;
    const n = linux.read(c, &buf, buf.len);
    try testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 404 "));

    // A stopping daemon takes its socket with it.
    deinit(m);
    try testing.expect(try statOf(path) == null);
}

test "preview daemon: a run dir others can enter holds the socket itself" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fchmod(m.run_fd, 0o755)));
    configure(m, "dev.test");
    try testing.expect(m.net.preview.run.?.socket != null);
    const path = try a.dupeZ(u8, try socketPath(a, m.paths.run_dir, true));
    try testing.expect(linux.S.ISSOCK((try statOf(path)).?.mode));
    try testing.expect(try statOf(try ownSocketPath(a, m)) == null);
}

test "preview daemon: a stale socket is replaced" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    const path = try ownSocketPath(a, m);
    const dfd = try fsx.openTrustedDir(std.fs.path.dirname(path).?, 0o755, true, null);
    defer fsx.closeFd(dfd);
    // What a killed daemon leaves: the name, with nothing listening.
    fsx.closeFd((try rundir.bindSocketAs(dfd, socket_name, 0o666, null)).listen_fd);
    try testing.expectError(error.Connect, connectUnix(path));
    configure(m, "dev.test");
    try testing.expect(m.net.preview.run != null);
    fsx.closeFd(try connectUnix(path));
}

test "preview daemon: a name taken by something else, or an unsafe directory, is left alone" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    const path = try ownSocketPath(a, m);
    const dir = try a.dupeZ(u8, std.fs.path.dirname(path).?);
    const dfd = try fsx.openTrustedDir(dir, 0o755, true, null);
    defer fsx.closeFd(dfd);
    var why: []const u8 = "";

    // A file at the name: the daemon runs on and says so.
    const file = linux.openat(dfd, socket_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    fsx.closeFd(@intCast(file));
    configure(m, "dev.test");
    try testing.expect(m.net.preview.run == null);
    try testing.expectError(error.Failed, start(m, a, &why));
    try testing.expect(std.mem.indexOf(u8, why, path) != null);
    try testing.expect(std.mem.indexOf(u8, why, "not a socket") != null);
    try testing.expect(linux.S.ISREG((try statOf(path)).?.mode));
    _ = linux.unlinkat(dfd, socket_name, 0);

    // Something listening there is not replaced.
    const other = try rundir.bindSocketAs(dfd, socket_name, 0o666, null);
    try testing.expectError(error.Failed, start(m, a, &why));
    try testing.expect(std.mem.indexOf(u8, why, "already answers") != null);
    try testing.expect(other.socket.ino == (try statOf(path)).?.ino);
    fsx.closeFd(other.listen_fd);
    _ = linux.unlinkat(dfd, socket_name, 0);

    // A directory others can write could hand them the name.
    _ = linux.fchmod(dfd, 0o777);
    try testing.expectError(error.Failed, start(m, a, &why));
    try testing.expect(std.mem.indexOf(u8, why, "writable") != null);
    try testing.expect(try statOf(path) == null);
    _ = linux.fchmod(dfd, 0o755);
    _ = try start(m, a, &why);
}

// A real peck-like namespace: needs root.

var wakes: u32 = 0;
var woken_before_dial = true;
var dev_fd: i32 = -1;
var wake_refusal: ?[]const u8 = null;

fn fakeWake(_: *Modules, _: std.mem.Allocator, _: []const u8) ?[]const u8 {
    wakes += 1;
    // Nothing may have reached the dev server yet.
    if (readable(dev_fd, 0)) woken_before_dial = false;
    return wake_refusal;
}

fn readable(fd: i32, ms: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&pfd, 1, ms);
    return linux.errno(rc) == .SUCCESS and rc > 0;
}

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

fn connectPort(port: u16) !i32 {
    const fd: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    errdefer fsx.closeFd(fd);
    const sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    if (!ok(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)))) return error.Connect;
    return fd;
}

fn connectUnix(path: []const u8) !i32 {
    const fd: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    errdefer fsx.closeFd(fd);
    var sa: linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(sa.path[0..path.len], path);
    if (!ok(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.un)))) return error.Connect;
    return fd;
}

/// Where a test daemon's socket is: its run dir is 0700, so beside it.
fn ownSocketPath(a: std.mem.Allocator, m: *Modules) ![:0]const u8 {
    return a.dupeZ(u8, try socketPath(a, m.paths.run_dir, false));
}

fn statOf(path: [:0]const u8) !?fsx.Stat {
    return fsx.lstatAt(linux.AT.FDCWD, path);
}

const Rig = struct {
    ar: std.heap.ArenaAllocator,
    /// Reset after every pump, as the daemon's tick arena is.
    tick: std.heap.ArenaAllocator,
    m: *Modules,
    child: linux.pid_t,
    pidfd: i32,
    ns: NsId,
    /// The dev server, listening on 127.0.0.1:5173 inside the namespace.
    dev: i32,

    const name = "peck-pv1";

    fn init() !Rig {
        var ready: [2]i32 = undefined;
        if (!ok(linux.pipe2(&ready, .{ .CLOEXEC = true }))) return error.Pipe;
        const rc = linux.fork();
        if (!ok(rc)) return error.Fork;
        if (rc == 0) {
            if (!ok(linux.unshare(linux.CLONE.NEWNET))) linux.exit_group(1);
            _ = linux.write(ready[1], "k", 1);
            _ = linux.nanosleep(&.{ .sec = 60, .nsec = 0 }, null);
            linux.exit_group(0);
        }
        const child: linux.pid_t = @intCast(rc);
        errdefer reap(child);
        fsx.closeFd(ready[1]);
        defer fsx.closeFd(ready[0]);
        var byte: [1]u8 = undefined;
        if (linux.read(ready[0], &byte, 1) != 1) return error.NoNamespace;
        const prc = linux.pidfd_open(child, 0);
        if (!ok(prc)) return error.Pidfd;
        const pidfd: i32 = @intCast(prc);
        errdefer fsx.closeFd(pidfd);
        var pb: [64]u8 = undefined;
        const path = try std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/net", .{child});
        const ns = NsId.ofPath(path).?;
        const orc = linux.open(path, .{ .CLOEXEC = true }, 0);
        if (!ok(orc)) return error.Open;
        defer fsx.closeFd(@intCast(orc));
        const dev = try egress.proxy.socketInNetns(@intCast(orc), -1, .{ 127, 0, 0, 1 }, 5173, ns, true);
        errdefer fsx.closeFd(dev);

        var ar = std.heap.ArenaAllocator.init(testing.allocator);
        errdefer ar.deinit();
        const a = ar.allocator();
        const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
        errdefer modules.dropTestModules(m);
        try testing.expect(m.backend().spawn(a, .{ .name = name }) == .ok);
        try testing.expect(@import("turn.zig").setMarker(m, name, net_mod.peck_file, true));
        if (m.owners.getPtr(name)) |o| o.* = 1000 else try m.owners.put(m.gpa, try m.gpa.dupe(u8, name), 1000);
        wakes = 0;
        woken_before_dial = true;
        wake_refusal = null;
        dev_fd = dev;
        m.net.preview.wake = fakeWake;
        return .{ .ar = ar, .tick = .init(testing.allocator), .m = m, .child = child, .pidfd = pidfd, .ns = ns, .dev = dev };
    }

    /// Record the child as the peck's holder, as a launch would.
    fn hold(r: *Rig, ns: NsId) !void {
        const pa = try r.m.gpa.create(std.heap.ArenaAllocator);
        pa.* = .init(r.m.gpa);
        try r.m.procs.put(r.m.gpa, name, .{ .child = .{ .pid = r.child, .pidfd = r.pidfd }, .arena = pa, .net_id = ns });
    }

    fn unhold(r: *Rig) void {
        const kv = r.m.procs.fetchRemove(name) orelse return;
        kv.value.arena.deinit();
        r.m.gpa.destroy(kv.value.arena);
    }

    fn reap(pid: linux.pid_t) void {
        _ = linux.kill(pid, linux.SIG.KILL);
        var st: u32 = 0;
        _ = linux.waitpid(pid, &st, 0);
    }

    fn deinit(r: *Rig) void {
        r.unhold();
        modules.dropTestModules(r.m);
        fsx.closeFd(r.dev);
        fsx.closeFd(r.pidfd);
        reap(r.child);
        r.tick.deinit();
        r.ar.deinit();
    }

    fn step(r: *Rig) void {
        _ = pump(r.m, r.tick.allocator());
        _ = r.tick.reset(.retain_capacity);
    }

    fn client(r: *Rig, data: []const u8) !i32 {
        const run = r.m.net.preview.run.?;
        const fd = if (run.socket != null)
            try connectUnix(try ownSocketPath(r.ar.allocator(), r.m))
        else
            try connectPort(run.port);
        if (linux.write(fd, data.ptr, data.len) != data.len) return error.Send;
        return fd;
    }

    /// Read until `needle`, or with null until EOF, pumping all the while.
    fn read(r: *Rig, fd: i32, buf: []u8, needle: ?[]const u8) ![]u8 {
        var n: usize = 0;
        for (0..2000) |_| {
            r.step();
            if (!readable(fd, 2)) continue;
            const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
            if (!ok(rc) or rc == 0) {
                if (needle != null) return error.TestEarlyEof;
                return buf[0..n];
            }
            n += rc;
            if (needle) |want| if (std.mem.indexOf(u8, buf[0..n], want) != null) return buf[0..n];
        }
        return error.TestTimeout;
    }

    fn accept(r: *Rig) !i32 {
        for (0..2000) |_| {
            r.step();
            if (!readable(r.dev, 2)) continue;
            const rc = linux.accept4(r.dev, null, null, linux.SOCK.CLOEXEC);
            if (ok(rc)) return @intCast(rc);
        }
        return error.TestTimeout;
    }

    /// Send `request`, answer it from the dev server with `response`; returns
    /// what each side got.
    fn exchange(r: *Rig, request: []const u8, response: []const u8, up: []u8, down: []u8) !struct { []const u8, []const u8 } {
        const c = try r.client(request);
        defer fsx.closeFd(c);
        const s = try r.accept();
        defer fsx.closeFd(s);
        const sent = try r.read(s, up, "\r\n\r\n");
        _ = linux.write(s, response.ptr, response.len);
        return .{ sent, try r.read(c, down, null) };
    }

    /// Follow a fresh preview link: the `Host`, `Origin` and `Cookie` lines of
    /// the signed-in browser.
    const Browser = struct { host: []const u8, origin: []const u8, cookie: []const u8 };

    fn login(r: *Rig, url: []const u8) !Browser {
        const a = r.ar.allocator();
        const start_at = std.mem.indexOf(u8, url, "://").? + "://".len;
        const host_end = std.mem.indexOfPos(u8, url, start_at, "/").?;
        const host = url[start_at..host_end];
        const origin = url[0..host_end];
        const token = url[std.mem.indexOfScalar(u8, url, '#').? + 1 ..];
        const c = try r.client(try std.fmt.allocPrint(a, "POST /.pelican/login HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {d}\r\n\r\n{s}", .{ host, origin, token.len, token }));
        defer fsx.closeFd(c);
        var buf: [4096]u8 = undefined;
        const res = try r.read(c, &buf, null);
        const at = std.mem.indexOf(u8, res, "Set-Cookie: ") orelse return error.NoCookie;
        const end = std.mem.indexOfScalarPos(u8, res, at, ';').?;
        return .{ .host = host, .origin = origin, .cookie = try a.dupe(u8, res[at + "Set-Cookie: ".len .. end]) };
    }

    fn get(r: *Rig, b: Browser, path: []const u8) ![]const u8 {
        return std.fmt.allocPrint(r.ar.allocator(), "GET {s} HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: same-origin\r\nCookie: {s}\r\n\r\n", .{ path, b.host, b.cookie });
    }
};

const plain_ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";

test "preview daemon: registration needs the verified holder and its namespace (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var r = try Rig.init();
    defer r.deinit();
    const a = r.ar.allocator();
    const m = r.m;

    // No holder: nothing is started for the caller.
    try testing.expect(std.mem.indexOf(u8, register(m, a, Rig.name, null).fail.message, "nothing is running") != null);
    // A namespace other than the recorded one.
    try r.hold(.{ .dev = r.ns.dev, .ino = r.ns.ino + 1 });
    try testing.expect(std.mem.indexOf(u8, register(m, a, Rig.name, null).fail.message, "verified") != null);
    r.unhold();
    // The host's namespace is never a peck's.
    try r.hold(NsId.ofPath("/proc/self/ns/net").?);
    try testing.expectEqualStrings(protocol.code.invalid_state, register(m, a, Rig.name, null).fail.code);
    r.unhold();
    try testing.expect(m.net.preview.run == null);

    try r.hold(r.ns);
    try testing.expect(std.mem.indexOf(u8, register(m, a, Rig.name, 4000).fail.message, "4000") != null);
    const url = register(m, a, Rig.name, null).ok;
    try testing.expect(std.mem.startsWith(u8, url, "http://pv1-"));
    try testing.expectEqual(@as(u32, 0), wakes);
    // Not a peck, and not there.
    try testing.expectEqualStrings(protocol.code.bad_params, register(m, a, "web", null).fail.code);
    try testing.expectEqualStrings(protocol.code.not_found, register(m, a, "peck-none", null).fail.code);
}

test "preview daemon: only an authenticated request wakes, before it dials (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var r = try Rig.init();
    defer r.deinit();
    const a = r.ar.allocator();
    try r.hold(r.ns);
    const url = register(r.m, a, Rig.name, null).ok;
    var up: [4096]u8 = undefined;
    var down: [4096]u8 = undefined;

    const host = url["http://".len..std.mem.indexOfPos(u8, url, "http://".len, "/").?];
    // Signed out, a wrong cookie, the login page: nothing is woken or dialled.
    for (0..3) |i| {
        const req = switch (i) {
            0 => try std.fmt.allocPrint(a, "GET / HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: same-origin\r\n\r\n", .{host}),
            1 => try std.fmt.allocPrint(a, "GET / HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: same-origin\r\nCookie: pelican-local={s}\r\n\r\n", .{ host, "0" ** 64 }),
            else => try std.fmt.allocPrint(a, "GET /.pelican/login HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n\r\n", .{host}),
        };
        const c = try r.client(req);
        defer fsx.closeFd(c);
        const res = try r.read(c, &down, null);
        try testing.expect(std.mem.startsWith(u8, res, if (i == 2) "HTTP/1.1 200 " else "HTTP/1.1 401 "));
    }
    const b = try r.login(url);
    try testing.expectEqual(@as(u32, 0), wakes);
    try testing.expect(!readable(r.dev, 0));

    const sent, const res = try r.exchange(try r.get(b, "/app"), plain_ok, &up, &down);
    try testing.expectEqual(@as(u32, 1), wakes);
    try testing.expect(woken_before_dial);
    try testing.expect(std.mem.startsWith(u8, sent, "GET /app HTTP/1.1\r\nHost: localhost:5173\r\n"));
    try testing.expect(std.mem.indexOf(u8, sent, "pelican-local") == null);
    try testing.expect(std.mem.endsWith(u8, res, "hi"));
    try testing.expect(std.mem.indexOf(u8, res, "Referrer-Policy: same-origin\r\n") != null);

    // A native form POST carries its real Origin and passes the gate; the
    // dev server's redirect to itself comes back as a path.
    const form = try std.fmt.allocPrint(a, "POST /save HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\nCookie: {s}\r\n\r\na=1", .{ b.host, b.origin, b.cookie });
    const posted, const moved = try r.exchange(form, "HTTP/1.1 303 See Other\r\nLocation: http://localhost:5173/done\r\nContent-Length: 0\r\n\r\n", &up, &down);
    try testing.expect(std.mem.indexOf(u8, posted, "Origin: http://localhost:5173\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, moved, "Location: /done\r\n") != null);

    // A refused wake (a storage freeze) is a plain 503 and no dial.
    wake_refusal = "held by its storage limit";
    const c = try r.client(try r.get(b, "/"));
    defer fsx.closeFd(c);
    const held = try r.read(c, &down, null);
    try testing.expect(std.mem.startsWith(u8, held, "HTTP/1.1 503 "));
    try testing.expect(std.mem.indexOf(u8, held, "storage") == null);
    try testing.expect(!readable(r.dev, 0));
}

test "preview daemon: a new owner, a stopped peck or a run-out session ends it (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var r = try Rig.init();
    defer r.deinit();
    const a = r.ar.allocator();
    const m = r.m;
    try r.hold(r.ns);
    var down: [4096]u8 = undefined;
    var up: [4096]u8 = undefined;

    for ([_]enum { owner, stop, forget, expiry }{ .owner, .stop, .forget, .expiry }) |how| {
        const b = try r.login(register(m, a, Rig.name, null).ok);
        // A stream in flight.
        const c = try r.client(try r.get(b, "/events"));
        defer fsx.closeFd(c);
        const s = try r.accept();
        defer fsx.closeFd(s);
        _ = try r.read(s, &up, "\r\n\r\n");
        const head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n";
        _ = linux.write(s, head, head.len);
        _ = try r.read(c, &down, "data: 1");
        switch (how) {
            .owner => m.owners.getPtr(Rig.name).?.* = 2000,
            .stop => net_mod.onStop(m, Rig.name),
            .forget => net_mod.forget(m, Rig.name),
            .expiry => {
                for (&m.net.preview.run.?.watch) |*w| if (w.expires != 0) {
                    w.expires = 1;
                };
            },
        }
        // The stream ends...
        _ = try r.read(c, &down, null);
        if (how == .owner) m.owners.getPtr(Rig.name).?.* = 1000;
        if (how == .expiry) continue;
        // ...and the browser is signed out.
        const again = try r.client(try r.get(b, "/"));
        defer fsx.closeFd(again);
        try testing.expect(std.mem.startsWith(u8, try r.read(again, &down, null), "HTTP/1.1 404 "));
    }
}

test "preview daemon: 200 requests at once all answer 200 (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var r = try Rig.init();
    defer r.deinit();
    const a = r.ar.allocator();
    try r.hold(r.ns);
    const b = try r.login(register(r.m, a, Rig.name, null).ok);
    const req = try r.get(b, "/m.js");

    const n = 200;
    var clients: [n]i32 = undefined;
    for (&clients) |*c| c.* = try r.client(req);
    defer for (clients) |c| fsx.closeFd(c);
    var got: [n][1024]u8 = undefined;
    var lens = [_]usize{0} ** n;
    var done = [_]bool{false} ** n;
    var left: usize = n;
    const deadline = loop_mod.nowMs() + 60_000;
    while (left > 0) {
        if (loop_mod.nowMs() > deadline) return error.TestTimeout;
        r.step();
        while (readable(r.dev, 0)) {
            const rc = linux.accept4(r.dev, null, null, linux.SOCK.CLOEXEC);
            if (!ok(rc)) break;
            const s: i32 = @intCast(rc);
            defer fsx.closeFd(s);
            var in: [2048]u8 = undefined;
            var len: usize = 0;
            while (std.mem.indexOf(u8, in[0..len], "\r\n\r\n") == null) {
                if (!readable(s, 2000)) return error.TestTimeout;
                const k = linux.read(s, in[len..].ptr, in.len - len);
                if (!ok(k) or k == 0) break;
                len += k;
            }
            _ = linux.write(s, plain_ok, plain_ok.len);
        }
        for (clients, 0..) |c, i| {
            if (done[i] or !readable(c, 0)) continue;
            const k = linux.read(c, got[i][lens[i]..].ptr, got[i].len - lens[i]);
            if (ok(k) and k > 0) {
                lens[i] += k;
                continue;
            }
            done[i] = true;
            left -= 1;
        }
        _ = readable(r.dev, 1);
    }
    for (&got, lens) |*buf, len| try testing.expect(std.mem.startsWith(u8, buf[0..len], "HTTP/1.1 200 "));
    // A queued request is judged, and wakes, once more when its turn comes.
    try testing.expect(wakes >= n);
}

test "preview daemon: a domain link signs in over the socket, and preview says why there is none (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var r = try Rig.init();
    defer r.deinit();
    const a = r.ar.allocator();
    try r.hold(r.ns);
    const path = try ownSocketPath(a, r.m);
    const dfd = try fsx.openTrustedDir(std.fs.path.dirname(path).?, 0o755, true, null);
    defer fsx.closeFd(dfd);
    const file = linux.openat(dfd, socket_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    fsx.closeFd(@intCast(file));
    configure(r.m, "dev.test");
    const why = register(r.m, a, Rig.name, null).fail.message;
    try testing.expect(std.mem.indexOf(u8, why, path) != null);
    try testing.expect(std.mem.indexOf(u8, why, "not a socket") != null);
    _ = linux.unlinkat(dfd, socket_name, 0);

    const url = register(r.m, a, Rig.name, null).ok;
    try testing.expect(std.mem.startsWith(u8, url, "https://pv1.preview.dev.test/.pelican/login#"));
    const b = try r.login(url);
    var up: [4096]u8 = undefined;
    var down: [4096]u8 = undefined;
    const sent, const res = try r.exchange(try r.get(b, "/app"), plain_ok, &up, &down);
    try testing.expect(std.mem.startsWith(u8, sent, "GET /app HTTP/1.1\r\nHost: localhost:5173\r\n"));
    try testing.expect(std.mem.endsWith(u8, res, "hi"));
}
