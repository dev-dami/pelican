//! dx-net (ADR 0002 §6): per-instance network policy, forward endpoints,
//! project networks and authenticated port forwarding. Every path is a
//! userspace relay into the instance's own net namespace (egress/relay.zig);
//! nothing here touches the host network namespace of an instance.
//!
//! Policy of an instance: its spawn's `network` (record file
//! `instances/<n>/network`), else its profile's `network`, else
//! `[instance.network]`, else the legacy `[security] network`/`egress_allow`.
//!
//! Relays live while the instance's program runs (startInstance -> onStart,
//! every stop path -> onStop). Port forwards (`pelican port`) are kept while
//! the daemon runs and re-listen on their address when the instance starts
//! again.
const std = @import("std");
const linux = std.os.linux;
const config = @import("../config/root.zig");
const egress = @import("../egress/root.zig");
const relay = egress.relay;
const isolation = @import("../isolation/root.zig");
const platform = @import("../platform/root.zig");
const fsx = @import("fsx.zig");
const be = @import("backend.zig");
const protocol = @import("../protocol/root.zig");
const Modules = @import("modules.zig").Modules;
const images = @import("../images/root.zig");

const NetDef = config.net.NetworkDef;
pub const Mode = config.net.Mode;
pub const Outbound = config.net.Outbound;

pub const record_file = "network";
const hosts_file = "net-hosts";
const ns_get_userns: u32 = 0xb701;

/// The effective policy of one instance (strings borrowed from the config).
pub const Policy = struct {
    /// Network name ("" = the default policy).
    name: []const u8 = "",
    mode: Mode = .deny,
    outbound: Outbound = .none,
    allow: []const []const u8 = &.{},
    /// CONNECT ports; null = any (the legacy policy only), empty = none.
    ports: ?[]const u16 = null,
    forward: []const []const u8 = &.{},
    unix_sockets: bool = false,
    project: bool = false,
    expose: []const u16 = &.{},
    /// Uids that may select it at spawn; empty = anyone allowed to spawn.
    owners: []const u32 = &.{},
};

fn fromDef(d: *const NetDef) Policy {
    return .{ .name = d.name, .mode = d.mode, .outbound = d.outbound, .allow = d.allow, .ports = d.ports, .forward = d.forward, .unix_sockets = d.unix_sockets, .project = d.project, .expose = d.expose, .owners = d.owners };
}

/// The default policy: [instance.network], else the v0.2 [security] keys.
pub fn defaultPolicy(cfg: *const config.Config) Policy {
    if (cfg.net.default.set) return fromDef(&cfg.net.default);
    return switch (cfg.security.network) {
        .deny => .{ .mode = .deny },
        .allow => .{ .mode = .isolated, .outbound = if (cfg.security.egress_allow.len == 0) .public else .allowlist, .allow = cfg.security.egress_allow },
        .host => .{ .mode = .host, .outbound = .public },
    };
}

/// Resolve a network name ("" or "default" = the default policy). null =
/// no such [networks.<name>].
pub fn policyNamed(cfg: *const config.Config, name: []const u8) ?Policy {
    if (name.len == 0 or std.mem.eql(u8, name, config.net.default_name)) return defaultPolicy(cfg);
    const d = cfg.net.find(name) orelse return null;
    return fromDef(d);
}

const Run = struct {
    netns: i32,
    userns: i32,
    full: bool,
    owner: u32,
    net: []u8,
    project: bool,
    expose: []u16,
    shaper: relay.Shaper,
    /// Dials into this namespace (each forks a setns helper).
    dials: relay.Rate = .{},
    relays: std.ArrayList(*relay.Relay) = .empty,
};

const Link = struct { member: []u8, peer: []u8, r: *relay.Relay };

pub const Auth = @FieldType(be.PortRequest, "auth");

const PortFwd = struct {
    instance: []u8,
    port: u16,
    auth: Auth,
    token: [relay.token_hex_len]u8,
    owner: u32,
    bind: [4]u8,
    lport: u16,
    r: ?*relay.Relay = null,
};

pub const State = struct {
    /// Instance -> network name (gpa-owned both).
    names: std.StringHashMapUnmanaged([]u8) = .empty,
    runs: std.StringHashMapUnmanaged(*Run) = .empty,
    links: std.ArrayList(Link) = .empty,
    fwds: std.ArrayList(PortFwd) = .empty,
    /// Instance -> loopback index for its project address (127.77.hi.lo).
    peer_ix: std.StringHashMapUnmanaged(u16) = .empty,
    next_ix: u16 = 1,
};

// ---------------------------------------------------------------- policy

/// The network name an instance was spawned with (cached).
pub fn netName(m: *Modules, name: []const u8) []const u8 {
    if (m.net.names.get(name)) |n| return n;
    var buf: [64]u8 = undefined;
    var got: []const u8 = readRecord(m.data_fd, name, &buf) orelse "";
    if (got.len == 0) if (m.profileOf(name)) |r| {
        got = r.network;
    };
    const k = m.gpa.dupe(u8, name) catch return got;
    const v = m.gpa.dupe(u8, got) catch {
        m.gpa.free(k);
        return got;
    };
    m.net.names.put(m.gpa, k, v) catch {
        m.gpa.free(k);
        m.gpa.free(v);
        return got;
    };
    return v;
}

fn readRecord(data_fd: i32, name: []const u8, buf: *[64]u8) ?[]const u8 {
    if (data_fd < 0) return null;
    var pb: [160]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ record_file, .{name}) catch return null;
    const r = fsx.openat2(data_fd, p.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const rc = linux.read(fd, buf, buf.len);
    if (linux.errno(rc) != .SUCCESS) return null;
    const s = std.mem.trim(u8, buf[0..rc], " \n");
    if (!config.net.validName(s)) return null;
    return s;
}

/// Forget cached state of a destroyed instance.
pub fn forget(m: *Modules, name: []const u8) void {
    if (m.net.names.fetchRemove(name)) |kv| {
        m.gpa.free(kv.key);
        m.gpa.free(kv.value);
    }
    var i: usize = 0;
    while (i < m.net.fwds.items.len) {
        const f = &m.net.fwds.items[i];
        if (std.mem.eql(u8, f.instance, name)) {
            if (f.r) |r| r.stop();
            m.gpa.free(f.instance);
            _ = m.net.fwds.swapRemove(i);
        } else i += 1;
    }
}

/// The instance's effective policy. A record naming a network that is no
/// longer in the config falls back to deny (never wider).
pub fn policyOf(m: *Modules, name: []const u8) Policy {
    const n = netName(m, name);
    return policyNamed(&m.cfg, n) orelse .{ .name = n, .mode = .deny };
}

/// Own net namespace (anything but host).
pub fn ownNetns(m: *Modules, name: []const u8) bool {
    return policyOf(m, name).mode != .host;
}

/// TCP inside its own netns (light: loopback up, inet not seccomp-denied).
pub fn isolatedNet(m: *Modules, name: []const u8, rung: platform.Rung) bool {
    return rung != .limits_only and policyOf(m, name).mode == .isolated;
}

/// Whether a launch gets the egress (CONNECT) proxy.
pub fn wantProxy(m: *Modules, name: []const u8, rung: platform.Rung) bool {
    const p = policyOf(m, name);
    return rung != .limits_only and p.mode == .isolated and p.outbound != .none;
}

/// Light rung, mode deny: the launch record notes a no-netns fallback.
pub fn isDeny(m: *Modules, name: []const u8) bool {
    return policyOf(m, name).mode == .deny;
}

/// Why `unix_sockets` cannot be honoured on this launch; null = fine.
pub fn unixRefusal(p: Policy, rung: ?platform.Rung) ?[]const u8 {
    if (!p.unix_sockets) return null;
    if (p.mode == .host) return "unix_sockets needs the instance's own net namespace (mode \"host\" shares the host's)";
    if (rung == null or rung.? != .full) return "unix_sockets = true needs the full isolation rung (own mount and net namespaces, so sockets resolve only inside the instance); this host runs the light or limits_only rung, where AF_UNIX stays denied: use a network without unix_sockets";
    return null;
}

/// unix_sockets = true: a pathname socket reachable through any bind would
/// let the instance connect out of its namespace (connect() on a socket
/// inode crosses net namespaces). Every bind source except the instance's
/// own dirs (`own_dir`: workspace, agent home, hosts file) is walked
/// (never following links, bounded: 200k entries and 32 levels per
/// source); a socket, fifo or device node, or a tree too big to check,
/// refuses the launch and names the path. Operators must not bind host
/// socket dirs (/run, /var/run, /tmp) into instances with unix_sockets.
pub fn unixBindRefusal(a: std.mem.Allocator, binds: []const isolation.Bind, own_dir: []const u8) ?[]const u8 {
    for (binds) |b| {
        if (b.src.len > own_dir.len and std.mem.startsWith(u8, b.src, own_dir) and b.src[own_dir.len] == '/') continue;
        if (b.file) {
            const st = fsx.fstat(b.src_fd) catch return std.fmt.allocPrint(a, "bind source {s} cannot be checked for sockets; refusing (unix_sockets = true)", .{b.src}) catch "bind source unreadable";
            const t = st.mode & linux.S.IFMT;
            if (t == linux.S.IFSOCK or t == linux.S.IFIFO or t == linux.S.IFCHR or t == linux.S.IFBLK)
                return std.fmt.allocPrint(a, "bind source {s} is a socket, fifo or device node; with unix_sockets = true the instance could connect through it: refusing (do not bind host socket paths)", .{b.src}) catch "bind source is a socket";
            continue;
        }
        var budget: u64 = images.builder.bind_scan_max_entries;
        images.store.noSocketsIn(b.src_fd, &budget, 0) catch |e| return switch (e) {
            error.SocketFound => std.fmt.allocPrint(a, "bind source {s} contains a socket, fifo or device node; with unix_sockets = true the instance could connect through it: refusing (do not bind host socket dirs such as /run, /var/run or /tmp)", .{b.src}) catch "bind source contains a socket",
            error.TooBig => std.fmt.allocPrint(a, "bind source {s} is too large or deep to check for sockets (over 200000 entries or 32 levels); refusing (unix_sockets = true)", .{b.src}) catch "bind source too big to check",
            else => std.fmt.allocPrint(a, "bind source {s} cannot be read to check for sockets; refusing (unix_sockets = true)", .{b.src}) catch "bind source unreadable",
        };
    }
    return null;
}

// ---------------------------------------------------------------- spawn

/// Spawn-time check of `asked` (spawn param) or the profile's network.
/// Returns the name to record ("" = none) or a refusal message.
/// `owner`: the spawning uid (checked against the network's `owners`).
pub fn checkSpawn(m: *Modules, a: std.mem.Allocator, asked: ?[]const u8, profile_net: []const u8, owner: u32) union(enum) { ok: []const u8, refuse: []const u8 } {
    const n0 = asked orelse profile_net;
    // "default" is the default policy: recorded as none.
    const n = if (std.mem.eql(u8, n0, config.net.default_name)) "" else n0;
    if (n.len == 0) {
        if (unixRefusal(defaultPolicy(&m.cfg), m.rung)) |why| return .{ .refuse = why };
        return .{ .ok = "" };
    }
    const p = policyNamed(&m.cfg, n) orelse return .{ .refuse = std.fmt.allocPrint(a, "unknown network '{s}'; define [networks.{s}] in the config", .{ n, n }) catch "unknown network" };
    if (!ownerMay(p, owner)) return .{ .refuse = std.fmt.allocPrint(a, "network '{s}' is restricted to its owners list ([networks.{s}] owners); uid {d} is not on it", .{ n, n, owner }) catch "network restricted to its owners" };
    if (unixRefusal(p, m.rung)) |why| return .{ .refuse = std.fmt.allocPrint(a, "network '{s}': {s}", .{ n, why }) catch why };
    return .{ .ok = n };
}

/// Whether `owner` may select network `p` (empty owners = anyone).
pub fn ownerMay(p: Policy, owner: u32) bool {
    if (p.owners.len == 0) return true;
    return std.mem.indexOfScalar(u32, p.owners, owner) != null;
}

// ---------------------------------------------------------------- addresses

fn peerAddr(m: *Modules, name: []const u8) ?[4]u8 {
    const ix = m.net.peer_ix.get(name) orelse blk: {
        if (m.net.next_ix == 0xffff) return null;
        const k = m.gpa.dupe(u8, name) catch return null;
        m.net.peer_ix.put(m.gpa, k, m.net.next_ix) catch {
            m.gpa.free(k);
            return null;
        };
        m.net.next_ix += 1;
        break :blk m.net.next_ix - 1;
    };
    return .{ 127, 77, @intCast(ix >> 8), @intCast(ix & 0xff) };
}

fn forwardAddr(full: bool, i: usize) [4]u8 {
    return if (full) .{ 127, 78, @intCast((i + 1) >> 8), @intCast((i + 1) & 0xff) } else .{ 127, 0, 0, 1 };
}

// ---------------------------------------------------------------- hosts file

/// Full rung, isolated: the instance's /etc/hosts (a daemon-owned file,
/// bound read-only; rewritten in place when project members come and go).
/// Returns the bind and its pin (the caller closes `fd` after launch).
pub fn hostsBind(m: *Modules, a: std.mem.Allocator, name: []const u8) !?struct { bind: isolation.Bind, fd: i32 } {
    const p = policyOf(m, name);
    if (p.mode != .isolated or (p.forward.len == 0 and !p.project)) return null;
    try writeHosts(m, name, p);
    var pb: [160]u8 = undefined;
    const rel = try std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ hosts_file, .{name});
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return error.HostsFile;
    const src = try std.fs.path.join(a, &.{ m.st.abs_dir, "instances", name, hosts_file });
    return .{ .bind = .{ .src = src, .src_fd = @intCast(r), .dst = "etc/hosts", .file = true }, .fd = @intCast(r) };
}

fn writeHosts(m: *Modules, name: []const u8, p: Policy) !void {
    var buf: [16 * 1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.writeAll("# written by pelican (dx-net); read-only in the instance\n127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n") catch {};
    for (p.forward, 0..) |f, i| {
        const e = config.net.parseEndpoint(f) orelse continue;
        if (std.Io.net.IpAddress.parse(e.host, 0)) |_| continue else |_| {}
        const ad = forwardAddr(true, i);
        w.print("{d}.{d}.{d}.{d} {s}\n", .{ ad[0], ad[1], ad[2], ad[3], e.host }) catch break;
    }
    if (p.project) {
        const me = m.net.runs.get(name);
        var it = m.net.runs.iterator();
        while (it.next()) |kv| {
            const peer = kv.key_ptr.*;
            if (std.mem.eql(u8, peer, name) or !sameProject(me, kv.value_ptr.*, m.owners.get(name), p.name)) continue;
            const ad = peerAddr(m, peer) orelse continue;
            w.print("{d}.{d}.{d}.{d} {s} {s}.{s}.pelican\n", .{ ad[0], ad[1], ad[2], ad[3], peer, peer, p.name }) catch break;
        }
    }
    var pb: [160]u8 = undefined;
    const rel = try std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ hosts_file, .{name});
    // In place (same inode): a running instance's bind sees the update.
    const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o644, fsx.resolve_strict);
    if (linux.errno(r) != .SUCCESS) return error.HostsFile;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    _ = linux.fchmod(fd, 0o644);
    const data = w.buffered();
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data[off..].ptr, data.len - off);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return error.HostsFile;
        off += rc;
    }
}

/// Same owner and the same project network, both running.
fn sameProject(me: ?*Run, other: *Run, owner: ?u32, net: []const u8) bool {
    const mine = me orelse return false;
    _ = owner;
    return mine.project and other.project and mine.owner == other.owner and std.mem.eql(u8, other.net, net) and std.mem.eql(u8, mine.net, net);
}

// ---------------------------------------------------------------- start / stop

fn openNetns(pid: linux.pid_t) ?struct { netns: i32, userns: i32 } {
    var pb: [64]u8 = undefined;
    const np = std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/net", .{pid}) catch return null;
    const rc = linux.open(np, .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    // Never the daemon's own (host) namespace.
    const host = egress.proxy.NsId.ofPath("/proc/self/ns/net");
    const got = egress.proxy.NsId.ofFd(fd);
    if (host == null or got == null or got.?.eql(host.?)) {
        fsx.closeFd(fd);
        return null;
    }
    var u: i32 = -1;
    if (linux.geteuid() != 0) {
        const urc = linux.ioctl(fd, ns_get_userns, 0);
        if (linux.errno(urc) != .SUCCESS) {
            fsx.closeFd(fd);
            return null;
        }
        u = @intCast(urc);
    }
    return .{ .netns = fd, .userns = u };
}

fn listenIn(run: *const Run, addr: [4]u8, port: u16) ?i32 {
    return egress.proxy.socketInNetns(run.netns, run.userns, addr, port, null, true) catch null;
}

/// Relay options from [network]: `owner` is who the connections count
/// against; `into` the run whose namespace a netns target dials (its fork
/// bucket), null for a host target.
fn relayOpts(m: *Modules, shaper: *relay.Shaper, target: relay.Target, owner: u32, into: ?*Run) relay.Options {
    const ops = m.cfg.net.ops;
    return .{
        .target = target,
        .shaper = shaper,
        .global_max = ops.max_relay_connections,
        .owner_uid = owner,
        .owner_max = ops.max_relay_connections_per_owner,
        .preauth_max = ops.max_relay_handshakes,
        .header_timeout_ms = @intCast(@min(ops.relay_handshake_timeout_ms, 60_000)),
        .idle_timeout_ms = @intCast(@min(@as(u64, ops.relay_idle_timeout_s) * 1000, std.math.maxInt(i32))),
        .dial_rate = if (into) |r| &r.dials else null,
    };
}

/// The program of `name` runs (pid in its netns): start its forward
/// endpoints, project links both ways, and its port forwards. Failures are
/// logged (the instance runs without that relay), never widen anything.
pub fn onStart(m: *Modules, name: []const u8, pid: linux.pid_t) void {
    const p = policyOf(m, name);
    if (p.mode != .isolated) return;
    if (m.net.runs.contains(name)) return; // already up (anchor and program)
    const ns = openNetns(pid) orelse {
        m.say("net: {s}: cannot open its net namespace; no forwards or project links", .{name});
        return;
    };
    startIn(m, name, p, ns.netns, ns.userns);
}

/// onStart for a namespace already verified by the caller (re-adopt after
/// a daemon restart): `netns_fd` is taken over.
pub fn onStartFd(m: *Modules, name: []const u8, netns_fd: i32) void {
    const p = policyOf(m, name);
    if (p.mode != .isolated or m.net.runs.contains(name)) {
        fsx.closeFd(netns_fd);
        return;
    }
    const host = egress.proxy.NsId.ofPath("/proc/self/ns/net");
    const got = egress.proxy.NsId.ofFd(netns_fd);
    if (host == null or got == null or got.?.eql(host.?)) {
        fsx.closeFd(netns_fd);
        return;
    }
    var u: i32 = -1;
    if (linux.geteuid() != 0) {
        const urc = linux.ioctl(netns_fd, ns_get_userns, 0);
        if (linux.errno(urc) != .SUCCESS) {
            m.say("net: {s}: cannot find the user namespace of its net namespace; no forwards or project links after the restart", .{name});
            fsx.closeFd(netns_fd);
            return;
        }
        u = @intCast(urc);
    }
    startIn(m, name, p, netns_fd, u);
    m.say("net: {s}: relays restored after the restart", .{name});
}

fn startIn(m: *Modules, name: []const u8, p: Policy, netns_fd: i32, userns_fd: i32) void {
    const ns = .{ .netns = netns_fd, .userns = userns_fd };
    const run = m.gpa.create(Run) catch {
        fsx.closeFd(ns.netns);
        fsx.closeFd(ns.userns);
        return;
    };
    run.* = .{
        .netns = ns.netns,
        .userns = ns.userns,
        .full = m.rung != null and m.rung.? == .full,
        .owner = m.owners.get(name) orelse linux.geteuid(),
        .net = m.gpa.dupe(u8, p.name) catch "",
        .project = p.project,
        .expose = m.gpa.dupe(u16, p.expose) catch &.{},
        .shaper = relay.Shaper.init(m.cfg.host.network_bandwidth),
        .dials = relay.Rate.init(m.cfg.net.ops.relay_dials_per_second),
    };
    const key = m.gpa.dupe(u8, name) catch return freeRun(m, run);
    m.net.runs.put(m.gpa, key, run) catch {
        m.gpa.free(key);
        return freeRun(m, run);
    };
    // Forward endpoints: listener in its netns, target named by the operator.
    for (p.forward, 0..) |f, i| {
        const e = config.net.parseEndpoint(f) orelse continue;
        const ad = forwardAddr(run.full, i);
        const lfd = listenIn(run, ad, e.port) orelse {
            m.say("net: {s}: forward {s}: cannot listen on {d}.{d}.{d}.{d}:{d} in its netns", .{ name, f, ad[0], ad[1], ad[2], ad[3], e.port });
            continue;
        };
        const r = relay.Relay.start(m.gpa, lfd, relayOpts(m, &run.shaper, .{ .host = .{ .host = e.host, .port = e.port } }, run.owner, null)) catch continue;
        run.relays.append(m.gpa, r) catch r.stop();
    }
    if (p.project) {
        var it = m.net.runs.iterator();
        while (it.next()) |kv| {
            const peer = kv.key_ptr.*;
            const other = kv.value_ptr.*;
            if (std.mem.eql(u8, peer, name) or !sameProject(run, other, null, p.name)) continue;
            linkPair(m, name, run, peer, other);
            linkPair(m, peer, other, name, run);
        }
        // Hosts files of every member name the new set.
        var it2 = m.net.runs.iterator();
        while (it2.next()) |kv| if (kv.value_ptr.*.full and sameProject(run, kv.value_ptr.*, null, p.name)) {
            const pp = policyOf(m, kv.key_ptr.*);
            writeHosts(m, kv.key_ptr.*, pp) catch {};
        };
    }
    for (m.net.fwds.items) |*f| if (std.mem.eql(u8, f.instance, name) and f.r == null) startFwd(m, f, run) catch |e|
        m.say("net: {s}: port forward {d}: {s}", .{ name, f.port, @errorName(e) });
}

/// Relays in `member`'s netns to each port `peer` exposes.
fn linkPair(m: *Modules, member: []const u8, mrun: *Run, peer: []const u8, prun: *Run) void {
    const ad = peerAddr(m, peer) orelse return;
    for (prun.expose) |port| {
        if (m.net.links.items.len >= m.cfg.net.ops.max_project_links) {
            m.say("net: project links at [network] max_project_links ({d}); {s} -> {s}:{d} not linked", .{ m.cfg.net.ops.max_project_links, member, peer, port });
            return;
        }
        const lfd = listenIn(mrun, ad, port) orelse continue;
        const r = relay.Relay.start(m.gpa, lfd, relayOpts(m, &mrun.shaper, .{ .netns = .{ .netns_fd = prun.netns, .userns_fd = prun.userns, .port = port } }, mrun.owner, prun)) catch continue;
        const mk = m.gpa.dupe(u8, member) catch {
            r.stop();
            continue;
        };
        const pk = m.gpa.dupe(u8, peer) catch {
            m.gpa.free(mk);
            r.stop();
            continue;
        };
        m.net.links.append(m.gpa, .{ .member = mk, .peer = pk, .r = r }) catch {
            m.gpa.free(mk);
            m.gpa.free(pk);
            r.stop();
        };
    }
}

fn freeRun(m: *Modules, run: *Run) void {
    for (run.relays.items) |r| r.stop();
    run.relays.deinit(m.gpa);
    fsx.closeFd(run.netns);
    fsx.closeFd(run.userns);
    if (run.net.len > 0) m.gpa.free(run.net);
    if (run.expose.len > 0) m.gpa.free(run.expose);
    m.gpa.destroy(run);
}

/// The program of `name` stopped (any path): every relay into or out of
/// its namespace stops; port forwards keep their record (not listening).
pub fn onStop(m: *Modules, name: []const u8) void {
    var i: usize = 0;
    while (i < m.net.links.items.len) {
        const l = m.net.links.items[i];
        if (std.mem.eql(u8, l.member, name) or std.mem.eql(u8, l.peer, name)) {
            l.r.stop();
            m.gpa.free(l.member);
            m.gpa.free(l.peer);
            _ = m.net.links.swapRemove(i);
        } else i += 1;
    }
    for (m.net.fwds.items) |*f| if (std.mem.eql(u8, f.instance, name)) if (f.r) |r| {
        r.stop();
        f.r = null;
    };
    const kv = m.net.runs.fetchRemove(name) orelse return;
    const run = kv.value;
    m.gpa.free(kv.key);
    const was_project = run.project;
    const net_name = m.gpa.dupe(u8, run.net) catch "";
    defer if (net_name.len > 0) m.gpa.free(net_name);
    const owner = run.owner;
    freeRun(m, run);
    if (!was_project) return;
    var it = m.net.runs.iterator();
    while (it.next()) |e| if (e.value_ptr.*.full and e.value_ptr.*.project and e.value_ptr.*.owner == owner and std.mem.eql(u8, e.value_ptr.*.net, net_name))
        writeHosts(m, e.key_ptr.*, policyOf(m, e.key_ptr.*)) catch {};
}

/// Stop everything (daemon shutdown).
pub fn deinit(m: *Modules) void {
    while (m.net.runs.count() > 0) {
        var it = m.net.runs.keyIterator();
        const k = it.next().?.*;
        const copy = m.gpa.dupe(u8, k) catch break;
        defer m.gpa.free(copy);
        onStop(m, copy);
    }
    for (m.net.fwds.items) |*f| {
        if (f.r) |r| r.stop();
        m.gpa.free(f.instance);
    }
    m.net.fwds.deinit(m.gpa);
    m.net.links.deinit(m.gpa);
    m.net.runs.deinit(m.gpa);
    var ni = m.net.names.iterator();
    while (ni.next()) |kv| {
        m.gpa.free(kv.key_ptr.*);
        m.gpa.free(kv.value_ptr.*);
    }
    m.net.names.deinit(m.gpa);
    var pi = m.net.peer_ix.keyIterator();
    while (pi.next()) |k| m.gpa.free(k.*);
    m.net.peer_ix.deinit(m.gpa);
}

// ---------------------------------------------------------------- port forwards

/// A listening TCP socket on `bind`:`port` (0 = kernel's choice; the
/// chosen port is written back). The caller owns the fd.
fn listenTcp(bind: [4]u8, port: *u16) !i32 {
    const fd_rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.SystemResources;
    const fd: i32 = @intCast(fd_rc);
    errdefer fsx.closeFd(fd);
    const one: i32 = 1;
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&one), 4);
    var sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port.*), .addr = @bitCast(bind) };
    if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;
    var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&sa), &sl);
    port.* = std.mem.bigToNative(u16, sa.port);
    return fd;
}

fn startFwd(m: *Modules, f: *PortFwd, run: *Run) !void {
    // Exactly one owner of the listener at a time: listenTcp until it
    // returns, then Relay.start, which closes it on its own errors too
    // (no errdefer here: that would close it a second time).
    const fd = try listenTcp(f.bind, &f.lport);
    const auth: relay.Auth = switch (f.auth) {
        .token => .{ .token = f.token },
        .private => .{ .owner = f.owner },
    };
    var o = relayOpts(m, &run.shaper, .{ .netns = .{ .netns_fd = run.netns, .userns_fd = run.userns, .port = f.port } }, f.owner, run);
    o.auth = auth;
    f.r = try relay.Relay.start(m.gpa, fd, o);
}

/// A token forward sends its token in cleartext: a bind other than
/// loopback needs `[instance.ports] insecure_bind = true`.
pub fn tokenBindRefusal(bind: [4]u8, insecure_ok: bool) ?[]const u8 {
    if (bind[0] == 127 or insecure_ok) return null;
    return "instance.ports.bind is not a loopback address: a token port forward would send its token in cleartext over the network. Use 127.0.0.1 (and an SSH tunnel), --private, or set [instance.ports] insecure_bind = true to accept that";
}

pub const PortRow = be.PortRow;

fn row(a: std.mem.Allocator, f: *const PortFwd, with_token: bool) PortRow {
    return .{
        .instance = f.instance,
        .port = f.port,
        .auth = @tagName(f.auth),
        .address = std.fmt.allocPrint(a, "{d}.{d}.{d}.{d}:{d}", .{ f.bind[0], f.bind[1], f.bind[2], f.bind[3], f.lport }) catch "",
        .token = if (with_token and f.auth == .token) (a.dupe(u8, &f.token) catch "") else "",
        .listening = f.r != null,
    };
}

/// `port.forward` / `port.close` / `port.list` (server checked ownership
/// of `req.instance` for forward and close).
pub fn portOp(m: *Modules, a: std.mem.Allocator, caller: be.Caller, admin: bool, req: be.PortRequest) be.Outcome([]const PortRow) {
    const R = []const PortRow;
    switch (req.op) {
        .list => {
            var out: std.ArrayList(PortRow) = .empty;
            for (m.net.fwds.items) |*f| {
                if (req.instance.len > 0 and !std.mem.eql(u8, f.instance, req.instance)) continue;
                const owner = m.owners.get(f.instance);
                if (!admin and owner != caller.uid) continue;
                out.append(a, row(a, f, false)) catch return be.fail(R, protocol.code.internal, "out of memory");
            }
            return .{ .ok = out.items };
        },
        .close => {
            for (m.net.fwds.items, 0..) |*f, i| if (std.mem.eql(u8, f.instance, req.instance) and f.port == req.port) {
                if (f.r) |r| r.stop();
                m.gpa.free(f.instance);
                _ = m.net.fwds.swapRemove(i);
                return .{ .ok = &.{} };
            };
            return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "no port forward to {s}:{d}", .{ req.instance, req.port }) catch "no such port forward");
        },
        .forward => {
            if (!m.cfg.net.ports.enabled) return be.fail(R, protocol.code.permission_denied, "port forwarding is off ([instance.ports] enabled = false)");
            if (req.port == 0) return be.fail(R, protocol.code.bad_params, "port must be 1..65535");
            _ = m.st.get(req.instance) catch return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "no instance '{s}'", .{req.instance}) catch "no such instance");
            const p = policyOf(m, req.instance);
            if (p.mode == .host) return be.fail(R, protocol.code.unsupported, "the instance shares the host network namespace (mode \"host\"); port forwarding is only offered into an instance's own namespace");
            if (p.mode == .deny) return be.fail(R, protocol.code.permission_denied, std.fmt.allocPrint(a, "instance '{s}' has network mode \"deny\": no port forwarding", .{req.instance}) catch "network mode deny");
            var per: u32 = 0;
            for (m.net.fwds.items) |*f| if (std.mem.eql(u8, f.instance, req.instance)) {
                if (f.port == req.port) return .{ .ok = a.dupe(PortRow, &.{row(a, f, true)}) catch return be.fail(R, protocol.code.internal, "out of memory") };
                per += 1;
            };
            if (per >= m.cfg.net.ports.max) return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "instance '{s}' has {d} port forwards ([instance.ports] max)", .{ req.instance, per }) catch "too many port forwards");
            if (m.net.fwds.items.len >= m.cfg.net.ops.max_forwards) return be.fail(R, protocol.code.limit_reached, "port forwards at [network] max_forwards");
            const run = m.net.runs.get(req.instance) orelse return be.fail(R, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' has no running program in its own net namespace; start or resume it first (an agent instance has one while its namespace anchor runs, e.g. during a turn or an open session)", .{req.instance}) catch "not running");
            var bind: [4]u8 = .{ 127, 0, 0, 1 };
            if (req.auth == .token) {
                const ip = std.Io.net.IpAddress.parse(m.cfg.net.ports.bind, 0) catch return be.fail(R, protocol.code.internal, "instance.ports.bind is not an IP address");
                switch (ip) {
                    .ip4 => |x| bind = x.bytes,
                    .ip6 => return be.fail(R, protocol.code.unsupported, "instance.ports.bind: IPv6 is not supported yet; use an IPv4 address"),
                }
                if (tokenBindRefusal(bind, m.cfg.net.ports.insecure_bind)) |why| return be.fail(R, protocol.code.permission_denied, why);
            }
            var f: PortFwd = .{
                .instance = m.gpa.dupe(u8, req.instance) catch return be.fail(R, protocol.code.internal, "out of memory"),
                .port = req.port,
                .auth = req.auth,
                .token = relay.newToken(),
                .owner = m.owners.get(req.instance) orelse caller.uid,
                .bind = bind,
                .lport = 0,
            };
            startFwd(m, &f, run) catch |e| {
                m.gpa.free(f.instance);
                return be.fail(R, protocol.code.internal, std.fmt.allocPrint(a, "port forward: {s}", .{@errorName(e)}) catch "port forward failed");
            };
            m.net.fwds.append(m.gpa, f) catch {
                if (f.r) |r| r.stop();
                m.gpa.free(f.instance);
                return be.fail(R, protocol.code.internal, "out of memory");
            };
            return .{ .ok = a.dupe(PortRow, &.{row(a, &m.net.fwds.items[m.net.fwds.items.len - 1], true)}) catch return be.fail(R, protocol.code.internal, "out of memory") };
        },
    }
}

/// One status line for an instance's network ("" when default and legacy).
pub fn describe(a: std.mem.Allocator, p: Policy) []const u8 {
    return std.fmt.allocPrint(a, "network '{s}': mode {s}, outbound {s}, {d} forward(s){s}{s}", .{
        if (p.name.len == 0) "default" else p.name, @tagName(p.mode), @tagName(p.outbound), p.forward.len,
        if (p.project) ", project" else "", if (p.unix_sockets) ", unix sockets" else "",
    }) catch "";
}

const testing = std.testing;

test "policy: legacy mapping, named networks, unknown falls back to deny" {
    var cfg: config.Config = .{};
    try testing.expectEqual(Mode.deny, defaultPolicy(&cfg).mode);
    cfg.security.network = .allow;
    try testing.expectEqual(Outbound.public, defaultPolicy(&cfg).outbound);
    try testing.expect(defaultPolicy(&cfg).ports == null);
    cfg.security.egress_allow = &.{"github.com"};
    try testing.expectEqual(Outbound.allowlist, defaultPolicy(&cfg).outbound);
    cfg.security.network = .host;
    try testing.expectEqual(Mode.host, defaultPolicy(&cfg).mode);
    const nets = [_]NetDef{.{ .name = "db", .forward = &.{"db.example:5432"}, .outbound = .none, .set = true }};
    cfg.net.networks = &nets;
    const p = policyNamed(&cfg, "db").?;
    try testing.expectEqual(Outbound.none, p.outbound);
    try testing.expectEqual(@as(u16, 443), p.ports.?[0]);
    try testing.expect(policyNamed(&cfg, "nope") == null);
    // "default" is the default policy with no table (legacy here: any port).
    const dp = policyNamed(&cfg, "default").?;
    try testing.expectEqual(Mode.host, dp.mode);
    try testing.expect(dp.ports == null);
    // `ports = []` stays an empty list: no CONNECT port at all.
    const none_nets = [_]NetDef{.{ .name = "closed", .ports = &.{}, .set = true }};
    cfg.net.networks = &none_nets;
    const cp = policyNamed(&cfg, "closed").?;
    try testing.expect(cp.ports != null and cp.ports.?.len == 0);
    try testing.expect(!egress.policy.portAllowed(cp.ports, 443));
    cfg.net.networks = &nets;
    cfg.net.default = .{ .mode = .isolated, .outbound = .public, .set = true };
    try testing.expectEqual(Mode.isolated, defaultPolicy(&cfg).mode);
}

test "unixRefusal: only full rung with an own netns" {
    try testing.expect(unixRefusal(.{ .unix_sockets = false }, .light) == null);
    try testing.expect(unixRefusal(.{ .unix_sockets = true, .mode = .isolated }, .full) == null);
    try testing.expect(unixRefusal(.{ .unix_sockets = true, .mode = .isolated }, .light) != null);
    try testing.expect(unixRefusal(.{ .unix_sockets = true, .mode = .isolated }, .limits_only) != null);
    try testing.expect(unixRefusal(.{ .unix_sockets = true, .mode = .host }, .full) != null);
}

test "addresses: project peers on 127.77/16, forwards on 127.78/16 (full) or 127.0.0.1 (light)" {
    try testing.expectEqual([4]u8{ 127, 78, 0, 1 }, forwardAddr(true, 0));
    try testing.expectEqual([4]u8{ 127, 0, 0, 1 }, forwardAddr(false, 3));
    var run_a: Run = .{ .netns = -1, .userns = -1, .full = true, .owner = 1000, .net = @constCast("proj"), .project = true, .expose = &.{}, .shaper = .{} };
    var run_b = run_a;
    try testing.expect(sameProject(&run_a, &run_b, null, "proj"));
    run_b.owner = 1001;
    try testing.expect(!sameProject(&run_a, &run_b, null, "proj"));
    run_b.owner = 1000;
    run_b.net = @constCast("other");
    try testing.expect(!sameProject(&run_a, &run_b, null, "proj"));
}

test "ownerMay / tokenBindRefusal" {
    try testing.expect(ownerMay(.{}, 1234));
    try testing.expect(ownerMay(.{ .owners = &.{ 1000, 1001 } }, 1001));
    try testing.expect(!ownerMay(.{ .owners = &.{1000} }, 1001));
    try testing.expect(tokenBindRefusal(.{ 127, 0, 0, 1 }, false) == null);
    try testing.expect(tokenBindRefusal(.{ 0, 0, 0, 0 }, false) != null);
    try testing.expect(tokenBindRefusal(.{ 10, 0, 0, 5 }, false) != null);
    try testing.expect(tokenBindRefusal(.{ 0, 0, 0, 0 }, true) == null);
}

test "unixBindRefusal: a socket below a bind source refuses, the instance's own dirs are skipped" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(testing.io, ".", a);
    const tools = try std.fs.path.join(a, &.{ root, "tools", "deep" });
    const own = try std.fs.path.join(a, &.{ root, "inst" });
    for ([_][]const u8{ try std.fs.path.join(a, &.{ root, "tools" }), tools, own, try std.fs.path.join(a, &.{ own, "agent" }) }) |d| {
        const z = try a.dupeZ(u8, d);
        if (linux.errno(linux.mkdir(z, 0o755)) != .SUCCESS) return error.Mkdir;
    }
    const open = struct {
        fn dir(p: []const u8) !i32 {
            var zb: [512]u8 = undefined;
            const z = try std.fmt.bufPrintZ(&zb, "{s}", .{p});
            const rc = linux.open(z, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
            if (linux.errno(rc) != .SUCCESS) return error.Open;
            return @intCast(rc);
        }
    };
    const tfd = try open.dir(try std.fs.path.join(a, &.{ root, "tools" }));
    defer fsx.closeFd(tfd);
    const hfd = try open.dir(try std.fs.path.join(a, &.{ own, "agent" }));
    defer fsx.closeFd(hfd);
    const binds = [_]isolation.Bind{
        .{ .src = try std.fs.path.join(a, &.{ root, "tools" }), .src_fd = tfd, .dst = "opt/tools" },
        .{ .src = try std.fs.path.join(a, &.{ own, "agent" }), .src_fd = hfd, .dst = "home/agent", .writable = true },
    };
    try testing.expect(unixBindRefusal(a, &binds, own) == null);
    // A unix socket appears deep in the tools dir (and in the home: skipped).
    for ([_][]const u8{ try std.fs.path.join(a, &.{ tools, "s.sock" }), try std.fs.path.join(a, &.{ own, "agent", "h.sock" }) }) |sp| {
        const fd: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
        defer fsx.closeFd(fd);
        var sa: linux.sockaddr.un = .{ .path = undefined };
        @memset(&sa.path, 0);
        if (sp.len >= sa.path.len) return error.SkipZigTest;
        @memcpy(sa.path[0..sp.len], sp);
        if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.un))) != .SUCCESS) return error.SkipZigTest;
    }
    const why = unixBindRefusal(a, &binds, own) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, why, "tools") != null);
    try testing.expect(std.mem.indexOf(u8, why, "contains a socket") != null);
    // The home alone (own dir) is never walked.
    try testing.expect(unixBindRefusal(a, binds[1..], own) == null);
}
