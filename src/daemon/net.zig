//! dx-net (ADR 0002 §6): per-instance network policy, forward endpoints,
//! project networks and authenticated port forwarding. Every path is a
//! userspace relay into the instance's own net namespace (egress/relay.zig);
//! nothing here touches the host network namespace of an instance.
//!
//! Policy of an instance: its spawn's `network` (record file
//! `instances/<n>/network`), else `[instance.network]`, else the legacy `[security] network`/`egress_allow`.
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
const preview_mod = @import("preview.zig");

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
    preview: preview_mod.State = .{},
    /// Test hook: the next `fail_reads` record reads fail.
    fail_reads: u32 = 0,
};

// ---------------------------------------------------------------- policy

/// What `netName` answers when the record cannot be trusted. No network can
/// have this name, so the effective policy is deny.
const unusable_network = "?unusable";

/// The network name an instance was spawned with (cached). "" = it has no
/// record, so the operator default. A record that cannot be read, is not a
/// network name, or cannot be cached answers a name that means deny;
/// `peckRefusal` starts nothing on that answer.
pub fn netName(m: *Modules, name: []const u8) []const u8 {
    if (m.net.names.get(name)) |n| return n;
    var buf: [64]u8 = undefined;
    if (m.net.fail_reads > 0) {
        m.net.fail_reads -= 1;
        return unusable_network;
    }
    // Not cached, so a passing read error is retried.
    const got = readRecord(m.data_fd, name, &buf) catch return unusable_network;
    const k = m.gpa.dupe(u8, name) catch return unusable_network;
    const v = m.gpa.dupe(u8, got) catch {
        m.gpa.free(k);
        return unusable_network;
    };
    m.net.names.put(m.gpa, k, v) catch {
        m.gpa.free(k);
        m.gpa.free(v);
        return unusable_network;
    };
    return v;
}

/// The recorded name, or "" when there is no record.
fn readRecord(data_fd: i32, name: []const u8, buf: *[64]u8) error{Unusable}![]const u8 {
    var pb: [160]u8 = undefined;
    const p = std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ record_file, .{name}) catch return error.Unusable;
    const r = fsx.openat2(data_fd, p.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .NOENT => return "",
        else => return error.Unusable,
    }
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const rc = linux.read(fd, buf, buf.len);
    // A full buffer may be a cut-off name.
    if (linux.errno(rc) != .SUCCESS or rc == buf.len) return error.Unusable;
    const s = std.mem.trim(u8, buf[0..rc], " \n");
    if (!config.net.validName(s)) return error.Unusable;
    return s;
}

/// Forget cached state of a destroyed instance.
pub fn forget(m: *Modules, name: []const u8) void {
    preview_mod.revoke(m, name);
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
/// longer in the config, or one whose `owners` no longer lists the
/// instance's owner (a config change), falls back to deny (never wider).
pub fn policyOf(m: *Modules, name: []const u8) Policy {
    return effectivePolicy(&m.cfg, netName(m, name), m.owners.get(name) orelse linux.geteuid());
}

/// `policyOf` for network name `n` and instance owner `owner`.
pub fn effectivePolicy(cfg: *const config.Config, n: []const u8, owner: u32) Policy {
    const p = policyNamed(cfg, n) orelse return .{ .name = n, .mode = .deny };
    if (!ownerMay(p, owner)) return .{ .name = n, .mode = .deny };
    return p;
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
/// inode crosses net namespaces), and a mutable tree cannot be scanned
/// for that (a socket can appear right after the scan, and host-side
/// changes show through read-only binds). So such a launch binds only the
/// instance's own dirs (`own_dir`: workspace, agent home, hosts file) and
/// sealed image layers (checked by images.openLayers: socket-free at
/// publish, root/daemon-owned, not writable by others). Any other bind
/// source (an operator host bind, agent binaries bound from the host)
/// refuses the launch and names the path. No tree is walked here.
///
/// One exemption: the daemon's own verified executable (`exe`, the stat of
/// the /proc/self/exe pin), which every full-rung namespace anchor binds.
/// It must be a regular file (a file cannot contain sockets) with the same
/// dev/ino as `exe`, owned by root or the daemon's uid and not writable by
/// group/other. Nothing else is exempt.
pub fn unixBindRefusal(a: std.mem.Allocator, binds: []const isolation.Bind, own_dir: []const u8, exe: ?fsx.Stat) ?[]const u8 {
    for (binds) |b| {
        if (b.src.len > own_dir.len and std.mem.startsWith(u8, b.src, own_dir) and b.src[own_dir.len] == '/') continue;
        if (isDaemonExeBind(b, exe)) continue;
        return std.fmt.allocPrint(a, "bind source {s} is a host path: unix_sockets = true needs sealed images (the instance binds only its own dirs and image layers recorded socket-free; no host binds, no host image that binds live host dirs)", .{b.src}) catch "unix_sockets = true needs sealed images: a host bind source";
    }
    return null;
}

fn isDaemonExeBind(b: isolation.Bind, exe: ?fsx.Stat) bool {
    const e = exe orelse return false;
    if (!b.file or b.writable or b.src_fd < 0) return false;
    const st = fsx.fstat(b.src_fd) catch return false;
    if (st.mode & std.os.linux.S.IFMT != std.os.linux.S.IFREG) return false;
    if (st.ino != e.ino or st.dev_major != e.dev_major or st.dev_minor != e.dev_minor) return false;
    if (st.uid != 0 and st.uid != std.os.linux.geteuid()) return false;
    return st.mode & 0o022 == 0;
}

/// Stat of the daemon's own executable through a pinned /proc/self/exe fd;
/// null when it cannot be read.
pub fn selfExeStat() ?fsx.Stat {
    const r = std.os.linux.open("/proc/self/exe", .{ .PATH = true, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    return fsx.fstat(fd) catch null;
}

/// The refusal for an image that is not sealed (images.OpenedLayers.unsealed).
pub fn unsealedMessage(a: std.mem.Allocator, image: []const u8, layer: []const u8, why: []const u8) []const u8 {
    return std.fmt.allocPrint(a, "image '{s}': layer '{s}': {s}; unix_sockets = true needs sealed images (built by this pelican from image layers only, e.g. minimal, agent or one extended from them, with no host binds)", .{ image, layer, why }) catch "unix_sockets = true needs sealed images";
}

// ---------------------------------------------------------------- spawn

/// Spawn-time check of `asked` (spawn param).
/// Returns the name to record ("" = none) or a refusal message.
/// `owner`: the spawning uid (checked against the network's `owners`).
pub fn checkSpawn(m: *Modules, a: std.mem.Allocator, asked: ?[]const u8, owner: u32) SpawnCheck {
    return resolveSpawn(&m.cfg, m.rung, a, asked, owner);
}

pub const SpawnCheck = union(enum) { ok: []const u8, refuse: []const u8 };

/// `checkSpawn` without the daemon: the network actually resolved (the
/// spawn's, else the default) is the one checked (exists, owners, unix
/// sockets on this rung) and the one recorded.
pub fn resolveSpawn(cfg: *const config.Config, rung: ?platform.Rung, a: std.mem.Allocator, asked: ?[]const u8, owner: u32) SpawnCheck {
    const n0 = asked orelse "";
    if (n0.len == 0 or std.mem.eql(u8, n0, config.net.default_name)) {
        if (unixRefusal(defaultPolicy(cfg), rung)) |why| return .{ .refuse = why };
        return .{ .ok = config.net.default_name };
    }
    const n = n0;
    const p = policyNamed(cfg, n) orelse return .{ .refuse = std.fmt.allocPrint(a, "unknown network '{s}'; define [networks.{s}] in the config", .{ n, n }) catch "unknown network" };
    if (!ownerMay(p, owner)) return .{ .refuse = std.fmt.allocPrint(a, "network '{s}' is restricted to its owners list ([networks.{s}] owners); uid {d} is not on it", .{ n, n, owner }) catch "network restricted to its owners" };
    if (unixRefusal(p, rung)) |why| return .{ .refuse = std.fmt.allocPrint(a, "network '{s}': {s}", .{ n, why }) catch why };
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

pub const Netns = struct { netns: i32, userns: i32 };

/// The namespaces of `pid` (never the host's), only if its net namespace is
/// `want`. The caller pins the process and closes both fds.
pub fn openHolderNetns(pid: linux.pid_t, want: egress.proxy.NsId) ?Netns {
    const ns = openNetns(pid) orelse return null;
    const got = egress.proxy.NsId.ofFd(ns.netns);
    if (got != null and got.?.eql(want)) return ns;
    fsx.closeFd(ns.netns);
    fsx.closeFd(ns.userns);
    return null;
}

fn openNetns(pid: linux.pid_t) ?Netns {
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
        .preauth_per_relay = relay.handshakeShare(ops.max_relay_handshakes),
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
    if (p.mode != .isolated) {
        onStop(m, name); // a stale run of an earlier launch
        if (p.mode == .deny) restorePeck(m, name);
        return;
    }
    const ns = openNetns(pid) orelse {
        onStop(m, name);
        m.say("net: {s}: cannot open its net namespace; no forwards or project links", .{name});
        return;
    };
    if (m.net.runs.get(name)) |old| {
        // Already up for this very namespace (a program and its anchor):
        // keep it. A run of an earlier namespace (an anchor that idled
        // out, a program that exited on a path that missed onStop) is
        // stale: its relays would dial a dead netns. Replace it.
        const a = egress.proxy.NsId.ofFd(old.netns);
        const b = egress.proxy.NsId.ofFd(ns.netns);
        if (a != null and b != null and a.?.eql(b.?)) {
            fsx.closeFd(ns.netns);
            fsx.closeFd(ns.userns);
            return;
        }
        m.say("net: {s}: relays of an earlier namespace dropped; restarting them in the new one", .{name});
        onStop(m, name);
    }
    startIn(m, name, p, ns.netns, ns.userns);
}

/// onStart for a namespace already verified by the caller (re-adopt after
/// a daemon restart): `netns_fd` is taken over.
pub fn onStartFd(m: *Modules, name: []const u8, netns_fd: i32) void {
    const p = policyOf(m, name);
    if (p.mode == .deny) restoreAdopted(m, name, netns_fd);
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
    preview_mod.revoke(m, name);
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
    preview_mod.deinit(m);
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

// ---------------------------------------------------------------- peck grants
//
// `pelican peck allow`: a Claude peck whose network is the default "deny"
// gets a CONNECT proxy of its own (public_only) in its net namespace that
// reaches exactly the granted domains. The list is daemon-owned, in
// `instances/<n>/peck-allow`, one domain per line.

pub const grants_file = "peck-allow";
pub const max_grants = 64;
const max_grants_bytes = max_grants * (egress.policy.max_host + 1);

/// `raw` as one lowercase DNS name without a trailing dot; null = not one
/// (wildcard, IP literal, URL, port, single label, localhost, bad labels).
pub fn peckDomain(a: std.mem.Allocator, raw: []const u8) error{OutOfMemory}!?[]const u8 {
    const h = if (std.mem.endsWith(u8, raw, ".")) raw[0 .. raw.len - 1] else raw;
    // A `_` is no DNS host name, though the proxy's matcher takes it.
    if (std.mem.endsWith(u8, h, ".") or std.mem.indexOfScalar(u8, h, '_') != null or !egress.policy.validHostName(h)) return null;
    const dot = std.mem.lastIndexOfScalar(u8, h, '.') orelse return null;
    // A top-level domain starts with a letter: no IPv4 spelling does.
    const tld = h[dot + 1 ..];
    if (!std.ascii.isAlphabetic(tld[0]) or std.ascii.eqlIgnoreCase(tld, "localhost")) return null;
    return try std.ascii.allocLowerString(a, h);
}

fn isDefaultName(n: []const u8) bool {
    return n.len == 0 or std.mem.eql(u8, n, config.net.default_name);
}

/// CONNECT ports of the dedicated proxy of an instance on network `n`; null =
/// it takes none: only the default policy in mode deny is widened by grants,
/// never a network the config names or restricts to other owners.
fn grantPorts(cfg: *const config.Config, n: []const u8, owner: u32) ?[]const u16 {
    if (!isDefaultName(n)) return null;
    const p = defaultPolicy(cfg);
    if (p.mode != .deny or !ownerMay(p, owner)) return null;
    const ports = p.ports orelse return &config.net.default_ports;
    return if (ports.len == 0) null else ports;
}

/// Whether the configured network already lets the instance reach `domain`.
fn alreadyReaches(cfg: *const config.Config, n: []const u8, owner: u32, domain: []const u8) bool {
    const p = effectivePolicy(cfg, n, owner);
    if (p.mode == .host) return true;
    if (p.mode != .isolated or p.outbound == .none or !egress.policy.portAllowed(p.ports, 443)) return false;
    return p.outbound == .public or (egress.policy.Policy{ .allow = p.allow }).match(domain) != .none;
}

fn containsDomain(list: []const []const u8, d: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, d)) return true;
    return false;
}

/// The saved grants of `name` (none when there is no file). A file that is
/// not exactly what `writeGrants` writes is refused whole: error.BadGrants.
pub fn readGrants(data_fd: i32, a: std.mem.Allocator, name: []const u8) error{ OutOfMemory, BadGrants }![]const []const u8 {
    var pb: [160]u8 = undefined;
    const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ grants_file, .{name}) catch return error.BadGrants;
    const r = fsx.openat2(data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
    if (linux.errno(r) == .NOENT) return &.{};
    if (linux.errno(r) != .SUCCESS) return error.BadGrants;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return error.BadGrants;
    if (st.mode & linux.S.IFMT != linux.S.IFREG or st.size > max_grants_bytes) return error.BadGrants;
    const buf = try a.alloc(u8, max_grants_bytes + 1);
    var n: usize = 0;
    while (n < buf.len) {
        const k = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(k) == .INTR) continue;
        if (linux.errno(k) != .SUCCESS) return error.BadGrants;
        if (k == 0) break;
        n += k;
    }
    if (n == 0) return &.{};
    if (n > max_grants_bytes or buf[n - 1] != '\n') return error.BadGrants;
    var out: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, buf[0 .. n - 1], '\n');
    while (lines.next()) |line| {
        const d = (try peckDomain(a, line)) orelse return error.BadGrants;
        if (!std.mem.eql(u8, d, line) or containsDomain(out.items, d) or out.items.len == max_grants) return error.BadGrants;
        try out.append(a, d);
    }
    return out.items;
}

fn writeGrants(m: *Modules, a: std.mem.Allocator, name: []const u8, list: []const []const u8) !void {
    var pb: [160]u8 = undefined;
    var tb: [170]u8 = undefined;
    const fin = try std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ grants_file, .{name});
    const tmp = try std.fmt.bufPrintZ(&tb, "instances/{s}/" ++ grants_file ++ ".tmp", .{name});
    var out: std.ArrayList(u8) = .empty;
    for (list) |d| try out.print(a, "{s}\n", .{d});
    try @import("turn.zig").writeFileAtomic(m, tmp, fin, out.items);
}

/// Marks a peck, in the daemon-owned `instances/<n>/`. Written once, at spawn.
pub const peck_file = "peck";

/// Whether an instance spawned like this is a peck (what `peck open` asks for).
pub fn spawnsPeck(name: []const u8, image: []const u8, agent: ?[]const u8) bool {
    return std.mem.startsWith(u8, name, "peck-") and std.mem.eql(u8, image, "host") and std.mem.eql(u8, agent orelse "", "claude");
}

/// The one answer to "is this a peck": fixed at spawn, so nothing done to its
/// sessions later changes it.
pub fn isPeck(m: *Modules, name: []const u8) bool {
    return @import("turn.zig").hasMarker(m, name, peck_file);
}

/// Never `allow` without `public_only`: an empty list would be "any host".
fn grantOptions(m: *Modules, list: []const []const u8, ports: []const u16) egress.proxy.Options {
    return .{
        .allow = list,
        .public_only = true,
        .ports = ports,
        .rate_bps = m.cfg.host.network_bandwidth,
        .global_max = m.cfg.security.egress_max_connections,
    };
}

/// The dedicated proxy in the holder's own net namespace (the one it was
/// launched with, never the host's).
fn startGrantProxy(m: *Modules, name: []const u8, pid: linux.pid_t, net_id: ?egress.proxy.NsId, list: []const []const u8, ports: []const u16) !*egress.Proxy {
    const ns = net_id orelse return error.NoOwnNetns;
    const host = egress.proxy.NsId.ofPath("/proc/self/ns/net") orelse return error.NoOwnNetns;
    if (ns.eql(host)) return error.NoOwnNetns;
    const lfd = try m.listenInChildNs(name, pid, ns, egress.default_port);
    return egress.Proxy.startOn(m.gpa, lfd, grantOptions(m, list, ports));
}

/// A new holder of a Claude peck (onStart): bring its grants back.
fn restorePeck(m: *Modules, name: []const u8) void {
    const holder = m.procs.getPtr(name) orelse return;
    if (holder.egress != null) return;
    const ports = grantPorts(&m.cfg, netName(m, name), m.owners.get(name) orelse linux.geteuid()) orelse return;
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const list = readGrants(m.data_fd, a, name) catch |e| {
        m.say("net: {s}: its allowed domains were not restored ({s}); it reaches none", .{ name, @errorName(e) });
        return;
    };
    if (list.len == 0 or !isPeck(m, name)) return;
    holder.egress = startGrantProxy(m, name, holder.child.pid, holder.net_id, list, ports) catch |e| {
        m.say("net: {s}: proxy for its allowed domains not started ({s}); it reaches none", .{ name, @errorName(e) });
        return;
    };
}

/// A Claude peck re-adopted after a daemon restart (`netns_fd` verified by
/// the caller, which keeps it). Its proxy starts even with nothing granted:
/// this is the only time its namespace is at hand, and a later allow needs it.
fn restoreAdopted(m: *Modules, name: []const u8, netns_fd: i32) void {
    const slot = m.adopted.getPtr(name) orelse return;
    if (slot.* != null) return;
    const ports = grantPorts(&m.cfg, netName(m, name), m.owners.get(name) orelse linux.geteuid()) orelse return;
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    const a = ar.allocator();
    if (!isPeck(m, name)) return;
    const list: []const []const u8 = readGrants(m.data_fd, a, name) catch |e| blk: {
        m.say("net: {s}: its allowed domains were not restored ({s}); it reaches none", .{ name, @errorName(e) });
        break :blk &.{};
    };
    const host = egress.proxy.NsId.ofPath("/proc/self/ns/net") orelse return;
    const got = egress.proxy.NsId.ofFd(netns_fd) orelse return;
    if (got.eql(host)) return;
    var userns: i32 = -1;
    defer fsx.closeFd(userns);
    if (linux.geteuid() != 0) {
        const urc = linux.ioctl(netns_fd, ns_get_userns, 0);
        if (linux.errno(urc) != .SUCCESS) return;
        userns = @intCast(urc);
    }
    const lfd = egress.proxy.listenInNetns(netns_fd, userns, egress.default_port, got) catch |e| {
        m.say("net: {s}: proxy for its allowed domains not restored ({s})", .{ name, @errorName(e) });
        return;
    };
    slot.* = egress.Proxy.startOn(m.gpa, lfd, grantOptions(m, list, ports)) catch null;
}

/// Why nothing may run in `name` now; null = it may. Every instance: its
/// network record must read. Every launch calls this before its first network
/// decision, and a read that worked stays cached until the instance is
/// destroyed, so all of the launch's decisions come from that one read.
/// A peck also has no network of its own beyond `peck allow`: what a launch
/// would get now and what a running one already has must both say so. Its
/// marker must read too: a lookup that failed is not "not a peck".
pub fn peckRefusal(m: *Modules, name: []const u8) ?[]const u8 {
    // A name with no instance is not read, so nothing is cached under it.
    if (m.st.get(name)) |_| {
        if (netName(m, name).ptr == unusable_network.ptr) return unread_record;
    } else |_| {}
    // A marker that could not be looked for is not an absent marker: one
    // failed lookup must not let a peck launch without its peck checks.
    switch (@import("turn.zig").lookMarker(m, name, peck_file)) {
        .absent => return null,
        .unknown => return unread_peck,
        .present => {},
    }
    if (policyOf(m, name).mode != .deny) return peck_open_network;
    if (m.rung == .limits_only or m.net_fallback.contains(name)) return peck_host_network;
    // A peck launched under another config keeps that network until it stops.
    if (m.procs.getPtr(name)) |h| {
        const host = egress.proxy.NsId.ofPath("/proc/self/ns/net") orelse return peck_host_network;
        const own = h.net_id orelse return peck_host_network;
        if (own.eql(host)) return peck_host_network;
        if (h.egress) |px| if (!px.opts.public_only) return peck_old_network;
    }
    if (m.adopted.get(name)) |slot| if (slot) |px| if (!px.opts.public_only) return peck_old_network;
    if (m.net.runs.contains(name)) return peck_old_network;
    return null;
}

pub const unread_record = "the saved network of this instance cannot be read, so nothing was started in it; try again";
pub const unread_peck = "this instance's peck marker cannot be read, so nothing was started in it; try again";
pub const peck_open_network = "this server gives its sandboxes a network, and a peck must have none: set the default network to \"deny\" (security.network, or [instance.network] mode) and restart pelican";
pub const peck_host_network = "this peck shares the server's network; restart pelican, then run `pelican rm` and `pelican run`";
pub const peck_old_network = "this peck still has the network of an older config; restart pelican and try again";

/// `peck.allow` (the server checked ownership): add one domain to what the
/// Claude peck `name` may reach, live and for its later launches. Nothing is
/// restarted. No domain changes nothing. Answers the domains added so far.
pub fn allowPeck(m: *Modules, a: std.mem.Allocator, name: []const u8, domain: []const u8) be.Outcome([]const []const u8) {
    const R = []const []const u8;
    const oom = be.fail(R, protocol.code.internal, "out of memory");
    const damaged = "the peck's saved domain list is damaged; nothing was changed";
    if (domain.len == 0) {
        _ = m.st.get(name) catch return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "no instance '{s}'", .{name}) catch "no such instance");
        if (!isPeck(m, name)) return be.fail(R, protocol.code.invalid_state, std.fmt.allocPrint(a, "'{s}' is not a Claude peck", .{name}) catch "not a Claude peck");
        return .{ .ok = readGrants(m.data_fd, a, name) catch |e| switch (e) {
            error.OutOfMemory => return oom,
            error.BadGrants => return be.fail(R, protocol.code.internal, damaged),
        } };
    }
    const d = (peckDomain(a, domain) catch return oom) orelse return be.fail(R, protocol.code.bad_params, "give one site name, such as pypi.org (no https://, path, * or IP address)");
    _ = m.st.get(name) catch return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "no instance '{s}'", .{name}) catch "no such instance");
    if (!isPeck(m, name)) return be.fail(R, protocol.code.invalid_state, std.fmt.allocPrint(a, "'{s}' is not a Claude peck", .{name}) catch "not a Claude peck");
    if (peckRefusal(m, name)) |why| return be.fail(R, protocol.code.invalid_state, why);
    const owner = m.owners.get(name) orelse linux.geteuid();
    const n = netName(m, name);
    const ports = grantPorts(&m.cfg, n, owner) orelse {
        if (alreadyReaches(&m.cfg, n, owner, d)) return .{ .ok = &.{} };
        return be.fail(R, protocol.code.permission_denied, "the server's network config decides what this peck reaches; it does not take added domains");
    };
    const no_netns = "this host gave the peck no network of its own, so no domain can be allowed";
    if (m.net_fallback.contains(name)) return be.fail(R, protocol.code.unsupported, no_netns);
    const have = readGrants(m.data_fd, a, name) catch |e| switch (e) {
        error.OutOfMemory => return oom,
        error.BadGrants => return be.fail(R, protocol.code.internal, damaged),
    };
    var list = have;
    if (!containsDomain(have, d)) {
        if (have.len >= max_grants) return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "a peck can allow at most {d} domains", .{max_grants}) catch "too many domains");
        list = std.mem.concat(a, []const u8, &.{ have, &.{d} }) catch return oom;
    }

    // The running peck, if any. Everything that can fail happens before the
    // running proxy changes; a proxy started here is stopped if saving fails.
    const holder = m.procs.getPtr(name);
    const running: ?*egress.Proxy = if (holder) |h| h.egress else if (m.adopted.get(name)) |px|
        px orelse return be.fail(R, protocol.code.invalid_state, "cannot reach the running peck's network after the daemon restart; hibernate and resume it, then allow again")
    else
        null;
    // A proxy the config gave it is left alone.
    const ours: ?*egress.Proxy = if (running) |px| (if (px.opts.public_only) px else null) else null;
    var next: ?egress.proxy.AllowList = if (ours != null) (egress.proxy.AllowList.init(m.gpa, list) catch return oom) else null;
    defer if (next) |*x| x.arena.deinit();
    var fresh: ?*egress.Proxy = null;
    defer if (fresh) |px| px.stop();
    if (holder) |h| if (h.egress == null) {
        fresh = startGrantProxy(m, name, h.child.pid, h.net_id, list, ports) catch |e| switch (e) {
            error.NoOwnNetns => return be.fail(R, protocol.code.unsupported, no_netns),
            else => return be.fail(R, protocol.code.internal, std.fmt.allocPrint(a, "cannot start the peck's proxy ({s}); nothing was changed", .{@errorName(e)}) catch "cannot start the peck's proxy"),
        };
    };
    writeGrants(m, a, name, list) catch |e|
        return be.fail(R, protocol.code.internal, std.fmt.allocPrint(a, "cannot save the peck's domain list ({s}); nothing was changed", .{@errorName(e)}) catch "cannot save the domain list");
    if (ours) |px| {
        px.swapAllow(next.?);
        next = null;
    }
    if (fresh) |px| {
        holder.?.egress = px;
        fresh = null;
    }
    return .{ .ok = list };
}

// ---------------------------------------------------------------- port forwards

/// A non-blocking listener on this host's loopback only; `port` 0 picks one.
pub fn listenLoopback(port: *u16) !i32 {
    return listenTcp(.{ 127, 0, 0, 1 }, port);
}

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
    // A restored forward asks for its old local port; if something took it
    // meanwhile, any free one (`port list` shows the address).
    const fd = listenTcp(f.bind, &f.lport) catch blk: {
        if (f.lport == 0) return error.BindFailed;
        f.lport = 0;
        break :blk try listenTcp(f.bind, &f.lport);
    };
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

/// The instance's port forwards survive a daemon restart: kept beside its
/// network record as `instances/<n>/ports` (0600: it holds the tokens), one
/// line per forward `port auth token bind lport owner`.
pub const ports_file = "ports";
const ports_header = "pelican_ports=1\n";

fn encodeFwds(a: std.mem.Allocator, fwds: []const PortFwd, instance: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, ports_header);
    for (fwds) |f| if (std.mem.eql(u8, f.instance, instance)) {
        const tok: []const u8 = if (f.auth == .token) &f.token else "-";
        try out.print(a, "{d} {s} {s} {d}.{d}.{d}.{d} {d} {d}\n", .{ f.port, @tagName(f.auth), tok, f.bind[0], f.bind[1], f.bind[2], f.bind[3], f.lport, f.owner });
    };
    return out.items;
}

/// One forward line (instance name supplied by the caller); null = bad.
fn parseFwdLine(line: []const u8, instance: []u8) ?PortFwd {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    const port = std.fmt.parseInt(u16, it.next() orelse return null, 10) catch return null;
    const auth = std.meta.stringToEnum(Auth, it.next() orelse return null) orelse return null;
    const tok = it.next() orelse return null;
    var f: PortFwd = .{ .instance = instance, .port = port, .auth = auth, .token = @splat('0'), .owner = 0, .bind = .{ 127, 0, 0, 1 }, .lport = 0 };
    if (port == 0) return null;
    if (auth == .token) {
        if (tok.len != relay.token_hex_len) return null;
        @memcpy(&f.token, tok);
    }
    const ip = std.Io.net.IpAddress.parse(it.next() orelse return null, 0) catch return null;
    switch (ip) {
        .ip4 => |x| f.bind = x.bytes,
        .ip6 => return null,
    }
    f.lport = std.fmt.parseInt(u16, it.next() orelse return null, 10) catch return null;
    f.owner = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    if (it.next() != null) return null;
    return f;
}

fn saveFwds(m: *Modules, instance: []const u8) void {
    var pb: [160]u8 = undefined;
    var tb: [170]u8 = undefined;
    const fin = std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ ports_file, .{instance}) catch return;
    const tmp = std.fmt.bufPrintZ(&tb, "instances/{s}/" ++ ports_file ++ ".tmp", .{instance}) catch return;
    var ar = std.heap.ArenaAllocator.init(m.gpa);
    defer ar.deinit();
    var any = false;
    for (m.net.fwds.items) |f| if (std.mem.eql(u8, f.instance, instance)) {
        any = true;
    };
    if (!any) {
        _ = linux.unlinkat(m.data_fd, fin, 0);
        return;
    }
    const blob = encodeFwds(ar.allocator(), m.net.fwds.items, instance) catch return;
    @import("turn.zig").writeFileAtomic(m, tmp, fin, blob) catch |e|
        m.say("net: {s}: port forwards not saved ({s}); they will not survive a daemon restart", .{ instance, @errorName(e) });
}

/// Daemon start: take back every instance's saved port forwards. They are
/// listed at once and listen again when the instance's program (or anchor)
/// runs, the same way as after a hibernate; the token and local port are
/// the ones the client was given.
pub fn restoreForwards(m: *Modules, a: std.mem.Allocator) void {
    const ids = m.st.reg.list(a) catch return;
    for (ids) |id| {
        var pb: [160]u8 = undefined;
        const rel = std.fmt.bufPrintZ(&pb, "instances/{s}/" ++ ports_file, .{id}) catch continue;
        const r = fsx.openat2(m.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
        if (linux.errno(r) != .SUCCESS) continue;
        const fd: i32 = @intCast(r);
        defer fsx.closeFd(fd);
        const buf = a.alloc(u8, 64 * 1024) catch return;
        var n: usize = 0;
        while (n < buf.len) {
            const k = linux.read(fd, buf[n..].ptr, buf.len - n);
            if (linux.errno(k) == .INTR) continue;
            if (linux.errno(k) != .SUCCESS or k == 0) break;
            n += k;
        }
        var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
        if (!std.mem.eql(u8, (lines.next() orelse ""), std.mem.trimEnd(u8, ports_header, "\n"))) continue;
        var kept: u32 = 0;
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            if (m.net.fwds.items.len >= m.cfg.net.ops.max_forwards or kept >= m.cfg.net.ports.max) break;
            const inst = m.gpa.dupe(u8, id) catch return;
            const f = parseFwdLine(line, inst) orelse {
                m.gpa.free(inst);
                continue;
            };
            // The same forward twice (a hand-edited file) is one.
            const dup = for (m.net.fwds.items) |x| {
                if (std.mem.eql(u8, x.instance, id) and x.port == f.port) break true;
            } else false;
            if (dup) {
                m.gpa.free(inst);
                continue;
            }
            m.net.fwds.append(m.gpa, f) catch {
                m.gpa.free(inst);
                return;
            };
            kept += 1;
        }
        if (kept > 0) m.say("net: {s}: {d} port forward(s) restored (listening again when it runs)", .{ id, kept });
    }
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
                const inst_name = a.dupe(u8, f.instance) catch "";
                m.gpa.free(f.instance);
                _ = m.net.fwds.swapRemove(i);
                if (inst_name.len > 0) saveFwds(m, inst_name);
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
            saveFwds(m, req.instance);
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

test "unixBindRefusal: only the instance's own dirs; any host bind refuses, nothing is walked" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const own = "/var/lib/pelican/instances/u1";
    const mine = [_]isolation.Bind{
        .{ .src = own ++ "/agent", .src_fd = -1, .dst = "home/agent", .writable = true },
        .{ .src = own ++ "/hosts", .src_fd = -1, .dst = "etc/hosts", .file = true },
    };
    try testing.expect(unixBindRefusal(a, &mine, own, null) == null);
    // A host tool dir (even read-only, even empty today) refuses by path.
    const with_host = [_]isolation.Bind{ mine[0], .{ .src = "/opt/tools", .src_fd = -1, .dst = "opt/tools" } };
    const why = unixBindRefusal(a, &with_host, own, null) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, why, "/opt/tools") != null);
    try testing.expect(std.mem.indexOf(u8, why, "sealed images") != null);
    // A sibling dir sharing the prefix is not "own".
    const sib = [_]isolation.Bind{.{ .src = own ++ "x/agent", .src_fd = -1, .dst = "home/agent" }};
    try testing.expect(unixBindRefusal(a, &sib, own, null) != null);
}

test "unixBindRefusal: exempts exactly the daemon's own executable file (dx-net-r3)" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const own = "/var/lib/pelican/instances/u1";
    const efd: i32 = blk: {
        const r = linux.open("/proc/self/exe", .{ .PATH = true, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) return error.SkipZigTest;
        break :blk @intCast(r);
    };
    defer fsx.closeFd(efd);
    const exe = selfExeStat() orelse return error.SkipZigTest;
    const euid = linux.geteuid();
    const exe_ok = (exe.uid == 0 or exe.uid == euid) and exe.mode & 0o022 == 0;
    const mk = struct {
        fn b(fd: i32, file: bool, w: bool) isolation.Bind {
            return .{ .src = "/usr/local/bin/pelican", .src_fd = fd, .dst = "pelican-anchor", .file = file, .writable = w };
        }
    }.b;
    // The verified executable binds (when this test binary itself is trusted).
    try testing.expectEqual(exe_ok, unixBindRefusal(a, &.{mk(efd, true, false)}, own, exe) == null);
    // No pin of the daemon exe known: refused.
    try testing.expect(unixBindRefusal(a, &.{mk(efd, true, false)}, own, null) != null);
    // Not flagged as a file, or writable: refused.
    try testing.expect(unixBindRefusal(a, &.{mk(efd, false, false)}, own, exe) != null);
    try testing.expect(unixBindRefusal(a, &.{mk(efd, true, true)}, own, exe) != null);
    // A different file (same flags) or a directory: refused.
    const ofd: i32 = blk: {
        const r = linux.open("/bin/sh", .{ .PATH = true, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) return error.SkipZigTest;
        break :blk @intCast(r);
    };
    defer fsx.closeFd(ofd);
    try testing.expect(unixBindRefusal(a, &.{mk(ofd, true, false)}, own, exe) != null);
    const dfd: i32 = blk: {
        const r = linux.open("/usr", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) return error.SkipZigTest;
        break :blk @intCast(r);
    };
    defer fsx.closeFd(dfd);
    const dst = fsx.fstat(dfd) catch return error.SkipZigTest;
    try testing.expect(unixBindRefusal(a, &.{mk(dfd, true, false)}, own, dst) != null);
    // A world-writable stand-in for the exe: refused.
    var pb: [64]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/tmp/pelican-dxr3-{d}", .{linux.getpid()}) catch unreachable;
    const cfd_r = linux.open(path.ptr, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(cfd_r) == .SUCCESS) {
        const cfd: i32 = @intCast(cfd_r);
        defer {
            fsx.closeFd(cfd);
            _ = linux.unlink(path.ptr);
        }
        _ = linux.fchmod(cfd, 0o666);
        const cst = fsx.fstat(cfd) catch return error.SkipZigTest;
        try testing.expect(unixBindRefusal(a, &.{mk(cfd, true, false)}, own, cst) != null);
        _ = linux.fchmod(cfd, 0o755);
        const cst2 = fsx.fstat(cfd) catch return error.SkipZigTest;
        try testing.expect(unixBindRefusal(a, &.{mk(cfd, true, false)}, own, cst2) == null);
    }
}

test "resolveSpawn: the default is recorded as default; owners are checked on the network asked for" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var cfg: config.Config = .{};
    const nets = [_]NetDef{.{ .name = "mine", .outbound = .none, .owners = &.{0}, .set = true }};
    cfg.net.networks = &nets;
    // Explicit default, and no --network: both recorded as "default".
    for ([_]?[]const u8{ "default", null }) |asked| switch (resolveSpawn(&cfg, .full, a, asked, 1000)) {
        .ok => |n| try testing.expectEqualStrings("default", n),
        .refuse => return error.TestUnexpectedResult,
    };
    // Owners apply (uid 1000 is not on the list; 0 is).
    switch (resolveSpawn(&cfg, .full, a, "mine", 1000)) {
        .ok => return error.TestUnexpectedResult,
        .refuse => |why| try testing.expect(std.mem.indexOf(u8, why, "owners") != null),
    }
    switch (resolveSpawn(&cfg, .full, a, "mine", 0)) {
        .ok => |n| try testing.expectEqualStrings("mine", n),
        .refuse => return error.TestUnexpectedResult,
    }
    // At launch: a named policy whose owners exclude the owner is deny.
    try testing.expectEqual(defaultPolicy(&cfg).mode, effectivePolicy(&cfg, "default", 1000).mode);
    try testing.expectEqual(Mode.deny, effectivePolicy(&cfg, "mine", 1000).mode);
    try testing.expectEqual(Outbound.none, effectivePolicy(&cfg, "mine", 0).outbound);
    try testing.expectEqual(Mode.isolated, effectivePolicy(&cfg, "mine", 0).mode);
}

test "p6-fix: port forwards round-trip through the ports file text" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var t1: [relay.token_hex_len]u8 = undefined;
    @memset(&t1, 'a');
    var n1 = "db".*;
    var n2 = "other".*;
    const fw = [_]PortFwd{
        .{ .instance = &n1, .port = 5432, .auth = .token, .token = t1, .owner = 1001, .bind = .{ 127, 0, 0, 1 }, .lport = 41000 },
        .{ .instance = &n1, .port = 8080, .auth = .private, .token = @splat('0'), .owner = 1001, .bind = .{ 127, 0, 0, 1 }, .lport = 41001 },
        .{ .instance = &n2, .port = 22, .auth = .private, .token = @splat('0'), .owner = 0, .bind = .{ 127, 0, 0, 1 }, .lport = 1 },
    };
    const text = try encodeFwds(a, &fw, "db");
    try std.testing.expect(std.mem.startsWith(u8, text, ports_header));
    var lines = std.mem.splitScalar(u8, text[ports_header.len..], '\n');
    var nm = "db".*;
    const f0 = parseFwdLine(lines.next().?, &nm).?;
    try std.testing.expectEqual(@as(u16, 5432), f0.port);
    try std.testing.expectEqual(@as(u16, 41000), f0.lport);
    try std.testing.expectEqualSlices(u8, &t1, &f0.token);
    try std.testing.expectEqual(@as(u32, 1001), f0.owner);
    const f1 = parseFwdLine(lines.next().?, &nm).?;
    try std.testing.expect(f1.auth == .private);
    try std.testing.expectEqualStrings("", lines.next().?); // the other instance's line is not here
    try std.testing.expect(parseFwdLine("0 token x 127.0.0.1 1 1", &nm) == null);
    try std.testing.expect(parseFwdLine("22 token short 127.0.0.1 1 1", &nm) == null);
    try std.testing.expect(parseFwdLine("22 private - ::1 1 1", &nm) == null);
    try std.testing.expect(parseFwdLine("22 private - 127.0.0.1 1 1 extra", &nm) == null);
}

test "a network record that cannot be used means deny, never the operator default" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const modules = @import("modules.zig");
    const m = try modules.testModules(a, "[security]\nnetwork = \"host\"\n", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    try std.testing.expect(m.backend().spawn(a, .{ .name = "w" }) == .ok);
    const cwd = std.Io.Dir.cwd();
    const path = try std.fs.path.join(a, &.{ m.paths.data_dir, "instances", "w", record_file });

    // No record: the operator default.
    forget(m, "w");
    cwd.deleteFile(std.testing.io, path) catch {};
    try std.testing.expectEqual(.host, policyOf(m, "w").mode);

    for ([_][]const u8{ "", "Not A Name", "x" ** 80 }) |bad| {
        forget(m, "w");
        try cwd.writeFile(std.testing.io, .{ .sub_path = path, .data = bad });
        try std.testing.expectEqual(.deny, policyOf(m, "w").mode);
    }
    // Unreadable: a directory where the file should be.
    try cwd.deleteFile(std.testing.io, path);
    try cwd.createDirPath(std.testing.io, path);
    forget(m, "w");
    try std.testing.expectEqual(.deny, policyOf(m, "w").mode);
    try cwd.deleteDir(std.testing.io, path);
    // It cannot even be opened: a symlink, here to a record that reads well.
    const other = try std.fs.path.join(a, &.{ m.paths.data_dir, "instances", "w", "elsewhere" });
    try cwd.writeFile(std.testing.io, .{ .sub_path = other, .data = "default" });
    try cwd.symLink(std.testing.io, "elsewhere", path, .{});
    forget(m, "w");
    try std.testing.expectEqual(.deny, policyOf(m, "w").mode);
    try cwd.deleteFile(std.testing.io, path);

    // No memory for the cache: deny, and nothing stack-backed comes back.
    try cwd.writeFile(std.testing.io, .{ .sub_path = path, .data = "default" });
    forget(m, "w");
    for (0..3) |at| {
        // An empty map, so the third allocation is its first growth.
        forget(m, "w");
        m.net.names.clearAndFree(m.gpa);
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = at });
        const gpa = m.gpa;
        m.gpa = failing.allocator();
        const mode = policyOf(m, "w").mode;
        const cached = m.net.names.get("w") != null;
        m.gpa = gpa;
        try std.testing.expectEqual(.deny, mode);
        try std.testing.expect(!cached);
    }
}

test "a launch takes its network from one read, and a record that cannot be read refuses it" {
    const modules = @import("modules.zig");
    const turn = @import("turn.zig");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "[security]\nnetwork = \"deny\"\n[networks.open]\noutbound = \"public\"\n", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);

    // Each record names an open network; a failed read would answer "deny".
    for ([_][]const u8{ "peck-x", "plain" }) |n| {
        try testing.expect(m.backend().spawn(a, .{ .name = n }) == .ok);
        const path = try std.fs.path.join(a, &.{ m.paths.data_dir, "instances", n, record_file });
        try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = path, .data = "open" });
        forget(m, n);
    }
    try testing.expect(turn.writeMarker(m, "peck-x", peck_file, "", true));
    m.rung = .full;

    for ([_][]const u8{ "peck-x", "plain" }) |n| {
        // One failed read: the whole launch is refused, not run as "deny".
        m.net.fail_reads = 1;
        try testing.expectError(error.PeckRefused, m.peckGate(n));
        try testing.expectEqualStrings(unread_record, m.launchDiag());
    }
    // A later launch reads again. Nothing reads the record after its gate, so
    // a read that would now fail changes no decision.
    try m.peckGate("plain");
    m.net.fail_reads = 1;
    try testing.expect(wantProxy(m, "plain", .full));
    try testing.expect(ownNetns(m, "plain"));
    try testing.expect(isolatedNet(m, "plain", .full));
    try testing.expect(!isDeny(m, "plain"));
    try testing.expectEqual(1, m.net.fail_reads);
    m.net.fail_reads = 0;
    try testing.expectError(error.PeckRefused, m.peckGate("peck-x"));
    try testing.expectEqualStrings(peck_open_network, m.launchDiag());

    // A program's launch decides things before it reaches the namespace: its
    // first read is the gate too.
    m.rung = null;
    m.net.fail_reads = 1;
    const refused = m.backend().spawn(a, .{ .name = "run", .argv = &.{"/bin/true"} });
    try testing.expect(std.mem.indexOf(u8, refused.fail.message, unread_record) != null);
    // A rolled-back spawn leaves no read behind for the next one of its name.
    try testing.expect(m.backend().spawn(a, .{ .name = "run", .argv = &.{"/bin/true"} }) == .fail);
    try testing.expect(!m.net.names.contains("run"));
}

// `hasMarker` answers false when the lookup itself fails, so one failed
// lookup must not read as "not a peck": that would launch a peck without its
// peck checks.
test "pecks: a marker that cannot be looked for refuses the launch" {
    const modules = @import("modules.zig");
    const turn = @import("turn.zig");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);

    for ([_][]const u8{ "peck-x", "plain" }) |n| {
        try testing.expect(m.backend().spawn(a, .{ .name = n }) == .ok);
        // Each record reads once here, and stays cached: below, only the
        // marker is looked for.
        try testing.expect(!std.mem.eql(u8, netName(m, n), unusable_network));
    }
    try testing.expect(turn.writeMarker(m, "peck-x", peck_file, "", true));
    m.cfg.security.network = .deny;
    m.rung = .full;
    try m.peckGate("peck-x");

    // The marker's parent is made unusable: a plain file sits where the
    // instance's directory was, so lstat of `instances/<n>/peck` is ENOTDIR.
    for ([_][]const u8{ "peck-x", "plain" }) |n| {
        const dir = try std.fs.path.join(a, &.{ m.paths.data_dir, "instances", n });
        try std.Io.Dir.cwd().deleteTree(testing.io, dir);
        try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = dir, .data = "" });
        try testing.expectError(error.PeckRefused, m.peckGate(n));
        try testing.expectEqualStrings(unread_peck, m.launchDiag());
    }
    // An instance that is not there stays what it was: not a peck.
    try testing.expect(peckRefusal(m, "nobody") == null);
}

test "pecks live: allow takes one DNS domain, lowercased" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("example.com", (try peckDomain(a, "Example.COM.")).?);
    try std.testing.expectEqualStrings("a-1.b.co", (try peckDomain(a, "a-1.b.co")).?);
    for ([_][]const u8{
        "",          "example.com..",   "com",          "localhost",    "a.localhost",
        "*.a.com",   "*",               "127.0.0.1",    "127.1",        "127.0.0.0x1",
        "::1",       "[::1]",           "http://a.com", "a.com/x",      "a.com:443",
        "u@a.com",   "a b.com",         " a.com",       "-a.com",       "a..com",
        "a.com\n",   "a.com\nb.com",
    }) |bad| try std.testing.expect((try peckDomain(a, bad)) == null);
}

test "pecks live: grants persist; a damaged list grants nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try tmp.dir.createDirPath(std.testing.io, "instances/peck-x");
    // writeFileAtomic only reads data_fd.
    const m = try a.create(Modules);
    m.data_fd = tmp.dir.handle;

    try std.testing.expectEqual(@as(usize, 0), (try readGrants(m.data_fd, a, "peck-x")).len);
    try writeGrants(m, a, "peck-x", &.{ "example.com", "github.com" });
    const got = try readGrants(m.data_fd, a, "peck-x");
    try std.testing.expectEqual(@as(usize, 2), got.len);
    try std.testing.expectEqualStrings("example.com", got[0]);
    try std.testing.expectEqualStrings("github.com", got[1]);

    for ([_][]const u8{ "*\n", "example.com\nExample.org\n", "a.com\na.com\n", "a.com", "a.com\n\n", "10.0.0.1\n" }) |bad| {
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "instances/peck-x/" ++ grants_file, .data = bad });
        try std.testing.expectError(error.BadGrants, readGrants(m.data_fd, a, "peck-x"));
    }
    try tmp.dir.deleteFile(std.testing.io, "instances/peck-x/" ++ grants_file);
    try tmp.dir.symLink(std.testing.io, "/etc/hostname", "instances/peck-x/" ++ grants_file, .{});
    try std.testing.expectError(error.BadGrants, readGrants(m.data_fd, a, "peck-x"));
}

test "pecks live: only the default deny network takes grants" {
    // The dispatch that calls allowPeck may not be wired yet: analyze it here.
    _ = &allowPeck;
    var cfg: config.Config = .{};
    cfg.security.network = .deny;
    try std.testing.expectEqualSlices(u16, &.{443}, grantPorts(&cfg, "", 1000).?);
    try std.testing.expectEqualSlices(u16, &.{443}, grantPorts(&cfg, "default", 1000).?);
    try std.testing.expect(grantPorts(&cfg, "other", 1000) == null);
    try std.testing.expect(!alreadyReaches(&cfg, "", 1000, "example.com"));
    cfg.security.network = .allow;
    try std.testing.expect(grantPorts(&cfg, "", 1000) == null);
    try std.testing.expect(alreadyReaches(&cfg, "", 1000, "example.com"));
    cfg.security.egress_allow = &.{"github.com"};
    try std.testing.expect(alreadyReaches(&cfg, "", 1000, "github.com"));
    try std.testing.expect(!alreadyReaches(&cfg, "", 1000, "example.com"));
}

test "pecks: one answer to 'is a peck', and one network check on every way in" {
    const modules = @import("modules.zig");
    const turn = @import("turn.zig");
    const session = @import("session.zig");
    const proc = @import("proc.zig");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);

    // Only what `peck open` spawns is born a peck.
    try testing.expect(spawnsPeck("peck-x", "host", "claude"));
    try testing.expect(!spawnsPeck("web", "host", "claude"));
    try testing.expect(!spawnsPeck("peck-x", "agent", "claude"));
    try testing.expect(!spawnsPeck("peck-x", "host", null));

    for ([_][]const u8{ "peck-x", "plain" }) |n| {
        try testing.expect(m.backend().spawn(a, .{ .name = n }) == .ok);
        try session.write(m, a, n, "default", .{ .kind = "claude" });
    }
    try testing.expect(turn.writeMarker(m, "peck-x", peck_file, "", true));
    m.cfg.security.network = .deny;
    m.rung = .full;
    // A plain Claude instance on the locked network takes no peck grants.
    try testing.expectEqualStrings("'plain' is not a Claude peck", allowPeck(m, a, "plain", "example.com").fail.message);
    // Closing its sessions does not make a peck stop being one.
    try testing.expect(try session.remove(m, "peck-x", "default"));
    try testing.expect(isPeck(m, "peck-x"));
    try m.peckGate("peck-x");

    m.cfg.security.network = .host;
    try m.peckGate("plain");
    try testing.expectError(error.PeckRefused, m.peckGate("peck-x"));
    try testing.expectError(error.PeckRefused, m.ensureHolder(a, "peck-x"));
    try testing.expectError(error.PeckRefused, m.launchWith(a, "peck-x", "host", null, .{ .argv = &.{"/bin/true"}, .env = &.{}, .cwd = "/" }, .devnull, .{}));
    try testing.expectEqualStrings(peck_open_network, allowPeck(m, a, "peck-x", "example.com").fail.message);
    // A turn, as the queue dispatches it.
    const b = m.backend();
    const who: be.Caller = .{ .uid = linux.geteuid(), .gid = linux.getegid() };
    try testing.expectEqualStrings(peck_open_network, b.turn(a, who, .{ .name = "peck-x", .prompt = "hi" }).fail.message);
    // `peck live`, which may only reconnect and so start nothing.
    const live = b.vt.proc_start.?(b.ptr, a, who, "peck-x", .{ .name = "claude", .argv = &.{}, .pty = .{ .rows = 24, .cols = 80 }, .agent = true });
    try testing.expectEqualStrings(peck_open_network, live.fail.message);
    // An automatic restart: refused once, then it stays stopped.
    const inst = proc.instFor(m, "peck-x").?;
    const e = try m.gpa.create(proc.Entry);
    e.* = .{ .name = undefined, .kind = .service, .argv = &.{}, .env = &.{}, .cwd = "/workspace", .restart = .always, .arena = .init(m.gpa), .exited = true, .restart_at = 1 };
    e.name = try e.arena.allocator().dupe(u8, "web");
    try inst.list.append(m.gpa, e);
    _ = proc.pump(m, a);
    try testing.expectEqual(@as(i64, 0), e.restart_at);
    try testing.expect(e.exited);
}

// The launch gate keeps a peck from ever getting any of these, so each is put
// there by hand: they are what refuses a running one if a launch slips past.
test "pecks: a running peck with a network other than a locked one is refused" {
    const modules = @import("modules.zig");
    const turn = @import("turn.zig");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try modules.testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer modules.dropTestModules(m);
    try testing.expect(m.backend().spawn(a, .{ .name = "peck-x" }) == .ok);
    try testing.expect(turn.writeMarker(m, "peck-x", peck_file, "", true));
    m.cfg.security.network = .deny;
    m.rung = .full;

    const host = egress.proxy.NsId.ofPath("/proc/self/ns/net").?;
    var own = host;
    own.ino +%= 1;
    // Only `opts.public_only` of a proxy is read.
    var open: egress.Proxy = undefined;
    open.opts = .{ .public_only = false };

    {
        // Its holder: only `egress` and `net_id` are read.
        const h = (try m.procs.getOrPut(m.gpa, "peck-x")).value_ptr;
        defer _ = m.procs.remove("peck-x");
        h.egress = null;
        h.net_id = own;
        try testing.expect(peckRefusal(m, "peck-x") == null);
        h.net_id = host;
        try testing.expectEqualStrings(peck_host_network, peckRefusal(m, "peck-x") orelse "allowed");
        h.net_id = null; // Its namespace could not be read at launch.
        try testing.expectEqualStrings(peck_host_network, peckRefusal(m, "peck-x") orelse "allowed");
        h.net_id = own;
        h.egress = &open;
        try testing.expectEqualStrings(peck_old_network, peckRefusal(m, "peck-x") orelse "allowed");
    }
    {
        try m.adopted.put(m.gpa, "peck-x", &open);
        defer _ = m.adopted.remove("peck-x");
        try testing.expectEqualStrings(peck_old_network, peckRefusal(m, "peck-x") orelse "allowed");
    }
    {
        // Only its presence is read.
        try m.net.runs.put(m.gpa, "peck-x", undefined);
        defer _ = m.net.runs.remove("peck-x");
        try testing.expectEqualStrings(peck_old_network, peckRefusal(m, "peck-x") orelse "allowed");
    }
    try testing.expect(peckRefusal(m, "peck-x") == null);
}
