//! dx-net config (ADR 0002 §6): `[networks.<name>]` named network policies,
//! `[instance.network]` (the default policy, same keys), `[instance.ports]`
//! (authenticated port forwarding) and `[network]` (operator caps). Parsed
//! here so config/root.zig keeps one small hunk.
//!
//! A network policy:
//!   mode         = "isolated" | "deny" | "host"   (host: [instance.network] only)
//!   outbound     = "public" | "allowlist" | "none" (alias: egress)
//!   allow        = ["github.com", "*.npmjs.org"]  (outbound = "allowlist")
//!   ports        = [443, 80]   CONNECT ports (alias: allowed_ports); default [443];
//!                              [] = no CONNECT port at all
//!   forward      = ["db.example:5432"] explicit TCP endpoints relayed into the netns
//!   unix_sockets = false       AF_UNIX inside the instance (full rung only)
//!   project      = false       instances of one owner on it reach each other by name
//!   expose       = [8000]      ports each member offers its project peers
//!   owners       = [1000]      uids that may select it at spawn (default: any
//!                              authorized spawner)
//!
//! The name "default" is reserved: `network = "default"` (spawn or profile)
//! means the default policy ([instance.network], else the legacy
//! [security] keys) without any table.
const std = @import("std");
const toml = @import("toml.zig");
const egress_policy = @import("../egress/policy.zig");

pub const Mode = enum { isolated, deny, host };
pub const Outbound = enum { public, allowlist, none };

pub const max_list = 64;

pub const NetworkDef = struct {
    /// "" = [instance.network].
    name: []const u8 = "",
    mode: Mode = .isolated,
    outbound: Outbound = .public,
    allow: []const []const u8 = &.{},
    /// CONNECT destination ports; a defined network defaults to [443] and
    /// `ports = []` allows none (only the v0.2 legacy policy allows any
    /// port, and it has no NetworkDef).
    ports: []const u16 = &default_ports,
    forward: []const []const u8 = &.{},
    unix_sockets: bool = false,
    project: bool = false,
    expose: []const u16 = &.{},
    /// Uids that may select this network at spawn; empty = any authorized
    /// spawner. (Profiles carry it to whoever spawns from them.)
    owners: []const u32 = &.{},
    /// Keys actually set (so [instance.network] can be told from absent).
    set: bool = false,
};

pub const default_ports = [_]u16{443};

/// `[instance.ports]`: daemon-side listeners forwarding to instance ports.
pub const InstancePorts = struct {
    /// Address the authenticated listeners bind (port chosen by the kernel).
    /// "private" forwards always bind loopback (the owner check needs it).
    bind: []const u8 = "127.0.0.1",
    /// Forwards per instance.
    max: u32 = 8,
    /// false: `port.forward` is refused.
    enabled: bool = true,
    /// A token forward on a non-loopback `bind` sends its token in
    /// cleartext over the network: refused unless this is true.
    insecure_bind: bool = false,
};

/// The reserved network name for the default policy.
pub const default_name = "default";

/// `[network]`: operator caps over all instances.
pub const Ops = struct {
    /// Port forwards (`pelican port`), all instances.
    max_forwards: u32 = 256,
    /// Project relays (member x peer x exposed port), all projects.
    max_project_links: u32 = 1024,
    /// Live relayed connections at once, all relays (authenticated or
    /// inside an instance; handshakes are counted apart).
    max_relay_connections: u32 = 512,
    /// Of those, at most this many for one owner's relays.
    max_relay_connections_per_owner: u32 = 128,
    /// Connections to token/private port forwards that have not
    /// authenticated yet, all forwards (a separate small pool, so
    /// unauthenticated clients never take the quota above).
    max_relay_handshakes: u32 = 64,
    /// Milliseconds an unauthenticated connection has to authenticate.
    relay_handshake_timeout_ms: u32 = 3000,
    /// Seconds without traffic before a relayed connection is closed.
    relay_idle_timeout_s: u32 = 300,
    /// New connections per second into one instance's namespace (each
    /// forks a short-lived setns helper); a token bucket with this burst.
    relay_dials_per_second: u32 = 20,
};

/// Everything dx-net reads from the config (one Config field, `net`).
pub const Net = struct {
    networks: []const NetworkDef = &.{},
    /// `[instance.network]`; `.set` false = absent (the legacy
    /// [security] network / egress_allow policy applies).
    default: NetworkDef = .{},
    ports: InstancePorts = .{},
    ops: Ops = .{},

    pub fn find(n: *const Net, name: []const u8) ?*const NetworkDef {
        for (n.networks) |*d| if (std.mem.eql(u8, d.name, name)) return d;
        return null;
    }
};

/// Whether `path` is a dx-net key at all.
pub fn owns(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "networks.") or std.mem.startsWith(u8, path, "instance.network.") or
        std.mem.startsWith(u8, path, "instance.ports.") or std.mem.startsWith(u8, path, "network.");
}

/// Collect the network tables of a document into `n` (before assigning keys).
pub fn collect(a: std.mem.Allocator, n: *Net, doc: toml.Doc) error{OutOfMemory}!void {
    var list: std.ArrayList(NetworkDef) = .empty;
    for (doc.tables) |tb| if (isNetTable(tb.path)) |name| {
        if (name.len == 0) {
            n.default.set = true;
            continue;
        }
        if (indexOf(list.items, name) == null) try list.append(a, .{ .name = name, .set = true });
    };
    for (doc.entries) |e| if (netEntry(e.path)) |ne| {
        if (ne.name.len == 0 or indexOf(list.items, ne.name) != null) continue;
        if (std.mem.indexOfScalar(u8, ne.name, '.') != null) continue;
        try list.append(a, .{ .name = ne.name, .set = true });
    };
    n.networks = list.items;
}

fn indexOf(items: []const NetworkDef, name: []const u8) ?usize {
    for (items, 0..) |d, i| if (std.mem.eql(u8, d.name, name)) return i;
    return null;
}

/// Assign one dx-net key (`owns(path)` was true).
pub fn assignPath(a: std.mem.Allocator, n: *Net, path: []const u8, v: toml.Value, want: *[]const u8) AssignError!void {
    if (portsEntry(path)) |f| return assignPorts(&n.ports, f, v, want);
    if (std.mem.startsWith(u8, path, "network.")) {
        const f = path["network.".len..];
        want.* = "a non-negative integer";
        inline for (std.meta.fields(Ops)) |ff| if (std.mem.eql(u8, f, ff.name)) {
            if (v != .int or v.int < 0 or v.int > 1_000_000) return error.Bad;
            @field(n.ops, ff.name) = @intCast(v.int);
            return;
        };
        return error.Unknown;
    }
    const ne = netEntry(path) orelse return error.Unknown;
    if (ne.name.len == 0) return assign(a, &n.default, ne.field, v, want);
    const i = indexOf(n.networks, ne.name) orelse return error.Unknown;
    return assign(a, @constCast(&n.networks[i]), ne.field, v, want);
}

/// All dx-net cross-field rules; `profile_networks` are the network names
/// profiles carry (they must name a [networks.<name>]).
pub fn problem(arena: std.mem.Allocator, n: *const Net, profile_networks: []const []const u8) error{OutOfMemory}!?Problem {
    if (n.networks.len > 256) return .{ .key = "networks", .msg = "at most 256 [networks.<name>] tables" };
    if (n.default.set) if (try defProblem(arena, n.default)) |p| return p;
    for (n.networks) |d| if (try defProblem(arena, d)) |p| return p;
    for (profile_networks) |pn| if (pn.len > 0 and !std.mem.eql(u8, pn, default_name) and n.find(pn) == null)
        return .{ .key = "profiles", .msg = try std.fmt.allocPrint(arena, "a profile names network '{s}', but there is no [networks.{s}] table", .{ pn, pn }) };
    if (n.ops.relay_idle_timeout_s == 0) return .{ .key = "network.relay_idle_timeout_s", .msg = "network.relay_idle_timeout_s must be at least 1" };
    if (n.ops.relay_handshake_timeout_ms < 100 or n.ops.relay_handshake_timeout_ms > 60_000) return .{ .key = "network.relay_handshake_timeout_ms", .msg = "network.relay_handshake_timeout_ms must be 100..60000" };
    if (n.ops.relay_dials_per_second == 0) return .{ .key = "network.relay_dials_per_second", .msg = "network.relay_dials_per_second must be at least 1" };
    if (n.ports.bind.len > 0) {
        _ = std.Io.net.IpAddress.parse(n.ports.bind, 0) catch
            return .{ .key = "instance.ports.bind", .msg = try std.fmt.allocPrint(arena, "instance.ports.bind = \"{s}\" is not a numeric IP address", .{n.ports.bind}) };
    }
    return null;
}

fn writePorts(w: *std.Io.Writer, ps: []const u16) std.Io.Writer.Error!void {
    try w.writeByte('[');
    for (ps, 0..) |p, i| try w.print("{s}{d}", .{ if (i > 0) ", " else "", p });
    try w.writeByte(']');
}

fn writeStrs(w: *std.Io.Writer, ss: []const []const u8) std.Io.Writer.Error!void {
    try w.writeByte('[');
    for (ss, 0..) |s, i| try w.print("{s}\"{s}\"", .{ if (i > 0) ", " else "", s });
    try w.writeByte(']');
}

fn writeDef(w: *std.Io.Writer, d: NetworkDef) std.Io.Writer.Error!void {
    if (d.name.len == 0) try w.writeAll("\n[instance.network]\n") else try w.print("\n[networks.{s}]\n", .{d.name});
    try w.print("mode = \"{s}\"\noutbound = \"{s}\"\nallow = ", .{ @tagName(d.mode), @tagName(d.outbound) });
    try writeStrs(w, d.allow);
    try w.writeAll("\nports = ");
    try writePorts(w, d.ports);
    try w.writeAll("\nforward = ");
    try writeStrs(w, d.forward);
    try w.print("\nunix_sockets = {}\nproject = {}\nexpose = ", .{ d.unix_sockets, d.project });
    try writePorts(w, d.expose);
    if (d.owners.len > 0) {
        try w.writeAll("\nowners = [");
        for (d.owners, 0..) |u, i| try w.print("{s}{d}", .{ if (i > 0) ", " else "", u });
        try w.writeByte(']');
    }
    try w.writeByte('\n');
}

/// The effective dx-net config as TOML (config show).
pub fn writeToml(n: *const Net, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.writeAll("\n[network]\n");
    inline for (std.meta.fields(Ops)) |ff| try w.print("{s} = {d}\n", .{ ff.name, @field(n.ops, ff.name) });
    try w.print("\n[instance.ports]\nbind = \"{s}\"\nmax = {d}\nenabled = {}\ninsecure_bind = {}\n", .{ n.ports.bind, n.ports.max, n.ports.enabled, n.ports.insecure_bind });
    if (n.default.set) try writeDef(w, n.default);
    for (n.networks) |d| try writeDef(w, d);
}

pub fn isNetTable(path: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, path, "instance.network")) return "";
    if (!std.mem.startsWith(u8, path, "networks.")) return null;
    const n = path["networks.".len..];
    if (n.len == 0 or std.mem.indexOfScalar(u8, n, '.') != null) return null;
    return n;
}

/// "networks.<name>.<key>" or "instance.network.<key>" -> name, key.
pub fn netEntry(path: []const u8) ?struct { name: []const u8, field: []const u8 } {
    if (std.mem.startsWith(u8, path, "instance.network.")) return .{ .name = "", .field = path["instance.network.".len..] };
    if (!std.mem.startsWith(u8, path, "networks.")) return null;
    const rest = path["networks.".len..];
    const d = std.mem.indexOfScalar(u8, rest, '.') orelse return null;
    if (d == 0) return null;
    return .{ .name = rest[0..d], .field = rest[d + 1 ..] };
}

pub fn portsEntry(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "instance.ports.")) return null;
    return path["instance.ports.".len..];
}

pub const AssignError = error{ OutOfMemory, Bad, Unknown };

fn parsePorts(a: std.mem.Allocator, v: toml.Value) AssignError![]const u16 {
    if (v != .string_array) return error.Bad;
    if (v.string_array.len > max_list) return error.Bad;
    const out = try a.alloc(u16, v.string_array.len);
    for (v.string_array, out) |s, *o| {
        const n = std.fmt.parseInt(u16, s, 10) catch return error.Bad;
        if (n == 0) return error.Bad;
        o.* = n;
    }
    return out;
}

/// Assign one key of a network table. `want` says what was expected on Bad.
pub fn assign(a: std.mem.Allocator, d: *NetworkDef, field: []const u8, v: toml.Value, want: *[]const u8) AssignError!void {
    d.set = true;
    if (std.mem.eql(u8, field, "mode")) {
        want.* = "\"isolated\", \"deny\" or \"host\"";
        if (v != .string) return error.Bad;
        // v0.2 spelling: allow = isolated.
        if (std.mem.eql(u8, v.string, "allow")) {
            d.mode = .isolated;
            return;
        }
        d.mode = std.meta.stringToEnum(Mode, v.string) orelse return error.Bad;
    } else if (std.mem.eql(u8, field, "outbound") or std.mem.eql(u8, field, "egress")) {
        want.* = "\"public\", \"allowlist\" or \"none\"";
        if (v != .string) return error.Bad;
        d.outbound = std.meta.stringToEnum(Outbound, v.string) orelse return error.Bad;
    } else if (std.mem.eql(u8, field, "allow") or std.mem.eql(u8, field, "forward")) {
        want.* = "an array of at most 64 strings";
        if (v != .string_array or v.string_array.len > max_list) return error.Bad;
        if (field[0] == 'a') d.allow = v.string_array else d.forward = v.string_array;
    } else if (std.mem.eql(u8, field, "ports") or std.mem.eql(u8, field, "allowed_ports") or std.mem.eql(u8, field, "expose")) {
        want.* = "an array of at most 64 ports (1..65535)";
        const p = try parsePorts(a, v);
        if (field[0] == 'e') d.expose = p else d.ports = p;
    } else if (std.mem.eql(u8, field, "owners")) {
        want.* = "an array of at most 64 uids";
        if (v != .string_array or v.string_array.len > max_list) return error.Bad;
        const out = try a.alloc(u32, v.string_array.len);
        for (v.string_array, out) |s, *o| o.* = std.fmt.parseInt(u32, s, 10) catch return error.Bad;
        d.owners = out;
    } else if (std.mem.eql(u8, field, "unix_sockets") or std.mem.eql(u8, field, "project")) {
        want.* = "true or false";
        if (v != .boolean) return error.Bad;
        if (field[0] == 'u') d.unix_sockets = v.boolean else d.project = v.boolean;
    } else return error.Unknown;
}

pub fn assignPorts(p: *InstancePorts, field: []const u8, v: toml.Value, want: *[]const u8) AssignError!void {
    if (std.mem.eql(u8, field, "bind")) {
        want.* = "an IP address string";
        if (v != .string) return error.Bad;
        p.bind = v.string;
    } else if (std.mem.eql(u8, field, "max")) {
        want.* = "an integer 0..1024";
        if (v != .int or v.int < 0 or v.int > 1024) return error.Bad;
        p.max = @intCast(v.int);
    } else if (std.mem.eql(u8, field, "enabled") or std.mem.eql(u8, field, "insecure_bind")) {
        want.* = "true or false";
        if (v != .boolean) return error.Bad;
        if (field[0] == 'e') p.enabled = v.boolean else p.insecure_bind = v.boolean;
    } else return error.Unknown;
}

pub const known_keys = "mode, outbound (egress), allow, ports (allowed_ports), forward, unix_sockets, project, expose, owners";

/// A forward endpoint "host:port" / "[v6]:port".
pub const Endpoint = struct { host: []const u8, port: u16 };

pub fn parseEndpoint(s: []const u8) ?Endpoint {
    if (s.len == 0 or s.len > egress_policy.max_host + 8) return null;
    var host: []const u8 = undefined;
    var port_s: []const u8 = undefined;
    if (s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        if (close + 1 >= s.len or s[close + 1] != ':') return null;
        host = s[1..close];
        port_s = s[close + 2 ..];
    } else {
        const c = std.mem.lastIndexOfScalar(u8, s, ':') orelse return null;
        host = s[0..c];
        port_s = s[c + 1 ..];
        if (std.mem.indexOfScalar(u8, host, ':') != null) return null;
    }
    if (host.len == 0 or host.len > egress_policy.max_host) return null;
    for (host) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '-' or ch == ':' or ch == '_')) return null;
    const port = std.fmt.parseInt(u16, port_s, 10) catch return null;
    if (port == 0) return null;
    return .{ .host = host, .port = port };
}

pub fn validName(n: []const u8) bool {
    if (n.len == 0 or n.len > 32 or !std.ascii.isLower(n[0])) return false;
    for (n) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return false;
    return true;
}

pub const Problem = struct { key: []const u8, msg: []const u8 };

/// Cross-field rules of one network table.
pub fn defProblem(arena: std.mem.Allocator, d: NetworkDef) error{OutOfMemory}!?Problem {
    const label = if (d.name.len == 0) try arena.dupe(u8, "[instance.network]") else try std.fmt.allocPrint(arena, "[networks.{s}]", .{d.name});
    const keyp = if (d.name.len == 0) try arena.dupe(u8, "instance.network") else try std.fmt.allocPrint(arena, "networks.{s}", .{d.name});
    if (d.name.len > 0 and !validName(d.name))
        return .{ .key = keyp, .msg = try std.fmt.allocPrint(arena, "{s}: a network name is [a-z][a-z0-9-]{{0,31}}", .{label}) };
    if (std.mem.eql(u8, d.name, default_name))
        return .{ .key = keyp, .msg = "[networks.default]: the name \"default\" is reserved for the default policy; set it in [instance.network] (or the legacy [security] network/egress_allow) instead" };
    if (d.owners.len > 0 and d.name.len == 0)
        return .{ .key = "instance.network.owners", .msg = "[instance.network]: owners applies to named networks only (the default policy is everyone's)" };
    if (d.mode == .host and d.name.len > 0)
        return .{ .key = try std.fmt.allocPrint(arena, "{s}.mode", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: mode = \"host\" is not allowed in a named network (profiles and spawn may not reach the host network namespace); only the operator default [instance.network] (or the legacy [security] network = \"host\") can choose it", .{label}) };
    if (d.outbound == .allowlist and d.allow.len == 0)
        return .{ .key = try std.fmt.allocPrint(arena, "{s}.allow", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: outbound = \"allowlist\" needs a non-empty allow list", .{label}) };
    var bad: []const u8 = "";
    _ = egress_policy.normalize(arena, d.allow, &bad) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .key = try std.fmt.allocPrint(arena, "{s}.allow", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: allow entry '{s}' is not a host name, *.domain, * or IP literal", .{ label, bad }) },
    };
    for (d.forward) |f| if (parseEndpoint(f) == null)
        return .{ .key = try std.fmt.allocPrint(arena, "{s}.forward", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: forward entry '{s}' must be host:port (or [v6]:port)", .{ label, f }) };
    if (d.forward.len > 0) {
        // One loopback port per endpoint inside the instance.
        for (d.forward, 0..) |f, i| for (d.forward[0..i]) |g| {
            if (parseEndpoint(f).?.port == parseEndpoint(g).?.port and std.mem.eql(u8, parseEndpoint(f).?.host, parseEndpoint(g).?.host))
                return .{ .key = try std.fmt.allocPrint(arena, "{s}.forward", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: forward entry '{s}' is listed twice", .{ label, f }) };
        };
    }
    if (d.expose.len > 0 and !d.project)
        return .{ .key = try std.fmt.allocPrint(arena, "{s}.expose", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: expose needs project = true", .{label}) };
    if (d.project and d.name.len == 0)
        return .{ .key = "instance.network.project", .msg = "[instance.network]: project = true needs a named network ([networks.<name>]) so members share a name" };
    if (d.mode == .deny and (d.forward.len > 0 or d.project))
        return .{ .key = try std.fmt.allocPrint(arena, "{s}.mode", .{keyp}), .msg = try std.fmt.allocPrint(arena, "{s}: mode = \"deny\" has no network: forward and project need mode = \"isolated\"", .{label}) };
    return null;
}

const testing = std.testing;

test "parseEndpoint: host:port, [v6]:port; bad ones refused" {
    const e = parseEndpoint("db.internal:5432").?;
    try testing.expectEqualStrings("db.internal", e.host);
    try testing.expectEqual(@as(u16, 5432), e.port);
    try testing.expectEqual(@as(u16, 22), parseEndpoint("[::1]:22").?.port);
    for ([_][]const u8{ "", "db", "db:0", "db:70000", ":5432", "a b:1", "::1:22", "[::1]22" }) |s|
        try testing.expect(parseEndpoint(s) == null);
}

test "defProblem: host only in [instance.network], allowlist needs allow, expose needs project" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expect((try defProblem(a, .{ .name = "x", .mode = .host })) != null);
    try testing.expect((try defProblem(a, .{ .name = "", .mode = .host })) == null);
    try testing.expect((try defProblem(a, .{ .name = "x", .outbound = .allowlist })) != null);
    try testing.expect((try defProblem(a, .{ .name = "x", .expose = &.{80} })) != null);
    try testing.expect((try defProblem(a, .{ .name = "x", .forward = &.{"nope"} })) != null);
    try testing.expect((try defProblem(a, .{ .name = "x", .mode = .deny, .project = true })) != null);
    try testing.expect((try defProblem(a, .{ .name = "Bad" })) != null);
    try testing.expect((try defProblem(a, .{ .name = "default" })) != null);
    try testing.expect((try defProblem(a, .{ .name = "", .owners = &.{1000} })) != null);
    try testing.expect((try defProblem(a, .{ .name = "ok", .project = true, .expose = &.{8000}, .forward = &.{"db:5432"} })) == null);
}
