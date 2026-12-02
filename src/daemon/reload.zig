//! What is configured but not live, and how a config reload reports it.
//!
//! modules.zig computes the drift from the live state (cgroup files, the
//! governor, which instances run under which launch policy) every time it
//! is asked: a setting leaves the drift only when it is actually live. Each
//! entry is an `Item` of one `Kind`:
//!  - failed: should be live and is not (a write failed, a controller is
//!    not enabled). A reload with any failed item fails (`not_applied`), so
//!    a retry re-attempts it.
//!  - pending: will become live by itself or needs a restart (the governor
//!    lowers memory.max once usage fits, running instances keep their launch
//!    policy until relaunched, restart-only settings). A reload with a
//!    pending item and no failed one returns `apply_pending`.
//!  - unenforced: this host or build cannot enforce it at all (no cgroup
//!    tree, no swap accounting). It fails a reload only
//!    when that reload changed its value; otherwise it is listed in the note.
//! `config reloaded` is reported only with no failed or pending item.
const std = @import("std");
const config = @import("../config/root.zig");

/// `notice`: only in drift.json (doctor), never in a reload's outcome: a
/// per-instance state the operator should act on (a legacy shared uid).
pub const Kind = enum { failed, pending, unenforced, notice };

pub const Item = struct {
    /// Config key, e.g. "host.cpu".
    key: []const u8,
    /// Why it is not live.
    reason: []const u8,
    kind: Kind,
    /// Its value changed in the reload being reported.
    changed: bool = false,
};

pub const Outcome = enum { ok, pending, failed };

pub fn outcome(items: []const Item) Outcome {
    var pend = false;
    for (items) |it| switch (it.kind) {
        .failed => return .failed,
        .unenforced => if (it.changed) return .failed,
        .pending => pend = true,
        .notice => {},
    };
    return if (pend) .pending else .ok;
}

/// Settings read once at daemon start.
pub const restart_keys = [_][]const u8{
    "runtime.data_dir",
    "runtime.max_instances",
    "security.sandbox_user",
    "security.uid_range",
    "security.socket_group",
    "metrics.listen",
    "metrics.per_instance",
    "metrics.token_file",
    "metrics.host_totals_for_owners",
    // p6-store: the backend is opened once (offload_after is live).
    "storage.backend",
    "storage.s3.endpoint",
    "storage.s3.bucket",
    "storage.s3.region",
    "storage.s3.prefix",
    "storage.s3.credentials",
    "storage.s3.credentials_file",
    "storage.s3.path_style",
    "storage.s3.part_size",
    "isolation.backend",
    "api.listen",
    "api.max_connections",
};

/// Settings an instance takes when it is launched (security) or spawned
/// (its size and weight, stored with it): running instances keep the old
/// value.
pub const launch_keys = [_][]const u8{
    "security.network",
    "security.privileged",
    "security.allow_host_exec",
    "security.egress_allow",
    "security.egress_max_connections",
    "host.network_bandwidth",
    "instance.memory_default",
    "instance.memory_min",
    "instance.memory_max",
    "instance.memory_elastic",
    "instance.cpu_weight",
    // instance.storage_max / inodes_max and host.storage are live: the
    // storage module (storage.zig) applies them to every instance on reload.
};

/// Settings an agent turn takes when it starts (its credential gateway and
/// egress proxy are built from them): a running turn keeps the old value.
pub const turn_keys = [_][]const u8{
    "agents.max_tokens_per_day",
    "agents.gateway.extra_paths",
    "agents.gateway.max_request_body",
    "agents.gateway.anthropic_upstream",
    "agents.gateway.openai_upstream",
    "agents.gateway.allow_http_loopback",
    "agents.claude_base_url",
    "agents.codex_base_url",
    "security.egress_allow",
    "security.egress_max_connections",
    // The turn's sandbox and egress proxy (network mode, privileged,
    // bandwidth) are set up when it starts, like the gateway.
    "security.network",
    "security.privileged",
    "host.network_bandwidth",
};

pub const TurnHashes = [turn_keys.len]u64;

/// The turn-time values of `c`, recorded with each turn when it starts.
pub fn turnHashes(c: *const config.Config) TurnHashes {
    var h: TurnHashes = undefined;
    inline for (turn_keys, 0..) |k, i| h[i] = keyHash(c, k);
    return h;
}

/// Hashes of the launch-time values (index = `launch_keys`).
pub const LaunchHashes = [launch_keys.len]u64;

/// The launch-time values of `c`, recorded with each instance at launch:
/// it keeps an old value exactly while the current one differs (a change
/// and its revert cancel out).
pub fn launchHashes(c: *const config.Config) LaunchHashes {
    var h: LaunchHashes = undefined;
    inline for (launch_keys, 0..) |k, i| h[i] = keyHash(c, k);
    return h;
}

/// Launch-time keys an instance keeps from its spawn across every resume
/// (its stored size and weight: meta.memory_max, meta.cpu_weight); the
/// others take the value current at each launch.
pub fn keptFromSpawn(comptime key: []const u8) bool {
    return comptime std.mem.eql(u8, key, "instance.memory_default") or
        std.mem.eql(u8, key, "instance.memory_max") or
        std.mem.eql(u8, key, "instance.cpu_weight");
}

/// The launch policy record of a launch (`launch-policy` in the instance
/// dir, written at each launch, read when a later daemon re-adopts it):
/// the hashes it launched with. `prev` = the record from an earlier launch
/// (null = first launch), whose spawn-time keys are kept.
pub fn launchRecord(c: *const config.Config, prev: ?LaunchHashes) LaunchHashes {
    var h = launchHashes(c);
    if (prev) |p| inline for (launch_keys, 0..) |k, i| {
        if (comptime keptFromSpawn(k)) h[i] = p[i];
    };
    return h;
}

/// "key=hex\n" per launch key.
pub fn encodeLaunch(a: std.mem.Allocator, h: LaunchHashes) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    inline for (launch_keys, 0..) |k, i| try out.print(a, "{s}={x}\n", .{ k, h[i] });
    return out.items;
}

/// Parse a record; a key missing or unreadable takes `fallback`'s value
/// (a record from an older build, or none at all).
pub fn decodeLaunch(text: []const u8, fallback: LaunchHashes) LaunchHashes {
    var h = fallback;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const v = std.fmt.parseInt(u64, line[eq + 1 ..], 16) catch continue;
        inline for (launch_keys, 0..) |k, i| if (std.mem.eql(u8, line[0..eq], k)) {
            h[i] = v;
        };
    }
    return h;
}

/// Hashes of the restart-only values at startup (captured before the first
/// reload swaps the config).
pub const Boot = struct {
    captured: bool = false,
    h: [restart_keys.len]u64 = @splat(0),
    /// Launch-time values at startup: what an instance re-adopted from an
    /// earlier daemon is assumed to run with when it has no launch policy
    /// record (launched by a build from before the record).
    launch: LaunchHashes = @splat(0),

    pub fn of(c: *const config.Config) Boot {
        var b: Boot = .{ .captured = true, .launch = launchHashes(c) };
        inline for (restart_keys, 0..) |k, i| b.h[i] = keyHash(c, k);
        return b;
    }
};

/// Hash of the value of `key` (any key below) in `c`.
pub fn keyHash(c: *const config.Config, comptime key: []const u8) u64 {
    const dot = comptime std.mem.indexOfScalar(u8, key, '.').?;
    const v = @field(@field(c.*, key[0..dot]), key[dot + 1 ..]);
    var h = std.hash.Wyhash.init(0);
    switch (@typeInfo(@TypeOf(v))) {
        .optional => if (v) |x| {
            h.update("1");
            h.update(x);
        } else h.update("0"),
        .pointer => |pi| if (@typeInfo(pi.child) == .pointer) {
            for (v) |x| {
                h.update(x);
                h.update("\x00");
            }
        } else h.update(v),
        else => h.update(std.mem.asBytes(&v)),
    }
    return h.final();
}

/// Restart-only settings of `cur` that differ from what the daemon started
/// with: pending until a restart. `changed` = they differ from `old`.
pub fn restartItems(arena: std.mem.Allocator, boot: Boot, old: *const config.Config, cur: *const config.Config) error{OutOfMemory}![]Item {
    var out: std.ArrayList(Item) = .empty;
    inline for (restart_keys, 0..) |k, i| {
        const nh = keyHash(cur, k);
        if (nh != boot.h[i]) try out.append(arena, .{
            .key = k,
            .reason = if (comptime std.mem.eql(u8, k, "security.socket_group"))
                "needs a daemon restart (the socket keeps its mode and group until then)"
            else
                "needs a daemon restart (read once at startup)",
            .kind = .pending,
            .changed = nh != keyHash(old, k),
        });
    }
    return out.items;
}

/// Keys a reload compares between the old and new config to set `changed`.
pub const tracked_keys = [_][]const u8{
    "host.cpu", "host.pids_max", "host.swap", "host.memory",
    "instance.pids_max", "instance.swap_max",
} ++ launch_keys ++ restart_keys ++ turn_keys;

/// Did `key` change between the configs? Unknown keys count as changed.
pub fn keyChanged(old: *const config.Config, new: *const config.Config, key: []const u8) bool {
    inline for (tracked_keys) |k| if (std.mem.eql(u8, k, key)) return keyHash(old, k) != keyHash(new, k);
    return true;
}

/// Which tracked keys changed (index = `tracked_keys`), computed before
/// the old config is freed.
pub const Changed = [tracked_keys.len]bool;

pub fn changedSet(old: *const config.Config, new: *const config.Config) Changed {
    var ch: Changed = undefined;
    inline for (tracked_keys, 0..) |k, i| ch[i] = keyHash(old, k) != keyHash(new, k);
    return ch;
}

pub fn wasChanged(ch: *const Changed, key: []const u8) bool {
    inline for (tracked_keys, 0..) |k, i| if (std.mem.eql(u8, k, key)) return ch[i];
    return false;
}

/// Set `changed` on every item from `ch`.
pub fn mark(items: []Item, ch: *const Changed) void {
    for (items) |*it| it.changed = wasChanged(ch, it.key);
}

fn writeItems(o: *std.Io.Writer, items: []const Item, kinds: []const Kind, sep: []const u8) !void {
    for (kinds) |k| for (items) |it| if (it.kind == k)
        try o.print("{s}{s}: {s}{s}", .{ sep, it.key, it.reason, if (k == .unenforced and !it.changed) " (unchanged by this reload)" else "" });
}

/// The not_applied / apply_pending error message.
pub fn failMessage(arena: std.mem.Allocator, items: []const Item) error{OutOfMemory}![]const u8 {
    var w: std.Io.Writer.Allocating = .init(arena);
    const o = &w.writer;
    const failed = outcome(items) == .failed;
    (blk: {
        if (failed) {
            o.writeAll("config loaded, but these settings are not live:") catch |e| break :blk e;
            writeItems(o, items, &.{ .failed, .unenforced }, "\n  ") catch |e| break :blk e;
            var any_pending = false;
            for (items) |it| any_pending = any_pending or it.kind == .pending;
            if (any_pending) {
                o.writeAll("\npending:") catch |e| break :blk e;
                writeItems(o, items, &.{.pending}, "\n  ") catch |e| break :blk e;
            }
        } else {
            o.writeAll("config loaded; these settings are pending, not live yet:") catch |e| break :blk e;
            writeItems(o, items, &.{.pending}, "\n  ") catch |e| break :blk e;
            writeItems(o, items, &.{.unenforced}, "\n  ") catch |e| break :blk e;
        }
        o.writeAll("\nevery other setting is live; `pelican status` lists what is not") catch |e| break :blk e;
    }) catch return error.OutOfMemory;
    return w.written();
}

/// The success note (only unenforced, unchanged items can remain).
pub fn standingNote(arena: std.mem.Allocator, items: []const Item) error{OutOfMemory}![]const u8 {
    if (items.len == 0) return "";
    var w: std.Io.Writer.Allocating = .init(arena);
    const o = &w.writer;
    o.writeAll("not enforced on this host (unchanged by this reload):") catch return error.OutOfMemory;
    for (items, 0..) |it, i| o.print("{s} {s}: {s}", .{ if (i > 0) ";" else "", it.key, it.reason }) catch return error.OutOfMemory;
    return w.written();
}

/// drift.json: {"items":[{"key","kind","reason"}]}.
pub fn driftJson(arena: std.mem.Allocator, items: []const Item) error{OutOfMemory}![]const u8 {
    var w: std.Io.Writer.Allocating = .init(arena);
    const o = &w.writer;
    (blk: {
        o.writeAll("{\"items\":[") catch |e| break :blk e;
        for (items, 0..) |it, i| {
            if (i > 0) o.writeByte(',') catch |e| break :blk e;
            o.print("{{\"key\":{f},\"kind\":\"{s}\",\"reason\":{f}}}", .{ std.json.fmt(it.key, .{}), @tagName(it.kind), std.json.fmt(it.reason, .{}) }) catch |e| break :blk e;
        }
        o.writeAll("]}\n") catch |e| break :blk e;
    }) catch return error.OutOfMemory;
    return w.written();
}

/// Reasons the last reload's writes gave (host cpu/pids/swap, instance
/// caps), by key: drift uses them while that key is still not live.
pub const Reasons = struct {
    arena: ?std.heap.ArenaAllocator = null,
    items: []const Item = &.{},

    pub fn set(d: *Reasons, gpa: std.mem.Allocator, items: []const Item) void {
        d.deinit();
        if (items.len == 0) return;
        var ar = std.heap.ArenaAllocator.init(gpa);
        const a = ar.allocator();
        const copy = a.alloc(Item, items.len) catch {
            ar.deinit();
            return;
        };
        for (items, copy) |it, *c| c.* = .{
            .key = a.dupe(u8, it.key) catch "?",
            .reason = a.dupe(u8, it.reason) catch "?",
            .kind = it.kind,
        };
        d.arena = ar;
        d.items = copy;
    }

    pub fn get(d: *const Reasons, key: []const u8) ?[]const u8 {
        for (d.items) |it| if (std.mem.eql(u8, it.key, key)) return it.reason;
        return null;
    }

    pub fn deinit(d: *Reasons) void {
        if (d.arena) |*ar| ar.deinit();
        d.* = .{};
    }
};

const t = std.testing;

test "f-reload: restart-only settings are pending against the startup values" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const boot_cfg: config.Config = .{};
    const boot = Boot.of(&boot_cfg);
    var c1 = boot_cfg;
    c1.security.socket_group = "pelican";
    const r1 = try restartItems(a, boot, &boot_cfg, &c1);
    try t.expectEqual(@as(usize, 1), r1.len);
    try t.expectEqualStrings("security.socket_group", r1[0].key);
    try t.expect(r1[0].changed and r1[0].kind == .pending);
    // Unchanged later: still pending (a restart is still needed).
    const r2 = try restartItems(a, boot, &c1, &c1);
    try t.expect(!r2[0].changed);
    try t.expectEqual(Outcome.pending, outcome(r2));
    try t.expectEqual(@as(usize, 0), (try restartItems(a, boot, &c1, &boot_cfg)).len);
}

test "a2-install: the instance identity (uid range, sandbox user) is restart-only" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const boot_cfg: config.Config = .{};
    const boot = Boot.of(&boot_cfg);
    var c1 = boot_cfg;
    c1.security.uid_range = "300000:65536";
    c1.security.sandbox_user = "agents";
    const r = try restartItems(a, boot, &boot_cfg, &c1);
    try t.expectEqual(@as(usize, 2), r.len);
    try t.expectEqualStrings("security.sandbox_user", r[0].key);
    try t.expectEqualStrings("security.uid_range", r[1].key);
    try t.expectEqual(Outcome.pending, outcome(r));
    try t.expect(keyChanged(&boot_cfg, &c1, "security.uid_range"));
}

test "f-reload: outcome: failed beats pending; unenforced fails only when changed" {
    const f = [_]Item{ .{ .key = "a", .reason = "", .kind = .pending }, .{ .key = "b", .reason = "", .kind = .failed } };
    try t.expectEqual(Outcome.failed, outcome(&f));
    try t.expectEqual(Outcome.pending, outcome(f[0..1]));
    try t.expectEqual(Outcome.ok, outcome(&.{.{ .key = "u", .reason = "", .kind = .unenforced }}));
    try t.expectEqual(Outcome.failed, outcome(&.{.{ .key = "u", .reason = "", .kind = .unenforced, .changed = true }}));
    try t.expectEqual(Outcome.ok, outcome(&.{}));
}

test "f-reload: messages list failed first, pending after, never 'config reloaded'" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const items = [_]Item{
        .{ .key = "host.memory", .reason = "governor lowers it later", .kind = .pending },
        .{ .key = "host.cpu", .reason = "cpu controller not enabled on /x", .kind = .failed },
    };
    const msg = try failMessage(a, &items);
    try t.expect(std.mem.indexOf(u8, msg, "host.cpu: cpu controller not enabled on /x").? < std.mem.indexOf(u8, msg, "host.memory: governor").?);
    try t.expect(std.mem.indexOf(u8, msg, "config reloaded") == null);
    const pend = try failMessage(a, items[0..1]);
    try t.expect(std.mem.startsWith(u8, pend, "config loaded; these settings are pending"));
    try t.expectEqualStrings("", try standingNote(a, &.{}));
}

test "f-reload: keyChanged covers launch and host keys; drift JSON escapes" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a: config.Config = .{};
    var b = a;
    b.security.network = .allow;
    try t.expect(keyChanged(&a, &b, "security.network"));
    try t.expect(!keyChanged(&a, &b, "host.cpu"));
    b.host.pids_max = 9;
    try t.expect(keyChanged(&a, &b, "host.pids_max"));
    const j = try driftJson(ar.allocator(), &.{.{ .key = "host.cpu", .reason = "say \"hi\"", .kind = .failed }});
    try t.expectEqualStrings("{\"items\":[{\"key\":\"host.cpu\",\"kind\":\"failed\",\"reason\":\"say \\\"hi\\\"\"}]}\n", j);
}

test "f-reload: Reasons owns copies" {
    var d: Reasons = .{};
    defer d.deinit();
    var key = "host.cpu".*;
    d.set(t.allocator, &.{.{ .key = &key, .reason = "r", .kind = .failed }});
    key[0] = 'X';
    try t.expectEqualStrings("r", d.get("host.cpu").?);
    d.set(t.allocator, &.{});
    try t.expect(d.get("host.cpu") == null);
}

test "jf2-quota r1: a resume keeps the spawn-time size and weight in its launch record; the record round-trips" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const spawn_cfg: config.Config = .{};
    const first = launchRecord(&spawn_cfg, null);
    // Later the defaults change, and the instance is resumed.
    var now = spawn_cfg;
    now.instance.cpu_weight = spawn_cfg.instance.cpu_weight + 50;
    now.host.network_bandwidth = spawn_cfg.host.network_bandwidth + 1000;
    const resumed = launchRecord(&now, first);
    const now_h = launchHashes(&now);
    inline for (launch_keys, 0..) |k, i| {
        if (comptime std.mem.eql(u8, k, "instance.cpu_weight")) {
            // It still launches with the stored weight: drifts.
            try t.expect(resumed[i] == first[i] and resumed[i] != now_h[i]);
        } else if (comptime std.mem.eql(u8, k, "host.network_bandwidth")) {
            // Taken at each launch: current.
            try t.expectEqual(now_h[i], resumed[i]);
        }
    }
    const text = try encodeLaunch(a, resumed);
    try t.expectEqual(resumed, decodeLaunch(text, @splat(7)));
    // A record without a key (older build) falls back for that key only.
    const fb: LaunchHashes = @splat(9);
    const part = decodeLaunch("instance.cpu_weight=ff\njunk\n", fb);
    inline for (launch_keys, 0..) |k, i| try t.expectEqual(if (comptime std.mem.eql(u8, k, "instance.cpu_weight")) @as(u64, 0xff) else 9, part[i]);
}

test "jf2-quota r1: turn-time drift covers network, privileged and bandwidth" {
    inline for (.{ "security.network", "security.privileged", "host.network_bandwidth" }) |k| {
        var found = false;
        for (turn_keys) |x| found = found or std.mem.eql(u8, x, k);
        try t.expect(found);
    }
}
