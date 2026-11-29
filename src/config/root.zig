//! config: pelican.toml schema (ARCHITECTURE.md §2 and §5), loading, and the
//! `config get` / `config set` commands. `config reload` is a daemon request.
//! Sizes are bytes, durations are milliseconds, after parsing.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
pub const toml = @import("toml.zig");
pub const units = @import("units.zig");

const KiB: u64 = 1024;
const MiB: u64 = 1024 * KiB;
const GiB: u64 = 1024 * MiB;

pub const file_name = "pelican.toml";

pub const Host = struct {
    memory: u64 = 6 * GiB,
    cpu: f64 = 3.0,
    storage: u64 = 60 * GiB,
    swap: u64 = 2 * GiB,
    /// Bits per second. 0 = unlimited.
    network_bandwidth: u64 = 100_000_000,
};

pub const Runtime = struct {
    max_instances: u32 = 1000,
    max_active_instances: u32 = 64,
    max_pending_events: u32 = 100_000,
    /// Empty = platform default (root: /var/lib/pelican, rootless: XDG data).
    data_dir: []const u8 = "",
};

pub const Instance = struct {
    memory_default: u64 = 1 * GiB,
    memory_min: u64 = 32 * MiB,
    memory_max: u64 = 4 * GiB,
    memory_elastic: bool = true,
    cpu_weight: u32 = 100,
    storage_max: u64 = 5 * GiB,
};

pub const Policy = enum { @"fair-share" };

pub const Scheduler = struct {
    policy: Policy = .@"fair-share",
    memory_high_watermark: f64 = 0.85,
    memory_low_watermark: f64 = 0.65,
    preemption: bool = true,
};

pub const Compression = enum { none, lz4 };

pub const Hibernation = struct {
    enabled: bool = true,
    idle_timeout_ms: u64 = 15_000,
    hibernate_on_await: bool = true,
    compression: Compression = .lz4,
    lazy_restore: bool = true,
};

pub const Network = enum { deny, allow };

pub const Security = struct {
    network: Network = .deny,
    privileged: bool = false,
};

/// One `[actions.<name>]` table (§5).
pub const Action = struct {
    name: []const u8,
    /// Event topic, e.g. "github.pull_request.opened".
    on: []const u8,
    instance: []const u8,
    command: []const []const u8,
    hibernate_after: bool = false,
    /// Per-action override of instance.memory_max. null = inherit.
    memory_max: ?u64 = null,
};

pub const Config = struct {
    host: Host = .{},
    runtime: Runtime = .{},
    instance: Instance = .{},
    scheduler: Scheduler = .{},
    hibernation: Hibernation = .{},
    security: Security = .{},
    actions: []const Action = &.{},
};

pub const Error = error{ NotImplemented, OutOfMemory, InvalidConfig, UnknownKey };

/// Parse TOML text into a Config. Strings are allocated in `arena`. Stub.
pub fn parse(arena: std.mem.Allocator, text: []const u8) Error!Config {
    _ = arena;
    _ = text;
    return error.NotImplemented;
}

/// Read and parse `<config_dir>/pelican.toml`; missing file = defaults. Stub.
pub fn load(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8) Error!Config {
    _ = arena;
    _ = io;
    _ = config_dir;
    return error.NotImplemented;
}

/// "6GiB" -> bytes. Stub.
pub fn parseSize(s: []const u8) error{ NotImplemented, InvalidConfig }!u64 {
    _ = s;
    return error.NotImplemented;
}

/// Format the value at dotted `key` (e.g. "host.memory") into `w`. Stub.
pub fn getKey(cfg: *const Config, key: []const u8, w: *std.Io.Writer) Error!void {
    _ = cfg;
    _ = key;
    _ = w;
    return error.NotImplemented;
}

/// Set dotted `key` from its string form. Stub.
pub fn setKey(arena: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8) Error!void {
    _ = arena;
    _ = cfg;
    _ = key;
    _ = value;
    return error.NotImplemented;
}

/// `pelican config get <key>`.
pub fn cmdGet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = ctx;
    _ = args;
    return error.NotImplemented;
}

/// `pelican config set <key> <value>`: edits pelican.toml on disk.
pub fn cmdSet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    _ = ctx;
    _ = args;
    return error.NotImplemented;
}

test "defaults match ARCHITECTURE.md §2" {
    const c: Config = .{};
    try std.testing.expectEqual(6 * GiB, c.host.memory);
    try std.testing.expectEqual(@as(u32, 1000), c.runtime.max_instances);
    try std.testing.expectEqual(Network.deny, c.security.network);
    try std.testing.expectEqual(@as(usize, 0), c.actions.len);
}

test {
    std.testing.refAllDecls(@This());
}
