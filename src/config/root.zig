//! config: pelican.toml schema (ARCHITECTURE.md §2 and §5), loading, and the
//! `config get` / `config set` / `config init` commands. `config reload` is a
//! daemon request; the daemon uses `diff` to see which sections changed.
//! After parsing: sizes are bytes, rates are bits/s, durations are
//! milliseconds (field names end in `_ms`; the TOML key drops the suffix).
//! File: root /etc/pelican/pelican.toml, rootless
//! $XDG_CONFIG_HOME/pelican/pelican.toml (platform.resolvePaths), or
//! `--config PATH`.
const std = @import("std");
const Ctx = @import("../ctx.zig").Ctx;
const exit = @import("../ctx.zig").exit;
const platform = @import("../platform/root.zig");
pub const toml = @import("toml.zig");
pub const units = @import("units.zig");
const edit = @import("edit.zig");

const KiB: u64 = 1024;
const MiB: u64 = 1024 * KiB;
const GiB: u64 = 1024 * MiB;

pub const file_name = "pelican.toml";
/// Larger config files are rejected.
pub const max_file_bytes = 1 << 20;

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
    /// Per-action override of instance.cpu_weight. null = inherit.
    cpu_weight: ?u32 = null,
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

pub const Error = error{ NotImplemented, OutOfMemory, InvalidConfig, UnknownKey, WriteFailed };

/// Why parse/validate/set failed, and the unknown-key warnings. Strings live
/// in the arena passed to the call. line == 0 means no source position.
pub const Diag = struct {
    line: u32 = 0,
    col: u32 = 0,
    msg: []const u8 = "",
    warnings: []const []const u8 = &.{},

    /// "<file>:<line>:<col>: <msg>" (or "<file>: <msg>" without a position).
    pub fn print(d: Diag, w: *std.Io.Writer, file: []const u8) std.Io.Writer.Error!void {
        if (d.line > 0) try w.print("{s}:{d}:{d}: {s}\n", .{ file, d.line, d.col, d.msg }) else try w.print("{s}: {s}\n", .{ file, d.msg });
    }
};

// ------------------------------------------------------------ field schema

const Kind = enum { plain, size, rate, duration_ms };

fn kindOf(comptime field: []const u8) Kind {
    if (comptime std.mem.endsWith(u8, field, "_ms")) return .duration_ms;
    if (comptime std.mem.eql(u8, field, "network_bandwidth")) return .rate;
    inline for (.{ "memory", "storage", "swap", "memory_default", "memory_min", "memory_max", "storage_max" }) |n| {
        if (comptime std.mem.eql(u8, field, n)) return .size;
    }
    return .plain;
}

/// TOML key for a struct field: `idle_timeout_ms` is written `idle_timeout`.
fn keyName(comptime field: []const u8) []const u8 {
    return if (comptime std.mem.endsWith(u8, field, "_ms")) field[0 .. field.len - 3] else field;
}

fn Base(comptime T: type) type {
    return switch (@typeInfo(T)) {
        .optional => |o| o.child,
        else => T,
    };
}

fn what(comptime T: type, comptime kind: Kind) []const u8 {
    const B = Base(T);
    return switch (kind) {
        .size => "a size like \"6GiB\" (B, KiB/MiB/GiB/TiB, K/M/G/T, KB/MB/GB/TB)",
        .rate => "a rate like \"100Mbps\" (bps, Kbps, Mbps, Gbps)",
        .duration_ms => "a whole-millisecond duration like \"15s\" (ms, s, m, h)",
        .plain => switch (@typeInfo(B)) {
            .int => "a non-negative integer that fits in " ++ @typeName(B),
            .float => "a number",
            .bool => "true or false",
            .@"enum" => comptime blk: {
                var s: []const u8 = "one of:";
                for (std.meta.fieldNames(B)) |n| s = s ++ " \"" ++ n ++ "\"";
                break :blk s;
            },
            .pointer => if (B == []const u8) "a string" else "an array of strings",
            else => @compileError("unsupported field type"),
        },
    };
}

const FieldErr = error{ Bad, OutOfMemory };

fn fromUnits(comptime kind: Kind, s: []const u8) FieldErr!u64 {
    return switch (kind) {
        .size => units.parseSize(s) catch error.Bad,
        .rate => units.parseRate(s) catch error.Bad,
        .duration_ms => blk: {
            const ns = units.parseDuration(s) catch return error.Bad;
            if (ns % std.time.ns_per_ms != 0) return error.Bad;
            break :blk ns / std.time.ns_per_ms;
        },
        .plain => unreachable,
    };
}

fn fromToml(comptime T: type, comptime kind: Kind, v: toml.Value) FieldErr!Base(T) {
    const B = Base(T);
    if (kind != .plain) {
        return switch (v) {
            .string => |s| std.math.cast(B, try fromUnits(kind, s)) orelse error.Bad,
            // A bare integer is bytes / bits per second. Durations need a unit.
            .int => |i| if (kind == .duration_ms) error.Bad else std.math.cast(B, i) orelse error.Bad,
            else => error.Bad,
        };
    }
    switch (@typeInfo(B)) {
        .int => return if (v == .int) std.math.cast(B, v.int) orelse error.Bad else error.Bad,
        .float => return switch (v) {
            .float => |f| f,
            .int => |i| @floatFromInt(i),
            else => error.Bad,
        },
        .bool => return if (v == .boolean) v.boolean else error.Bad,
        .@"enum" => return if (v == .string) std.meta.stringToEnum(B, v.string) orelse error.Bad else error.Bad,
        .pointer => {
            if (B == []const u8) return if (v == .string) v.string else error.Bad;
            return if (v == .string_array) v.string_array else error.Bad;
        },
        else => @compileError("unsupported field type"),
    }
}

fn fromString(arena: std.mem.Allocator, comptime T: type, comptime kind: Kind, s: []const u8) FieldErr!Base(T) {
    const B = Base(T);
    if (kind != .plain) return std.math.cast(B, try fromUnits(kind, s)) orelse error.Bad;
    switch (@typeInfo(B)) {
        .int => return std.fmt.parseInt(B, s, 10) catch error.Bad,
        .float => return std.fmt.parseFloat(f64, s) catch error.Bad,
        .bool => return if (std.mem.eql(u8, s, "true")) true else if (std.mem.eql(u8, s, "false")) false else error.Bad,
        .@"enum" => return std.meta.stringToEnum(B, s) orelse error.Bad,
        .pointer => {
            if (B == []const u8) return try arena.dupe(u8, s);
            // An array is given in TOML syntax: '["make", "test"]'.
            const text = try std.fmt.allocPrint(arena, "v = {s}\n", .{s});
            var d: toml.Diag = .{};
            const doc = toml.parse(arena, text, &d) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Bad;
            if (doc.entries.len != 1 or doc.entries[0].value != .string_array) return error.Bad;
            return doc.entries[0].value.string_array;
        },
        else => @compileError("unsupported field type"),
    }
}

fn writeString(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    try w.writeByte('"');
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\t' => try w.writeAll("\\t"),
        '\r' => try w.writeAll("\\r"),
        0...8, 11, 12, 14...0x1f, 0x7f => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// Write a value. `literal` = TOML syntax (quoted strings); otherwise the
/// human form `config get` prints. A null optional writes nothing.
fn writeValue(w: *std.Io.Writer, comptime T: type, comptime kind: Kind, v: T, literal: bool) std.Io.Writer.Error!void {
    if (@typeInfo(T) == .optional) {
        if (v) |x| return writeValue(w, Base(T), kind, x, literal);
        return;
    }
    if (kind != .plain) {
        if (literal) try w.writeByte('"');
        switch (kind) {
            .size => try units.formatSize(w, v),
            .rate => try units.formatRate(w, v),
            .duration_ms => try units.formatDuration(w, v * std.time.ns_per_ms),
            .plain => unreachable,
        }
        if (literal) try w.writeByte('"');
        return;
    }
    switch (@typeInfo(T)) {
        .int => try w.print("{d}", .{v}),
        .float => {
            var buf: [64]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable;
            try w.writeAll(s);
            if (std.mem.indexOfAny(u8, s, ".eEna") == null) try w.writeAll(".0");
        },
        .bool => try w.writeAll(if (v) "true" else "false"),
        .@"enum" => if (literal) try writeString(w, @tagName(v)) else try w.writeAll(@tagName(v)),
        .pointer => {
            if (T == []const u8) return if (literal) writeString(w, v) else w.writeAll(v);
            try w.writeByte('[');
            for (v, 0..) |item, i| {
                if (i > 0) try w.writeAll(", ");
                try writeString(w, item);
            }
            try w.writeByte(']');
        },
        else => @compileError("unsupported field type"),
    }
}

/// Find the field for dotted `key` and call `visitor.visit(T, kind, ptr)`.
/// Returns false when the key is not in the schema (or names a missing action).
fn withField(cfg: *Config, key: []const u8, visitor: anytype) FieldErr!bool {
    const dot = std.mem.indexOfScalar(u8, key, '.') orelse return false;
    const sec = key[0..dot];
    const rest = key[dot + 1 ..];
    inline for (std.meta.fields(Config)) |sf| {
        if (comptime std.mem.eql(u8, sf.name, "actions")) continue;
        if (std.mem.eql(u8, sec, sf.name)) {
            inline for (std.meta.fields(sf.type)) |ff| {
                if (std.mem.eql(u8, rest, comptime keyName(ff.name))) {
                    try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(@field(cfg.*, sf.name), ff.name));
                    return true;
                }
            }
            return false;
        }
    }
    if (!std.mem.eql(u8, sec, "actions")) return false;
    const d2 = std.mem.lastIndexOfScalar(u8, rest, '.') orelse return false;
    const name = rest[0..d2];
    const field = rest[d2 + 1 ..];
    // Callers that write go through ownActions first, so the slice is ours.
    const acts: []Action = @constCast(cfg.actions);
    for (acts) |*a| {
        if (std.mem.eql(u8, a.name, name)) return actionField(a, field, visitor);
    }
    return false;
}

/// `withField` for one action's own field name ("on", "memory_max", ...).
fn actionField(a: *Action, field: []const u8, visitor: anytype) FieldErr!bool {
    inline for (std.meta.fields(Action)) |ff| {
        if (comptime std.mem.eql(u8, ff.name, "name")) continue;
        if (std.mem.eql(u8, field, ff.name)) {
            try visitor.visit(ff.type, comptime kindOf(ff.name), &@field(a.*, ff.name));
            return true;
        }
    }
    return false;
}

const TomlAssign = struct {
    v: toml.Value,
    want: *[]const u8,
    fn visit(self: TomlAssign, comptime T: type, comptime kind: Kind, ptr: *T) FieldErr!void {
        self.want.* = what(T, kind);
        ptr.* = try fromToml(T, kind, self.v);
    }
};

const StrAssign = struct {
    arena: std.mem.Allocator,
    s: []const u8,
    want: *[]const u8,
    fn visit(self: StrAssign, comptime T: type, comptime kind: Kind, ptr: *T) FieldErr!void {
        self.want.* = what(T, kind);
        ptr.* = try fromString(self.arena, T, kind, self.s);
    }
};

const Printer = struct {
    w: *std.Io.Writer,
    literal: bool,
    failed: *bool,
    fn visit(self: Printer, comptime T: type, comptime kind: Kind, ptr: *T) FieldErr!void {
        writeValue(self.w, T, kind, ptr.*, self.literal) catch {
            self.failed.* = true;
        };
    }
};

// ------------------------------------------------------------ parse / load

/// Parse TOML text into a validated Config. Strings are allocated in `arena`.
pub fn parse(arena: std.mem.Allocator, text: []const u8) Error!Config {
    var d: Diag = .{};
    return parseDiag(arena, text, &d);
}

/// Like `parse`, but fills `diag` with the error position and message, and
/// with unknown-key warnings (which do not fail the parse).
pub fn parseDiag(arena: std.mem.Allocator, text: []const u8, diag: *Diag) Error!Config {
    var td: toml.Diag = .{};
    const doc = toml.parse(arena, text, &td) catch |e| {
        if (e == error.InvalidConfig) diag.* = .{ .line = td.line, .col = td.col, .msg = td.msg };
        return e;
    };
    const cfg = try fromDoc(arena, doc, diag);
    try validateAt(arena, &cfg, doc, diag);
    return cfg;
}

fn isActionTable(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "actions.")) return null;
    const name = path["actions.".len..];
    if (name.len == 0 or std.mem.indexOfScalar(u8, name, '.') != null) return null;
    return name;
}

fn actionNameOf(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "actions.")) return null;
    const rest = path["actions.".len..];
    const d = std.mem.lastIndexOfScalar(u8, rest, '.') orelse return null;
    return rest[0..d];
}

fn fromDoc(arena: std.mem.Allocator, doc: toml.Doc, diag: *Diag) Error!Config {
    var cfg: Config = .{};
    var warnings: std.ArrayList([]const u8) = .empty;

    // Actions: one per [actions.<name>] table or dotted key under it. Names
    // are indexed so many actions stay linear, not quadratic.
    var acts: std.ArrayList(Action) = .empty;
    var lines: std.ArrayList([2]u32) = .empty;
    var by_name: std.StringHashMapUnmanaged(usize) = .empty;
    for (doc.tables) |tb| if (isActionTable(tb.path)) |n| {
        try by_name.put(arena, n, acts.items.len);
        try acts.append(arena, .{ .name = n, .on = "", .instance = "", .command = &.{} });
        try lines.append(arena, .{ tb.line, 1 });
    };
    for (doc.entries) |e| if (actionNameOf(e.path)) |n| {
        if (!by_name.contains(n) and std.mem.indexOfScalar(u8, n, '.') == null) {
            try by_name.put(arena, n, acts.items.len);
            try acts.append(arena, .{ .name = n, .on = "", .instance = "", .command = &.{} });
            try lines.append(arena, .{ e.line, e.col });
        }
    };
    cfg.actions = acts.items;

    for (doc.entries) |e| {
        var want: []const u8 = "";
        const assign = TomlAssign{ .v = e.value, .want = &want };
        const act: ?usize = if (actionNameOf(e.path)) |n| by_name.get(n) else null;
        const res = if (act) |ai|
            actionField(&acts.items[ai], e.path["actions.".len + acts.items[ai].name.len + 1 ..], assign)
        else
            withField(&cfg, e.path, assign);
        const found = res catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Bad => {
                diag.* = .{ .line = e.line, .col = e.col, .msg = try std.fmt.allocPrint(arena, "{s}: expected {s}", .{ e.path, want }), .warnings = warnings.items };
                return error.InvalidConfig;
            },
        };
        if (!found) try warnings.append(arena, try std.fmt.allocPrint(arena, "{d}:{d}: unknown key '{s}' (ignored)", .{ e.line, e.col, e.path }));
    }
    diag.warnings = warnings.items;

    for (acts.items, lines.items) |a, l| {
        inline for (.{ "on", "instance", "command" }) |req| {
            const p = try std.fmt.allocPrint(arena, "actions.{s}.{s}", .{ a.name, req });
            if (doc.find(p) == null) {
                diag.line = l[0];
                diag.col = l[1];
                diag.msg = try std.fmt.allocPrint(arena, "[actions.{s}] is missing required key '{s}'", .{ a.name, req });
                return error.InvalidConfig;
            }
        }
    }
    return cfg;
}

fn validateAt(arena: std.mem.Allocator, cfg: *const Config, doc: ?toml.Doc, diag: *Diag) Error!void {
    const p = try problem(arena, cfg) orelse return;
    diag.msg = p.msg;
    diag.line = 0;
    diag.col = 0;
    if (doc) |d| if (d.find(p.key)) |e| {
        diag.line = e.line;
        diag.col = e.col;
    };
    return error.InvalidConfig;
}

/// Check cross-field rules. On failure `diag.msg` says what and why.
pub fn validate(arena: std.mem.Allocator, cfg: *const Config, diag: *Diag) Error!void {
    return validateAt(arena, cfg, null, diag);
}

const Problem = struct { key: []const u8, msg: []const u8 };

fn sz(arena: std.mem.Allocator, v: u64) error{OutOfMemory}![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    units.formatSize(&aw.writer, v) catch return error.OutOfMemory;
    return aw.written();
}

fn problem(arena: std.mem.Allocator, c: *const Config) error{OutOfMemory}!?Problem {
    const P = struct {
        fn mk(a: std.mem.Allocator, key: []const u8, comptime fmt: []const u8, args: anytype) error{OutOfMemory}!?Problem {
            return .{ .key = key, .msg = try std.fmt.allocPrint(a, fmt, args) };
        }
    };
    const h = c.host;
    const r = c.runtime;
    const i = c.instance;
    const s = c.scheduler;
    if (h.memory == 0) return P.mk(arena, "host.memory", "host.memory must be greater than 0", .{});
    if (!std.math.isFinite(h.cpu) or h.cpu <= 0 or h.cpu > 4096)
        return P.mk(arena, "host.cpu", "host.cpu must be a CPU count in (0, 4096], got {d}", .{h.cpu});
    if (r.max_instances == 0) return P.mk(arena, "runtime.max_instances", "runtime.max_instances must be at least 1", .{});
    if (r.max_active_instances == 0) return P.mk(arena, "runtime.max_active_instances", "runtime.max_active_instances must be at least 1", .{});
    if (r.max_active_instances > r.max_instances)
        return P.mk(arena, "runtime.max_active_instances", "runtime.max_active_instances ({d}) exceeds runtime.max_instances ({d})", .{ r.max_active_instances, r.max_instances });
    if (r.max_pending_events == 0) return P.mk(arena, "runtime.max_pending_events", "runtime.max_pending_events must be at least 1", .{});
    if (i.memory_min == 0) return P.mk(arena, "instance.memory_min", "instance.memory_min must be greater than 0", .{});
    if (i.memory_min > i.memory_default)
        return P.mk(arena, "instance.memory_min", "instance.memory_min ({s}) exceeds instance.memory_default ({s})", .{ try sz(arena, i.memory_min), try sz(arena, i.memory_default) });
    if (i.memory_default > i.memory_max)
        return P.mk(arena, "instance.memory_default", "instance.memory_default ({s}) exceeds instance.memory_max ({s})", .{ try sz(arena, i.memory_default), try sz(arena, i.memory_max) });
    if (i.memory_max > h.memory)
        return P.mk(arena, "instance.memory_max", "instance.memory_max ({s}) exceeds the host budget host.memory ({s})", .{ try sz(arena, i.memory_max), try sz(arena, h.memory) });
    if (i.cpu_weight < 1 or i.cpu_weight > 10000)
        return P.mk(arena, "instance.cpu_weight", "instance.cpu_weight must be in 1..10000 (cgroup cpu.weight), got {d}", .{i.cpu_weight});
    if (i.storage_max > h.storage)
        return P.mk(arena, "instance.storage_max", "instance.storage_max ({s}) exceeds host.storage ({s})", .{ try sz(arena, i.storage_max), try sz(arena, h.storage) });
    const floor = @as(u128, i.memory_min) * r.max_active_instances;
    if (floor > h.memory)
        return P.mk(arena, "runtime.max_active_instances", "budget: runtime.max_active_instances ({d}) x instance.memory_min ({s}) exceeds host.memory ({s}); lower one of them or raise host.memory", .{ r.max_active_instances, try sz(arena, i.memory_min), try sz(arena, h.memory) });
    const lo = s.memory_low_watermark;
    const hi = s.memory_high_watermark;
    if (!(lo > 0 and lo < hi and hi < 1))
        return P.mk(arena, "scheduler.memory_low_watermark", "watermarks must satisfy 0 < scheduler.memory_low_watermark ({d}) < scheduler.memory_high_watermark ({d}) < 1", .{ lo, hi });
    if (c.hibernation.enabled and c.hibernation.idle_timeout_ms == 0)
        return P.mk(arena, "hibernation.idle_timeout", "hibernation.idle_timeout must be greater than 0 when hibernation is enabled", .{});
    for (c.actions) |a| {
        const pre = try std.fmt.allocPrint(arena, "actions.{s}.", .{a.name});
        const k = struct {
            fn f(al: std.mem.Allocator, p: []const u8, n: []const u8) error{OutOfMemory}![]const u8 {
                return std.mem.concat(al, u8, &.{ p, n });
            }
        }.f;
        if (a.on.len == 0) return P.mk(arena, try k(arena, pre, "on"), "actions.{s}.on must not be empty", .{a.name});
        if (a.instance.len == 0) return P.mk(arena, try k(arena, pre, "instance"), "actions.{s}.instance must not be empty", .{a.name});
        if (a.command.len == 0 or a.command[0].len == 0)
            return P.mk(arena, try k(arena, pre, "command"), "actions.{s}.command must name a program", .{a.name});
        if (a.memory_max) |m| {
            if (m < i.memory_min or m > h.memory)
                return P.mk(arena, try k(arena, pre, "memory_max"), "actions.{s}.memory_max ({s}) must be between instance.memory_min ({s}) and host.memory ({s})", .{ a.name, try sz(arena, m), try sz(arena, i.memory_min), try sz(arena, h.memory) });
        }
        if (a.cpu_weight) |w| {
            if (w < 1 or w > 10000)
                return P.mk(arena, try k(arena, pre, "cpu_weight"), "actions.{s}.cpu_weight must be in 1..10000, got {d}", .{ a.name, w });
        }
    }
    return null;
}

/// Read a file of at most max_file_bytes (inclusive). Missing file = null.
fn readFile(arena: std.mem.Allocator, io: std.Io, path: []const u8) !?[]u8 {
    // The limit errors when reached, so allow one byte past the cap.
    return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_file_bytes + 1)) catch |e| switch (e) {
        error.FileNotFound => null,
        else => e,
    };
}

/// Read and parse `path`; a missing file gives defaults. I/O errors other
/// than "not found" are reported in `diag` as InvalidConfig.
pub fn loadFile(arena: std.mem.Allocator, io: std.Io, path: []const u8, diag: *Diag) Error!Config {
    const text = readFile(arena, io, path) catch |e| {
        diag.* = .{ .msg = if (e == error.StreamTooLong) "cannot read: file is larger than 1 MiB" else try std.fmt.allocPrint(arena, "cannot read: {s}", .{@errorName(e)}) };
        return error.InvalidConfig;
    } orelse return .{};
    return parseDiag(arena, text, diag);
}

/// Read and parse `<config_dir>/pelican.toml`; missing file = defaults.
pub fn load(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8) Error!Config {
    var d: Diag = .{};
    const path = try std.fs.path.join(arena, &.{ config_dir, file_name });
    return loadFile(arena, io, path, &d);
}

/// The config file to use: `override` if given, else
/// `<platform config dir>/pelican.toml` for the current run mode.
pub fn resolvePath(arena: std.mem.Allocator, env: *const std.process.Environ.Map, override: ?[]const u8) error{ OutOfMemory, NoHome }![]const u8 {
    if (override) |o| return o;
    const paths = try platform.resolvePaths(arena, platform.detectMode(), env);
    return std.fs.path.join(arena, &.{ paths.config_dir, file_name });
}

pub fn parseSize(s: []const u8) error{ NotImplemented, InvalidConfig }!u64 {
    return units.parseSize(s) catch error.InvalidConfig;
}

/// "15s" -> nanoseconds.
pub fn parseDuration(s: []const u8) error{InvalidConfig}!u64 {
    return units.parseDuration(s) catch error.InvalidConfig;
}

/// "100Mbps" -> bits per second.
pub fn parseRate(s: []const u8) error{InvalidConfig}!u64 {
    return units.parseRate(s) catch error.InvalidConfig;
}

// ------------------------------------------------------------ get / set

/// Format the value at dotted `key` (e.g. "host.memory") into `w`, in the
/// human form ("6GiB", "deny", ["make", "test"]).
pub fn getKey(cfg: *const Config, key: []const u8, w: *std.Io.Writer) Error!void {
    var c = cfg.*;
    var failed = false;
    const found = withField(&c, key, Printer{ .w = w, .literal = false, .failed = &failed }) catch unreachable;
    if (!found) return error.UnknownKey;
    if (failed) return error.WriteFailed;
}

/// Write the TOML literal for `key` ("\"6GiB\"", "true", "[\"a\"]").
fn literalKey(arena: std.mem.Allocator, cfg: *const Config, key: []const u8) Error![]const u8 {
    var c = cfg.*;
    var aw: std.Io.Writer.Allocating = .init(arena);
    var failed = false;
    if (!(withField(&c, key, Printer{ .w = &aw.writer, .literal = true, .failed = &failed }) catch unreachable)) return error.UnknownKey;
    if (failed) return error.OutOfMemory;
    return aw.written();
}

/// Give `cfg` its own copy of the actions slice so a field can be written.
fn ownActions(arena: std.mem.Allocator, cfg: *Config) error{OutOfMemory}!void {
    cfg.actions = try arena.dupe(Action, cfg.actions);
}

/// Set dotted `key` from its string form. Does not run cross-field checks.
pub fn setKey(arena: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8) Error!void {
    var d: Diag = .{};
    return setKeyDiag(arena, cfg, key, value, &d);
}

pub fn setKeyDiag(arena: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8, diag: *Diag) Error!void {
    try ownActions(arena, cfg);
    var want: []const u8 = "";
    const found = withField(cfg, key, StrAssign{ .arena = arena, .s = value, .want = &want }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Bad => {
            diag.msg = try std.fmt.allocPrint(arena, "{s}: expected {s}, got '{s}'", .{ key, want, value });
            return error.InvalidConfig;
        },
    };
    if (!found) {
        diag.msg = if (actionNameOf(key)) |n|
            try std.fmt.allocPrint(arena, "unknown key '{s}' (add [actions.{s}] with on, instance and command to the file first)", .{ key, n })
        else
            try std.fmt.allocPrint(arena, "unknown key '{s}'", .{key});
        return error.UnknownKey;
    }
}

/// The effective config as a TOML document.
pub fn writeToml(cfg: *const Config, w: *std.Io.Writer) std.Io.Writer.Error!void {
    inline for (std.meta.fields(Config), 0..) |sf, si| {
        if (comptime std.mem.eql(u8, sf.name, "actions")) continue;
        if (si > 0) try w.writeByte('\n');
        try w.print("[{s}]\n", .{sf.name});
        inline for (std.meta.fields(sf.type)) |ff| {
            try w.print("{s} = ", .{comptime keyName(ff.name)});
            try writeValue(w, ff.type, comptime kindOf(ff.name), @field(@field(cfg.*, sf.name), ff.name), true);
            try w.writeByte('\n');
        }
    }
    for (cfg.actions) |a| {
        try w.writeAll("\n[actions.");
        try writeKeySeg(w, a.name);
        try w.writeAll("]\n");
        inline for (std.meta.fields(Action)) |ff| {
            if (comptime std.mem.eql(u8, ff.name, "name")) continue;
            const v = @field(a, ff.name);
            const skip = if (@typeInfo(ff.type) == .optional) v == null else false;
            if (!skip) {
                try w.print("{s} = ", .{ff.name});
                try writeValue(w, ff.type, comptime kindOf(ff.name), v, true);
                try w.writeByte('\n');
            }
        }
    }
}

fn writeKeySeg(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) return writeString(w, s);
    }
    try w.writeAll(s);
}

// ------------------------------------------------------------ diff

/// Which sections differ between two configs, for live reconcile on reload.
pub const Changes = struct {
    host: bool = false,
    runtime: bool = false,
    instance: bool = false,
    scheduler: bool = false,
    hibernation: bool = false,
    security: bool = false,
    actions: bool = false,

    pub fn any(c: Changes) bool {
        inline for (std.meta.fields(Changes)) |f| if (@field(c, f.name)) return true;
        return false;
    }
};

pub fn diff(old: *const Config, new: *const Config) Changes {
    var ch: Changes = .{};
    inline for (std.meta.fields(Config)) |f| {
        @field(ch, f.name) = !deepEql(@field(old.*, f.name), @field(new.*, f.name));
    }
    return ch;
}

fn deepEql(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    switch (@typeInfo(T)) {
        .@"struct" => |s| {
            inline for (s.fields) |f| if (!deepEql(@field(a, f.name), @field(b, f.name))) return false;
            return true;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("deepEql: only slices");
            if (a.len != b.len) return false;
            for (a, b) |x, y| if (!deepEql(x, y)) return false;
            return true;
        },
        .optional => {
            if (a == null or b == null) return a == null and b == null;
            return deepEql(a.?, b.?);
        },
        else => return a == b,
    }
}

// ------------------------------------------------------------ files

/// The file a write to `path` must replace: `path` itself, or the final
/// target when `path` is a symlink (so the link survives). A dangling
/// symlink is an error rather than silently becoming a regular file.
fn writeTarget(io: std.Io, arena: std.mem.Allocator, path: []const u8) ![]const u8 {
    const cwd = std.Io.Dir.cwd();
    var lb: [std.fs.max_path_bytes]u8 = undefined;
    _ = cwd.readLink(io, path, &lb) catch |e| switch (e) {
        error.NotLink, error.FileNotFound => return path,
        else => return e,
    };
    return cwd.realPathFileAlloc(io, path, arena) catch |e| switch (e) {
        error.FileNotFound => error.DanglingSymlink,
        else => e,
    };
}

/// Take an exclusive flock on `<target>.lock` beside the real config file,
/// creating the directory and lock file if needed. Writers hold it across
/// read, validate and write, so concurrent `config set`s never lose an
/// update. The lock file is left in place (removing it would race).
/// Release with `close`.
pub fn lockConfig(io: std.Io, arena: std.mem.Allocator, path: []const u8) !std.Io.File {
    const cwd = std.Io.Dir.cwd();
    const target = try writeTarget(io, arena, path);
    try cwd.createDirPath(io, std.fs.path.dirname(target) orelse ".");
    const lock_path = try std.fmt.allocPrint(arena, "{s}.lock", .{target});
    return cwd.createFile(io, lock_path, .{ .truncate = false, .lock = .exclusive });
}

/// Write `data` to `path` atomically: temp file next to the real target,
/// fsync, rename over it, fsync the directory. A symlinked `path` keeps its
/// link: the target is replaced in its own directory. An existing file keeps
/// its exact mode (fchmod, not umask-dependent) and, when run as root, its
/// owner and group (fchown). A new file gets the default mode minus umask.
pub fn writeAtomic(io: std.Io, arena: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    const linux = std.os.linux;
    const cwd = std.Io.Dir.cwd();
    const target = try writeTarget(io, arena, path);
    const dir = std.fs.path.dirname(target) orelse ".";
    try cwd.createDirPath(io, dir);
    const target_z = try arena.dupeZ(u8, target);
    var sx: linux.Statx = undefined;
    const exists = switch (linux.errno(linux.statx(linux.AT.FDCWD, target_z, 0, .{ .MODE = true, .UID = true, .GID = true }, &sx))) {
        .SUCCESS => true,
        .NOENT => false,
        else => return error.StatFailed,
    };
    const tmp = try std.fmt.allocPrint(arena, "{s}.tmp.{d}", .{ target, linux.getpid() });
    cwd.deleteFile(io, tmp) catch {};
    const f = try cwd.createFile(io, tmp, .{ .exclusive = true });
    var ok = false;
    defer if (!ok) cwd.deleteFile(io, tmp) catch {};
    {
        defer f.close(io);
        if (exists) {
            // chown first: it clears set-id bits that fchmod then restores.
            if (linux.geteuid() == 0 and linux.errno(linux.fchown(f.handle, sx.uid, sx.gid)) != .SUCCESS) return error.ChownFailed;
            if (linux.errno(linux.fchmod(f.handle, sx.mode & 0o7777)) != .SUCCESS) return error.ChmodFailed;
        }
        try f.writeStreamingAll(io, data);
        try f.sync(io);
    }
    try std.Io.Dir.rename(cwd, tmp, cwd, target, io);
    ok = true;
    // iterate=true opens O_RDONLY; the default is O_PATH, where fsync fails
    // with EBADF (the old code ignored that and never synced the directory).
    const d = try cwd.openDir(io, dir, .{ .iterate = true });
    defer d.close(io);
    if (linux.errno(linux.fsync(d.handle)) != .SUCCESS) return error.DirSyncFailed;
}

/// Commented default file written by `config init`. A test keeps it equal to
/// the built-in defaults.
pub const default_template =
    \\# pelican.toml: Pelican Core configuration.
    \\# Every key is optional; the values below are the built-in defaults.
    \\# Sizes: B, KiB/MiB/GiB/TiB (or K/M/G/T), KB/MB/GB/TB. Durations: ms, s, m, h.
    \\#   K/M/G/T and KiB/MiB/GiB/TiB are binary: x1024, x1024^2, x1024^3, x1024^4.
    \\#   KB/MB/GB/TB are decimal: x1000, x1000^2, x1000^3, x1000^4.
    \\#   So "512M" = "512MiB" = 536870912 bytes, but "512MB" = 512000000 bytes.
    \\# Rates: bps, Kbps, Mbps, Gbps. Edit live with `pelican config set <key> <value>`.
    \\
    \\[host]
    \\# The share of this machine Pelican may use. It never assumes it owns the host.
    \\memory = "6GiB"            # aggregate memory limit of the pelican cgroup
    \\cpu = 3.0                  # CPUs (fractions allowed)
    \\storage = "60GiB"          # disk for instances, checkpoints and images
    \\swap = "2GiB"
    \\network_bandwidth = "100Mbps"   # 0 = unlimited
    \\
    \\[runtime]
    \\max_instances = 1000       # persistent instances, active or not
    \\max_active_instances = 64  # running at once; must be <= max_instances
    \\max_pending_events = 100000
    \\data_dir = ""              # empty = platform default
    \\
    \\[instance]
    \\# Per-instance limits. Need memory_min <= memory_default <= memory_max <= host.memory.
    \\memory_default = "1GiB"
    \\memory_min = "32MiB"
    \\memory_max = "4GiB"
    \\memory_elastic = true
    \\cpu_weight = 100           # cgroup cpu.weight, 1..10000
    \\storage_max = "5GiB"
    \\
    \\[scheduler]
    \\policy = "fair-share"
    \\memory_high_watermark = 0.85   # need 0 < low < high < 1
    \\memory_low_watermark = 0.65
    \\preemption = true
    \\
    \\[hibernation]
    \\enabled = true
    \\idle_timeout = "15s"
    \\hibernate_on_await = true
    \\compression = "lz4"        # "lz4" or "none"
    \\lazy_restore = true
    \\
    \\[security]
    \\network = "deny"           # "deny" or "allow"
    \\privileged = false
    \\
    \\# Actions run a command in an instance when an event arrives. Example:
    \\# [actions.review]
    \\# on = "github.pull_request.opened"
    \\# instance = "review-agent"
    \\# command = ["agent", "review"]
    \\# hibernate_after = true
    \\# memory_max = "3GiB"      # optional, overrides instance.memory_max
    \\# cpu_weight = 200         # optional, overrides instance.cpu_weight
    \\
;

// ------------------------------------------------------------ commands

const Args = struct {
    config: ?[]const u8 = null,
    force: bool = false,
    pos: []const []const u8 = &.{},
};

fn parseArgs(arena: std.mem.Allocator, args: []const []const u8, err: *std.Io.Writer, cmd: []const u8) !?Args {
    var out: Args = .{};
    var pos: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--config")) {
            i += 1;
            if (i == args.len) {
                try err.print("pelican: config {s}: --config needs a path\n", .{cmd});
                return null;
            }
            out.config = args[i];
        } else if (std.mem.startsWith(u8, a, "--config=")) {
            out.config = a["--config=".len..];
        } else if (std.mem.eql(u8, a, "--force")) {
            out.force = true;
        } else if (std.mem.eql(u8, a, "--")) {
            try pos.appendSlice(arena, args[i + 1 ..]);
            break;
        } else try pos.append(arena, a);
    }
    if (out.config) |c| if (c.len == 0) {
        try err.print("pelican: config {s}: --config needs a path\n", .{cmd});
        return null;
    };
    out.pos = pos.items;
    return out;
}

fn printWarnings(err: *std.Io.Writer, path: []const u8, d: Diag) !void {
    for (d.warnings) |w| try err.print("pelican: warning: {s}:{s}\n", .{ path, w });
}

fn pathOrFail(ctx: *Ctx, arena: std.mem.Allocator, a: Args, cmd: []const u8) !?[]const u8 {
    return resolvePath(arena, ctx.env, a.config) catch |e| switch (e) {
        error.NoHome => {
            try ctx.err.print("pelican: config {s}: cannot find the config dir: set HOME or XDG_CONFIG_HOME, or pass --config PATH\n", .{cmd});
            return null;
        },
        else => e,
    };
}

/// `pelican config get [--config PATH] [<key>]`: one value, or the whole
/// effective config as TOML when no key is given.
pub fn cmdGet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try parseArgs(arena, args, ctx.err, "get") orelse return exit.usage;
    if (a.pos.len > 1) {
        try ctx.err.writeAll("usage: pelican config get [--config PATH] [<key>]\n");
        return exit.usage;
    }
    const path = try pathOrFail(ctx, arena, a, "get") orelse return exit.failure;
    var d: Diag = .{};
    const cfg = loadFile(arena, ctx.io, path, &d) catch |e| switch (e) {
        error.InvalidConfig => {
            try printWarnings(ctx.err, path, d);
            try ctx.err.writeAll("pelican: config: ");
            try d.print(ctx.err, path);
            return exit.failure;
        },
        else => return e,
    };
    try printWarnings(ctx.err, path, d);
    if (a.pos.len == 0) {
        try writeToml(&cfg, ctx.out);
        return exit.ok;
    }
    getKey(&cfg, a.pos[0], ctx.out) catch |e| switch (e) {
        error.UnknownKey => {
            try ctx.err.print("pelican: config get: unknown key '{s}'\n", .{a.pos[0]});
            return exit.failure;
        },
        else => return e,
    };
    try ctx.out.writeByte('\n');
    return exit.ok;
}

/// `pelican config set [--config PATH] <key> <value>`: validates, then
/// rewrites only that value in pelican.toml, atomically, keeping comments.
pub fn cmdSet(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try parseArgs(arena, args, ctx.err, "set") orelse return exit.usage;
    if (a.pos.len != 2) {
        try ctx.err.writeAll("usage: pelican config set [--config PATH] <key> <value>\n");
        return exit.usage;
    }
    const key = a.pos[0];
    const value = a.pos[1];
    const path = try pathOrFail(ctx, arena, a, "set") orelse return exit.failure;
    // Read under the lock so a concurrent set's write is seen, not lost.
    const lock = lockConfig(ctx.io, arena, path) catch |e| {
        try ctx.err.print("pelican: config set: {s}: cannot lock: {s}\n", .{ path, @errorName(e) });
        return exit.failure;
    };
    defer lock.close(ctx.io);
    const text: []const u8 = readFile(arena, ctx.io, path) catch |e| {
        try ctx.err.print("pelican: config set: {s}: cannot read: {s}\n", .{ path, @errorName(e) });
        return exit.failure;
    } orelse "";

    var d: Diag = .{};
    const r = setText(arena, text, key, value, &d) catch |e| switch (e) {
        error.InvalidConfig, error.UnknownKey => {
            try ctx.err.writeAll("pelican: config set: ");
            try d.print(ctx.err, path);
            return exit.failure;
        },
        else => return e,
    };
    try printWarnings(ctx.err, path, d);
    writeAtomic(ctx.io, arena, path, r) catch |e| {
        try ctx.err.print("pelican: config set: {s}: cannot write: {s}\n", .{ path, @errorName(e) });
        return exit.failure;
    };
    return exit.ok;
}

/// Pure core of `config set`: the new file text with `key` set to `value`.
/// Fails without changes if the current text or the result is invalid.
pub fn setText(arena: std.mem.Allocator, text: []const u8, key: []const u8, value: []const u8, d: *Diag) Error![]const u8 {
    var td: toml.Diag = .{};
    const doc = toml.parse(arena, text, &td) catch |e| {
        if (e == error.InvalidConfig) d.* = .{ .line = td.line, .col = td.col, .msg = try std.fmt.allocPrint(arena, "current file is invalid: {s}", .{td.msg}) };
        return e;
    };
    var cfg = try fromDoc(arena, doc, d);
    d.warnings = &.{};
    try setKeyDiag(arena, &cfg, key, value, d);
    try validate(arena, &cfg, d);
    const lit = try literalKey(arena, &cfg, key);
    const out = edit.setValue(arena, text, doc, key, lit) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InlineTable => {
            d.* = .{ .msg = try std.fmt.allocPrint(arena, "cannot add '{s}': its table is an inline table ({{ ... }}) in the file; edit that line by hand", .{key}) };
            return error.InvalidConfig;
        },
    };
    if (out.len > max_file_bytes) {
        d.* = .{ .msg = try std.fmt.allocPrint(arena, "refusing to write {d} bytes: config files are limited to 1 MiB ({d} bytes)", .{ out.len, max_file_bytes }) };
        return error.InvalidConfig;
    }
    // Re-parse what we will write: it must give exactly the new config.
    var d2: Diag = .{};
    const check = parseDiag(arena, out, &d2) catch {
        d.msg = try std.fmt.allocPrint(arena, "internal error: rewritten file does not parse: {s}", .{d2.msg});
        return error.InvalidConfig;
    };
    if (!deepEql(check, cfg)) {
        d.msg = "internal error: rewritten file does not match the requested change";
        return error.InvalidConfig;
    }
    d.warnings = d2.warnings;
    return out;
}

/// `pelican config init [--config PATH] [--force]`: write the commented
/// default file. Refuses to overwrite an existing file without --force.
/// Needs a route in main.zig (see report).
pub fn cmdInit(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    var arena_state = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try parseArgs(arena, args, ctx.err, "init") orelse return exit.usage;
    if (a.pos.len != 0) {
        try ctx.err.writeAll("usage: pelican config init [--config PATH] [--force]\n");
        return exit.usage;
    }
    const path = try pathOrFail(ctx, arena, a, "init") orelse return exit.failure;
    const lock = lockConfig(ctx.io, arena, path) catch |e| {
        try ctx.err.print("pelican: config init: {s}: cannot lock: {s}\n", .{ path, @errorName(e) });
        return exit.failure;
    };
    defer lock.close(ctx.io);
    if (!a.force) {
        if (std.Io.Dir.cwd().statFile(ctx.io, path, .{})) |_| {
            try ctx.err.print("pelican: config init: {s} already exists (use --force to overwrite)\n", .{path});
            return exit.failure;
        } else |_| {}
    }
    writeAtomic(ctx.io, arena, path, default_template) catch |e| {
        try ctx.err.print("pelican: config init: {s}: cannot write: {s}\n", .{ path, @errorName(e) });
        return exit.failure;
    };
    try ctx.out.print("{s}\n", .{path});
    return exit.ok;
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
