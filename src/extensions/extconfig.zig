//! `[extensions.<name>]` and `[policies.<name>]` tables (§6), read from
//! pelican.toml and from `<config dir>/extensions.d/*.toml`.
//!
//! The config module owns the full pelican.toml schema; until it carries
//! these tables, this file parses them itself with a small TOML subset:
//! `[a.b]` headers, `key = value` with basic/literal strings, integers,
//! booleans, arrays (may span lines) and inline tables. Tables other than
//! `extensions.*` and `policies.*` are skipped.
const std = @import("std");

pub const Error = error{ OutOfMemory, InvalidConfig, UnknownKey };

pub const EnvVar = struct { key: []const u8, value: []const u8 };

pub const ExtConfig = struct {
    name: []const u8,
    /// argv; command[0] is a path (relative to `base_dir`) or a $PATH name.
    command: []const []const u8 = &.{},
    enabled: bool = true,
    env: []const EnvVar = &.{},
    /// Handshake, hook and command reply deadline, ms.
    timeout_ms: u32 = 2000,
    /// Directory relative commands resolve against (the declaring file's dir).
    base_dir: []const u8 = "",
    /// Root daemon only: keep root instead of dropping to uid/gid.
    privileged: bool = false,
    uid: u32 = 65534,
    gid: u32 = 65534,
    /// RLIMIT_AS and cgroup memory.max for the extension process.
    memory_max: u64 = 256 * 1024 * 1024,
};

pub const PolicyConfig = struct {
    name: []const u8,
    /// Instance-name glob the policy applies to.
    match: []const u8 = "*",
    /// Cap on instance memory at spawn. null = no cap.
    memory_max: ?u64 = null,
    /// Network allowlist. Placeholder in v0.1: carried to the spawn outcome,
    /// not enforced (security.network still decides).
    network: []const []const u8 = &.{},
    /// Refuse to spawn matching instances.
    deny_spawn: bool = false,
};

pub const Parsed = struct {
    extensions: []const ExtConfig = &.{},
    policies: []const PolicyConfig = &.{},
};

/// Where a parse error happened. `msg` is static text.
pub const Diag = struct {
    line: usize = 0,
    msg: []const u8 = "",
};

// ---------------------------------------------------------------- values

const Value = union(enum) {
    string: []const u8,
    int: i64,
    boolean: bool,
    array: []const Value,
    table: []const KV,
};
const KV = struct { key: []const u8, value: Value };

const Parser = struct {
    arena: std.mem.Allocator,
    src: []const u8,
    pos: usize = 0,
    line: usize = 1,
    diag: *Diag,

    fn fail(p: *Parser, msg: []const u8) error{InvalidConfig} {
        p.diag.* = .{ .line = p.line, .msg = msg };
        return error.InvalidConfig;
    }

    fn peek(p: *Parser) ?u8 {
        return if (p.pos < p.src.len) p.src[p.pos] else null;
    }

    /// Skip spaces/tabs; with `nl`, also newlines and comments.
    fn skipWs(p: *Parser, nl: bool) void {
        while (p.peek()) |c| {
            if (c == ' ' or c == '\t' or c == '\r') {
                p.pos += 1;
            } else if (c == '#') {
                while (p.peek()) |d| : (p.pos += 1) if (d == '\n') break;
            } else if (nl and c == '\n') {
                p.pos += 1;
                p.line += 1;
            } else break;
        }
    }

    fn endOfLine(p: *Parser) Error!void {
        p.skipWs(false);
        if (p.peek()) |c| {
            if (c != '\n') return p.fail("unexpected text after value");
            p.pos += 1;
            p.line += 1;
        }
    }

    fn isBare(c: u8) bool {
        return std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
    }

    fn key(p: *Parser) Error![]const u8 {
        const c = p.peek() orelse return p.fail("expected key");
        if (c == '"' or c == '\'') return p.string();
        const start = p.pos;
        while (p.peek()) |d| : (p.pos += 1) if (!isBare(d)) break;
        if (p.pos == start) return p.fail("expected key");
        return p.src[start..p.pos];
    }

    fn string(p: *Parser) Error![]const u8 {
        const q = p.src[p.pos];
        p.pos += 1;
        var out: std.ArrayList(u8) = .empty;
        while (true) {
            const c = p.peek() orelse return p.fail("unterminated string");
            p.pos += 1;
            if (c == '\n') return p.fail("newline in string");
            if (c == q) break;
            if (c == '\\' and q == '"') {
                const e = p.peek() orelse return p.fail("unterminated string");
                p.pos += 1;
                const r: u8 = switch (e) {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    '"' => '"',
                    '\\' => '\\',
                    else => return p.fail("unsupported escape in string"),
                };
                try out.append(p.arena, r);
            } else try out.append(p.arena, c);
        }
        return out.items;
    }

    fn value(p: *Parser) Error!Value {
        const c = p.peek() orelse return p.fail("expected value");
        switch (c) {
            '"', '\'' => return .{ .string = try p.string() },
            '[' => {
                p.pos += 1;
                var items: std.ArrayList(Value) = .empty;
                while (true) {
                    p.skipWs(true);
                    const d = p.peek() orelse return p.fail("unterminated array");
                    if (d == ']') {
                        p.pos += 1;
                        break;
                    }
                    try items.append(p.arena, try p.value());
                    p.skipWs(true);
                    const e = p.peek() orelse return p.fail("unterminated array");
                    if (e == ',') {
                        p.pos += 1;
                    } else if (e != ']') return p.fail("expected , or ] in array");
                }
                return .{ .array = items.items };
            },
            '{' => {
                p.pos += 1;
                var kvs: std.ArrayList(KV) = .empty;
                p.skipWs(false);
                if (p.peek() == '}') {
                    p.pos += 1;
                    return .{ .table = kvs.items };
                }
                while (true) {
                    p.skipWs(false);
                    const k = try p.key();
                    p.skipWs(false);
                    if (p.peek() != '=') return p.fail("expected = in inline table");
                    p.pos += 1;
                    p.skipWs(false);
                    try kvs.append(p.arena, .{ .key = k, .value = try p.value() });
                    p.skipWs(false);
                    const e = p.peek() orelse return p.fail("unterminated inline table");
                    p.pos += 1;
                    if (e == '}') break;
                    if (e != ',') return p.fail("expected , or } in inline table");
                }
                return .{ .table = kvs.items };
            },
            else => {
                const start = p.pos;
                while (p.peek()) |d| : (p.pos += 1) if (!(isBare(d) or d == '+' or d == '.')) break;
                const tok = p.src[start..p.pos];
                if (std.mem.eql(u8, tok, "true")) return .{ .boolean = true };
                if (std.mem.eql(u8, tok, "false")) return .{ .boolean = false };
                var digits: std.ArrayList(u8) = .empty;
                for (tok) |d| if (d != '_') try digits.append(p.arena, d);
                const n = std.fmt.parseInt(i64, digits.items, 10) catch return p.fail("expected string, integer, boolean, array or table");
                return .{ .int = n };
            },
        }
    }
};

// ------------------------------------------------------------ interpret

/// "6GiB", "512MiB", "100M", "4096" -> bytes.
pub fn parseSize(s: []const u8) error{InvalidConfig}!u64 {
    const t = std.mem.trim(u8, s, " ");
    var i: usize = 0;
    while (i < t.len and std.ascii.isDigit(t[i])) i += 1;
    if (i == 0) return error.InvalidConfig;
    const n = std.fmt.parseInt(u64, t[0..i], 10) catch return error.InvalidConfig;
    const unit = t[i..];
    const mult: u64 = if (unit.len == 0 or std.mem.eql(u8, unit, "B"))
        1
    else if (std.mem.eql(u8, unit, "KiB") or std.mem.eql(u8, unit, "K"))
        1 << 10
    else if (std.mem.eql(u8, unit, "MiB") or std.mem.eql(u8, unit, "M"))
        1 << 20
    else if (std.mem.eql(u8, unit, "GiB") or std.mem.eql(u8, unit, "G"))
        1 << 30
    else
        return error.InvalidConfig;
    return std.math.mul(u64, n, mult) catch error.InvalidConfig;
}

/// "500ms", "2s", "1m", or an integer of ms -> ms.
pub fn parseDuration(s: []const u8) error{InvalidConfig}!u32 {
    var i: usize = 0;
    while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    if (i == 0) return error.InvalidConfig;
    const n = std.fmt.parseInt(u32, s[0..i], 10) catch return error.InvalidConfig;
    const unit = s[i..];
    const mult: u32 = if (unit.len == 0 or std.mem.eql(u8, unit, "ms"))
        1
    else if (std.mem.eql(u8, unit, "s"))
        1000
    else if (std.mem.eql(u8, unit, "m"))
        60_000
    else
        return error.InvalidConfig;
    return std.math.mul(u32, n, mult) catch error.InvalidConfig;
}

const Builder = struct {
    arena: std.mem.Allocator,
    base_dir: []const u8,
    exts: std.ArrayList(ExtConfig) = .empty,
    pols: std.ArrayList(PolicyConfig) = .empty,

    fn ext(b: *Builder, name: []const u8) Error!*ExtConfig {
        for (b.exts.items) |*e| if (std.mem.eql(u8, e.name, name)) return e;
        try b.exts.append(b.arena, .{ .name = name, .base_dir = b.base_dir });
        return &b.exts.items[b.exts.items.len - 1];
    }

    fn pol(b: *Builder, name: []const u8) Error!*PolicyConfig {
        for (b.pols.items) |*e| if (std.mem.eql(u8, e.name, name)) return e;
        try b.pols.append(b.arena, .{ .name = name });
        return &b.pols.items[b.pols.items.len - 1];
    }
};

fn strArray(p: *Parser, v: Value) Error![]const []const u8 {
    const arr = switch (v) {
        .array => |a| a,
        else => return p.fail("expected an array of strings"),
    };
    const out = try p.arena.alloc([]const u8, arr.len);
    for (arr, 0..) |item, i| out[i] = switch (item) {
        .string => |s| s,
        else => return p.fail("expected an array of strings"),
    };
    return out;
}

fn str(p: *Parser, v: Value) Error![]const u8 {
    return switch (v) {
        .string => |s| s,
        else => p.fail("expected a string"),
    };
}

fn boolean(p: *Parser, v: Value) Error!bool {
    return switch (v) {
        .boolean => |b| b,
        else => p.fail("expected true or false"),
    };
}

fn size(p: *Parser, v: Value) Error!u64 {
    return switch (v) {
        .int => |n| if (n < 0) p.fail("size must be positive") else @intCast(n),
        .string => |s| parseSize(s) catch p.fail("bad size (use e.g. \"512MiB\")"),
        else => p.fail("expected a size"),
    };
}

fn uint32(p: *Parser, v: Value) Error!u32 {
    return switch (v) {
        .int => |n| std.math.cast(u32, n) orelse p.fail("number out of range"),
        else => p.fail("expected an integer"),
    };
}

fn envTable(p: *Parser, e: *ExtConfig, kvs: []const KV) Error!void {
    var list: std.ArrayList(EnvVar) = .empty;
    try list.appendSlice(p.arena, e.env);
    for (kvs) |kv| try list.append(p.arena, .{ .key = kv.key, .value = try str(p, kv.value) });
    e.env = list.items;
}

fn setExt(p: *Parser, e: *ExtConfig, k: []const u8, v: Value) Error!void {
    const eq = std.mem.eql;
    if (eq(u8, k, "command")) {
        e.command = try strArray(p, v);
    } else if (eq(u8, k, "enabled")) {
        e.enabled = try boolean(p, v);
    } else if (eq(u8, k, "env")) {
        switch (v) {
            .table => |kvs| try envTable(p, e, kvs),
            else => return p.fail("env must be a table: env = { KEY = \"value\" }"),
        }
    } else if (eq(u8, k, "timeout")) {
        e.timeout_ms = switch (v) {
            .int => |n| std.math.cast(u32, n) orelse return p.fail("timeout out of range"),
            .string => |s| parseDuration(s) catch return p.fail("bad timeout (use e.g. \"2s\" or \"500ms\")"),
            else => return p.fail("timeout must be ms or a duration string"),
        };
        if (e.timeout_ms == 0) return p.fail("timeout must be > 0");
    } else if (eq(u8, k, "privileged")) {
        e.privileged = try boolean(p, v);
    } else if (eq(u8, k, "uid")) {
        e.uid = try uint32(p, v);
    } else if (eq(u8, k, "gid")) {
        e.gid = try uint32(p, v);
    } else if (eq(u8, k, "memory_max")) {
        e.memory_max = try size(p, v);
    } else {
        p.diag.* = .{ .line = p.line, .msg = "unknown key in [extensions.*] (command, enabled, env, timeout, privileged, uid, gid, memory_max)" };
        return error.UnknownKey;
    }
}

fn setPolicy(p: *Parser, o: *PolicyConfig, k: []const u8, v: Value) Error!void {
    const eq = std.mem.eql;
    if (eq(u8, k, "match")) {
        o.match = try str(p, v);
    } else if (eq(u8, k, "memory_max")) {
        o.memory_max = try size(p, v);
    } else if (eq(u8, k, "network")) {
        o.network = try strArray(p, v);
    } else if (eq(u8, k, "deny_spawn")) {
        o.deny_spawn = try boolean(p, v);
    } else {
        p.diag.* = .{ .line = p.line, .msg = "unknown key in [policies.*] (match, memory_max, network, deny_spawn)" };
        return error.UnknownKey;
    }
}

const Section = union(enum) { skip, ext: []const u8, ext_env: []const u8, policy: []const u8 };

/// Parse one TOML file's extension and policy tables.
pub fn parse(arena: std.mem.Allocator, text: []const u8, base_dir: []const u8, diag: *Diag) Error!Parsed {
    var b: Builder = .{ .arena = arena, .base_dir = base_dir };
    try parseInto(&b, text, diag);
    return finish(&b, diag);
}

fn parseInto(b: *Builder, text: []const u8, diag: *Diag) Error!void {
    var p: Parser = .{ .arena = b.arena, .src = text, .diag = diag };
    var sec: Section = .skip;
    while (true) {
        p.skipWs(true);
        const c = p.peek() orelse break;
        if (c == '[') {
            p.pos += 1;
            if (p.peek() == '[') return p.fail("arrays of tables are not supported here");
            var path: std.ArrayList([]const u8) = .empty;
            while (true) {
                p.skipWs(false);
                try path.append(b.arena, try p.key());
                p.skipWs(false);
                const d = p.peek() orelse return p.fail("unterminated table header");
                p.pos += 1;
                if (d == ']') break;
                if (d != '.') return p.fail("bad table header");
            }
            try p.endOfLine();
            const s = path.items;
            const eq = std.mem.eql;
            sec = .skip;
            if (s.len >= 1 and eq(u8, s[0], "extensions")) {
                if (s.len == 2) {
                    sec = .{ .ext = s[1] };
                    _ = try b.ext(s[1]);
                } else if (s.len == 3 and eq(u8, s[2], "env")) {
                    sec = .{ .ext_env = s[1] };
                    _ = try b.ext(s[1]);
                } else return p.fail("expected [extensions.<name>] or [extensions.<name>.env]");
            } else if (s.len >= 1 and eq(u8, s[0], "policies")) {
                if (s.len != 2) return p.fail("expected [policies.<name>]");
                sec = .{ .policy = s[1] };
                _ = try b.pol(s[1]);
            }
            continue;
        }
        const k = try p.key();
        p.skipWs(false);
        if (p.peek() != '=') return p.fail("expected =");
        p.pos += 1;
        p.skipWs(false);
        const v = try p.value();
        switch (sec) {
            .skip => {},
            .ext => |n| try setExt(&p, try b.ext(n), k, v),
            .ext_env => |n| try envTable(&p, try b.ext(n), &.{.{ .key = k, .value = v }}),
            .policy => |n| try setPolicy(&p, try b.pol(n), k, v),
        }
        try p.endOfLine();
    }
}

fn finish(b: *Builder, diag: *Diag) Error!Parsed {
    for (b.exts.items) |e| {
        if (e.command.len == 0) {
            diag.* = .{ .msg = "an [extensions.*] table needs command = [\"path\", ...]" };
            return error.InvalidConfig;
        }
    }
    return .{ .extensions = b.exts.items, .policies = b.pols.items };
}

/// Read `<config_dir>/pelican.toml` (if present) and then every
/// `<config_dir>/extensions.d/*.toml` in name order. A later table with the
/// same name adds to (and overrides keys of) the earlier one. On error,
/// `diag_file` names the file at fault.
pub fn load(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8, diag: *Diag, diag_file: *[]const u8) Error!Parsed {
    var b: Builder = .{ .arena = arena, .base_dir = config_dir };
    const cwd = std.Io.Dir.cwd();
    const main_path = try std.fs.path.join(arena, &.{ config_dir, "pelican.toml" });
    if (cwd.readFileAlloc(io, main_path, arena, .limited(1 << 20))) |text| {
        diag_file.* = main_path;
        try parseInto(&b, text, diag);
    } else |_| {}

    const d_path = try std.fs.path.join(arena, &.{ config_dir, "extensions.d" });
    var names: std.ArrayList([]const u8) = .empty;
    if (cwd.openDir(io, d_path, .{ .iterate = true })) |dir_c| {
        var dir = dir_c;
        defer dir.close(io);
        var it = dir.iterate();
        while (it.next(io) catch null) |ent| {
            if (ent.kind != .file and ent.kind != .sym_link) continue;
            if (!std.mem.endsWith(u8, ent.name, ".toml")) continue;
            try names.append(arena, try arena.dupe(u8, ent.name));
        }
    } else |_| {}
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, a: []const u8, z: []const u8) bool {
            return std.mem.lessThan(u8, a, z);
        }
    }.lt);
    b.base_dir = d_path;
    for (names.items) |n| {
        const path = try std.fs.path.join(arena, &.{ d_path, n });
        const text = cwd.readFileAlloc(io, path, arena, .limited(1 << 20)) catch {
            diag.* = .{ .msg = "cannot read file" };
            diag_file.* = path;
            return error.InvalidConfig;
        };
        diag_file.* = path;
        try parseInto(&b, text, diag);
    }
    diag_file.* = "";
    return finish(&b, diag);
}

test "parse extensions and policies" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var d: Diag = .{};
    const text =
        \\[host]
        \\memory = "6GiB"   # other module's table, skipped
        \\
        \\[extensions.logger]
        \\command = ["./echo-logger", "--x"]
        \\timeout = "500ms"
        \\env = { LOG_FILE = "/tmp/x.log" }
        \\
        \\[extensions.logger.env]
        \\MORE = 'yes'
        \\
        \\[extensions.off]
        \\command = [
        \\  "/bin/true",
        \\]
        \\enabled = false
        \\memory_max = "64MiB"
        \\
        \\[policies.small]
        \\match = "review-*"
        \\memory_max = "2GiB"
        \\network = ["api.github.com"]
    ;
    const r = try parse(a, text, "/etc/pelican", &d);
    try std.testing.expectEqual(@as(usize, 2), r.extensions.len);
    const l = r.extensions[0];
    try std.testing.expectEqualStrings("logger", l.name);
    try std.testing.expectEqualStrings("--x", l.command[1]);
    try std.testing.expectEqual(@as(u32, 500), l.timeout_ms);
    try std.testing.expectEqual(@as(usize, 2), l.env.len);
    try std.testing.expectEqualStrings("MORE", l.env[1].key);
    try std.testing.expectEqualStrings("/etc/pelican", l.base_dir);
    try std.testing.expect(!r.extensions[1].enabled);
    try std.testing.expectEqual(@as(u64, 64 << 20), r.extensions[1].memory_max);
    try std.testing.expectEqual(@as(u64, 2 << 30), r.policies[0].memory_max.?);
    try std.testing.expectEqualStrings("api.github.com", r.policies[0].network[0]);
}

test "parse errors carry a line" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var d: Diag = .{};
    try std.testing.expectError(error.UnknownKey, parse(a, "[extensions.x]\ncommand=[\"a\"]\ncomand = 1\n", "", &d));
    try std.testing.expectEqual(@as(usize, 3), d.line);
    try std.testing.expectError(error.InvalidConfig, parse(a, "[extensions.x]\ncommand = \"a\n", "", &d));
    try std.testing.expectError(error.InvalidConfig, parse(a, "[extensions.x]\nenabled = true\n", "", &d));
    try std.testing.expectError(error.InvalidConfig, parse(a, "[extensions.x]\ncommand=[\"a\"]\ntimeout = \"2 parsecs\"\n", "", &d));
}

test "examples/workflows/review-fix-test.toml parses" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const text = std.Io.Dir.cwd().readFileAlloc(io, "examples/workflows/review-fix-test.toml", a, .limited(1 << 20)) catch return error.SkipZigTest;
    var d: Diag = .{};
    const r = try parse(a, text, "/etc/pelican", &d);
    try std.testing.expectEqual(@as(usize, 2), r.extensions.len);
    try std.testing.expectEqualStrings("github-webhook", r.extensions[0].name);
    try std.testing.expectEqual(@as(usize, 2), r.policies.len);
    try std.testing.expectEqual(@as(?u64, 1 << 30), r.policies[1].memory_max);
}

test "sizes and durations" {
    try std.testing.expectEqual(@as(u64, 3 << 30), try parseSize("3GiB"));
    try std.testing.expectEqual(@as(u64, 4096), try parseSize("4096"));
    try std.testing.expectError(error.InvalidConfig, parseSize("lots"));
    try std.testing.expectEqual(@as(u32, 2000), try parseDuration("2s"));
    try std.testing.expectEqual(@as(u32, 250), try parseDuration("250"));
}
