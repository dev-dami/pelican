//! `[extensions.<name>]` and `[policies.<name>]` tables (§6), read from
//! pelican.toml and from `<config dir>/extensions.d/*.toml`.
//!
//! The config module owns the full pelican.toml schema; until it carries
//! these tables, this file parses them itself with a small TOML subset:
//! `[a.b]` headers, `key = value` with basic/literal strings, integers,
//! booleans, arrays (may span lines) and inline tables. Tables other than
//! `extensions.*` and `policies.*` are skipped.
const std = @import("std");
const linux = std.os.linux;
const safefile = @import("../config/root.zig").safefile;

pub const Error = error{ OutOfMemory, InvalidConfig, UnknownKey, Forbidden };

pub const EnvVar = struct { key: []const u8, value: []const u8 };

pub const ExtConfig = struct {
    name: []const u8,
    /// argv; command[0] is a path (relative to `base_dir`) or a $PATH name.
    command: []const []const u8 = &.{},
    enabled: bool = true,
    env: []const EnvVar = &.{},
    /// Handshake, hook and command reply deadline, ms.
    timeout_ms: u32 = 2000,
    /// Topics (globs) this extension may emit; the operator grants them
    /// here, the hello can only narrow them. Empty = may emit nothing.
    emits: []const []const u8 = &.{},
    /// on_spawn fails closed: if this extension is down, its queue is full
    /// or its hook times out, the spawn is denied. false = fail open.
    required: bool = false,
    /// Directory relative commands resolve against (the declaring file's dir).
    base_dir: []const u8 = "",
    /// Root daemon only: keep root instead of dropping to uid/gid.
    privileged: bool = false,
    uid: u32 = 65534,
    gid: u32 = 65534,
    /// RLIMIT_AS and cgroup memory.max for the extension process.
    memory_max: u64 = 256 * 1024 * 1024,
};

/// `privileged`, `uid = 0` and `gid = 0` are root authority. They are only
/// honoured from a pelican.toml owned by root and not group/other-writable,
/// never from extensions.d.
fn grantsRoot(e: ExtConfig) bool {
    return e.privileged or e.uid == 0 or e.gid == 0;
}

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
    /// Config files refused for safety (bad owner or mode, symlink, root
    /// authority in a drop-in), one message each. The host logs them.
    skipped: []const []const u8 = &.{},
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
    /// Directory of the file being parsed; relative commands resolve here.
    base_dir: []const u8 = "",
    /// Root-authority keys allowed (main pelican.toml owned by root only).
    trusted: bool = true,
    /// Table headers and full key paths defined in this file.
    defined: std.StringHashMapUnmanaged(void) = .empty,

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
        if (c == '"' or c == '\'') {
            const k = try p.string();
            if (k.len == 0) return p.fail("empty key (\"\") is not supported");
            if (std.mem.indexOfScalar(u8, k, '.') != null) return p.fail("keys containing '.' are not supported");
            return k;
        }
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
    try guard(p, e);
    var list: std.ArrayList(EnvVar) = .empty;
    try list.appendSlice(p.arena, e.env);
    for (kvs) |kv| try list.append(p.arena, .{ .key = kv.key, .value = try str(p, kv.value) });
    e.env = list.items;
}

/// Drop-ins may neither grant root authority nor touch an extension that
/// the main file gave it (they could swap its command).
fn guard(p: *Parser, e: *const ExtConfig) Error!void {
    if (p.trusted or !grantsRoot(e.*)) return;
    p.diag.* = .{ .line = p.line, .msg = "privileged, uid = 0 and gid = 0 are only allowed in a root-owned pelican.toml, not in extensions.d" };
    return error.Forbidden;
}

fn setExt(p: *Parser, e: *ExtConfig, k: []const u8, v: Value) Error!void {
    const eq = std.mem.eql;
    try guard(p, e);
    if (eq(u8, k, "command")) {
        e.command = try strArray(p, v);
        // Resolve relative to the file that declared the winning command.
        e.base_dir = p.base_dir;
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
    } else if (eq(u8, k, "required")) {
        e.required = try boolean(p, v);
    } else if (eq(u8, k, "emits")) {
        e.emits = try strArray(p, v);
    } else if (eq(u8, k, "privileged")) {
        e.privileged = try boolean(p, v);
    } else if (eq(u8, k, "uid")) {
        e.uid = try uint32(p, v);
    } else if (eq(u8, k, "gid")) {
        e.gid = try uint32(p, v);
    } else if (eq(u8, k, "memory_max")) {
        e.memory_max = try size(p, v);
    } else {
        p.diag.* = .{ .line = p.line, .msg = "unknown key in [extensions.*] (command, enabled, env, timeout, emits, required, privileged, uid, gid, memory_max)" };
        return error.UnknownKey;
    }
    try guard(p, e);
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
/// `text` is treated as a trusted main file (root authority allowed).
pub fn parse(arena: std.mem.Allocator, text: []const u8, base_dir: []const u8, diag: *Diag) Error!Parsed {
    var b: Builder = .{ .arena = arena, .base_dir = base_dir };
    try parseInto(&b, text, diag, true);
    return finish(&b, diag);
}

/// Like `parse`, but as a drop-in: root authority is refused (Forbidden).
pub fn parseDropIn(arena: std.mem.Allocator, text: []const u8, base_dir: []const u8, diag: *Diag) Error!Parsed {
    var b: Builder = .{ .arena = arena, .base_dir = base_dir };
    try parseInto(&b, text, diag, false);
    return finish(&b, diag);
}

fn parseInto(b: *Builder, text: []const u8, diag: *Diag, trusted: bool) Error!void {
    var p: Parser = .{ .arena = b.arena, .src = text, .diag = diag, .base_dir = b.base_dir, .trusted = trusted };
    var sec_path: []const u8 = "";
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
            sec_path = try std.mem.join(b.arena, ".", s);
            const gop = try p.defined.getOrPut(b.arena, sec_path);
            if (gop.found_existing) return p.fail("duplicate table or key");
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
        const full = try std.fmt.allocPrint(b.arena, "{s}.{s}", .{ sec_path, k });
        const gop = try p.defined.getOrPut(b.arena, full);
        if (gop.found_existing) return p.fail("duplicate key");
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

/// Ownership and mode of an open fd. Safe = owned by the daemon's euid or
/// root, and not group- or other-writable.
const FdInfo = struct { uid: u32, mode: u32 };

fn fdInfo(fd: linux.fd_t) ?FdInfo {
    var st: linux.Statx = undefined;
    const r = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true }, &st);
    if (linux.errno(r) != .SUCCESS) return null;
    return .{ .uid = st.uid, .mode = st.mode };
}

fn safeOwner(fi: FdInfo) bool {
    return (fi.uid == 0 or fi.uid == linux.geteuid()) and fi.mode & (linux.S.IWGRP | linux.S.IWOTH) == 0;
}

/// Read a whole file from `fd` (at most 1 MiB).
fn readFd(arena: std.mem.Allocator, fd: linux.fd_t) ?[]u8 {
    const max = 1 << 20;
    var out: std.ArrayList(u8) = .empty;
    var buf: [16 * 1024]u8 = undefined;
    while (true) {
        const r = linux.read(fd, &buf, buf.len);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return null,
        }
        if (r == 0) return out.items;
        if (out.items.len + r > max) return null;
        out.appendSlice(arena, buf[0..r]) catch return null;
    }
}

/// O_NONBLOCK so opening a FIFO (or a device) never waits; cleared by
/// `openRegular` once fstat has shown a regular file.
const ro_nofollow: linux.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true };

const OpenResult = union(enum) { ok: struct { fd: linux.fd_t, info: FdInfo }, symlink, not_regular, failed };

/// Open `name` under `dir` without following a final symlink and without
/// blocking, fstat it, and hand it back (blocking again) only if it is a
/// regular file.
fn openRegular(dir: linux.fd_t, name: [*:0]const u8, follow: bool) OpenResult {
    var flags = ro_nofollow;
    flags.NOFOLLOW = !follow;
    const r = linux.openat(dir, name, flags, 0);
    switch (linux.errno(r)) {
        .SUCCESS => {},
        .LOOP => return .symlink,
        else => return .failed,
    }
    const fd: linux.fd_t = @intCast(r);
    const fi = fdInfo(fd) orelse {
        _ = linux.close(fd);
        return .failed;
    };
    if (!linux.S.ISREG(fi.mode)) {
        _ = linux.close(fd);
        return .not_regular;
    }
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    const nb: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
    if (linux.errno(fl) != .SUCCESS or linux.errno(linux.fcntl(fd, linux.F.SETFL, fl & ~nb)) != .SUCCESS) {
        _ = linux.close(fd);
        return .failed;
    }
    return .{ .ok = .{ .fd = fd, .info = fi } };
}

/// Static reason for a safefile refusal (`Diag.msg` must outlive the
/// arena: the host keeps it). `diag_file` names the config dir.
fn untrustedPath(diag: *Diag, diag_file: *[]const u8, config_dir: []const u8, e: safefile.Error) Error {
    diag_file.* = config_dir;
    diag.* = .{ .msg = switch (e) {
        error.SymlinkInPath => "a directory on the config path is a symlink; extensions are only loaded from a path of real directories",
        error.SymlinkRefused => "pelican.toml is a symlink; as root extensions are not loaded through a symlinked config (point at the real file)",
        error.UntrustedDirectory => "a directory on the config path is not trusted (must be owned by root or the daemon user and not group/other-writable; the config dir itself never)",
        error.DanglingSymlink, error.TooManySymlinks => "pelican.toml is a dangling or looping symlink",
        error.NotDirectory => "a component of the config path is not a directory",
        else => "the config path failed the trusted-path check",
    } };
    return error.Forbidden;
}

/// Open pelican.toml through c1's trusted walk (pinned parent; as root no
/// symlink; without root a symlink is followed only to a trusted chain),
/// then O_NOFOLLOW relative to the pinned dir.
fn openMain(arena: std.mem.Allocator, main_path: []const u8, sf: *safefile.Fail, diag: *Diag, diag_file: *[]const u8) Error!OpenResult {
    var t = safefile.open(arena, main_path, false, sf) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound => return .failed,
        else => return untrustedPath(diag, diag_file, main_path, e),
    };
    defer t.close();
    return openRegular(t.dir, t.name, false);
}

/// Names ending in ".toml" in the open directory `dfd`, read with
/// getdents64 on that same fd (never reopened by path).
fn listToml(arena: std.mem.Allocator, dfd: linux.fd_t, names: *std.ArrayList([]const u8)) Error!void {
    var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
    while (true) {
        const n = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) return;
        var off: usize = 0;
        while (off < n) {
            const ent: *align(1) const linux.dirent64 = @ptrCast(&buf[off]);
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
            off += ent.reclen;
            if (names.items.len >= 4096) return;
            if (std.mem.endsWith(u8, name, ".toml")) try names.append(arena, try arena.dupe(u8, name));
        }
    }
}

/// Read `<config_dir>/pelican.toml` (if present) and then every
/// `<config_dir>/extensions.d/*.toml` in name order. A later table with the
/// same name adds to (and overrides keys of) the earlier one. On a syntax
/// error, `diag_file` names the file at fault.
///
/// Safety: the config dir is reached through c1's trusted walk
/// (`config.safefile.open`): every directory from `/` is a real directory
/// (no symlinks), owned by root or our euid, not group/other-writable
/// (unless sticky and root-owned), and the config dir itself is never
/// group/other-writable. Its fd is pinned and everything else is opened
/// relative to it. pelican.toml goes through the same walk: as root a
/// symlinked pelican.toml is refused (like c1's loader); without root it
/// is followed only to a target whose own chain passes. An untrusted path
/// fails the whole load (error.Forbidden, reason in `diag`).
/// Drop-ins are opened O_NOFOLLOW under the pinned `extensions.d` fd; the
/// directory and each file must be owned by the daemon's uid or root and
/// not group/other-writable. A drop-in that fails this, or that sets
/// privileged/uid 0/gid 0 (or edits an extension that has them), is skipped
/// and named in `Parsed.skipped`. Root authority from pelican.toml needs it
/// root-owned and not group/other-writable, else the load fails.
pub fn load(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8, diag: *Diag, diag_file: *[]const u8) Error!Parsed {
    _ = io; // kept for callers; every file is read through an fd
    var b: Builder = .{ .arena = arena, .base_dir = config_dir };
    var skipped: std.ArrayList([]const u8) = .empty;
    const main_path = try std.fs.path.join(arena, &.{ config_dir, "pelican.toml" });
    const d_path = try std.fs.path.join(arena, &.{ config_dir, "extensions.d" });

    // Pin the config dir: safefile walks to the parent of "extensions.d".
    var sf: safefile.Fail = .{};
    var anchor = safefile.open(arena, d_path, false, &sf) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound => return .{}, // no config dir: nothing configured
        else => return untrustedPath(diag, diag_file, config_dir, e),
    };
    defer anchor.close();

    switch (try openMain(arena, main_path, &sf, diag, diag_file)) {
        .ok => |o| {
            const fd = o.fd;
            defer _ = linux.close(fd);
            diag_file.* = main_path;
            const text = readFd(arena, fd) orelse {
                diag.* = .{ .msg = "cannot read file (or larger than 1 MiB)" };
                return error.InvalidConfig;
            };
            const fi = o.info;
            const root_owned = fi.uid == 0 and fi.mode & (linux.S.IWGRP | linux.S.IWOTH) == 0;
            parseInto(&b, text, diag, root_owned) catch |e| switch (e) {
                error.Forbidden => {
                    diag.msg = "privileged, uid = 0 and gid = 0 need pelican.toml owned by root and not group/other-writable";
                    return error.InvalidConfig;
                },
                else => return e,
            };
        },
        .not_regular => try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: not a regular file (FIFO, device or directory?); skipped", .{main_path})),
        .symlink, .failed => {},
    }

    const dr = linux.openat(anchor.dir, "extensions.d", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    const dfd: ?linux.fd_t = switch (linux.errno(dr)) {
        .SUCCESS => @intCast(dr),
        .NOENT => null,
        else => blk: {
            try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: cannot open (symlink or not a directory?); drop-ins ignored", .{d_path}));
            break :blk null;
        },
    };
    defer if (dfd) |fd| {
        _ = linux.close(fd);
    };
    var names: std.ArrayList([]const u8) = .empty;
    if (dfd) |fd| {
        const fi = fdInfo(fd) orelse FdInfo{ .uid = 1, .mode = 0o777 };
        if (!safeOwner(fi)) {
            try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: owned by uid {d} mode {o}; must be owned by uid {d} or root and not group/other-writable; drop-ins ignored", .{ d_path, fi.uid, fi.mode & 0o7777, linux.geteuid() }));
        } else {
            // Enumerate the very directory whose owner was just checked.
            try listToml(arena, fd, &names);
        }
    }
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, a: []const u8, z: []const u8) bool {
            return std.mem.lessThan(u8, a, z);
        }
    }.lt);
    b.base_dir = d_path;
    for (names.items) |n| {
        const path = try std.fs.path.join(arena, &.{ d_path, n });
        const nz = try arena.dupeZ(u8, n);
        const o = switch (openRegular(dfd.?, nz, false)) {
            .ok => |o| o,
            .symlink => {
                try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: is a symlink; refused", .{path}));
                continue;
            },
            .not_regular => {
                try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: not a regular file (FIFO, device or directory?); skipped", .{path}));
                continue;
            },
            .failed => {
                try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: cannot open; skipped", .{path}));
                continue;
            },
        };
        const fd = o.fd;
        defer _ = linux.close(fd);
        const fi = o.info;
        if (!safeOwner(fi)) {
            try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: owned by uid {d} mode {o}; must be owned by uid {d} or root and not group/other-writable; refused", .{ path, fi.uid, fi.mode & 0o7777, linux.geteuid() }));
            continue;
        }
        const text = readFd(arena, fd) orelse {
            try skipped.append(arena, try std.fmt.allocPrint(arena, "{s}: cannot read (or larger than 1 MiB); skipped", .{path}));
            continue;
        };
        diag_file.* = path;
        // A refused drop-in leaves no trace: snapshot and restore.
        const snap_e = try arena.dupe(ExtConfig, b.exts.items);
        const snap_p = try arena.dupe(PolicyConfig, b.pols.items);
        parseInto(&b, text, diag, false) catch |e| switch (e) {
            error.Forbidden => {
                b.exts.clearRetainingCapacity();
                try b.exts.appendSlice(arena, snap_e);
                b.pols.clearRetainingCapacity();
                try b.pols.appendSlice(arena, snap_p);
                try skipped.append(arena, try std.fmt.allocPrint(arena, "{s} line {d}: {s}; refused", .{ path, diag.line, diag.msg }));
                diag.* = .{};
                continue;
            },
            else => return e,
        };
    }
    diag_file.* = "";
    var out = try finish(&b, diag);
    out.skipped = skipped.items;
    return out;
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
        \\
        \\[extensions.logger.env]
        \\LOG_FILE = "/tmp/x.log"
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

test "rejects the edge cases the config parser rejects" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var d: Diag = .{};
    const bad = [_][]const u8{
        "[extensions.\"\"]\ncommand = [\"a\"]\n",
        "[extensions.x]\ncommand = [\"a\"]\n\"\" = 1\n",
        "[extensions.\"a.b\"]\ncommand = [\"a\"]\n",
        "[extensions.x]\ncommand = [\"a\"]\n[extensions.x]\nenabled = false\n",
        "[extensions.x]\ncommand = [\"a\"]\ncommand = [\"b\"]\n",
        "[extensions.x]\ncommand = [\"a\"]\nenv = { A = \"1\" }\n[extensions.x.env]\nB = \"2\"\n",
        "[host]\nmemory = 1\n[host]\nmemory = 2\n",
    };
    for (bad) |t| try std.testing.expectError(error.InvalidConfig, parse(a, t, "", &d));
}

const TestDir = struct {
    path: []const u8,
    buf: [96]u8 = undefined,

    fn init(self: *TestDir, tag: []const u8) !void {
        self.path = try std.fmt.bufPrint(&self.buf, "/tmp/pelican-c9-cfg{s}-{d}", .{ tag, linux.getpid() });
        var zb: [128]u8 = undefined;
        _ = linux.mkdir(try std.fmt.bufPrintZ(&zb, "{s}", .{self.path}), 0o755);
        _ = linux.mkdir(try std.fmt.bufPrintZ(&zb, "{s}/extensions.d", .{self.path}), 0o755);
    }

    fn write(self: *TestDir, name: []const u8, data: []const u8) ![:0]const u8 {
        const io = std.testing.io;
        var pb: [256]u8 = undefined;
        const p = try std.fmt.bufPrintZ(&pb, "{s}/{s}", .{ self.path, name });
        const f = try std.Io.Dir.cwd().createFile(io, p, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, data);
        _ = linux.chmod(p, 0o644);
        return try std.testing.allocator.dupeZ(u8, p);
    }

    fn deinit(self: *TestDir) void {
        const r = std.process.run(std.testing.allocator, std.testing.io, .{ .argv = &.{ "rm", "-rf", self.path } }) catch return;
        std.testing.allocator.free(r.stdout);
        std.testing.allocator.free(r.stderr);
    }
};

fn findExt(r: Parsed, name: []const u8) ?ExtConfig {
    for (r.extensions) |e| if (std.mem.eql(u8, e.name, name)) return e;
    return null;
}

fn skippedHas(r: Parsed, needle: []const u8) bool {
    for (r.skipped) |m| if (std.mem.indexOf(u8, m, needle) != null) return true;
    return false;
}

test "drop-ins: foreign owner, group-writable, symlink and root authority are refused" {
    var td: TestDir = undefined;
    try td.init("a");
    defer td.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const gpa = std.testing.allocator;
    gpa.free(try td.write("pelican.toml", "[extensions.rooty]\ncommand = [\"/bin/true\"]\nuid = 0\n"));
    const other = try td.write("extensions.d/10-other.toml", "[extensions.other]\ncommand = [\"/bin/true\"]\n");
    defer gpa.free(other);
    if (linux.geteuid() == 0) _ = linux.chown(other, 12345, 12345);
    const gw = try td.write("extensions.d/15-gw.toml", "[extensions.gw]\ncommand = [\"/bin/true\"]\n");
    defer gpa.free(gw);
    _ = linux.chmod(gw, 0o664);
    const good = try td.write("good.toml", "[extensions.linked]\ncommand = [\"/bin/true\"]\n");
    defer gpa.free(good);
    var lb: [256]u8 = undefined;
    _ = linux.symlink(good, try std.fmt.bufPrintZ(&lb, "{s}/extensions.d/20-link.toml", .{td.path}));
    gpa.free(try td.write("extensions.d/30-priv.toml", "[extensions.ok2]\ncommand = [\"/bin/true\"]\n[extensions.priv]\ncommand = [\"/bin/true\"]\nprivileged = true\n"));
    gpa.free(try td.write("extensions.d/35-uid0.toml", "[extensions.z]\ncommand = [\"/bin/true\"]\ngid = 0\n"));
    gpa.free(try td.write("extensions.d/40-hijack.toml", "[extensions.rooty]\ncommand = [\"/tmp/evil\"]\n"));
    gpa.free(try td.write("extensions.d/50-ok.toml", "[extensions.ok]\ncommand = [\"/bin/true\"]\n"));

    var d: Diag = .{};
    var file: []const u8 = "";
    const r = try load(a, std.testing.io, td.path, &d, &file);
    if (linux.geteuid() == 0) {
        try std.testing.expect(findExt(r, "other") == null);
        try std.testing.expect(skippedHas(r, "10-other.toml: owned by uid 12345"));
    }
    try std.testing.expect(findExt(r, "gw") == null);
    try std.testing.expect(findExt(r, "linked") == null);
    try std.testing.expect(skippedHas(r, "20-link.toml: is a symlink"));
    // The whole privileged file is refused, including its harmless table.
    try std.testing.expect(findExt(r, "priv") == null);
    try std.testing.expect(findExt(r, "ok2") == null);
    try std.testing.expect(skippedHas(r, "30-priv.toml"));
    try std.testing.expect(findExt(r, "z") == null);
    // A drop-in cannot swap the command of a root extension from pelican.toml.
    try std.testing.expectEqualStrings("/bin/true", findExt(r, "rooty").?.command[0]);
    try std.testing.expect(skippedHas(r, "40-hijack.toml"));
    try std.testing.expect(findExt(r, "ok") != null);
}

test "root authority in pelican.toml needs it root-owned and not group/other-writable" {
    var td: TestDir = undefined;
    try td.init("b");
    defer td.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const main = try td.write("pelican.toml", "[extensions.rooty]\ncommand = [\"/bin/true\"]\nprivileged = true\n");
    defer std.testing.allocator.free(main);
    var d: Diag = .{};
    var file: []const u8 = "";
    if (linux.geteuid() == 0) _ = try load(a, std.testing.io, td.path, &d, &file);
    _ = linux.chmod(main, 0o666);
    try std.testing.expectError(error.InvalidConfig, load(a, std.testing.io, td.path, &d, &file));
}

test "relative command resolves against the file that declared the winning command" {
    var td: TestDir = undefined;
    try td.init("c");
    defer td.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    std.testing.allocator.free(try td.write("pelican.toml", "[extensions.x]\ncommand = [\"./a\"]\n[extensions.y]\ncommand = [\"./b\"]\n"));
    std.testing.allocator.free(try td.write("extensions.d/10.toml", "[extensions.x]\ncommand = [\"./c\"]\n[extensions.y]\ntimeout = \"1s\"\n"));
    var d: Diag = .{};
    var file: []const u8 = "";
    const r = try load(a, std.testing.io, td.path, &d, &file);
    const x = findExt(r, "x").?;
    try std.testing.expectEqualStrings("./c", x.command[0]);
    try std.testing.expect(std.mem.endsWith(u8, x.base_dir, "/extensions.d"));
    const y = findExt(r, "y").?;
    try std.testing.expectEqualStrings(td.path, y.base_dir);
    try std.testing.expectEqual(@as(u32, 1000), y.timeout_ms);
}

test "drop-ins: a FIFO is skipped with a reason, without blocking" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var tb: [96]u8 = undefined;
    const dir = try std.fmt.bufPrint(&tb, "/tmp/pelican-c9-fifo-{d}", .{linux.getpid()});
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, try std.fmt.allocPrint(a, "{s}/extensions.d", .{dir}));
    defer _ = std.process.run(std.testing.allocator, io, .{ .argv = &.{ "rm", "-rf", dir } }) catch {};
    _ = linux.chmod(try std.fmt.allocPrintSentinel(a, "{s}", .{dir}, 0), 0o755);
    _ = linux.chmod(try std.fmt.allocPrintSentinel(a, "{s}/extensions.d", .{dir}, 0), 0o755);
    const fifo = try std.fmt.allocPrintSentinel(a, "{s}/extensions.d/10-fifo.toml", .{dir}, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(linux.AT.FDCWD, fifo, linux.S.IFIFO | 0o644, 0)));
    const good = try cwd.createFile(io, try std.fmt.allocPrint(a, "{s}/extensions.d/20-ok.toml", .{dir}), .{});
    try good.writeStreamingAll(io, "[extensions.ok]\ncommand = [\"/bin/true\"]\n");
    good.close(io);
    // pelican.toml as a FIFO too: skipped, not waited on.
    const mfifo = try std.fmt.allocPrintSentinel(a, "{s}/pelican.toml", .{dir}, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(linux.AT.FDCWD, mfifo, linux.S.IFIFO | 0o644, 0)));
    var d: Diag = .{};
    var f: []const u8 = "";
    const p = try load(a, io, dir, &d, &f);
    try std.testing.expectEqual(@as(usize, 1), p.extensions.len);
    try std.testing.expectEqualStrings("ok", p.extensions[0].name);
    var saw_drop = false;
    var saw_main = false;
    for (p.skipped) |m| {
        if (std.mem.indexOf(u8, m, "10-fifo.toml: not a regular file") != null) saw_drop = true;
        if (std.mem.indexOf(u8, m, "pelican.toml: not a regular file") != null) saw_main = true;
    }
    try std.testing.expect(saw_drop and saw_main);
}

test "h-c5c9: the config path goes through c1's trusted walk" {
    var td: TestDir = undefined;
    try td.init("walk");
    defer td.deinit();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const gpa = std.testing.allocator;
    gpa.free(try td.write("extensions.d/10-ok.toml", "[extensions.ok]\ncommand = [\"/bin/true\"]\n"));
    var d: Diag = .{};
    var file: []const u8 = "";
    try std.testing.expect(findExt(try load(a, std.testing.io, td.path, &d, &file), "ok") != null);
    // Missing config dir: nothing configured, not an error.
    const missing = try std.fmt.allocPrint(a, "{s}/nope", .{td.path});
    try std.testing.expectEqual(@as(usize, 0), (try load(a, std.testing.io, missing, &d, &file)).extensions.len);
    var zb: [256]u8 = undefined;
    // A symlinked directory on the path: refused, whole load fails.
    var lb: [256]u8 = undefined;
    const link = try std.fmt.bufPrintZ(&lb, "{s}-link", .{td.path});
    _ = linux.unlink(link);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlink(try a.dupeZ(u8, td.path), link)));
    defer _ = linux.unlink(link);
    const via_link = try a.dupe(u8, link);
    try std.testing.expectError(error.Forbidden, load(a, std.testing.io, via_link, &d, &file));
    try std.testing.expect(std.mem.indexOf(u8, d.msg, "symlink") != null);
    // A config dir others can write: refused.
    const dz = try a.dupeZ(u8, td.path);
    _ = linux.chmod(dz, 0o777);
    try std.testing.expectError(error.Forbidden, load(a, std.testing.io, td.path, &d, &file));
    try std.testing.expect(std.mem.indexOf(u8, d.msg, "not trusted") != null);
    _ = linux.chmod(dz, 0o755);
    // As root, a symlinked pelican.toml is refused (it used to be followed).
    const target = try td.write("real.toml", "[extensions.viaLink]\ncommand = [\"/bin/true\"]\n");
    defer gpa.free(target);
    const mz = try std.fmt.bufPrintZ(&zb, "{s}/pelican.toml", .{td.path});
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlink(target, mz)));
    if (linux.geteuid() == 0) {
        try std.testing.expectError(error.Forbidden, load(a, std.testing.io, td.path, &d, &file));
        try std.testing.expect(std.mem.indexOf(u8, d.msg, "pelican.toml is a symlink") != null);
    } else {
        try std.testing.expect(findExt(try load(a, std.testing.io, td.path, &d, &file), "viaLink") != null);
    }
}
