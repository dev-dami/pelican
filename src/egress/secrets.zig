//! secrets: `[providers.<name>]` and `[secrets.<name>]` (card dx-secrets,
//! ADR 0002 §8). Grant checks, provider presets, secret reads (a 0600 file
//! owned by the daemon user, or the daemon's own environment) and the
//! gateway routes one turn gets. A secret value never enters an instance:
//! the instance gets the gateway's placeholder token and URL (and, for git,
//! a `GIT_CONFIG_*` insteadOf rewrite to the gateway); the gateway injects
//! the value daemon-side. No TLS interception anywhere.
const std = @import("std");
const linux = std.os.linux;
const gateway = @import("gateway.zig");
const config = @import("../config/root.zig");

/// Who a turn runs for: matched against `grant` entries. Every field
/// comes from daemon records, never from what the caller chose to name
/// things: `owner` is the uid that spawned the instance, `project` the
/// operator-declared project recorded at spawn (`spawn --project`, only for
/// a listed owner of `[projects.<name>]`), `iid` the instance's unique id
/// (a fresh one per spawn, so a reused name never inherits a grant).
pub const Who = struct {
    owner: ?u32 = null,
    instance: []const u8 = "",
    /// The instance's unique id ("" = none on record: instance: grants never match).
    iid: []const u8 = "",
    project: []const u8 = "",
    agent: []const u8 = "",
};

/// Grant entries: `*`, `owner:<uid>`, `project:<p>`, `instance:<id>` say
/// who; `agent:<adapter>` only narrows them (an entry list with agent:
/// entries also requires one of them to match, and agent: alone never
/// grants).
pub fn granted(grant: []const []const u8, who: Who) bool {
    var base = false;
    var has_agent = false;
    var agent_ok = false;
    for (grant) |g| {
        if (std.mem.eql(u8, g, "*")) {
            base = true;
            continue;
        }
        const c = std.mem.indexOfScalar(u8, g, ':') orelse continue;
        const k = g[0..c];
        const v = g[c + 1 ..];
        if (std.mem.eql(u8, k, "owner")) {
            const uid = std.fmt.parseInt(u32, v, 10) catch continue;
            if (who.owner != null and who.owner.? == uid) base = true;
        } else if (std.mem.eql(u8, k, "project")) {
            if (who.project.len > 0 and std.mem.eql(u8, v, who.project)) base = true;
        } else if (std.mem.eql(u8, k, "instance")) {
            if (who.iid.len > 0 and std.mem.eql(u8, v, who.iid)) base = true;
        } else if (std.mem.eql(u8, k, "agent")) {
            has_agent = true;
            if (std.mem.eql(u8, v, who.agent)) agent_ok = true;
        }
    }
    return base and (!has_agent or agent_ok);
}

/// An instance id: 16 lower-case hex digits (`pelican status` shows it).
pub fn validIid(v: []const u8) bool {
    if (v.len != 16) return false;
    for (v) |ch| if (!(std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f'))) return false;
    return true;
}

fn validGrant(g: []const u8) bool {
    if (std.mem.eql(u8, g, "*")) return true;
    const c = std.mem.indexOfScalar(u8, g, ':') orelse return false;
    const k = g[0..c];
    const v = g[c + 1 ..];
    if (v.len == 0 or v.len > 64) return false;
    if (std.mem.eql(u8, k, "owner")) return if (std.fmt.parseInt(u32, v, 10)) |_| true else |_| false;
    if (std.mem.eql(u8, k, "instance")) return validIid(v);
    return std.mem.eql(u8, k, "project") or std.mem.eql(u8, k, "agent");
}

const grant_help = "*, owner:<uid>, project:<p> (a [projects.<p>] table), instance:<id> (the 16-hex id `pelican status <name>` shows, not the name) or agent:<adapter> (narrows the others only)";

/// The grant list's problem, or null: entries well-formed, projects
/// declared, and not agent: entries alone.
fn grantProblem(c: *const config.Config, grant: []const []const u8) ?[]const u8 {
    var base = false;
    for (grant) |g| {
        if (!validGrant(g)) return g;
        if (std.mem.startsWith(u8, g, "project:")) {
            const pn = g["project:".len..];
            const known = for (c.projects) |pj| {
                if (std.mem.eql(u8, pj.name, pn)) break true;
            } else false;
            if (!known) return g;
        }
        if (!std.mem.startsWith(u8, g, "agent:")) base = true;
    }
    if (grant.len > 0 and !base) return "agent: alone";
    return null;
}

/// May `uid` (user name `uname`, "" = unknown) spawn into `project`?
pub fn projectOwner(c: *const config.Config, project: []const u8, uid: u32, uname: []const u8) enum { ok, unknown, denied } {
    for (c.projects) |pj| if (std.mem.eql(u8, pj.name, project)) {
        for (pj.owners) |o| {
            if (std.fmt.parseInt(u32, o, 10)) |u| {
                if (u == uid) return .ok;
            } else |_| if (uname.len > 0 and std.mem.eql(u8, o, uname)) return .ok;
        }
        return .denied;
    };
    return .unknown;
}

fn validUserName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32) return false;
    if (!(std.ascii.isLower(s[0]) or s[0] == '_')) return false;
    for (s) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '_' or ch == '-')) return false;
    return true;
}

// ---- presets ------------------------------------------------------------------

pub const Preset = struct {
    upstream: []const u8 = "",
    auth: []const u8 = "bearer",
    calls: []const u8 = "openai-chat",
    usage: []const u8 = "tokens",
    output_field: []const u8 = "max_tokens",
    output_insert: bool = true,
};

pub fn preset(name: []const u8) ?Preset {
    if (name.len == 0) return .{ .output_field = "none", .output_insert = false };
    if (std.mem.eql(u8, name, "openrouter")) return .{ .upstream = "https://openrouter.ai/api/v1" };
    if (std.mem.eql(u8, name, "gemini")) return .{ .upstream = "https://generativelanguage.googleapis.com/v1beta/openai" };
    if (std.mem.eql(u8, name, "glm")) return .{ .upstream = "https://open.bigmodel.cn/api/paas/v4" };
    if (std.mem.eql(u8, name, "local")) return .{ .auth = "none" };
    return null;
}

/// A provider table with its preset applied.
pub const Effective = struct {
    upstream: []const u8,
    auth: []const u8,
    calls: []const u8,
    usage: []const u8,
    output_field: []const u8,
    output_insert: bool,
    local: bool,
};

pub fn effective(p: config.ProviderCfg) ?Effective {
    const ps = preset(p.preset) orelse return null;
    const field = if (p.output_field.len > 0) p.output_field else ps.output_field;
    return .{
        .upstream = if (p.upstream.len > 0) p.upstream else ps.upstream,
        .auth = if (p.auth.len > 0) p.auth else ps.auth,
        .calls = if (p.calls.len > 0) p.calls else ps.calls,
        .usage = if (p.usage.len > 0) p.usage else ps.usage,
        .output_field = if (std.mem.eql(u8, field, "none")) "" else field,
        .output_insert = if (p.output_insert.len > 0) std.mem.eql(u8, p.output_insert, "true") else ps.output_insert,
        .local = std.mem.eql(u8, p.preset, "local"),
    };
}

/// bearer | x-api-key | header:<Name> | query:<param> | none (| basic:<user>).
pub fn parseAuth(s: []const u8) ?gateway.AuthStyle {
    if (std.mem.eql(u8, s, "bearer")) return .bearer;
    if (std.mem.eql(u8, s, "x-api-key")) return .x_api_key;
    if (std.mem.eql(u8, s, "none")) return .none;
    inline for (.{ "header:", "query:", "basic:" }) |pfx| if (std.mem.startsWith(u8, s, pfx)) {
        const v = s[pfx.len..];
        if (v.len == 0 or v.len > 64) return null;
        for (v) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return null;
        if (comptime std.mem.eql(u8, pfx, "header:")) {
            // Never a header the gateway owns.
            for ([_][]const u8{ "host", "content-length", "transfer-encoding", "connection", "authorization", "x-api-key" }) |bad| if (std.ascii.eqlIgnoreCase(v, bad)) return null;
            return .{ .header = v };
        }
        if (comptime std.mem.eql(u8, pfx, "query:")) return .{ .query = v };
        return .{ .basic = v };
    };
    return null;
}

pub fn parseCalls(s: []const u8) ?gateway.Calls {
    if (std.mem.eql(u8, s, "anthropic")) return .anthropic;
    if (std.mem.eql(u8, s, "openai")) return .openai;
    if (std.mem.eql(u8, s, "openai-chat")) return .openai_chat;
    if (std.mem.eql(u8, s, "any")) return .any;
    return null;
}

fn isBuiltin(name: []const u8) bool {
    return std.mem.eql(u8, name, "anthropic") or std.mem.eql(u8, name, "openai");
}

fn fieldName(s: []const u8) bool {
    if (s.len == 0 or s.len > 24) return false;
    for (s) |c| if (!(std.ascii.isLower(c) or c == '_')) return false;
    return true;
}

fn headerLine(h: []const u8) ?gateway.Header {
    const c = std.mem.indexOfScalar(u8, h, ':') orelse return null;
    const n = std.mem.trim(u8, h[0..c], " ");
    const v = std.mem.trim(u8, h[c + 1 ..], " ");
    if (n.len == 0 or n.len > 64 or v.len > 1024) return null;
    for (n) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) return null;
    for (v) |ch| if (ch < 0x20 or ch == 0x7f) return null;
    for ([_][]const u8{ "host", "content-length", "transfer-encoding", "connection", "authorization", "x-api-key", "expect", "te", "upgrade", "proxy-authorization" }) |bad| if (std.ascii.eqlIgnoreCase(n, bad)) return null;
    return .{ .name = n, .value = v };
}

fn hostOk(h: []const u8, allow_http: bool) bool {
    var buf: [300]u8 = undefined;
    const url = std.fmt.bufPrint(&buf, "{s}://{s}", .{ if (allow_http) "http" else "https", h }) catch return false;
    const u = gateway.parseUpstream(url, true) catch return false;
    return u.prefix.len == 0;
}

// ---- config check ---------------------------------------------------------------

pub const Problem = struct { key: []const u8, msg: []const u8 };

fn mk(a: std.mem.Allocator, comptime sec: []const u8, name: []const u8, comptime k: []const u8, comptime fmt: []const u8, args: anytype) error{OutOfMemory}!?Problem {
    return .{ .key = try std.fmt.allocPrint(a, sec ++ ".{s}." ++ k, .{name}), .msg = try std.fmt.allocPrint(a, "[" ++ sec ++ ".{s}] " ++ fmt, .{name} ++ args) };
}

fn secretByName(c: *const config.Config, name: []const u8) ?config.SecretCfg {
    for (c.secrets) |s| if (std.mem.eql(u8, s.name, name)) return s;
    return null;
}

pub fn problem(a: std.mem.Allocator, c: *const config.Config) error{OutOfMemory}!?Problem {
    const loop = c.agents.@"gateway.allow_http_loopback";
    if (c.projects.len > 256) return .{ .key = "projects", .msg = "at most 256 [projects.<name>] tables" };
    for (c.projects, 0..) |pj, i| {
        if (!gateway.validName(pj.name)) return try mk(a, "projects", pj.name, "owners", "a project name is [a-z][a-z0-9-]{{0,31}}", .{});
        for (c.projects[0..i]) |o| if (std.mem.eql(u8, o.name, pj.name)) return try mk(a, "projects", pj.name, "owners", "is defined twice", .{});
        if (pj.owners.len == 0 or pj.owners.len > 64) return try mk(a, "projects", pj.name, "owners", "needs 1 to 64 owners (uids \"1000\" or user names \"alice\"): only they may spawn --project {s}", .{pj.name});
        for (pj.owners) |o| {
            const is_uid = if (std.fmt.parseInt(u32, o, 10)) |_| true else |_| false;
            if (!is_uid and !validUserName(o)) return try mk(a, "projects", pj.name, "owners", "owner '{s}' is not a uid or a user name", .{o});
        }
    }
    // a2-creds auth.json mode: codex reads the ChatGPT login itself and
    // talks to OpenAI directly, past the gateway: no OpenAI control holds.
    if (c.agents.@"creds.codex_auth_json_file".len > 0 and c.agents.@"creds.openai_api_key_file".len == 0) {
        for (c.providers) |p| if (std.mem.eql(u8, p.name, "openai"))
            return try mk(a, "providers", p.name, "grant", "grants, models and budgets cannot be enforced while codex uses agents.creds.codex_auth_json_file (auth.json mode talks to OpenAI past the gateway): switch to the gateway key mode (agents.creds.openai_api_key_file) or remove [providers.openai]", .{});
    }
    for (c.secrets, 0..) |s, i| {
        if (!gateway.validName(s.name)) return try mk(a, "secrets", s.name, "kind", "a secret name is [a-z][a-z0-9-]{{0,31}}", .{});
        for (c.secrets[0..i]) |o| if (std.mem.eql(u8, o.name, s.name)) return try mk(a, "secrets", s.name, "kind", "is defined twice", .{});
        const kinds = [_][]const u8{ "api-key", "git-token", "header", "aws-keys" };
        const known = for (kinds) |k| {
            if (std.mem.eql(u8, k, s.kind)) break true;
        } else false;
        if (!known) return try mk(a, "secrets", s.name, "kind", "kind must be \"api-key\", \"git-token\", \"header\" or \"aws-keys\", got '{s}' (a secret is never placed inside an instance)", .{s.kind});
        if ((s.file.len > 0) == (s.from_env.len > 0)) return try mk(a, "secrets", s.name, "file", "needs exactly one of file (0600, owned by the daemon user) or from_env (a variable of the daemon's environment)", .{});
        if (s.file.len > 0 and s.file[0] != '/') return try mk(a, "secrets", s.name, "file", "file must be an absolute path, got '{s}'", .{s.file});
        // p6-store: S3 keys for [storage.s3] credentials, used by the daemon
        // only (never routed to an instance): no grant, hosts or scheme.
        if (std.mem.eql(u8, s.kind, "aws-keys")) {
            if (s.hosts.len > 0 or s.grant.len > 0) return try mk(a, "secrets", s.name, "kind", "kind = \"aws-keys\" is for [storage.s3] credentials only (the daemon uses it, no instance does): no hosts or grant", .{});
            continue;
        }
        if (s.grant.len == 0) return try mk(a, "secrets", s.name, "grant", "needs grant (who may use it: " ++ grant_help ++ ")", .{});
        if (grantProblem(c, s.grant)) |g| return try mk(a, "secrets", s.name, "grant", "grant entry '{s}' is not " ++ grant_help, .{g});
        const http = std.mem.eql(u8, s.scheme, "http");
        if (!http and !std.mem.eql(u8, s.scheme, "https")) return try mk(a, "secrets", s.name, "scheme", "scheme must be \"https\" (or \"http\" to a loopback host with agents.gateway.allow_http_loopback, tests)", .{});
        if (std.mem.eql(u8, s.kind, "api-key")) {
            if (s.hosts.len > 0) return try mk(a, "secrets", s.name, "hosts", "hosts is for kind = \"git-token\" / \"header\"; an api-key is used by a [providers.*] table's secret key", .{});
        } else {
            if (s.hosts.len == 0 or s.hosts.len > 16) return try mk(a, "secrets", s.name, "hosts", "needs 1 to 16 hosts (\"github.com\", \"host:port\")", .{});
            for (s.hosts) |h| {
                if (!hostOk(h, http)) return try mk(a, "secrets", s.name, "hosts", "host '{s}' is not host[:port]", .{h});
                if (http and !(loop and hostOk(h, true) and isLoopbackName(h))) return try mk(a, "secrets", s.name, "scheme", "scheme = \"http\" is allowed only to a loopback host with agents.gateway.allow_http_loopback = true (tests)", .{});
            }
            if (std.mem.eql(u8, s.kind, "header")) {
                const au = parseAuth(if (s.auth.len > 0) s.auth else "bearer") orelse return try mk(a, "secrets", s.name, "auth", "auth must be bearer, x-api-key or header:<Name>", .{});
                if (au == .none or au == .query or au == .basic) return try mk(a, "secrets", s.name, "auth", "auth must be bearer, x-api-key or header:<Name>", .{});
            }
            if (s.user.len == 0 or s.user.len > 64 or std.mem.indexOfScalar(u8, s.user, ':') != null) return try mk(a, "secrets", s.name, "user", "user must be 1-64 characters without ':'", .{});
        }
    }
    for (c.providers, 0..) |p, i| {
        if (!gateway.validName(p.name)) return try mk(a, "providers", p.name, "upstream", "a provider name is [a-z][a-z0-9-]{{0,31}}", .{});
        for (c.providers[0..i]) |o| if (std.mem.eql(u8, o.name, p.name)) return try mk(a, "providers", p.name, "upstream", "is defined twice", .{});
        if (grantProblem(c, p.grant)) |g| return try mk(a, "providers", p.name, "grant", "grant entry '{s}' is not " ++ grant_help, .{g});
        if (isBuiltin(p.name)) {
            // The built-ins keep their v0.2 keys ([agents] creds / gateway):
            // a table only adds budgets, grants and a model allowlist.
            inline for (.{ "preset", "upstream", "auth", "secret", "calls", "usage", "output_field", "output_insert" }) |k| if (@field(p, k).len > 0)
                return try mk(a, "providers", p.name, k, "the built-in provider takes only grant, models and the budget keys; its upstream and key stay [agents] gateway.* / creds keys", .{});
            if (p.headers.len > 0 or p.extra_calls.len > 0) return try mk(a, "providers", p.name, "headers", "the built-in provider takes only grant, models and the budget keys", .{});
        } else {
            const e = effective(p) orelse return try mk(a, "providers", p.name, "preset", "preset must be openrouter, gemini, glm or local, got '{s}'", .{p.preset});
            if (p.allow_private and e.local) return try mk(a, "providers", p.name, "allow_private", "allow_private is for https upstreams; preset = \"local\" already names its address", .{});
            if (e.upstream.len == 0) return try mk(a, "providers", p.name, "upstream", "needs upstream (https://host[:port][/path])", .{});
            _ = gateway.parseUpstreamWith(e.upstream, loop, e.local) catch |err| return switch (err) {
                error.PlainHttpRefused => try mk(a, "providers", p.name, "upstream", "http:// is allowed only with preset = \"local\" to an IP address you write down (\"http://10.0.0.5:11434/v1\"), or to loopback with agents.gateway.allow_http_loopback (tests); use https://", .{}),
                error.BadUpstream => try mk(a, "providers", p.name, "upstream", "'{s}' is not https://host[:port][/path]", .{e.upstream}),
            };
            const au = parseAuth(e.auth) orelse return try mk(a, "providers", p.name, "auth", "auth must be bearer, x-api-key, header:<Name>, query:<param> or none, got '{s}'", .{e.auth});
            if (au == .basic) return try mk(a, "providers", p.name, "auth", "auth must be bearer, x-api-key, header:<Name>, query:<param> or none", .{});
            if (au != .none) {
                if (p.secret.len == 0) return try mk(a, "providers", p.name, "secret", "needs secret = \"<name>\" (a [secrets.<name>] with kind = \"api-key\"), or auth = \"none\"", .{});
                const s = secretByName(c, p.secret) orelse return try mk(a, "providers", p.name, "secret", "secret '{s}' is not a [secrets.*] table", .{p.secret});
                if (!std.mem.eql(u8, s.kind, "api-key")) return try mk(a, "providers", p.name, "secret", "secret '{s}' has kind '{s}'; a provider key needs kind = \"api-key\"", .{ p.secret, s.kind });
            } else if (p.secret.len > 0) return try mk(a, "providers", p.name, "secret", "auth = \"none\" sends no key: leave secret out", .{});
            _ = parseCalls(e.calls) orelse return try mk(a, "providers", p.name, "calls", "calls must be anthropic, openai, openai-chat or any, got '{s}'", .{e.calls});
            if (!std.mem.eql(u8, e.usage, "tokens") and !std.mem.eql(u8, e.usage, "none")) return try mk(a, "providers", p.name, "usage", "usage must be \"tokens\" or \"none\"", .{});
            if (std.mem.eql(u8, e.usage, "none") and (p.budget_tokens_per_day > 0 or p.project_tokens_per_day > 0 or p.instance_tokens_per_day > 0))
                return try mk(a, "providers", p.name, "usage", "usage = \"none\" reads no token counts, so a token budget cannot be enforced: drop the *_tokens_per_day keys (request budgets still work) or use usage = \"tokens\"", .{});
            if (e.output_field.len > 0 and !fieldName(e.output_field)) return try mk(a, "providers", p.name, "output_field", "output_field must be a JSON key of lower-case letters and '_' (or \"none\")", .{});
            if (p.output_insert.len > 0 and !std.mem.eql(u8, p.output_insert, "true") and !std.mem.eql(u8, p.output_insert, "false")) return try mk(a, "providers", p.name, "output_insert", "output_insert must be \"true\" or \"false\"", .{});
            if (p.extra_calls.len > 64) return try mk(a, "providers", p.name, "extra_calls", "more than 64 entries", .{});
            for (p.extra_calls) |x| if (!gateway.validCall(x)) return try mk(a, "providers", p.name, "extra_calls", "'{s}' is not \"METHOD /path\" (upper-case method, canonical path, no query)", .{x});
            if (p.headers.len > 16) return try mk(a, "providers", p.name, "headers", "more than 16 headers", .{});
            for (p.headers) |h| if (headerLine(h) == null) return try mk(a, "providers", p.name, "headers", "'{s}' is not \"Name: value\" (and never Host, Authorization, x-api-key or framing headers)", .{h});
        }
        if (p.models.len > 64) return try mk(a, "providers", p.name, "models", "more than 64 models", .{});
        for (p.models) |m| if (m.len == 0 or m.len > 128) return try mk(a, "providers", p.name, "models", "a model name is 1-128 characters", .{});
    }
    return null;
}

fn isLoopbackName(h: []const u8) bool {
    const host = if (std.mem.lastIndexOfScalar(u8, h, ':')) |c| h[0..c] else h;
    if (std.ascii.eqlIgnoreCase(host, "localhost")) return true;
    const ip = std.Io.net.IpAddress.parseIp4(host, 0) catch return false;
    return ip.ip4.bytes[0] == 127;
}

// ---- reading secrets -------------------------------------------------------------

pub const ReadError = error{ OutOfMemory, Unsafe, Empty, Unreadable, Missing };

/// A secret's value: its file (regular, not a symlink, owned by the daemon
/// user, mode 0600, at most 16 KiB, one line) or the daemon's environment.
/// The copy is in `a`; the caller wipes it.
pub fn readValue(a: std.mem.Allocator, s: config.SecretCfg) ReadError![]u8 {
    if (s.file.len > 0) return readFile(a, s.file);
    return readEnv(a, s.from_env);
}

fn readFile(a: std.mem.Allocator, path: []const u8) ReadError![]u8 {
    const pz = try a.dupeZ(u8, path);
    defer a.free(pz);
    const r = linux.open(pz, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(r) == .LOOP) return error.Unsafe;
    if (linux.errno(r) != .SUCCESS) return error.Unreadable;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &st)) != .SUCCESS) return error.Unreadable;
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o077 != 0 or st.size > 16 * 1024) return error.Unsafe;
    const buf = try a.alloc(u8, @intCast(st.size));
    errdefer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return error.Unreadable;
        if (rc == 0) break;
        n += rc;
    }
    return trimmed(a, buf, n);
}

fn trimmed(a: std.mem.Allocator, buf: []u8, n: usize) ReadError![]u8 {
    const k = std.mem.trim(u8, buf[0..n], " \t\r\n");
    if (k.len == 0 or std.mem.indexOfAny(u8, k, "\r\n\x00") != null) return error.Empty;
    const out = try a.dupe(u8, k);
    std.crypto.secureZero(u8, buf);
    a.free(buf);
    return out;
}

fn readEnv(a: std.mem.Allocator, key: []const u8) ReadError![]u8 {
    const r = linux.open("/proc/self/environ", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return error.Unreadable;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    const buf = try a.alloc(u8, 256 * 1024);
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    var it = std.mem.splitScalar(u8, buf[0..n], 0);
    while (it.next()) |kv| {
        if (kv.len > key.len and std.mem.startsWith(u8, kv, key) and kv[key.len] == '=') {
            const v = std.mem.trim(u8, kv[key.len + 1 ..], " \t\r\n");
            if (v.len == 0 or v.len > 16 * 1024 or std.mem.indexOfAny(u8, v, "\r\n") != null) return error.Empty;
            return try a.dupe(u8, v);
        }
    }
    return error.Missing;
}

// ---- one turn's routes -------------------------------------------------------------

/// The daemon's budget and metering ledger (one per process).
var ledger_lock: std.atomic.Mutex = .unlocked;
var ledger_v: ?gateway.Ledger = null;

pub fn ledger(gpa: std.mem.Allocator) *gateway.Ledger {
    return ledgerAt(gpa, -1);
}

/// The ledger's file in the data dir (daemon-owned, 0600).
pub const ledger_file = "gateway-ledger.json";

/// `ledger`, loading the saved day counters from `data_fd` (the daemon's
/// data dir; -1 = none) the first time: a restart does not reset a day's
/// provider, project or instance budget.
pub fn ledgerAt(gpa: std.mem.Allocator, data_fd: i32) *gateway.Ledger {
    while (!ledger_lock.tryLock()) std.atomic.spinLoopHint();
    defer ledger_lock.unlock();
    if (ledger_v == null) {
        ledger_v = gateway.Ledger.init(gpa);
        if (data_fd >= 0) if (readLedgerFile(gpa, data_fd)) |blob| {
            defer gpa.free(blob);
            ledger_v.?.decode(blob);
        };
    }
    return &ledger_v.?;
}

fn readLedgerFile(gpa: std.mem.Allocator, data_fd: i32) ?[]u8 {
    const r = linux.openat(data_fd, ledger_file, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &st)) != .SUCCESS) return null;
    // A regular file the daemon owns, not writable by others, bounded.
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o022 != 0 or st.size > 16 << 20) return null;
    const buf = gpa.alloc(u8, @intCast(st.size)) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    if (n != buf.len) {
        gpa.free(buf);
        return null;
    }
    return buf;
}

/// Save the ledger's counters to `data_fd` atomically (tmp, fsync,
/// rename; 0600). No ledger yet: nothing to save.
pub fn saveLedger(gpa: std.mem.Allocator, data_fd: i32) !void {
    while (!ledger_lock.tryLock()) std.atomic.spinLoopHint();
    const l = if (ledger_v) |*v| v else {
        ledger_lock.unlock();
        return;
    };
    ledger_lock.unlock();
    const blob = try l.encode(gpa);
    defer gpa.free(blob);
    const tmp = ledger_file ++ ".tmp";
    _ = linux.unlinkat(data_fd, tmp, 0);
    const r = linux.openat(data_fd, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(r) != .SUCCESS) return error.OpenFailed;
    const fd: i32 = @intCast(r);
    var ok = false;
    defer {
        _ = linux.close(fd);
        if (!ok) _ = linux.unlinkat(data_fd, tmp, 0);
    }
    var n: usize = 0;
    while (n < blob.len) {
        const rc = linux.write(fd, blob[n..].ptr, blob.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return error.IoFailed;
        n += rc;
    }
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.IoFailed;
    if (linux.errno(linux.renameat(data_fd, tmp, data_fd, ledger_file)) != .SUCCESS) return error.IoFailed;
    ok = true;
}

/// The scopes of `provider` for `who`: provider-wide, project, instance.
/// Budget keys from the provider's table (if any); `instance_default` is
/// the v0.2 per-instance budget for built-ins when the table sets none.
pub fn scopes(a: std.mem.Allocator, l: *gateway.Ledger, c: *const config.Config, provider: []const u8, who: Who) error{OutOfMemory}![]*gateway.Ledger.Entry {
    var pc: config.ProviderCfg = .{ .name = provider };
    for (c.providers) |p| if (std.mem.eql(u8, p.name, provider)) {
        pc = p;
    };
    var out: std.ArrayList(*gateway.Ledger.Entry) = .empty;
    const pk = try std.fmt.allocPrint(a, "p:{s}", .{provider});
    try out.append(a, try l.entry(pk, try std.fmt.allocPrint(a, "provider {s}", .{provider}), pc.budget_tokens_per_day, pc.budget_requests_per_day));
    const project = who.project;
    if (project.len > 0 and (pc.project_tokens_per_day > 0 or pc.project_requests_per_day > 0)) {
        const k = try std.fmt.allocPrint(a, "j:{s}:{s}", .{ project, provider });
        try out.append(a, try l.entry(k, try std.fmt.allocPrint(a, "project {s} on {s}", .{ project, provider }), pc.project_tokens_per_day, pc.project_requests_per_day));
    }
    if (who.instance.len > 0 and (pc.instance_tokens_per_day > 0 or pc.instance_requests_per_day > 0)) {
        // Keyed by the unique id: a reused name starts a fresh count.
        const k = try std.fmt.allocPrint(a, "i:{s}:{s}", .{ if (who.iid.len > 0) who.iid else who.instance, provider });
        try out.append(a, try l.entry(k, try std.fmt.allocPrint(a, "instance {s} on {s}", .{ who.instance, provider }), pc.instance_tokens_per_day, pc.instance_requests_per_day));
    }
    return out.items;
}

/// Whether the built-in `provider` (anthropic / openai) may be used by
/// `who` (no table: everyone, as in v0.2) and its model allowlist.
pub fn builtinGrant(c: *const config.Config, provider: []const u8, who: Who) struct { ok: bool, models: []const []const u8, allow_private: bool = false } {
    for (c.providers) |p| if (std.mem.eql(u8, p.name, provider)) return .{ .ok = granted(p.grant, who), .models = p.models, .allow_private = p.allow_private };
    return .{ .ok = true, .models = &.{} };
}

pub const GitRef = struct { secret: []const u8, hosts: []const []const u8, scheme: []const u8 };

pub const Turn = struct {
    routes: std.ArrayList(gateway.ProviderRoute) = .empty,
    gits: std.ArrayList(GitRef) = .empty,
    /// Copies of every value read (wiped by `wipe`).
    values: std.ArrayList([]u8) = .empty,
    /// "provider x: why" for providers / secrets granted but unusable
    /// (daemon log only: they may name paths).
    skipped: std.ArrayList([]const u8) = .empty,

    pub fn wipe(t: *Turn) void {
        for (t.values.items) |v| std.crypto.secureZero(u8, v);
    }

    pub fn has(t: *const Turn, name: []const u8) bool {
        for (t.routes.items) |r| if (r.kind == .api and std.mem.eql(u8, r.name, name)) return true;
        return false;
    }
};

/// Every configured provider and git / header secret granted to `who`,
/// as gateway routes (keys read now, copies in `a`, wiped by `Turn.wipe`).
/// A provider whose key cannot be read is skipped (named in `skipped`).
pub fn forTurn(a: std.mem.Allocator, c: *const config.Config, l: *gateway.Ledger, who: Who) error{OutOfMemory}!Turn {
    var t: Turn = .{};
    const loop = c.agents.@"gateway.allow_http_loopback";
    for (c.providers) |p| {
        if (isBuiltin(p.name) or !granted(p.grant, who)) continue;
        const e = effective(p) orelse continue;
        var up = gateway.parseUpstreamWith(e.upstream, loop, e.local) catch continue;
        up.allow_private = p.allow_private;
        const style = parseAuth(e.auth) orelse continue;
        var key: []const u8 = "";
        if (style != .none) {
            const s = secretByName(c, p.secret) orelse continue;
            if (!granted(s.grant, who)) {
                try t.skipped.append(a, try std.fmt.allocPrint(a, "provider {s}: secret {s} is not granted to this instance", .{ p.name, s.name }));
                continue;
            }
            const v = readValue(a, s) catch |err| {
                try t.skipped.append(a, try std.fmt.allocPrint(a, "provider {s}: secret {s} cannot be read ({s})", .{ p.name, s.name, @errorName(err) }));
                continue;
            };
            try t.values.append(a, v);
            key = v;
        }
        const hs = try a.alloc(gateway.Header, p.headers.len);
        for (p.headers, hs) |h, *d| d.* = headerLine(h).?;
        try t.routes.append(a, .{
            .name = p.name,
            .route = .{ .upstream = up, .key = key, .style = style, .extra_headers = hs },
            .calls = parseCalls(e.calls).?,
            .extra_calls = p.extra_calls,
            .errors = if (std.mem.eql(u8, e.calls, "anthropic")) .anthropic else .openai,
            .meter = std.mem.eql(u8, e.usage, "tokens"),
            .cap_field = e.output_field,
            .cap_insert = e.output_insert and e.output_field.len > 0,
            .models = p.models,
            .scopes = try scopes(a, l, c, p.name, who),
        });
    }
    for (c.secrets) |s| {
        const git = std.mem.eql(u8, s.kind, "git-token");
        if (!git and !std.mem.eql(u8, s.kind, "header")) continue;
        if (!granted(s.grant, who)) continue;
        const v = readValue(a, s) catch |err| {
            try t.skipped.append(a, try std.fmt.allocPrint(a, "secret {s} cannot be read ({s})", .{ s.name, @errorName(err) }));
            continue;
        };
        try t.values.append(a, v);
        const tls = !std.mem.eql(u8, s.scheme, "http");
        const style: gateway.AuthStyle = if (git) .{ .basic = s.user } else parseAuth(if (s.auth.len > 0) s.auth else "bearer") orelse continue;
        if (git and v.len > gateway.max_basic_key) {
            try t.skipped.append(a, try std.fmt.allocPrint(a, "secret {s}: a git token is at most 4 KiB", .{s.name}));
            continue;
        }
        try t.routes.append(a, .{
            .name = s.name,
            .kind = if (git) .git else .header,
            .route = .{ .upstream = .{ .tls = tls, .host = "", .port = 0, .prefix = "", .allow_private = s.allow_private }, .key = v, .style = style },
            .calls = if (git) .git else .any,
            .meter = false,
            .hosts = s.hosts,
        });
        if (git) try t.gits.append(a, .{ .secret = s.name, .hosts = s.hosts, .scheme = s.scheme });
    }
    return t;
}

/// `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n`: every
/// granted git host rewritten to the gateway (`insteadOf`), and the
/// instance's placeholder token sent to the gateway only
/// (`http.<gateway>/.extraHeader`). `root` is "http://127.0.0.1:<port>".
pub fn gitEnv(a: std.mem.Allocator, root: []const u8, token: []const u8, gits: []const GitRef) error{OutOfMemory}![]const [3][]const u8 {
    var out: std.ArrayList([3][]const u8) = .empty;
    if (gits.len == 0) return out.items;
    var n: usize = 0;
    for (gits) |g| for (g.hosts) |h| {
        try out.append(a, .{ try std.fmt.allocPrint(a, "GIT_CONFIG_KEY_{d}", .{n}), try std.fmt.allocPrint(a, "url.{s}/git/{s}/{s}/.insteadOf", .{ root, g.secret, h }), "" });
        try out.append(a, .{ try std.fmt.allocPrint(a, "GIT_CONFIG_VALUE_{d}", .{n}), try std.fmt.allocPrint(a, "{s}://{s}/", .{ g.scheme, h }), "" });
        n += 1;
    };
    try out.append(a, .{ try std.fmt.allocPrint(a, "GIT_CONFIG_KEY_{d}", .{n}), try std.fmt.allocPrint(a, "http.{s}/.extraHeader", .{root}), "" });
    try out.append(a, .{ try std.fmt.allocPrint(a, "GIT_CONFIG_VALUE_{d}", .{n}), try std.fmt.allocPrint(a, "Authorization: Bearer {s}", .{token}), "secret" });
    n += 1;
    try out.append(a, .{ "GIT_CONFIG_COUNT", try std.fmt.allocPrint(a, "{d}", .{n}), "" });
    return out.items;
}

test "grants: project is the recorded field, instance the unique id, agent only narrows" {
    const t = std.testing;
    const who: Who = .{ .owner = 1000, .instance = "web-1", .iid = "0123456789abcdef", .project = "web", .agent = "aider" };
    try t.expect(granted(&.{"*"}, who));
    try t.expect(granted(&.{"owner:1000"}, who));
    try t.expect(!granted(&.{"owner:1001"}, who));
    try t.expect(granted(&.{"project:web"}, who));
    try t.expect(!granted(&.{"project:api"}, who));
    // A name prefix is never a project: "web-2" spawned without --project.
    try t.expect(!granted(&.{"project:web"}, .{ .owner = 1001, .instance = "web-2", .iid = "1111111111111111" }));
    // instance: binds to the id, not the name; a reused name has a new id.
    try t.expect(granted(&.{"instance:0123456789abcdef"}, who));
    try t.expect(!granted(&.{"instance:web-1"}, who));
    try t.expect(!granted(&.{"instance:0123456789abcdef"}, .{ .instance = "web-1", .iid = "fedcba9876543210" }));
    // agent: alone never grants; with a who-entry it narrows.
    try t.expect(!granted(&.{"agent:aider"}, who));
    try t.expect(granted(&.{ "agent:aider", "owner:1000" }, who));
    try t.expect(!granted(&.{ "agent:claude", "owner:1000" }, who));
    try t.expect(granted(&.{ "agent:claude", "agent:aider", "*" }, who));
    try t.expect(!granted(&.{}, who));
    try t.expect(!granted(&.{"owner:x"}, who));
    try t.expect(validGrant("owner:0") and !validGrant("owner:") and !validGrant("team:x") and validGrant("*"));
    try t.expect(validGrant("instance:0123456789abcdef") and !validGrant("instance:web-1"));
}

test "projects: only a listed owner (uid or user name) may join" {
    const t = std.testing;
    const c: config.Config = .{ .projects = &.{.{ .name = "web", .owners = &.{ "1000", "alice" } }} };
    try t.expect(projectOwner(&c, "web", 1000, "") == .ok);
    try t.expect(projectOwner(&c, "web", 1002, "alice") == .ok);
    try t.expect(projectOwner(&c, "web", 1001, "bob") == .denied);
    try t.expect(projectOwner(&c, "api", 1000, "") == .unknown);
    try t.expect(grantProblem(&c, &.{"project:web"}) == null);
    try t.expect(grantProblem(&c, &.{"project:api"}) != null);
    try t.expect(grantProblem(&c, &.{"agent:aider"}) != null);
    try t.expect(grantProblem(&c, &.{ "agent:aider", "owner:1" }) == null);
}

test "presets and auth schemes" {
    const t = std.testing;
    const e = effective(.{ .name = "or", .preset = "openrouter", .secret = "k" }).?;
    try t.expectEqualStrings("https://openrouter.ai/api/v1", e.upstream);
    try t.expectEqualStrings("max_tokens", e.output_field);
    try t.expect(e.output_insert);
    const g = effective(.{ .name = "g", .preset = "gemini", .auth = "header:x-goog-api-key" }).?;
    try t.expect(std.mem.endsWith(u8, g.upstream, "/v1beta/openai"));
    try t.expect(parseAuth(g.auth).? == .header);
    const loc = effective(.{ .name = "l", .preset = "local", .upstream = "http://10.1.2.3:11434/v1" }).?;
    try t.expect(loc.local and parseAuth(loc.auth).? == .none);
    try t.expect((try gateway.parseUpstreamWith(loc.upstream, false, true)).plain_ok);
    try t.expectError(error.PlainHttpRefused, gateway.parseUpstreamWith("http://ollama.lan:11434/v1", false, true));
    try t.expect(effective(.{ .name = "x", .preset = "nope" }) == null);
    const plain = effective(.{ .name = "x", .upstream = "https://h" }).?;
    try t.expectEqualStrings("", plain.output_field);
    try t.expect(parseAuth("query:key").? == .query);
    try t.expect(parseAuth("header:Authorization") == null);
    try t.expect(parseAuth("header:") == null);
    try t.expect(parseAuth("basic") == null);
    try t.expect(headerLine("HTTP-Referer: https://pelican.local") != null);
    try t.expect(headerLine("Host: evil") == null);
    try t.expect(headerLine("X-A: b\r\nc") == null);
}

test "ledger: day counters round-trip through the saved form; an old day keeps totals only" {
    const t = std.testing;
    var l = gateway.Ledger.init(t.allocator);
    defer l.deinit();
    const e = try l.entry("j:web:or", "project web on or", 100, 5);
    e.tokens = 40;
    e.requests = 3;
    e.total_requests = 9;
    const blob = try l.encode(t.allocator);
    defer t.allocator.free(blob);
    var l2 = gateway.Ledger.init(t.allocator);
    defer l2.deinit();
    l2.decode(blob);
    const e2 = try l2.entry("j:web:or", "project web on or", 100, 5);
    try t.expectEqual(@as(u64, 40), e2.tokens);
    try t.expectEqual(@as(u64, 3), e2.requests);
    try t.expectEqual(@as(u64, 9), e2.total_requests);
    const old = try std.mem.replaceOwned(u8, t.allocator, blob, "\"day\":", "\"day\":1,\"x\":");
    defer t.allocator.free(old);
    var l3 = gateway.Ledger.init(t.allocator);
    defer l3.deinit();
    l3.decode(old);
    const e3 = try l3.entry("j:web:or", "project web on or", 100, 5);
    try t.expectEqual(@as(u64, 0), e3.tokens);
    try t.expectEqual(@as(u64, 9), e3.total_requests);
    l3.decode("not json");
}

test "gitEnv: insteadOf per host to the gateway, the placeholder only to the gateway" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const env = try gitEnv(arena.allocator(), "http://127.0.0.1:3129", "sk-pelican-gw-x", &.{.{ .secret = "gh", .hosts = &.{ "github.com", "127.0.0.1:9" }, .scheme = "https" }});
    try t.expectEqual(@as(usize, 7), env.len);
    try t.expectEqualStrings("url.http://127.0.0.1:3129/git/gh/github.com/.insteadOf", env[0][1]);
    try t.expectEqualStrings("https://github.com/", env[1][1]);
    try t.expectEqualStrings("http.http://127.0.0.1:3129/.extraHeader", env[4][1]);
    try t.expectEqualStrings("Authorization: Bearer sk-pelican-gw-x", env[5][1]);
    try t.expectEqualStrings("3", env[6][1]);
}
