//! What a turn runs and with which credential: the Claude CLI binary lookup
//! (`resolveBin`, `packageRoot`), the `[agents.creds]` credential
//! (`readCreds`, `credsConfigured`) and the gateway upstream
//! (`upstreamUrl`). turn.zig keeps the process, the sink and the markers.

const std = @import("std");
const linux = std.os.linux;
const agents = @import("../agents/root.zig");
const platform_agents = @import("../platform/agents.zig");
const fsx = @import("fsx.zig");
const modules = @import("modules.zig");
const Modules = modules.Modules;

// ---- credentials (card a2-creds) -------------------------------------------


pub const CredsError = error{ OutOfMemory, CredsUnreadable, CredsUnsafe, CredsEmpty };

/// Which `[agents.creds]` key a credential came from, its file, and the
/// errno of a failed open/read (for the error message).
pub const CredsWhy = struct {
    key: []const u8 = "",
    path: []const u8 = "",
    errno: linux.E = .SUCCESS,
};

/// The credential for a turn, read now from the file named in
/// `[agents.creds]` (regular file owned by the daemon user, no group/other
/// bits, at most 16 KiB). Never logged, journaled or stored in meta.
pub fn readCreds(m: *Modules, a: std.mem.Allocator, why: *CredsWhy) CredsError!agents.Creds {
    const ag = m.cfg.agents;
    const pick = struct {
        fn f(w: *CredsWhy, key: []const u8, path: []const u8) []const u8 {
            w.* = .{ .key = key, .path = path };
            return path;
        }
    }.f;
    if (ag.@"creds.claude_api_key_file".len > 0)
        return .{ .api_key = try readSecretFile(a, pick(why, "agents.creds.claude_api_key_file", ag.@"creds.claude_api_key_file"), &why.errno) };
    if (ag.@"creds.claude_oauth_token_file".len > 0)
        return .{ .oauth_token = try readSecretFile(a, pick(why, "agents.creds.claude_oauth_token_file", ag.@"creds.claude_oauth_token_file"), &why.errno) };
    return .none;
}

/// Up-front refusal of a turn with no credential configured (the CLI would
/// only say "Not logged in"). A legacy `claude_base_url` (an operator proxy
/// that may hold the key itself) is allowed.
pub fn noCredsMessage() []const u8 {
    return "no API key configured for claude: set [agents.creds] claude_api_key_file (or claude_oauth_token_file) in pelican.toml to a 0600 file owned by the daemon user, then restart the daemon";
}

/// What a turn's caller is told when the configured key file cannot be
/// used: no path or errno (the daemon log has them).
pub fn credsFailMessage() []const u8 {
    return "the daemon's API key for claude is unreadable or unsafe; ask the operator (the daemon log and `pelican doctor` run as root or as the daemon's user say why)";
}

/// True when a credential key or a legacy base URL is configured.
pub fn credsConfigured(m: *Modules) bool {
    const ag = m.cfg.agents;
    return ag.@"creds.claude_api_key_file".len > 0 or ag.@"creds.claude_oauth_token_file".len > 0 or ag.claude_base_url.len > 0;
}

/// A credential file: regular, owned by the daemon user, no group/other
/// bits, at most 16 KiB; trimmed, a single line. A failed
/// open or read leaves its errno in `err`.
fn readSecretFile(a: std.mem.Allocator, path: []const u8, err: *linux.E) CredsError![]const u8 {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{path}) catch {
        err.* = .NAMETOOLONG;
        return error.CredsUnreadable;
    };
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) {
        err.* = linux.errno(r);
        return if (err.* == .LOOP) error.CredsUnsafe else error.CredsUnreadable;
    }
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return error.CredsUnreadable;
    if (!linux.S.ISREG(st.mode) or st.uid != linux.geteuid() or st.mode & 0o077 != 0) return error.CredsUnsafe;
    if (st.size > 16 * 1024) return error.CredsUnsafe;
    const buf = try a.alloc(u8, @intCast(st.size));
    // A failure leaves no copy of a partial secret in the arena.
    errdefer std.crypto.secureZero(u8, buf);
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            err.* = linux.errno(rc);
            return error.CredsUnreadable;
        }
        if (rc == 0) break;
        n += rc;
    }
    const k = std.mem.trim(u8, buf[0..n], " \t\r\n");
    if (k.len == 0 or std.mem.indexOfScalar(u8, k, 0) != null) return error.CredsEmpty;
    if (std.mem.indexOfAny(u8, k, "\r\n") != null) return error.CredsEmpty;
    return k;
}

/// The gateway upstream: `[agents.gateway]`, else the legacy
/// `claude_base_url`, else the public API (base-URL form, as the CLI uses).
pub fn upstreamUrl(m: *Modules) []const u8 {
    const ag = m.cfg.agents;
    return if (ag.@"gateway.anthropic_upstream".len > 0) ag.@"gateway.anthropic_upstream" else if (ag.claude_base_url.len > 0) ag.claude_base_url else "https://api.anthropic.com";
}

// ---- CLI binaries -----------------------------------------------------------

/// The Claude binary, resolved exactly as `pelican doctor` reports it
/// (platform/agents.zig resolveDaemonCli): config `[agents] claude`, else
/// the daemon's own PATH; symlinks resolved; as root, owned by root.
pub fn resolveBin(m: *Modules, a: std.mem.Allocator) ![]const u8 {
    const path = procEnv(a, "PATH") orelse platform_agents.daemon_default_path;
    return switch (try platform_agents.resolveDaemonCli(a, m.io, m.cfg.agents.claude, path, linux.geteuid() == 0)) {
        .ok => |t| t.real,
        .not_found => error.BinaryNotFound,
        .wrapper => error.WrapperNotResolved,
    };
}

/// A variable of the daemon's own environment (/proc/self/environ).
pub fn procEnv(a: std.mem.Allocator, key: []const u8) ?[]const u8 {
    const r = linux.open("/proc/self/environ", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const buf = a.alloc(u8, 128 * 1024) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    var it = std.mem.splitScalar(u8, buf[0..n], 0);
    while (it.next()) |kv| {
        if (kv.len > key.len and std.mem.startsWith(u8, kv, key) and kv[key.len] == '=') return kv[key.len + 1 ..];
    }
    return null;
}

/// The dir bound read-only at /opt/pelican/agents/claude on the full rung:
/// the binary's own dir (`~/.local/share/claude/versions`; the binary is one
/// self-contained ELF).
pub fn packageRoot(real_bin: []const u8) ?[]const u8 {
    return std.fs.path.dirname(real_bin);
}
