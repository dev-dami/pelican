//! Host discovery for the `agent` base image and the agent CLIs: git (plus
//! the git-remote-http helper), CA certificates, ssh, rg, and the claude and
//! codex binaries with their versions. Read-only: nothing here executes a
//! found binary (versions come from the install layout), so `pelican doctor`
//! stays fast and side-effect free. Used by doctor (probe) and by
//! images (the `agent` build) and later by turns (where to bind claude/codex
//! from).
const std = @import("std");
const Io = std.Io;
const Dir = std.Io.Dir;
const linux = std.os.linux;

/// One host file found by a lookup. `path` is the name it was found under
/// (PATH entry or fixed location), `real` its realpath.
pub const Tool = struct {
    path: []const u8,
    real: []const u8,
    /// From the install layout; null when the layout does not say.
    version: ?[]const u8 = null,
};

/// The CA bundle locations libcurl/GnuTLS/OpenSSL builds default to.
pub const cert_bundles = [_][]const u8{
    "/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt", // Fedora/RHEL
    "/etc/ssl/cert.pem", // Alpine/Arch
};

/// Where git's exec path (git-remote-http and friends) usually lives.
pub const git_core_dirs = [_][]const u8{ "/usr/lib/git-core", "/usr/libexec/git-core" };

/// Mountpoint dir inside the agent image under which turns bind the agent
/// CLIs: `<agents_mount>/claude`, `<agents_mount>/codex`.
pub const agents_mount = "/opt/pelican/agents";

pub const Host = struct {
    git: ?Tool = null,
    /// `<git-core>/git-remote-http` (https is a link to it); needed for
    /// `git clone/fetch https://...`.
    git_remote_http: ?Tool = null,
    certs: ?Tool = null,
    ssh: ?Tool = null,
    rg: ?Tool = null,
    /// The agent CLIs' shell: claude refuses to run a Bash tool call
    /// without a bash or zsh, and codex runs its commands through bash.
    bash: ?Tool = null,
    claude: ?Tool = null,
    /// The native codex binary (behind the npm wrapper when there is one).
    codex: ?Tool = null,
};

pub const Lookup = struct {
    path_env: []const u8 = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    /// Searched as `<home>/.local/bin` after PATH for claude/codex, only
    /// when not running as root.
    home: ?[]const u8 = null,
    /// Configured `[agents] claude` / `codex` paths: when set, the only
    /// place that CLI is looked up (no PATH or HOME search).
    claude_path: []const u8 = "",
    codex_path: []const u8 = "",
    /// Running as root: every file used (binaries, package.json, the CA
    /// bundle) must be owned by root or `invoking_uid` (sudo's SUDO_UID).
    privileged: bool = false,
    invoking_uid: ?u32 = null,

    /// Defaults for this process: privileged when euid 0.
    pub fn forProcess(env: *const std.process.Environ.Map) Lookup {
        const priv = std.os.linux.geteuid() == 0;
        var l: Lookup = .{ .privileged = priv };
        if (env.get("PATH")) |p| l.path_env = p;
        if (!priv) l.home = env.get("HOME");
        if (priv) if (env.get("SUDO_UID")) |s| {
            l.invoking_uid = std.fmt.parseInt(u32, s, 10) catch null;
        };
        return l;
    }

    fn ownerOk(self: Lookup, uid: u32) bool {
        if (!self.privileged) return true;
        return uid == 0 or (self.invoking_uid != null and uid == self.invoking_uid.?);
    }
};

/// Dirs a CA bundle may come from (realpath containment).
pub const cert_roots = [_][]const u8{ "/etc/ssl", "/usr/share/ca-certificates", "/etc/pki" };

pub fn certPathAllowed(real: []const u8) bool {
    for (cert_roots) |r| if (std.mem.startsWith(u8, real, r) and real.len > r.len and real[r.len] == '/') return true;
    return false;
}

/// A CA bundle: PEM with at least one certificate and no private key.
pub fn checkCertPem(data: []const u8) error{NotCertificates}!void {
    if (std.mem.indexOf(u8, data, "-----BEGIN CERTIFICATE-----") == null) return error.NotCertificates;
    if (std.mem.indexOf(u8, data, "PRIVATE KEY") != null) return error.NotCertificates;
}

pub fn find(arena: std.mem.Allocator, io: Io, l: Lookup) error{OutOfMemory}!Host {
    var h: Host = .{};
    h.git = try which(arena, io, l, "git", false);
    for (git_core_dirs) |d| {
        const p = try std.fs.path.join(arena, &.{ d, "git-remote-http" });
        if (try fileTool(arena, io, l, p, true)) |t| {
            h.git_remote_http = t;
            break;
        }
    }
    for (cert_bundles) |p| if (try fileTool(arena, io, l, p, false)) |t| {
        if (!certPathAllowed(t.real)) continue;
        h.certs = t;
        break;
    };
    h.ssh = try which(arena, io, l, "ssh", false);
    h.rg = try which(arena, io, l, "rg", false);
    h.bash = try which(arena, io, l, "bash", false);
    h.claude = try findClaude(arena, io, l);
    h.codex = try findCodex(arena, io, l);
    return h;
}

/// `[agents] claude` when configured, else `claude` in PATH (or
/// `~/.local/bin` when not root). The native installer keeps each release
/// at `.../claude/versions/<version>`, so the version is that basename.
pub fn findClaude(arena: std.mem.Allocator, io: Io, l: Lookup) error{OutOfMemory}!?Tool {
    var t = (if (l.claude_path.len > 0) try fileTool(arena, io, l, l.claude_path, true) else try which(arena, io, l, "claude", true)) orelse return null;
    t.version = claudeVersion(t.real);
    return t;
}

/// The PATH the daemon searches when its environment has none.
pub const daemon_default_path = "/usr/local/bin:/usr/bin:/bin";

pub const Resolved = union(enum) {
    ok: Tool,
    /// No usable file (as root: none owned by root).
    not_found,
    /// Found, but a script (npm wrapper) whose native binary is not there.
    wrapper,
};

/// How the daemon resolves an agent CLI for a turn (daemon/turn.zig), and
/// what `pelican doctor` reports: the configured `[agents]` path, else
/// `path_env` only (never a HOME dir); a regular executable, as root owned
/// by root; symlinks resolved; codex's npm wrapper resolved to its native
/// binary; the result must be an ELF binary.
pub fn resolveDaemonCli(arena: std.mem.Allocator, io: Io, codex: bool, configured: []const u8, path_env: []const u8, privileged: bool) error{OutOfMemory}!Resolved {
    const l: Lookup = .{
        .path_env = path_env,
        .claude_path = if (codex) "" else configured,
        .codex_path = if (codex) configured else "",
        .privileged = privileged,
    };
    const name: []const u8 = if (codex) "codex" else "claude";
    _ = (if (configured.len > 0) try fileTool(arena, io, l, configured, true) else try which(arena, io, l, name, false)) orelse return .not_found;
    const t = (if (codex) try findCodex(arena, io, l) else try findClaude(arena, io, l)) orelse return .wrapper;
    if (!isElf(t.real)) return .wrapper;
    return .{ .ok = t };
}

/// A generic harness adapter's `command` (dx-harness): an absolute path, or
/// a bare name looked up in `path_env`; a regular executable (as root
/// owned by root); symlinks resolved. null = not found / not usable.
pub fn resolveCommand(arena: std.mem.Allocator, io: Io, command: []const u8, path_env: []const u8, privileged: bool) error{OutOfMemory}!?Tool {
    const l: Lookup = .{ .path_env = path_env, .privileged = privileged };
    if (command.len == 0) return null;
    if (command[0] == '/') return fileTool(arena, io, l, command, true);
    if (std.mem.indexOfScalar(u8, command, '/') != null) return null;
    return which(arena, io, l, command, false);
}

pub fn claudeVersion(real: []const u8) ?[]const u8 {
    const dir = std.fs.path.dirname(real) orelse return null;
    if (!std.mem.eql(u8, std.fs.path.basename(dir), "versions")) return null;
    const v = std.fs.path.basename(real);
    if (v.len == 0 or !std.ascii.isDigit(v[0])) return null;
    return v;
}

/// `[agents] codex` when configured, else `codex` in PATH (or
/// `~/.local/bin` when not root). The npm package's `bin/codex.js` is a
/// node wrapper; the real binary is a static musl build under
/// `node_modules/@openai/codex-linux-<arch>/vendor/<triple>/bin/codex` (or
/// `vendor/<triple>/bin/codex` in older packages). Version: the package's
/// package.json.
pub fn findCodex(arena: std.mem.Allocator, io: Io, l: Lookup) error{OutOfMemory}!?Tool {
    const w = (if (l.codex_path.len > 0) try fileTool(arena, io, l, l.codex_path, true) else try which(arena, io, l, "codex", true)) orelse return null;
    if (isElf(w.real)) return w;
    // <pkg>/bin/codex.js -> <pkg>
    const pkg = std.fs.path.dirname(std.fs.path.dirname(w.real) orelse return null) orelse return null;
    const arch = switch (@import("builtin").cpu.arch) {
        .x86_64 => .{ "x64", "x86_64-unknown-linux-musl" },
        .aarch64 => .{ "arm64", "aarch64-unknown-linux-musl" },
        else => return null,
    };
    const cands = [_][]const u8{
        try std.fmt.allocPrint(arena, "{s}/node_modules/@openai/codex-linux-{s}/vendor/{s}/bin/codex", .{ pkg, arch[0], arch[1] }),
        try std.fmt.allocPrint(arena, "{s}/vendor/{s}/bin/codex", .{ pkg, arch[1] }),
        try std.fmt.allocPrint(arena, "{s}/vendor/{s}/codex/codex", .{ pkg, arch[1] }),
    };
    for (cands) |c| {
        var t = (try fileTool(arena, io, l, c, true)) orelse continue;
        if (!isElf(t.real)) continue;
        t.version = try packageVersion(arena, l, pkg);
        return t;
    }
    return null;
}

/// `"version"` from `<pkg>/package.json`, validated as a short version
/// string. The file is opened O_NOFOLLOW|O_NONBLOCK, must be a regular file
/// (as root: owned by root or the invoking user) and at most 256 KiB is read.
pub fn packageVersion(arena: std.mem.Allocator, l: Lookup, pkg: []const u8) error{OutOfMemory}!?[]const u8 {
    const p = try std.fs.path.join(arena, &.{ pkg, "package.json" });
    const data = (try readCapped(arena, l, p, 256 * 1024)) orelse return null;
    const V = struct { version: []const u8 = "" };
    const v = std.json.parseFromSliceLeaky(V, arena, data, .{ .ignore_unknown_fields = true }) catch return null;
    if (v.version.len == 0 or v.version.len > 64) return null;
    for (v.version) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '+')) return null;
    return v.version;
}

/// Open `p` O_NOFOLLOW|O_NONBLOCK, require a regular file with an accepted
/// owner, read at most `cap` bytes (a longer file: null).
pub fn readCapped(arena: std.mem.Allocator, l: Lookup, p: []const u8, cap: usize) error{OutOfMemory}!?[]const u8 {
    const fd = openNoFollow(arena, p, false) orelse return null;
    defer _ = linux.close(fd);
    const st = fdStat(fd) orelse return null;
    if (!linux.S.ISREG(st.mode) or !l.ownerOk(st.uid)) return null;
    if (st.size > cap) return null;
    const buf = try arena.alloc(u8, cap + 1);
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) != .SUCCESS) return null;
        if (r == 0) break;
        n += r;
    }
    if (n > cap) return null;
    return buf[0..n];
}

const FdStat = struct { mode: u32, uid: u32, size: u64 };

fn fdStat(fd: i32) ?FdStat {
    var sx: linux.Statx = undefined;
    const r = linux.statx(fd, "", 0x1000 | linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true }, &sx);
    if (linux.errno(r) != .SUCCESS) return null;
    return .{ .mode = sx.mode, .uid = sx.uid, .size = sx.size };
}

fn openNoFollow(arena: std.mem.Allocator, p: []const u8, path_only: bool) ?i32 {
    const z = arena.dupeZ(u8, p) catch return null;
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true, .PATH = path_only }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    return @intCast(r);
}

fn which(arena: std.mem.Allocator, io: Io, l: Lookup, name: []const u8, with_home: bool) error{OutOfMemory}!?Tool {
    var it = std.mem.tokenizeScalar(u8, l.path_env, ':');
    while (it.next()) |d| {
        if (!std.fs.path.isAbsolute(d)) continue;
        if (try fileTool(arena, io, l, try std.fs.path.join(arena, &.{ d, name }), true)) |t| return t;
    }
    if (with_home and !l.privileged) if (l.home) |h| if (std.fs.path.isAbsolute(h)) {
        if (try fileTool(arena, io, l, try std.fs.path.join(arena, &.{ h, ".local", "bin", name }), true)) |t| return t;
    };
    return null;
}

/// `p` resolved to a regular file (executable when `exe`; as root owned by
/// root or the invoking user), checked on an O_PATH|O_NOFOLLOW fd of its
/// realpath.
fn fileTool(arena: std.mem.Allocator, io: Io, l: Lookup, p: []const u8, exe: bool) error{OutOfMemory}!?Tool {
    const real = Dir.cwd().realPathFileAlloc(io, p, arena) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    const fd = openNoFollow(arena, real, true) orelse return null;
    defer _ = linux.close(fd);
    const st = fdStat(fd) orelse return null;
    if (!linux.S.ISREG(st.mode) or !l.ownerOk(st.uid)) return null;
    if (exe and st.mode & 0o111 == 0) return null;
    return .{ .path = p, .real = real };
}

fn isElf(p: []const u8) bool {
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const z = std.fmt.bufPrintZ(&pb, "{s}", .{p}) catch return false;
    const r = linux.open(z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return false;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    const st = fdStat(fd) orelse return false;
    if (!linux.S.ISREG(st.mode)) return false;
    var b: [4]u8 = undefined;
    const n = linux.pread(fd, &b, 4, 0);
    return linux.errno(n) == .SUCCESS and n == 4 and std.mem.eql(u8, &b, "\x7fELF");
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "claudeVersion: versions/<v> layout only" {
    try testing.expectEqualStrings("2.1.332", claudeVersion("/root/.local/share/claude/versions/2.1.332").?);
    try testing.expect(claudeVersion("/usr/local/bin/claude") == null);
    try testing.expect(claudeVersion("/x/versions/latest") == null);
}

test "find: real host lookup never fails, and git-less PATH finds no git" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const h = try find(a.allocator(), testing.io, .{});
    if (h.git) |g| try testing.expect(std.fs.path.isAbsolute(g.real));
    const none = try find(a.allocator(), testing.io, .{ .path_env = "/nonexistent-a2image" });
    try testing.expect(none.git == null and none.ssh == null and none.claude == null);
}

test "findCodex: npm wrapper layout resolves to the native binary and package version" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const arch = switch (@import("builtin").cpu.arch) {
        .x86_64 => .{ "x64", "x86_64-unknown-linux-musl" },
        .aarch64 => .{ "arm64", "aarch64-unknown-linux-musl" },
        else => return error.SkipZigTest,
    };
    const nat = try std.fmt.allocPrint(ar, "pkg/node_modules/@openai/codex-linux-{s}/vendor/{s}/bin", .{ arch[0], arch[1] });
    try tmp.dir.createDirPath(io, nat);
    try tmp.dir.createDirPath(io, "pkg/bin");
    try tmp.dir.createDirPath(io, "bin");
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/package.json", .data = "{\"name\":\"@openai/codex\",\"version\":\"0.171.0\"}" });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/bin/codex.js", .data = "#!/usr/bin/env node\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = try std.fs.path.join(ar, &.{ nat, "codex" }), .data = "\x7fELF fake" });
    const base = try tmp.dir.realPathFileAlloc(io, ".", ar);
    for ([_][]const u8{ "pkg/bin/codex.js", try std.fs.path.join(ar, &.{ nat, "codex" }) }) |f| {
        const fp = try std.fs.path.join(ar, &.{ base, f });
        _ = std.os.linux.chmod(try ar.dupeZ(u8, fp), 0o755);
    }
    try tmp.dir.symLink(io, try std.fs.path.join(ar, &.{ base, "pkg/bin/codex.js" }), "bin/codex", .{});
    const t = (try findCodex(ar, io, .{ .path_env = try std.fs.path.join(ar, &.{ base, "bin" }) })).?;
    try testing.expect(std.mem.endsWith(u8, t.real, "/bin/codex"));
    try testing.expect(std.mem.indexOf(u8, t.real, "vendor") != null);
    try testing.expectEqualStrings("0.171.0", t.version.?);
}

test "certs: only PEM certificates under the cert roots" {
    try testing.expect(certPathAllowed("/etc/ssl/certs/ca-certificates.crt"));
    try testing.expect(certPathAllowed("/usr/share/ca-certificates/x.crt"));
    try testing.expect(!certPathAllowed("/etc/shadow"));
    try testing.expect(!certPathAllowed("/etc/sslx/a"));
    try testing.expect(!certPathAllowed("/etc/ssl"));
    try checkCertPem("-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n");
    try testing.expectError(error.NotCertificates, checkCertPem("root:x:0:0::/root:/bin/sh\n"));
    try testing.expectError(error.NotCertificates, checkCertPem("-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n"));
}

test "readCapped: no symlinks, regular files only, size cap, owner check as root" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "p.json", .data = "{\"version\":\"1.2.3\"}" });
    try tmp.dir.symLink(io, "p.json", "link.json", .{});
    try tmp.dir.createDirPath(io, "d");
    const base = try tmp.dir.realPathFileAlloc(io, ".", ar);
    const l: Lookup = .{};
    try testing.expect((try readCapped(ar, l, try std.fs.path.join(ar, &.{ base, "p.json" }), 1024)) != null);
    try testing.expect((try readCapped(ar, l, try std.fs.path.join(ar, &.{ base, "link.json" }), 1024)) == null);
    try testing.expect((try readCapped(ar, l, try std.fs.path.join(ar, &.{ base, "d" }), 1024)) == null);
    try testing.expect((try readCapped(ar, l, try std.fs.path.join(ar, &.{ base, "p.json" }), 4)) == null);
    // Privileged lookup refuses a file owned by someone else.
    const st = try tmp.dir.statFile(io, "p.json", .{});
    _ = st;
    const mine = std.os.linux.getuid();
    const strict: Lookup = .{ .privileged = true, .invoking_uid = null };
    const got = try readCapped(ar, strict, try std.fs.path.join(ar, &.{ base, "p.json" }), 1024);
    try testing.expectEqual(mine == 0, got != null);
    const foreign: Lookup = .{ .privileged = true, .invoking_uid = mine };
    try testing.expect((try readCapped(ar, foreign, try std.fs.path.join(ar, &.{ base, "p.json" }), 1024)) != null);
}

test "find: configured claude path is the only one used" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const h = try find(a.allocator(), testing.io, .{ .claude_path = "/nonexistent-a2image/claude", .codex_path = "/nonexistent-a2image/codex" });
    try testing.expect(h.claude == null and h.codex == null);
}
