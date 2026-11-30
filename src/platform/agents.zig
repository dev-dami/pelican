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
    claude: ?Tool = null,
    /// The native codex binary (behind the npm wrapper when there is one).
    codex: ?Tool = null,
};

pub const Lookup = struct {
    path_env: []const u8 = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    /// Searched as `<home>/.local/bin` after PATH for claude/codex.
    home: ?[]const u8 = null,
};

pub fn find(arena: std.mem.Allocator, io: Io, l: Lookup) error{OutOfMemory}!Host {
    var h: Host = .{};
    h.git = try which(arena, io, l, "git", false);
    for (git_core_dirs) |d| {
        const p = try std.fs.path.join(arena, &.{ d, "git-remote-http" });
        if (try fileTool(arena, io, p, true)) |t| {
            h.git_remote_http = t;
            break;
        }
    }
    for (cert_bundles) |p| if (try fileTool(arena, io, p, false)) |t| {
        h.certs = t;
        break;
    };
    h.ssh = try which(arena, io, l, "ssh", false);
    h.rg = try which(arena, io, l, "rg", false);
    h.claude = try findClaude(arena, io, l);
    h.codex = try findCodex(arena, io, l);
    return h;
}

/// `claude` in PATH or `~/.local/bin`. The native installer keeps each
/// release at `.../claude/versions/<version>`, so the version is that
/// basename.
pub fn findClaude(arena: std.mem.Allocator, io: Io, l: Lookup) error{OutOfMemory}!?Tool {
    var t = (try which(arena, io, l, "claude", true)) orelse return null;
    t.version = claudeVersion(t.real);
    return t;
}

pub fn claudeVersion(real: []const u8) ?[]const u8 {
    const dir = std.fs.path.dirname(real) orelse return null;
    if (!std.mem.eql(u8, std.fs.path.basename(dir), "versions")) return null;
    const v = std.fs.path.basename(real);
    if (v.len == 0 or !std.ascii.isDigit(v[0])) return null;
    return v;
}

/// `codex` in PATH or `~/.local/bin`. The npm package's `bin/codex.js` is
/// a node wrapper; the real binary is a static musl build under
/// `node_modules/@openai/codex-linux-<arch>/vendor/<triple>/bin/codex` (or
/// `vendor/<triple>/bin/codex` in older packages). Version: the package's
/// package.json.
pub fn findCodex(arena: std.mem.Allocator, io: Io, l: Lookup) error{OutOfMemory}!?Tool {
    const w = (try which(arena, io, l, "codex", true)) orelse return null;
    if (isElf(io, w.real)) return w;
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
        var t = (try fileTool(arena, io, c, true)) orelse continue;
        if (!isElf(io, t.real)) continue;
        t.version = try packageVersion(arena, io, pkg);
        return t;
    }
    return null;
}

/// `"version"` from `<pkg>/package.json`, validated as a short version string.
pub fn packageVersion(arena: std.mem.Allocator, io: Io, pkg: []const u8) error{OutOfMemory}!?[]const u8 {
    const p = try std.fs.path.join(arena, &.{ pkg, "package.json" });
    const data = Dir.cwd().readFileAlloc(io, p, arena, .limited(256 * 1024)) catch return null;
    const V = struct { version: []const u8 = "" };
    const v = std.json.parseFromSliceLeaky(V, arena, data, .{ .ignore_unknown_fields = true }) catch return null;
    if (v.version.len == 0 or v.version.len > 64) return null;
    for (v.version) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '+')) return null;
    return v.version;
}

fn which(arena: std.mem.Allocator, io: Io, l: Lookup, name: []const u8, with_home: bool) error{OutOfMemory}!?Tool {
    var it = std.mem.tokenizeScalar(u8, l.path_env, ':');
    while (it.next()) |d| {
        if (!std.fs.path.isAbsolute(d)) continue;
        if (try fileTool(arena, io, try std.fs.path.join(arena, &.{ d, name }), true)) |t| return t;
    }
    if (with_home) if (l.home) |h| if (std.fs.path.isAbsolute(h)) {
        if (try fileTool(arena, io, try std.fs.path.join(arena, &.{ h, ".local", "bin", name }), true)) |t| return t;
    };
    return null;
}

/// `p` resolved to a regular file (and executable when `exe`).
fn fileTool(arena: std.mem.Allocator, io: Io, p: []const u8, exe: bool) error{OutOfMemory}!?Tool {
    const real = Dir.cwd().realPathFileAlloc(io, p, arena) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    const s = Dir.cwd().statFile(io, real, .{}) catch return null;
    if (s.kind != .file) return null;
    if (exe) Dir.cwd().access(io, real, .{ .execute = true }) catch return null;
    return .{ .path = p, .real = real };
}

fn isElf(io: Io, p: []const u8) bool {
    const f = Dir.cwd().openFile(io, p, .{}) catch return false;
    defer f.close(io);
    var b: [4]u8 = undefined;
    const n = f.readPositionalAll(io, &b, 0) catch return false;
    return n == 4 and std.mem.eql(u8, &b, "\x7fELF");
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
