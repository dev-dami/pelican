//! Landlock path allowlist, ABI-aware down to v1. Everything not listed is
//! denied for the calling thread and its descendants. On ABI 4+, when the
//! policy denies network, TCP bind and connect are denied too (handled, no
//! port rules); when it allows network, TCP is left alone (connect to LLM
//! APIs and bind for dev servers both work). All functions here are
//! safe in a forked child: no allocation.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");

pub const access = struct {
    pub const execute: u64 = 1 << 0;
    pub const write_file: u64 = 1 << 1;
    pub const read_file: u64 = 1 << 2;
    pub const read_dir: u64 = 1 << 3;
    pub const remove_dir: u64 = 1 << 4;
    pub const remove_file: u64 = 1 << 5;
    pub const make_char: u64 = 1 << 6;
    pub const make_dir: u64 = 1 << 7;
    pub const make_reg: u64 = 1 << 8;
    pub const make_sock: u64 = 1 << 9;
    pub const make_fifo: u64 = 1 << 10;
    pub const make_block: u64 = 1 << 11;
    pub const make_sym: u64 = 1 << 12;
    /// ABI 2.
    pub const refer: u64 = 1 << 13;
    /// ABI 3.
    pub const truncate: u64 = 1 << 14;
    /// ABI 5.
    pub const ioctl_dev: u64 = 1 << 15;
    /// Rights that apply to a regular file (not a directory).
    pub const file_only: u64 = execute | write_file | read_file | truncate | ioctl_dev;
};

const net_bind_tcp: u64 = 1 << 0;
const net_connect_tcp: u64 = 1 << 1;
const scope_abstract_unix: u64 = 1 << 0;
const scope_signal: u64 = 1 << 1;

pub const Kind = enum {
    /// Read and execute (system dirs).
    ro,
    /// Full read/write (workspace, instance tmp).
    rw,
    /// Read/write a single file without creating anything (/dev/null).
    dev,
};

/// A path rule. With `fd` >= 0 (a pinned O_PATH dir fd, owned by the caller)
/// the rule uses that fd and `path` is only for messages; otherwise `path`
/// is opened (following symlinks: only for root-owned system paths).
pub const Rule = struct { path: [*:0]const u8, kind: Kind, fd: sys.fd_t = -1 };

/// All fs rights this ABI can handle.
pub fn handledFs(abi: u32) u64 {
    var h: u64 = (1 << 13) - 1;
    if (abi >= 2) h |= access.refer;
    if (abi >= 3) h |= access.truncate;
    if (abi >= 5) h |= access.ioctl_dev;
    return h;
}

/// Rights granted for `kind`, limited to what `abi` handles.
pub fn rightsFor(kind: Kind, abi: u32) u64 {
    const h = handledFs(abi);
    return h & switch (kind) {
        .ro => access.execute | access.read_file | access.read_dir,
        .rw => ~(access.make_char | access.make_block),
        .dev => access.read_file | access.write_file | access.truncate | access.ioctl_dev,
    };
}

/// ruleset attr; the size passed to the kernel depends on the ABI.
/// TCP rights the ruleset handles (= denies, no port rules are added):
/// both when network is denied, none when it is allowed.
pub fn handledNet(abi: u32, allow_net: bool) u64 {
    if (abi < 4 or allow_net) return 0;
    return net_bind_tcp | net_connect_tcp;
}

const RulesetAttr = extern struct { fs: u64, net: u64 = 0, scoped: u64 = 0 };
const PathBeneath = extern struct { allowed_access: u64 align(1), parent_fd: i32 align(1) };

comptime {
    std.debug.assert(@sizeOf(PathBeneath) == 12);
}

const CREATE_RULESET_VERSION: usize = 1 << 0;
const RULE_PATH_BENEATH: usize = 1;

/// Host landlock ABI, or 0 when unavailable.
pub fn abiVersion() u32 {
    const rc = linux.syscall3(.landlock_create_ruleset, 0, 0, CREATE_RULESET_VERSION);
    if (!sys.ok(rc)) return 0;
    return @intCast(rc);
}

pub const Failure = struct { step: []const u8, err: linux.E };

/// Build the ruleset from `rules` and restrict the calling thread. Paths that
/// do not exist are skipped. Caller must have set no_new_privs already.
/// `allow_net`: the policy allows network, so TCP is not handled.
pub fn restrict(rules: []const Rule, allow_net: bool) ?Failure {
    const abi = abiVersion();
    if (abi == 0) return .{ .step = "landlock unavailable (needs kernel 5.13+ with landlock in the LSM list)", .err = .NOSYS };
    var attr: RulesetAttr = .{ .fs = handledFs(abi) };
    var size: usize = 8;
    if (abi >= 4) {
        attr.net = handledNet(abi, allow_net);
        size = 16;
    }
    if (abi >= 6) {
        attr.scoped = scope_abstract_unix | scope_signal;
        size = 24;
    }
    const rrc = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&attr), size, 0);
    if (!sys.ok(rrc)) return .{ .step = "landlock_create_ruleset", .err = sys.errnoOf(rrc) };
    const ruleset: sys.fd_t = @intCast(rrc);
    defer sys.close(ruleset);

    for (rules) |r| {
        var fd: sys.fd_t = r.fd;
        var opened = false;
        if (fd < 0) {
            const orc = linux.openat(linux.AT.FDCWD, r.path, .{ .PATH = true, .CLOEXEC = true }, 0);
            if (!sys.ok(orc)) continue; // missing path: nothing to allow
            fd = @intCast(orc);
            opened = true;
        }
        defer if (opened) sys.close(fd);
        var st: linux.Statx = undefined;
        const src = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st);
        if (!sys.ok(src)) return .{ .step = "landlock statx", .err = sys.errnoOf(src) };
        var rights = rightsFor(r.kind, abi);
        if (!linux.S.ISDIR(st.mode)) rights &= access.file_only;
        if (rights == 0) continue;
        const pb: PathBeneath = .{ .allowed_access = rights, .parent_fd = fd };
        const arc = linux.syscall4(.landlock_add_rule, @intCast(ruleset), RULE_PATH_BENEATH, @intFromPtr(&pb), 0);
        if (!sys.ok(arc)) return .{ .step = "landlock_add_rule", .err = sys.errnoOf(arc) };
    }
    const src = linux.syscall2(.landlock_restrict_self, @intCast(ruleset), 0);
    if (!sys.ok(src)) return .{ .step = "landlock_restrict_self", .err = sys.errnoOf(src) };
    return null;
}

test "TCP is handled only when the policy denies network" {
    try std.testing.expectEqual(@as(u64, 0), handledNet(3, false));
    try std.testing.expectEqual(net_bind_tcp | net_connect_tcp, handledNet(4, false));
    try std.testing.expectEqual(@as(u64, 0), handledNet(4, true));
    try std.testing.expectEqual(@as(u64, 0), handledNet(6, true));
}

test "rights per ABI" {
    try std.testing.expectEqual(@as(u64, 0x1fff), handledFs(1));
    try std.testing.expect(handledFs(3) & access.truncate != 0);
    try std.testing.expect(handledFs(4) & access.ioctl_dev == 0);
    try std.testing.expect(rightsFor(.rw, 1) & access.refer == 0);
    try std.testing.expect(rightsFor(.rw, 2) & access.refer != 0);
    try std.testing.expect(rightsFor(.rw, 5) & access.make_char == 0);
    try std.testing.expectEqual(access.execute | access.read_file | access.read_dir, rightsFor(.ro, 1));
}

test "restrict denies paths outside the allowlist (real, forked)" {
    if (abiVersion() == 0) return error.SkipZigTest;
    var args: sys.CloneArgs = .{ .exit_signal = @intFromEnum(linux.SIG.CHLD) };
    const rc = sys.clone3(&args);
    if (!sys.ok(rc)) return error.SkipZigTest;
    if (rc == 0) {
        if (!sys.ok(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0))) linux.exit_group(10);
        const rules = [_]Rule{
            .{ .path = "/usr", .kind = .ro },
            .{ .path = "/dev/null", .kind = .dev },
            .{ .path = "/nonexistent-pelican-path", .kind = .rw },
        };
        if (restrict(&rules, false) != null) linux.exit_group(11);
        const a = linux.openat(linux.AT.FDCWD, "/usr/bin", .{ .DIRECTORY = true }, 0);
        if (!sys.ok(a)) linux.exit_group(12);
        const b = linux.openat(linux.AT.FDCWD, "/etc/hostname", .{}, 0);
        if (sys.errnoOf(b) != .ACCES) linux.exit_group(13);
        const c = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .WRONLY }, 0);
        if (!sys.ok(c)) linux.exit_group(14);
        const d = linux.openat(linux.AT.FDCWD, "/usr/pelican-should-fail", .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
        if (sys.errnoOf(d) != .ACCES) linux.exit_group(15);
        linux.exit_group(0);
    }
    const status = try sys.waitPid(@intCast(rc));
    try std.testing.expectEqual(@as(u32, 0), sys.exitCode(status));
}
