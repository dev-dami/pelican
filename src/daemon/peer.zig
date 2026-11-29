//! Sandboxed-peer rejection: a socket peer that runs inside an instance
//! (its cgroup sits in the instance tree) or in another pid/user namespace
//! than the daemon must not drive the daemon, even if its uid would pass.
//! Reads go through an O_DIRECTORY fd of /proc/<pid> and a pidfd taken
//! first, checked again after the reads, so a pid reused mid-check fails
//! closed instead of judging a stranger.
// isolation.isSandboxed (h-c3) runs first; the i-* cgroup match stays local
// (base also holds runtime/). TODO(i1): swap to cgroup.pidInSubtree (h-c2).
const std = @import("std");
const linux = std.os.linux;
const isolation = @import("../isolation/root.zig");

/// Why `pid` may not talk to the daemon, or null if it may. Fails closed:
/// pid <= 0 or an unreadable /proc/<pid> is a rejection.
/// `instance_cgroup_prefix` is the cgroup v2 path prefix of instance
/// groups, e.g. "/pelican/i-" (null = no cgroup check).
pub fn rejectReason(pid: i32, instance_cgroup_prefix: ?[]const u8) ?[]const u8 {
    return check(pid, instance_cgroup_prefix, true);
}

/// rejectReason with the namespace comparison switchable (Options.check_peer_ns).
pub fn check(pid: i32, instance_cgroup_prefix: ?[]const u8, namespaces: bool) ?[]const u8 {
    if (pid <= 0) return "peer pid unknown";
    if (namespaces and isolation.isSandboxed(.{ .pid = pid }, null)) return "peer is sandboxed (other pid namespace, or not inspectable)";
    const pr = linux.pidfd_open(pid, 0);
    if (linux.errno(pr) != .SUCCESS) return "peer process not found";
    const pidfd: i32 = @intCast(pr);
    defer _ = linux.close(pidfd);

    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}", .{pid}) catch return "peer pid invalid";
    const dr = linux.open(path, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(dr) != .SUCCESS) return "cannot read /proc for the peer";
    const dfd: i32 = @intCast(dr);
    defer _ = linux.close(dfd);

    var reason: ?[]const u8 = null;
    if (instance_cgroup_prefix) |pfx| {
        var buf: [4096]u8 = undefined;
        const text = readAt(dfd, "cgroup", &buf) orelse return "cannot read the peer's cgroup";
        const cg = parseCgroupV2(text) orelse return "peer has no cgroup v2 path";
        if (inSubtree(cg, pfx)) reason = "peer runs inside an instance cgroup";
    }
    if (reason == null and namespaces) {
        for ([_][:0]const u8{ "ns/pid", "ns/user" }) |ns| {
            const theirs = nsId(dfd, ns) orelse return "cannot read the peer's namespaces";
            const ours = nsId(linux.AT.FDCWD, if (ns[3] == 'p') "/proc/self/ns/pid" else "/proc/self/ns/user") orelse return "cannot read the daemon's namespaces";
            if (theirs.ino != ours.ino or theirs.dev != ours.dev) {
                reason = if (ns[3] == 'p') "peer is in another pid namespace" else "peer is in another user namespace";
                break;
            }
        }
    }
    // Still the same process? (pid reuse during the reads)
    if (linux.errno(linux.pidfd_send_signal(pidfd, @enumFromInt(0), null, 0)) != .SUCCESS)
        return "peer exited during the check";
    return reason;
}

const NsId = struct { ino: u64, dev: u64 };

fn nsId(dirfd: i32, path: [*:0]const u8) ?NsId {
    var st: linux.Statx = undefined;
    const r = linux.statx(dirfd, path, 0, .{ .INO = true }, &st);
    if (linux.errno(r) != .SUCCESS or !st.mask.INO) return null;
    return .{ .ino = st.ino, .dev = (@as(u64, st.dev_major) << 32) | st.dev_minor };
}

fn readAt(dirfd: i32, name: [*:0]const u8, buf: []u8) ?[]const u8 {
    const r = linux.openat(dirfd, name, .{ .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const k = linux.read(fd, buf[n..].ptr, buf.len - n);
        switch (linux.errno(k)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return null,
        }
        if (k == 0) break;
        n += k;
    }
    if (n == buf.len) return null; // truncated: fail closed
    return buf[0..n];
}

/// The cgroup v2 path from /proc/<pid>/cgroup text (the `0::/path` line).
pub fn parseCgroupV2(text: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::")) {
            const p = line[3..];
            if (p.len == 0 or p[0] != '/') return null;
            return p;
        }
    }
    return null;
}

/// True if cgroup `path` is in the tree `prefix` names. The prefix's last
/// component is a name prefix ("i-" matches "i-x"); the components before
/// it must match whole: "/pelican/i-" holds "/pelican/i-x" and
/// "/pelican/i-x/sub" but not "/pelican/runtime" or "/pelicanx/i-x".
pub fn inSubtree(path: []const u8, prefix: []const u8) bool {
    if (prefix.len == 0 or prefix[0] != '/') return false;
    const pfx = std.mem.trimEnd(u8, prefix, "/");
    if (pfx.len == 0) return true; // "/" = everything
    const cut = std.mem.lastIndexOfScalar(u8, pfx, '/').?;
    const dir = pfx[0 .. cut + 1]; // ends with '/'
    const name = pfx[cut + 1 ..];
    if (!std.mem.startsWith(u8, path, dir)) return false;
    const rest = path[dir.len..];
    const comp = rest[0 .. std.mem.indexOfScalar(u8, rest, '/') orelse rest.len];
    if (comp.len == 0) return false;
    // A trailing '/' on the prefix asks for the whole component.
    if (prefix[prefix.len - 1] == '/') return std.mem.eql(u8, comp, name);
    return std.mem.startsWith(u8, comp, name);
}

const testing = std.testing;

test "parseCgroupV2 picks the 0:: line" {
    try testing.expectEqualStrings("/user.slice/x.scope", parseCgroupV2("0::/user.slice/x.scope\n").?);
    try testing.expectEqualStrings("/pelican/i-a", parseCgroupV2("12:cpu:/foo\n0::/pelican/i-a\n").?);
    try testing.expect(parseCgroupV2("1:name=systemd:/x\n") == null);
    try testing.expect(parseCgroupV2("") == null);
}

test "inSubtree matches whole components" {
    try testing.expect(inSubtree("/pelican/i-x", "/pelican/i-"));
    try testing.expect(inSubtree("/pelican/i-x/sub", "/pelican/i-"));
    try testing.expect(!inSubtree("/pelican/runtime", "/pelican/i-"));
    try testing.expect(!inSubtree("/pelicanx/i-x", "/pelican/i-"));
    try testing.expect(!inSubtree("/pelican", "/pelican/i-"));
    try testing.expect(inSubtree("/a/b", "/a/b"));
    try testing.expect(inSubtree("/a/b/c", "/a/b/"));
    try testing.expect(!inSubtree("/a/bc", "/a/b/"));
    try testing.expect(!inSubtree("/a/b", "relative"));
}

test "live: own pid passes, fails with its own cgroup as prefix, pid 0 fails closed" {
    const me = linux.getpid();
    try testing.expect(rejectReason(me, "/no-such-pelican-tree/i-") == null);
    try testing.expect(rejectReason(me, null) == null);
    var buf: [4096]u8 = undefined;
    const d = linux.open("/proc/self", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    try testing.expect(linux.errno(d) == .SUCCESS);
    defer _ = linux.close(@intCast(d));
    const own = parseCgroupV2(readAt(@intCast(d), "cgroup", &buf).?).?;
    try testing.expect(rejectReason(me, own) != null);
    try testing.expect(rejectReason(0, null) != null);
    try testing.expect(rejectReason(-1, null) != null);
}
