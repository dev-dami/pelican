//! c3h: test harness for the isolation module, used by
//! tests/e2e/t_c3_isolation.sh. Not part of the pelican binary and not
//! referenced from root.zig. The e2e script copies src/ to a temp dir, puts
//! this file at its top as c3h.zig (hence the "isolation/root.zig" import)
//! and builds it with `zig build-exe`. It is static, so it also runs inside a
//! busybox rootfs as the probe tool.
//!
//!   c3h run   [opts] -- argv...        launch, wait, exit with child's code
//!   c3h enter [opts] --exec a --exec b -- instance-argv...
//!                                      launch instance, exec a b in it
//!                                      (instance policy only), kill
//!   c3h probe connect IP PORT | udp | open PATH | write PATH | chmod PATH
//!             | syscall NAME | socket FAM | socketpair FAM stream|dgram
//!             | unixconnect PATH | abstract NAME
//!   c3h listen-unix PATH | listen-abstract NAME   (bind, listen; for 60 s
//!                                      accept and print "accepted" per client)
//!   c3h sandboxed PID [CGROUP_ROOT]   print sandboxed=0|1 (isSandboxed)
//!   FAM: unix inet inet6 netlink packet vsock
//!
//! opts: --rung full|light|limits_only --lower D (repeat) --upper D --work D
//!       --ws D --tmp D --ro P (repeat) --cgroup D --uid N --gid N
//!       --hostname H --cwd D --env K=V (repeat) --nofile N
//!       --rw P (repeat) --run-dir D --allow-unix
//!       --share-net               (namespaces.net = false: network allowed)
//!       --refuse-ns net|pid|user  (test hook: pretend the kernel refused it)
//!       --enter-fault             (test hook: enter helper dies after clone)
//!       --pin-lower               (pin each --lower, pass Rootfs.lower_fds)
//!       --swap-lower-after-pin    (pin, then replace the top --lower path
//!                                  with an empty decoy dir: must refuse)
//! `run`/`enter` print "c3h: reduced missing=..." on stderr when a light
//! launch did not get every namespace, and "c3h: warning: <describe>".
const std = @import("std");
const linux = std.os.linux;
const iso = @import("isolation/root.zig");

fn die(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("c3h: " ++ fmt ++ "\n", args);
    linux.exit_group(2);
}

pub fn main(init: std.process.Init) !u8 {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len < 2) die("usage: c3h run|enter|probe ...", .{});
    const cmd = args[1];
    if (std.mem.eql(u8, cmd, "probe")) return probe(args[2..]);
    if (std.mem.eql(u8, cmd, "sandboxed")) {
        if (args.len < 3) die("sandboxed PID [CGROUP_ROOT]", .{});
        const pid = std.fmt.parseInt(linux.pid_t, args[2], 10) catch die("bad pid {s}", .{args[2]});
        const yes = iso.isSandboxed(.{ .pid = pid }, if (args.len > 3) args[3] else null);
        std.debug.print("sandboxed={d}\n", .{@intFromBool(yes)});
        return 0;
    }
    if (std.mem.eql(u8, cmd, "listen-unix") or std.mem.eql(u8, cmd, "listen-abstract")) {
        if (args.len < 3) die("{s} NAME", .{cmd});
        return listen(args[2], std.mem.eql(u8, cmd, "listen-abstract"));
    }

    var spec: iso.Spec = .{ .argv = &.{} };
    var lower: std.ArrayList([]const u8) = .empty;
    var ro: std.ArrayList([]const u8) = .empty;
    var rw: std.ArrayList([]const u8) = .empty;
    var env: std.ArrayList([]const u8) = .empty;
    var exec_argv: std.ArrayList([]const u8) = .empty;
    var rl: std.ArrayList(iso.Rlimit) = .empty;
    var pin_lower = false;
    var swap_lower = false;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const o = args[i];
        if (std.mem.eql(u8, o, "--")) {
            spec.argv = args[i + 1 ..];
            break;
        }
        if (std.mem.eql(u8, o, "--allow-unix")) {
            spec.allow_unix = true;
            continue;
        }
        if (std.mem.eql(u8, o, "--share-net")) {
            spec.namespaces.net = false;
            continue;
        }
        if (i + 1 >= args.len) die("missing value for {s}", .{o});
        const v = args[i + 1];
        i += 1;
        if (std.mem.eql(u8, o, "--rung")) {
            spec.rung = std.meta.stringToEnum(iso.Rung, v) orelse die("bad rung {s}", .{v});
        } else if (std.mem.eql(u8, o, "--lower")) {
            try lower.append(a, v);
        } else if (std.mem.eql(u8, o, "--upper")) {
            spec.rootfs.upper = v;
        } else if (std.mem.eql(u8, o, "--work")) {
            spec.rootfs.work = v;
        } else if (std.mem.eql(u8, o, "--ws")) {
            spec.workspace = v;
        } else if (std.mem.eql(u8, o, "--tmp")) {
            spec.tmp_dir = v;
        } else if (std.mem.eql(u8, o, "--ro")) {
            try ro.append(a, v);
        } else if (std.mem.eql(u8, o, "--rw")) {
            try rw.append(a, v);
        } else if (std.mem.eql(u8, o, "--run-dir")) {
            spec.run_dir = v;
        } else if (std.mem.eql(u8, o, "--cgroup")) {
            spec.cgroup_path = v;
        } else if (std.mem.eql(u8, o, "--uid")) {
            spec.uid = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, o, "--gid")) {
            spec.gid = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, o, "--map") or std.mem.eql(u8, o, "--gmap")) {
            // Rung full as root: OUTSIDE[:COUNT] (inside 0 -> OUTSIDE), like
            // the daemon's sandbox user. --map sets both maps, --gmap the
            // gid map only.
            const colon = std.mem.indexOfScalar(u8, v, ':');
            const m: iso.IdMap = .{
                .outside = try std.fmt.parseInt(u32, v[0 .. colon orelse v.len], 10),
                .count = if (colon) |c| try std.fmt.parseInt(u32, v[c + 1 ..], 10) else 1,
            };
            if (std.mem.eql(u8, o, "--map")) spec.uid_map = m;
            spec.gid_map = m;
        } else if (std.mem.eql(u8, o, "--hostname")) {
            spec.hostname = v;
        } else if (std.mem.eql(u8, o, "--cwd")) {
            spec.cwd = v;
        } else if (std.mem.eql(u8, o, "--env")) {
            try env.append(a, v);
        } else if (std.mem.eql(u8, o, "--exec")) {
            try exec_argv.append(a, v);
        } else if (std.mem.eql(u8, o, "--refuse-ns")) {
            iso.test_hooks.refuse_ns |= if (std.mem.eql(u8, v, "net"))
                linux.CLONE.NEWNET
            else if (std.mem.eql(u8, v, "pid"))
                linux.CLONE.NEWPID
            else if (std.mem.eql(u8, v, "user"))
                linux.CLONE.NEWUSER
            else
                die("bad --refuse-ns {s}", .{v});
        } else if (std.mem.eql(u8, o, "--pin-lower")) {
            i -= 1; // no value
            pin_lower = true;
        } else if (std.mem.eql(u8, o, "--swap-lower-after-pin")) {
            i -= 1; // no value
            pin_lower = true;
            swap_lower = true;
        } else if (std.mem.eql(u8, o, "--enter-fault")) {
            i -= 1; // no value
            iso.test_hooks.enter_helper_dies = true;
        } else if (std.mem.eql(u8, o, "--nofile")) {
            const n = try std.fmt.parseInt(u64, v, 10);
            try rl.append(a, .{ .resource = .NOFILE, .soft = n, .hard = n });
        } else die("unknown option {s}", .{o});
    }
    spec.rootfs.lower = lower.items;
    if (pin_lower) {
        // Pinned like images.openLayers does, then fed via lowerFds.
        const Layer = struct { fd: linux.fd_t, path: []const u8 };
        const layers = try a.alloc(Layer, lower.items.len);
        for (lower.items, layers) |p, *l| l.* = .{ .path = p, .fd = switch (iso.sys.pinDir(try a.dupeZ(u8, p))) {
            .fd => |f| f,
            .err => |e| die("pin {s}: {s}", .{ p, @tagName(e) }),
        } };
        spec.rootfs.lower_fds = try iso.lowerFds(a, layers);
        if (swap_lower and lower.items.len > 0) {
            // After the pin, the top layer path is moved away and a decoy
            // takes its place: the launch must refuse, never mount it.
            const top = lower.items[lower.items.len - 1];
            const moved = try std.fmt.allocPrintSentinel(a, "{s}.pinned", .{top}, 0);
            if (linux.errno(linux.rename(try a.dupeZ(u8, top), moved)) != .SUCCESS) die("rename {s}", .{top});
            if (linux.errno(linux.mkdir(try a.dupeZ(u8, top), 0o755)) != .SUCCESS) die("mkdir decoy {s}", .{top});
        }
    }
    spec.ro_paths = ro.items;
    spec.rw_paths = rw.items;
    spec.env = env.items;
    spec.rlimits = rl.items;
    var diag: iso.Diag = .{};
    spec.diag = &diag;

    const c = iso.launch(a, spec) catch |e| {
        std.debug.print("c3h: launch failed: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return 3;
    };
    if (c.reduced.missing.any()) {
        const m = c.reduced.missing;
        std.debug.print("c3h: reduced missing={s}{s}{s}{s}{s} inet_seccomp={d} unix_denied={d} host_unix={d} signal_scope={d}\n", .{
            if (m.user) "user," else "",         if (m.pid) "pid," else "",                  if (m.net) "net," else "",
            if (m.ipc) "ipc," else "",           if (m.uts) "uts," else "",                  @intFromBool(c.reduced.inet_seccomp),
            @intFromBool(c.reduced.unix_denied), @intFromBool(c.reduced.host_unix), @intFromBool(c.reduced.signal_scope),
        });
    }
    if (c.reduced.any()) {
        var wb: [iso.Reduced.describe_max]u8 = undefined;
        std.debug.print("c3h: warning: {s}\n", .{c.reduced.describe(&wb)});
    }
    if (std.mem.eql(u8, cmd, "run")) return @truncate(try iso.wait(c));
    if (!std.mem.eql(u8, cmd, "enter")) die("unknown command {s}", .{cmd});

    // Give the instance a moment to settle.
    var ts: linux.timespec = .{ .sec = 0, .nsec = 200 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    // Only argv/env/cwd: rung, cgroup, rlimits, uid, Landlock and seccomp
    // must come from the instance's launch policy.
    const e = iso.enterWith(a, c, .{ .argv = exec_argv.items, .env = env.items, .cwd = spec.cwd, .diag = &diag }) catch |err| {
        std.debug.print("c3h: enter failed: {s}: {s}\n", .{ @errorName(err), diag.message() });
        iso.kill(c) catch {};
        _ = iso.wait(c) catch {};
        return 4;
    };
    const code = try iso.wait(e);
    try iso.kill(c);
    _ = try iso.wait(c);
    return @truncate(code);
}

fn probe(args: []const []const u8) u8 {
    if (args.len < 1) die("probe what?", .{});
    const what = args[0];
    if (std.mem.eql(u8, what, "connect")) {
        if (args.len < 3) die("probe connect IP PORT", .{});
        const ip = std.Io.net.Ip4Address.parse(args[1], std.fmt.parseInt(u16, args[2], 10) catch die("bad port", .{})) catch die("bad ip", .{});
        const s = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(s) != .SUCCESS) return report("socket", linux.errno(s));
        var sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, ip.port), .addr = @bitCast(ip.bytes) };
        const rc = linux.connect(@intCast(s), @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
        return report("connect", linux.errno(rc));
    }
    if (std.mem.eql(u8, what, "udp")) {
        const s = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        return report("udp socket", linux.errno(s));
    }
    if (args.len < 2) die("probe {s} needs an argument", .{what});
    if (std.mem.eql(u8, what, "socket")) {
        return report("socket", linux.errno(linux.socket(family(args[1]), linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0)));
    }
    if (std.mem.eql(u8, what, "socketpair")) {
        if (args.len < 3) die("probe socketpair FAM stream|dgram", .{});
        const ty: u32 = if (std.mem.eql(u8, args[2], "dgram")) linux.SOCK.DGRAM else linux.SOCK.STREAM;
        var pair: [2]i32 = undefined;
        return report("socketpair", linux.errno(linux.socketpair(family(args[1]), ty | linux.SOCK.CLOEXEC, 0, &pair)));
    }
    if (std.mem.eql(u8, what, "unixconnect") or std.mem.eql(u8, what, "abstract")) {
        const s = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(s) != .SUCCESS) return report("unix socket", linux.errno(s));
        var sa = unixAddr(args[1], std.mem.eql(u8, what, "abstract"));
        const rc = linux.connect(@intCast(s), @ptrCast(&sa.addr), sa.len);
        return report("unix connect", linux.errno(rc));
    }
    var buf: [4096]u8 = undefined;
    const path = std.fmt.bufPrintZ(&buf, "{s}", .{args[1]}) catch die("path too long", .{});
    if (std.mem.eql(u8, what, "open")) {
        return report("open", linux.errno(linux.openat(linux.AT.FDCWD, path, .{}, 0)));
    }
    if (std.mem.eql(u8, what, "write")) {
        return report("write", linux.errno(linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644)));
    }
    if (std.mem.eql(u8, what, "chmod")) {
        return report("chmod", linux.errno(linux.fchmodat(linux.AT.FDCWD, path, 0o777)));
    }
    if (std.mem.eql(u8, what, "syscall")) {
        if (std.mem.eql(u8, args[1], "keyctl")) return report("keyctl", linux.errno(linux.syscall1(.keyctl, 0)));
        if (std.mem.eql(u8, args[1], "mount")) return report("mount", linux.errno(linux.mount("none", "/tmp", "tmpfs", 0, 0)));
        if (std.mem.eql(u8, args[1], "bpf")) return report("bpf", linux.errno(linux.syscall3(.bpf, 0, 0, 0)));
        die("unknown syscall {s}", .{args[1]});
    }
    die("unknown probe {s}", .{what});
}

/// Print "<what>: OK|<ERRNO>" and exit 0 on success, 1 on failure.
fn report(what: []const u8, e: linux.E) u8 {
    std.debug.print("{s}: {s}\n", .{ what, if (e == .SUCCESS) "OK" else @tagName(e) });
    return if (e == .SUCCESS) 0 else 1;
}

fn family(name: []const u8) u32 {
    const map = [_]struct { []const u8, u32 }{
        .{ "unix", linux.AF.UNIX },       .{ "inet", linux.AF.INET },     .{ "inet6", linux.AF.INET6 },
        .{ "netlink", linux.AF.NETLINK }, .{ "packet", linux.AF.PACKET }, .{ "vsock", linux.AF.VSOCK },
    };
    for (map) |m| if (std.mem.eql(u8, m[0], name)) return m[1];
    die("unknown family {s}", .{name});
}

fn unixAddr(name: []const u8, abstract: bool) struct { addr: linux.sockaddr.un, len: linux.socklen_t } {
    var sa: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    const off: usize = @intFromBool(abstract); // abstract: leading NUL
    if (name.len + off >= sa.path.len) die("socket name too long", .{});
    @memcpy(sa.path[off..][0..name.len], name);
    return .{ .addr = sa, .len = @intCast(@offsetOf(linux.sockaddr.un, "path") + off + name.len + @intFromBool(!abstract)) };
}

/// Bind and listen on a unix socket, print "listening", then sleep 60 s.
fn listen(name: []const u8, abstract: bool) u8 {
    const s = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(s) != .SUCCESS) return report("listen socket", linux.errno(s));
    var sa = unixAddr(name, abstract);
    var rc = linux.bind(@intCast(s), @ptrCast(&sa.addr), sa.len);
    if (linux.errno(rc) != .SUCCESS) return report("bind", linux.errno(rc));
    rc = linux.listen(@intCast(s), 8);
    if (linux.errno(rc) != .SUCCESS) return report("listen", linux.errno(rc));
    std.debug.print("listening\n", .{});
    // Log every connection so a test can prove none came from a sandbox.
    var left: u32 = 600;
    while (left > 0) : (left -= 1) {
        var pfd = [1]linux.pollfd{.{ .fd = @intCast(s), .events = linux.POLL.IN, .revents = 0 }};
        const n = linux.poll(&pfd, 1, 100);
        if (linux.errno(n) != .SUCCESS or n == 0) continue;
        const cfd = linux.accept4(@intCast(s), null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(cfd) != .SUCCESS) continue;
        std.debug.print("accepted\n", .{});
        _ = linux.close(@intCast(cfd));
    }
    return 0;
}
