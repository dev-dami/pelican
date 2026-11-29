//! c3h: test harness for the isolation module, used by
//! tests/e2e/t_c3_isolation.sh. Not part of the pelican binary and not
//! referenced from root.zig. The e2e script copies src/ to a temp dir, puts
//! this file at its top as c3h.zig (hence the "isolation/root.zig" import)
//! and builds it with `zig build-exe`. It is static, so it also runs inside a
//! busybox rootfs as the probe tool.
//!
//!   c3h run   [opts] -- argv...        launch, wait, exit with child's code
//!   c3h enter [opts] --exec a --exec b -- instance-argv...
//!                                      launch instance, exec a b in it, kill
//!   c3h probe connect IP PORT | open PATH | write PATH | syscall NAME
//!
//! opts: --rung full|light|limits_only --lower D (repeat) --upper D --work D
//!       --ws D --tmp D --ro P (repeat) --cgroup D --uid N --gid N
//!       --hostname H --cwd D --env K=V (repeat) --nofile N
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

    var spec: iso.Spec = .{ .argv = &.{} };
    var lower: std.ArrayList([]const u8) = .empty;
    var ro: std.ArrayList([]const u8) = .empty;
    var env: std.ArrayList([]const u8) = .empty;
    var exec_argv: std.ArrayList([]const u8) = .empty;
    var rl: std.ArrayList(iso.Rlimit) = .empty;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const o = args[i];
        if (std.mem.eql(u8, o, "--")) {
            spec.argv = args[i + 1 ..];
            break;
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
        } else if (std.mem.eql(u8, o, "--cgroup")) {
            spec.cgroup_path = v;
        } else if (std.mem.eql(u8, o, "--uid")) {
            spec.uid = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, o, "--gid")) {
            spec.gid = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, o, "--hostname")) {
            spec.hostname = v;
        } else if (std.mem.eql(u8, o, "--cwd")) {
            spec.cwd = v;
        } else if (std.mem.eql(u8, o, "--env")) {
            try env.append(a, v);
        } else if (std.mem.eql(u8, o, "--exec")) {
            try exec_argv.append(a, v);
        } else if (std.mem.eql(u8, o, "--nofile")) {
            const n = try std.fmt.parseInt(u64, v, 10);
            try rl.append(a, .{ .resource = .NOFILE, .soft = n, .hard = n });
        } else die("unknown option {s}", .{o});
    }
    spec.rootfs.lower = lower.items;
    spec.ro_paths = ro.items;
    spec.env = env.items;
    spec.rlimits = rl.items;
    var diag: iso.Diag = .{};
    spec.diag = &diag;

    const c = iso.launch(a, spec) catch |e| {
        std.debug.print("c3h: launch failed: {s}: {s}\n", .{ @errorName(e), diag.message() });
        return 3;
    };
    if (std.mem.eql(u8, cmd, "run")) return @truncate(try iso.wait(c));
    if (!std.mem.eql(u8, cmd, "enter")) die("unknown command {s}", .{cmd});

    // Give the instance a moment to become pid 1 of its namespaces.
    var ts: linux.timespec = .{ .sec = 0, .nsec = 200 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    var es = spec;
    es.argv = exec_argv.items;
    const e = iso.enterWith(a, c, es) catch |err| {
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
    if (args.len < 2) die("probe what?", .{});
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
    var buf: [4096]u8 = undefined;
    const path = std.fmt.bufPrintZ(&buf, "{s}", .{args[1]}) catch die("path too long", .{});
    if (std.mem.eql(u8, what, "open")) {
        return report("open", linux.errno(linux.openat(linux.AT.FDCWD, path, .{}, 0)));
    }
    if (std.mem.eql(u8, what, "write")) {
        return report("write", linux.errno(linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644)));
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
