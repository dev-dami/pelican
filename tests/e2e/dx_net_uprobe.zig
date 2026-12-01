//! dx-net e2e helper (static, runs inside an instance with no libc):
//!   uprobe          AF_UNIX socket(): "denied" when the seccomp filter
//!                   refuses it; else a server and a client on /tmp/u.sock
//!                   in this instance: "UNIXOK" when the round trip works.
//!   uprobe <path>   connect to the pathname socket <path>: "CONNECTED" or
//!                   "fail:<errno>" (a host socket must stay unreachable).
const std = @import("std");
const linux = std.os.linux;

fn say(s: []const u8) void {
    _ = linux.write(1, s.ptr, s.len);
}

fn addr(path: []const u8) linux.sockaddr.un {
    var sa: linux.sockaddr.un = .{ .path = undefined };
    @memset(&sa.path, 0);
    @memcpy(sa.path[0..path.len], path);
    return sa;
}

pub fn main(init: std.process.Init) void {
    var it = init.minimal.args.iterate();
    _ = it.next();
    const target = it.next();
    const s = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(s) != .SUCCESS) return say("denied\n");
    const fd: i32 = @intCast(s);
    if (target) |t| {
        const sa = addr(t);
        const rc = linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.un));
        if (linux.errno(rc) == .SUCCESS) return say("CONNECTED\n");
        var b: [64]u8 = undefined;
        return say(std.fmt.bufPrint(&b, "fail:{s}\n", .{@tagName(linux.errno(rc))}) catch "fail\n");
    }
    const p = "/tmp/u.sock";
    _ = linux.unlink(p);
    const sa = addr(p);
    if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.un))) != .SUCCESS) return say("fail:bind\n");
    if (linux.errno(linux.listen(fd, 1)) != .SUCCESS) return say("fail:listen\n");
    const c: i32 = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    if (linux.errno(linux.connect(c, @ptrCast(&sa), @sizeOf(linux.sockaddr.un))) != .SUCCESS) return say("fail:connect\n");
    const a = linux.accept4(fd, null, null, linux.SOCK.CLOEXEC);
    if (linux.errno(a) != .SUCCESS) return say("fail:accept\n");
    const msg = "UNIXOK\n";
    _ = linux.write(@intCast(a), msg.ptr, msg.len);
    var buf: [16]u8 = undefined;
    const n = linux.read(c, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return say("fail:read\n");
    say(buf[0..n]);
}
