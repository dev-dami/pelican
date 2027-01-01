//! Park helpers (c4-park): an instance group's resident and swapped bytes.
//! Policy lives in governor/park.zig; the daemon wiring in daemon/park.zig.
const std = @import("std");
const root = @import("root.zig");
const fs = @import("fs.zig");

const Group = root.Group;
const Error = root.Error;

pub fn memCurrent(g: Group) Error!u64 {
    return readU64(g.fd, "memory.current");
}

/// memory.swap.current; 0 when the kernel has no swap accounting.
pub fn swapCurrent(g: Group) u64 {
    return readU64(g.fd, "memory.swap.current") catch 0;
}

fn readU64(dfd: i32, name: []const u8) Error!u64 {
    var b: [32]u8 = undefined;
    const t = fs.read(dfd, name, &b) catch |e| return @errorCast(e);
    return std.fmt.parseInt(u64, std.mem.trim(u8, t, " \n"), 10) catch error.InvalidFormat;
}
