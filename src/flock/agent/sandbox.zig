//! Where tool commands run. A Sandbox is ptr + vtable; PelicanCli drives
//! `pelican exec <instance> -- argv...`, Local runs on the host (tests).
const std = @import("std");
const rtp = @import("../rt/root.zig");
const proc = rtp.proc;
const Allocator = std.mem.Allocator;

pub const Sandbox = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        exec: *const fn (ptr: *anyopaque, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8) anyerror!proc.Result,
    };

    pub fn exec(s: Sandbox, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8) anyerror!proc.Result {
        return s.vtable.exec(s.ptr, arena, argv, stdin);
    }

    pub fn init(comptime T: type, ptr: *T) Sandbox {
        const G = struct {
            fn thunk(p: *anyopaque, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8) anyerror!proc.Result {
                const self: *T = @ptrCast(@alignCast(p));
                return self.exec(arena, argv, stdin);
            }
            const vt: VTable = .{ .exec = thunk };
        };
        return .{ .ptr = ptr, .vtable = &G.vt };
    }
};

pub const PelicanCli = struct {
    rt: *rtp.Runtime,
    bin: []const u8 = "pelican",
    instance: []const u8,
    timeout_ns: ?u64 = 10 * 60 * std.time.ns_per_s,

    pub fn sandbox(self: *PelicanCli) Sandbox {
        return Sandbox.init(PelicanCli, self);
    }

    pub fn exec(self: *PelicanCli, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8) anyerror!proc.Result {
        const full = try arena.alloc([]const u8, argv.len + 4);
        full[0] = self.bin;
        full[1] = "exec";
        full[2] = self.instance;
        full[3] = "--";
        @memcpy(full[4..], argv);
        return proc.exec(self.rt, arena, full, .{ .stdin = stdin, .timeout_ns = self.timeout_ns });
    }
};

/// Runs on the host. Tests only: there is no isolation.
pub const Local = struct {
    rt: *rtp.Runtime,
    timeout_ns: ?u64 = 60 * std.time.ns_per_s,

    pub fn sandbox(self: *Local) Sandbox {
        return Sandbox.init(Local, self);
    }

    pub fn exec(self: *Local, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8) anyerror!proc.Result {
        return proc.exec(self.rt, arena, argv, .{ .stdin = stdin, .timeout_ns = self.timeout_ns });
    }
};
