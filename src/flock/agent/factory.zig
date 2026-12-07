//! Factory pieces: Stations (N fiber lanes between two channels), Line
//! (channel ownership and start/join of a chain), and supervise (restart a
//! failing fiber with exponential backoff).
const std = @import("std");
const rtp = @import("../rt/root.zig");
const Runtime = rtp.Runtime;
const Chan = rtp.Chan;
const Allocator = std.mem.Allocator;

/// `lanes` fibers read In from `in`, run `handler`, and send Out to `out`.
/// A handler error drops that item and counts it in `failed`. When `in` is
/// closed and drained, the last lane to finish closes `out`; if `out` is
/// closed first, lanes stop.
pub fn Station(comptime In: type, comptime Out: type, comptime Ctx: type, comptime handler: fn (*Ctx, In) anyerror!Out) type {
    return struct {
        const Self = @This();

        rt: *Runtime,
        in: *Chan(In),
        out: *Chan(Out),
        ctx: *Ctx,
        lanes: u32 = 1,
        group: rtp.Group = undefined,
        alive: u32 = 0,
        processed: u64 = 0,
        failed: u64 = 0,

        pub fn start(self: *Self) !void {
            self.group = rtp.Group.init(self.rt);
            self.alive = self.lanes;
            if (self.lanes == 0) return error.NoLanes;
            var started: u32 = 0;
            errdefer {
                // Lanes already running must be over before the caller frees
                // the channels and context they use.
                self.group.cancelAndJoin();
                self.group.deinit();
            }
            while (started < self.lanes) : (started += 1) try self.group.spawn(lane, .{self});
        }

        /// Cancel and join every lane (rollback of a started station).
        pub fn stop(self: *Self) void {
            self.group.cancelAndJoin();
            self.group.deinit();
        }

        /// Wait for all lanes. Returns the first lane error (not handler errors).
        pub fn wait(self: *Self) !?anyerror {
            defer self.group.deinit();
            return self.group.wait();
        }

        fn lane(self: *Self) !void {
            defer {
                self.alive -= 1;
                if (self.alive == 0) self.out.close();
            }
            while (try self.in.recv()) |item| {
                const o = handler(self.ctx, item) catch |e| {
                    if (e == error.Cancelled) return e;
                    self.failed += 1;
                    continue;
                };
                self.out.send(o) catch |e| switch (e) {
                    error.Closed => return,
                    else => return e,
                };
                self.processed += 1;
            }
        }
    };
}

/// Owns the channels between stations and starts/joins a tuple of them.
pub const Line = struct {
    gpa: Allocator,
    frees: std.ArrayList(Freer) = .empty,

    const Freer = struct { ptr: *anyopaque, free: *const fn (*anyopaque, Allocator) void };

    pub fn init(gpa: Allocator) Line {
        return .{ .gpa = gpa };
    }

    pub fn deinit(l: *Line) void {
        for (l.frees.items) |f| f.free(f.ptr, l.gpa);
        l.frees.deinit(l.gpa);
    }

    pub fn chan(l: *Line, comptime T: type, cap: usize) !*Chan(T) {
        const c = try l.gpa.create(Chan(T));
        errdefer l.gpa.destroy(c);
        c.* = try Chan(T).init(l.gpa, cap);
        errdefer c.deinit(l.gpa);
        const G = struct {
            fn free(p: *anyopaque, gpa: Allocator) void {
                const cc: *Chan(T) = @ptrCast(@alignCast(p));
                cc.deinit(gpa);
                gpa.destroy(cc);
            }
        };
        try l.frees.append(l.gpa, .{ .ptr = c, .free = G.free });
        return c;
    }

    /// `stations` is a tuple of *Station values.
    /// Start every station; if one fails, the ones already started are
    /// cancelled and joined before the error is returned.
    pub fn startAll(stations: anytype) !void {
        inline for (stations, 0..) |s, i| {
            s.start() catch |e| {
                inline for (stations, 0..) |p, j| {
                    if (j < i) p.stop();
                }
                return e;
            };
        }
    }

    /// Wait for every station, then return the first lane error (or wait
    /// failure) seen; handler errors are counted per station, not here.
    pub fn waitAll(stations: anytype) !void {
        var first: ?anyerror = null;
        inline for (stations) |s| {
            const e: ?anyerror = s.wait() catch |err| err;
            if (first == null) first = e;
        }
        if (first) |e| return e;
    }
};

pub const Policy = struct {
    /// Restarts allowed inside one `window_ns`; the next failure gives up.
    max_restarts: u32 = 5,
    window_ns: u64 = 60 * std.time.ns_per_s,
    backoff_ns: u64 = 100 * std.time.ns_per_ms,
    max_backoff_ns: u64 = 30 * std.time.ns_per_s,
};

/// Run `func(args...)` as a child fiber; when it returns an error, start it
/// again after an exponentially growing delay. Returns when the child exits
/// cleanly, error.TooManyRestarts when the policy is exhausted, or
/// error.Cancelled (after cancelling the child) when the supervisor is.
pub fn supervise(rt: *Runtime, policy: Policy, comptime func: anytype, args: anytype) anyerror!void {
    var restarts: u32 = 0;
    var window_start = rtp.nowNs();
    var backoff = policy.backoff_ns;
    while (true) {
        const t = try rt.spawn(func, args);
        const res = rt.join(t) catch {
            rt.cancel(t);
            while (t.alive()) rt.yield();
            return error.Cancelled;
        };
        const e = res orelse return;
        if (e == error.Cancelled) return error.Cancelled;

        const now = rtp.nowNs();
        if (now -| window_start > policy.window_ns) {
            window_start = now;
            restarts = 0;
            backoff = policy.backoff_ns;
        }
        if (restarts >= policy.max_restarts) return error.TooManyRestarts;
        restarts += 1;
        try rt.sleep(backoff);
        backoff = @min(backoff *| 2, policy.max_backoff_ns);
    }
}
