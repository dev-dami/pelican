//! Scripted Model for tests and demos: a queue of Responses, optional
//! repeat response once the queue is empty, and a record of every request.
const std = @import("std");
const rtp = @import("../rt/root.zig");
const m = @import("model.zig");
const Allocator = std.mem.Allocator;

pub const Mock = struct {
    gpa: Allocator,
    script: []const m.Response,
    next: usize = 0,
    /// Returned forever after the script runs out; null means error.ScriptExhausted.
    repeat: ?m.Response = null,
    /// Simulated latency per call (needs `rt`).
    latency_ns: u64 = 0,
    rt: ?*rtp.Runtime = null,
    /// Keep a neutral-JSON copy of every request's messages.
    record: bool = true,
    requests: std.ArrayList([]u8) = .empty,
    calls: u64 = 0,

    pub fn deinit(self: *Mock) void {
        for (self.requests.items) |r| self.gpa.free(r);
        self.requests.deinit(self.gpa);
    }

    pub fn model(self: *Mock) m.Model {
        return m.Model.init(Mock, self);
    }

    pub fn complete(self: *Mock, arena: Allocator, req: m.Request) anyerror!m.Response {
        _ = arena;
        self.calls += 1;
        if (self.record) {
            const j = try m.messagesToJson(self.gpa, req.messages);
            try self.requests.append(self.gpa, j);
        }
        if (self.latency_ns > 0) if (self.rt) |rt| try rt.sleep(self.latency_ns);
        if (self.next < self.script.len) {
            defer self.next += 1;
            return self.script[self.next];
        }
        return self.repeat orelse error.ScriptExhausted;
    }
};
