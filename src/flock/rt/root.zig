//! flock runtime: fibers, channels, select, timers, fd readiness and
//! subprocesses on one OS thread.
pub const runtime = @import("runtime.zig");
pub const chan = @import("chan.zig");
pub const proc = @import("proc.zig");

pub const Runtime = runtime.Runtime;
pub const Options = runtime.Options;
pub const Task = runtime.Task;
pub const Group = runtime.Group;
pub const Chan = chan.Chan;
pub const Select = chan.Select;
pub const get = runtime.get;
pub const nowNs = runtime.nowNs;

test {
    _ = @import("tests.zig");
}
