//! platform: thin Linux layer. Run mode (root or rootless), well-known paths,
//! raw syscall wrappers other modules share, host probe, isolation rung, and
//! `pelican doctor`.
const std = @import("std");
const linux = std.os.linux;

/// Raw syscall helpers: errno mapping (`sys.check`, `sys.Error`),
/// `sys.sethostname`, `sys.clone3`/`sys.CloneArgs`, `sys.landlock.*`,
/// `sys.setNoNewPrivs`, small proc/sys file readers, statx/statfs.
pub const sys = @import("sys.zig");
pub const paths = @import("paths.zig");
pub const probe_mod = @import("probe.zig");
pub const doctor = @import("doctor.zig");
/// Host lookup of git, CA certs, ssh, rg, claude and codex (agent image, doctor).
pub const agents = @import("agents.zig");

pub const Mode = paths.Mode;

/// root when the effective uid is 0, else rootless.
pub fn detectMode() Mode {
    return if (linux.geteuid() == 0) .root else .rootless;
}

pub const Paths = paths.Paths;
pub const socket_name = paths.socket_name;
pub const resolvePaths = paths.resolvePaths;
pub const ensureRunDir = paths.ensureRunDir;
pub const checkRunDir = paths.checkRunDir;
pub const RunDirState = paths.RunDirState;
pub const RunDir = paths.RunDir;
pub const inspectRunDir = paths.inspectRunDir;

pub const Rung = probe_mod.Rung;
pub const Probe = probe_mod.Probe;
pub const probe = probe_mod.probe;
pub const probeWith = probe_mod.probeWith;
pub const rungFor = probe_mod.rungFor;
pub const select = probe_mod.select;

/// `pelican doctor [--json]`.
pub const cmdDoctor = doctor.cmdDoctor;

test {
    std.testing.refAllDecls(@This());
}
