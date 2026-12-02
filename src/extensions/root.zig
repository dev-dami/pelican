//! extensions: hook host (§6). v0.1 ships Portable (an external executable
//! speaking versioned JSON lines on stdin/stdout, docs/EXTENSIONS.md) and
//! Declarative (`[policies.*]` and the `[actions]` glue). Native is later;
//! the `Extension` struct below is internal and never an external ABI.
//!
//! Daemon use:
//!   // cg = a delegated cgroup v2 dir fd the daemon verified (required:
//!   // without it extensions are disabled, fail closed).
//!   var host = extensions.Host.init(gpa, .{ .log = log_writer, .cgroup_parent_fd = cg });
//!   try host.loadAll(io, config_dir);          // start + handshake
//!   host.dispatchEvent(ev);                    // fire and forget
//!   const o = try host.callHook(arena, .on_spawn, .{ .instance = .{ .id = id, .name = name } });
//!   host.pump(0);                              // from the loop, when pollFds are readable or on a tick
//!   for (try host.takeEvents(arena)) |e| ...   // events emitted by extensions
//!   const plans = try extensions.planEvent(&dispatcher, host.policies, arena, ev);
const std = @import("std");
const events = @import("../events/root.zig");

const host = @import("host.zig");
const extconfig = @import("extconfig.zig");
const declarative = @import("declarative.zig");
const portable = @import("portable.zig");

pub const Host = host.Host;
pub const Options = host.Options;
pub const Info = host.Info;
pub const InstanceRef = host.InstanceRef;
pub const HookInput = host.HookInput;
pub const HookKind = host.HookKind;
pub const State = host.State;
pub const Outcome = host.Outcome;
pub const Manifest = host.Manifest;
pub const Error = host.Error;

pub const ExtConfig = extconfig.ExtConfig;
pub const PolicyConfig = extconfig.PolicyConfig;
pub const Parsed = extconfig.Parsed;
pub const Diag = extconfig.Diag;
/// Parse `[extensions.*]`/`[policies.*]` from one TOML text.
pub const parseConfig = extconfig.parse;
/// Read pelican.toml and extensions.d/*.toml from a config dir.
pub const loadConfig = extconfig.load;
/// Capability `isolation` (p6-iso): the helper an `[isolation] backend` names.
pub const isolation = @import("isolation.zig");

/// `[actions]` glue: dispatcher.match, then policies on each plan.
pub const planEvent = declarative.planEvent;

/// Wire protocol version (`"pelican":1`).
pub const protocol_version = portable.protocol_version;

pub const Kind = enum { native, portable, declarative };

/// Opaque per-hook context; filled in by the daemon (native, later).
pub const Context = opaque {};

/// Native extensions (later). Internal only, never an external ABI.
pub const Extension = struct {
    name: []const u8,
    version: u32,
    kind: Kind,
    on_load: ?*const fn (*Context) anyerror!void = null,
    on_event: ?*const fn (*const events.Event) anyerror!void = null,
    on_spawn: ?*const fn (InstanceRef) anyerror!void = null,
    on_sleep: ?*const fn (InstanceRef) anyerror!void = null,
    on_resume: ?*const fn (InstanceRef) anyerror!void = null,
    on_unload: ?*const fn () void = null,
};

test {
    std.testing.refAllDecls(@This());
    _ = @import("glob.zig");
    _ = @import("extconfig.zig");
    _ = @import("proc.zig");
    _ = @import("portable.zig");
    _ = @import("declarative.zig");
    _ = @import("host.zig");
    _ = @import("host_test.zig");
    _ = @import("isolation.zig");
}
