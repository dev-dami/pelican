//! The real Backend: wires config -> cgroup -> registry (+ journal replay)
//! -> governor -> events/actions, and serves each primitive by calling the
//! module that owns it. A module that is still a stub answers with a clear
//! not_implemented error naming that module; startup carries on without it
//! and `status` lists it under `degraded`.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const platform = @import("../platform/root.zig");
const config = @import("../config/root.zig");
const cg = @import("cg.zig");
const hostexec = @import("hostexec.zig");
const instance = @import("../instance/root.zig");
const store = @import("../store/root.zig");
const events = @import("../events/root.zig");
const actions = @import("../actions/root.zig");
const governor = @import("../governor/root.zig");
const isolation = @import("../isolation/root.zig");
const images = @import("../images/root.zig");
const be = @import("backend.zig");
const loop_mod = @import("loop.zig");
const fsx = @import("fsx.zig");

pub const Paths = struct {
    config_dir: []const u8,
    data_dir: []const u8,
    run_dir: []const u8,
    socket: []const u8,
    /// Override for the cgroup base dir (tests); null = cgroup.findBase.
    cgroup_base: ?[]const u8 = null,
};

/// Daemon settings that do not come from (or are not yet in) the config.
pub const Settings = struct {
    /// Allow `exec` on the host when the rung is limits_only. Also on when
    /// config `security.allow_host_exec = true` (once c1 has that key).
    allow_host_exec: bool = false,
    /// uid/gid a root daemon drops host-exec processes to (until instances
    /// carry their own uid/gid).
    exec_uid: u32 = 65534,
    exec_gid: u32 = 65534,
    /// Test override for the probed rung.
    rung: ?platform.Rung = null,
    /// Tests: false skips the host probe (rung unknown unless `rung` is set).
    probe_rung: bool = true,
};

const Proc = struct {
    child: isolation.Child,
    argv: []const []const u8,
};

pub const Modules = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    paths: Paths,
    mode: platform.Mode,
    log: ?*std.Io.Writer,
    settings: Settings,
    /// Trusted data dir fd (owner checked, no group/other write); every
    /// instance path is opened relative to it.
    data_fd: i32 = -1,

    cfg_arena: std.heap.ArenaAllocator,
    cfg: config.Config = .{},
    /// Long-lived allocations (paths, argv of running instances).
    perm: std.heap.ArenaAllocator,

    rung: ?platform.Rung = null,
    parent: ?cg.Group = null,
    registry: instance.Registry,
    journal: ?store.Journal = null,
    gov: governor.Governor,
    dispatcher: ?actions.Dispatcher = null,
    procs: std.StringHashMapUnmanaged(Proc) = .empty,
    /// Human-readable notes for modules that are stubs or failed.
    degraded: std.ArrayList([]const u8) = .empty,
    warned_tick: bool = false,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, paths: Paths, mode: platform.Mode, log: ?*std.Io.Writer, settings: Settings) error{ OutOfMemory, InvalidConfig, DataDirUnsafe }!*Modules {
        const m = try gpa.create(Modules);
        errdefer gpa.destroy(m);
        m.* = .{
            .gpa = gpa,
            .io = io,
            .paths = paths,
            .mode = mode,
            .log = log,
            .settings = settings,
            .cfg_arena = .init(gpa),
            .perm = .init(gpa),
            .registry = undefined,
            .gov = undefined,
        };
        // 0. data dir: opened once through a verified chain.
        var why: []const u8 = "";
        m.data_fd = fsx.openTrustedDir(paths.data_dir, 0o700, true, &why) catch |e| {
            m.say("data dir {s}: {s} ({s})", .{ paths.data_dir, why, @errorName(e) });
            m.cfg_arena.deinit();
            m.perm.deinit();
            return error.DataDirUnsafe;
        };
        // 1. config
        const pa = m.perm.allocator();
        if (config.load(m.cfg_arena.allocator(), io, paths.config_dir)) |c| {
            m.cfg = c;
        } else |e| switch (e) {
            error.NotImplemented => try m.degrade("config: not implemented, using built-in defaults"),
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                m.say("config: {s}/{s}: {s}", .{ paths.config_dir, config.file_name, @errorName(e) });
                m.cfg_arena.deinit();
                m.perm.deinit();
                fsx.closeFd(m.data_fd);
                return error.InvalidConfig;
            },
        }
        // rung
        if (!settings.probe_rung) {} else if (platform.probe(pa)) |p| {
            m.rung = platform.rungFor(p) catch null;
        } else |_| {}
        if (settings.rung) |r| m.rung = r;
        if (m.rung == null) try m.degrade("platform: host probe not implemented, isolation rung unknown; exec refused");
        // 2. cgroup base
        m.setupCgroup() catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        // 3. registry + journal replay
        m.registry = instance.Registry.init(gpa, m.cfg.runtime.max_instances);
        if (store.Journal.open(pa, io, paths.data_dir)) |j| {
            m.journal = j;
            m.journal.?.replay(0, m) catch |e| {
                try m.degrade(try std.fmt.allocPrint(pa, "store: journal replay failed: {s}", .{@errorName(e)}));
            };
        } else |e| {
            try m.degrade(try std.fmt.allocPrint(pa, "store: journal unavailable ({s}); events are not durable", .{if (e == error.NotImplemented) "not implemented" else @errorName(e)}));
        }
        // 4. governor
        m.gov = governor.Governor.init(m.budget());
        // 5. actions
        m.dispatcher = actions.Dispatcher.init(gpa, m.cfg.actions) catch null;
        if (instance.canTransition(.created, .active)) |_| {} else |_| try m.degrade("instance: registry not implemented; spawn/list/lifecycle unavailable");
        return m;
    }

    pub fn deinit(self: *Modules) void {
        if (self.dispatcher) |*d| d.deinit(self.gpa);
        if (self.journal) |*j| {
            j.sync() catch {};
            j.close();
        }
        self.registry.deinit();
        self.procs.deinit(self.gpa);
        self.degraded.deinit(self.gpa);
        fsx.closeFd(self.data_fd);
        self.cfg_arena.deinit();
        self.perm.deinit();
        self.gpa.destroy(self);
    }

    pub fn backend(self: *Modules) be.Backend {
        return .{ .ptr = self, .vt = &vtable };
    }

    fn say(self: *Modules, comptime fmt: []const u8, args: anytype) void {
        const w = self.log orelse return;
        w.print("pelican daemon: " ++ fmt ++ "\n", args) catch {};
        w.flush() catch {};
    }

    fn degrade(self: *Modules, note: []const u8) error{OutOfMemory}!void {
        self.say("degraded: {s}", .{note});
        try self.degraded.append(self.gpa, note);
    }

    fn budget(self: *Modules) governor.Budget {
        return .{
            .memory = self.cfg.host.memory,
            .high_watermark = self.cfg.scheduler.memory_high_watermark,
            .low_watermark = self.cfg.scheduler.memory_low_watermark,
            .max_active = self.cfg.runtime.max_active_instances,
        };
    }

    fn setupCgroup(self: *Modules) error{OutOfMemory}!void {
        const pa = self.perm.allocator();
        const base = cg.findBase(pa, self.io, self.paths.cgroup_base) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            return self.degrade("cgroup: no base found; memory limits off, host exec unavailable");
        };
        self.parent = cg.ensureParent(pa, base, self.hostLimits(self.cfg)) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            return self.degrade(try std.fmt.allocPrint(pa, "cgroup: cannot create parent under {s} ({s}); memory limits off", .{ base, @errorName(e) }));
        };
    }

    fn hostLimits(_: *Modules, c: config.Config) cg.Limits {
        return .{ .memory_max = c.host.memory, .swap_max = c.host.swap, .cpu = c.host.cpu };
    }

    /// Host exec opt-in: the setting, or config `security.allow_host_exec`
    /// once c1 defines it.
    fn allowHostExec(self: *Modules) bool {
        if (self.settings.allow_host_exec) return true;
        if (@hasField(config.Security, "allow_host_exec")) return self.cfg.security.allow_host_exec;
        return false;
    }

    /// Journal replay callback (store.Journal.replay): rebuild the registry
    /// from instance records. Instances come back evicted: no process
    /// survives a daemon restart.
    pub fn onRecord(self: *Modules, rec: store.Record) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const v = std.json.parseFromSliceLeaky(std.json.Value, ar.allocator(), rec.bytes, .{}) catch return;
        if (!std.mem.eql(u8, protocol.getStr(v, "kind") orelse "", "instance")) return;
        const name = protocol.getStr(v, "name") orelse return;
        const op = protocol.getStr(v, "op") orelse return;
        if (std.mem.eql(u8, op, "spawn")) {
            var meta = makeMeta(name, protocol.getStr(v, "image") orelse "", protocol.getU64(v, "memory_max") orelse 0, @intCast(@min(protocol.getU64(v, "cpu_weight") orelse 100, 10000))) orelse return;
            meta.state = .evicted;
            self.registry.register(meta) catch {};
        } else if (std.mem.eql(u8, op, "destroy")) {
            self.registry.remove(name) catch {};
        }
    }

    fn record(self: *Modules, arena: std.mem.Allocator, v: std.json.Value) ?u64 {
        const j = &(self.journal orelse return null);
        const bytes = std.json.Stringify.valueAlloc(arena, v, .{}) catch return null;
        const seq = j.append(bytes) catch return null;
        j.sync() catch {};
        return seq;
    }

    fn instanceDir(self: *Modules, a: std.mem.Allocator, name: []const u8, sub: []const u8) ![]const u8 {
        return std.fs.path.join(a, &.{ self.paths.data_dir, "instances", name, sub });
    }

    fn groupFor(self: *Modules, a: std.mem.Allocator, name: []const u8) ?cg.Group {
        const p = self.parent orelse return null;
        return cg.childPath(a, p, name) catch null;
    }

    fn row(self: *Modules, a: std.mem.Allocator, meta: *const instance.Metadata) be.InstanceRow {
        const name = meta.idSlice();
        var cur: u64 = 0;
        if (self.groupFor(a, name)) |g| cur = cg.memoryCurrent(g) catch 0;
        return .{
            .name = a.dupe(u8, name) catch name,
            .state = @tagName(meta.state),
            .image = a.dupe(u8, meta.image[0..meta.image_len]) catch "",
            .memory_current = cur,
            .memory_max = meta.memory_max,
            .last_active_ms = meta.last_active_ms,
        };
    }

    fn samples(self: *Modules, a: std.mem.Allocator) ![]governor.Sample {
        const ids = try self.registry.list(a);
        var out: std.ArrayList(governor.Sample) = .empty;
        const now = loop_mod.wallMs();
        for (ids) |id| {
            const meta = self.registry.get(id) catch continue;
            if (meta.state != .active and meta.state != .idle) continue;
            var s: governor.Sample = .{ .id = id, .memory_current = 0, .memory_max = meta.memory_max, .priority = meta.priority, .idle_ms = @intCast(@max(0, now - meta.last_active_ms)) };
            if (self.groupFor(a, id)) |g| {
                s.memory_current = cg.memoryCurrent(g) catch 0;
                s.psi_some_avg10 = cg.pressureSome(g);
            }
            try out.append(a, s);
        }
        return out.items;
    }

    // ---- vtable ----

    const vtable: be.Backend.VTable = .{
        .list = list,
        .spawn = spawn,
        .exec = exec,
        .read = read,
        .write = write,
        .lifecycle = lifecycle,
        .emit = emit,
        .status = status,
        .reload = reload,
        .tick = tick,
        .shutdown = shutdown,
    };

    fn me(p: *anyopaque) *Modules {
        return @ptrCast(@alignCast(p));
    }

    fn list(p: *anyopaque, a: std.mem.Allocator) be.Outcome([]const be.InstanceRow) {
        const self = me(p);
        const ids = self.registry.list(a) catch |e| return be.fromError([]const be.InstanceRow, a, "instance", "registry list", e);
        const rows = a.alloc(be.InstanceRow, ids.len) catch return be.fail([]const be.InstanceRow, protocol.code.internal, "out of memory");
        var n: usize = 0;
        for (ids) |id| {
            const meta = self.registry.get(id) catch continue;
            rows[n] = self.row(a, meta);
            n += 1;
        }
        return .{ .ok = rows[0..n] };
    }

    fn spawn(p: *anyopaque, a: std.mem.Allocator, spec: be.SpawnSpec) be.Outcome(be.InstanceRow) {
        const self = me(p);
        const R = be.InstanceRow;
        const mem = spec.memory_max orelse self.cfg.instance.memory_default;
        if (mem < self.cfg.instance.memory_min or mem > self.cfg.instance.memory_max)
            return be.fail(R, protocol.code.bad_params, std.fmt.allocPrint(a, "memory must be between {d} and {d} bytes (instance.memory_min/max)", .{ self.cfg.instance.memory_min, self.cfg.instance.memory_max }) catch "memory out of range");
        var meta = makeMeta(spec.name, spec.image, mem, spec.cpu_weight orelse self.cfg.instance.cpu_weight) orelse
            return be.fail(R, protocol.code.bad_params, "instance name must be 1..63 chars of [a-z0-9-]; image name likewise");
        meta.created_ms = loop_mod.wallMs();
        meta.last_active_ms = meta.created_ms;
        // Admission: the governor decides whether the budget allows it.
        if (self.samples(a)) |ss| {
            if (self.gov.canAdmit(mem, ss)) |ok| {
                if (!ok) return be.fail(R, protocol.code.limit_reached, "memory budget exhausted; hibernate or destroy an instance first");
            } else |_| {}
        } else |_| {}
        if (spec.argv.len > 0) if (spec.caller) |c| {
            const d = hostexec.decide(self.rung, self.allowHostExec(), c.uid, linux.geteuid());
            switch (d) {
                .refuse_unknown_rung => return be.fail(R, protocol.code.unsupported, d.message()),
                .refuse_not_opted_in, .refuse_caller => return be.fail(R, protocol.code.permission_denied, d.message()),
                .host, .isolated => {},
            }
        };
        self.registry.register(meta) catch |e| return be.fromError(R, a, "instance", "register", e);
        // From here, undo the registration on failure.
        var ok = false;
        defer if (!ok) {
            self.registry.remove(spec.name) catch {};
        };
        var cg_path: ?[]const u8 = null;
        if (self.parent) |parent| {
            if (cg.createChild(a, parent, spec.name, .{ .memory_max = mem, .cpu_weight = meta.cpu_weight })) |g| {
                cg_path = g.path;
            } else |e| return be.fromError(R, a, "cgroup", "create instance group", e);
        }
        if (spec.argv.len > 0) {
            const child = self.launch(a, spec.name, spec.image, cg_path, spec.argv) catch |e| return launchFail(R, a, "launch", e);
            const pa = self.perm.allocator();
            const key = pa.dupe(u8, spec.name) catch return be.fail(R, protocol.code.internal, "out of memory");
            const argv = dupeArgv(pa, spec.argv) catch return be.fail(R, protocol.code.internal, "out of memory");
            self.procs.put(self.gpa, key, .{ .child = child, .argv = argv }) catch {};
            self.registry.transition(spec.name, .active) catch {};
        }
        var rec = protocol.Obj.init(a);
        rec.str(a, "kind", "instance") catch {};
        rec.str(a, "op", "spawn") catch {};
        rec.str(a, "name", spec.name) catch {};
        rec.str(a, "image", spec.image) catch {};
        rec.int(a, "memory_max", mem) catch {};
        rec.int(a, "cpu_weight", meta.cpu_weight) catch {};
        _ = self.record(a, rec.value());
        ok = true;
        const m = self.registry.get(spec.name) catch return .{ .ok = .{ .name = spec.name, .state = "created", .memory_max = mem } };
        return .{ .ok = self.row(a, m) };
    }

    fn launch(self: *Modules, a: std.mem.Allocator, name: []const u8, image: []const u8, cg_dir: ?[]const u8, argv: []const []const u8) !isolation.Child {
        // Same fail-closed policy as exec: an unknown rung never means host,
        // and a limits_only (host) process needs the operator opt-in.
        const rung = self.rung orelse return error.RungUnknown;
        if (rung == .limits_only and !self.allowHostExec()) return error.HostExecOff;
        const upper = try self.instanceDir(a, name, "workspace");
        const work = try self.instanceDir(a, name, "work");
        // Created through the trusted data dir fd, never by path.
        fsx.closeFd(try fsx.openWorkspace(self.data_fd, name, true));
        const layers: []const []const u8 = if (image.len > 0) (try images.open(a, self.io, self.paths.data_dir, image)).layers else &.{};
        return isolation.launch(a, .{
            .rung = rung,
            .rootfs = .{ .lower = layers, .upper = upper, .work = work },
            .cgroup_path = cg_dir,
            .argv = argv,
            .namespaces = .{ .net = self.cfg.security.network == .deny },
        });
    }

    fn exec(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, name: []const u8, argv: []const []const u8) be.Outcome(be.ExecHandle) {
        const self = me(p);
        const H = be.ExecHandle;
        // Policy first, before touching anything (fail closed).
        const d = hostexec.decide(self.rung, self.allowHostExec(), caller.uid, linux.geteuid());
        switch (d) {
            .refuse_unknown_rung => return be.fail(H, protocol.code.unsupported, d.message()),
            .refuse_not_opted_in, .refuse_caller => return be.fail(H, protocol.code.permission_denied, d.message()),
            .host, .isolated => {},
        }
        const meta = self.registry.get(name) catch |e| return be.fromError(H, a, "instance", "lookup", e);
        if (meta.state == .evicted)
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' is hibernated; resume it first", .{name}) catch "instance hibernated");
        if (d == .host) {
            const h = self.hostExec(a, name, argv) catch |e| return hostExecFail(a, e);
            meta.last_active_ms = loop_mod.wallMs();
            return .{ .ok = h };
        }
        const proc = self.procs.get(name) orelse
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' has no running process (state {s}); resume it first", .{ name, @tagName(meta.state) }) catch "instance not running");
        const child = isolation.enter(a, proc.child, argv) catch |e| return be.fromError(H, a, "isolation", "exec (enter)", e);
        const h = handleFromChild(child) orelse {
            // No streams from isolation yet (c3): never fall back to host.
            _ = linux.pidfd_send_signal(child.pidfd, .KILL, null, 0);
            var info: linux.siginfo_t = undefined;
            _ = linux.waitid(.PIDFD, child.pidfd, &info, linux.W.EXITED, null);
            _ = linux.close(child.pidfd);
            return be.fail(H, protocol.code.unsupported, "exec in an isolated instance needs stdout/stderr from isolation (not in this build)");
        };
        meta.last_active_ms = loop_mod.wallMs();
        return .{ .ok = h };
    }

    /// limits_only host exec: cwd = the workspace (opened from the trusted
    /// data dir fd), started inside the instance cgroup, creds dropped when
    /// the daemon is root. NOT a security boundary; gated by `decide`.
    fn hostExec(self: *Modules, a: std.mem.Allocator, name: []const u8, argv: []const []const u8) !be.ExecHandle {
        const g = self.groupFor(a, name) orelse return error.NoCgroup;
        const ws = try fsx.openWorkspace(self.data_fd, name, true);
        defer fsx.closeFd(ws);
        const cfd = cg.openFd(g) catch return error.NoCgroup;
        defer fsx.closeFd(cfd);
        return hostexec.spawn(a, .{
            .argv = argv,
            .cwd_fd = ws,
            .cgroup_fd = cfd,
            .creds = if (linux.geteuid() == 0) .{ .uid = self.settings.exec_uid, .gid = self.settings.exec_gid } else null,
        });
    }

    fn workspaceFd(self: *Modules, name: []const u8, create: bool) !i32 {
        _ = try self.registry.get(name);
        return fsx.openWorkspace(self.data_fd, name, create);
    }

    fn read(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, offset: u64, max: usize) be.Outcome(be.ReadResult) {
        const self = me(p);
        const ws = self.workspaceFd(name, false) catch |e| return be.fromError(be.ReadResult, a, "instance", "read", e);
        defer fsx.closeFd(ws);
        return fsx.readIn(a, ws, path, offset, max);
    }

    fn write(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, data: []const u8, append: bool) be.Outcome(u64) {
        const self = me(p);
        // The workspace dir itself is daemon-owned; created if missing.
        const ws = self.workspaceFd(name, true) catch |e| return be.fromError(u64, a, "instance", "write", e);
        defer fsx.closeFd(ws);
        return fsx.writeIn(a, ws, path, data, append);
    }

    fn lifecycle(p: *anyopaque, a: std.mem.Allocator, name: []const u8, op: be.Lifecycle) be.Outcome([]const u8) {
        const self = me(p);
        const S = []const u8;
        const meta = self.registry.get(name) catch |e| return be.fromError(S, a, "instance", "lookup", e);
        switch (op) {
            .checkpoint => {
                store.saveCheckpoint(self.io, self.paths.data_dir, .{ .instance_id = name, .generation = @intCast(loop_mod.wallMs()), .session = "" }) catch |e| return be.fromError(S, a, "store", "checkpoint", e);
            },
            .hibernate => {
                store.saveCheckpoint(self.io, self.paths.data_dir, .{ .instance_id = name, .generation = @intCast(loop_mod.wallMs()), .session = "" }) catch |e| return be.fromError(S, a, "store", "checkpoint", e);
                if (self.procs.get(name)) |proc| isolation.kill(proc.child) catch |e| return be.fromError(S, a, "isolation", "stop", e);
                store.evict(self.io, self.paths.data_dir, name) catch |e| return be.fromError(S, a, "store", "evict", e);
                self.registry.transition(name, .evicted) catch |e| return be.fromError(S, a, "instance", "transition", e);
            },
            .@"resume" => {
                _ = store.loadCheckpoint(a, self.io, self.paths.data_dir, name) catch |e| return be.fromError(S, a, "store", "restore", e);
                if (self.procs.get(name)) |proc| {
                    const child = self.launch(a, name, meta.image[0..meta.image_len], if (self.groupFor(a, name)) |g| g.path else null, proc.argv) catch |e| return launchFail(S, a, "relaunch", e);
                    self.procs.getPtr(name).?.child = child;
                }
                self.registry.transition(name, .active) catch |e| return be.fromError(S, a, "instance", "transition", e);
                meta.last_active_ms = loop_mod.wallMs();
            },
            .destroy => {
                if (self.procs.fetchRemove(name)) |kv| isolation.kill(kv.value.child) catch {};
                if (self.groupFor(a, name)) |g| cg.remove(a, g);
                store.purge(self.io, self.paths.data_dir, name) catch |e| if (e != error.NotFound) return be.fromError(S, a, "store", "purge", e);
                self.registry.remove(name) catch |e| return be.fromError(S, a, "instance", "remove", e);
                var rec = protocol.Obj.init(a);
                rec.str(a, "kind", "instance") catch {};
                rec.str(a, "op", "destroy") catch {};
                rec.str(a, "name", name) catch {};
                _ = self.record(a, rec.value());
                return .{ .ok = "destroyed" };
            },
        }
        const m = self.registry.get(name) catch return .{ .ok = "unknown" };
        return .{ .ok = @tagName(m.state) };
    }

    fn emit(p: *anyopaque, a: std.mem.Allocator, topic: []const u8, source: []const u8, payload: ?std.json.Value) be.Outcome(be.EmitResult) {
        const self = me(p);
        var rec = protocol.Obj.init(a);
        rec.str(a, "kind", "event") catch {};
        rec.str(a, "topic", topic) catch {};
        rec.str(a, "source", source) catch {};
        rec.put(a, "payload", payload orelse .null) catch {};
        const seq = self.record(a, rec.value());
        var res: be.EmitResult = .{ .seq = seq orelse 0, .durable = seq != null };
        if (self.dispatcher) |*d| {
            const payload_text = if (payload) |pl| std.json.Stringify.valueAlloc(a, pl, .{}) catch "" else "";
            if (d.match(a, .{ .topic = topic, .source = source, .seq = res.seq, .payload = payload_text })) |plans| {
                for (plans) |plan| {
                    self.say("action {s}: {s} -> instance {s}", .{ plan.action.name, topic, plan.instance });
                    res.actions += 1;
                }
            } else |_| {}
        }
        return .{ .ok = res };
    }

    fn status(p: *anyopaque, a: std.mem.Allocator) be.Outcome(be.Status) {
        const self = me(p);
        var used: u64 = 0;
        if (self.parent) |g| used = cg.memoryCurrent(g) catch 0;
        var active: u32 = 0;
        var total: u32 = 0;
        if (self.registry.list(a)) |ids| {
            total = @intCast(ids.len);
            for (ids) |id| {
                const m = self.registry.get(id) catch continue;
                if (m.state == .active or m.state == .idle) active += 1;
            }
        } else |_| {}
        return .{ .ok = .{
            .mode = @tagName(self.mode),
            .rung = if (self.rung) |r| @tagName(r) else "unknown",
            .budget = self.cfg.host.memory,
            .used = used,
            .active = active,
            .total = total,
            .data_dir = self.paths.data_dir,
            .degraded = self.degraded.items,
        } };
    }

    fn reload(p: *anyopaque, a: std.mem.Allocator) be.Outcome(void) {
        const self = me(p);
        var fresh = std.heap.ArenaAllocator.init(self.gpa);
        const cfg = config.load(fresh.allocator(), self.io, self.paths.config_dir) catch |e| {
            fresh.deinit();
            return be.fromError(void, a, "config", "reload", e);
        };
        if (self.dispatcher) |*d| d.deinit(self.gpa);
        self.cfg_arena.deinit();
        self.cfg_arena = fresh;
        self.cfg = cfg;
        self.gov.budget = self.budget();
        self.dispatcher = actions.Dispatcher.init(self.gpa, self.cfg.actions) catch null;
        if (self.parent) |g| cg.setLimits(a, g, self.hostLimits(cfg)) catch {};
        self.say("config reloaded from {s}", .{self.paths.config_dir});
        return .{ .ok = {} };
    }

    fn tick(p: *anyopaque, a: std.mem.Allocator) void {
        const self = me(p);
        const ss = self.samples(a) catch return;
        const decisions = self.gov.tick(a, ss) catch |e| {
            if (!self.warned_tick) self.say("governor tick: {s}", .{@errorName(e)});
            self.warned_tick = true;
            return;
        };
        for (decisions) |d| switch (d) {
            .set_memory_high => |s| if (self.groupFor(a, s.id)) |g| {
                cg.setLimits(a, g, .{ .memory_high = s.bytes }) catch {};
            },
            .evict => |id| {
                const r = lifecycle(p, a, id, .hibernate);
                if (r == .fail) self.say("governor evict {s}: {s}", .{ id, r.fail.message });
            },
            .admit => |id| self.say("governor admits {s}", .{id}),
        };
    }

    fn shutdown(p: *anyopaque, a: std.mem.Allocator) void {
        const self = me(p);
        var it = self.procs.iterator();
        while (it.next()) |kv| {
            const name = kv.key_ptr.*;
            store.saveCheckpoint(self.io, self.paths.data_dir, .{ .instance_id = name, .generation = @intCast(loop_mod.wallMs()), .session = "" }) catch |e|
                self.say("shutdown: checkpoint {s}: {s}", .{ name, @errorName(e) });
            isolation.kill(kv.value_ptr.child) catch {};
            self.registry.transition(name, .evicted) catch {};
        }
        self.procs.clearRetainingCapacity();
        if (self.journal) |*j| j.sync() catch {};
        _ = a;
    }
};

/// ExecHandle from an isolation.Child, or null when the Child has no
/// `stdout_fd`/`stderr_fd` yet (c3): the caller then refuses the exec.
pub fn handleFromChild(child: anytype) ?be.ExecHandle {
    const T = @TypeOf(child);
    if (!@hasField(T, "stdout_fd") or !@hasField(T, "stderr_fd")) return null;
    return .{ .pidfd = child.pidfd, .stdout_fd = fdOrNone(child.stdout_fd), .stderr_fd = fdOrNone(child.stderr_fd) };
}

fn fdOrNone(v: anytype) i32 {
    return if (@typeInfo(@TypeOf(v)) == .optional) (if (v) |x| @intCast(x) else -1) else @intCast(v);
}

fn launchFail(comptime T: type, a: std.mem.Allocator, what: []const u8, e: anyerror) be.Outcome(T) {
    return switch (e) {
        error.RungUnknown => be.fail(T, protocol.code.unsupported, hostexec.Decision.refuse_unknown_rung.message()),
        error.HostExecOff => be.fail(T, protocol.code.permission_denied, hostexec.Decision.refuse_not_opted_in.message()),
        else => be.fromError(T, a, "isolation", what, e),
    };
}

fn hostExecFail(a: std.mem.Allocator, e: anyerror) be.Outcome(be.ExecHandle) {
    const H = be.ExecHandle;
    return switch (e) {
        error.NoCgroup => be.fail(H, protocol.code.unsupported, "host exec needs the instance cgroup (limits), which is unavailable; refused"),
        error.CgroupPlacementFailed => be.fail(H, protocol.code.internal, "exec aborted: could not start the process inside the instance cgroup"),
        error.CredsFailed => be.fail(H, protocol.code.internal, "exec aborted: could not drop to the exec uid/gid"),
        error.NotFound => be.fail(H, protocol.code.not_found, "exec: program not found"),
        else => be.fromError(H, a, "exec", "spawn", e),
    };
}

fn dupeArgv(a: std.mem.Allocator, argv: []const []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, argv.len);
    for (argv, 0..) |s, i| out[i] = try a.dupe(u8, s);
    return out;
}

fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > instance.max_id_len) return false;
    for (s) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return false;
    return true;
}

fn makeMeta(name: []const u8, image: []const u8, mem: u64, cpu_weight: u32) ?instance.Metadata {
    if (!validName(name)) return null;
    if (image.len > 0 and !validName(image)) return null;
    var m: instance.Metadata = .{ .memory_max = mem, .cpu_weight = cpu_weight };
    @memcpy(m.id[0..name.len], name);
    m.id_len = @intCast(name.len);
    @memcpy(m.image[0..image.len], image);
    m.image_len = @intCast(image.len);
    return m;
}

test "makeMeta validates names" {
    try std.testing.expect(makeMeta("web-1", "", 1, 100) != null);
    try std.testing.expect(makeMeta("Web", "", 1, 100) == null);
    try std.testing.expect(makeMeta("", "", 1, 100) == null);
    try std.testing.expect(makeMeta("a/b", "", 1, 100) == null);
    const m = makeMeta("abc", "base", 5, 7).?;
    try std.testing.expectEqualStrings("abc", m.idSlice());
}

test "handleFromChild needs stdout_fd/stderr_fd on the Child" {
    const Old = struct { pid: i32, pidfd: i32 };
    const New = struct { pid: i32, pidfd: i32, stdout_fd: ?i32, stderr_fd: i32 };
    // Without streams: null, so isolated exec is refused (no host fallback).
    try std.testing.expect(handleFromChild(Old{ .pid = 1, .pidfd = 9 }) == null);
    const b = handleFromChild(New{ .pid = 1, .pidfd = 9, .stdout_fd = 4, .stderr_fd = 5 }).?;
    try std.testing.expectEqual(@as(i32, 4), b.stdout_fd);
    try std.testing.expectEqual(@as(i32, 5), b.stderr_fd);
    const c = handleFromChild(New{ .pid = 1, .pidfd = 9, .stdout_fd = null, .stderr_fd = 5 }).?;
    try std.testing.expectEqual(@as(i32, -1), c.stdout_fd);
}

fn tmpRoot(a: std.mem.Allocator) ![]const u8 {
    const d = try std.fmt.allocPrint(a, "/tmp/pelican-c6-mod-{d}-{d}", .{ linux.getpid(), loop_mod.nowMs() });
    try std.Io.Dir.cwd().createDirPath(std.testing.io, d);
    return d;
}

fn testPaths(a: std.mem.Allocator, root: []const u8, cg_base: ?[]const u8) !Paths {
    return .{
        .config_dir = try std.fs.path.join(a, &.{ root, "etc" }),
        .data_dir = try std.fs.path.join(a, &.{ root, "data" }),
        .run_dir = try std.fs.path.join(a, &.{ root, "run" }),
        .socket = try std.fs.path.join(a, &.{ root, "run/pelican.sock" }),
        .cgroup_base = cg_base,
    };
}

/// `want` = the refusal code, or "" for "the gate let it through".
fn expectGate(want: []const u8, got: anytype) !void {
    if (want.len > 0) return std.testing.expectEqualStrings(want, got.fail.code);
    if (got == .fail) {
        try std.testing.expect(!std.mem.eql(u8, got.fail.code, protocol.code.permission_denied));
        try std.testing.expect(!std.mem.eql(u8, got.fail.code, protocol.code.unsupported));
    }
}

test "exec gate: unknown rung, no opt-in, and group-member callers are refused" {
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try tmpRoot(a);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, root) catch {};
    const paths = try testPaths(a, root, "/nonexistent-cgroup-base");
    const euid = linux.geteuid();
    const argv: []const []const u8 = &.{ "/bin/sh", "-c", "touch /tmp/pelican-c6-gate-ran" };
    const Case = struct { s: Settings, uid: u32, code: []const u8 };
    const cases = [_]Case{
        // Rung unknown (no probe) -> refused, even with opt-in.
        .{ .s = .{ .allow_host_exec = true, .probe_rung = false }, .uid = euid, .code = protocol.code.unsupported },
        .{ .s = .{ .rung = .limits_only }, .uid = euid, .code = protocol.code.permission_denied },
        .{ .s = .{ .rung = .limits_only, .allow_host_exec = true }, .uid = 4242, .code = protocol.code.permission_denied },
        // Gate passed ("" = anything but a refusal; the registry answers next).
        .{ .s = .{ .rung = .limits_only, .allow_host_exec = true }, .uid = euid, .code = "" },
    };
    for (cases) |cs| {
        const m = try Modules.init(gpa, std.testing.io, paths, .rootless, null, cs.s);
        defer m.deinit();
        const r = m.backend().exec(a, .{ .uid = cs.uid, .gid = cs.uid }, "web", argv);
        try expectGate(cs.code, r);
        // spawn with a command is gated the same way (refusal cases only:
        // a passing spawn would really launch).
        if (cs.code.len > 0) try expectGate(cs.code, m.backend().spawn(a, .{ .name = "web", .argv = argv, .caller = .{ .uid = cs.uid, .gid = cs.uid } }));
    }
    try std.testing.expect(linux.errno(linux.access("/tmp/pelican-c6-gate-ran", 0)) == .NOENT);
}

test "host exec with opt-in as the daemon user runs in the workspace inside the instance cgroup" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try tmpRoot(a);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, root) catch {};
    const base = try std.fmt.allocPrint(a, "/sys/fs/cgroup/pelican-test-c6-mod-{d}", .{linux.getpid()});
    const bz = try a.dupeZ(u8, base);
    if (linux.errno(linux.mkdir(bz, 0o755)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.rmdir(bz);
    const m = try Modules.init(gpa, std.testing.io, try testPaths(a, root, base), .root, null, .{ .rung = .limits_only, .allow_host_exec = true });
    defer m.deinit();
    defer if (m.parent) |p| cg.remove(a, p);
    const g = try cg.createChild(a, m.parent.?, "web", .{});
    defer cg.remove(a, g);
    const h = try m.hostExec(a, "web", &.{ "sh", "-c", "cat /proc/self/cgroup; id -u; pwd" });
    defer for ([_]i32{ h.stdout_fd, h.stderr_fd, h.pidfd }) |fd| fsx.closeFd(fd);
    var buf: [512]u8 = undefined;
    var n: usize = 0;
    var pfd = [1]linux.pollfd{.{ .fd = h.stdout_fd, .events = linux.POLL.IN, .revents = 0 }};
    while (n < buf.len and linux.poll(&pfd, 1, 5000) > 0) {
        const r = linux.read(h.stdout_fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) == .AGAIN) continue;
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    var info: linux.siginfo_t = undefined;
    _ = linux.waitid(.PIDFD, h.pidfd, &info, linux.W.EXITED, null);
    const want = try std.fmt.allocPrint(a, "0::{s}\n65534\n{s}/data/instances/web/workspace\n", .{ g.path["/sys/fs/cgroup".len..], root });
    try std.testing.expectEqualStrings(want, buf[0..n]);
}
