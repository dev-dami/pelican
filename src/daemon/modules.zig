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
const cgroup = @import("../cgroup/root.zig");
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

    cfg_arena: std.heap.ArenaAllocator,
    cfg: config.Config = .{},
    /// Long-lived allocations (paths, argv of running instances).
    perm: std.heap.ArenaAllocator,

    rung: ?platform.Rung = null,
    parent: ?cgroup.Group = null,
    registry: instance.Registry,
    journal: ?store.Journal = null,
    gov: governor.Governor,
    dispatcher: ?actions.Dispatcher = null,
    procs: std.StringHashMapUnmanaged(Proc) = .empty,
    /// Human-readable notes for modules that are stubs or failed.
    degraded: std.ArrayList([]const u8) = .empty,
    warned_tick: bool = false,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, paths: Paths, mode: platform.Mode, log: ?*std.Io.Writer) error{ OutOfMemory, InvalidConfig }!*Modules {
        const m = try gpa.create(Modules);
        errdefer gpa.destroy(m);
        m.* = .{
            .gpa = gpa,
            .io = io,
            .paths = paths,
            .mode = mode,
            .log = log,
            .cfg_arena = .init(gpa),
            .perm = .init(gpa),
            .registry = undefined,
            .gov = undefined,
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
                return error.InvalidConfig;
            },
        }
        // rung
        if (platform.probe(pa)) |p| {
            m.rung = platform.rungFor(p) catch null;
        } else |_| {}
        if (m.rung == null) try m.degrade("platform: host probe not implemented, isolation rung unknown");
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
        const base = if (self.paths.cgroup_base) |b| b else cgroup.findBase(pa, self.io) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            return self.degrade(try std.fmt.allocPrint(pa, "cgroup: no base ({s}); memory limits off", .{if (e == error.NotImplemented) "not implemented" else @errorName(e)}));
        };
        self.parent = cgroup.ensureParent(pa, self.io, base, .{
            .memory_max = self.cfg.host.memory,
            .swap_max = self.cfg.host.swap,
            .cpu = self.cfg.host.cpu,
        }) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            return self.degrade(try std.fmt.allocPrint(pa, "cgroup: cannot create parent under {s} ({s}); memory limits off", .{ base, if (e == error.NotImplemented) "not implemented" else @errorName(e) }));
        };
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

    fn groupFor(self: *Modules, a: std.mem.Allocator, name: []const u8) ?cgroup.Group {
        const p = self.parent orelse return null;
        return .{ .path = std.fmt.allocPrint(a, "{s}/instance-{s}", .{ p.path, name }) catch return null };
    }

    fn row(self: *Modules, a: std.mem.Allocator, meta: *const instance.Metadata) be.InstanceRow {
        const name = meta.idSlice();
        var cur: u64 = 0;
        if (self.groupFor(a, name)) |g| cur = cgroup.memoryCurrent(self.io, g) catch 0;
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
                s.memory_current = cgroup.memoryCurrent(self.io, g) catch 0;
                s.psi_some_avg10 = (cgroup.readPressure(self.io, g) catch cgroup.Pressure{}).some_avg10;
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
        self.registry.register(meta) catch |e| return be.fromError(R, a, "instance", "register", e);
        // From here, undo the registration on failure.
        var ok = false;
        defer if (!ok) {
            self.registry.remove(spec.name) catch {};
        };
        var cg_path: ?[]const u8 = null;
        if (self.parent) |parent| {
            if (cgroup.createChild(a, self.io, parent, std.fmt.allocPrint(a, "instance-{s}", .{spec.name}) catch return be.fail(R, protocol.code.internal, "out of memory"))) |g| {
                cgroup.setLimits(self.io, g, .{ .memory_max = mem, .cpu_weight = meta.cpu_weight }) catch |e| return be.fromError(R, a, "cgroup", "set limits", e);
                cg_path = g.path;
            } else |e| return be.fromError(R, a, "cgroup", "create instance group", e);
        }
        if (spec.argv.len > 0) {
            const child = self.launch(a, spec.name, spec.image, cg_path, spec.argv) catch |e| return be.fromError(R, a, "isolation", "launch", e);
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

    fn launch(self: *Modules, a: std.mem.Allocator, name: []const u8, image: []const u8, cg: ?[]const u8, argv: []const []const u8) !isolation.Child {
        const upper = try self.instanceDir(a, name, "workspace");
        const work = try self.instanceDir(a, name, "work");
        std.Io.Dir.cwd().createDirPath(self.io, upper) catch {};
        std.Io.Dir.cwd().createDirPath(self.io, work) catch {};
        const layers: []const []const u8 = if (image.len > 0) (try images.open(a, self.io, self.paths.data_dir, image)).layers else &.{};
        return isolation.launch(a, .{
            .rung = self.rung orelse .limits_only,
            .rootfs = .{ .lower = layers, .upper = upper, .work = work },
            .cgroup_path = cg,
            .argv = argv,
            .namespaces = .{ .net = self.cfg.security.network == .deny },
        });
    }

    fn exec(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, name: []const u8, argv: []const []const u8) be.Outcome(be.ExecHandle) {
        _ = caller;
        const self = me(p);
        const H = be.ExecHandle;
        const meta = self.registry.get(name) catch |e| return be.fromError(H, a, "instance", "lookup", e);
        if (meta.state == .evicted)
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' is hibernated; resume it first", .{name}) catch "instance hibernated");
        const rung = self.rung orelse .limits_only;
        if (rung == .limits_only) {
            // No isolation to enter: run on the host with pipes, cwd = the
            // workspace, in the instance cgroup. NOT a security boundary.
            const ws = self.instanceDir(a, name, "workspace") catch return be.fail(H, protocol.code.internal, "out of memory");
            std.Io.Dir.cwd().createDirPath(self.io, ws) catch |e| return be.fromError(H, a, "workspace", "mkdir", e);
            const sp = spawnPiped(self.io, argv, ws) catch |e| return be.fromError(H, a, "exec", "spawn", e);
            if (self.groupFor(a, name)) |g| cgroup.addProcess(self.io, g, sp.pid) catch |e|
                self.say("exec {s}: not placed in cgroup: {s}", .{ name, @errorName(e) });
            meta.last_active_ms = loop_mod.wallMs();
            return .{ .ok = sp.handle };
        }
        const proc = self.procs.get(name) orelse
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' has no running process (state {s}); resume it first", .{ name, @tagName(meta.state) }) catch "instance not running");
        const child = isolation.enter(a, proc.child, argv) catch |e| return be.fromError(H, a, "isolation", "exec (enter)", e);
        meta.last_active_ms = loop_mod.wallMs();
        return .{ .ok = handleFromChild(child) };
    }

    fn workspaceDir(self: *Modules, a: std.mem.Allocator, name: []const u8) ![]const u8 {
        _ = try self.registry.get(name);
        return self.instanceDir(a, name, "workspace");
    }

    fn read(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, offset: u64, max: usize) be.Outcome(be.ReadResult) {
        const self = me(p);
        const ws = self.workspaceDir(a, name) catch |e| return be.fromError(be.ReadResult, a, "instance", "read", e);
        return fsx.readIn(a, ws, path, offset, max);
    }

    fn write(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, data: []const u8, append: bool) be.Outcome(u64) {
        const self = me(p);
        const ws = self.workspaceDir(a, name) catch |e| return be.fromError(u64, a, "instance", "write", e);
        // The workspace dir itself is daemon-owned; create it if missing.
        std.Io.Dir.cwd().createDirPath(self.io, ws) catch |e| return be.fromError(u64, a, "workspace", "mkdir", e);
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
                    const child = self.launch(a, name, meta.image[0..meta.image_len], if (self.groupFor(a, name)) |g| g.path else null, proc.argv) catch |e| return be.fromError(S, a, "isolation", "relaunch", e);
                    self.procs.getPtr(name).?.child = child;
                }
                self.registry.transition(name, .active) catch |e| return be.fromError(S, a, "instance", "transition", e);
                meta.last_active_ms = loop_mod.wallMs();
            },
            .destroy => {
                if (self.procs.fetchRemove(name)) |kv| isolation.kill(kv.value.child) catch {};
                if (self.groupFor(a, name)) |g| cgroup.remove(self.io, g) catch {};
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
        if (self.parent) |g| used = cgroup.memoryCurrent(self.io, g) catch 0;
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
        if (self.parent) |g| cgroup.setLimits(self.io, g, .{ .memory_max = cfg.host.memory, .swap_max = cfg.host.swap, .cpu = cfg.host.cpu }) catch {};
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
                cgroup.setLimits(self.io, g, .{ .memory_high = s.bytes }) catch {};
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

/// ExecHandle from an isolation.Child. Streams stdout/stderr when the
/// Child carries `stdout_fd` / `stderr_fd` (plain or optional fd); until
/// c3 adds them the exec reports the exit code only.
pub fn handleFromChild(child: anytype) be.ExecHandle {
    const T = @TypeOf(child);
    var h: be.ExecHandle = .{ .pidfd = child.pidfd };
    if (@hasField(T, "stdout_fd")) h.stdout_fd = fdOrNone(child.stdout_fd);
    if (@hasField(T, "stderr_fd")) h.stderr_fd = fdOrNone(child.stderr_fd);
    return h;
}

fn fdOrNone(v: anytype) i32 {
    return if (@typeInfo(@TypeOf(v)) == .optional) (if (v) |x| @intCast(x) else -1) else @intCast(v);
}

pub const Piped = struct { pid: std.posix.pid_t, handle: be.ExecHandle };

/// Start `argv` on the host in `cwd` with stdout/stderr pipes (non-blocking
/// read ends) and a pidfd. The server owns the fds and reaps via the pidfd.
pub fn spawnPiped(io: std.Io, argv: []const []const u8, cwd: []const u8) !Piped {
    const child = try std.process.spawn(io, .{ .argv = argv, .cwd = .{ .path = cwd }, .stdin = .ignore, .stdout = .pipe, .stderr = .pipe });
    const out = child.stdout.?.handle;
    const err = child.stderr.?.handle;
    const pid = child.id.?;
    const pr = linux.pidfd_open(pid, 0);
    if (linux.errno(pr) != .SUCCESS) {
        _ = linux.kill(pid, .KILL);
        var st: u32 = 0;
        _ = linux.waitpid(pid, &st, 0);
        _ = linux.close(out);
        _ = linux.close(err);
        return error.PidfdFailed;
    }
    for ([_]i32{ out, err }) |fd| {
        const fl = linux.fcntl(fd, linux.F.GETFL, 0);
        _ = linux.fcntl(fd, linux.F.SETFL, fl | @as(usize, @as(u32, @bitCast(linux.O{ .NONBLOCK = true }))));
    }
    return .{ .pid = pid, .handle = .{ .stdout_fd = out, .stderr_fd = err, .pidfd = @intCast(pr) } };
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

test "spawnPiped streams stdout/stderr through fds and exits via the pidfd" {
    const io = std.testing.io;
    const sp = try spawnPiped(io, &.{ "/bin/sh", "-c", "pwd; printf err >&2; exit 5" }, "/tmp");
    defer for ([_]i32{ sp.handle.stdout_fd, sp.handle.stderr_fd, sp.handle.pidfd }) |fd| {
        _ = linux.close(fd);
    };
    var bufs: [2][64]u8 = undefined;
    var lens = [2]usize{ 0, 0 };
    var open = [2]bool{ true, true };
    const fds = [2]i32{ sp.handle.stdout_fd, sp.handle.stderr_fd };
    const deadline = loop_mod.nowMs() + 5000;
    while ((open[0] or open[1]) and loop_mod.nowMs() < deadline) {
        for (0..2) |k| if (open[k]) {
            const r = linux.read(fds[k], bufs[k][lens[k]..].ptr, bufs[k].len - lens[k]);
            if (linux.errno(r) == .AGAIN) continue;
            if (linux.errno(r) != .SUCCESS or r == 0) open[k] = false else lens[k] += r;
        };
        var ts: linux.timespec = .{ .sec = 0, .nsec = 5_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
    try std.testing.expectEqualStrings("/tmp\n", bufs[0][0..lens[0]]);
    try std.testing.expectEqualStrings("err", bufs[1][0..lens[1]]);
    var info: linux.siginfo_t = undefined;
    @memset(std.mem.asBytes(&info), 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.waitid(.PIDFD, sp.handle.pidfd, &info, linux.W.EXITED, null)));
    try std.testing.expectEqual(@as(i32, 5), info.fields.common.second.sigchld.status);
}

test "handleFromChild picks up stdout_fd/stderr_fd when the Child has them" {
    const Old = struct { pid: i32, pidfd: i32 };
    const New = struct { pid: i32, pidfd: i32, stdout_fd: ?i32, stderr_fd: i32 };
    const a = handleFromChild(Old{ .pid = 1, .pidfd = 9 });
    try std.testing.expectEqual(@as(i32, -1), a.stdout_fd);
    try std.testing.expectEqual(@as(i32, 9), a.pidfd);
    const b = handleFromChild(New{ .pid = 1, .pidfd = 9, .stdout_fd = 4, .stderr_fd = 5 });
    try std.testing.expectEqual(@as(i32, 4), b.stdout_fd);
    try std.testing.expectEqual(@as(i32, 5), b.stderr_fd);
    const c = handleFromChild(New{ .pid = 1, .pidfd = 9, .stdout_fd = null, .stderr_fd = 5 });
    try std.testing.expectEqual(@as(i32, -1), c.stdout_fd);
}
