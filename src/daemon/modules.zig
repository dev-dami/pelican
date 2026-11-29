//! The real Backend: wires config -> store (journal + registry, holds the
//! data dir lock) -> cgroup tree (c2, pinned fds) -> governor plan() ->
//! events/actions, and serves each primitive by calling the module that
//! owns it. Startup refuses on anything that would weaken isolation; a
//! missing optional piece (cgroup delegation rootless) is listed under
//! `degraded` in status.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const platform = @import("../platform/root.zig");
const config = @import("../config/root.zig");
const cgroup = @import("../cgroup/root.zig");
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
    /// Root mode: cgroup base path (verified by cgroup.probe: a plain path
    /// inside the cgroup2 mount). null = cgroup default (/sys/fs/cgroup/pelican),
    /// or the delegated cgroup when running under systemd.
    cgroup_root: ?[]const u8 = null,
};

/// Daemon settings that do not come from (or are not yet in) the config.
pub const Settings = struct {
    /// Allow `exec` on the host when the rung is limits_only. Also on when
    /// config `security.allow_host_exec = true`.
    allow_host_exec: bool = false,
    /// uid/gid a root daemon drops host-exec processes to.
    exec_uid: u32 = 65534,
    exec_gid: u32 = 65534,
    /// Test override for the probed rung.
    rung: ?platform.Rung = null,
    /// Tests: false skips the host probe (rung unknown unless `rung` is set).
    probe_rung: bool = true,
    /// Tests: false skips cgroup setup entirely.
    use_cgroup: bool = true,
    /// Force cgroup.Mode (tests / systemd delegated); null = by euid.
    cgroup_mode: ?cgroup.Mode = null,
};

const Proc = struct {
    child: isolation.Child,
    /// isolation's launch arena must outlive the Child.
    arena: *std.heap.ArenaAllocator,
};

/// A spawn the governor queued (memory/slots); launched by a later plan.
const Pending = struct {
    name: []const u8,
    mem: u64,
    cpu_weight: u32,
    arrived_ms: i64,
    reason: []const u8 = "",
};

/// An internally produced event (instance exit, governor notice).
pub const Event = struct { topic: []const u8, source: []const u8, seq: u64 = 0, payload: ?std.json.Value = null };

pub const default_path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const reserved_prefixes = [_][]const u8{ "pelican.", "instance." };

pub const Modules = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    paths: Paths,
    mode: platform.Mode,
    log: ?*std.Io.Writer,
    settings: Settings,
    /// Trusted data dir fd (owner checked, no group/other write).
    data_fd: i32 = -1,

    cfg_arena: std.heap.ArenaAllocator,
    cfg: config.Config = .{},
    /// Long-lived allocations (paths, argv of instances).
    perm: std.heap.ArenaAllocator,

    rung: ?platform.Rung = null,
    tree: ?cgroup.Tree = null,
    groups: std.StringHashMapUnmanaged(cgroup.Group) = .empty,
    st: store.Store,
    gov: governor.Governor,
    dispatcher: ?actions.Dispatcher = null,
    payload_dir: ?actions.PayloadDir = null,
    procs: std.StringHashMapUnmanaged(Proc) = .empty,
    /// Background action execs (pidfds) reaped on tick.
    bg: std.ArrayList(i32) = .empty,
    argvs: std.StringHashMapUnmanaged([]const []const u8) = .empty,
    owners: std.StringHashMapUnmanaged(u32) = .empty,
    pending: std.ArrayList(Pending) = .empty,
    /// Events produced internally (exit, governor), drained by the server.
    out: std.ArrayList(Event) = .empty,
    out_arena: std.heap.ArenaAllocator,
    /// Human-readable notes for modules that failed or run reduced.
    degraded: std.ArrayList([]const u8) = .empty,
    /// Child.reduced of the last light launch, described.
    reduced_note: []const u8 = "",
    last_plan: struct { active: u32 = 0, pool: u64 = 0, slot_shortfall: u32 = 0, shrink_blocked: bool = false, overcommitted: bool = false } = .{},
    sandbox: ?struct { uid: u32, gid: u32 } = null,

    pub const InitError = error{ OutOfMemory, InvalidConfig, DataDirUnsafe, StoreUnavailable, CgroupNotOwned };

    pub fn init(gpa: std.mem.Allocator, io: std.Io, paths: Paths, mode: platform.Mode, log: ?*std.Io.Writer, settings: Settings) InitError!*Modules {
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
            .out_arena = .init(gpa),
            .st = undefined,
            .gov = undefined,
        };
        errdefer {
            m.cfg_arena.deinit();
            m.perm.deinit();
            m.out_arena.deinit();
            m.degraded.deinit(gpa);
        }
        const pa = m.perm.allocator();
        // 1. config, through the trusted chain (as root a symlinked or
        // group-writable pelican.toml is refused).
        m.cfg = loadConfig(m.cfg_arena.allocator(), io, paths.config_dir) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                m.say("config: {s}/{s}: {s}", .{ paths.config_dir, config.file_name, configWhy(e) });
                return error.InvalidConfig;
            },
        };
        // data dir: opened once through a verified chain.
        var why: []const u8 = "";
        m.data_fd = fsx.openTrustedDir(paths.data_dir, 0o700, true, &why) catch |e| {
            m.say("data dir {s}: {s} ({s})", .{ paths.data_dir, why, @errorName(e) });
            return error.DataDirUnsafe;
        };
        errdefer fsx.closeFd(m.data_fd);
        // rung
        if (settings.probe_rung) {
            if (platform.probe(pa)) |p| {
                m.rung = platform.rungFor(p) catch null;
            } else |_| {}
        }
        if (settings.rung) |r| m.rung = r;
        if (m.rung == null) try m.degrade("platform: isolation rung unknown; spawn with a command and exec are refused");
        // 2. store: takes the data dir lock, replays the journal.
        var jd: store.fsutil.Diag = .{};
        m.st = store.Store.open(gpa, io, paths.data_dir, .{
            .max_instances = m.cfg.runtime.max_instances,
            .host_storage_max = m.cfg.host.storage,
            .journal = .{ .diag = &jd },
        }) catch |e| {
            m.say("store {s}: {s} {s}", .{ paths.data_dir, @errorName(e), jd.message() });
            return error.StoreUnavailable;
        };
        errdefer m.st.close();
        // Nothing survives a daemon restart: live instances come back evicted.
        m.settleAfterRestart();
        // 3. cgroup tree (c2): probe -> setup -> move ourselves to runtime.
        if (settings.use_cgroup) try m.setupCgroup();
        // 4. images: the default image must exist for the full rung.
        if (m.rung == .full and images.defaultImage(pa, io, paths.data_dir) == null)
            try m.degrade("images: no image built; run `pelican image create minimal` before spawning");
        // 5. governor (stateful: OOM counters, cooldowns, queue aging).
        m.gov = governor.Governor.initAlloc(gpa, m.budget(), m.govSettings(), governor.policy.fair_share);
        // 6. actions + payload dir (one fresh open per child).
        const pdir = std.fs.path.join(pa, &.{ paths.run_dir, "payloads" }) catch return error.OutOfMemory;
        if (actions.PayloadDir.open(pdir)) |d| {
            m.payload_dir = d;
        } else |e| try m.degrade(try std.fmt.allocPrint(pa, "actions: payload dir {s}: {s}; payloads not delivered", .{ pdir, @errorName(e) }));
        switch (m.compileRulesFor(pa, m.cfg)) {
            .ok => |d| m.dispatcher = d,
            .err => |msg| {
                m.say("config: {s}", .{msg});
                m.gov.deinit();
                if (m.payload_dir) |*d| d.close();
                return error.InvalidConfig;
            },
        }
        if (m.rung == .light and linux.geteuid() == 0) m.sandbox = m.sandboxUser();
        return m;
    }

    pub fn deinit(self: *Modules) void {
        if (self.dispatcher) |*d| d.deinit(self.gpa);
        if (self.payload_dir) |*d| d.close();
        var it = self.procs.valueIterator();
        while (it.next()) |p| {
            isolation.release(p.child);
            p.arena.deinit();
            self.gpa.destroy(p.arena);
        }
        self.procs.deinit(self.gpa);
        for (self.bg.items) |fd| fsx.closeFd(fd);
        self.bg.deinit(self.gpa);
        var git = self.groups.valueIterator();
        while (git.next()) |g| g.close();
        self.groups.deinit(self.gpa);
        if (self.tree) |*t| t.deinit();
        self.gov.deinit();
        self.st.close();
        self.argvs.deinit(self.gpa);
        self.owners.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        self.out.deinit(self.gpa);
        self.out_arena.deinit();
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
            .cpu = self.cfg.host.cpu,
        };
    }

    fn govSettings(self: *Modules) governor.Settings {
        const c = self.cfg;
        var s: governor.Settings = .{
            .preemption = c.scheduler.preemption,
            .memory_elastic = c.instance.memory_elastic,
            .hibernation = c.hibernation.enabled,
            .idle_timeout_ms = c.hibernation.idle_timeout_ms,
            .hibernate_on_await = c.hibernation.hibernate_on_await,
        };
        // [scheduler] tuning (config defaults win over governor defaults,
        // e.g. head_timeout 3m).
        s.cooldown_ms = c.scheduler.cooldown_ms;
        s.lend_reserve = c.scheduler.lend_reserve;
        s.backfill_window_ms = c.scheduler.backfill_window_ms;
        s.head_timeout_ms = c.scheduler.head_timeout_ms;
        s.resume_backoff_ms = c.scheduler.resume_backoff_ms;
        s.resume_calm_ticks = c.scheduler.calm_ticks;
        s.hard_limit_mode = switch (c.scheduler.hard_limit_mode) {
            inline else => |m| @field(governor.HardLimitMode, @tagName(m)),
        };
        s.suspend_enabled = c.hibernation.suspend_enabled;
        return s;
    }

    /// Compile action rules with diagnostics, so a bad rule is reported
    /// (and on reload the old dispatcher is kept) instead of silently
    /// disabling every action.
    fn compileRulesFor(self: *Modules, a: std.mem.Allocator, cfg: config.Config) union(enum) { ok: actions.Dispatcher, err: []const u8 } {
        var unsafe: std.ArrayList([]const u8) = .empty;
        if (@hasField(config.Action, "allow_unsafe_operands")) {
            for (cfg.actions) |r| if (r.allow_unsafe_operands) unsafe.append(a, r.name) catch {};
        }
        var diag: actions.Diag = .{};
        var d = actions.Dispatcher.compileWith(self.gpa, cfg.actions, .{ .allow_unsafe_operands = unsafe.items }, &diag) catch |e|
            return .{ .err = std.fmt.allocPrint(a, "[actions.{s}]: {s} ({s})", .{ diag.action, diag.reason, @errorName(e) }) catch "invalid action rule" };
        if (self.payload_dir) |*pd| d.payload_dir = pd;
        for (d.warnings) |w| self.say("action {s}: warning: {s}", .{ w.action, w.reason });
        return .{ .ok = d };
    }

    fn setupCgroup(self: *Modules) error{ OutOfMemory, CgroupNotOwned }!void {
        const pa = self.perm.allocator();
        var opts: cgroup.Options = .{ .mode = self.settings.cgroup_mode };
        if (self.paths.cgroup_root) |r| opts.root_path = r;
        const base = switch (cgroup.probe(pa, opts)) {
            .available => |b| b,
            .unavailable => |why| return self.degrade(try std.fmt.allocPrint(pa, "cgroup: {s}; instances run without memory limits", .{why})),
        };
        var b = base;
        const tree = cgroup.setup(pa, b, self.hostLimits(self.cfg)) catch |e| {
            b.deinit();
            // Policy: never adopt a tree that still holds processes or that
            // we did not mark; the operator stops/cleans it first.
            if (e == error.NotOwned or e == error.Exists) {
                self.say("cgroup: {s} exists and is not ours to adopt ({s}): instances from a previous daemon may still run. Run `pelican daemon stop`, or kill and remove that cgroup tree, then start again", .{ base.path, @errorName(e) });
                return error.CgroupNotOwned;
            }
            return self.degrade(try std.fmt.allocPrint(pa, "cgroup: setup under {s} failed ({s}); instances run without memory limits", .{ base.path, @errorName(e) }));
        };
        b.deinit();
        self.tree = tree;
        tree.moveSelfToRuntime() catch |e|
            try self.degrade(try std.fmt.allocPrint(pa, "cgroup: cannot move the daemon into {s} ({s})", .{ tree.runtime.path, @errorName(e) }));
        self.say("cgroup: {s} (instances under {s}/i-<id>)", .{ @tagName(tree.mode), tree.base.path });
    }

    fn hostLimits(_: *Modules, c: config.Config) cgroup.Limits {
        return .{ .memory_max = c.host.memory, .swap_max = c.host.swap, .cpu = c.host.cpu };
    }

    fn allowHostExec(self: *Modules) bool {
        if (self.settings.allow_host_exec) return true;
        if (@hasField(config.Security, "allow_host_exec")) return self.cfg.security.allow_host_exec;
        return false;
    }

    fn sandboxUser(self: *Modules) @FieldType(Modules, "sandbox") {
        const name: []const u8 = if (@hasField(config.Security, "sandbox_user")) self.cfg.security.sandbox_user else "pelican-sandbox";
        const pw = lookupUser(self.perm.allocator(), self.io, name) orelse {
            self.degrade(std.fmt.allocPrint(self.perm.allocator(), "isolation: light rung as root needs user '{s}' (security.sandbox_user); create it (useradd --system {s})", .{ name, name }) catch "isolation: sandbox user missing") catch {};
            return null;
        };
        if (pw.uid == 0) return null;
        return .{ .uid = pw.uid, .gid = pw.gid };
    }

    /// Instances left live by a previous run have no process now.
    fn settleAfterRestart(self: *Modules) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const ids = self.st.reg.list(ar.allocator()) catch return;
        for (ids) |id| {
            const meta = self.st.get(id) catch continue;
            switch (meta.state) {
                .active, .idle, .awaiting => _ = self.st.evict(id, null) catch |e|
                    self.say("restart: evict {s}: {s}", .{ id, @errorName(e) }),
                else => {},
            }
        }
    }

    fn isAdmin(uid: u32) bool {
        return uid == 0 or uid == linux.geteuid();
    }

    fn groupFor(self: *Modules, name: []const u8) ?*cgroup.Group {
        return self.groups.getPtr(name);
    }

    fn ensureGroup(self: *Modules, name: []const u8) !?*cgroup.Group {
        if (self.groups.getPtr(name)) |g| return g;
        const t = self.tree orelse return null;
        const pa = self.perm.allocator();
        const g = try t.createInstance(pa, name);
        // OOM kills the whole instance, never half of it.
        cgroup.fs.write(g.fd, "memory.oom.group", "1") catch {};
        const key = try pa.dupe(u8, name);
        try self.groups.put(self.gpa, key, g);
        return self.groups.getPtr(name);
    }

    fn dropGroup(self: *Modules, name: []const u8) void {
        const kv = self.groups.fetchRemove(name) orelse return;
        var g = kv.value;
        if (self.tree) |t| t.removeInstance(g, 5000) catch |e| self.say("cgroup: remove {s}: {s}", .{ g.path, @errorName(e) });
        g.close();
    }

    fn row(self: *Modules, a: std.mem.Allocator, meta: *const instance.Metadata) be.InstanceRow {
        const name = meta.idSlice();
        var cur: u64 = 0;
        if (self.groupFor(name)) |g| cur = cgroup.memoryCurrent(self.io, g.*) catch 0;
        var state: []const u8 = @tagName(meta.state);
        for (self.pending.items) |p| if (std.mem.eql(u8, p.name, name)) {
            state = "queued";
        };
        return .{
            .name = a.dupe(u8, name) catch name,
            .state = state,
            .image = a.dupe(u8, meta.image[0..meta.image_len]) catch "",
            .memory_current = cur,
            .memory_max = meta.memory_max,
            .last_active_ms = meta.last_active_ms,
        };
    }

    // ---- governor ----

    fn snapshot(self: *Modules, a: std.mem.Allocator, extra: ?governor.Request) !governor.Snapshot {
        const ids = try self.st.reg.list(a);
        var insts: std.ArrayList(governor.Instance) = .empty;
        for (ids) |id| {
            const meta = self.st.get(id) catch continue;
            const st: governor.State = switch (meta.state) {
                .active, .idle => .idle,
                .awaiting => .awaiting,
                .evicted => .evicted,
                .created, .destroyed => continue,
            };
            if (st != .evicted and !self.procs.contains(id)) continue;
            var gi: governor.Instance = .{
                .id = id,
                .state = st,
                .memory_min = @min(self.cfg.instance.memory_min, meta.memory_max),
                .memory_default = meta.memory_max,
                .memory_max = meta.memory_max,
                .cpu_weight = meta.cpu_weight,
                .priority = meta.priority,
                .last_active_ms = meta.last_active_ms,
            };
            if (self.groupFor(id)) |g| if (cgroup.stats(g.*)) |s| {
                gi.memory_current = s.memory_current;
                gi.memory_peak = s.memory_peak orelse 0;
                gi.memory_anon = s.anon;
                gi.oom_kill = s.events_oom_kill;
                gi.psi = .{ .some_avg10 = s.memory_pressure.some.avg10, .full_avg10 = s.memory_pressure.full.avg10 };
            } else |_| {};
            try insts.append(a, gi);
        }
        var reqs: std.ArrayList(governor.Request) = .empty;
        for (self.pending.items) |p| try reqs.append(a, self.request(p));
        if (extra) |r| try reqs.append(a, r);
        var snap: governor.Snapshot = .{
            .now_ms = loop_mod.wallMs(),
            .budget = self.budget(),
            .settings = self.govSettings(),
            .instances = insts.items,
            .requests = reqs.items,
        };
        if (self.tree) |t| {
            // Fresh parent charge every tick (instances live under base).
            snap.parent_memory_current = cgroup.memoryCurrent(self.io, t.base) catch null;
            snap.base_memory_current = snap.parent_memory_current orelse 0;
            if (cgroup.readPressure(self.io, t.base)) |p| {
                snap.psi = .{ .some_avg10 = p.some_avg10, .full_avg10 = p.full_avg10 };
            } else |_| {}
        }
        return snap;
    }

    fn request(self: *Modules, p: Pending) governor.Request {
        return .{
            .id = p.name,
            .kind = .spawn,
            .memory_min = @min(self.cfg.instance.memory_min, p.mem),
            .memory_default = p.mem,
            .memory_max = p.mem,
            .cpu_weight = p.cpu_weight,
            .arrived_ms = p.arrived_ms,
        };
    }

    /// Apply a plan in the safe order: evict -> limits (decreases first) ->
    /// admits -> parent. Returns the admit for `want` (if any).
    fn apply(self: *Modules, a: std.mem.Allocator, plan: governor.Plan, want: ?[]const u8) ?governor.Admit {
        self.last_plan = .{ .active = plan.active, .pool = plan.pool, .slot_shortfall = plan.slot_shortfall, .shrink_blocked = plan.shrink_blocked, .overcommitted = plan.overcommitted };
        for (plan.evict) |ev| {
            self.say("governor: evict {s} ({s}, frees {d} bytes)", .{ ev.id, @tagName(ev.reason), ev.freed });
            const r = self.hibernate(a, ev.id);
            if (r == .fail) self.say("governor: evict {s}: {s}", .{ ev.id, r.fail.message });
            self.notify(ev.id, "evicted", @tagName(ev.reason));
        }
        // Decreases first so the sum never overshoots mid-way.
        for ([_]bool{ true, false }) |decreases| for (plan.limits) |l| {
            const g = self.groupFor(l.id) orelse continue;
            const cur = readU64(g.fd, "memory.high") orelse std.math.maxInt(u64);
            if ((l.high < cur) != decreases) continue;
            const meta = self.st.get(l.id) catch continue;
            cgroup.setLimits(self.io, g.*, .{ .memory_high = l.high, .memory_max = l.max, .cpu_weight = meta.cpu_weight }) catch |e|
                self.say("governor: limits {s}: {s}", .{ l.id, @errorName(e) });
        };
        var mine: ?governor.Admit = null;
        for (plan.admit) |ad| {
            if (want) |w| if (std.mem.eql(u8, w, ad.id)) {
                mine = ad;
                continue;
            };
            const idx = self.pendingIndex(ad.id) orelse continue;
            const p = self.pending.orderedRemove(idx);
            if (self.startInstance(a, p.name, ad)) |_| {
                self.notify(p.name, "admitted", "");
            } else |e| self.say("governor: admit {s}: launch failed: {s}", .{ p.name, @errorName(e) });
        }
        for (plan.reject) |rj| {
            const idx = self.pendingIndex(rj.id) orelse continue;
            const p = self.pending.orderedRemove(idx);
            self.say("governor: rejected queued {s}: {s}", .{ p.name, @tagName(rj.reason) });
            self.notify(p.name, "rejected", @tagName(rj.reason));
            _ = self.st.destroy(p.name, .{ .processes_stopped = true }) catch {};
        }
        for (plan.queue) |q| if (self.pendingIndex(q.id)) |i| {
            self.pending.items[i].reason = @tagName(q.reason);
        };
        if (self.tree) |t| {
            var buf: [32]u8 = undefined;
            const max = if (plan.pending_parent_max != 0) plan.pending_parent_max else plan.parent.max;
            cgroup.fs.write(t.base.fd, "memory.high", fmtMax(&buf, plan.parent.high)) catch {};
            cgroup.fs.write(t.base.fd, "memory.max", fmtMax(&buf, @min(max, self.cfg.host.memory))) catch {};
        }
        if (plan.shrink_blocked) self.say("governor: parent shrink blocked (preemption off)", .{});
        return mine;
    }

    fn pendingIndex(self: *Modules, name: []const u8) ?usize {
        for (self.pending.items, 0..) |p, i| if (std.mem.eql(u8, p.name, name)) return i;
        return null;
    }

    /// Internal event for awaiters and actions: `pelican.<what>` with the
    /// instance in the payload.
    fn notify(self: *Modules, id: []const u8, what: []const u8, reason: []const u8) void {
        const a = self.out_arena.allocator();
        var o = protocol.Obj.init(a);
        o.str(a, "instance", id) catch return;
        if (reason.len > 0) o.str(a, "reason", reason) catch return;
        const topic = std.fmt.allocPrint(a, "pelican.instance.{s}", .{what}) catch return;
        self.publish(topic, "pelican", o.value());
    }

    /// Journal + action dispatch + queue for the server's awaiters.
    fn publish(self: *Modules, topic: []const u8, source: []const u8, payload: ?std.json.Value) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const r = self.emitCore(ar.allocator(), topic, source, payload);
        const oa = self.out_arena.allocator();
        self.out.append(self.gpa, .{
            .topic = oa.dupe(u8, topic) catch return,
            .source = oa.dupe(u8, source) catch return,
            .seq = r.seq,
            .payload = payload,
        }) catch {};
    }

    // ---- launching ----

    fn imageFor(self: *Modules, a: std.mem.Allocator, image: []const u8) []const u8 {
        if (image.len > 0) return image;
        return images.defaultImage(a, self.io, self.paths.data_dir) orelse "";
    }

    /// Launch the instance's program inside its cgroup with the given limits.
    fn startInstance(self: *Modules, a: std.mem.Allocator, name: []const u8, ad: ?governor.Admit) !void {
        const meta = try self.st.get(name);
        const argv = self.argvs.get(name) orelse return error.NoCommand;
        const g = try self.ensureGroup(name);
        if (g) |grp| {
            const high: ?u64 = if (ad) |x| x.high else null;
            const max: u64 = if (ad) |x| x.max else meta.memory_max;
            try cgroup.setLimits(self.io, grp.*, .{ .memory_high = high, .memory_max = max, .cpu_weight = meta.cpu_weight });
        }
        const pa = try self.gpa.create(std.heap.ArenaAllocator);
        pa.* = .init(self.gpa);
        errdefer {
            pa.deinit();
            self.gpa.destroy(pa);
        }
        const child = try self.launch(pa.allocator(), name, meta.image[0..meta.image_len], if (g) |grp| grp.fd else null, argv, .devnull);
        errdefer isolation.release(child);
        const key = try self.perm.allocator().dupe(u8, name);
        try self.procs.put(self.gpa, key, .{ .child = child, .arena = pa });
        if (meta.state == .created or meta.state == .evicted) {
            _ = self.st.resumeInstance(a, name) catch |e| self.say("store: resume {s}: {s}", .{ name, @errorName(e) });
        } else if (meta.state != .active) {
            self.st.transition(name, .active) catch {};
        }
        meta.last_active_ms = loop_mod.wallMs();
    }

    fn launch(self: *Modules, a: std.mem.Allocator, name: []const u8, image_in: []const u8, cg_fd: ?i32, argv: []const []const u8, stdin: isolation.Stdio) !isolation.Child {
        const rung = self.rung orelse return error.RungUnknown;
        if (rung == .limits_only and !self.allowHostExec()) return error.HostExecOff;
        const dir = try std.fs.path.join(a, &.{ self.st.abs_dir, "instances", name });
        const ws = try std.fs.path.join(a, &.{ dir, "workspace" });
        var spec: isolation.Spec = .{
            .rung = rung,
            .argv = argv,
            .cgroup_fd = cg_fd,
            .workspace = ws,
            .run_dir = self.paths.run_dir,
            .env = &.{ default_path, "HOME=/workspace", try std.fmt.allocPrint(a, "PELICAN_INSTANCE={s}", .{name}) },
            .namespaces = .{ .net = self.cfg.security.network == .deny },
            .stdin = stdin,
            .stdout = .devnull,
            .stderr = .devnull,
        };
        var diag: isolation.Diag = .{};
        spec.diag = &diag;
        var binds: []images.OpenBind = &.{};
        defer images.closeBinds(binds);
        // Pinned lower-layer fds from images.openLayers; held open until launch
        // returns so the overlay mounts from the fds, never re-resolving paths.
        var lowers: []images.store.LowerLayer = &.{};
        defer images.store.closeLowers(lowers);
        switch (rung) {
            .full => {
                const image = self.imageFor(a, image_in);
                if (image.len == 0) return error.NoImage;
                var failed: []const u8 = "";
                const l = images.openLayers(a, self.io, self.paths.data_dir, image, &failed) catch |e| {
                    self.say("images: {s}: {s} {s}", .{ image, @errorName(e), failed });
                    return e;
                };
                binds = l.binds;
                lowers = l.lower;
                // TODO(round 2, c3): overlay from the pinned fds. /proc/self/fd/N
                // lowerdirs give EINVAL once the child is in its own mount ns, so
                // isolation needs fd-based assembly (fsopen/fsconfig in the child).
                // Until then mount the validated paths; the fds stay open to pin
                // the layer inodes for the launch.
                const lower_paths = try a.alloc([]const u8, l.lower.len);
                for (l.lower, lower_paths) |layer, *lp| lp.* = layer.path;
                spec.rootfs = .{
                    .lower = lower_paths,
                    .upper = try std.fs.path.join(a, &.{ dir, "upper" }),
                    .work = try std.fs.path.join(a, &.{ dir, "work" }),
                };
                if (@hasField(isolation.Rootfs, "binds")) {
                    spec.rootfs.binds = l.binds;
                } else if (l.binds.len > 0) {
                    self.say("images: {s}: {d} host binds not mounted (isolation has no bind support yet)", .{ image, l.binds.len });
                }
            },
            .light => {
                spec.ro_paths = &.{ "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc/self" };
                if (self.sandbox) |s| {
                    spec.uid = s.uid;
                    spec.gid = s.gid;
                } else if (linux.geteuid() == 0) return error.NoSandboxUser;
                const tmp = try std.fs.path.join(a, &.{ dir, "tmp" });
                std.Io.Dir.cwd().createDirPath(self.io, tmp) catch {};
                spec.tmp_dir = tmp;
                if (spec.uid != 0) {
                    chownPath(ws, spec.uid, spec.gid);
                    chownPath(tmp, spec.uid, spec.gid);
                }
            },
            .limits_only => {},
        }
        const child = isolation.launch(a, spec) catch |e| {
            if (diag.len > 0) self.say("isolation: launch {s}: {s}", .{ name, diag.message() });
            return e;
        };
        if (rung == .light) self.reduced_note = describeReduced(self.perm.allocator(), child.reduced);
        return child;
    }

    // ---- vtable ----

    const vtable: be.Backend.VTable = blk: {
        var v: be.Backend.VTable = .{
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
        if (@hasField(be.Backend.VTable, "owner")) v.owner = ownerOf;
        if (@hasField(be.Backend.VTable, "drain")) v.drain = drain;
        break :blk v;
    };

    fn me(p: *anyopaque) *Modules {
        return @ptrCast(@alignCast(p));
    }

    fn ownerOf(p: *anyopaque, name: []const u8) ?u32 {
        return me(p).owners.get(name);
    }

    fn drain(p: *anyopaque, a: std.mem.Allocator) []const be.Event {
        const self = me(p);
        const out = a.alloc(be.Event, self.out.items.len) catch return &.{};
        for (self.out.items, 0..) |e, i| out[i] = .{
            .topic = a.dupe(u8, e.topic) catch "",
            .source = a.dupe(u8, e.source) catch "",
            .seq = e.seq,
            .payload = if (e.payload) |pl| cloneJson(a, pl) else null,
        };
        self.out.clearRetainingCapacity();
        _ = self.out_arena.reset(.retain_capacity);
        return out;
    }

    fn list(p: *anyopaque, a: std.mem.Allocator) be.Outcome([]const be.InstanceRow) {
        const self = me(p);
        const ids = self.st.reg.list(a) catch |e| return be.fromError([]const be.InstanceRow, a, "store", "list", e);
        const rows = a.alloc(be.InstanceRow, ids.len) catch return be.fail([]const be.InstanceRow, protocol.code.internal, "out of memory");
        var n: usize = 0;
        for (ids) |id| {
            const meta = self.st.get(id) catch continue;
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
        if (spec.argv.len > 0) if (spec.caller) |c| {
            const d = hostexec.decide(self.rung, self.allowHostExec(), c.uid, linux.geteuid());
            switch (d) {
                .refuse_unknown_rung => return be.fail(R, protocol.code.unsupported, d.message()),
                .refuse_not_opted_in, .refuse_caller => return be.fail(R, protocol.code.permission_denied, d.message()),
                .host, .isolated => {},
            }
        };
        if (spec.image.len > 0) {
            _ = images.open(a, self.io, self.paths.data_dir, spec.image) catch
                return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "image '{s}' not found; `pelican image ls` lists built images", .{spec.image}) catch "image not found");
        } else if (spec.argv.len > 0 and self.rung == .full) {
            const img = self.imageFor(a, "");
            if (img.len == 0) return be.fail(R, protocol.code.not_found, "no image built; run `pelican image create minimal` first");
            @memcpy(meta.image[0..img.len], img);
            meta.image_len = @intCast(img.len);
        }
        meta.created_ms = loop_mod.wallMs();
        meta.last_active_ms = meta.created_ms;
        // Admission: plan with this request included.
        const req: governor.Request = self.request(.{ .name = spec.name, .mem = mem, .cpu_weight = meta.cpu_weight, .arrived_ms = meta.created_ms });
        var admit: ?governor.Admit = null;
        var queued: ?[]const u8 = null;
        if (spec.argv.len > 0) {
            if (self.st.get(spec.name)) |_| return be.fail(R, protocol.code.exists, std.fmt.allocPrint(a, "instance '{s}' already exists", .{spec.name}) catch "exists") else |_| {}
            const snap = self.snapshot(a, req) catch return be.fail(R, protocol.code.internal, "out of memory");
            const plan = self.gov.plan(a, snap) catch |e| return be.fromError(R, a, "governor", "plan", e);
            for (plan.reject) |rj| if (std.mem.eql(u8, rj.id, spec.name))
                return be.fail(R, protocol.code.limit_reached, rejectMessage(a, rj.reason));
            for (plan.queue) |q| if (std.mem.eql(u8, q.id, spec.name)) {
                queued = @tagName(q.reason);
            };
            admit = self.apply(a, plan, spec.name);
            if (admit == null and queued == null) {
                if (plan.slot_shortfall > 0) return be.fail(R, protocol.code.limit_reached, "slot_shortfall: max_active_instances reached and nothing can be evicted (preemption off)");
                queued = "pending";
            }
        }
        _ = self.st.create(meta) catch |e| return be.fromError(R, a, "store", "create", e);
        var ok = false;
        defer if (!ok) {
            self.dropGroup(spec.name);
            _ = self.st.destroy(spec.name, .{ .processes_stopped = true }) catch {};
            _ = self.argvs.remove(spec.name);
            _ = self.owners.remove(spec.name);
        };
        const pa = self.perm.allocator();
        const key = pa.dupe(u8, spec.name) catch return be.fail(R, protocol.code.internal, "out of memory");
        self.owners.put(self.gpa, key, if (spec.caller) |c| c.uid else linux.geteuid()) catch return be.fail(R, protocol.code.internal, "out of memory");
        if (spec.argv.len > 0) {
            const argv = dupeArgv(pa, spec.argv) catch return be.fail(R, protocol.code.internal, "out of memory");
            self.argvs.put(self.gpa, key, argv) catch return be.fail(R, protocol.code.internal, "out of memory");
            if (queued) |why| {
                self.pending.append(self.gpa, .{ .name = key, .mem = mem, .cpu_weight = meta.cpu_weight, .arrived_ms = meta.created_ms, .reason = why }) catch return be.fail(R, protocol.code.internal, "out of memory");
                self.say("governor: queued {s} ({s})", .{ spec.name, why });
            } else {
                self.startInstance(a, spec.name, admit) catch |e| return launchFail(R, a, "launch", e);
            }
        } else {
            // Workspace-only instance: cgroup now, a process on first resume.
            _ = self.ensureGroup(spec.name) catch |e| return be.fromError(R, a, "cgroup", "create instance group", e);
        }
        ok = true;
        const m = self.st.get(spec.name) catch return .{ .ok = .{ .name = spec.name, .state = "created", .memory_max = mem } };
        return .{ .ok = self.row(a, m) };
    }

    fn exec(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, name: []const u8, argv: []const []const u8) be.Outcome(be.ExecHandle) {
        const self = me(p);
        const H = be.ExecHandle;
        const d = hostexec.decide(self.rung, self.allowHostExec(), caller.uid, linux.geteuid());
        switch (d) {
            .refuse_unknown_rung => return be.fail(H, protocol.code.unsupported, d.message()),
            .refuse_not_opted_in, .refuse_caller => return be.fail(H, protocol.code.permission_denied, d.message()),
            .host, .isolated => {},
        }
        const meta = self.st.get(name) catch |e| return be.fromError(H, a, "instance", "lookup", e);
        if (meta.state == .evicted)
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' is hibernated; resume it first", .{name}) catch "instance hibernated");
        if (d == .host) {
            const h = self.hostExec(a, name, argv) catch |e| return hostExecFail(a, e);
            meta.last_active_ms = loop_mod.wallMs();
            return .{ .ok = h };
        }
        const proc = self.procs.get(name) orelse
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' has no running process (state {s}); resume it first", .{ name, @tagName(meta.state) }) catch "instance not running");
        var diag: isolation.Diag = .{};
        const child = isolation.enterWith(proc.arena.allocator(), proc.child, .{ .argv = argv, .env = &.{ default_path, "HOME=/workspace" }, .stdin = .devnull, .stdout = .pipe, .stderr = .pipe, .diag = &diag }) catch |e| {
            if (diag.len > 0) return be.fail(H, protocol.code.internal, std.fmt.allocPrint(a, "exec: {s} ({s})", .{ diag.message(), @errorName(e) }) catch "exec failed");
            return be.fromError(H, a, "isolation", "exec (enter)", e);
        };
        // The server owns the fds; isolation keeps only its policy ref.
        const h: be.ExecHandle = .{ .pidfd = dupFd(child.pidfd), .stdout_fd = if (child.stdout) |fd| dupFd(fd) else -1, .stderr_fd = if (child.stderr) |fd| dupFd(fd) else -1 };
        isolation.release(child);
        meta.last_active_ms = loop_mod.wallMs();
        return .{ .ok = h };
    }

    /// limits_only host exec (gated by `decide`; not a security boundary).
    fn hostExec(self: *Modules, a: std.mem.Allocator, name: []const u8, argv: []const []const u8) !be.ExecHandle {
        const g = self.groupFor(name) orelse return error.NoCgroup;
        const ws = try fsx.openWorkspace(self.data_fd, name, true);
        defer fsx.closeFd(ws);
        return hostexec.spawn(a, .{
            .argv = argv,
            .cwd_fd = ws,
            .cgroup_fd = g.fd,
            .creds = if (linux.geteuid() == 0) .{ .uid = self.settings.exec_uid, .gid = self.settings.exec_gid } else null,
        });
    }

    fn read(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, offset: u64, max: usize) be.Outcome(be.ReadResult) {
        const self = me(p);
        _ = self.st.get(name) catch |e| return be.fromError(be.ReadResult, a, "instance", "read", e);
        const ws = fsx.openWorkspace(self.data_fd, name, false) catch |e| return be.fromError(be.ReadResult, a, "instance", "read", e);
        defer fsx.closeFd(ws);
        return fsx.readIn(a, ws, path, offset, max);
    }

    fn write(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, data: []const u8, append: bool) be.Outcome(u64) {
        const self = me(p);
        _ = self.st.get(name) catch |e| return be.fromError(u64, a, "instance", "write", e);
        const ws = fsx.openWorkspace(self.data_fd, name, true) catch |e| return be.fromError(u64, a, "instance", "write", e);
        defer fsx.closeFd(ws);
        return fsx.writeIn(a, ws, path, data, append);
    }

    fn stopProc(self: *Modules, name: []const u8) void {
        const kv = self.procs.fetchRemove(name) orelse return;
        isolation.kill(kv.value.child) catch {};
        // Everything in the instance cgroup goes, not just the main pid.
        if (self.groupFor(name)) |g| cgroup.killAll(g.*) catch {};
        var info: linux.siginfo_t = undefined;
        _ = linux.waitid(.PIDFD, kv.value.child.pidfd, &info, linux.W.EXITED, null);
        isolation.release(kv.value.child);
        kv.value.arena.deinit();
        self.gpa.destroy(kv.value.arena);
    }

    fn hibernate(self: *Modules, a: std.mem.Allocator, name: []const u8) be.Outcome([]const u8) {
        const S = []const u8;
        const meta = self.st.get(name) catch |e| return be.fromError(S, a, "instance", "lookup", e);
        if (meta.state == .evicted) return .{ .ok = "evicted" };
        if (meta.state == .created) _ = self.st.resumeInstance(a, name) catch {};
        self.stopProc(name);
        _ = self.st.evict(name, null) catch |e| return be.fromError(S, a, "store", "evict", e);
        return .{ .ok = "evicted" };
    }

    fn lifecycle(p: *anyopaque, a: std.mem.Allocator, name: []const u8, op: be.Lifecycle) be.Outcome([]const u8) {
        const self = me(p);
        const S = []const u8;
        const meta = self.st.get(name) catch |e| return be.fromError(S, a, "instance", "lookup", e);
        switch (op) {
            .checkpoint => {
                const info = self.st.checkpoint(name, null, null) catch |e| return be.fromError(S, a, "store", "checkpoint", e);
                return .{ .ok = std.fmt.allocPrint(a, "checkpointed (generation {d})", .{info.generation}) catch "checkpointed" };
            },
            .hibernate => return self.hibernate(a, name),
            .@"resume" => {
                if (self.procs.contains(name)) return .{ .ok = @tagName(meta.state) };
                if (self.pendingIndex(name) != null) return .{ .ok = "queued" };
                if (self.argvs.get(name) == null) {
                    if (meta.state == .evicted or meta.state == .created) _ = self.st.resumeInstance(a, name) catch |e| return be.fromError(S, a, "store", "resume", e);
                } else {
                    const snap = self.snapshot(a, .{ .id = name, .kind = .@"resume", .memory_min = @min(self.cfg.instance.memory_min, meta.memory_max), .memory_default = meta.memory_max, .memory_max = meta.memory_max, .cpu_weight = meta.cpu_weight, .arrived_ms = loop_mod.wallMs() }) catch return be.fail(S, protocol.code.internal, "out of memory");
                    const plan = self.gov.plan(a, snap) catch |e| return be.fromError(S, a, "governor", "plan", e);
                    for (plan.reject) |rj| if (std.mem.eql(u8, rj.id, name)) return be.fail(S, protocol.code.limit_reached, rejectMessage(a, rj.reason));
                    for (plan.queue) |q| if (std.mem.eql(u8, q.id, name))
                        return be.fail(S, protocol.code.busy, std.fmt.allocPrint(a, "resume queued by the governor ({s}); retry shortly", .{@tagName(q.reason)}) catch "busy");
                    const ad = self.apply(a, plan, name);
                    self.startInstance(a, name, ad) catch |e| return launchFail(S, a, "relaunch", e);
                }
                const m = self.st.get(name) catch return .{ .ok = "active" };
                m.last_active_ms = loop_mod.wallMs();
                return .{ .ok = @tagName(m.state) };
            },
            .destroy => {
                self.stopProc(name);
                if (self.pendingIndex(name)) |i| _ = self.pending.orderedRemove(i);
                self.dropGroup(name);
                self.st.destroy(name, .{ .processes_stopped = true }) catch |e| return be.fromError(S, a, "store", "destroy", e);
                _ = self.argvs.remove(name);
                _ = self.owners.remove(name);
                return .{ .ok = "destroyed" };
            },
        }
    }

    const EmitCore = struct { seq: u64 = 0, durable: bool = false, actions: u32 = 0 };

    fn emitCore(self: *Modules, a: std.mem.Allocator, topic: []const u8, source: []const u8, payload: ?std.json.Value) EmitCore {
        var rec = protocol.Obj.init(a);
        rec.str(a, "kind", "event") catch {};
        rec.str(a, "topic", topic) catch {};
        rec.str(a, "source", source) catch {};
        rec.put(a, "payload", payload orelse .null) catch {};
        var res: EmitCore = .{};
        if (std.json.Stringify.valueAlloc(a, rec.value(), .{})) |bytes| {
            if (self.st.appendEvent(bytes)) |seq| {
                res.seq = seq;
                res.durable = true;
            } else |_| {}
        } else |_| {}
        if (self.dispatcher) |*d| {
            const text = if (payload) |pl| std.json.Stringify.valueAlloc(a, pl, .{}) catch "" else "";
            var fails: std.ArrayList(actions.Failure) = .empty;
            const plans = d.matchReport(a, .{ .topic = topic, .source = source, .seq = res.seq, .payload = text }, &fails) catch &.{};
            for (fails.items) |f| self.say("action {s}: skipped: {s}", .{ f.action, @errorName(f.err) });
            for (plans) |plan| {
                self.runAction(a, plan, topic);
                res.actions += 1;
            }
            if (plans.len > 0 and plans[0].payload_file.len > 0) if (self.payload_dir) |*pd| pd.remove(plans[0].payload_file);
        }
        return res;
    }

    /// One matched action: exec in the instance if it runs, else spawn it
    /// with the action's command. The payload arrives on stdin through a
    /// fresh open of the payload file per child (no shared offset).
    fn runAction(self: *Modules, a: std.mem.Allocator, plan: actions.Plan, topic: []const u8) void {
        self.say("action {s}: {s} -> instance {s}", .{ plan.action.name, topic, plan.instance });
        var stdin_fd: i32 = -1;
        if (plan.payload_file.len > 0) if (self.payload_dir) |*pd| {
            stdin_fd = pd.openRead(plan.payload_file) catch -1;
        };
        defer fsx.closeFd(stdin_fd);
        const stdin: isolation.Stdio = if (stdin_fd >= 0) .{ .fd = stdin_fd } else .devnull;
        if (self.procs.get(plan.instance)) |proc| {
            const child = isolation.enterWith(proc.arena.allocator(), proc.child, .{ .argv = plan.command, .env = &.{ default_path, "HOME=/workspace" }, .stdin = stdin, .stdout = .devnull, .stderr = .devnull }) catch |e| {
                self.say("action {s}: exec in {s}: {s}", .{ plan.action.name, plan.instance, @errorName(e) });
                return;
            };
            self.bg.append(self.gpa, dupFd(child.pidfd)) catch {};
            isolation.release(child);
            return;
        }
        if (self.st.get(plan.instance)) |_| {
            self.say("action {s}: instance {s} exists but is not running; resume it to run actions", .{ plan.action.name, plan.instance });
            return;
        } else |_| {}
        const r = spawn(self, a, .{ .name = plan.instance, .memory_max = plan.memory_max, .cpu_weight = plan.action.cpu_weight, .argv = plan.command });
        if (r == .fail) self.say("action {s}: spawn {s}: {s}", .{ plan.action.name, plan.instance, r.fail.message });
    }

    fn emit(p: *anyopaque, a: std.mem.Allocator, topic: []const u8, source: []const u8, payload: ?std.json.Value) be.Outcome(be.EmitResult) {
        const self = me(p);
        const r = self.emitCore(a, topic, source, payload);
        return .{ .ok = .{ .seq = r.seq, .durable = r.durable, .actions = r.actions } };
    }

    fn status(p: *anyopaque, a: std.mem.Allocator) be.Outcome(be.Status) {
        const self = me(p);
        var used: u64 = 0;
        if (self.tree) |t| used = cgroup.memoryCurrent(self.io, t.base) catch 0;
        var active: u32 = 0;
        var total: u32 = 0;
        if (self.st.reg.list(a)) |ids| {
            total = @intCast(ids.len);
            for (ids) |id| if (self.procs.contains(id)) {
                active += 1;
            };
        } else |_| {}
        var det: std.ArrayList([]const u8) = .empty;
        const pr = std.fmt.allocPrint;
        det.append(a, pr(a, "journal: {s}", .{@tagName(self.st.j.healthState())}) catch "") catch {};
        const avg: u64 = if (active > 0) used / active else self.cfg.instance.memory_default;
        det.append(a, pr(a, "capacity: {d} active instances at ~{d} MiB each (max_active {d}, pool {d} MiB)", .{ governor.capacity(self.budget().pool(), @max(avg, 1), 0), avg >> 20, self.cfg.runtime.max_active_instances, self.budget().pool() >> 20 }) catch "") catch {};
        if (self.last_plan.slot_shortfall > 0) det.append(a, pr(a, "governor: slot_shortfall {d}", .{self.last_plan.slot_shortfall}) catch "") catch {};
        if (self.last_plan.overcommitted) det.append(a, "governor: overcommitted (guarantees above the pool)") catch {};
        if (self.last_plan.shrink_blocked) det.append(a, "governor: parent shrink blocked") catch {};
        det.append(a, pr(a, "queue: {d}", .{self.pending.items.len}) catch "") catch {};
        for (self.pending.items) |q| det.append(a, pr(a, "  queued {s} ({s})", .{ q.name, q.reason }) catch "") catch {};
        if (self.reduced_note.len > 0) det.append(a, pr(a, "rung warning: {s}", .{self.reduced_note}) catch "") catch {};
        if (self.tree) |t| det.append(a, pr(a, "cgroup: {s} ({s})", .{ t.base.path, @tagName(t.mode) }) catch "") catch {};
        var st: be.Status = .{
            .mode = @tagName(self.mode),
            .rung = if (self.rung) |r| @tagName(r) else "unknown",
            .budget = self.cfg.host.memory,
            .used = used,
            .active = active,
            .total = total,
            .data_dir = self.paths.data_dir,
            .degraded = self.degraded.items,
        };
        if (@hasField(be.Status, "details")) st.details = det.items;
        return .{ .ok = st };
    }

    fn reload(p: *anyopaque, a: std.mem.Allocator) be.Outcome(void) {
        const self = me(p);
        var fresh = std.heap.ArenaAllocator.init(self.gpa);
        const cfg = loadConfig(fresh.allocator(), self.io, self.paths.config_dir) catch |e| {
            fresh.deinit();
            return be.fail(void, protocol.code.bad_params, std.fmt.allocPrint(a, "config reload refused, old config kept: {s}", .{configWhy(e)}) catch "config reload refused");
        };
        // Compile the new rules before swapping anything: a bad rule keeps
        // the old config and dispatcher.
        const d = switch (self.compileRulesFor(a, cfg)) {
            .ok => |d| d,
            .err => |msg| {
                fresh.deinit();
                return be.fail(void, protocol.code.bad_params, std.fmt.allocPrint(a, "config reload refused, old config kept: {s}", .{msg}) catch "config reload refused");
            },
        };
        if (self.dispatcher) |*old| old.deinit(self.gpa);
        self.dispatcher = d;
        self.cfg_arena.deinit();
        self.cfg_arena = fresh;
        self.cfg = cfg;
        self.gov.budget = self.budget();
        if (self.tree) |t| cgroup.setHostLimits(t, self.hostLimits(cfg)) catch |e| self.say("cgroup: host limits: {s}", .{@errorName(e)});
        self.say("config reloaded from {s}", .{self.paths.config_dir});
        return .{ .ok = {} };
    }

    fn tick(p: *anyopaque, a: std.mem.Allocator) void {
        const self = me(p);
        self.reap(a);
        const snap = self.snapshot(a, null) catch return;
        const plan = self.gov.plan(a, snap) catch |e| {
            self.say("governor plan: {s}", .{@errorName(e)});
            return;
        };
        _ = self.apply(a, plan, null);
    }

    /// Instance main processes that exited become `<id>.completed` (code 0)
    /// or `<id>.failed`; background action execs are reaped.
    fn reap(self: *Modules, a: std.mem.Allocator) void {
        const Exit = struct { name: []const u8, clean: bool, code: i32, exited: bool };
        var done: std.ArrayList(Exit) = .empty;
        var it = self.procs.iterator();
        while (it.next()) |kv| {
            var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            const r = linux.waitid(.PIDFD, kv.value_ptr.child.pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null);
            if (linux.errno(r) != .SUCCESS or info.fields.common.first.piduid.pid == 0) continue;
            const code: i32 = info.fields.common.second.sigchld.status;
            const exited = info.code == 1; // CLD_EXITED
            done.append(a, .{ .name = a.dupe(u8, kv.key_ptr.*) catch continue, .clean = exited and code == 0, .code = code, .exited = exited }) catch continue;
        }
        for (done.items) |x| {
            // Out of procs (and the cgroup emptied) before publishing, so
            // an action targeting this instance sees it stopped.
            const kv = self.procs.fetchRemove(x.name) orelse continue;
            if (self.groupFor(x.name)) |g| cgroup.killAll(g.*) catch {};
            isolation.release(kv.value.child);
            kv.value.arena.deinit();
            self.gpa.destroy(kv.value.arena);
            self.st.transition(x.name, .idle) catch {};
            const oa = self.out_arena.allocator();
            var o = protocol.Obj.init(oa);
            o.str(oa, "instance", x.name) catch {};
            o.int(oa, if (x.exited) "exit_code" else "signal", x.code) catch {};
            const topic = std.fmt.allocPrint(a, "{s}.{s}", .{ x.name, if (x.clean) "completed" else "failed" }) catch continue;
            self.say("instance {s} exited ({s} {d}) -> {s}", .{ x.name, if (x.exited) "code" else "signal", x.code, topic });
            self.publish(topic, "pelican", o.value());
        }
        var i: usize = 0;
        while (i < self.bg.items.len) {
            var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            const r = linux.waitid(.PIDFD, self.bg.items[i], &info, linux.W.EXITED | linux.W.NOHANG, null);
            if (linux.errno(r) != .SUCCESS or info.fields.common.first.piduid.pid != 0) {
                fsx.closeFd(self.bg.swapRemove(i));
            } else i += 1;
        }
    }

    fn shutdown(p: *anyopaque, a: std.mem.Allocator) void {
        const self = me(p);
        var names: std.ArrayList([]const u8) = .empty;
        var it = self.procs.keyIterator();
        while (it.next()) |k| names.append(a, a.dupe(u8, k.*) catch continue) catch {};
        for (names.items) |name| {
            const r = self.hibernate(a, name);
            if (r == .fail) self.say("shutdown: {s}: {s}", .{ name, r.fail.message });
        }
        for (self.bg.items) |fd| _ = linux.pidfd_send_signal(fd, .KILL, null, 0);
        // Instance cgroups go; the next start recreates them on resume.
        var gnames: std.ArrayList([]const u8) = .empty;
        var git = self.groups.keyIterator();
        while (git.next()) |k| gnames.append(a, a.dupe(u8, k.*) catch continue) catch {};
        for (gnames.items) |n| self.dropGroup(n);
        self.st.sync() catch {};
    }
};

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
    @memcpy(m.name[0..name.len], name);
    m.name_len = @intCast(name.len);
    @memcpy(m.image[0..image.len], image);
    m.image_len = @intCast(image.len);
    return m;
}

/// Config through the trusted chain: every directory on the way and the
/// file itself must be owned by root or us and not group/other-writable;
/// as root a symlinked pelican.toml is refused. Missing file = defaults.
pub fn loadConfig(arena: std.mem.Allocator, io: std.Io, config_dir: []const u8) !config.Config {
    // c1's load: trusted chain as root (error.UntrustedConfig otherwise).
    var d: config.Diag = .{};
    return config.loadDiag(arena, io, config_dir, &d) catch |e| {
        last_config_why = if (d.line > 0)
            std.fmt.allocPrint(arena, "line {d}:{d}: {s}", .{ d.line, d.col, d.msg }) catch d.msg
        else
            d.msg;
        return e;
    };
}

/// Why the last loadConfig failed (points into its arena; read right away).
var last_config_why: []const u8 = "";

fn configWhy(e: anyerror) []const u8 {
    const w = last_config_why;
    last_config_why = "";
    return if (w.len > 0) w else @errorName(e);
}

fn rejectMessage(a: std.mem.Allocator, r: governor.RejectReason) []const u8 {
    const why: []const u8 = switch (r) {
        .never_fits => "the requested memory can never fit (above instance.memory_max or the host pool)",
        .admission_disabled => "admission is disabled (runtime.max_active_instances = 0)",
        .starved_timeout => "waited too long for memory or a slot; hibernate or destroy an instance and retry",
    };
    return std.fmt.allocPrint(a, "{s}: {s}", .{ @tagName(r), why }) catch @tagName(r);
}

fn describeReduced(a: std.mem.Allocator, r: isolation.Reduced) []const u8 {
    if (!r.any()) return "";
    var buf: [isolation.Reduced.describe_max]u8 = undefined;
    return a.dupe(u8, r.describe(&buf)) catch "";
}

fn readU64(dfd: i32, name: []const u8) ?u64 {
    var buf: [64]u8 = undefined;
    const t = cgroup.fs.read(dfd, name, &buf) catch return null;
    return std.fmt.parseInt(u64, std.mem.trim(u8, t, " \n"), 10) catch null;
}

fn fmtMax(buf: []u8, v: u64) []const u8 {
    if (v == std.math.maxInt(u64)) return "max";
    return std.fmt.bufPrint(buf, "{d}", .{v}) catch "max";
}

fn dupFd(fd: i32) i32 {
    const r = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
    return if (linux.errno(r) == .SUCCESS) @intCast(r) else -1;
}

fn cloneJson(a: std.mem.Allocator, v: std.json.Value) ?std.json.Value {
    const text = std.json.Stringify.valueAlloc(a, v, .{}) catch return null;
    return std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch null;
}

fn chownPath(path: []const u8, uid: u32, gid: u32) void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return;
    _ = linux.fchownat(linux.AT.FDCWD, z, uid, gid, linux.AT.SYMLINK_NOFOLLOW);
}

const PwEntry = struct { uid: u32, gid: u32 };

/// uid/gid of `name` from /etc/passwd.
pub fn lookupUser(a: std.mem.Allocator, io: std.Io, name: []const u8) ?PwEntry {
    const text = std.Io.Dir.cwd().readFileAlloc(io, "/etc/passwd", a, .limited(1 << 20)) catch return null;
    return parsePasswd(text, name);
}

fn parsePasswd(text: []const u8, name: []const u8) ?PwEntry {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var f = std.mem.splitScalar(u8, line, ':');
        if (!std.mem.eql(u8, f.next() orelse continue, name)) continue;
        _ = f.next();
        const uid = std.fmt.parseInt(u32, f.next() orelse return null, 10) catch return null;
        const gid = std.fmt.parseInt(u32, f.next() orelse return null, 10) catch return null;
        return .{ .uid = uid, .gid = gid };
    }
    return null;
}

test "makeMeta validates names" {
    try std.testing.expect(makeMeta("web-1", "", 1, 100) != null);
    try std.testing.expect(makeMeta("Web", "", 1, 100) == null);
    try std.testing.expect(makeMeta("", "", 1, 100) == null);
    try std.testing.expect(makeMeta("a/b", "", 1, 100) == null);
    const m = makeMeta("abc", "base", 5, 7).?;
    try std.testing.expectEqualStrings("abc", m.idSlice());
}

test "parsePasswd finds uid and gid" {
    const t = "root:x:0:0:root:/root:/bin/bash\npelican-sandbox:x:998:997::/nonexistent:/usr/sbin/nologin\n";
    const e = parsePasswd(t, "pelican-sandbox").?;
    try std.testing.expectEqual(@as(u32, 998), e.uid);
    try std.testing.expectEqual(@as(u32, 997), e.gid);
    try std.testing.expect(parsePasswd(t, "nobody") == null);
}

test "fmtMax and rejectMessage" {
    var b: [32]u8 = undefined;
    try std.testing.expectEqualStrings("max", fmtMax(&b, std.math.maxInt(u64)));
    try std.testing.expectEqualStrings("42", fmtMax(&b, 42));
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    try std.testing.expect(std.mem.startsWith(u8, rejectMessage(ar.allocator(), .admission_disabled), "admission_disabled: "));
}

fn tmpRoot(a: std.mem.Allocator) ![]const u8 {
    const d = try std.fmt.allocPrint(a, "/tmp/pelican-i1-mod-{d}-{d}", .{ linux.getpid(), loop_mod.nowMs() });
    try std.Io.Dir.cwd().createDirPath(std.testing.io, d);
    return d;
}

fn testPaths(a: std.mem.Allocator, root: []const u8) !Paths {
    return .{
        .config_dir = try std.fs.path.join(a, &.{ root, "etc" }),
        .data_dir = try std.fs.path.join(a, &.{ root, "data" }),
        .run_dir = try std.fs.path.join(a, &.{ root, "run" }),
        .socket = try std.fs.path.join(a, &.{ root, "run/pelican.sock" }),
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
    const paths = try testPaths(a, root);
    const euid = linux.geteuid();
    const argv: []const []const u8 = &.{ "/bin/sh", "-c", "touch /tmp/pelican-i1-gate-ran" };
    const Case = struct { s: Settings, uid: u32, code: []const u8 };
    const cases = [_]Case{
        .{ .s = .{ .allow_host_exec = true, .probe_rung = false, .use_cgroup = false }, .uid = euid, .code = protocol.code.unsupported },
        .{ .s = .{ .rung = .limits_only, .probe_rung = false, .use_cgroup = false }, .uid = euid, .code = protocol.code.permission_denied },
        .{ .s = .{ .rung = .limits_only, .probe_rung = false, .use_cgroup = false, .allow_host_exec = true }, .uid = 4242, .code = protocol.code.permission_denied },
        .{ .s = .{ .rung = .limits_only, .probe_rung = false, .use_cgroup = false, .allow_host_exec = true }, .uid = euid, .code = "" },
    };
    for (cases) |cs| {
        const m = try Modules.init(gpa, std.testing.io, paths, .rootless, null, cs.s);
        defer m.deinit();
        const r = m.backend().exec(a, .{ .uid = cs.uid, .gid = cs.uid }, "web", argv);
        try expectGate(cs.code, r);
        if (cs.code.len > 0) try expectGate(cs.code, m.backend().spawn(a, .{ .name = "web", .argv = argv, .caller = .{ .uid = cs.uid, .gid = cs.uid } }));
    }
    try std.testing.expect(linux.errno(linux.access("/tmp/pelican-i1-gate-ran", 0)) == .NOENT);
}

test "a second daemon on the same data dir is refused by the store lock" {
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try tmpRoot(a);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, root) catch {};
    const paths = try testPaths(a, root);
    const m = try Modules.init(gpa, std.testing.io, paths, .rootless, null, .{ .probe_rung = false, .use_cgroup = false });
    defer m.deinit();
    try std.testing.expectError(error.StoreUnavailable, Modules.init(gpa, std.testing.io, paths, .rootless, null, .{ .probe_rung = false, .use_cgroup = false }));
}

test "a bad action rule fails a reload and keeps the old config" {
    const gpa = std.testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const root = try tmpRoot(a);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, root) catch {};
    const paths = try testPaths(a, root);
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(std.testing.io, paths.config_dir);
    const cfg_path = try std.fs.path.join(a, &.{ paths.config_dir, config.file_name });
    const good = "[actions.ok]\non = \"a.done\"\ninstance = \"x\"\ncommand = [\"/bin/true\"]\n";
    const bad = "[actions.bad]\non = \"a.done\"\ninstance = \"x\"\ncommand = [\"/bin/echo\", \"${payload}\"]\n";
    try cwd.writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = good });
    const m = try Modules.init(gpa, std.testing.io, paths, .rootless, null, .{ .probe_rung = false, .use_cgroup = false });
    defer m.deinit();
    try cwd.writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = bad });
    const r = m.backend().reload(a);
    try std.testing.expect(r == .fail);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "old config kept") != null);
    try std.testing.expectEqualStrings("ok", m.cfg.actions[0].name);
}
