//! The real Backend: wires config -> store (journal + registry, holds the
//! data dir lock) -> cgroup tree (c2, pinned fds) -> governor plan() ->
//! events/actions, and serves each primitive by calling the module that
//! owns it. Startup refuses on anything that would weaken isolation; a
//! missing optional piece (cgroup delegation rootless) is listed under
//! `degraded` in status.
const std = @import("std");
/// Fault-injection hooks compiled in (-Dtest-hooks; Debug builds by default).
const test_hooks = @import("build_options").test_hooks;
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
const iso_backend = isolation.backend;
const ext_isolation = @import("../extensions/isolation.zig");
const images = @import("../images/root.zig");
const be = @import("backend.zig");
const loop_mod = @import("loop.zig");
const fsx = @import("fsx.zig");
const turn_mod = @import("turn.zig");
const proc_mod = @import("proc.zig");
const interactive = @import("interactive.zig");
const session_mod = @import("session.zig");
const admission = @import("admission.zig");
const storage = @import("storage.zig");
const park_mod = @import("park.zig");
const uidpool = @import("uidpool.zig");
const reload_mod = @import("reload.zig");
const egress = @import("../egress/root.zig");
const agents_mod = @import("../agents/root.zig");
const checkpoint_mod = @import("checkpoint.zig");
const profiles = @import("profiles.zig");
const net_mod = @import("net.zig");
const lifecycle_mod = @import("lifecycle.zig");
const gc_mod = @import("gc.zig");
const offload_mod = @import("offload.zig");
const sched_mod = @import("sched.zig");

pub const Paths = struct {
    config_dir: []const u8,
    /// The config file; "" = `<config_dir>/pelican.toml`. PELICAN_CONFIG
    /// naming a .toml file sets it.
    config_file: []const u8 = "",
    data_dir: []const u8,
    /// data_dir is the platform default (no --data-dir, no
    /// PELICAN_DATA_DIR): runtime.data_dir in the config replaces it.
    data_dir_from_default: bool = false,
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

pub const LaunchSpec = struct {
    argv: []const []const u8 = &.{},
    env: []const []const u8 = &.{},
    cwd: []const u8 = "/workspace",
};

/// What a launch adds beyond the instance's own spec (agent turns).
pub const LaunchExtra = struct {
    stdout: isolation.Stdio = .devnull,
    stderr: isolation.Stdio = .devnull,
    /// Rung full: bound after the image's own binds.
    binds: []const isolation.Bind = &.{},
    /// Rung light: extra Landlock read+execute / read-write paths.
    ro_paths: []const []const u8 = &.{},
    rw_paths: []const []const u8 = &.{},
    /// Added to the launch's rlimits (after RLIMIT_FSIZE).
    rlimits: []const isolation.Rlimit = &.{},
    /// The instance's own net namespace is its network even with
    /// network = "deny" (a2-creds: the credential gateway listens on its
    /// loopback): light brings loopback up and keeps TCP, as for "allow".
    private_net: bool = false,
};

/// How an instance's last run ended in an OOM kill (memory.events
/// oom_kill rose): the exit signal (0 = unknown: re-adopted or evicted),
/// its memory_max then, wall ms.
const OomEnd = struct { signal: i32 = 0, memory_max: u64 = 0, at_ms: i64 = 0 };
/// Marker file beneath instances/<id>/ holding an OomEnd.
const oom_end_file = "oom_end";

const CgInfo = struct { gen: u64 = 0, oom_kill: u64 = 0, oom_reported: u64 = 0 };

/// Per running instance, from the tick's sampling. `mem` is memory.current
/// (cgroup only; `has_mem`), so list/metrics rows reuse the tick's reads
/// instead of reading every cgroup again (c4-top r1).
const Activity = struct { cpu_usec: u64 = 0, io_bytes: u64 = 0, at_ms: i64 = 0, mem: u64 = 0, has_mem: bool = false };
/// A tick sample younger than this stands in for a fresh cgroup read in
/// list rows.
const activity_fresh_ms: i64 = 2_500;

/// CPU use over a tick window that counts as activity: 1% of one CPU.
const active_cpu_permille = 10;

/// No-cgroup activity windows (clock-tick counters) span at least this
/// long: 1% of a CPU is then 3 ticks, so one stray tick is not activity.
/// Shorter than any sane idle timeout (the e2e uses 3 s).
const proc_window_ms: i64 = 2500;


/// Consecutive failed decreases of one instance before it is evicted
/// instead of holding every increase and admit.
const limit_fail_quarantine = 3;

/// Storage write watch (storageWatch): how soon an instance that wrote
/// since its last look, and a quiet one, are looked at again.
const watch_hot_ms: i64 = 50;
const watch_idle_ms: i64 = 100;
/// A quiet instance whose memory.current did not move: full counters this often.
const watch_full_ms: i64 = 500;
/// The launch policy record in each instance dir (reload.encodeLaunch).
const launch_record = "launch-policy";
/// Scan entries one fast-tick pass may walk (a few ms at most); a scan
/// left over continues on the next pass (watch_hot_ms later) and the tick.
const fast_scan_entries: u64 = 256;

const Proc = struct {
    child: isolation.Child,
    /// Inode of the init's pid namespace (0 = none/unknown): identifies the
    /// instance's processes in /proc without a cgroup.
    pidns_ino: u64 = 0,
    /// isolation's launch arena must outlive the Child.
    arena: *std.heap.ArenaAllocator,
    /// The launch-time settings it was launched with (reload.launchHashes).
    launch_h: reload_mod.LaunchHashes = @splat(0),
    /// network = "allow" (full and light): the egress proxy in its netns.
    egress: ?*egress.Proxy = null,
    /// dx-env: the namespace anchor (`pelican-init`) of an instance without
    /// a program; it exits once nothing else runs (anchorSweep), silently.
    anchor: bool = false,
    /// Identity of its net namespace at launch (read while its pidfd pinned
    /// the pid): a joined turn's gateway listens only in that namespace.
    net_id: ?egress.proxy.NsId = null,

    /// Stop the proxy (joins its threads, closes its fds) and free the
    /// launch arena. The Child is released by the caller.
    fn free(p: Proc, gpa: std.mem.Allocator) void {
        if (p.egress) |e| e.stop();
        p.arena.deinit();
        gpa.destroy(p.arena);
    }
};

/// A spawn the governor queued (memory/slots); launched by a later plan.
const Pending = struct {
    name: []const u8,
    mem: u64,
    /// dx-profiles: the profile's guaranteed floor; null = instance.memory_min.
    memory_min: ?u64 = null,
    cpu_weight: u32,
    arrived_ms: i64,
    reason: []const u8 = "",
    /// Action payload for the program's stdin (owned fd), or -1.
    stdin_fd: i32 = -1,
};

/// A daemon event waiting for dispatch (Modules.held_events).
/// `deliver_only`: not journaled and fires no actions (pelican.action.failed),
/// but queued like any event so it never overtakes the event behind it.
const HeldEvent = struct { topic: []const u8, source: []const u8, payload: ?std.json.Value, owner: ?u32, chain: u32 = 0, deliver_only: bool = false };

/// Events this many action hops away from a request or tick fire no
/// further actions (journaled and delivered still): a rule loop such as
/// rejected -> spawn -> rejected ends here.
pub const max_action_chain: u32 = 8;

/// An internally produced event (instance exit, governor notice).
/// `owner`: who may await it besides admins (the owner of the instance it
/// is about); null = admins only.
pub const Event = struct { topic: []const u8, source: []const u8, seq: u64 = 0, payload: ?std.json.Value = null, owner: ?u32 = null };
/// A turn marker whose journaled result waits to be durable (name in gpa).
pub const TurnMarker = struct { name: []u8, seq: u64 };

pub const default_path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const exec_env_base = [_][]const u8{ default_path, "HOME=/workspace" };
pub const reserved_prefixes = [_][]const u8{ "pelican.", "instance.", "host.storage" };

pub const Modules = struct {
    /// dx-net: forwards, project links, port forwards (net.zig).
    net: net_mod.State = .{},
    /// Agent turns running now, one per instance (turn.zig).
    turns: turn_mod.Registry = .{},
    /// Named processes of each instance (proc.zig, dx-env).
    env_procs: proc_mod.Table = .{},
    /// The daemon's own executable (multi-call `pelican __anchor` is the
    /// namespace anchor); "" = unknown.
    self_exe: []const u8 = "",
    /// Turn admission measurements and learning (admission.zig, a2-admit).
    adm: admission.State = .{},
    gpa: std.mem.Allocator,
    io: std.Io,
    paths: Paths,
    mode: platform.Mode,
    log: ?*std.Io.Writer,
    settings: Settings,
    /// Trusted data dir fd (owner checked, no group/other write).
    data_fd: i32 = -1,
    /// Pinned run dir fd (pid records live here).
    run_fd: i32 = -1,

    cfg_arena: std.heap.ArenaAllocator,
    cfg: config.Config = .{},
    /// Long-lived allocations (paths, argv of instances).
    perm: std.heap.ArenaAllocator,

    rung: ?platform.Rung = null,
    /// p6-iso: [isolation] backend every instance process starts through.
    iso: iso_backend.Backend = .{},
    tree: ?cgroup.Tree = null,
    groups: std.StringHashMapUnmanaged(cgroup.Group) = .empty,
    st: store.Store,
    gov: governor.Governor,
    /// dx-sched: [scheduler] policy state (reserved table, external
    /// proposals); gov.policy points into it.
    sched: sched_mod.State = undefined,
    /// p6-fix: scheduled agent turns (lifecycle `turn`) waiting for the
    /// server to queue them (gpa-owned name and prompt).
    sched_turns: std.ArrayList(be.SchedTurn) = .empty,
    /// Storage quota state (storage.zig): mechanism, usage, verdicts.
    stor: storage.Storage = undefined,
    /// Park ladder state (park.zig): which instances park holds frozen.
    park: park_mod.Park = .{},
    /// p6-store: the StorageBackend (offload.zig), opened on first use.
    plug: ?store.backend.Backend = null,
    /// p6-store: the next offload pass (offload.tick).
    plug_next_ms: i64 = 0,
    /// p6-store: transfers running on worker threads (offload.Job): at
    /// most one offload, plus resume downloads and checkpoint export /
    /// import with a deferred reply. Their instances are `transferring`.
    xfers: std.ArrayList(*offload_mod.Job) = .empty,
    /// p6-store: eventfd a worker rings when its job is done (the server
    /// polls it and asks for the deferred replies); -1 = not made yet.
    xfer_efd: i32 = -1,
    /// p6-store r215: host bytes running resume downloads admitted (released at job end).
    xfer_reserved: u64 = 0,
    /// p6-store: the token of the client request being served whose reply
    /// may be deferred (resume of an offloaded instance); 0 = none.
    defer_token: u64 = 0,
    /// p6-store: offload intents left by a crash were swept (offload.zig).
    intents_swept: bool = false,
    /// Storage write watch: where the next pass starts (storage.watchPass).
    watch_cursor: usize = 0,
    dispatcher: ?actions.Dispatcher = null,
    payload_dir: ?actions.PayloadDir = null,
    procs: std.StringHashMapUnmanaged(Proc) = .empty,
    /// Background action execs (pidfds) reaped on tick.
    bg: std.ArrayList(i32) = .empty,
    /// What each instance runs (argv/env/cwd); persisted in the store's
    /// session blob so a resume after a daemon restart relaunches it.
    specs: std.StringHashMapUnmanaged(LaunchSpec) = .empty,
    owners: std.StringHashMapUnmanaged(u32) = .empty,
    /// dx-secrets: each instance's unique id and recorded project (its
    /// launch record), for grants that never trust the instance's name.
    idents: std.StringHashMapUnmanaged(Ident) = .empty,
    /// Host uid/gid each instance's launch record says it runs as (root:
    /// the sandbox user). No entry: a record from before the sandbox
    /// mapping, never re-adopted after a crash.
    host_ids: std.StringHashMapUnmanaged(HostIds) = .empty,
    /// dx-profiles: each instance's launch record (resolved profile), read
    /// once from its directory; null = no profile ([instance] values).
    prof: std.StringHashMapUnmanaged(?profiles.Resolved) = .empty,
    /// dx-lifecycle: each instance's policy record and timers (lifecycle.zig).
    lc: lifecycle_mod.State = .{},
    /// c4-gc: the agent-session disk GC pass and last run (gc.zig).
    gc: gc_mod.State = .{},
    /// Instances whose launch record says network = "deny" ran without a
    /// net namespace (host refused it): seccomp's no-sockets fallback. Their
    /// host netns is expected on re-adopt.
    net_fallback: std.StringHashMapUnmanaged(void) = .empty,
    /// Instance cgroup generation (bumped per creation) and the last
    /// memory.events oom_kill read before its removal (governor).
    cg_info: std.StringHashMapUnmanaged(CgInfo) = .empty,
    cg_gen_next: u64 = 0,
    /// Consecutive failed limit decreases per instance (quarantine).
    limit_fails: std.StringHashMapUnmanaged(u32) = .empty,
    /// Instances re-adopted after a daemon restart: their cgroup and
    /// processes live on, but there is no launch handle (no exec).
    adopted: std.StringHashMapUnmanaged(?*egress.Proxy) = .empty,
    /// dx-env: when each anchor was first seen idle (0 = busy). Keys in
    /// instAlloc.
    anchor_idle_since: std.StringHashMapUnmanaged(i64) = .empty,
    /// Next `x-<seq>` exec leaf (jf2-root2); starts at the wall clock
    /// so a restarted daemon does not meet its predecessor's names.
    exec_seq: u64 = 0,
    /// Re-adopted instances: the launch policy they were launched with (their
    /// `launch-policy` record; keys shared with `adopted`).
    adopt_h: std.StringHashMapUnmanaged(reload_mod.LaunchHashes) = .empty,
    /// Instances an `hibernate_after = true` action spawned: when their
    /// program exits they are hibernated (workspace kept) right after
    /// `<id>.completed`/`<id>.failed` is published. Keys in instAlloc.
    hib_after: std.StringHashMapUnmanaged(void) = .empty,
    /// Restart: agent instances whose leftover turn was killed in their
    /// cgroup (recorded as failed turns). Keys in instAlloc.
    agent_orphans: std.StringHashMapUnmanaged(void) = .empty,
    /// Turn markers waiting for their journaled result to be durable
    /// (turn.settlePending). Names in gpa.
    turn_markers: std.ArrayList(TurnMarker) = .empty,
    /// Instances whose last end was an OOM kill (memory.oom.group takes the
    /// whole instance): exec, list and status say so instead of `idle`.
    /// Kept in the instance dir (`oom_end`) across restarts; cleared on
    /// the next start. Keys in instAlloc.
    last_oom: std.StringHashMapUnmanaged(OomEnd) = .empty,
    /// Last CPU/IO counters per running instance: activity comes from the
    /// workload, not only from API calls (idle eviction).
    activity: std.StringHashMapUnmanaged(Activity) = .empty,
    /// Per-instance allocations (map keys, argv, cgroup path, warnings),
    /// freed by `forget` when the instance is destroyed: spawn/destroy
    /// churn does not grow the daemon.
    inst_mem: std.StringHashMapUnmanaged(*std.heap.ArenaAllocator) = .empty,
    /// Reduced-isolation warning of each instance's last launch.
    warnings: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// Queued launches that failed when the governor admitted them; shown
    /// as state `launch_failed` until resumed or destroyed.
    failed: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// Instances whose interrupted spawn could not be rolled back at
    /// startup (keys owned): every request but destroy is refused.
    broken: std.StringHashMapUnmanaged(void) = .empty,
    pending: std.ArrayList(Pending) = .empty,
    /// Admits of the current plan after the caller's own (apply `want`).
    deferred_admits: std.ArrayList(governor.Admit) = .empty,
    /// Events produced internally (exit, governor), drained by the server.
    out: std.ArrayList(Event) = .empty,
    /// Events published while an operation that plans (spawn, resume,
    /// tick) is in flight, or while held events are being dispatched: they
    /// are dispatched in order once it returns, never re-entrantly, so an
    /// action fired by `pelican.instance.rejected` cannot re-enter
    /// plan/apply while the rejected request is still pending.
    held_events: std.ArrayList(HeldEvent) = .empty,
    hold_depth: u32 = 0,
    flushing: bool = false,
    /// Action chain depth of the event being dispatched (0 = published by
    /// a request or a tick, n = fired by an action of a depth n-1 event).
    chain: u32 = 0,
    out_arena: std.heap.ArenaAllocator,
    /// The journal's reason for its last refusal (disk full, read-only).
    jdiag: store.fsutil.Diag = .{},
    /// The cgroup the daemon ran in before it moved into runtime/ (-1 =
    /// unknown); a clean stop moves back there and removes runtime/.
    origin_cg: i32 = -1,
    /// Human-readable notes for modules that failed or run reduced.
    degraded: std.ArrayList([]const u8) = .empty,
    /// Child.reduced of the last light launch, described (gpa).
    reduced_note: []u8 = &.{},
    last_plan: struct { active: u32 = 0, pool: u64 = 0, slot_shortfall: u32 = 0, shrink_blocked: bool = false, overcommitted: bool = false, park_grace_skipped: u32 = 0 } = .{},
    sandbox: ?HostIds = null,
    /// Root, rung full: one host uid/gid per instance (see uidpool). null:
    /// no range configured (instances share `sandbox`, warned) or a range
    /// that is unusable (`pool_err` says why; full launches are refused).
    pool: ?uidpool.Range = null,
    pool_err: []const u8 = "",
    /// The last launch's isolation diagnostic (the failing step), for the
    /// client's error; empty = none.
    launch_diag: [400]u8 = undefined,
    launch_diag_len: usize = 0,
    /// What the startup launch probe found (perm arena); empty = not run.
    rung_probe: []const u8 = "",
    /// The startup launch probe failed: why (status `launch`).
    probe_fail: []const u8 = "",
    /// Settings configured but not live, as the last reload found them
    /// (shown by status). `boot`: restart-only values at startup.
    /// Why the last reload's writes failed, by key (drift shows them while
    /// the key is still not live). `boot`: restart-only values at startup.
    reasons: reload_mod.Reasons = .{},
    boot: reload_mod.Boot = .{},
    /// The governor's last failed write of the parent memory.max ("" = none).
    mem_err: [96]u8 = undefined,
    mem_err_len: usize = 0,
    /// A parent memory.max decrease is held until a fresh raw reading fits
    /// (said once per hold).
    parent_lower_held: bool = false,
    /// drift.json: hash of what was last written, next check time.
    drift_hash: u64 = 0,
    drift_next_ms: i64 = 0,
    /// Test hooks: fail instance limit writes / bookkeeping after launch.
    fail_limits: bool = false,
    /// Test hook: queueing a held event fails (out of memory).
    fail_hold: bool = false,
    fail_after_launch: bool = false,
    /// Test hook: instance cgroup removal fails.
    fail_remove: bool = false,
    /// Test hook: killing an instance's process fails.
    fail_kill: bool = false,
    /// Test hook: persisting the launch spec fails.
    fail_persist: bool = false,
    /// Test hook: opening an action payload fails.
    fail_payload: bool = false,
    /// Test hook: pidfd_open of a recorded leftover fails with EMFILE.
    fail_pidfd_open: bool = false,
    /// Test hook: committing the no-cgroup pid record fails.
    fail_pid_record: bool = false,
    /// Test hook (env PELICAN_TEST_CRASH_AT=spawn): SIGKILL the daemon
    /// right after a spawn created the instance, before it completes.
    crash_at_spawn: bool = false,
    /// d5-migrate: migration backups from an earlier start remain and this
    /// start migrated nothing; removed once the daemon listens.
    migrate_prune: bool = false,

    pub const InitError = error{ OutOfMemory, InvalidConfig, DataDirUnsafe, StoreUnavailable, CgroupNotOwned, LeftoversRemain, RunDirUnsafe, NsOwnerUnusable };

    pub fn init(gpa: std.mem.Allocator, io: std.Io, paths_in: Paths, mode: platform.Mode, log: ?*std.Io.Writer, settings: Settings) InitError!*Modules {
        var paths = paths_in;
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
        m.self_exe = selfExe(pa);
        // 1. config, through the trusted chain (as root a symlinked or
        // group-writable pelican.toml is refused).
        var cfg_why: []const u8 = "";
        m.cfg = loadConfig(m.cfg_arena.allocator(), io, paths, pa, &cfg_why, m) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                m.say("config: {s}: {s}", .{ configFile(pa, paths), cfg_why });
                return error.InvalidConfig;
            },
        };
        // p6-iso-r1: extension isolation backends need a root daemon.
        if (ext_isolation.rootlessRefusal(m.cfg.isolation.backend, linux.geteuid())) |why| {
            m.say("config: {s}: {s}", .{ configFile(pa, paths), why });
            return error.InvalidConfig;
        }
        // p6-iso-r2: no privileged helper mode.
        if (ext_isolation.privilegedRefusal(pa, io, paths.config_dir, m.cfg.isolation.backend)) |why| {
            m.say("config: {s}: {s}", .{ configFile(pa, paths), why });
            return error.InvalidConfig;
        }
        // runtime.data_dir (flag > env > config > default). Instances left
        // under the old default dir would vanish from view: refused.
        switch (pickDataDir(io, paths, m.cfg.runtime.data_dir)) {
            .keep => {},
            .use => |d| {
                paths.data_dir = pa.dupe(u8, d) catch return error.OutOfMemory;
                m.paths.data_dir = paths.data_dir;
                m.say("data dir {s} (runtime.data_dir in {s})", .{ d, configFile(pa, paths) });
            },
            .relative => {
                m.say("config: runtime.data_dir = \"{s}\" must be an absolute path", .{m.cfg.runtime.data_dir});
                return error.InvalidConfig;
            },
            .stranded => {
                m.say("data dir: runtime.data_dir = {s}, but instances exist under the old data dir {s}/instances; the daemon would not see them. Stop the daemon and move the old dir's contents to {s} (mv {s}/* {s}/), or remove runtime.data_dir; refusing to start", .{ m.cfg.runtime.data_dir, paths.data_dir, m.cfg.runtime.data_dir, paths.data_dir, m.cfg.runtime.data_dir });
                return error.DataDirUnsafe;
            },
        }
        // data dir: opened once through a verified chain.
        var why: []const u8 = "";
        m.data_fd = fsx.openTrustedDir(paths.data_dir, 0o700, true, &why) catch |e| {
            m.say("data dir {s}: {s} ({s})", .{ paths.data_dir, why, @errorName(e) });
            return error.DataDirUnsafe;
        };
        errdefer fsx.closeFd(m.data_fd);
        m.run_fd = fsx.openTrustedDir(paths.run_dir, if (mode == .root) 0o755 else 0o700, true, &why) catch |e| {
            m.say("run dir {s}: {s} ({s})", .{ paths.run_dir, why, @errorName(e) });
            return error.RunDirUnsafe;
        };
        errdefer fsx.closeFd(m.run_fd);
        // d5-migrate: the data dir is brought to the current format (or
        // refused) before the journal or any instance tree is opened. The
        // store lock migrate takes before its first step is handed to
        // Store.open: one owner from the migration on, and a second daemon
        // on this data dir refuses before it touches anything.
        var data_lock: ?store.fsutil.Lock = null;
        errdefer if (data_lock) |*l| l.release();
        {
            var mar = std.heap.ArenaAllocator.init(gpa);
            defer mar.deinit();
            var mf: store.migrate.Fail = .{};
            const rep = store.migrate.run(mar.allocator(), io, paths.data_dir, .{
                .log = log,
                .written_by = "pelican " ++ @import("../cli/root.zig").version,
                .hold = &data_lock,
                .session_max = session_mod.max_bytes,
                .session_check = session_mod.acceptsMigrated,
            }, &mf) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                // Another daemon holds the data dir: as when Store.open
                // finds it locked.
                error.Locked => {
                    m.say("store {s}: {s}", .{ paths.data_dir, mf.msg });
                    return error.StoreUnavailable;
                },
                else => {
                    m.say("{s}", .{mf.msg});
                    return error.DataDirUnsafe;
                },
            };
            m.migrate_prune = rep.prune_after_start;
        }
        // rung
        if (settings.probe_rung) {
            if (platform.probe(pa)) |p| {
                m.rung = platform.rungFor(p) catch null;
            } else |_| {}
        }
        if (settings.rung) |r| m.rung = r;
        if (m.rung == null) try m.degrade("platform: isolation rung unknown; spawn with a command and exec are refused");
        // 2. store: takes the data dir lock, replays the journal.
        // In Modules, not on this stack: the journal keeps the pointer and
        // writes later reasons (disk full, read-only) into it.
        const jd = &m.jdiag;
        const held = data_lock;
        data_lock = null; // the journal owns it now (released on failure too)
        m.st = store.Store.open(gpa, io, paths.data_dir, .{
            .max_instances = m.cfg.runtime.max_instances,
            .host_storage_max = m.cfg.host.storage,
            .journal = .{ .diag = jd, .held_lock = held },
        }) catch |e| {
            m.say("store {s}: {s} {s}", .{ paths.data_dir, @errorName(e), jd.message() });
            return error.StoreUnavailable;
        };
        errdefer m.st.close();
        m.stor = storage.Storage.init(gpa, m.data_fd);
        errdefer m.stor.deinit();
        if (m.stor.mode == .hard) m.say("storage: hard (project quota)", .{}) else m.say("storage: soft (daemon scan + freeze; {s})", .{m.stor.why});
        // d5-fork: a restore a crash interrupted is finished (or rolled
        // back) before anything opens or recreates an instance's trees.
        checkpoint_mod.recoverAll(m);
        errdefer m.dropRuntimeMaps();
        // Learned turn estimates from the last run (jf2-mem).
        admission.loadLearner(m);
        // Restart policy: what each instance runs comes back from the
        // store; instances it marks running are re-adopted when their
        // cgroup is provably ours (processes live on), every other one is
        // killed and marked hibernated, so a resume relaunches it.
        m.loadSpecs();
        m.loadOomEnds();
        {
            var ear = std.heap.ArenaAllocator.init(gpa);
            defer ear.deinit();
            // Compiled in only with -Dtest-hooks (Debug builds by default).
            if (test_hooks) if (turn_mod.procEnv(ear.allocator(), "PELICAN_TEST_CRASH_AT")) |v| {
                m.crash_at_spawn = std.mem.eql(u8, v, "spawn");
            };
        }
        var live_ar = std.heap.ArenaAllocator.init(gpa);
        defer live_ar.deinit();
        const live = m.liveIds(live_ar.allocator());
        // 3. cgroup tree (c2): probe -> setup -> move ourselves to runtime.
        if (settings.use_cgroup) try m.setupCgroup(live);
        errdefer if (m.tree) |*t| {
            var git = m.groups.valueIterator();
            while (git.next()) |g| g.close();
            m.groups.clearRetainingCapacity();
            t.deinit();
        };
        // Without a cgroup tree, instance inits of a crashed daemon are
        // found by their pid records (pid + start time) and killed.
        try m.killRecordedLeftovers();
        m.settleAfterRestart();
        // Storage freezes a previous daemon recorded hold from now on: no
        // turn, exec or resume is accepted before the first scan decides.
        m.restoreStorageFreezes();
        // Then park's: both owners are known before any settle or wake.
        park_mod.restore(m);
        // p6-fix: port forwards come back with the daemon.
        net_mod.restoreForwards(m, pa);
        // 4. images: the default image must exist for the full rung.
        if (m.rung == .full and images.defaultImage(pa, io, paths.data_dir) == null)
            try m.degrade(no_image_note ++ "; run `pelican image create agent` (agent instances) or `pelican image create minimal` (programs) before spawning");
        // 5. governor (stateful: OOM counters, cooldowns, queue aging).
        m.sched = sched_mod.State.init(gpa);
        m.gov = governor.Governor.initAlloc(gpa, m.budget(), m.govSettings(), m.sched.configure(&m.cfg) catch governor.policy.fair_share);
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
                m.sched.deinit();
                if (m.payload_dir) |*d| d.close();
                return error.InvalidConfig;
            },
        }
        // Root: light drops to the sandbox user and full maps the
        // instance root onto it; never host root.
        if (m.rung != null and m.rung != .limits_only and linux.geteuid() == 0) {
            if (m.rung == .full) m.resolvePool();
            m.sandbox = m.sandboxUser();
            if (m.rung == .full) try m.checkNsOwner();
        }
        if (settings.probe_rung) m.probeLaunch();
        m.setupIsolationBackend();
        if (m.networkNote().len > 0) m.say("WARNING: {s}", .{m.networkNote()});
        return m;
    }

    pub fn deinit(self: *Modules) void {
        // First: live Claude gateways stop and save while everything is open.
        interactive.shutdownAll(self);
        net_mod.deinit(self);
        self.reasons.deinit();
        if (self.dispatcher) |*d| d.deinit(self.gpa);
        if (self.payload_dir) |*d| d.close();
        var it = self.procs.valueIterator();
        while (it.next()) |p| {
            iso_backend.destroy(p.child);
            p.free(self.gpa);
        }
        self.procs.deinit(self.gpa);
        for (self.bg.items) |fd| fsx.closeFd(fd);
        self.bg.deinit(self.gpa);
        var git = self.groups.valueIterator();
        while (git.next()) |g| g.close();
        self.groups.deinit(self.gpa);
        if (self.tree) |*t| t.deinit();
        self.gov.deinit();
        for (self.sched_turns.items) |t| {
            self.gpa.free(t.name);
            self.gpa.free(t.prompt);
        }
        self.sched_turns.deinit(self.gpa);
        self.sched.deinit();
        self.stor.deinit();
        self.st.close();
        self.specs.deinit(self.gpa);
        self.owners.deinit(self.gpa);
        self.idents.deinit(self.gpa);
        self.host_ids.deinit(self.gpa);
        self.prof.deinit(self.gpa);
        self.lc.deinit(self.gpa);
        self.gc.deinit(self.gpa);
        self.net_fallback.deinit(self.gpa);
        self.cg_info.deinit(self.gpa);
        self.adm.deinit(self.gpa);
        self.limit_fails.deinit(self.gpa);
        self.stopAdoptedProxies();
        self.adopted.deinit(self.gpa);
        {
            var bit = self.broken.keyIterator();
            while (bit.next()) |k| self.gpa.free(k.*);
            self.broken.deinit(self.gpa);
        }
        self.adopt_h.deinit(self.gpa);
        turn_mod.deinitRegistry(self);
        self.env_procs.deinit(self.gpa);
        self.park.deinit(self.gpa);
        self.hib_after.deinit(self.gpa);
        self.anchor_idle_since.deinit(self.gpa);
        self.agent_orphans.deinit(self.gpa);
        turn_mod.deinitPending(self);
        self.last_oom.deinit(self.gpa);
        self.activity.deinit(self.gpa);
        self.warnings.deinit(self.gpa);
        self.failed.deinit(self.gpa);
        var mit = self.inst_mem.valueIterator();
        while (mit.next()) |ar| {
            ar.*.deinit();
            self.gpa.destroy(ar.*);
        }
        self.inst_mem.deinit(self.gpa);
        for (self.pending.items) |q| fsx.closeFd(q.stdin_fd);
        self.pending.deinit(self.gpa);
        self.deferred_admits.deinit(self.gpa);
        self.gpa.free(self.reduced_note);
        self.out.deinit(self.gpa);
        self.held_events.deinit(self.gpa);
        self.out_arena.deinit();
        self.degraded.deinit(self.gpa);
        offload_mod.shutdown(self);
        if (self.plug) |*b| b.deinit();
        fsx.closeFd(self.data_fd);
        fsx.closeFd(self.run_fd);
        self.cfg_arena.deinit();
        self.perm.deinit();
        self.gpa.destroy(self);
    }

    pub fn backend(self: *Modules) be.Backend {
        return .{ .ptr = self, .vt = &vtable };
    }

    pub fn say(self: *Modules, comptime fmt: []const u8, args: anytype) void {
        const w = self.log orelse return;
        w.print("pelican daemon: " ++ fmt ++ "\n", args) catch {};
        w.flush() catch {};
    }

    fn degrade(self: *Modules, note: []const u8) error{OutOfMemory}!void {
        self.say("degraded: {s}", .{note});
        try self.degraded.append(self.gpa, note);
    }

    pub fn budget(self: *Modules) governor.Budget {
        return .{
            .memory = self.cfg.host.memory,
            .high_watermark = self.cfg.scheduler.memory_high_watermark,
            .low_watermark = self.cfg.scheduler.memory_low_watermark,
            // Rootless: the kernel keeps at most 127 records per delegated
            // base (createInstance fails NoSpace past that); stay well under.
            .max_active = if (self.mode == .rootless) @min(self.cfg.runtime.max_active_instances, rootless_max_active) else self.cfg.runtime.max_active_instances,
            .cpu = self.cfg.host.cpu,
        };
    }

    pub fn govSettings(self: *Modules) governor.Settings {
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
        s.park_enabled = c.governor.park_after_ms > 0;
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

    /// p6-iso-r3: what an unavailable cgroup2 probe means. The namespaces
    /// backend degrades (no memory limits); an extension backend's helpers
    /// are confined by their cgroup, so without one the daemon refuses to
    /// start.
    const CgroupUnavailable = union(enum) { degrade: []const u8, refuse: []const u8 };
    fn cgroupUnavailableOutcome(a: std.mem.Allocator, be_name: []const u8, why: []const u8) error{OutOfMemory}!CgroupUnavailable {
        if (config.isolationExtension(be_name) != null)
            return .{ .refuse = try std.fmt.allocPrint(a, "cgroup: {s}; [isolation] backend = \"{s}\" confines its helpers with a cgroup and cannot run without cgroup2; fix the cgroup setup or use backend = \"namespaces\"; refusing to start", .{ why, be_name }) };
        return .{ .degrade = try std.fmt.allocPrint(a, "cgroup: {s}; instances run without memory limits", .{why}) };
    }

    fn setupCgroup(self: *Modules, keep: []const []const u8) error{ OutOfMemory, CgroupNotOwned, LeftoversRemain }!void {
        const pa = self.perm.allocator();
        var opts: cgroup.Options = .{ .mode = self.settings.cgroup_mode };
        if (self.paths.cgroup_root) |r| opts.root_path = r;
        const base = switch (cgroup.probe(pa, opts)) {
            .available => |b| b,
            .unavailable => |why| switch (try cgroupUnavailableOutcome(pa, self.cfg.isolation.backend, why)) {
                .degrade => |note| return self.degrade(note),
                .refuse => |msg| {
                    self.say("{s}", .{msg});
                    return error.CgroupNotOwned;
                },
            },
        };
        // p6-iso-r2: an extension backend's helpers stay in their cgroup
        // only because the cgroup2 mount has nsdelegate (their cgroup
        // namespace is then a delegation boundary, even for root).
        if (config.isolationExtension(self.cfg.isolation.backend) != null) {
            // procfs files stat as size 0: read in a loop.
            const mi_buf = try self.gpa.alloc(u8, 1 << 20);
            defer self.gpa.free(mi_buf);
            const mi = @import("../platform/sys.zig").readSmall("/proc/self/mountinfo", mi_buf) orelse "";
            switch (ext_isolation.cgroupNsdelegate(mi, base.path)) {
                .yes => {},
                .no, .no_mount => |r| {
                    self.say("cgroup: [isolation] backend = \"{s}\" needs the cgroup2 mount that holds {s} to have the nsdelegate option ({s}); without it a helper could move itself out of its cgroup. Mount it with nsdelegate (systemd does by default: mount -o remount,nsdelegate /sys/fs/cgroup), or use backend = \"namespaces\"; refusing to start", .{ self.cfg.isolation.backend, base.path, if (r == .no) "not set" else "no cgroup2 mount found in /proc/self/mountinfo" });
                    return error.CgroupNotOwned;
                },
            }
        }
        var b = base;
        b.deployment = self.st.abs_dir;
        const tree = cgroup.setup(pa, b, self.hostLimits(self.cfg)) catch |e| {
            b.deinit();
            if (base.inferred and (e == error.NotOwned or e == error.NotFound)) {
                self.say("cgroup: started inside {s}/pelican/runtime, but that tree is not marked as this deployment's (data dir {s}); refusing to adopt or move anything there. Start the daemon in its own delegated cgroup", .{ base.path, self.st.abs_dir });
                return error.CgroupNotOwned;
            }
            // Policy: never adopt a tree that still holds processes or that
            // we did not mark; the operator stops/cleans it first.
            if (e == error.NotOwned or e == error.Exists or e == error.Busy) {
                self.say("cgroup: {s} exists and is not ours to adopt ({s}): instances from a previous daemon may still run. Run `pelican daemon stop`, or kill and remove that cgroup tree, then start again", .{ base.path, @errorName(e) });
                return error.CgroupNotOwned;
            }
            return self.degrade(try std.fmt.allocPrint(pa, "cgroup: setup under {s} failed ({s}); instances run without memory limits", .{ base.path, @errorName(e) }));
        };
        b.deinit();
        self.tree = tree;
        // Crash recovery: instances the store marks running (`keep`) are
        // re-adopted when provably ours; every other provable leftover is
        // killed. An owned leftover that cannot be killed, or a failed
        // recovery, stops startup: we would run beside workloads we
        // cannot stop.
        var stuck = false;
        if (tree.adoptOrKill(pa, keep, 5000)) |rec| {
            for (rec.killed) |l| self.say("cgroup: killed leftover {s}/{s} from an earlier daemon", .{ tree.base.path, l });
            if (rec.emptied.len > 0) self.say("cgroup: removed {d} empty instance cgroup(s) left by an earlier daemon (no process in them)", .{rec.emptied.len});
            for (rec.failed) |f| self.say("cgroup: leftover {s}/{s} could not be removed: {s}", .{ tree.base.path, f.leaf, @errorName(f.err) });
            for (rec.foreign) |l| {
                if (self.reclaimStray(tree, l)) continue;
                self.say("cgroup: {s}/{s} is not provably ours; left untouched", .{ tree.base.path, l });
            }
            stuck = rec.failed.len > 0;
            for (rec.adopted) |*g| {
                const id = if (std.mem.startsWith(u8, g.leaf, "i-")) g.leaf[2..] else g.leaf;
                if (self.isAgentInstance(id)) {
                    if (!self.readoptAgentGroup(tree, id, g.*)) stuck = true;
                    continue;
                }
                self.adopt(id, g.*) catch |e| {
                    self.say("cgroup: re-adopt {s}: {s}; killing it", .{ id, @errorName(e) });
                    tree.removeInstance(g.*, 5000) catch {
                        stuck = true;
                    };
                    g.close();
                };
            }
        } else |e| {
            self.say("cgroup: crash recovery under {s} failed: {s}", .{ tree.base.path, @errorName(e) });
            stuck = true;
        }
        if (stuck) {
            self.say("cgroup: leftovers of an earlier daemon under {s} could not be killed; refusing to start. Kill and remove them, then start again", .{tree.base.path});
            var git = self.groups.valueIterator();
            while (git.next()) |g| g.close();
            self.groups.clearRetainingCapacity();
            self.tree.?.deinit();
            self.tree = null;
            return error.LeftoversRemain;
        }
        self.origin_cg = originCgroup(tree.base.path[0..tree.base.rel_start]);
        tree.moveSelfToRuntime() catch |e|
            try self.degrade(try std.fmt.allocPrint(pa, "cgroup: cannot move the daemon into {s} ({s})", .{ tree.runtime.path, @errorName(e) }));
        self.say("cgroup: {s} (instances under {s}/i-<id>)", .{ @tagName(tree.mode), tree.base.path });
    }

    fn hostLimits(_: *Modules, c: config.Config) cgroup.Limits {
        return .{ .memory_max = c.host.memory, .swap_max = c.host.swap, .cpu = c.host.cpu, .pids_max = if (c.host.pids_max == 0) null else c.host.pids_max };
    }

    pub fn allowHostExec(self: *Modules) bool {
        if (self.settings.allow_host_exec) return true;
        if (@hasField(config.Security, "allow_host_exec")) return self.cfg.security.allow_host_exec;
        return false;
    }

    fn sandboxUser(self: *Modules) @FieldType(Modules, "sandbox") {
        const name = self.sandboxName();
        const pw = lookupUser(self.perm.allocator(), self.io, name) orelse {
            // Full rung with a uid pool: instances never run as it.
            if (self.pool != null) return null;
            self.degrade(std.fmt.allocPrint(self.perm.allocator(), "isolation: {s} rung as root needs user '{s}' (security.sandbox_user); create it: useradd --system --no-create-home --shell /usr/sbin/nologin {s}", .{ if (self.rung) |r| @tagName(r) else "", name, name }) catch "isolation: sandbox user missing") catch {};
            return null;
        };
        if (pw.uid == 0 or pw.gid == 0) {
            self.degrade(std.fmt.allocPrint(self.perm.allocator(), "isolation: security.sandbox_user '{s}' has uid or gid 0; it must be an unprivileged user", .{name}) catch "isolation: sandbox user is root") catch {};
            return null;
        }
        return .{ .uid = pw.uid, .gid = pw.gid };
    }

    /// Root, rung full: pick the uid range and check that no account and
    /// not the shared sandbox user (light's identity) lives in it.
    fn resolvePool(self: *Modules) void {
        const pa = self.perm.allocator();
        const cfg_range = if (@hasField(config.Security, "uid_range")) self.cfg.security.uid_range else "";
        const cwd = std.Io.Dir.cwd();
        const su = cwd.readFileAlloc(self.io, "/etc/subuid", pa, .limited(1 << 20)) catch null;
        const sg = cwd.readFileAlloc(self.io, "/etc/subgid", pa, .limited(1 << 20)) catch null;
        const got = uidpool.resolve(cfg_range, su, sg, "pelican");
        const r = got.range orelse {
            if (got.source == .config) {
                self.poolRefuse("security.uid_range \"{s}\" is not \"<start>:<count>\"", .{cfg_range});
            } else {
                self.say("isolation: WARNING: no uid range (security.uid_range, or a 'pelican' entry in /etc/subuid and /etc/subgid): every full-rung instance shares the host uid of '{s}', so a process running as that user holds every capability in each instance's user namespace; set security.uid_range = \"<start>:<count>\"", .{self.sandboxName()});
            }
            return;
        };
        const what = if (got.source == .config) "security.uid_range" else "the pelican entry of /etc/subuid and /etc/subgid";
        if (cwd.readFileAlloc(self.io, "/etc/passwd", pa, .limited(1 << 22)) catch null) |pw| if (uidpool.accountInRange(pw, r, false)) |n|
            return self.poolRefuse("{s} ({d}:{d}) contains the uid of account '{s}'; instance ids must belong to no account", .{ what, r.uid, r.count, n });
        if (cwd.readFileAlloc(self.io, "/etc/group", pa, .limited(1 << 22)) catch null) |gr| if (uidpool.accountInRange(gr, r, true)) |n|
            return self.poolRefuse("{s} (gids {d}:{d}) contains the gid of group '{s}'; instance ids must belong to no account", .{ what, r.gid, r.count, n });
        for ([_]?[]const u8{ su, sg }, [_]u32{ r.uid, r.gid }, [_][]const u8{ "subuid", "subgid" }) |txt, start, file| if (txt) |x| if (uidpool.subidOverlap(x, start, r.count, "pelican")) |n|
            return self.poolRefuse("{s} overlaps the /etc/{s} range of '{s}' (its rootless containers could run as an instance's ids)", .{ what, file, n });
        self.pool = r;
        self.say("isolation: full-rung instances get their own host uid/gid from {s}: uids {d}..{d}, gids {d}..{d} ({d} instances)", .{ what, r.uid, r.uid + r.count - 1, r.gid, r.gid + r.count - 1, r.slots() });
    }

    /// Root, rung full: every launch switches the launching thread to the
    /// instance's host ids around clone3 (isolation.checkNsOwner). Without
    /// what that needs, no full instance could ever start, so refuse to
    /// start now with the reason rather than at the first spawn. Light and
    /// limits_only never switch and are not checked.
    fn checkNsOwner(self: *Modules) error{NsOwnerUnusable}!void {
        const ids: HostIds = if (self.pool) |r| .{ .uid = r.probe().uid, .gid = r.probe().gid } else self.sandbox orelse return;
        var diag: isolation.Diag = .{};
        isolation.checkNsOwner(ids.uid, ids.gid, &diag) catch {
            self.say("{s}; every full-rung launch needs it, refusing to start", .{diag.message()});
            return error.NsOwnerUnusable;
        };
    }

    fn poolRefuse(self: *Modules, comptime fmt: []const u8, args: anytype) void {
        const pa = self.perm.allocator();
        self.pool_err = std.fmt.allocPrint(pa, fmt, args) catch "unusable uid range";
        self.degrade(std.fmt.allocPrint(pa, "isolation: {s}; full launches are refused", .{self.pool_err}) catch "isolation: unusable uid range") catch {};
    }

    pub const legacy_uid_note = "legacy shared uid: respawn to move to the uid pool";

    /// Root, rung full, with a uid pool: `name`'s launch record holds host
    /// ids from before the pool (v0.1: the shared sandbox user), which it
    /// keeps until destroyed and spawned again.
    pub fn legacySharedUid(self: *Modules, name: []const u8) ?HostIds {
        if (linux.geteuid() != 0 or self.rung != .full) return null;
        const r = self.pool orelse return null;
        const rec = self.host_ids.get(name) orelse return null;
        if (rec.uid == 0 or rec.gid == 0 or r.holds(.{ .uid = rec.uid, .gid = rec.gid })) return null;
        return rec;
    }

    /// Root, rung full: the ids instance `name` runs as. Its launch record
    /// first (a pool slot, or a legacy shared id it keeps until destroyed),
    /// else the first slot no record holds. Rootless, light, limits_only
    /// and no pool: the daemon-wide launch identity.
    pub fn instanceIds(self: *Modules, name: []const u8) !HostIds {
        if (linux.geteuid() != 0 or self.rung != .full) return self.launchIdentity();
        if (self.pool_err.len > 0) return error.UidRangeUnusable;
        const r = self.pool orelse return self.launchIdentity();
        if (self.host_ids.get(name)) |rec| if (rec.uid != 0 and rec.gid != 0) {
            if (!r.holds(.{ .uid = rec.uid, .gid = rec.gid }))
                self.say("isolation: {s} keeps host uid {d} gid {d} from before the uid range (shared with other instances); destroy and spawn it again for its own uid", .{ name, rec.uid, rec.gid });
            return rec;
        };
        var held: std.ArrayList(uidpool.Ids) = .empty;
        defer held.deinit(self.gpa);
        var it = self.host_ids.iterator();
        while (it.next()) |kv| if (!std.mem.eql(u8, kv.key_ptr.*, name)) try held.append(self.gpa, .{ .uid = kv.value_ptr.uid, .gid = kv.value_ptr.gid });
        const ids = uidpool.alloc(r, held.items) orelse {
            var n: usize = 0;
            for (held.items) |h| {
                if (r.holds(h)) n += 1;
            }
            self.setLaunchDiag(uidpool.full_fmt, .{ r.uid, r.count, n });
            return error.UidRangeFull;
        };
        return .{ .uid = ids.uid, .gid = ids.gid };
    }

    /// Open data_dir/instances/<name>/<sub> beneath the trusted data dir
    /// fd (openat2 RESOLVE_BENEATH|NO_SYMLINKS, the final component no
    /// symlink either) and fchown that inode. Returns the pin (caller
    /// closes it).
    fn ownInstanceDir(self: *Modules, name: []const u8, sub: []const u8, uid: u32, gid: u32) !i32 {
        var b: [160]u8 = undefined;
        const rel = std.fmt.bufPrintZ(&b, "instances/{s}/{s}", .{ name, sub }) catch return error.BadPath;
        const r = fsx.openat2(self.data_fd, rel.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0, fsx.resolve_strict);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .NOTDIR, .LOOP, .XDEV => return error.PathEscapes,
            .NOENT => return error.FileNotFound,
            else => return error.OpenFailed,
        }
        const fd: i32 = @intCast(r);
        errdefer fsx.closeFd(fd);
        if (linux.errno(linux.fchown(fd, uid, gid)) != .SUCCESS) return error.ChownFailed;
        return fd;
    }

    fn sandboxName(self: *Modules) []const u8 {
        return if (@hasField(config.Security, "sandbox_user")) self.cfg.security.sandbox_user else "pelican-sandbox";
    }

    pub fn setLaunchDiag(self: *Modules, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.launch_diag, fmt, args) catch self.launch_diag[0..];
        self.launch_diag_len = s.len;
    }

    pub fn launchDiag(self: *Modules) []const u8 {
        return self.launch_diag[0..self.launch_diag_len];
    }

    /// Startup: one real launch in the probed rung, from this process
    /// (inside its systemd unit, with its seccomp and mount restrictions),
    /// so `status` reports what the daemon itself gets, not what a shell
    /// would. Full: the sandbox mapping, an overlay of an empty layer in the
    /// data dir (like an image's), /proc, /dev, pivot_root, seccomp; only
    /// the exec then fails (nothing to run), which counts as working.
    /// Light: host `true` after the landlock/seccomp drop.
    fn probeLaunch(self: *Modules) void {
        const rung = self.rung orelse return;
        if (rung == .limits_only) return;
        const pa = self.perm.allocator();
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const why = self.probeLaunchRun(a, rung) catch |e| @errorName(e);
        if (why.len == 0) {
            self.rung_probe = std.fmt.allocPrint(pa, "{s}: a real launch works here (daemon side)", .{@tagName(rung)}) catch "";
        } else {
            self.rung_probe = std.fmt.allocPrint(pa, "{s}: startup launch probe failed: {s}", .{ @tagName(rung), why }) catch "";
            self.probe_fail = self.rung_probe;
            self.degrade(std.fmt.allocPrint(pa, "isolation: a {s} launch fails in this daemon: {s}; spawns with a command will fail", .{ @tagName(rung), why }) catch "isolation: launch probe failed") catch {};
        }
    }

    /// p6-iso: `[isolation] backend = "extension:<name>"`: resolve the
    /// helper and probe its caps (as the instance sandbox ids, under the
    /// core's strictest filter). Any problem refuses every launch with it.
    fn setupIsolationBackend(self: *Modules) void {
        const ename = config.isolationExtension(self.cfg.isolation.backend) orelse return;
        const pa = self.perm.allocator();
        self.iso = .{ .kind = .extension };
        if (linux.geteuid() == 0 and self.sandbox == null) self.sandbox = self.sandboxUser();
        switch (ext_isolation.resolve(pa, self.io, self.paths.config_dir, ename)) {
            .problem => |why| self.iso.probe_error = why,
            .helper => |h| {
                const hp = pa.create(iso_backend.ExtHelper) catch return;
                hp.* = h;
                self.iso.ext = hp;
                const drop: ?HostIds = if (linux.geteuid() == 0) self.sandbox else null;
                if (linux.geteuid() == 0 and drop == null) {
                    self.iso.probe_error = std.fmt.allocPrint(pa, "as root the helper runs as user '{s}' (security.sandbox_user), which does not exist", .{self.sandboxName()}) catch "no sandbox user";
                } else {
                    const pr = iso_backend.ext.probe(pa, hp, if (drop) |d| .{ .uid = d.uid, .gid = d.gid } else null);
                    self.iso.probe_error = pr.err;
                    self.iso.declared = pr.declared;
                    self.iso.verified = pr.verified;
                }
            },
        }
        if (self.iso.probe_error.len > 0) {
            self.degrade(std.fmt.allocPrint(pa, "isolation: backend {s}: {s}; every launch is refused", .{ self.cfg.isolation.backend, self.iso.probe_error }) catch "isolation: backend unavailable") catch {};
        } else {
            self.say("isolation: backend {s}: caps {s}", .{ self.iso.name(), ext_isolation.describeCaps(pa, self.iso.declared, self.iso.verified) });
        }
    }

    /// p6-iso: one status line for the isolation backend.
    pub fn isolationLine(self: *Modules, a: std.mem.Allocator) []const u8 {
        if (self.iso.kind == .namespaces) {
            const c = self.iso.probe(self.rung);
            return std.fmt.allocPrint(a, "isolation backend: namespaces (rung {s}): {s}", .{ if (self.rung) |r| @tagName(r) else "unknown", ext_isolation.describeCaps(a, c, c) }) catch "";
        }
        if (self.iso.probe_error.len > 0) return std.fmt.allocPrint(a, "isolation backend: {s}: unavailable: {s}", .{ self.cfg.isolation.backend, self.iso.probe_error }) catch "";
        return std.fmt.allocPrint(a, "isolation backend: {s}: caps {s}", .{ self.iso.name(), ext_isolation.describeCaps(a, self.iso.declared, self.iso.verified) }) catch "";
    }

    /// p6-iso: launch through an extension backend. The core decides from
    /// the caps it verified (never the helper's say-so): which seccomp
    /// filter the helper and everything it starts run under, and which
    /// network policies can be honoured at all.
    fn launchExt(self: *Modules, a: std.mem.Allocator, name: []const u8, cg_fd: ?i32, ls: LaunchSpec, stdin: isolation.Stdio, x: LaunchExtra) !isolation.Child {
        const label = self.cfg.isolation.backend;
        self.launch_diag_len = 0;
        if (self.iso.probe_error.len > 0 or self.iso.ext == null) {
            self.setLaunchDiag("isolation backend {s} is unavailable: {s}", .{ label, self.iso.probe_error });
            return error.IsolationBackendUnavailable;
        }
        const h = self.iso.ext.?;
        const caps = self.iso.verified;
        const fd = cg_fd orelse {
            self.setLaunchDiag("isolation backend {s} needs the instance cgroup (every process it starts is charged to it and killed with it); this daemon has none", .{label});
            return error.IsolationNoCgroup;
        };
        const pol = net_mod.policyOf(self, name);
        const pname = if (pol.name.len > 0) pol.name else "default";
        if (pol.mode == .isolated or x.private_net) {
            self.setLaunchDiag("instance {s}: network '{s}' (mode isolated: egress proxy, forwards) is not wired into extension isolation backends (backend {s}); use a network with mode = \"deny\" or \"host\"", .{ name, pname, label });
            return error.NetworkUnsupported;
        }
        if (pol.unix_sockets) {
            self.setLaunchDiag("instance {s}: network '{s}': unix_sockets = true is refused on extension isolation backends (backend {s}): the core cannot verify the helper's mount boundary before the helper runs; use backend = \"namespaces\" or a network without unix_sockets", .{ name, pname, label });
            return error.UnixSocketsUnsupported;
        }
        // The network is the core's, decided before the helper exists: host
        // = the host netns (the policy) under the no-unix filter; deny =
        // the no-socket filter from the helper's first instruction. A
        // helper's own netns claim is never relied on.
        const filter: isolation.seccomp.NetFilter = if (pol.mode == .host) .no_unix else .no_sockets;
        var expect = caps;
        expect.own_netns = false;
        var drop: ?HostIds = null;
        if (linux.geteuid() == 0) {
            const rec: ?HostIds = if (self.host_ids.get(name)) |hi| (if (hi.uid != 0 and hi.gid != 0) hi else null) else null;
            const ids = rec orelse self.sandbox orelse {
                const n = self.sandboxName();
                self.setLaunchDiag("isolation ({s}): as root the helper runs as user '{s}' (security.sandbox_user), which does not exist; create it: useradd --system --no-create-home --shell /usr/sbin/nologin {s}, then restart the daemon", .{ label, n, n });
                return error.NoSandboxUser;
            };
            drop = ids;
            const wfd = self.ownInstanceDir(name, "workspace", ids.uid, ids.gid) catch |e| {
                self.setLaunchDiag("isolation ({s}): instance dir {s}/workspace: cannot give it to the sandbox user: {s}", .{ label, name, @errorName(e) });
                return e;
            };
            fsx.closeFd(wfd);
        }
        const ws = try std.fs.path.join(a, &.{ self.st.abs_dir, "instances", name, "workspace" });
        var diag: isolation.Diag = .{};
        return iso_backend.ext.launch(a, h, .{
            .instance = name,
            .argv = ls.argv,
            .env = ls.env,
            .workspace = ws,
            .cwd = ls.cwd,
            .cgroup_fd = fd,
            .drop = if (drop) |d| .{ .uid = d.uid, .gid = d.gid } else null,
            .filter = filter,
            .rlimits = try std.mem.concat(a, isolation.Rlimit, &.{ try fsizeRlimit(a, self.fsizeLimit(name)), x.rlimits }),
            .expect = expect,
            .stdin = stdin,
            .stdout = x.stdout,
            .stderr = x.stderr,
            .diag = &diag,
        }) catch |e| {
            if (diag.len > 0) {
                self.say("isolation: launch {s}: {s}", .{ name, diag.message() });
                self.setLaunchDiag("{s}", .{diag.message()});
            }
            return e;
        };
    }

    /// "" = the probe program ran and exited 0; else why not (arena `a`).
    fn probeLaunchRun(self: *Modules, a: std.mem.Allocator, rung: platform.Rung) ![]const u8 {
        if (linux.geteuid() == 0 and rung == .full and self.pool_err.len > 0) return self.pool_err;
        if (linux.geteuid() == 0 and self.sandbox == null and !(rung == .full and self.pool != null)) return "no sandbox user";
        const dir = try std.fmt.allocPrint(a, "{s}/.rung-probe-{d}", .{ self.paths.data_dir, linux.getpid() });
        const cwd = std.Io.Dir.cwd();
        cwd.deleteTree(self.io, dir) catch {};
        defer cwd.deleteTree(self.io, dir) catch {};
        const ws = try std.fs.path.join(a, &.{ dir, "workspace" });
        try cwd.createDirPath(self.io, ws);
        var diag: isolation.Diag = .{};
        var spec: isolation.Spec = .{
            .rung = rung,
            .argv = &.{"true"},
            .env = &.{"PATH=/usr/bin:/bin"},
            .cwd = "/",
            .workspace = ws,
            .run_dir = self.paths.run_dir,
            .namespaces = .{ .net = self.wantNetns() },
            .net_proxy = self.wantEgress(rung),
            .stdin = .devnull,
            .stdout = .devnull,
            .stderr = .devnull,
            .diag = &diag,
        };
        var low_fd: i32 = -1;
        defer if (low_fd >= 0) fsx.closeFd(low_fd);
        if (rung == .full) {
            const low = try std.fs.path.join(a, &.{ dir, "lower" });
            const up = try std.fs.path.join(a, &.{ dir, "upper" });
            const wk = try std.fs.path.join(a, &.{ dir, "work" });
            for ([_][]const u8{ low, up, wk }) |d| try cwd.createDirPath(self.io, d);
            // Like an image layer: searchable by the sandbox user whatever
            // the daemon's umask (the unit sets 0027).
            _ = linux.chmod(try a.dupeZ(u8, low), 0o755);
            const lrc = linux.open(try a.dupeZ(u8, low), .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
            if (linux.errno(lrc) != .SUCCESS) return "cannot open the probe layer";
            low_fd = @intCast(lrc);
            spec.rootfs = .{ .lower = &.{low}, .lower_fds = try a.dupe(i32, &.{low_fd}), .upper = up, .work = wk };
            // With a uid pool the probe runs as its reserved last slot,
            // never an instance's ids.
            const probe_ids: ?HostIds = if (self.pool) |r| .{ .uid = r.probe().uid, .gid = r.probe().gid } else if (self.sandbox) |sb| .{ .uid = sb.uid, .gid = sb.gid } else null;
            if (probe_ids) |sb| {
                spec.uid_map = .{ .outside = sb.uid };
                spec.gid_map = .{ .outside = sb.gid };
                for ([_][]const u8{ ws, up, wk }) |d| chownPath(d, sb.uid, sb.gid);
            }
        } else if (self.sandbox) |sb| {
            spec.uid = sb.uid;
            spec.gid = sb.gid;
            spec.ro_paths = &.{ "/usr", "/bin", "/lib", "/lib64" };
            chownPath(ws, sb.uid, sb.gid);
        }
        // The rung probe is the namespaces backend's, whatever [isolation] says.
        const ns_backend: iso_backend.Backend = .{};
        const child = ns_backend.launch(a, spec) catch |e| {
            // Every setup step passed; the empty layer has nothing to run.
            if (rung == .full and std.mem.endsWith(u8, diag.message(), ": exec true: NOENT")) return "";
            return if (diag.len > 0) try a.dupe(u8, diag.message()) else @errorName(e);
        };
        defer iso_backend.destroy(child);
        const code = iso_backend.wait(child) catch |e| return @errorName(e);
        if (code != 0) return try std.fmt.allocPrint(a, "the probe program exited {d}", .{code});
        return "";
    }

    /// Whether a launch in `rung` gets its own net namespace: always (full
    /// and light; allow goes through the egress proxy), except the legacy
    /// network = "host". limits_only has no namespaces at all.
    pub fn wantNetns(self: *Modules) bool {
        return self.cfg.security.network != .host;
    }

    /// The warning every network = "host" instance carries ("" otherwise).
    fn networkNote(self: *Modules) []const u8 {
        if (self.cfg.security.network != .host) return "";
        return "security.network = \"host\": the instance shares the host network namespace, so services on host loopback (127.0.0.1) and abstract unix sockets are reachable; use \"allow\" (egress proxy) instead";
    }

    /// The `status` line describing the network policy in effect.
    fn networkLine(self: *Modules, a: std.mem.Allocator) []const u8 {
        const full = if (self.rung) |r| r == .full else false;
        const light = if (self.rung) |r| r == .light else false;
        return switch (self.cfg.security.network) {
            .deny => "network: deny (own net namespace, loopback only)",
            .allow => if (full or light)
                (std.fmt.allocPrint(a, "network: allow via the egress proxy (127.0.0.1:{d} in each instance; egress_allow: {s}; private, link-local and host addresses refused)", .{ egress.default_port, if (self.cfg.security.egress_allow.len == 0) "any public host" else "listed hosts" }) catch "network: allow via the egress proxy")
            else
                "network: allow (limits_only: no namespaces, the host network is reachable)",
            .host => std.fmt.allocPrint(a, "network: WARNING {s}", .{self.networkNote()}) catch "network: host (NOT isolated)",
        };
    }

    /// Whether a launch in `rung` gets an egress proxy.
    pub fn wantEgress(self: *Modules, rung: platform.Rung) bool {
        return rung != .limits_only and self.cfg.security.network == .allow;
    }

    /// dx-net: `wantEgress` by the instance's own network policy.
    pub fn wantEgressFor(self: *Modules, name: []const u8, rung: platform.Rung) bool {
        return net_mod.wantProxy(self, name, rung);
    }

    /// dx-net: `wantNetns` by the instance's own network policy.
    pub fn wantNetnsFor(self: *Modules, name: []const u8) bool {
        return net_mod.ownNetns(self, name);
    }

    /// A listening socket on 127.0.0.1:3128 in the net namespace of `pid`.
    /// The namespace is opened once and verified, never re-resolved by
    /// path: a pidfd pins the process while /proc/<pid>/ns/net is opened,
    /// the process must still be alive afterwards, and the fd's identity
    /// must equal `expect` (the netns re-adopt validated), so a reused pid
    /// cannot redirect the listener into another namespace (the host's).
    /// The helper re-checks that identity on the fd it joins. Not root:
    /// the namespace's owning user namespace (NS_GET_USERNS on the netns
    /// fd) is entered first. Used before the program is released (pre_go,
    /// `pid` is our unreaped child) and on re-adopt. Diag on failure.
    fn egressListen(self: *Modules, name: []const u8, pid: linux.pid_t, expect: ?egress.proxy.NsId) !i32 {
        return self.listenInChildNs(name, pid, expect, egress.default_port);
    }

    /// `egressListen` for any port (the a2-creds gateway uses 3129).
    /// The launch-time net namespace identity of `name`'s holder.
    pub fn holderNetId(self: *Modules, name: []const u8) ?egress.proxy.NsId {
        return (self.procs.get(name) orelse return null).net_id;
    }

    pub fn listenInChildNs(self: *Modules, name: []const u8, pid: linux.pid_t, expect: ?egress.proxy.NsId, port: u16) !i32 {
        const prc = linux.pidfd_open(pid, 0);
        if (linux.errno(prc) != .SUCCESS) {
            self.setLaunchDiag("egress proxy: instance {s}: pidfd_open {d}: {s}", .{ name, pid, @tagName(linux.errno(prc)) });
            return error.EgressProxyFailed;
        }
        const pidfd: i32 = @intCast(prc);
        defer fsx.closeFd(pidfd);
        var pb: [64]u8 = undefined;
        const np = std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/net", .{pid}) catch unreachable;
        const nrc = linux.open(np, .{ .CLOEXEC = true }, 0);
        if (linux.errno(nrc) != .SUCCESS) {
            self.setLaunchDiag("egress proxy: instance {s}: open {s}: {s}", .{ name, np, @tagName(linux.errno(nrc)) });
            return error.EgressProxyFailed;
        }
        const netns: i32 = @intCast(nrc);
        defer fsx.closeFd(netns);
        if (pidfdGone(pidfd, 0)) {
            self.setLaunchDiag("egress proxy: instance {s}: pid {d} exited while its net namespace was opened", .{ name, pid });
            return error.EgressProxyFailed;
        }
        return self.egressListenFd(name, netns, expect, port);
    }

    /// The listener in the namespace of an already opened (pinned) netns
    /// fd, whose identity must equal `expect` when given. Diag on failure.
    fn egressListenFd(self: *Modules, name: []const u8, netns: i32, expect: ?egress.proxy.NsId, port: u16) !i32 {
        const got = egress.proxy.NsId.ofFd(netns) orelse {
            self.setLaunchDiag("egress proxy: instance {s}: cannot stat its net namespace", .{name});
            return error.EgressProxyFailed;
        };
        if (expect) |want| if (!got.eql(want)) {
            self.setLaunchDiag("egress proxy: instance {s}: its net namespace is not the validated one", .{name});
            return error.EgressProxyFailed;
        };
        var userns: i32 = -1;
        defer if (userns >= 0) fsx.closeFd(userns);
        if (linux.geteuid() != 0) {
            const urc = linux.ioctl(netns, ns_get_userns, 0);
            if (linux.errno(urc) != .SUCCESS) {
                self.setLaunchDiag("egress proxy: instance {s}: owner of its net namespace: {s}", .{ name, @tagName(linux.errno(urc)) });
                return error.EgressProxyFailed;
            }
            userns = @intCast(urc);
        }
        return egress.proxy.listenInNetns(netns, userns, port, got) catch |e| {
            self.setLaunchDiag("instance {s}: cannot listen on 127.0.0.1:{d} in its net namespace: {s}", .{ name, port, @errorName(e) });
            self.say("egress: {s}: {s}", .{ name, @errorName(e) });
            return error.EgressProxyFailed;
        };
    }

    /// Serve the proxy on `lfd` (taken over, even on error).
    pub fn egressServe(self: *Modules, name: []const u8, lfd: i32) !*egress.Proxy {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        var bad: []const u8 = "";
        // dx-net: the instance's own policy (legacy: [security] egress_allow, any port).
        const pol = net_mod.policyOf(self, name);
        const allow = egress.policy.normalize(ar.allocator(), if (pol.outbound == .allowlist) pol.allow else &.{}, &bad) catch |e| {
            fsx.closeFd(lfd);
            self.setLaunchDiag("egress proxy: allow list: {s} ({s})", .{ @errorName(e), bad });
            return error.EgressProxyFailed;
        };
        return egress.Proxy.startOn(self.gpa, lfd, .{
            .allow = allow,
            .ports = pol.ports,
            .rate_bps = self.cfg.host.network_bandwidth,
            .global_max = self.cfg.security.egress_max_connections,
        }) catch |e| {
            self.setLaunchDiag("egress proxy: instance {s}: {s}", .{ name, @errorName(e) });
            return error.EgressProxyFailed;
        };
    }

    /// Re-adopt (full and light): the instance's net namespace must match the
    /// policy. Every process in its cgroup (the whole list, never a
    /// truncated one) is checked by namespace identity. One in the host
    /// namespace while network is not "host" (a launch from before f-net,
    /// or another config): refused. Otherwise all of them, the instance's
    /// init included, must share ONE own namespace; processes split across
    /// namespaces are refused. With "allow" the proxy is started again in
    /// exactly that verified namespace; if that fails the instance is
    /// refused too (killed; resume starts it fresh), never adopted without
    /// its proxy. Refusals return an error: the caller kills the group.
    fn adoptNetwork(self: *Modules, id: []const u8, g: cgroup.Group) !?*egress.Proxy {
        return self.adoptNetworkNs(id, g, null);
    }

    /// adoptNetwork; `ns_out` (if given) receives a dup of the verified
    /// net namespace fd (-1 = none), for dx-net to restore its relays.
    fn adoptNetworkNs(self: *Modules, id: []const u8, g: cgroup.Group, ns_out: ?*i32) !?*egress.Proxy {
        if (ns_out) |o| o.* = -1;
        const rung = self.rung orelse return null;
        if (rung == .limits_only) return null;
        const host = egress.proxy.NsId.ofPath("/proc/self/ns/net") orelse return error.NetnsUnverifiable;
        const pids = try self.allProcs(g);
        defer self.gpa.free(pids.buf);
        const set = cgroup.memberSet(pids.list);
        var want: ?egress.proxy.NsId = null;
        // The netns fd of the first pinned member in it: the proxy binds
        // through this very fd, never through a pid again.
        var kept: i32 = -1;
        defer if (kept >= 0) fsx.closeFd(kept);
        for (pids.list) |pid| {
            const m = pinMember(pid, g, set);
            const fd = switch (m) {
                .gone => continue, // exited (or reaped) meanwhile: next member
                .err => return error.NetnsUnverifiable,
                .netns => |f| f,
            };
            var close_fd = true;
            defer if (close_fd) fsx.closeFd(fd);
            const ns = egress.proxy.NsId.ofFd(fd) orelse return error.NetnsUnverifiable;
            if (ns.eql(host)) {
                // dx-net: the instance's own policy (legacy: [security] network).
                const pmode = net_mod.policyOf(self, id).mode;
                if (pmode == .host) continue;
                // Deny on a host that refused the namespace: launched with
                // the no-sockets seccomp fallback (its launch record says so).
                if (pmode == .deny and self.net_fallback.contains(id)) continue;
                self.say("restart: {s}: pid {d} runs in the host network namespace but security.network = \"{s}\" requires its own; refusing to re-adopt it (it is stopped; resume starts it isolated)", .{ id, pid, @tagName(self.cfg.security.network) });
                return error.HostNetns;
            }
            if (want) |w| {
                if (!w.eql(ns)) {
                    self.say("restart: {s}: its processes are in different net namespaces (pid {d}); refusing to re-adopt it", .{ id, pid });
                    return error.NetnsMismatch;
                }
            } else {
                want = ns;
                kept = fd;
                close_fd = false;
            }
        }
        if (ns_out) |o| if (kept >= 0) {
            const d = linux.fcntl(kept, linux.F.DUPFD_CLOEXEC, 3);
            if (linux.errno(d) == .SUCCESS) o.* = @intCast(d);
        };
        errdefer if (ns_out) |o| if (o.* >= 0) {
            fsx.closeFd(o.*);
            o.* = -1;
        };
        if (!self.wantEgressFor(id, rung)) return null;
        if (kept < 0) {
            self.say("restart: {s}: no live process in its own net namespace to restore the egress proxy in; refusing to re-adopt it", .{id});
            return error.NetnsUnverifiable;
        }
        const lfd = self.egressListenFd(id, kept, want, egress.default_port) catch {
            self.say("restart: {s}: egress proxy not restored ({s}); refusing to re-adopt it (it is stopped; resume starts it fresh)", .{ id, self.launchDiag() });
            return error.EgressProxyFailed;
        };
        const px = self.egressServe(id, lfd) catch {
            self.say("restart: {s}: egress proxy not restored ({s}); refusing to re-adopt it (it is stopped; resume starts it fresh)", .{ id, self.launchDiag() });
            return error.EgressProxyFailed;
        };
        self.say("restart: {s}: egress proxy restored in its net namespace", .{id});
        return px;
    }

    /// Every pid in `g`'s cgroup.procs: the buffer grows until the list
    /// fits (up to 4M pids, the kernel's pid_max ceiling), never truncated.
    fn allProcs(self: *Modules, g: cgroup.Group) !struct { buf: []linux.pid_t, list: []linux.pid_t } {
        var cap: usize = 8192;
        while (true) : (cap *= 4) {
            const buf = try self.gpa.alloc(linux.pid_t, cap);
            const got = cgroup.procsTree(g, buf) catch {
                self.gpa.free(buf);
                return error.NetnsUnverifiable;
            };
            if (got.len < cap) return .{ .buf = buf, .list = got };
            self.gpa.free(buf);
            if (cap >= 4 * 1024 * 1024) return error.NetnsUnverifiable;
        }
    }

    fn stopAdoptedProxies(self: *Modules) void {
        var it = self.adopted.valueIterator();
        while (it.next()) |v| if (v.*) |px| {
            px.stop();
            v.* = null;
        };
    }

    /// Untrack a re-adopted instance (stopping its proxy). False: not adopted.
    /// The launch policy of a launch happening now (reload.launchRecord:
    /// spawn-time size and weight kept from an earlier record), saved as the
    /// instance's `launch-policy` so a later daemon re-adopting it knows.
    fn recordLaunch(self: *Modules, name: []const u8) reload_mod.LaunchHashes {
        const prev = self.readLaunchRecord(name, reload_mod.launchHashes(&self.cfg));
        const h = reload_mod.launchRecord(&self.cfg, prev);
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const text = reload_mod.encodeLaunch(ar.allocator(), h) catch return h;
        var d = self.st.openInstance(name) catch return h;
        defer d.close(self.io);
        store.fsutil.atomicWrite(self.io, d, launch_record, text) catch |e|
            self.say("instance {s}: cannot save its launch policy record: {s}", .{ name, @errorName(e) });
        return h;
    }

    /// The instance's `launch-policy` record; null = none (keys missing
    /// from it take `fallback`).
    fn readLaunchRecord(self: *Modules, name: []const u8, fallback: reload_mod.LaunchHashes) ?reload_mod.LaunchHashes {
        var d = self.st.openInstance(name) catch return null;
        defer d.close(self.io);
        var buf: [4096]u8 = undefined;
        const rc = linux.openat(d.handle, launch_record, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        const fd: i32 = @intCast(rc);
        defer fsx.closeFd(fd);
        const n = linux.read(fd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS) return null;
        return reload_mod.decodeLaunch(buf[0..n], fallback);
    }

    fn dropAdopted(self: *Modules, name: []const u8) bool {
        _ = self.adopt_h.remove(name);
        const kv = self.adopted.fetchRemove(name) orelse return false;
        net_mod.onStop(self, name);
        if (kv.value) |px| px.stop();
        return true;
    }

    /// Env for an exec into `p`: the defaults, plus the proxy variables
    /// when the instance has an egress proxy.
    fn execEnv(a: std.mem.Allocator, p: *const Proc) []const []const u8 {
        if (p.egress == null) return &exec_env_base;
        return std.mem.concat(a, []const u8, &.{ &exec_env_base, &egress.proxy_env }) catch &exec_env_base;
    }

    /// The daemon's launch spec for `argv` (env and cwd it gives every
    /// instance), allocated in `a`.
    fn defaultSpec(_: *Modules, a: std.mem.Allocator, name: []const u8, argv: []const []const u8) !LaunchSpec {
        const env = try a.alloc([]const u8, 3);
        env[0] = default_path;
        env[1] = "HOME=/workspace";
        env[2] = try std.fmt.allocPrint(a, "PELICAN_INSTANCE={s}", .{name});
        return .{ .argv = try dupeArgv(a, argv), .env = env, .cwd = "/workspace" };
    }

    /// Store the launch spec and owner in the instance's session blob
    /// (durable: the store fsyncs the checkpoint).
    fn persistSpec(self: *Modules, a: std.mem.Allocator, name: []const u8, ls: LaunchSpec, owner: u32) !void {
        if (self.fail_persist) return error.InjectedFailure;
        const ids = try self.instanceIds(name);
        const idn = self.idents.get(name);
        const blob = try std.json.Stringify.valueAlloc(a, SpecJson{ .pelican_launch = 1, .argv = ls.argv, .env = ls.env, .cwd = ls.cwd, .owner = owner, .host_uid = ids.uid, .host_gid = ids.gid, .net_fallback = if (self.net_fallback.contains(name)) true else null, .iid = if (idn) |d| d.iid else null, .project = if (idn) |d| (if (d.project.len > 0) d.project else null) else null }, .{ .emit_null_optional_fields = false });
        _ = try self.st.checkpoint(name, blob, null);
        const ia = try self.instAlloc(name);
        if (!self.host_ids.contains(name)) try self.host_ids.put(self.gpa, try ia.dupe(u8, name), ids) else self.host_ids.getPtr(name).?.* = ids;
    }

    /// Every fresh launch: the launch record must name who this launch runs
    /// as (re-adopt verifies it, `write` hands files to it). A record from
    /// an older identity (security.sandbox_user changed, then a resume) is
    /// rewritten, durably, before the program runs.
    pub fn refreshLaunchRecord(self: *Modules, a: std.mem.Allocator, name: []const u8, ls: LaunchSpec) !void {
        const ids = try self.instanceIds(name);
        if (self.host_ids.get(name)) |rec| if (rec.uid == ids.uid and rec.gid == ids.gid) return;
        try self.persistSpec(a, name, ls, self.owners.get(name) orelse linux.geteuid());
    }

    /// Light deny: the launch record says whether this launch runs in the
    /// host netns under the no-sockets fallback (rewritten, durably, before
    /// the program runs whenever that changes).
    fn recordNetFallback(self: *Modules, a: std.mem.Allocator, name: []const u8, ls: LaunchSpec, fallback: bool) !void {
        if (self.net_fallback.contains(name) == fallback) return;
        if (fallback) {
            const ia = try self.instAlloc(name);
            try self.net_fallback.put(self.gpa, try ia.dupe(u8, name), {});
        } else _ = self.net_fallback.remove(name);
        try self.persistSpec(a, name, ls, self.owners.get(name) orelse linux.geteuid());
    }

    /// The host uid/gid this daemon's launches run as: rootless, its own;
    /// root, the sandbox user (full and light); limits_only as root, 0.
    pub fn launchIdentity(self: *Modules) HostIds {
        const euid = linux.geteuid();
        if (euid != 0) return .{ .uid = euid, .gid = linux.getegid() };
        if (self.rung) |r| if (r != .limits_only) if (self.sandbox) |sb| return .{ .uid = sb.uid, .gid = sb.gid };
        return .{ .uid = 0, .gid = 0 };
    }

    /// Root crash recovery: re-adopt `id` only if its launch record names a
    /// nonzero host uid/gid and every process in its cgroup runs as exactly
    /// that, with no supplementary group. A legacy record (before the
    /// sandbox mapping) or a process we cannot read is refused.
    fn verifyAdoptable(self: *Modules, id: []const u8, g: cgroup.Group) !void {
        const want = self.host_ids.get(id) orelse {
            self.say("restart: {s}: launch record has no host identity (launched before the sandbox mapping, may run as host root)", .{id});
            return error.LegacyLaunchRecord;
        };
        if (want.uid == 0 or want.gid == 0) {
            self.say("restart: {s}: launch record says it runs as host uid {d} gid {d}", .{ id, want.uid, want.gid });
            return error.RunsAsHostRoot;
        }
        // Every member (the list grows to fit, never truncated).
        const got = self.allProcs(g) catch return error.IdentityUnverifiable;
        defer self.gpa.free(got.buf);
        const pids = got.list;
        const sbuf = try self.gpa.alloc(u8, 16384);
        defer self.gpa.free(sbuf);
        var bad: linux.pid_t = 0;
        switch (verifyMembers(pids, g, cgroup.memberSet(got.list), want, sbuf, &bad)) {
            .ok => {},
            .mismatch => {
                self.say("restart: {s}: pid {d} does not run as host uid {d} gid {d} without groups", .{ id, bad, want.uid, want.gid });
                return error.IdentityMismatch;
            },
            .unreadable => {
                self.say("restart: {s}: cannot verify pid {d} (/proc/{d}/status or its cgroup unreadable)", .{ id, bad, bad });
                return error.IdentityUnverifiable;
            },
        }
    }

    /// Load every instance's persisted launch spec and owner (restart).
    fn loadSpecs(self: *Modules) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const ids = self.st.reg.list(ar.allocator()) catch return;
        for (ids) |id| {
            const blob = self.st.readSession(self.gpa, id) catch continue;
            defer self.gpa.free(blob);
            const ia = self.instAlloc(id) catch continue;
            const d = decodeSpec(ia, blob) orelse {
                if (blob.len > 0) self.say("restart: {s}: session blob is not a launch spec; resume starts it without a program", .{id});
                continue;
            };
            const key = ia.dupe(u8, id) catch continue;
            if (d.spec.argv.len > 0) self.specs.put(self.gpa, key, d.spec) catch {};
            if (d.owner) |o| self.owners.put(self.gpa, key, o) catch {};
            if (d.host) |h| self.host_ids.put(self.gpa, key, h) catch {};
            if (d.net_fallback) self.net_fallback.put(self.gpa, key, {}) catch {};
            if (d.iid.len > 0) self.idents.put(self.gpa, key, .{ .iid = d.iid, .project = d.project }) catch {};
        }
    }

    /// Ids the store marks running (active/idle/awaiting), in `a`.
    fn liveIds(self: *Modules, a: std.mem.Allocator) []const []const u8 {
        const ids = self.st.reg.list(a) catch return &.{};
        var out: std.ArrayList([]const u8) = .empty;
        for (ids) |id| {
            const meta = self.st.get(id) catch continue;
            switch (meta.state) {
                .active, .idle, .awaiting => out.append(a, id) catch {},
                // dx-env: an agent instance (no program; often never
                // leaves `created`) may hold services and their anchor:
                // readoptAgentGroup decides (it kills what it cannot keep).
                .created => if (self.isAgentInstance(id)) out.append(a, id) catch {},
                else => {},
            }
        }
        return out.items;
    }

    /// An `--agent` instance (agent.json present): it runs no program;
    /// between turns its cgroup is empty, which is its normal idle state.
    /// A scheduled turn for the server to queue on its next tick (bounded:
    /// one per instance at a time, at most 256 waiting).
    pub fn queueScheduledTurn(self: *Modules, name: []const u8, prompt: []const u8) void {
        for (self.sched_turns.items) |t| if (std.mem.eql(u8, t.name, name)) return;
        if (self.sched_turns.items.len >= 256) return;
        const nm = self.gpa.dupe(u8, name) catch return;
        const pr = self.gpa.dupe(u8, prompt) catch {
            self.gpa.free(nm);
            return;
        };
        self.sched_turns.append(self.gpa, .{ .name = nm, .prompt = pr }) catch {
            self.gpa.free(nm);
            self.gpa.free(pr);
        };
    }

    fn takeSchedTurnsVt(p: *anyopaque, a: std.mem.Allocator) []const be.SchedTurn {
        const self = me(p);
        if (self.sched_turns.items.len == 0) return &.{};
        const out = a.alloc(be.SchedTurn, self.sched_turns.items.len) catch return &.{};
        for (self.sched_turns.items, out) |t, *o| {
            o.* = .{ .name = a.dupe(u8, t.name) catch "", .prompt = a.dupe(u8, t.prompt) catch "" };
            self.gpa.free(t.name);
            self.gpa.free(t.prompt);
        }
        self.sched_turns.clearRetainingCapacity();
        return out;
    }

    pub fn isAgentInstance(self: *Modules, id: []const u8) bool {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        return turn_mod.readMeta(self, ar.allocator(), id) != null;
    }

    /// Restart (jf2-turn): an agent instance's cgroup. Anything in it is a
    /// turn that was running when the daemon died (the CLI and its tools):
    /// killed (cgroup.kill), never adopted as the instance's program, and
    /// recorded as a failed turn (settleAfterRestart publishes it). The
    /// emptied group stays tracked: the instance is idle and turn-ready.
    /// False = its leftovers could not be killed (startup refuses).
    fn settleAgentGroup(self: *Modules, tree: cgroup.Tree, id: []const u8, g: cgroup.Group) bool {
        if (cgroup.isPopulated(g) catch true) {
            cgroup.killAll(g) catch {};
            var waited: u32 = 0;
            while (waited < 5000 and (cgroup.isPopulated(g) catch true)) : (waited += 20) {
                const ts: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
                _ = linux.nanosleep(&ts, null);
                if (waited % 500 == 0) cgroup.killAll(g) catch {};
            }
            if (cgroup.isPopulated(g) catch true) {
                self.say("restart: agent instance {s}: the turn left running by the previous daemon could not be killed", .{id});
                var gg = g;
                gg.close();
                return false;
            }
            self.say("restart: agent instance {s}: killed the turn left running by the previous daemon", .{id});
            const ia = self.instAlloc(id) catch null;
            if (ia) |x| self.agent_orphans.put(self.gpa, x.dupe(u8, id) catch id, {}) catch {};
        }
        self.trackGroup(id, g) catch {
            tree.removeInstance(g, 5000) catch {
                var gg = g;
                gg.close();
                return false;
            };
            var gg = g;
            gg.close();
        };
        return true;
    }

    /// Restart (dx-env): an agent instance whose namespace anchor and
    /// services the previous daemon left running keeps them: a turn or
    /// exec it left is killed (recorded as a failed turn), each service is
    /// re-adopted by its launch record (proc.readopt), and the instance is
    /// re-adopted like a program (identity verified as root: adopt). No
    /// anchor, no service, or a failed check: settleAgentGroup (all killed).
    fn readoptAgentGroup(self: *Modules, tree: cgroup.Tree, id: []const u8, g: cgroup.Group) bool {
        const anchor_up = blk: {
            const fd = cgroup.fs.openDir(g.fd, cgroup.anchor_leaf) catch break :blk false;
            defer fsx.closeFd(fd);
            break :blk cgroup.isPopulated(.{ .path = "", .fd = fd }) catch false;
        };
        if (!anchor_up or !cgroup.leavesPopulated(g.fd, cgroup.proc_prefix)) return self.settleAgentGroup(tree, id, g);
        if (cgroup.leavesPopulated(g.fd, cgroup.turn_prefix)) {
            self.say("restart: agent instance {s}: killed the turn left running by the previous daemon", .{id});
            const ia = self.instAlloc(id) catch null;
            if (ia) |x| self.agent_orphans.put(self.gpa, x.dupe(u8, id) catch id, {}) catch {};
        }
        for ([_][]const u8{ cgroup.turn_prefix, cgroup.exec_prefix, cgroup.legacy_exec_prefix }) |pfx| cgroup.killLeaves(g.fd, pfx);
        var waited: u32 = 0;
        while (waited < 2000 and (cgroup.leavesPopulated(g.fd, cgroup.turn_prefix) or cgroup.leavesPopulated(g.fd, cgroup.exec_prefix))) : (waited += 20) {
            const ts: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
        }
        if (proc_mod.readopt(self, id, g.fd) == 0) return self.settleAgentGroup(tree, id, g);
        self.adopt(id, g) catch |e| {
            self.say("restart: agent instance {s}: its services cannot be re-adopted ({s}); killing them", .{ id, @errorName(e) });
            proc_mod.stopInstance(self, id);
            return self.settleAgentGroup(tree, id, g);
        };
        return true;
    }

    /// Restart: `<id>.agent.result {ok:false, error:"daemon restarted"}`
    /// for a turn that was running when the daemon died (journaled, so a
    /// client that reconnects can see what became of it).
    fn publishOrphanTurn(self: *Modules, id: []const u8) void {
        const oa = self.out_arena.allocator();
        var o = protocol.Obj.init(oa);
        o.str(oa, "instance", oa.dupe(u8, id) catch return) catch return;
        o.boolean(oa, "ok", false) catch return;
        o.str(oa, "error", "daemon restarted") catch return;
        o.str(oa, "message", "the daemon stopped while this turn was running; its process tree was killed at the next start and nothing of the turn was saved; send the turn again") catch return;
        const topic = std.fmt.allocPrint(oa, "{s}.agent.result", .{id}) catch return;
        self.say("restart: agent instance {s}: its interrupted turn is recorded as failed ({s})", .{ id, topic });
        // Journaled here (its seq known): the marker says "result <seq>"
        // and goes once that is durable, so a second crash never records
        // the turn twice.
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const r = self.emitCore(ar.allocator(), topic, "pelican", o.value(), null);
        if (r.err != null or r.seq == 0) {
            self.say("restart: agent instance {s}: the failed-turn event could not be journaled; kept for the next start", .{id});
            return;
        }
        self.out.append(self.gpa, .{ .topic = topic, .source = "pelican", .seq = r.seq, .payload = o.value(), .owner = self.owners.get(id) }) catch {};
        // last_result first: once turn.running records the seq, a restart
        // must find this result saved (jf2-chaos2).
        turn_mod.saveLastResult(self, id, o.value(), loop_mod.wallMs());
        turn_mod.resultRecorded(self, id, r.seq);
    }

    /// Track a re-adopted instance cgroup: its processes keep running.
    fn adopt(self: *Modules, id: []const u8, g: cgroup.Group) !void {
        const meta = try self.st.get(id);
        if (!(cgroup.isPopulated(g) catch false)) return error.Empty;
        if (linux.geteuid() == 0) try self.verifyAdoptable(id, g);
        var ns_fd: i32 = -1;
        defer if (ns_fd >= 0) fsx.closeFd(ns_fd);
        const px = try self.adoptNetworkNs(id, g, &ns_fd);
        errdefer if (px) |e| e.stop();
        try self.trackGroup(id, g);
        const ia = try self.instAlloc(id);
        const key = try ia.dupe(u8, id);
        try self.adopted.put(self.gpa, key, px);
        // dx-net: forwards, project links and port forwards come back in
        // the verified namespace (never through a pid again).
        if (ns_fd >= 0) {
            net_mod.onStartFd(self, id, ns_fd);
            ns_fd = -1; // taken over
        }
        // What it was launched with, from its record (else this daemon's
        // start values: a launch by an older build).
        const fb = reload_mod.launchHashes(&self.cfg);
        self.adopt_h.put(self.gpa, key, self.readLaunchRecord(id, fb) orelse fb) catch {};
        self.say("restart: re-adopted running instance {s} (state {s}); exec needs a fresh launch (hibernate, then resume)", .{ id, @tagName(meta.state) });
    }

    /// Free the per-instance maps (init failure path).
    fn dropRuntimeMaps(self: *Modules) void {
        self.specs.deinit(self.gpa);
        self.owners.deinit(self.gpa);
        self.idents.deinit(self.gpa);
        self.host_ids.deinit(self.gpa);
        self.prof.deinit(self.gpa);
        self.lc.deinit(self.gpa);
        self.gc.deinit(self.gpa);
        self.net_fallback.deinit(self.gpa);
        self.cg_info.deinit(self.gpa);
        self.stopAdoptedProxies();
        self.adopted.deinit(self.gpa);
        self.adopt_h.deinit(self.gpa);
        self.hib_after.deinit(self.gpa);
        self.anchor_idle_since.deinit(self.gpa);
        self.agent_orphans.deinit(self.gpa);
        turn_mod.deinitPending(self);
        self.last_oom.deinit(self.gpa);
        var mit = self.inst_mem.valueIterator();
        while (mit.next()) |ar| {
            ar.*.deinit();
            self.gpa.destroy(ar.*);
        }
        self.inst_mem.deinit(self.gpa);
    }

    /// Restart: an instance whose spawn never completed (the daemon died
    /// before answering it; spawn.incomplete still there) is removed, so
    /// its name is free again. One whose program was re-adopted runs on:
    /// only its marker goes. true = rolled back.
    fn rollbackIncompleteSpawn(self: *Modules, id: []const u8) bool {
        if (!turn_mod.hasMarker(self, id, spawn_incomplete_file)) return false;
        if (self.adopted.contains(id)) {
            // Its program runs: the spawn counts as done. The marker must
            // go durably (unlink + directory fsync), or a later start
            // would roll back a working instance; if it cannot, the
            // instance stays adopted and is never deleted for it.
            if (!turn_mod.setMarkerDurable(self, id, spawn_incomplete_file, false))
                self.say("restart: instance {s}: its spawn was interrupted after its program started; kept (re-adopted), but its spawn.incomplete marker could not be removed durably; remove instances/{s}/spawn.incomplete beneath the data dir by hand", .{ id, id })
            else
                self.say("restart: instance {s}: its spawn was interrupted after its program started; kept (re-adopted)", .{id});
            return false;
        }
        if (!self.dropGroup(id)) {
            self.markBroken(id, "its cgroup cannot be removed");
            return true;
        }
        _ = self.st.destroy(id, .{ .processes_stopped = true }) catch |e| {
            self.markBroken(id, @errorName(e));
            return true;
        };
        self.forget(id);
        self.say("restart: instance {s}: its spawn was interrupted before it completed (daemon killed); rolled back, the name is free", .{id});
        return true;
    }

    /// An interrupted spawn that could not be rolled back: the instance is
    /// refused (brokenRefusal) until destroyed, never used half-made.
    fn markBroken(self: *Modules, id: []const u8, why: []const u8) void {
        self.say("restart: instance {s}: its spawn was interrupted and rolling it back failed ({s}); marked broken: every request but destroy is refused", .{ id, why });
        if (self.broken.contains(id)) return;
        const k = self.gpa.dupe(u8, id) catch return;
        self.broken.put(self.gpa, k, {}) catch self.gpa.free(k);
    }

    /// The refusal for a request on a broken instance (markBroken); null =
    /// not broken.
    fn brokenRefusal(self: *Modules, a: std.mem.Allocator, name: []const u8) ?protocol.ErrorBody {
        // p6-store: an offload transfer holds the instance's trees.
        if (offload_mod.transferring(self, name)) return .{ .code = protocol.code.busy, .message = offload_mod.busyMessage(a, name) };
        if (!self.broken.contains(name)) return null;
        return .{ .code = protocol.code.invalid_state, .message = std.fmt.allocPrint(a, "instance {s} is broken: its spawn was interrupted (daemon killed) and could not be rolled back at startup (see the daemon log); only `pelican destroy {s}` is accepted", .{ name, name }) catch "instance is broken (interrupted spawn not rolled back); only destroy is accepted" };
    }

    /// Instances left live by a previous run that were not re-adopted have
    /// no process now: marked hibernated (a resume relaunches them).
    fn settleAfterRestart(self: *Modules) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const ids = self.st.reg.list(ar.allocator()) catch return;
        for (ids) |id| {
            if (self.rollbackIncompleteSpawn(id)) continue;
            const meta = self.st.get(id) catch continue;
            if (self.adopted.contains(id) and !self.isAgentInstance(id)) continue;
            // Agent instances run no program: idle between turns is their
            // normal state, kept as is (turn-ready, no resume needed). A
            // turn the previous daemon left running was killed above
            // (cgroup.kill, or its pid record); it is recorded as failed.
            if (self.isAgentInstance(id)) {
                switch (turn_mod.turnMarkerState(self, id)) {
                    // Its result was journaled before the daemon died: never
                    // contradicted by a "daemon restarted" one.
                    .recorded => _ = turn_mod.setMarker(self, id, turn_mod.turn_running_file, false),
                    .running => self.publishOrphanTurn(id),
                    .none => if (self.agent_orphans.contains(id)) self.publishOrphanTurn(id),
                }
                if (meta.state == .created) _ = self.st.resumeInstance(ar.allocator(), id) catch |e|
                    self.say("restart: settle created agent instance {s}: {s}", .{ id, @errorName(e) });
                continue;
            }
            switch (meta.state) {
                .active, .idle, .awaiting => _ = self.st.evict(id, null) catch |e|
                    self.say("restart: evict {s}: {s}", .{ id, @errorName(e) }),
                // Never started: the daemon died mid-spawn, or it was queued
                // by the governor (the queue does not survive a restart).
                // Hibernated like the rest, so a resume launches the saved
                // program (spec persisted before launch) instead of the
                // record staying `created` forever.
                .created => {
                    _ = self.st.resumeInstance(ar.allocator(), id) catch |e| {
                        self.say("restart: settle created {s}: {s}", .{ id, @errorName(e) });
                        continue;
                    };
                    _ = self.st.evict(id, null) catch |e| {
                        self.say("restart: settle created {s}: {s}", .{ id, @errorName(e) });
                        continue;
                    };
                    self.say("restart: {s} never started (spawn interrupted or queued); hibernated, resume launches it", .{id});
                },
                else => {},
            }
        }
        self.agent_orphans.clearAndFree(self.gpa);
    }

    pub fn isAdmin(uid: u32) bool {
        return uid == 0 or uid == linux.geteuid();
    }

    /// Has live processes we track: launched by us, or re-adopted.
    pub fn running(self: *Modules, name: []const u8) bool {
        return self.procs.contains(name) or self.adopted.contains(name);
    }

    /// Its program runs (launched or re-adopted); the namespace anchor of
    /// an instance without a program is not one.
    pub fn programRunning(self: *Modules, name: []const u8) bool {
        if (self.procs.get(name)) |p| return !p.anchor;
        return self.adopted.contains(name) and self.hasProgram(name);
    }

    /// dx-lifecycle × dx-env: work that keeps an instance from being idle
    /// besides its program: a turn, a named process (a dev server), or an
    /// exec. The park ladder still freezes such an instance; idle
    /// hibernation and idle eviction leave it alone.
    pub fn envBusy(self: *Modules, name: []const u8) bool {
        if (self.turns.map.contains(name)) return true;
        if (proc_mod.liveCount(self, name) > 0) return true;
        if (self.groupFor(name)) |g| return cgroup.leavesPopulated(g.fd, cgroup.exec_prefix);
        if (self.procs.getPtr(name)) |p| if (p.anchor) return !self.anchorIdle(name, p);
        return false;
    }

    pub fn groupFor(self: *Modules, name: []const u8) ?*cgroup.Group {
        return self.groups.getPtr(name);
    }

    /// The allocator for instance `name`'s long-lived data; freed by `forget`.
    fn instAlloc(self: *Modules, name: []const u8) error{OutOfMemory}!std.mem.Allocator {
        if (self.inst_mem.get(name)) |ar| return ar.allocator();
        const ar = try self.gpa.create(std.heap.ArenaAllocator);
        ar.* = .init(self.gpa);
        errdefer {
            ar.deinit();
            self.gpa.destroy(ar);
        }
        const key = try ar.allocator().dupe(u8, name);
        try self.inst_mem.put(self.gpa, key, ar);
        return ar.allocator();
    }

    /// Drop every record of a destroyed instance and free its memory. Its
    /// process and cgroup must already be gone.
    fn forget(self: *Modules, name: []const u8) void {
        if (self.pendingIndex(name)) |i| fsx.closeFd(self.pending.orderedRemove(i).stdin_fd);
        _ = self.specs.remove(name);
        _ = self.owners.remove(name);
        _ = self.idents.remove(name);
        _ = self.host_ids.remove(name); // frees its pool slot
        _ = self.prof.remove(name);
        _ = self.net_fallback.remove(name);
        _ = self.cg_info.remove(name);
        _ = self.limit_fails.remove(name);
        _ = self.dropAdopted(name);
        _ = self.hib_after.remove(name);
        _ = self.anchor_idle_since.remove(name);
        _ = self.last_oom.remove(name);
        _ = self.activity.remove(name);
        _ = self.warnings.remove(name);
        _ = self.failed.remove(name);
        if (self.broken.fetchRemove(name)) |kv| self.gpa.free(kv.key);
        self.stor.forget(name);
        park_mod.drop(self, name);
        std.debug.assert(!self.procs.contains(name) and !self.groups.contains(name));
        const kv = self.inst_mem.fetchRemove(name) orelse return;
        kv.value.deinit();
        self.gpa.destroy(kv.value);
    }

    pub fn ensureGroup(self: *Modules, name: []const u8) !?*cgroup.Group {
        if (self.groups.getPtr(name)) |g| return g;
        const t = self.tree orelse return null;
        const ia = try self.instAlloc(name);
        var g = t.createInstance(ia, name) catch |e| blk: {
            // An empty i-<id> left by a daemon killed mid-create: reclaim
            // it (the store row is ours) and create it afresh.
            if (e != error.NotOwned) return e;
            const leaf = try std.fmt.allocPrint(ia, "i-{s}", .{name});
            if (!self.reclaimStray(t, leaf)) return e;
            break :blk try t.createInstance(ia, name);
        };
        // OOM kills the whole instance, never half of it. Required when
        // the memory controller offers it.
        cgroup.fs.write(g.fd, "memory.oom.group", "1") catch |e| if (cgroup.fs.exists(g.fd, "memory.oom.group")) {
            self.say("cgroup: {s}: memory.oom.group: {s}; instance refused", .{ g.path, @errorName(e) });
            t.removeInstance(g, 1000) catch {};
            g.close();
            return e;
        };
        errdefer {
            t.removeInstance(g, 1000) catch {};
            g.close();
        }
        try self.trackGroup(name, g);
        return self.groups.getPtr(name);
    }

    /// `leaf` = "i-<id>" under our base that is not provably ours: removed
    /// when the store has a row for <id> and the group is empty (no
    /// process, no child; see cgroup.Tree.reclaimEmpty). True = removed.
    fn reclaimStray(self: *Modules, t: cgroup.Tree, leaf: []const u8) bool {
        if (!std.mem.startsWith(u8, leaf, "i-")) return false;
        const id = leaf[2..];
        _ = self.st.get(id) catch return false;
        const gone = t.reclaimEmpty(id) catch |e| {
            self.say("cgroup: {s}/{s}: reclaim failed: {s}", .{ t.base.path, leaf, @errorName(e) });
            return false;
        };
        if (gone) self.say("cgroup: removed empty {s}/{s} left by an interrupted create", .{ t.base.path, leaf });
        return gone;
    }

    /// Track a new (or re-adopted) instance cgroup under a fresh generation.
    pub fn trackGroup(self: *Modules, name: []const u8, g: cgroup.Group) !void {
        const ia = try self.instAlloc(name);
        const key = try ia.dupe(u8, name);
        try self.cg_info.ensureUnusedCapacity(self.gpa, 1);
        try self.groups.put(self.gpa, key, g);
        self.cg_gen_next += 1;
        const gop = self.cg_info.getOrPutAssumeCapacity(key);
        gop.value_ptr.* = .{ .gen = self.cg_gen_next, .oom_kill = 0, .oom_reported = if (cgroup.stats(g)) |st| st.events_oom_kill else |_| 0 };
    }

    /// Kill and remove the instance cgroup. On failure the group stays
    /// tracked (and the instance recorded) so a later destroy retries;
    /// returns false then.
    fn dropGroup(self: *Modules, name: []const u8) bool {
        const g = self.groups.getPtr(name) orelse return true;
        // The governor needs the last OOM count of this generation: read
        // right before the cgroup goes (an evicted row reports it).
        if (cgroup.stats(g.*)) |s| {
            if (self.cg_info.getPtr(name)) |ci| ci.oom_kill = s.events_oom_kill;
        } else |_| {}
        if (self.fail_remove) {
            self.say("cgroup: remove {s}: InjectedFailure; kept for retry", .{g.path});
            return false;
        }
        if (self.tree) |t| t.removeInstance(g.*, 5000) catch |e| {
            self.say("cgroup: remove {s}: {s}; kept for retry", .{ g.path, @errorName(e) });
            return false;
        };
        var gv = g.*;
        _ = self.groups.remove(name);
        gv.close();
        park_mod.drop(self, name);
        return true;
    }

    fn row(self: *Modules, a: std.mem.Allocator, meta: *const instance.Metadata) be.InstanceRow {
        var r = self.rowBase(a, meta);
        if (self.profileOf(r.name)) |pr| r.profile = a.dupe(u8, pr.profile) catch "";
        if (lifecycle_mod.policyOf(self, r.name)) |pol| {
            r.lifecycle = a.dupe(u8, pol.name) catch "";
            r.lifecycle_mode = @tagName(pol.mode);
            r.auto_resume = pol.autoResume(self.cfg.limits.auto_wake);
            if (lifecycle_mod.next(self, r.name)) |nx| {
                r.next_transition = nx.what;
                r.next_transition_ms = nx.at_ms;
            }
        }
        if (self.idents.get(r.name)) |d| {
            r.iid = a.dupe(u8, d.iid) catch "";
            r.project = a.dupe(u8, d.project) catch "";
        }
        const ck = checkpoint_mod.countFor(self, a, r.name);
        r.checkpoints = ck.n;
        r.checkpoint_bytes = ck.bytes;
        // a2-creds: agent kind + gateway usage; a codex ChatGPT login warns.
        // dx-env: processes, sessions, anchor.
        r.procs = @intCast(proc_mod.liveCount(self, r.name));
        r.sessions = @intCast(session_mod.list(self, a, r.name).len);
        if (self.holderInfo(r.name)) |h| r.anchor = h.anchor;
        if (turn_mod.readMeta(self, a, r.name)) |am| {
            r.agent = am.kind;
            r.agent_turn = turn_mod.turnState(self, r.name);
            r.agent_requests = am.usage_requests;
            r.agent_input_tokens = am.usage_input_tokens;
            r.agent_output_tokens = am.usage_output_tokens;
            r.agent_day_tokens = session_mod.instDayTokens(self, a, r.name, turn_mod.utcDay());
            r.agent_max_tokens_per_day = self.cfg.agents.max_tokens_per_day;
            const ag = self.cfg.agents;
            if (std.mem.eql(u8, am.kind, "codex") and ag.@"creds.codex_auth_json_file".len > 0 and ag.@"creds.openai_api_key_file".len == 0) {
                const w = "agents.creds.codex_auth_json_file: the ChatGPT login is copied into this instance's agent home; the instance can read it (use openai_api_key_file for the credential gateway)";
                r.warning = if (r.warning.len > 0) (std.fmt.allocPrint(a, "{s}; {s}", .{ r.warning, w }) catch w) else w;
            }
            // d5-mcp: a remote MCP server the network policy blocks.
            var why: []const u8 = "";
            const kind = agents_mod.Kind.parse(am.kind) orelse .claude;
            const w: []const u8 = if (turn_mod.nativeFor(self, a, kind, am, true, &why)) |nat|
                turn_mod.remoteMcpWarning(self, a, nat.mcp)
            else |e| switch (e) {
                error.InvalidSpec => std.fmt.allocPrint(a, "agent config: {s} (turns are refused)", .{why}) catch why,
                error.OutOfMemory => "",
            };
            if (w.len > 0) r.warning = if (r.warning.len > 0) (std.fmt.allocPrint(a, "{s}; {s}", .{ r.warning, w }) catch w) else w;
        }
        return r;
    }

    fn rowBase(self: *Modules, a: std.mem.Allocator, meta: *const instance.Metadata) be.InstanceRow {
        const name = meta.idSlice();
        var cur: u64 = 0;
        var cpu_usec: u64 = 0;
        if (self.groupFor(name)) |g| {
            // The tick sampled it moments ago: no second read per row.
            const act = self.activity.get(name);
            if (act != null and act.?.has_mem and loop_mod.wallMs() - act.?.at_ms <= activity_fresh_ms) {
                cur = act.?.mem;
                cpu_usec = act.?.cpu_usec;
            } else {
                cur = cgroup.memoryCurrent(self.io, g.*) catch 0;
                var cb: [1024]u8 = undefined;
                if (cgroup.fs.read(g.fd, "cpu.stat", &cb)) |cs| cpu_usec = keyedU64(cs, "usage_usec") orelse 0 else |_| {}
            }
        }
        var state: []const u8 = @tagName(meta.state);
        for (self.pending.items) |p| if (std.mem.eql(u8, p.name, name)) {
            state = "queued";
        };
        if (self.failed.contains(name)) state = "launch_failed";
        if (park_mod.stateWord(self, name)) |w| state = w;
        const si = self.stor.get(name);
        const w0: []const u8 = if (self.warnings.get(name)) |w| (a.dupe(u8, w) catch "") else "";
        const warning: []const u8 = if (self.legacySharedUid(name)) |h|
            std.fmt.allocPrint(a, "{s}{s}" ++ legacy_uid_note ++ " (runs as host uid {d} gid {d}, shared with other instances)", .{ w0, if (w0.len > 0) "; " else "", h.uid, h.gid }) catch w0
        else
            w0;
        const oom = self.last_oom.get(name);
        return .{
            .warning = warning,
            .last_exit = if (oom != null) "oom" else "",
            .last_exit_ms = if (oom) |e| e.at_ms else 0,
            .last_exit_message = if (oom) |e| oomMessage(a, e) else "",
            .name = a.dupe(u8, name) catch name,
            .state = state,
            .image = a.dupe(u8, meta.image[0..meta.image_len]) catch "",
            .memory_current = cur,
            .memory_max = meta.memory_max,
            .last_active_ms = meta.last_active_ms,
            .has_program = self.hasProgram(name),
            .storage_used = if (si) |i| i.used else 0,
            .storage_max = self.storageLimitFor(name),
            .storage_mode = if (si) |i| (if (i.projid != 0) "hard" else "soft") else @tagName(self.stor.mode),
            .storage_scanned_ms = if (si) |i| i.scanned_ms else 0,
            .storage_exceeded = if (si) |i| storage.stops(i) or i.exceeded else false,
            .storage_inodes = if (si) |i| i.inodes else 0,
            .storage_reason = if (si) |i| (if (i.host_over and !i.exceeded) "host.storage exceeded" else if (i.exceeded) reasonText(a, i) else "") else "",
            .storage_action = if (si) |i| (if (i.evicted) "evicted" else if (i.frozen) "frozen" else if (storage.stops(i)) "refused" else "") else "",
            .cpu_usec = cpu_usec,
            .park = park_mod.stateWord(self, name) orelse "",
            .offload = if (offload_mod.transferring(self, name)) "transferring" else if (offload_mod.isOffloaded(self, name)) "offloaded" else "",
            .offload_bytes = if (offload_mod.readMarker(self, a, name)) |mk| mk.archive else 0,
            .offload_backend = if (offload_mod.readMarker(self, a, name)) |mk| mk.backend else "",
            .swap_bytes = if (self.park.holds(name)) (if (self.groupFor(name)) |g| cgroup.park.swapCurrent(g.*) else 0) else 0,
        };
    }

    pub fn hasProgram(self: *Modules, name: []const u8) bool {
        const ls = self.specs.get(name) orelse return false;
        return ls.argv.len > 0;
    }

    fn hasProgramVt(p: *anyopaque, name: []const u8) ?bool {
        const self = me(p);
        _ = self.st.get(name) catch return null;
        return self.hasProgram(name);
    }

    // ---- governor ----

    /// The governor's guaranteed memory for an instance: instance.memory_min,
    /// raised while a turn runs to the reservation that turn was admitted
    /// with (stored on it, never repriced by later learning or by its own
    /// growth: jf2-mem grows `reserve`, not this floor). Admission
    /// checks that the floors fit the governor's pool (`floorsInUse`,
    /// `floorPool`); without the floor the elastic split could hand a
    /// claude turn (~115 MiB) a fair share like 67 MiB as memory.high, and
    /// with no swap it stalls in reclaim for tens of seconds (a2-e2e).
    fn turnFloor(self: *Modules, id: []const u8) u64 {
        const base_min = if (self.profileOf(id)) |r| r.memory_min else self.cfg.instance.memory_min;
        const lv = self.adm.live.get(id) orelse return base_min;
        return @max(base_min, lv.floor);
    }

    // ---- profiles (dx-profiles, profiles.zig) ----

    /// The instance's launch record; null = no profile (the [instance]
    /// values apply, live, as in v0.2). Read from its directory once; a
    /// record's size and weight override the stored ones (a reload may have
    /// changed them since the spawn).
    pub fn profileOf(self: *Modules, name: []const u8) ?profiles.Resolved {
        if (self.prof.get(name)) |r| return r;
        _ = self.st.get(name) catch return null;
        const ia = self.instAlloc(name) catch return null;
        const rec = profiles.readRecord(ia, self.data_fd, name);
        const key = ia.dupe(u8, name) catch return null;
        self.prof.put(self.gpa, key, rec) catch return null;
        if (rec) |r| if (self.st.get(name)) |meta| {
            meta.memory_max = r.memory_max;
            meta.cpu_weight = r.cpu_weight;
        } else |_| {};
        return rec;
    }

    /// `profileOf` for an instance cgroup (".../i-<id>").
    fn profileOfGroup(self: *Modules, g: cgroup.Group) ?profiles.Resolved {
        const base = std.fs.path.basename(g.path);
        if (!std.mem.startsWith(u8, base, "i-")) return null;
        return self.profileOf(base[2..]);
    }

    /// Sum of memory_min over resident instances whose profile says
    /// hibernate = false (the governor never evicts them).
    fn pinnedFloors(self: *Modules, a: std.mem.Allocator) u64 {
        const snap = self.snapshot(a, null) catch return std.math.maxInt(u64);
        var sum: u64 = 0;
        for (snap.instances) |i| if (i.pinned and i.state != .evicted) {
            sum +|= i.memory_min;
        };
        return sum;
    }

    /// Reload: re-resolve every recorded profile against the new config and
    /// apply what changed. memory/cpu/pids/swap/storage and hibernate are
    /// live (the record and the cgroup files now, memory.max by the plan the
    /// reload runs next); lifecycle and network take effect at the next
    /// launch. Returns a note for the reload's answer ("" = nothing changed).
    fn profilesReload(self: *Modules, a: std.mem.Allocator) []const u8 {
        const ids = self.st.reg.list(a) catch return "";
        var live: std.ArrayList(u8) = .empty;
        var later: std.ArrayList(u8) = .empty;
        var kept: std.ArrayList(u8) = .empty;
        for (ids) |id| {
            const old = self.profileOf(id) orelse continue;
            const new0 = profiles.reresolve(&self.cfg, old) orelse {
                kept.print(a, "{s}{s} ({s})", .{ if (kept.items.len > 0) ", " else "", id, old.profile }) catch {};
                continue;
            };
            const d = profiles.diff(old, new0);
            if (!d.any()) continue;
            // Strings stay the instance's own (no per-reload copy unless changed).
            var new = new0;
            new.profile = old.profile;
            const ia = self.instAlloc(id) catch continue;
            new.lifecycle = if (d.lifecycle) (ia.dupe(u8, new0.lifecycle) catch continue) else old.lifecycle;
            new.network = if (d.network) (ia.dupe(u8, new0.network) catch continue) else old.network;
            profiles.writeRecord(a, self.data_fd, id, new) catch |e| {
                self.say("profiles: {s}: record not written: {s}; keeps its old values", .{ id, @errorName(e) });
                continue;
            };
            self.prof.getPtr(id).?.* = new;
            if (self.st.get(id)) |meta| {
                meta.memory_max = new.memory_max;
                meta.cpu_weight = new.cpu_weight;
                meta.pids_max = new.pids_max;
                meta.cpu_max_pct = @intFromFloat(@round(new.cpu_max * 100));
                meta.storage_max = new.storage_max;
            } else |_| {}
            if (self.groupFor(id)) |g| {
                var b: [64]u8 = undefined;
                if (g.ctl.cpu) {
                    cgroup.fs.write(g.fd, "cpu.weight", std.fmt.bufPrint(&b, "{d}", .{new.cpu_weight}) catch "100") catch |e| self.say("profiles: {s}: cpu.weight: {s}", .{ id, @errorName(e) });
                    const line = cgroup.fmtCpuMax(&b, if (new.cpu_max > 0) new.cpu_max else null, 100_000) catch "max 100000";
                    cgroup.fs.write(g.fd, "cpu.max", line) catch |e| self.say("profiles: {s}: cpu.max: {s}", .{ id, @errorName(e) });
                }
            }
            var nb: std.Io.Writer.Allocating = .init(a);
            d.names(&nb.writer) catch {};
            if (d.live()) live.print(a, "{s}{s} ({s})", .{ if (live.items.len > 0) ", " else "", id, nb.written() }) catch {};
            if (d.needsRestart()) later.print(a, "{s}{s}", .{ if (later.items.len > 0) ", " else "", id }) catch {};
        }
        var out: std.ArrayList(u8) = .empty;
        if (live.items.len > 0) out.print(a, "profiles applied live to: {s}", .{live.items}) catch {};
        if (later.items.len > 0) out.print(a, "{s}profile lifecycle/network changes take effect at the next launch (destroy + spawn) of: {s}", .{ if (out.items.len > 0) "; " else "", later.items }) catch {};
        if (kept.items.len > 0) out.print(a, "{s}profile no longer defined, instance keeps its recorded values: {s}", .{ if (out.items.len > 0) "; " else "", kept.items }) catch {};
        if (out.items.len > 0) self.say("config reload: {s}", .{out.items});
        return out.items;
    }

    /// The governor's pool for minimums: the pool, less parent_reserve in
    /// strict mode (what planImpl splits).
    pub fn floorPool(self: *Modules) u64 {
        const s = self.govSettings();
        const pool = self.budget().pool();
        return if (s.hard_limit_mode == .strict) pool -| s.parent_reserve else pool;
    }

    /// Sum of the memory_min the governor would guarantee now (every
    /// resident, live turns at their stored reservation). Exactly what the
    /// next plan's snapshot holds; on error the check fails closed.
    pub fn floorsInUse(self: *Modules, a: std.mem.Allocator) u64 {
        return self.governorLoad(a, "").floors;
    }

    pub const GovernorLoad = struct {
        /// Sum of memory_min of residents (`floorsInUse`).
        floors: u64,
        /// The same over residents that are not live turns (what stays with
        /// no turn live; admit.zeroLiveRoom).
        floors_other: u64 = 0,
        /// Residents counted against max_active.
        active: u32,
        /// `name` is one of them.
        resident: bool,
        /// Idle time (ms) of the resident the governor would evict first
        /// for a slot: its policy's eviction order over residents with no
        /// running exec; null = none.
        victim_idle_ms: ?u64 = null,
    };

    /// From one snapshot, what turn admission checks against the governor:
    /// its floors in use, the residents it counts against max_active,
    /// whether `name` is already one, and how long the first slot victim
    /// has been idle. On error it fails closed.
    pub fn governorLoad(self: *Modules, a: std.mem.Allocator, name: []const u8) GovernorLoad {
        const fail: GovernorLoad = .{ .floors = std.math.maxInt(u64), .floors_other = std.math.maxInt(u64), .active = std.math.maxInt(u32), .resident = false };
        const raw = self.snapshot(a, null) catch return fail;
        // dx-sched: reserved floors count, so turns never borrow into them.
        const snap = governor.applyFloors(a, &self.gov.policy, raw) catch return fail;
        var out: GovernorLoad = .{ .floors = 0, .active = 0, .resident = false };
        const pol = self.gov.policy;
        var victim: ?*const governor.Instance = null;
        for (snap.instances) |*i| {
            if (i.state == .evicted) continue;
            out.floors +|= i.memory_min;
            if (!self.adm.live.contains(i.id)) out.floors_other +|= i.memory_min;
            out.active +|= 1;
            if (std.mem.eql(u8, i.id, name)) out.resident = true;
            if (i.state == .running) continue;
            if (victim == null or pol.evictBefore(pol.ctx, i, victim.?, snap.now_ms)) victim = i;
        }
        if (victim) |v| out.victim_idle_ms = @intCast(@max(snap.now_ms - v.last_active_ms, 0));
        return out;
    }

    fn snapshot(self: *Modules, a: std.mem.Allocator, extra: ?governor.Request) !governor.Snapshot {
        const ids = try self.st.reg.list(a);
        var insts: std.ArrayList(governor.Instance) = .empty;
        for (ids) |id| {
            const meta = self.st.get(id) catch continue;
            // An agent instance has processes only during a turn: then it
            // is running (evicted last, never preempted with preemption
            // off). Checked before the state: an agent-only instance stays
            // `created` (no program ever ran), yet its turn's memory counts.
            const in_turn = meta.state != .evicted and meta.state != .destroyed and self.turns.map.contains(id);
            // Resume marks an instance `active` though no program runs in it:
            // like a fresh one it is governed only in a turn. As `idle` its
            // memory.high fell to its usage, and an exec or a live Claude
            // in it was throttled, then evicted.
            const st: governor.State = switch (meta.state) {
                .active, .idle => if (in_turn or self.programRunning(id)) .idle else continue,
                .awaiting => .awaiting,
                .evicted => .evicted,
                .created => if (in_turn) .running else continue,
                .destroyed => continue,
            };
            if (st != .evicted and !self.running(id) and !in_turn) continue;
            const rec = self.profileOf(id);
            var gi: governor.Instance = .{
                .pinned = if (rec) |r| !r.hibernate else false,
                .id = id,
                .state = if (in_turn) .running else if (st != .evicted and self.park.holds(id)) .frozen else st,
                .memory_min = @min(self.turnFloor(id), meta.memory_max),
                .memory_default = meta.memory_max,
                .memory_max = meta.memory_max,
                .cpu_weight = meta.cpu_weight,
                .priority = if (rec) |r| profilePriority(&self.cfg, r.profile) orelse meta.priority else meta.priority,
                .owner = self.owners.get(id),
                .profile = if (rec) |r| r.profile else "",
                .last_active_ms = meta.last_active_ms,
                .live_since_ms = if (in_turn) (if (self.adm.live.get(id)) |lv| lv.started_ms else 0) else null,
            };
            if (self.cg_info.get(id)) |ci| {
                // An evicted instance (cgroup gone) reports the last count
                // read before removal, under its old generation.
                gi.cgroup_gen = ci.gen;
                gi.oom_kill = ci.oom_kill;
            }
            if (self.groupFor(id)) |g| {
                // What is applied now, read back: a failed write last round
                // is planned from the real limits, not the intended ones.
                gi.memory_high = readMax(g.fd, "memory.high") orelse 0;
                gi.limit_max = readMax(g.fd, "memory.max") orelse 0;
            }
            if (self.groupFor(id)) |g| if (cgroup.stats(g.*)) |s| {
                gi.memory_current = s.memory_current;
                gi.memory_peak = s.memory_peak orelse 0;
                gi.memory_anon = s.anon;
                gi.memory_committed = s.committed;
                gi.oom_kill = s.events_oom_kill;
                gi.psi = .{ .some_avg10 = s.memory_pressure.some.avg10, .full_avg10 = s.memory_pressure.full.avg10 };
            } else |_| {};
            // Just woken (park.zig): planned at its live size, not the
            // parked one, and its swap-in pressure is not "busy" growth.
            // Park's own reclaim/read-back drives the parent PSI: no PSI-only
            // eviction of the instance it is parking or waking (read before
            // liveView clears its own PSI).
            gi.park_grace = gi.state != .evicted and park_mod.inGrace(self, id, loop_mod.wallMs(), gi.psi.some_avg10);
            if (!in_turn and gi.state != .evicted and park_mod.justWoken(self, id, loop_mod.wallMs())) park_mod.liveView(self, id, &gi);
            // dx-lifecycle: the one writer of tier/park/idle_evict.
            lifecycle_mod.annotate(self, &gi);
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
            // Read after the instance states. Instances live directly under
            // base, next to the daemon's runtime group: their parent charge
            // is base minus runtime; base (daemon included) is separate.
            // Committed memory (memory.current less clean page cache), as
            // turn admission counts it (jf2-admit2).
            const base_cur: ?u64 = cgroup.memoryCommitted(t.base) catch null;
            snap.base_memory_current = base_cur orelse 0;
            // base IS the instances' parent cgroup, read directly after the
            // instance states: its charge (instances, file cache reparented
            // from evicted ones, plus the daemon's runtime/ group) is a
            // direct, conservative reading (it over-counts by runtime/,
            // never under-counts). Without it the governor never credited
            // the bytes of evicted instances: every eviction stayed counted
            // as used until a restart, and after enough of them (an OOM
            // burst, idle evictions) admission queued `memory` forever.
            snap.parent_memory_current = base_cur;
            // The parent memory.max shrink lands on raw memory.current,
            // never committed: the kernel enforces memory.max on the raw
            // charge, and a limit under it that reclaim cannot reach (dirty
            // cache, slab) would OOM-kill instead.
            snap.parent_memory_raw = cgroup.memoryCurrent(self.io, t.base) catch null;
            // r181: a failed raw read must not fall back to the committed
            // figure for the shrink (nor for the live-turn overhead).
            snap.parent_raw_failed = snap.parent_memory_raw == null;
            snap.parent_memory_max = readMax(t.base.fd, "memory.max") orelse 0;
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
            .memory_min = @min(p.memory_min orelse self.cfg.instance.memory_min, p.mem),
            .memory_default = p.mem,
            .memory_max = p.mem,
            .cpu_weight = p.cpu_weight,
            .arrived_ms = p.arrived_ms,
        };
    }

    /// Apply a plan in the safe order: evict -> limits (in the plan's list
    /// order: the governor puts decreases first) -> admits -> parent.
    /// Returns the admit for `want` (if any).
    /// Plan and apply now (outside the tick): limits follow the current
    /// snapshot at once. False when no plan could be made.
    pub fn replan(self: *Modules, a: std.mem.Allocator) bool {
        const snap = self.snapshot(a, null) catch return false;
        const plan = self.gov.plan(a, snap) catch |e| {
            self.say("governor plan: {s}", .{@errorName(e)});
            return false;
        };
        _ = self.apply(a, plan, null);
        return true;
    }

    fn apply(self: *Modules, a: std.mem.Allocator, plan: governor.Plan, want: ?[]const u8) ?governor.Admit {
        return self.applyAs(a, plan, want, null);
    }

    /// `requester`: uid of `want`'s caller, for a fresh spawn that has no
    /// owner record yet (null = look `want` up in `owners`).
    fn applyAs(self: *Modules, a: std.mem.Allocator, plan: governor.Plan, want: ?[]const u8, requester: ?u32) ?governor.Admit {
        // Said once when it starts, not every tick.
        if (plan.shrink_blocked and !self.last_plan.shrink_blocked) self.say("governor: parent shrink blocked (preemption off)", .{});
        if (plan.park_grace_skipped > 0 and self.last_plan.park_grace_skipped == 0) self.say("governor: memory psi full {d:.1}% some {d:.1}% with used {d} MiB under the high watermark {d} MiB: {d} instance(s) park is reclaiming or waking not evicted for it (park grace)", .{ plan.psi_full_avg10, plan.psi_some_avg10, plan.used_before >> 20, plan.high_watermark >> 20, plan.park_grace_skipped });
        self.last_plan = .{ .active = plan.active, .pool = plan.pool, .slot_shortfall = plan.slot_shortfall, .shrink_blocked = plan.shrink_blocked, .overcommitted = plan.overcommitted, .park_grace_skipped = plan.park_grace_skipped };
        // A step that frees memory (evict, limit decrease) failing means
        // the memory the rest of the plan counts on is not there: increases,
        // admits and the parent write wait for the next plan, which reads
        // the real state back.
        var held: ?[]const u8 = null;
        for (plan.evict) |ev| {
            if (!self.mayPreempt(plan, want, requester, ev)) {
                self.say("governor: evict {s} ({s}) skipped: it belongs to another owner and cross-owner preemption is off", .{ ev.id, @tagName(ev.reason) });
                held = "cross-owner preemption is off";
                continue;
            }
            self.say("governor: evict {s} ({s}, expected to free ~{d} MiB committed; credited only once a fresh parent reading shows it; inputs: used {d} MiB, high watermark {d} MiB, pool {d} MiB, memory psi full {d:.1}% some {d:.1}%)", .{ ev.id, @tagName(ev.reason), ev.freed >> 20, plan.used_before >> 20, plan.high_watermark >> 20, plan.pool >> 20, plan.psi_full_avg10, plan.psi_some_avg10 });
            // An OOM kill not yet reported by the exit path (the eviction
            // won the race): read before the cgroup goes, reported once
            // the eviction is confirmed.
            const oom = if (ev.reason == .oom_killed) self.oomPeek(ev.id) else null;
            // A turn running there says why it stopped (jf2-chaos2).
            if (self.turns.map.contains(ev.id)) turn_mod.noteStop(self, ev.id, evictWhy(a, ev.reason, if (self.groupFor(ev.id)) |g| readMax(g.fd, "memory.max") else null));
            const r = self.hibernate(a, ev.id);
            if (r == .fail) {
                self.say("governor: evict {s}: {s}", .{ ev.id, r.fail.message });
                held = "an eviction failed";
                continue;
            }
            // Reported only now: the cgroup removal is confirmed.
            if (oom) |count| {
                if (self.cg_info.getPtr(ev.id)) |ci| ci.oom_reported = count;
                self.publishFailed(ev.id, null, "oom");
            }
            self.notify(ev.id, "evicted", @tagName(ev.reason));
        }
        for (plan.limits) |l| {
            const g = self.groupFor(l.id) orelse continue;
            const rd_high = readMax(g.fd, "memory.high");
            const rd_max = readMax(g.fd, "memory.max");
            // While held, a knob whose current value cannot be read is not
            // written at all (it could be an increase).
            if (held != null and (rd_high == null or rd_max == null)) continue;
            const cur_high = rd_high orelse std.math.maxInt(u64);
            const cur_max = rd_max orelse std.math.maxInt(u64);
            // Either knob going down frees memory the plan counts on.
            const decrease = l.high < cur_high or l.max < cur_max;
            if (!decrease and held != null) continue;
            // While held, a mixed entry (one knob down, one up) applies only
            // the decrease: the other knob keeps its current value.
            const high = if (held != null) @min(l.high, cur_high) else l.high;
            const max = if (held != null) @min(l.max, cur_max) else l.max;
            const meta = self.st.get(l.id) catch continue;
            self.setInstanceLimits(g.*, .{ .memory_high = high, .memory_max = max, .cpu_weight = meta.cpu_weight }) catch |e| {
                self.say("governor: limits {s}: {s}", .{ l.id, @errorName(e) });
                if (!decrease) continue;
                if (self.limitFailed(a, l.id)) continue; // quarantined: memory freed
                held = "a limit decrease failed";
                continue;
            };
            _ = self.limit_fails.remove(l.id);
        }
        var mine: ?governor.Admit = null;
        if (held == null) for (plan.admit) |ad| {
            if (want) |w| if (std.mem.eql(u8, w, ad.id)) {
                mine = ad;
                continue;
            };
            // Admits after the caller's own wait until it has started
            // (startDeferred): plan order is launch order.
            if (mine != null) {
                // No room to defer it: it stays queued for the next plan
                // rather than starting ahead of the caller's own.
                self.deferred_admits.append(self.gpa, ad) catch {};
                continue;
            }
            self.startAdmit(a, ad);
        };
        if (held) |why| self.say("governor: {s}; increases and admits held until the next plan", .{why});
        for (plan.reject) |rj| {
            const idx = self.pendingIndex(rj.id) orelse continue;
            const name = self.pending.items[idx].name;
            self.say("governor: rejected queued {s}: {s}", .{ name, @tagName(rj.reason) });
            self.notify(name, "rejected", @tagName(rj.reason));
            if (self.dropGroup(name)) {
                _ = self.st.destroy(name, .{ .processes_stopped = true }) catch {};
                self.forget(name);
            } else fsx.closeFd(self.pending.orderedRemove(idx).stdin_fd);
        }
        for (plan.queue) |q| if (self.pendingIndex(q.id)) |i| {
            self.pending.items[i].reason = @tagName(q.reason);
        };
        // Parent: the governor stages a shrink (parent.max stays at the
        // applied value until a fresh charge fits; pending_parent_max is
        // only the target), so only parent.max is ever written.
        if (self.tree) |t| if (held == null) {
            var buf: [32]u8 = undefined;
            // Never a parent memory.high: the daemon's own runtime/ group
            // sits under base, and the kernel throttles every task below an
            // ancestor over its high, the daemon included. After an OOM
            // burst left instances over their highs, the daemon slept in
            // mem_cgroup_handle_over_high for minutes and could not evict
            // anything (every request timed out). The per-instance highs
            // (sum <= pool) do the soft limiting; base memory.max stays the
            // hard cap.
            _ = plan.parent.high;
            cgroup.fs.write(t.base.fd, "memory.high", "max") catch |e|
                self.say("governor: parent memory.high: {s}", .{@errorName(e)});
            // r181: lowering the parent max is decided on a raw reading taken
            // before the child limits above were written; read it again now
            // and keep the applied max while the charge is still over the
            // new one (or cannot be read): the next plan retries.
            const applied = readMax(t.base.fd, "memory.max");
            const lowering = if (applied) |ap| plan.parent.max < ap else false;
            const raw_now: ?u64 = if (lowering) (cgroup.memoryCurrent(self.io, t.base) catch null) else null;
            if (lowering and (raw_now == null or raw_now.? > plan.parent.max)) {
                if (!self.parent_lower_held) self.say("governor: parent memory.max stays {d} MiB for now: the raw charge ({s}) is over the new {d} MiB", .{ applied.? >> 20, if (raw_now) |r| std.fmt.bufPrint(&buf, "{d} MiB", .{r >> 20}) catch "?" else "unreadable", plan.parent.max >> 20 });
                self.parent_lower_held = true;
            } else if (cgroup.fs.write(t.base.fd, "memory.max", fmtMax(&buf, plan.parent.max))) {
                self.parent_lower_held = false;
                self.mem_err_len = 0;
            } else |e| {
                self.say("governor: parent memory.max: {s}", .{@errorName(e)});
                // Drift (host.memory) until a later write succeeds.
                const msg: []const u8 = std.fmt.bufPrint(&self.mem_err, "writing {d} to memory.max failed ({s})", .{ plan.parent.max, @errorName(e) }) catch "";
                self.mem_err_len = @max(msg.len, 1);
            }
        };
        return mine;
    }

    fn startAdmit(self: *Modules, a: std.mem.Allocator, ad: governor.Admit) void {
        const idx = self.pendingIndex(ad.id) orelse return;
        const p = self.pending.orderedRemove(idx);
        defer fsx.closeFd(p.stdin_fd);
        if (self.startInstance(a, p.name, ad, p.stdin_fd)) |_| {
            self.notify(p.name, "admitted", "");
        } else |e| self.launchFailed(p.name, e);
    }

    /// Start the queued admits `apply` held back behind the caller's own.
    fn startDeferred(self: *Modules, a: std.mem.Allocator) void {
        // Taken out first: a start may publish, fire an action and plan
        // again (re-entering apply).
        var held_back = self.deferred_admits;
        self.deferred_admits = .empty;
        defer held_back.deinit(self.gpa);
        for (held_back.items) |ad| self.startAdmit(a, ad);
    }

    /// A decrease of `id` failed. After `limit_fail_quarantine` failures in
    /// a row the instance is evicted (hibernated) instead, so one stuck
    /// instance cannot hold every admit forever. True = evicted (its
    /// memory is free, the plan may go on).
    fn limitFailed(self: *Modules, a: std.mem.Allocator, id: []const u8) bool {
        const ia = self.instAlloc(id) catch return false;
        const gop = self.limit_fails.getOrPut(self.gpa, id) catch return false;
        if (!gop.found_existing) {
            gop.key_ptr.* = ia.dupe(u8, id) catch {
                self.limit_fails.removeByPtr(gop.key_ptr);
                return false;
            };
            gop.value_ptr.* = 0;
        }
        gop.value_ptr.* += 1;
        if (gop.value_ptr.* < limit_fail_quarantine) return false;
        self.say("governor: limits of {s} failed {d} times in a row; evicting it", .{ id, gop.value_ptr.* });
        const r = self.hibernate(a, id);
        if (r == .fail) {
            self.say("governor: quarantine evict {s}: {s}", .{ id, r.fail.message });
            return false;
        }
        _ = self.limit_fails.remove(id);
        self.notify(id, "evicted", "limit_failed");
        return true;
    }

    /// Cross-owner preemption (default off), decided per victim. Evictions
    /// for host protection (pressure, idle, awaiting, OOM, shrink, budget)
    /// are daemon-internal and always allowed. A slot/preempted eviction is
    /// made for a request; the governor does not say which one, so every
    /// request that may have caused it must be allowed to take the victim:
    /// the caller's own (`want`) and the plan's admits, or, when nothing is
    /// admitted, the queued requests it makes room for. Allowed = an admin's
    /// request, or one whose owner owns the victim. No such request at all,
    /// or an unknown requester: denied.
    fn mayPreempt(self: *Modules, plan: governor.Plan, want: ?[]const u8, requester: ?u32, ev: governor.Evict) bool {
        if (ev.reason != .slot and ev.reason != .preempted) return true;
        if (crossOwnerPreemption(self.cfg)) return true;
        const victim = self.owners.get(ev.id);
        var causes: usize = 0;
        if (want) |w| {
            causes += 1;
            if (!self.requesterMay(requester orelse self.owners.get(w), victim)) return false;
        }
        for (plan.admit) |ad| {
            if (want) |w| if (std.mem.eql(u8, w, ad.id)) continue;
            causes += 1;
            if (!self.requesterMay(self.owners.get(ad.id), victim)) return false;
        }
        if (causes == 0) for (plan.queue) |q| {
            causes += 1;
            if (!self.requesterMay(self.owners.get(q.id), victim)) return false;
        };
        return causes > 0;
    }

    fn requesterMay(_: *Modules, owner: ?u32, victim: ?u32) bool {
        // An unknown requester may not preempt another owner.
        const o = owner orelse return false;
        return isAdmin(o) or (if (victim) |v| v == o else false);
    }

    /// Test hook: fail instance limit writes.
    fn setInstanceLimits(self: *Modules, g: cgroup.Group, l: cgroup.Limits) !void {
        if (self.fail_limits) return error.InjectedFailure;
        return cgroup.setLimits(self.io, g, self.withInstanceCaps(g, l));
    }

    /// Every instance limit write carries pids.max and memory.swap.max
    /// (cgroup.setLimits writes "max" for a null): a fork bomb stays in
    /// its instance, and an instance does not swap the host by default.
    pub fn withInstanceCaps(self: *Modules, g: cgroup.Group, l: cgroup.Limits) cgroup.Limits {
        var out = l;
        const rec = self.profileOfGroup(g);
        if (g.ctl.pids) out.pids_max = if (rec) |r| r.pids_max else instancePidsMax(self.cfg);
        if (g.ctl.memory and cgroup.fs.exists(g.fd, "memory.swap.max")) out.swap_max = if (rec) |r| r.swap_max else instanceSwapMax(self.cfg);
        if (rec) |r| if (g.ctl.cpu and r.cpu_max > 0) {
            out.cpu = r.cpu_max;
        };
        return out;
    }

    /// A queued launch the governor admitted failed: keep the record (so
    /// it is visible and can be resumed or destroyed), say why, and tell
    /// awaiters.
    fn launchFailed(self: *Modules, name: []const u8, e: anyerror) void {
        self.say("governor: admit {s}: launch failed: {s}", .{ name, @errorName(e) });
        if (self.instAlloc(name)) |ia| {
            if (self.failed.contains(name)) _ = self.failed.remove(name);
            const key = ia.dupe(u8, name) catch return;
            self.failed.put(self.gpa, key, @errorName(e)) catch {};
        } else |_| {}
        self.notify(name, "launch_failed", @errorName(e));
    }

    pub fn pendingIndex(self: *Modules, name: []const u8) ?usize {
        for (self.pending.items, 0..) |p, i| if (std.mem.eql(u8, p.name, name)) return i;
        return null;
    }

    /// Internal event for awaiters and actions: `pelican.<what>` with the
    /// instance in the payload.
    fn notify(self: *Modules, id: []const u8, what: []const u8, reason: []const u8) void {
        const a = self.out_arena.allocator();
        var o = protocol.Obj.init(a);
        // Copied: `id` may be a pending name freed right after (rejection).
        o.str(a, "instance", a.dupe(u8, id) catch return) catch return;
        if (reason.len > 0) o.str(a, "reason", reason) catch return;
        const topic = std.fmt.allocPrint(a, "pelican.instance.{s}", .{what}) catch return;
        self.publish(topic, "pelican", o.value(), id);
    }

    /// Journal + action dispatch + queue for the server's awaiters. The
    /// event is about instance `subject`: only its owner (and admins) may
    /// await it, and actions it fires act with the owner's rights.
    pub fn publish(self: *Modules, topic: []const u8, source: []const u8, payload: ?std.json.Value, subject: []const u8) void {
        // Owner read now: the subject may be forgotten before dispatch (a
        // rejected request), and its events stay its owner's.
        self.hold(.{ .topic = topic, .source = source, .owner = self.owners.get(subject), .payload = payload });
    }

    /// Queue `ev` behind every event before it, then dispatch if nothing
    /// holds. If it cannot be queued (out of memory) it is dispatched at
    /// once when that is safe (no plan in flight, not dispatching), else
    /// dropped with a loud log line.
    fn hold(self: *Modules, ev_in: HeldEvent) void {
        var ev = ev_in;
        ev.chain = if (self.flushing) self.chain + 1 else 0;
        const oa = self.out_arena.allocator();
        queued: {
            const topic = oa.dupe(u8, ev.topic) catch break :queued;
            const source = oa.dupe(u8, ev.source) catch break :queued;
            if (self.fail_hold) break :queued;
            self.held_events.append(self.gpa, .{ .topic = topic, .source = source, .owner = ev.owner, .payload = ev.payload, .chain = ev.chain, .deliver_only = ev.deliver_only }) catch break :queued;
            self.flushEvents();
            return;
        }
        if (self.hold_depth == 0 and !self.flushing) {
            self.say("events: out of memory queueing {s}; dispatched at once", .{ev.topic});
            self.dispatchHeld(ev);
        } else self.say("events: OUT OF MEMORY: event {s} could not be queued and was DROPPED (no awaiter or action sees it)", .{ev.topic});
    }

    fn holdEvents(self: *Modules) void {
        self.hold_depth += 1;
    }

    fn releaseEvents(self: *Modules) void {
        self.hold_depth -= 1;
        self.flushEvents();
    }

    /// Dispatch held events in order. Events their actions publish are
    /// appended and dispatched by this same loop (iteration, not recursion).
    fn flushEvents(self: *Modules) void {
        if (self.hold_depth > 0 or self.flushing) return;
        self.flushing = true;
        defer {
            self.flushing = false;
            self.chain = 0;
            self.held_events.clearRetainingCapacity();
        }
        var i: usize = 0;
        while (i < self.held_events.items.len) : (i += 1) {
            const ev = self.held_events.items[i];
            self.chain = ev.chain;
            self.dispatchHeld(ev);
        }
    }

    fn dispatchHeld(self: *Modules, ev: HeldEvent) void {
        if (!ev.deliver_only) return self.dispatchEvent(ev.topic, ev.source, ev.payload, ev.owner);
        self.out.append(self.gpa, .{ .topic = ev.topic, .source = ev.source, .payload = ev.payload, .owner = ev.owner }) catch
            self.say("events: OUT OF MEMORY: {s} not delivered", .{ev.topic});
    }

    fn dispatchEvent(self: *Modules, topic: []const u8, source: []const u8, payload: ?std.json.Value, owner: ?u32) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const actor: ?u32 = if (owner) |o| (if (isAdmin(o)) null else o) else null;
        const r = self.emitCore(ar.allocator(), topic, source, payload, actor);
        const oa = self.out_arena.allocator();
        self.out.append(self.gpa, .{
            .topic = oa.dupe(u8, topic) catch return,
            .source = oa.dupe(u8, source) catch return,
            .seq = r.seq,
            // Deep copy: callers build payloads from tick-scoped memory
            // (the exit reaper's names), gone before the server drains.
            .payload = if (payload) |pl| (cloneJson(oa, pl) orelse return) else null,
            .owner = owner,
        }) catch {};
    }

    // ---- launching ----

    pub fn imageFor(self: *Modules, a: std.mem.Allocator, image: []const u8) []const u8 {
        if (image.len > 0) return image;
        return images.defaultImage(a, self.io, self.paths.data_dir) orelse "";
    }

    /// Launch the instance's program inside its cgroup with the given limits.
    /// `stdin_fd` >= 0: the program's stdin (an action payload; not taken).
    fn startInstance(self: *Modules, a: std.mem.Allocator, name: []const u8, ad: ?governor.Admit, stdin_fd: i32) !void {
        self.launch_diag_len = 0;
        // Queued launches too: a stopped instance never starts.
        if (self.storageRefusal(a, name, "launch")) |msg| {
            self.setLaunchDiag("{s}", .{msg});
            return error.StorageExceeded;
        }
        const meta = try self.st.get(name);
        const ls = self.specs.get(name) orelse return error.NoCommand;
        if (ls.argv.len == 0) return error.NoCommand;
        const g = try self.ensureGroup(name);
        // limits_only gets no pid namespace: without a cgroup nothing could
        // stop its descendants, so it never starts.
        if (g == null and self.rung == .limits_only) return error.NoContainment;
        if (g) |grp| {
            const high: ?u64 = if (ad) |x| x.high else null;
            const max: u64 = if (ad) |x| x.max else meta.memory_max;
            try cgroup.setLimits(self.io, grp.*, self.withInstanceCaps(grp.*, .{ .memory_high = high, .memory_max = max, .cpu_weight = meta.cpu_weight }));
        }
        const pa = try self.gpa.create(std.heap.ArenaAllocator);
        pa.* = .init(self.gpa);
        errdefer {
            pa.deinit();
            self.gpa.destroy(pa);
        }
        const stdin: isolation.Stdio = if (stdin_fd >= 0) .{ .fd = stdin_fd } else .devnull;
        // Without a cgroup the pid record is the only way a later daemon
        // can stop this workload after a crash: it is committed (or the
        // launch refused) before the program is released.
        try self.refreshLaunchRecord(a, name, ls);
        // Allow (full and light): the proxy listener is bound in the instance's net
        // namespace before the program is released (pre_go), so it never
        // runs without it and cannot take the port first.
        var pg: PreGoCtx = .{ .m = self, .name = name, .pid_record = g == null, .egress = if (self.rung) |r| self.wantEgressFor(name, r) else false, .deny = net_mod.isDeny(self, name) and self.rung != null and self.rung.? == .light, .a = a, .ls = ls };
        if (pg.needed()) isolation.test_hooks.pre_go = .{ .ctx = &pg, .run = PreGoCtx.run };
        defer isolation.test_hooks.pre_go = null;
        // dx-env: an instance with agent sessions as well binds their
        // binaries and home in, so a turn can join the program.
        var extra: LaunchExtra = .{};
        var ab = try turn_mod.anchorExtra(self, a, name, &extra);
        defer ab.deinit();
        const child = self.launchWith(pa.allocator(), name, meta.image[0..meta.image_len], if (g) |grp| grp.fd else null, ls, stdin, extra) catch |e| {
            // isolation killed and reaped the child: a record written for
            // it names a dead process.
            if (pg.wrote) self.dropPidRecord(name);
            if (pg.listen_fd >= 0) fsx.closeFd(pg.listen_fd);
            if (pg.refused) |why| return why;
            return e;
        };
        var lfd = pg.listen_fd;
        defer if (lfd >= 0) fsx.closeFd(lfd);
        // Any failure from here on must not leave the workload running.
        errdefer self.killTransient(child, name);
        // Without a cgroup only a pid namespace contains the descendants
        // (killing its init kills them all); without either the daemon
        // could not stop what the program starts, so it is refused.
        if (g == null and !hasPidNs(child)) return error.NoContainment;
        if (self.fail_after_launch) return error.InjectedFailure;
        const ia = try self.instAlloc(name);
        if (self.warnings.fetchRemove(name)) |_| {}
        const note = describeReduced(ia, child.reduced);
        if (note.len > 0) try self.warnings.put(self.gpa, try ia.dupe(u8, name), note);
        if (self.networkNote().len > 0) try self.warnings.put(self.gpa, try ia.dupe(u8, name), self.networkNote());
        if (self.procs.contains(name)) return error.Exists;
        const px: ?*egress.Proxy = if (lfd >= 0) blk: {
            const fd = lfd;
            lfd = -1; // taken over by egressServe
            break :blk try self.egressServe(name, fd);
        } else null;
        errdefer if (px) |e| e.stop();
        try self.procs.put(self.gpa, try ia.dupe(u8, name), .{ .child = child, .arena = pa, .pidns_ino = if (hasPidNs(child)) pidNsIno(child.pid) else 0, .egress = px, .launch_h = self.recordLaunch(name), .net_id = launchNetId(child) });
        // dx-net: forwards, project links and port forwards into its netns.
        net_mod.onStart(self, name, child.pid);
        if (self.failed.fetchRemove(name)) |_| {}
        // The launch succeeded: the previous OOM end no longer describes
        // this generation (a failed launch keeps it).
        self.clearOom(name);
        if (meta.state == .created or meta.state == .evicted) {
            _ = self.st.resumeInstance(a, name) catch |e| self.say("store: resume {s}: {s}", .{ name, @errorName(e) });
        } else if (meta.state != .active) {
            self.st.transition(name, .active) catch {};
        }
        meta.last_active_ms = loop_mod.wallMs();
    }

    fn launch(self: *Modules, a: std.mem.Allocator, name: []const u8, image_in: []const u8, cg_fd: ?i32, ls: LaunchSpec, stdin: isolation.Stdio) !isolation.Child {
        return self.launchWith(a, name, image_in, cg_fd, ls, stdin, .{});
    }

    pub fn launchWith(self: *Modules, a: std.mem.Allocator, name: []const u8, image_in: []const u8, cg_fd: ?i32, ls: LaunchSpec, stdin: isolation.Stdio, x: LaunchExtra) !isolation.Child {
        if (self.iso.kind == .extension) return self.launchExt(a, name, cg_fd, ls, stdin, x);
        const rung = self.rung orelse return error.RungUnknown;
        if (rung == .limits_only and !self.allowHostExec()) return error.HostExecOff;
        const dir = try std.fs.path.join(a, &.{ self.st.abs_dir, "instances", name });
        const ws = try std.fs.path.join(a, &.{ dir, "workspace" });
        var spec: isolation.Spec = .{
            .rung = rung,
            .argv = ls.argv,
            .cgroup_fd = cg_fd,
            .workspace = ws,
            .run_dir = self.paths.run_dir,
            .env = if (self.wantEgressFor(name, rung)) try std.mem.concat(a, []const u8, &.{ ls.env, &egress.proxy_env }) else ls.env,
            .cwd = ls.cwd,
            .namespaces = .{ .net = self.wantNetnsFor(name) },
            .net_proxy = net_mod.isolatedNet(self, name, rung) or x.private_net,
            .stdin = stdin,
            .stdout = x.stdout,
            .stderr = x.stderr,
        };
        // Per-file backstop between quota scans (soft) and under prjquota.
        spec.rlimits = try std.mem.concat(a, isolation.Rlimit, &.{ try fsizeRlimit(a, self.fsizeLimit(name)), x.rlimits });
        var diag: isolation.Diag = .{};
        spec.diag = &diag;
        self.launch_diag_len = 0;
        var binds: []images.OpenBind = &.{};
        defer images.closeBinds(binds);
        // Pinned lower-layer fds from images.openLayers; held open until launch
        // returns so the overlay mounts from the fds, never re-resolving paths.
        var lowers: []images.store.LowerLayer = &.{};
        defer images.store.closeLowers(lowers);
        var own_pins: [3]i32 = .{ -1, -1, -1 };
        defer for (own_pins) |fd| if (fd >= 0) fsx.closeFd(fd);
        // dx-net: AF_UNIX only where the launch has its own mount and net
        // namespaces (full rung); refused, never silently dropped, elsewhere.
        {
            const pol = net_mod.policyOf(self, name);
            if (net_mod.unixRefusal(pol, rung)) |why| {
                self.setLaunchDiag("instance {s}: network '{s}': {s}", .{ name, pol.name, why });
                return error.UnixSocketsUnsupported;
            }
            spec.allow_unix = pol.unix_sockets;
        }
        var hosts_pin: i32 = -1;
        defer if (hosts_pin >= 0) fsx.closeFd(hosts_pin);
        switch (rung) {
            .full => {
                const image = self.imageFor(a, image_in);
                if (image.len == 0) return error.NoImage;
                var failed: []const u8 = "";
                // dx-net: the unix_sockets bind-source refusal comes first, so
                // a rejected launch never opens or scans a custom image bind:
                // the caller's binds here, the image's recorded host binds
                // inside openLayersFor (right after its manifest is read).
                if (spec.allow_unix) {
                    if (net_mod.unixBindRefusal(a, x.binds, dir, net_mod.selfExeStat())) |why| {
                        self.setLaunchDiag("instance {s}: {s}", .{ name, why });
                        return error.UnixSocketInBind;
                    }
                }
                const l = images.openLayersFor(a, self.io, self.paths.data_dir, image, &failed, spec.allow_unix) catch |e| {
                    self.say("images: {s}: {s} {s}", .{ image, @errorName(e), failed });
                    switch (e) {
                        error.UnixHostBind => {
                            const fake = [_]isolation.Bind{.{ .src = failed, .src_fd = -1, .dst = "x" }};
                            self.setLaunchDiag("instance {s}: {s}", .{ name, net_mod.unixBindRefusal(a, &fake, dir, null) orelse "unix_sockets = true needs sealed images" });
                            return error.UnixSocketInBind;
                        },
                        error.BindSourceHasSocket => self.setLaunchDiag("image '{s}': bind source {s} now holds a socket, fifo or device node (mounts below it included); refusing to bind it", .{ image, failed }),
                        error.BindSourceTooBig => self.setLaunchDiag("image '{s}': bind source {s} is too large or deep to check for sockets (a mount such as proc below it?); refusing to bind it", .{ image, failed }),
                        error.BindSourceUnreadable => self.setLaunchDiag("image '{s}': bind source {s} cannot be read to check for sockets; refusing to bind it", .{ image, failed }),
                        else => {},
                    }
                    return e;
                };
                binds = l.binds;
                lowers = l.lower;
                // The overlay is assembled from the pinned lower fds; the
                // paths stay for diagnostics.
                const lower_paths = try a.alloc([]const u8, l.lower.len);
                for (l.lower, lower_paths) |layer, *lp| lp.* = layer.path;
                spec.rootfs = .{
                    .lower = lower_paths,
                    .lower_fds = try isolation.lowerFds(a, l.lower),
                    .upper = try std.fs.path.join(a, &.{ dir, "upper" }),
                    .work = try std.fs.path.join(a, &.{ dir, "work" }),
                };
                // Image host binds (zero-copy /usr etc.), then the caller's.
                // dx-net: the instance's /etc/hosts (forward names, project peers).
                const hb = net_mod.hostsBind(self, a, name) catch |e| {
                    self.setLaunchDiag("instance {s}: cannot write its hosts file: {s}", .{ name, @errorName(e) });
                    return e;
                };
                if (hb) |h| hosts_pin = h.fd;
                const nh: usize = if (hb != null) 1 else 0;
                const all = try a.alloc(isolation.Bind, l.binds.len + x.binds.len + nh);
                for (l.binds, all[0..l.binds.len]) |b, *o| o.* = .{ .src = b.src, .src_fd = b.src_fd, .dst = b.dst_rel, .file = b.file, .writable = !b.flags.readonly };
                @memcpy(all[l.binds.len..][0..x.binds.len], x.binds);
                if (hb) |h| all[all.len - 1] = h.bind;
                spec.rootfs.binds = all;
                // dx-net: with AF_UNIX allowed, only sealed image layers
                // (socket-free at publish, root/daemon-owned, not
                // writable by others) and the instance's own dirs; no
                // live tree is scanned here.
                if (spec.allow_unix) {
                    if (net_mod.unixBindRefusal(a, all, dir, net_mod.selfExeStat())) |why| {
                        self.setLaunchDiag("instance {s}: {s}", .{ name, why });
                        return error.UnixSocketInBind;
                    }
                    if (l.unsealed) |u| {
                        self.setLaunchDiag("instance {s}: {s}", .{ name, net_mod.unsealedMessage(a, image, u.image, u.why) });
                        return error.UnsealedImage;
                    }
                }
                // Root: the instance root is the sandbox user on the host
                // (uid_map 0 -> sandbox), never host uid 0; it owns what
                // it writes. No sandbox user: refused, not run as root.
                if (linux.geteuid() == 0) {
                    // The launch record (refreshed just before): this
                    // instance's own pool ids, or the shared sandbox user.
                    const rec: ?HostIds = if (self.host_ids.get(name)) |h| (if (h.uid != 0 and h.gid != 0) h else null) else null;
                    const sb = rec orelse if (self.pool == null) self.sandbox orelse {
                        const n = self.sandboxName();
                        self.setLaunchDiag("isolation (full): as root the instance runs as user '{s}' (security.sandbox_user), which does not exist; create it: useradd --system --no-create-home --shell /usr/sbin/nologin {s}, then restart the daemon", .{ n, n });
                        return error.NoSandboxUser;
                    } else {
                        self.setLaunchDiag("isolation (full): {s} has no host uid from the uid range", .{name});
                        return error.NoSandboxUser;
                    };
                    spec.uid_map = .{ .outside = sb.uid };
                    spec.gid_map = .{ .outside = sb.gid };
                    // Resolved beneath the trusted data dir (no symlinks),
                    // fchown'ed by inode, and that same pin is what launch
                    // binds and mounts. Any failure refuses the launch.
                    for ([_][]const u8{ "workspace", "upper", "work" }, &own_pins) |sub, *pin| {
                        pin.* = self.ownInstanceDir(name, sub, sb.uid, sb.gid) catch |e| {
                            self.setLaunchDiag("isolation (full): instance dir {s}/{s}: cannot give it to the sandbox user: {s}", .{ name, sub, @errorName(e) });
                            return e;
                        };
                    }
                    spec.workspace_fd = own_pins[0];
                    spec.rootfs.upper_fd = own_pins[1];
                    spec.rootfs.work_fd = own_pins[2];
                }
            },
            .light => {
                const base_ro = [_][]const u8{ "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc/self" };
                spec.ro_paths = if (x.ro_paths.len == 0) &base_ro else try std.mem.concat(a, []const u8, &.{ &base_ro, x.ro_paths });
                spec.rw_paths = x.rw_paths;
                if (self.sandbox) |s| {
                    spec.uid = s.uid;
                    spec.gid = s.gid;
                } else if (linux.geteuid() == 0) {
                    const n = self.sandboxName();
                    self.setLaunchDiag("isolation (light): as root the instance runs as user '{s}' (security.sandbox_user), which does not exist; create it: useradd --system --no-create-home --shell /usr/sbin/nologin {s}, then restart the daemon", .{ n, n });
                    return error.NoSandboxUser;
                }
                const tmp = try std.fs.path.join(a, &.{ dir, "tmp" });
                std.Io.Dir.cwd().createDirPath(self.io, tmp) catch {};
                spec.tmp_dir = tmp;
                if (spec.uid != 0) {
                    for ([_][]const u8{ "workspace", "tmp" }) |sub| {
                        const fd = self.ownInstanceDir(name, sub, spec.uid, spec.gid) catch |e| {
                            self.setLaunchDiag("isolation (light): instance dir {s}/{s}: cannot give it to the sandbox user: {s}", .{ name, sub, @errorName(e) });
                            return e;
                        };
                        fsx.closeFd(fd);
                    }
                }
            },
            .limits_only => {},
        }
        const child = self.iso.launch(a, spec) catch |e| {
            if (diag.len > 0) {
                self.say("isolation: launch {s}: {s}", .{ name, diag.message() });
                self.setLaunchDiag("{s}", .{diag.message()});
            }
            return e;
        };
        if (rung == .light) {
            self.gpa.free(self.reduced_note);
            self.reduced_note = &.{};
            const note = describeReduced(a, child.reduced);
            if (note.len > 0) self.reduced_note = self.gpa.dupe(u8, note) catch &.{};
        }
        return child;
    }

    /// SIGKILL a launched child and everything in its cgroup and wait (at
    /// most 2 s) for it to be reaped. Returns true when it is gone; the
    /// handle is released then. False: the kill failed or the child is
    /// not reaped yet; the handle stays valid and the caller keeps
    /// tracking it (a pid-namespace init only finishes exiting once every
    /// task of its namespace is reaped).
    fn killChild(self: *Modules, child: isolation.Child, name: []const u8) bool {
        return self.killChildNs(child, name, 0);
    }

    /// killChild; `pidns_ino` != 0: the child is that pid namespace's init.
    fn killChildNs(self: *Modules, child: isolation.Child, name: []const u8, pidns_ino: u64) bool {
        if (self.fail_kill) {
            self.say("instance {s}: kill: InjectedFailure", .{name});
            return false;
        }
        const killed = if (iso_backend.stop(child)) |_| true else |e| blk: {
            self.say("instance {s}: kill: {s}", .{ name, @errorName(e) });
            break :blk false;
        };
        var cg_ok = true;
        if (self.groupFor(name)) |g| cgroup.killAll(g.*) catch |e| {
            self.say("cgroup: kill {s}: {s}", .{ g.path, @errorName(e) });
            cg_ok = false;
        };
        if (!killed and !cg_ok) return false;
        var waited: u32 = 0;
        while (true) : (waited += 10) {
            var info: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            const r = linux.waitid(.PIDFD, child.pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null);
            if (linux.errno(r) == .INTR) continue;
            if (linux.errno(r) == .CHILD or (linux.errno(r) == .SUCCESS and info.fields.common.first.piduid.pid != 0)) break;
            if (linux.errno(r) != .SUCCESS) {
                self.say("instance {s}: wait: {s}", .{ name, @tagName(linux.errno(r)) });
                return false;
            }
            // A pid-namespace init stays unreapable until every task of its
            // namespace is reaped, and an exec's zombie is the server's to
            // reap (later this turn). The stop is confirmed only once the
            // namespace (or the cgroup) is verified empty: no live task
            // left, only zombies and the exiting init. The init is reaped
            // later through `bg`.
            if (waited >= 50 and pidns_ino != 0 and procExiting(child.pid) and self.verifiedEmpty(name, pidns_ino, child.pid)) {
                const fd = dupFd(child.pidfd);
                if (fd >= 0) {
                    self.bg.append(self.gpa, fd) catch {
                        fsx.closeFd(fd);
                        continue;
                    };
                    break;
                }
            }
            if (waited >= 2000) {
                if (pidns_ino != 0 and self.groupFor(name) == null) {
                    var n: NsScan = .{ .ino = pidns_ino, .skip = child.pid };
                    const sure = n.run();
                    const up = procStat(n.unsure_pid);
                    self.say("instance {s}: killed init not reaped yet and its pid namespace not verified empty (scan {s}, {d} live, init {d} exiting {}, unreadable task {d} state {c} flags {x} ppid-levels {?d})", .{ name, if (sure) "complete" else "unsure", n.live, child.pid, procExiting(child.pid), n.unsure_pid, if (up) |x| x.state else '?', if (up) |x| x.flags else 0, nsPidLevels(n.unsure_pid) });
                } else self.say("instance {s}: killed process not reaped yet; still tracked", .{name});
                return false;
            }
            const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
        }
        self.dropPidRecord(name);
        iso_backend.destroy(child);
        return true;
    }

    /// No live task of the instance is left: its cgroup is unpopulated
    /// (zombies are not members), or without a cgroup a /proc scan finds
    /// in its pid namespace only zombies and the exiting init `init_pid`.
    fn verifiedEmpty(self: *Modules, name: []const u8, pidns_ino: u64, init_pid: i32) bool {
        if (self.groupFor(name)) |g| return !(cgroup.isPopulated(g.*) catch true);
        var n: NsScan = .{ .ino = pidns_ino, .skip = init_pid };
        if (!n.run()) return false;
        return n.live == 0;
    }

    /// killChild for a transient child (a refused launch or exec): one
    /// not gone yet is reaped on a later tick through `bg`.
    pub fn killTransient(self: *Modules, child: isolation.Child, name: []const u8) void {
        if (self.killChild(child, name)) return;
        _ = linux.pidfd_send_signal(child.pidfd, .KILL, null, 0);
        const fd = dupFd(child.pidfd);
        if (fd >= 0) self.bg.append(self.gpa, fd) catch fsx.closeFd(fd);
        iso_backend.destroy(child);
    }


    // ---- environment (dx-env) ----

    /// The process every later process of `name` joins (setns through its
    /// pidfd): the running program, else the namespace anchor, started on
    /// demand. Errors name why (not running, hibernated, launch failure).
    pub fn ensureHolder(self: *Modules, a: std.mem.Allocator, name: []const u8) !isolation.Child {
        if (self.procs.get(name)) |p| return p.child;
        if (self.adopted.contains(name)) {
            if (!self.hasProgram(name))
                self.setLaunchDiag("instance '{s}' runs services re-adopted after a daemon restart: they run on, but a new process needs a fresh namespace anchor; stop them (pelican proc kill) or hibernate and resume it", .{name})
            else
                self.setLaunchDiag("instance '{s}' was re-adopted after a daemon restart: its processes run on, but new ones need a fresh launch; hibernate and resume it", .{name});
            return error.Readopted;
        }
        if (self.hasProgram(name)) {
            self.setLaunchDiag("instance '{s}' has a program that is not running; resume it first", .{name});
            return error.NotRunning;
        }
        try self.startAnchor(a, name);
        const p = self.procs.get(name) orelse return error.NotRunning;
        return p.child;
    }

    /// The holder's pid and whether it is the anchor (proc.list).
    pub fn holderInfo(self: *Modules, name: []const u8) ?struct { pid: i32, anchor: bool } {
        const p = self.procs.get(name) orelse return null;
        return .{ .pid = p.child.pid, .anchor = p.anchor };
    }

    /// The env every process joining `name`'s holder gets.
    pub fn holderEnv(self: *Modules, a: std.mem.Allocator, name: []const u8) []const []const u8 {
        const p = self.procs.getPtr(name) orelse return &exec_env_base;
        return execEnv(a, p);
    }

    pub fn fsizeRlimitFor(self: *Modules, a: std.mem.Allocator, name: []const u8) ?[]const isolation.Rlimit {
        return fsizeRlimit(a, self.fsizeLimit(name)) catch null;
    }

    pub fn touch(self: *Modules, name: []const u8) void {
        const meta = self.st.get(name) catch return;
        meta.last_active_ms = loop_mod.wallMs();
    }

    /// Why a new process cannot start in `name` now (null = it may).
    /// Why an evicted instance refuses exec / processes / uploads.
    fn evictedMessage(self: *Modules, a: std.mem.Allocator, name: []const u8) []const u8 {
        if (offload_mod.isOffloaded(self, name))
            return std.fmt.allocPrint(a, "instance '{s}' is offloaded to the storage backend; `pelican resume {s}` brings its workspace back first", .{ name, name }) catch "instance offloaded; resume it first";
        return std.fmt.allocPrint(a, "instance '{s}' is hibernated; resume it first", .{name}) catch "instance hibernated";
    }

    pub fn envRefusal(self: *Modules, a: std.mem.Allocator, name: []const u8, what: []const u8) ?protocol.ErrorBody {
        if (self.brokenRefusal(a, name)) |e| return e;
        const meta = self.st.get(name) catch |e| return be.lookupError(void, a, name, e).fail;
        if (self.storageRefusal(a, name, what)) |msg| return .{ .code = protocol.code.limit_reached, .message = msg };
        if (meta.state == .evicted) return .{ .code = protocol.code.invalid_state, .message = self.evictedMessage(a, name) };
        if (self.rung == null) return .{ .code = protocol.code.unsupported, .message = "isolation rung unknown; see pelican doctor" };
        if (self.rung.? == .limits_only) return .{ .code = protocol.code.unsupported, .message = "named processes need a namespace anchor, which the limits_only rung has not; see pelican doctor" };
        // A parked (frozen) instance is woken first: a process started into
        // a frozen group would never run.
        if (self.groupFor(name) != null) if (park_mod.ensureLaunchable(self, a, name, what)) |msg| return .{ .code = protocol.code.invalid_state, .message = msg };
        // A turn that runs on its own (no anchor) is the instance's only
        // namespace: a process joining it would die with the turn.
        if (self.turns.map.contains(name) and !self.procs.contains(name))
            return .{ .code = protocol.code.busy, .message = std.fmt.allocPrint(a, "a turn is running on '{s}' in its own sandbox; start processes before or after it", .{name}) catch "turn running; retry after it" };
        return null;
    }

    /// Start the namespace anchor of `name` (an instance without a running
    /// program): `pelican __anchor` as pid 1 of the instance's namespaces,
    /// in the cgroup leaf `init`, with the agent binaries and home bound in
    /// (turns join it), and the egress proxy / loopback a launch gets.
    fn startAnchor(self: *Modules, a: std.mem.Allocator, name: []const u8) !void {
        self.launch_diag_len = 0;
        if (self.storageRefusal(a, name, "launch")) |msg| {
            self.setLaunchDiag("{s}", .{msg});
            return error.StorageExceeded;
        }
        if (self.self_exe.len == 0) {
            self.setLaunchDiag("the daemon cannot find its own executable (/proc/self/exe) for the namespace anchor", .{});
            return error.NoAnchorBinary;
        }
        const meta = try self.st.get(name);
        const g = try self.ensureGroup(name);
        if (g == null and self.rung == .limits_only) return error.NoContainment;
        var leaf_fd: i32 = -1;
        defer fsx.closeFd(leaf_fd);
        if (g) |grp| {
            try cgroup.setLimits(self.io, grp.*, self.withInstanceCaps(grp.*, .{ .memory_max = meta.memory_max, .cpu_weight = meta.cpu_weight }));
            leaf_fd = cgroup.openLeaf(grp.fd, cgroup.anchor_leaf) catch |e| blk: {
                if (e != error.Busy) return e;
                // A stale anchor of an earlier generation: kill and reuse.
                const fd = try cgroup.fs.openDir(grp.fd, cgroup.anchor_leaf);
                cgroup.killGroupFd(fd) catch {};
                break :blk fd;
            };
        }
        const rung = self.rung orelse return error.RungUnknown;
        var extra: LaunchExtra = .{};
        var ab = turn_mod.anchorExtra(self, a, name, &extra) catch |e| {
            if (self.launch_diag_len == 0) self.setLaunchDiag("namespace anchor: agent binds: {s}", .{@errorName(e)});
            return e;
        };
        defer ab.deinit();
        var exe_bind: []images.OpenBind = &.{};
        defer images.closeBinds(exe_bind);
        var argv0: []const u8 = self.self_exe;
        if (rung == .full) {
            var failed: []const u8 = "";
            exe_bind = images.store.openBinds(a, &.{.{ .src = self.self_exe, .dst = "/" ++ anchor_path, .file = true }}, &failed) catch |e| {
                self.setLaunchDiag("namespace anchor: cannot bind {s} read-only into the instance ({s}); every directory on its path must be root-owned and not group/other-writable", .{ self.self_exe, @errorName(e) });
                return e;
            };
            const all = try a.alloc(isolation.Bind, extra.binds.len + 1);
            @memcpy(all[0..extra.binds.len], extra.binds);
            all[extra.binds.len] = .{ .src = self.self_exe, .src_fd = exe_bind[0].src_fd, .dst = anchor_path, .file = true };
            extra.binds = all;
            argv0 = "/" ++ anchor_path;
        } else if (rung == .light) {
            extra.ro_paths = try std.mem.concat(a, []const u8, &.{ extra.ro_paths, &.{self.self_exe} });
        }
        const ls: LaunchSpec = .{ .argv = try a.dupe([]const u8, &.{ argv0, anchor_arg }), .env = &.{default_path}, .cwd = "/workspace" };
        const pa = try self.gpa.create(std.heap.ArenaAllocator);
        pa.* = .init(self.gpa);
        errdefer {
            pa.deinit();
            self.gpa.destroy(pa);
        }
        try self.refreshLaunchRecord(a, name, self.specs.get(name) orelse .{});
        var pg: PreGoCtx = .{ .m = self, .name = name, .pid_record = g == null, .egress = self.wantEgressFor(name, rung), .deny = net_mod.isDeny(self, name) and rung == .light and !extra.private_net, .a = a, .ls = ls };
        if (pg.needed()) isolation.test_hooks.pre_go = .{ .ctx = &pg, .run = PreGoCtx.run };
        defer isolation.test_hooks.pre_go = null;
        const child = self.launchWith(pa.allocator(), name, meta.image[0..meta.image_len], if (g != null) leaf_fd else null, ls, .devnull, extra) catch |e| {
            if (pg.wrote) self.dropPidRecord(name);
            if (pg.listen_fd >= 0) fsx.closeFd(pg.listen_fd);
            if (pg.refused) |why| return why;
            return e;
        };
        var lfd = pg.listen_fd;
        defer if (lfd >= 0) fsx.closeFd(lfd);
        errdefer self.killTransient(child, name);
        if (g == null and !hasPidNs(child)) return error.NoContainment;
        const ia = try self.instAlloc(name);
        if (self.procs.contains(name)) return error.Exists;
        const px: ?*egress.Proxy = if (lfd >= 0) blk: {
            const fd = lfd;
            lfd = -1;
            break :blk try self.egressServe(name, fd);
        } else null;
        errdefer if (px) |e| e.stop();
        try self.procs.put(self.gpa, try ia.dupe(u8, name), .{ .child = child, .arena = pa, .pidns_ino = if (hasPidNs(child)) pidNsIno(child.pid) else 0, .egress = px, .launch_h = self.recordLaunch(name), .anchor = true, .net_id = launchNetId(child) });
        self.anchor_idle_since.put(self.gpa, try ia.dupe(u8, name), 0) catch {};
        // dx-net: turns join the anchor's net namespace, so its forwards,
        // project links and port forwards live as long as the anchor.
        net_mod.onStart(self, name, child.pid);
        self.say("instance {s}: namespace anchor started (pid {d})", .{ name, child.pid });
    }

    /// Whether `name`'s anchor holds nothing but itself: no named process,
    /// no turn, and (cgroup) no process outside the `init` leaf or (no
    /// cgroup) none but the anchor in its pid namespace.
    fn anchorIdle(self: *Modules, name: []const u8, p: *const Proc) bool {
        if (proc_mod.liveCount(self, name) > 0) return false;
        if (self.turns.map.contains(name)) return false;
        if (self.groupFor(name)) |g| return !cgroup.populatedBesides(g.fd, cgroup.anchor_leaf);
        var n: NsScan = .{ .ino = p.pidns_ino, .skip = p.child.pid };
        if (!n.run()) return false;
        return n.live == 0;
    }

    /// Stop `name`'s anchor now if it is idle (after a failed start).
    pub fn anchorCheck(self: *Modules, name: []const u8) void {
        const p = self.procs.getPtr(name) orelse return;
        if (!p.anchor or !self.anchorIdle(name, p)) return;
        self.stopAnchor(name);
    }

    /// Anchors idle for `anchor_linger_ms` are stopped (fast tick): a
    /// per-turn agent instance with nothing else running holds no process
    /// between turns (ADR 0001).
    pub fn anchorSweep(self: *Modules) void {
        var stop: [16][]const u8 = undefined;
        var n: usize = 0;
        var it = self.procs.iterator();
        const now = loop_mod.nowMs();
        while (it.next()) |kv| {
            if (!kv.value_ptr.anchor) continue;
            const since = self.anchor_idle_since.getPtr(kv.key_ptr.*) orelse continue;
            if (!self.anchorIdle(kv.key_ptr.*, kv.value_ptr)) {
                since.* = 0;
                continue;
            }
            if (since.* == 0) {
                since.* = now;
                continue;
            }
            if (now - since.* >= anchor_linger_ms and n < stop.len) {
                stop[n] = kv.key_ptr.*;
                n += 1;
            }
        }
        for (stop[0..n]) |name| self.stopAnchor(name);
    }

    fn stopAnchor(self: *Modules, name: []const u8) void {
        const p = self.procs.getPtr(name) orelse return;
        if (!p.anchor) return;
        if (!self.killChildNs(p.child, name, p.pidns_ino)) return;
        self.dropPidRecord(name);
        const kv = self.procs.fetchRemove(name).?;
        // dx-net: its forwards, project links and port-forward listeners
        // dial into the namespace that just went; the next anchor starts
        // them again in its own.
        net_mod.onStop(self, name);
        kv.value.free(self.gpa);
        _ = self.anchor_idle_since.remove(name);
        if (self.groupFor(name)) |g| cgroup.removeLeaf(g.fd, cgroup.anchor_leaf);
        self.say("instance {s}: namespace anchor stopped (nothing left running)", .{name});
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
        v.api_tokens_file = apiTokensFile;
        v.flush = flush;
        v.fast_tick = fastTickVt;
        v.exec_stop = execStopVt;
        if (@hasField(be.Backend.VTable, "take_seq")) v.take_seq = takeSeqVt;
        if (@hasField(be.Backend.VTable, "journal_event")) v.journal_event = journalEventVt;
        if (@hasField(be.Backend.VTable, "last_results")) v.last_results = lastResultsVt;
        if (@hasField(be.Backend.VTable, "has_program")) v.has_program = hasProgramVt;
        if (@hasField(be.Backend.VTable, "turn")) v.turn = turnVt;
        if (@hasField(be.Backend.VTable, "turn_slots")) v.turn_slots = turnSlotsVt;
        if (@hasField(be.Backend.VTable, "turn_check")) v.turn_check = turnCheckVt;
        v.proc_start = procStartVt;
        v.proc_list = procListVt;
        v.proc_signal = procSignalVt;
        v.proc_input = procInputVt;
        v.proc_resize = procResizeVt;
        v.proc_read = procReadVt;
        v.proc_attached = procAttachedVt;
        v.session_open = sessionOpenVt;
        v.session_list = sessionListVt;
        v.session_close = sessionCloseVt;
        v.proc_agent_live = procAgentLiveVt;
        v.peck_allow = peckAllowVt;
        v.peck_refusal = peckRefusalVt;
        v.gc = gcVt;
        v.limits = limitsVt;
        v.upload_fs = uploadFsVt;
        v.turn_order = turnOrderVt;
        v.turn_meta = turnMetaVt;
        v.sched_queue = schedQueueVt;
        v.exec_ended = execEndedVt;
        v.take_sched_turns = takeSchedTurnsVt;
        v.snapshot = snapshotVt;
        v.deferred_fd = deferredFdVt;
        v.deferred_take = deferredTakeVt;
        v.resume_async = resumeAsyncVt;
        v.port = portVt;
        break :blk v;
    };

    fn me(p: *anyopaque) *Modules {
        return @ptrCast(@alignCast(p));
    }

    // ---- dx-env: proc.* / session.* ----

    fn procStartVt(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, instance_name: []const u8, spec: be.ProcStart) be.Outcome([]const u8) {
        const self = me(p);
        self.holdEvents();
        defer self.releaseEvents();
        const rname = if (std.mem.eql(u8, spec.restart, "on-failure")) "on_failure" else if (std.mem.eql(u8, spec.restart, "on-resume")) "on_resume" else spec.restart;
        const restart = std.meta.stringToEnum(proc_mod.Restart, rname) orelse
            return be.fail([]const u8, protocol.code.bad_params, "restart must be never, on-failure, on-resume or always");
        return switch (proc_mod.start(self, a, caller, instance_name, .{ .name = spec.name, .argv = spec.argv, .env = spec.env, .cwd = spec.cwd, .restart = restart, .pty = if (spec.pty) |t| .{ .rows = t.rows, .cols = t.cols } else null, .agent = spec.agent })) {
            .fail => |f| .{ .fail = f },
            .ok => |r| .{ .ok = r.proc },
        };
    }

    fn procListVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8) be.Outcome([]const be.ProcRow) {
        const self = me(p);
        const rows = switch (proc_mod.list(self, a, instance_name)) {
            .fail => |f| return .{ .fail = f },
            .ok => |r| r,
        };
        const out = a.alloc(be.ProcRow, rows.len) catch return be.fail([]const be.ProcRow, protocol.code.internal, "out of memory");
        for (rows, out) |r, *o| o.* = .{ .name = r.name, .kind = r.kind, .state = r.state, .pid = r.pid, .started_ms = r.started_ms, .exit_code = r.exit_code, .signal = r.signal, .attached = r.attached, .restarts = r.restarts, .output_bytes = r.output_bytes, .adopted = r.adopted, .tty = r.tty };
        return .{ .ok = out };
    }

    fn procSignalVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, proc_name: []const u8, sig: []const u8) be.Outcome(void) {
        const self = me(p);
        const s = proc_mod.parseSignal(sig) orelse return be.fail(void, protocol.code.bad_params, "signal must be TERM, KILL, INT, HUP, STOP or CONT");
        return proc_mod.signal(self, a, instance_name, proc_name, s);
    }

    fn procResizeVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, proc_name: []const u8, rows: u16, cols: u16) be.Outcome(void) {
        if (std.mem.eql(u8, proc_name, interactive.proc_name)) if (interactive.wake(me(p), a, instance_name)) |why| return be.fail(void, protocol.code.invalid_state, why);
        return proc_mod.resize(me(p), a, instance_name, proc_name, rows, cols);
    }

    fn procInputVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, proc_name: []const u8, data: []const u8, eof: bool) be.Outcome(usize) {
        if (std.mem.eql(u8, proc_name, interactive.proc_name)) if (interactive.wake(me(p), a, instance_name)) |why| return be.fail(usize, protocol.code.invalid_state, why);
        return proc_mod.input(me(p), a, instance_name, proc_name, data, eof);
    }

    fn procReadVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, proc_name: []const u8, since: u64, max: usize, serial: u64) be.Outcome(be.ProcChunk) {
        return switch (proc_mod.read(me(p), a, instance_name, proc_name, since, max, serial)) {
            .fail => |f| .{ .fail = f },
            .ok => |r| .{ .ok = .{ .data = r.data, .next = r.next, .from = r.from, .done = r.done, .exit_code = r.exit_code, .signal = r.signal, .serial = r.serial } },
        };
    }

    fn procAttachedVt(p: *anyopaque, instance_name: []const u8, proc_name: []const u8, serial: u64, up: bool) void {
        const self = me(p);
        if (up and std.mem.eql(u8, proc_name, interactive.proc_name)) {
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            if (interactive.wake(self, ar.allocator(), instance_name)) |why| self.say("peck live {s}: {s}", .{ instance_name, why });
        }
        proc_mod.attachDelta(self, instance_name, proc_name, serial, up);
    }

    fn procAgentLiveVt(p: *anyopaque, instance_name: []const u8) bool {
        return interactive.isLive(me(p), instance_name);
    }

    fn peckRefusalVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8) ?[]const u8 {
        return net_mod.peckRefusal(me(p), a, instance_name);
    }

    fn peckAllowVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, domain: []const u8) be.Outcome(void) {
        return net_mod.allowPeck(me(p), a, instance_name, domain);
    }

    fn sessionOpenVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, spec: be.SessionOpen) be.Outcome(void) {
        const self = me(p);
        const V = void;
        if (self.brokenRefusal(a, instance_name)) |e| return .{ .fail = e };
        _ = self.st.get(instance_name) catch |e| return be.lookupError(V, a, instance_name, e);
        if (!session_mod.validName(spec.session)) return be.fail(V, protocol.code.bad_params, "session must be 1..32 chars of [a-z0-9-]");
        if (turn_mod.checkSpawn(a, .{ .kind = spec.agent, .model = spec.model, .tools = spec.tools }, false)) |why| return be.fail(V, protocol.code.bad_params, why);
        if (session_mod.read(self, a, instance_name, spec.session) != null)
            return be.fail(V, protocol.code.exists, std.fmt.allocPrint(a, "instance '{s}' already has a session '{s}'", .{ instance_name, spec.session }) catch "session exists");
        if (session_mod.list(self, a, instance_name).len >= session_mod.max_sessions)
            return be.fail(V, protocol.code.limit_reached, "too many sessions on this instance (32 at most)");
        if (self.rung == .full) if (images.agentImageProblem(a, self.io, self.paths.data_dir, (self.st.get(instance_name) catch unreachable).imageSlice())) |why|
            return be.fail(V, protocol.code.unsupported, why);
        session_mod.write(self, a, instance_name, spec.session, .{ .kind = spec.agent, .model = spec.model, .tools = spec.tools }) catch |e|
            return be.fromError(V, a, "session", "save", e);
        self.say("instance {s}: session {s} opened ({s})", .{ instance_name, spec.session, spec.agent });
        return .{ .ok = {} };
    }

    fn sessionListVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8) be.Outcome([]const be.SessionRow) {
        const self = me(p);
        const R = []const be.SessionRow;
        _ = self.st.get(instance_name) catch |e| return be.lookupError(R, a, instance_name, e);
        var out: std.ArrayList(be.SessionRow) = .empty;
        const cur_sess: ?[]const u8 = if (self.turns.map.get(instance_name)) |t| t.sess else null;
        for (session_mod.list(self, a, instance_name)) |sn| {
            const sm = session_mod.read(self, a, instance_name, sn) orelse continue;
            out.append(a, .{ .session = sn, .agent = sm.kind, .model = sm.model, .harness_session = sm.session, .turn = if (cur_sess != null and std.mem.eql(u8, cur_sess.?, sn)) turn_mod.turnState(self, instance_name) else "idle" }) catch {};
        }
        return .{ .ok = out.items };
    }

    fn sessionCloseVt(p: *anyopaque, a: std.mem.Allocator, instance_name: []const u8, sn: []const u8) be.Outcome(void) {
        const self = me(p);
        const V = void;
        _ = self.st.get(instance_name) catch |e| return be.lookupError(V, a, instance_name, e);
        if (self.turns.map.get(instance_name)) |t| if (std.mem.eql(u8, t.sess, sn))
            return be.fail(V, protocol.code.busy, "a turn is running in this session; wait for it or cancel it first");
        if (interactive.liveSession(self, instance_name)) |ls| if (std.mem.eql(u8, ls, sn))
            return be.fail(V, protocol.code.busy, "Claude is live in this session; end it first");
        // c4-gc: keep the harness id so the transcript is known as a closed session's.
        const closed_id: ?[]const u8 = if (session_mod.read(self, a, instance_name, sn)) |sm| sm.session else null;
        const removed = session_mod.remove(self, instance_name, sn) catch |e|
            return be.fromError(V, a, "agent", "close the session", e);
        if (!removed)
            return be.fail(V, protocol.code.not_found, std.fmt.allocPrint(a, "instance '{s}' has no session '{s}'", .{ instance_name, sn }) catch "no such session");
        gc_mod.noteClosed(self, instance_name, sn, closed_id);
        self.say("instance {s}: session {s} closed", .{ instance_name, sn });
        return .{ .ok = {} };
    }

    fn gcVt(p: *anyopaque, a: std.mem.Allocator, req: be.GcRequest) be.Outcome(be.GcResult) {
        return gc_mod.runNow(me(p), a, req);
    }

    fn limitsVt(p: *anyopaque) be.LiveLimits {
        const self = me(p);
        return .{ .l = self.cfg.limits, .turn_timeout_ms = config.effectiveTurnTimeoutMs(&self.cfg) };
    }

    /// dx-limits: commit (rename into place) or remove a streamed upload's
    /// temp file in the workspace; storage is rescanned on a later tick.
    fn portVt(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, admin: bool, req: be.PortRequest) be.Outcome([]const be.PortRow) {
        return net_mod.portOp(me(p), a, caller, admin, req);
    }

    fn uploadFsVt(p: *anyopaque, a: std.mem.Allocator, name: []const u8, op: be.UploadFsOp, tmp: []const u8, final: []const u8) be.Outcome(u64) {
        const self = me(p);
        _ = self.st.get(name) catch |e| return be.fromError(u64, a, "instance", "upload", e);
        // p6-store: the workspace of an offloaded instance is on the
        // backend; a file written into the empty tree would be lost at resume.
        if (offload_mod.transferring(self, name)) return be.fail(u64, protocol.code.busy, offload_mod.busyMessage(a, name));
        if (offload_mod.isOffloaded(self, name)) return be.fail(u64, protocol.code.invalid_state, self.evictedMessage(a, name));
        const ws = fsx.openWorkspace(self.data_fd, name, false) catch |e| return be.fromError(u64, a, "instance", "upload", e);
        defer fsx.closeFd(ws);
        const r: be.Outcome(u64) = switch (op) {
            .commit => if (fsx.renameIn(ws, tmp, final)) |n| .{ .ok = n } else |e| fsx.failFor(u64, a, "upload commit", final, e),
            .remove => if (fsx.unlinkIn(ws, tmp)) .{ .ok = 0 } else |e| fsx.failFor(u64, a, "upload abort", tmp, e),
        };
        if (self.stor.entry(name)) |i| i.dirty = true else |_| {}
        return r;
    }

    fn deferredFdVt(p: *anyopaque) i32 {
        return offload_mod.eventFd(me(p));
    }

    fn deferredTakeVt(p: *anyopaque, a: std.mem.Allocator) []const be.DeferredDone {
        const self = me(p);
        self.holdEvents();
        defer self.releaseEvents();
        var out: std.ArrayList(be.DeferredDone) = .empty;
        offload_mod.reap(self, a, &out);
        return out.items;
    }

    /// p6-store: `resume` whose storage download (an offloaded instance)
    /// runs on a worker; the reply is deferred until it is back and the
    /// resume finished (resumeReply).
    fn resumeAsyncVt(p: *anyopaque, a: std.mem.Allocator, name: []const u8, token: u64) be.Outcome(std.json.Value) {
        const self = me(p);
        self.defer_token = token;
        defer self.defer_token = 0;
        return self.resumeReply(a, name);
    }

    /// The reply object of a `resume`: {name, state, has_program}.
    pub fn resumeReply(self: *Modules, a: std.mem.Allocator, name: []const u8) be.Outcome(std.json.Value) {
        const r = lifecycle(self, a, name, .@"resume");
        switch (r) {
            .fail => |f| return .{ .fail = f },
            .ok => |state| {
                var o = protocol.Obj.init(a);
                o.str(a, "name", a.dupe(u8, name) catch "") catch {};
                o.str(a, "state", state) catch {};
                if (self.st.get(name)) |_| o.boolean(a, "has_program", self.hasProgram(name)) catch {} else |_| {}
                return .{ .ok = o.value() };
            },
        }
    }

    fn snapshotVt(p: *anyopaque, a: std.mem.Allocator, req: be.SnapshotRequest) be.Outcome(std.json.Value) {
        const self = me(p);
        self.holdEvents();
        defer self.releaseEvents();
        return checkpoint_mod.serve(self, a, req);
    }

    /// A turn's `<inst>.agent.result`, journaled (and its actions fired)
    /// when the server sends it; its seq clears the turn marker once durable.
    fn journalEventVt(p: *anyopaque, topic: []const u8, source: []const u8, payload: ?std.json.Value, owner: ?u32) u64 {
        const self = me(p);
        self.holdEvents();
        defer self.releaseEvents();
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const actor: ?u32 = if (owner) |o| (if (isAdmin(o)) null else o) else null;
        const r = self.emitCore(ar.allocator(), topic, source, payload, actor);
        if (r.err != null or r.seq == 0) return 0;
        if (std.mem.endsWith(u8, topic, ".agent.result")) {
            turn_mod.saveLastResult(self, protocol.topicHead(topic), payload, loop_mod.wallMs());
            turn_mod.resultRecorded(self, protocol.topicHead(topic), r.seq);
        }
        return r.seq;
    }

    /// Every agent instance's saved last result (turn.saveLastResult), read
    /// once when the server starts so a restart keeps them (jf2-chaos2).
    fn lastResultsVt(p: *anyopaque, a: std.mem.Allocator) []const be.SavedResult {
        const self = me(p);
        const ids = self.st.reg.list(a) catch return &.{};
        var out: std.ArrayList(be.SavedResult) = .empty;
        for (ids) |id| {
            const r = turn_mod.loadLastResult(self, a, id) orelse continue;
            out.append(a, .{ .name = id, .payload = r.payload, .ended_ms = r.ended_ms }) catch break;
        }
        return out.items;
    }

    fn takeSeqVt(p: *anyopaque) u64 {
        return me(p).st.j.takeSeq() catch 0;
    }

    /// jf2-turn: a turn on an agent instance the daemon evicted (idle,
    /// memory pressure) resumes it first, as `pelican resume` would.
    pub fn resumeForTurn(self: *Modules, a: std.mem.Allocator, name: []const u8) be.Outcome([]const u8) {
        // dx-lifecycle: manual (or auto_resume = false) waits for `resume`.
        if (lifecycle_mod.policyOf(self, name)) |pol| if (pol.mode == .manual or pol.auto_resume == false)
            return be.fail([]const u8, protocol.code.invalid_state, std.fmt.allocPrint(a, "lifecycle '{s}' ({s}) does not auto-resume; run `pelican resume {s}` first", .{ pol.name, @tagName(pol.mode), name }) catch "this lifecycle does not auto-resume; resume it first");
        return lifecycle(self, a, name, .@"resume");
    }

    fn turnVt(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, req: be.TurnRequest) be.Outcome(be.TurnHandle) {
        if (me(p).brokenRefusal(a, req.name)) |e| return .{ .fail = e };
        return turn_mod.start(me(p), a, caller, req);
    }

    fn turnSlotsVt(p: *anyopaque, a: std.mem.Allocator, name: []const u8) be.TurnSlots {
        return admission.slots(me(p), a, name);
    }

    fn turnCheckVt(p: *anyopaque, a: std.mem.Allocator, name: []const u8) be.TurnCheck {
        if (me(p).brokenRefusal(a, name)) |e| return .{ .err = e };
        var out = admission.check(me(p), a, name);
        // A live Claude: no turn is started or left queued behind it.
        if (interactive.isLive(me(p), name))
            out.err = .{ .code = protocol.code.busy, .message = interactive.busy_msg };
        return out;
    }

    fn ownerOf(p: *anyopaque, name: []const u8) ?u32 {
        return me(p).owners.get(name);
    }

    // ---- scheduler (dx-sched, sched.zig) ----

    fn turnOrderVt(p: *anyopaque) ?governor.policy.TurnOrder {
        return me(p).gov.policy.turnOrder();
    }

    fn turnMetaVt(p: *anyopaque, a: std.mem.Allocator, name: []const u8) governor.policy.TurnMeta {
        const self = me(p);
        var t: governor.policy.TurnMeta = .{ .owner = self.owners.get(name) };
        const meta = self.st.get(name) catch return t;
        t.priority = meta.priority;
        if (self.profileOf(name)) |r| {
            t.setProfile(r.profile);
            if (profilePriority(&self.cfg, r.profile)) |pr| t.priority = pr;
        }
        t.memory = admission.estimate(self, a, name);
        return t;
    }

    fn execEndedVt(p: *anyopaque, name: []const u8) void {
        me(p).stor.markDirty(name);
    }

    fn schedQueueVt(p: *anyopaque, q: []const governor.external.QueuedTurn) void {
        me(p).sched.setQueue(q);
    }

    fn drain(p: *anyopaque, a: std.mem.Allocator) []const be.Event {
        const self = me(p);
        const out = a.alloc(be.Event, self.out.items.len) catch return &.{};
        for (self.out.items, 0..) |e, i| out[i] = .{
            .topic = a.dupe(u8, e.topic) catch "",
            .source = a.dupe(u8, e.source) catch "",
            .seq = e.seq,
            .payload = if (e.payload) |pl| cloneJson(a, pl) else null,
            .owner = e.owner,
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
        // Events of this plan dispatch after the spawn returns (last defer).
        self.holdEvents();
        defer self.releaseEvents();
        const R = be.InstanceRow;
        // dx-secrets: a project is joined only by a listed owner.
        const caller_uid: u32 = if (spec.caller) |c| c.uid else linux.geteuid();
        const project: []const u8 = spec.project orelse "";
        if (project.len > 0) {
            const pw = platform.paths.passwdEntry(a, caller_uid) catch null;
            switch (egress.secrets.projectOwner(&self.cfg, project, caller_uid, if (pw) |e| e.name else "")) {
                .ok => {},
                .unknown => return be.fail(R, protocol.code.bad_params, std.fmt.allocPrint(a, "unknown project '{s}'; the operator declares [projects.{s}] owners = [...] in the config", .{ project, project }) catch "unknown project"),
                .denied => return be.fail(R, protocol.code.permission_denied, std.fmt.allocPrint(a, "uid {d} is not an owner of project '{s}' ([projects.{s}] owners)", .{ caller_uid, project, project }) catch "not a project owner"),
            }
        }
        // dx-profiles: the one resolve of the spawn path (ADR 0002 §4).
        const pname = profiles.pick(&self.cfg, spec.profile);
        const res = profiles.resolve(&self.cfg, pname, .{ .memory_max = spec.memory_max, .cpu_weight = spec.cpu_weight }) catch |e| switch (e) {
            error.UnknownProfile => return be.fail(R, protocol.code.bad_params, std.fmt.allocPrint(a, "unknown profile '{s}'; define [profiles.{s}] in the config (`pelican config show` lists the profiles)", .{ pname, pname }) catch "unknown profile"),
            error.MemoryOutOfRange => {
                const b = profiles.boundsOf(&self.cfg, pname).?;
                return be.fail(R, protocol.code.bad_params, if (pname.len == 0)
                    std.fmt.allocPrint(a, "memory must be between {f} and {f} (instance.memory_min/max)", .{ Size{ .b = b.min }, Size{ .b = b.max } }) catch "memory out of range"
                else
                    std.fmt.allocPrint(a, "memory must be between {f} and {f} (profile '{s}' memory_min/max within instance.memory_min/max)", .{ Size{ .b = b.min }, Size{ .b = b.max }, pname }) catch "memory out of range");
            },
        };
        const mem = res.memory_max;
        var meta = makeMeta(spec.name, spec.image, mem, res.cpu_weight) orelse
            return be.fail(R, protocol.code.bad_params, "instance name must be 1..63 chars of [a-z0-9-]; image name likewise");
        if (pname.len > 0) {
            meta.pids_max = res.pids_max;
            meta.cpu_max_pct = @intFromFloat(@round(res.cpu_max * 100));
            // Aggregate budget: a floor that can never fit, or non-evictable
            // floors above the pool, are refused now, not queued forever.
            const pool = self.floorPool();
            if (res.memory_min > pool)
                return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "profile '{s}': memory_min {f} can never fit the governor's pool {f} (host.memory less the runtime reserve)", .{ pname, Size{ .b = res.memory_min }, Size{ .b = pool } }) catch "profile memory_min never fits");
            if (!res.hibernate) {
                const pinned = self.pinnedFloors(a);
                if (pinned +| res.memory_min > pool)
                    return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "profile '{s}' has hibernate = false: non-evictable instances would guarantee {f} + {f} > the pool {f}; destroy one, use an evictable profile, or raise host.memory", .{ pname, Size{ .b = pinned }, Size{ .b = res.memory_min }, Size{ .b = pool } }) catch "non-evictable floors exceed the pool");
            }
        }
        // dx-net: the spawn's network (or the profile's) must exist and fit this rung.
        const net_name: []const u8 = switch (net_mod.checkSpawn(self, a, spec.network, res.network, if (spec.caller) |c| c.uid else linux.geteuid())) {
            .ok => |n| n,
            .refuse => |why| return be.fail(R, protocol.code.bad_params, why),
        };
        // dx-lifecycle: --lifecycle, else the profile's, else [instance].
        const lname = lifecycle_mod.pick(&self.cfg, spec.lifecycle, res.lifecycle);
        var lpol: ?lifecycle_mod.Policy = null;
        if (lname.len > 0) {
            var pol = lifecycle_mod.resolve(&self.cfg, lname) catch
                return be.fail(R, protocol.code.bad_params, std.fmt.allocPrint(a, "unknown lifecycle '{s}'; use ephemeral, persistent, reactive, resident, scheduled, manual or define [lifecycle.{s}] in the config", .{ lname, lname }) catch "unknown lifecycle");
            if (pol.mode == .scheduled and spec.argv.len == 0)
                return be.fail(R, protocol.code.bad_params, std.fmt.allocPrint(a, "lifecycle '{s}' is scheduled: it needs a program to run on each tick (--argv / `-- cmd ...`)", .{lname}) catch "scheduled needs a program");
            if (pol.mode == .resident and res.hibernate) {
                const pool = self.floorPool();
                const pinned = self.pinnedFloors(a);
                if (pinned +| res.memory_min > pool)
                    return be.fail(R, protocol.code.limit_reached, std.fmt.allocPrint(a, "lifecycle '{s}' is resident: non-evictable instances would guarantee {f} + {f} > the pool {f}; destroy one, pick another lifecycle, or raise host.memory", .{ lname, Size{ .b = pinned }, Size{ .b = res.memory_min }, Size{ .b = pool } }) catch "non-evictable floors exceed the pool");
            }
            pol.created_ms = loop_mod.wallMs();
            lpol = pol;
        }
        // p6-iso: agent sessions bind their CLI and home into a namespaces
        // sandbox; an extension backend runs workloads on its own terms.
        if (spec.agent != null and self.iso.kind == .extension)
            return be.fail(R, protocol.code.unsupported, std.fmt.allocPrint(a, "agent sessions need [isolation] backend = \"namespaces\"; this daemon uses {s} (spawn a program instance instead)", .{self.cfg.isolation.backend}) catch "agent sessions need the namespaces isolation backend");
        if (spec.agent) |ag| if (turn_mod.checkSpawn(a, ag, spec.argv.len > 0) orelse @import("harness.zig").checkAgent(self, a, ag.kind)) |why| return be.fail(R, protocol.code.bad_params, why);
        // Agent instance: kind, model, tools and the d5-mcp config (MCP
        // servers, hooks, settings) are recorded at birth in agent.json.
        var agent_meta: ?turn_mod.Meta = null;
        if (spec.session) |sn| {
            if (spec.agent == null) return be.fail(R, protocol.code.bad_params, "session names an agent session: it needs --agent");
            if (!session_mod.validName(sn)) return be.fail(R, protocol.code.bad_params, "session must be 1..32 chars of [a-z0-9-]");
        }
        if (spec.agent) |ag| {
            var why: []const u8 = "";
            const am = turn_mod.metaFor(a, ag, &why) catch |e| return if (e == error.InvalidSpec) be.fail(R, protocol.code.bad_params, why) else be.fail(R, protocol.code.internal, "out of memory");
            // d5-mcp r1: refused at spawn too, not first at the turn.
            if (self.rung == .limits_only) if (turn_mod.containmentNeed(am)) |what|
                return be.fail(R, protocol.code.bad_params, std.fmt.allocPrint(a, "{s} (--{s})", .{ agents_mod.limits_only_refusal, what }) catch agents_mod.limits_only_refusal);
            agent_meta = am;
        }
        if (spec.argv.len > 0) if (spec.caller) |c| {
            const d = hostexec.decide(self.rung, self.allowHostExec(), c.uid, linux.geteuid());
            switch (d) {
                .refuse_unknown_rung => return be.fail(R, protocol.code.unsupported, d.message()),
                .refuse_not_opted_in, .refuse_caller => return be.fail(R, protocol.code.permission_denied, d.message()),
                .host, .isolated => {},
            }
        };
        // The image is referenced (store lock shared) until the instance
        // record naming it is durable, so `image rm` cannot delete it in
        // between: rm either sees the record or ran first (then: not found).
        var ref: ?images.Ref = null;
        defer if (ref) |*rf| rf.release();
        if (spec.image.len > 0) {
            ref = images.acquireRef(a, self.io, self.paths.data_dir, spec.image) catch
                return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "image '{s}' not found; `pelican image ls` lists built images", .{spec.image}) catch "image not found");
        } else if ((spec.argv.len > 0 or spec.agent != null) and self.rung == .full and self.iso.kind == .namespaces) {
            const img = if (spec.agent != null) images.defaultAgentImage(a, self.io, self.paths.data_dir) orelse "" else self.imageFor(a, "");
            if (img.len == 0) return be.fail(R, protocol.code.not_found, if (spec.agent != null)
                "no agent image built; run `pelican image create agent` first (or pass --image)"
            else
                "no image built; run `pelican image create minimal` first");
            ref = images.acquireRef(a, self.io, self.paths.data_dir, img) catch
                return be.fail(R, protocol.code.not_found, std.fmt.allocPrint(a, "image '{s}' not found; `pelican image ls` lists built images", .{img}) catch "image not found");
            @memcpy(meta.image[0..img.len], img);
            meta.image_len = @intCast(img.len);
        }
        if (spec.agent != null and self.rung == .full) if (images.agentImageProblem(a, self.io, self.paths.data_dir, meta.imageSlice())) |why|
            return be.fail(R, protocol.code.unsupported, why);
        if (self.hostStorageRefusal(a, "spawn", true)) |msg| return be.fail(R, protocol.code.limit_reached, msg);
        meta.storage_max = if (pname.len > 0) res.storage_max else self.storageLimit();
        meta.created_ms = loop_mod.wallMs();
        meta.last_active_ms = meta.created_ms;
        // Admission: plan with this request included.
        const req: governor.Request = self.request(.{ .name = spec.name, .mem = mem, .memory_min = res.memory_min, .cpu_weight = meta.cpu_weight, .arrived_ms = meta.created_ms });
        var admit: ?governor.Admit = null;
        var queued: ?[]const u8 = null;
        // Queued admits planned after this one start once it has (return).
        defer self.startDeferred(a);
        if (spec.argv.len > 0) {
            if (self.st.get(spec.name)) |_| return be.fail(R, protocol.code.exists, nameTaken(a, spec.name)) else |_| {}
            const snap = self.snapshot(a, req) catch return be.fail(R, protocol.code.internal, "out of memory");
            const plan = self.gov.plan(a, snap) catch |e| return be.fromError(R, a, "governor", "plan", e);
            for (plan.reject) |rj| if (std.mem.eql(u8, rj.id, spec.name))
                return be.fail(R, protocol.code.limit_reached, rejectMessage(a, rj.reason));
            for (plan.queue) |q| if (std.mem.eql(u8, q.id, spec.name)) {
                queued = @tagName(q.reason);
            };
            // Its owner is recorded only after admission: the requester uid
            // goes in now, or the cross-owner guard would not know it.
            admit = self.applyAs(a, plan, spec.name, if (spec.caller) |c| c.uid else linux.geteuid());
            if (admit == null and queued == null) {
                if (plan.slot_shortfall > 0) return be.fail(R, protocol.code.limit_reached, "slot_shortfall: max_active_instances reached and nothing can be evicted (preemption off)");
                queued = "pending";
            }
        }
        if (self.st.get(spec.name)) |_| return be.fail(R, protocol.code.exists, nameTaken(a, spec.name)) else |_| {}
        // Born with its agent config and an incomplete-spawn marker (one
        // atomic rename): a daemon killed before the spawn answers leaves
        // an instance the next start rolls back, never a half-made one
        // (jf2-chaos2).
        var born: [6]store.Store.NewFile = undefined;
        var nborn: usize = 0;
        born[nborn] = .{ .name = spawn_incomplete_file, .data = "" };
        nborn += 1;
        // dx-profiles: the resolved values are its launch record (a restart
        // or re-adopt reads them back; a reload re-resolves them).
        if (pname.len > 0) {
            born[nborn] = .{ .name = profiles.record_file, .data = profiles.encode(a, res) catch return be.fail(R, protocol.code.internal, "out of memory") };
            nborn += 1;
        }
        if (net_name.len > 0) {
            born[nborn] = .{ .name = net_mod.record_file, .data = net_name };
            nborn += 1;
        }
        if (lpol) |pol| {
            born[nborn] = .{ .name = lifecycle_mod.record_file, .data = lifecycle_mod.encode(a, pol) catch return be.fail(R, protocol.code.internal, "out of memory") };
            nborn += 1;
        }
        if (agent_meta) |am| {
            born[nborn] = .{ .name = "agent.json", .data = turn_mod.metaJson(a, am) catch return be.fail(R, protocol.code.internal, "out of memory") };
            nborn += 1;
        }
        _ = self.st.createWith(meta, born[0..nborn]) catch |e| return be.fromError(R, a, "store", "create", e);
        // dx-env: a first session not named `default` (spawn.session).
        if (agent_meta) |am| if (spec.session) |sn| if (!std.mem.eql(u8, sn, session_mod.default_name)) {
            session_mod.write(self, a, spec.name, sn, am) catch |e| {
                _ = self.st.destroy(spec.name, .{ .processes_stopped = true }) catch {};
                return be.fromError(R, a, "agent", "write the session file", e);
            };
            _ = turn_mod.retireLegacyMetaDurable(self, spec.name) catch |e| {
                _ = self.st.destroy(spec.name, .{ .processes_stopped = true }) catch {};
                return be.fromError(R, a, "agent", "retire agent.json", e);
            };
        };
        if (test_hooks and self.crash_at_spawn) {
            // Test hook (PELICAN_TEST_CRASH_AT=spawn): die like kill -9.
            _ = linux.kill(linux.getpid(), linux.SIG.KILL);
        }
        // Quota in force before anything runs (hard: the project id is on
        // the empty trees, so every write is charged).
        self.storageAdmit(spec.name);
        if (ref) |*rf| {
            rf.release();
            ref = null;
        }
        var ok = false;
        defer if (!ok) {
            // A cgroup that cannot be removed keeps the record (destroy retries).
            if (self.dropGroup(spec.name)) {
                _ = self.st.destroy(spec.name, .{ .processes_stopped = true }) catch {};
                self.forget(spec.name);
            }
        };
        const pa = self.instAlloc(spec.name) catch return be.fail(R, protocol.code.internal, "out of memory");
        const key = pa.dupe(u8, spec.name) catch return be.fail(R, protocol.code.internal, "out of memory");
        self.owners.put(self.gpa, key, if (spec.caller) |c| c.uid else linux.geteuid()) catch return be.fail(R, protocol.code.internal, "out of memory");
        // A fresh unique id per spawn: a destroyed-then-reused name never
        // inherits an instance: grant or an instance budget count.
        {
            var raw: [8]u8 = undefined;
            egress.gateway.fillEntropy(&raw);
            const hex = std.fmt.bytesToHex(raw, .lower);
            self.idents.put(self.gpa, key, .{ .iid = pa.dupe(u8, &hex) catch return be.fail(R, protocol.code.internal, "out of memory"), .project = pa.dupe(u8, project) catch return be.fail(R, protocol.code.internal, "out of memory") }) catch return be.fail(R, protocol.code.internal, "out of memory");
        }
        // What it runs (and who owns it) is durable before it ever runs: a
        // resume after a daemon restart relaunches the same program.
        const ls = self.defaultSpec(pa, spec.name, spec.argv) catch return be.fail(R, protocol.code.internal, "out of memory");
        self.persistSpec(a, spec.name, ls, if (spec.caller) |c| c.uid else linux.geteuid()) catch |e| return switch (e) {
            error.UidRangeFull => be.fail(R, protocol.code.limit_reached, a.dupe(u8, self.launchDiag()) catch "no free instance uid; widen security.uid_range"),
            else => be.fromError(R, a, "store", "persist launch spec", e),
        };
        if (spec.argv.len > 0) {
            self.specs.put(self.gpa, key, ls) catch return be.fail(R, protocol.code.internal, "out of memory");
            if (queued) |why| {
                const in_fd = if (spec.stdin_fd >= 0) dupFd(spec.stdin_fd) else -1;
                self.pending.append(self.gpa, .{ .name = key, .mem = mem, .memory_min = res.memory_min, .cpu_weight = meta.cpu_weight, .arrived_ms = meta.created_ms, .reason = why, .stdin_fd = in_fd }) catch {
                    fsx.closeFd(in_fd);
                    return be.fail(R, protocol.code.internal, "out of memory");
                };
                self.say("governor: queued {s} ({s})", .{ spec.name, why });
            } else {
                self.startInstance(a, spec.name, admit, spec.stdin_fd) catch |e| return launchFail(R, a, "launch", e, self.launchDiag());
            }
        } else {
            // Workspace-only instance: cgroup now, a process on first resume.
            _ = self.ensureGroup(spec.name) catch |e| return if (e == error.NoSpace) be.fail(R, protocol.code.limit_reached, no_space_msg) else be.fromError(R, a, "cgroup", "create instance group", e);
            // Agent instance: kind, model and tools are durable before any turn.
        }
        // The spawn is complete only once its marker is gone, durably
        // (unlink + instance dir fsync) before the reply says so.
        if (!turn_mod.setMarkerDurable(self, spec.name, spawn_incomplete_file, false))
            return be.fail(R, protocol.code.internal, "spawn could not be completed (removing its spawn.incomplete marker failed); rolled back");
        ok = true;
        const m = self.st.get(spec.name) catch return .{ .ok = .{ .name = spec.name, .state = "created", .memory_max = mem, .has_program = spec.argv.len > 0 } };
        return .{ .ok = self.row(a, m) };
    }

    fn exec(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, name: []const u8, argv: []const []const u8) be.Outcome(be.ExecHandle) {
        const self = me(p);
        const H = be.ExecHandle;
        if (self.brokenRefusal(a, name)) |e| return .{ .fail = e };
        const d = hostexec.decide(self.rung, self.allowHostExec(), caller.uid, linux.geteuid());
        switch (d) {
            .refuse_unknown_rung => return be.fail(H, protocol.code.unsupported, d.message()),
            .refuse_not_opted_in, .refuse_caller => return be.fail(H, protocol.code.permission_denied, d.message()),
            .host, .isolated => {},
        }
        const meta = self.st.get(name) catch |e| return be.lookupError(H, a, name, e);
        // Storage first: an instance it evicted says why, not just "hibernated".
        if (self.storageRefusal(a, name, "exec")) |msg| return be.fail(H, protocol.code.limit_reached, msg);
        if (meta.state == .evicted)
            return be.fail(H, protocol.code.invalid_state, self.evictedMessage(a, name));
        // A parked instance is woken first: an exec into a frozen group
        // would freeze with it. A failed wake refuses. An exec refused for
        // another reason (below) never wakes it.
        if (d == .host) {
            if (park_mod.ensureLaunchable(self, a, name, "exec")) |msg| return be.fail(H, protocol.code.invalid_state, msg);
            const oom_base = self.oomBase(name);
            var h = self.hostExec(a, name, argv) catch |e| return hostExecFail(a, e);
            self.oomWatch(name, &h, oom_base);
            meta.last_active_ms = loop_mod.wallMs();
            return .{ .ok = h };
        }
        // dx-env: an agent instance (or one with named processes) runs the
        // exec in its namespace anchor, started on demand.
        if (!self.hasProgram(name) and (turn_mod.readMeta(self, a, name) != null or proc_mod.liveCount(self, name) > 0)) {
            if (meta.state == .evicted)
                return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' is hibernated; resume it first", .{name}) catch "instance hibernated");
            _ = self.ensureHolder(a, name) catch |e| return launchFail(H, a, "exec (anchor)", e, self.launchDiag());
        } else if (!self.hasProgram(name))
            return be.fail(H, protocol.code.no_program, std.fmt.allocPrint(a, "instance {s} has no program; spawn it with -- <command>", .{name}) catch "instance has no program; spawn it with -- <command>");
        if (self.adopted.contains(name))
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' was re-adopted after a daemon restart: its processes run on, but exec needs a fresh launch; hibernate and resume it", .{name}) catch "instance re-adopted; hibernate and resume it");
        if (self.procs.contains(name)) if (park_mod.ensureLaunchable(self, a, name, "exec")) |msg| return be.fail(H, protocol.code.invalid_state, msg);
        const proc = self.procs.get(name) orelse {
            if (self.last_oom.contains(name))
                return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' was killed: out of memory; resume it or raise --memory", .{name}) catch "instance was killed: out of memory; resume it or raise --memory");
            return be.fail(H, protocol.code.invalid_state, std.fmt.allocPrint(a, "instance '{s}' has no running process (state {s}); resume it first", .{ name, @tagName(meta.state) }) catch "instance not running");
        };
        var diag: isolation.Diag = .{};
        // OOM baseline before the exec exists: a kill during its start
        // counts too.
        const oom_base = self.oomBase(name);
        // Its own child cgroup: a storage stop kills this exec's whole tree,
        // setsid or not, and nothing else (jf2-root2).
        const cg_fd = self.execGroup(name) catch |e| return be.fromError(H, a, "cgroup", "create the exec's cgroup", e);
        var cg_keep = false;
        defer if (!cg_keep) fsx.closeFd(cg_fd);
        // Enter scratch lives in the request arena, not the instance's.
        const child = iso_backend.join(a, proc.child, .{ .argv = argv, .env = execEnv(a, &proc), .stdin = .devnull, .stdout = .pipe, .stderr = .pipe, .diag = &diag, .rlimits = fsizeRlimit(a, self.fsizeLimit(name)) catch null, .cgroup_fd = if (cg_fd >= 0) cg_fd else null }) catch |e| {
            if (diag.len > 0) return be.fail(H, protocol.code.internal, std.fmt.allocPrint(a, "exec: {s} ({s})", .{ diag.message(), @errorName(e) }) catch "exec failed");
            return be.fromError(H, a, "isolation", "exec (enter)", e);
        };
        if (self.groupFor(name) == null and !hasPidNs(child)) {
            self.killTransient(child, name);
            return be.fail(H, protocol.code.unsupported, no_containment_msg);
        }
        // The server owns the fds; isolation keeps only its policy ref.
        var h: be.ExecHandle = .{
            .pidfd = dupFd(child.pidfd),
            .stdout_fd = if (child.stdout) |fd| dupFd(fd) else -1,
            .stderr_fd = if (child.stderr) |fd| dupFd(fd) else -1,
            .warning = describeReduced(a, child.reduced),
            .cg_fd = cg_fd,
        };
        cg_keep = true;
        self.oomWatch(name, &h, oom_base);
        iso_backend.destroy(child);
        meta.last_active_ms = loop_mod.wallMs();
        return .{ .ok = h };
    }

    /// A fresh `x-<seq>` exec leaf of the instance cgroup (dir fd, caller
    /// owns), or -1 when the instance has no cgroup (rootless without
    /// delegation: the storage stop then falls back to the exec's session,
    /// which a setsid() escapes; see ARCHITECTURE).
    fn execGroup(self: *Modules, name: []const u8) !i32 {
        const g = self.groupFor(name) orelse return -1;
        if (self.exec_seq == 0) self.exec_seq = @intCast(@max(1, loop_mod.wallMs()));
        return cgroup.createExecGroup(g.*, &self.exec_seq);
    }

    /// Let the server tell an OOM-killed exec (result reason "oom"): the
    /// instance cgroup and its oom_kill count now.
    pub fn oomWatch(self: *Modules, name: []const u8, h: *be.ExecHandle, base: ?u64) void {
        const g = self.groupFor(name) orelse return;
        h.oom_base = base orelse return;
        h.oom_fd = dupFd(g.fd);
    }

    /// The instance's oom_kill count now (null = no cgroup / unreadable).
    pub fn oomBase(self: *Modules, name: []const u8) ?u64 {
        const g = self.groupFor(name) orelse return null;
        const s = cgroup.stats(g.*) catch return null;
        return s.events_oom_kill;
    }

    /// The instance's memory.events oom_kill rose since the last exit or
    /// OOM we reported for this cgroup generation.
    fn oomSince(self: *Modules, name: []const u8) bool {
        const count = self.oomPeek(name) orelse return false;
        if (self.cg_info.getPtr(name)) |ci| ci.oom_reported = count;
        return true;
    }

    /// The new oom_kill count when it rose past the last reported one.
    fn oomPeek(self: *Modules, name: []const u8) ?u64 {
        const g = self.groupFor(name) orelse return null;
        const s = cgroup.stats(g.*) catch return null;
        const ci = self.cg_info.getPtr(name) orelse return null;
        return if (s.events_oom_kill > ci.oom_reported) s.events_oom_kill else null;
    }

    /// `<id>.failed` for the owner: `code` (exit code or signal, null =
    /// unknown) and `reason` ("" = none).
    fn publishFailed(self: *Modules, name: []const u8, code: ?struct { exited: bool, v: i32 }, reason: []const u8) void {
        const oa = self.out_arena.allocator();
        var o = protocol.Obj.init(oa);
        o.str(oa, "instance", oa.dupe(u8, name) catch return) catch return;
        if (code) |c| o.int(oa, if (c.exited) "exit_code" else "signal", c.v) catch return;
        if (reason.len > 0) o.str(oa, "reason", reason) catch return;
        if (std.mem.eql(u8, reason, "oom")) o.str(oa, "message", oomMessage(oa, .{ .signal = if (code) |c| (if (c.exited) 0 else c.v) else 0, .memory_max = if (self.st.get(name)) |mt| mt.memory_max else |_| 0 })) catch return;
        if (std.mem.eql(u8, reason, "oom")) self.markOom(name, if (code) |c| (if (c.exited) 0 else c.v) else 0);
        const topic = std.fmt.allocPrint(oa, "{s}.failed", .{name}) catch return;
        self.say("instance {s} -> {s}{s}{s}", .{ name, topic, if (reason.len > 0) " reason " else "", reason });
        self.publish(topic, "pelican", o.value(), name);
    }

    /// limits_only host exec (gated by `decide`; not a security boundary).
    fn hostExec(self: *Modules, a: std.mem.Allocator, name: []const u8, argv: []const []const u8) !be.ExecHandle {
        if (self.groupFor(name) == null) return error.NoCgroup;
        const ws = try fsx.openWorkspace(self.data_fd, name, true);
        defer fsx.closeFd(ws);
        const cg_fd = try self.execGroup(name);
        errdefer fsx.closeFd(cg_fd);
        var h = try hostexec.spawn(a, .{
            .argv = argv,
            .cwd_fd = ws,
            .cgroup_fd = cg_fd,
            .creds = if (linux.geteuid() == 0) .{ .uid = self.settings.exec_uid, .gid = self.settings.exec_gid } else null,
        });
        h.cg_fd = cg_fd;
        return h;
    }

    fn read(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, offset: u64, max: usize) be.Outcome(be.ReadResult) {
        const self = me(p);
        if (self.brokenRefusal(a, name)) |e| return .{ .fail = e };
        _ = self.st.get(name) catch |e| return be.fromError(be.ReadResult, a, "instance", "read", e);
        // p6-store: an offloaded workspace is on the backend (r211).
        if (offload_mod.treeRefusal(self, a, name, "read")) |e| return .{ .fail = e };
        const ws = fsx.openWorkspace(self.data_fd, name, false) catch |e| return be.fromError(be.ReadResult, a, "instance", "read", e);
        defer fsx.closeFd(ws);
        return fsx.readIn(a, ws, path, offset, max);
    }

    fn write(p: *anyopaque, a: std.mem.Allocator, name: []const u8, path: []const u8, data: []const u8, opts: be.WriteOpts) be.Outcome(u64) {
        const self = me(p);
        if (self.brokenRefusal(a, name)) |e| return .{ .fail = e };
        _ = self.st.get(name) catch |e| return be.fromError(u64, a, "instance", "write", e);
        // p6-store: a write into the empty tree of an offloaded instance
        // would be wiped by the resume (review r211): resume first. The
        // agent home stays local (`--home`).
        if (!opts.home) if (offload_mod.treeRefusal(self, a, name, "write")) |e| return .{ .fail = e };
        // Soft quota: no growth while over, nor a write that would pass the
        // limit; an empty write (truncate) is how space comes back.
        if (data.len > 0) {
            if (self.storageRefusal(a, name, "write")) |msg| return be.fail(u64, protocol.code.limit_reached, msg);
            if (storage.writeWouldExceed(self.stor.get(name), data.len, self.storageLimitFor(name)))
                return be.fail(u64, protocol.code.limit_reached, std.fmt.allocPrint(a, "write refused: {f} more would take instance '{s}' past its storage limit ({f} used of {f}, instance.storage_max)", .{ storage.Human{ .b = data.len }, name, storage.Human{ .b = self.stor.get(name).?.used }, storage.Human{ .b = self.storageLimitFor(name) } }) catch "write refused: storage limit");
        }
        if (opts.home and (data.len > 0 or opts.append))
            return be.fail(u64, protocol.code.bad_params, "write --home only empties a file in the agent home (`pelican write <name> --home <path> < /dev/null`), to free space");
        if (opts.home) return self.emptyHomeFile(a, name, path);
        const ws = fsx.openWorkspace(self.data_fd, name, true) catch |e| return be.fromError(u64, a, "instance", "write", e);
        defer fsx.closeFd(ws);
        var r: be.Outcome(u64) = .{ .ok = data.len };
        fsx.writeInRaw(ws, path, data, opts.append, self.writeOwner(name)) catch |e| {
            r = switch (e) {
                // ENOSPC / EDQUOT: the instance's limit (bytes or inodes)
                // only when its live kernel usage says so (jf2-root2).
                error.NoSpace, error.DiskQuota => be.fail(u64, protocol.code.limit_reached, std.fmt.allocPrint(a, "write {s}: {s}", .{ path, turn_mod.diskFullWhy(self, a, name, if (e == error.DiskQuota) error.DiskQuota else error.NoSpaceLeft) }) catch "write: no space"),
                else => fsx.failFor(u64, a, "write", path, e),
            };
        };
        // Rescanned on a later tick (never inline); until then the bytes
        // count against it, so back-to-back writes cannot slip past.
        if (self.stor.entry(name)) |i| {
            if (r == .ok and i.projid == 0) i.used +|= data.len;
            i.dirty = true;
        } else |_| {}
        return r;
    }

    /// `write --home`: empty one existing file in the agent home, as the
    /// instance's own user (fsx.truncateHomeAs): never creates anything,
    /// refuses symlinks, hard links, other owners and non-regular files.
    fn emptyHomeFile(self: *Modules, a: std.mem.Allocator, name: []const u8, path: []const u8) be.Outcome(u64) {
        const home = turn_mod.openHomeRo(self, name) orelse return be.fail(u64, protocol.code.not_found, std.fmt.allocPrint(a, "instance '{s}' has no agent home (it is made by its first turn)", .{name}) catch "no agent home");
        defer fsx.closeFd(home);
        // Root: the instance's recorded host ids (the turn's user). Rootless:
        // files are ours (user namespace maps the instance to our uid).
        const as = self.writeOwner(name);
        if (linux.geteuid() == 0 and as == null)
            return be.fail(u64, protocol.code.invalid_state, std.fmt.allocPrint(a, "write --home {s}: instance '{s}' has no recorded user yet; nothing was done", .{ path, name }) catch "no recorded user");
        const owner_uid = if (as) |o| o.uid else linux.geteuid();
        const why = fsx.truncateHomeAs(home, path, as, owner_uid) catch |e| return switch (e) {
            error.BadPath => be.fail(u64, protocol.code.bad_params, "write --home: path must be relative to the agent home ($HOME of a turn), without '..'"),
            else => be.fromError(u64, a, "agent", "write --home", e),
        };
        if (why != .ok) {
            const code = switch (why) {
                .not_found => protocol.code.not_found,
                .escapes, .hard_linked, .wrong_owner, .access_denied => protocol.code.permission_denied,
                .not_regular => protocol.code.bad_params,
                else => protocol.code.internal,
            };
            return be.fail(u64, code, std.fmt.allocPrint(a, "write --home {s}: {s}", .{ path[0..@min(path.len, 200)], why.message() }) catch why.message());
        }
        if (self.stor.entry(name)) |i| i.dirty = true else |_| {}
        return .{ .ok = 0 };
    }

    /// Who `write` hands new workspace files to: on a root daemon, the
    /// instance's host uid/gid (its launch record, else this daemon's
    /// launch identity: the sandbox user on full and light). Rootless
    /// already writes as the instance's user; host uid 0 (limits_only as
    /// root) is left alone.
    fn writeOwner(self: *Modules, name: []const u8) ?fsx.Owner {
        if (linux.geteuid() != 0) return null;
        // With a uid pool an instance without a record has no ids yet.
        const ids = self.host_ids.get(name) orelse if (self.pool != null) return null else self.launchIdentity();
        if (ids.uid == 0 or ids.gid == 0) return null;
        return .{ .uid = ids.uid, .gid = ids.gid };
    }

    /// Stop the instance's processes. False: not verifiably stopped; the
    /// process stays tracked (and charged) for a retry.
    fn stopProc(self: *Modules, name: []const u8) bool {
        // A running agent turn is killed and reaped first (it is not in procs).
        if (!turn_mod.stopFor(self, name)) return false;
        // Its gateway token dies with it (rotated by the next turn).
        turn_mod.revokeToken(self, name);
        // Named processes (dx-env) die with the environment.
        proc_mod.stopInstance(self, name);
        const p = self.procs.getPtr(name) orelse return true;
        // Already dead from an OOM kill the exit path has not reported
        // yet: reported here, once the stop is confirmed.
        const oom = if (pidfdGone(p.child.pidfd, 0)) self.oomPeek(name) else null;
        // Everything in the instance cgroup goes, not just the main pid.
        if (!self.killChildNs(p.child, name, p.pidns_ino)) return false;
        if (oom) |count| {
            if (self.cg_info.getPtr(name)) |ci| ci.oom_reported = count;
            self.publishFailed(name, null, "oom");
        }
        const kv = self.procs.fetchRemove(name).?;
        net_mod.onStop(self, name);
        kv.value.free(self.gpa);
        return true;
    }

    /// Stop the processes and remove the instance cgroup; only once both
    /// are confirmed is the instance evicted (and its capacity credited).
    /// On failure nothing is reported evicted: the instance stays tracked
    /// and charged, and a later hibernate or destroy retries.
    pub fn hibernate(self: *Modules, a: std.mem.Allocator, name: []const u8) be.Outcome([]const u8) {
        const S = []const u8;
        const meta = self.st.get(name) catch |e| return be.lookupError(S, a, name, e);
        // Its processes end: files they held open unlinked are freed.
        self.stor.markDirty(name);
        if (meta.state == .evicted and !self.groups.contains(name)) return .{ .ok = "evicted" };
        // p6-fix: named processes with restart on-resume/always come back at resume.
        proc_mod.saveForResume(self, a, name);
        if (!self.stopProc(name)) {
            proc_mod.dropResume(self, name);
            return be.fail(S, protocol.code.internal, std.fmt.allocPrint(a, "hibernate {s}: its process could not be stopped; it is still tracked, retry", .{name}) catch "hibernate: process not stopped");
        }
        if (!self.dropGroup(name))
            return be.fail(S, protocol.code.internal, std.fmt.allocPrint(a, "hibernate {s}: the instance cgroup could not be emptied and removed; processes may remain. Still tracked; retry", .{name}) catch "hibernate: cgroup not removed");
        _ = self.dropAdopted(name);
        if (meta.state == .evicted) return .{ .ok = "evicted" };
        if (meta.state == .created) _ = self.st.resumeInstance(a, name) catch {};
        _ = self.st.evict(name, null) catch |e| {
            // The process and cgroup are already gone: record the state
            // that is true (evicted; resume relaunches from the files on
            // disk), not `active`. The registry changes even when the
            // journal cannot take the record (disk full).
            self.st.transition(name, .evicted) catch {};
            const o = be.fromError(S, a, "store", "evict", e);
            return be.fail(S, o.fail.code, std.fmt.allocPrint(a, "{s}; the process is stopped and the instance is evicted, but its checkpoint was not written (the workspace files are kept)", .{o.fail.message}) catch o.fail.message);
        };
        return .{ .ok = "evicted" };
    }

    fn resumeInner(self: *Modules, a: std.mem.Allocator, name: []const u8, meta: anytype) be.Outcome([]const u8) {
        const S = []const u8;
        switch (park_mod.wake(self, a, name, "resume")) {
            .woken => |ms| return .{ .ok = std.fmt.allocPrint(a, "woken in {d} ms", .{ms}) catch "woken" },
            .storage_holds => return be.fail(S, protocol.code.limit_reached, std.fmt.allocPrint(a, "unparked, but still frozen by storage limit; free space or raise instance.storage_max (see `pelican status {s}`)", .{name}) catch "still frozen by storage limit"),
            .failed => |why| return be.fail(S, protocol.code.internal, std.fmt.allocPrint(a, "instance could not be woken: {s}", .{why}) catch "instance could not be woken"),
            .not_parked => {},
        }
        if (self.procs.contains(name)) return .{ .ok = @tagName(meta.state) };
        if (self.pendingIndex(name) != null) return .{ .ok = "queued" };
        if (self.adopted.contains(name)) return .{ .ok = @tagName(meta.state) };
        // p6-store: an offloaded workspace comes back first (admission
        // inside), on a worker: a client `resume` waits for it (deferred
        // reply, then this runs again); any other caller answers busy.
        switch (offload_mod.startRestore(self, a, name, self.defer_token)) {
            .none => {},
            .refused => |r| return be.fail(S, r.code, r.msg),
            .started => return if (self.defer_token != 0) be.deferred(S) else be.fail(S, protocol.code.busy, offload_mod.restoringMessage(a, name)),
        }
        if (self.storageRefusal(a, name, "resume")) |msg| return be.fail(S, protocol.code.limit_reached, msg);
        if (self.hostStorageRefusal(a, "resume", false)) |msg| return be.fail(S, protocol.code.limit_reached, msg);
        self.stor.reserve(name);
        self.stor.markDirty(name);
        if (self.specs.get(name) == null) {
            if (meta.state == .evicted or meta.state == .created) _ = self.st.resumeInstance(a, name) catch |e| return be.fromError(S, a, "store", "resume", e);
            // Workspace-only: its cgroup comes back (host exec runs there).
            _ = self.ensureGroup(name) catch |e| return if (e == error.NoSpace) be.fail(S, protocol.code.limit_reached, no_space_msg) else be.fromError(S, a, "cgroup", "create instance group", e);
        } else {
            const snap = self.snapshot(a, .{ .id = name, .kind = .@"resume", .memory_min = @min(if (self.profileOf(name)) |r| r.memory_min else self.cfg.instance.memory_min, meta.memory_max), .memory_default = meta.memory_max, .memory_max = meta.memory_max, .cpu_weight = meta.cpu_weight, .arrived_ms = loop_mod.wallMs() }) catch return be.fail(S, protocol.code.internal, "out of memory");
            const plan = self.gov.plan(a, snap) catch |e| return be.fromError(S, a, "governor", "plan", e);
            for (plan.reject) |rj| if (std.mem.eql(u8, rj.id, name)) return be.fail(S, protocol.code.limit_reached, rejectMessage(a, rj.reason));
            for (plan.queue) |q| if (std.mem.eql(u8, q.id, name))
                return be.fail(S, protocol.code.busy, std.fmt.allocPrint(a, "resume queued by the governor ({s}); retry shortly", .{@tagName(q.reason)}) catch "busy");
            const ad = self.apply(a, plan, name) orelse
                return be.fail(S, protocol.code.busy, "resume held by the governor (memory not freed yet); retry shortly");
            defer self.startDeferred(a);
            self.startInstance(a, name, ad, -1) catch |e| return launchFail(S, a, "relaunch", e, self.launchDiag());
        }
        const m = self.st.get(name) catch return .{ .ok = "active" };
        m.last_active_ms = loop_mod.wallMs();
        return .{ .ok = @tagName(m.state) };
    }

    fn lifecycle(p: *anyopaque, a: std.mem.Allocator, name: []const u8, op: be.Lifecycle) be.Outcome([]const u8) {
        const self = me(p);
        // Hibernating an instance an offload is archiving is harmless (it
        // is evicted already; only its hold marker is written).
        if (op != .destroy) if (self.brokenRefusal(a, name)) |e| if (!(op == .hibernate and offload_mod.transferring(self, name))) return .{ .fail = e };
        if (op == .destroy and offload_mod.transferring(self, name)) return be.fail([]const u8, protocol.code.busy, offload_mod.busyMessage(a, name));
        self.holdEvents();
        defer self.releaseEvents();
        const S = []const u8;
        const meta = self.st.get(name) catch |e| return be.lookupError(S, a, name, e);
        switch (op) {
            .checkpoint => {
                const info = self.st.checkpoint(name, null, null) catch |e| return be.fromError(S, a, "store", "checkpoint", e);
                return .{ .ok = std.fmt.allocPrint(a, "checkpointed (generation {d})", .{info.generation}) catch "checkpointed" };
            },
            .hibernate => {
                // An agent instance the user hibernated stays so until
                // `pelican resume` (a turn does not resume it): the hold is
                // on disk (fsynced) before anything is stopped, or the
                // hibernate is refused.
                const agent = self.isAgentInstance(name);
                const was_evicted = meta.state == .evicted;
                if (agent and !turn_mod.writeMarker(self, name, turn_mod.user_hold_file, "", true))
                    return be.fail(S, protocol.code.internal, std.fmt.allocPrint(a, "hibernate {s}: cannot record the hold (instances/{s}/{s}) durably; nothing was stopped. Check the data dir (space, permissions) and retry", .{ name, name, turn_mod.user_hold_file }) catch "hibernate: cannot record the hold");
                const r = self.hibernate(a, name);
                if (r == .fail and agent and !was_evicted) _ = turn_mod.setMarker(self, name, turn_mod.user_hold_file, false);
                return r;
            },
            .@"resume" => {
                const r = self.resumeInner(a, name, meta);
                // The user's hold goes only once the resume succeeded.
                if (r == .ok) _ = turn_mod.setMarker(self, name, turn_mod.user_hold_file, false);
                // p6-fix: named processes saved at the hibernate start again
                // (not while the resume is still queued: it has no namespace yet).
                if (r == .ok and !std.mem.eql(u8, r.ok, "queued")) proc_mod.restoreOnResume(self, a, name);
                return r;
            },
            .destroy => {
                if (!self.stopProc(name))
                    return be.fail(S, protocol.code.internal, std.fmt.allocPrint(a, "destroy {s}: its process could not be stopped; the instance is kept; retry destroy", .{name}) catch "destroy: process not stopped");
                _ = self.dropAdopted(name);
                if (self.pendingIndex(name)) |i| fsx.closeFd(self.pending.orderedRemove(i).stdin_fd);
                // Stopped only once the cgroup is verifiably gone.
                if (!self.dropGroup(name))
                    return be.fail(S, protocol.code.internal, std.fmt.allocPrint(a, "destroy {s}: the instance cgroup could not be emptied and removed; processes may remain. The instance is kept; retry destroy", .{name}) catch "destroy: cgroup not removed; retry");
                // The remote copy of an offloaded workspace goes only after
                // the local destroy committed (best effort, logged).
                const remote = offload_mod.remoteKey(self, a, name);
                self.st.destroy(name, .{ .processes_stopped = true }) catch |e| return be.fromError(S, a, "store", "destroy", e);
                self.forget(name);
                net_mod.forget(self, name);
                if (remote) |k| offload_mod.dropRemote(self, a, name, k);
                return .{ .ok = "destroyed" };
            },
        }
    }

    const EmitCore = struct { seq: u64 = 0, durable: bool = false, pending: bool = false, actions: u32 = 0, err: ?anyerror = null };

    fn journal(self: *Modules, a: std.mem.Allocator, kind: []const u8, topic: []const u8, source: []const u8, payload: ?std.json.Value) EmitCore {
        var rec = protocol.Obj.init(a);
        rec.str(a, "kind", kind) catch {};
        rec.str(a, "topic", topic) catch {};
        rec.str(a, "source", source) catch {};
        rec.put(a, "payload", payload orelse .null) catch {};
        var res: EmitCore = .{};
        // One seq per event: a journaled event keeps the seq the journal
        // gave it (durable once fsynced); only an event the journal refused
        // outright (blocked, nothing buffered) takes a fallback seq, below
        // the persisted floor so no restart hands it out again. If not even
        // the floor can move, the event fails.
        if (std.json.Stringify.valueAlloc(a, rec.value(), .{})) |bytes| {
            if (self.st.appendEvent(bytes)) |seq| {
                res.seq = seq;
                res.durable = self.st.j.durable_seq >= seq;
                res.pending = !res.durable;
                return res;
            } else |_| {}
        } else |_| {}
        res.seq = self.st.j.takeSeq() catch |e| {
            res.err = e;
            return res;
        };
        return res;
    }

    fn flush(p: *anyopaque) be.FlushState {
        const self = me(p);
        self.st.j.tick() catch {};
        return .{ .durable_seq = self.st.j.durable_seq, .blocked = self.st.j.healthState() != .ok };
    }

    /// `actor`: whose rights the actions it fires run with; null = the
    /// daemon (an admin). A non-admin may only act on instances it owns.
    fn emitCore(self: *Modules, a: std.mem.Allocator, topic: []const u8, source: []const u8, payload: ?std.json.Value, actor: ?u32) EmitCore {
        var res = self.journal(a, "event", topic, source, payload);
        if (self.chain >= max_action_chain) {
            if (self.dispatcher != null) self.say("actions: {s} is {d} action hops from its request; no further actions fire (rule loop?)", .{ topic, self.chain });
            return res;
        }
        if (self.dispatcher) |*d| {
            const text = if (payload) |pl| std.json.Stringify.valueAlloc(a, pl, .{}) catch "" else "";
            var fails: std.ArrayList(actions.Failure) = .empty;
            const plans = d.matchReport(a, .{ .topic = topic, .source = source, .seq = res.seq, .payload = text }, &fails) catch &.{};
            for (fails.items) |f| {
                self.say("action {s}: skipped: {s}", .{ f.action, @errorName(f.err) });
                // Visible to admins like any action failure (no instance
                // owner known here): a payload that could not be created
                // is not only a log line.
                self.publishActionFailed(f.action, "", topic, @errorName(f.err), null);
            }
            for (plans) |plan| {
                if (actor) |uid| if (self.owners.get(plan.instance) != uid) {
                    self.say("action {s}: refused: publisher uid {d} of {s} may not act on instance {s}", .{ plan.action.name, uid, topic, plan.instance });
                    continue;
                };
                if (self.runAction(a, plan, topic)) res.actions += 1;
            }
            if (plans.len > 0 and plans[0].payload_file.len > 0) if (self.payload_dir) |*pd| pd.remove(plans[0].payload_file);
        }
        return res;
    }

    /// One matched action: exec in the instance if it runs, else spawn it
    /// with the action's command. The payload arrives on stdin through a
    /// fresh open of the payload file per child (no shared offset).
    /// True when the action's program was started (or its spawn admitted).
    fn runAction(self: *Modules, a: std.mem.Allocator, plan: actions.Plan, topic: []const u8) bool {
        self.say("action {s}: {s} -> instance {s}", .{ plan.action.name, topic, plan.instance });
        var stdin_fd: i32 = -1;
        if (plan.payload_file.len > 0) {
            // A payload that cannot be opened fails the action: the program
            // never runs on an empty stdin instead of its event.
            const pd = if (self.payload_dir) |*d| d else {
                self.actionFailed(plan, topic, "payload dir unavailable");
                return false;
            };
            stdin_fd = (if (self.fail_payload) error.OpenFailed else pd.openRead(plan.payload_file)) catch |e| {
                self.actionFailed(plan, topic, @errorName(e));
                return false;
            };
        }
        defer fsx.closeFd(stdin_fd);
        const stdin: isolation.Stdio = if (stdin_fd >= 0) .{ .fd = stdin_fd } else .devnull;
        if (self.storageRefusal(a, plan.instance, "action")) |msg| {
            self.actionFailed(plan, topic, msg);
            return false;
        }
        // Never a child into a frozen group: a parked target is woken first.
        if (self.procs.contains(plan.instance)) if (park_mod.ensureLaunchable(self, a, plan.instance, "action")) |msg| {
            self.actionFailed(plan, topic, msg);
            return false;
        };
        if (self.procs.get(plan.instance)) |proc| {
            // Its own exec leaf, like an exec (killable as one tree).
            const cg_fd = self.execGroup(plan.instance) catch -1;
            defer fsx.closeFd(cg_fd);
            const child = iso_backend.join(a, proc.child, .{ .argv = plan.command, .env = execEnv(a, &proc), .stdin = stdin, .stdout = .devnull, .stderr = .devnull, .rlimits = fsizeRlimit(a, self.fsizeLimit(plan.instance)) catch null, .cgroup_fd = if (cg_fd >= 0) cg_fd else null }) catch |e| {
                self.say("action {s}: exec in {s}: {s}", .{ plan.action.name, plan.instance, @errorName(e) });
                return false;
            };
            if (self.groupFor(plan.instance) == null and !hasPidNs(child)) {
                self.killTransient(child, plan.instance);
                self.say("action {s}: {s}", .{ plan.action.name, no_containment_msg });
                return false;
            }
            self.bg.append(self.gpa, dupFd(child.pidfd)) catch {};
            iso_backend.destroy(child);
            return true;
        }
        if (self.st.get(plan.instance)) |meta| {
            // Visible, not only a log line: the target's owner (and admins)
            // see pelican.action.failed with the reason and its state.
            const state = if (self.pendingIndex(plan.instance) != null) "queued" else @tagName(meta.state);
            self.say("action {s}: instance {s} exists but is not running (state {s}); resume it to run actions", .{ plan.action.name, plan.instance, state });
            self.publishActionFailedState(plan.action.name, plan.instance, topic, "target_not_running", state, self.owners.get(plan.instance));
            return false;
        } else |_| {}
        const r = spawn(self, a, .{ .name = plan.instance, .memory_max = plan.memory_max, .cpu_weight = plan.action.cpu_weight, .argv = plan.command, .stdin_fd = stdin_fd });
        if (r == .fail) {
            self.say("action {s}: spawn {s}: {s}", .{ plan.action.name, plan.instance, r.fail.message });
            return false;
        }
        if (plan.hibernate_after) self.markHibernateAfter(plan.instance);
        // Queued by the governor: it has not started (yet).
        return !std.mem.eql(u8, r.ok.state, "queued");
    }

    /// The instance's last end was an OOM kill (`signal` 0 = unknown).
    /// Saved in its instance dir, so a restarted daemon still says so.
    fn markOom(self: *Modules, name: []const u8, signal: i32) void {
        if (self.last_oom.contains(name)) return;
        const mm: u64 = if (self.st.get(name)) |meta| meta.memory_max else |_| 0;
        const e: OomEnd = .{ .signal = signal, .memory_max = mm, .at_ms = loop_mod.wallMs() };
        const ia = self.instAlloc(name) catch return;
        self.last_oom.put(self.gpa, ia.dupe(u8, name) catch return, e) catch return;
        var b: [96]u8 = undefined;
        const txt = std.fmt.bufPrint(&b, "{d} {d} {d}\n", .{ e.signal, e.memory_max, e.at_ms }) catch return;
        if (!turn_mod.writeMarker(self, name, oom_end_file, txt, false))
            self.say("instance {s}: cannot save its OOM end marker ({s}); a restarted daemon will not report it", .{ name, oom_end_file });
    }

    /// A fresh start (or destroy): the OOM end no longer describes it.
    fn clearOom(self: *Modules, name: []const u8) void {
        _ = self.last_oom.remove(name);
        if (!turn_mod.setMarker(self, name, oom_end_file, false))
            self.say("instance {s}: cannot remove its old OOM end marker ({s}); a restarted daemon may report a stale OOM end", .{ name, oom_end_file });
    }

    /// Restart: the OOM ends saved by an earlier run.
    fn loadOomEnds(self: *Modules) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const ids = self.st.reg.list(ar.allocator()) catch return;
        for (ids) |id| {
            var b: [96]u8 = undefined;
            const txt = turn_mod.readMarker(self, id, oom_end_file, &b) orelse continue;
            const e = parseOomEnd(txt) orelse continue;
            const ia = self.instAlloc(id) catch continue;
            const gop = self.last_oom.getOrPut(self.gpa, ia.dupe(u8, id) catch continue) catch continue;
            gop.value_ptr.* = e;
        }
    }

    /// "out of memory: killed by the kernel OOM killer (signal 9) at its
    /// memory_max 64 MiB", in `a`.
    fn oomMessage(a: std.mem.Allocator, e: OomEnd) []const u8 {
        var sb: [32]u8 = undefined;
        const sig = if (e.signal > 0) (std.fmt.bufPrint(&sb, " (signal {d})", .{e.signal}) catch "") else "";
        if (e.memory_max == 0) return std.fmt.allocPrint(a, "out of memory: killed by the kernel OOM killer{s}", .{sig}) catch "out of memory";
        return std.fmt.allocPrint(a, "out of memory: killed by the kernel OOM killer{s} at its memory_max {d} MiB", .{ sig, e.memory_max >> 20 }) catch "out of memory";
    }

    /// Remember that `name`'s program, when it exits, hibernates it.
    fn markHibernateAfter(self: *Modules, name: []const u8) void {
        if (self.hib_after.contains(name)) return;
        const ia = self.instAlloc(name) catch return;
        self.hib_after.put(self.gpa, ia.dupe(u8, name) catch return, {}) catch {};
    }

    /// An action that could not run: logged and published as
    /// `pelican.action.failed` for the target's owner.
    fn actionFailed(self: *Modules, plan: actions.Plan, topic: []const u8, why: []const u8) void {
        self.say("action {s}: {s} -> instance {s}: payload not delivered ({s}); action not run", .{ plan.action.name, topic, plan.instance, why });
        self.publishActionFailed(plan.action.name, plan.instance, topic, why, self.owners.get(plan.instance));
    }

    fn publishActionFailed(self: *Modules, action: []const u8, inst: []const u8, topic: []const u8, why: []const u8, owner: ?u32) void {
        self.publishActionFailedState(action, inst, topic, why, "", owner);
    }

    /// `state` (if not "") is the target instance's state.
    fn publishActionFailedState(self: *Modules, action: []const u8, inst: []const u8, topic: []const u8, why: []const u8, state: []const u8, owner: ?u32) void {
        const oa = self.out_arena.allocator();
        var o = protocol.Obj.init(oa);
        o.str(oa, "action", oa.dupe(u8, action) catch return) catch return;
        if (inst.len > 0) o.str(oa, "instance", oa.dupe(u8, inst) catch return) catch return;
        o.str(oa, "topic", oa.dupe(u8, topic) catch return) catch return;
        o.str(oa, "reason", why) catch return;
        if (state.len > 0) o.str(oa, "state", state) catch return;
        // Queued, so it reaches awaiters after the event that fired it.
        self.hold(.{ .topic = "pelican.action.failed", .source = "pelican", .payload = o.value(), .owner = owner, .deliver_only = true });
    }

    fn emit(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, topic: []const u8, source: []const u8, payload: ?std.json.Value) be.Outcome(be.EmitResult) {
        const self = me(p);
        // `<id>.*` of an existing instance is the daemon's space. Its owner
        // and admins (who may see it exists) are refused; anyone else gets
        // the answer a free topic gets, so the refusal never tells them a
        // name is taken, but the event stays theirs alone: not journaled,
        // no actions, delivered only back to them.
        const head = protocol.topicHead(topic);
        const exists = head.len < topic.len and (self.owners.contains(head) or (if (self.st.get(head)) |_| true else |_| false));
        if (exists) {
            const owner = self.owners.get(head);
            if (isAdmin(caller.uid) or (if (owner) |o| o == caller.uid else false))
                return be.fail(be.EmitResult, protocol.code.permission_denied, std.fmt.allocPrint(a, "topics '{s}.*' belong to instance '{s}'; only the daemon publishes them", .{ head, head }) catch "lifecycle topic");
            // Same path as any event (journaled, a real seq), recorded as
            // scoped so nothing treats it as the instance's own event.
            const r = self.journal(a, "scoped_event", topic, source, payload);
            if (r.err) |e| return emitFailed(a, e);
            return .{ .ok = .{ .seq = r.seq, .durable = r.durable, .pending = r.pending, .actions = 0, .scoped = true } };
        }
        const r = self.emitCore(a, topic, source, payload, if (isAdmin(caller.uid)) null else caller.uid);
        if (r.err) |e| return emitFailed(a, e);
        return .{ .ok = .{ .seq = r.seq, .durable = r.durable, .pending = r.pending, .actions = r.actions } };
    }

    fn emitFailed(a: std.mem.Allocator, e: anyerror) be.Outcome(be.EmitResult) {
        return be.fromError(be.EmitResult, a, "journal", "record the event (its seq cannot be persisted)", e);
    }

    fn status(p: *anyopaque, a: std.mem.Allocator) be.Outcome(be.Status) {
        const self = me(p);
        var used: u64 = 0;
        if (self.tree) |t| used = cgroup.memoryCurrent(self.io, t.base) catch 0;
        var active: u32 = 0;
        var total: u32 = 0;
        if (self.st.reg.list(a)) |ids| {
            total = @intCast(ids.len);
            for (ids) |id| if (self.running(id)) {
                active += 1;
            };
        } else |_| {}
        var det: std.ArrayList([]const u8) = .empty;
        const pr = std.fmt.allocPrint;
        const jh = self.st.j.healthState();
        if (jh == .ok or self.jdiag.len == 0)
            det.append(a, pr(a, "journal: {s}", .{@tagName(jh)}) catch "") catch {}
        else
            det.append(a, pr(a, "journal: {s} ({s})", .{ @tagName(jh), self.jdiag.message() }) catch "") catch {};
        const avg: u64 = if (active > 0) used / active else self.cfg.instance.memory_default;
        det.append(a, capacityLine(a, self.budget().pool(), avg, self.cfg.runtime.max_active_instances)) catch {};
        // dx-secrets r1: how codex reaches OpenAI (auth.json mode is past
        // the gateway: no grant, model allowlist or budget holds there).
        const ag = &self.cfg.agents;
        det.append(a, if (ag.@"creds.openai_api_key_file".len > 0)
            "codex creds: gateway key mode (agents.creds.openai_api_key_file; OpenAI grants, models and budgets enforced)"
        else if (ag.@"creds.codex_auth_json_file".len > 0)
            "codex creds: auth.json mode (agents.creds.codex_auth_json_file; the instance can read the login and reaches OpenAI past the gateway: no OpenAI grants, models or budgets)"
        else
            "codex creds: none") catch {};
        // The capacity line is an estimate at the average size, not the
        // admission limit: admission reserves each instance's memory_min
        // and shares the rest elastically.
        const min_fit = self.budget().pool() / @max(self.cfg.instance.memory_min, 1);
        det.append(a, pr(a, "admission: guarantees memory_min ({d} MiB) each, so up to {d} may run at once", .{ self.cfg.instance.memory_min >> 20, @min(min_fit, self.budget().max_active) }) catch "") catch {};
        if (self.last_plan.slot_shortfall > 0) det.append(a, pr(a, "governor: slot_shortfall {d}", .{self.last_plan.slot_shortfall}) catch "") catch {};
        if (self.last_plan.overcommitted) det.append(a, "governor: overcommitted (guarantees above the pool)") catch {};
        if (self.last_plan.shrink_blocked) det.append(a, "governor: parent shrink blocked") catch {};
        var queued: std.ArrayList(be.Status.Queued) = .empty;
        for (self.pending.items) |q| queued.append(a, .{ .name = a.dupe(u8, q.name) catch "", .reason = q.reason }) catch {};
        if (self.reduced_note.len > 0) det.append(a, pr(a, "rung warning: {s}", .{self.reduced_note}) catch "") catch {};
        det.append(a, self.networkLine(a)) catch {};
        if (self.rung_probe.len > 0) det.append(a, pr(a, "rung probe: {s}", .{self.rung_probe}) catch "") catch {};
        det.append(a, self.isolationLine(a)) catch {};
        if (self.tree) |t| det.append(a, pr(a, "cgroup: {s} ({s})", .{ t.base.path, @tagName(t.mode) }) catch "") catch {};
        det.append(a, pr(a, "storage: {s}{s}{s}; instances use {f} of {f} (host.storage), {f} each (instance.storage_max)", .{
            if (self.stor.mode == .hard) "hard (project quota)" else "soft (daemon scan, freeze on overrun",
            if (self.stor.mode == .hard) "" else "; ",
            if (self.stor.mode == .hard) "" else pr(a, "{s})", .{self.stor.why}) catch ")",
            storage.Human{ .b = self.stor.hostUsed() }, storage.Human{ .b = self.cfg.host.storage }, storage.Human{ .b = self.storageLimit() },
        }) catch "") catch {};
        const cks = checkpoint_mod.countAll(self, a);
        det.append(a, pr(a, "checkpoints: {d} ({f}; counted against instance.storage_max and host.storage when taken)", .{ cks.n, storage.Human{ .b = cks.bytes } }) catch "") catch {};
        det.append(a, gc_mod.statusLine(self, a)) catch {};
        // Configured but not live, as the last reload recorded it.
        for (self.computeDrift(a) catch &.{}) |it|
            det.append(a, pr(a, "{s}: {s}: {s}", .{ if (it.kind == .pending) "pending" else "not live", it.key, it.reason }) catch "") catch {};
        var st: be.Status = .{
            .mode = @tagName(self.mode),
            .rung = if (self.rung) |r| @tagName(r) else "unknown",
            .budget = self.cfg.host.memory,
            .used = used,
            .active = active,
            .total = total,
            .data_dir = self.paths.data_dir,
            .config_path = configFile(a, self.paths),
            .degraded = self.currentDegraded(a),
            .storage_used = self.stor.hostUsed(),
            .storage_limit = self.cfg.host.storage,
            .gc = .{
                .last_ms = self.gc.last.at_ms,
                .last_files = self.gc.last.files,
                .last_bytes = self.gc.last.bytes,
                .last_dry_run = self.gc.last.dry_run,
                .files_total = self.gc.files_total,
                .bytes_total = self.gc.bytes_total,
            },
            .scheduler = .{
                .policy = @tagName(self.sched.kind),
                .external = if (self.sched.kind == .external) self.sched.store.last.text() else "none",
                .external_active = self.sched.store.active(),
                .accepted = self.sched.store.accepted_total,
                .refused = self.sched.store.refused_total,
                .dropped = self.sched.store.dropped,
                .clamped = self.sched.store.clamped,
                .last_ms = self.sched.store.last_ms,
                .reservations = @intCast(self.sched.reserved.entries.len),
            },
        };
        if (self.pool_err.len > 0 and linux.geteuid() == 0 and self.rung == .full)
            st.launch_refused = pr(a, "uid range: {s}", .{self.pool_err}) catch self.pool_err
        else if (self.probe_fail.len > 0)
            st.launch_refused = self.probe_fail;
        st.details = det.items;
        st.queued = queued.items;
        st.turns = admission.status(self);
        return .{ .ok = st };
    }

    /// Startup notes that still hold: "no image built" goes once an image
    /// exists.
    fn currentDegraded(self: *Modules, a: std.mem.Allocator) []const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        var have_image: ?bool = null;
        for (self.degraded.items) |d| {
            if (std.mem.startsWith(u8, d, no_image_note)) {
                if (have_image == null) have_image = images.defaultImage(a, self.io, self.paths.data_dir) != null or images.defaultAgentImage(a, self.io, self.paths.data_dir) != null;
                if (have_image.?) continue;
            }
            out.append(a, d) catch return self.degraded.items;
        }
        return out.items;
    }

    fn apiTokensFile(p: *anyopaque, a: std.mem.Allocator) []const u8 {
        return a.dupe(u8, me(p).cfg.api.tokens_file) catch "";
    }
    fn reload(p: *anyopaque, a: std.mem.Allocator) be.Outcome([]const u8) {
        const self = me(p);
        const V = []const u8;
        var fresh = std.heap.ArenaAllocator.init(self.gpa);
        var why: []const u8 = "";
        const cfg = loadConfig(fresh.allocator(), self.io, self.paths, a, &why, null) catch {
            // `why` lives in `a`, so freeing the parse arena first is safe.
            fresh.deinit();
            return be.fail(V, protocol.code.bad_params, std.fmt.allocPrint(a, "config reload refused, old config kept: {s}", .{why}) catch "config reload refused");
        };
        // Compile the new rules before swapping anything: a bad rule keeps
        // the old config and dispatcher.
        const d = switch (self.compileRulesFor(a, cfg)) {
            .ok => |d| d,
            .err => |msg| {
                fresh.deinit();
                return be.fail(V, protocol.code.bad_params, std.fmt.allocPrint(a, "config reload refused, old config kept: {s}", .{msg}) catch "config reload refused");
            },
        };
        // Restart-only values are compared with the startup config; every
        // other setting with what is live (computeDrift reads it back).
        if (!self.boot.captured) self.boot = reload_mod.Boot.of(&self.cfg);
        const ch = reload_mod.changedSet(&self.cfg, &cfg); // before old is freed
        const oom = be.fail(V, protocol.code.internal, "out of memory");

        if (self.dispatcher) |*od| od.deinit(self.gpa);
        self.dispatcher = d;
        self.cfg_arena.deinit();
        self.cfg_arena = fresh;
        self.cfg = cfg;
        self.gov.budget = self.budget();
        // dx-sched: [scheduler] policy and reservations are live.
        self.gov.policy = self.sched.configure(&self.cfg) catch self.gov.policy;
        const pnote = self.profilesReload(a);
        // Launch-time settings: each running instance keeps the values it
        // was launched with (Proc.launch_h); computeDrift compares them with
        // the current ones.
        // cpu/pids/swap and the per-instance caps are written now; host
        // memory follows the governor, run once here so a raise is live at
        // once and a shrink is staged (pending) until the charge fits.
        self.applyLive(a) catch return oom;
        const sfail = self.storageReload(a);
        {
            self.holdEvents();
            defer self.releaseEvents();
            // Parking off (or opted out) now: woken before the governor
            // plans without the park exemption.
            park_mod.reloaded(self, a);
            if (self.snapshot(a, null)) |snap| {
                if (self.gov.plan(a, snap)) |plan| {
                    _ = self.apply(a, plan, null);
                } else |e| self.say("governor plan: {s}", .{@errorName(e)});
            } else |_| {}
        }
        const items = self.computeDrift(a) catch return oom;
        reload_mod.mark(items, &ch);
        self.syncDrift(a);
        switch (reload_mod.outcome(items)) {
            .failed, .pending => |o| {
                const msg = reload_mod.failMessage(a, items) catch return oom;
                self.say("config reload from {s}: {s}", .{ configFile(a, self.paths), msg });
                return be.fail(V, if (o == .failed) protocol.code.not_applied else protocol.code.apply_pending, msg);
            },
            .ok => {},
        }
        const note0 = reload_mod.standingNote(a, items) catch "";
        const note = if (pnote.len == 0) note0 else if (note0.len == 0) pnote else std.fmt.allocPrint(a, "{s}; {s}", .{ pnote, note0 }) catch note0;
        self.say("config reloaded from {s}{s}{s}", .{ configFile(a, self.paths), if (note.len > 0) "; " else "", note });
        if (sfail.len > 0) return be.fail(V, protocol.code.not_applied, std.fmt.allocPrint(a, "config reloaded, but the new storage limits were NOT applied to the project quota of: {s}; those instances keep their old limit (drift) until a reload succeeds", .{sfail}) catch "config reloaded; storage quota limits not applied");
        return .{ .ok = note };
    }

    /// Write the live-applicable settings of self.cfg: the host cpu.max,
    /// pids.max and memory.swap.max on the tree base, and the per-instance
    /// pids.max and memory.swap.max on every running instance (caps every
    /// instance shares; a controller the instances lack is enabled in the
    /// base's own subtree_control). Why a write failed is kept in
    /// `reasons` for computeDrift.
    fn applyLive(self: *Modules, a: std.mem.Allocator) !void {
        var why: std.ArrayList(reload_mod.Item) = .empty;
        defer self.reasons.set(self.gpa, why.items);
        const c = self.cfg;
        const t = self.tree orelse return;
        const want: cgroup.HostLive = .{
            .cpu = c.host.cpu,
            .pids_max = if (c.host.pids_max == 0) null else c.host.pids_max,
            .swap_max = if (c.host.swap == std.math.maxInt(u64)) null else c.host.swap,
        };
        for (try cgroup.applyHostLive(a, t, want)) |m| try why.append(a, .{ .key = m.key, .reason = m.reason, .kind = .failed });
        // Instances: pids must be enabled for them (runtime/ shows what an
        // instance gets).
        if (!cgroup.fs.exists(t.runtime.fd, "pids.max")) {
            if (try cgroup.enableForInstances(a, t, "pids")) |r| {
                try why.append(a, .{ .key = "instance.pids_max", .reason = r, .kind = .failed });
            } else {
                self.tree.?.base.ctl.pids = true;
                self.tree.?.runtime.ctl.pids = true;
                var gi = self.groups.valueIterator();
                while (gi.next()) |g| g.ctl.pids = true;
            }
        }
        var fails = [2]u32{ 0, 0 };
        var first = [2][]const u8{ "", "" };
        var it = self.groups.iterator();
        while (it.next()) |e| {
            const g = e.value_ptr.*;
            var b: [24]u8 = undefined;
            const files = [2][]const u8{ "pids.max", "memory.swap.max" };
            const rec = self.profileOf(e.key_ptr.*);
            const vals = [2]u64{ if (rec) |r| r.pids_max else instancePidsMax(c), if (rec) |r| r.swap_max else instanceSwapMax(c) };
            for (files, vals, 0..) |f, v, i| {
                // A missing memory.swap.max is no swap accounting (computeDrift
                // reports it as not enforceable); a missing pids.max a failure.
                if (i == 1 and !cgroup.fs.exists(g.fd, f)) continue;
                cgroup.fs.write(g.fd, f, fmtMax(&b, v)) catch |err| {
                    if (fails[i] == 0) first[i] = try std.fmt.allocPrint(a, "{s}: {s}", .{ e.key_ptr.*, @errorName(err) });
                    fails[i] += 1;
                };
            }
        }
        const keys = [2][]const u8{ "instance.pids_max", "instance.swap_max" };
        for (fails, 0..) |n, i| if (n > 0) try why.append(a, .{
            .key = keys[i],
            .reason = try std.fmt.allocPrint(a, "not written on {d} running instance(s) (first: {s}); a reload retries", .{ n, first[i] }),
            .kind = .failed,
        });
    }

    /// Everything configured but not live, read from the live state (see
    /// reload.zig for the kinds). A key leaves this list only when live.
    fn computeDrift(self: *Modules, a: std.mem.Allocator) ![]reload_mod.Item {
        var out: std.ArrayList(reload_mod.Item) = .empty;
        const c = self.cfg;
        const boot = if (self.boot.captured) self.boot else reload_mod.Boot.of(&c);
        try out.appendSlice(a, try reload_mod.restartItems(a, boot, &c, &c));
        if (self.tree) |t| {
            const base = t.base.path;
            var cb: [64]u8 = undefined;
            var pb: [24]u8 = undefined;
            var sb: [24]u8 = undefined;
            const want = [3][]const u8{
                cgroup.fmtCpuMax(&cb, c.host.cpu, 100_000) catch "?",
                if (c.host.pids_max == 0) "max" else std.fmt.bufPrint(&pb, "{d}", .{c.host.pids_max}) catch "?",
                fmtMax(&sb, c.host.swap),
            };
            const files = [3][]const u8{ "cpu.max", "pids.max", "memory.swap.max" };
            const keys = [3][]const u8{ "host.cpu", "host.pids_max", "host.swap" };
            for (want, files, keys) |w, f, k| {
                var rb: [64]u8 = undefined;
                const live: ?[]const u8 = if (cgroup.fs.read(t.base.fd, f, &rb)) |x| std.mem.trim(u8, x, " \n") else |_| null;
                if (live) |l| {
                    if (std.mem.eql(u8, l, w)) continue;
                    try out.append(a, .{ .key = k, .kind = .failed, .reason = self.reasons.get(k) orelse
                        try std.fmt.allocPrint(a, "{s}/{s} is '{s}', configured '{s}'; a reload retries", .{ base, f, l, w }) });
                } else if (!std.mem.eql(u8, w, "max")) {
                    if (std.mem.eql(u8, k, "host.swap")) {
                        try out.append(a, .{ .key = k, .kind = .unenforced, .reason = try std.fmt.allocPrint(a, "{s} has no memory.swap.max (no swap accounting in this kernel)", .{base}) });
                    } else try out.append(a, .{ .key = k, .kind = .failed, .reason = self.reasons.get(k) orelse
                        try std.fmt.allocPrint(a, "{s} has no {s}: the controller is not enabled on its parent; see INSTALL.md \"cgroup delegation\"", .{ base, f }) });
                }
            }
            // host.memory: the governor writes pool = host.memory minus the
            // runtime reserve.
            const pool = self.budget().pool();
            const live_max = readMax(t.base.fd, "memory.max") orelse std.math.maxInt(u64);
            if (live_max != pool) {
                if (self.mem_err_len > 0) {
                    try out.append(a, .{ .key = "host.memory", .kind = .failed, .reason = try std.fmt.allocPrint(a, "governor: {s}", .{self.mem_err[0..self.mem_err_len]}) });
                } else if (pool < live_max) {
                    const cur = readMax(t.base.fd, "memory.current") orelse 0;
                    try out.append(a, .{ .key = "host.memory", .kind = .pending, .reason = try std.fmt.allocPrint(a, "the governor lowers {s}/memory.max to {d} MiB when usage (now {d} MiB) fits under it", .{ base, pool >> 20, cur >> 20 }) });
                } else try out.append(a, .{ .key = "host.memory", .kind = .pending, .reason = try std.fmt.allocPrint(a, "the governor raises {s}/memory.max to {d} MiB on its next plan", .{ base, pool >> 20 }) });
            }
            if (!cgroup.fs.exists(t.runtime.fd, "pids.max")) {
                try out.append(a, .{ .key = "instance.pids_max", .kind = .failed, .reason = self.reasons.get("instance.pids_max") orelse
                    try std.fmt.allocPrint(a, "pids controller not enabled for instances in {s}; a reload enables it when the parent offers it", .{base}) });
            } else if (self.reasons.get("instance.pids_max")) |r| try out.append(a, .{ .key = "instance.pids_max", .kind = .failed, .reason = r });
            if (!cgroup.fs.exists(t.runtime.fd, "memory.swap.max")) {
                try out.append(a, .{ .key = "instance.swap_max", .kind = .unenforced, .reason = "instances have no memory.swap.max (no swap accounting in this kernel)" });
            } else if (self.reasons.get("instance.swap_max")) |r| try out.append(a, .{ .key = "instance.swap_max", .kind = .failed, .reason = r });
        } else {
            const no_tree = "this daemon runs without a cgroup tree (see degraded in `pelican status`), so it enforces no cgroup limit; see INSTALL.md \"cgroup delegation\"";
            for ([_][]const u8{ "host.memory", "host.cpu", "host.pids_max", "host.swap", "instance.pids_max", "instance.swap_max" }) |k| {
                if (std.mem.eql(u8, k, "host.pids_max") and c.host.pids_max == 0) continue;
                try out.append(a, .{ .key = k, .kind = .unenforced, .reason = no_tree });
            }
        }
        // Launch-time settings: running instances launched with another
        // value than the current one (a change reverted later drifts no
        // more). Re-adopted ones: their launch record (else the value at
        // daemon start).
        const now_h = reload_mod.launchHashes(&c);
        inline for (reload_mod.launch_keys, 0..) |k, i| {
            var names: std.ArrayList(u8) = .empty;
            var n: u32 = 0;
            var pi = self.procs.iterator();
            // dx-profiles: a profiled instance's size and weight follow its
            // profile (re-resolved live on reload), not instance.*.
            while (pi.next()) |e| if (e.value_ptr.launch_h[i] != now_h[i] and !((comptime std.mem.startsWith(u8, k, "instance.")) and self.profileOf(e.key_ptr.*) != null)) {
                if (n < 5) try names.print(a, "{s}{s}", .{ if (n > 0) ", " else "", e.key_ptr.* });
                n += 1;
            };
            var ai = self.adopted.keyIterator();
            while (ai.next()) |name| if ((self.adopt_h.get(name.*) orelse boot.launch)[i] != now_h[i] and !self.procs.contains(name.*) and !((comptime std.mem.startsWith(u8, k, "instance.")) and self.profileOf(name.*) != null)) {
                if (n < 5) try names.print(a, "{s}{s}", .{ if (n > 0) ", " else "", name.* });
                n += 1;
            };
            if (n > 0) try out.append(a, .{ .key = k, .kind = .pending, .reason = try std.fmt.allocPrint(a, "applies to instances {s} after the change; {d} running instance(s) keep the old value: {s}{s}", .{
                if (comptime !std.mem.startsWith(u8, k, "instance.")) "launched (spawn, resume)" else "spawned",
                n,
                names.items,
                if (n > 5) ", ..." else "",
            }) });
        }
        // Turn-time settings: a running turn's gateway and egress proxy keep
        // what they started with until the turn ends.
        const turn_h = reload_mod.turnHashes(&c);
        inline for (reload_mod.turn_keys, 0..) |k, i| {
            var names: std.ArrayList(u8) = .empty;
            var n: u32 = 0;
            var ti = self.turns.map.iterator();
            while (ti.next()) |e| if (e.value_ptr.*.cfg_h[i] != turn_h[i]) {
                if (n < 5) try names.print(a, "{s}{s}", .{ if (n > 0) ", " else "", e.key_ptr.* });
                n += 1;
            };
            if (n > 0) try out.append(a, .{ .key = k, .kind = .pending, .reason = try std.fmt.allocPrint(a, "applies to agent turns started after the change; {d} running turn(s) keep the old value until they end: {s}{s}", .{ n, names.items, if (n > 5) ", ..." else "" }) });
        }
        return out.items;
    }

    /// Write `<run dir>/drift.json` (0644, atomic) when the drift changed;
    /// `pelican doctor` reads it.
    fn syncDrift(self: *Modules, a: std.mem.Allocator) void {
        if (self.run_fd < 0) return;
        const drift = self.computeDrift(a) catch return;
        // Plus notices for doctor (not part of a reload's outcome):
        // instances still on a legacy shared uid.
        var items: std.ArrayList(reload_mod.Item) = .empty;
        items.appendSlice(a, drift) catch return;
        var hi = self.host_ids.keyIterator();
        while (hi.next()) |k| if (self.legacySharedUid(k.*)) |h| {
            items.append(a, .{ .key = "security.uid_range", .kind = .notice, .reason = std.fmt.allocPrint(a, "instance {s}: " ++ legacy_uid_note ++ " (runs as host uid {d} gid {d}, shared with other instances)", .{ k.*, h.uid, h.gid }) catch continue }) catch {};
        };
        const text = reload_mod.driftJson(a, items.items) catch return;
        const h = std.hash.Wyhash.hash(1, text);
        if (h == self.drift_hash) return;
        const tmp = ".tmp-" ++ drift_file;
        _ = linux.unlinkat(self.run_fd, tmp, 0);
        const r = linux.openat(self.run_fd, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o644);
        if (linux.errno(r) != .SUCCESS) return;
        const fd: i32 = @intCast(r);
        _ = linux.fchmod(fd, 0o644); // the daemon's umask may be 027
        const w = linux.write(fd, text.ptr, text.len);
        const ok = linux.errno(w) == .SUCCESS and w == text.len and linux.errno(linux.fsync(fd)) == .SUCCESS;
        _ = linux.close(fd);
        if (!ok or linux.errno(linux.renameat(self.run_fd, tmp, self.run_fd, drift_file)) != .SUCCESS) {
            _ = linux.unlinkat(self.run_fd, tmp, 0);
            return;
        }
        self.drift_hash = h;
    }

    pub const drift_file = "drift.json";

    // ---- no-cgroup crash recovery: pid records in the pinned run dir ----

    const pid_record_prefix = "instance-pid-";
    const pid_record_magic = "pelican-pid 2";

    fn pidRecordName(buf: []u8, tmp: bool, name: []const u8) ?[:0]const u8 {
        return std.fmt.bufPrintZ(buf, "{s}{s}{s}", .{ if (tmp) ".tmp-" else "", pid_record_prefix, name }) catch null;
    }

    /// `<run_dir>/instance-pid-<id>` = "pelican-pid 2 <pid> <start time>
    /// <boot id> <id>": lets the next daemon kill this instance's init if
    /// we crash (no cgroup to do it). Written atomically (temp + fsync +
    /// rename) relative to the pinned run dir fd.
    /// True once the record is durable.
    fn writePidRecord(self: *Modules, name: []const u8, pid: i32) bool {
        if (self.fail_pid_record) {
            self.say("instance {s}: cannot write pid record (InjectedFailure)", .{name});
            return false;
        }
        if (self.run_fd < 0) {
            self.say("instance {s}: no pinned run dir; pid record not written", .{name});
            return false;
        }
        const st = procStartTime(pid) orelse return false;
        var bb: [40]u8 = undefined;
        const boot = bootId(&bb) orelse {
            self.say("instance {s}: no boot id; pid record not written", .{name});
            return false;
        };
        var tb: [256]u8 = undefined;
        const text = std.fmt.bufPrint(&tb, "{s} {d} {d} {s} {s}\n", .{ pid_record_magic, pid, st, boot, name }) catch return false;
        var nb: [128]u8 = undefined;
        var fb: [128]u8 = undefined;
        const tmp = pidRecordName(&nb, true, name) orelse return false;
        const fin = pidRecordName(&fb, false, name) orelse return false;
        _ = linux.unlinkat(self.run_fd, tmp, 0);
        const r = linux.openat(self.run_fd, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600);
        if (linux.errno(r) != .SUCCESS) {
            self.say("instance {s}: cannot write pid record ({s})", .{ name, @tagName(linux.errno(r)) });
            return false;
        }
        const fd: i32 = @intCast(r);
        const w = linux.write(fd, text.ptr, text.len);
        const synced = linux.errno(linux.fsync(fd)) == .SUCCESS;
        fsx.closeFd(fd);
        if (linux.errno(w) != .SUCCESS or w != text.len or !synced or linux.errno(linux.renameat(self.run_fd, tmp, self.run_fd, fin)) != .SUCCESS) {
            _ = linux.unlinkat(self.run_fd, tmp, 0);
            self.say("instance {s}: cannot write pid record", .{name});
            return false;
        }
        return true;
    }

    pub fn dropPidRecord(self: *Modules, name: []const u8) void {
        if (self.run_fd < 0) return;
        var nb: [128]u8 = undefined;
        const fin = pidRecordName(&nb, false, name) orelse return;
        _ = linux.unlinkat(self.run_fd, fin, 0);
    }

    /// Kill the inits recorded by an earlier daemon. A record is trusted
    /// only if it is a regular, single-link file of ours that nobody else
    /// may write, in the v2 format, naming itself, from this boot; the
    /// process is killed only if its pidfd still shows the recorded start
    /// time. A recorded workload that is alive but cannot be killed fails
    /// startup.
    fn killRecordedLeftovers(self: *Modules) error{LeftoversRemain}!void {
        if (self.run_fd < 0) return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        var names: std.ArrayList([]const u8) = .empty;
        _ = linux.lseek(self.run_fd, 0, linux.SEEK.SET);
        var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
        outer: while (true) {
            const n = linux.getdents64(self.run_fd, &buf, buf.len);
            if (linux.errno(n) != .SUCCESS or n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const ent: *align(1) const linux.dirent64 = @ptrCast(&buf[off]);
                const nm = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
                off += ent.reclen;
                if (names.items.len >= 4096) break :outer;
                if (std.mem.startsWith(u8, nm, ".tmp-" ++ pid_record_prefix)) {
                    _ = linux.unlinkat(self.run_fd, (a.dupeZ(u8, nm) catch continue).ptr, 0);
                    continue;
                }
                if (std.mem.startsWith(u8, nm, pid_record_prefix)) names.append(a, a.dupe(u8, nm[pid_record_prefix.len..]) catch continue) catch {};
            }
        }
        var bb: [40]u8 = undefined;
        const boot = bootId(&bb);
        var stuck = false;
        for (names.items) |name| {
            var nb: [128]u8 = undefined;
            const fin = pidRecordName(&nb, false, name) orelse continue;
            // The record goes only once its process is confirmed gone (or
            // the record is not ours to trust): a failed kill keeps it for
            // the next start.
            var keep = false;
            defer if (!keep) {
                _ = linux.unlinkat(self.run_fd, fin, 0);
            };
            const rec = readPidRecord(self.run_fd, fin, name, boot) orelse {
                self.say("restart: pid record of {s} is not trusted (owner, type, links, format or boot); ignored", .{name});
                continue;
            };
            const pr = if (self.fail_pidfd_open) @as(usize, @bitCast(-@as(isize, @intFromEnum(linux.E.MFILE)))) else linux.pidfd_open(rec.pid, 0);
            switch (linux.errno(pr)) {
                .SUCCESS => {},
                .SRCH => continue, // gone: the only error that says so
                else => |e| {
                    self.say("restart: leftover init pid {d} of instance {s} cannot be checked (pidfd_open: {s}); its pid record is kept", .{ rec.pid, name, @tagName(e) });
                    stuck = true;
                    keep = true;
                    continue;
                },
            }
            const pfd: i32 = @intCast(pr);
            defer fsx.closeFd(pfd);
            // Same process (start time checked after the pidfd pinned it)?
            if (procStartTime(rec.pid) != rec.start) continue;
            const k = if (self.fail_kill) @as(usize, @bitCast(-@as(isize, @intFromEnum(linux.E.PERM)))) else linux.pidfd_send_signal(pfd, .KILL, null, 0);
            if (linux.errno(k) != .SUCCESS and linux.errno(k) != .SRCH) {
                self.say("restart: leftover init pid {d} of instance {s} could not be killed: {s}; its pid record is kept", .{ rec.pid, name, @tagName(linux.errno(k)) });
                stuck = true;
                keep = true;
                continue;
            }
            if (!pidfdGone(pfd, 2000)) {
                self.say("restart: leftover init pid {d} of instance {s} was signalled but has not exited; its pid record is kept", .{ rec.pid, name });
                stuck = true;
                keep = true;
                continue;
            }
            self.say("restart: killed leftover init pid {d} of instance {s} from an earlier daemon", .{ rec.pid, name });
        }
        if (stuck) {
            self.say("restart: leftovers of an earlier daemon could not be killed; refusing to start", .{});
            return error.LeftoversRemain;
        }
    }

    /// Mark instances whose workload used CPU (over 1% of one CPU since the
    /// last sample) or moved IO as active now. With a cgroup the counters
    /// cover every process in it; without one, the init's own and reaped
    /// children's CPU time.
    fn sampleActivity(self: *Modules, a: std.mem.Allocator, now: i64) void {
        // Every running instance, every tick (no cap): one not sampled
        // would look idle and be evicted while busy.
        var names: std.ArrayList([]const u8) = .empty;
        names.ensureTotalCapacity(a, self.procs.count() + self.adopted.count()) catch return;
        var it = self.procs.keyIterator();
        while (it.next()) |k| names.appendAssumeCapacity(k.*);
        var ait = self.adopted.keyIterator();
        while (ait.next()) |k| names.appendAssumeCapacity(k.*);
        for (names.items) |name| {
            const cur = self.readActivity(name) orelse continue;
            const gop = self.activity.getOrPut(self.gpa, name) catch continue;
            if (!gop.found_existing) {
                const ia = self.instAlloc(name) catch {
                    self.activity.removeByPtr(gop.key_ptr);
                    continue;
                };
                gop.key_ptr.* = ia.dupe(u8, name) catch {
                    self.activity.removeByPtr(gop.key_ptr);
                    continue;
                };
                gop.value_ptr.* = .{ .cpu_usec = cur.cpu_usec, .io_bytes = cur.io_bytes, .at_ms = now, .mem = cur.mem orelse 0, .has_mem = cur.mem != null };
                continue;
            }
            const prev = gop.value_ptr.*;
            // Without a cgroup the counter is /proc stat clock ticks (10 ms):
            // over a 1 s window one stray tick (a `sleep` child reaped) is
            // already "1% busy", so a sleeping loop never looked idle. Such
            // windows are judged only once they span proc_window_ms.
            if (self.groupFor(name) == null and now - prev.at_ms < proc_window_ms) continue;
            gop.value_ptr.* = .{ .cpu_usec = cur.cpu_usec, .io_bytes = cur.io_bytes, .at_ms = now, .mem = cur.mem orelse 0, .has_mem = cur.mem != null };
            if (busy(prev, cur.cpu_usec, cur.io_bytes, now)) {
                if (self.st.get(name)) |meta| meta.last_active_ms = now else |_| {}
            }
        }
    }

    fn readActivity(self: *Modules, name: []const u8) ?struct { cpu_usec: u64, io_bytes: u64, mem: ?u64 = null } {
        if (self.groupFor(name)) |g| {
            var b: [4096]u8 = undefined;
            const cs = cgroup.fs.read(g.fd, "cpu.stat", &b) catch return null;
            const cpu = keyedU64(cs, "usage_usec") orelse return null;
            var io: u64 = 0;
            if (cgroup.fs.read(g.fd, "io.stat", &b)) |t| io = ioBytes(t) else |_| {}
            return .{ .cpu_usec = cpu, .io_bytes = io, .mem = cgroup.memoryCurrent(self.io, g.*) catch null };
        }
        const p = self.procs.get(name) orelse return null;
        // Every task of its pid namespace, not only the init (a busy
        // child the init never reaped would look idle otherwise).
        if (p.pidns_ino != 0) {
            var n: NsScan = .{ .ino = p.pidns_ino };
            if (n.run() and n.cpu_usec > 0) return .{ .cpu_usec = n.cpu_usec, .io_bytes = 0 };
        }
        return .{ .cpu_usec = procCpuUsec(p.child.pid) orelse return null, .io_bytes = 0 };
    }

    // ---- storage quota (storage.zig) ----

    /// The per-instance limits in force (live; a reload changes them).
    fn storageLimit(self: *Modules) u64 {
        return self.cfg.instance.storage_max;
    }

    pub fn storageLimitsPub(self: *Modules) storage.Limits {
        return self.storageLimits();
    }

    pub fn storageLimitsPubFor(self: *Modules, name: []const u8) storage.Limits {
        return self.storageLimitsFor(name);
    }

    fn storageLimits(self: *Modules) storage.Limits {
        return .{ .bytes = self.cfg.instance.storage_max, .inodes = self.cfg.instance.inodes_max };
    }

    /// dx-profiles: one instance's limit: its profile's storage_max (already
    /// clamped to instance.storage_max), else instance.storage_max.
    fn storageLimitFor(self: *Modules, name: []const u8) u64 {
        if (self.profileOf(name)) |r| return @min(r.storage_max, self.cfg.instance.storage_max);
        return self.storageLimit();
    }

    fn storageLimitsFor(self: *Modules, name: []const u8) storage.Limits {
        return .{ .bytes = self.storageLimitFor(name), .inodes = self.cfg.instance.inodes_max };
    }

    /// RLIMIT_FSIZE for the instance's processes: the soft backstop; none
    /// under a project quota (the kernel's error is the clearer failure).
    fn fsizeLimit(self: *Modules, name: []const u8) u64 {
        if (self.stor.get(name)) |i| if (i.projid != 0) return 0;
        return self.storageLimitFor(name);
    }

    /// New instance: reservation 0; hard mode tags its (empty) trees now so
    /// every write is charged.
    fn storageAdmit(self: *Modules, name: []const u8) void {
        const i = self.stor.entry(name) catch return;
        i.reserved = 0;
        i.reserved_set = true;
        if (self.stor.mode == .hard and !i.hard_tried) self.storageSetupHard(name);
    }

    fn storageSetupHard(self: *Modules, name: []const u8) void {
        const ok = self.stor.setupHard(self.io, &self.st, self.data_fd, name, self.storageLimitsFor(name), self.cfg.instance.inodes_max *| 2 +| 1024) catch false;
        if (!ok) return self.say("storage: {s}: project quota setup failed; this instance is enforced soft", .{name});
        const i = self.stor.get(name) orelse return;
        if (i.untagged_links > 0)
            self.say("storage: {s}: {d} file(s) with more than one hard link left on their old project id (another link may be outside the instance); charged to the instance ({f}) but never re-tagged", .{ name, i.untagged_links, storage.Human{ .b = i.untagged_bytes } });
    }

    /// One tick: hard instances are read from the kernel; one soft scan
    /// advances by `entries_per_tick`; then host.storage and the stops.
    fn storageTick(self: *Modules, a: std.mem.Allocator) void {
        const ids = self.st.reg.list(a) catch return;
        const live = a.alloc(bool, ids.len) catch return;
        // A live agent turn counts as running (agent instances have no main
        // program). Stopped ones too: rescanned often so they come back soon.
        for (ids, live) |id, *l| l.* = self.running(id) or self.turns.map.contains(id) or self.stor.blocks(id) != null;
        const now = loop_mod.wallMs();
        const picks = self.stor.pick(a, ids, live, now) catch return;
        for (picks) |id| {
            const i = self.stor.entry(id) catch continue;
            if (self.stor.mode == .hard and !i.hard_tried) self.storageSetupHard(id);
            if (i.projid != 0) {
                self.storageHardRead(id, i);
            } else if (self.stor.cur == null) {
                self.storageStartScan(id);
            }
        }
        if (self.stor.cur) |s| {
            const done = s.step(self.stor.entries_per_tick) catch |e| {
                self.storageFinish(a, e);
                return self.storageSettle(a);
            };
            if (done) self.storageFinish(a, null);
        }
        self.storageSettle(a);
    }

    fn storageHardRead(self: *Modules, id: []const u8, i: *storage.Inst) void {
        const u = store.quota.usage(self.data_fd, i.projid) catch |e| {
            self.storageVerdict(id, storage.scanFailed(i, e, self.stor.fail_closed_after));
            return;
        };
        // Judged by what the kernel enforces (a failed reload keeps the old).
        const l = storage.effective(i, self.storageLimitsFor(id));
        const again = storage.noteHardRead(i, u.bytes +| i.untagged_bytes, l.bytes, self.stor.xfs, loop_mod.wallMs());
        // Plus what the migration could not move into the project.
        const ch = self.stor.record(id, u.bytes +| i.untagged_bytes, u.inodes +| i.untagged_inodes, l, loop_mod.wallMs()) catch return;
        if (again) i.dirty = true; // read again next tick (XFS wall check)
        self.storageVerdict(id, ch);
    }

    /// Startup: every instance whose dir has the storage-frozen marker is
    /// frozen and refused again before any request (the first scan
    /// releases it if usage dropped; storageSettle).
    fn restoreStorageFreezes(self: *Modules) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const ids = self.st.reg.list(ar.allocator()) catch return;
        for (ids) |id| {
            var d = self.st.openInstance(id) catch continue;
            defer d.close(self.io);
            if (!storage.hasMarker(d.handle)) continue;
            const i = self.stor.entry(id) catch continue;
            i.frozen = true;
            i.applied = true;
            self.say("storage: {s} was frozen for storage by the previous daemon; refused until a scan says otherwise", .{id});
        }
    }

    fn storageStartScan(self: *Modules, id: []const u8) void {
        const i = self.stor.entry(id) catch return;
        // A restarted daemon owns a freeze it recorded before.
        var d = self.st.openInstance(id) catch |e| {
            self.storageVerdict(id, storage.scanFailed(i, e, self.stor.fail_closed_after));
            return;
        };
        if (i.scanned_ms == 0 and !i.frozen and storage.hasMarker(d.handle)) {
            i.frozen = true;
            i.applied = true;
        }
        var o = self.stor.scan;
        o.inodes_max = self.cfg.instance.inodes_max;
        if (o.inodes_max != 0) o.max_entries = o.inodes_max *| 2 +| 1024;
        self.stor.cur = storage.Scan.init(self.gpa, id, d.handle, o) catch {
            d.close(self.io);
            return;
        };
        self.stor.cur.?.started_ms = loop_mod.wallMs();
        // Write watch baseline: what is written from now on may be missed
        // by this scan, so it counts toward the next one.
        if (self.groupWrites(id)) |w| {
            i.w_mark = w;
            i.w_set = true;
        }
    }

    /// The instance cgroup's write counter (storage.writeCounter); null =
    /// no cgroup or unreadable.
    fn groupWrites(self: *Modules, name: []const u8) ?u64 {
        const g = self.groupFor(name) orelse return null;
        var ib: [4096]u8 = undefined;
        var mb: [8192]u8 = undefined;
        const ios = cgroup.fs.read(g.fd, "io.stat", &ib) catch "";
        const ms = cgroup.fs.read(g.fd, "memory.stat", &mb) catch return null;
        return storage.writeCounter(ios, ms);
    }

    /// Storage write watch (backend fast_tick, between the 1 s ticks).
    /// Bounded per pass, never waits: counter reads of every due soft
    /// instance (storage.watchPass); an instance past a quarter of its
    /// headroom is marked dirty and its scan started or advanced by at most
    /// `fast_scan_entries` entries per pass (the rest on later passes);
    /// stops are requested without waiting (storageApply) and confirmed on
    /// later passes. Returns ms until the next call.
    fn storageWatch(self: *Modules, a: std.mem.Allocator) i64 {
        const limit = self.storageLimit();
        if (limit == 0 or self.groups.count() == 0) return if (self.stor.cur != null) watch_hot_ms else watch_idle_ms;
        var srcs: std.ArrayList(storage.WatchSrc) = .empty;
        srcs.ensureTotalCapacity(a, self.groups.count()) catch return watch_idle_ms;
        var it = self.groups.iterator();
        while (it.next()) |e| {
            const i = self.stor.get(e.key_ptr.*) orelse continue;
            srcs.appendAssumeCapacity(.{ .name = e.key_ptr.*, .inst = i, .cg_fd = e.value_ptr.*.fd });
        }
        const out = storage.watchPass(srcs.items, limit, loop_mod.wallMs(), .{ .hot = watch_hot_ms, .idle = watch_idle_ms, .full = watch_full_ms }, self.watch_cursor);
        self.watch_cursor = out.cursor;
        // One scan at a time: a scan of another instance in progress is
        // advanced instead (the target is dirty, so picked next).
        if (out.target) |t| if (self.stor.cur == null) self.storageStartScan(t);
        const s = self.stor.cur orelse return out.next_ms;
        const done = s.step(fast_scan_entries) catch |er| {
            self.storageFinish(a, er);
            self.storageSettle(a);
            return watch_hot_ms;
        };
        if (done) {
            self.storageFinish(a, null);
            self.storageSettle(a);
        }
        return watch_hot_ms;
    }

    fn fastTickVt(p: *anyopaque, a: std.mem.Allocator) i64 {
        const self = me(p);
        self.holdEvents();
        defer self.releaseEvents();
        const w = self.storageWatch(a);
        const pw = proc_mod.pump(self, a);
        return @min(w, @min(pw, park_mod.reclaimPass(self, a)));
    }

    /// backend exec_stop: an exec on an instance storage froze or evicted
    /// ends with this reason instead of hanging with it.
    fn execStopVt(p: *anyopaque, a: std.mem.Allocator, name: []const u8) ?[]const u8 {
        const self = me(p);
        const i = self.stor.get(name) orelse return null;
        if (!storage.stops(i) or !(i.applied or i.frozen)) return null;
        const what = if (i.evicted) "instance evicted" else if (i.frozen) "instance frozen" else "instance stopped";
        if (!i.exceeded and i.host_over)
            return std.fmt.allocPrint(a, "exec stopped: {s}: host.storage exceeded (instances use {f} of {f}); see `pelican status {s}`", .{ what, storage.Human{ .b = self.stor.hostUsed() }, storage.Human{ .b = self.cfg.host.storage }, name }) catch "exec stopped: host.storage exceeded";
        return std.fmt.allocPrint(a, "exec stopped: {s}: storage limit exceeded ({f} used of {f}; {s}); free space or raise instance.storage_max, see `pelican status {s}`", .{ what, storage.Human{ .b = i.used }, storage.Human{ .b = self.storageLimit() }, reasonText(a, i), name }) catch "exec stopped: storage limit exceeded";
    }

    /// End the current scan: record its result (plus open-but-unlinked
    /// files of the instance's processes), or count its failure.
    fn storageFinish(self: *Modules, a: std.mem.Allocator, err: ?anyerror) void {
        const s = self.stor.cur orelse return;
        defer {
            s.deinit();
            self.stor.cur = null;
        }
        const name = s.name;
        if (self.st.get(name)) |_| {} else |_| return; // destroyed meanwhile
        const i = self.stor.entry(name) catch return;
        if (err) |e| {
            self.say("storage: {s}: scan failed: {s}", .{ name, @errorName(e) });
            self.storageVerdict(name, storage.scanFailed(i, e, self.stor.fail_closed_after));
            return;
        }
        var bytes = s.bytes;
        const pids = self.instancePids(a, name);
        if (pids.len > 0) {
            var devs: [2]u64 = .{ self.stor.data_dev, 0 };
            var nd: usize = 1;
            // Full rung: files unlinked in the overlay report its device.
            if (self.rung == .full) {
                var rb: [32]u8 = undefined;
                if (std.fmt.bufPrintZ(&rb, "/proc/{d}/root", .{pids[0]})) |rp| {
                    var x: linux.Statx = undefined;
                    if (linux.errno(linux.statx(linux.AT.FDCWD, rp, 0, .{ .INO = true }, &x)) == .SUCCESS) {
                        devs[1] = (@as(u64, x.dev_major) << 32) | x.dev_minor;
                        if (devs[1] != devs[0]) nd = 2;
                    }
                } else |_| {}
            }
            bytes +|= storage.openUnlinked(self.gpa, pids, devs[0..nd], 65_536);
        }
        const ch = self.stor.record(name, bytes, s.inodes, self.storageLimitsFor(name), loop_mod.wallMs()) catch return;
        self.storageVerdict(name, ch);
    }

    /// Pids of the instance (bounded): its cgroup's processes, else the
    /// tasks of its pid namespace.
    pub fn instancePids(self: *Modules, a: std.mem.Allocator, name: []const u8) []const i32 {
        var out: std.ArrayList(i32) = .empty;
        const cap = 4096;
        if (self.groupFor(name)) |g| {
            const C = struct {
                l: *std.ArrayList(i32),
                a: std.mem.Allocator,
                fn each(c: @This(), line: []const u8) void {
                    if (c.l.items.len >= cap) return;
                    const pid = std.fmt.parseInt(i32, line, 10) catch return;
                    c.l.append(c.a, pid) catch {};
                }
            };
            cgroup.eachProcTree(g.fd, C{ .l = &out, .a = a }, C.each);
            return out.items;
        }
        const p = self.procs.get(name) orelse return &.{};
        if (p.pidns_ino == 0) {
            out.append(a, p.child.pid) catch {};
            return out.items;
        }
        var d = std.Io.Dir.openDirAbsolute(self.io, "/proc", .{ .iterate = true }) catch return &.{};
        defer d.close(self.io);
        var it = d.iterate();
        while (it.next(self.io) catch null) |e| {
            if (out.items.len >= cap) break;
            const pid = std.fmt.parseInt(i32, e.name, 10) catch continue;
            if (pidNsIno(pid) == p.pidns_ino) out.append(a, pid) catch {};
        }
        return out.items;
    }

    /// Publish a changed own-limit verdict.
    fn storageVerdict(self: *Modules, name: []const u8, ch: storage.Change) void {
        const i = self.stor.get(name) orelse return;
        switch (ch) {
            .none => {},
            .exceeded => self.publishStorage(name, "instance.storage_exceeded", i),
            .recovered => self.publishStorage(name, "instance.storage_ok", i),
        }
    }

    /// host.storage at runtime, then make every instance's stop match its
    /// verdict (freeze / evict, or release what storage froze).
    fn storageSettle(self: *Modules, a: std.mem.Allocator) void {
        const cap = self.cfg.host.storage;
        switch (self.stor.hostCheck(a, cap) catch .none) {
            .none => {},
            .exceeded => self.publishHost("host.storage_exceeded", a),
            .recovered => self.publishHost("host.storage_ok", a),
        }
        var names: std.ArrayList([]const u8) = .empty;
        var it = self.stor.insts.iterator();
        while (it.next()) |e| {
            const i = e.value_ptr;
            if (storage.needsApply(i)) names.append(a, e.key_ptr.*) catch {};
        }
        for (names.items) |n| self.storageApply(a, n);
    }

    /// Make `name`'s stop match its verdict, without waiting: every step is
    /// requested (turn SIGKILL, cgroup.freeze=1, process SIGKILL) and
    /// confirmed on a later call; until confirmed `applied` stays false so
    /// storageSettle calls again next tick (refusals hold meanwhile).
    fn storageApply(self: *Modules, a: std.mem.Allocator, name: []const u8) void {
        const i = self.stor.get(name) orelse return;
        if (storage.stops(i)) {
            // A turn is not frozen until its deadline: it is killed, and
            // the instance's gateway token is revoked (registry included:
            // the next turn after recovery gets a fresh one). Until the
            // turn's tree is gone the stop is not applied.
            const has_turn = self.turns.map.contains(name);
            const turn_gone = turn_mod.stopStart(self, name);
            turn_mod.revokeToken(self, name);
            if (self.groupFor(name)) |g| {
                if (!i.frozen) {
                    var b: [8]u8 = undefined;
                    const cur = cgroup.fs.read(g.fd, "cgroup.freeze", &b) catch "0";
                    if (std.mem.startsWith(u8, cur, "1")) {
                        // Parked (park.zig): storage co-owns the freeze, so
                        // a wake leaves it frozen until storage releases it.
                        if (self.park.holds(name)) {
                            i.frozen = true;
                            self.storageMarker(name, true);
                            self.say("storage: {s}: frozen (already parked; storage holds the freeze too)", .{name});
                        } else {
                            // Frozen by someone else: refused, but not ours to thaw.
                            i.applied = turn_gone;
                            return;
                        }
                    } else {
                        cgroup.freezeStart(g.*) catch |e| {
                            self.say("storage: {s}: freeze failed: {s}; refused, retried next tick", .{ name, @errorName(e) });
                            return;
                        };
                        i.frozen = true;
                        self.storageMarker(name, true);
                        self.say("storage: {s}: frozen", .{name});
                    }
                }
                i.applied = turn_gone and (cgroup.isFrozen(g.*) catch false);
            } else if (self.procs.contains(name) or self.adopted.contains(name) or (has_turn and !turn_gone)) {
                // Nothing to freeze (rootless without a delegated cgroup):
                // evict (processes killed, files kept) once a turn is gone.
                // hibernate reaps the SIGKILLed process itself (normally a
                // few ms; at most 2 s before it reports failure), so the
                // exit path never reports the kill as a crash.
                if (!turn_gone) return;
                const o = self.hibernate(a, name);
                switch (o) {
                    .ok => {
                        i.evicted = true;
                        i.applied = true;
                        self.say("storage: {s}: no cgroup to freeze; evicted", .{name});
                    },
                    .fail => |f| self.say("storage: {s}: evict failed: {s}; retried next tick", .{ name, f.message }),
                }
            } else i.applied = true; // nothing runs; refusals keep it so
            return;
        }
        // Release: thaw only a freeze this daemon made (cgroup.freeze=0;
        // the kernel resumes the tasks on its own), and only when park does
        // not hold it too (it stays parked until woken). A failure keeps
        // `frozen`, so the next tick tries again.
        if (i.frozen) {
            if (self.park.holds(name)) {
                self.say("storage: {s}: storage released; stays frozen (parked)", .{name});
            } else if (self.groupFor(name)) |g| cgroup.thawStart(g.*) catch |e| {
                self.say("storage: {s}: thaw failed: {s}; retried next tick", .{ name, @errorName(e) });
                return;
            };
            i.frozen = false;
            self.storageMarker(name, false);
            if (!self.park.holds(name)) self.say("storage: {s}: thawed", .{name});
        }
        i.evicted = false;
        i.applied = false;
    }

    fn storageMarker(self: *Modules, name: []const u8, on: bool) void {
        var d = self.st.openInstance(name) catch return;
        defer d.close(self.io);
        storage.setMarker(d.handle, on);
    }

    fn publishStorage(self: *Modules, name: []const u8, topic: []const u8, inst: *const storage.Inst) void {
        const oa = self.out_arena.allocator();
        var o = protocol.Obj.init(oa);
        o.str(oa, "instance", oa.dupe(u8, name) catch return) catch return;
        o.int(oa, "used", inst.used) catch return;
        o.int(oa, "limit", self.storageLimitFor(name)) catch return;
        o.int(oa, "inodes", inst.inodes) catch return;
        o.int(oa, "inodes_limit", self.cfg.instance.inodes_max) catch return;
        o.str(oa, "mode", if (inst.projid != 0) "hard" else "soft") catch return;
        if (inst.exceeded) o.str(oa, "reason", reasonText(oa, inst)) catch return;
        self.say("instance {s} -> {s} ({f} used of {f}, {d} inodes{s}{s})", .{ name, topic, storage.Human{ .b = inst.used }, storage.Human{ .b = self.storageLimitFor(name) }, inst.inodes, if (inst.exceeded) "; " else "", if (inst.exceeded) reasonText(oa, inst) else "" });
        self.publish(topic, "pelican", o.value(), name);
    }

    fn publishHost(self: *Modules, topic: []const u8, a: std.mem.Allocator) void {
        _ = a;
        const oa = self.out_arena.allocator();
        var o = protocol.Obj.init(oa);
        o.int(oa, "used", self.stor.hostUsed()) catch return;
        o.int(oa, "limit", self.cfg.host.storage) catch return;
        var arr = std.json.Array.init(oa);
        var it = self.stor.insts.iterator();
        while (it.next()) |e| if (e.value_ptr.host_over) arr.append(.{ .string = oa.dupe(u8, e.key_ptr.*) catch continue }) catch {};
        o.put(oa, "stopped", .{ .array = arr }) catch return;
        self.say("storage: {s} ({f} of {f}; {d} instance(s) stopped)", .{ topic, storage.Human{ .b = self.stor.hostUsed() }, storage.Human{ .b = self.cfg.host.storage }, arr.items.len });
        // Admins only (no single owner).
        self.hold(.{ .topic = topic, .source = "pelican", .owner = null, .payload = o.value() });
    }

    /// Why `what` (exec, resume, write, launch, action) is refused for a
    /// stopped instance; null = allowed.
    pub fn storageRefusal(self: *Modules, a: std.mem.Allocator, name: []const u8, what: []const u8) ?[]const u8 {
        const i = self.stor.blocks(name) orelse return null;
        if (!i.exceeded and i.host_over)
            return std.fmt.allocPrint(a, "{s} refused: instance '{s}' is stopped because host.storage is exceeded (instances use {f} of {f}) and it grew most past its reservation. Free space in it or other instances, or raise host.storage and run `pelican config reload`", .{ what, name, storage.Human{ .b = self.stor.hostUsed() }, storage.Human{ .b = self.cfg.host.storage } }) catch "refused: host.storage exceeded";
        return std.fmt.allocPrint(a, "{s} refused: instance '{s}' is over its storage limit ({f} used of {f}, {d} inodes of {d}; {s}) and is {s} until usage drops. Ways out: {s}", .{
            what,                         name,
            storage.Human{ .b = i.used }, storage.Human{ .b = self.storageLimitFor(name) },
            i.inodes,                     self.cfg.instance.inodes_max,
            reasonText(a, i),             if (i.evicted) "evicted" else if (i.frozen) "frozen" else "stopped",
            self.storageWaysOut(a, name),
        }) catch "refused: instance over its storage limit";
    }

    /// Every way out of a storage stop that works for this instance's type
    /// (jf2-root2): an agent instance has no exec and its turns write into
    /// the agent home, so `write --home` is listed first there.
    fn storageWaysOut(self: *Modules, a: std.mem.Allocator, name: []const u8) []const u8 {
        const agent = !self.hasProgram(name) and turn_mod.readMeta(self, a, name) != null;
        const raise = "raise instance.storage_max / instance.inodes_max in the config and run `pelican config reload` (the verdict follows at once)";
        if (agent)
            return std.fmt.allocPrint(a, "(1) empty files its turns wrote in the agent home: `pelican write {s} --home <path> < /dev/null` (path relative to the turn's $HOME; `pelican status {s}` shows the usage); (2) empty workspace files: `pelican write {s} <path> < /dev/null`; (3) {s}; (4) `pelican destroy {s}` if it is disposable", .{ name, name, name, raise, name }) catch raise;
        return std.fmt.allocPrint(a, "(1) empty workspace files: `pelican write {s} <path> < /dev/null` (a stopped exec's processes were killed, so their files are no longer held open); (2) {s}; (3) `pelican destroy {s}` if it is disposable", .{ name, raise, name }) catch raise;
    }

    /// host.storage admission (reserve = measured usage). `at_cap` refuses
    /// at the cap (spawn), otherwise only past it (resume).
    fn hostStorageRefusal(self: *Modules, a: std.mem.Allocator, what: []const u8, at_cap: bool) ?[]const u8 {
        const cap = self.cfg.host.storage;
        if (cap == 0) return null;
        const used = self.stor.hostUsed();
        if (if (at_cap) used < cap else used <= cap) return null;
        return std.fmt.allocPrint(a, "{s} refused: host.storage reached (instances use {f} of {f}, measured). Destroy or clean up instances, or raise host.storage and run `pelican config reload`", .{ what, storage.Human{ .b = used }, storage.Human{ .b = cap } }) catch "refused: host.storage reached";
    }

    /// Reload: new limits at once (hard: quotactl; running processes:
    /// RLIMIT_FSIZE), every instance re-judged on the next scans. Returns
    /// the instances whose project limit could not be applied ("" = all).
    fn storageReload(self: *Modules, a: std.mem.Allocator) []const u8 {
        var failed: std.ArrayList(u8) = .empty;
        var it = self.stor.insts.iterator();
        while (it.next()) |e| {
            const l = self.storageLimitsFor(e.key_ptr.*);
            e.value_ptr.dirty = true;
            if (e.value_ptr.projid != 0) {
                if (store.quota.setLimit(self.data_fd, e.value_ptr.projid, l.bytes, l.inodes)) |_| {
                    storage.rebaseLimit(e.value_ptr, l);
                } else |er| {
                    // The old kernel limit stays in force and in the verdict.
                    self.say("storage: {s}: project quota limit not applied: {s}", .{ e.key_ptr.*, @errorName(er) });
                    failed.print(a, "{s}{s} ({s})", .{ if (failed.items.len > 0) ", " else "", e.key_ptr.*, @errorName(er) }) catch {};
                }
            } else if (self.groupFor(e.key_ptr.*)) |g| setFsizeAll(g.fd, l.bytes);
        }
        // The verdict follows the new limits at once from the last
        // measurement (a raise used to read "64MiB used of 512MiB ... over
        // its storage limit" until the next scan, jf2-root2); the rescan
        // above still confirms it.
        self.storageRejudge(a);
        return failed.items;
    }

    /// Judge every measured instance again against the limits in force and
    /// make the stops match (thaw / freeze) without waiting for a tick.
    fn storageRejudge(self: *Modules, a: std.mem.Allocator) void {
        var it = self.stor.insts.iterator();
        while (it.next()) |e| {
            const l = self.storageLimitsFor(e.key_ptr.*);
            const i = e.value_ptr;
            if (!storage.rejudgeable(i)) continue;
            self.storageVerdict(e.key_ptr.*, storage.judge(i, storage.effective(i, l)));
        }
        self.storageSettle(a);
    }

    fn tick(p: *anyopaque, a: std.mem.Allocator) void {
        const self = me(p);
        self.holdEvents();
        defer self.releaseEvents();
        self.reap(a);
        // Group commit: flush records buffered past the sync interval even
        // when no further append comes (an emitted event must not wait in
        // RAM for the next one); a blocked journal retries here too.
        self.st.j.tick() catch {};
        self.sampleActivity(a, loop_mod.wallMs());
        self.storageTick(a);
        admission.sample(self);
        turn_mod.persistUsage(self, a, loop_mod.nowMs());
        turn_mod.settlePending(self);
        // Park ladder before the plan: what reclaim frees is in the
        // snapshot, so eviction covers only the rest.
        park_mod.tick(self, a);
        const snap = self.snapshot(a, null) catch return;
        // dx-sched: policy = "external" asks the proposer (bounded wait).
        self.sched.exchange(a, &snap);
        const plan = self.gov.plan(a, snap) catch |e| {
            self.say("governor plan: {s}", .{@errorName(e)});
            return;
        };
        _ = self.apply(a, plan, null);
        // dx-lifecycle: timers, ends of runs, graceful stops.
        lifecycle_mod.tick(self, a);
        // c4-gc: periodic disk GC of agent session transcripts.
        gc_mod.tick(self, a);
        // p6-store: [storage] offload_after.
        offload_mod.tick(self, a);
        const now = loop_mod.wallMs();
        if (now >= self.drift_next_ms) {
            self.drift_next_ms = now + 2000;
            self.syncDrift(a);
        }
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
        // Re-adopted instances have no pidfd: done once their cgroup is empty.
        var ait = self.adopted.keyIterator();
        while (ait.next()) |k| {
            const g = self.groupFor(k.*) orelse continue;
            if (cgroup.isPopulated(g.*) catch true) continue;
            done.append(a, .{ .name = a.dupe(u8, k.*) catch continue, .clean = false, .code = -1, .exited = false }) catch continue;
        }
        for (done.items) |x| {
            if (self.dropAdopted(x.name)) {
                self.st.transition(x.name, .idle) catch {};
                park_mod.drop(self, x.name);
                // dx-env: a re-adopted agent instance's anchor and services
                // ended: idle, as between turns; nothing to report.
                if (!self.hasProgram(x.name) and self.isAgentInstance(x.name)) {
                    proc_mod.stopInstance(self, x.name);
                    self.say("instance {s}: its re-adopted processes are gone; idle", .{x.name});
                    continue;
                }
                if (self.oomSince(x.name)) {
                    self.publishFailed(x.name, null, "oom");
                    continue;
                }
                const oa = self.out_arena.allocator();
                var o = protocol.Obj.init(oa);
                o.str(oa, "instance", x.name) catch {};
                o.str(oa, "reason", "exit status unknown (re-adopted after a daemon restart)") catch {};
                const topic = std.fmt.allocPrint(a, "{s}.failed", .{x.name}) catch continue;
                self.say("instance {s} (re-adopted) exited -> {s}", .{ x.name, topic });
                self.publish(topic, "pelican", o.value(), x.name);
                continue;
            }
            // Out of procs (and the cgroup emptied) before publishing, so
            // an action targeting this instance sees it stopped.
            const kv = self.procs.fetchRemove(x.name) orelse continue;
            net_mod.onStop(self, x.name);
            self.dropPidRecord(x.name);
            if (kv.value.anchor) {
                // The anchor went (its last process ended, or it was
                // stopped): nothing to report, the instance stays idle.
                // Killed with processes still running (on a deployment
                // without a pid namespace a process of the workload uid
                // can signal it): their namespaces are gone, so they are
                // stopped and that is reported; the next proc start or
                // turn starts a fresh anchor.
                const live = proc_mod.liveCount(self, x.name);
                if (live > 0) self.say("instance {s}: its namespace anchor ended ({s} {d}) while {d} process(es) ran; they were stopped (start them again with pelican proc start)", .{ x.name, if (x.exited) "exit" else "signal", x.code, live });
                proc_mod.stopInstance(self, x.name);
                if (self.groupFor(x.name)) |g| cgroup.killAll(g.*) catch {};
                iso_backend.destroy(kv.value.child);
                kv.value.free(self.gpa);
                continue;
            }
            // A parked program that died (OOM, SIGKILL) is parked no more.
            park_mod.drop(self, x.name);
            // Read before the cgroup is emptied: an OOM kill of this
            // generation since the last report ends it as failed/oom.
            const oom = !x.clean and self.oomSince(x.name);
            if (self.groupFor(x.name)) |g| cgroup.killAll(g.*) catch {};
            iso_backend.destroy(kv.value.child);
            kv.value.free(self.gpa);
            self.st.transition(x.name, .idle) catch {};
            const oa = self.out_arena.allocator();
            var o = protocol.Obj.init(oa);
            o.str(oa, "instance", x.name) catch {};
            o.int(oa, if (x.exited) "exit_code" else "signal", x.code) catch {};
            if (oom) {
                o.str(oa, "reason", "oom") catch {};
                o.str(oa, "message", oomMessage(oa, .{ .signal = if (x.exited) 0 else x.code, .memory_max = if (self.st.get(x.name)) |mt| mt.memory_max else |_| 0 })) catch {};
                self.markOom(x.name, if (x.exited) 0 else x.code);
            }
            const topic = std.fmt.allocPrint(a, "{s}.{s}", .{ x.name, if (x.clean) "completed" else "failed" }) catch continue;
            self.say("instance {s} exited ({s} {d}{s}) -> {s}", .{ x.name, if (x.exited) "code" else "signal", x.code, if (oom) ", OOM-killed" else "", topic });
            self.publish(topic, "pelican", o.value(), x.name);
            // hibernate_after: the exit event is out first, then the
            // instance is hibernated with its workspace kept.
            if (self.hib_after.remove(x.name)) {
                const h = self.hibernate(a, x.name);
                if (h == .fail) self.say("instance {s}: hibernate_after: {s}", .{ x.name, h.fail.message }) else self.say("instance {s}: hibernated after its action program exited (hibernate_after)", .{x.name});
            }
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
        if (self.adm.dirty) admission.saveLearner(self);
        var names: std.ArrayList([]const u8) = .empty;
        var it = self.procs.keyIterator();
        while (it.next()) |k| names.append(a, a.dupe(u8, k.*) catch continue) catch {};
        var ait = self.adopted.keyIterator();
        while (ait.next()) |k| names.append(a, a.dupe(u8, k.*) catch continue) catch {};
        for (names.items) |name| {
            const r = self.hibernate(a, name);
            if (r == .fail) self.say("shutdown: {s}: {s}", .{ name, r.fail.message });
        }
        for (self.bg.items) |fd| _ = linux.pidfd_send_signal(fd, .KILL, null, 0);
        // Instance cgroups go; the next start recreates them on resume.
        var gnames: std.ArrayList([]const u8) = .empty;
        var git = self.groups.keyIterator();
        while (git.next()) |k| gnames.append(a, a.dupe(u8, k.*) catch continue) catch {};
        for (gnames.items) |n| _ = self.dropGroup(n);
        self.st.sync() catch {};
        self.leaveRuntime();
    }

    /// Clean stop: move back to the cgroup we started in. runtime/ is kept:
    /// the tree's single-writer flock lives on its inode, and removing it
    /// while the lock is still held would let a second daemon recreate
    /// runtime/ and take a fresh lock before this one releases (codex r121).
    /// The next start reuses it.
    fn leaveRuntime(self: *Modules) void {
        const t = self.tree orelse return;
        if (self.origin_cg < 0) return;
        defer {
            fsx.closeFd(self.origin_cg);
            self.origin_cg = -1;
        }
        var b: [16]u8 = undefined;
        const pid = std.fmt.bufPrint(&b, "{d}", .{linux.getpid()}) catch return;
        _ = t;
        cgroup.fs.write(self.origin_cg, "cgroup.procs", pid) catch return;
    }
};

/// The daemon's current cgroup (from /proc/self/cgroup), opened under the
/// cgroup2 mount `mount`; -1 when unknown.
/// The daemon's own executable path ("" = unknown).
fn selfExe(a: std.mem.Allocator) []const u8 {
    var buf: [4096]u8 = undefined;
    const n = linux.readlink("/proc/self/exe", &buf, buf.len);
    if (linux.errno(n) != .SUCCESS or n == 0 or n >= buf.len) return "";
    const p = buf[0..n];
    if (p[0] != '/' or std.mem.endsWith(u8, p, " (deleted)")) return "";
    return a.dupe(u8, p) catch "";
}

fn originCgroup(mount: []const u8) i32 {
    var buf: [4096]u8 = undefined;
    const f = std.posix.openatZ(linux.AT.FDCWD, "/proc/self/cgroup", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return -1;
    defer fsx.closeFd(f);
    const n = std.posix.read(f, &buf) catch return -1;
    const text = buf[0..n];
    const at = std.mem.indexOf(u8, text, "0::") orelse return -1;
    const rel = std.mem.trimEnd(u8, std.mem.sliceTo(text[at + 3 ..], '\n'), "\n");
    var pb: [4096 + 256]u8 = undefined;
    const path = std.fmt.bufPrint(&pb, "{s}{s}", .{ std.mem.trimEnd(u8, mount, "/"), rel }) catch return -1;
    return cgroup.fs.openAbsDir(path) catch -1;
}

/// `detail`: the isolation step that failed (Modules.launchDiag), which
/// reaches the client instead of a bare error name.
pub fn launchFail(comptime T: type, a: std.mem.Allocator, what: []const u8, e: anyerror, detail: []const u8) be.Outcome(T) {
    if (detail.len > 0 and e != error.RungUnknown and e != error.HostExecOff and e != error.NoContainment and e != error.NoSpace) {
        var o = be.fromError(T, a, "isolation", what, e);
        o.fail.message = a.dupe(u8, detail) catch detail;
        if (e == error.NoSandboxUser) o.fail.code = protocol.code.unsupported;
        if (e == error.UidRangeFull) o.fail.code = protocol.code.limit_reached;
        if (e == error.NetworkUnsupported or e == error.IsolationBackendUnavailable or e == error.IsolationNoCgroup) o.fail.code = protocol.code.unsupported;
        return o;
    }
    return switch (e) {
        error.RungUnknown => be.fail(T, protocol.code.unsupported, hostexec.Decision.refuse_unknown_rung.message()),
        error.HostExecOff => be.fail(T, protocol.code.permission_denied, hostexec.Decision.refuse_not_opted_in.message()),
        error.NoContainment => be.fail(T, protocol.code.unsupported, no_containment_msg),
        error.PidRecordFailed => be.fail(T, protocol.code.internal, "the crash-recovery pid record could not be written in the run dir (needed without an instance cgroup); the program was not started"),
        error.NoSpace => be.fail(T, protocol.code.limit_reached, no_space_msg),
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

/// Session-blob form of a launch spec (the store keeps it with the
/// instance; `pelican_launch` marks it as ours).
const SpecJson = struct {
    pelican_launch: u32,
    argv: []const []const u8 = &.{},
    env: []const []const u8 = &.{},
    cwd: []const u8 = "/workspace",
    owner: ?u32 = null,
    /// Host uid/gid the instance runs as (absent in records from before
    /// the sandbox mapping).
    host_uid: ?u32 = null,
    host_gid: ?u32 = null,
    /// network = "deny" launched without a net namespace (the host refused
    /// one): the no-sockets seccomp fallback, so the host netns is expected.
    net_fallback: ?bool = null,
    /// dx-secrets: the instance's unique id and its project (absent in
    /// older records: no instance: or project: grant matches them).
    iid: ?[]const u8 = null,
    project: ?[]const u8 = null,
};

const HostIds = struct { uid: u32, gid: u32 };

/// dx-secrets: what grants match besides the owner (launch record).
pub const Ident = struct { iid: []const u8, project: []const u8 = "" };

/// /proc/<pid>/status: real, effective, saved and fs uid and gid all equal
/// `want`, and no supplementary group.
pub fn statusIdsMatch(text: []const u8, want: HostIds) bool {
    var uid_ok = false;
    var gid_ok = false;
    var groups_ok = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const Want = struct { key: []const u8, id: u32, ok: *bool };
        for ([_]Want{ .{ .key = "Uid:", .id = want.uid, .ok = &uid_ok }, .{ .key = "Gid:", .id = want.gid, .ok = &gid_ok } }) |w| {
            if (!std.mem.startsWith(u8, line, w.key)) continue;
            var it = std.mem.tokenizeAny(u8, line[w.key.len..], " \t");
            var n: usize = 0;
            var all = true;
            while (it.next()) |f| : (n += 1) {
                const v = std.fmt.parseInt(u32, f, 10) catch return false;
                if (v != w.id) all = false;
            }
            w.ok.* = all and n == 4;
        }
        if (std.mem.startsWith(u8, line, "Groups:")) groups_ok = std.mem.trim(u8, line["Groups:".len..], " \t").len == 0;
    }
    return uid_ok and gid_ok and groups_ok;
}

/// Parse a persisted launch spec into `a`; null if the blob is not one.
pub fn decodeSpec(a: std.mem.Allocator, blob: []const u8) ?struct { spec: LaunchSpec, owner: ?u32, host: ?HostIds = null, net_fallback: bool = false, iid: []const u8 = "", project: []const u8 = "" } {
    if (blob.len == 0) return null;
    const v = std.json.parseFromSliceLeaky(SpecJson, a, blob, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    if (v.pelican_launch != 1) return null;
    for (v.argv) |x| if (std.mem.indexOfScalar(u8, x, 0) != null) return null;
    for (v.env) |x| if (std.mem.indexOfScalar(u8, x, '=') == null or std.mem.indexOfScalar(u8, x, 0) != null) return null;
    if (v.cwd.len == 0 or v.cwd[0] != '/') return null;
    const host: ?HostIds = if (v.host_uid != null and v.host_gid != null) .{ .uid = v.host_uid.?, .gid = v.host_gid.? } else null;
    const iid = v.iid orelse "";
    const project = v.project orelse "";
    const iid_ok = egress.secrets.validIid(iid);
    return .{ .spec = .{ .argv = v.argv, .env = v.env, .cwd = v.cwd }, .owner = v.owner, .host = host, .net_fallback = v.net_fallback orelse false, .iid = if (iid_ok) iid else "", .project = if (iid_ok and egress.gateway.validName(project)) project else "" };
}

fn dupeArgv(a: std.mem.Allocator, argv: []const []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, argv.len);
    for (argv, 0..) |s, i| out[i] = try a.dupe(u8, s);
    return out;
}

pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > instance.max_id_len) return false;
    for (s) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return false;
    return true;
}

/// dx-sched: `priority` of the [profiles.<name>] an instance was launched
/// with, read live from the current config; null = none set.
fn profilePriority(cfg: *const config.Config, name: []const u8) ?i8 {
    if (name.len == 0) return null;
    for (cfg.profiles) |p| if (std.mem.eql(u8, p.name, name)) return p.priority;
    return null;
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
pub fn loadConfig(arena: std.mem.Allocator, io: std.Io, paths: Paths, why_a: std.mem.Allocator, why: *[]const u8, log_to: ?*Modules) !config.Config {
    // c1's load: trusted chain as root (error.UntrustedConfig otherwise).
    // On failure `why` is built in `why_a`, never in `arena`: callers free
    // the arena on error before they report.
    var d: config.Diag = .{};
    const file = configFile(arena, paths);
    const cfg = config.loadFile(arena, io, file, &d) catch |e| {
        why.* = if (d.line > 0)
            std.fmt.allocPrint(why_a, "line {d}:{d}: {s}", .{ d.line, d.col, d.msg }) catch @errorName(e)
        else if (d.msg.len > 0)
            why_a.dupe(u8, d.msg) catch @errorName(e)
        else
            @errorName(e);
        return e;
    };
    // d5-migrate r2: deprecated keys keep working and are named once at
    // start; the daemon never rewrites the operator's file.
    if (log_to) |lm| for (d.warnings) |w| if (std.mem.indexOf(u8, w, "is deprecated") != null)
        lm.say("config: {s}:{s}", .{ file, w });
    // d5-mcp r1: the hooks file is part of the config: a reload (or start)
    // with one that a turn could not use is refused with the reason.
    if (turn_mod.checkHooksFile(why_a, cfg.agents.hooks_file)) |msg| {
        why.* = msg;
        return error.InvalidConfig;
    }
    return cfg;
}

pub const DataDirPick = config.DataDirPick;

/// runtime.data_dir applies only when neither --data-dir nor
/// PELICAN_DATA_DIR set the dir (jf2-root2; doctor shares the rule).
pub fn pickDataDir(io: std.Io, paths: Paths, cfg_dir: []const u8) DataDirPick {
    return config.pickDataDir(io, paths.data_dir, paths.data_dir_from_default, cfg_dir);
}

/// The config file the daemon reads: Paths.config_file, else
/// `<config_dir>/pelican.toml`.
pub fn configFile(a: std.mem.Allocator, paths: Paths) []const u8 {
    if (paths.config_file.len > 0) return paths.config_file;
    return std.fs.path.join(a, &.{ paths.config_dir, config.file_name }) catch paths.config_dir;
}

const no_image_note = "images: no image built";
/// exec on an agent instance (jf2-author): it runs no process between
/// turns, so there is nothing to enter. Says how to get files in.
/// Where the anchor binary is bound in a full-rung rootfs, and its argv[1].
pub const anchor_path = "opt/pelican/init";
pub const anchor_arg = "__anchor";
/// An idle anchor lingers this long before it is stopped (so an exec right
/// after a turn does not pay a fresh launch).
const anchor_linger_ms: i64 = 300;
const agent_exec_msg_unused = "instance '{s}' is an agent instance (per-turn): no process runs between turns, so there is nothing to exec into. Copy files in with `pelican write {s} <path> <file>` (a repo: write a tarball, then ask a turn to unpack it, e.g. `tar xzf repo.tgz`), or let the agent fetch it in a turn (git clone; needs network)";

/// Status capacity line; no instance count when the per-instance estimate
/// rounds to 0 MiB (it would read "8192 active instances at ~0 MiB").
fn capacityLine(a: std.mem.Allocator, pool: u64, avg: u64, max_active: u32) []const u8 {
    if (avg >> 20 == 0)
        return std.fmt.allocPrint(a, "capacity: pool {d} MiB (max_active {d}; no per-instance memory estimate yet)", .{ pool >> 20, max_active }) catch "";
    return std.fmt.allocPrint(a, "capacity: {d} active instances at ~{d} MiB each (max_active {d}, pool {d} MiB)", .{ governor.capacity(pool, avg, 0), avg >> 20, max_active, pool >> 20 }) catch "";
}

test "jf-judge: capacity line prints no count for a 0 MiB estimate" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const zero = capacityLine(a, 8 << 30, 1000, 64);
    try std.testing.expect(std.mem.indexOf(u8, zero, "active instances") == null);
    try std.testing.expect(std.mem.indexOf(u8, zero, "pool 8192 MiB") != null);
    const some = capacityLine(a, 8 << 30, 256 << 20, 64);
    try std.testing.expect(std.mem.indexOf(u8, some, "at ~256 MiB each") != null);
}

fn optEql(x: ?[]const u8, y: ?[]const u8) bool {
    if (x == null or y == null) return x == null and y == null;
    return std.mem.eql(u8, x.?, y.?);
}

fn rejectMessage(a: std.mem.Allocator, r: governor.RejectReason) []const u8 {
    const why: []const u8 = switch (r) {
        .never_fits => "the requested memory can never fit (above instance.memory_max or the host pool)",
        .admission_disabled => "admission is disabled (runtime.max_active_instances = 0)",
        .starved_timeout => "waited too long for memory or a slot; hibernate or destroy an instance and retry",
    };
    return std.fmt.allocPrint(a, "{s}: {s}", .{ @tagName(r), why }) catch @tagName(r);
}

pub fn describeReduced(a: std.mem.Allocator, r: isolation.Reduced) []const u8 {
    if (!r.any()) return "";
    var buf: [isolation.Reduced.describe_max]u8 = undefined;
    return a.dupe(u8, r.describe(&buf)) catch "";
}

/// Field 22 of /proc/<pid>/stat (start time in clock ticks).
const PidRecord = struct { pid: i32, start: u64 };

/// pre_go for a no-cgroup launch: refuse a child without a pid namespace
/// (nothing could stop its descendants) and commit its pid record before
/// it runs.
pub const PreGoCtx = struct {
    m: *Modules,
    name: []const u8,
    /// No cgroup: commit the crash-recovery pid record first.
    pid_record: bool = true,
    /// Allow (full and light): bind the egress listener in the child's netns.
    egress: bool = false,
    /// Light, network = "deny": record in the launch record whether the
    /// child got a net namespace or the no-sockets fallback (re-adopt
    /// accepts the host netns only for the latter).
    deny: bool = false,
    a: ?std.mem.Allocator = null,
    ls: LaunchSpec = .{ .argv = &.{} },
    refused: ?anyerror = null,
    wrote: bool = false,
    listen_fd: i32 = -1,
    /// a2-creds: bind the credential gateway's listener (127.0.0.1:3129)
    /// in the child's netns; a child without one is refused.
    gateway: bool = false,
    gw_fd: i32 = -1,
    /// Whether the launch needs the hook at all. A cgroup-less launch
    /// (pid_record) always does, whatever else is on (jf2-turn).
    pub fn needed(self: *const PreGoCtx) bool {
        return self.pid_record or self.egress or self.deny or self.gateway;
    }
    pub fn run(ctx: *anyopaque, pid: linux.pid_t, ns_flags: u64) bool {
        const self: *PreGoCtx = @ptrCast(@alignCast(ctx));
        if (self.pid_record) {
            if (ns_flags & linux.CLONE.NEWPID == 0) {
                self.refused = error.NoContainment;
                return false;
            }
            if (!self.m.writePidRecord(self.name, pid)) {
                self.refused = error.PidRecordFailed;
                return false;
            }
            self.wrote = true;
        }
        if (self.deny) self.m.recordNetFallback(self.a.?, self.name, self.ls, ns_flags & linux.CLONE.NEWNET == 0) catch {
            self.refused = error.PersistFailed;
            return false;
        };
        if (self.egress and ns_flags & linux.CLONE.NEWNET != 0) {
            self.listen_fd = self.m.egressListen(self.name, pid, null) catch {
                self.refused = error.EgressProxyFailed;
                return false;
            };
        }
        if (self.gateway) {
            if (ns_flags & linux.CLONE.NEWNET == 0) {
                self.m.setLaunchDiag("instance {s}: no net namespace for the credential gateway's listener", .{self.name});
                self.refused = error.GatewayFailed;
                return false;
            }
            self.gw_fd = self.m.listenInChildNs(self.name, pid, null, egress.gateway.default_port) catch {
                self.refused = error.GatewayFailed;
                return false;
            };
        }
        return true;
    }
};

/// One cgroup member, pinned: its net namespace fd, or gone, or doubt.
const Pinned = union(enum) { netns: i32, gone, err };

/// Pin `pid` with a pidfd, prove the pinned process is (still) in `g`
/// (cgroup.pidInSubtree on the pidfd: no reuse can slip in after the pin),
/// open its ns/net, and confirm the process is still alive, so the fd is
/// the namespace of a real member. Exited, reaped or moved away: gone.
fn pinMember(pid: linux.pid_t, g: cgroup.Group, set: ?cgroup.MemberSet) Pinned {
    const prc = linux.pidfd_open(pid, 0);
    switch (linux.errno(prc)) {
        .SUCCESS => {},
        .SRCH => return .gone,
        else => return .err,
    }
    const pidfd: i32 = @intCast(prc);
    defer fsx.closeFd(pidfd);
    const inside = cgroup.pidInSubtreeWith(.{ .pidfd = pidfd }, g, set) catch |e| return if (e == error.NotFound) .gone else .err;
    if (!inside) return .gone;
    var pb: [64]u8 = undefined;
    const np = std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/net", .{pid}) catch unreachable;
    const nrc = linux.open(np, .{ .CLOEXEC = true }, 0);
    switch (linux.errno(nrc)) {
        .SUCCESS => {},
        .NOENT, .SRCH => return .gone,
        else => return .err,
    }
    const fd: i32 = @intCast(nrc);
    if (pidfdGone(pidfd, 0)) {
        fsx.closeFd(fd);
        return .gone;
    }
    return .{ .netns = fd };
}

/// An `oom_end` marker: "<signal> <memory_max> <wall ms>".
fn parseOomEnd(text: []const u8) ?OomEnd {
    var it = std.mem.tokenizeAny(u8, text, " \n");
    const sig = std.fmt.parseInt(i32, it.next() orelse return null, 10) catch return null;
    const mm = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    const at = std.fmt.parseInt(i64, it.next() orelse return null, 10) catch return null;
    if (it.next() != null or sig < 0 or sig > 64) return null;
    return .{ .signal = sig, .memory_max = mm, .at_ms = at };
}

pub const MemberCheck = enum { ok, mismatch, unreadable };

/// Root re-adopt: every pid enumerated from `g` runs as exactly `want`
/// (no supplementary groups). `bad` = the pid that failed.
///
/// A pid from the enumeration can exit and be reused by an unrelated
/// process before its /proc entry is read; trusting that read would call
/// the instance a mismatch and kill its survivors. So each pid is pinned
/// with pidfd_open first, its membership in `g` re-checked through the
/// pidfd, its status read, and the read kept only if the pinned process
/// is still alive (so /proc/<pid> was that very process). A pid that is
/// gone, or now belongs to a process outside `g`, is skipped.
fn verifyMembers(pids: []const linux.pid_t, g: cgroup.Group, set: ?cgroup.MemberSet, want: HostIds, sbuf: []u8, bad: *linux.pid_t) MemberCheck {
    for (pids) |pid| {
        switch (checkMember(pid, g, set, want, sbuf)) {
            .gone, .ok => continue,
            .mismatch => {
                bad.* = pid;
                return .mismatch;
            },
            .unreadable => {
                bad.* = pid;
                return .unreadable;
            },
        }
    }
    return .ok;
}

fn checkMember(pid: linux.pid_t, g: cgroup.Group, set: ?cgroup.MemberSet, want: HostIds, sbuf: []u8) enum { ok, gone, mismatch, unreadable } {
    if (pid <= 0) return .gone;
    const prc = linux.pidfd_open(pid, 0);
    switch (linux.errno(prc)) {
        .SUCCESS => {},
        .SRCH => return .gone,
        else => return .unreadable,
    }
    const pidfd: i32 = @intCast(prc);
    defer fsx.closeFd(pidfd);
    const inside = cgroup.pidInSubtreeWith(.{ .pidfd = pidfd }, g, set) catch |e| return if (e == error.NotFound) .gone else .unreadable;
    if (!inside) return .gone; // reused by a process outside the instance
    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/status", .{pid}) catch unreachable;
    // procfs stats as size 0: read to EOF, never trust the size.
    const text = platform.sys.readProc(path, sbuf) catch |e| switch (e) {
        error.FileNotFound, error.NoSuchProcess => return .gone,
        else => return .unreadable,
    };
    // Exited since the pin: the pid may name another process by now.
    if (pidfdGone(pidfd, 0)) return .gone;
    return if (statusIdsMatch(text, want)) .ok else .mismatch;
}

/// NS_GET_USERNS (_IO(0xb7, 0x1)): the user namespace owning a namespace fd.
const ns_get_userns: u32 = 0xb701;

/// Wait up to `ms` for the process behind `pidfd` to exit (zombie counts).
fn pidfdGone(pidfd: i32, ms: u32) bool {
    var waited: u32 = 0;
    while (true) : (waited += 10) {
        var pfd = [1]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, 0);
        if (linux.errno(rc) == .SUCCESS and rc > 0) return true;
        if (waited >= ms) return false;
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
}

/// Read and validate a v2 pid record `file` under `dfd`.
fn readPidRecord(dfd: i32, file: [*:0]const u8, name: []const u8, boot: ?[]const u8) ?PidRecord {
    const r = linux.openat(dfd, file, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const st = fsx.fstat(fd) catch return null;
    if (st.mode & linux.S.IFMT != linux.S.IFREG or st.nlink != 1 or st.uid != linux.geteuid() or st.mode & 0o022 != 0) return null;
    var buf: [256]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    return parsePidRecord(buf[0..n], name, boot orelse return null);
}

fn parsePidRecord(text: []const u8, name: []const u8, boot: []const u8) ?PidRecord {
    const line = std.mem.trimEnd(u8, text, "\n");
    const magic = "pelican-pid 2 ";
    if (!std.mem.startsWith(u8, line, magic)) return null;
    var f = std.mem.tokenizeScalar(u8, line[magic.len..], ' ');
    const pid = std.fmt.parseInt(i32, f.next() orelse return null, 10) catch return null;
    const start = std.fmt.parseInt(u64, f.next() orelse return null, 10) catch return null;
    const b = f.next() orelse return null;
    const id = f.next() orelse return null;
    if (f.next() != null or pid <= 1 or !std.mem.eql(u8, b, boot) or !std.mem.eql(u8, id, name)) return null;
    return .{ .pid = pid, .start = start };
}

/// /proc/sys/kernel/random/boot_id, in `buf`.
fn bootId(buf: *[40]u8) ?[]const u8 {
    const r = linux.open("/proc/sys/kernel/random/boot_id", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    const n = linux.read(fd, buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    const t = std.mem.trim(u8, buf[0..n], " \n");
    if (t.len < 16) return null;
    return t;
}

fn procStartTime(pid: i32) ?u64 {
    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/stat", .{pid}) catch return null;
    const r = linux.open(path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var buf: [1024]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    const text = buf[0..n];
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return null;
    var it = std.mem.tokenizeScalar(u8, text[close + 1 ..], ' ');
    var i: usize = 3; // field 3 (state) is the first after ')'
    while (it.next()) |tok| : (i += 1) if (i == 22) return std.fmt.parseInt(u64, tok, 10) catch null;
    return null;
}

const rootless_max_active = 100;
const no_space_msg = "no room for another instance cgroup under the daemon's base (rootless: at most ~127 per delegated base); hibernate or destroy an instance and retry";

const no_containment_msg = "no instance cgroup and no pid namespace: the daemon could not stop what this program starts, so it is refused. Run the daemon with a delegated cgroup (systemd Delegate=yes) or where pid namespaces are allowed";

/// True when `c` runs in its own pid namespace (it is that namespace's
/// init: killing it kills every descendant).

/// One answer for a taken name, whoever holds it (names are host-wide).
fn nameTaken(a: std.mem.Allocator, name: []const u8) []const u8 {
    return std.fmt.allocPrint(a, "instance name '{s}' is not available; pick another name", .{name}) catch "instance name not available";
}

/// Did the workload do something since `prev`?
fn busy(prev: Activity, cpu_usec: u64, io_bytes: u64, now: i64) bool {
    if (io_bytes > prev.io_bytes) return true;
    const window_ms: u64 = @intCast(@max(now - prev.at_ms, 1));
    const used = cpu_usec -| prev.cpu_usec;
    // used_usec / (window_ms * 1000) > permille / 1000.
    return used > window_ms * active_cpu_permille;
}

fn keyedU64(text: []const u8, key: []const u8) ?u64 {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
        if (!std.mem.eql(u8, line[0..sp], key)) continue;
        return std.fmt.parseInt(u64, std.mem.trim(u8, line[sp + 1 ..], " "), 10) catch null;
    }
    return null;
}

/// Sum of rbytes and wbytes over every device line of io.stat.
fn ioBytes(text: []const u8) u64 {
    var sum: u64 = 0;
    var toks = std.mem.tokenizeAny(u8, text, " \n");
    while (toks.next()) |t| {
        const v = if (std.mem.startsWith(u8, t, "rbytes=")) t[7..] else if (std.mem.startsWith(u8, t, "wbytes=")) t[7..] else continue;
        sum +|= std.fmt.parseInt(u64, v, 10) catch 0;
    }
    return sum;
}

/// Inode of /proc/<pid>/ns/pid; 0 = unknown.
/// dx-env, cgroup-less hosts: the live tasks of pid namespace `ino`
/// (besides `skip`), and with `kill_sid` != 0 SIGKILL to those of session
/// `kill_sid` (daemon-view ids). Pinned: each task's namespace is checked
/// before and, through its pidfd, after it is opened, so a task outside
/// the instance is never signalled. Returns the live tasks (before kills)
/// outside the sessions `keep`.
pub fn nsSessionSweep(ino: u64, skip: i32, kill_sid: i32, keep: []const i32) usize {
    if (ino == 0) return 0;
    const r = linux.open("/proc", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return 0;
    const dfd: i32 = @intCast(r);
    defer fsx.closeFd(dfd);
    var live: usize = 0;
    var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
    while (true) {
        const n = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const ent: *align(1) const linux.dirent64 = @ptrCast(&buf[off]);
            const nm = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
            off += ent.reclen;
            const pid = std.fmt.parseInt(i32, nm, 10) catch continue;
            if (pid == skip or pidNsIno(pid) != ino) continue;
            const ps = procStat(pid) orelse continue;
            if (ps.state == 'Z') continue;
            if (std.mem.indexOfScalar(i32, keep, ps.session) == null) live += 1;
            if (kill_sid == 0 or ps.session != kill_sid) continue;
            const pfd = linux.pidfd_open(pid, 0);
            if (linux.errno(pfd) != .SUCCESS) continue;
            defer fsx.closeFd(@intCast(pfd));
            // Still that task (the pidfd pins it): same namespace, same session.
            if (pidNsIno(pid) != ino) continue;
            const ps2 = procStat(pid) orelse continue;
            if (ps2.session != kill_sid) continue;
            _ = linux.pidfd_send_signal(@intCast(pfd), .KILL, null, 0);
        }
    }
    return live;
}

/// The net namespace identity of a child we just launched (its pidfd is
/// open and it is not reaped, so its pid names it); null = unreadable.
fn launchNetId(child: isolation.Child) ?egress.proxy.NsId {
    var pb: [48]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/net", .{child.pid}) catch return null;
    const id = egress.proxy.NsId.ofPath(path) orelse return null;
    if (pidfdGone(child.pidfd, 0)) return null;
    return id;
}

pub fn pidNsInoOf(pid: i32) u64 {
    return pidNsIno(pid);
}

fn pidNsIno(pid: i32) u64 {
    var pb: [48]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/pid", .{pid}) catch return 0;
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &st)) != .SUCCESS) return 0;
    return st.ino;
}

/// One pass over /proc for the tasks of pid namespace `ino`: how many are
/// alive (not zombies) besides `skip`, and their summed CPU (utime + stime
/// + cutime + cstime, so reaped children count once). `run` is false when
/// the scan cannot be trusted (an unreadable task that may be ours).
const NsScan = struct {
    ino: u64,
    skip: i32 = 0,
    /// NSpid levels of the daemon itself (1 on the host).
    depth: usize = 0,
    /// The task that made the scan unsure (diagnostics).
    unsure_pid: i32 = 0,
    live: usize = 0,
    cpu_usec: u64 = 0,

    fn run(self: *NsScan) bool {
        const r = linux.open("/proc", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(r) != .SUCCESS) return false;
        const dfd: i32 = @intCast(r);
        defer fsx.closeFd(dfd);
        const me_uid = linux.geteuid();
        if (self.depth == 0) self.depth = nsPidLevels(linux.getpid()) orelse 1;
        var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
        while (true) {
            const n = linux.getdents64(dfd, &buf, buf.len);
            if (linux.errno(n) != .SUCCESS) return false;
            if (n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const ent: *align(1) const linux.dirent64 = @ptrCast(&buf[off]);
                const nm = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
                off += ent.reclen;
                const pid = std.fmt.parseInt(i32, nm, 10) catch continue;
                const ino = pidNsIno(pid);
                if (ino == 0) {
                    // Gone, or not ours to inspect. A task of another user
                    // cannot sit in a namespace we own; one of ours (or of
                    // the sandbox) we cannot read makes the scan unsure.
                    var pb: [32]u8 = undefined;
                    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}", .{pid}) catch continue;
                    var st: linux.Statx = undefined;
                    if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .UID = true }, &st)) != .SUCCESS) continue; // gone
                    // Unreadable but in our own pid namespace (one NSpid
                    // level, e.g. a non-dumpable ssh-agent): not ours.
                    if (st.uid == me_uid and me_uid != 0 and nsDepth(pid, self.depth) != .same) {
                        // A zombie or an exiting task has dropped its
                        // namespaces (unreadable link) but is not alive.
                        const ps = procStat(pid) orelse continue;
                        if (ps.state == 'Z' or ps.flags & 0x4 != 0) continue;
                        // Only a task descending from this daemon (its
                        // instances' inits and execs) can be in the
                        // namespace; someone else's container is not ours.
                        if (!descendsFrom(pid, linux.getpid())) continue;
                        self.unsure_pid = pid;
                        return false;
                    }
                    continue;
                }
                if (ino != self.ino) continue;
                const info = procStat(pid) orelse continue; // gone meanwhile
                self.cpu_usec +|= info.cpu_usec;
                if (pid == self.skip or info.state == 'Z') continue;
                self.live += 1;
            }
        }
        return true;
    }
};

/// Number of NSpid entries in /proc/<pid>/status (readable for any task).
fn nsPidLevels(pid: i32) ?usize {
    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/status", .{pid}) catch return null;
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var buf: [4096]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    var lines = std.mem.tokenizeScalar(u8, buf[0..n], '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "NSpid:")) continue;
        var t = std.mem.tokenizeAny(u8, line["NSpid:".len..], " \t");
        var k: usize = 0;
        while (t.next()) |_| k += 1;
        return k;
    }
    return null;
}

/// `pid`'s PPid chain reaches `ancestor` (at most 64 steps).
fn descendsFrom(pid: i32, ancestor: i32) bool {
    var cur = pid;
    var steps: usize = 0;
    while (steps < 64 and cur > 1) : (steps += 1) {
        cur = procPpid(cur) orelse return true; // unreadable: assume ours
        if (cur == ancestor) return true;
    }
    return false;
}

fn procPpid(pid: i32) ?i32 {
    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/stat", .{pid}) catch return null;
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var buf: [1024]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    const close = std.mem.lastIndexOfScalar(u8, buf[0..n], ')') orelse return null;
    var f = std.mem.tokenizeScalar(u8, buf[close + 1 .. n], ' ');
    _ = f.next(); // state
    return std.fmt.parseInt(i32, f.next() orelse return null, 10) catch null;
}

fn nsDepth(pid: i32, mine: usize) enum { same, deeper, unknown } {
    const lv = nsPidLevels(pid) orelse return .unknown;
    return if (lv <= mine) .same else .deeper;
}

const ProcStat = struct { state: u8, flags: u64, cpu_usec: u64, session: i32 = 0 };

/// State, flags and utime+stime+cutime+cstime (usec) of /proc/<pid>/stat.
fn procStat(pid: i32) ?ProcStat {
    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/stat", .{pid}) catch return null;
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer fsx.closeFd(fd);
    var buf: [1024]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    const close = std.mem.lastIndexOfScalar(u8, buf[0..n], ')') orelse return null;
    var f = std.mem.tokenizeScalar(u8, buf[close + 1 .. n], ' ');
    var out: ProcStat = .{ .state = 0, .flags = 0, .cpu_usec = 0 };
    var i: usize = 0;
    var ticks: u64 = 0;
    // Fields after ')': state(3) ppid pgrp session tty tpgid flags(9) ...
    // utime(14) stime(15) cutime(16) cstime(17).
    while (f.next()) |t| : (i += 1) {
        if (i == 0) out.state = t[0];
        if (i == 3) out.session = std.fmt.parseInt(i32, t, 10) catch 0;
        if (i == 6) out.flags = std.fmt.parseInt(u64, t, 10) catch 0;
        if (i >= 11 and i <= 14) ticks += std.fmt.parseInt(u64, t, 10) catch 0;
        if (i > 14) break;
    }
    out.cpu_usec = ticks * 10_000;
    return out;
}

/// The process is in do_exit (PF_EXITING in /proc/<pid>/stat flags).
fn procExiting(pid: i32) bool {
    const st = procStat(pid) orelse return false;
    return st.flags & 0x4 != 0; // PF_EXITING
}

/// utime+stime+cutime+cstime of `pid`, in microseconds (USER_HZ = 100).
fn procCpuUsec(pid: i32) ?u64 {
    return (procStat(pid) orelse return null).cpu_usec;
}

/// A byte count in config's own units ("32MiB", "1GiB").
const Size = struct {
    b: u64,
    pub fn format(self: Size, w: *std.Io.Writer) std.Io.Writer.Error!void {
        return config.units.formatSize(w, self.b);
    }
};

test "p6-iso-r3: an unavailable cgroup2 refuses an extension isolation backend; namespaces degrades" {
    var ab = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ab.deinit();
    const a = ab.allocator();
    switch (try Modules.cgroupUnavailableOutcome(a, "extension:sandbox", "no cgroup2 mount")) {
        .refuse => |m| {
            try std.testing.expect(std.mem.indexOf(u8, m, "no cgroup2 mount") != null);
            try std.testing.expect(std.mem.indexOf(u8, m, "refusing to start") != null);
        },
        .degrade => return error.TestUnexpectedResult,
    }
    switch (try Modules.cgroupUnavailableOutcome(a, "namespaces", "no cgroup2 mount")) {
        .degrade => |m| try std.testing.expect(std.mem.indexOf(u8, m, "without memory limits") != null),
        .refuse => return error.TestUnexpectedResult,
    }
}

test "Size formats with config units" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("32MiB", try std.fmt.bufPrint(&buf, "{f}", .{Size{ .b = 32 << 20 }}));
    try std.testing.expectEqualStrings("512B", try std.fmt.bufPrint(&buf, "{f}", .{Size{ .b = 512 }}));
}

fn instancePidsMax(c: config.Config) u32 {
    return c.instance.pids_max;
}

fn instanceSwapMax(c: config.Config) u64 {
    return c.instance.swap_max;
}

fn crossOwnerPreemption(c: config.Config) bool {
    return c.scheduler.cross_owner_preemption;
}

pub fn hasPidNs(c: isolation.Child) bool {
    return c.ns_flags & linux.CLONE.NEWPID != 0;
}

/// A cgroup limit file: a number, or "max" (maxInt). null = unreadable.
fn readMax(dfd: i32, name: []const u8) ?u64 {
    var buf: [64]u8 = undefined;
    const t = cgroup.fs.read(dfd, name, &buf) catch return null;
    const v = std.mem.trim(u8, t, " \n");
    if (std.mem.eql(u8, v, "max")) return std.math.maxInt(u64);
    return std.fmt.parseInt(u64, v, 10) catch null;
}

/// Present in an instance dir from its creation until its spawn answered
/// (see spawn, rollbackIncompleteSpawn).
const spawn_incomplete_file = "spawn.incomplete";

/// A running turn's stop reason for a governor eviction (turn.noteStop):
/// the OOM kill with the instance's memory.max, else the eviction reason.
fn evictWhy(a: std.mem.Allocator, reason: governor.EvictReason, memory_max: ?u64) []const u8 {
    return switch (reason) {
        .oom_killed => if (memory_max) |mx| (if (mx == std.math.maxInt(u64))
            "instance killed for running out of memory (memory_max unlimited; the host or pool limit was hit)"
        else
            std.fmt.allocPrint(a, "instance killed for running out of memory (memory_max {d} MiB); give the instance more memory (spawn --memory, instance.memory_max)", .{mx >> 20}) catch "instance killed for running out of memory") else "instance killed for running out of memory",
        .idle_timeout => "evicted by the governor: idle_timeout (the instance was idle past governor.idle_timeout)",
        .awaiting => "evicted by the governor: awaiting (an instance waiting on an event was hibernated)",
        .pressure => "evicted by the governor: pressure (host memory pressure)",
        .budget => "evicted by the governor: budget (the memory pool is over budget)",
        .slot => "evicted by the governor: slot (max_active_instances reached; the slot went to a queued instance)",
        .preempted => "evicted by the governor: preempted (its memory went to a higher-priority instance)",
        .shrink => "evicted by the governor: shrink (a parent memory shrink did not converge in time)",
    };
}

test "evictWhy names the OOM kill with memory_max, else the eviction reason" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    try std.testing.expect(std.mem.startsWith(u8, evictWhy(ar.allocator(), .oom_killed, 64 << 20), "instance killed for running out of memory (memory_max 64 MiB)"));
    try std.testing.expectEqualStrings("instance killed for running out of memory", evictWhy(ar.allocator(), .oom_killed, null));
    try std.testing.expect(std.mem.startsWith(u8, evictWhy(ar.allocator(), .pressure, null), "evicted by the governor: pressure"));
}

fn fmtMax(buf: []u8, v: u64) []const u8 {
    if (v == std.math.maxInt(u64)) return "max";
    return std.fmt.bufPrint(buf, "{d}", .{v}) catch "max";
}

/// RLIMIT_FSIZE for instance processes (a backstop between scans, not the
/// enforcement itself). Root: soft = hard = storage_max, so the instance
/// cannot raise it (the daemon raises it on reload with prlimit as root).
/// Rootless: soft only, hard stays the daemon's, since raising a hard limit
/// needs CAP_SYS_RESOURCE.
fn fsizeRlimit(a: std.mem.Allocator, limit: u64) ![]const isolation.Rlimit {
    if (limit == 0) return &.{};
    const l = fsizeValues(limit);
    return a.dupe(isolation.Rlimit, &.{.{ .resource = .FSIZE, .soft = l.cur, .hard = l.max }});
}

fn fsizeValues(limit: u64) linux.rlimit {
    var cur: linux.rlimit = .{ .cur = 0, .max = std.math.maxInt(u64) };
    _ = linux.prlimit(0, .FSIZE, null, &cur);
    if (limit == 0) return .{ .cur = cur.max, .max = cur.max };
    const v = @min(limit, cur.max);
    return .{ .cur = v, .max = if (linux.geteuid() == 0) v else cur.max };
}

/// Text of an instance's over-limit reason (scan failures name the error).
fn reasonText(a: std.mem.Allocator, i: *const storage.Inst) []const u8 {
    if (i.reason == .scan_failed) return std.fmt.allocPrint(a, "scan failed: {s}", .{i.last_error}) catch "scan failed";
    return i.reason.text();
}

/// RLIMIT_FSIZE soft = `limit` (0 = unlimited) for every process in the cgroup
/// `cg_fd` (best effort: a process may exit or refuse meanwhile).
fn setFsizeAll(cg_fd: i32, limit: u64) void {
    const Each = struct {
        lim: linux.rlimit,
        fn each(c: @This(), line: []const u8) void {
            const pid = std.fmt.parseInt(linux.pid_t, line, 10) catch return;
            _ = linux.prlimit(pid, .FSIZE, &c.lim, null);
        }
    };
    cgroup.eachProcTree(cg_fd, Each{ .lim = fsizeValues(limit) }, Each.each);
}

pub fn dupFd(fd: i32) i32 {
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

test "jf-judge: a reload that changes security.socket_group says it needs a restart" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const cfg_path = try std.fs.path.join(a, &.{ m.paths.config_dir, config.file_name });
    try std.testing.expect(m.backend().reload(a) == .ok);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "[security]\nsocket_group = \"pelican\"\n" });
    // f-reload: a restart-only setting is pending, never a clean success.
    const r1 = m.backend().reload(a);
    try std.testing.expectEqualStrings(protocol.code.apply_pending, r1.fail.code);
    try std.testing.expect(std.mem.indexOf(u8, r1.fail.message, "security.socket_group: needs a daemon restart") != null);
    try std.testing.expectEqualStrings("pelican", m.cfg.security.socket_group.?); // loaded all the same
    // Still pending on a reload that changes nothing; status says so.
    try std.testing.expectEqualStrings(protocol.code.apply_pending, m.backend().reload(a).fail.code);
    const st = m.backend().status(a).ok;
    var seen = false;
    for (st.details) |d| seen = seen or std.mem.indexOf(u8, d, "pending: security.socket_group") != null;
    try std.testing.expect(seen);
    // Back to the startup value: nothing pending.
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "" });
    try std.testing.expect(m.backend().reload(a) == .ok);
}

test "f-reload: without a cgroup tree a changed host cpu/pids fails the reload with the field named" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const cfg_path = try std.fs.path.join(a, &.{ m.paths.config_dir, config.file_name });
    // Unrelated change: reloaded; the note names what this host never
    // enforces (no cgroup tree, no bandwidth limiter).
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "[hibernation]\nidle_timeout = \"10m\"\n" });
    const r0 = m.backend().reload(a);
    try std.testing.expect(std.mem.indexOf(u8, r0.ok, "host.cpu: this daemon runs without a cgroup tree") != null);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "[hibernation]\nidle_timeout = \"10m\"\n[host]\ncpu = 1.5\npids_max = 900\nmemory = \"5GiB\"\n" });
    const r = m.backend().reload(a);
    try std.testing.expectEqualStrings(protocol.code.not_applied, r.fail.code);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "host.cpu: this daemon runs without a cgroup tree") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "host.pids_max:") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "host.memory: this daemon runs without a cgroup tree") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "config reloaded") == null);
    try std.testing.expectEqual(@as(f64, 1.5), m.cfg.host.cpu);
    // drift.json in the run dir carries the same.
    const dj = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, try std.fs.path.join(a, &.{ m.paths.run_dir, Modules.drift_file }), a, .limited(1 << 20));
    try std.testing.expect(std.mem.indexOf(u8, dj, "\"key\":\"host.cpu\"") != null);
}

test "f-reload: a changed launch-time setting is pending while instances launched before it run" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const cfg_path = try std.fs.path.join(a, &.{ m.paths.config_dir, config.file_name });
    try m.adopted.put(m.gpa, "web", null);
    defer _ = m.adopted.remove("web");
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "[security]\nnetwork = \"allow\"\n[instance]\ncpu_weight = 300\n" });
    const r = m.backend().reload(a);
    try std.testing.expectEqualStrings(protocol.code.apply_pending, r.fail.code);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "security.network: applies to instances launched (spawn, resume) after the change; 1 running instance(s) keep the old value: web") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "instance.cpu_weight: applies to instances spawned after the change") != null);
    // Once nothing launched before the change runs, it is live.
    _ = m.adopted.remove("web");
    try std.testing.expect(m.backend().reload(a) == .ok);
}

test "jf2-quota: a v0.1 instance on the shared sandbox uid is flagged for status and doctor" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    m.rung = .full;
    m.pool = .{ .uid = 200_000, .gid = 200_000, .count = 1000 };
    defer m.pool = null;
    const ia = try m.instAlloc("old");
    try m.host_ids.put(m.gpa, try ia.dupe(u8, "old"), .{ .uid = 998, .gid = 997 });
    const ib = try m.instAlloc("new");
    try m.host_ids.put(m.gpa, try ib.dupe(u8, "new"), .{ .uid = 200_001, .gid = 200_001 });
    try std.testing.expectEqual(@as(u32, 998), m.legacySharedUid("old").?.uid);
    try std.testing.expect(m.legacySharedUid("new") == null);
    try std.testing.expect(m.legacySharedUid("none") == null);
    m.syncDrift(a);
    const dj = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, try std.fs.path.join(a, &.{ m.paths.run_dir, Modules.drift_file }), a, .limited(1 << 20));
    try std.testing.expect(std.mem.indexOf(u8, dj, "\"kind\":\"notice\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, dj, "instance old: legacy shared uid: respawn to move to the uid pool") != null);
    try std.testing.expect(std.mem.indexOf(u8, dj, "instance new") == null);
    // A reload is not held up by it.
    try std.testing.expect(reload_mod.outcome(&.{.{ .key = "k", .reason = "r", .kind = .notice }}) == .ok);
}

test "jf2-quota: drift compares the launch-time value with the current one (deny -> allow -> host -> deny clears it)" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const cfg_path = try std.fs.path.join(a, &.{ m.paths.config_dir, config.file_name });
    // "web" was re-adopted (runs with the startup value, deny); "job" was
    // launched by this daemon under deny too.
    try m.adopted.put(m.gpa, "web", null);
    defer _ = m.adopted.remove("web");
    for ([_][]const u8{ "allow", "host" }) |net| {
        try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = try std.fmt.allocPrint(a, "[security]\nnetwork = \"{s}\"\n", .{net}) });
        const r = m.backend().reload(a);
        try std.testing.expectEqualStrings(protocol.code.apply_pending, r.fail.code);
        try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "keep the old value: web") != null);
    }
    // Back to deny: what "web" runs with is current again; no drift.
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "[security]\nnetwork = \"deny\"\n" });
    const r = m.backend().reload(a);
    try std.testing.expect(r == .ok);
    for (try m.computeDrift(a)) |it| try std.testing.expect(!std.mem.eql(u8, it.key, "security.network"));
}

test "jf-judge B1: a big invalid config fails a reload with its line, after the parse arena is gone" {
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
    try cwd.writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = "[host]\n" });
    const m = try Modules.init(gpa, std.testing.io, paths, .rootless, null, .{ .probe_rung = false, .use_cgroup = false });
    defer m.deinit();
    // ~9 KB of comments, then a bad value: the diag lands in a large
    // arena block that the old code read after freeing it.
    var big: std.ArrayList(u8) = .empty;
    for (0..300) |_| try big.appendSlice(a, "# padding padding padding padding\n");
    try big.appendSlice(a, "[host]\nmemory = \"lots\"\n");
    try cwd.writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = big.items });
    for (0..2) |_| {
        const r = m.backend().reload(a);
        try std.testing.expect(r == .fail);
        try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "old config kept") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "line 302") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.fail.message, "memory") != null);
    }
}

pub fn testModules(a: std.mem.Allocator, toml: []const u8, s: Settings) !*Modules {
    const root = try tmpRoot(a);
    const paths = try testPaths(a, root);
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(std.testing.io, paths.config_dir);
    const cfg_path = try std.fs.path.join(a, &.{ paths.config_dir, config.file_name });
    try cwd.writeFile(std.testing.io, .{ .sub_path = cfg_path, .data = toml });
    return Modules.init(std.testing.allocator, std.testing.io, paths, .rootless, null, s);
}

/// deinit and remove the temp root (paths live in the test's arena).
pub fn dropTestModules(m: *Modules) void {
    // Copy first: data_dir may live in the Modules' own arena (a data_dir
    // from the config), which deinit frees.
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const d = std.fs.path.dirname(m.paths.data_dir).?;
    @memcpy(buf[0..d.len], d);
    const root = buf[0..d.len];
    m.deinit();
    std.Io.Dir.cwd().deleteTree(std.testing.io, root) catch {};
}

test "event ACL: <id>.* of an existing instance is refused; actions need the publisher to own the target" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[actions.mine]
        \\on = "go"
        \\instance = "mine"
        \\command = ["/bin/true"]
        \\
        \\[actions.sys]
        \\on = "go"
        \\instance = "sys"
        \\command = ["/bin/true"]
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const user: be.Caller = .{ .uid = 4242, .gid = 4242 };
    try std.testing.expect(b.spawn(a, .{ .name = "mine", .caller = user }) == .ok);
    // Lifecycle space of an existing instance: refused, admin or not.
    for ([_]be.Caller{ user, .{ .uid = 0, .gid = 0 } }) |c| {
        const r = b.emit(a, c, "mine.started", "uid:x", null);
        try std.testing.expectEqualStrings(protocol.code.permission_denied, r.fail.code);
    }
    // A non-admin publisher may fire only the action on its own instance
    // (`sys` would be a fresh, daemon-owned spawn: refused, never created).
    // `mine` exists but runs nothing, so its action does not run either:
    // `actions` counts only actions that started.
    const r = b.emit(a, user, "go", "uid:4242", null);
    try std.testing.expectEqual(@as(u32, 0), r.ok.actions);
    try std.testing.expect(if (m.st.get("sys")) |_| false else |_| true);
    // ...and says so to its owner: pelican.action.failed target_not_running.
    // Daemon events about `mine` are for its owner (and admins) only.
    m.publish("mine.completed", "pelican", null, "mine");
    const evs = b.drain(a);
    try std.testing.expectEqual(@as(usize, 2), evs.len);
    try std.testing.expectEqualStrings("pelican.action.failed", evs[0].topic);
    try std.testing.expectEqual(@as(?u32, 4242), evs[0].owner);
    try std.testing.expectEqualStrings("mine.completed", evs[1].topic);
    try std.testing.expectEqual(@as(?u32, 4242), evs[1].owner);
    m.publish("pelican.daemon.note", "pelican", null, "");
    try std.testing.expectEqual(@as(?u32, null), b.drain(a)[0].owner);
}

test "publish: the queued payload survives the caller's arena (exit-path use-after-free)" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    {
        // The exit reaper builds payloads whose strings live in its tick
        // arena; that arena is gone before the server drains.
        var tick = std.heap.ArenaAllocator.init(std.testing.allocator);
        const name = try tick.allocator().dupe(u8, "m8");
        var o = protocol.Obj.init(tick.allocator());
        try o.str(tick.allocator(), "instance", name);
        m.publish("m8.failed", "pelican", o.value(), "");
        @memset(name, 0xaa);
        tick.deinit();
    }
    const evs = m.backend().drain(a);
    try std.testing.expectEqual(@as(usize, 1), evs.len);
    try std.testing.expectEqualStrings("m8", evs[0].payload.?.object.get("instance").?.string);
}

test "governor apply: a failed eviction publishes nothing and holds admits; a failed queued launch stays visible" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "q" }) == .ok);
    try m.pending.append(m.gpa, .{ .name = try (try m.instAlloc("q")).dupe(u8, "q"), .mem = 1 << 20, .cpu_weight = 100, .arrived_ms = 0 });
    const admit = [_]governor.Admit{.{ .id = "q", .kind = .spawn, .high = 1 << 20, .max = 1 << 20 }};
    const evict = [_]governor.Evict{.{ .id = "ghost", .reason = .shrink, .freed = 1 << 30 }};
    _ = m.apply(a, .{ .evict = &evict, .admit = &admit }, null);
    try std.testing.expect(m.pendingIndex("q") != null); // held, still queued
    for (b.drain(a)) |e| try std.testing.expect(std.mem.indexOf(u8, e.topic, "evicted") == null);
    // Next plan: no eviction; the admitted launch fails (no command).
    _ = m.apply(a, .{ .admit = &admit }, null);
    try std.testing.expect(m.pendingIndex("q") == null);
    const rows = b.list(a).ok;
    try std.testing.expectEqualStrings("launch_failed", rows[0].state);
    var saw = false;
    for (b.drain(a)) |e| saw = saw or std.mem.eql(u8, e.topic, "pelican.instance.launch_failed");
    try std.testing.expect(saw);
    // Destroy frees the per-instance memory.
    try std.testing.expect(b.lifecycle(a, "q", .destroy) == .ok);
    try std.testing.expect(!m.inst_mem.contains("q") and !m.failed.contains("q"));
}

test "jf2-chaos2: a completed spawn has no marker; an interrupted one is rolled back; a broken one refuses all but destroy" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const root: be.Caller = .{ .uid = 0, .gid = 0 };
    try std.testing.expect(b.spawn(a, .{ .name = "ok1", .caller = root }) == .ok);
    try std.testing.expect(!turn_mod.hasMarker(m, "ok1", spawn_incomplete_file));
    // A spawn the daemon died in: born with its marker, rolled back at start.
    _ = try m.st.createWith(makeMeta("half", "", 64 << 20, 100).?, &.{.{ .name = spawn_incomplete_file, .data = "" }});
    try std.testing.expect(turn_mod.hasMarker(m, "half", spawn_incomplete_file));
    try std.testing.expect(m.rollbackIncompleteSpawn("half"));
    try std.testing.expect(if (m.st.get("half")) |_| false else |_| true);
    try std.testing.expect(!m.rollbackIncompleteSpawn("ok1"));
    // A rollback that failed: every request but destroy is refused.
    m.markBroken("ok1", "test");
    const msg = "is broken: its spawn was interrupted";
    try std.testing.expect(std.mem.indexOf(u8, b.read(a, "ok1", "x", 0, 16).fail.message, msg) != null);
    try std.testing.expect(std.mem.indexOf(u8, b.write(a, "ok1", "x", "y", .{}).fail.message, msg) != null);
    try std.testing.expect(std.mem.indexOf(u8, b.lifecycle(a, "ok1", .hibernate).fail.message, msg) != null);
    try std.testing.expect(std.mem.indexOf(u8, b.lifecycle(a, "ok1", .@"resume").fail.message, msg) != null);
    try std.testing.expect(std.mem.indexOf(u8, b.turnCheck(a, "ok1").?.err.?.message, msg) != null);
    try std.testing.expect(b.lifecycle(a, "ok1", .destroy) == .ok);
    try std.testing.expect(!m.broken.contains("ok1"));
}

fn markerAlive(marker: []const u8) bool {
    var d = std.Io.Dir.cwd().openDir(std.testing.io, "/proc", .{ .iterate = true }) catch return false;
    defer d.close(std.testing.io);
    var it = d.iterate();
    var buf: [4096]u8 = undefined;
    while (it.next(std.testing.io) catch null) |e| {
        _ = std.fmt.parseInt(i32, e.name, 10) catch continue;
        var pb: [64]u8 = undefined;
        const p = std.fmt.bufPrint(&pb, "{s}/cmdline", .{e.name}) catch continue;
        const t = d.readFile(std.testing.io, p, &buf) catch continue;
        if (std.mem.indexOf(u8, t, marker) != null) return true;
    }
    return false;
}

test "no cgroup and no pid namespace: spawn refused and the process killed" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false, .rung = .limits_only, .allow_host_exec = true });
    defer dropTestModules(m);
    const marker = try std.fmt.allocPrint(a, "pelican-i1fix-nocont-{d}", .{linux.getpid()});
    const script = try std.fmt.allocPrint(a, "sleep 30; : {s}", .{marker});
    const r = m.backend().spawn(a, .{ .name = "loose", .argv = &.{ "/bin/sh", "-c", script }, .caller = .{ .uid = linux.geteuid(), .gid = linux.getegid() } });
    try std.testing.expectEqualStrings(protocol.code.unsupported, r.fail.code);
    try std.testing.expect(!markerAlive(marker));
    // The rollback left nothing behind.
    try std.testing.expect(std.meta.isError(m.st.get("loose")));
    try std.testing.expect(!m.inst_mem.contains("loose") and m.procs.count() == 0);
}

/// A cgroup-shaped temp dir (memory/cpu files) standing in for an
/// instance group in unit tests without cgroup access.
pub fn fakeGroup(a: std.mem.Allocator, root: []const u8, leaf: []const u8, oom_kill: u64) !cgroup.Group {
    const dir = try std.fs.path.join(a, &.{ root, leaf });
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(std.testing.io, dir);
    const psi = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
    const files = [_][2][]const u8{
        .{ "memory.current", "4096\n" },
        .{ "memory.stat", "anon 4096\nfile 0\n" },
        .{ "memory.events", try std.fmt.allocPrint(a, "low 0\nhigh 0\nmax 0\noom 0\noom_kill {d}\n", .{oom_kill}) },
        .{ "memory.pressure", psi },
        .{ "cpu.pressure", psi },
        .{ "cpu.stat", "usage_usec 0\n" },
        .{ "memory.high", "100000000\n" },
        .{ "memory.max", "100000000\n" },
    };
    for (files) |f| try cwd.writeFile(std.testing.io, .{ .sub_path = try std.fs.path.join(a, &.{ dir, f[0] }), .data = f[1] });
    const r = linux.open(try a.dupeZ(u8, dir), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    try std.testing.expect(linux.errno(r) == .SUCCESS);
    return .{ .path = dir, .fd = @intCast(r), .leaf = leaf, .ctl = .{ .memory = true, .cpu = false, .pids = false } };
}

fn findInstance(snap: governor.Snapshot, id: []const u8) ?governor.Instance {
    for (snap.instances) |i| if (std.mem.eql(u8, i.id, id)) return i;
    return null;
}

test "pecks: a resumed instance without a program is governed only during a turn, like a fresh one" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "ag" }) == .ok);
    try std.testing.expect(b.lifecycle(a, "ag", .hibernate) == .ok);
    try std.testing.expect(b.lifecycle(a, "ag", .@"resume") == .ok);
    try std.testing.expectEqual(instance.State.active, (try m.st.get("ag")).state);
    // The namespace holder an exec or a live Claude runs under.
    try m.adopted.put(m.gpa, "ag", null);
    defer _ = m.adopted.remove("ag");
    // Governed as idle, memory.high fell to its usage and heavy work was
    // throttled and then killed.
    try std.testing.expect(findInstance(try m.snapshot(a, null), "ag") == null);
    try m.turns.map.put(m.gpa, "ag", @ptrFromInt(@alignOf(turn_mod.Turn)));
    defer m.turns.map.clearAndFree(m.gpa);
    const gi = findInstance(try m.snapshot(a, null), "ag") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(governor.State.running, gi.state);
}

test "i2: hibernate reports evicted only after the cgroup is removed; the old generation keeps its last oom_kill" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "w" }) == .ok);
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    try m.trackGroup("w", try fakeGroup(a, root, "cg-w1", 2));
    const gen1 = m.cg_info.get("w").?.gen;
    // Removal fails: not evicted, nothing published, still tracked.
    m.fail_remove = true;
    try std.testing.expect(b.lifecycle(a, "w", .hibernate) == .fail);
    try std.testing.expect(m.groups.contains("w"));
    try std.testing.expect((try m.st.get("w")).state != .evicted);
    m.fail_remove = false;
    _ = m.apply(a, .{ .evict = &.{.{ .id = "w", .reason = .pressure, .freed = 1 }} }, null);
    try std.testing.expect(!m.groups.contains("w"));
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("w")).state);
    var saw = false;
    for (b.drain(a)) |e| saw = saw or std.mem.eql(u8, e.topic, "pelican.instance.evicted");
    try std.testing.expect(saw);
    // The evicted row carries the count read right before removal, under gen1.
    const gi = findInstance(try m.snapshot(a, null), "w").?;
    try std.testing.expectEqual(@as(u64, 2), gi.oom_kill);
    try std.testing.expectEqual(gen1, gi.cgroup_gen);
    // A recreated cgroup is a new generation (its counter restarts).
    try m.trackGroup("w", try fakeGroup(a, root, "cg-w2", 0));
    try std.testing.expect(m.cg_info.get("w").?.gen > gen1);
}

test "a2-admit: an agent-only instance (still created) with a live turn is in the governor snapshot" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "ag" }) == .ok);
    try std.testing.expectEqual(instance.State.created, (try m.st.get("ag")).state);
    try std.testing.expect(findInstance(try m.snapshot(a, null), "ag") == null);
    // A turn registered (never dereferenced by the snapshot).
    try m.turns.map.put(m.gpa, "ag", @ptrFromInt(@alignOf(turn_mod.Turn)));
    defer m.turns.map.clearAndFree(m.gpa);
    const gi = findInstance(try m.snapshot(a, null), "ag") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(governor.State.running, gi.state);
}

test "i2: limits apply in list order; a failed decrease (max only too) holds increases and admits; repeated failure quarantines" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    for ([_][]const u8{ "dn", "up", "q" }) |n| try std.testing.expect(b.spawn(a, .{ .name = n }) == .ok);
    try m.trackGroup("dn", try fakeGroup(a, root, "cg-dn", 0));
    try m.trackGroup("up", try fakeGroup(a, root, "cg-up", 0));
    try m.pending.append(m.gpa, .{ .name = try (try m.instAlloc("q")).dupe(u8, "q"), .mem = 1 << 20, .cpu_weight = 100, .arrived_ms = 0 });
    // dn: only memory.max goes down; up: an increase. Writes fail.
    const limits = [_]governor.Limit{
        .{ .id = "dn", .high = 100000000, .max = 50000000 },
        .{ .id = "up", .high = 200000000, .max = 200000000 },
    };
    const admit = [_]governor.Admit{.{ .id = "q", .kind = .spawn, .high = 1 << 20, .max = 1 << 20 }};
    m.fail_limits = true;
    for (0..limit_fail_quarantine - 1) |i| {
        _ = m.apply(a, .{ .limits = &limits, .admit = &admit }, null);
        try std.testing.expect(m.pendingIndex("q") != null); // held
        try std.testing.expectEqual(@as(u32, @intCast(i + 1)), m.limit_fails.get("dn").?);
    }
    // Third failure in a row: dn is evicted instead, the plan goes on.
    _ = m.apply(a, .{ .limits = &limits, .admit = &admit }, null);
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("dn")).state);
    try std.testing.expect(!m.limit_fails.contains("dn"));
    try std.testing.expect(m.pendingIndex("q") == null); // admitted (its launch fails: no command)
    var saw = false;
    for (b.drain(a)) |e| if (std.mem.eql(u8, e.topic, "pelican.instance.evicted")) {
        saw = true;
    };
    try std.testing.expect(saw);
}

test "i2: a stop that cannot be verified keeps the process tracked and charged" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "s" }) == .ok);
    _ = try m.st.resumeInstance(a, "s");
    const pa = try m.gpa.create(std.heap.ArenaAllocator);
    pa.* = .init(m.gpa);
    const child = try isolation.launch(pa.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    try m.procs.put(m.gpa, try (try m.instAlloc("s")).dupe(u8, "s"), .{ .child = child, .arena = pa, .launch_h = reload_mod.launchHashes(&m.cfg) });
    m.fail_kill = true;
    try std.testing.expect(b.lifecycle(a, "s", .hibernate) == .fail);
    try std.testing.expect(m.procs.contains("s"));
    try std.testing.expect((try m.st.get("s")).state != .evicted);
    try std.testing.expect(findInstance(try m.snapshot(a, null), "s") != null); // still charged
    try std.testing.expect(b.lifecycle(a, "s", .destroy) == .fail);
    m.fail_kill = false;
    try std.testing.expect(b.lifecycle(a, "s", .hibernate) == .ok);
    try std.testing.expect(!m.procs.contains("s"));
    try std.testing.expect(linux.errno(linux.kill(child.pid, @enumFromInt(0))) == .SRCH);
}

test "a2-e2e: turn floors are fixed at admission, fit the strict pool with residents, and are released by every end" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // 1200 MiB, strict: the governor's pool for minimums is 1200 - 256 = 944 MiB.
    const toml =
        \\[host]
        \\memory = "1200MiB"
        \\[runtime]
        \\max_active_instances = 16
        \\[instance]
        \\memory_min = "64MiB"
        \\memory_default = "256MiB"
        \\memory_max = "256MiB"
        \\[scheduler]
        \\hard_limit_mode = "strict"
        \\[governor]
        \\max_live_turns = 50
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const MiB: u64 = 1 << 20;
    try std.testing.expectEqual(944 * MiB, m.floorPool());

    // A resident (a running non-agent instance) with its 64 MiB minimum.
    try std.testing.expect(b.spawn(a, .{ .name = "res" }) == .ok);
    _ = try m.st.resumeInstance(a, "res");
    const pa = try m.gpa.create(std.heap.ArenaAllocator);
    pa.* = .init(m.gpa);
    const child = try isolation.launch(pa.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    try m.procs.put(m.gpa, try (try m.instAlloc("res")).dupe(u8, "res"), .{ .child = child, .arena = pa });
    defer _ = b.lifecycle(a, "res", .hibernate);
    try std.testing.expectEqual(64 * MiB, m.floorsInUse(a));

    // Agent instances, claude and codex alternating. Reservations from the
    // priors, at least memory_min: claude 160 MiB, codex 72 MiB (a warm
    // learner: a cold one reserves memory_max, jf2-mem).
    m.adm.learner.turns = .{ governor.admit.cold_turns, governor.admit.cold_turns };
    const names = [_][]const u8{ "c0", "x0", "c1", "x1", "c2", "x2", "x3", "c3", "x4", "x5" };
    for (names) |n| {
        try std.testing.expect(b.spawn(a, .{ .name = n }) == .ok);
        try turn_mod.writeMeta(m, a, n, .{ .kind = if (n[0] == 'c') "claude" else "codex" });
    }
    defer m.turns.map.clearAndFree(m.gpa);
    const fake: *turn_mod.Turn = @ptrFromInt(@alignOf(turn_mod.Turn));
    var token: usize = 100;
    const Start = struct {
        fn go(mm: *Modules, aa: std.mem.Allocator, n: []const u8, tok: usize, f: *turn_mod.Turn) !bool {
            const sl = admission.slots(mm, aa, n);
            if (!sl.open) return false;
            const claude = n[0] == 'c';
            try mm.turns.map.put(mm.gpa, n, f);
            admission.started(mm, n, if (claude) .claude else .codex, -1, tok, admission.reservation(mm, n, if (claude) .claude else .codex));
            return true;
        }
    };
    // 64 + 3 x 160 + 4 x 72 = 832 MiB: c0..x3 fit; c3 (160) would make 992.
    for (names[0..7]) |n| {
        token += 1;
        try std.testing.expect(try Start.go(m, a, n, token, fake));
    }
    try std.testing.expectEqual(832 * MiB, m.floorsInUse(a));
    const refused = admission.slots(m, a, "c3");
    try std.testing.expect(!refused.open);
    try std.testing.expect(std.mem.indexOf(u8, refused.why, "floors") != null);
    try std.testing.expect(refused.kind_bound); // a smaller head may still fit
    // Near the boundary: a codex (72 MiB) makes 904 MiB and fits ...
    token += 1;
    try std.testing.expect(try Start.go(m, a, "x4", token, fake));
    try std.testing.expectEqual(904 * MiB, m.floorsInUse(a));
    // ... and one more (976 > 944) does not.
    try std.testing.expect(!admission.slots(m, a, "x5").open);

    // The plan never squeezes the resident below its minimum.
    const plan = try m.gov.plan(a, try m.snapshot(a, null));
    for (plan.limits) |l| if (std.mem.eql(u8, l.id, "res")) try std.testing.expect(l.high >= 64 * MiB);
    for (plan.evict) |e| try std.testing.expect(!std.mem.eql(u8, e.id, "res"));

    // The learner moves mid-turn: running turns keep their floors and their
    // outstanding growth (no admission decision reprices them).
    const out0 = admission.inputs(m).outstanding;
    for (0..20) |_| m.adm.learner.observe(admission.config(m), .{ .kind = .claude, .cpu_usec = 2_000_000, .peak = 250 * MiB, .wall_ms = 9000, .stall_ms = 0 });
    try std.testing.expect(m.adm.learner.mLive(admission.config(m), .claude) > 200 * MiB);
    try std.testing.expectEqual(904 * MiB, m.floorsInUse(a));
    try std.testing.expectEqual(out0, admission.inputs(m).outstanding);
    try std.testing.expectEqual(160 * MiB, findInstance(try m.snapshot(a, null), "c0").?.memory_min);

    // A stale end token releases nothing; the right one releases floor and
    // reservation together (failed and timed-out turns end with learn=false;
    // a storage stop goes through the same call in turn.stopFor).
    const tok_c0 = m.adm.live.get("c0").?.token;
    admission.finished(m, "c0", tok_c0 + 999, -1, false);
    try std.testing.expectEqual(904 * MiB, m.floorsInUse(a));
    _ = m.turns.map.remove("c0");
    admission.finished(m, "c0", tok_c0, -1, false);
    try std.testing.expectEqual(744 * MiB, m.floorsInUse(a));
    try std.testing.expect(m.adm.live.get("c0") == null);
    // A replacement turn on c0 (new token, admitted at the new estimate,
    // capped at memory_max 256 MiB) is not released by the old token.
    token += 1;
    const res_c0 = admission.reservation(m, "c0", .claude);
    try std.testing.expect(res_c0 > 200 * MiB and res_c0 <= 256 * MiB);
    try m.turns.map.put(m.gpa, "c0", fake);
    admission.started(m, "c0", .claude, -1, token, res_c0);
    admission.finished(m, "c0", tok_c0, -1, false);
    try std.testing.expectEqual(744 * MiB + res_c0, m.floorsInUse(a));
    // Every end releases: all turns finish, only the resident's minimum stays.
    const End = struct { n: []const u8, t: usize };
    var ends: std.ArrayList(End) = .empty;
    var it = m.adm.live.iterator();
    while (it.next()) |kv| try ends.append(a, .{ .n = try a.dupe(u8, kv.key_ptr.*), .t = kv.value_ptr.token });
    for (ends.items, 0..) |e, i| {
        _ = m.turns.map.remove(e.n);
        admission.finished(m, e.n, e.t, -1, i % 2 == 0);
    }
    try std.testing.expectEqual(64 * MiB, m.floorsInUse(a));
    try std.testing.expectEqual(@as(u64, 0), admission.inputs(m).outstanding);
}

test "r181: a cold kind with memory_max = host.memory (strict) is not blocked from its own first turn" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // host.memory 1 GiB, strict: floor pool 1024 - 256 = 768 MiB. A cold
    // claude reserved its memory_max (1 GiB) and could never start.
    const toml =
        \\[host]
        \\memory = "1GiB"
        \\[instance]
        \\memory_min = "8MiB"
        \\memory_default = "1GiB"
        \\memory_max = "1GiB"
        \\[scheduler]
        \\hard_limit_mode = "strict"
        \\[governor]
        \\max_live_turns = 8
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const MiB: u64 = 1 << 20;
    try std.testing.expectEqual(768 * MiB, m.floorPool());
    try std.testing.expect(b.spawn(a, .{ .name = "c0" }) == .ok);
    try turn_mod.writeMeta(m, a, "c0", .{ .kind = "claude" });
    try std.testing.expect(b.spawn(a, .{ .name = "c1" }) == .ok);
    try turn_mod.writeMeta(m, a, "c1", .{ .kind = "claude" });
    try std.testing.expectEqual(@as(u64, 0), m.adm.learner.turns[0]); // cold
    // Held to what zero live turns leave: the floor pool less the 10%
    // lend_reserve cushion (691.2 MiB), never below the prior.
    const r = admission.reservation(m, "c0", .claude);
    try std.testing.expect(r > 690 * MiB and r < 692 * MiB);
    const sl = admission.slots(m, a, "c0");
    try std.testing.expect(sl.open); // the first turn starts
    defer m.turns.map.clearAndFree(m.gpa);
    const fake: *turn_mod.Turn = @ptrFromInt(@alignOf(turn_mod.Turn));
    try m.turns.map.put(m.gpa, "c0", fake);
    admission.started(m, "c0", .claude, -1, 1, r);
    // The next cold turn waits for it (its floor holds the pool), but its
    // own reservation is still what zero live turns would leave.
    try std.testing.expect(!admission.slots(m, a, "c1").open);
    try std.testing.expectEqual(r, admission.reservation(m, "c1", .claude));
    _ = m.turns.map.remove("c0");
    admission.finished(m, "c0", 1, -1, false);
    try std.testing.expect(admission.slots(m, a, "c1").open);
}

test "jf2-mem: the learner is saved beneath the data dir and loaded at start; a corrupt file falls back to the priors" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const MiB: u64 = 1 << 20;
    const cfg = admission.config(m);
    for (0..30) |_| m.adm.learner.observe(cfg, .{ .kind = .codex, .cpu_usec = 1_000_000, .peak = 190 * MiB, .wall_ms = 9000 });
    m.adm.learner.observeLive(cfg, .claude, 240 * MiB, 7, 0);
    const want = m.adm.learner;
    m.adm.dirty = true;
    admission.saveLearner(m);
    try std.testing.expect(!m.adm.dirty);
    m.adm.learner = .{};
    admission.loadLearner(m);
    try std.testing.expectEqual(want.m_live, m.adm.learner.m_live);
    try std.testing.expectEqual(want.turns, m.adm.learner.turns);
    try std.testing.expect(m.adm.learner.mLive(cfg, .codex) > 150 * MiB); // not the 72 MiB prior
    // r181: a group/other-writable file is not trusted (nor read).
    _ = linux.fchmodat(m.data_fd, admission.state_file, 0o666);
    m.adm.learner = .{};
    admission.loadLearner(m);
    try std.testing.expectEqual([2]u64{ 0, 0 }, m.adm.learner.m_live);
    _ = linux.fchmodat(m.data_fd, admission.state_file, 0o600);
    // A corrupt file: ignored, priors kept.
    const fd: i32 = @intCast(linux.openat(m.data_fd, admission.state_file, .{ .ACCMODE = .WRONLY, .TRUNC = true, .CLOEXEC = true }, 0));
    _ = linux.write(fd, "{garbage", 8);
    _ = linux.close(fd);
    m.adm.learner = .{};
    admission.loadLearner(m);
    try std.testing.expectEqual([2]u64{ 0, 0 }, m.adm.learner.m_live);
}

test "jf2-admit2: a turn that would push residents over max_active_instances is held (active_cap), not left to evict an idle resident" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[host]
        \\memory = "2GiB"
        \\[runtime]
        \\max_active_instances = 2
        \\[instance]
        \\memory_min = "8MiB"
        \\memory_default = "256MiB"
        \\memory_max = "256MiB"
        \\[governor]
        \\max_live_turns = 50
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    // One idle resident (a running non-agent instance).
    try std.testing.expect(b.spawn(a, .{ .name = "res" }) == .ok);
    _ = try m.st.resumeInstance(a, "res");
    const pa = try m.gpa.create(std.heap.ArenaAllocator);
    pa.* = .init(m.gpa);
    const child = try isolation.launch(pa.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    try m.procs.put(m.gpa, try (try m.instAlloc("res")).dupe(u8, "res"), .{ .child = child, .arena = pa });
    defer _ = b.lifecycle(a, "res", .hibernate);
    for ([_][]const u8{ "x0", "x1" }) |n| {
        try std.testing.expect(b.spawn(a, .{ .name = n }) == .ok);
        try turn_mod.writeMeta(m, a, n, .{ .kind = "codex" });
    }
    defer m.turns.map.clearAndFree(m.gpa);
    const fake: *turn_mod.Turn = @ptrFromInt(@alignOf(turn_mod.Turn));
    try std.testing.expectEqual(@as(u32, 1), m.governorLoad(a, "x0").active);
    try std.testing.expect(!m.governorLoad(a, "x0").resident); // agent-only, no turn: not a resident
    // x0's turn takes the second slot.
    try std.testing.expect(admission.slots(m, a, "x0").open);
    try m.turns.map.put(m.gpa, "x0", fake);
    admission.started(m, "x0", .codex, -1, 1, admission.reservation(m, "x0", .codex));
    const load = m.governorLoad(a, "x0");
    try std.testing.expect(load.resident and load.active == 2);
    // x1 would be a third resident: held, and another head may still go.
    const held = admission.slots(m, a, "x1");
    try std.testing.expect(!held.open);
    try std.testing.expectEqualStrings(governor.admit.Verdict.active_cap.text(), held.why);
    try std.testing.expect(held.kind_bound);
    // The governor is not pushed to evict the idle resident.
    const plan = try m.gov.plan(a, try m.snapshot(a, null));
    try std.testing.expectEqual(@as(usize, 0), plan.evict.len);
    // x0's turn ends: its slot frees and x1 may start.
    _ = m.turns.map.remove("x0");
    admission.finished(m, "x0", 1, -1, false);
    try std.testing.expect(admission.slots(m, a, "x1").open);
}

test "jf2-admit2: with no turn live, the first turn takes a slot only from a resident idle 60 s, through the governor's slot eviction" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[host]
        \\memory = "2GiB"
        \\[runtime]
        \\max_active_instances = 1
        \\[instance]
        \\memory_min = "8MiB"
        \\memory_default = "256MiB"
        \\memory_max = "256MiB"
        \\[governor]
        \\max_live_turns = 50
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    // The one slot: a resident program instance, active just now.
    try std.testing.expect(b.spawn(a, .{ .name = "res" }) == .ok);
    _ = try m.st.resumeInstance(a, "res");
    const pa = try m.gpa.create(std.heap.ArenaAllocator);
    pa.* = .init(m.gpa);
    const child = try isolation.launch(pa.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    try m.procs.put(m.gpa, try (try m.instAlloc("res")).dupe(u8, "res"), .{ .child = child, .arena = pa });
    defer _ = b.lifecycle(a, "res", .hibernate);
    try std.testing.expect(b.spawn(a, .{ .name = "x0" }) == .ok);
    try turn_mod.writeMeta(m, a, "x0", .{ .kind = "codex" });
    defer m.turns.map.clearAndFree(m.gpa);
    const now = loop_mod.wallMs();
    (try m.st.get("res")).last_active_ms = now - 5_000;
    // No turn live, slot taken by a resident idle 5 s: held (damper).
    const held = admission.slots(m, a, "x0");
    try std.testing.expect(!held.open);
    try std.testing.expectEqualStrings(governor.admit.Verdict.active_cap_recent.text(), held.why);
    // Idle 61 s: the first turn may start...
    (try m.st.get("res")).last_active_ms = now - 61_000;
    try std.testing.expect(admission.slots(m, a, "x0").open);
    const fake: *turn_mod.Turn = @ptrFromInt(@alignOf(turn_mod.Turn));
    try m.turns.map.put(m.gpa, "x0", fake);
    admission.started(m, "x0", .codex, -1, 1, admission.reservation(m, "x0", .codex));
    defer {
        _ = m.turns.map.remove("x0");
        admission.finished(m, "x0", 1, -1, false);
    }
    // ...and the governor makes room by evicting that resident for the slot.
    const plan = try m.gov.plan(a, try m.snapshot(a, null));
    try std.testing.expectEqual(@as(usize, 1), plan.evict.len);
    try std.testing.expectEqualStrings("res", plan.evict[0].id);
    try std.testing.expectEqual(governor.EvictReason.slot, plan.evict[0].reason);
}

test "a2-e2e: an agent-only instance's memory.high is reset to max when its turn's floor is released" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    try std.testing.expect(b.spawn(a, .{ .name = "ag" }) == .ok);
    try m.trackGroup("ag", try fakeGroup(a, root, "cg-ag", 0)); // memory.high 100000000
    admission.started(m, "ag", .claude, -1, 7, 128 << 20);
    admission.finished(m, "ag", 8, -1, false); // stale token: nothing changes
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("100000000", std.mem.trim(u8, try cgroup.fs.read(m.groupFor("ag").?.fd, "memory.high", &buf), " \n"));
    admission.finished(m, "ag", 7, -1, false);
    // (A real cgroup file is replaced whole; the fake regular file keeps old bytes past "max".)
    try std.testing.expect(std.mem.startsWith(u8, try cgroup.fs.read(m.groupFor("ag").?.fd, "memory.high", &buf), "max"));
}

test "a2-install: a full uid pool refuses a spawn with a message naming the range" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer m.deinit();
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, std.fs.path.dirname(m.paths.data_dir).?) catch {};
    m.rung = .full;
    m.pool = .{ .uid = 300000, .gid = 300000, .count = 2 }; // one instance slot
    try std.testing.expect(m.backend().spawn(a, .{ .name = "one" }) == .ok);
    const o = m.backend().spawn(a, .{ .name = "two" });
    try std.testing.expect(o == .fail);
    try std.testing.expectEqualStrings(protocol.code.limit_reached, o.fail.code);
    try std.testing.expectEqualStrings("no free instance uid in range 300000:2 (1 instances hold them); widen security.uid_range", o.fail.message);
}

test "jf-write: a fresh launch rewrites a launch record naming an older host identity" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer m.deinit();
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, std.fs.path.dirname(m.paths.data_dir).?) catch {};
    const user: be.Caller = .{ .uid = 4242, .gid = 4242 };
    try std.testing.expect(m.backend().spawn(a, .{ .name = "job", .caller = user }) == .ok);
    const ls = try m.defaultSpec(a, "job", &.{"/bin/true"});
    try m.persistSpec(a, "job", ls, 4242);
    // The record from before a sandbox_user change.
    m.host_ids.getPtr("job").?.* = .{ .uid = 4301, .gid = 4302 };
    try m.refreshLaunchRecord(a, "job", ls);
    const now = m.launchIdentity();
    try std.testing.expectEqual(now, m.host_ids.get("job").?);
    // write follows the record: the new identity, or no chown at uid 0.
    if (now.uid != 0) try std.testing.expectEqual(now.uid, m.writeOwner("job").?.uid) else try std.testing.expect(m.writeOwner("job") == null);
    const blob = try m.st.readSession(a, "job");
    const d = decodeSpec(a, blob).?;
    try std.testing.expectEqual(now, d.host.?);
    try std.testing.expectEqual(@as(?u32, 4242), d.owner);
}

test "i2: launch spec and owner persist across a restart; running instances not re-adopted come back hibernated" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    const paths = m.paths;
    const root = std.fs.path.dirname(paths.data_dir).?;
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, root) catch {};
    const user: be.Caller = .{ .uid = 4242, .gid = 4242 };
    try std.testing.expect(m.backend().spawn(a, .{ .name = "job", .caller = user }) == .ok);
    const ls = try m.defaultSpec(a, "job", &.{ "/bin/sh", "-c", "echo hi > /workspace/f" });
    try m.persistSpec(a, "job", ls, 4242);
    _ = try m.st.resumeInstance(a, "job"); // marked running, then the daemon dies
    m.deinit();
    m = try Modules.init(std.testing.allocator, std.testing.io, paths, .rootless, null, .{ .probe_rung = false, .use_cgroup = false });
    defer m.deinit();
    const got = m.specs.get("job").?;
    try std.testing.expectEqual(@as(usize, 3), got.argv.len);
    try std.testing.expectEqualStrings("echo hi > /workspace/f", got.argv[2]);
    try std.testing.expectEqualStrings("PELICAN_INSTANCE=job", got.env[2]);
    try std.testing.expectEqualStrings("/workspace", got.cwd);
    try std.testing.expectEqual(@as(?u32, 4242), m.owners.get("job"));
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("job")).state);
    // A blob that is not a launch spec is not trusted as one.
    try std.testing.expect(decodeSpec(a, "{\"argv\":[\"x\"]}") == null);
    try std.testing.expect(decodeSpec(a, "{\"pelican_launch\":1,\"argv\":[\"x\"],\"env\":[\"NOEQ\"]}") == null);
    try std.testing.expect(decodeSpec(a, "{\"pelican_launch\":1,\"argv\":[\"x\"],\"cwd\":\"rel\"}") == null);
    // The record carries the host identity the instance runs as.
    try std.testing.expectEqual(HostIds{ .uid = linux.geteuid(), .gid = linux.getegid() }, m.host_ids.get("job").?);
}

test "instance dirs are given to the sandbox user by inode beneath the data dir; a symlink is refused" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const cwd = std.Io.Dir.cwd();
    const inst = try std.fs.path.join(a, &.{ m.paths.data_dir, "instances", "own" });
    try cwd.createDirPath(std.testing.io, try std.fs.path.join(a, &.{ inst, "upper" }));
    const fd = try m.ownInstanceDir("own", "upper", 4243, 4244);
    defer fsx.closeFd(fd);
    try std.testing.expectEqual(@as(u32, 4243), (try fsx.fstat(fd)).uid);
    // A symlinked component (to a host dir) is never chowned.
    const victim = try std.fs.path.join(a, &.{ inst, "victim" });
    try cwd.createDirPath(std.testing.io, victim);
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    const tz = try std.fmt.bufPrintZ(&b1, "{s}", .{victim});
    const lz = try std.fmt.bufPrintZ(&b2, "{s}/work", .{inst});
    try std.testing.expect(linux.errno(linux.symlink(tz, lz)) == .SUCCESS);
    try std.testing.expectError(error.PathEscapes, m.ownInstanceDir("own", "work", 4243, 4244));
    const vfd = try fsx.openDirNoFollow(victim);
    defer fsx.closeFd(vfd);
    try std.testing.expectEqual(@as(u32, 0), (try fsx.fstat(vfd)).uid);
    try std.testing.expectError(error.FileNotFound, m.ownInstanceDir("own", "workspace", 4243, 4244));
}

test "jf2-turn: a cgroup-less launch always installs the pre-start hook (pid record), also with no egress and no gateway" {
    var pg: PreGoCtx = .{ .m = undefined, .name = "t", .pid_record = true };
    try std.testing.expect(pg.needed());
    pg.pid_record = false;
    try std.testing.expect(!pg.needed());
    pg.gateway = true;
    try std.testing.expect(pg.needed());
}

test "restart: re-adoption needs a launch record with a nonzero host identity that every process matches" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // Legacy record (before the sandbox mapping): no host identity.
    const legacy = decodeSpec(a, "{\"pelican_launch\":1,\"argv\":[\"x\"]}").?;
    try std.testing.expect(legacy.host == null);
    const cur = decodeSpec(a, "{\"pelican_launch\":1,\"argv\":[\"x\"],\"host_uid\":998,\"host_gid\":997}").?;
    try std.testing.expectEqual(HostIds{ .uid = 998, .gid = 997 }, cur.host.?);
    const sb: HostIds = .{ .uid = 998, .gid = 997 };
    const good = "Name:\tsh\nUid:\t998\t998\t998\t998\nGid:\t997\t997\t997\t997\nGroups:\t\n";
    try std.testing.expect(statusIdsMatch(good, sb));
    // A pre-fix instance: host uid 0 (and the socket group).
    try std.testing.expect(!statusIdsMatch("Uid:\t0\t0\t0\t0\nGid:\t988\t988\t988\t988\nGroups:\t\n", sb));
    try std.testing.expect(!statusIdsMatch("Uid:\t998\t0\t998\t998\nGid:\t997\t997\t997\t997\nGroups:\t\n", sb));
    try std.testing.expect(!statusIdsMatch("Uid:\t998\t998\t998\t998\nGid:\t997\t997\t997\t997\nGroups:\t988 \n", sb));
    try std.testing.expect(!statusIdsMatch("Uid:\t998\t998\t998\t998\nGid:\t997\t997\t997\t997\n", sb));
    try std.testing.expect(!statusIdsMatch("", sb));
}

test "a2-lightnet: re-adopt accepts the host netns only for a recorded deny fallback, never for allow (real, root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // The record round-trips.
    try std.testing.expect(decodeSpec(a, "{\"pelican_launch\":1,\"argv\":[\"x\"],\"net_fallback\":true}").?.net_fallback);
    try std.testing.expect(!decodeSpec(a, "{\"pelican_launch\":1,\"argv\":[\"x\"],\"net_fallback\":null}").?.net_fallback);
    const m = try testModules(a, "[security]\nnetwork = \"deny\"\n", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    m.rung = .light;
    // A process in the host netns inside a test cgroup.
    const cgp = try std.fmt.allocPrintSentinel(a, "/sys/fs/cgroup/pelican-test-a2-lightnet-a{d}", .{linux.getpid()}, 0);
    if (linux.errno(linux.mkdirat(linux.AT.FDCWD, cgp, 0o755)) != .SUCCESS) return error.SkipZigTest;
    defer {
        const kp = std.fmt.allocPrintSentinel(a, "{s}/cgroup.kill", .{cgp}, 0) catch unreachable;
        const kf = linux.open(kp, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
        if (linux.errno(kf) == .SUCCESS) {
            _ = linux.write(@intCast(kf), "1", 1);
            fsx.closeFd(@intCast(kf));
        }
        var i: usize = 0;
        while (i < 100 and linux.errno(linux.unlinkat(linux.AT.FDCWD, cgp, linux.AT.REMOVEDIR)) != .SUCCESS) : (i += 1)
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = 10 * std.time.ns_per_ms }, null);
    }
    const procs_path = try std.fmt.allocPrintSentinel(a, "{s}/cgroup.procs", .{cgp}, 0);
    const pid_rc = linux.fork();
    if (pid_rc == 0) {
        const f = linux.open(procs_path, .{ .ACCMODE = .WRONLY }, 0);
        if (linux.errno(f) != .SUCCESS) linux.exit_group(1);
        _ = linux.write(@intCast(f), "0", 1);
        _ = linux.nanosleep(&.{ .sec = 30, .nsec = 0 }, null);
        linux.exit_group(0);
    }
    const pid: linux.pid_t = @intCast(pid_rc);
    defer {
        _ = linux.kill(pid, linux.SIG.KILL);
        var st: u32 = 0;
        _ = linux.waitpid(pid, &st, 0);
    }
    var g = try cgroup.openGroup(a, "/sys/fs/cgroup", cgp);
    defer g.close();
    var tries: usize = 0;
    var pb: [8]linux.pid_t = undefined;
    while ((if (cgroup.procs(g, &pb)) |l| l.len else |_| 0) == 0 and tries < 200) : (tries += 1)
        _ = linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
    // Deny without a recorded fallback: the host netns is refused.
    try std.testing.expectError(error.HostNetns, m.adoptNetwork("fb", g));
    // Recorded no-sockets fallback: accepted.
    try m.net_fallback.put(m.gpa, "fb", {});
    defer _ = m.net_fallback.remove("fb");
    try std.testing.expect((try m.adoptNetwork("fb", g)) == null);
    // Allow never accepts the host netns, record or not.
    m.cfg.security.network = .allow;
    try std.testing.expectError(error.HostNetns, m.adoptNetwork("fb", g));
}

test "i2: a spawn whose launch spec cannot be persisted is rolled back" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    m.fail_persist = true;
    try std.testing.expect(m.backend().spawn(a, .{ .name = "np" }) == .fail);
    try std.testing.expect(std.meta.isError(m.st.get("np")));
    try std.testing.expect(!m.inst_mem.contains("np"));
}

test "i2: pid records: only a trusted v2 record of this boot naming itself is honoured; an unkillable leftover fails startup" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var bb: [40]u8 = undefined;
    const boot = bootId(&bb).?;
    const good = try std.fmt.allocPrint(a, "pelican-pid 2 1234 99 {s} web\n", .{boot});
    try std.testing.expectEqual(@as(i32, 1234), parsePidRecord(good, "web", boot).?.pid);
    try std.testing.expect(parsePidRecord(good, "other", boot) == null);
    try std.testing.expect(parsePidRecord(good, "web", "00000000-0000-0000-0000-000000000000") == null);
    try std.testing.expect(parsePidRecord("1234 99\n", "web", boot) == null);
    try std.testing.expect(parsePidRecord(try std.fmt.allocPrint(a, "pelican-pid 2 1 99 {s} web\n", .{boot}), "web", boot) == null);

    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const pa = try m.gpa.create(std.heap.ArenaAllocator);
    pa.* = .init(m.gpa);
    defer {
        pa.deinit();
        m.gpa.destroy(pa);
    }
    // A live helper recorded as a leftover; killed and reaped on every path.
    const child = try isolation.launch(pa.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    var reaped = false;
    defer {
        isolation.kill(child) catch {};
        if (!reaped) _ = isolation.wait(child) catch {};
        isolation.release(child);
    }
    try std.testing.expect(m.writePidRecord("web", child.pid));
    // A record with a second hard link is untrusted (ignored, removed).
    var nb: [128]u8 = undefined;
    const rec = Modules.pidRecordName(&nb, false, "web").?;
    const link = try std.fs.path.join(a, &.{ m.paths.run_dir, "x-link" });
    const recp = try std.fs.path.join(a, &.{ m.paths.run_dir, rec });
    try std.testing.expect(linux.errno(linux.link(try a.dupeZ(u8, recp), try a.dupeZ(u8, link))) == .SUCCESS);
    try m.killRecordedLeftovers();
    try std.testing.expect(linux.errno(linux.kill(child.pid, @enumFromInt(0))) == .SUCCESS); // not killed
    _ = linux.unlink(try a.dupeZ(u8, link));
    // A trusted record whose kill fails: startup refuses, and the record
    // stays for the next start (never dropped before exit is confirmed).
    try std.testing.expect(m.writePidRecord("web", child.pid));
    m.fail_kill = true;
    try std.testing.expectError(error.LeftoversRemain, m.killRecordedLeftovers());
    m.fail_kill = false;
    try std.testing.expect(linux.errno(linux.access(try a.dupeZ(u8, recp), 0)) == .SUCCESS);
    // pidfd_open failing for another reason than ESRCH is not "gone":
    // startup refuses and the record stays.
    m.fail_pidfd_open = true;
    try std.testing.expectError(error.LeftoversRemain, m.killRecordedLeftovers());
    m.fail_pidfd_open = false;
    try std.testing.expect(linux.errno(linux.access(try a.dupeZ(u8, recp), 0)) == .SUCCESS);
    // Trusted and killable: killed, then the record goes.
    try m.killRecordedLeftovers();
    try std.testing.expect(linux.errno(linux.access(try a.dupeZ(u8, recp), 0)) == .NOENT);
    const st = isolation.wait(child) catch 0;
    reaped = true;
    try std.testing.expect(st != 0);
}

test "jf: pre-go commits the pid record before release; no pid namespace or a failed record refuses" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    var nb: [128]u8 = undefined;
    const recp = try std.fs.path.joinZ(a, &.{ m.paths.run_dir, Modules.pidRecordName(&nb, false, "pg").? });
    const me_pid: i32 = linux.getpid();
    var c1: PreGoCtx = .{ .m = m, .name = "pg" };
    try std.testing.expect(!PreGoCtx.run(&c1, me_pid, 0));
    try std.testing.expectEqual(@as(?anyerror, error.NoContainment), c1.refused);
    m.fail_pid_record = true;
    var c2: PreGoCtx = .{ .m = m, .name = "pg" };
    try std.testing.expect(!PreGoCtx.run(&c2, me_pid, linux.CLONE.NEWPID));
    try std.testing.expectEqual(@as(?anyerror, error.PidRecordFailed), c2.refused);
    try std.testing.expect(linux.errno(linux.access(recp, 0)) == .NOENT);
    m.fail_pid_record = false;
    var c3: PreGoCtx = .{ .m = m, .name = "pg" };
    try std.testing.expect(PreGoCtx.run(&c3, me_pid, linux.CLONE.NEWPID));
    try std.testing.expect(c3.wrote and linux.errno(linux.access(recp, 0)) == .SUCCESS);
    m.dropPidRecord("pg");
}

test "jf: an OOM kill is reported once across exit, eviction and stop paths" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    const g = try fakeGroup(a, root, "cg-oom", 0);
    try m.trackGroup("o1", g);
    defer {
        var gv = m.groups.fetchRemove("o1").?.value;
        gv.close();
    }
    try std.testing.expect(m.oomPeek("o1") == null);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = try std.fs.path.join(a, &.{ g.path, "memory.events" }), .data = "oom 1\noom_kill 2\n" });
    // Peek (the eviction path reads before the cgroup goes) does not
    // consume; the first path that reports does, the next sees nothing.
    try std.testing.expectEqual(@as(?u64, 2), m.oomPeek("o1"));
    try std.testing.expect(m.oomSince("o1"));
    try std.testing.expect(!m.oomSince("o1"));
    try std.testing.expect(m.oomPeek("o1") == null);
}

test "jf-judge: exec after an OOM kill of the instance says so" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false, .rung = .light });
    defer dropTestModules(m);
    const b = m.backend();
    // An instance with a saved program that is not running (as after an
    // OOM kill): a launch spec, a store row, no proc.
    try std.testing.expect(b.spawn(a, .{ .name = "om" }) == .ok);
    const ia = try m.instAlloc("om");
    try m.specs.put(m.gpa, try ia.dupe(u8, "om"), .{ .argv = &.{"/bin/true"} });
    const plain = b.exec(a, .{ .uid = 0, .gid = 0 }, "om", &.{"/bin/true"});
    try std.testing.expect(std.mem.indexOf(u8, plain.fail.message, "has no running process") != null);
    m.publishFailed("om", null, "oom");
    const e = b.exec(a, .{ .uid = 0, .gid = 0 }, "om", &.{"/bin/true"});
    try std.testing.expectEqualStrings("instance 'om' was killed: out of memory; resume it or raise --memory", e.fail.message);
}

test "b3-proc: an OOM-killed instance's row says out of memory, also after a restart" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false, .rung = .light });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "om2", .memory_max = 64 << 20 }) == .ok);
    const before = rowNamed(b.list(a).ok, "om2").?;
    try std.testing.expectEqualStrings("", before.last_exit);
    // The exit path saw SIGKILL and a risen memory.events oom_kill.
    m.markOom("om2", 9);
    const r = rowNamed(b.list(a).ok, "om2").?;
    try std.testing.expectEqualStrings("oom", r.last_exit);
    try std.testing.expect(r.last_exit_ms > 0);
    try std.testing.expectEqualStrings("out of memory: killed by the kernel OOM killer (signal 9) at its memory_max 64 MiB", r.last_exit_message);
    // A restarted daemon reads it back from the instance dir.
    m.last_oom.clearRetainingCapacity();
    m.loadOomEnds();
    const r2 = rowNamed(b.list(a).ok, "om2").?;
    try std.testing.expectEqualStrings("oom", r2.last_exit);
    try std.testing.expectEqualStrings(r.last_exit_message, r2.last_exit_message);
    // A fresh start clears it (in memory and on disk).
    m.clearOom("om2");
    m.loadOomEnds();
    try std.testing.expectEqualStrings("", rowNamed(b.list(a).ok, "om2").?.last_exit);
}

fn rowNamed(rows: []const be.InstanceRow, name: []const u8) ?be.InstanceRow {
    for (rows) |r| if (std.mem.eql(u8, r.name, name)) return r;
    return null;
}

test "b3-proc: verifyMembers skips a pid reused by a process outside the instance cgroup" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const mfd = cgroup.openMount("/sys/fs/cgroup") catch return error.SkipZigTest;
    defer cgroup.fs.close(mfd);
    const leaf = try std.fmt.allocPrint(a, "pelican-test-b3-proc-{d}", .{linux.getpid()});
    _ = cgroup.fs.mkdirAt(mfd, leaf) catch return error.SkipZigTest;
    defer _ = linux.unlinkat(mfd, @ptrCast((a.dupeZ(u8, leaf) catch unreachable).ptr), linux.AT.REMOVEDIR);
    var g = try cgroup.openGroup(a, "/sys/fs/cgroup", try std.fmt.allocPrint(a, "/sys/fs/cgroup/{s}", .{leaf}));
    defer g.close();
    const want: HostIds = .{ .uid = 54321, .gid = 54321 };
    // The enumeration saw a pid that has since been reused by a process
    // outside the group (here: this root test process). Reading its
    // /proc status unpinned would call it an identity mismatch and kill
    // the instance's survivors; pinned and re-checked, it is skipped.
    const sbuf = try a.alloc(u8, 16384);
    var bad: linux.pid_t = 0;
    try std.testing.expectEqual(MemberCheck.ok, verifyMembers(&.{linux.getpid()}, g, null, want, sbuf, &bad));
    // A pid gone entirely is skipped too.
    try std.testing.expectEqual(MemberCheck.ok, verifyMembers(&.{0x3fff_fff0}, g, null, want, sbuf, &bad));
    // A real member running as the wrong identity is still refused.
    const pid: linux.pid_t = @intCast(linux.fork());
    if (pid == 0) {
        var i: u32 = 0;
        while (i < 200) : (i += 1) {
            const ts: linux.timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
        }
        linux.exit_group(0);
    }
    defer {
        _ = linux.kill(pid, .KILL);
        var st: u32 = 0;
        _ = linux.waitpid(pid, &st, 0);
    }
    try cgroup.addPid(g, pid);
    try std.testing.expectEqual(MemberCheck.mismatch, verifyMembers(&.{pid}, g, null, want, sbuf, &bad));
    try std.testing.expectEqual(pid, bad);
}

test "jf: a programless instance is marked in its row and exec on it says no_program" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false, .rung = .light });
    defer dropTestModules(m);
    const b = m.backend();
    const r = b.spawn(a, .{ .name = "ws" });
    try std.testing.expect(r == .ok and !r.ok.has_program);
    const e = b.exec(a, .{ .uid = 0, .gid = 0 }, "ws", &.{"/bin/true"});
    try std.testing.expectEqualStrings(protocol.code.no_program, e.fail.code);
    try std.testing.expectEqualStrings("instance ws has no program; spawn it with -- <command>", e.fail.message);
    try std.testing.expectEqual(@as(?bool, false), Modules.hasProgramVt(m, "ws"));
    try std.testing.expectEqual(@as(?bool, null), Modules.hasProgramVt(m, "nope"));
}

test "jf: pidns scan finds live tasks of a namespace and sums their CPU" {
    const ino = pidNsIno(linux.getpid());
    try std.testing.expect(ino != 0);
    var n: NsScan = .{ .ino = ino, .skip = linux.getpid() };
    try std.testing.expect(n.run());
    try std.testing.expect(n.live >= 1); // the host has other live tasks
    try std.testing.expect(n.cpu_usec > 0);
    var none: NsScan = .{ .ino = 1 };
    try std.testing.expect(none.run());
    try std.testing.expectEqual(@as(usize, 0), none.live);
    try std.testing.expect(nsPidLevels(linux.getpid()) != null);
}

test "jf: per-instance caps default to pids 4096 / swap 0 and survive every limit write" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    try std.testing.expectEqual(@as(u32, 4096), instancePidsMax(m.cfg));
    try std.testing.expectEqual(@as(u64, 0), instanceSwapMax(m.cfg));
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    var g = try fakeGroup(a, root, "cg-caps", 0);
    defer g.close();
    g.ctl.pids = true;
    const l = m.withInstanceCaps(g, .{ .memory_max = 1 << 30 });
    try std.testing.expectEqual(@as(?u32, 4096), l.pids_max);
    try std.testing.expectEqual(@as(?u64, 1 << 30), l.memory_max);
}

test "jf: no-cgroup activity is judged over windows of clock ticks, not one 10 ms tick per second" {
    const prev: Activity = .{ .cpu_usec = 0, .at_ms = 0 };
    // One stray tick (10 ms) in 1 s counted as busy before; over the
    // proc window it is not.
    try std.testing.expect(!busy(prev, 10_000, 0, proc_window_ms));
    try std.testing.expect(busy(prev, 900_000, 0, proc_window_ms));
}

test "jf-judge: an action on an existing instance that is not running publishes action.failed target_not_running" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[actions.go]
        \\on = "go"
        \\instance = "ws"
        \\command = ["/bin/true"]
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false, .rung = .light });
    defer dropTestModules(m);
    const b = m.backend();
    const s = b.spawn(a, .{ .name = "ws" }); // programless: exists, never runs
    try std.testing.expect(s == .ok and !s.ok.has_program);
    _ = b.drain(a);
    const r = b.emit(a, .{ .uid = 0, .gid = 0 }, "go", "uid:0", null);
    try std.testing.expect(r == .ok and r.ok.actions == 0);
    var saw = false;
    for (b.drain(a)) |e| {
        if (!std.mem.eql(u8, e.topic, "pelican.action.failed")) continue;
        const o = e.payload.?.object;
        try std.testing.expectEqualStrings("target_not_running", o.get("reason").?.string);
        try std.testing.expectEqualStrings("ws", o.get("instance").?.string);
        try std.testing.expect(o.get("state").?.string.len > 0);
        saw = true;
    }
    try std.testing.expect(saw);
}

test "jf: pelican.action.failed is queued behind the daemon event that fired it; a hold that cannot grow is not silent" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[actions.go]
        \\on = "pelican.daemon.go"
        \\instance = "ws"
        \\command = ["/bin/true"]
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false, .rung = .light });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "ws" }) == .ok); // exists, never runs
    _ = b.drain(a);
    const logbuf = try a.alloc(u8, 16 << 10);
    var log: std.Io.Writer = .fixed(logbuf);
    m.log = &log;
    // Published inside a held operation and outside one: same order.
    for ([_]bool{ true, false }) |held| {
        if (held) m.holdEvents();
        m.publish("pelican.daemon.go", "pelican", null, "");
        if (held) m.releaseEvents();
        const evs = b.drain(a);
        try std.testing.expectEqual(@as(usize, 2), evs.len);
        try std.testing.expectEqualStrings("pelican.daemon.go", evs[0].topic);
        try std.testing.expectEqualStrings("pelican.action.failed", evs[1].topic);
    }
    // Queueing fails at top level: dispatched at once, and said.
    m.fail_hold = true;
    m.publish("pelican.daemon.note", "pelican", null, "");
    try std.testing.expectEqual(@as(usize, 1), countTopic(b.drain(a), "pelican.daemon.note"));
    try std.testing.expect(std.mem.indexOf(u8, log.buffered(), "dispatched at once") != null);
    // ...and inside a plan, where dispatch would re-enter: dropped loudly.
    m.holdEvents();
    m.publish("pelican.daemon.note", "pelican", null, "");
    m.releaseEvents();
    m.fail_hold = false;
    try std.testing.expectEqual(@as(usize, 0), countTopic(b.drain(a), "pelican.daemon.note"));
    try std.testing.expect(std.mem.indexOf(u8, log.buffered(), "OUT OF MEMORY") != null);
}

test "jf-judge: hibernate_after hibernates an action-spawned instance after <id>.completed" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[actions.go]
        \\on = "go"
        \\instance = "ha"
        \\command = ["/bin/true"]
        \\hibernate_after = true
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false, .rung = .light });
    defer dropTestModules(m);
    m.sandbox = .{ .uid = 65534, .gid = 65534 }; // light as root drops to a sandbox uid
    const b = m.backend();
    const r = b.emit(a, .{ .uid = 0, .gid = 0 }, "go", "uid:0", null);
    try std.testing.expect(r == .ok);
    if (r.ok.actions == 0) return error.SkipZigTest; // no light launch on this host
    var done = false;
    for (0..200) |_| {
        m.reap(a);
        if (!m.procs.contains("ha")) {
            done = true;
            break;
        }
        std.Io.sleep(std.testing.io, .fromMilliseconds(20), .awake) catch {};
    }
    try std.testing.expect(done);
    var saw = false;
    for (b.drain(a)) |e| saw = saw or std.mem.eql(u8, e.topic, "ha.completed");
    try std.testing.expect(saw);
    try std.testing.expectEqualStrings("evicted", @tagName((try m.st.get("ha")).state));
    try std.testing.expect(!m.hib_after.contains("ha"));
}

test "i2: payload that cannot be opened fails the action visibly" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const toml =
        \\[actions.go]
        \\on = "go"
        \\instance = "pay"
        \\command = ["/bin/cat"]
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    m.fail_payload = true;
    const r = m.backend().emit(a, .{ .uid = 0, .gid = 0 }, "go", "uid:0", .{ .string = "hello" });
    try std.testing.expect(r == .ok);
    try std.testing.expect(std.meta.isError(m.st.get("pay"))); // nothing spawned on /dev/null
    var saw = false;
    for (m.backend().drain(a)) |e| saw = saw or std.mem.eql(u8, e.topic, "pelican.action.failed");
    try std.testing.expect(saw);
}

test "i2: emits into another owner's instance namespace look like any emit but stay the publisher's; taken names answer alike" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const alice: be.Caller = .{ .uid = 4242, .gid = 4242 };
    const bob: be.Caller = .{ .uid = 4343, .gid = 4343 };
    try std.testing.expect(b.spawn(a, .{ .name = "alpha", .caller = alice }) == .ok);
    const other = b.emit(a, bob, "alpha.ready", "uid:4343", null);
    try std.testing.expect(other == .ok and other.ok.scoped and other.ok.actions == 0);
    const free = b.emit(a, bob, "nobody.ready", "uid:4343", null);
    try std.testing.expect(free == .ok and !free.ok.scoped);
    // Both journaled alike (each durable now or once the group commit lands).
    try std.testing.expectEqual(free.ok.durable or free.ok.pending, other.ok.durable or other.ok.pending);
    // Its owner is still refused (it knows the instance).
    try std.testing.expect(b.emit(a, alice, "alpha.ready", "uid:4242", null) == .fail);
    const dup_bob = b.spawn(a, .{ .name = "alpha", .caller = bob });
    const dup_alice = b.spawn(a, .{ .name = "alpha", .caller = alice });
    try std.testing.expectEqualStrings(dup_alice.fail.message, dup_bob.fail.message);
    try std.testing.expectEqualStrings(dup_alice.fail.code, dup_bob.fail.code);
}

test "i2: cross-owner preemption is off: a slot eviction of another owner's instance is skipped and holds the admit" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    try std.testing.expect(b.spawn(a, .{ .name = "vic", .caller = .{ .uid = 4242, .gid = 4242 } }) == .ok);
    try std.testing.expect(b.spawn(a, .{ .name = "req", .caller = .{ .uid = 4343, .gid = 4343 } }) == .ok);
    try std.testing.expect(b.spawn(a, .{ .name = "own", .caller = .{ .uid = 4343, .gid = 4343 } }) == .ok);
    const admit = [_]governor.Admit{.{ .id = "req", .kind = .@"resume", .high = 1, .max = 1 }};
    const ev1 = [_]governor.Evict{.{ .id = "vic", .reason = .slot, .freed = 1 }};
    try std.testing.expect(m.apply(a, .{ .evict = &ev1, .admit = &admit }, "req") == null); // held
    try std.testing.expect((try m.st.get("vic")).state != .evicted);
    // The requester's own instance may be preempted.
    const ev2 = [_]governor.Evict{.{ .id = "own", .reason = .slot, .freed = 1 }};
    try std.testing.expect(m.apply(a, .{ .evict = &ev2, .admit = &admit }, "req") != null);
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("own")).state);
}

test "jf: a fresh spawn's requester uid reaches the cross-owner guard; an unknown requester is denied" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    try std.testing.expect(m.backend().spawn(a, .{ .name = "vic", .caller = .{ .uid = 4242, .gid = 4242 } }) == .ok);
    // "fresh" has no owner record yet (recorded only after admission).
    const admit = [_]governor.Admit{.{ .id = "fresh", .kind = .spawn, .high = 1, .max = 1 }};
    const ev = [_]governor.Evict{.{ .id = "vic", .reason = .slot, .freed = 1 }};
    const plan: governor.Plan = .{ .evict = &ev, .admit = &admit };
    // Another uid: skipped, admit held.
    try std.testing.expect(m.applyAs(a, plan, "fresh", 4343) == null);
    try std.testing.expect((try m.st.get("vic")).state != .evicted);
    // No uid and no record: denied, not treated as the daemon.
    try std.testing.expect(m.apply(a, plan, "fresh") == null);
    try std.testing.expect((try m.st.get("vic")).state != .evicted);
    // The victim's own owner may preempt it.
    try std.testing.expect(m.applyAs(a, plan, "fresh", 4242) != null);
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("vic")).state);
}

test "jf: cross-owner guard is per victim: no requester denies; an unrelated admit cannot authorize; internal reasons pass" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    const alice: be.Caller = .{ .uid = 4242, .gid = 4242 };
    const bob: be.Caller = .{ .uid = 4343, .gid = 4343 };
    for ([_][]const u8{ "va", "va2", "ra" }) |n| try std.testing.expect(b.spawn(a, .{ .name = n, .caller = alice }) == .ok);
    try std.testing.expect(b.spawn(a, .{ .name = "rb", .caller = bob }) == .ok);
    const slot = [_]governor.Evict{.{ .id = "va", .reason = .slot, .freed = 1 }};
    // A plan with no request at all (a tick): a slot eviction is denied.
    _ = m.apply(a, .{ .evict = &slot }, null);
    try std.testing.expect((try m.st.get("va")).state != .evicted);
    // Alice's admit plus Bob's unrelated admit: Bob's request may have
    // caused it, so it is denied (and the admits held).
    const both = [_]governor.Admit{ .{ .id = "ra", .kind = .@"resume", .high = 1, .max = 1 }, .{ .id = "rb", .kind = .@"resume", .high = 1, .max = 1 } };
    _ = m.apply(a, .{ .evict = &slot, .admit = &both }, null);
    try std.testing.expect((try m.st.get("va")).state != .evicted);
    // Bob's queued request does not authorize it either.
    const qb = [_]governor.Queued{.{ .id = "rb", .kind = .@"resume", .reason = .max_active }};
    _ = m.apply(a, .{ .evict = &slot, .queue = &qb }, null);
    try std.testing.expect((try m.st.get("va")).state != .evicted);
    // Only Alice's request: allowed.
    _ = m.apply(a, .{ .evict = &slot, .admit = both[0..1] }, null);
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("va")).state);
    // Daemon-internal reasons (idle, pressure) need no requester.
    const idle = [_]governor.Evict{.{ .id = "va2", .reason = .idle_timeout, .freed = 1 }};
    _ = m.apply(a, .{ .evict = &idle, .admit = both[1..2] }, null);
    try std.testing.expectEqual(instance.State.evicted, (try m.st.get("va2")).state);
}

fn countTopic(evs: []const be.Event, topic: []const u8) usize {
    var n: usize = 0;
    for (evs) |e| n += @intFromBool(std.mem.eql(u8, e.topic, topic));
    return n;
}

test "jf: a rejection is dispatched after apply, not while the request is pending; action chains are bounded" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // A fallback spawned on every rejection: it plans again, and the
    // rejected request (never fits) is still pending if the rejection is
    // dispatched from inside apply -> unbounded recursion before the fix.
    const toml =
        \\[actions.fallback]
        \\on = "pelican.instance.rejected"
        \\instance = "fb"
        \\command = ["/bin/true"]
        \\
    ;
    const m = try testModules(a, toml, .{ .probe_rung = false, .use_cgroup = false, .rung = .limits_only, .allow_host_exec = true });
    defer dropTestModules(m);
    const b = m.backend();
    const logbuf = try a.alloc(u8, 64 << 10);
    var log: std.Io.Writer = .fixed(logbuf);
    m.log = &log;
    const fired = "action fallback: pelican.instance.rejected -> instance fb";
    try m.pending.append(m.gpa, .{ .name = try (try m.instAlloc("big")).dupe(u8, "big"), .mem = 1 << 50, .cpu_weight = 100, .arrived_ms = 0 });
    _ = b.spawn(a, .{ .name = "req", .argv = &.{"/bin/true"}, .caller = .{ .uid = linux.geteuid(), .gid = linux.getegid() } });
    try std.testing.expectEqual(@as(usize, 0), m.pending.items.len);
    try std.testing.expectEqual(@as(usize, 1), countTopic(b.drain(a), "pelican.instance.rejected"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, log.buffered(), fired));
    try std.testing.expect(m.held_events.items.len == 0 and m.hold_depth == 0 and !m.flushing);

    // An event at the chain bound is still delivered but fires no action.
    try m.held_events.append(m.gpa, .{ .topic = "pelican.instance.rejected", .source = "pelican", .payload = null, .owner = null, .chain = max_action_chain });
    m.flushEvents();
    try std.testing.expectEqual(@as(usize, 1), countTopic(b.drain(a), "pelican.instance.rejected"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, log.buffered(), fired));
    try std.testing.expect(std.mem.indexOf(u8, log.buffered(), "no further actions fire") != null);
    try std.testing.expectEqual(@as(u32, 0), m.chain);
    // One hop below the bound still fires.
    try m.held_events.append(m.gpa, .{ .topic = "pelican.instance.rejected", .source = "pelican", .payload = null, .owner = null, .chain = max_action_chain - 1 });
    m.flushEvents();
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, log.buffered(), fired));
    _ = b.drain(a);

    // A rejected request of a non-admin: its owner, read before the record
    // is forgotten, still gets the event, and actions act with its rights
    // (refused on "fb", which it does not own), never the daemon's.
    const ia = try m.instAlloc("big2");
    const key = try ia.dupe(u8, "big2");
    try m.owners.put(m.gpa, key, 4242);
    try m.pending.append(m.gpa, .{ .name = key, .mem = 1 << 50, .cpu_weight = 100, .arrived_ms = 0 });
    _ = b.spawn(a, .{ .name = "req2", .argv = &.{"/bin/true"}, .caller = .{ .uid = linux.geteuid(), .gid = linux.getegid() } });
    const evs = b.drain(a);
    for (evs) |e| if (std.mem.eql(u8, e.topic, "pelican.instance.rejected")) try std.testing.expectEqual(@as(?u32, 4242), e.owner);
    try std.testing.expectEqual(@as(usize, 1), countTopic(evs, "pelican.instance.rejected"));
    try std.testing.expect(std.mem.indexOf(u8, log.buffered(), "refused: publisher uid 4242") != null);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, log.buffered(), fired));
}

test "i2: activity comes from the workload: CPU over 1% of a CPU or IO counts, a sleeping one does not" {
    const prev: Activity = .{ .cpu_usec = 1_000_000, .io_bytes = 10, .at_ms = 0 };
    // 1 s window: 50 ms of CPU is busy, 2 ms is not; any IO is.
    try std.testing.expect(busy(prev, 1_050_000, 10, 1000));
    try std.testing.expect(!busy(prev, 1_002_000, 10, 1000));
    try std.testing.expect(busy(prev, 1_000_000, 11, 1000));
    // A counter that restarted (new cgroup) is not activity.
    try std.testing.expect(!busy(prev, 5, 0, 1000));
    try std.testing.expectEqual(@as(u64, 300), ioBytes("8:0 rbytes=100 wbytes=50 rios=1 wios=1\n8:16 rbytes=150 wbytes=0 rios=0\n"));
    try std.testing.expectEqual(@as(?u64, 42), keyedU64("usage_usec 42\nuser_usec 40\n", "usage_usec"));
    try std.testing.expect(procCpuUsec(linux.getpid()) != null);
}

test "i2: a busy instance is marked active by its CPU, not only by API calls" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    // No [hibernation] idle_timeout in the file: the config default, 5 min.
    try std.testing.expectEqual(@as(u64, 5 * 60_000), m.cfg.hibernation.idle_timeout_ms);
    try std.testing.expect(m.backend().spawn(a, .{ .name = "cpu" }) == .ok);
    _ = try m.st.resumeInstance(a, "cpu");
    const root = std.fs.path.dirname(m.paths.data_dir).?;
    const g = try fakeGroup(a, root, "cg-cpu", 0);
    try m.trackGroup("cpu", g);
    // A proc entry so it counts as running (a sleeping helper).
    const pa = try m.gpa.create(std.heap.ArenaAllocator);
    pa.* = .init(m.gpa);
    const child = try isolation.launch(pa.allocator(), .{ .rung = .limits_only, .argv = &.{ "/bin/sleep", "30" }, .cwd = "/", .stdout = .devnull, .stderr = .devnull, .stdin = .devnull });
    try m.procs.put(m.gpa, try (try m.instAlloc("cpu")).dupe(u8, "cpu"), .{ .child = child, .arena = pa, .launch_h = reload_mod.launchHashes(&m.cfg) });
    defer _ = m.stopProc("cpu");
    const meta = try m.st.get("cpu");
    meta.last_active_ms = 0;
    m.sampleActivity(a, 10_000); // baseline
    try std.testing.expectEqual(@as(i64, 0), meta.last_active_ms);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = try std.fs.path.join(a, &.{ g.path, "cpu.stat" }), .data = "usage_usec 900000\n" });
    m.sampleActivity(a, 11_000); // 0.9 s of CPU in 1 s
    try std.testing.expectEqual(@as(i64, 11_000), meta.last_active_ms);
    m.sampleActivity(a, 12_000); // nothing since
    try std.testing.expectEqual(@as(i64, 11_000), meta.last_active_ms);
}

test "b3: an emit is durable only once fsynced; a pending one turns durable through flush" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const b = m.backend();
    m.st.j.opts.sync_interval_ms = 1 << 30; // hold the group commit
    const r = b.emit(a, .{ .uid = 0, .gid = 0 }, "b3.x", "test", null);
    try std.testing.expect(r == .ok);
    try std.testing.expect(!r.ok.durable and r.ok.pending);
    try std.testing.expect(m.st.j.durable_seq < r.ok.seq);
    try std.testing.expect(b.flush().?.durable_seq < r.ok.seq);
    m.st.j.opts.sync_interval_ms = 0; // the interval is due
    const st = b.flush().?;
    try std.testing.expect(!st.blocked and st.durable_seq >= r.ok.seq);
}

test "jf2-root2: runtime.data_dir moves the data dir only without flag/env; stranded instances refuse" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    const root = try tmpRoot(a);
    defer cwd.deleteTree(io, root) catch {};
    const old = try std.fs.path.join(a, &.{ root, "old" });
    const new = try std.fs.path.join(a, &.{ root, "new" });
    var p: Paths = .{ .config_dir = root, .data_dir = old, .run_dir = root, .socket = "s", .data_dir_from_default = true };
    try std.testing.expectEqualStrings(new, pickDataDir(io, p, new).use);
    try std.testing.expect(pickDataDir(io, p, "") == .keep);
    try std.testing.expect(pickDataDir(io, p, old) == .keep);
    try std.testing.expect(pickDataDir(io, p, "rel/dir") == .relative);
    // An empty instances dir is not stranded; one entry is.
    try cwd.createDirPath(io, try std.fs.path.join(a, &.{ old, "instances" }));
    try std.testing.expect(pickDataDir(io, p, new) == .use);
    try cwd.createDirPath(io, try std.fs.path.join(a, &.{ old, "instances", "web" }));
    try std.testing.expect(pickDataDir(io, p, new) == .stranded);
    // --data-dir / PELICAN_DATA_DIR win over the config.
    p.data_dir_from_default = false;
    try std.testing.expect(pickDataDir(io, p, new) == .keep);
}

test "jf2-root2: a limit raised by reload clears the storage verdict at once, a cut sets it" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const m = try testModules(a, "[instance]\nstorage_max = \"64MiB\"\n", .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    const used: u64 = 70 << 20;
    _ = try m.stor.record("q1", used, 10, m.storageLimits(), 1000);
    const msg = m.storageRefusal(a, "q1", "exec").?;
    try std.testing.expect(std.mem.indexOf(u8, msg, "`pelican write q1 <path> < /dev/null`") != null);
    try std.testing.expect(std.mem.indexOf(u8, msg, "pelican config reload") != null);
    // What a reload to 512MiB does (storageReload), no rescan in between.
    m.cfg.instance.storage_max = 512 << 20;
    _ = m.storageReload(a);
    try std.testing.expect(m.storageRefusal(a, "q1", "exec") == null);
    try std.testing.expect(!m.stor.get("q1").?.exceeded);
    m.cfg.instance.storage_max = 32 << 20;
    _ = m.storageReload(a);
    try std.testing.expect(m.storageRefusal(a, "q1", "exec") != null);
    // A failed scan's verdict is not overruled by a limit change.
    const i = m.stor.get("q1").?;
    _ = storage.scanFailed(i, error.TooDeep, 3);
    m.cfg.instance.storage_max = 512 << 20;
    _ = m.storageReload(a);
    try std.testing.expect(m.stor.get("q1").?.exceeded);
}

test "jf2-root2: the daemon opens runtime.data_dir from the config and status shows it" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    const root = try tmpRoot(a);
    var paths = try testPaths(a, root);
    paths.data_dir_from_default = true;
    const moved = try std.fs.path.join(a, &.{ root, "moved" });
    try cwd.createDirPath(io, paths.config_dir);
    const toml = try std.fmt.allocPrint(a, "[runtime]\ndata_dir = \"{s}\"\n", .{moved});
    try cwd.writeFile(io, .{ .sub_path = try std.fs.path.join(a, &.{ paths.config_dir, config.file_name }), .data = toml });
    const m = try Modules.init(std.testing.allocator, io, paths, .rootless, null, .{ .probe_rung = false, .use_cgroup = false });
    defer dropTestModules(m);
    try std.testing.expectEqualStrings(moved, m.paths.data_dir);
    const st = m.backend().status(a);
    try std.testing.expectEqualStrings(moved, st.ok.data_dir);
    // The store lives there; the default dir was never made.
    try cwd.access(io, moved, .{});
    try std.testing.expectError(error.FileNotFound, cwd.access(io, try std.fs.path.join(a, &.{ root, "data" }), .{}));
}
