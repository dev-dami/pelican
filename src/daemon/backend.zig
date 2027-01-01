//! The seam between the socket server and the modules that do the work.
//! The server speaks protocol; a Backend serves each primitive. The real
//! backend (modules.zig) calls the other modules' root.zig interfaces; tests
//! plug in fakes.
const std = @import("std");
const protocol = @import("../protocol/root.zig");
const config = @import("../config/root.zig");
const sched_policy = @import("../governor/policy.zig");
const sched_external = @import("../governor/external.zig");

pub const ErrorBody = protocol.ErrorBody;

/// Success value or a protocol error to send back.
pub fn Outcome(comptime T: type) type {
    return union(enum) {
        ok: T,
        fail: ErrorBody,
    };
}

pub fn fail(comptime T: type, c: []const u8, msg: []const u8) Outcome(T) {
    return .{ .fail = .{ .code = c, .message = msg } };
}

/// Map a module error to a protocol error. `module` names who failed, so a
/// NotImplemented reads e.g. "instance: not implemented yet".
pub fn fromError(comptime T: type, arena: std.mem.Allocator, module: []const u8, what: []const u8, err: anyerror) Outcome(T) {
    const c: []const u8 = switch (err) {
        error.NotImplemented => protocol.code.not_implemented,
        error.NotFound, error.FileNotFound => protocol.code.not_found,
        error.Exists, error.PathAlreadyExists => protocol.code.exists,
        error.InvalidId, error.InvalidConfig, error.UnknownKey, error.BadPath => protocol.code.bad_params,
        error.InvalidTransition => protocol.code.invalid_state,
        error.LimitReached, error.QueueFull, error.NoSpace, error.NoSpaceLeft, error.DiskQuota => protocol.code.limit_reached,
        error.AccessDenied, error.PermissionDenied, error.NotDelegated => protocol.code.permission_denied,
        error.TooLarge, error.FileTooBig => protocol.code.too_large,
        else => protocol.code.internal,
    };
    const msg = if (err == error.NotImplemented)
        std.fmt.allocPrint(arena, "{s}: {s} is not implemented yet in this build", .{ module, what }) catch "not implemented"
    else if (err == error.NoSpaceLeft or err == error.DiskQuota)
        std.fmt.allocPrint(arena, "{s}: {s} failed: no space left on device (free space on the data dir's filesystem and retry)", .{ module, what }) catch "no space left on device"
    else
        std.fmt.allocPrint(arena, "{s}: {s} failed: {s}", .{ module, what, @errorName(err) }) catch @errorName(err);
    return .{ .fail = .{ .code = c, .message = msg } };
}

/// An instance lookup that failed: NotFound names the instance.
pub fn lookupError(comptime T: type, arena: std.mem.Allocator, name: []const u8, err: anyerror) Outcome(T) {
    if (err == error.NotFound or err == error.FileNotFound)
        return .{ .fail = .{ .code = protocol.code.not_found, .message = std.fmt.allocPrint(arena, "no instance named '{s}' (pelican list shows them)", .{name}) catch "no such instance" } };
    return fromError(T, arena, "instance", "lookup", err);
}

pub const InstanceRow = struct {
    name: []const u8,
    state: []const u8,
    image: []const u8 = "",
    memory_current: u64 = 0,
    memory_max: u64 = 0,
    /// Wall-clock ms; 0 = never.
    last_active_ms: i64 = 0,
    /// Isolation the launch asked for but did not get (Child.reduced), as
    /// an actionable warning; empty = none.
    warning: []const u8 = "",
    /// How its last run ended when that is worth telling ("oom" = killed
    /// by the kernel OOM killer; "" = nothing to say), with the wall ms
    /// and a sentence for people.
    last_exit: []const u8 = "",
    last_exit_ms: i64 = 0,
    last_exit_message: []const u8 = "",
    /// The instance has a program (spawned with `-- cmd`); false = a
    /// workspace only.
    has_program: bool = false,
    /// Storage quota: last measured bytes, limit, mechanism (soft|hard),
    /// wall ms of the measurement (0 = not yet), over the limit now.
    storage_used: u64 = 0,
    storage_max: u64 = 0,
    storage_mode: []const u8 = "",
    storage_scanned_ms: i64 = 0,
    storage_exceeded: bool = false,
    storage_inodes: u64 = 0,
    /// a2-creds: agent instances only ("" = not one): kind and the usage
    /// counted at the credential gateway (agent.json).
    agent: []const u8 = "",
    /// jf2-author: agent instances only: "running" (a turn is live),
    /// "finishing" (its result is out, its tree exits), "queued" (the
    /// server's queue holds one) or "idle".
    agent_turn: []const u8 = "",
    agent_requests: u64 = 0,
    agent_input_tokens: u64 = 0,
    agent_output_tokens: u64 = 0,
    agent_day_tokens: u64 = 0,
    agent_max_tokens_per_day: u64 = 0,
    /// Why it is over ("storage_max", "inodes_max", "scan failed: X",
    /// "host.storage exceeded"); "" = not over.
    storage_reason: []const u8 = "",
    /// What storage did to it: frozen, evicted, refused; "" = nothing.
    storage_action: []const u8 = "",
    /// c4-top: instance cgroup cpu.stat usage_usec (cumulative); 0 = no
    /// cgroup or unreadable.
    cpu_usec: u64 = 0,
    /// c4-park: "parked" or "reclaimed" ("" = live), bytes on swap.
    park: []const u8 = "",
    swap_bytes: u64 = 0,
    /// dx-env: live named processes, agent sessions, and whether its
    /// namespace anchor runs.
    procs: u32 = 0,
    sessions: u32 = 0,
    anchor: bool = false,
    /// d5-fork: its checkpoints and their bytes.
    checkpoints: u64 = 0,
    checkpoint_bytes: u64 = 0,
    /// dx-profiles: the profile it was spawned with ("" = none).
    profile: []const u8 = "",
    /// dx-lifecycle: its policy name and mode ("" = none: v0.2
    /// persistent), whether a request wakes it, and the next transition
    /// ("destroy", "hibernate", "wake", ...) at wall ms (0 = on an event).
    lifecycle: []const u8 = "",
    lifecycle_mode: []const u8 = "",
    auto_resume: ?bool = null,
    next_transition: []const u8 = "",
    next_transition_ms: i64 = 0,
    /// dx-secrets: its unique id (instance: grants) and recorded project.
    iid: []const u8 = "",
    project: []const u8 = "",
    /// p6-store: "offloaded" (its trees are on the storage backend) or
    /// "transferring" (an offload is running); "" = local. With the
    /// archive's size and the backend.
    offload: []const u8 = "",
    offload_bytes: u64 = 0,
    offload_backend: []const u8 = "",
};

pub const SpawnSpec = struct {
    name: []const u8,
    image: []const u8 = "",
    memory_max: ?u64 = null,
    cpu_weight: ?u32 = null,
    argv: []const []const u8 = &.{},
    /// Who asked (SO_PEERCRED); a host process (limits_only) needs root or
    /// the daemon user, like exec. null = internal (tests, replay).
    caller: ?Caller = null,
    /// Internal (actions): the program's stdin, e.g. an action payload;
    /// not taken over (the backend dups it if it must keep it). -1 = none.
    stdin_fd: i32 = -1,
    /// `--agent`: a per-turn agent instance (no program; `turn` runs the CLI).
    agent: ?AgentSpec = null,
    /// dx-env: the name of the agent's first session (default `default`).
    session: ?[]const u8 = null,
    /// dx-profiles: `[profiles.<name>]` to resolve; null = instance.profile.
    profile: ?[]const u8 = null,
    /// dx-net: `[networks.<name>]` for this instance; null = the profile's
    /// network, else the default policy.
    network: ?[]const u8 = null,
    /// dx-lifecycle: lifecycle policy name; null = the profile's, else
    /// instance.lifecycle.
    lifecycle: ?[]const u8 = null,
    /// dx-secrets: `[projects.<name>]` to join (only a listed owner may);
    /// recorded in the launch record, matched by `project:` grants.
    project: ?[]const u8 = null,
};

/// What `spawn --agent` records for an instance (card a2-turn).
pub const AgentSpec = struct {
    /// "claude" or "codex".
    kind: []const u8,
    model: ?[]const u8 = null,
    /// Claude `--allowedTools`; null = the adapter default.
    tools: ?[]const []const u8 = null,
    /// d5-mcp: `--mcp <name>=<spec>` strings (agents.native.parseMcpSpec).
    mcp: ?[]const []const u8 = null,
    /// d5-mcp: hooks file contents (JSON) and settings fragment (JSON object).
    hooks: ?[]const u8 = null,
    settings: ?[]const u8 = null,
};

/// One agent turn (`turn` request).
/// dx-limits: `[limits]` plus the effective default turn timeout.
pub const LiveLimits = struct {
    l: config.Limits = .{},
    turn_timeout_ms: u64 = 600_000,
};

pub const UploadFsOp = enum { commit, remove };

pub const TurnRequest = struct {
    name: []const u8,
    prompt: []const u8,
    /// null = config agents.turn_timeout.
    timeout_s: ?u64 = null,
    /// dx-env: the agent session; null = `default` (or the only one).
    session: ?[]const u8 = null,
};

/// dx-env (`proc.*`, `session.*`): one row of `proc.list`.
pub const ProcRow = struct {
    name: []const u8,
    kind: []const u8,
    state: []const u8,
    pid: i32 = 0,
    started_ms: i64 = 0,
    exit_code: ?i32 = null,
    signal: ?i32 = null,
    attached: u32 = 0,
    restarts: u32 = 0,
    output_bytes: u64 = 0,
    adopted: bool = false,
    tty: bool = false,
};

/// dx-env: what `proc.start` asks for (the server parses the wire params).
pub const ProcStart = struct {
    name: []const u8,
    argv: []const []const u8,
    env: []const []const u8 = &.{},
    cwd: ?[]const u8 = null,
    restart: []const u8 = "never",
    /// A terminal (feature `pty`): its window size.
    pty: ?struct { rows: u16, cols: u16 } = null,
    /// Interactive Claude: `argv` holds extra CLI arguments only.
    agent: bool = false,
};

/// dx-env: a slice of a process's output ring (`proc.attach`).
pub const ProcChunk = struct {
    data: []const u8,
    next: u64,
    from: u64,
    done: bool = false,
    exit_code: ?i32 = null,
    signal: ?i32 = null,
    /// Identity of the process record read (bind an attach to it).
    serial: u64 = 0,
};

/// dx-env: one row of `session.list`.
pub const SessionRow = struct {
    session: []const u8,
    agent: []const u8,
    model: ?[]const u8 = null,
    harness_session: ?[]const u8 = null,
    turn: []const u8 = "idle",
};

/// c4-gc: a `gc` request: the instances to sweep (already scoped to what
/// the caller may touch) and whether to only report.
pub const GcRequest = struct {
    instances: []const []const u8,
    dry_run: bool = false,
};

pub const GcRemoved = struct { path: []const u8, bytes: u64, reason: []const u8 };

pub const GcInstance = struct {
    instance: []const u8,
    files: u64 = 0,
    bytes: u64 = 0,
    /// Live-session transcripts kept / transcripts found.
    live: u32 = 0,
    seen: u32 = 0,
    seen_bytes: u64 = 0,
    /// Why the instance was not swept ("" = it was).
    skipped: []const u8 = "",
    /// The walk hit its entry limit (the byte cap was not enforced).
    truncated: bool = false,
    failed: u32 = 0,
    /// The first removed (or, in a dry run, removable) files.
    removed: []const GcRemoved = &.{},
};

pub const GcResult = struct {
    dry_run: bool,
    instances: []const GcInstance,
    files: u64,
    bytes: u64,
};

pub const SessionOpen = struct {
    session: []const u8,
    agent: []const u8,
    model: ?[]const u8 = null,
    tools: ?[]const []const u8 = null,
};

/// Turn admission (card a2-admit): whether one more turn may start now.
/// The server owns the queue and asks before starting each queued turn.
pub const TurnSlots = struct {
    /// K: turns allowed at once.
    limit: u32,
    /// Turns running now.
    live: u32,
    /// A turn (of the instance asked about) may start now.
    open: bool,
    /// Why not, or "open".
    why: []const u8 = "open",
    max_queued: u32 = 10_000,
    /// 0 = never.
    queue_timeout_ms: u64 = 0,
    /// The refusal depends on this turn's kind (a memory check): another
    /// instance's queued turn may still fit, so the server tries it.
    kind_bound: bool = false,
};

/// A turn a lifecycle schedule tick asks for.
pub const SchedTurn = struct { name: []const u8, prompt: []const u8 };

/// Turn admission: a queued turn's instance check (Backend.turn_check).
pub const TurnCheck = struct {
    /// Why the turn cannot run (not an agent instance, hibernated, storage
    /// stopped, gone); null = it may.
    err: ?ErrorBody = null,
    /// The instance's identity (created_ms): a queued turn runs only on
    /// the instance it was queued for, never on a same-name replacement.
    created_ms: i64 = 0,
    /// governor.queue_timeout from the live config (null = unknown).
    queue_timeout_ms: ?u64 = null,
};

/// How a turn's process ended, as the server saw it.
pub const TurnEnd = struct {
    /// Exit status was collected.
    exited: bool = false,
    exit_code: i32 = -1,
    signal: i32 = 0,
    /// The server killed it at its deadline.
    timed_out: bool = false,
    /// The client went away or the daemon is stopping: nobody gets the result.
    cancelled: bool = false,
    /// The instance cgroup's oom_kill count rose during the turn, and its
    /// memory.max then (null = "max").
    oom: bool = false,
    memory_max: ?u64 = null,
};

/// The final answer of a turn: events to stream before it, then the result
/// (or an error).
pub const TurnFinish = struct {
    events: []const Event = &.{},
    result: Outcome(std.json.Value),
    /// Start the same turn once more (the stored session was lost and
    /// cleared); `result` answers if the retry cannot start.
    retry: bool = false,
};

/// Turns the CLI's stdout into events. The backend owns it; the server
/// calls `finish` exactly once (also on cancel), after which it is gone.
pub const TurnSink = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        /// Events for these stdout bytes, allocated in `arena`.
        stdout: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, bytes: []const u8) []const Event,
        /// Stderr bytes (the sink keeps a bounded tail).
        stderr: *const fn (ptr: *anyopaque, bytes: []const u8) void,
        finish: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, end: TurnEnd) TurnFinish,
    };

    pub fn stdout(s: TurnSink, a: std.mem.Allocator, bytes: []const u8) []const Event {
        return s.vt.stdout(s.ptr, a, bytes);
    }
    pub fn stderr(s: TurnSink, bytes: []const u8) void {
        s.vt.stderr(s.ptr, bytes);
    }
    pub fn finish(s: TurnSink, a: std.mem.Allocator, end: TurnEnd) TurnFinish {
        return s.vt.finish(s.ptr, a, end);
    }
};

/// A running turn: the CLI process (stdout/stderr pipes, pidfd), its sink,
/// and how to kill its whole process tree.
pub const TurnHandle = struct {
    exec: ExecHandle,
    sink: TurnSink,
    /// Kill the turn this long after it started.
    timeout_ms: u64,
    /// The instance cgroup dir (owned dup; -1 = none): a timeout or cancel
    /// writes cgroup.kill there, so tool children die with the CLI.
    kill_fd: i32 = -1,
};

/// The socket peer behind a request (SO_PEERCRED).
pub const Caller = struct { uid: u32, gid: u32 };

/// dx-net: `port.forward` / `port.close` / `port.list`.
pub const PortRequest = struct {
    op: enum { forward, close, list },
    instance: []const u8 = "",
    port: u16 = 0,
    auth: enum { token, private } = .token,
};
pub const PortRow = struct {
    instance: []const u8,
    port: u16,
    auth: []const u8,
    /// "a.b.c.d:port" the daemon listens on.
    address: []const u8,
    /// Only in a port.forward answer for auth "token".
    token: []const u8 = "",
    /// false while the instance is not running.
    listening: bool = true,
};

/// A running exec. fds are -1 when that stream is not available. The server
/// takes ownership of every fd and closes it.
/// `write` options: append instead of replace; `home` = the path is in the
/// instance's agent home (the turn's $HOME) instead of its workspace, so an
/// agent instance over its storage limit can be cleared (jf2-root2).
pub const WriteOpts = struct {
    append: bool = false,
    home: bool = false,
};

pub const ExecHandle = struct {
    stdout_fd: i32 = -1,
    stderr_fd: i32 = -1,
    /// pidfd of the process; readable when it exits.
    pidfd: i32,
    /// Reduced isolation of this exec (Child.reduced), reported in the
    /// final result; empty = none. Copied by the server.
    warning: []const u8 = "",
    /// The instance cgroup (owned dup; -1 = none) and its memory.events
    /// oom_kill count when the exec started: an exec that ends while the
    /// count rose was OOM-killed (result reason "oom").
    oom_fd: i32 = -1,
    oom_base: u64 = 0,
    /// The exec's own child cgroup (`<instance>/x-<seq>`, dir fd; -1 =
    /// none). A storage stop writes its cgroup.kill (jf2-root2).
    cg_fd: i32 = -1,
};

pub const ReadResult = struct {
    data: []const u8,
    /// Total file size.
    size: u64,
    eof: bool,
};

pub const EmitResult = struct {
    seq: u64,
    /// The event is fsynced (inside an fsynced COMMIT boundary).
    durable: bool,
    /// Journaled with `seq` but not fsynced yet: the server holds the reply
    /// until `flush` reports it durable (or the journal blocked).
    pending: bool = false,
    /// Number of `[actions]` plans this event started.
    actions: u32 = 0,
    /// The topic is in the namespace of an instance the publisher does not
    /// own: the event goes to the publisher only (not admins, not the
    /// instance's owner), and the answer looks like any other emit.
    scoped: bool = false,
};

pub const Lifecycle = enum { checkpoint, hibernate, @"resume", destroy };

/// User checkpoints (card d5-fork): `checkpoint` (create, list, rm),
/// `restore` and `fork`.
/// p6-store: `export` / `import` move a checkpoint to / from the
/// StorageBackend ([storage]) as instances/<id>/checkpoints/<name>.tar.zst.
pub const SnapshotOp = enum { create, list, rm, restore, fork, @"export", import };

pub const SnapshotRequest = struct {
    op: SnapshotOp,
    /// The instance (fork: the source).
    name: []const u8,
    /// The checkpoint name; null = automatic (create) / current state (fork).
    checkpoint: ?[]const u8 = null,
    /// fork: the new instance.
    new_name: ?[]const u8 = null,
    caller: Caller,
    /// p6-store: the server's token for a deferred reply (export, import);
    /// 0 = the op answers now (it may block).
    token: u64 = 0,
};

/// p6-store: an op answered `.fail` with this code started work on a
/// worker thread; its reply comes later from `deferred_take` with the
/// request's token (never sent to a client as is).
pub const deferred_code = "_deferred";

pub fn deferred(comptime T: type) Outcome(T) {
    return .{ .fail = .{ .code = deferred_code, .message = "" } };
}

pub fn isDeferred(f: ErrorBody) bool {
    return std.mem.eql(u8, f.code, deferred_code);
}

/// p6-store: a finished deferred op: the reply to the request with `token`.
pub const DeferredDone = struct { token: u64, result: Outcome(std.json.Value) };

pub const Status = struct {
    mode: []const u8,
    rung: []const u8,
    budget: u64,
    used: u64,
    active: u32,
    total: u32,
    data_dir: []const u8 = "",
    /// The config file this daemon loads on reload (`config set` reloads
    /// only when it wrote this file).
    config_path: []const u8 = "",
    /// Modules that are still stubs or failed to start ("cgroup: ...").
    degraded: []const []const u8 = &.{},
    /// Why full instance launches are refused right now ("" = they work):
    /// an unusable uid range, or a failed startup launch probe. Machine
    /// readable for installers and monitors (status JSON `launch`).
    launch_refused: []const u8 = "",
    /// Extra status lines: journal health, governor capacity, queue,
    /// rung warnings (Child.reduced).
    details: []const []const u8 = &.{},
    /// Queued spawns: the server shows each only to who may touch it.
    queued: []const Queued = &.{},
    /// Live instance count per owner uid is not exposed; `active` and
    /// `total` are host-wide counters.
    /// Turn admission numbers (card a2-admit); null = no agent turns.
    turns: ?Turns = null,
    /// c4-top: measured instance storage in total and host.storage.
    storage_used: u64 = 0,
    storage_limit: u64 = 0,
    /// dx-sched: the active [scheduler] policy and the external proposer's
    /// last exchange; null = not reported. Strings are static.
    scheduler: ?Scheduler = null,
    /// c4-gc: the last GC run and the running totals; null = not reported.
    gc: ?Gc = null,
    pub const Gc = struct {
        /// Wall ms of the last run (0 = none yet), its totals and who ran it.
        last_ms: i64 = 0,
        last_files: u64 = 0,
        last_bytes: u64 = 0,
        last_dry_run: bool = false,
        files_total: u64 = 0,
        bytes_total: u64 = 0,
    };
    pub const Queued = struct { name: []const u8, reason: []const u8 };
    pub const Scheduler = struct {
        policy: []const u8,
        /// "none" unless policy = "external": ok, timeout, unreachable,
        /// garbage, oversized, stale.
        external: []const u8 = "none",
        /// A proposal is in force (else fair-share decides).
        external_active: bool = false,
        accepted: u64 = 0,
        refused: u64 = 0,
        /// Ids dropped and weights clamped in the last accepted proposal.
        dropped: u32 = 0,
        clamped: u32 = 0,
        /// Wall ms of the last exchange; 0 = none.
        last_ms: i64 = 0,
        reservations: u32 = 0,
    };
    pub const Turns = struct {
        live: u32,
        limit: u32,
        k_mem: u32,
        k_cpu: u32,
        /// "config", "memory" or "cpu".
        binding: []const u8,
        m_live: u64,
        c_turn_ms: u64,
        t_turn_ms: u64,
        /// Finished turns learned from.
        learned: u64,
        cpus: f64,
        /// PSI some avg10 (%) of the Pelican cgroup; NaN = unknown.
        cpu_psi: f32,
        mem_psi: f32,
        cpu_pressure_max: f32,
        memory_pressure_max: f32,
        gate: []const u8,
        max_queued: u32,
    };
};

/// An event the backend produced on its own (instance exit
/// `<id>.completed`/`<id>.failed`, governor notices). The server drains
/// these after each tick and delivers them to awaiters like a client emit.
pub const Event = struct {
    topic: []const u8,
    source: []const u8,
    /// 0 = the server assigns one.
    seq: u64 = 0,
    payload: ?std.json.Value = null,
    /// Who may await it besides admins: the owner uid of the instance it
    /// is about. null = admins only.
    owner: ?u32 = null,
    /// Journal it when it is sent (Backend.journal_event): a turn's one
    /// `<inst>.agent.result` (jf2-turn).
    durable: bool = false,
};

/// An instance's last turn result kept across restarts
/// (Backend.last_results): the `<inst>.agent.result` payload fields.
pub const SavedResult = struct {
    name: []const u8,
    payload: std.json.Value,
    /// Wall ms it was recorded.
    ended_ms: i64,
};

/// See `Backend.VTable.flush`.
pub const FlushState = struct {
    /// Every event with seq <= this is durable.
    durable_seq: u64,
    /// The journal cannot write now (e.g. disk full): pending events stay
    /// journaled but are answered `durable: false`.
    blocked: bool,
};

pub const Backend = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        list: *const fn (ptr: *anyopaque, arena: std.mem.Allocator) Outcome([]const InstanceRow),
        spawn: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, spec: SpawnSpec) Outcome(InstanceRow),
        /// `caller` is the peer (SO_PEERCRED) that asked; host exec is gated on it.
        exec: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, caller: Caller, name: []const u8, argv: []const []const u8) Outcome(ExecHandle),
        read: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8, path: []const u8, offset: u64, max: usize) Outcome(ReadResult),
        write: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8, path: []const u8, data: []const u8, opts: WriteOpts) Outcome(u64),
        lifecycle: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8, op: Lifecycle) Outcome([]const u8),
        /// A client event. `caller` is the publisher: actions it triggers
        /// may only act on instances the caller may touch, and topics about
        /// an existing instance (`<id>.*`) are refused (server-only).
        emit: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, caller: Caller, topic: []const u8, source: []const u8, payload: ?std.json.Value) Outcome(EmitResult),
        status: *const fn (ptr: *anyopaque, arena: std.mem.Allocator) Outcome(Status),
        /// ok: a note for the operator ("" = none), e.g. settings that
        /// only take effect after a restart.
        reload: *const fn (ptr: *anyopaque, arena: std.mem.Allocator) Outcome([]const u8),
        /// Governor tick; called about once a second.
        tick: *const fn (ptr: *anyopaque, arena: std.mem.Allocator) void,
        /// Graceful stop: checkpoint and stop every instance.
        shutdown: *const fn (ptr: *anyopaque, arena: std.mem.Allocator) void,
        /// Creator uid of instance `name` (from SpawnSpec.caller); null =
        /// unknown instance or unknown owner (then only admins may touch it).
        /// Optional: a null entry means no owner is ever known.
        owner: ?*const fn (ptr: *anyopaque, name: []const u8) ?u32 = null,
        /// Events produced since the last call, allocated in `arena`.
        /// Optional: a null entry means none.
        drain: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator) []const Event = null,
        /// Whether instance `name` has a program; null = unknown.
        has_program: ?*const fn (ptr: *anyopaque, name: []const u8) ?bool = null,
        /// Start one agent turn. Optional: null = unsupported.
        turn: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, caller: Caller, req: TurnRequest) Outcome(TurnHandle) = null,
        /// Turn admission: may a turn on `name` start now? null = no
        /// admission control (every turn starts at once).
        turn_slots: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8) TurnSlots = null,
        /// Refusals known before queueing (not an agent instance,
        /// hibernated, storage stopped), plus the instance identity; asked
        /// again for every queued turn before it starts.
        turn_check: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8) TurnCheck = null,
        /// Group commit: flush what is due and report how far events are
        /// durable. Optional: null = every emit answers at once.
        flush: ?*const fn (ptr: *anyopaque) FlushState = null,
        /// User checkpoints, restore, fork (card d5-fork); the result
        /// object goes back as is. null = `checkpoint` is the lifecycle op.
        snapshot: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, req: SnapshotRequest) Outcome(std.json.Value) = null,
        /// A light check run between ticks (storage write watch); returns
        /// the ms until it wants to run again (clamped 10..1000 by the
        /// server). Optional: null = none.
        fast_tick: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator) i64 = null,
        /// Why execs on `name` must end now (the instance was frozen or
        /// evicted for storage); null = they run on. The server kills the
        /// exec, stops waiting on its pipes and answers with this message.
        /// Optional: null = never.
        exec_stop: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8) ?[]const u8 = null,
        /// A fresh event seq from the same space the journal hands out
        /// (persisted floor: never reused after a restart), for events the
        /// server publishes without journaling (agent.*, turn.*). 0 = none
        /// available; null = the server counts on its own.
        take_seq: ?*const fn (ptr: *anyopaque) u64 = null,
        /// Journal an event the server sends now (Event.durable) and fire
        /// its actions; its seq, 0 = not recorded.
        journal_event: ?*const fn (ptr: *anyopaque, topic: []const u8, source: []const u8, payload: ?std.json.Value, owner: ?u32) u64 = null,
        /// Each agent instance's last turn result saved by an earlier run
        /// (asked once at server start). Optional: null = none kept.
        last_results: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator) []const SavedResult = null,
        /// dx-env (feature `proc`): named processes of an instance. All
        /// optional: null = the method answers unsupported.
        proc_start: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, caller: Caller, instance: []const u8, spec: ProcStart) Outcome([]const u8) = null,
        proc_list: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8) Outcome([]const ProcRow) = null,
        proc_signal: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, proc: []const u8, signal: []const u8) Outcome(void) = null,
        proc_input: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, proc: []const u8, data: []const u8, eof: bool) Outcome(usize) = null,
        /// A terminal's window size (feature `pty`).
        proc_resize: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, proc: []const u8, rows: u16, cols: u16) Outcome(void) = null,
        /// Output of `proc` from byte offset `since` (at most `max`).
        proc_read: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, proc: []const u8, since: u64, max: usize, serial: u64) Outcome(ProcChunk) = null,
        /// An attach began (up) or ended (down): bookkeeping only.
        /// p6-api: the live `[api] tokens_file`, copied into `arena` (the
        /// config arena is freed on reload, so the server never keeps a
        /// borrowed path). null = no API config to ask.
        api_tokens_file: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator) []const u8 = null,
        proc_attached: ?*const fn (ptr: *anyopaque, instance: []const u8, proc: []const u8, serial: u64, up: bool) void = null,
        /// dx-env (feature `sessions`).
        session_open: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, spec: SessionOpen) Outcome(void) = null,
        session_list: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8) Outcome([]const SessionRow) = null,
        session_close: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, session: []const u8) Outcome(void) = null,
        /// Whether `instance` has a live Claude (proc name `claude`).
        proc_agent_live: ?*const fn (ptr: *anyopaque, instance: []const u8) bool = null,
        /// Why nothing may run in the peck `instance` (its network); null = it may.
        peck_refusal: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8) ?[]const u8 = null,
        /// `peck.allow`: let `instance` reach one more domain.
        peck_allow: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, instance: []const u8, domain: []const u8) Outcome(void) = null,
        /// c4-gc: sweep agent session transcripts now (feature `gc`).
        gc: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, req: GcRequest) Outcome(GcResult) = null,
        /// dx-limits: the live `[limits]` and the effective default turn
        /// timeout (read per request, so a reload applies to new requests).
        /// null = built-in defaults.
        limits: ?*const fn (ptr: *anyopaque) LiveLimits = null,
        /// dx-limits: finish a streamed upload's temp file in the workspace
        /// of `name`: rename `tmp` onto `final` (commit) or remove `tmp`.
        upload_fs: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8, op: UploadFsOp, tmp: []const u8, final: []const u8) Outcome(u64) = null,
        /// dx-net: port forwards. `admin`: the caller is an admin (list
        /// shows every owner's). null = unsupported.
        port: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, caller: Caller, admin: bool, req: PortRequest) Outcome([]const PortRow) = null,
        /// dx-sched: the active policy's turn-order hook (null result = v0.2
        /// round-robin); asked once per pump. null = round-robin.
        turn_order: ?*const fn (ptr: *anyopaque) ?sched_policy.TurnOrder = null,
        /// dx-sched: scheduling metadata of a turn queued now on `name`
        /// (priority, expected memory, owner, profile). null = defaults.
        turn_meta: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8) sched_policy.TurnMeta = null,
        /// dx-sched: the queued turns, handed over before each tick (what
        /// an external proposer sees). null = not needed.
        sched_queue: ?*const fn (ptr: *anyopaque, q: []const sched_external.QueuedTurn) void = null,
        /// p6-store: deferred replies. `deferred_fd`: an fd that turns
        /// readable when a deferred op finished (-1 = none); the server
        /// then calls `deferred_take` for the replies (allocated in
        /// `arena`). `resume_async`: `resume` that may answer
        /// `deferred(...)` (a download from the storage backend runs on a
        /// worker); its later reply is the result object. null = none.
        deferred_fd: ?*const fn (ptr: *anyopaque) i32 = null,
        deferred_take: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator) []const DeferredDone = null,
        resume_async: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, name: []const u8, token: u64) Outcome(std.json.Value) = null,
        /// p6-fix: a plain exec on `name` ended (its writes are measured on
        /// the next storage tick, like a turn's). null = nothing to do.
        exec_ended: ?*const fn (ptr: *anyopaque, name: []const u8) void = null,
        /// p6-fix: scheduled agent turns (lifecycle `turn`) due now; the
        /// server queues each as a detached turn. null = none.
        take_sched_turns: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator) []const SchedTurn = null,
    };

    pub fn turnOrder(b: Backend) ?sched_policy.TurnOrder {
        const f = b.vt.turn_order orelse return null;
        return f(b.ptr);
    }
    pub fn turnMeta(b: Backend, a: std.mem.Allocator, name: []const u8) sched_policy.TurnMeta {
        const f = b.vt.turn_meta orelse return .{};
        return f(b.ptr, a, name);
    }
    pub fn takeSchedTurns(b: Backend, a: std.mem.Allocator) []const SchedTurn {
        const f = b.vt.take_sched_turns orelse return &.{};
        return f(b.ptr, a);
    }
    pub fn execEnded(b: Backend, name: []const u8) void {
        const f = b.vt.exec_ended orelse return;
        f(b.ptr, name);
    }
    pub fn schedQueue(b: Backend, q: []const sched_external.QueuedTurn) void {
        const f = b.vt.sched_queue orelse return;
        f(b.ptr, q);
    }

    pub fn limits(b: Backend) LiveLimits {
        const f = b.vt.limits orelse return .{};
        return f(b.ptr);
    }

    pub fn hasSeqAllocator(b: Backend) bool {
        return b.vt.take_seq != null;
    }

    /// null = the backend journals nothing (the server numbers it).
    pub fn journalEvent(b: Backend, topic: []const u8, source: []const u8, payload: ?std.json.Value, who: ?u32) ?u64 {
        const f = b.vt.journal_event orelse return null;
        return f(b.ptr, topic, source, payload, who);
    }

    pub fn takeSeq(b: Backend) u64 {
        const f = b.vt.take_seq orelse return 0;
        return f(b.ptr);
    }

    pub fn flush(b: Backend) ?FlushState {
        const f = b.vt.flush orelse return null;
        return f(b.ptr);
    }

    pub fn list(b: Backend, a: std.mem.Allocator) Outcome([]const InstanceRow) {
        return b.vt.list(b.ptr, a);
    }
    pub fn spawn(b: Backend, a: std.mem.Allocator, s: SpawnSpec) Outcome(InstanceRow) {
        return b.vt.spawn(b.ptr, a, s);
    }
    pub fn exec(b: Backend, a: std.mem.Allocator, caller: Caller, n: []const u8, argv: []const []const u8) Outcome(ExecHandle) {
        return b.vt.exec(b.ptr, a, caller, n, argv);
    }
    pub fn read(b: Backend, a: std.mem.Allocator, n: []const u8, p: []const u8, off: u64, max: usize) Outcome(ReadResult) {
        return b.vt.read(b.ptr, a, n, p, off, max);
    }
    pub fn write(b: Backend, a: std.mem.Allocator, n: []const u8, p: []const u8, d: []const u8, opts: WriteOpts) Outcome(u64) {
        return b.vt.write(b.ptr, a, n, p, d, opts);
    }
    pub fn lifecycle(b: Backend, a: std.mem.Allocator, n: []const u8, op: Lifecycle) Outcome([]const u8) {
        return b.vt.lifecycle(b.ptr, a, n, op);
    }
    pub fn emit(b: Backend, a: std.mem.Allocator, caller: Caller, t: []const u8, s: []const u8, p: ?std.json.Value) Outcome(EmitResult) {
        return b.vt.emit(b.ptr, a, caller, t, s, p);
    }
    pub fn status(b: Backend, a: std.mem.Allocator) Outcome(Status) {
        return b.vt.status(b.ptr, a);
    }
    pub fn reload(b: Backend, a: std.mem.Allocator) Outcome([]const u8) {
        return b.vt.reload(b.ptr, a);
    }
    pub fn tick(b: Backend, a: std.mem.Allocator) void {
        b.vt.tick(b.ptr, a);
    }
    pub fn shutdown(b: Backend, a: std.mem.Allocator) void {
        b.vt.shutdown(b.ptr, a);
    }
    pub fn owner(b: Backend, n: []const u8) ?u32 {
        const f = b.vt.owner orelse return null;
        return f(b.ptr, n);
    }
    pub fn turnSlots(b: Backend, a: std.mem.Allocator, name: []const u8) ?TurnSlots {
        const f = b.vt.turn_slots orelse return null;
        return f(b.ptr, a, name);
    }
    pub fn turnCheck(b: Backend, a: std.mem.Allocator, name: []const u8) ?TurnCheck {
        const f = b.vt.turn_check orelse return null;
        return f(b.ptr, a, name);
    }
    pub fn turn(b: Backend, a: std.mem.Allocator, c: Caller, req: TurnRequest) Outcome(TurnHandle) {
        const f = b.vt.turn orelse return fail(TurnHandle, protocol.code.not_implemented, "turn: not supported by this backend");
        return f(b.ptr, a, c, req);
    }
    pub fn drain(b: Backend, a: std.mem.Allocator) []const Event {
        const f = b.vt.drain orelse return &.{};
        return f(b.ptr, a);
    }
};

/// Workspace-relative path check: not absolute, no "..", no NUL. This is a
/// fast first filter; fsx opens with RESOLVE_BENEATH|NO_SYMLINKS anyway.
pub fn safeRelPath(path: []const u8) ?[]const u8 {
    if (path.len == 0 or path.len > 4096) return null;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return null;
    if (path[0] == '/') return null;
    const rel = path;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |part| if (std.mem.eql(u8, part, "..")) return null;
    return rel;
}

test "fromError names the module for NotImplemented" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const o = fromError(void, ar.allocator(), "instance", "list", error.NotImplemented);
    try std.testing.expectEqualStrings("not_implemented", o.fail.code);
    try std.testing.expect(std.mem.startsWith(u8, o.fail.message, "instance: list"));
    try std.testing.expectEqualStrings("not_found", fromError(void, ar.allocator(), "x", "y", error.NotFound).fail.code);
}

test "fromError: a full disk reads \"no space left on device\", not an internal error name" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const o = fromError(void, ar.allocator(), "store", "evict", error.NoSpaceLeft);
    try std.testing.expectEqualStrings("limit_reached", o.fail.code);
    try std.testing.expect(std.mem.indexOf(u8, o.fail.message, "no space left on device") != null);
}

test "safeRelPath" {
    try std.testing.expectEqualStrings("a/b", safeRelPath("a/b").?);
    try std.testing.expect(safeRelPath("/a/b") == null);
    try std.testing.expect(safeRelPath("../etc/passwd") == null);
    try std.testing.expect(safeRelPath("a/../../b") == null);
    try std.testing.expect(safeRelPath("/") == null);
    try std.testing.expect(safeRelPath("") == null);
}
