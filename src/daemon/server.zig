//! Socket server: accepts clients on the listening unix socket, frames
//! JSON lines, enforces the handshake and peer policy, and routes each
//! request to the Backend. Single-threaded on one readiness loop.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const cli_version = @import("../cli/root.zig").version;
const be = @import("backend.zig");
const loop_mod = @import("loop.zig");
const Loop = loop_mod.Loop;
const isolation = @import("../isolation/root.zig");
const cgroup = @import("../cgroup/root.zig");
const admit = @import("../governor/root.zig").admit;
const admit_ext = @import("../governor/root.zig").external;
const upload = @import("upload.zig");
const durable_mod = @import("durable.zig");
const interactive = @import("interactive.zig");
const metrics_mod = @import("metrics.zig");
const api = @import("api.zig");
const so_peerpidfd: u32 = 77; // SO_PEERPIDFD, Linux >= 6.5

/// Every peer is identified by SO_PEERPIDFD (no pidfd = refused), so a
/// kernel without it would answer every client with peer_rejected.
pub const peer_pidfd_floor_msg = "this kernel lacks SO_PEERPIDFD, which the daemon needs to identify socket peers; Linux 6.5 or newer is required; refusing to start";

/// Does this kernel hand out SO_PEERPIDFD? Probed on a socketpair.
pub fn peerPidfdSupported() bool {
    var sv: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)) != .SUCCESS) return false;
    defer for (sv) |fd| {
        _ = linux.close(fd);
    };
    var pidfd: i32 = -1;
    var plen: linux.socklen_t = @sizeOf(i32);
    if (linux.errno(linux.getsockopt(sv[0], linux.SOL.SOCKET, so_peerpidfd, std.mem.asBytes(&pidfd), &plen)) != .SUCCESS or pidfd < 0) return false;
    _ = linux.close(pidfd);
    return true;
}

const Obj = protocol.Obj;

/// Who may talk to the daemon (checked with SO_PEERCRED on accept).
pub const PeerPolicy = struct {
    /// The daemon's own euid: always allowed. uid 0 is always allowed.
    euid: u32,
    /// Members of this group (primary gid) are allowed. Set only when the
    /// operator opted in (config `security.socket_group`); null = nobody else.
    gid: ?u32 = null,
    /// Users listed as members of that group in /etc/group.
    uids: []const u32 = &.{},

    pub fn allows(p: PeerPolicy, uid: u32, gid: u32) bool {
        if (uid == 0 or uid == p.euid) return true;
        if (p.gid) |g| if (g == gid) return true;
        return std.mem.indexOfScalar(u32, p.uids, uid) != null;
    }

    /// Admins: uid 0 and the daemon's euid. They may shut down, reload, and
    /// act on any instance; group members only on their own.
    pub fn isAdmin(p: PeerPolicy, uid: u32) bool {
        return uid == 0 or uid == p.euid;
    }
};

pub const Options = struct {
    listen_fd: i32,
    /// signalfd for SIGTERM/SIGINT/SIGHUP, or -1.
    signal_fd: i32 = -1,
    policy: PeerPolicy,
    tick_ms: i64 = 1000,
    /// Log lines (flushed per line); null = quiet.
    log: ?*std.Io.Writer = null,
    /// Connections open at once. An attached `pelican turn` holds one for
    /// as long as it is queued, so this bounds the attached backlog (a2-e2e:
    /// 128 refused clients of a 180-turn burst). Memory stays bounded by
    /// max_buffered; the daemon raises RLIMIT_NOFILE at start.
    max_conns: usize = 4096,
    socket_path: []const u8 = "",
    /// Per-connection output cap, checked after encoding; a client that
    /// falls this far behind is dropped.
    max_out: usize = 8 << 20,
    /// Bytes buffered (unparsed input + unsent output) across all
    /// connections. Past it, the connection that pushes over is dropped.
    max_buffered: usize = 64 << 20,
    /// A started request line or raw body must complete within this.
    body_timeout_ms: i64 = 30_000,
    /// `await` streams open at once, per connection and in total.
    max_waiters_per_conn: usize = 64,
    max_waiters: usize = 4096,
    /// `exec` streams open at once per connection.
    max_execs_per_conn: usize = 16,
    /// Kernel send buffer per client socket (SO_SNDBUF); null = default.
    sndbuf: ?u32 = null,
    /// Connections accepted per loop turn; the rest wait for the next turn
    /// (the listen fd stays readable), so a flood cannot starve clients.
    max_accepts_per_turn: usize = 32,
    /// A new connection must complete `hello` within this.
    handshake_timeout_ms: i64 = 5_000,
    /// A connection with no input and nothing streaming is closed after this.
    idle_timeout_ms: i64 = 60_000,
    /// A closing connection whose last output the peer does not read is
    /// dropped after this (its buffers and slot freed).
    close_timeout_ms: i64 = 5_000,
    /// Refuse peers in another pid or user namespace than the daemon.
    check_peer_ns: bool = true,
    /// The pelican cgroup base (held fd): a peer at or under it
    /// (instances, runtime) is refused, by cgroup.pidInSubtree (inode walk,
    /// no path strings). null = unknown: only admins are admitted (the
    /// namespace check still applies).
    cgroup_base: ?cgroup.Group = null,
    /// c4-top: the `[metrics] listen` socket (non-blocking), or -1.
    metrics_fd: i32 = -1,
    metrics_per_instance: bool = false,
    /// SHA-256 of `[metrics] token_file`; null = no token. Without one the
    /// endpoint never serves instance rows, whatever per_instance says.
    metrics_token: ?[32]u8 = null,
    /// false: non-admin `metrics` callers get only their own instances'
    /// totals (no host-wide numbers).
    metrics_host_totals_for_owners: bool = true,
    /// One collection (backend status + list) serves every request in
    /// this window; the rendered scrape body is cached as long.
    metrics_ttl_ms: i64 = 1000,
    /// Scrapes answered 200 per second; more get 429.
    metrics_scrapes_per_s: u32 = 20,
    /// Daemon restarts on this data dir (pelican_daemon_restarts_total).
    restarts: u64 = 0,
    /// p6-api: the `[api] listen` socket (non-blocking), or -1; its bearer
    /// tokens (the server owns the slice, gpa) and the file they came
    /// from (re-read on SIGHUP / config.reload; "" = never). The server
    /// copies the path at init and re-takes it from the live config on
    /// every reload; it never keeps a pointer into the config arena.
    api_fd: i32 = -1,
    api_tokens: api.Tokens = .{},
    api_tokens_file: []const u8 = "",
    /// API connections open at once; more get 503 at accept.
    api_max_conns: usize = 64,
};

/// Buffers above this are released once empty, so idle conns stay small.
const shrink_above: usize = 1 << 20;
const read_chunk: usize = 64 * 1024;
/// stopExecs: pipe reads per exec when its leader already exited.
const max_drain_chunks: u32 = 16;

const Kind = enum(u8) { listen = 1, signal = 2, conn = 3, exec_out = 4, exec_err = 5, exec_pid = 6, metrics_listen = 7, metrics_conn = 8, api_listen = 9, deferred = 10 };

/// One scrape on the `[metrics] listen` socket (c4-top): read the request
/// head, answer once, close. Reachable by anyone who can connect, so
/// tightly bounded.
const MConn = struct {
    id: u32,
    fd: i32,
    in: [metrics_mod.max_request]u8 = undefined,
    in_len: usize = 0,
    /// The response (gpa) and how much of it went out.
    out: []u8 = &.{},
    sent: usize = 0,
    since_ms: i64,
};
/// Scrapes open at once; more are closed at accept.
const max_mconns = 8;
/// A slot with no request byte for this long is reclaimed when all are taken.
const mconn_idle_ms: i64 = 250;
/// The request head must arrive within this...
const mconn_head_ms: i64 = 2_000;
/// ...and the whole scrape (request in, response out) within this.
const mconn_timeout_ms: i64 = 5_000;

/// The backend side of a `metrics` answer, kept for `metrics_ttl_ms` so a
/// scrape storm costs one collection per window (c4-top r1).
const MCache = struct {
    arena: std.heap.ArenaAllocator,
    /// Monotonic ms of the collection; 0 = empty.
    at_ms: i64 = 0,
    status: be.Status = undefined,
    rows: []const be.InstanceRow = &.{},
    owners: []const ?u32 = &.{},
    host: protocol.metrics.Host = .{},
};

fn tagOf(kind: Kind, id: u32) u64 {
    return (@as(u64, @intFromEnum(kind)) << 32) | id;
}

const RawWrite = struct {
    req_id: u64,
    /// dx-limits: an `upload.raw` chunk of this upload (0 = a `write`).
    upload: u32 = 0,
    upload_off: ?u64 = null,
    name: []u8,
    path: []u8,
    len: usize,
    opts: be.WriteOpts,
};

const Conn = struct {
    id: u32,
    fd: i32,
    inbuf: protocol.LineBuffer = .{},
    out: std.ArrayList(u8) = .empty,
    hello: bool = false,
    /// Close once `out` drains.
    closing: bool = false,
    raw: ?RawWrite = null,
    want_write: bool = false,
    /// Read interest registered (dropped once the conn is closing).
    want_read: bool = true,
    /// Monotonic ms when the current unfinished request started; 0 = none.
    partial_since: i64 = 0,
    /// Peer credentials from SO_PEERCRED.
    uid: u32 = 0,
    gid: u32 = 0,
    /// Monotonic ms: accepted, and last input.
    opened_ms: i64 = 0,
    last_input_ms: i64 = 0,
    /// Monotonic ms when `closing` was first seen; 0 = not yet.
    closing_ms: i64 = 0,
    /// dx-limits: limits negotiated in hello (0 / null = the defaults).
    max_execs: u32 = 0,
    turn_timeout_ms: u64 = 0,
    on_disconnect: ?@import("../config/root.zig").OnDisconnect = null,
    /// p6-api: an HTTP API connection (one request; the peer is the bearer
    /// token's uid, not a socket credential). null = a unix-socket client.
    http: ?*api.Http = null,
    /// p6-api: the token carried the `admin` flag (as root / the daemon user).
    admin_token: bool = false,
    /// p6-api: SHA-256 of the token this connection authenticated with.
    token_hash: [32]u8 = @splat(0),
};

/// The uid of an API connection before its token is checked: no owner,
/// not an admin.
const no_uid: u32 = std.math.maxInt(u32);

/// p6-store: a request answered later (backend worker; deferred_take).
const DeferredWait = struct { token: u64, conn_id: u32, req_id: u64 };

const Waiter = struct {
    conn_id: u32,
    req_id: u64,
    /// The awaiting peer: admins see every event, others only events
    /// whose owner is their uid (Event.owner / the emitter).
    uid: u32,
    admin: bool,
    pattern: []u8,
    /// Monotonic ms; maxInt = no timeout.
    deadline: i64,
    /// 0 = stream until timeout or disconnect.
    remaining: u32,
    delivered: u32 = 0,
    /// A streaming waiter that fell behind on turn events: what it missed
    /// (gpa; null = nothing owed). Like a slow turn client, it is not
    /// dropped: text deltas coalesce, other droppable events are counted.
    backlog: ?*WaiterBacklog = null,
};

const WaiterBacklog = struct {
    dropped: u64 = 0,
    coalesced: std.ArrayList(u8) = .empty,
    /// The instance and agent of the events missed (for the topics).
    inst_buf: [256]u8 = undefined,
    inst_len: usize = 0,
    agent_buf: [16]u8 = undefined,
    agent_len: usize = 0,
};

/// An emit reply held until its event is fsynced (group commit).
const PendingEmit = struct {
    conn_id: u32,
    req_id: u64,
    seq: u64,
    delivered: u32,
    actions: u32,
    /// Monotonic ms: answer `durable: false` if not durable by then.
    deadline: i64,
};

/// Longest an emit reply waits for its fsync before it answers
/// `durable: false` (the event stays journaled and is retried).
const emit_durable_wait_ms = 2000;

const Exec = struct {
    id: u32,
    conn_id: u32,
    req_id: u64,
    out_fd: i32,
    err_fd: i32,
    pidfd: i32,
    /// The exec's own child cgroup (ExecHandle.cg_fd, owned; -1 = none).
    /// A storage stop writes its cgroup.kill: every process the exec
    /// started, setsid or double-fork included, no pid involved (jf2-root2).
    cg_fd: i32 = -1,
    /// Fallback without a cgroup (rootless, no delegation): the leader's
    /// pid (host pid ns, from the pidfd at start) is the exec's session id
    /// (the isolation layer setsid()s every exec), and `pidns_ino` the pid
    /// namespace it runs in (such an exec always has one). A process that
    /// calls setsid() itself leaves the session and escapes this fallback.
    pid: i32 = 0,
    pidns_ino: u64 = 0,
    exited: bool = false,
    exit_code: i32 = -1,
    signal: i32 = 0,
    /// Reduced-isolation warning for the final result (gpa); "" = none.
    warning: []u8 = &.{},
    /// waitid failed: the exit status is unknown; answered as an error.
    wait_errno: linux.E = .SUCCESS,
    /// ExecHandle.oom_fd / oom_base (owned).
    oom_fd: i32 = -1,
    oom_base: u64 = 0,
    /// memory.max read at the end of an OOM-killed exec (null = "max").
    oom_max: ?u64 = null,
    /// An agent turn: stdout goes to the sink (parsed events), not chunks;
    /// the sink is finished exactly once, then cleared.
    turn: ?be.TurnSink = null,
    turn_name: []u8 = &.{},
    /// Monotonic ms the turn is killed at; maxInt = never.
    deadline: i64 = std.math.maxInt(i64),
    timed_out: bool = false,
    /// The leader exited: `deadline` is now the end of the pipe grace
    /// period (turn_grace_ms), after which the tree is killed and the
    /// turn completes with what it has (not a timeout).
    grace: bool = false,
    /// TurnHandle.kill_fd (owned): the instance cgroup, for cgroup.kill.
    kill_fd: i32 = -1,
    /// The instance of a plain exec (gpa; "" = unknown), and why the
    /// backend stopped it (storage freeze): answered as an error instead
    /// of an exit status once the killed leader is reaped.
    inst: []u8 = &.{},
    stop_msg: [320]u8 = undefined,
    stop_len: usize = 0,
    /// A slow turn client: events not sent to it, and its text deltas
    /// coalesced meanwhile (gpa, at most max_coalesced).
    dropped: u64 = 0,
    coalesced: std.ArrayList(u8) = .empty,
    /// The turn's request, kept for one retry (TurnFinish.retry; gpa).
    turn_prompt: []u8 = &.{},
    /// dx-env: the turn's agent session ("" = default), for a retry.
    turn_session: []u8 = &.{},
    turn_timeout_s: ?u64 = null,
    turn_caller: be.Caller = .{ .uid = 0, .gid = 0 },
    retried: bool = false,
    turn_agent: [16]u8 = undefined,
    turn_agent_len: usize = 0,
    /// dx-limits: a durable process (output also kept in its ring for
    /// proc.attach); survives its client's disconnect.
    durable: ?*Durable = null,
};

/// A durable process (durable.zig adapter): its name, owner, output ring
/// and, once it ended, its exit status. gpa.
const Durable = struct {
    inst: []u8,
    name: []u8,
    owner: u32,
    ring: durable_mod.Ring,
    /// The running exec; null once it ended.
    exec: ?*Exec = null,
    exit_code: i32 = -1,
    signal: i32 = 0,
    done_ms: i64 = 0,
};

/// The last terminal event of an instance's turn (`<inst>.agent.result`
/// or `<inst>.turn.error`), kept in memory for `list` (row `last_result`):
/// `await --until result` reports it when the turn ended before the await.
pub const LastResult = struct {
    ok: bool = false,
    /// Wall ms the event was published.
    ended_ms: i64 = 0,
    code_buf: [32]u8 = undefined,
    code_len: u8 = 0,
    msg_buf: [max_last_msg]u8 = undefined,
    msg_len: u16 = 0,

    pub fn code(r: *const LastResult) []const u8 {
        return r.code_buf[0..r.code_len];
    }
    pub fn message(r: *const LastResult) []const u8 {
        return r.msg_buf[0..r.msg_len];
    }
};
/// Bytes of a last result's message kept (cut at a UTF-8 boundary).
pub const max_last_msg = 512;
/// Instances with a kept last result at most (one per instance; the
/// daemon's instance count is bounded well below this).
pub const max_last_results = 16384;

/// `s` cut to at most `max` bytes without splitting a UTF-8 sequence.
pub fn utf8Cut(s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    var n = max;
    // Back off continuation bytes (10xxxxxx) to the start of a sequence.
    while (n > 0 and (s[n] & 0xC0) == 0x80) n -= 1;
    return s[0..n];
}

/// After a turn's leader exits, how long its pipes may stay open (tool
/// children still writing) before the tree is killed and the turn ends.
pub const turn_grace_ms: i64 = 2000;

/// dx-env: one open `proc.attach` (strings in gpa).
const Attach = struct {
    conn_id: u32,
    req_id: u64,
    inst: []u8,
    proc: []u8,
    off: u64,
    /// The process record attached to (backend ProcChunk.serial): output
    /// of any other record under the same instance/process name (destroyed
    /// and re-created, maybe by another owner) never reaches this attach.
    serial: u64,
};
/// Bytes one attach sends per step at most (one chunk event each).
const attach_chunk: usize = 32 * 1024;

/// A `turn` waiting for an admission slot (card a2-admit). Strings in gpa.
const QueuedTurn = struct {
    /// 0 = detached (`--detach`): no client; survives disconnects.
    conn_id: u32,
    req_id: u64,
    name: []u8,
    prompt: []u8,
    timeout_s: ?u64,
    /// dx-env: the agent session (gpa; "" = default / the only one).
    session: []u8 = &.{},
    uid: u32,
    gid: u32,
    /// Monotonic ms it was queued.
    since_ms: i64,
    /// The instance it was queued for (Backend.turn_check created_ms) and
    /// that instance's owner then: a destroyed, replaced or re-owned
    /// instance never runs it, and its events go to that owner only.
    created_ms: i64,
    owner: ?u32,
    /// `--detach`: the requesting connection still waits for its one
    /// reply (queued / running / refused); 0 = answered.
    reply_conn: u32 = 0,
    /// Its `queued` event was sent (or it started first).
    announced: bool = false,
    /// A lost-session retry (jf2-turn): never retried again.
    retried: bool = false,
    /// jf2-author: the position (dispatch rank) last sent in a `queued`
    /// event; a changed one is re-sent by the next update pass.
    sent_pos: u32 = 0,
};
/// Least time between two position-update passes over the whole queue
/// (one batched pass, however many entries moved).
pub const queue_update_ms: i64 = 1000;
/// Position updates sent per pass at most; the rest go in later passes
/// (round-robin over the queue, so every entry gets its turn).
pub const max_queue_updates_per_pass: usize = 256;
/// dx-sched: the largest `deadline_ms` a turn may carry.
pub const max_deadline_ms: u64 = 7 * 24 * 3600 * 1000;
pub const own_turn_why = "waiting for this instance's current turn (one turn at a time per instance)";
const TurnQueue = admit.Queue(QueuedTurn);
/// Prompt bytes held by queued turns at most (each prompt < 128 KiB).
pub const max_queued_prompt_bytes: usize = 64 << 20;

/// dx-sched: `status` scheduler line and `scheduler` object.
fn schedStatus(a: std.mem.Allocator, o: *Obj, det: *std.json.Array, sc: be.Status.Scheduler) !void {
    try det.append(.{ .string = try std.fmt.allocPrint(a, "scheduler: policy {s}; external {s} ({d} accepted, {d} refused){s}", .{ sc.policy, sc.external, sc.accepted, sc.refused, if (sc.external_active) "" else "; fair-share decides" }) });
    var so = Obj.init(a);
    try so.str(a, "policy", sc.policy);
    try so.int(a, "reservations", sc.reservations);
    var eo = Obj.init(a);
    try eo.str(a, "status", sc.external);
    try eo.boolean(a, "active", sc.external_active);
    try eo.int(a, "accepted", sc.accepted);
    try eo.int(a, "refused", sc.refused);
    try eo.int(a, "dropped_ids", sc.dropped);
    try eo.int(a, "clamped_weights", sc.clamped);
    try eo.int(a, "last_ms", sc.last_ms);
    try so.put(a, "external", eo.value());
    try o.put(a, "scheduler", so.value());
}

pub const Server = struct {
    gpa: std.mem.Allocator,
    backend: be.Backend,
    opts: Options,
    loop: Loop,
    conns: std.AutoHashMapUnmanaged(u32, *Conn) = .empty,
    waiters: std.ArrayList(Waiter) = .empty,
    pending_emits: std.ArrayList(PendingEmit) = .empty,
    /// p6-store: requests whose reply is deferred (the op runs on a backend
    /// worker; `deferred_take` hands the reply). Their connection reads no
    /// further request until it is answered.
    deferreds: std.ArrayList(DeferredWait) = .empty,
    next_token: u64 = 1,
    execs: std.ArrayList(*Exec) = .empty,
    /// dx-env: streamed `proc.attach` requests (pulled from the backend's
    /// output rings each step while any is open).
    attaches: std.ArrayList(Attach) = .empty,
    /// Killed execs not reaped yet (pidfd still open, retried each turn).
    reaping: std.ArrayList(*Exec) = .empty,
    next_id: u32 = 1,
    stopping: bool = false,
    started_ms: i64,
    next_tick: i64,
    /// When the backend's fast_tick (storage write watch) runs next.
    next_fast: i64 = 0,
    emitted: u64 = 0,
    /// Events encoded for waiters (one per event, not per waiter).
    event_encodes: u64 = 0,
    /// Test hook: make registering an exec's fds fail.
    fail_watch: bool = false,
    /// Test hook: treat every new peer as this uid (after the peer checks).
    test_peer_uid: ?u32 = null,
    /// Agent turns waiting for a slot (card a2-admit), and their prompt bytes.
    turnq: TurnQueue = .{},
    turnq_bytes: usize = 0,
    /// governor.queue_timeout as last reported by the backend (0 = never).
    turnq_timeout_ms: u64 = 0,
    /// Something changed since the last pump (a turn queued or ended).
    turnq_dirty: bool = false,
    /// Re-check every queued turn's instance before the next pump (tick,
    /// lifecycle requests).
    turnq_sweep: bool = false,
    /// c4-top: counters for `metrics` / the scrape endpoint.
    metrics: metrics_mod.Collector,
    mconns: std.ArrayList(*MConn) = .empty,
    mcache: MCache,
    /// The last rendered scrape response (gpa) and when (monotonic ms).
    mhttp: []u8 = &.{},
    mhttp_at: i64 = 0,
    /// Rate limit: the current 1 s window and scrapes answered in it.
    mrate_start: i64 = 0,
    mrate_n: u32 = 0,
    /// Backend collections done for metrics (tests, bench).
    metrics_collections: u64 = 0,
    /// Position updates: when the last pass ran (monotonic ms), where the
    /// next one starts, and what the last pass sent (tests).
    turnq_update_ms: i64 = 0,
    turnq_update_cursor: usize = 0,
    turnq_update_sent: usize = 0,
    /// Longest announceQueued pass so far, in microseconds (tests).
    turnq_announce_max_us: i64 = 0,
    /// Last turn outcome per instance (keys gpa), see LastResult.
    last_results: std.StringHashMapUnmanaged(LastResult) = .empty,
    /// dx-limits: streamed uploads, and durable processes (running or
    /// ended and not re-attached yet).
    uploads: upload.Table = .{},
    durables: std.ArrayList(*Durable) = .empty,
    /// p6-api: bearer tokens (gpa slice) and API connections open.
    api_tokens: api.Tokens = .{},
    api_open: usize = 0,
    /// p6-api: owned copy (gpa) of the tokens-file path.
    api_tokens_path: []u8 = &.{},

    pub fn init(gpa: std.mem.Allocator, backend: be.Backend, opts: Options) !Server {
        var l = try Loop.init();
        errdefer l.deinit();
        try l.add(opts.listen_fd, tagOf(.listen, 0), false);
        if (opts.signal_fd >= 0) try l.add(opts.signal_fd, tagOf(.signal, 0), false);
        if (opts.metrics_fd >= 0) try l.add(opts.metrics_fd, tagOf(.metrics_listen, 0), false);
        if (opts.api_fd >= 0) try l.add(opts.api_fd, tagOf(.api_listen, 0), false);
        if (backend.vt.deferred_fd) |f| {
            const dfd = f(backend.ptr);
            // A backend that defers replies must give a completion fd the
            // loop watches; without one a deferred reply could never be
            // sent (r215): start fails clearly.
            if (dfd < 0) return error.CompletionEventFdUnavailable;
            try l.add(dfd, tagOf(.deferred, 0), false);
        }
        const now = loop_mod.nowMs();
        var m = metrics_mod.Collector.init(gpa);
        m.per_instance = opts.metrics_per_instance;
        m.restarts = opts.restarts;
        var s: Server = .{ .gpa = gpa, .backend = backend, .opts = opts, .loop = l, .started_ms = now, .next_tick = now + opts.tick_ms, .metrics = m, .mcache = .{ .arena = .init(gpa) }, .api_tokens = opts.api_tokens };
        s.api_tokens_path = try gpa.dupe(u8, opts.api_tokens_file);
        s.loadLastResults();
        return s;
    }

    /// Last results an earlier run saved (Backend.last_results): `await
    /// --until result`, `status` and `list` show them after a restart.
    fn loadLastResults(self: *Server) void {
        const f = self.backend.vt.last_results orelse return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        var tb: [320]u8 = undefined;
        for (f(self.backend.ptr, ar.allocator())) |r| {
            const topic = std.fmt.bufPrint(&tb, "{s}.agent.result", .{r.name}) catch continue;
            self.noteTerminalAt(topic, r.payload, r.ended_ms);
        }
    }

    pub fn deinit(self: *Server) void {
        var it = self.conns.valueIterator();
        while (it.next()) |c| self.freeConn(c.*);
        self.conns.deinit(self.gpa);
        for (self.waiters.items) |w| self.freeWaiter(w);
        self.waiters.deinit(self.gpa);
        for (self.turnq.items.items) |q| self.freeQueued(q.payload);
        self.turnq.deinit(self.gpa);
        self.clearLastResults();
        self.pending_emits.deinit(self.gpa);
        for (self.execs.items) |e| self.cancelExec(e);
        self.execs.deinit(self.gpa);
        for (self.attaches.items) |at| self.freeAttach(at);
        self.attaches.deinit(self.gpa);
        self.uploads.deinit(self.gpa);
        for (self.durables.items) |d| self.freeDurable(d);
        self.durables.deinit(self.gpa);
        // Last chance: the processes were SIGKILLed; wait for each.
        for (self.reaping.items) |e| {
            reapBlocking(e.pidfd);
            self.loop.remove(e.pidfd);
            closeFd(e.pidfd);
            self.destroyExec(e);
        }
        self.reaping.deinit(self.gpa);
        self.deferreds.deinit(self.gpa);
        for (self.mconns.items) |m| self.freeMConn(m);
        self.mconns.deinit(self.gpa);
        self.metrics.deinit();
        self.mcache.arena.deinit();
        self.gpa.free(self.mhttp);
        self.api_tokens.deinit(self.gpa);
        self.gpa.free(self.api_tokens_path);
        self.loop.deinit();
    }

    fn log(self: *Server, comptime fmt: []const u8, args: anytype) void {
        const w = self.opts.log orelse return;
        w.print("pelican daemon: " ++ fmt ++ "\n", args) catch {};
        w.flush() catch {};
    }

    fn newId(self: *Server) u32 {
        const id = self.next_id;
        self.next_id +%= 1;
        if (self.next_id == 0) self.next_id = 1;
        return id;
    }

    /// Ask the loop to stop after the current iteration.
    pub fn requestStop(self: *Server) void {
        self.stopping = true;
    }

    /// Run until stopped by a signal or a `shutdown` request.
    pub fn run(self: *Server) !void {
        // A reactor error still stops the instances: never strand them.
        defer self.gracefulStop();
        while (!self.stopping) self.step(-1) catch |e| {
            self.log("event loop failed ({s}); stopping", .{@errorName(e)});
            return e;
        };
    }

    /// One loop iteration. `max_wait_ms` caps the wait (-1 = until due work).
    pub fn step(self: *Server, max_wait_ms: i32) !void {
        const now = loop_mod.nowMs();
        var due = self.next_tick;
        if (self.backend.vt.fast_tick != null) due = @min(due, self.next_fast);
        for (self.waiters.items) |w| due = @min(due, w.deadline);
        var cit = self.conns.valueIterator();
        while (cit.next()) |c| {
            if (c.*.partial_since != 0 and !self.deferredConn(c.*.id)) due = @min(due, c.*.partial_since + self.opts.body_timeout_ms);
            due = @min(due, self.connDeadline(c.*));
        }
        if (self.reaping.items.len > 0) due = @min(due, now + 50);
        if (self.attaches.items.len > 0) due = @min(due, now + 20);
        for (self.mconns.items) |m| due = @min(due, m.since_ms + (if (m.out.len == 0) mconn_head_ms else mconn_timeout_ms));
        // Held emit replies: come back soon to flush the group commit.
        if (self.pending_emits.items.len > 0) due = @min(due, now + 2);
        for (self.execs.items) |e| if (e.turn != null and !e.timed_out) {
            due = @min(due, e.deadline);
        };
        // Never a zero-timeout spin: expired timers are dropped or acted on
        // after the wait, so at least 1 ms passes.
        var timeout: i32 = @intCast(std.math.clamp(due - now, 1, 60_000));
        if (max_wait_ms >= 0) timeout = @min(timeout, max_wait_ms);
        const ready = try self.loop.wait(timeout);
        for (ready) |r| self.onReady(r);
        self.answerEmits(false);
        self.expireWaiters(loop_mod.nowMs());
        self.expireTurns(loop_mod.nowMs());
        self.expireBodies(loop_mod.nowMs());
        self.expireConns(loop_mod.nowMs());
        self.expireMConns(loop_mod.nowMs());
        self.retryReap();
        if (loop_mod.nowMs() >= self.next_tick) {
            self.next_tick = loop_mod.nowMs() + self.opts.tick_ms;
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            self.schedQueue(ar.allocator());
            self.backend.tick(ar.allocator());
            for (self.backend.takeSchedTurns(ar.allocator())) |st| self.enqueueScheduled(ar.allocator(), st.name, st.prompt);
            self.drainBackend(ar.allocator());
            self.stopExecs(ar.allocator());
            self.expireUploads(ar.allocator(), loop_mod.nowMs());
            self.expireDurables(loop_mod.nowMs());
            self.turnq_sweep = true;
            self.turnq_dirty = true;
        }
        if (self.backend.vt.fast_tick) |ft| if (loop_mod.nowMs() >= self.next_fast) {
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            const ms = ft(self.backend.ptr, ar.allocator());
            self.next_fast = loop_mod.nowMs() + std.math.clamp(ms, 10, 1000);
            self.drainBackend(ar.allocator());
            self.stopExecs(ar.allocator());
        };
        if (self.attaches.items.len > 0) self.pumpAttaches();
        self.reapClosed();
        // Queued turns are dispatched here, after this iteration's reads
        // and EOFs, never inline while a request is being handled.
        if (self.turnq_sweep) {
            self.turnq_sweep = false;
            self.sweepQueuedTurns();
        }
        if (self.turnq_dirty) {
            self.turnq_dirty = false;
            self.pumpTurns();
        }
    }

    fn onReady(self: *Server, r: loop_mod.Ready) void {
        const kind: Kind = std.enums.fromInt(Kind, @as(u8, @truncate(r.tag >> 32))) orelse return;
        const id: u32 = @truncate(r.tag);
        switch (kind) {
            .listen => self.acceptAll(),
            .signal => self.onSignal(),
            .metrics_listen => self.acceptMetrics(),
            .api_listen => self.acceptApi(),
            .deferred => self.answerDeferred(),
            .metrics_conn => for (self.mconns.items, 0..) |m, i| if (m.id == id) {
                self.onMConn(i, r);
                break;
            },
            .conn => {
                const c0 = self.conns.get(id) orelse return;
                if (r.writable) self.flush(c0);
                const c = self.conns.get(id) orelse return;
                // A closing conn has no read interest: a hangup now is HUP
                // or ERR (the peer is gone), reported level-triggered on
                // every wait. Its pending output cannot be delivered.
                if (r.hangup and c.closing) {
                    self.log("client {d}: hung up while closing; dropped", .{c.id});
                    return self.drop(c);
                }
                if (r.readable or r.hangup) self.onReadable(c);
            },
            .exec_out, .exec_err, .exec_pid => {
                for (self.execs.items) |e| if (e.id == id) {
                    self.onExec(e, kind);
                    break;
                };
                if (kind == .exec_pid) self.retryReap();
            },
        }
    }

    // ---- signals ----

    fn onSignal(self: *Server) void {
        var info: linux.signalfd_siginfo = undefined;
        while (true) {
            const n = linux.read(self.opts.signal_fd, std.mem.asBytes(&info), @sizeOf(linux.signalfd_siginfo));
            if (linux.errno(n) != .SUCCESS or n != @sizeOf(linux.signalfd_siginfo)) return;
            switch (info.signo) {
                @intFromEnum(linux.SIG.TERM), @intFromEnum(linux.SIG.INT) => {
                    self.log("signal {d}: stopping", .{info.signo});
                    self.stopping = true;
                },
                @intFromEnum(linux.SIG.HUP) => {
                    var ar = std.heap.ArenaAllocator.init(self.gpa);
                    defer ar.deinit();
                    switch (self.backend.reload(ar.allocator())) {
                        .ok => |note| self.log("SIGHUP: config reloaded{s}{s}", .{ if (note.len > 0) "; " else "", note }),
                        .fail => |f| self.log("SIGHUP: config reload failed ({s}): {s}", .{ f.code, f.message }),
                    }
                    self.reloadApiTokens(ar.allocator(), null);
                },
                else => {},
            }
        }
    }

    // ---- connections ----

    fn acceptAll(self: *Server) void {
        var n: usize = 0;
        while (n < self.opts.max_accepts_per_turn) : (n += 1) {
            const r = linux.accept4(self.opts.listen_fd, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .INTR => continue,
                .AGAIN => return,
                else => |e| {
                    self.log("accept failed: {s}", .{@tagName(e)});
                    return;
                },
            }
            const fd: i32 = @intCast(r);
            // The connection cap is checked before anything is allocated.
            if (self.conns.count() >= self.maxConns()) {
                const line = "{\"v\":1,\"id\":0,\"error\":{\"code\":\"busy\",\"message\":\"too many connections\"}}\n";
                _ = linux.sendto(fd, line, line.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
                _ = linux.close(fd);
                continue;
            }
            self.admit(fd) catch {
                _ = linux.close(fd);
            };
        }
    }

    // ---- Orchestration API (card p6-api) ----

    fn acceptApi(self: *Server) void {
        var n: usize = 0;
        while (n < self.opts.max_accepts_per_turn) : (n += 1) {
            const r = linux.accept4(self.opts.api_fd, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .INTR => continue,
                .AGAIN => return,
                else => |e| {
                    self.log("api accept failed: {s}", .{@tagName(e)});
                    return;
                },
            }
            const fd: i32 = @intCast(r);
            // The caps are checked before anything is allocated for it.
            if (self.api_open >= self.opts.api_max_conns or self.conns.count() >= self.maxConns() or self.stopping) {
                self.apiRawReject(fd, 503, protocol.code.busy, "too many API connections; retry later");
                continue;
            }
            self.admitApi(fd) catch {
                _ = linux.close(fd);
            };
        }
    }

    /// An answer written straight to a fresh socket, which is then closed.
    fn apiRawReject(self: *Server, fd: i32, status: u16, code: []const u8, msg: []const u8) void {
        defer _ = linux.close(fd);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        api.appendError(self.gpa, &out, status, code, msg) catch return;
        _ = linux.sendto(fd, out.items.ptr, out.items.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
    }

    fn admitApi(self: *Server, fd: i32) !void {
        if (self.opts.sndbuf) |sb| _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&sb), @sizeOf(u32));
        const h = try self.gpa.create(api.Http);
        errdefer self.gpa.destroy(h);
        h.* = .{};
        const c = try self.gpa.create(Conn);
        errdefer self.gpa.destroy(c);
        const now = loop_mod.nowMs();
        // No uid until the token is checked: nothing runs before that.
        c.* = .{ .id = self.newId(), .fd = fd, .uid = no_uid, .gid = no_uid, .opened_ms = now, .last_input_ms = now, .hello = true, .http = h };
        try self.conns.put(self.gpa, c.id, c);
        errdefer _ = self.conns.remove(c.id);
        try self.loop.add(fd, tagOf(.conn, c.id), false);
        self.api_open += 1;
    }

    /// The whole HTTP answer is this error; the connection closes after it.
    fn httpFail(self: *Server, c: *Conn, status: u16, code: []const u8, msg: []const u8) void {
        const h = c.http orelse return;
        if (h.state != .done) {
            api.appendError(self.gpa, &c.out, status, code, msg) catch {
                c.closing = true;
                return;
            };
            h.state = .done;
        }
        c.closing = true;
        self.queued(c);
    }

    /// Request head -> auth -> route checks. True = go on to the body.
    fn httpHead(self: *Server, c: *Conn, h: *api.Http, hd: api.Head) bool {
        const rt = api.route(hd.path);
        if (rt == .health) {
            if (hd.method != .get) {
                self.httpFail(c, 405, "method_not_allowed", "GET /v1/health");
                return false;
            }
            api.appendResponse(self.gpa, &c.out, 200, "", "{\"result\":{\"version\":\"" ++ cli_version ++ "\"}}\n") catch {
                c.closing = true;
                return false;
            };
            h.state = .done;
            c.closing = true;
            self.queued(c);
            return false;
        }
        const tok = if (hd.bearer) |b| self.api_tokens.find(b) else null;
        if (tok == null) {
            self.log("client {d}: API request refused: {s}", .{ c.id, if (hd.bearer == null) "no bearer token" else "unknown bearer token" });
            self.httpFail(c, 401, "unauthorized", if (hd.bearer == null) "a bearer token is required (Authorization: Bearer <token>)" else "invalid bearer token");
            return false;
        }
        const m = switch (rt) {
            .method => |m| m,
            .unknown_method => |n| {
                var mb: [96]u8 = undefined;
                self.httpFail(c, 404, protocol.code.unknown_method, std.fmt.bufPrint(&mb, "unknown method '{s}'", .{n}) catch "unknown method");
                return false;
            },
            else => {
                self.httpFail(c, 404, protocol.code.not_found, "no such endpoint: POST /v1/<method> or GET /v1/health");
                return false;
            },
        };
        if (hd.method != .post) {
            self.httpFail(c, 405, "method_not_allowed", "methods are POST /v1/<method> with a JSON object body");
            return false;
        }
        const len = hd.content_length orelse 0;
        if (len > api.max_body) {
            self.httpFail(c, 413, protocol.code.too_large, "request body larger than the protocol limit (1 MiB); send large data with upload.begin/upload.data");
            return false;
        }
        if (self.tokenConns(c, tok.?.hash) >= api.perTokenCap(self.opts.api_max_conns)) {
            self.log("client {d}: API request refused: token already holds {d} connection(s)", .{ c.id, api.perTokenCap(self.opts.api_max_conns) });
            self.httpFail(c, 429, protocol.code.limit_reached, "this token already holds its share of the API connections (a quarter of api.max_connections); close one or wait");
            return false;
        }
        c.uid = tok.?.uid;
        c.gid = tok.?.gid;
        c.admin_token = tok.?.admin;
        c.token_hash = tok.?.hash;
        h.method = m;
        h.need = len;
        h.state = .body;
        c.inbuf.start += hd.head_len;
        if (hd.expect_continue and c.inbuf.pending() < len) {
            const line = "HTTP/1.1 100 Continue\r\n\r\n";
            c.out.appendSlice(self.gpa, line) catch {
                c.closing = true;
                return false;
            };
            h.continued = true;
            self.queued(c);
        }
        return true;
    }

    /// Open authenticated API connections (other than `except`) of the
    /// token with this hash.
    fn tokenConns(self: *Server, except: *const Conn, hash: [32]u8) usize {
        var n: usize = 0;
        var it = self.conns.valueIterator();
        while (it.next()) |cp| {
            const c = cp.*;
            const h = c.http orelse continue;
            if (c == except or c.closing or h.state == .head or h.state == .done) continue;
            if (std.mem.eql(u8, &c.token_hash, &hash)) n += 1;
        }
        return n;
    }

    fn processHttp(self: *Server, c: *Conn) void {
        const h = c.http.?;
        while (!c.closing) {
            switch (h.state) {
                .dispatched, .done => {
                    // One request per connection: more input is dropped.
                    c.inbuf.start = c.inbuf.buf.items.len;
                    return;
                },
                .head => switch (api.parseHead(c.inbuf.buf.items[c.inbuf.start..])) {
                    .partial => return,
                    .reject => |r| return self.httpFail(c, r.status, r.code, r.msg),
                    .head => |hd| if (!self.httpHead(c, h, hd)) return,
                },
                .body => {
                    const body = c.inbuf.takeRaw(h.need) orelse return;
                    h.state = .dispatched;
                    self.httpDispatch(c, h, body);
                    return;
                },
            }
        }
    }

    /// The body (a JSON object = `params`) becomes a v1 request that goes
    /// through the same onRequest as a socket line.
    fn httpDispatch(self: *Server, c: *Conn, h: *api.Http, body: []const u8) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        var params: ?std.json.Value = null;
        const text = std.mem.trim(u8, body, " \t\r\n");
        if (text.len > 0) {
            // Same nesting bound a socket line's params get (the wrapper
            // adds the two levels the envelope takes); checked before any
            // recursive parse.
            const wrapped = std.fmt.allocPrint(a, "{{\"a\":{{\"b\":{s}}}}}", .{text}) catch return self.httpFail(c, 500, protocol.code.internal, "out of memory");
            if (protocol.nestedTooDeep(a, wrapped))
                return self.httpFail(c, 400, protocol.code.bad_params, std.fmt.comptimePrint("body is not valid JSON, or nests deeper than {d} levels", .{protocol.max_depth - 2}));
            const v = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch |e| switch (e) {
                error.OutOfMemory => return self.httpFail(c, 500, protocol.code.internal, "out of memory"),
                else => return self.httpFail(c, 400, protocol.code.bad_request, "body is not valid JSON"),
            };
            if (v != .object and v != .null) return self.httpFail(c, 400, protocol.code.bad_params, "params must be a JSON object");
            if (v == .object) params = v;
        }
        const rl = protocol.getField(params, "raw_len");
        if (h.method == .upload_raw or (rl != null and rl.? != .null))
            return self.httpFail(c, 400, protocol.code.bad_params, "raw bodies are a socket form; over HTTP send the bytes as base64 in params.data (write, upload.data)");
        self.onRequest(c, a, .{ .id = 1, .method = h.method, .params = params });
    }

    /// SIGHUP / config.reload: re-take the tokens-file path from the live
    /// config, then read the file again. Fail-closed: a failed read drops
    /// every API token (logged) and every API connection, so a revocation
    /// is never undone by an unreadable file; the next good reload restores
    /// service. Connections whose token is gone, or whose uid, gid or admin
    /// flag changed, are marked for close, never freed here: `current` is
    /// the connection whose request is being handled (the handler still
    /// answers it), and the reaper closes it after the response is out.
    fn reloadApiTokens(self: *Server, a: std.mem.Allocator, current: ?*Conn) void {
        if (self.opts.api_fd < 0) return;
        if (self.backend.vt.api_tokens_file) |f| {
            const np = f(self.backend.ptr, a);
            if (np.len > 0 and !std.mem.eql(u8, np, self.api_tokens_path)) {
                if (self.gpa.dupe(u8, np)) |d| {
                    self.gpa.free(self.api_tokens_path);
                    self.api_tokens_path = d;
                } else |_| {
                    // Never fall back to the old file: it may hold tokens
                    // the new configuration revoked. Fail closed.
                    self.log("api: out of memory taking the new tokens_file path; failing closed: all API tokens dropped until a reload succeeds", .{});
                    var old = self.api_tokens;
                    self.api_tokens = .{};
                    old.deinit(self.gpa);
                    self.dropStaleApiConns(&.{}, current);
                    return;
                }
            }
        }
        if (self.api_tokens_path.len == 0) return;
        var diag: api.Diag = .{};
        const fresh = api.loadFile(self.gpa, self.api_tokens_path, &diag) catch |e| {
            self.log("api: tokens not reloaded ({s}): {s}: {s}; failing closed: all API tokens dropped until a reload succeeds", .{ @errorName(e), self.api_tokens_path, diag.text() });
            var old = self.api_tokens;
            self.api_tokens = .{};
            old.deinit(self.gpa);
            self.dropStaleApiConns(&.{}, current);
            return;
        };
        var old = self.api_tokens;
        self.api_tokens = fresh;
        old.deinit(self.gpa);
        self.log("api: {d} token(s) reloaded from {s}", .{ fresh.list.len, self.api_tokens_path });
        self.dropStaleApiConns(fresh.list, current);
    }

    fn dropStaleApiConns(self: *Server, list: []const api.Token, current: ?*Conn) void {
        var it = self.conns.valueIterator();
        while (it.next()) |cp| {
            const c = cp.*;
            const h = c.http orelse continue;
            if (h.state == .head or h.state == .done or c.closing) continue;
            if (api.identityHeld(list, c.token_hash, c.uid, c.gid, c.admin_token)) continue;
            self.log("client {d}: its API token was revoked or changed; closing", .{c.id});
            if (current == null or c != current.?)
                self.sendError(c, 1, protocol.code.permission_denied, "the API token was revoked or changed; connection closed");
            c.closing = true;
            self.syncInterest(c);
        }
    }

    const Ucred = extern struct { pid: i32, uid: u32, gid: u32 };

    fn admit(self: *Server, fd: i32) !void {
        var cred: Ucred = undefined;
        var len: linux.socklen_t = @sizeOf(Ucred);
        const r = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len);
        if (linux.errno(r) != .SUCCESS) return error.NoPeerCred;
        if (self.opts.sndbuf) |sb| _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&sb), @sizeOf(u32));
        const c = try self.gpa.create(Conn);
        const now = loop_mod.nowMs();
        c.* = .{ .id = self.newId(), .fd = fd, .uid = cred.uid, .gid = cred.gid, .opened_ms = now, .last_input_ms = now };
        errdefer self.gpa.destroy(c);
        try self.conns.put(self.gpa, c.id, c);
        errdefer _ = self.conns.remove(c.id);
        try self.loop.add(fd, tagOf(.conn, c.id), false);
        if (!self.opts.policy.allows(cred.uid, cred.gid)) {
            self.log("refused peer uid={d} gid={d} pid={d}", .{ cred.uid, cred.gid, cred.pid });
            self.sendError(c, 0, protocol.code.permission_denied, "this user may not use the pelican daemon (needs root, the daemon's user, or the configured security.socket_group)");
            c.closing = true;
            self.flush(c);
            return;
        }
        if (self.opts.cgroup_base != null or self.opts.check_peer_ns) {
            // Identity by SO_PEERPIDFD (never pidfd_open of a recyclable
            // pid); no pidfd = deny. isSandboxed fails closed.
            var pidfd: i32 = -1;
            var plen: linux.socklen_t = @sizeOf(i32);
            const pr = linux.getsockopt(fd, linux.SOL.SOCKET, so_peerpidfd, std.mem.asBytes(&pidfd), &plen);
            const got = linux.errno(pr) == .SUCCESS and pidfd >= 0;
            defer if (got) {
                _ = linux.close(pidfd);
            };
            const verdict: ?[]const u8 = if (!got)
                "SO_PEERPIDFD unavailable (kernel >= 6.5 required)"
            else if (self.opts.cgroup_base == null and !self.opts.policy.isAdmin(cred.uid))
                "instance cgroup root unknown; only root and the daemon user are admitted"
            else if ((self.opts.check_peer_ns and isolation.isSandboxed(.{ .pidfd = pidfd }, if (self.opts.cgroup_base) |b| b.path else null)) or
                (if (self.opts.cgroup_base) |b| (cgroup.pidInSubtree(.{ .pidfd = pidfd }, b) catch true) else false))
                "peer runs inside the pelican cgroup tree or another pid namespace"
            else
                null;
            if (verdict) |why| {
                self.log("refused sandboxed peer uid={d} pid={d}: {s}", .{ cred.uid, cred.pid, why });
                var mb: [192]u8 = undefined;
                const msg = std.fmt.bufPrint(&mb, "sandboxed peers may not use the pelican daemon: {s}", .{why}) catch "sandboxed peers may not use the pelican daemon";
                self.sendError(c, 0, protocol.code.peer_rejected, msg);
                c.closing = true;
                self.flush(c);
                return;
            }
        }
        if (self.test_peer_uid) |u| c.uid = u;
    }

    fn isAdmin(self: *const Server, c: *const Conn) bool {
        return c.admin_token or self.opts.policy.isAdmin(c.uid);
    }

    /// Admin-only request: answers permission_denied and returns false for others.
    fn requireAdmin(self: *Server, c: *Conn, id: u64, what: []const u8) bool {
        if (self.isAdmin(c)) return true;
        var mb: [160]u8 = undefined;
        const msg = std.fmt.bufPrint(&mb, "{s} needs root or the daemon's user (you are uid {d})", .{ what, c.uid }) catch "permission denied";
        self.log("client {d}: uid {d} denied {s}", .{ c.id, c.uid, what });
        self.sendError(c, id, protocol.code.permission_denied, msg);
        return false;
    }

    /// May `c` act on instance `name`? Admins always; others only on
    /// instances whose recorded owner is their uid (unknown = admin only).
    fn mayTouch(self: *Server, c: *const Conn, name: []const u8) bool {
        if (self.isAdmin(c)) return true;
        const o = self.backend.owner(name) orelse return false;
        return o == c.uid;
    }

    /// Owner ACL: answers permission_denied and returns false when denied.
    fn requireOwner(self: *Server, c: *Conn, id: u64, name: []const u8) bool {
        if (self.mayTouch(c, name)) return true;
        var mb: [192]u8 = undefined;
        const msg = std.fmt.bufPrint(&mb, "instance '{s}' is not yours (uid {d}); only its creator or an admin may use it", .{ name[0..@min(name.len, 64)], c.uid }) catch "permission denied";
        self.sendError(c, id, protocol.code.permission_denied, msg);
        return false;
    }

    fn freeConn(self: *Server, c: *Conn) void {
        if (c.http) |h| {
            self.gpa.destroy(h);
            self.api_open -|= 1;
        }
        self.loop.remove(c.fd);
        _ = linux.close(c.fd);
        c.inbuf.deinit(self.gpa);
        c.out.deinit(self.gpa);
        if (c.raw) |r| {
            self.gpa.free(r.name);
            self.gpa.free(r.path);
        }
        self.gpa.destroy(c);
    }

    /// Drop a connection now, with its waiters and execs.
    fn drop(self: *Server, c: *Conn) void {
        var i: usize = 0;
        while (i < self.waiters.items.len) {
            if (self.waiters.items[i].conn_id == c.id) {
                self.freeWaiter(self.waiters.items[i]);
                _ = self.waiters.swapRemove(i);
            } else i += 1;
        }
        i = 0;
        while (i < self.turnq.items.items.len) {
            const q = &self.turnq.items.items[i].payload;
            if (q.conn_id == c.id) {
                self.cancelQueued(self.turnq.removeAt(i).payload);
            } else {
                if (q.reply_conn == c.id) q.reply_conn = 0;
                i += 1;
            }
        }
        i = 0;
        const detach_all = (c.on_disconnect orelse self.limits().l.on_disconnect) == .detach;
        while (i < self.execs.items.len) {
            const e = self.execs.items[i];
            if (e.conn_id == c.id) {
                if (e.durable != null or (detach_all and e.turn == null)) {
                    // Runs on; output goes to its ring (proc.attach).
                    e.conn_id = 0;
                    i += 1;
                    continue;
                }
                _ = self.execs.swapRemove(i);
                self.cancelExec(e);
            } else i += 1;
        }
        i = 0;
        while (i < self.attaches.items.len) {
            if (self.attaches.items[i].conn_id == c.id) {
                self.freeAttach(self.attaches.swapRemove(i));
            } else i += 1;
        }
        self.uploads.park(c.id, loop_mod.nowMs());
        _ = self.conns.remove(c.id);
        self.freeConn(c);
    }

    fn freeAttach(self: *Server, at: Attach) void {
        if (self.backend.vt.proc_attached) |f| f(self.backend.ptr, at.inst, at.proc, at.serial, false);
        self.gpa.free(at.inst);
        self.gpa.free(at.proc);
    }

    /// Send each open attach what its process wrote since its offset; the
    /// final reply once the process exited and all output went out.
    fn pumpAttaches(self: *Server) void {
        const rd = self.backend.vt.proc_read orelse return;
        var i: usize = 0;
        while (i < self.attaches.items.len) {
            const at = &self.attaches.items[i];
            const c = self.conns.get(at.conn_id) orelse {
                self.freeAttach(self.attaches.swapRemove(i));
                continue;
            };
            // Ownership is checked on every pump, not once: the instance may
            // have changed hands (destroyed, re-created by someone else).
            if (!self.mayTouch(c, at.inst)) {
                self.sendError(c, at.req_id, protocol.code.permission_denied, "the instance is no longer yours; attach ended");
                self.freeAttach(self.attaches.swapRemove(i));
                continue;
            }
            // A slow reader is not fed more until its queue drains.
            if (c.closing or c.out.items.len > self.opts.max_out / 4) {
                i += 1;
                continue;
            }
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            const a = ar.allocator();
            switch (rd(self.backend.ptr, a, at.inst, at.proc, at.off, attach_chunk, at.serial)) {
                .fail => |f| {
                    self.sendFail(c, at.req_id, f);
                    self.freeAttach(self.attaches.swapRemove(i));
                    continue;
                },
                .ok => |ch| {
                    if (ch.data.len > 0) self.queue(c, .{ .chunk = .{ .id = at.req_id, .stream = .stdout, .data = ch.data } });
                    at.off = ch.next;
                    if (ch.done) {
                        var o = Obj.init(a);
                        if (ch.exit_code) |x| o.int(a, "exit_code", x) catch {};
                        if (ch.signal) |x| {
                            o.int(a, "signal", x) catch {};
                            o.int(a, "exit_code", 128 + x) catch {};
                        }
                        o.int(a, "offset", ch.next) catch {};
                        self.sendResult(c, at.req_id, o.value());
                        self.freeAttach(self.attaches.swapRemove(i));
                        continue;
                    }
                },
            }
            i += 1;
        }
    }

    // ---- metrics (card c4-top) ----

    /// The backend side of a snapshot: fresh within metrics_ttl_ms, else
    /// collected once more (status, list, owners, /proc host readings).
    fn metricsCollect(self: *Server) !*const MCache {
        const now = loop_mod.nowMs();
        const c = &self.mcache;
        if (c.at_ms != 0 and now - c.at_ms < self.opts.metrics_ttl_ms) return c;
        c.at_ms = 0;
        _ = c.arena.reset(.retain_capacity);
        const a = c.arena.allocator();
        // Kept past this call: only numbers and strings copied into the
        // cache arena (a backend may answer with slices of its own state,
        // which can change or go away before the window ends).
        const st = switch (self.backend.status(a)) {
            .ok => |x| x,
            .fail => return error.StatusUnavailable,
        };
        c.status = .{ .mode = "", .rung = "", .budget = st.budget, .used = st.used, .active = st.active, .total = st.total, .storage_used = st.storage_used, .storage_limit = st.storage_limit };
        if (st.turns) |t| {
            var tc = t;
            tc.binding = "";
            c.status.turns = tc;
        }
        c.status.scheduler = st.scheduler; // static strings only (dx-sched)
        c.status.gc = st.gc; // numbers only (c4-gc)
        const listed = switch (self.backend.list(a)) {
            .ok => |x| x,
            .fail => return error.ListUnavailable,
        };
        const rows = try a.alloc(be.InstanceRow, listed.len);
        for (listed, rows) |r, *d| d.* = .{
            .name = try a.dupe(u8, r.name),
            .state = try a.dupe(u8, r.state),
            .agent = try a.dupe(u8, r.agent),
            .storage_action = try a.dupe(u8, r.storage_action),
            .memory_current = r.memory_current,
            .memory_max = r.memory_max,
            .cpu_usec = r.cpu_usec,
            .storage_used = r.storage_used,
            .storage_max = r.storage_max,
            .agent_input_tokens = r.agent_input_tokens,
            .agent_output_tokens = r.agent_output_tokens,
            .agent_requests = r.agent_requests,
            .agent_day_tokens = r.agent_day_tokens,
            .last_active_ms = r.last_active_ms,
        };
        c.rows = rows;
        const owners = try a.alloc(?u32, c.rows.len);
        for (c.rows, 0..) |r, i| owners[i] = self.backend.owner(r.name);
        c.owners = owners;
        c.host = metrics_mod.readHost();
        c.at_ms = now;
        self.metrics_collections += 1;
        return c;
    }

    /// Who a snapshot is for: a unix-socket peer, or the scrape endpoint
    /// (`authorized` = it presented the token).
    const Viewer = union(enum) { conn: *const Conn, http: struct { authorized: bool } };

    /// The `metrics` answer: host-wide numbers count every instance (unless
    /// host_totals_for_owners = false and the peer is no admin); rows only
    /// those the viewer may touch. The scrape endpoint gets rows only with
    /// per_instance AND a configured token it presented.
    fn metricsSnapshot(self: *Server, a: std.mem.Allocator, viewer: Viewer, want_rows: bool) !protocol.metrics.Snapshot {
        const c = try self.metricsCollect();
        const visible = try a.alloc(bool, c.rows.len);
        var with_rows = want_rows;
        var scoped = false;
        switch (viewer) {
            .conn => |v| {
                const admin = self.isAdmin(v);
                for (c.owners, 0..) |o, i| visible[i] = admin or (o != null and o.? == v.uid);
                scoped = !admin and !self.opts.metrics_host_totals_for_owners;
            },
            .http => |h| {
                const rows_ok = h.authorized and self.opts.metrics_token != null and self.opts.metrics_per_instance;
                @memset(visible, rows_ok);
                with_rows = with_rows and rows_ok;
            },
        }
        var live: std.ArrayList([]const u8) = .empty;
        for (self.execs.items) |e| if (e.turn != null) try live.append(a, e.turn_name);
        const now = loop_mod.nowMs();
        const qs = try a.alloc(metrics_mod.Collector.Queued, self.turnq.count());
        for (self.turnq.items.items, 0..) |q, i| qs[i] = .{ .name = q.payload.name, .age_ms = @intCast(@max(0, now - q.payload.since_ms)) };
        return self.metrics.build(a, .{
            .status = c.status,
            .rows = c.rows,
            .owners = c.owners,
            .visible = visible,
            .with_rows = with_rows,
            .scoped = scoped,
            .live = live.items,
            .queued = qs,
            .host = c.host,
            .now_wall_ms = loop_mod.wallMs(),
            .uptime_ms = @intCast(@max(0, now - self.started_ms)),
        });
    }

    /// The 200 response for an accepted scrape: cached for metrics_ttl_ms
    /// (every scraper in the window shares one render).
    fn scrapeResponse(self: *Server, authorized: bool) ?[]const u8 {
        const now = loop_mod.nowMs();
        if (self.mhttp.len > 0 and now - self.mhttp_at < self.opts.metrics_ttl_ms) return self.mhttp;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const snap = self.metricsSnapshot(a, .{ .http = .{ .authorized = authorized } }, true) catch |e| {
            self.log("metrics scrape: {s}", .{@errorName(e)});
            return null;
        };
        var body: std.Io.Writer.Allocating = .init(a);
        const per_instance = snap.rows.len > 0 or (authorized and self.opts.metrics_per_instance and self.opts.metrics_token != null);
        protocol.metrics.writePrometheus(&body.writer, &snap, per_instance) catch return null;
        const full = metrics_mod.httpResponse(a, "200 OK", "", body.written()) catch return null;
        const kept = self.gpa.dupe(u8, full) catch return null;
        self.gpa.free(self.mhttp);
        self.mhttp = kept;
        self.mhttp_at = now;
        return kept;
    }

    /// Drop the cached collection and scrape body (state changed).
    fn metricsDirty(self: *Server) void {
        self.mcache.at_ms = 0;
        self.mhttp_at = 0;
    }

    /// Count one answered scrape; false = over metrics_scrapes_per_s.
    fn scrapeAllowed(self: *Server) bool {
        const now = loop_mod.nowMs();
        if (now - self.mrate_start >= 1000) {
            self.mrate_start = now;
            self.mrate_n = 0;
        }
        if (self.mrate_n >= self.opts.metrics_scrapes_per_s) return false;
        self.mrate_n += 1;
        return true;
    }

    fn acceptMetrics(self: *Server) void {
        var n: usize = 0;
        while (n < 16) : (n += 1) {
            const r = linux.accept4(self.opts.metrics_fd, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return,
            }
            const fd: i32 = @intCast(r);
            // Full: reclaim the oldest slot still waiting for its request
            // head past mconn_idle_ms (an idle or slow client; a fresh one
            // is about to send it) before refusing a new one.
            if (self.mconns.items.len >= max_mconns) {
                var oldest: ?usize = null;
                const now_ms = loop_mod.nowMs();
                for (self.mconns.items, 0..) |m, i| if (m.out.len == 0 and m.in_len == 0 and now_ms - m.since_ms >= mconn_idle_ms) {
                    if (oldest == null or m.since_ms < self.mconns.items[oldest.?].since_ms) oldest = i;
                };
                if (oldest) |i| self.dropMConn(i);
            }
            if (self.mconns.items.len >= max_mconns) {
                const busy = "HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                _ = linux.sendto(fd, busy, busy.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
                _ = linux.close(fd);
                continue;
            }
            const m = self.gpa.create(MConn) catch {
                _ = linux.close(fd);
                continue;
            };
            m.* = .{ .id = self.newId(), .fd = fd, .since_ms = loop_mod.nowMs() };
            self.loop.add(fd, tagOf(.metrics_conn, m.id), false) catch {
                _ = linux.close(fd);
                self.gpa.destroy(m);
                continue;
            };
            self.mconns.append(self.gpa, m) catch {
                self.freeMConn(m);
                continue;
            };
        }
    }

    fn freeMConn(self: *Server, m: *MConn) void {
        self.loop.remove(m.fd);
        _ = linux.close(m.fd);
        self.gpa.free(m.out);
        self.gpa.destroy(m);
    }

    fn dropMConn(self: *Server, i: usize) void {
        self.freeMConn(self.mconns.swapRemove(i));
    }

    fn onMConn(self: *Server, i: usize, r: loop_mod.Ready) void {
        const m = self.mconns.items[i];
        if (m.out.len == 0) {
            if (!r.readable and r.hangup) return self.dropMConn(i);
            const k = linux.read(m.fd, m.in[m.in_len..].ptr, m.in.len - m.in_len);
            switch (linux.errno(k)) {
                .SUCCESS => {},
                .AGAIN, .INTR => return,
                else => return self.dropMConn(i),
            }
            if (k == 0) return self.dropMConn(i);
            m.in_len += k;
            const req = metrics_mod.parseHttp(m.in[0..m.in_len]);
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            const a = ar.allocator();
            const resp: []const u8 = switch (req) {
                .partial => return,
                .reject => |why| metrics_mod.httpResponse(a, why, "", "") catch return self.dropMConn(i),
                .metrics => |q| blk: {
                    const authorized = if (self.opts.metrics_token) |t| (q.auth != null and metrics_mod.tokenMatches(t, q.auth.?)) else false;
                    if (self.opts.metrics_token != null and !authorized)
                        break :blk metrics_mod.httpResponse(a, "401 Unauthorized", "WWW-Authenticate: Bearer realm=\"pelican\"\r\n", "") catch return self.dropMConn(i);
                    if (!self.scrapeAllowed())
                        break :blk metrics_mod.httpResponse(a, "429 Too Many Requests", "Retry-After: 1\r\n", "") catch return self.dropMConn(i);
                    const full = self.scrapeResponse(authorized) orelse
                        break :blk metrics_mod.httpResponse(a, "500 Internal Server Error", "", "") catch return self.dropMConn(i);
                    break :blk if (q.head) full[0 .. std.mem.indexOf(u8, full, "\r\n\r\n").? + 4] else full;
                },
            };
            m.out = self.gpa.dupe(u8, resp) catch return self.dropMConn(i);
            self.loop.modifyEx(m.fd, tagOf(.metrics_conn, m.id), false, true) catch return self.dropMConn(i);
        }
        while (m.sent < m.out.len) {
            const k = linux.sendto(m.fd, m.out[m.sent..].ptr, m.out.len - m.sent, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
            switch (linux.errno(k)) {
                .SUCCESS => m.sent += k,
                .AGAIN => return,
                .INTR => continue,
                else => return self.dropMConn(i),
            }
        }
        self.dropMConn(i);
    }

    fn expireMConns(self: *Server, now: i64) void {
        var i: usize = 0;
        while (i < self.mconns.items.len) {
            const m = self.mconns.items[i];
            const limit = if (m.out.len == 0) mconn_head_ms else mconn_timeout_ms;
            if (now - m.since_ms >= limit) self.dropMConn(i) else i += 1;
        }
    }

    fn reapClosed(self: *Server) void {
        while (true) {
            var it = self.conns.valueIterator();
            const victim = while (it.next()) |c| {
                if (c.*.closing and c.*.out.items.len == 0) break c.*;
            } else return;
            if (victim.http != null) apiLinger(victim.fd);
            self.drop(victim);
        }
    }

    /// Before an API connection closes: signal the end of our answer and
    /// discard what the peer already sent, so that closing with unread
    /// input does not turn into a reset that destroys the response (a 413
    /// for a body we never read).
    fn apiLinger(fd: i32) void {
        _ = linux.shutdown(fd, linux.SHUT.WR);
        var sink: [16 * 1024]u8 = undefined;
        var budget: usize = 4 << 20;
        while (budget > 0) {
            const r = linux.read(fd, &sink, sink.len);
            if (linux.errno(r) != .SUCCESS or r == 0) return;
            budget -|= r;
        }
    }

    /// Live buffered bytes across all connections.
    fn buffered(self: *Server) usize {
        var n: usize = 0;
        var it = self.conns.valueIterator();
        while (it.next()) |c| n += c.*.inbuf.pending() + c.*.out.items.len;
        // Slow turn clients' coalesced text (jf2-turn) shares the budget.
        for (self.execs.items) |e| n += e.coalesced.items.len;
        for (self.waiters.items) |w| if (w.backlog) |b| {
            n += b.coalesced.items.len;
        };
        return n;
    }

    fn expireBodies(self: *Server, now: i64) void {
        var it = self.conns.valueIterator();
        while (it.next()) |cp| {
            const c = cp.*;
            if (c.partial_since == 0 or c.closing or now - c.partial_since < self.opts.body_timeout_ms) continue;
            // A request buffered behind a deferred reply is not "partial":
            // it waits its turn, not the client (r215).
            if (self.deferredConn(c.id)) continue;
            const id: u64 = if (c.raw) |r| r.req_id else 0;
            self.log("client {d}: request not completed in {d} ms; closing", .{ c.id, self.opts.body_timeout_ms });
            self.sendError(c, id, protocol.code.timeout, "request line or raw body not completed in time; closing");
            c.partial_since = 0;
            c.closing = true;
            self.syncInterest(c);
        }
    }

    /// When `c` must be closed for idling or a missing handshake.
    fn connDeadline(self: *Server, c: *const Conn) i64 {
        if (c.closing) return if (c.closing_ms == 0) loop_mod.nowMs() else c.closing_ms +| self.opts.close_timeout_ms;
        if (c.http) |h| {
            // The whole request within request_timeout_ms of the connect
            // (slowloris); then, while it streams, no deadline of its own.
            if (h.state == .head or h.state == .body) return c.opened_ms +| api.request_timeout_ms;
            if (self.busyConn(c.id) or self.attachedConn(c.id)) return std.math.maxInt(i64);
            return c.last_input_ms +| self.idleMs();
        }
        if (!c.hello) return c.opened_ms +| self.opts.handshake_timeout_ms;
        // An attached terminal or process follower is a live session even
        // while nobody types and the process prints nothing (`pelican term`
        // was dropped after idle_connection_ms of quiet, mid agent turn).
        if (self.busyConn(c.id) or self.attachedConn(c.id)) return std.math.maxInt(i64);
        return c.last_input_ms +| self.idleMs();
    }

    fn attachedConn(self: *const Server, conn_id: u32) bool {
        for (self.attaches.items) |at| if (at.conn_id == conn_id) return true;
        return false;
    }

    /// True while `conn_id` has an await or exec streaming.
    fn busyConn(self: *Server, conn_id: u32) bool {
        if (self.deferredConn(conn_id)) return true;
        for (self.waiters.items) |w| if (w.conn_id == conn_id) return true;
        for (self.execs.items) |e| if (e.conn_id == conn_id) return true;
        // A turn waiting for an admission slot is in progress too.
        for (self.turnq.items.items) |q| if (q.payload.conn_id == conn_id or q.payload.reply_conn == conn_id) return true;
        return false;
    }

    fn expireConns(self: *Server, now: i64) void {
        // Closing conns: start their close clock, drop those past it.
        while (true) {
            var cit = self.conns.valueIterator();
            const stale = while (cit.next()) |cp| {
                const c = cp.*;
                if (!c.closing) continue;
                if (c.closing_ms == 0) c.closing_ms = now;
                if (now - c.closing_ms >= self.opts.close_timeout_ms) break c;
            } else break;
            self.log("client {d}: closing for {d} ms without taking its output; dropped", .{ stale.id, self.opts.close_timeout_ms });
            self.drop(stale);
        }
        var it = self.conns.valueIterator();
        while (it.next()) |cp| {
            const c = cp.*;
            if (c.closing) continue;
            if (now < self.connDeadline(c)) continue;
            if (c.http) |h| {
                self.log("client {d}: API request timed out ({s}); closing", .{ c.id, @tagName(h.state) });
                if (h.state == .head or h.state == .body)
                    self.httpFail(c, 408, protocol.code.timeout, "request not completed in time; closing")
                else
                    self.sendError(c, 0, protocol.code.timeout, "connection idle too long; closing");
                c.closing = true;
                self.syncInterest(c);
                continue;
            }
            if (!c.hello) {
                self.log("client {d}: no hello within {d} ms; closing", .{ c.id, self.opts.handshake_timeout_ms });
                self.sendError(c, 0, protocol.code.timeout, "handshake not completed in time; closing");
            } else {
                self.log("client {d}: idle for {d} ms; closing", .{ c.id, self.idleMs() });
                self.sendError(c, 0, protocol.code.timeout, "connection idle too long; closing");
            }
            c.closing = true;
            // Drop read interest now (level-triggered EOF would spin).
            self.syncInterest(c);
        }
    }

    fn onReadable(self: *Server, c: *Conn) void {
        var eof = false;
        var budget: usize = 4 * read_chunk;
        while (budget > 0 and !c.closing) {
            if (self.buffered() + read_chunk > self.opts.max_buffered) {
                self.log("client {d}: daemon buffer budget ({d} bytes) exhausted; closing", .{ c.id, self.opts.max_buffered });
                // Its unparsed input is dropped; only the error goes out.
                c.inbuf.deinit(self.gpa);
                c.inbuf = .{};
                self.sendError(c, if (c.raw) |r| r.req_id else 0, protocol.code.busy, "daemon is out of buffer space; retry later");
                c.closing = true;
                break;
            }
            const room = c.inbuf.writable(self.gpa, read_chunk) catch {
                c.closing = true;
                break;
            };
            const r = linux.read(c.fd, room.ptr, @min(room.len, read_chunk));
            switch (linux.errno(r)) {
                .SUCCESS => {},
                .INTR => continue,
                .AGAIN => break,
                else => {
                    eof = true;
                    break;
                },
            }
            if (r == 0) {
                eof = true;
                break;
            }
            c.inbuf.commit(r);
            c.last_input_ms = loop_mod.nowMs();
            budget -|= r;
            self.processInput(c);
        }
        self.processInput(c);
        if (c.inbuf.pending() == 0 and c.raw == null) {
            c.partial_since = 0;
            if (c.inbuf.buf.capacity > shrink_above) {
                c.inbuf.deinit(self.gpa);
                c.inbuf = .{};
            }
        } else if (c.partial_since == 0 and !self.deferredConn(c.id)) c.partial_since = loop_mod.nowMs();
        if (eof) {
            // Keep the conn while it has streaming requests or output pending.
            c.closing = true;
            if (c.out.items.len == 0) {
                self.drop(c);
                return;
            }
        }
        if (c.closing) self.syncInterest(c);
    }

    fn processInput(self: *Server, c: *Conn) void {
        if (c.http != null) return self.processHttp(c);
        while (!c.closing) {
            // A deferred reply pending: the next request waits (order kept).
            if (self.deferredConn(c.id)) return;
            if (c.raw) |raw| {
                const body = c.inbuf.takeRaw(raw.len) orelse return;
                c.raw = null;
                defer {
                    self.gpa.free(raw.name);
                    self.gpa.free(raw.path);
                }
                var ar = std.heap.ArenaAllocator.init(self.gpa);
                defer ar.deinit();
                c.partial_since = 0;
                if (raw.upload != 0) {
                    self.uploadChunk(c, ar.allocator(), raw.req_id, raw.upload, raw.upload_off, body);
                    continue;
                }
                self.finishWrite(c, ar.allocator(), raw.req_id, raw.name, raw.path, body, raw.opts);
                continue;
            }
            const line = c.inbuf.nextLine() catch {
                self.sendError(c, 0, protocol.code.line_too_long, "line exceeds the protocol max_line (1 MiB); send large data with write raw_len");
                c.closing = true;
                return;
            } orelse return;
            c.partial_since = 0;
            if (line.len == 0) continue;
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            self.onLine(c, ar.allocator(), line);
        }
    }

    fn onLine(self: *Server, c: *Conn, arena: std.mem.Allocator, line: []const u8) void {
        const d = protocol.decodeDetailed(arena, line) catch {
            self.sendError(c, 0, protocol.code.internal, "out of memory");
            return;
        };
        switch (d) {
            .fail => |f| {
                self.sendError(c, f.id, f.code, f.message);
                if (std.mem.eql(u8, f.code, protocol.code.version_mismatch)) c.closing = true;
            },
            .ok => |m| switch (m) {
                .request => |req| self.onRequest(c, arena, req),
                else => self.sendError(c, 0, protocol.code.bad_request, "clients send requests only"),
            },
        }
    }

    // ---- output ----

    fn queue(self: *Server, c: *Conn, msg: protocol.Message) void {
        // An API connection's answer is complete once its final message
        // went out; anything later (a stray event) is dropped.
        if (c.http) |h| if (h.state == .done) return;
        const mark = c.out.items.len;
        var aw: std.Io.Writer.Allocating = .fromArrayList(self.gpa, &c.out);
        protocol.encode(&aw.writer, msg) catch {
            c.out = aw.toArrayList();
            c.closing = true;
            return;
        };
        c.out = aw.toArrayList();
        self.httpFrame(c, mark);
        self.queued(c);
    }

    /// p6-api: turn the protocol line appended at `mark` into HTTP.
    fn httpFrame(self: *Server, c: *Conn, mark: usize) void {
        const h = c.http orelse return;
        const final = api.frameTail(h, self.gpa, &c.out, mark) catch {
            c.out.shrinkRetainingCapacity(mark);
            c.closing = true;
            return;
        };
        if (final) c.closing = true;
    }

    /// `line`: an encoded message whose id is 0 (`{"v":1,"id":0,...`),
    /// queued with `id` in its place.
    fn queueWithId(self: *Server, c: *Conn, line: []const u8, id: u64) void {
        if (c.http) |h| if (h.state == .done) return;
        const mark = c.out.items.len;
        const head = std.fmt.comptimePrint("{{\"v\":{d},\"id\":", .{protocol.version});
        std.debug.assert(std.mem.startsWith(u8, line, head ++ "0"));
        var num: [20]u8 = undefined;
        const ids = std.fmt.bufPrint(&num, "{d}", .{id}) catch unreachable;
        const tail = line[head.len + 1 ..];
        c.out.ensureUnusedCapacity(self.gpa, head.len + ids.len + tail.len) catch {
            c.closing = true;
            return;
        };
        c.out.appendSliceAssumeCapacity(head);
        c.out.appendSliceAssumeCapacity(ids);
        c.out.appendSliceAssumeCapacity(tail);
        self.httpFrame(c, mark);
        self.queued(c);
    }

    fn queued(self: *Server, c: *Conn) void {
        self.flush(c);
        // Caps apply to what is left after a flush attempt, so one large
        // message to a reader that keeps up is fine.
        if (c.out.items.len > self.opts.max_out or (c.out.items.len > 0 and self.buffered() > self.opts.max_buffered)) {
            // A running turn is never cancelled because its client is slow:
            // its own events are dropped/coalesced upstream (sendTurnEvents)
            // and other output to it is skipped (deliver).
            if (self.hostsTurn(c.id)) return;
            self.log("dropping slow client {d} ({d} bytes queued)", .{ c.id, c.out.items.len });
            c.out.clearAndFree(self.gpa);
            c.closing = true;
            return;
        }
        if (c.out.items.len == 0 and c.out.capacity > shrink_above) c.out.clearAndFree(self.gpa);
    }

    fn hostsTurn(self: *const Server, conn_id: u32) bool {
        for (self.execs.items) |e| if (e.turn != null and e.conn_id == conn_id) return true;
        return false;
    }

    fn flush(self: *Server, c: *Conn) void {
        var off: usize = 0;
        while (off < c.out.items.len) {
            const rest = c.out.items[off..];
            const r = linux.sendto(c.fd, rest.ptr, rest.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
            switch (linux.errno(r)) {
                .SUCCESS => off += r,
                .INTR => continue,
                .AGAIN => break,
                else => {
                    c.out.clearRetainingCapacity();
                    c.closing = true;
                    return;
                },
            }
        }
        if (off > 0) {
            const left = c.out.items.len - off;
            std.mem.copyForwards(u8, c.out.items[0..left], c.out.items[off..]);
            c.out.items.len = left;
        }
        self.syncInterest(c);
    }

    /// Register what `c` waits for: output while it has some; input only
    /// until it is closing (terminal drain: nothing more is read).
    fn syncInterest(self: *Server, c: *Conn) void {
        const want = c.out.items.len > 0;
        const read = !c.closing;
        if (want != c.want_write or read != c.want_read) {
            self.loop.modifyEx(c.fd, tagOf(.conn, c.id), read, want) catch {};
            c.want_write = want;
            c.want_read = read;
        }
    }

    fn sendError(self: *Server, c: *Conn, id: u64, code: []const u8, message: []const u8) void {
        self.queue(c, .{ .response = .{ .id = id, .@"error" = .{ .code = code, .message = message } } });
    }

    fn sendResult(self: *Server, c: *Conn, id: u64, result: std.json.Value) void {
        self.queue(c, .{ .response = .{ .id = id, .result = result } });
    }

    fn sendFail(self: *Server, c: *Conn, id: u64, f: be.ErrorBody) void {
        self.sendError(c, id, f.code, f.message);
    }

    // ---- requests ----

    fn onRequest(self: *Server, c: *Conn, arena: std.mem.Allocator, req: protocol.Request) void {
        self.onRequestFramed(c, arena, req);
        // A write that announced a raw body (any raw_len) but was answered
        // without entering body mode: its body bytes would be read as
        // frames. Closed instead (the error was sent first).
        if ((req.method == .write or req.method == .upload_raw) and c.raw == null and !c.closing) {
            const rl = protocol.getField(req.params, "raw_len");
            if (rl != null and rl.? != .null) {
                self.log("client {d}: raw write {d} refused before its body; closing", .{ c.id, req.id });
                c.closing = true;
            }
        }
    }

    fn onRequestFramed(self: *Server, c: *Conn, arena: std.mem.Allocator, req: protocol.Request) void {
        if (!c.hello and req.method != .hello) {
            self.sendError(c, req.id, protocol.code.handshake_required, "send a hello request with your protocol version first");
            return;
        }
        if (self.stopping) {
            self.sendError(c, req.id, protocol.code.shutting_down, "daemon is shutting down");
            return;
        }
        if (self.inFlight(c.id, req.id)) {
            // Answering on that id would mix two streams: a protocol
            // violation, reported at connection level (id 0), then closed.
            const msg = std.fmt.allocPrint(arena, "request id {d} is already in flight on this connection; closing", .{req.id}) catch "duplicate request id; closing";
            self.log("client {d}: duplicate in-flight id {d}; closing", .{ c.id, req.id });
            self.sendError(c, 0, protocol.code.bad_request, msg);
            c.closing = true;
            return;
        }
        self.serve(c, arena, req) catch {
            self.sendError(c, req.id, protocol.code.internal, "out of memory");
        };
    }

    /// True if `id` names an await or exec still streaming on `conn_id`.
    fn inFlight(self: *Server, conn_id: u32, id: u64) bool {
        for (self.waiters.items) |w| if (w.conn_id == conn_id and w.req_id == id) return true;
        for (self.execs.items) |e| if (e.conn_id == conn_id and e.req_id == id) return true;
        return false;
    }

    fn countFor(self: *Server, conn_id: u32) struct { waiters: usize, execs: usize } {
        var w: usize = 0;
        var e: usize = 0;
        for (self.waiters.items) |x| w += @intFromBool(x.conn_id == conn_id);
        for (self.execs.items) |x| e += @intFromBool(x.conn_id == conn_id);
        return .{ .waiters = w, .execs = e };
    }

    /// `checkpoint` (create/list/rm), `restore`, `fork` (card d5-fork).
    /// The owner check on `name` is done; a fork's new instance belongs to
    /// the caller.
    fn serveSnapshot(self: *Server, c: *Conn, a: std.mem.Allocator, req: protocol.Request, name: []const u8) error{OutOfMemory}!void {
        const p = req.params;
        const f = self.backend.vt.snapshot orelse return self.sendError(c, req.id, protocol.code.not_implemented, "checkpoints are not supported by this backend");
        const op: be.SnapshotOp = switch (req.method) {
            .restore => .restore,
            .fork => .fork,
            else => blk: {
                const s = protocol.getStr(p, "op") orelse break :blk .create;
                if (std.mem.eql(u8, s, "create")) break :blk .create;
                if (std.mem.eql(u8, s, "list")) break :blk .list;
                if (std.mem.eql(u8, s, "rm")) break :blk .rm;
                if (std.mem.eql(u8, s, "export")) break :blk .@"export";
                if (std.mem.eql(u8, s, "import")) break :blk .import;
                return self.sendError(c, req.id, protocol.code.bad_params, "params.op must be create, list, rm, export or import");
            },
        };
        const ck = protocol.getStr(p, "checkpoint");
        if ((op == .restore or op == .rm or op == .@"export" or op == .import) and ck == null) return self.sendError(c, req.id, protocol.code.bad_params, "params.checkpoint (checkpoint name) is required");
        const new_name = protocol.getStr(p, "new");
        if (op == .fork and new_name == null) return self.sendError(c, req.id, protocol.code.bad_params, "params.new (the new instance's name) is required");
        // Restore stops the instance: its queued turns are dropped.
        defer if (op == .restore and self.turnq.count() > 0) {
            self.turnq_sweep = true;
            self.turnq_dirty = true;
        };
        const token: u64 = if (op == .@"export" or op == .import) self.newToken() else 0;
        switch (f(self.backend.ptr, a, .{ .op = op, .name = name, .checkpoint = ck, .new_name = new_name, .caller = .{ .uid = c.uid, .gid = c.gid }, .token = token })) {
            .fail => |e| if (be.isDeferred(e)) self.waitDeferred(c, req.id, token) else self.sendFail(c, req.id, e),
            .ok => |v| self.sendResult(c, req.id, v),
        }
    }

    // ---- p6-store: deferred replies ----

    fn newToken(self: *Server) u64 {
        const t = self.next_token;
        self.next_token +%= 1;
        if (self.next_token == 0) self.next_token = 1;
        return t;
    }

    fn deferredConn(self: *const Server, conn_id: u32) bool {
        for (self.deferreds.items) |d| if (d.conn_id == conn_id) return true;
        return false;
    }

    /// The op runs on a backend worker: the reply goes out when it is done
    /// (answerDeferred); the connection reads no further request meanwhile.
    fn waitDeferred(self: *Server, c: *Conn, req_id: u64, token: u64) void {
        self.deferreds.append(self.gpa, .{ .token = token, .conn_id = c.id, .req_id = req_id }) catch {
            // The op still runs; this client gets an error, not its reply.
            return self.sendError(c, req_id, protocol.code.internal, "out of memory (deferred reply); the operation goes on in the background");
        };
        // No partial-body timer while the reply is pending: whatever is
        // buffered behind it waits for its turn (r215).
        c.partial_since = 0;
    }

    /// The backend's deferred fd turned readable: send the finished replies
    /// (to the connections still open), then serve the requests they held.
    fn answerDeferred(self: *Server) void {
        const f = self.backend.vt.deferred_take orelse return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const done = f(self.backend.ptr, a);
        for (done) |d| {
            const i = for (self.deferreds.items, 0..) |w, k| {
                if (w.token == d.token) break k;
            } else continue;
            const w = self.deferreds.swapRemove(i);
            self.metricsDirty();
            const c = self.conns.get(w.conn_id) orelse continue;
            switch (d.result) {
                .ok => |v| self.sendResult(c, w.req_id, v),
                .fail => |e| self.sendFail(c, w.req_id, e),
            }
            if (!c.closing and c.http == null and c.inbuf.pending() > 0) {
                self.processInput(c);
                // What is still unparsed now starts its timer (a new
                // deferred reply, if any, keeps it stopped).
                if (c.inbuf.pending() == 0 and c.raw == null) c.partial_since = 0 else if (c.partial_since == 0 and !self.deferredConn(c.id)) c.partial_since = loop_mod.nowMs();
            }
        }
        self.drainBackend(a);
    }

    fn requireName(self: *Server, c: *Conn, req: protocol.Request) ?[]const u8 {
        const n = protocol.getStr(req.params, "name") orelse {
            self.sendError(c, req.id, protocol.code.bad_params, "params.name (instance name) is required");
            return null;
        };
        return n;
    }

    fn serve(self: *Server, c: *Conn, a: std.mem.Allocator, req: protocol.Request) error{OutOfMemory}!void {
        const p = req.params;
        // A typed field present with the wrong type is an error, never a
        // default (a string timeout_ms would otherwise wait forever).
        if (try protocol.checkParams(a, req.method, p)) |why| return self.sendError(c, req.id, protocol.code.bad_params, why);
        // Anything that may change the instance set or their state: the
        // next metrics answer collects afresh (the cache is for storms of
        // reads, never a stale answer after one's own change).
        switch (req.method) {
            .hello, .ping, .status, .list, .metrics, .await, .read => {},
            else => self.metricsDirty(),
        }
        // The one network check of a peck, for `open`, `put`, `get`, `live`
        // and `allow` alike: each of them runs something in it or widens it.
        // Someone else's instance falls through to the ownership refusal.
        const peck_key: ?[]const u8 = switch (req.method) {
            .exec, .turn => "name",
            .proc_start, .peck_allow => "instance",
            else => null,
        };
        if (peck_key) |key| if (protocol.getStr(p, key)) |name| if (self.backend.vt.peck_refusal) |f| if (self.mayTouch(c, name)) {
            if (f(self.backend.ptr, a, name)) |why| return self.sendError(c, req.id, protocol.code.invalid_state, why);
        };
        switch (req.method) {
            .hello => {
                const want = protocol.getU64(p, "version") orelse protocol.version;
                if (want != protocol.version) {
                    self.sendError(c, req.id, protocol.code.version_mismatch, try std.fmt.allocPrint(a, "client speaks protocol v{d}, daemon speaks v{d}; use matching pelican client and daemon versions", .{ want, protocol.version }));
                    c.closing = true;
                    return;
                }
                c.hello = true;
                const ll = self.limits();
                const l = ll.l;
                // Per-connection asks (ADR 0002): min(asked, ceiling);
                // omitted = the v0.2 value.
                const ask = protocol.getField(p, "limits");
                const ask_obj: ?std.json.Value = if (ask != null and ask.? == .object) ask else null;
                c.max_execs = @intCast(upload.clamp(protocol.getU64(ask_obj, "max_execs"), 16, self.execCeiling()));
                c.turn_timeout_ms = upload.clamp(protocol.getU64(ask_obj, "turn_timeout_ms"), ll.turn_timeout_ms, l.max_turn_timeout_ms);
                if (protocol.getStr(ask_obj, "on_disconnect")) |od| c.on_disconnect = std.meta.stringToEnum(@import("../config/root.zig").OnDisconnect, od);
                var o = Obj.init(a);
                try o.str(a, "server", "pelican " ++ cli_version);
                try o.int(a, "version", protocol.version);
                try o.int(a, "max_line", protocol.max_line);
                try o.int(a, "max_data", protocol.max_data);
                try o.int(a, "max_raw", l.max_raw_write);
                // A v0.2 client (no features/limits in its hello) gets the
                // v0.2 reply: its CLI parses it in a 4 KiB buffer.
                if (protocol.getField(p, "features") == null and ask_obj == null) return self.sendResult(c, req.id, o.value());
                var fa = std.json.Array.init(a);
                for (protocol.features) |f| try fa.append(.{ .string = f });
                try o.put(a, "features", .{ .array = fa });
                var lo = Obj.init(a);
                try lo.int(a, "max_execs", c.max_execs);
                try lo.int(a, "max_execs_ceiling", self.execCeiling());
                try lo.int(a, "max_prompt", l.max_prompt);
                try lo.int(a, "max_prompt_upload", l.max_prompt_upload);
                try lo.int(a, "max_raw_write", l.max_raw_write);
                try lo.int(a, "max_upload", l.max_upload);
                try lo.int(a, "max_uploads", l.max_uploads);
                try lo.int(a, "upload_resume_ms", l.upload_resume_ms);
                try lo.int(a, "turn_timeout_ms", c.turn_timeout_ms);
                try lo.int(a, "max_turn_timeout_ms", l.max_turn_timeout_ms);
                try lo.str(a, "on_disconnect", @tagName(c.on_disconnect orelse l.on_disconnect));
                try lo.int(a, "proc_ring", l.proc_ring);
                try lo.int(a, "max_durable_procs", l.max_durable_procs);
                try lo.boolean(a, "auto_wake", l.auto_wake);
                try o.put(a, "limits", lo.value());
                self.sendResult(c, req.id, o.value());
            },
            .ping => {
                var o = Obj.init(a);
                try o.boolean(a, "pong", true);
                try o.int(a, "uptime_ms", loop_mod.nowMs() - self.started_ms);
                self.sendResult(c, req.id, o.value());
            },
            .shutdown => {
                if (!self.requireAdmin(c, req.id, "shutdown")) return;
                var o = Obj.init(a);
                try o.boolean(a, "stopping", true);
                self.sendResult(c, req.id, o.value());
                self.log("shutdown requested by client", .{});
                self.stopping = true;
            },
            .status => switch (self.backend.status(a)) {
                .fail => |f| self.sendFail(c, req.id, f),
                .ok => |s| {
                    var d = Obj.init(a);
                    try d.int(a, "pid", linux.getpid());
                    try d.str(a, "version", cli_version);
                    try d.int(a, "uptime_ms", loop_mod.nowMs() - self.started_ms);
                    try d.str(a, "socket", self.opts.socket_path);
                    try d.int(a, "connections", self.conns.count());
                    try d.int(a, "waiters", self.waiters.items.len);
                    var o = Obj.init(a);
                    try o.put(a, "daemon", d.value());
                    try o.str(a, "mode", s.mode);
                    try o.str(a, "rung", s.rung);
                    try o.int(a, "budget", s.budget);
                    try o.int(a, "used", s.used);
                    try o.int(a, "active", s.active);
                    try o.int(a, "total", s.total);
                    try o.str(a, "data_dir", s.data_dir);
                    if (s.config_path.len > 0) try o.str(a, "config_path", s.config_path);
                    var deg = std.json.Array.init(a);
                    for (s.degraded) |x| try deg.append(.{ .string = x });
                    try o.put(a, "degraded", .{ .array = deg });
                    var lo = Obj.init(a);
                    try lo.put(a, "ok", .{ .bool = s.launch_refused.len == 0 });
                    if (s.launch_refused.len > 0) try lo.str(a, "reason", s.launch_refused);
                    try o.put(a, "launch", lo.value());
                    var det = std.json.Array.init(a);
                    for (s.details) |x| try det.append(.{ .string = x });
                    // Queued names: only those this caller may touch.
                    var nq: usize = 0;
                    for (s.queued) |q| if (self.mayTouch(c, q.name)) {
                        nq += 1;
                    };
                    try det.append(.{ .string = try std.fmt.allocPrint(a, "queue: {d}", .{nq}) });
                    for (s.queued) |q| if (self.mayTouch(c, q.name))
                        try det.append(.{ .string = try std.fmt.allocPrint(a, "  queued {s} ({s})", .{ q.name, q.reason }) });
                    if (s.turns) |t| {
                        const ntq = self.turnq.count();
                        try det.append(.{ .string = try std.fmt.allocPrint(a, "turns: live {d}/{d} (auto: memory {d}, cpu {d}; binding {s}), queued {d} (max {d})", .{ t.live, t.limit, t.k_mem, t.k_cpu, t.binding, ntq, t.max_queued }) });
                        try det.append(.{ .string = try std.fmt.allocPrint(a, "turns: learned from {d} turns: c_turn {d}.{d:0>1} CPU-s, m_live {d} MiB, T_turn {d}.{d:0>1} s; {d:.2} CPUs", .{ t.learned, t.c_turn_ms / 1000, t.c_turn_ms % 1000 / 100, t.m_live >> 20, t.t_turn_ms / 1000, t.t_turn_ms % 1000 / 100, t.cpus }) });
                        try det.append(.{ .string = try std.fmt.allocPrint(a, "turns: psi full avg10 cpu {d:.2}% (max {d:.0}), memory {d:.2}% (max {d:.0}); gate: {s}", .{ t.cpu_psi, t.cpu_pressure_max, t.mem_psi, t.memory_pressure_max, t.gate }) });
                        var to = Obj.init(a);
                        try to.int(a, "live", t.live);
                        try to.int(a, "limit", t.limit);
                        try to.int(a, "queued", ntq);
                        try to.int(a, "max_queued", t.max_queued);
                        try to.int(a, "k_memory", t.k_mem);
                        try to.int(a, "k_cpu", t.k_cpu);
                        try to.str(a, "binding", t.binding);
                        try to.int(a, "m_live", t.m_live);
                        try to.int(a, "c_turn_ms", t.c_turn_ms);
                        try to.int(a, "t_turn_ms", t.t_turn_ms);
                        try to.int(a, "learned_turns", t.learned);
                        try to.put(a, "cpus", .{ .float = t.cpus });
                        try to.put(a, "cpu_psi", if (std.math.isNan(t.cpu_psi)) .null else .{ .float = t.cpu_psi });
                        try to.put(a, "memory_psi", if (std.math.isNan(t.mem_psi)) .null else .{ .float = t.mem_psi });
                        try to.str(a, "gate", t.gate);
                        try o.put(a, "turns", to.value());
                    }
                    if (s.scheduler) |sc| try schedStatus(a, &o, &det, sc);
                    if (s.gc) |g| {
                        var go = Obj.init(a);
                        try go.int(a, "last_ms", @as(u64, @intCast(@max(g.last_ms, 0))));
                        try go.int(a, "last_files", g.last_files);
                        try go.int(a, "last_bytes", g.last_bytes);
                        try go.boolean(a, "last_dry_run", g.last_dry_run);
                        try go.int(a, "files_total", g.files_total);
                        try go.int(a, "bytes_total", g.bytes_total);
                        try o.put(a, "gc", go.value());
                    }
                    try o.put(a, "details", .{ .array = det });
                    var fa = std.json.Array.init(a);
                    for (protocol.features) |f| try fa.append(.{ .string = f });
                    try o.put(a, "features", .{ .array = fa });
                    try o.put(a, "limits", try self.limitsJson(a));
                    self.sendResult(c, req.id, o.value());
                },
            },
            .metrics => {
                const snap = self.metricsSnapshot(a, .{ .conn = c }, protocol.getBool(p, "rows") orelse true) catch |e|
                    return self.sendError(c, req.id, protocol.code.internal, try std.fmt.allocPrint(a, "metrics: {s}", .{@errorName(e)}));
                self.sendResult(c, req.id, try protocol.metrics.toJson(a, &snap));
            },
            .list => switch (self.backend.list(a)) {
                .fail => |f| self.sendFail(c, req.id, f),
                .ok => |rows| {
                    var arr = std.json.Array.init(a);
                    // Non-admins see only their own instances.
                    for (rows) |r| if (self.mayTouch(c, r.name)) {
                        var rr = r;
                        if (std.mem.eql(u8, rr.agent_turn, "idle") and self.turnQueuedFor(rr.name)) rr.agent_turn = "queued";
                        var row = try rowJson(a, rr);
                        if (rr.agent.len > 0) if (self.last_results.getPtr(rr.name)) |lr|
                            try row.object.put(a, "last_result", try lastResultJson(a, lr));
                        try arr.append(row);
                    };
                    var o = Obj.init(a);
                    try o.put(a, "instances", .{ .array = arr });
                    self.sendResult(c, req.id, o.value());
                },
            },
            .config_reload => if (self.requireAdmin(c, req.id, "config_reload")) switch (self.backend.reload(a)) {
                .fail => |f| self.sendFail(c, req.id, f),
                .ok => |note| {
                    self.reloadApiTokens(a, c);
                    var o = Obj.init(a);
                    try o.boolean(a, "reloaded", true);
                    if (note.len > 0) try o.str(a, "note", note);
                    self.sendResult(c, req.id, o.value());
                },
            },
            .spawn => {
                const name = self.requireName(c, req) orelse return;
                const argv = (try protocol.getStrArray(a, p, "argv")) orelse &.{};
                const cw = protocol.getU64(p, "cpu_weight");
                if (cw) |w| if (w < 1 or w > 10000) return self.sendError(c, req.id, protocol.code.bad_params, "cpu_weight must be 1..10000");
                const spec: be.SpawnSpec = .{
                    .name = name,
                    .image = protocol.getStr(p, "image") orelse "",
                    .memory_max = protocol.getU64(p, "memory_max"),
                    .cpu_weight = if (cw) |w| @intCast(w) else null,
                    .argv = argv,
                    .profile = protocol.getStr(p, "profile"),
                    .network = protocol.getStr(p, "network"),
                    .lifecycle = protocol.getStr(p, "lifecycle"),
                    .project = protocol.getStr(p, "project"),
                    .caller = .{ .uid = c.uid, .gid = c.gid },
                    .agent = if (protocol.getStr(p, "agent")) |k| .{
                        .kind = k,
                        .model = protocol.getStr(p, "model"),
                        .tools = try protocol.getStrArray(a, p, "tools"),
                        .mcp = try protocol.getStrArray(a, p, "mcp"),
                        .hooks = protocol.getStr(p, "hooks"),
                        .settings = protocol.getStr(p, "settings"),
                    } else null,
                    .session = protocol.getStr(p, "session"),
                };
                switch (self.backend.spawn(a, spec)) {
                    .fail => |f| self.sendFail(c, req.id, f),
                    .ok => |row| {
                        self.forgetLastResult(name);
                        self.sendResult(c, req.id, try rowJson(a, row));
                    },
                }
            },
            .restore, .fork => {
                const name = self.requireName(c, req) orelse return;
                if (!self.requireOwner(c, req.id, name)) return;
                return self.serveSnapshot(c, a, req, name);
            },
            .checkpoint, .hibernate, .@"resume", .destroy => {
                const name = self.requireName(c, req) orelse return;
                if (!self.requireOwner(c, req.id, name)) return;
                if (req.method == .checkpoint and self.backend.vt.snapshot != null) return self.serveSnapshot(c, a, req, name);
                const op: be.Lifecycle = switch (req.method) {
                    .checkpoint => .checkpoint,
                    .hibernate => .hibernate,
                    .@"resume" => .@"resume",
                    else => .destroy,
                };
                // Destroy / hibernate drop the instance's queued turns.
                defer if (self.turnq.count() > 0) {
                    self.turnq_sweep = true;
                    self.turnq_dirty = true;
                };
                if (op == .@"resume") if (self.backend.vt.resume_async) |ra| {
                    // p6-store: a download from the storage backend runs on a
                    // worker; the reply waits for it (deferred).
                    const token = self.newToken();
                    switch (ra(self.backend.ptr, a, name, token)) {
                        .fail => |f| if (be.isDeferred(f)) self.waitDeferred(c, req.id, token) else self.sendFail(c, req.id, f),
                        .ok => |v| self.sendResult(c, req.id, v),
                    }
                    return;
                };
                switch (self.backend.lifecycle(a, name, op)) {
                    .fail => |f| self.sendFail(c, req.id, f),
                    .ok => |state| {
                        // Queued turns of a hibernated or destroyed instance
                        // are refused now, before a pipelined resume (same
                        // read) could make them look valid again.
                        if (op == .hibernate or op == .destroy) {
                            self.dropQueuedFor(a, name, if (op == .hibernate) "hibernated" else "destroyed");
                            self.sweepQueuedTurns();
                        }
                        if (op == .destroy) self.forgetLastResult(name);
                        if (op == .destroy or op == .hibernate) self.retireAttaches(a, name, if (op == .destroy) "destroyed" else "hibernated");
                        var o = Obj.init(a);
                        try o.str(a, "name", name);
                        try o.str(a, "state", state);
                        if (op == .@"resume") if (self.backend.vt.has_program) |f| if (f(self.backend.ptr, name)) |hp| try o.boolean(a, "has_program", hp);
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .read => {
                const name = self.requireName(c, req) orelse return;
                if (!self.requireOwner(c, req.id, name)) return;
                const path = protocol.getStr(p, "path") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.path is required");
                const offset = protocol.getU64(p, "offset") orelse 0;
                const len = @min(protocol.getU64(p, "length") orelse protocol.max_data, protocol.max_data);
                switch (self.backend.read(a, name, path, offset, @intCast(len))) {
                    .fail => |f| self.sendFail(c, req.id, f),
                    .ok => |r| {
                        var o = Obj.init(a);
                        try o.str(a, "data", try protocol.encodeBase64(a, r.data));
                        try o.int(a, "offset", offset);
                        try o.int(a, "length", r.data.len);
                        try o.int(a, "size", r.size);
                        try o.boolean(a, "eof", r.eof);
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .write => {
                const name = self.requireName(c, req) orelse return;
                const path = protocol.getStr(p, "path") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.path is required");
                const wopts: be.WriteOpts = .{ .append = protocol.getBool(p, "append") orelse false, .home = protocol.getBool(p, "home") orelse false };
                if (protocol.getU64(p, "raw_len")) |n| {
                    const max_raw = self.limits().l.max_raw_write;
                    if (n > max_raw) {
                        // Cannot skip the body safely: answer and close.
                        self.sendError(c, req.id, protocol.code.too_large, try std.fmt.allocPrint(a, "raw_len {d} exceeds max_raw ({d} bytes, limits.max_raw_write); send larger files with a streamed upload (upload.begin)", .{ n, max_raw }));
                        c.closing = true;
                        return;
                    }
                    const raw_name = try self.gpa.dupe(u8, name);
                    errdefer self.gpa.free(raw_name);
                    c.raw = .{
                        .req_id = req.id,
                        .name = raw_name,
                        .path = try self.gpa.dupe(u8, path),
                        .len = @intCast(n),
                        .opts = wopts,
                    };
                    return;
                }
                const b64 = protocol.getStr(p, "data") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.data (base64) or params.raw_len is required");
                const data = protocol.decodeBase64(a, b64) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return self.sendError(c, req.id, protocol.code.bad_params, "params.data is not valid base64"),
                };
                self.finishWrite(c, a, req.id, name, path, data, wopts);
            },
            .emit => {
                const topic = protocol.getStr(p, "topic") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.topic is required");
                if (!protocol.validTopic(topic, false)) return self.sendError(c, req.id, protocol.code.bad_params, "topic must be 1..127 chars of [A-Za-z0-9._-]");
                // Reserved namespaces carry daemon events; clients may await
                // them but never forge them.
                if (std.mem.startsWith(u8, topic, "pelican.") or std.mem.startsWith(u8, topic, "instance.") or std.mem.startsWith(u8, topic, "host.storage"))
                    return self.sendError(c, req.id, protocol.code.permission_denied, "topics under pelican.*, instance.* and host.storage* are reserved for the daemon");
                // Lifecycle events (`<id>.completed`, `<id>.failed`) come only
                // from the daemon: a forged one would wake awaiters and fire
                // actions. The backend also refuses any `<id>.*` of an
                // existing instance.
                if (protocol.isLifecycleTopic(topic))
                    return self.sendError(c, req.id, protocol.code.permission_denied, try std.fmt.allocPrint(a, "'{s}' is a lifecycle topic; only the daemon publishes <instance>.completed/.failed", .{topic}));
                if (protocol.isDaemonTopic(topic))
                    return self.sendError(c, req.id, protocol.code.permission_denied, try std.fmt.allocPrint(a, "'{s}' is a daemon topic; only the daemon publishes <instance>.agent.* and <instance>.turn.*", .{topic}));
                // The source is who sent it, not what the client claims: a
                // client-supplied params.source is ignored (not rejected, so
                // older clients keep working).
                const source = try std.fmt.allocPrint(a, "uid:{d}", .{c.uid});
                const payload = protocol.getField(p, "payload");
                switch (self.backend.emit(a, .{ .uid = c.uid, .gid = c.gid }, topic, source, payload)) {
                    .fail => |f| self.sendFail(c, req.id, f),
                    .ok => |r| {
                        const seq = if (r.seq != 0) self.noteSeq(r.seq) else self.nextSeq() orelse
                            return self.sendError(c, req.id, protocol.code.internal, "no event seq could be allocated (the journal's seq floor cannot be written); the event was not delivered");
                        // A client event is visible to its emitter and admins.
                        // Scoped (another owner's instance namespace): the
                        // publisher alone, admins excluded.
                        const delivered = self.deliver(topic, source, seq, payload, c.uid, !r.scoped);
                        // `durable` means fsynced: a journaled event not
                        // fsynced yet waits for the group commit.
                        if (r.pending and self.backend.vt.flush != null) {
                            try self.pending_emits.append(self.gpa, .{
                                .conn_id = c.id,
                                .req_id = req.id,
                                .seq = seq,
                                .delivered = @intCast(@min(delivered, std.math.maxInt(u32))),
                                .actions = r.actions,
                                .deadline = loop_mod.nowMs() + emit_durable_wait_ms,
                            });
                            self.answerEmits(false);
                        } else self.sendEmit(c, req.id, seq, r.durable, delivered, r.actions);
                    },
                }
            },
            .await => {
                const topic = protocol.getStr(p, "topic") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.topic is required");
                if (!protocol.validTopic(topic, true)) return self.sendError(c, req.id, protocol.code.bad_params, "topic must be 1..127 chars of [A-Za-z0-9._-], optional trailing *");
                const timeout = protocol.getU64(p, "timeout_ms");
                const count = protocol.getU64(p, "count") orelse 1;
                if (self.countFor(c.id).waiters >= self.opts.max_waiters_per_conn)
                    return self.sendError(c, req.id, protocol.code.limit_reached, try std.fmt.allocPrint(a, "too many open awaits on this connection (max {d})", .{self.opts.max_waiters_per_conn}));
                if (self.waiters.items.len >= self.opts.max_waiters)
                    return self.sendError(c, req.id, protocol.code.busy, try std.fmt.allocPrint(a, "daemon has too many open awaits (max {d}); retry later", .{self.opts.max_waiters}));
                try self.waiters.append(self.gpa, .{
                    .conn_id = c.id,
                    .req_id = req.id,
                    .uid = c.uid,
                    .admin = self.isAdmin(c),
                    .pattern = try self.gpa.dupe(u8, topic),
                    .deadline = if (timeout) |t| loop_mod.nowMs() +| @as(i64, @intCast(@min(t, 365 * 24 * 3600 * 1000))) else std.math.maxInt(i64),
                    .remaining = @intCast(@min(count, std.math.maxInt(u32))),
                });
            },
            .exec => {
                const name = self.requireName(c, req) orelse return;
                if (!self.requireOwner(c, req.id, name)) return;
                const argv = (try protocol.getStrArray(a, p, "argv")) orelse &.{};
                if (argv.len == 0) return self.sendError(c, req.id, protocol.code.bad_params, "params.argv must be a non-empty array of strings");
                const detach = protocol.getBool(p, "detach") orelse false;
                const pname = protocol.getStr(p, "proc");
                if (!detach and self.countFor(c.id).execs >= self.maxExecs(c))
                    return self.sendError(c, req.id, protocol.code.limit_reached, try std.fmt.allocPrint(a, "too many running execs on this connection (max {d}; ask up to limits.max_execs_per_connection = {d} in hello.limits.max_execs)", .{ self.maxExecs(c), self.execCeiling() }));
                if (pname) |n| if (!validProcName(n)) return self.sendError(c, req.id, protocol.code.bad_params, "params.proc must be 1..64 chars of [A-Za-z0-9._-], not starting with '-' or '.'");
                // proc.attach takes a durable exec first: it may not take a
                // live Claude's name.
                if (pname) |n| if (std.mem.eql(u8, n, interactive.proc_name)) if (self.backend.vt.proc_agent_live) |live| if (live(self.backend.ptr, name))
                    return self.sendError(c, req.id, protocol.code.exists, "the name 'claude' is taken by the live Claude of this instance");
                if (detach or pname != null) if (try self.durableRefusal(a, name, pname)) |why| return self.sendError(c, req.id, why.code, why.message);
                if (!try self.wakeFor(c, a, req.id, name, protocol.getBool(p, "wake"))) return;
                switch (self.backend.exec(a, .{ .uid = c.uid, .gid = c.gid }, name, argv)) {
                    .fail => |f| self.sendFail(c, req.id, f),
                    .ok => |h| {
                        const before = self.execs.items.len;
                        self.startExecFor(if (detach) 0 else c.id, c, req.id, h);
                        if (self.execs.items.len > before) {
                            const e = self.execs.items[self.execs.items.len - 1];
                            e.inst = self.gpa.dupe(u8, name) catch &.{};
                            if (detach or pname != null) {
                                const d = self.newDurable(e, name, pname, c.uid) orelse {
                                    if (detach) {
                                        _ = self.execs.pop();
                                        self.cancelExec(e);
                                        return self.sendError(c, req.id, protocol.code.internal, "out of memory; process killed");
                                    }
                                    return;
                                };
                                if (detach) {
                                    var o = Obj.init(a);
                                    try o.str(a, "instance", name);
                                    try o.str(a, "proc", d.name);
                                    try o.str(a, "state", "running");
                                    self.sendResult(c, req.id, o.value());
                                }
                            }
                        }
                    },
                }
            },
            .proc_start => {
                const f = self.backend.vt.proc_start orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support proc.start (feature proc)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const pname = protocol.getStr(p, "name") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.name (the process name) is required");
                const agent = protocol.getBool(p, "agent") orelse false;
                const argv_param = try protocol.getStrArray(a, p, "argv");
                const argv = argv_param orelse &.{};
                if (agent) {
                    // Extra CLI arguments only, so empty is fine; absent is not.
                    if (argv_param == null) return self.sendError(c, req.id, protocol.code.bad_params, "params.argv is required (it may be empty)");
                    const pv = protocol.getField(p, "pty") orelse return self.sendError(c, req.id, protocol.code.bad_params, "an agent process needs params.pty {rows, cols}");
                    if (protocol.getU64(pv, "rows") == null or protocol.getU64(pv, "cols") == null)
                        return self.sendError(c, req.id, protocol.code.bad_params, "pty rows and cols must be 1..1000");
                    // A running durable exec of that name is another process.
                    if (self.findDurable(name, pname)) |i| if (self.durables.items[i].exec != null)
                        return self.sendError(c, req.id, protocol.code.busy, interactive.busy_msg);
                } else if (argv.len == 0) return self.sendError(c, req.id, protocol.code.bad_params, "params.argv must be a non-empty array of strings");
                const env = (try protocol.getStrArray(a, p, "env")) orelse &.{};
                var pty: @FieldType(be.ProcStart, "pty") = null;
                if (protocol.getField(p, "pty")) |pv| {
                    if (pv != .object) return self.sendError(c, req.id, protocol.code.bad_params, "params.pty must be an object {rows, cols}");
                    const rows = protocol.getU64(pv, "rows") orelse 24;
                    const cols = protocol.getU64(pv, "cols") orelse 80;
                    if (rows == 0 or cols == 0 or rows > 1000 or cols > 1000) return self.sendError(c, req.id, protocol.code.bad_params, "pty rows and cols must be 1..1000");
                    pty = .{ .rows = @intCast(rows), .cols = @intCast(cols) };
                }
                switch (f(self.backend.ptr, a, .{ .uid = c.uid, .gid = c.gid }, name, .{ .name = pname, .argv = argv, .env = env, .cwd = protocol.getStr(p, "cwd"), .restart = protocol.getStr(p, "restart") orelse "never", .pty = pty, .agent = agent })) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |pn| {
                        // An ended durable exec of that name would hide it.
                        if (agent) if (self.findDurable(name, pn)) |i| self.freeDurable(self.durables.orderedRemove(i));
                        var o = Obj.init(a);
                        try o.str(a, "instance", name);
                        try o.str(a, "proc", pn);
                        try o.str(a, "state", "running");
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .peck_allow => {
                const f = self.backend.vt.peck_allow orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support peck.allow");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const domain = protocol.getStr(p, "domain") orelse "";
                if (!interactive.validDomain(domain)) return self.sendError(c, req.id, protocol.code.bad_params, "expected one DNS domain");
                switch (f(self.backend.ptr, a, name, domain)) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => self.sendResult(c, req.id, Obj.init(a).value()),
                }
            },
            .proc_list => {
                const f = self.backend.vt.proc_list orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support proc.list (feature proc)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                switch (f(self.backend.ptr, a, name)) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |rows| {
                        var arr: std.json.Array = .init(a);
                        for (rows) |r| {
                            var o = Obj.init(a);
                            try o.str(a, "name", r.name);
                            try o.str(a, "kind", r.kind);
                            try o.str(a, "state", r.state);
                            if (r.pid != 0) try o.int(a, "pid", r.pid);
                            if (r.started_ms != 0) try o.int(a, "started_ms", r.started_ms);
                            if (r.exit_code) |x| try o.int(a, "exit_code", x);
                            if (r.signal) |x| try o.int(a, "signal", x);
                            try o.int(a, "attached", r.attached);
                            try o.int(a, "restarts", r.restarts);
                            try o.int(a, "output_bytes", r.output_bytes);
                            if (r.adopted) try o.boolean(a, "adopted", true);
                            if (r.tty) try o.boolean(a, "tty", true);
                            try arr.append(o.value());
                        }
                        var o = Obj.init(a);
                        try o.put(a, "procs", .{ .array = arr });
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .proc_attach => {
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                const pname = protocol.getStr(p, "proc") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.proc is required");
                // A durable exec (dx-limits) of that name first, then a named
                // process (dx-env).
                if (self.findDurable(name, pname) != null) return self.procAttach(c, a, req);
                const rd = self.backend.vt.proc_read orelse return self.procAttach(c, a, req);
                if (!self.requireOwner(c, req.id, name)) return;
                if (self.countFor(c.id).execs + self.attachesFor(c.id) >= self.maxExecs(c))
                    return self.sendError(c, req.id, protocol.code.limit_reached, try std.fmt.allocPrint(a, "too many running execs/attaches on this connection (max {d})", .{self.maxExecs(c)}));
                const since = protocol.getU64(p, "since") orelse 0;
                // Validate now (unknown process: an error, not a stream) and
                // bind the attach to the record found.
                const serial = switch (rd(self.backend.ptr, a, name, pname, since, 0, 0)) {
                    .fail => |e| return self.sendFail(c, req.id, e),
                    .ok => |ch| ch.serial,
                };
                const in = try self.gpa.dupe(u8, name);
                const pn = self.gpa.dupe(u8, pname) catch {
                    self.gpa.free(in);
                    return error.OutOfMemory;
                };
                self.attaches.append(self.gpa, .{ .conn_id = c.id, .req_id = req.id, .inst = in, .proc = pn, .off = since, .serial = serial }) catch {
                    self.gpa.free(in);
                    self.gpa.free(pn);
                    return error.OutOfMemory;
                };
                if (self.backend.vt.proc_attached) |f| f(self.backend.ptr, name, pname, serial, true);
            },
            .proc_input => {
                const f = self.backend.vt.proc_input orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support proc.input (feature proc)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const pname = protocol.getStr(p, "proc") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.proc is required");
                const b64 = protocol.getStr(p, "data") orelse "";
                const data = protocol.decodeBase64(a, b64) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return self.sendError(c, req.id, protocol.code.bad_params, "params.data is not valid base64"),
                };
                switch (f(self.backend.ptr, a, name, pname, data, protocol.getBool(p, "eof") orelse false)) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |n| {
                        var o = Obj.init(a);
                        try o.int(a, "written", n);
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .proc_resize => {
                const f = self.backend.vt.proc_resize orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support proc.resize (feature pty)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const pname = protocol.getStr(p, "proc") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.proc is required");
                const rows = protocol.getU64(p, "rows") orelse 0;
                const cols = protocol.getU64(p, "cols") orelse 0;
                if (rows == 0 or cols == 0 or rows > 1000 or cols > 1000) return self.sendError(c, req.id, protocol.code.bad_params, "params.rows and params.cols must be 1..1000");
                switch (f(self.backend.ptr, a, name, pname, @intCast(rows), @intCast(cols))) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => self.sendResult(c, req.id, Obj.init(a).value()),
                }
            },
            .proc_signal => {
                const f = self.backend.vt.proc_signal orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support proc.signal (feature proc)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const pname = protocol.getStr(p, "proc") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.proc is required");
                switch (f(self.backend.ptr, a, name, pname, protocol.getStr(p, "signal") orelse "TERM")) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => self.sendResult(c, req.id, Obj.init(a).value()),
                }
            },
            .session_open => {
                const f = self.backend.vt.session_open orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support session.open (feature sessions)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const sn = protocol.getStr(p, "session") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.session is required");
                const ag = protocol.getStr(p, "agent") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.agent is required");
                switch (f(self.backend.ptr, a, name, .{ .session = sn, .agent = ag, .model = protocol.getStr(p, "model"), .tools = try protocol.getStrArray(a, p, "tools") })) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => {
                        var o = Obj.init(a);
                        try o.str(a, "instance", name);
                        try o.str(a, "session", sn);
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .session_list => {
                const f = self.backend.vt.session_list orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support session.list (feature sessions)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                switch (f(self.backend.ptr, a, name)) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |rows| {
                        var arr: std.json.Array = .init(a);
                        for (rows) |r| {
                            var o = Obj.init(a);
                            try o.str(a, "session", r.session);
                            try o.str(a, "agent", r.agent);
                            if (r.model) |x| try o.str(a, "model", x);
                            if (r.harness_session) |x| try o.str(a, "harness_session", x);
                            try o.str(a, "turn", r.turn);
                            try arr.append(o.value());
                        }
                        var o = Obj.init(a);
                        try o.put(a, "sessions", .{ .array = arr });
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .session_close => {
                const f = self.backend.vt.session_close orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support session.close (feature sessions)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const sn = protocol.getStr(p, "session") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.session is required");
                switch (f(self.backend.ptr, a, name, sn)) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => self.sendResult(c, req.id, Obj.init(a).value()),
                }
            },
            .gc => {
                const f = self.backend.vt.gc orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support gc (feature gc)");
                // One instance (owner or admin), else every instance the
                // caller may touch (an admin: all).
                var names: std.ArrayList([]const u8) = .empty;
                if (protocol.getStr(p, "instance")) |name| {
                    if (!self.requireOwner(c, req.id, name)) return;
                    try names.append(a, name);
                } else switch (self.backend.list(a)) {
                    .fail => |fl| return self.sendFail(c, req.id, fl),
                    .ok => |rows| for (rows) |r| if (self.mayTouch(c, r.name)) try names.append(a, r.name),
                }
                switch (f(self.backend.ptr, a, .{ .instances = names.items, .dry_run = protocol.getBool(p, "dry_run") orelse false })) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |res| {
                        var arr: std.json.Array = .init(a);
                        for (res.instances) |r| {
                            var o = Obj.init(a);
                            try o.str(a, "instance", r.instance);
                            try o.int(a, "files", r.files);
                            try o.int(a, "bytes", r.bytes);
                            try o.int(a, "live", r.live);
                            try o.int(a, "seen", r.seen);
                            try o.int(a, "seen_bytes", r.seen_bytes);
                            if (r.skipped.len > 0) try o.str(a, "skipped", r.skipped);
                            if (r.truncated) try o.boolean(a, "truncated", true);
                            if (r.failed > 0) try o.int(a, "failed", r.failed);
                            var rem: std.json.Array = .init(a);
                            for (r.removed) |x| {
                                var xo = Obj.init(a);
                                try xo.str(a, "path", x.path);
                                try xo.int(a, "bytes", x.bytes);
                                try xo.str(a, "reason", x.reason);
                                try rem.append(xo.value());
                            }
                            try o.put(a, "removed", .{ .array = rem });
                            try arr.append(o.value());
                        }
                        var o = Obj.init(a);
                        try o.boolean(a, "dry_run", res.dry_run);
                        try o.int(a, "files", res.files);
                        try o.int(a, "bytes", res.bytes);
                        try o.put(a, "instances", .{ .array = arr });
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .turn => {
                const name = protocol.getStr(p, "instance") orelse protocol.getStr(p, "name") orelse
                    return self.sendError(c, req.id, protocol.code.bad_params, "params.instance (instance name) is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const l = self.limits().l;
                const inline_prompt = protocol.getStr(p, "prompt");
                const up_key = protocol.getStr(p, "prompt_upload");
                if (inline_prompt != null and up_key != null) return self.sendError(c, req.id, protocol.code.bad_params, "give params.prompt or params.prompt_upload, not both");
                if (inline_prompt) |ip| if (ip.len > l.max_prompt)
                    return self.sendError(c, req.id, protocol.code.bad_params, try std.fmt.allocPrint(a, "prompt is {d} bytes; an inline prompt is at most {d} (limits.max_prompt); send a longer one by upload (upload.begin purpose \"prompt\", then turn prompt_upload), up to {d} bytes", .{ ip.len, l.max_prompt, l.max_prompt_upload }));
                const prompt = inline_prompt orelse if (up_key) |k| blk: {
                    const u = self.uploads.find(k, c.uid) orelse return self.sendError(c, req.id, protocol.code.not_found, try std.fmt.allocPrint(a, "no upload '{s}' of yours", .{k}));
                    if (u.purpose != .prompt or !u.committed) return self.sendError(c, req.id, protocol.code.invalid_state, try std.fmt.allocPrint(a, "upload '{s}' is not a committed prompt upload", .{k}));
                    const bytes = try a.dupe(u8, u.buf.items);
                    self.uploads.remove(self.gpa, u);
                    break :blk bytes;
                } else return self.sendError(c, req.id, protocol.code.bad_params, "params.prompt (the user message) or params.prompt_upload is required");
                const detach = protocol.getBool(p, "detach") orelse false;
                if (!detach and self.countFor(c.id).execs + self.queuedFor(c.id) >= self.maxExecs(c))
                    return self.sendError(c, req.id, protocol.code.limit_reached, try std.fmt.allocPrint(a, "too many running or queued execs/turns on this connection (max {d}; ask up to limits.max_execs_per_connection = {d} in hello.limits.max_execs)", .{ self.maxExecs(c), self.execCeiling() }));
                const max_to_s = l.max_turn_timeout_ms / 1000;
                const timeout_s: ?u64 = if (protocol.getU64(p, "timeout_s")) |t| blk: {
                    if (t > max_to_s) return self.sendError(c, req.id, protocol.code.bad_params, try std.fmt.allocPrint(a, "timeout_s {d} exceeds limits.max_turn_timeout ({d} s)", .{ t, max_to_s }));
                    break :blk t;
                } else if (c.turn_timeout_ms != 0 and c.turn_timeout_ms != self.limits().turn_timeout_ms) @max(1, c.turn_timeout_ms / 1000) else null;
                if (!try self.wakeFor(c, a, req.id, name, protocol.getBool(p, "wake"))) return;
                const session = protocol.getStr(p, "session");
                // No admission control in this backend: start at once.
                const slots = self.backend.turnSlots(a, name) orelse {
                    if (detach) return self.sendError(c, req.id, protocol.code.unsupported, "turn --detach needs turn admission, which this backend lacks");
                    switch (self.backend.turn(a, .{ .uid = c.uid, .gid = c.gid }, .{ .name = name, .prompt = prompt, .timeout_s = timeout_s, .session = session })) {
                        .fail => |f| self.sendFail(c, req.id, f),
                        .ok => |th| self.startTurn(c.id, c, req.id, name, th, .{ .uid = c.uid, .gid = c.gid }, prompt, timeout_s, 0),
                    }
                    return;
                };
                self.turnq_timeout_ms = slots.queue_timeout_ms;
                // dx-sched: start within this many ms (the `deadline` policy).
                const deadline_ms: ?u64 = if (protocol.getU64(p, "deadline_ms")) |d| blk: {
                    if (d > max_deadline_ms) return self.sendError(c, req.id, protocol.code.bad_params, try std.fmt.allocPrint(a, "deadline_ms {d} exceeds {d} (7 days)", .{ d, max_deadline_ms }));
                    break :blk d;
                } else null;
                self.enqueueTurn(c, a, req.id, name, prompt, timeout_s, detach, slots.max_queued, session, deadline_ms);
            },
            .upload_begin => try self.uploadBegin(c, a, req),
            .port_forward, .port_close, .port_list => try self.portReq(c, a, req),
            .upload_data => {
                const k = protocol.getStr(p, "upload") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.upload is required");
                const b64 = protocol.getStr(p, "data") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.data (base64) is required");
                const data = protocol.decodeBase64(a, b64) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return self.sendError(c, req.id, protocol.code.bad_params, "params.data is not valid base64"),
                };
                const u = self.uploads.find(k, c.uid) orelse return self.sendError(c, req.id, protocol.code.not_found, try std.fmt.allocPrint(a, "no upload '{s}' of yours", .{k}));
                self.uploadChunk(c, a, req.id, u.id, protocol.getU64(p, "offset"), data);
            },
            .upload_raw => {
                const k = protocol.getStr(p, "upload") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.upload is required");
                const n = protocol.getU64(p, "raw_len") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.raw_len is required");
                const max_raw = self.limits().l.max_raw_write;
                if (n > max_raw) return self.sendError(c, req.id, protocol.code.too_large, try std.fmt.allocPrint(a, "raw_len {d} exceeds max_raw ({d} bytes, limits.max_raw_write); send smaller chunks", .{ n, max_raw }));
                const u = self.uploads.find(k, c.uid) orelse return self.sendError(c, req.id, protocol.code.not_found, try std.fmt.allocPrint(a, "no upload '{s}' of yours", .{k}));
                if (u.conn_id != c.id) return self.sendError(c, req.id, protocol.code.invalid_state, try std.fmt.allocPrint(a, "upload '{s}' is not open on this connection; resume it first (upload.begin resume)", .{k}));
                c.raw = .{ .req_id = req.id, .upload = u.id, .upload_off = protocol.getU64(p, "offset"), .name = try self.gpa.dupe(u8, ""), .path = try self.gpa.dupe(u8, ""), .len = @intCast(n), .opts = .{} };
            },
            .upload_commit, .upload_abort => {
                const k = protocol.getStr(p, "upload") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.upload is required");
                const u = self.uploads.find(k, c.uid) orelse return self.sendError(c, req.id, protocol.code.not_found, try std.fmt.allocPrint(a, "no upload '{s}' of yours", .{k}));
                if (req.method == .upload_abort) {
                    self.dropUpload(a, u);
                    var o = Obj.init(a);
                    try o.str(a, "upload", k);
                    try o.boolean(a, "aborted", true);
                    return self.sendResult(c, req.id, o.value());
                }
                if (u.offset != u.size) return self.sendError(c, req.id, protocol.code.invalid_state, try std.fmt.allocPrint(a, "upload '{s}' has {d} of {d} bytes; send the rest first", .{ k, u.offset, u.size }));
                var o = Obj.init(a);
                try o.str(a, "upload", k);
                try o.int(a, "size", u.size);
                switch (u.purpose) {
                    .prompt => u.committed = true,
                    .file => {
                        const f = self.backend.vt.upload_fs orelse return self.sendError(c, req.id, protocol.code.unsupported, "this backend cannot commit uploads");
                        switch (f(self.backend.ptr, a, u.inst, .commit, u.tmp, u.path)) {
                            .fail => |e| {
                                self.dropUpload(a, u);
                                return self.sendFail(c, req.id, e);
                            },
                            .ok => {},
                        }
                        try o.str(a, "instance", try a.dupe(u8, u.inst));
                        try o.str(a, "path", try a.dupe(u8, u.path));
                        self.uploads.remove(self.gpa, u);
                    },
                }
                self.sendResult(c, req.id, o.value());
            },
        }
    }

    // ---- dx-limits: limits, uploads, durable processes, wake ----

    fn limits(self: *Server) be.LiveLimits {
        return self.backend.limits();
    }

    /// Daemon connection cap: limits.max_connections (Options.max_conns
    /// stays a hard ceiling, for tests).
    fn maxConns(self: *Server) usize {
        if (self.backend.vt.limits == null) return self.opts.max_conns;
        return @min(self.opts.max_conns, self.limits().l.max_connections);
    }

    fn idleMs(self: *Server) i64 {
        if (self.backend.vt.limits == null) return self.opts.idle_timeout_ms;
        return @intCast(@min(self.limits().l.idle_connection_ms, std.math.maxInt(i32)));
    }

    fn execCeiling(self: *Server) u64 {
        if (self.backend.vt.limits == null) return self.opts.max_execs_per_conn;
        return self.limits().l.max_execs_per_connection;
    }

    /// The connection's exec/turn cap: its hello ask, else 16 (v0.2), within
    /// the ceiling (re-read: a lowered ceiling applies at once).
    fn maxExecs(self: *Server, c: *const Conn) usize {
        const want: u64 = if (c.max_execs != 0) c.max_execs else 16;
        return @intCast(@min(want, self.execCeiling()));
    }

    fn limitsJson(self: *Server, a: std.mem.Allocator) !std.json.Value {
        const ll = self.limits();
        const l = ll.l;
        var lo = Obj.init(a);
        try lo.int(a, "max_connections", self.maxConns());
        try lo.int(a, "max_execs_per_connection", self.execCeiling());
        try lo.int(a, "idle_connection_ms", self.idleMs());
        try lo.int(a, "max_prompt", l.max_prompt);
        try lo.int(a, "max_prompt_upload", l.max_prompt_upload);
        try lo.int(a, "max_queued_prompts", l.max_queued_prompts);
        try lo.int(a, "max_raw_write", l.max_raw_write);
        try lo.int(a, "max_upload", l.max_upload);
        try lo.int(a, "max_uploads", l.max_uploads);
        try lo.int(a, "upload_resume_ms", l.upload_resume_ms);
        try lo.int(a, "turn_timeout_ms", ll.turn_timeout_ms);
        try lo.int(a, "max_turn_timeout_ms", l.max_turn_timeout_ms);
        try lo.str(a, "on_disconnect", @tagName(l.on_disconnect));
        try lo.int(a, "proc_ring", l.proc_ring);
        try lo.int(a, "max_durable_procs", l.max_durable_procs);
        try lo.boolean(a, "auto_wake", l.auto_wake);
        try lo.int(a, "uploads_open", self.uploads.items.items.len);
        try lo.int(a, "durable_procs", self.durables.items.len);
        return lo.value();
    }

    /// Auto-wake (limits.auto_wake or the request's `wake`): a hibernated
    /// instance is resumed before the turn or exec. false = answered.
    fn wakeFor(self: *Server, c: *Conn, a: std.mem.Allocator, id: u64, name: []const u8, asked: ?bool) !bool {
        const rows = switch (self.backend.list(a)) {
            .fail => return true,
            .ok => |r| r,
        };
        const row = for (rows) |r| {
            if (std.mem.eql(u8, r.name, name)) break r;
        } else return true; // the request itself says not found
        // dx-lifecycle: the instance's policy decides when the request does not.
        if (!(asked orelse row.auto_resume orelse self.limits().l.auto_wake)) return true;
        const st = row.state;
        if (!std.mem.eql(u8, st, "evicted") and !std.mem.eql(u8, st, "hibernated")) return true;
        switch (self.backend.lifecycle(a, name, .@"resume")) {
            .fail => |f| {
                self.sendError(c, id, f.code, try std.fmt.allocPrint(a, "instance '{s}' is hibernated and could not be woken: {s}", .{ name, f.message }));
                return false;
            },
            .ok => {
                self.log("woke {s} for a request (auto-wake)", .{name});
                return true;
            },
        }
    }

    /// dx-net: port.forward / port.close (owner or admin of the instance)
    /// and port.list (one's own forwards; admins all).
    fn portReq(self: *Server, c: *Conn, a: std.mem.Allocator, req: protocol.Request) !void {
        const p = req.params;
        const f = self.backend.vt.port orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon has no port forwarding");
        const inst = protocol.getStr(p, "instance") orelse "";
        var pr: be.PortRequest = .{ .op = switch (req.method) {
            .port_forward => .forward,
            .port_close => .close,
            else => .list,
        }, .instance = inst };
        if (pr.op != .list) {
            if (inst.len == 0) return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
            if (!self.requireOwner(c, req.id, inst)) return;
            const port = protocol.getU64(p, "port") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.port (1..65535) is required");
            if (port == 0 or port > 65535) return self.sendError(c, req.id, protocol.code.bad_params, "params.port must be 1..65535");
            pr.port = @intCast(port);
            const auth = protocol.getStr(p, "auth") orelse "token";
            pr.auth = if (std.mem.eql(u8, auth, "token")) .token else if (std.mem.eql(u8, auth, "private")) .private else return self.sendError(c, req.id, protocol.code.bad_params, "params.auth must be \"token\" or \"private\"");
        }
        switch (f(self.backend.ptr, a, .{ .uid = c.uid, .gid = c.gid }, self.isAdmin(c), pr)) {
            .fail => |e| self.sendFail(c, req.id, e),
            .ok => |rows| {
                var arr = std.json.Array.init(a);
                for (rows) |r| {
                    var o = Obj.init(a);
                    try o.str(a, "instance", r.instance);
                    try o.int(a, "port", r.port);
                    try o.str(a, "auth", r.auth);
                    try o.str(a, "address", r.address);
                    if (r.token.len > 0) try o.str(a, "token", r.token);
                    try o.boolean(a, "listening", r.listening);
                    try arr.append(o.value());
                }
                var res = Obj.init(a);
                try res.put(a, "forwards", .{ .array = arr });
                self.sendResult(c, req.id, res.value());
            },
        }
    }

    fn uploadBegin(self: *Server, c: *Conn, a: std.mem.Allocator, req: protocol.Request) !void {
        const p = req.params;
        const l = self.limits().l;
        if (protocol.getStr(p, "resume")) |k| {
            const u = self.uploads.find(k, c.uid) orelse return self.sendError(c, req.id, protocol.code.not_found, try std.fmt.allocPrint(a, "no upload '{s}' of yours (it expired after limits.upload_resume, was committed or aborted)", .{k}));
            if (u.conn_id != 0 and u.conn_id != c.id) {
                if (self.conns.get(u.conn_id) != null) return self.sendError(c, req.id, protocol.code.busy, try std.fmt.allocPrint(a, "upload '{s}' is open on another connection", .{k}));
            }
            u.conn_id = c.id;
            return self.sendUploadState(c, a, req.id, u);
        }
        const purpose_s = protocol.getStr(p, "purpose") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.purpose (\"prompt\" or \"file\") or params.resume is required");
        const purpose = std.meta.stringToEnum(upload.Purpose, purpose_s) orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.purpose must be \"prompt\" or \"file\"");
        const size = protocol.getU64(p, "size") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.size (total bytes) is required");
        if (self.uploads.countFor(c.id) >= l.max_uploads)
            return self.sendError(c, req.id, protocol.code.limit_reached, try std.fmt.allocPrint(a, "too many open uploads on this connection (max {d}, limits.max_uploads)", .{l.max_uploads}));
        switch (purpose) {
            .prompt => {
                if (size == 0 or size > l.max_prompt_upload)
                    return self.sendError(c, req.id, protocol.code.too_large, try std.fmt.allocPrint(a, "a prompt upload is 1..{d} bytes (limits.max_prompt_upload); got {d}", .{ l.max_prompt_upload, size }));
                if (self.turnq_bytes + self.uploads.prompt_bytes + size > l.max_queued_prompts)
                    return self.sendError(c, req.id, protocol.code.limit_reached, "queued prompts and prompt uploads hold too much memory (limits.max_queued_prompts); retry later");
                const u = try self.uploads.create(self.gpa, c.uid, c.id, .prompt, size);
                self.sendUploadState(c, a, req.id, u);
            },
            .file => {
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required for a file upload");
                if (!self.requireOwner(c, req.id, name)) return;
                const path = protocol.getStr(p, "path") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.path (workspace-relative) is required");
                if (be.safeRelPath(path) == null) return self.sendError(c, req.id, protocol.code.bad_params, "path must be relative to the workspace, without '..'");
                if (size > l.max_upload)
                    return self.sendError(c, req.id, protocol.code.too_large, try std.fmt.allocPrint(a, "upload of {d} bytes exceeds limits.max_upload ({d})", .{ size, l.max_upload }));
                const u = try self.uploads.create(self.gpa, c.uid, c.id, .file, size);
                u.inst = self.gpa.dupe(u8, name) catch |e| {
                    self.uploads.remove(self.gpa, u);
                    return e;
                };
                u.path = self.gpa.dupe(u8, path) catch |e| {
                    self.uploads.remove(self.gpa, u);
                    return e;
                };
                u.tmp = upload.tmpPath(self.gpa, path, u.id) catch |e| {
                    self.uploads.remove(self.gpa, u);
                    return e;
                };
                // The temp file exists (and its path is checked) from the start.
                switch (self.backend.write(a, name, u.tmp, "", .{})) {
                    .fail => |f| {
                        self.uploads.remove(self.gpa, u);
                        return self.sendFail(c, req.id, f);
                    },
                    .ok => {},
                }
                self.sendUploadState(c, a, req.id, u);
            },
        }
    }

    fn sendUploadState(self: *Server, c: *Conn, a: std.mem.Allocator, id: u64, u: *const upload.Upload) void {
        var o = Obj.init(a);
        o.str(a, "upload", a.dupe(u8, u.key()) catch "") catch {};
        o.int(a, "offset", u.offset) catch {};
        o.int(a, "size", u.size) catch {};
        o.str(a, "purpose", @tagName(u.purpose)) catch {};
        self.sendResult(c, id, o.value());
    }

    /// Remove an upload and its temp file.
    fn dropUpload(self: *Server, a: std.mem.Allocator, u: *upload.Upload) void {
        if (u.purpose == .file and u.tmp.len > 0) if (self.backend.vt.upload_fs) |f| {
            _ = f(self.backend.ptr, a, u.inst, .remove, u.tmp, "");
        };
        self.uploads.remove(self.gpa, u);
    }

    fn expireUploads(self: *Server, a: std.mem.Allocator, now: i64) void {
        const keep = self.limits().l.upload_resume_ms;
        while (self.uploads.expired(now, keep)) |u| {
            self.log("upload {s}: not resumed within {d} ms; removed", .{ u.key(), keep });
            self.dropUpload(a, u);
        }
    }

    /// One chunk (upload.data or an upload.raw body) of upload `uid`.
    fn uploadChunk(self: *Server, c: *Conn, a: std.mem.Allocator, id: u64, uid: u32, offset: ?u64, data: []const u8) void {
        const u = for (self.uploads.items.items) |x| {
            if (x.id == uid and x.owner == c.uid) break x;
        } else return self.sendError(c, id, protocol.code.not_found, "upload not found (expired or aborted)");
        if (u.conn_id != c.id) {
            if (u.conn_id != 0 and self.conns.get(u.conn_id) != null) return self.sendError(c, id, protocol.code.busy, "upload is open on another connection");
            u.conn_id = c.id;
        }
        if (upload.chunkRefusal(u, offset, data.len)) |why| return self.sendError(c, id, protocol.code.bad_params, switch (why) {
            .committed => "upload already committed",
            .wrong_offset => std.fmt.allocPrint(a, "chunk offset {d} does not follow: the daemon has {d} bytes of upload {s} (resend from there)", .{ offset.?, u.offset, u.key() }) catch "chunk offset does not follow",
            .past_size => std.fmt.allocPrint(a, "chunk would take upload {s} past its declared size {d}", .{ u.key(), u.size }) catch "chunk past the declared size",
        });
        switch (u.purpose) {
            .prompt => u.buf.appendSlice(self.gpa, data) catch return self.sendError(c, id, protocol.code.internal, "out of memory"),
            .file => switch (self.backend.write(a, u.inst, u.tmp, data, .{ .append = true })) {
                // Quota checked as it streams: a refused chunk ends the upload.
                .fail => |f| {
                    const k = a.dupe(u8, u.key()) catch "";
                    self.dropUpload(a, u);
                    return self.sendError(c, id, f.code, std.fmt.allocPrint(a, "upload {s} stopped and removed: {s}", .{ k, f.message }) catch f.message);
                },
                .ok => {},
            },
        }
        u.offset += data.len;
        self.sendUploadState(c, a, id, u);
    }

    fn validProcName(n: []const u8) bool {
        if (n.len == 0 or n.len > 64 or n[0] == '-' or n[0] == '.') return false;
        for (n) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-')) return false;
        return true;
    }

    fn findDurable(self: *Server, inst: []const u8, name: []const u8) ?usize {
        for (self.durables.items, 0..) |d, i| if (std.mem.eql(u8, d.inst, inst) and std.mem.eql(u8, d.name, name)) return i;
        return null;
    }

    /// A durable process may start on `inst` (name free, under
    /// limits.max_durable_procs; an ended one is dropped to make room).
    fn durableRefusal(self: *Server, a: std.mem.Allocator, inst: []const u8, name: ?[]const u8) !?protocol.ErrorBody {
        if (name) |n| if (self.findDurable(inst, n)) |i| {
            const d = self.durables.items[i];
            if (d.exec != null) return .{ .code = protocol.code.exists, .message = try std.fmt.allocPrint(a, "process '{s}' is already running on '{s}'; attach to it (proc.attach) or pick another name", .{ n, inst }) };
            _ = self.durables.orderedRemove(i);
            self.freeDurable(d);
        };
        const max = self.limits().l.max_durable_procs;
        var n_inst: usize = 0;
        var oldest_done: ?usize = null;
        for (self.durables.items, 0..) |d, i| if (std.mem.eql(u8, d.inst, inst)) {
            n_inst += 1;
            if (d.exec == null and oldest_done == null) oldest_done = i;
        };
        if (n_inst < max) return null;
        if (oldest_done) |i| {
            self.freeDurable(self.durables.orderedRemove(i));
            return null;
        }
        return .{ .code = protocol.code.limit_reached, .message = try std.fmt.allocPrint(a, "instance '{s}' has {d} durable processes running (limits.max_durable_procs)", .{ inst, max }) };
    }

    fn newDurable(self: *Server, e: *Exec, inst: []const u8, name: ?[]const u8, owner: u32) ?*Durable {
        const d = self.gpa.create(Durable) catch return null;
        const nm = if (name) |n| self.gpa.dupe(u8, n) catch null else std.fmt.allocPrint(self.gpa, "p{d}", .{e.id}) catch null;
        const in = self.gpa.dupe(u8, inst) catch null;
        if (nm == null or in == null) {
            if (nm) |x| self.gpa.free(x);
            if (in) |x| self.gpa.free(x);
            self.gpa.destroy(d);
            return null;
        }
        d.* = .{ .inst = in.?, .name = nm.?, .owner = owner, .ring = .{ .cap = @intCast(self.limits().l.proc_ring) }, .exec = e };
        self.durables.append(self.gpa, d) catch {
            self.freeDurable(d);
            return null;
        };
        e.durable = d;
        return d;
    }

    /// The instance was destroyed or hibernated: every attach to its named
    /// processes ends now (final reply `ended`), and its durable processes
    /// are forgotten (a running one finishes as a plain exec of its current
    /// client), so nothing of it reaches a later same-named instance.
    fn retireAttaches(self: *Server, a: std.mem.Allocator, inst: []const u8, why: []const u8) void {
        var i: usize = 0;
        while (i < self.attaches.items.len) {
            const at = self.attaches.items[i];
            if (!std.mem.eql(u8, at.inst, inst)) {
                i += 1;
                continue;
            }
            if (self.conns.get(at.conn_id)) |c| {
                var o = Obj.init(a);
                o.str(a, "ended", why) catch {};
                o.int(a, "offset", at.off) catch {};
                self.sendResult(c, at.req_id, o.value());
            }
            self.freeAttach(self.attaches.swapRemove(i));
        }
        i = 0;
        while (i < self.durables.items.len) {
            const d = self.durables.items[i];
            if (std.mem.eql(u8, d.inst, inst)) {
                _ = self.durables.orderedRemove(i);
                self.freeDurable(d);
            } else i += 1;
        }
    }

    fn freeDurable(self: *Server, d: *Durable) void {
        if (d.exec) |e| e.durable = null;
        d.ring.deinit(self.gpa);
        self.gpa.free(d.inst);
        self.gpa.free(d.name);
        self.gpa.destroy(d);
    }

    fn expireDurables(self: *Server, now: i64) void {
        var i: usize = 0;
        while (i < self.durables.items.len) {
            const d = self.durables.items[i];
            if (d.exec == null and now - d.done_ms >= durable_mod.keep_done_ms) {
                _ = self.durables.orderedRemove(i);
                self.freeDurable(d);
            } else i += 1;
        }
    }

    /// proc.attach: replay a durable process's ring from `since`, then
    /// stream it live (or end with its exit status if it already ended).
    fn procAttach(self: *Server, c: *Conn, a: std.mem.Allocator, req: protocol.Request) !void {
        const p = req.params;
        const inst = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
        const name = protocol.getStr(p, "proc") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.proc is required");
        const idx = self.findDurable(inst, name) orelse return self.sendError(c, req.id, protocol.code.not_found, try std.fmt.allocPrint(a, "no durable process '{s}' on '{s}' (it may have ended more than 10 minutes ago, or the daemon restarted)", .{ name, inst }));
        const d = self.durables.items[idx];
        if (d.owner != c.uid and !self.isAdmin(c)) return self.sendError(c, req.id, protocol.code.permission_denied, "not your process");
        if (d.exec) |e| if (e.conn_id != 0 and !(e.conn_id == c.id and e.req_id == req.id)) {
            // Taken over: the previous client's attach ends.
            if (self.conns.get(e.conn_id)) |old| {
                var o = Obj.init(a);
                try o.boolean(a, "detached", true);
                try o.int(a, "offset", d.ring.total);
                self.sendResult(old, e.req_id, o.value());
            }
            e.conn_id = 0;
        };
        var it = d.ring.from(protocol.getU64(p, "since") orelse 0);
        while (it.next()) |pc| self.queue(c, .{ .chunk = .{ .id = req.id, .stream = if (pc.stream == .stdout) .stdout else .stderr, .data = pc.data } });
        if (d.exec) |e| {
            e.conn_id = c.id;
            e.req_id = req.id;
            return;
        }
        var o = Obj.init(a);
        try o.int(a, "exit_code", d.exit_code);
        if (d.signal != 0) try o.int(a, "signal", d.signal);
        try o.int(a, "offset", d.ring.total);
        try o.str(a, "proc", try a.dupe(u8, d.name));
        self.sendResult(c, req.id, o.value());
        _ = self.durables.orderedRemove(idx);
        self.freeDurable(d);
    }

    /// Both write forms end here (raw bodies once fully read, so a denied
    /// raw write still consumes its body), so the owner check lives here.
    fn finishWrite(self: *Server, c: *Conn, a: std.mem.Allocator, id: u64, name: []const u8, path: []const u8, data: []const u8, opts: be.WriteOpts) void {
        if (!self.requireOwner(c, id, name)) return;
        switch (self.backend.write(a, name, path, data, opts)) {
            .fail => |f| self.sendFail(c, id, f),
            .ok => |n| {
                var o = Obj.init(a);
                o.int(a, "written", n) catch return self.sendError(c, id, protocol.code.internal, "out of memory");
                self.sendResult(c, id, o.value());
            },
        }
    }

    // ---- await / emit ----

    /// Hand an event to every matching waiter allowed to see it: admins
    /// always, others only when `owner` (the instance owner, or the client
    /// that emitted it) is their uid. null owner = admins only.
    fn deliver(self: *Server, topic: []const u8, source: []const u8, seq: u64, payload: ?std.json.Value, owner: ?u32, admins: bool) u32 {
        var n: u32 = 0;
        var i: usize = 0;
        // Encoded once (with id 0), on the first waiter that takes it; each
        // waiter gets the same bytes with its own request id spliced in.
        var line: ?[]u8 = null;
        defer if (line) |l| self.gpa.free(l);
        while (i < self.waiters.items.len) {
            const w = &self.waiters.items[i];
            const allowed = (admins and w.admin) or (if (owner) |o| o == w.uid else false);
            if (!allowed or !protocol.topicMatches(w.pattern, topic)) {
                i += 1;
                continue;
            }
            const c = self.conns.get(w.conn_id) orelse {
                i += 1;
                continue;
            };
            // A closing connection takes no more output; nor does a slow
            // one running a turn (it is never dropped, so it is not fed).
            if (c.closing or (c.out.items.len > self.turnSoftOut() and self.hostsTurn(c.id))) {
                i += 1;
                continue;
            }
            // A streaming waiter behind on turn events: coalesced/counted,
            // never dropped (jf2-author r1, as for turn clients).
            if (w.remaining == 0 and droppable(topic)) {
                if (self.waiterBehind(w, c)) {
                    self.coalesceForWaiter(w, topic, payload);
                    i += 1;
                    continue;
                }
            }
            if (w.backlog != null) {
                self.flushWaiterBacklog(w, c);
                if (c.closing) {
                    i += 1;
                    continue;
                }
            }
            if (line == null) {
                self.event_encodes += 1;
                line = protocol.encodeAlloc(self.gpa, .{ .event = .{ .id = 0, .topic = topic, .source = source, .seq = seq, .payload = payload } }) catch {
                    i += 1;
                    continue;
                };
            }
            self.queueWithId(c, line.?, w.req_id);
            n += 1;
            w.delivered += 1;
            if (w.remaining != 0 and w.delivered >= w.remaining) {
                self.finishWaiter(c, w.*, false);
                self.freeWaiter(w.*);
                _ = self.waiters.swapRemove(i);
            } else i += 1;
        }
        return n;
    }

    /// Deliver the events the backend produced on its own since the last tick.
    fn drainBackend(self: *Server, a: std.mem.Allocator) void {
        for (self.backend.drain(a)) |ev| {
            const seq = if (ev.seq != 0) self.noteSeq(ev.seq) else self.nextSeq() orelse {
                self.log("events: no seq could be allocated (journal seq floor not writable); {s} not delivered", .{ev.topic});
                continue;
            };
            // A backend-made result (restart: "daemon restarted") is the
            // instance's last result too.
            self.noteTerminal(ev.topic, ev.payload);
            _ = self.deliver(ev.topic, ev.source, seq, ev.payload, ev.owner, true);
        }
    }

    fn sendEmit(self: *Server, c: *Conn, id: u64, seq: u64, durable: bool, delivered: usize, acts: u32) void {
        var buf: [256]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        const a = fba.allocator();
        var o = Obj.init(a);
        o.int(a, "seq", seq) catch {};
        o.boolean(a, "durable", durable) catch {};
        o.int(a, "delivered", delivered) catch {};
        o.int(a, "actions", acts) catch {};
        self.sendResult(c, id, o.value());
    }

    /// Answer held emits whose event is now durable; `durable: false` for
    /// the rest once the journal is blocked, their wait ran out, or `final`
    /// (stopping). A closed connection's entry is dropped.
    fn answerEmits(self: *Server, final: bool) void {
        if (self.pending_emits.items.len == 0) return;
        const st = self.backend.flush() orelse be.FlushState{ .durable_seq = 0, .blocked = true };
        const now = loop_mod.nowMs();
        var i: usize = 0;
        while (i < self.pending_emits.items.len) {
            const pe = self.pending_emits.items[i];
            const durable = pe.seq <= st.durable_seq;
            if (!durable and !st.blocked and !final and now < pe.deadline) {
                i += 1;
                continue;
            }
            if (self.conns.get(pe.conn_id)) |c| self.sendEmit(c, pe.req_id, pe.seq, durable, pe.delivered, pe.actions);
            _ = self.pending_emits.orderedRemove(i);
        }
    }

    fn freeWaiter(self: *Server, w: Waiter) void {
        self.gpa.free(w.pattern);
        if (w.backlog) |b| {
            b.coalesced.deinit(self.gpa);
            self.gpa.destroy(b);
        }
    }

    /// The waiter's connection is behind: over the soft cap, still
    /// catching up after drops, or the shared buffer budget half spent.
    fn waiterBehind(self: *Server, w: *const Waiter, c: *const Conn) bool {
        if (c.out.items.len > self.turnSoftOut()) return true;
        if (w.backlog != null and c.out.items.len > self.turnResumeOut()) return true;
        return c.out.items.len > 0 and self.buffered() > self.opts.max_buffered / 2;
    }

    fn coalesceForWaiter(self: *Server, w: *Waiter, topic: []const u8, payload: ?std.json.Value) void {
        const b = w.backlog orelse blk: {
            const nb = self.gpa.create(WaiterBacklog) catch return;
            nb.* = .{};
            w.backlog = nb;
            break :blk nb;
        };
        if (std.mem.indexOf(u8, topic, ".agent.")) |k| if (k <= b.inst_buf.len) {
            @memcpy(b.inst_buf[0..k], topic[0..k]);
            b.inst_len = k;
        };
        const pl = payload orelse std.json.Value.null;
        if (protocol.getStr(pl, "agent")) |ag| {
            b.agent_len = @min(ag.len, b.agent_buf.len);
            @memcpy(b.agent_buf[0..b.agent_len], ag[0..b.agent_len]);
        }
        const text = if (std.mem.endsWith(u8, topic, ".agent.text_delta")) protocol.getStr(pl, "text") else null;
        if (text) |t| {
            const room = self.buffered() + t.len <= self.opts.max_buffered;
            if (room and b.coalesced.items.len + t.len <= max_coalesced) {
                b.coalesced.appendSlice(self.gpa, t) catch {
                    b.dropped += 1;
                };
                return;
            }
        }
        b.dropped += 1;
    }

    /// What a behind waiter missed: the coalesced text as one text_delta
    /// and a notice (each only if its pattern matches the topic).
    fn flushWaiterBacklog(self: *Server, w: *Waiter, c: *Conn) void {
        const b = w.backlog orelse return;
        self.emitWaiterBacklog(w, c);
        w.backlog = null;
        b.coalesced.deinit(self.gpa);
        self.gpa.destroy(b);
    }

    /// Queue what a behind waiter missed (the backlog stays allocated).
    fn emitWaiterBacklog(self: *Server, w: *const Waiter, c: *Conn) void {
        const b = w.backlog orelse return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const inst = b.inst_buf[0..b.inst_len];
        const agent = b.agent_buf[0..b.agent_len];
        if (b.coalesced.items.len > 0) {
            const topic = std.fmt.allocPrint(a, "{s}.agent.text_delta", .{inst}) catch "";
            if (protocol.topicMatches(w.pattern, topic)) {
                var o = Obj.init(a);
                o.str(a, "instance", inst) catch {};
                o.str(a, "agent", agent) catch {};
                o.str(a, "text", b.coalesced.items) catch {};
                o.boolean(a, "coalesced", true) catch {};
                if (self.nextSeq()) |sq| self.queue(c, .{ .event = .{ .id = w.req_id, .topic = topic, .source = "pelican", .seq = sq, .payload = o.value() } });
            }
        }
        const topic = std.fmt.allocPrint(a, "{s}.agent.notice", .{inst}) catch "";
        if (protocol.topicMatches(w.pattern, topic)) {
            var o = Obj.init(a);
            o.str(a, "instance", inst) catch {};
            o.str(a, "agent", agent) catch {};
            o.str(a, "message", std.fmt.allocPrint(a, "this await fell behind: {d} events were dropped and {d} bytes of text deltas coalesced; the turn kept running", .{ b.dropped, b.coalesced.items.len }) catch "await fell behind; events dropped") catch {};
            o.int(a, "dropped", b.dropped) catch {};
            if (self.nextSeq()) |sq| self.queue(c, .{ .event = .{ .id = w.req_id, .topic = topic, .source = "pelican", .seq = sq, .payload = o.value() } });
        }
        self.log("await client {d}: fell behind; {d} events dropped, {d} text bytes coalesced", .{ c.id, b.dropped, b.coalesced.items.len });
    }

    fn finishWaiter(self: *Server, c: *Conn, w: Waiter, timed_out: bool) void {
        // What it missed goes before its answer (freed with the waiter).
        if (!c.closing) self.emitWaiterBacklog(&w, c);
        var buf: [256]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        const a = fba.allocator();
        var o = Obj.init(a);
        o.int(a, "events", w.delivered) catch {};
        o.boolean(a, "timed_out", timed_out) catch {};
        self.sendResult(c, w.req_id, o.value());
    }

    fn expireWaiters(self: *Server, now: i64) void {
        var i: usize = 0;
        while (i < self.waiters.items.len) {
            const w = self.waiters.items[i];
            if (w.deadline <= now) {
                if (self.conns.get(w.conn_id)) |c| self.finishWaiter(c, w, true);
                self.freeWaiter(w);
                _ = self.waiters.swapRemove(i);
            } else i += 1;
        }
    }

    // ---- exec ----

    fn startExec(self: *Server, c: *Conn, req_id: u64, h: be.ExecHandle) void {
        self.startExecFor(c.id, c, req_id, h);
    }

    /// Error answer to a connection that may be gone (detached turn): logged.
    fn sendErrorOpt(self: *Server, c: ?*Conn, id: u64, code: []const u8, message: []const u8) void {
        if (c) |cn| return self.sendError(cn, id, code, message);
        self.log("detached turn: {s}: {s}", .{ code, message });
    }

    fn startExecFor(self: *Server, conn_id: u32, c: ?*Conn, req_id: u64, h: be.ExecHandle) void {
        const e = self.gpa.create(Exec) catch {
            killReapClose(h);
            return self.sendErrorOpt(c, req_id, protocol.code.internal, "out of memory; process killed");
        };
        e.* = .{ .id = self.newId(), .conn_id = conn_id, .req_id = req_id, .out_fd = h.stdout_fd, .err_fd = h.stderr_fd, .pidfd = h.pidfd, .pid = pidOfPidfd(h.pidfd), .cg_fd = h.cg_fd, .oom_fd = h.oom_fd, .oom_base = h.oom_base };
        if (h.warning.len > 0) e.warning = self.gpa.dupe(u8, h.warning) catch &.{};
        if (e.cg_fd < 0) e.pidns_ino = pidNsIno(e.pid);
        self.execs.append(self.gpa, e) catch {
            e.oom_fd = -1; // killReapClose closes it
            e.cg_fd = -1;
            self.destroyExec(e);
            killReapClose(h);
            return self.sendErrorOpt(c, req_id, protocol.code.internal, "out of memory; process killed");
        };
        if (!self.watchExec(e)) {
            // Roll back: unregister, kill, reap, report.
            _ = self.execs.pop();
            for ([_]i32{ e.out_fd, e.err_fd, e.pidfd }) |fd| if (fd >= 0) self.loop.remove(fd);
            e.oom_fd = -1; // killReapClose closes it
            e.cg_fd = -1;
            self.destroyExec(e);
            killReapClose(h);
            return self.sendErrorOpt(c, req_id, protocol.code.internal, "cannot watch the process; killed");
        }
    }

    /// startExec for an agent turn: the sink parses stdout; a deadline
    /// and the instance cgroup kill the whole tree on timeout.
    fn startTurn(self: *Server, conn_id: u32, c: ?*Conn, req_id: u64, name: []const u8, th: be.TurnHandle, caller: be.Caller, prompt: []const u8, timeout_s: ?u64, waited_ms: u64) void {
        const before = self.execs.items.len;
        self.startExecFor(conn_id, c, req_id, th.exec);
        if (self.execs.items.len == before) {
            // Not taken (startExec killed and reported it): end the turn.
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            const fin = th.sink.finish(ar.allocator(), .{ .cancelled = true });
            self.publishTurnEvents(fin.events);
            closeFd(th.kill_fd);
            return;
        }
        const e = self.execs.items[self.execs.items.len - 1];
        self.metrics.turnStarted(waited_ms);
        self.metricsDirty();
        e.turn = th.sink;
        e.kill_fd = th.kill_fd;
        e.turn_name = self.gpa.dupe(u8, name) catch &.{};
        e.turn_prompt = self.gpa.dupe(u8, prompt) catch &.{};
        e.turn_caller = caller;
        e.turn_timeout_s = timeout_s;
        const ms: i64 = @intCast(@min(th.timeout_ms, 365 * 24 * 3600 * 1000));
        e.deadline = loop_mod.nowMs() +| ms;
    }

    // ---- turn admission queue (card a2-admit) ----

    /// Queue turn `e` once more (lost-session retry, jf2-turn). null =
    /// queued (or started at once without admission); else why not.
    fn requeueTurn(self: *Server, a: std.mem.Allocator, e: *Exec) ?protocol.ErrorBody {
        const caller = e.turn_caller;
        const slots = self.backend.turnSlots(a, e.turn_name) orelse {
            switch (self.backend.turn(a, caller, .{ .name = e.turn_name, .prompt = e.turn_prompt, .timeout_s = e.turn_timeout_s, .session = if (e.turn_session.len > 0) e.turn_session else null })) {
                .fail => |f| return f,
                .ok => |th| {
                    const before = self.execs.items.len;
                    self.startTurn(e.conn_id, self.conns.get(e.conn_id), e.req_id, e.turn_name, th, caller, e.turn_prompt, e.turn_timeout_s, 0);
                    if (self.execs.items.len > before) self.execs.items[self.execs.items.len - 1].retried = true;
                    return null;
                },
            }
        };
        const ck = self.backend.turnCheck(a, e.turn_name) orelse be.TurnCheck{};
        if (ck.err) |f| return f;
        if (self.turnq.count() >= slots.max_queued) return .{ .code = protocol.code.limit_reached, .message = "the turn queue is full; the lost-session retry was not queued; send the turn again" };
        const nm = self.gpa.dupe(u8, e.turn_name) catch return .{ .code = protocol.code.internal, .message = "out of memory" };
        const pr = self.gpa.dupe(u8, e.turn_prompt) catch {
            self.gpa.free(nm);
            return .{ .code = protocol.code.internal, .message = "out of memory" };
        };
        const q: QueuedTurn = .{
            .conn_id = e.conn_id,
            .req_id = e.req_id,
            .name = nm,
            .prompt = pr,
            .timeout_s = e.turn_timeout_s,
            .uid = caller.uid,
            .gid = caller.gid,
            .since_ms = loop_mod.nowMs(),
            .created_ms = ck.created_ms,
            .owner = self.backend.owner(e.turn_name),
            .retried = true,
            .session = if (e.turn_session.len > 0) (self.gpa.dupe(u8, e.turn_session) catch &.{}) else &.{},
        };
        _ = self.turnq.pushMeta(self.gpa, std.math.maxInt(u32), nm, q.since_ms, q, self.backend.turnMeta(a, e.turn_name)) catch {
            self.gpa.free(nm);
            self.gpa.free(pr);
            return .{ .code = protocol.code.internal, .message = "out of memory" };
        };
        self.turnq_bytes += pr.len;
        self.turnq_dirty = true;
        return null;
    }

    /// Drop every queued turn of instance `name` now (hibernate, destroy),
    /// whatever its backend check says later.
    fn dropQueuedFor(self: *Server, a: std.mem.Allocator, name: []const u8, what: []const u8) void {
        var i: usize = 0;
        while (i < self.turnq.items.items.len) {
            if (!std.mem.eql(u8, self.turnq.items.items[i].payload.name, name)) {
                i += 1;
                continue;
            }
            const msg = std.fmt.allocPrint(a, "instance '{s}' was {s} while this turn waited in the admission queue; it did not run", .{ name, what }) catch "instance stopped while the turn waited";
            self.refuseQueued(a, self.turnq.removeAt(i).payload, .{ .code = protocol.code.invalid_state, .message = msg });
        }
    }

    fn freeQueued(self: *Server, q: QueuedTurn) void {
        self.turnq_bytes -|= q.prompt.len;
        self.gpa.free(q.name);
        self.gpa.free(q.prompt);
        self.gpa.free(q.session);
    }

    fn attachesFor(self: *const Server, conn_id: u32) usize {
        var n: usize = 0;
        for (self.attaches.items) |at| n += @intFromBool(at.conn_id == conn_id);
        return n;
    }

    fn queuedFor(self: *const Server, conn_id: u32) usize {
        var n: usize = 0;
        for (self.turnq.items.items) |q| n += @intFromBool(q.payload.conn_id == conn_id);
        return n;
    }

    /// Queued turns (tests, status).
    pub fn queuedTurns(self: *const Server) usize {
        return self.turnq.count();
    }

    fn turnQueuedFor(self: *const Server, inst: []const u8) bool {
        for (self.turnq.items.items) |e| if (std.mem.eql(u8, e.payload.name, inst)) return true;
        return false;
    }

    fn turnBusy(self: *Server, inst: []const u8) bool {
        for (self.execs.items) |e| if (e.turn != null and std.mem.eql(u8, e.turn_name, inst)) return true;
        return false;
    }

    /// `<inst>.turn.<what>`: to the turn's client (if any) and to awaiters
    /// that may see `owner`'s events.
    fn turnEvent(self: *Server, conn: ?*Conn, req_id: u64, name: []const u8, what: []const u8, payload: std.json.Value, owner: ?u32) void {
        var tb: [320]u8 = undefined;
        const topic = std.fmt.bufPrint(&tb, "{s}.turn.{s}", .{ name, what }) catch return;
        const seq = self.nextSeq() orelse {
            self.log("events: no seq could be allocated (journal seq floor not writable); {s} not delivered", .{topic});
            return;
        };
        if (conn) |cn| if (!cn.closing) self.queue(cn, .{ .event = .{ .id = req_id, .topic = topic, .source = "pelican", .seq = seq, .payload = payload } });
        self.noteTerminal(topic, payload);
        _ = self.deliver(topic, "pelican", seq, payload, owner, true);
    }

    /// Keep `<inst>.agent.result` / `<inst>.turn.error` as the instance's
    /// last result (LastResult).
    pub fn noteTerminal(self: *Server, topic: []const u8, payload: ?std.json.Value) void {
        self.noteTerminalAt(topic, payload, loop_mod.wallMs());
    }

    fn noteTerminalAt(self: *Server, topic: []const u8, payload: ?std.json.Value, ended_ms: i64) void {
        const pl = payload orelse std.json.Value.null;
        const is_result = std.mem.endsWith(u8, topic, ".agent.result");
        const sfx: usize = if (is_result) ".agent.result".len else if (std.mem.endsWith(u8, topic, ".turn.error")) ".turn.error".len else return;
        const name = topic[0 .. topic.len - sfx];
        if (name.len == 0) return;
        var r: LastResult = .{ .ok = is_result and (protocol.getBool(pl, "ok") orelse false), .ended_ms = ended_ms };
        const c = utf8Cut(protocol.getStr(pl, if (is_result) "error" else "code") orelse "", r.code_buf.len);
        @memcpy(r.code_buf[0..c.len], c);
        r.code_len = @intCast(c.len);
        const m = utf8Cut(protocol.getStr(pl, "message") orelse "", max_last_msg);
        @memcpy(r.msg_buf[0..m.len], m);
        r.msg_len = @intCast(m.len);
        if (self.last_results.getPtr(name)) |old| {
            old.* = r;
            return;
        }
        if (self.last_results.count() >= max_last_results) return;
        const k = self.gpa.dupe(u8, name) catch return;
        self.last_results.put(self.gpa, k, r) catch self.gpa.free(k);
    }

    fn forgetLastResult(self: *Server, name: []const u8) void {
        if (self.last_results.fetchRemove(name)) |kv| self.gpa.free(kv.key);
    }

    fn clearLastResults(self: *Server) void {
        var it = self.last_results.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        self.last_results.deinit(self.gpa);
    }

    fn lastResultJson(a: std.mem.Allocator, r: *const LastResult) !std.json.Value {
        var o = Obj.init(a);
        try o.boolean(a, "ok", r.ok);
        if (r.code_len > 0) try o.str(a, "code", try a.dupe(u8, r.code()));
        try o.str(a, "message", try a.dupe(u8, r.message()));
        try o.int(a, "ended_ms", r.ended_ms);
        return o.value();
    }

    /// Accept a turn: checks that need no slot, then the queue (bounded).
    /// Nothing starts here: the next loop pass dispatches (pumpTurns) and
    /// then announces what still waits (`<inst>.turn.queued`, and the
    /// `--detach` reply).
    /// dx-sched: `deadline_ms` = start within this many ms (the `deadline`
    /// policy; null = none). dx-env: `session` = the agent session.
    fn enqueueTurn(self: *Server, c: *Conn, a: std.mem.Allocator, req_id: u64, name: []const u8, prompt: []const u8, timeout_s: ?u64, detach: bool, max_queued: u32, session: ?[]const u8, deadline_ms: ?u64) void {
        const ck = self.backend.turnCheck(a, name) orelse be.TurnCheck{};
        if (ck.err) |f| return self.sendFail(c, req_id, f);
        const lq = self.limits().l;
        if (prompt.len == 0 or prompt.len > lq.max_prompt_upload)
            return self.sendError(c, req_id, protocol.code.bad_params, std.fmt.allocPrint(a, "prompt must be 1 byte to {d} bytes (limits.max_prompt_upload)", .{lq.max_prompt_upload}) catch "prompt too large");
        if (self.turnq.count() >= max_queued)
            return self.sendError(c, req_id, protocol.code.limit_reached, std.fmt.allocPrint(a, "the turn queue is full ({d} waiting, governor.max_queued_turns); retry later", .{self.turnq.count()}) catch "the turn queue is full");
        if (self.turnq_bytes + self.uploads.prompt_bytes + prompt.len > lq.max_queued_prompts)
            return self.sendError(c, req_id, protocol.code.limit_reached, "queued prompts hold too much memory; retry later");
        const nm = self.gpa.dupe(u8, name) catch return self.sendError(c, req_id, protocol.code.internal, "out of memory");
        const pr = self.gpa.dupe(u8, prompt) catch {
            self.gpa.free(nm);
            return self.sendError(c, req_id, protocol.code.internal, "out of memory");
        };
        const q: QueuedTurn = .{
            .conn_id = if (detach) 0 else c.id,
            .reply_conn = if (detach) c.id else 0,
            .req_id = req_id,
            .name = nm,
            .prompt = pr,
            .timeout_s = timeout_s,
            .uid = c.uid,
            .gid = c.gid,
            .since_ms = loop_mod.nowMs(),
            .created_ms = ck.created_ms,
            .owner = self.backend.owner(name),
            .session = if (session) |sn| (self.gpa.dupe(u8, sn) catch &.{}) else &.{},
        };
        var meta = self.backend.turnMeta(a, name);
        if (deadline_ms) |d| meta.deadline_ms = q.since_ms +| @as(i64, @intCast(d));
        _ = self.turnq.pushMeta(self.gpa, std.math.maxInt(u32), nm, q.since_ms, q, meta) catch {
            self.gpa.free(nm);
            self.gpa.free(pr);
            self.gpa.free(q.session);
            return self.sendError(c, req_id, protocol.code.internal, "out of memory");
        };
        self.turnq_bytes += pr.len;
        self.turnq_dirty = true;
    }

    /// p6-fix: a lifecycle schedule tick's turn: queued like a `--detach`
    /// turn with no client (events `<inst>.turn.*` go to its owner and to
    /// `await`), owned by the instance's owner.
    fn enqueueScheduled(self: *Server, a: std.mem.Allocator, name: []const u8, prompt: []const u8) void {
        const ck = self.backend.turnCheck(a, name) orelse be.TurnCheck{};
        if (ck.err) |f| return self.log("scheduled turn on {s}: skipped: {s}: {s}", .{ name, f.code, f.message });
        const lq = self.limits().l;
        if (prompt.len == 0 or prompt.len > lq.max_prompt_upload or self.turnq_bytes + self.uploads.prompt_bytes + prompt.len > lq.max_queued_prompts)
            return self.log("scheduled turn on {s}: skipped: prompt does not fit the limits", .{name});
        for (self.turnq.items.items) |e| if (std.mem.eql(u8, e.payload.name, name))
            return self.log("scheduled turn on {s}: skipped: a turn is already queued", .{name});
        const nm = self.gpa.dupe(u8, name) catch return;
        const pr = self.gpa.dupe(u8, prompt) catch {
            self.gpa.free(nm);
            return;
        };
        const owner = self.backend.owner(name);
        const q: QueuedTurn = .{
            .conn_id = 0,
            .req_id = 0,
            .name = nm,
            .prompt = pr,
            .timeout_s = null,
            .uid = owner orelse linux.geteuid(),
            .gid = linux.getegid(),
            .since_ms = loop_mod.nowMs(),
            .created_ms = ck.created_ms,
            .owner = owner,
        };
        const meta = self.backend.turnMeta(a, name);
        _ = self.turnq.pushMeta(self.gpa, std.math.maxInt(u32), nm, q.since_ms, q, meta) catch {
            self.gpa.free(nm);
            self.gpa.free(pr);
            return;
        };
        self.turnq_bytes += pr.len;
        self.turnq_dirty = true;
    }

    /// Why queued turn `q` may not run (any more): it waited past
    /// governor.queue_timeout, or its instance was destroyed, replaced by a
    /// same-name instance, re-owned, hibernated or storage-stopped. null =
    /// it may. `checks` caches turn_check per instance for one pass.
    fn queuedRefusal(self: *Server, a: std.mem.Allocator, q: *const QueuedTurn, now: i64, checks: ?*std.StringHashMapUnmanaged(be.TurnCheck)) ?protocol.ErrorBody {
        const lim = self.turnq_timeout_ms;
        if (lim > 0 and now - q.since_ms >= @as(i64, @intCast(@min(lim, std.math.maxInt(i32)))))
            return .{ .code = protocol.code.timeout, .message = std.fmt.allocPrint(a, "turn on '{s}' waited {d} s in the admission queue without a free slot (governor.queue_timeout); {d} turns still queued; see `pelican status`", .{ q.name, @divTrunc(now - q.since_ms, 1000), self.turnq.count() -| 1 }) catch "turn timed out in the admission queue" };
        const ck: be.TurnCheck = blk: {
            if (checks) |m| if (m.get(q.name)) |hit| break :blk hit;
            const r = self.backend.turnCheck(a, q.name) orelse return null;
            if (r.queue_timeout_ms) |t| self.turnq_timeout_ms = t;
            // Keyed by a copy: the entry (and its name) may be freed.
            if (checks) |m| m.put(a, a.dupe(u8, q.name) catch break :blk r, r) catch {};
            break :blk r;
        };
        if (ck.err) |e| {
            if (std.mem.eql(u8, e.code, protocol.code.not_found))
                return .{ .code = protocol.code.invalid_state, .message = std.fmt.allocPrint(a, "instance '{s}' was destroyed while this turn was queued; the turn was dropped", .{q.name}) catch "instance destroyed; queued turn dropped" };
            return .{ .code = e.code, .message = std.fmt.allocPrint(a, "queued turn dropped: {s}", .{e.message}) catch e.message };
        }
        const same_owner = if (q.owner) |o| (if (self.backend.owner(q.name)) |now_o| now_o == o else false) else self.backend.owner(q.name) == null;
        if (ck.created_ms != q.created_ms or !same_owner)
            return .{ .code = protocol.code.invalid_state, .message = std.fmt.allocPrint(a, "instance '{s}' was destroyed and replaced while this turn was queued; the turn was dropped (it never runs on another instance)", .{q.name}) catch "instance replaced; queued turn dropped" };
        return null;
    }

    /// Fail queued turn `q` (already removed): its client gets the error,
    /// a detached turn a `<inst>.turn.error` event for its owner (or the
    /// pending `--detach` reply).
    fn refuseQueued(self: *Server, a: std.mem.Allocator, q: QueuedTurn, f: protocol.ErrorBody) void {
        defer self.freeQueued(q);
        if (q.conn_id != 0) {
            if (self.conns.get(q.conn_id)) |cn| if (!cn.closing) self.sendFail(cn, q.req_id, f);
        } else if (q.reply_conn != 0) {
            if (self.conns.get(q.reply_conn)) |cn| if (!cn.closing) self.sendFail(cn, q.req_id, f);
        } else self.log("detached turn on {s}: {s}: {s}", .{ q.name, f.code, f.message });
        self.queuedTurnError(a, &q, f);
    }

    /// `<inst>.turn.error` for a queued turn that ends without starting
    /// (refused, failed to start, cancelled): followers (`await --until
    /// result`) always get a terminal event, attached or detached.
    fn queuedTurnError(self: *Server, a: std.mem.Allocator, q: *const QueuedTurn, f: protocol.ErrorBody) void {
        var o = Obj.init(a);
        o.str(a, "code", f.code) catch {};
        o.str(a, "message", f.message) catch {};
        o.boolean(a, "detached", q.conn_id == 0) catch {};
        self.turnEvent(null, q.req_id, q.name, "error", o.value(), q.owner);
    }

    /// A queued attached turn whose client went away: cancelled, never
    /// started; followers get its turn.error.
    fn cancelQueued(self: *Server, q: QueuedTurn) void {
        defer self.freeQueued(q);
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        self.queuedTurnError(ar.allocator(), &q, .{ .code = protocol.code.shutting_down, .message = "the turn's client disconnected while it waited in the admission queue; it was cancelled and never ran" });
    }

    /// Drop every queued turn that may no longer run (queuedRefusal).
    fn sweepQueuedTurns(self: *Server) void {
        if (self.turnq.count() == 0) return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        var checks: std.StringHashMapUnmanaged(be.TurnCheck) = .empty;
        const now = loop_mod.nowMs();
        var i: usize = 0;
        while (i < self.turnq.items.items.len) {
            const f = self.queuedRefusal(a, &self.turnq.items.items[i].payload, now, &checks) orelse {
                i += 1;
                continue;
            };
            self.refuseQueued(a, self.turnq.removeAt(i).payload, f);
        }
    }

    /// dx-sched: hand the queued turns (bounded, no prompts) to the
    /// backend before its tick, for an external proposer's snapshot.
    fn schedQueue(self: *Server, a: std.mem.Allocator) void {
        const n = @min(self.turnq.count(), 1024);
        const v = a.alloc(admit_ext.QueuedTurn, n) catch return;
        const now = loop_mod.nowMs();
        for (self.turnq.items.items[0..n], v) |*e, *o| o.* = .{
            .id = e.ticket,
            .instance = e.inst,
            .waited_ms = @intCast(@max(0, now - e.arrived_ms)),
            .priority = e.meta.priority,
            .memory = e.meta.memory,
            .deadline_in_ms = if (e.meta.deadline_ms) |d| d - now else null,
        };
        self.backend.schedQueue(v);
    }

    /// Heads tried per pump step when the first does not fit.
    const max_head_scan = 16;

    /// Start queued turns while the backend has a slot (fair order:
    /// governor.admit.Queue.heads). A head refused only for its own kind's
    /// memory does not block the other instances' heads. Then announce
    /// what still waits.
    fn pumpTurns(self: *Server) void {
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        var guard: usize = 0;
        outer: while (self.turnq.count() > 0 and guard < 4096) : (guard += 1) {
            _ = ar.reset(.retain_capacity);
            const a = ar.allocator();
            const hs = self.turnq.headsOrdered(a, self, turnBusy, max_head_scan, self.backend.turnOrder(), loop_mod.nowMs()) catch break;
            // A head refused for its kind's memory keeps its round-robin
            // place: dispatching a later head past it leaves the cursor.
            var skipped = false;
            for (hs) |idx| {
                const now = loop_mod.nowMs();
                // Invalid entries go before any slot check.
                if (self.queuedRefusal(a, &self.turnq.items.items[idx].payload, now, null)) |f| {
                    self.refuseQueued(a, self.turnq.removeAt(idx).payload, f);
                    continue :outer;
                }
                {
                    const q = &self.turnq.items.items[idx].payload;
                    // Client gone or going: cancelled, never started.
                    if (q.conn_id != 0) if (self.conns.get(q.conn_id)) |cn| {
                        if (cn.closing) {
                            self.cancelQueued(self.turnq.removeAt(idx).payload);
                            continue :outer;
                        }
                    } else {
                        self.cancelQueued(self.turnq.removeAt(idx).payload);
                        continue :outer;
                    };
                }
                const slots = self.backend.turnSlots(a, self.turnq.items.items[idx].inst) orelse break :outer;
                self.turnq_timeout_ms = slots.queue_timeout_ms;
                if (!slots.open) {
                    if (slots.kind_bound) {
                        skipped = true;
                        continue; // another kind may fit
                    }
                    break :outer;
                }
                const e = if (skipped) self.turnq.takeKeepCursor(idx) else self.turnq.take(idx);
                self.dispatchQueued(a, e.payload, slots);
                continue :outer;
            }
            break;
        }
        self.announceQueued();
    }

    fn dispatchQueued(self: *Server, a: std.mem.Allocator, q: QueuedTurn, slots: be.TurnSlots) void {
        defer self.freeQueued(q);
        const conn: ?*Conn = if (q.conn_id != 0) self.conns.get(q.conn_id) else null;
        const reply: ?*Conn = if (q.reply_conn != 0) self.conns.get(q.reply_conn) else null;
        switch (self.backend.turn(a, .{ .uid = q.uid, .gid = q.gid }, .{ .name = q.name, .prompt = q.prompt, .timeout_s = q.timeout_s, .session = if (q.session.len > 0) q.session else null })) {
            .fail => |f| {
                if (conn) |cn| {
                    self.sendFail(cn, q.req_id, f);
                } else if (reply != null and !reply.?.closing) {
                    self.sendFail(reply.?, q.req_id, f);
                } else self.log("detached turn on {s}: {s}: {s}", .{ q.name, f.code, f.message });
                self.queuedTurnError(a, &q, f);
            },
            .ok => |th| {
                {
                    var o = Obj.init(a);
                    o.int(a, "waited_ms", @max(0, loop_mod.nowMs() - q.since_ms)) catch {};
                    o.int(a, "live", slots.live + 1) catch {};
                    o.int(a, "limit", slots.limit) catch {};
                    o.boolean(a, "detached", q.conn_id == 0) catch {};
                    self.turnEvent(conn, q.req_id, q.name, "started", o.value(), q.owner);
                }
                if (reply) |cn| if (!cn.closing) {
                    var o = Obj.init(a);
                    o.str(a, "instance", q.name) catch {};
                    o.boolean(a, "detached", true) catch {};
                    o.str(a, "state", "running") catch {};
                    self.sendResult(cn, q.req_id, o.value());
                };
                const before = self.execs.items.len;
                self.startTurn(q.conn_id, conn, q.req_id, q.name, th, .{ .uid = q.uid, .gid = q.gid }, q.prompt, q.timeout_s, @intCast(@max(0, loop_mod.nowMs() - q.since_ms)));
                if (q.retried and self.execs.items.len > before) self.execs.items[self.execs.items.len - 1].retried = true;
                if (q.session.len > 0 and self.execs.items.len > before) self.execs.items[self.execs.items.len - 1].turn_session = self.gpa.dupe(u8, q.session) catch &.{};
            },
        }
    }

    /// After a pump: every turn still waiting that was not announced yet
    /// gets its `<inst>.turn.queued` event (place in dispatch order,
    /// live/K, why) and, for `--detach`, its reply. Places that moved are
    /// re-sent (`update: true`) in one batched pass at most every
    /// queue_update_ms, at most max_queue_updates_per_pass per pass.
    fn announceQueued(self: *Server) void {
        const n = self.turnq.count();
        if (n == 0) return;
        const t0 = loop_mod.nowUs();
        defer self.turnq_announce_max_us = @max(self.turnq_announce_max_us, loop_mod.nowUs() - t0);
        const ms = loop_mod.nowMs();
        const do_update = ms - self.turnq_update_ms >= queue_update_ms;
        const fresh = for (self.turnq.items.items) |e| {
            if (!e.payload.announced) break true;
        } else false;
        if (!fresh and !do_update) return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const ranks = self.turnq.ranksOrdered(a, self.backend.turnOrder(), loop_mod.nowMs()) catch return;
        var why: ?be.TurnSlots = null;
        // New entries first (each owes its first event / detach reply).
        if (fresh) for (self.turnq.items.items, 0..) |*e, i| {
            if (e.payload.announced) continue;
            self.sendQueued(a, &e.payload, ranks[i], n, false, &why);
        };
        if (!do_update) return;
        self.turnq_update_ms = ms;
        var sent: usize = 0;
        var k: usize = 0;
        const start = self.turnq_update_cursor % n;
        while (k < n and sent < max_queue_updates_per_pass) : (k += 1) {
            const i = (start + k) % n;
            const q = &self.turnq.items.items[i].payload;
            if (q.sent_pos == ranks[i]) continue;
            self.sendQueued(a, q, ranks[i], n, true, &why);
            sent += 1;
        }
        self.turnq_update_cursor = start + k;
        self.turnq_update_sent = sent;
    }

    /// One `<inst>.turn.queued` event for `q` at `pos` of `total` (and its
    /// pending `--detach` reply). `why`: turn slots, read once per pass.
    fn sendQueued(self: *Server, a: std.mem.Allocator, q: *QueuedTurn, pos: u32, total: usize, update: bool, why: *?be.TurnSlots) void {
        q.announced = true;
        q.sent_pos = pos;
        const now = why.* orelse (self.backend.turnSlots(a, q.name) orelse be.TurnSlots{ .limit = 0, .live = 0, .open = false });
        why.* = now;
        const conn: ?*Conn = if (q.conn_id != 0) self.conns.get(q.conn_id) else null;
        var o = Obj.init(a);
        o.int(a, "position", pos) catch {};
        o.int(a, "queued", total) catch {};
        o.int(a, "live", now.live) catch {};
        o.int(a, "limit", now.limit) catch {};
        o.str(a, "why", if (self.turnBusy(q.name)) own_turn_why else now.why) catch {};
        o.boolean(a, "detached", q.conn_id == 0) catch {};
        if (update) o.boolean(a, "update", true) catch {};
        self.turnEvent(conn, q.req_id, q.name, "queued", o.value(), q.owner);
        if (q.reply_conn != 0) {
            if (self.conns.get(q.reply_conn)) |cn| if (!cn.closing) {
                var r = Obj.init(a);
                r.str(a, "instance", q.name) catch {};
                r.boolean(a, "detached", true) catch {};
                r.str(a, "state", "queued") catch {};
                r.int(a, "position", pos) catch {};
                self.sendResult(cn, q.req_id, r.value());
            };
            q.reply_conn = 0;
        }
    }

    /// Kill a turn's whole process tree: cgroup.kill on its instance
    /// cgroup (tool children too), then SIGKILL its pidfd.
    fn killTurn(e: *Exec) void {
        if (e.kill_fd >= 0) {
            const rc = linux.openat(e.kill_fd, "cgroup.kill", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
            if (linux.errno(rc) == .SUCCESS) {
                const fd: i32 = @intCast(rc);
                _ = linux.write(fd, "1", 1);
                closeFd(fd);
            }
        }
        if (e.pidfd >= 0 and !e.exited) _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
    }

    /// Plain execs on an instance the backend stopped for storage (frozen:
    /// the exec would hang with it, silently): the leader is killed (a
    /// fatal signal ends a frozen task), our pipe ends are closed (frozen
    /// children may hold theirs open forever), and once the leader is
    /// reaped the client gets the backend's reason as an error.
    fn stopExecs(self: *Server, a: std.mem.Allocator) void {
        const f = self.backend.vt.exec_stop orelse return;
        var i: usize = 0;
        while (i < self.execs.items.len) {
            const e = self.execs.items[i];
            if (e.turn != null or e.inst.len == 0 or e.stop_len > 0) {
                i += 1;
                continue;
            }
            const why = f(self.backend.ptr, a, e.inst) orelse {
                i += 1;
                continue;
            };
            // Every process of the exec's session goes, not only the
            // leader: frozen background children (`dd & ...; wait`) would
            // otherwise hold their files open, so neither a truncate nor
            // a host rm gave the space back (jf2-root2). A fatal signal
            // ends a frozen task; the session id cannot be reused while
            // any member lives.
            if (e.cg_fd >= 0) {
                cgroup.killGroupFd(e.cg_fd) catch |err| self.log("exec on {s}: cgroup.kill of its exec cgroup failed: {s}", .{ e.inst, @errorName(err) });
            } else {
                // Unscoped once the leader is reaped (its pid could be
                // reused): only members of the exec's pid namespace.
                const killed = killSession(e.pid, e.pidns_ino);
                if (killed > 0) self.log("exec on {s}: killed {d} process(es) of its session", .{ e.inst, killed });
            }
            if (e.exited) {
                // The leader already exited on its own: its exit status
                // stands. Hand over what its pipes hold now (frozen
                // descendants may keep them open, so no EOF is awaited).
                self.drainExec(e);
            } else {
                const n = @min(why.len, e.stop_msg.len);
                @memcpy(e.stop_msg[0..n], why[0..n]);
                e.stop_len = n;
                self.log("exec on {s}: {s}", .{ e.inst, e.stop_msg[0..n] });
                if (e.pidfd >= 0) _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
            }
            for ([_]*i32{ &e.out_fd, &e.err_fd }) |fd| if (fd.* >= 0) {
                self.loop.remove(fd.*);
                _ = linux.close(fd.*);
                fd.* = -1;
            };
            const before = self.execs.items.len;
            self.settleExec(e, self.conns.get(e.conn_id));
            if (self.execs.items.len == before) i += 1;
        }
    }

    /// Forward what an exec's pipes hold right now (bounded: at most
    /// `max_drain_chunks` reads per pipe; never waits).
    fn drainExec(self: *Server, e: *Exec) void {
        for ([_]Kind{ .exec_out, .exec_err }) |kind| {
            var k: u32 = 0;
            while (k < max_drain_chunks) : (k += 1) {
                const fd = if (kind == .exec_out) e.out_fd else e.err_fd;
                if (fd < 0) break;
                var avail: c_int = 0;
                if (linux.errno(linux.ioctl(fd, linux.T.FIONREAD, @intFromPtr(&avail))) != .SUCCESS or avail <= 0) break;
                self.onExec(e, kind);
            }
        }
    }

    /// Turns past their deadline are killed; their exit then reports the
    /// timeout. A turn whose leader exited and whose grace period ended:
    /// the tree is killed, its pipes closed, and it completes now.
    fn expireTurns(self: *Server, now: i64) void {
        var i: usize = 0;
        while (i < self.execs.items.len) {
            const e = self.execs.items[i];
            if (e.turn == null or e.timed_out or now < e.deadline) {
                i += 1;
                continue;
            }
            if (!e.exited) {
                e.timed_out = true;
                self.log("turn on {s}: timed out; killing its process tree", .{e.turn_name});
                killTurn(e);
                i += 1;
                continue;
            }
            // Grace over: whatever still holds the pipes dies with the tree.
            self.log("turn on {s}: pipes still open {d} ms after the agent exited; killing what is left", .{ e.turn_name, turn_grace_ms });
            killTurn(e);
            for ([_]*i32{ &e.out_fd, &e.err_fd }) |fd| if (fd.* >= 0) {
                self.loop.remove(fd.*);
                _ = linux.close(fd.*);
                fd.* = -1;
            };
            const before = self.execs.items.len;
            self.settleExec(e, self.conns.get(e.conn_id));
            if (self.execs.items.len == before) i += 1;
        }
    }

    /// One seq space (jf2-turn): every event the server publishes takes
    /// its seq from the backend's journal allocator (persisted floor), so a
    /// seq is never reused, not even across a restart.
    /// null: the backend allocates seqs but could not (seq floor not
    /// writable): the event is not delivered rather than numbered from a
    /// private counter a restart could repeat. A backend without an
    /// allocator (no journal) is numbered here.
    fn nextSeq(self: *Server) ?u64 {
        if (!self.backend.hasSeqAllocator()) {
            self.emitted += 1;
            return self.emitted;
        }
        const s = self.backend.takeSeq();
        if (s == 0) return null;
        return self.noteSeq(s);
    }

    /// A turn event's seq, allocated when it is sent: journaled (its own
    /// seq) when `durable`, else from the allocator. null = not delivered.
    fn turnSeq(self: *Server, ev: be.Event) ?u64 {
        if (ev.durable) if (self.backend.journalEvent(ev.topic, ev.source, ev.payload, ev.owner)) |js| {
            if (js != 0) return self.noteSeq(js);
            self.log("events: {s} could not be journaled; delivered unjournaled", .{ev.topic});
        };
        return self.nextSeq();
    }

    /// A seq the backend gave; the local fallback counter stays above it.
    fn noteSeq(self: *Server, s: u64) u64 {
        self.emitted = @max(self.emitted, s);
        return s;
    }

    /// A slow turn client's backlog past this stops taking droppable turn
    /// events (text deltas coalesce); below `turn_resume_out` they flow
    /// again, after a notice saying what was dropped.
    fn turnSoftOut(self: *const Server) usize {
        return self.opts.max_out / 2;
    }
    fn turnResumeOut(self: *const Server) usize {
        return self.opts.max_out / 8;
    }
    /// Text kept for a slow client while its deltas are coalesced.
    const max_coalesced: usize = 256 * 1024;

    fn droppable(topic: []const u8) bool {
        const kinds = [_][]const u8{ ".agent.text_delta", ".agent.text", ".agent.tool_use", ".agent.tool_result", ".agent.usage" };
        for (kinds) |k| if (std.mem.endsWith(u8, topic, k)) return true;
        return false;
    }

    /// Owed to a slow turn client: the coalesced text as one text_delta
    /// and a notice of what was dropped.
    fn flushTurnBacklog(self: *Server, e: *Exec, cn: *Conn) void {
        if (e.dropped == 0 and e.coalesced.items.len == 0) return;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const a = ar.allocator();
        const head = e.turn_name;
        const inst = e.turn_name;
        const agent = e.turn_agent[0..e.turn_agent_len];
        if (e.coalesced.items.len > 0) {
            var o = Obj.init(a);
            o.str(a, "instance", inst) catch {};
            o.str(a, "agent", agent) catch {};
            o.str(a, "text", e.coalesced.items) catch {};
            o.boolean(a, "coalesced", true) catch {};
            const topic = std.fmt.allocPrint(a, "{s}.agent.text_delta", .{head}) catch "";
            if (self.nextSeq()) |sq| self.queue(cn, .{ .event = .{ .id = e.req_id, .topic = topic, .source = "pelican", .seq = sq, .payload = o.value() } });
        }
        var o = Obj.init(a);
        o.str(a, "instance", inst) catch {};
        o.str(a, "agent", agent) catch {};
        o.str(a, "message", std.fmt.allocPrint(a, "this client fell behind: {d} events were dropped and {d} bytes of text deltas coalesced; the turn kept running", .{ e.dropped, e.coalesced.items.len }) catch "client fell behind; events dropped") catch {};
        o.int(a, "dropped", e.dropped) catch {};
        const topic = std.fmt.allocPrint(a, "{s}.agent.notice", .{head}) catch "";
        if (self.nextSeq()) |sq| self.queue(cn, .{ .event = .{ .id = e.req_id, .topic = topic, .source = "pelican", .seq = sq, .payload = o.value() } });
        self.log("turn client {d}: fell behind; {d} events dropped, {d} text bytes coalesced", .{ cn.id, e.dropped, e.coalesced.items.len });
        e.dropped = 0;
        e.coalesced.clearAndFree(self.gpa);
    }

    /// Stream turn events to the turn's client and to matching awaiters.
    /// A client that falls behind never gets its turn killed: past
    /// turnSoftOut its droppable events are dropped (text deltas
    /// coalesced), and it gets a notice once it catches up; session,
    /// result and error events always go through.
    fn sendTurnEvents(self: *Server, e: *Exec, conn: ?*Conn, evs: []const be.Event) void {
        for (evs) |ev| {
            var send_to: ?*Conn = null;
            if (conn) |cn| if (!cn.closing) send: {
                if (droppable(ev.topic) and self.turnClientBehind(e, cn)) {
                    if (e.turn_agent_len == 0) if (protocol.getStr(ev.payload orelse .null, "agent")) |ag| {
                        e.turn_agent_len = @min(ag.len, e.turn_agent.len);
                        @memcpy(e.turn_agent[0..e.turn_agent_len], ag[0..e.turn_agent_len]);
                    };
                    const text = if (std.mem.endsWith(u8, ev.topic, ".agent.text_delta")) protocol.getStr(ev.payload orelse .null, "text") else null;
                    // Coalesced text counts in the shared buffer budget;
                    // past it, deltas are dropped too.
                    const room = self.buffered() + (if (text) |t| t.len else 0) <= self.opts.max_buffered;
                    if (text != null and room and e.coalesced.items.len + text.?.len <= max_coalesced) {
                        e.coalesced.appendSlice(self.gpa, text.?) catch {
                            e.dropped += 1;
                        };
                    } else e.dropped += 1;
                    break :send;
                }
                // What it missed goes first, so seqs follow send order.
                self.flushTurnBacklog(e, cn);
                if (!cn.closing) send_to = cn;
            };
            // Numbered now, after anything sent before it.
            const seq = self.turnSeq(ev) orelse {
                self.log("events: no seq could be allocated (journal seq floor not writable); {s} not delivered", .{ev.topic});
                continue;
            };
            if (send_to) |cn| self.queue(cn, .{ .event = .{ .id = e.req_id, .topic = ev.topic, .source = ev.source, .seq = seq, .payload = ev.payload } });
            self.noteTerminal(ev.topic, ev.payload);
            _ = self.deliver(ev.topic, ev.source, seq, ev.payload, ev.owner, true);
        }
    }

    /// The turn client is behind: over its soft cap, still catching up
    /// after drops, or the shared buffer budget is half spent.
    fn turnClientBehind(self: *Server, e: *const Exec, cn: *const Conn) bool {
        if (cn.out.items.len > self.turnSoftOut()) return true;
        if ((e.dropped > 0 or e.coalesced.items.len > 0) and cn.out.items.len > self.turnResumeOut()) return true;
        return cn.out.items.len > 0 and self.buffered() > self.opts.max_buffered / 2;
    }

    /// Events of a turn the server could not take (no exec): journaled and
    /// delivered to awaiters like any turn event.
    fn publishTurnEvents(self: *Server, evs: []const be.Event) void {
        for (evs) |ev| {
            const seq = self.turnSeq(ev) orelse continue;
            self.noteTerminal(ev.topic, ev.payload);
            _ = self.deliver(ev.topic, ev.source, seq, ev.payload, ev.owner, true);
        }
    }

    /// Finish a turn's sink once: stream its last events and answer.
    fn finishTurn(self: *Server, e: *Exec, conn: ?*Conn, end: be.TurnEnd) void {
        const sink = e.turn orelse return;
        e.turn = null;
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        const fin = sink.finish(ar.allocator(), end);
        const how = metrics_mod.Collector.classify(end, fin.result);
        self.metrics.turnEnded(e.turn_name, how[1], how[0], loop_mod.wallMs());
        self.metricsDirty();
        self.sendTurnEvents(e, conn, fin.events);
        // The stored session was lost (and cleared): the same turn once
        // more, fresh, for the same client, through the admission queue
        // (slots, storage and instance checks as any turn); its answer is
        // the retry's.
        if (fin.retry and !e.retried and e.turn_prompt.len > 0 and (conn != null or e.conn_id == 0)) {
            if (self.requeueTurn(ar.allocator(), e)) |f| {
                if (conn) |cn| self.sendFail(cn, e.req_id, f);
            }
            return;
        }
        if (conn) |cn| if (!cn.closing) self.flushTurnBacklog(e, cn);
        if (conn) |cn| switch (fin.result) {
            .ok => |v| self.sendResult(cn, e.req_id, v),
            .fail => |f| self.sendFail(cn, e.req_id, f),
        };
    }

    fn watchExec(self: *Server, e: *Exec) bool {
        if (self.fail_watch) return false;
        if (e.out_fd >= 0) self.loop.add(e.out_fd, tagOf(.exec_out, e.id), false) catch return false;
        if (e.err_fd >= 0) self.loop.add(e.err_fd, tagOf(.exec_err, e.id), false) catch return false;
        self.loop.add(e.pidfd, tagOf(.exec_pid, e.id), false) catch return false;
        return true;
    }

    /// Stop an exec whose client is gone or the daemon is stopping: kill
    /// via the pidfd, close its pipes, and keep the pidfd until reaped.
    fn cancelExec(self: *Server, e: *Exec) void {
        if (e.turn != null) {
            killTurn(e);
            self.finishTurn(e, null, .{ .cancelled = true });
        }
        for ([_]*i32{ &e.out_fd, &e.err_fd }) |fd| if (fd.* >= 0) {
            self.loop.remove(fd.*);
            closeFd(fd.*);
            fd.* = -1;
        };
        if (e.pidfd < 0) return self.destroyExec(e);
        if (!e.exited) _ = linux.pidfd_send_signal(e.pidfd, .KILL, null, 0);
        if (e.exited or tryReap(e.pidfd) != .pending) {
            self.loop.remove(e.pidfd);
            closeFd(e.pidfd);
            return self.destroyExec(e);
        }
        self.reaping.append(self.gpa, e) catch {
            // No room to track it: wait now (SIGKILL is already sent).
            reapBlocking(e.pidfd);
            self.loop.remove(e.pidfd);
            closeFd(e.pidfd);
            self.destroyExec(e);
        };
    }

    /// Non-blocking waitid on every killed exec; frees those reaped.
    fn retryReap(self: *Server) void {
        var i: usize = 0;
        while (i < self.reaping.items.len) {
            const e = self.reaping.items[i];
            if (tryReap(e.pidfd) == .pending) {
                i += 1;
                continue;
            }
            _ = self.reaping.swapRemove(i);
            self.loop.remove(e.pidfd);
            closeFd(e.pidfd);
            self.destroyExec(e);
        }
    }

    fn destroyExec(self: *Server, e: *Exec) void {
        if (e.turn != null) self.finishTurn(e, null, .{ .cancelled = true });
        // p6-fix: an exec's writes count against its instance's storage cap:
        // re-measure on the next storage tick, not at the idle interval.
        if (e.inst.len > 0) self.backend.execEnded(e.inst);
        closeFd(e.kill_fd);
        self.gpa.free(e.turn_name);
        self.gpa.free(e.inst);
        self.gpa.free(e.turn_prompt);
        self.gpa.free(e.turn_session);
        e.coalesced.deinit(self.gpa);
        closeFd(e.oom_fd);
        closeFd(e.cg_fd);
        self.gpa.free(e.warning);
        self.gpa.destroy(e);
    }

    /// Execs being reaped (tests).
    pub fn reapingCount(self: *const Server) usize {
        return self.reaping.items.len;
    }

    /// Free a finished exec (exited and reaped, pipes at EOF).
    fn freeExec(self: *Server, e: *Exec) void {
        for ([_]*i32{ &e.out_fd, &e.err_fd, &e.pidfd }) |fd| if (fd.* >= 0) {
            self.loop.remove(fd.*);
            _ = linux.close(fd.*);
            fd.* = -1;
        };
        self.destroyExec(e);
    }

    fn onExec(self: *Server, e: *Exec, kind: Kind) void {
        const c = self.conns.get(e.conn_id);
        switch (kind) {
            .exec_out, .exec_err => {
                const fdp = if (kind == .exec_out) &e.out_fd else &e.err_fd;
                if (fdp.* < 0) return;
                var buf: [read_chunk]u8 = undefined;
                const r = linux.read(fdp.*, &buf, buf.len);
                const err = linux.errno(r);
                if (err == .AGAIN or err == .INTR) return;
                if (err != .SUCCESS or r == 0) {
                    self.loop.remove(fdp.*);
                    _ = linux.close(fdp.*);
                    fdp.* = -1;
                } else if (e.turn) |sink| {
                    if (kind == .exec_out) {
                        var ar = std.heap.ArenaAllocator.init(self.gpa);
                        defer ar.deinit();
                        self.sendTurnEvents(e, c, sink.stdout(ar.allocator(), buf[0..r]));
                    } else sink.stderr(buf[0..r]);
                } else {
                    if (e.durable) |d| d.ring.append(self.gpa, if (kind == .exec_out) .stdout else .stderr, buf[0..r]) catch {};
                    if (c) |conn| self.queue(conn, .{ .chunk = .{ .id = e.req_id, .stream = if (kind == .exec_out) .stdout else .stderr, .data = buf[0..r] } });
                }
            },
            .exec_pid => {
                var info: linux.siginfo_t = undefined;
                @memset(std.mem.asBytes(&info), 0);
                const r = linux.waitid(.PIDFD, e.pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null);
                if (linux.errno(r) == .INTR) return; // retried on the next readiness
                if (linux.errno(r) == .SUCCESS and info.fields.common.first.piduid.pid == 0) return; // not yet
                e.exited = true;
                e.wait_errno = linux.errno(r);
                if (linux.errno(r) == .SUCCESS) {
                    const st = info.fields.common.second.sigchld.status;
                    switch (info.code) {
                        @intFromEnum(linux.CLD.EXITED) => e.exit_code = st,
                        else => {
                            e.signal = st;
                            e.exit_code = 128 + st;
                        },
                    }
                }
                self.loop.remove(e.pidfd);
                if (e.turn != null and !e.timed_out and !e.grace) {
                    e.grace = true;
                    e.deadline = @min(e.deadline, loop_mod.nowMs() +| turn_grace_ms);
                }
            },
            else => {},
        }
        self.settleExec(e, c);
    }

    /// Complete an exec (or turn) once it exited and its pipes are closed.
    fn settleExec(self: *Server, e: *Exec, c: ?*Conn) void {
        if (e.exited and e.out_fd < 0 and e.err_fd < 0 and e.turn != null) {
            const oom = execOom(e) != null;
            self.finishTurn(e, c, .{
                .exited = e.wait_errno == .SUCCESS,
                .exit_code = e.exit_code,
                .signal = e.signal,
                .timed_out = e.timed_out,
                .oom = oom,
                .memory_max = e.oom_max,
            });
            for (self.execs.items, 0..) |x, i| if (x == e) {
                _ = self.execs.swapRemove(i);
                break;
            };
            self.freeExec(e);
            // A slot is free: queued turns start at the end of this step
            // (not here, mid-iteration over execs).
            self.turnq_dirty = true;
            return;
        }
        if (e.exited and e.out_fd < 0 and e.err_fd < 0) {
            if (e.durable) |d| {
                d.exit_code = e.exit_code;
                d.signal = e.signal;
                d.done_ms = loop_mod.nowMs();
                d.exec = null;
                e.durable = null;
                if (c != null) {
                    // Its client saw the end: nothing left to attach to.
                    for (self.durables.items, 0..) |x, i| if (x == d) {
                        _ = self.durables.orderedRemove(i);
                        break;
                    };
                    self.freeDurable(d);
                }
            }
            if (c) |conn| {
                if (e.stop_len > 0) {
                    self.sendError(conn, e.req_id, protocol.code.limit_reached, e.stop_msg[0..e.stop_len]);
                } else if (e.wait_errno != .SUCCESS) {
                    var mb: [128]u8 = undefined;
                    const msg = std.fmt.bufPrint(&mb, "exec: could not collect the exit status ({s})", .{@tagName(e.wait_errno)}) catch "exec: could not collect the exit status";
                    self.sendError(conn, e.req_id, protocol.code.internal, msg);
                } else {
                    var buf: [1024]u8 = undefined;
                    var fba = std.heap.FixedBufferAllocator.init(&buf);
                    const a = fba.allocator();
                    var o = Obj.init(a);
                    o.int(a, "exit_code", e.exit_code) catch {};
                    if (e.signal != 0) o.int(a, "signal", e.signal) catch {};
                    if (execOom(e)) |why| {
                        o.str(a, "reason", why) catch {};
                        if (e.oom_max) |mx| o.int(a, "memory_max", mx) catch {};
                    }
                    if (e.warning.len > 0) o.str(a, "warning", e.warning) catch {};
                    self.sendResult(conn, e.req_id, o.value());
                }
            }
            for (self.execs.items, 0..) |x, i| if (x == e) {
                _ = self.execs.swapRemove(i);
                break;
            };
            self.freeExec(e);
        }
    }

    // ---- stop ----

    fn gracefulStop(self: *Server) void {
        self.log("stopping: checkpointing and stopping instances", .{});
        var ar = std.heap.ArenaAllocator.init(self.gpa);
        defer ar.deinit();
        self.backend.shutdown(ar.allocator());
        // The journal was synced by shutdown: answer held emits now.
        self.answerEmits(true);
        for (self.waiters.items) |w| {
            if (self.conns.get(w.conn_id)) |c| self.sendError(c, w.req_id, protocol.code.shutting_down, "daemon is shutting down");
            self.freeWaiter(w);
        }
        self.waiters.clearRetainingCapacity();
        for (self.execs.items) |e| {
            if (self.conns.get(e.conn_id)) |c| self.sendError(c, e.req_id, protocol.code.shutting_down, "daemon is shutting down; process killed");
            self.cancelExec(e);
        }
        self.execs.clearRetainingCapacity();
        // Best effort: give clients up to ~200 ms to take their last lines.
        const until = loop_mod.nowMs() + 200;
        while (loop_mod.nowMs() < until) {
            var pending = false;
            var it = self.conns.valueIterator();
            while (it.next()) |c| if (c.*.out.items.len > 0) {
                pending = true;
            };
            if (!pending) break;
            const ready = self.loop.wait(20) catch break;
            for (ready) |r| {
                const kind: Kind = std.enums.fromInt(Kind, @as(u8, @truncate(r.tag >> 32))) orelse continue;
                if (kind != .conn or !r.writable) continue;
                if (self.conns.get(@truncate(r.tag))) |c| self.flush(c);
            }
        }
        self.log("stopped", .{});
    }
};

/// The pid behind a pidfd (host pid ns), from /proc/self/fdinfo; 0 when
/// unknown (already reaped: the kernel reports -1).
pub fn pidOfPidfd(pidfd: i32) i32 {
    if (pidfd < 0) return 0;
    var pb: [64]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/self/fdinfo/{d}", .{pidfd}) catch return 0;
    var buf: [512]u8 = undefined;
    const text = readSmall(path, &buf) orelse return 0;
    const at = std.mem.indexOf(u8, text, "\nPid:") orelse return 0;
    const rest = std.mem.trimStart(u8, text[at + 5 ..], " \t");
    const pid = std.fmt.parseInt(i32, std.mem.sliceTo(rest, '\n'), 10) catch return 0;
    return if (pid > 0) pid else 0;
}

fn readSmall(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const r = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return null;
    const fd: i32 = @intCast(r);
    defer closeFd(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const k = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(k) != .SUCCESS or k == 0) break;
        n += k;
    }
    return buf[0..n];
}

/// Session id (field 6 of /proc/<pid>/stat, in our pid ns); null = gone.
pub fn sessionOf(pid: i32) ?i32 {
    var pb: [48]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/stat", .{pid}) catch return null;
    var buf: [1024]u8 = undefined;
    const text = readSmall(path, &buf) orelse return null;
    // comm may hold spaces and ')': fields start after the last ')'.
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return null;
    var it = std.mem.tokenizeScalar(u8, text[close + 1 ..], ' ');
    // state ppid pgrp session
    var i: u32 = 0;
    while (it.next()) |f| : (i += 1) if (i == 3) return std.fmt.parseInt(i32, f, 10) catch null;
    return null;
}

/// Inode of the pid namespace `pid` runs in; 0 = unknown.
pub fn pidNsIno(pid: i32) u64 {
    var pb: [48]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/ns/pid", .{pid}) catch return 0;
    var st: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &st)) != .SUCCESS) return 0;
    return st.ino;
}

/// Fallback storage stop without a cgroup: SIGKILL every process whose
/// session id is `sid` (the exec leader's pid) and, when `ns_ino` != 0,
/// whose pid namespace is that one (bounded walk of /proc). Each pid is
/// pinned with a pidfd BEFORE its session is checked and signalled through
/// that pidfd, so a pid reused meanwhile is never hit. `ns_ino` == 0 kills
/// nothing (a session id alone could name a reused, unrelated session).
/// A member that called setsid() itself is not reached. Returns how many
/// were signalled.
pub fn killSession(sid: i32, ns_ino: u64) u32 {
    if (sid <= 1 or ns_ino == 0) return 0;
    const r = linux.open("/proc", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(r) != .SUCCESS) return 0;
    const dfd: i32 = @intCast(r);
    defer closeFd(dfd);
    var killed: u32 = 0;
    var buf: [8192]u8 align(8) = undefined;
    var seen: u32 = 0;
    while (seen < 1 << 20) {
        const n = linux.getdents64(dfd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            off += d.reclen;
            seen += 1;
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&d.name)), 0);
            const pid = std.fmt.parseInt(i32, name, 10) catch continue;
            const pr = linux.pidfd_open(pid, 0);
            if (linux.errno(pr) != .SUCCESS) continue; // gone
            const pfd: i32 = @intCast(pr);
            defer closeFd(pfd);
            // Pinned: from here `pid` names this very process.
            if (sessionOf(pid) != sid or pidNsIno(pid) != ns_ino) continue;
            if (linux.errno(linux.pidfd_send_signal(pfd, .KILL, null, 0)) == .SUCCESS) killed += 1;
        }
    }
    return killed;
}

test "jf2-root2: killSession takes every process of an exec's session, children included" {
    // A session leader (setsid) with two background children, as an exec
    // of `sh -c 'sleep & sleep & wait'` looks.
    const pid = linux.fork();
    if (pid == 0) {
        _ = linux.setsid();
        var k: u32 = 0;
        while (k < 2) : (k += 1) {
            if (linux.fork() == 0) {
                const ts: linux.timespec = .{ .sec = 30, .nsec = 0 };
                _ = linux.nanosleep(&ts, null);
                linux.exit(0);
            }
        }
        const ts: linux.timespec = .{ .sec = 30, .nsec = 0 };
        _ = linux.nanosleep(&ts, null);
        linux.exit(0);
    }
    const leader: i32 = @intCast(pid);
    // Wait until the session holds the leader and both children.
    var tries: u32 = 0;
    var members: u32 = 0;
    while (tries < 200) : (tries += 1) {
        members = countSession(leader);
        if (members >= 3) break;
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try std.testing.expectEqual(@as(u32, 3), members);
    try std.testing.expectEqual(@as(?i32, leader), sessionOf(leader));
    // Without the pid namespace nothing is killed (a bare sid may be reused).
    try std.testing.expectEqual(@as(u32, 0), killSession(leader, 0));
    try std.testing.expect(killSession(leader, pidNsIno(leader)) >= 3);
    var st: u32 = 0;
    _ = linux.waitpid(leader, &st, 0);
    tries = 0;
    while (tries < 200 and countSession(leader) > 0) : (tries += 1) {
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try std.testing.expectEqual(@as(u32, 0), countSession(leader));
    try std.testing.expectEqual(@as(u32, 0), killSession(1, pidNsIno(1)));
}

fn countSession(sid: i32) u32 {
    var n: u32 = 0;
    var d = std.Io.Dir.openDirAbsolute(std.testing.io, "/proc", .{ .iterate = true }) catch return 0;
    defer d.close(std.testing.io);
    var it = d.iterate();
    while (it.next(std.testing.io) catch null) |e| {
        const pid = std.fmt.parseInt(i32, e.name, 10) catch continue;
        // Zombies keep their session until reaped by init; only live ones count.
        if (sessionOf(pid) == sid and !isZombie(pid)) n += 1;
    }
    return n;
}

fn isZombie(pid: i32) bool {
    var pb: [48]u8 = undefined;
    const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/stat", .{pid}) catch return false;
    var buf: [1024]u8 = undefined;
    const text = readSmall(path, &buf) orelse return false;
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return false;
    return text.len > close + 2 and text[close + 2] == 'Z';
}

fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}

const Reap = enum { reaped, pending, failed };

/// waitid(P_PIDFD, WNOHANG). `failed` (e.g. ECHILD) also ends tracking.
fn tryReap(pidfd: i32) Reap {
    var info: linux.siginfo_t = undefined;
    @memset(std.mem.asBytes(&info), 0);
    const r = linux.waitid(.PIDFD, pidfd, &info, linux.W.EXITED | linux.W.NOHANG, null);
    return switch (linux.errno(r)) {
        .SUCCESS => if (info.fields.common.first.piduid.pid == 0) .pending else .reaped,
        .INTR => .pending,
        else => .failed,
    };
}

/// Blocking waitid; only after SIGKILL, so it returns promptly.
fn reapBlocking(pidfd: i32) void {
    var info: linux.siginfo_t = undefined;
    while (true) {
        const r = linux.waitid(.PIDFD, pidfd, &info, linux.W.EXITED, null);
        if (linux.errno(r) != .INTR) return;
    }
}

/// Kill, reap, and close an exec the server could not take on.
/// OOM attribution of a finished exec, from its instance's memory.events
/// oom_kill count (baseline taken before the exec started). cgroup v2
/// does not name the victim pid; with memory.oom.group every task of the
/// instance is killed with SIGKILL and counted. So: SIGKILL while the
/// count rose = the exec itself was OOM-killed ("oom"); any other end
/// while it rose = the instance was, not this exec ("oom (instance)").
/// Also records memory.max for the result.
fn execOom(e: *Exec) ?[]const u8 {
    if (e.oom_fd < 0) return null;
    var b: [512]u8 = undefined;
    const t = cgroup.fs.read(e.oom_fd, "memory.events", &b) catch return null;
    if ((oomKillCount(t) orelse return null) <= e.oom_base) return null;
    var mb: [64]u8 = undefined;
    if (cgroup.fs.read(e.oom_fd, "memory.max", &mb)) |mt| {
        e.oom_max = std.fmt.parseInt(u64, std.mem.trim(u8, mt, " \n"), 10) catch null;
    } else |_| {}
    return if (e.signal == @intFromEnum(linux.SIG.KILL)) "oom" else "oom (instance)";
}

/// `oom_kill N` of a memory.events text.
pub fn oomKillCount(text: []const u8) ?u64 {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "oom_kill ")) continue;
        return std.fmt.parseInt(u64, std.mem.trim(u8, line["oom_kill ".len..], " "), 10) catch null;
    }
    return null;
}

test "oomKillCount reads oom_kill, not oom_group_kill" {
    try std.testing.expectEqual(@as(?u64, 3), oomKillCount("low 0\nhigh 0\nmax 4\noom 2\noom_kill 3\noom_group_kill 1\n"));
    try std.testing.expectEqual(@as(?u64, null), oomKillCount("low 0\n"));
}

fn killReapClose(h: be.ExecHandle) void {
    if (h.cg_fd >= 0) cgroup.killGroupFd(h.cg_fd) catch {};
    if (h.pidfd >= 0) {
        _ = linux.pidfd_send_signal(h.pidfd, .KILL, null, 0);
        reapBlocking(h.pidfd);
    }
    closeFd(h.stdout_fd);
    closeFd(h.stderr_fd);
    closeFd(h.pidfd);
    closeFd(h.oom_fd);
    closeFd(h.cg_fd);
}

fn rowJson(a: std.mem.Allocator, r: be.InstanceRow) !std.json.Value {
    var o = Obj.init(a);
    try o.str(a, "name", r.name);
    try o.str(a, "state", r.state);
    try o.str(a, "image", r.image);
    try o.int(a, "memory_current", r.memory_current);
    try o.int(a, "memory_max", r.memory_max);
    try o.int(a, "last_active_ms", r.last_active_ms);
    if (r.warning.len > 0) try o.str(a, "warning", r.warning);
    if (r.last_exit.len > 0) {
        try o.str(a, "last_exit", r.last_exit);
        // A program instance's last result is how its run ended (an agent
        // instance's is its last turn, added by the server).
        if (r.agent.len == 0) {
            var lr = Obj.init(a);
            try lr.boolean(a, "ok", false);
            try lr.str(a, "code", r.last_exit);
            try lr.str(a, "message", r.last_exit_message);
            try lr.int(a, "ended_ms", r.last_exit_ms);
            try o.put(a, "last_result", lr.value());
        }
    }
    try o.boolean(a, "has_program", r.has_program);
    if (r.profile.len > 0) try o.str(a, "profile", r.profile);
    if (r.lifecycle.len > 0) {
        try o.str(a, "lifecycle", r.lifecycle);
        try o.str(a, "lifecycle_mode", r.lifecycle_mode);
        if (r.next_transition.len > 0) try o.str(a, "next_transition", r.next_transition);
        if (r.next_transition_ms > 0) try o.int(a, "next_transition_ms", r.next_transition_ms);
    }
    if (r.iid.len > 0) try o.str(a, "instance_id", r.iid);
    if (r.project.len > 0) try o.str(a, "project", r.project);
    if (r.offload.len > 0) {
        try o.str(a, "offload", r.offload);
        try o.int(a, "offload_bytes", r.offload_bytes);
        if (r.offload_backend.len > 0) try o.str(a, "offload_backend", r.offload_backend);
    }
    if (r.park.len > 0) {
        try o.str(a, "park", r.park);
        try o.int(a, "swap_bytes", r.swap_bytes);
    }
    if (r.checkpoints > 0) {
        try o.int(a, "checkpoints", r.checkpoints);
        try o.int(a, "checkpoint_bytes", r.checkpoint_bytes);
    }
    if (r.storage_mode.len > 0) {
        try o.int(a, "storage_used", r.storage_used);
        try o.int(a, "storage_max", r.storage_max);
        try o.str(a, "storage_mode", r.storage_mode);
        try o.int(a, "storage_scanned_ms", r.storage_scanned_ms);
        try o.boolean(a, "storage_exceeded", r.storage_exceeded);
        try o.int(a, "storage_inodes", r.storage_inodes);
        if (r.storage_reason.len > 0) try o.str(a, "storage_reason", r.storage_reason);
        if (r.storage_action.len > 0) try o.str(a, "storage_action", r.storage_action);
    }
    if (r.procs > 0) try o.int(a, "procs", r.procs);
    if (r.sessions > 0) try o.int(a, "sessions", r.sessions);
    if (r.anchor) try o.boolean(a, "anchor", true);
    if (r.agent.len > 0) {
        try o.str(a, "agent", r.agent);
        if (r.agent_turn.len > 0) try o.str(a, "turn", r.agent_turn);
        var u = Obj.init(a);
        try u.int(a, "requests", r.agent_requests);
        try u.int(a, "input_tokens", r.agent_input_tokens);
        try u.int(a, "output_tokens", r.agent_output_tokens);
        try u.int(a, "day_tokens", r.agent_day_tokens);
        if (r.agent_max_tokens_per_day > 0) try u.int(a, "max_tokens_per_day", r.agent_max_tokens_per_day);
        try o.put(a, "agent_usage", u.value());
    }
    return o.value();
}

test "b3-proc: an OOM-killed program instance's row carries last_exit and last_result" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const v = try rowJson(a, .{ .name = "x", .state = "idle", .last_exit = "oom", .last_exit_ms = 7, .last_exit_message = "out of memory: killed by the kernel OOM killer (signal 9) at its memory_max 64 MiB" });
    try std.testing.expectEqualStrings("oom", protocol.getStr(v, "last_exit").?);
    const lr = protocol.getField(v, "last_result").?;
    try std.testing.expectEqual(@as(?bool, false), protocol.getBool(lr, "ok"));
    try std.testing.expectEqualStrings("oom", protocol.getStr(lr, "code").?);
    try std.testing.expect(std.mem.startsWith(u8, protocol.getStr(lr, "message").?, "out of memory"));
    const plain = try rowJson(a, .{ .name = "y", .state = "idle" });
    try std.testing.expect(protocol.getField(plain, "last_exit") == null);
    try std.testing.expect(protocol.getField(plain, "last_result") == null);
}

test "peer policy" {
    const p: PeerPolicy = .{ .euid = 1000, .gid = 50, .uids = &.{1234} };
    try std.testing.expect(p.allows(0, 0));
    try std.testing.expect(p.allows(1000, 1000));
    try std.testing.expect(p.allows(77, 50));
    try std.testing.expect(p.allows(1234, 9));
    try std.testing.expect(!p.allows(65534, 65534));
    try std.testing.expect(p.isAdmin(0) and p.isAdmin(1000));
    try std.testing.expect(!p.isAdmin(77) and !p.isAdmin(1234));
    // No group configured: only root and the daemon user.
    const solo: PeerPolicy = .{ .euid = 1000 };
    try std.testing.expect(!solo.allows(77, 50));
}
