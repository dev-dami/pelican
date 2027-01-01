//! Socket server: accepts clients on the listening unix socket, frames
//! JSON lines, enforces the handshake and peer policy, and routes each
//! request to the Backend. Single-threaded on one readiness loop.
const std = @import("std");
const linux = std.os.linux;
const removed = @import("../config/removed.zig");
const protocol = @import("../protocol/root.zig");
const cli_version = @import("../cli/root.zig").version;
const be = @import("backend.zig");
const loop_mod = @import("loop.zig");
const Loop = loop_mod.Loop;
const isolation = @import("../isolation/root.zig");
const cgroup = @import("../cgroup/root.zig");
const upload = @import("upload.zig");
const durable_mod = @import("durable.zig");
const interactive = @import("interactive.zig");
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
};

/// Buffers above this are released once empty, so idle conns stay small.
const shrink_above: usize = 1 << 20;
const read_chunk: usize = 64 * 1024;
/// stopExecs: pipe reads per exec when its leader already exited.
const max_drain_chunks: u32 = 16;

const Kind = enum(u8) { listen = 1, signal = 2, conn = 3, exec_out = 4, exec_err = 5, exec_pid = 6 };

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
};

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

pub const Server = struct {
    gpa: std.mem.Allocator,
    backend: be.Backend,
    opts: Options,
    loop: Loop,
    conns: std.AutoHashMapUnmanaged(u32, *Conn) = .empty,
    waiters: std.ArrayList(Waiter) = .empty,
    pending_emits: std.ArrayList(PendingEmit) = .empty,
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
    /// Last turn outcome per instance (keys gpa), see LastResult.
    last_results: std.StringHashMapUnmanaged(LastResult) = .empty,
    /// dx-limits: streamed uploads, and durable processes (running or
    /// ended and not re-attached yet).
    uploads: upload.Table = .{},
    durables: std.ArrayList(*Durable) = .empty,
    pub fn init(gpa: std.mem.Allocator, backend: be.Backend, opts: Options) !Server {
        var l = try Loop.init();
        errdefer l.deinit();
        try l.add(opts.listen_fd, tagOf(.listen, 0), false);
        if (opts.signal_fd >= 0) try l.add(opts.signal_fd, tagOf(.signal, 0), false);
        const now = loop_mod.nowMs();
        var s: Server = .{ .gpa = gpa, .backend = backend, .opts = opts, .loop = l, .started_ms = now, .next_tick = now + opts.tick_ms };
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
            if (c.*.partial_since != 0) due = @min(due, c.*.partial_since + self.opts.body_timeout_ms);
            due = @min(due, self.connDeadline(c.*));
        }
        if (self.reaping.items.len > 0) due = @min(due, now + 50);
        if (self.attaches.items.len > 0) due = @min(due, now + 20);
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
        self.retryReap();
        if (loop_mod.nowMs() >= self.next_tick) {
            self.next_tick = loop_mod.nowMs() + self.opts.tick_ms;
            var ar = std.heap.ArenaAllocator.init(self.gpa);
            defer ar.deinit();
            self.backend.tick(ar.allocator());
            self.drainBackend(ar.allocator());
            self.stopExecs(ar.allocator());
            self.expireUploads(ar.allocator(), loop_mod.nowMs());
            self.expireDurables(loop_mod.nowMs());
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
    }

    fn onReady(self: *Server, r: loop_mod.Ready) void {
        const kind: Kind = std.enums.fromInt(Kind, @as(u8, @truncate(r.tag >> 32))) orelse return;
        const id: u32 = @truncate(r.tag);
        switch (kind) {
            .listen => self.acceptAll(),
            .signal => self.onSignal(),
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
                    self.log("SIGHUP: Config changes need a daemon restart", .{});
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
        return self.opts.policy.isAdmin(c.uid);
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

    /// `peck.preview`. The URL holds a login token: it goes only into the
    /// answer to the peck's owner.
    fn peckPreview(self: *Server, c: *Conn, a: std.mem.Allocator, id: u64, p: ?std.json.Value) error{OutOfMemory}!void {
        const f = self.backend.vt.peck_preview orelse return self.sendError(c, id, protocol.code.unsupported, "this daemon does not support peck.preview");
        const name = protocol.getStr(p, "instance") orelse return self.sendError(c, id, protocol.code.bad_params, "params.instance is required");
        if (!self.requireOwner(c, id, name)) return;
        var port: ?u16 = null;
        // `checkParams` has refused anything but an unsigned integer.
        if (protocol.getField(p, "port")) |v| if (v != .null) {
            if (v != .integer or v.integer < 1 or v.integer > std.math.maxInt(u16)) return self.sendError(c, id, protocol.code.bad_params, "params.port must be 1 to 65535");
            port = @intCast(v.integer);
        };
        switch (f(self.backend.ptr, a, name, port)) {
            .fail => |e| self.sendFail(c, id, e),
            .ok => |url| {
                var o = Obj.init(a);
                try o.str(a, "url", url);
                self.sendResult(c, id, o.value());
            },
        }
    }

    fn freeConn(self: *Server, c: *Conn) void {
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
        // Down wakes nothing, so it needs no memory and cannot fail.
        if (self.backend.vt.proc_attached) |f| _ = f(self.backend.ptr, self.gpa, at.inst, at.proc, at.serial, false);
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
                        if (ch.message) |why| o.str(a, "message", why) catch {};
                        self.sendResult(c, at.req_id, o.value());
                        self.freeAttach(self.attaches.swapRemove(i));
                        continue;
                    }
                },
            }
            i += 1;
        }
    }

    fn reapClosed(self: *Server) void {
        while (true) {
            var it = self.conns.valueIterator();
            const victim = while (it.next()) |c| {
                if (c.*.closing and c.*.out.items.len == 0) break c.*;
            } else return;
            self.drop(victim);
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
        for (self.waiters.items) |w| if (w.conn_id == conn_id) return true;
        for (self.execs.items) |e| if (e.conn_id == conn_id) return true;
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
        } else if (c.partial_since == 0) c.partial_since = loop_mod.nowMs();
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
        while (!c.closing) {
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
        var aw: std.Io.Writer.Allocating = .fromArrayList(self.gpa, &c.out);
        protocol.encode(&aw.writer, msg) catch {
            c.out = aw.toArrayList();
            c.closing = true;
            return;
        };
        c.out = aw.toArrayList();
        self.queued(c);
    }

    /// `line`: an encoded message whose id is 0 (`{"v":1,"id":0,...`),
    /// queued with `id` in its place.
    fn queueWithId(self: *Server, c: *Conn, line: []const u8, id: u64) void {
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

    /// A live request names the record it means (`serial`, from proc.start
    /// or proc.list): another process that took the name since is never
    /// reached. Claude's name is reused by design, so there it is required.
    /// False: refused (answered).
    fn sameProc(self: *Server, c: *Conn, a: std.mem.Allocator, req: protocol.Request, name: []const u8, pname: []const u8) bool {
        const want = protocol.getU64(req.params orelse .null, "serial") orelse 0;
        if (want == 0) {
            if (!std.mem.eql(u8, pname, interactive.proc_name)) return true;
            self.sendError(c, req.id, protocol.code.bad_params, "params.serial is required for 'claude' (proc.start and proc.list return it)");
            return false;
        }
        const rd = self.backend.vt.proc_read orelse return true;
        switch (rd(self.backend.ptr, a, name, pname, 0, 0, want)) {
            .ok => return true,
            .fail => |f| {
                self.sendFail(c, req.id, f);
                return false;
            },
        }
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
        if (try removed.inParams(a, req.method, p)) |why| return self.sendError(c, req.id, protocol.code.bad_params, why);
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
                    try o.put(a, "details", .{ .array = det });
                    var fa = std.json.Array.init(a);
                    for (protocol.features) |f| try fa.append(.{ .string = f });
                    try o.put(a, "features", .{ .array = fa });
                    try o.put(a, "limits", try self.limitsJson(a));
                    self.sendResult(c, req.id, o.value());
                },
            },
            .list => switch (self.backend.list(a)) {
                .fail => |f| self.sendFail(c, req.id, f),
                .ok => |rows| {
                    var arr = std.json.Array.init(a);
                    // Non-admins see only their own instances.
                    for (rows) |rr| if (self.mayTouch(c, rr.name)) {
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
                    .network = protocol.getStr(p, "network"),
                    .caller = .{ .uid = c.uid, .gid = c.gid },
                    .agent = if (protocol.getStr(p, "agent")) |k| .{
                        .kind = k,
                        .model = protocol.getStr(p, "model"),
                        .tools = try protocol.getStrArray(a, p, "tools"),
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
            .hibernate, .@"resume", .destroy => {
                const name = self.requireName(c, req) orelse return;
                if (!self.requireOwner(c, req.id, name)) return;
                const op: be.Lifecycle = switch (req.method) {
                    .hibernate => .hibernate,
                    .@"resume" => .@"resume",
                    else => .destroy,
                };
                switch (self.backend.lifecycle(a, name, op)) {
                    .fail => |f| self.sendFail(c, req.id, f),
                    .ok => |state| {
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
                // from the daemon: a forged one would wake awaiters. The
                // backend also refuses any `<id>.*` of an existing instance.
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
                                .deadline = loop_mod.nowMs() + emit_durable_wait_ms,
                            });
                            self.answerEmits(false);
                        } else self.sendEmit(c, req.id, seq, r.durable, delivered);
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
                var reconnected = false;
                const started: be.Outcome([]const u8) = switch (f(self.backend.ptr, a, .{ .uid = c.uid, .gid = c.gid }, name, .{ .name = pname, .argv = argv, .env = env, .cwd = protocol.getStr(p, "cwd"), .restart = protocol.getStr(p, "restart") orelse "never", .pty = pty, .agent = agent })) {
                    .ok => |pn| .{ .ok = pn },
                    // A live Claude is there: this answer names it. Nothing
                    // runs between the backend finding it and the read of its
                    // serial below, so no other process can take the name.
                    .fail => |e| found: {
                        reconnected = agent and std.mem.eql(u8, e.code, protocol.code.exists) and std.mem.eql(u8, e.message, interactive.exists_msg);
                        break :found if (reconnected) .{ .ok = pname } else .{ .fail = e };
                    },
                };
                switch (started) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |pn| {
                        // An ended durable exec of that name would hide it.
                        if (agent) if (self.findDurable(name, pn)) |i| self.freeDurable(self.durables.orderedRemove(i));
                        var o = Obj.init(a);
                        try o.str(a, "instance", name);
                        try o.str(a, "proc", pn);
                        try o.str(a, "state", "running");
                        // What later attach, input and resize name.
                        if (self.backend.vt.proc_read) |rd| switch (rd(self.backend.ptr, a, name, pn, 0, 0, 0)) {
                            .ok => |ch| try o.int(a, "serial", ch.serial),
                            .fail => {},
                        };
                        if (reconnected) try o.boolean(a, "reconnected", true);
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .peck_allow => {
                const f = self.backend.vt.peck_allow orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support peck.allow");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const domain = protocol.getStr(p, "domain") orelse "";
                switch (f(self.backend.ptr, a, name, domain)) {
                    .fail => |e| self.sendFail(c, req.id, e),
                    .ok => |domains| {
                        var arr: std.json.Array = .init(a);
                        for (domains) |d| try arr.append(.{ .string = d });
                        var o = Obj.init(a);
                        try o.put(a, "domains", .{ .array = arr });
                        self.sendResult(c, req.id, o.value());
                    },
                }
            },
            .peck_preview => try self.peckPreview(c, a, req.id, p),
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
                            if (r.serial != 0) try o.int(a, "serial", r.serial);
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
                // process (dx-env). A serial names a named process only.
                const want = protocol.getU64(p, "serial") orelse 0;
                if (want == 0 and self.findDurable(name, pname) != null) return self.procAttach(c, a, req);
                const rd = self.backend.vt.proc_read orelse return self.procAttach(c, a, req);
                if (!self.requireOwner(c, req.id, name)) return;
                if (!self.sameProc(c, a, req, name, pname)) return;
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
                self.attaches.ensureUnusedCapacity(self.gpa, 1) catch {
                    self.gpa.free(in);
                    self.gpa.free(pn);
                    return error.OutOfMemory;
                };
                // A process that cannot be woken gets no stream: its screen
                // would hang.
                if (self.backend.vt.proc_attached) |f| if (f(self.backend.ptr, a, name, pname, serial, true)) |why| {
                    self.sendError(c, req.id, protocol.code.invalid_state, why);
                    self.gpa.free(in);
                    self.gpa.free(pn);
                    return;
                };
                self.attaches.appendAssumeCapacity(.{ .conn_id = c.id, .req_id = req.id, .inst = in, .proc = pn, .off = since, .serial = serial });
            },
            .proc_input => {
                const f = self.backend.vt.proc_input orelse return self.sendError(c, req.id, protocol.code.unsupported, "this daemon does not support proc.input (feature proc)");
                const name = protocol.getStr(p, "instance") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.instance is required");
                if (!self.requireOwner(c, req.id, name)) return;
                const pname = protocol.getStr(p, "proc") orelse return self.sendError(c, req.id, protocol.code.bad_params, "params.proc is required");
                if (!self.sameProc(c, a, req, name, pname)) return;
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
                if (!self.sameProc(c, a, req, name, pname)) return;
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
                if (!detach and self.countFor(c.id).execs >= self.maxExecs(c))
                    return self.sendError(c, req.id, protocol.code.limit_reached, try std.fmt.allocPrint(a, "too many running execs/turns on this connection (max {d}; ask up to limits.max_execs_per_connection = {d} in hello.limits.max_execs)", .{ self.maxExecs(c), self.execCeiling() }));
                const max_to_s = l.max_turn_timeout_ms / 1000;
                const timeout_s: ?u64 = if (protocol.getU64(p, "timeout_s")) |t| blk: {
                    if (t > max_to_s) return self.sendError(c, req.id, protocol.code.bad_params, try std.fmt.allocPrint(a, "timeout_s {d} exceeds limits.max_turn_timeout ({d} s)", .{ t, max_to_s }));
                    break :blk t;
                } else if (c.turn_timeout_ms != 0 and c.turn_timeout_ms != self.limits().turn_timeout_ms) @max(1, c.turn_timeout_ms / 1000) else null;
                // An old peck is refused before auto-wake touches it.
                const session = protocol.getStr(p, "session");
                if (self.backend.turnCheck(a, name, session)) |ck| if (ck.removed) return self.sendFail(c, req.id, ck.err.?);
                if (!try self.wakeFor(c, a, req.id, name, protocol.getBool(p, "wake"))) return;
                if (prompt.len == 0 or prompt.len > l.max_prompt_upload)
                    return self.sendError(c, req.id, protocol.code.bad_params, try std.fmt.allocPrint(a, "prompt must be 1 byte to {d} bytes (limits.max_prompt_upload)", .{l.max_prompt_upload}));
                if (self.tryTurn(a, .{ .conn_id = if (detach) 0 else c.id, .req_id = req.id, .name = name, .prompt = prompt, .timeout_s = timeout_s, .session = session, .caller = .{ .uid = c.uid, .gid = c.gid } })) |f|
                    return self.sendFail(c, req.id, f);
                // Acknowledged only once the turn is registered.
                if (detach) {
                    var o = Obj.init(a);
                    try o.str(a, "instance", name);
                    try o.boolean(a, "detached", true);
                    try o.str(a, "state", "running");
                    self.sendResult(c, req.id, o.value());
                }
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
        if (!(asked orelse self.limits().l.auto_wake)) return true;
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
                if (self.uploads.prompt_bytes + size > l.max_queued_prompts)
                    return self.sendError(c, req.id, protocol.code.limit_reached, "prompt uploads hold too much memory (limits.max_queued_prompts); retry later");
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

    fn sendEmit(self: *Server, c: *Conn, id: u64, seq: u64, durable: bool, delivered: usize) void {
        var buf: [256]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        const a = fba.allocator();
        var o = Obj.init(a);
        o.int(a, "seq", seq) catch {};
        o.boolean(a, "durable", durable) catch {};
        o.int(a, "delivered", delivered) catch {};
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
            if (self.conns.get(pe.conn_id)) |c| self.sendEmit(c, pe.req_id, pe.seq, durable, pe.delivered);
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
    fn startTurn(self: *Server, conn_id: u32, c: ?*Conn, req_id: u64, name: []const u8, th: be.TurnHandle, caller: be.Caller, prompt: []const u8, timeout_s: ?u64) void {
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
        e.turn = th.sink;
        e.kill_fd = th.kill_fd;
        e.turn_name = self.gpa.dupe(u8, name) catch &.{};
        e.turn_prompt = self.gpa.dupe(u8, prompt) catch &.{};
        e.turn_caller = caller;
        e.turn_timeout_s = timeout_s;
        const ms: i64 = @intCast(@min(th.timeout_ms, 365 * 24 * 3600 * 1000));
        e.deadline = loop_mod.nowMs() +| ms;
    }

    const TurnStart = struct {
        /// 0 = detached (`--detach`): no client; survives disconnects.
        conn_id: u32,
        req_id: u64,
        name: []const u8,
        prompt: []const u8,
        timeout_s: ?u64,
        /// dx-env: the agent session; null = default / the only one.
        session: ?[]const u8,
        caller: be.Caller,
        /// A lost-session retry (jf2-turn): never retried again.
        retried: bool = false,
        /// Set when a turn that did not run has already journaled its result.
        ended: ?*bool = null,
    };

    /// Start one turn now. null = it runs; else why not.
    fn tryTurn(self: *Server, a: std.mem.Allocator, t: TurnStart) ?protocol.ErrorBody {
        if (self.backend.turnCheck(a, t.name, t.session)) |ck| if (ck.err) |f| return f;
        switch (self.backend.turn(a, t.caller, .{ .name = t.name, .prompt = t.prompt, .timeout_s = t.timeout_s, .session = t.session })) {
            .fail => |f| return f,
            .ok => |th| {
                const before = self.execs.items.len;
                const conn: ?*Conn = if (t.conn_id != 0) self.conns.get(t.conn_id) else null;
                self.startTurn(t.conn_id, conn, t.req_id, t.name, th, t.caller, t.prompt, t.timeout_s);
                if (self.execs.items.len == before) {
                    if (t.ended) |x| x.* = true;
                    return .{ .code = protocol.code.internal, .message = "the turn could not be started; see the daemon log" };
                }
                const e = self.execs.items[self.execs.items.len - 1];
                e.retried = t.retried;
                if (t.session) |sn| if (sn.len > 0) {
                    e.turn_session = self.gpa.dupe(u8, sn) catch &.{};
                };
                return null;
            },
        }
    }

    fn attachesFor(self: *const Server, conn_id: u32) usize {
        var n: usize = 0;
        for (self.attaches.items) |at| n += @intFromBool(at.conn_id == conn_id);
        return n;
    }

    /// Keep `<inst>.agent.result` as the instance's last result (LastResult).
    pub fn noteTerminal(self: *Server, topic: []const u8, payload: ?std.json.Value) void {
        self.noteTerminalAt(topic, payload, loop_mod.wallMs());
    }

    fn noteTerminalAt(self: *Server, topic: []const u8, payload: ?std.json.Value, ended_ms: i64) void {
        const pl = payload orelse std.json.Value.null;
        if (!std.mem.endsWith(u8, topic, ".agent.result")) return;
        const name = topic[0 .. topic.len - ".agent.result".len];
        if (name.len == 0) return;
        var r: LastResult = .{ .ok = protocol.getBool(pl, "ok") orelse false, .ended_ms = ended_ms };
        const c = utf8Cut(protocol.getStr(pl, "error") orelse "", r.code_buf.len);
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
        self.sendTurnEvents(e, conn, fin.events);
        // The stored session was lost (and cleared): the same turn once
        // more, fresh, for the same client, with the same
        // instance and storage checks; its answer is the retry's.
        if (fin.retry) {
            var ended = false;
            const refused: protocol.ErrorBody = if (!e.retried and e.turn_prompt.len > 0 and (conn != null or e.conn_id == 0))
                self.tryTurn(ar.allocator(), .{ .conn_id = e.conn_id, .req_id = e.req_id, .name = e.turn_name, .prompt = e.turn_prompt, .timeout_s = e.turn_timeout_s, .session = if (e.turn_session.len > 0) e.turn_session else null, .caller = e.turn_caller, .retried = true, .ended = &ended }) orelse return
            else
                fin.result.fail;
            if (!ended) self.endRefusedRetry(ar.allocator(), e, conn, refused);
            if (conn) |cn| self.sendFail(cn, e.req_id, refused);
            return;
        }
        if (conn) |cn| if (!cn.closing) self.flushTurnBacklog(e, cn);
        if (conn) |cn| switch (fin.result) {
            .ok => |v| self.sendResult(cn, e.req_id, v),
            .fail => |f| self.sendFail(cn, e.req_id, f),
        };
    }

    /// A turn whose fresh-session retry was refused still ends: its one
    /// failed result, journaled, and the error event beside it.
    fn endRefusedRetry(self: *Server, a: std.mem.Allocator, e: *Exec, conn: ?*Conn, f: protocol.ErrorBody) void {
        self.publishRefusedRetry(a, e, conn, f) catch
            self.log("turn on {s}: out of memory; its failed result was not recorded", .{e.turn_name});
    }

    fn publishRefusedRetry(self: *Server, a: std.mem.Allocator, e: *Exec, conn: ?*Conn, f: protocol.ErrorBody) error{OutOfMemory}!void {
        const msg = try std.fmt.allocPrint(a, "the stored session was lost, and the retry with a fresh one was refused: {s}", .{f.message});
        const owner = if (self.backend.vt.owner) |get| get(self.backend.ptr, e.turn_name) else null;
        var result = Obj.init(a);
        try result.boolean(a, "ok", false);
        try result.str(a, "error", f.code);
        var err = Obj.init(a);
        try err.str(a, "reason", f.code);
        var evs: [2]be.Event = undefined;
        for ([_]*Obj{ &result, &err }, [_][]const u8{ "result", "error" }, &evs) |o, kind, *ev| {
            try o.str(a, "message", msg);
            try o.str(a, "instance", e.turn_name);
            try o.str(a, "agent", "claude");
            ev.* = .{ .topic = try std.fmt.allocPrint(a, "{s}.agent.{s}", .{ e.turn_name, kind }), .source = "pelican", .payload = o.value(), .owner = owner, .durable = std.mem.eql(u8, kind, "result") };
        }
        self.sendTurnEvents(e, conn, &evs);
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
    if (r.iid.len > 0) try o.str(a, "instance_id", r.iid);
    if (r.park.len > 0) {
        try o.str(a, "park", r.park);
        try o.int(a, "swap_bytes", r.swap_bytes);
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
    if (r.peck) try o.boolean(a, "peck", true);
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
