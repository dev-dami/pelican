//! In-process test: starts the server on a temp socket with a fake backend
//! in a thread, then talks to it over the real unix socket.
const std = @import("std");
const linux = std.os.linux;
const protocol = @import("../protocol/root.zig");
const be = @import("backend.zig");
const server = @import("server.zig");
const daemon = @import("root.zig");

const testing = std.testing;

const Fake = struct {
    names: std.ArrayList([]const u8) = .empty,
    gpa: std.mem.Allocator,
    seq: u64 = 100,
    shut: bool = false,
    last_pid: i32 = 0,
    last_caller_uid: u32 = 0,
    /// Creator uid per name (parallel to `names`); maxInt = unknown.
    owners: std.ArrayList(u32) = .empty,
    /// Set from the test thread: the next tick queues `web.completed`.
    exit_on_tick: std.atomic.Value(bool) = .init(false),
    pending_exit: bool = false,
    last_source: [32]u8 = @splat(0),
    /// Owner stamped on the drained `web.completed` (null = admins only).
    web_owner: ?u32 = null,
    /// a2-admit turn fakes, parallel to `names`: identity, hibernated.
    gens: std.ArrayList(i64) = .empty,
    hib: std.ArrayList(bool) = .empty,
    next_gen: i64 = 1,
    /// K for turn_slots; a turn runs `sleep <prompt>`.
    turn_limit: u32 = 1,
    turn_live: u32 = 0,
    turns_started: std.atomic.Value(u32) = .init(0),
    /// jf2-turn: a turn whose prompt is "flood" writes ~24 MB of text,
    /// one text_delta event per stdout chunk.
    flood: bool = false,
    /// jf2-quota: set from the test thread: exec_stop answers for every
    /// instance (a storage freeze).
    stop_execs: std.atomic.Value(bool) = .init(false),
    /// turn_slots max_queued.
    max_queued: u32 = 100,
    /// p6-fix: a scheduled turn (lifecycle `turn`) the next tick hands over.
    sched_turn: std.atomic.Value(bool) = .init(false),
    /// p6-fix: execs the backend was told ended.
    execs_ended: std.atomic.Value(u32) = .init(0),

    /// p6-api-r1: reload succeeds, and the "live config" names this
    /// tokens file (a path the test owns; the server must copy it).
    reload_ok: bool = false,
    tokens_file: []const u8 = "",
    /// p6-store r215: deferred replies (vt_deferred): the eventfd, the
    /// token of the held `resume`, and whether it may be answered.
    d_efd: i32 = -1,
    d_fail: bool = false,
    d_token: std.atomic.Value(u64) = .init(0),
    d_ready: std.atomic.Value(bool) = .init(false),

    /// The server asks for the completion fd once, at init.
    fn deferredFd(p: *anyopaque) i32 {
        const self = me(p);
        if (self.d_fail) return -1;
        if (self.d_efd < 0) {
            const r = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
            if (linux.errno(r) != .SUCCESS) return -1;
            self.d_efd = @intCast(r);
        }
        return self.d_efd;
    }
    fn deferredTake(p: *anyopaque, a: std.mem.Allocator) []const be.DeferredDone {
        const self = me(p);
        var v: u64 = 0;
        _ = linux.read(self.d_efd, std.mem.asBytes(&v), 8);
        if (!self.d_ready.load(.acquire)) return &.{};
        const t = self.d_token.swap(0, .acq_rel);
        if (t == 0) return &.{};
        const out = a.alloc(be.DeferredDone, 1) catch return &.{};
        out[0] = .{ .token = t, .result = .{ .ok = .{ .string = "resumed" } } };
        return out;
    }
    fn resumeAsync(p: *anyopaque, a: std.mem.Allocator, name: []const u8, token: u64) be.Outcome(std.json.Value) {
        _ = a;
        _ = name;
        me(p).d_token.store(token, .release);
        return be.deferred(std.json.Value);
    }
    /// Test thread: let the held resume answer (rings the completion fd).
    fn releaseDeferred(self: *Fake) void {
        self.d_ready.store(true, .release);
        const one: u64 = 1;
        _ = linux.write(self.d_efd, std.mem.asBytes(&one), 8);
    }

    const vt: be.Backend.VTable = .{
        .list = list,
        .spawn = spawn,
        .exec = exec,
        .read = read,
        .write = write,
        .lifecycle = lifecycle,
        .emit = emit,
        .status = status,
        .reload = reload,
        .api_tokens_file = apiTokensFile,
        .tick = tick,
        .shutdown = shutdown,
        .owner = owner,
        .drain = drain,
        .turn = turn,
        .turn_slots = turnSlots,
        .turn_check = turnCheck,
        .fast_tick = fastTick,
        .exec_stop = execStop,
        .exec_ended = execEnded,
        .take_sched_turns = takeSchedTurns,
    };
    /// `vt` plus deferred replies (a `resume` is held until released).
    const vt_deferred: be.Backend.VTable = blk: {
        var v = vt;
        v.deferred_fd = deferredFd;
        v.deferred_take = deferredTake;
        v.resume_async = resumeAsync;
        break :blk v;
    };
    fn takeSchedTurns(p: *anyopaque, _: std.mem.Allocator) []const be.SchedTurn {
        if (!me(p).sched_turn.swap(false, .acq_rel)) return &.{};
        return &[_]be.SchedTurn{.{ .name = "web", .prompt = "0.2" }};
    }
    fn execEnded(p: *anyopaque, _: []const u8) void {
        _ = me(p).execs_ended.fetchAdd(1, .acq_rel);
    }
    fn fastTick(_: *anyopaque, _: std.mem.Allocator) i64 {
        return 10;
    }
    fn execStop(p: *anyopaque, _: std.mem.Allocator, _: []const u8) ?[]const u8 {
        return if (me(p).stop_execs.load(.acquire)) "exec stopped: instance frozen: storage limit exceeded" else null;
    }
    const sink_vt: be.TurnSink.VTable = .{ .stdout = sinkOut, .stderr = sinkErr, .finish = sinkFinish };
    fn indexOf(self: *Fake, name: []const u8) ?usize {
        for (self.names.items, 0..) |n, i| if (std.mem.eql(u8, n, name)) return i;
        return null;
    }
    fn turn(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, req: be.TurnRequest) be.Outcome(be.TurnHandle) {
        _ = caller;
        const self = me(p);
        if (self.indexOf(req.name) == null) return be.fail(be.TurnHandle, protocol.code.not_found, "no such instance");
        if (std.mem.eql(u8, req.prompt, "failstart")) return be.fail(be.TurnHandle, protocol.code.turn_failed, "the fake refuses to start this turn");
        self.flood = std.mem.eql(u8, req.prompt, "flood");
        const flood_argv = [_][]const u8{ "/bin/sh", "-c", "head -c 24000000 /dev/zero | tr '\\0' a" };
        const sleep_argv = [_][]const u8{ "sleep", req.prompt };
        const argv: []const []const u8 = if (self.flood) &flood_argv else &sleep_argv;
        const child = std.process.spawn(testing.io, .{ .argv = argv, .stdin = .ignore, .stdout = .pipe, .stderr = .pipe }) catch |e| return be.fromError(be.TurnHandle, a, "fake", "spawn", e);
        const pfd = linux.pidfd_open(child.id.?, 0);
        self.turn_live += 1;
        _ = self.turns_started.fetchAdd(1, .acq_rel);
        return .{ .ok = .{
            .exec = .{ .stdout_fd = child.stdout.?.handle, .stderr_fd = child.stderr.?.handle, .pidfd = @intCast(pfd) },
            .sink = .{ .ptr = self, .vt = &sink_vt },
            .timeout_ms = 20_000,
        } };
    }
    fn sinkOut(p: *anyopaque, a: std.mem.Allocator, bytes: []const u8) []const be.Event {
        const self = me(p);
        if (!self.flood) return &.{};
        var o = protocol.Obj.init(a);
        o.str(a, "instance", "f") catch return &.{};
        o.str(a, "text", a.dupe(u8, bytes) catch return &.{}) catch return &.{};
        const evs = a.alloc(be.Event, 1) catch return &.{};
        evs[0] = .{ .topic = "f.agent.text_delta", .source = "pelican", .payload = o.value() };
        return evs;
    }
    fn sinkErr(p: *anyopaque, bytes: []const u8) void {
        _ = p;
        _ = bytes;
    }
    fn sinkFinish(p: *anyopaque, a: std.mem.Allocator, end: be.TurnEnd) be.TurnFinish {
        _ = a;
        _ = end;
        const self = me(p);
        self.turn_live -|= 1;
        return .{ .result = .{ .ok = .{ .bool = true } } };
    }
    /// K = turn_limit; a "big*" instance does not fit while any turn runs
    /// (a kind-bound memory refusal).
    fn turnSlots(p: *anyopaque, a: std.mem.Allocator, name: []const u8) be.TurnSlots {
        _ = a;
        const self = me(p);
        var s: be.TurnSlots = .{ .limit = self.turn_limit, .live = self.turn_live, .open = true, .max_queued = self.max_queued };
        if (self.turn_live >= self.turn_limit) {
            s.open = false;
            s.why = "all slots busy";
        } else if (std.mem.startsWith(u8, name, "big") and self.turn_live > 0) {
            s.open = false;
            s.kind_bound = true;
            s.why = "memory";
        }
        return s;
    }
    fn turnCheck(p: *anyopaque, a: std.mem.Allocator, name: []const u8) be.TurnCheck {
        _ = a;
        const self = me(p);
        const i = self.indexOf(name) orelse return .{ .err = .{ .code = protocol.code.not_found, .message = "no such instance" } };
        if (i >= self.gens.items.len) return .{};
        if (self.hib.items[i]) return .{ .created_ms = self.gens.items[i], .err = .{ .code = protocol.code.invalid_state, .message = "instance is hibernated" } };
        return .{ .created_ms = self.gens.items[i] };
    }
    fn owner(p: *anyopaque, name: []const u8) ?u32 {
        const self = me(p);
        for (self.names.items, 0..) |n, i| if (std.mem.eql(u8, n, name)) {
            const o = self.owners.items[i];
            return if (o == std.math.maxInt(u32)) null else o;
        };
        return null;
    }
    fn drain(p: *anyopaque, a: std.mem.Allocator) []const be.Event {
        const self = me(p);
        if (!self.pending_exit) return &.{};
        self.pending_exit = false;
        const evs = a.alloc(be.Event, 2) catch return &.{};
        // Someone else's lifecycle event first: never delivered to others.
        evs[0] = .{ .topic = "theirs.completed", .source = "pelican", .owner = 777 };
        evs[1] = .{ .topic = "web.completed", .source = "instance:web", .payload = .{ .integer = 0 }, .owner = self.web_owner };
        return evs;
    }
    fn me(p: *anyopaque) *Fake {
        return @ptrCast(@alignCast(p));
    }
    fn list(p: *anyopaque, a: std.mem.Allocator) be.Outcome([]const be.InstanceRow) {
        const self = me(p);
        const rows = a.alloc(be.InstanceRow, self.names.items.len) catch unreachable;
        for (self.names.items, 0..) |n, i| rows[i] = .{ .name = n, .state = "active", .memory_max = 256 << 20, .memory_current = 1 << 20, .last_active_ms = 1, .agent = if (std.mem.startsWith(u8, n, "ag")) "claude" else "" };
        return .{ .ok = rows };
    }
    fn spawn(p: *anyopaque, a: std.mem.Allocator, s: be.SpawnSpec) be.Outcome(be.InstanceRow) {
        _ = a;
        const self = me(p);
        for (self.names.items) |n| if (std.mem.eql(u8, n, s.name)) return be.fail(be.InstanceRow, protocol.code.exists, "exists");
        self.names.append(self.gpa, self.gpa.dupe(u8, s.name) catch unreachable) catch unreachable;
        self.owners.append(self.gpa, if (s.caller) |c| c.uid else std.math.maxInt(u32)) catch unreachable;
        self.gens.append(self.gpa, self.next_gen) catch unreachable;
        self.next_gen += 1;
        self.hib.append(self.gpa, false) catch unreachable;
        return .{ .ok = .{ .name = s.name, .state = "created", .memory_max = s.memory_max orelse 0 } };
    }
    fn exec(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, name: []const u8, argv: []const []const u8) be.Outcome(be.ExecHandle) {
        _ = name;
        const self = me(p);
        self.last_caller_uid = caller.uid;
        if (std.mem.eql(u8, argv[0], "@orphan")) return orphan(a);
        // Real host process with pipes: exercises the streaming path.
        const child = std.process.spawn(testing.io, .{ .argv = argv, .stdin = .ignore, .stdout = .pipe, .stderr = .pipe }) catch |e| return be.fromError(be.ExecHandle, a, "fake", "spawn", e);
        self.last_pid = child.id.?;
        const pfd = linux.pidfd_open(child.id.?, 0);
        return .{ .ok = .{ .stdout_fd = child.stdout.?.handle, .stderr_fd = child.stderr.?.handle, .pidfd = @intCast(pfd) } };
    }
    /// A pidfd for a process that is not our child: waitid gives ECHILD.
    fn orphan(a: std.mem.Allocator) be.Outcome(be.ExecHandle) {
        var child = std.process.spawn(testing.io, .{ .argv = &.{ "/bin/sh", "-c", "sleep 0.3 >/dev/null & echo $!" }, .stdin = .ignore, .stdout = .pipe, .stderr = .ignore }) catch |e| return be.fromError(be.ExecHandle, a, "fake", "spawn", e);
        var buf: [32]u8 = undefined;
        const n = linux.read(child.stdout.?.handle, &buf, buf.len);
        _ = child.wait(testing.io) catch {};
        if (linux.errno(n) != .SUCCESS) return be.fail(be.ExecHandle, "internal", "no pid");
        const pid = std.fmt.parseInt(i32, std.mem.trim(u8, buf[0..n], " \n"), 10) catch return be.fail(be.ExecHandle, "internal", "no pid");
        const pfd = linux.pidfd_open(pid, 0);
        return .{ .ok = .{ .pidfd = @intCast(pfd) } };
    }
    fn read(p: *anyopaque, a: std.mem.Allocator, n: []const u8, path: []const u8, off: u64, max: usize) be.Outcome(be.ReadResult) {
        _ = p;
        _ = n;
        _ = path;
        _ = off;
        _ = max;
        return be.fromError(be.ReadResult, a, "instance", "read", error.NotImplemented);
    }
    fn write(p: *anyopaque, a: std.mem.Allocator, n: []const u8, path: []const u8, d: []const u8, ap: be.WriteOpts) be.Outcome(u64) {
        _ = p;
        _ = a;
        _ = n;
        _ = path;
        _ = ap;
        return .{ .ok = d.len };
    }
    fn lifecycle(p: *anyopaque, a: std.mem.Allocator, n: []const u8, op: be.Lifecycle) be.Outcome([]const u8) {
        _ = a;
        const self = me(p);
        // Only names that came through spawn (other tests append names
        // directly, without the turn fakes' parallel lists).
        if (self.indexOf(n)) |i| if (i < self.gens.items.len) switch (op) {
            .destroy => {
                self.gpa.free(self.names.orderedRemove(i));
                _ = self.owners.orderedRemove(i);
                _ = self.gens.orderedRemove(i);
                _ = self.hib.orderedRemove(i);
            },
            .hibernate => self.hib.items[i] = true,
            .@"resume" => self.hib.items[i] = false,
            .checkpoint => {},
        };
        return .{ .ok = @tagName(op) };
    }
    fn emit(p: *anyopaque, a: std.mem.Allocator, caller: be.Caller, t: []const u8, s: []const u8, pl: ?std.json.Value) be.Outcome(be.EmitResult) {
        _ = a;
        _ = caller;
        _ = t;
        _ = pl;
        const self = me(p);
        const n = @min(s.len, self.last_source.len - 1);
        @memcpy(self.last_source[0..n], s[0..n]);
        self.last_source[n] = 0;
        self.seq += 1;
        return .{ .ok = .{ .seq = self.seq, .durable = false } };
    }
    fn status(p: *anyopaque, a: std.mem.Allocator) be.Outcome(be.Status) {
        const self = me(p);
        const q = a.alloc(be.Status.Queued, self.names.items.len) catch return .{ .ok = .{ .mode = "rootless", .rung = "light", .budget = 1 << 30, .used = 0, .active = 0, .total = 0 } };
        for (self.names.items, q) |n, *x| x.* = .{ .name = n, .reason = "memory" };
        return .{ .ok = .{ .mode = "rootless", .rung = "light", .budget = 1 << 30, .used = 0, .active = 0, .total = @intCast(self.names.items.len), .queued = q } };
    }
    fn apiTokensFile(p: *anyopaque, a: std.mem.Allocator) []const u8 {
        return a.dupe(u8, me(p).tokens_file) catch "";
    }
    fn reload(p: *anyopaque, a: std.mem.Allocator) be.Outcome([]const u8) {
        if (me(p).reload_ok) return .{ .ok = "" };
        return be.fromError([]const u8, a, "config", "reload", error.NotImplemented);
    }
    fn tick(p: *anyopaque, a: std.mem.Allocator) void {
        _ = a;
        const self = me(p);
        if (self.exit_on_tick.swap(false, .acq_rel)) self.pending_exit = true;
    }
    fn shutdown(p: *anyopaque, a: std.mem.Allocator) void {
        _ = a;
        me(p).shut = true;
    }
};

/// Blocking test client over a raw fd.
const Conn = struct {
    fd: i32,
    lb: protocol.LineBuffer = .{},
    arena: std.heap.ArenaAllocator,
    next: u64 = 1,

    fn open(path: []const u8) !Conn {
        const fd = try daemon.connectUnix(path);
        // A test must fail, never hang: reads give up after 5 s.
        const tv: linux.timeval = .{ .sec = 5, .usec = 0 };
        _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));
        return .{ .fd = fd, .arena = .init(testing.allocator) };
    }
    fn close(self: *Conn) void {
        _ = linux.close(self.fd);
        self.lb.deinit(testing.allocator);
        self.arena.deinit();
    }
    fn sendRaw(self: *Conn, bytes: []const u8) void {
        var off: usize = 0;
        while (off < bytes.len) {
            const r = linux.sendto(self.fd, bytes[off..].ptr, bytes.len - off, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(r) != .SUCCESS) return;
            off += r;
        }
    }
    fn send(self: *Conn, method: protocol.Method, params: ?std.json.Value) !u64 {
        const id = self.next;
        self.next += 1;
        const line = try protocol.encodeAlloc(self.arena.allocator(), .{ .request = .{ .id = id, .method = method, .params = params } });
        self.sendRaw(line);
        return id;
    }
    fn recv(self: *Conn) !protocol.Message {
        while (true) {
            if (try self.lb.nextLine()) |line| return protocol.decode(self.arena.allocator(), line);
            const room = try self.lb.writable(testing.allocator, 4096);
            const r = linux.read(self.fd, room.ptr, room.len);
            if (linux.errno(r) != .SUCCESS or r == 0) return error.Closed;
            self.lb.commit(r);
        }
    }
    fn call(self: *Conn, method: protocol.Method, params: ?std.json.Value) !protocol.Response {
        const id = try self.send(method, params);
        const m = try self.recv();
        try testing.expectEqual(id, m.response.id);
        return m.response;
    }
    fn obj(self: *Conn) protocol.Obj {
        return protocol.Obj.init(self.arena.allocator());
    }
};

fn serve(srv: *server.Server) void {
    srv.run() catch {};
}

/// A server on a socket in a private temp run dir, running in a thread.
/// Set by a test before Harness.start: the fake defers `resume` replies.
var next_deferred_vt: bool = false;

const Harness = struct {
    dir: []const u8,
    dfd: i32,
    lock_fd: i32,
    bound: daemon.rundir.Bound,
    sock: []const u8,
    fake: Fake,
    srv: server.Server,
    th: ?std.Thread = null,
    /// Stop with requestStop instead of a shutdown request.
    direct_stop: bool = false,
    arena: std.heap.ArenaAllocator,

    fn start(opts: server.Options) !*Harness {
        return startAs(opts, null);
    }

    /// Like start, but every peer is seen as `uid` (server.test_peer_uid).
    fn startAs(opts: server.Options, uid: ?u32) !*Harness {
        const gpa = testing.allocator;
        const h = try gpa.create(Harness);
        errdefer gpa.destroy(h);
        h.arena = .init(gpa);
        const a = h.arena.allocator();
        h.dir = try std.fmt.allocPrint(a, "/tmp/pelican-c6-ip-{d}-{d}", .{ linux.getpid(), @import("loop.zig").nowMs() });
        h.dfd = try daemon.rundir.openRunDir(testing.io, h.dir, 0o700, null);
        h.lock_fd = try daemon.rundir.lock(h.dfd);
        h.bound = try daemon.rundir.bindSocket(h.dfd, 0o600, null);
        h.sock = try std.fs.path.join(a, &.{ h.dir, daemon.rundir.sock_name });
        h.fake = .{ .gpa = gpa };
        var o = opts;
        o.listen_fd = h.bound.listen_fd;
        o.socket_path = h.sock;
        h.srv = try server.Server.init(gpa, .{ .ptr = &h.fake, .vt = if (next_deferred_vt) &Fake.vt_deferred else &Fake.vt }, o);
        next_deferred_vt = false;
        h.srv.test_peer_uid = uid;
        h.direct_stop = false;
        h.th = try std.Thread.spawn(.{}, serve, .{&h.srv});
        return h;
    }

    /// Stops the server (via a shutdown request) and frees everything.
    fn stop(h: *Harness) void {
        const gpa = testing.allocator;
        if (h.th) |th| {
            if (h.direct_stop) {
                h.srv.requestStop();
            } else if (Conn.open(h.sock)) |c0| {
                var c = c0;
                defer c.close();
                var hp = c.obj();
                hp.int(c.arena.allocator(), "version", protocol.version) catch {};
                _ = c.call(.hello, hp.value()) catch {};
                const r = c.call(.shutdown, null) catch null;
                // A non-admin harness is refused: stop it directly.
                if (r == null or r.?.@"error" != null) h.srv.requestStop();
            } else |_| h.srv.requestStop();
            th.join();
        }
        h.srv.deinit();
        if (h.fake.d_efd >= 0) _ = linux.close(h.fake.d_efd);
        _ = linux.close(h.bound.listen_fd);
        _ = linux.close(h.lock_fd);
        _ = linux.close(h.dfd);
        std.Io.Dir.cwd().deleteTree(testing.io, h.dir) catch {};
        for (h.fake.names.items) |n| gpa.free(n);
        h.fake.names.deinit(gpa);
        h.fake.owners.deinit(gpa);
        h.fake.gens.deinit(gpa);
        h.fake.hib.deinit(gpa);
        h.arena.deinit();
        gpa.destroy(h);
    }

    /// Connect and complete the handshake.
    fn client(h: *Harness) !Conn {
        var c = try Conn.open(h.sock);
        errdefer c.close();
        var hp = c.obj();
        try hp.int(c.arena.allocator(), "version", protocol.version);
        const r = try c.call(.hello, hp.value());
        if (r.@"error" != null) return error.HelloFailed;
        return c;
    }
};

test "in-process daemon: handshake, ping, list, emit, await, exec, errors" {
    const gpa = testing.allocator;
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    var stopped = false;
    defer if (!stopped) hs.stop();
    const sock = hs.sock;

    var c = try Conn.open(sock);
    defer c.close();
    const a = c.arena.allocator();

    // Before hello: refused.
    const pre = try c.call(.ping, null);
    try testing.expectEqualStrings(protocol.code.handshake_required, pre.@"error".?.code);
    // Handshake.
    var h = c.obj();
    try h.int(a, "version", protocol.version);
    const hello = try c.call(.hello, h.value());
    try testing.expectEqual(@as(u64, protocol.version), protocol.getU64(hello.result, "version").?);
    // Ping.
    try testing.expect(protocol.getBool((try c.call(.ping, null)).result, "pong").?);
    // List (empty), spawn, list again.
    const l0 = try c.call(.list, null);
    try testing.expectEqual(@as(usize, 0), protocol.getField(l0.result, "instances").?.array.items.len);
    var sp = c.obj();
    try sp.str(a, "name", "web");
    try sp.int(a, "memory_max", 256 << 20);
    _ = (try c.call(.spawn, sp.value())).result.?;
    const l1 = try c.call(.list, null);
    const rows = protocol.getField(l1.result, "instances").?.array.items;
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expectEqualStrings("web", protocol.getStr(rows[0], "name").?);
    // Duplicate spawn -> error with code.
    try testing.expectEqualStrings("exists", (try c.call(.spawn, sp.value())).@"error".?.code);
    // Module stub -> clear not_implemented.
    const rd = c.obj();
    var rdp = rd;
    try rdp.str(a, "name", "web");
    try rdp.str(a, "path", "x");
    const rr = try c.call(.read, rdp.value());
    try testing.expectEqualStrings("not_implemented", rr.@"error".?.code);
    try testing.expect(std.mem.indexOf(u8, rr.@"error".?.message, "instance") != null);

    // Await on a second connection, emit from the first.
    var w = try Conn.open(sock);
    defer w.close();
    const wa = w.arena.allocator();
    var wh = w.obj();
    try wh.int(wa, "version", protocol.version);
    _ = try w.call(.hello, wh.value());
    var aw = w.obj();
    try aw.str(wa, "topic", "review.*");
    try aw.int(wa, "count", 2);
    try aw.int(wa, "timeout_ms", 5000);
    const await_id = try w.send(.await, aw.value());
    _ = try w.call(.ping, null); // ensures the await is registered first
    for ([_][]const u8{ "review.flagged", "other.topic", "review.passed" }) |t| {
        var em = c.obj();
        try em.str(a, "topic", t);
        try em.put(a, "payload", .{ .integer = 7 });
        const er = try c.call(.emit, em.value());
        try testing.expect(protocol.getU64(er.result, "seq").? > 100);
    }
    const e1 = try w.recv();
    try testing.expectEqualStrings("review.flagged", e1.event.topic);
    try testing.expectEqual(await_id, e1.event.id);
    try testing.expectEqual(@as(i64, 7), e1.event.payload.?.integer);
    const e2 = try w.recv();
    try testing.expectEqualStrings("review.passed", e2.event.topic);
    const done = try w.recv();
    try testing.expectEqual(await_id, done.response.id);
    try testing.expectEqual(@as(u64, 2), protocol.getU64(done.response.result, "events").?);
    try testing.expectEqual(false, protocol.getBool(done.response.result, "timed_out").?);
    // Await timeout.
    var at = w.obj();
    try at.str(wa, "topic", "never");
    try at.int(wa, "timeout_ms", 100);
    const to = try w.call(.await, at.value());
    try testing.expect(protocol.getBool(to.result, "timed_out").?);

    // Exec streams stdout/stderr and the exit code.
    var ex = c.obj();
    try ex.str(a, "name", "web");
    var argv = std.json.Array.init(a);
    for ([_][]const u8{ "/bin/sh", "-c", "printf out; printf err >&2; exit 3" }) |s| try argv.append(.{ .string = s });
    try ex.put(a, "argv", .{ .array = argv });
    const xid = try c.send(.exec, ex.value());
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var errb: std.ArrayList(u8) = .empty;
    defer errb.deinit(gpa);
    const code = while (true) {
        const m = try c.recv();
        switch (m) {
            .chunk => |ch| try (if (ch.stream == .stdout) &out else &errb).appendSlice(gpa, ch.data),
            .response => |r| {
                try testing.expectEqual(xid, r.id);
                break protocol.getU64(r.result, "exit_code").?;
            },
            else => return error.Unexpected,
        }
    };
    try testing.expectEqual(@as(u64, 3), code);
    try testing.expectEqualStrings("out", out.items);
    try testing.expectEqualStrings("err", errb.items);

    // Bad JSON and version mismatch get coded errors.
    c.sendRaw("this is not json\n");
    try testing.expectEqualStrings("bad_request", (try c.recv()).response.@"error".?.code);
    var bad = try Conn.open(sock);
    defer bad.close();
    bad.sendRaw("{\"v\":99,\"id\":5,\"method\":\"hello\"}\n");
    const vm = (try bad.recv()).response;
    try testing.expectEqual(@as(u64, 5), vm.id);
    try testing.expectEqualStrings("version_mismatch", vm.@"error".?.code);
    try testing.expectError(error.Closed, bad.recv());

    // Oversized line: error then close.
    var big = try Conn.open(sock);
    defer big.close();
    const junk = try gpa.alloc(u8, protocol.max_line + 10);
    defer gpa.free(junk);
    @memset(junk, 'a');
    big.sendRaw(junk);
    try testing.expectEqualStrings("line_too_long", (try big.recv()).response.@"error".?.code);

    // Graceful shutdown.
    const sd = try c.call(.shutdown, null);
    try testing.expect(protocol.getBool(sd.result, "stopping").?);
    hs.th.?.join();
    hs.th = null;
    try testing.expect(hs.fake.shut);
    stopped = true;
    hs.stop();
}

fn awaitParams(c: *Conn, topic: []const u8) !std.json.Value {
    const a = c.arena.allocator();
    var o = c.obj();
    try o.str(a, "topic", topic);
    try o.int(a, "timeout_ms", 10_000);
    return o.value();
}

test "in-process daemon: duplicate in-flight ids are rejected, waiter caps hold" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .max_waiters_per_conn = 2, .max_waiters = 3 });
    defer hs.stop();
    // Two awaits with the same id: a connection-level (id 0) error, then
    // the connection is closed.
    var x = try hs.client();
    defer x.close();
    const id = try x.send(.await, try awaitParams(&x, "x.one"));
    x.next = id; // reuse the id on purpose
    _ = try x.send(.await, try awaitParams(&x, "x.two"));
    const dup = (try x.recv()).response;
    try testing.expectEqual(@as(u64, 0), dup.id);
    try testing.expectEqualStrings(protocol.code.bad_request, dup.@"error".?.code);
    try testing.expect(std.mem.indexOf(u8, dup.@"error".?.message, "in flight") != null);
    try testing.expectError(error.Closed, x.recv());
    // id 0 and a missing id are refused at connection level.
    var z = try hs.client();
    defer z.close();
    z.sendRaw("{\"v\":1,\"id\":0,\"method\":\"ping\"}\n{\"v\":1,\"method\":\"ping\"}\n");
    for (0..2) |_| {
        const r = (try z.recv()).response;
        try testing.expectEqual(@as(u64, 0), r.id);
        try testing.expectEqualStrings(protocol.code.bad_request, r.@"error".?.code);
    }
    var c = try hs.client();
    defer c.close();
    _ = try c.send(.await, try awaitParams(&c, "x.one"));
    // Second await (fresh id) fits, third hits the per-connection cap.
    _ = try c.send(.await, try awaitParams(&c, "x.two"));
    const over = try c.call(.await, try awaitParams(&c, "x.three"));
    try testing.expectEqualStrings(protocol.code.limit_reached, over.@"error".?.code);
    // Global cap: another connection gets one, then busy.
    var d = try hs.client();
    defer d.close();
    _ = try d.send(.await, try awaitParams(&d, "y.one"));
    const busy = try d.call(.await, try awaitParams(&d, "y.two"));
    try testing.expectEqualStrings(protocol.code.busy, busy.@"error".?.code);
}

test "in-process daemon: unfinished request times out; buffer budget and output cap drop the client" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .body_timeout_ms = 200, .max_buffered = 256 << 10, .max_out = 200, .sndbuf = 4096 });
    defer hs.stop();
    // Partial line, never finished: timeout error, then closed.
    var c = try hs.client();
    defer c.close();
    c.sendRaw("{\"v\":1,\"id\":9,\"meth");
    const to = (try c.recv()).response;
    try testing.expectEqualStrings(protocol.code.timeout, to.@"error".?.code);
    try testing.expectError(error.Closed, c.recv());
    // Raw body promised but never sent: same, answered on the write's id.
    var r = try hs.client();
    defer r.close();
    r.sendRaw("{\"v\":1,\"id\":4,\"method\":\"write\",\"params\":{\"name\":\"w\",\"path\":\"f\",\"raw_len\":100}}\nabc");
    const rto = (try r.recv()).response;
    try testing.expectEqual(@as(u64, 4), rto.id);
    try testing.expectEqualStrings(protocol.code.timeout, rto.@"error".?.code);
    // More unparsed input than the global budget: busy, then closed.
    var b = try hs.client();
    defer b.close();
    const big = try testing.allocator.alloc(u8, 300 << 10);
    defer testing.allocator.free(big);
    @memset(big, ' ');
    b.sendRaw("{\"v\":1,\"id\":5,\"method\":\"write\",\"params\":{\"name\":\"w\",\"path\":\"f\",\"raw_len\":1000000}}\n");
    b.sendRaw(big);
    try testing.expectEqualStrings(protocol.code.busy, (try b.recv()).response.@"error".?.code);
    try testing.expectError(error.Closed, b.recv());
    // A client that never reads: once the kernel buffer is full, the
    // encoded backlog passes max_out (200 bytes) and the client is dropped
    // instead of its buffer growing.
    var s = try hs.client();
    defer s.close();
    const n_req = 3000;
    var reqs: std.ArrayList(u8) = .empty;
    defer reqs.deinit(testing.allocator);
    for (0..n_req) |i| try reqs.print(testing.allocator, "{{\"v\":1,\"id\":{d},\"method\":\"status\"}}\n", .{i + 10});
    s.sendRaw(reqs.items);
    var got: usize = 0;
    while (got < n_req) {
        _ = s.recv() catch break;
        got += 1;
    }
    if (got >= n_req) std.debug.print("output cap: all {d} replies arrived; client not dropped\n", .{got});
    try testing.expect(got < n_req);
}

fn gone(pid: i32) bool {
    // ESRCH only once the process is reaped (a zombie still exists).
    return linux.errno(linux.kill(pid, @enumFromInt(0))) == .SRCH;
}

fn waitGone(pid: i32, ms: i64) bool {
    const until = @import("loop.zig").nowMs() + ms;
    while (@import("loop.zig").nowMs() < until) {
        if (gone(pid)) return true;
        var ts: linux.timespec = .{ .sec = 0, .nsec = 10_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
    return gone(pid);
}

fn execParams(c: *Conn, argv: []const []const u8) !std.json.Value {
    const a = c.arena.allocator();
    var o = c.obj();
    try o.str(a, "name", "web");
    var arr = std.json.Array.init(a);
    for (argv) |s| try arr.append(.{ .string = s });
    try o.put(a, "argv", .{ .array = arr });
    return o.value();
}

test "in-process daemon: exec cancelled by disconnect is killed and reaped" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c = try hs.client();
    _ = try c.send(.exec, try execParams(&c, &.{ "/bin/sleep", "30" }));
    _ = try c.call(.ping, null); // exec registered
    const pid = hs.fake.last_pid;
    try testing.expect(pid > 0);
    try testing.expectEqual(linux.geteuid(), hs.fake.last_caller_uid);
    c.close();
    if (!waitGone(pid, 3000)) {
        _ = linux.kill(pid, .KILL);
        return error.ChildLeaked;
    }
}

fn collectExec(c: *Conn, id: u64, out: *std.ArrayList(u8)) !protocol.Response {
    while (true) {
        const m = try c.recv();
        switch (m) {
            .chunk => |ch| if (ch.stream == .stdout) try out.appendSlice(testing.allocator, ch.data),
            .response => |r| {
                try testing.expectEqual(id, r.id);
                return r;
            },
            else => return error.Unexpected,
        }
    }
}

test "jf2-quota r1: a storage stop keeps the exit status and output of a leader that already exited" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    // The leader exits 3 at once; a background child keeps the pipes open
    // (as frozen descendants would), so the exec has not settled.
    const id = try c.send(.exec, try execParams(&c, &.{ "/bin/sh", "-c", "echo hi; sleep 1 & exit 3" }));
    const ts: linux.timespec = .{ .sec = 0, .nsec = 300 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    hs.fake.stop_execs.store(true, .release);
    defer hs.fake.stop_execs.store(false, .release);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    const r = try collectExec(&c, id, &out);
    try testing.expect(r.@"error" == null);
    try testing.expectEqual(@as(u64, 3), protocol.getU64(r.result, "exit_code").?);
    try testing.expectEqualStrings("hi\n", out.items);
    // A leader still running is killed and answered with the reason.
    const id2 = try c.send(.exec, try execParams(&c, &.{ "/bin/sleep", "30" }));
    var out2: std.ArrayList(u8) = .empty;
    defer out2.deinit(testing.allocator);
    const r2 = try collectExec(&c, id2, &out2);
    try testing.expect(std.mem.indexOf(u8, r2.@"error".?.message, "instance frozen") != null);
}

test "in-process daemon: exec registration failure kills and reaps; wait error is an error" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() } });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    hs.srv.fail_watch = true;
    const r = try c.call(.exec, try execParams(&c, &.{ "/bin/sleep", "30" }));
    hs.srv.fail_watch = false;
    try testing.expectEqualStrings(protocol.code.internal, r.@"error".?.code);
    const pid = hs.fake.last_pid;
    if (!gone(pid)) {
        _ = linux.kill(pid, .KILL);
        return error.ChildLeaked;
    }
    // A pidfd whose process is not our child: waitid fails (ECHILD); the
    // answer is an error, never an exit_code.
    const o = try c.call(.exec, try execParams(&c, &.{"@orphan"}));
    try testing.expect(o.@"error" != null);
    try testing.expect(std.mem.indexOf(u8, o.@"error".?.message, "exit status") != null);
}

test "in-process daemon: connection cap before allocation, handshake and idle deadlines" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .max_conns = 2, .max_accepts_per_turn = 1, .handshake_timeout_ms = 200, .idle_timeout_ms = 300, .tick_ms = 50 });
    defer hs.stop();
    var a1 = try hs.client();
    defer a1.close();
    var a2 = try hs.client();
    // Third: busy at connection level, then closed.
    var a3 = try Conn.open(hs.sock);
    defer a3.close();
    const b = (try a3.recv()).response;
    try testing.expectEqual(@as(u64, 0), b.id);
    try testing.expectEqualStrings(protocol.code.busy, b.@"error".?.code);
    try testing.expectError(error.Closed, a3.recv());
    a2.close();
    // a1 stays busy with an await longer than the idle timeout: kept.
    var ap = a1.obj();
    try ap.str(a1.arena.allocator(), "topic", "never");
    try ap.int(a1.arena.allocator(), "timeout_ms", 500);
    const awr = try a1.call(.await, ap.value());
    try testing.expect(protocol.getBool(awr.result, "timed_out").?);
    // a1, now idle: closed (its last input is older than idle_timeout_ms).
    const idle = (try a1.recv()).response;
    try testing.expectEqual(@as(u64, 0), idle.id);
    try testing.expect(std.mem.indexOf(u8, idle.@"error".?.message, "idle") != null);
    try testing.expectError(error.Closed, a1.recv());
    // Silent new connection: handshake deadline.
    var s = try Conn.open(hs.sock);
    defer s.close();
    const hs_to = (try s.recv()).response;
    try testing.expectEqual(@as(u64, 0), hs_to.id);
    try testing.expectEqualStrings(protocol.code.timeout, hs_to.@"error".?.code);
    try testing.expectError(error.Closed, s.recv());
}

fn nameParams(c: *Conn, name: []const u8) !std.json.Value {
    var o = c.obj();
    try o.str(c.arena.allocator(), "name", name);
    try o.str(c.arena.allocator(), "path", "f");
    try o.str(c.arena.allocator(), "data", "aGk=");
    return o.value();
}

fn denied(r: protocol.Response) bool {
    const e = r.@"error" orelse return false;
    return std.mem.eql(u8, e.code, protocol.code.permission_denied);
}

test "in-process daemon: non-admin peers: owner ACL, list filter, admin-only methods, emit rules" {
    const uid: u32 = 4242;
    var hs = try Harness.startAs(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 }, uid);
    defer hs.stop();
    // An instance nobody owns (internal) and one created by someone else.
    {
        const a = hs.fake.gpa;
        try hs.fake.names.append(a, try a.dupe(u8, "sys"));
        try hs.fake.owners.append(a, std.math.maxInt(u32));
        try hs.fake.names.append(a, try a.dupe(u8, "theirs"));
        try hs.fake.owners.append(a, 777);
    }
    var c = try hs.client();
    defer c.close();
    const a = c.arena.allocator();
    // Spawn is open to any admitted peer; the owner is the caller.
    _ = (try c.call(.spawn, try nameParams(&c, "mine"))).result.?;
    // list shows only own instances.
    const rows = protocol.getField((try c.call(.list, null)).result, "instances").?.array.items;
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expectEqualStrings("mine", protocol.getStr(rows[0], "name").?);
    // Instance methods: own ok, others' and unknown-owner denied.
    for ([_]protocol.Method{ .write, .checkpoint, .hibernate, .@"resume", .destroy, .read }) |m| {
        try testing.expect(denied(try c.call(m, try nameParams(&c, "theirs"))));
        try testing.expect(denied(try c.call(m, try nameParams(&c, "sys"))));
        try testing.expect(!denied(try c.call(m, try nameParams(&c, "mine"))));
    }
    // d5-fork: restore and fork are owner-checked on the source too.
    for ([_]protocol.Method{ .restore, .fork }) |m| {
        try testing.expect(denied(try c.call(m, try nameParams(&c, "theirs"))));
        try testing.expect(denied(try c.call(m, try nameParams(&c, "sys"))));
    }
    var ex = c.obj();
    try ex.str(a, "name", "theirs");
    var argv = std.json.Array.init(a);
    try argv.append(.{ .string = "/bin/true" });
    try ex.put(a, "argv", .{ .array = argv });
    try testing.expect(denied(try c.call(.exec, ex.value())));
    // Raw write to someone else's instance: denied after the body is read,
    // and the connection stays usable.
    var rw = c.obj();
    try rw.str(a, "name", "theirs");
    try rw.str(a, "path", "f");
    try rw.int(a, "raw_len", 3);
    const rid = try c.send(.write, rw.value());
    c.sendRaw("abc");
    const rr = (try c.recv()).response;
    try testing.expectEqual(rid, rr.id);
    try testing.expect(denied(rr));
    // Admin-only methods.
    try testing.expect(denied(try c.call(.config_reload, null)));
    try testing.expect(denied(try c.call(.shutdown, null)));
    try testing.expect(protocol.getBool((try c.call(.ping, null)).result, "pong").?);
    // Reserved topics: emit denied, await fine.
    for ([_][]const u8{ "pelican.daemon.stop", "instance.web.exit" }) |t| {
        var em = c.obj();
        try em.str(a, "topic", t);
        try testing.expect(denied(try c.call(.emit, em.value())));
    }
    var aw = c.obj();
    try aw.str(a, "topic", "pelican.*");
    try aw.int(a, "timeout_ms", 50);
    try testing.expect(protocol.getBool((try c.call(.await, aw.value())).result, "timed_out").?);
    // emit: the source is the peer's uid, whatever the client claims.
    var w = try hs.client();
    defer w.close();
    const await_id = try w.send(.await, try awaitParams(&w, "job.done"));
    _ = try w.call(.ping, null);
    var em = c.obj();
    try em.str(a, "topic", "job.done");
    try em.str(a, "source", "uid:0");
    _ = (try c.call(.emit, em.value())).result.?;
    const ev = (try w.recv()).event;
    try testing.expectEqual(await_id, ev.id);
    try testing.expectEqualStrings("uid:4242", ev.source);
    try testing.expectEqualStrings("uid:4242", std.mem.sliceTo(&hs.fake.last_source, 0));
    _ = (try w.recv()).response; // count 1: the await ends
    // Lifecycle topics are the daemon's: a forged one is refused.
    for ([_][]const u8{ "web.completed", "theirs.failed" }) |t| {
        var lf = c.obj();
        try lf.str(a, "topic", t);
        try testing.expect(denied(try c.call(.emit, lf.value())));
    }
    // A wildcard await sees only events about the peer's own instances:
    // `theirs.completed` (owner 777) is skipped, `web.completed` (owner
    // 4242) delivered.
    hs.fake.web_owner = uid;
    const wid = try w.send(.await, try awaitParams(&w, "*"));
    _ = try w.call(.ping, null);
    hs.fake.exit_on_tick.store(true, .release);
    const got = (try w.recv()).event;
    try testing.expectEqual(wid, got.id);
    try testing.expectEqualStrings("web.completed", got.topic);
    // status lists only the caller's queued instances.
    const st = (try c.call(.status, null)).result;
    for (protocol.getField(st, "details").?.array.items) |d| {
        try testing.expect(std.mem.indexOf(u8, d.string, "theirs") == null);
        try testing.expect(std.mem.indexOf(u8, d.string, "sys") == null);
    }
}

test "in-process daemon: admins act on any instance; backend events are drained to awaiters" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 20 });
    defer hs.stop();
    {
        const a = hs.fake.gpa;
        try hs.fake.names.append(a, try a.dupe(u8, "theirs"));
        try hs.fake.owners.append(a, 777);
    }
    var c = try hs.client();
    defer c.close();
    // The test runs as root or the daemon user: an admin.
    try testing.expect(!denied(try c.call(.checkpoint, try nameParams(&c, "theirs"))));
    try testing.expectEqual(@as(usize, 1), protocol.getField((try c.call(.list, null)).result, "instances").?.array.items.len);
    // A backend-produced event reaches an awaiter.
    const id = try c.send(.await, try awaitParams(&c, "web.*"));
    _ = try c.call(.ping, null);
    hs.fake.exit_on_tick.store(true, .release);
    const ev = (try c.recv()).event;
    try testing.expectEqual(id, ev.id);
    try testing.expectEqualStrings("web.completed", ev.topic);
    try testing.expectEqualStrings("instance:web", ev.source);
    try testing.expectEqual(id, (try c.recv()).response.id);
}

fn ownCgroup(buf: []u8) ![]const u8 {
    const text = try std.Io.Dir.cwd().readFile(testing.io, "/proc/self/cgroup", buf);
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| if (std.mem.startsWith(u8, l, "0::")) return l[3..];
    return error.NoCgroupV2;
}

test "in-process daemon: a peer inside the instance cgroup tree is refused" {
    var buf: [4096]u8 = undefined;
    const own = ownCgroup(&buf) catch return error.SkipZigTest;
    var gar = std.heap.ArenaAllocator.init(testing.allocator);
    defer gar.deinit();
    var base = @import("../cgroup/root.zig").openGroup(gar.allocator(), "/sys/fs/cgroup", try std.fs.path.join(gar.allocator(), &.{ "/sys/fs/cgroup", own })) catch return error.SkipZigTest;
    defer base.close();
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .cgroup_base = base, .check_peer_ns = false });
    hs.direct_stop = true; // its own shutdown request would be refused too
    defer hs.stop();
    var c = try Conn.open(hs.sock);
    defer c.close();
    const r = (try c.recv()).response;
    try testing.expectEqual(@as(u64, 0), r.id);
    try testing.expectEqualStrings(protocol.code.peer_rejected, r.@"error".?.code);
    try testing.expect(std.mem.indexOf(u8, r.@"error".?.message, "sandboxed") != null);
    try testing.expectError(error.Closed, c.recv());
}

test "in-process daemon: a closing connection that never reads is dropped after close_timeout_ms" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .sndbuf = 4096, .close_timeout_ms = 1500 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    const a = c.arena.allocator();
    // A small kernel receive buffer too, so output stays queued in the daemon.
    const rb: u32 = 4096;
    _ = linux.setsockopt(c.fd, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&rb), @sizeOf(u32));
    var ex = c.obj();
    try ex.str(a, "name", "w");
    var argv = std.json.Array.init(a);
    for ([_][]const u8{ "/bin/sh", "-c", "head -c 400000 /dev/zero" }) |s| try argv.append(.{ .string = s });
    try ex.put(a, "argv", .{ .array = argv });
    _ = try c.send(.exec, ex.value());
    sleepMs(200);
    // Half-close: the daemon sees EOF with output still queued -> closing.
    _ = linux.shutdown(c.fd, linux.SHUT.WR);
    var s = try hs.client();
    defer s.close();
    // While it drains, the daemon must not spin on the level-triggered EOF.
    const cpu0 = cpuMs();
    sleepMs(800);
    const spent = cpuMs() - cpu0;
    if (spent > 400) std.debug.print("closing conn: {d} ms cpu in 800 ms\n", .{spent});
    try testing.expect(spent < 400);
    var dropped = false;
    for (0..60) |_| {
        sleepMs(50);
        const st = (try s.call(.status, null)).result;
        const n = protocol.getU64(protocol.getField(st, "daemon"), "connections").?;
        if (n == 1) {
            dropped = true;
            break;
        }
    }
    try testing.expect(dropped);
}

/// CPU time of this process (all threads), ms.
fn cpuMs() i64 {
    var ru: linux.rusage = undefined;
    _ = linux.getrusage(linux.rusage.SELF, &ru);
    return ru.utime.sec * 1000 + @divTrunc(ru.utime.usec, 1000) + ru.stime.sec * 1000 + @divTrunc(ru.stime.usec, 1000);
}

fn sleepMs(ms: u64) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = linux.nanosleep(&ts, null);
}

test "in-process daemon: JSON nested 10000 deep is refused with bad_params and the daemon lives on" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() } });
    defer hs.stop();
    // An awaiter, so a delivered payload would be re-encoded (recursively).
    var w = try hs.client();
    defer w.close();
    _ = try w.send(.await, try awaitParams(&w, "deep.*"));
    _ = try w.call(.ping, null);
    var c = try hs.client();
    defer c.close();
    const a = c.arena.allocator();
    var line: std.ArrayList(u8) = .empty;
    try line.appendSlice(a, "{\"v\":1,\"id\":41,\"method\":\"emit\",\"params\":{\"topic\":\"deep.x\",\"payload\":");
    try line.appendNTimes(a, '[', 10_000);
    try line.appendNTimes(a, ']', 10_000);
    try line.appendSlice(a, "}}\n");
    c.sendRaw(line.items);
    const r = (try c.recv()).response;
    try testing.expectEqual(@as(u64, 41), r.id);
    try testing.expectEqualStrings(protocol.code.bad_params, r.@"error".?.code);
    try testing.expect(protocol.getBool((try c.call(.ping, null)).result, "pong").?);
    try testing.expect(protocol.getBool((try w.call(.ping, null)).result, "pong").?);
}

test "in-process daemon: wrong-type or negative optional fields are bad_params, never defaults" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() } });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    const a = c.arena.allocator();
    // A string or negative timeout_ms used to mean "wait forever".
    for ([_]std.json.Value{ .{ .string = "100" }, .{ .integer = -1 }, .{ .bool = true } }) |bad| {
        var o = c.obj();
        try o.str(a, "topic", "never");
        try o.put(a, "timeout_ms", bad);
        const r = try c.call(.await, o.value());
        try testing.expectEqualStrings(protocol.code.bad_params, r.@"error".?.code);
        try testing.expect(std.mem.indexOf(u8, r.@"error".?.message, "timeout_ms") != null);
    }
    var rd = c.obj();
    try rd.str(a, "name", "web");
    try rd.str(a, "path", "f");
    try rd.int(a, "offset", -5);
    try testing.expectEqualStrings(protocol.code.bad_params, (try c.call(.read, rd.value())).@"error".?.code);
    var sp = c.obj();
    try sp.str(a, "name", "web");
    try sp.str(a, "memory_max", "1G");
    try testing.expectEqualStrings(protocol.code.bad_params, (try c.call(.spawn, sp.value())).@"error".?.code);
    try testing.expectEqual(@as(usize, 0), hs.fake.names.items.len);
}

test "in-process daemon: one event to many awaiters is encoded once, each gets its own id" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() } });
    defer hs.stop();
    var w1 = try hs.client();
    defer w1.close();
    var w2 = try hs.client();
    defer w2.close();
    w2.next = 900;
    const id1 = try w1.send(.await, try awaitParams(&w1, "fan.*"));
    const id2 = try w2.send(.await, try awaitParams(&w2, "fan.*"));
    _ = try w1.call(.ping, null);
    _ = try w2.call(.ping, null);
    var c = try hs.client();
    defer c.close();
    const a = c.arena.allocator();
    const before = hs.srv.event_encodes;
    var em = c.obj();
    try em.str(a, "topic", "fan.out");
    try em.put(a, "payload", .{ .integer = 3 });
    const er = try c.call(.emit, em.value());
    try testing.expectEqual(@as(u64, 2), protocol.getU64(er.result, "delivered").?);
    try testing.expectEqual(before + 1, hs.srv.event_encodes);
    const e1 = (try w1.recv()).event;
    const e2 = (try w2.recv()).event;
    try testing.expectEqual(id1, e1.id);
    try testing.expectEqual(id2, e2.id);
    try testing.expectEqualStrings("fan.out", e2.topic);
    try testing.expectEqual(@as(i64, 3), e2.payload.?.integer);
}

test "in-process daemon: a raw write refused before its body closes the connection; the body is never read as frames" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() } });
    defer hs.stop();
    // The body is itself a valid frame: if it were parsed, id 77 would answer.
    const body = "{\"v\":1,\"id\":77,\"method\":\"ping\"}\n";
    const cases = [_][]const u8{
        // Invalid append (checkParams), missing name, missing path.
        "{\"v\":1,\"id\":5,\"method\":\"write\",\"params\":{\"name\":\"web\",\"path\":\"f\",\"append\":\"yes\",\"raw_len\":" ++ std.fmt.comptimePrint("{d}", .{body.len}) ++ "}}\n",
        "{\"v\":1,\"id\":5,\"method\":\"write\",\"params\":{\"path\":\"f\",\"raw_len\":" ++ std.fmt.comptimePrint("{d}", .{body.len}) ++ "}}\n",
        "{\"v\":1,\"id\":5,\"method\":\"write\",\"params\":{\"name\":\"web\",\"raw_len\":" ++ std.fmt.comptimePrint("{d}", .{body.len}) ++ "}}\n",
    };
    inline for (cases) |head| {
        var c = try hs.client();
        defer c.close();
        c.sendRaw(head ++ body);
        const r = (try c.recv()).response;
        try testing.expectEqual(@as(u64, 5), r.id);
        try testing.expectEqualStrings(protocol.code.bad_params, r.@"error".?.code);
        try testing.expectError(error.Closed, c.recv());
    }
    // A valid raw write still works on a fresh connection.
    var ok = try hs.client();
    defer ok.close();
    ok.sendRaw("{\"v\":1,\"id\":6,\"method\":\"write\",\"params\":{\"name\":\"web\",\"path\":\"f\",\"raw_len\":3}}\nabc");
    const w = (try ok.recv()).response;
    try testing.expectEqual(@as(u64, 6), w.id);
    try testing.expect(w.@"error" == null);
}

// ---- a2-admit: the turn admission queue -------------------------------------

fn nap(ms: u32) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * std.time.ns_per_ms) };
    _ = linux.nanosleep(&ts, null);
}

fn turnParams(c: *Conn, name: []const u8, secs: []const u8, detach: bool) !std.json.Value {
    const a = c.arena.allocator();
    var o = c.obj();
    try o.str(a, "instance", name);
    try o.str(a, "prompt", secs);
    if (detach) try o.boolean(a, "detach", true);
    return o.value();
}

fn spawnName(c: *Conn, name: []const u8) !void {
    var o = c.obj();
    try o.str(c.arena.allocator(), "name", name);
    const r = try c.call(.spawn, o.value());
    try testing.expect(r.@"error" == null);
}

fn lifecycleCall(c: *Conn, m: protocol.Method, name: []const u8) !void {
    var o = c.obj();
    try o.str(c.arena.allocator(), "name", name);
    const r = try c.call(m, o.value());
    try testing.expect(r.@"error" == null);
}

const TurnSeen = struct { queued: u32 = 0, started: u32 = 0, resp: protocol.Response };

/// Read until the response to `id`, counting its queued/started events.
fn turnUntil(c: *Conn, id: u64) !TurnSeen {
    var seen: TurnSeen = .{ .resp = undefined };
    while (true) {
        switch (try c.recv()) {
            .event => |e| if (e.id == id) {
                if (std.mem.endsWith(u8, e.topic, ".turn.queued")) seen.queued += 1;
                if (std.mem.endsWith(u8, e.topic, ".turn.started")) seen.started += 1;
            },
            .response => |r| if (r.id == id) {
                seen.resp = r;
                return seen;
            },
            else => {},
        }
    }
}

test "in-process daemon: queued turns wait idle-safe, start deferred, and never run on a replacement" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50, .idle_timeout_ms = 300 });
    defer hs.stop();
    var c1 = try hs.client();
    defer c1.close();
    var c2 = try hs.client();
    defer c2.close();
    var c3 = try hs.client();
    defer c3.close();
    try spawnName(&c3, "a");
    // A free slot: started at once (no queued event), after the request
    // was read (dispatch is deferred to the loop, not inline).
    // Each connection is opened right before its request: one left silent
    // for the 300 ms idle timeout (a slow box) is closed by the daemon.
    c1.close();
    c1 = try hs.client();
    const quick = try turnUntil(&c1, try c1.send(.turn, try turnParams(&c1, "a", "0.05", false)));
    try testing.expect(quick.resp.@"error" == null);
    try testing.expectEqual(@as(u32, 0), quick.queued);
    try testing.expectEqual(@as(u32, 1), quick.started);
    // K = 1: a hold, then a second turn waits longer than idle_timeout
    // (300 ms) without input and is not dropped as idle.
    c1.close();
    c1 = try hs.client();
    const hold = try c1.send(.turn, try turnParams(&c1, "a", "0.8", false));
    nap(100);
    c2.close();
    c2 = try hs.client();
    const waited = try turnUntil(&c2, try c2.send(.turn, try turnParams(&c2, "a", "0.05", false)));
    try testing.expect(waited.resp.@"error" == null);
    try testing.expectEqual(@as(u32, 1), waited.queued);
    try testing.expectEqual(@as(u32, 1), waited.started);
    _ = try turnUntil(&c1, hold);
    // Replacement: queued behind a hold, then the instance is destroyed and
    // a same-name one spawned. The queued turn fails; it never runs.
    // (Fresh connections: the idle clock counts from the last input.)
    c1.close();
    c1 = try hs.client();
    const hold2 = try c1.send(.turn, try turnParams(&c1, "a", "0.8", false));
    nap(100);
    c2.close();
    c2 = try hs.client();
    const victim = try c2.send(.turn, try turnParams(&c2, "a", "0.05", false));
    nap(100);
    const before = hs.fake.turns_started.load(.acquire);
    c3.close();
    c3 = try hs.client();
    try lifecycleCall(&c3, .destroy, "a");
    try spawnName(&c3, "a");
    const v = try turnUntil(&c2, victim);
    const err = v.resp.@"error" orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.indexOf(u8, err.message, "destroyed") != null);
    try testing.expectEqual(@as(u32, 0), v.started);
    _ = try turnUntil(&c1, hold2);
    nap(200);
    try testing.expectEqual(before, hs.fake.turns_started.load(.acquire));
}

test "jf2-turn: a turn client that stops reading under an event flood keeps its turn; deltas are coalesced and a notice says so" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    try spawnName(&c, "f");
    const id = try c.send(.turn, try turnParams(&c, "f", "flood", false));
    // Read nothing while ~24 MB of events (3x max_out) are produced.
    nap(2500);
    var notices: u32 = 0;
    var coalesced: u32 = 0;
    var deltas: u32 = 0;
    while (true) {
        _ = c.arena.reset(.retain_capacity);
        switch (try c.recv()) {
            .event => |e| if (e.id == id) {
                if (std.mem.endsWith(u8, e.topic, ".agent.notice")) notices += 1;
                if (std.mem.endsWith(u8, e.topic, ".agent.text_delta")) {
                    deltas += 1;
                    if (protocol.getBool(e.payload orelse .null, "coalesced") orelse false) coalesced += 1;
                }
            },
            .response => |r| if (r.id == id) {
                try testing.expect(r.@"error" == null);
                break;
            },
            else => {},
        }
    }
    try testing.expect(deltas > 0);
    try testing.expect(notices >= 1);
    try testing.expect(coalesced >= 1);
}

test "in-process daemon: a detached queued turn dropped by hibernate emits turn.error; a non-fitting head does not block others" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c1 = try hs.client();
    defer c1.close();
    var c2 = try hs.client();
    defer c2.close();
    var w = try hs.client();
    defer w.close();
    try spawnName(&c1, "h");
    try spawnName(&c1, "b");
    try spawnName(&c1, "big1");
    try spawnName(&c1, "c");
    // Watch b's turn events.
    var ap = w.obj();
    try ap.str(w.arena.allocator(), "topic", "b.turn.error");
    try ap.int(w.arena.allocator(), "timeout_ms", 4000);
    const wid = try w.send(.await, ap.value());
    nap(100);
    const hold = try c1.send(.turn, try turnParams(&c1, "h", "1.0", false));
    nap(100);
    // Detached: the reply says queued.
    const d = try turnUntil(&c2, try c2.send(.turn, try turnParams(&c2, "b", "0.05", true)));
    try testing.expectEqualStrings("queued", protocol.getStr(d.resp.result, "state").?);
    try lifecycleCall(&c2, .hibernate, "b");
    var got_err = false;
    while (!got_err) switch (try w.recv()) {
        .event => |e| got_err = e.id == wid and std.mem.eql(u8, e.topic, "b.turn.error"),
        .response => break,
        else => {},
    };
    try testing.expect(got_err);
    _ = try turnUntil(&c1, hold);
    // K = 2, one hold running: "big1" (queued first) does not fit its
    // memory; "c" behind it starts anyway and finishes before big1 starts.
    hs.fake.turn_limit = 2;
    const hold2 = try c1.send(.turn, try turnParams(&c1, "h", "0.8", false));
    nap(100);
    const big = try c2.send(.turn, try turnParams(&c2, "big1", "0.05", false));
    nap(50);
    var c3 = try hs.client();
    defer c3.close();
    const cr = try turnUntil(&c3, try c3.send(.turn, try turnParams(&c3, "c", "0.05", false)));
    try testing.expect(cr.resp.@"error" == null);
    // big1 is still waiting (the hold runs): its response has not come.
    const bg = try turnUntil(&c2, big);
    try testing.expect(bg.resp.@"error" == null);
    try testing.expectEqual(@as(u32, 1), bg.queued);
    _ = try turnUntil(&c1, hold2);
}

test "jf2-author r1: a queued attached turn that fails to start sends turn.error to followers; list keeps it as last_result" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c1 = try hs.client();
    defer c1.close();
    var w = try hs.client();
    defer w.close();
    try spawnName(&c1, "ag1");
    var ap = w.obj();
    try ap.str(w.arena.allocator(), "topic", "ag1.*");
    try ap.int(w.arena.allocator(), "timeout_ms", 4000);
    const wid = try w.send(.await, ap.value());
    nap(100);
    const r = try turnUntil(&c1, try c1.send(.turn, try turnParams(&c1, "ag1", "failstart", false)));
    const err = r.resp.@"error" orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(protocol.code.turn_failed, err.code);
    var got = false;
    while (!got) switch (try w.recv()) {
        .event => |e| got = e.id == wid and std.mem.eql(u8, e.topic, "ag1.turn.error"),
        .response => break,
        else => {},
    };
    try testing.expect(got);
    const lr = try c1.call(.list, null);
    const rows = protocol.getField(lr.result, "instances").?.array.items;
    const last = protocol.getField(rows[0], "last_result") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(false, protocol.getBool(last, "ok").?);
    try testing.expectEqualStrings(protocol.code.turn_failed, protocol.getStr(last, "code").?);
    try testing.expect(std.mem.indexOf(u8, protocol.getStr(last, "message").?, "refuses") != null);
    // Destroy forgets it.
    try lifecycleCall(&c1, .destroy, "ag1");
    try spawnName(&c1, "ag1");
    const lr2 = try c1.call(.list, null);
    try testing.expect(protocol.getField(protocol.getField(lr2.result, "instances").?.array.items[0], "last_result") == null);
}

test "jf2-author r1: 2000 queued turns: announce passes stay bounded, position updates batched and capped" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    hs.fake.max_queued = 4096;
    var c1 = try hs.client();
    defer c1.close();
    var c2 = try hs.client();
    defer c2.close();
    try spawnName(&c1, "h");
    var nb: [8]u8 = undefined;
    const n_inst = 40;
    for (0..n_inst) |i| try spawnName(&c1, try std.fmt.bufPrint(&nb, "q{d:0>2}", .{i}));
    const hold = try c1.send(.turn, try turnParams(&c1, "h", "4", false));
    nap(100);
    // 2000 detached turns, 50 per instance; each is answered "queued".
    const total = 2000;
    var sent: usize = 0;
    var answered: usize = 0;
    while (sent < total) : (sent += 1) {
        _ = c2.arena.reset(.retain_capacity);
        const name = try std.fmt.bufPrint(&nb, "q{d:0>2}", .{sent % n_inst});
        _ = try c2.send(.turn, try turnParams(&c2, name, "30", true));
    }
    while (answered < total) {
        _ = c2.arena.reset(.retain_capacity);
        switch (try c2.recv()) {
            .response => |r| {
                try testing.expect(r.@"error" == null);
                answered += 1;
            },
            else => {},
        }
    }
    try testing.expectEqual(@as(usize, total), hs.srv.queuedTurns());
    // The hold ends: one queued turn starts, every other place moves.
    _ = try turnUntil(&c1, hold);
    nap(2500);
    const max_us = hs.srv.turnq_announce_max_us;
    const upd = hs.srv.turnq_update_sent;
    try testing.expect(upd <= server.max_queue_updates_per_pass);
    try testing.expect(upd > 0);
    // Boundedness is the work count above (updates per pass <= cap, so the
    // 2000 queued turns are not all re-announced in one pass). Wall time
    // only guards against a hang: a host under load can deschedule a debug
    // pass for hundreds of ms, so the limit is 3 s, not a tick.
    try testing.expect(max_us < 3_000_000);
}

test "jf2-author r1: a standalone await follower that stops reading under a flood is not dropped; deltas coalesce" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    var w = try hs.client();
    defer w.close();
    try spawnName(&c, "f");
    var ap = w.obj();
    try ap.str(w.arena.allocator(), "topic", "f.*");
    try ap.int(w.arena.allocator(), "timeout_ms", 4500);
    try ap.int(w.arena.allocator(), "count", 0);
    const wid = try w.send(.await, ap.value());
    nap(100);
    const id = try c.send(.turn, try turnParams(&c, "f", "flood", false));
    // The turn client reads everything; the follower reads nothing.
    while (true) {
        _ = c.arena.reset(.retain_capacity);
        switch (try c.recv()) {
            .response => |r| if (r.id == id) break,
            else => {},
        }
    }
    var notices: u32 = 0;
    var coalesced: u32 = 0;
    var ended = false;
    while (true) {
        _ = w.arena.reset(.retain_capacity);
        const m = w.recv() catch break;
        switch (m) {
            .event => |e| if (e.id == wid) {
                if (std.mem.endsWith(u8, e.topic, ".agent.notice")) notices += 1;
                if (protocol.getBool(e.payload orelse .null, "coalesced") orelse false) coalesced += 1;
            },
            .response => |r| if (r.id == wid) {
                ended = true;
                break;
            },
            else => {},
        }
    }
    // Not dropped: its await ended normally (timeout), with a notice.
    try testing.expect(ended);
    try testing.expect(notices >= 1);
    try testing.expect(coalesced >= 1);
}

// ---- c4-top r1: the [metrics] listen endpoint ----

const dmetrics = @import("metrics.zig");

/// A loopback listener on a free port for `metrics_fd`.
fn metricsListener() !struct { fd: i32, port: u16 } {
    const fd = try dmetrics.listenTcp(.{ .v6 = false, .ip = .{ 127, 0, 0, 1 } ++ @as([12]u8, @splat(0)), .port = 0 });
    var sa: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&sa), &len);
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, sa.port) };
}

fn tcpConnect(port: u16) !i32 {
    const r = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(r) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(r);
    errdefer _ = linux.close(fd);
    const tv: linux.timeval = .{ .sec = 5, .usec = 0 };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));
    var sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    if (linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
    return fd;
}

/// One HTTP exchange: the whole response (until the server closes).
fn httpGet(a: std.mem.Allocator, port: u16, req: []const u8) ![]u8 {
    const fd = try tcpConnect(port);
    defer _ = linux.close(fd);
    _ = linux.sendto(fd, req.ptr, req.len, linux.MSG.NOSIGNAL, null, 0);
    var out: std.ArrayList(u8) = .empty;
    var b: [16384]u8 = undefined;
    while (true) {
        const k = linux.read(fd, &b, b.len);
        if (linux.errno(k) != .SUCCESS or k == 0) break;
        try out.appendSlice(a, b[0..k]);
    }
    return out.items;
}

fn addInstance(hs: *Harness, name: []const u8, owner: u32) !void {
    const g = hs.fake.gpa;
    try hs.fake.names.append(g, try g.dupe(u8, name));
    try hs.fake.owners.append(g, owner);
}

const scrape_req = "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n";

test "c4-top r1: an unauthenticated (non-owner) HTTP scrape never sees instance names or owners, even with per_instance" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const l = try metricsListener();
    defer _ = linux.close(l.fd);
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .metrics_fd = l.fd, .metrics_per_instance = true });
    defer hs.stop();
    try addInstance(hs, "alpha-secret", 1000);
    try addInstance(hs, "beta-secret", 2000);
    const r = try httpGet(a, l.port, scrape_req);
    try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.0 200 OK\r\n"));
    // Host-wide counts are there (both instances, from `states`)...
    try testing.expect(std.mem.indexOf(u8, r, "pelican_instances{state=\"running\"} 2\n") != null);
    // ...but no per-instance series, names or owner uids.
    try testing.expect(std.mem.indexOf(u8, r, "instance=") == null);
    try testing.expect(std.mem.indexOf(u8, r, "owner=") == null);
    try testing.expect(std.mem.indexOf(u8, r, "secret") == null);
    // A bearer header changes nothing when no token is configured.
    const r2 = try httpGet(a, l.port, "GET /metrics HTTP/1.1\r\nAuthorization: Bearer anything\r\n\r\n");
    try testing.expect(std.mem.indexOf(u8, r2, "instance=") == null);
}

test "c4-top r1: with metrics.token_file the endpoint wants the bearer token; only then per-instance series" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const l = try metricsListener();
    defer _ = linux.close(l.fd);
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .metrics_fd = l.fd, .metrics_per_instance = true, .metrics_token = dmetrics.tokenHash("s3cret-tok") });
    defer hs.stop();
    try addInstance(hs, "alpha", 1000);
    try addInstance(hs, "beta", 2000);
    for ([_][]const u8{
        scrape_req,
        "GET /metrics HTTP/1.1\r\nAuthorization: Bearer s3cret-to\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nAuthorization: Bearer s3cret-tokk\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nAuthorization: Basic czNjcmV0LXRvaw==\r\n\r\n",
    }) |req| {
        const r = try httpGet(a, l.port, req);
        try testing.expect(std.mem.startsWith(u8, r, "HTTP/1.0 401 Unauthorized\r\n"));
        try testing.expect(std.mem.indexOf(u8, r, "WWW-Authenticate: Bearer") != null);
        try testing.expect(std.mem.indexOf(u8, r, "alpha") == null);
    }
    const ok = try httpGet(a, l.port, "GET /metrics HTTP/1.1\r\nAuthorization: Bearer s3cret-tok\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.0 200 OK\r\n"));
    try testing.expect(std.mem.indexOf(u8, ok, "pelican_instance_memory_bytes{instance=\"alpha\",owner=\"1000\"} ") != null);
    try testing.expect(std.mem.indexOf(u8, ok, "pelican_instance_memory_bytes{instance=\"beta\",owner=\"2000\"} ") != null);
}

test "c4-top r1: scrapes share one collection per TTL, are rate limited, idle slots are reclaimed, slow heads time out" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const l = try metricsListener();
    defer _ = linux.close(l.fd);
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .metrics_fd = l.fd, .metrics_ttl_ms = 60_000, .metrics_scrapes_per_s = 3 });
    try addInstance(hs, "alpha", 1000);
    // Eight idle connections fill every slot; a real scrape still gets in
    // (the oldest idle one is reclaimed).
    var idle: [8]i32 = undefined;
    for (&idle) |*fd| fd.* = try tcpConnect(l.port);
    // Idle past mconn_idle_ms (a fresh connection is never reclaimed).
    const ts: linux.timespec = .{ .sec = 0, .nsec = 400 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    var codes: [5][]const u8 = undefined;
    for (&codes) |*cd| {
        const r = try httpGet(a, l.port, scrape_req);
        cd.* = r[0..@min(r.len, 24)];
    }
    for (codes[0..3]) |cd| try testing.expect(std.mem.startsWith(u8, cd, "HTTP/1.0 200 OK\r\n"));
    for (codes[3..]) |cd| try testing.expect(std.mem.startsWith(u8, cd, "HTTP/1.0 429 "));
    // The surviving idle connections are closed after the 2 s head
    // deadline (read returns EOF, not the 5 s receive timeout).
    const t0 = @import("loop.zig").nowMs();
    var b: [64]u8 = undefined;
    const k = linux.read(idle[7], &b, b.len);
    const waited = @import("loop.zig").nowMs() - t0;
    try testing.expect(linux.errno(k) != .SUCCESS or k == 0);
    try testing.expect(waited < 4_000);
    for (idle) |fd| _ = linux.close(fd);
    // Three answered scrapes, one backend collection (the server is idle
    // now: no concurrent writer).
    const colls = @atomicLoad(u64, &hs.srv.metrics_collections, .acquire);
    hs.stop();
    try testing.expectEqual(@as(u64, 1), colls);
}

test "c4-top r1: metrics over the socket: host totals for owners, or only their own with host_totals_for_owners = false" {
    inline for (.{ true, false }) |totals| {
        var hs = try Harness.startAs(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .metrics_host_totals_for_owners = totals }, 4243);
        defer hs.stop();
        try addInstance(hs, "theirs", 777);
        var c = try hs.client();
        defer c.close();
        _ = (try c.call(.spawn, try nameParams(&c, "mine"))).result.?;
        const res = (try c.call(.metrics, null)).result.?;
        const s = try protocol.metrics.fromJson(c.arena.allocator(), res);
        try testing.expectEqual(@as(usize, 1), s.rows.len);
        try testing.expectEqualStrings("mine", s.rows[0].name);
        if (totals) {
            try testing.expect(!s.scoped);
            try testing.expectEqual(@as(u32, 2), s.host.instances);
            try testing.expectEqual(@as(u32, 1), s.hidden);
            try testing.expectEqual(@as(u64, 1 << 30), s.host.budget);
        } else {
            try testing.expect(s.scoped);
            try testing.expectEqual(@as(u32, 1), s.host.instances);
            try testing.expectEqual(@as(u32, 0), s.hidden);
            try testing.expectEqual(@as(u64, 0), s.host.budget);
            const n_running = s.states.?[@intFromEnum(protocol.metrics.State.running)];
            try testing.expectEqual(@as(u64, 1), n_running);
        }
    }
}

const Storm = struct {
    port: u16,
    n: usize,
    ok: std.atomic.Value(u32) = .init(0),
    fn run(st: *Storm) void {
        var ar = std.heap.ArenaAllocator.init(testing.allocator);
        defer ar.deinit();
        for (0..st.n) |_| {
            const r = httpGet(ar.allocator(), st.port, scrape_req) catch continue;
            if (std.mem.startsWith(u8, r, "HTTP/1.0 200") or std.mem.startsWith(u8, r, "HTTP/1.0 429") or std.mem.startsWith(u8, r, "HTTP/1.0 503")) _ = st.ok.fetchAdd(1, .acq_rel);
            _ = ar.reset(.retain_capacity);
        }
    }
};

// Reactor latency during a scrape storm (600 instances, 8 scraper threads,
// 1600 scrapes): socket pings keep answering; the backend is listed about
// once per TTL, not once per scrape. The real-backend numbers come from
// tests/e2e/t_c4top_storm.sh.
test "c4-top r1: scrape storm at 600 instances: one collection per TTL, ping latency bounded" {
    const l = try metricsListener();
    defer _ = linux.close(l.fd);
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .metrics_fd = l.fd, .metrics_scrapes_per_s = 1_000_000 });
    var names: [16]u8 = undefined;
    for (0..600) |i| try addInstance(hs, try std.fmt.bufPrint(&names, "i-{d:0>4}", .{i}), @intCast(1000 + i % 7));
    var c = try hs.client();
    var storm: Storm = .{ .port = l.port, .n = 200 };
    const loop = @import("loop.zig");
    const t0 = loop.nowMs();
    var ths: [8]std.Thread = undefined;
    for (&ths) |*t| t.* = try std.Thread.spawn(.{}, Storm.run, .{&storm});
    var max_us: i64 = 0;
    var pings: usize = 0;
    var sum_us: i64 = 0;
    while (storm.ok.load(.acquire) < 8 * 200 and loop.nowMs() - t0 < 30_000) : (pings += 1) {
        var ts0: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts0);
        _ = try c.call(.ping, null);
        var ts1: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts1);
        const us = (ts1.sec - ts0.sec) * 1_000_000 + @divTrunc(ts1.nsec - ts0.nsec, 1000);
        max_us = @max(max_us, us);
        sum_us += us;
        if (storm.ok.load(.acquire) >= 8 * 200) break;
    }
    for (ths) |t| t.join();
    const elapsed = loop.nowMs() - t0;
    c.close();
    const colls = @atomicLoad(u64, &hs.srv.metrics_collections, .acquire);
    hs.stop();
    std.debug.print("\n[c4-top r1 storm] 600 instances, {d} scrapes in {d} ms, {d} backend collections; {d} pings during it: mean {d} us, max {d} us\n", .{ storm.ok.load(.acquire), elapsed, colls, pings, if (pings > 0) @divTrunc(sum_us, @as(i64, @intCast(pings))) else 0, max_us });
    try testing.expectEqual(@as(u32, 8 * 200), storm.ok.load(.acquire));
    try testing.expect(colls <= @as(u64, @intCast(@divTrunc(elapsed, 1000))) + 2);
    // Debug build, shared host, 8 scraper threads on few CPUs: a loose
    // bound (typical max is tens of ms).
    try testing.expect(max_us < 1_000_000);
}

test "p6-fix: the backend is told when an exec ends (the storage re-check), whatever way it ends" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    const id = try c.send(.exec, try execParams(&c, &.{ "/bin/sh", "-c", "echo hi" }));
    const r = try collectExec(&c, id, &out);
    try testing.expectEqual(@as(u64, 0), protocol.getU64(r.result, "exit_code").?);
    var n: usize = 0;
    while (hs.fake.execs_ended.load(.acquire) < 1 and n < 200) : (n += 1) {
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try testing.expectEqual(@as(u32, 1), hs.fake.execs_ended.load(.acquire));
    // Killed by its client leaving: told too.
    var c2 = try hs.client();
    _ = try c2.send(.exec, try execParams(&c2, &.{ "/bin/sleep", "30" }));
    c2.close();
    n = 0;
    while (hs.fake.execs_ended.load(.acquire) < 2 and n < 300) : (n += 1) {
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try testing.expectEqual(@as(u32, 2), hs.fake.execs_ended.load(.acquire));
}

test "p6-fix: a scheduled turn from the backend is queued and run like a detached turn" {
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .tick_ms = 50 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    const a = c.arena.allocator();
    var sp = c.obj();
    try sp.str(a, "name", "web");
    _ = (try c.call(.spawn, sp.value())).result.?;
    const before = hs.fake.turns_started.load(.acquire);
    hs.fake.sched_turn.store(true, .release);
    var n: usize = 0;
    while (hs.fake.turns_started.load(.acquire) == before and n < 300) : (n += 1) {
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    try testing.expectEqual(before + 1, hs.fake.turns_started.load(.acquire));
}

// ---- p6-api: the HTTP front onto the same dispatch ----

/// One HTTP exchange over the API unix socket: send `req`, read to EOF.
fn httpExchange(sock: []const u8, req: []const u8) ![]u8 {
    var c = try Conn.open(sock);
    defer c.close();
    c.sendRaw(req);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(testing.allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        const r = linux.read(c.fd, &buf, buf.len);
        if (linux.errno(r) != .SUCCESS or r == 0) break;
        try out.appendSlice(testing.allocator, buf[0..r]);
    }
    return out.toOwnedSlice(testing.allocator);
}

fn httpPost(sock: []const u8, tok: ?[]const u8, method: []const u8, body: []const u8) ![]u8 {
    const req = try std.fmt.allocPrint(testing.allocator, "POST /v1/{s} HTTP/1.1\r\nHost: x\r\n{s}{s}{s}Content-Length: {d}\r\n\r\n{s}", .{
        method, if (tok != null) "Authorization: Bearer " else "", tok orelse "", if (tok != null) "\r\n" else "", body.len, body,
    });
    defer testing.allocator.free(req);
    return httpExchange(sock, req);
}

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, hay, needle) != null;
}

test "p6-api: HTTP front: auth, owner ACL, admin token, ndjson exec, bounds" {
    const gpa = testing.allocator;
    const sock_path = try std.fmt.allocPrint(gpa, "/tmp/pelican-p6api-ip-{d}.sock", .{linux.getpid()});
    defer gpa.free(sock_path);
    const spec: @import("../config/root.zig").listen.ApiListen = .{ .unix = sock_path };
    const api_fd = try daemon.api.listen(spec);
    defer daemon.api.cleanup(spec);
    defer _ = linux.close(api_fd);
    const toks = try gpa.dupe(daemon.api.Token, &.{
        .{ .hash = daemon.api.hashOf("tok-a"), .uid = 4242, .gid = 4242, .admin = false },
        .{ .hash = daemon.api.hashOf("tok-b"), .uid = 4343, .gid = 4343, .admin = false },
        .{ .hash = daemon.api.hashOf("tok-root"), .uid = 0, .gid = 0, .admin = true },
    });
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() +% 1 }, .tick_ms = 50, .api_fd = api_fd, .api_tokens = .{ .list = toks }, .api_max_conns = 3 });
    defer hs.stop();
    const sock = sock_path;

    // health: no token, version only.
    const h = try httpExchange(sock, "GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n");
    defer gpa.free(h);
    try testing.expect(contains(h, "HTTP/1.1 200 OK") and contains(h, "{\"result\":{\"version\":\""));
    // No / wrong token: 401, nothing runs.
    for ([_]?[]const u8{ null, "tok-x", "tok-" }) |t| {
        const r = try httpPost(sock, t, "spawn", "{\"name\":\"nope\"}");
        defer gpa.free(r);
        try testing.expect(contains(r, "HTTP/1.1 401") and contains(r, "\"code\":\"unauthorized\""));
    }
    try testing.expectEqual(@as(usize, 0), hs.fake.names.items.len);
    // A spawns; the owner is A's uid.
    const sp = try httpPost(sock, "tok-a", "spawn", "{\"name\":\"ha1\"}");
    defer gpa.free(sp);
    try testing.expect(contains(sp, "HTTP/1.1 200 OK") and contains(sp, "{\"result\":{"));
    try testing.expectEqual(@as(u32, 4242), hs.fake.owners.items[0]);
    // B: refused on A's instance (the socket's owner check), list hides it.
    const be_exec = try httpPost(sock, "tok-b", "exec", "{\"name\":\"ha1\",\"argv\":[\"/bin/true\"]}");
    defer gpa.free(be_exec);
    try testing.expect(contains(be_exec, "HTTP/1.1 403") and contains(be_exec, "\"code\":\"permission_denied\""));
    const bd = try httpPost(sock, "tok-b", "destroy", "{\"name\":\"ha1\"}");
    defer gpa.free(bd);
    try testing.expect(contains(bd, "HTTP/1.1 403"));
    const bl = try httpPost(sock, "tok-b", "list", "");
    defer gpa.free(bl);
    try testing.expect(contains(bl, "HTTP/1.1 200") and !contains(bl, "ha1"));
    const al = try httpPost(sock, "tok-a", "list", "{}");
    defer gpa.free(al);
    try testing.expect(contains(al, "ha1"));
    // B (non-admin) cannot shut the daemon down.
    const bs = try httpPost(sock, "tok-b", "shutdown", "");
    defer gpa.free(bs);
    try testing.expect(contains(bs, "HTTP/1.1 403"));
    // exec streams ndjson: chunk lines, then the result line.
    const ex = try httpPost(sock, "tok-a", "exec", "{\"name\":\"ha1\",\"argv\":[\"/bin/sh\",\"-c\",\"echo hi\"]}");
    defer gpa.free(ex);
    try testing.expect(contains(ex, "HTTP/1.1 200 OK") and contains(ex, "Content-Type: application/x-ndjson") and !contains(ex, "Content-Length"));
    try testing.expect(contains(ex, "\r\n\r\n{\"chunk\":{\"stream\":\"stdout\",\"data\":\"aGkK\"}}\n{\"result\":{\"exit_code\":0"));
    // Unknown method / verb.
    const um = try httpPost(sock, "tok-a", "frobnicate", "{}");
    defer gpa.free(um);
    try testing.expect(contains(um, "HTTP/1.1 404") and contains(um, "unknown_method"));
    const gm = try httpExchange(sock, "GET /v1/list HTTP/1.1\r\nAuthorization: Bearer tok-a\r\n\r\n");
    defer gpa.free(gm);
    try testing.expect(contains(gm, "HTTP/1.1 405"));
    // Bounds: an oversized body is refused from the head; bad JSON, a
    // non-object and deep nesting are 400.
    const big = try httpExchange(sock, "POST /v1/emit HTTP/1.1\r\nAuthorization: Bearer tok-a\r\nContent-Length: 2000000\r\n\r\n");
    defer gpa.free(big);
    try testing.expect(contains(big, "HTTP/1.1 413") and contains(big, "too_large"));
    for ([_][]const u8{ "{\"topic\": ", "[1]", "{\"a\":" ** 40 ++ "1" ++ "}" ** 40 }) |bad| {
        const r = try httpPost(sock, "tok-a", "emit", bad);
        defer gpa.free(r);
        try testing.expect(contains(r, "HTTP/1.1 400"));
    }
    // A raw body is a socket form.
    const rw = try httpPost(sock, "tok-a", "write", "{\"name\":\"ha1\",\"path\":\"f\",\"raw_len\":3}");
    defer gpa.free(rw);
    try testing.expect(contains(rw, "HTTP/1.1 400") and contains(rw, "raw bodies"));
    // Admin token: touches anyone's instance.
    const ad = try httpPost(sock, "tok-root", "destroy", "{\"name\":\"ha1\"}");
    defer gpa.free(ad);
    try testing.expect(contains(ad, "HTTP/1.1 200 OK"));
    try testing.expectEqual(@as(usize, 0), hs.fake.names.items.len);
    // Bounded connections (api_max_conns = 3): three half-sent requests
    // hold the slots, a fourth is refused with 503 and the daemon goes on.
    var held: [3]Conn = undefined;
    var opened: usize = 0;
    defer for (held[0..opened]) |*c| c.close();
    for (&held) |*c| {
        c.* = try Conn.open(sock);
        opened += 1;
        c.sendRaw("POST /v1/list HTTP/1.1\r\n");
    }
    // Let the loop accept all three before the fourth arrives.
    nap(200);
    const busy = try httpExchange(sock, "GET /v1/health HTTP/1.1\r\n\r\n");
    defer gpa.free(busy);
    try testing.expect(contains(busy, "HTTP/1.1 503") and contains(busy, "\"code\":\"busy\""));
}

fn writeTokenFile(path: []const u8, lines: []const u8, mode: u32) !void {
    var zb: [128]u8 = undefined;
    const z = try std.fmt.bufPrintZ(&zb, "{s}", .{path});
    _ = linux.unlink(z);
    const r = linux.open(z, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    try testing.expect(linux.errno(r) == .SUCCESS);
    const fd: i32 = @intCast(r);
    defer _ = linux.close(fd);
    try testing.expectEqual(lines.len, linux.write(fd, lines.ptr, lines.len));
    _ = linux.fchmod(fd, mode);
}

fn tokLine(a: std.mem.Allocator, tok: []const u8, uid: u32, admin: bool) ![]u8 {
    return std.fmt.allocPrint(a, "{s} {d}{s}\n", .{ std.fmt.bytesToHex(daemon.api.hashOf(tok), .lower), uid, if (admin) " admin" else "" });
}

test "p6-api-r1: reload owns its path, fails closed, self-revoke answers, per-token cap" {
    const gpa = testing.allocator;
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const pid = linux.getpid();
    const sock_path = try std.fmt.allocPrint(a, "/tmp/pelican-p6r1-{d}.sock", .{pid});
    const f1 = try std.fmt.allocPrint(a, "/tmp/pelican-p6r1-{d}.tok1", .{pid});
    const f2 = try std.fmt.allocPrint(a, "/tmp/pelican-p6r1-{d}.tok2", .{pid});
    defer {
        var zb: [128]u8 = undefined;
        for ([_][]const u8{ f1, f2 }) |f| _ = linux.unlink(std.fmt.bufPrintZ(&zb, "{s}", .{f}) catch unreachable);
    }
    const spec: @import("../config/root.zig").listen.ApiListen = .{ .unix = sock_path };
    const api_fd = try daemon.api.listen(spec);
    defer daemon.api.cleanup(spec);
    defer _ = linux.close(api_fd);
    const uid = linux.geteuid();
    const f1_text = try std.mem.concat(a, u8, &.{ try tokLine(a, "tok-root", uid, true), try tokLine(a, "tok-a", 4242, false), try tokLine(a, "tok-b", 4343, false) });
    try writeTokenFile(f1, f1_text, 0o600);
    var diag: daemon.api.Diag = .{};
    const toks = try daemon.api.loadFile(gpa, f1, &diag);
    // The server is handed a heap copy of the path that is freed right
    // after start: a borrowed pointer would now dangle (the config arena
    // is freed on reload); the server must work from its own copy.
    const borrowed = try gpa.dupe(u8, f1);
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = uid }, .tick_ms = 50, .api_fd = api_fd, .api_tokens = toks, .api_tokens_file = borrowed, .api_max_conns = 8 });
    @memset(borrowed, 0xAA);
    gpa.free(borrowed);
    defer hs.stop();
    const sock = sock_path;
    hs.fake.reload_ok = true;
    hs.fake.tokens_file = f1;

    var uc = try hs.client();
    defer uc.close();

    // 1. Reload through the unix socket re-reads the file from the server's copy.
    try testing.expect((try uc.call(.config_reload, null)).@"error" == null);
    const ok_a = try httpPost(sock, "tok-a", "list", "{}");
    defer gpa.free(ok_a);
    try testing.expect(contains(ok_a, "HTTP/1.1 200 OK"));

    // 2. An admin's HTTP reload that revokes the admin's own token still
    // gets its answer (the conn is closed after it, never freed under the handler).
    try writeTokenFile(f1, try std.mem.concat(a, u8, &.{ try tokLine(a, "tok-a", 4242, false), try tokLine(a, "tok-b", 4343, false) }), 0o600);
    const me_rev = try httpPost(sock, "tok-root", "config.reload", "{}");
    defer gpa.free(me_rev);
    try testing.expect(contains(me_rev, "HTTP/1.1 200 OK") and contains(me_rev, "\"reloaded\":true"));
    const after = try httpPost(sock, "tok-root", "list", "{}");
    defer gpa.free(after);
    try testing.expect(contains(after, "HTTP/1.1 401"));

    // 3. Per-token cap (api_max_conns 8 -> 2 per token): two connections
    // that hold their slot (body never sent), a third is refused, another
    // token is not affected.
    var held: [2]Conn = undefined;
    var opened: usize = 0;
    defer for (held[0..opened]) |*c| c.close();
    for (&held) |*c| {
        c.* = try Conn.open(sock);
        opened += 1;
        c.sendRaw("POST /v1/list HTTP/1.1\r\nAuthorization: Bearer tok-a\r\nContent-Length: 50\r\n\r\n");
    }
    nap(200);
    const third = try httpPost(sock, "tok-a", "list", "{}");
    defer gpa.free(third);
    try testing.expect(contains(third, "HTTP/1.1 429") and contains(third, "limit_reached"));
    const other = try httpPost(sock, "tok-b", "list", "{}");
    defer gpa.free(other);
    try testing.expect(contains(other, "HTTP/1.1 200 OK"));

    // 4. Reload with tok-a gone: its held connections are told and closed.
    try writeTokenFile(f1, try tokLine(a, "tok-b", 4343, false), 0o600);
    try testing.expect((try uc.call(.config_reload, null)).@"error" == null);
    var buf: [512]u8 = undefined;
    const n = linux.read(held[0].fd, &buf, buf.len);
    try testing.expect(linux.errno(n) == .SUCCESS and contains(buf[0..n], "revoked"));

    // 5. A failed read fails closed: an unsafe file drops every token.
    try writeTokenFile(f1, try tokLine(a, "tok-b", 4343, false), 0o644);
    try testing.expect((try uc.call(.config_reload, null)).@"error" == null);
    const closed = try httpPost(sock, "tok-b", "list", "{}");
    defer gpa.free(closed);
    try testing.expect(contains(closed, "HTTP/1.1 401"));

    // 6. The new config names another file: reload follows it.
    try writeTokenFile(f2, try tokLine(a, "tok-new", 4545, false), 0o600);
    hs.fake.tokens_file = f2;
    try testing.expect((try uc.call(.config_reload, null)).@"error" == null);
    const nw = try httpPost(sock, "tok-new", "list", "{}");
    defer gpa.free(nw);
    try testing.expect(contains(nw, "HTTP/1.1 200 OK"));
    const oldb = try httpPost(sock, "tok-b", "list", "{}");
    defer gpa.free(oldb);
    try testing.expect(contains(oldb, "HTTP/1.1 401"));
}

fn napMs(ms: i64) void {
    var ts: linux.timespec = .{ .sec = @divTrunc(ms, 1000), .nsec = @rem(ms, 1000) * 1_000_000 };
    _ = linux.nanosleep(&ts, null);
}

test "p6-store r215: a request buffered behind a deferred reply does not start the partial-body timer" {
    next_deferred_vt = true;
    var hs = try Harness.start(.{ .listen_fd = -1, .policy = .{ .euid = linux.geteuid() }, .body_timeout_ms = 200 });
    defer hs.stop();
    var c = try hs.client();
    defer c.close();
    try spawnName(&c, "a");
    // `resume` is held (deferred); a second request arrives behind it, only
    // half of it, in the same write.
    var o = c.obj();
    try o.str(c.arena.allocator(), "name", "a");
    const rid = try c.send(.@"resume", o.value());
    c.sendRaw("{\"v\":1,\"id\":99,\"meth");
    // Well past body_timeout_ms: the old server closed the connection here.
    napMs(700);
    hs.fake.releaseDeferred();
    const first = (try c.recv()).response;
    try testing.expectEqual(rid, first.id);
    try testing.expect(first.@"error" == null);
    // The rest of the held request still completes and is answered.
    c.sendRaw("od\":\"ping\"}\n");
    const second = (try c.recv()).response;
    try testing.expectEqual(@as(u64, 99), second.id);
    try testing.expect(second.@"error" == null);
}

test "p6-store r215: server init fails clearly when the completion eventfd cannot be made" {
    var fake: Fake = .{ .gpa = testing.allocator, .d_fail = true };
    // Any pollable fd stands in for the listen socket.
    const lfd: i32 = @intCast(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK));
    defer _ = linux.close(lfd);
    try testing.expectError(error.CompletionEventFdUnavailable, server.Server.init(testing.allocator, .{ .ptr = &fake, .vt = &Fake.vt_deferred }, .{ .listen_fd = lfd, .policy = .{ .euid = linux.geteuid() } }));
}
