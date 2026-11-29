//! The extension host the daemon calls: load all, dispatch event, call hook,
//! call command, list, unload, reload, and `pump` (non-blocking I/O, crash
//! detection, restart with backoff). Single-threaded: the daemon calls it
//! from its loop. Every wait is bounded by an extension's `timeout`.
const std = @import("std");
const linux = std.os.linux;
const events = @import("../events/root.zig");
const proc = @import("proc.zig");
const glob = @import("glob.zig");
const extconfig = @import("extconfig.zig");
const portable = @import("portable.zig");
const declarative = @import("declarative.zig");

pub const HookKind = portable.HookKind;
const cgroup = @import("../cgroup/root.zig");

/// Test hook: make cgroup.kill fail (fault injection for containment loss).
pub var test_fail_kill: bool = false;

pub const State = portable.State;
pub const Outcome = declarative.Outcome;

pub const max_extensions = 64;

pub const Options = struct {
    /// Extension stderr, protocol errors, restarts. Flushed per line.
    log: ?*std.Io.Writer = null,
    /// $PATH used to find commands and passed to extensions.
    path_env: []const u8 = "/usr/local/bin:/usr/bin:/bin",
    /// Delegated cgroup v2 directory fd the daemon owns and has verified
    /// (borrowed: the daemon closes it after `deinit`). Each extension gets
    /// `ext-<name>/` under it with memory.max and pids.max, and is born
    /// inside it (CLONE_INTO_CGROUP). On a crash, restart, disable or stop
    /// the host writes its cgroup.kill, which reaches processes that left
    /// the process group. Containment is required: the host checks the fd
    /// is a cgroup2 directory, and an extension whose cgroup cannot be
    /// created, limited or killed is disabled, never run uncontained.
    cgroup_parent_fd: ?linux.fd_t = null,
    /// Without `cgroup_parent_fd`, extensions refuse to start (fail closed)
    /// unless this is set. Dev/tests only: containment is then the process
    /// group alone (see docs/EXTENSIONS.md).
    allow_uncontained: bool = false,
    /// Emitted events held until the daemon calls `takeEvents`.
    max_outbox: usize = 1024,
    backoff_min_ms: u32 = 250,
    backoff_max_ms: u32 = 30_000,
    /// A run this long resets the backoff.
    stable_ms: u32 = 10_000,
};

pub const Info = struct {
    name: []const u8,
    kind: enum { portable, declarative },
    state: State,
    why: []const u8 = "",
    version: []const u8 = "",
    pid: i32 = 0,
    restarts: u32 = 0,
    dropped: u64 = 0,
    /// Lines over 1 MiB seen (each killed and restarted the extension).
    frame_violations: u32 = 0,
    subscribe: []const []const u8 = &.{},
    hooks: []const []const u8 = &.{},
    commands: []const []const u8 = &.{},
    emits: []const []const u8 = &.{},
};

pub const InstanceRef = struct {
    id: []const u8,
    /// Instance name; policies match on it (falls back to id).
    name: []const u8 = "",
};

pub const HookInput = struct {
    instance: InstanceRef,
    /// Requested memory cap (on_spawn).
    memory_max: ?u64 = null,
};

pub const Error = error{ OutOfMemory, InvalidConfig, UnknownKey, Forbidden, NotFound, TooMany, Timeout, Failed };

const Pending = struct { topic: []u8, source: []u8, payload: []u8 };

pub const Host = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    /// Owns ExtConfig and PolicyConfig; reset by `reload`.
    cfg_arena: std.heap.ArenaAllocator,
    exts: std.ArrayList(*portable.Ext) = .empty,
    policies: []const extconfig.PolicyConfig = &.{},
    outbox: std.ArrayList(Pending) = .empty,
    outbox_dropped: u64 = 0,
    /// Killed children not yet reaped; `pump` reaps them via their pidfds.
    zombies: std.ArrayList(proc.Child) = .empty,
    /// Set by a failed `loadAll` parse: file and line of the problem.
    diag: extconfig.Diag = .{},
    diag_file: []const u8 = "",

    pub fn init(gpa: std.mem.Allocator, opts: Options) Host {
        return .{ .gpa = gpa, .opts = opts, .cfg_arena = .init(gpa) };
    }

    pub fn deinit(self: *Host) void {
        self.unloadAll();
        for (self.zombies.items) |z| {
            _ = proc.stop(z, 100);
            _ = linux.close(z.pidfd);
        }
        self.zombies.deinit(self.gpa);
        self.exts.deinit(self.gpa);
        for (self.outbox.items) |p| self.freePending(p);
        self.outbox.deinit(self.gpa);
        self.cfg_arena.deinit();
    }

    fn freePending(self: *Host, p: Pending) void {
        self.gpa.free(p.topic);
        self.gpa.free(p.source);
        self.gpa.free(p.payload);
    }

    // ------------------------------------------------------------ logging

    fn log(self: *Host, comptime fmt: []const u8, args: anytype) void {
        const w = self.opts.log orelse return;
        w.print("extensions: " ++ fmt ++ "\n", args) catch return;
        w.flush() catch {};
    }

    fn logErrLine(self: *Host, ext: *portable.Ext, line: []const u8) void {
        self.log("{s}: stderr: {s}", .{ ext.cfg.name, line });
    }

    // ------------------------------------------------------------ loading

    /// Read `[extensions.*]` and `[policies.*]` from `<config_dir>/pelican.toml`
    /// and `<config_dir>/extensions.d/*.toml`, then start every enabled
    /// extension and wait (bounded by their timeouts) for the handshakes.
    /// On a config error, nothing changes and `diag`/`diag_file` say where.
    pub fn loadAll(self: *Host, io: std.Io, config_dir: []const u8) Error!void {
        var scratch = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch.deinit();
        var file: []const u8 = "";
        const parsed = extconfig.load(scratch.allocator(), io, config_dir, &self.diag, &file) catch |e| {
            self.diag_file = self.cfg_arena.allocator().dupe(u8, file) catch "";
            self.log("config error in {s} line {d}: {s}", .{ file, self.diag.line, self.diag.msg });
            return e;
        };
        for (parsed.skipped) |m| self.log("config: {s}", .{m});
        try self.load(parsed);
    }

    /// Load already-parsed tables (copied into the host). Starts the new
    /// extensions and waits for their handshakes.
    pub fn load(self: *Host, parsed: extconfig.Parsed) Error!void {
        const a = self.cfg_arena.allocator();
        if (self.exts.items.len + parsed.extensions.len > max_extensions) return error.TooMany;
        for (parsed.extensions) |e| if (self.find(e.name) != null) {
            self.log("{s}: already loaded; unload it first", .{e.name});
            return error.InvalidConfig;
        };
        var pols: std.ArrayList(extconfig.PolicyConfig) = .empty;
        try pols.appendSlice(a, self.policies);
        for (parsed.policies) |p| try pols.append(a, try dupePolicy(a, p));
        self.policies = pols.items;

        const first_new = self.exts.items.len;
        try self.exts.ensureUnusedCapacity(self.gpa, parsed.extensions.len);
        for (parsed.extensions) |e| {
            const ext = try self.gpa.create(portable.Ext);
            ext.* = .init(self.gpa, try dupeExt(a, e));
            self.exts.appendAssumeCapacity(ext);
        }
        var wait_ms: u32 = 0;
        for (self.exts.items[first_new..]) |ext| {
            if (ext.state == .disabled) continue;
            self.start(ext);
            wait_ms = @max(wait_ms, ext.cfg.timeout_ms);
        }
        self.waitHandshakes(first_new, wait_ms);
    }

    /// Compatibility with the stub interface: start one portable extension
    /// from a manifest.
    pub fn loadPortable(self: *Host, io: std.Io, m: Manifest) Error!void {
        _ = io;
        try self.load(.{ .extensions = &.{.{ .name = m.name, .command = m.exec, .timeout_ms = m.timeout_ms }} });
    }

    fn waitHandshakes(self: *Host, first: usize, wait_ms: u32) void {
        const deadline = proc.nowMs() + wait_ms;
        while (true) {
            var pending = false;
            for (self.exts.items[first..]) |e| {
                if (e.state == .handshaking) pending = true;
            }
            const now = proc.nowMs();
            if (!pending or now >= deadline) break;
            self.pump(@intCast(@min(deadline - now, 50)));
        }
    }

    fn start(self: *Host, ext: *portable.Ext) void {
        var scratch = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch.deinit();
        const a = scratch.allocator();
        ext.closeChild();
        ext.resetMeta();
        ext.clearReply();
        const exe = proc.resolveExe(a, ext.cfg.command[0], ext.cfg.base_dir, self.opts.path_env) catch {
            self.log("{s}: command not found or not executable: {s}", .{ ext.cfg.name, ext.cfg.command[0] });
            ext.state = .disabled;
            ext.why = "command not found";
            return;
        };
        const env = self.buildEnv(a, ext) catch {
            ext.state = .disabled;
            ext.why = "out of memory";
            return;
        };
        const cg_fd = self.setupCgroup(ext) catch |e| {
            self.disable(ext, switch (e) {
                error.NoHandle => "no verified cgroup handle; extensions need containment (fail closed)",
                error.NotCgroup2 => "cgroup handle is not a cgroup v2 directory (fail closed)",
                error.SetupFailed => "cannot create or limit its cgroup (fail closed)",
            });
            return;
        };
        var sd: proc.SpawnDiag = .{};
        const child = proc.spawn(a, .{
            .exe = exe,
            .argv = ext.cfg.command,
            .env = env,
            .limits = .{ .address_space = ext.cfg.memory_max },
            .drop_to = if (ext.cfg.privileged) null else .{ .uid = ext.cfg.uid, .gid = ext.cfg.gid },
            .cgroup_fd = cg_fd,
            .diag = &sd,
        }) catch {
            self.log("{s}: spawn failed at {s} (errno {d})", .{ ext.cfg.name, if (sd.step.len > 0) sd.step else "setup", sd.errno });
            self.scheduleRestart(ext);
            return;
        };
        ext.child = child;
        ext.state = .handshaking;
        ext.deadline_ms = proc.nowMs() + ext.cfg.timeout_ms;
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        portable.encodeHello(&w) catch unreachable;
        _ = ext.send(w.buffered());
        self.log("{s}: started pid {d}", .{ ext.cfg.name, child.pid });
    }

    fn buildEnv(self: *Host, a: std.mem.Allocator, ext: *portable.Ext) ![]const []const u8 {
        var vars: std.ArrayList([]const u8) = .empty;
        var has_path = false;
        var has_home = false;
        for (ext.cfg.env) |kv| {
            if (std.mem.eql(u8, kv.key, "PATH")) has_path = true;
            if (std.mem.eql(u8, kv.key, "HOME")) has_home = true;
            try vars.append(a, try std.fmt.allocPrint(a, "{s}={s}", .{ kv.key, kv.value }));
        }
        if (!has_path) try vars.append(a, try std.fmt.allocPrint(a, "PATH={s}", .{self.opts.path_env}));
        if (!has_home) try vars.append(a, "HOME=/");
        try vars.append(a, try std.fmt.allocPrint(a, "PELICAN_EXT_NAME={s}", .{ext.cfg.name}));
        try vars.append(a, "PELICAN_PROTOCOL=1");
        return vars.items;
    }

    /// Create the extension's cgroup under the verified parent handle and
    /// set its limits. Returns its dir fd for CLONE_INTO_CGROUP, or null only
    /// when `allow_uncontained` permits running without one. Any failure is
    /// an error: the caller disables the extension, never runs it outside.
    fn setupCgroup(self: *Host, ext: *portable.Ext) error{ NoHandle, NotCgroup2, SetupFailed }!?linux.fd_t {
        if (ext.cgroup_fd) |fd| return fd;
        const pfd = self.opts.cgroup_parent_fd orelse {
            if (self.opts.allow_uncontained) return null;
            return error.NoHandle;
        };
        if (!isCgroup2Dir(pfd)) return error.NotCgroup2;
        var nb: [300]u8 = undefined;
        const name = std.fmt.bufPrintZ(&nb, "ext-{s}", .{ext.cfg.name}) catch return error.SetupFailed;
        const r = linux.mkdirat(pfd, name, 0o755);
        if (linux.errno(r) != .SUCCESS and linux.errno(r) != .EXIST) {
            self.log("{s}: cannot create cgroup ext-{s}: {s}", .{ ext.cfg.name, ext.cfg.name, @tagName(linux.errno(r)) });
            return error.SetupFailed;
        }
        const d = linux.openat(pfd, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(d) != .SUCCESS) return error.SetupFailed;
        const fd: linux.fd_t = @intCast(d);
        // Kept even on a limit failure so `removeCgroup` cleans it up.
        ext.cgroup_fd = fd;
        if (!isCgroup2Dir(fd)) return error.SetupFailed;
        var vb: [32]u8 = undefined;
        const mem = std.fmt.bufPrint(&vb, "{d}", .{ext.cfg.memory_max}) catch return error.SetupFailed;
        inline for (.{ .{ "memory.max", mem }, .{ "pids.max", "64" } }) |kv| {
            if (writeAt(fd, kv[0], kv[1])) |errno| {
                self.log("{s}: cannot write ext-{s}/{s}: {s} (is the controller enabled in the parent's cgroup.subtree_control?)", .{ ext.cfg.name, ext.cfg.name, kv[0], @tagName(errno) });
                return error.SetupFailed;
            }
        }
        return fd;
    }

    fn isCgroup2Dir(fd: linux.fd_t) bool {
        if (!cgroup.fs.isCgroup2(fd)) return false;
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st)) != .SUCCESS) return false;
        return linux.S.ISDIR(st.mode);
    }

    /// Write `data` to `dir/name`; null on success, else the errno.
    fn writeAt(dir: linux.fd_t, name: [*:0]const u8, data: []const u8) ?linux.E {
        const fd = linux.openat(dir, name, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
        if (linux.errno(fd) != .SUCCESS) return linux.errno(fd);
        defer _ = linux.close(@intCast(fd));
        const w = linux.write(@intCast(fd), data.ptr, data.len);
        if (linux.errno(w) != .SUCCESS) return linux.errno(w);
        if (w != data.len) return .IO;
        return null;
    }

    /// Kill everything in the extension's cgroup (also processes that left
    /// its process group). True if there is no cgroup or the kill was
    /// written; false = containment lost (logged; the caller must not
    /// restart the extension).
    fn killCgroup(self: *Host, ext: *portable.Ext) bool {
        const fd = ext.cgroup_fd orelse return true;
        if (test_fail_kill) {
            self.log("{s}: cgroup.kill failed: injected; containment lost", .{ext.cfg.name});
            return false;
        }
        if (writeAt(fd, "cgroup.kill", "1")) |errno| {
            self.log("{s}: cgroup.kill failed: {s}; containment lost", .{ ext.cfg.name, @tagName(errno) });
            return false;
        }
        return true;
    }

    fn removeCgroup(self: *Host, ext: *portable.Ext) void {
        const fd = ext.cgroup_fd orelse return;
        _ = self.killCgroup(ext);
        _ = linux.close(fd);
        ext.cgroup_fd = null;
        const pfd = self.opts.cgroup_parent_fd orelse return;
        var nb: [300]u8 = undefined;
        const name = std.fmt.bufPrintZ(&nb, "ext-{s}", .{ext.cfg.name}) catch return;
        // rmdir is EBUSY until the kernel has emptied the cgroup.
        var tries: u32 = 0;
        while (tries < 100) : (tries += 1) {
            const r = linux.unlinkat(pfd, name, linux.AT.REMOVEDIR);
            switch (linux.errno(r)) {
                .SUCCESS, .NOENT => return,
                .BUSY => proc.sleepMs(10),
                else => |e| {
                    self.log("{s}: cannot remove cgroup ext-{s}: {s}", .{ ext.cfg.name, ext.cfg.name, @tagName(e) });
                    return;
                },
            }
        }
        self.log("{s}: cgroup ext-{s} still busy after 1 s; left in place", .{ ext.cfg.name, ext.cfg.name });
    }

    fn scheduleRestart(self: *Host, ext: *portable.Ext) void {
        const now = proc.nowMs();
        if (ext.ready_since_ms != 0 and now - ext.ready_since_ms >= self.opts.stable_ms) ext.backoff_ms = 0;
        ext.backoff_ms = if (ext.backoff_ms == 0) self.opts.backoff_min_ms else @min(self.opts.backoff_max_ms, ext.backoff_ms * 2);
        ext.next_start_ms = now + ext.backoff_ms;
        ext.ready_since_ms = 0;
        ext.restarts += 1;
        ext.state = .backoff;
        self.log("{s}: restarting in {d} ms (restart #{d})", .{ ext.cfg.name, ext.backoff_ms, ext.restarts });
    }

    /// Close a dead child's pidfd, or keep it for `pump` to reap later.
    fn bury(self: *Host, c: proc.Child, is_reaped: bool) void {
        if (!is_reaped) {
            self.zombies.append(self.gpa, c) catch {
                _ = linux.close(c.pidfd); // init reaps it once we are gone
            };
            return;
        }
        _ = linux.close(c.pidfd);
    }

    fn reapZombies(self: *Host) void {
        var i: usize = self.zombies.items.len;
        while (i > 0) {
            i -= 1;
            const z = self.zombies.items[i];
            if (!proc.reaped(z)) continue;
            _ = linux.close(z.pidfd);
            _ = self.zombies.swapRemove(i);
        }
    }

    /// Kill a crashed/hung extension's whole tree and schedule its restart.
    /// The leader is signalled (pidfd, then its group) before it is reaped.
    fn fail(self: *Host, ext: *portable.Ext, why: []const u8) void {
        self.log("{s}: {s}", .{ ext.cfg.name, why });
        if (ext.child) |c| {
            ext.readErr(self, logErrLine);
            const gone = proc.kill(c);
            const contained = self.killCgroup(ext);
            self.bury(c, gone);
            if (!contained) {
                if (ext.errbuf.items.len > 0) self.logErrLine(ext, ext.errbuf.items);
                return self.disable(ext, "cgroup.kill failed; containment lost, not restarted");
            }
        }
        if (ext.errbuf.items.len > 0) self.logErrLine(ext, ext.errbuf.items);
        ext.closeChild();
        ext.clearReply();
        self.scheduleRestart(ext);
    }

    fn disable(self: *Host, ext: *portable.Ext, why: []const u8) void {
        self.log("{s}: disabled: {s}", .{ ext.cfg.name, why });
        if (ext.child) |c| {
            const gone = proc.kill(c);
            _ = self.killCgroup(ext);
            self.bury(c, gone);
        }
        ext.closeChild();
        ext.clearReply();
        ext.state = .disabled;
        ext.why = why;
    }

    // ------------------------------------------------------------ the pump

    /// Do all pending I/O: read lines, drain stderr, flush queued writes,
    /// detect crashes and handshake timeouts, restart due extensions.
    /// Waits at most `timeout_ms` (0 = just poll). Deadlines are handled
    /// first; each extension gets at most 64 KiB of stdout and 64 KiB of
    /// stderr per call; exits are seen through pidfds (never waitpid).
    pub fn pump(self: *Host, timeout_ms: u32) void {
        self.reapZombies();
        const now0 = proc.nowMs();
        for (self.exts.items) |e| {
            switch (e.state) {
                .handshaking => if (now0 >= e.deadline_ms) self.fail(e, "handshake timed out"),
                .backoff => if (now0 >= e.next_start_ms) self.start(e),
                else => {},
            }
        }
        const per = 4;
        var fds: [max_extensions * per]linux.pollfd = undefined;
        var owner: [max_extensions]*portable.Ext = undefined;
        var n: usize = 0;
        var wait: i64 = timeout_ms;
        for (self.exts.items) |e| {
            switch (e.state) {
                .handshaking => wait = @min(wait, @max(0, e.deadline_ms - now0)),
                .backoff => wait = @min(wait, @max(0, e.next_start_ms - now0)),
                else => {},
            }
            const c = e.child orelse continue;
            fds[n * per] = .{ .fd = c.sock, .events = linux.POLL.IN | (if (e.outq.items.len > 0) @as(i16, linux.POLL.OUT) else 0), .revents = 0 };
            fds[n * per + 1] = .{ .fd = c.err, .events = linux.POLL.IN, .revents = 0 };
            fds[n * per + 2] = .{ .fd = c.pidfd, .events = linux.POLL.IN, .revents = 0 };
            // fd -1 is ignored by poll once the exec status has settled.
            fds[n * per + 3] = .{ .fd = c.status, .events = linux.POLL.IN, .revents = 0 };
            owner[n] = e;
            n += 1;
        }
        if (self.zombies.items.len > 0) wait = @min(wait, 50);
        if (n > 0 or wait > 0) {
            if (n == 0) {
                proc.sleepMs(@intCast(wait));
            } else _ = linux.poll(&fds, n * per, @intCast(wait));
        }
        for (owner[0..n], 0..) |e, k| {
            const f = fds[k * per ..][0..per];
            if (e.child == null) continue;
            if (f[3].revents != 0) {
                var sd: proc.SpawnDiag = .{};
                if (proc.execStatus(&e.child.?, &sd) == .failed) {
                    e.readErr(self, logErrLine);
                    var mb: [128]u8 = undefined;
                    self.fail(e, std.fmt.bufPrint(&mb, "child setup failed at {s} (errno {d}), seen on the exec-status pipe", .{ sd.step, sd.errno }) catch "child setup failed");
                    continue;
                }
            }
            if (f[1].revents != 0) e.readErr(self, logErrLine);
            if (f[0].revents & linux.POLL.OUT != 0) e.flush();
            if (f[0].revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR) != 0) {
                const rr = e.readSock();
                if (rr != .overflow) self.processLines(e);
                if (e.child == null) continue;
                switch (rr) {
                    .more => {},
                    .eof => {
                        self.fail(e, "exited (stdout closed)");
                        continue;
                    },
                    .overflow => {
                        e.frame_violations += 1;
                        self.fail(e, "protocol error: line longer than 1 MiB");
                        continue;
                    },
                }
            }
            // Exited: kill what is left of the tree while the leader is
            // still unreaped (its pid stays reserved), then reap via `fail`.
            if (f[2].revents != 0 and e.child != null) self.fail(e, "process exited");
        }
    }

    fn processLines(self: *Host, e: *portable.Ext) void {
        while (e.nextLine()) |line| {
            if (line.len > 0) self.handleLine(e, line);
            if (e.child == null) return;
            e.consume();
        }
    }

    /// pub for tests (receipt-time checks); the pump is the only caller.
    pub fn handleLine(self: *Host, e: *portable.Ext, line: []const u8) void {
        const parsed = std.json.parseFromSlice(std.json.Value, self.gpa, line, .{}) catch {
            self.log("{s}: protocol error: not JSON: {s}", .{ e.cfg.name, line[0..@min(line.len, 200)] });
            return;
        };
        defer parsed.deinit();
        const msg = portable.decode(parsed.value) catch |err| switch (err) {
            error.VersionMismatch => {
                self.disable(e, "protocol version mismatch (daemon speaks pelican 1)");
                return;
            },
            else => {
                self.log("{s}: protocol error: bad message: {s}", .{ e.cfg.name, line[0..@min(line.len, 200)] });
                return;
            },
        };
        switch (msg) {
            .hello => {
                if (e.state != .handshaking) {
                    self.log("{s}: protocol error: unexpected hello", .{e.cfg.name});
                    return;
                }
                // Checked at receipt, like replies: a hello read after the
                // handshake deadline never makes the extension ready.
                if (proc.nowMs() > e.deadline_ms) {
                    self.fail(e, "handshake timed out (hello arrived after the deadline)");
                    return;
                }
                const unknown = portable.applyHello(e, parsed.value) catch {
                    self.fail(e, "protocol error: bad hello");
                    return;
                };
                if (unknown > 0) self.log("{s}: ignored {d} unknown hook name(s)", .{ e.cfg.name, unknown });
                if (e.cfg.required and !e.hooks.contains(.on_spawn)) {
                    // A required veto that never gets asked is no veto.
                    self.fail(e, "handshake failed: required extension did not register on_spawn; spawns denied until it does");
                    return;
                }
                e.state = .ready;
                e.ready_since_ms = proc.nowMs();
                self.log("{s}: ready, version {s}", .{ e.cfg.name, e.version });
            },
            .emit => |em| self.acceptEmit(e, em.topic, em.payload),
            .hook_result => |r| self.acceptReply(e, .hook, r.id, .{ .allow = r.allow }, r.reason),
            .command_result => |r| self.acceptReply(e, .command, r.id, .{ .ok = r.ok }, r.output),
            .log => |l| self.log("{s}: [{s}] {s}", .{ e.cfg.name, l.level, l.msg }),
        }
    }

    fn acceptReply(self: *Host, e: *portable.Ext, kind: portable.ReplyKind, id: u64, r: portable.Reply, text: []const u8) void {
        if (id == 0 or id != e.waiting_id or e.reply != null) {
            self.log("{s}: late or unknown reply id {d} ignored", .{ e.cfg.name, id });
            return;
        }
        // A command_result must not answer a hook (and the reverse): its
        // missing `allow` would be read as the hook's verdict.
        if (kind != e.waiting_kind) {
            self.log("{s}: reply id {d} is a {s}_result but a {s}_result was asked for; rejected", .{ e.cfg.name, id, @tagName(kind), @tagName(e.waiting_kind) });
            return;
        }
        // Checked at receipt: a reply read after this extension's own
        // deadline never counts, however the wait loop is scheduled.
        if (proc.nowMs() > e.deadline_ms) {
            self.log("{s}: reply id {d} arrived after its deadline; rejected", .{ e.cfg.name, id });
            return;
        }
        var rr = r;
        rr.text = self.gpa.dupe(u8, text) catch &.{};
        e.reply = rr;
    }

    fn acceptEmit(self: *Host, e: *portable.Ext, topic: []const u8, payload: ?std.json.Value) void {
        if (e.state != .ready) return;
        switch (e.mayEmit(topic)) {
            .ok => {},
            .reserved => {
                self.log("{s}: emit of {s} rejected: reserved topic", .{ e.cfg.name, topic });
                return;
            },
            .not_granted => {
                self.log("{s}: emit of {s} rejected: not in [extensions.{s}] emits", .{ e.cfg.name, topic, e.cfg.name });
                return;
            },
            .not_claimed => {
                self.log("{s}: emit of {s} rejected: not in its hello emits", .{ e.cfg.name, topic });
                return;
            },
        }
        if (self.outbox.items.len >= self.opts.max_outbox) {
            self.outbox_dropped += 1;
            self.log("{s}: event outbox full, dropped {s}", .{ e.cfg.name, topic });
            return;
        }
        const t = self.gpa.dupe(u8, topic) catch return;
        const src = std.fmt.allocPrint(self.gpa, "ext:{s}", .{e.cfg.name}) catch {
            self.gpa.free(t);
            return;
        };
        const pl: []u8 = if (payload) |p|
            std.json.Stringify.valueAlloc(self.gpa, p, .{}) catch &.{}
        else
            &.{};
        self.outbox.append(self.gpa, .{ .topic = t, .source = src, .payload = pl }) catch {
            self.freePending(.{ .topic = t, .source = src, .payload = pl });
        };
    }

    // ------------------------------------------------------------ API

    /// Events emitted by extensions since the last call, copied into
    /// `arena`. `source` is "ext:<name>"; `payload` is JSON text.
    pub fn takeEvents(self: *Host, arena: std.mem.Allocator) error{OutOfMemory}![]events.Event {
        const out = try arena.alloc(events.Event, self.outbox.items.len);
        for (self.outbox.items, 0..) |p, i| {
            out[i] = .{ .topic = try arena.dupe(u8, p.topic), .source = try arena.dupe(u8, p.source), .payload = try arena.dupe(u8, p.payload) };
        }
        for (self.outbox.items) |p| self.freePending(p);
        self.outbox.clearRetainingCapacity();
        return out;
    }

    /// Forward `ev` to every ready extension subscribed to its topic.
    /// Never blocks: a full queue drops the event for that extension (counted
    /// in `Info.dropped`). Not sent back to the extension that emitted it.
    pub fn dispatchEvent(self: *Host, ev: events.Event) void {
        var line: std.Io.Writer.Allocating = .init(self.gpa);
        defer line.deinit();
        var encoded = false;
        for (self.exts.items) |e| {
            if (e.state != .ready or !glob.any(e.subscribe, ev.topic)) continue;
            if (std.mem.startsWith(u8, ev.source, "ext:") and std.mem.eql(u8, ev.source[4..], e.cfg.name)) continue;
            if (!encoded) {
                portable.encodeEvent(&line.writer, ev.topic, ev.source, ev.seq, ev.payload) catch return;
                encoded = true;
            }
            if (!e.send(line.written())) self.log("{s}: queue full, dropped event {s}", .{ e.cfg.name, ev.topic });
        }
    }

    /// Stub-interface name for `dispatchEvent`.
    pub fn broadcast(self: *Host, ev: events.Event) Error!void {
        self.dispatchEvent(ev);
    }

    /// Run a lifecycle hook: declarative policies first (on_spawn), then
    /// every ready portable extension registered for `kind`, in parallel.
    /// Waits at most the largest involved `timeout`. An extension that times
    /// out or crashes is restarted. Declarative denials always stand. For
    /// on_spawn, a `required` extension fails closed (down, queue full,
    /// timeout or crash = deny, with the reason); others fail open. Strings
    /// in the outcome live in `arena`.
    pub fn callHook(self: *Host, arena: std.mem.Allocator, kind: HookKind, in: HookInput) error{OutOfMemory}!Outcome {
        const name = if (in.instance.name.len > 0) in.instance.name else in.instance.id;
        var out: Outcome = if (kind == .on_spawn)
            try declarative.onSpawn(arena, self.policies, name, in.memory_max)
        else
            .{ .memory_max = in.memory_max };

        var line: std.Io.Writer.Allocating = .init(self.gpa);
        defer line.deinit();
        var deadline: i64 = proc.nowMs();
        var asked: [max_extensions]u64 = @splat(0);
        var any = false;
        for (self.exts.items, 0..) |e, i| {
            const closed = kind == .on_spawn and e.cfg.required and e.cfg.enabled;
            if (e.state != .ready) {
                if (closed) declarative.merge(&out, false, try std.fmt.allocPrint(arena, "{s}: required extension is {s}; spawn denied", .{ e.cfg.name, @tagName(e.state) }));
                continue;
            }
            if (!e.hooks.contains(kind)) {
                // The handshake refuses this; kept as a second lock.
                if (closed) declarative.merge(&out, false, try std.fmt.allocPrint(arena, "{s}: required extension has no on_spawn hook; spawn denied", .{e.cfg.name}));
                continue;
            }
            line.clearRetainingCapacity();
            e.clearReply();
            const id = e.next_id;
            e.next_id += 1;
            portable.encodeHook(&line.writer, id, kind, in.instance.id, name, out.memory_max) catch return error.OutOfMemory;
            if (!e.send(line.written())) {
                if (closed) declarative.merge(&out, false, try std.fmt.allocPrint(arena, "{s}: required extension's queue is full; spawn denied", .{e.cfg.name}));
                continue;
            }
            e.waiting_id = id;
            e.waiting_kind = .hook;
            asked[i] = id;
            e.deadline_ms = proc.nowMs() + e.cfg.timeout_ms;
            deadline = @max(deadline, e.deadline_ms);
            any = true;
        }
        if (any) self.waitReplies(deadline);
        for (self.exts.items, 0..) |e, i| {
            if (asked[i] == 0) continue;
            const closed = kind == .on_spawn and e.cfg.required;
            if (e.waiting_id == asked[i] and e.reply != null) {
                const r = e.reply.?;
                if (r.allow) |allow| {
                    if (!allow) declarative.merge(&out, false, try std.fmt.allocPrint(arena, "{s}: {s}", .{ e.cfg.name, r.text }));
                } else if (closed) {
                    declarative.merge(&out, false, try std.fmt.allocPrint(arena, "{s}: required hook reply has no boolean \"allow\"; spawn denied", .{e.cfg.name}));
                } else {
                    self.log("{s}: hook reply has no boolean \"allow\"; ignored", .{e.cfg.name});
                }
                e.clearReply();
                continue;
            }
            if (closed) declarative.merge(&out, false, try std.fmt.allocPrint(arena, "{s}: required hook gave no answer (timed out or crashed); spawn denied", .{e.cfg.name}));
            if (e.waiting_id == asked[i]) {
                e.clearReply();
                self.fail(e, if (closed) "hook timed out (hung); spawn denied" else "hook timed out (hung); not blocking");
            }
        }
        return out;
    }

    fn waitReplies(self: *Host, deadline: i64) void {
        while (true) {
            var waiting = false;
            const now = proc.nowMs();
            for (self.exts.items) |e| {
                if (e.waiting_id != 0 and e.reply == null and e.child != null and now < e.deadline_ms) waiting = true;
            }
            if (!waiting or now >= deadline) return;
            self.pump(@intCast(@min(deadline - now, 50)));
        }
    }

    /// Run a command registered by an extension. Returns its output (in
    /// `arena`), error.NotFound if no ready extension registers it,
    /// error.Timeout (the extension is restarted), or error.Failed with the
    /// output logged.
    pub fn callCommand(self: *Host, arena: std.mem.Allocator, name: []const u8, args: []const []const u8) Error![]const u8 {
        const e = for (self.exts.items) |e| {
            if (e.state == .ready and glob.any(e.commands, name)) break e;
        } else return error.NotFound;
        var line: std.Io.Writer.Allocating = .init(self.gpa);
        defer line.deinit();
        e.clearReply();
        const id = e.next_id;
        e.next_id += 1;
        portable.encodeCommand(&line.writer, id, name, args) catch return error.OutOfMemory;
        if (!e.send(line.written())) return error.Failed;
        e.waiting_id = id;
        e.waiting_kind = .command;
        e.deadline_ms = proc.nowMs() + e.cfg.timeout_ms;
        self.waitReplies(e.deadline_ms);
        if (e.waiting_id != id) return error.Failed; // crashed meanwhile
        const r = e.reply orelse {
            e.clearReply();
            self.fail(e, "command timed out (hung); not blocking");
            return error.Timeout;
        };
        defer e.clearReply();
        const text = try arena.dupe(u8, r.text);
        if (!r.ok) {
            self.log("{s}: command {s} failed: {s}", .{ e.cfg.name, name, text });
            return error.Failed;
        }
        return text;
    }

    /// Snapshot of every extension and policy. Strings point into the host
    /// (valid until the next pump/unload/reload); slices in `arena`.
    pub fn list(self: *Host, arena: std.mem.Allocator) error{OutOfMemory}![]Info {
        const out = try arena.alloc(Info, self.exts.items.len + self.policies.len);
        for (self.exts.items, 0..) |e, i| {
            var hooks: std.ArrayList([]const u8) = .empty;
            var it = e.hooks.iterator();
            while (it.next()) |k| try hooks.append(arena, @tagName(k));
            out[i] = .{
                .name = e.cfg.name,
                .kind = .portable,
                .state = e.state,
                .why = e.why,
                .version = e.version,
                .pid = if (e.child) |c| c.pid else 0,
                .restarts = e.restarts,
                .dropped = e.dropped,
                .frame_violations = e.frame_violations,
                .subscribe = e.subscribe,
                .hooks = hooks.items,
                .commands = e.commands,
                .emits = e.cfg.emits,
            };
        }
        for (self.policies, 0..) |p, j| {
            out[self.exts.items.len + j] = .{ .name = p.name, .kind = .declarative, .state = .ready, .hooks = &.{"on_spawn"} };
        }
        return out;
    }

    fn find(self: *Host, name: []const u8) ?usize {
        for (self.exts.items, 0..) |e, i| if (std.mem.eql(u8, e.cfg.name, name)) return i;
        return null;
    }

    fn stopExt(self: *Host, e: *portable.Ext) void {
        if (e.child) |c| {
            var buf: [64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            portable.encodeShutdown(&w) catch unreachable;
            _ = e.send(w.buffered());
            _ = linux.shutdown(c.sock, linux.SHUT.WR);
            const gone = proc.stop(c, 500);
            _ = self.killCgroup(e);
            e.readErr(self, logErrLine);
            self.bury(c, gone);
        }
        e.closeChild();
        self.removeCgroup(e);
        e.state = .stopped;
    }

    /// Stop one portable extension (shutdown message, SIGTERM, SIGKILL after
    /// 500 ms) and forget it. Policies are removed by `reload` only.
    pub fn unload(self: *Host, name: []const u8) Error!void {
        const i = self.find(name) orelse return error.NotFound;
        const e = self.exts.orderedRemove(i);
        self.stopExt(e);
        e.deinit();
        self.gpa.destroy(e);
        self.log("{s}: unloaded", .{name});
    }

    pub fn unloadAll(self: *Host) void {
        while (self.exts.items.len > 0) {
            const e = self.exts.pop().?;
            self.stopExt(e);
            e.deinit();
            self.gpa.destroy(e);
        }
        self.policies = &.{};
    }

    /// Restart one extension now (resets its backoff).
    pub fn restart(self: *Host, name: []const u8) Error!void {
        const i = self.find(name) orelse return error.NotFound;
        const e = self.exts.items[i];
        self.stopExt(e);
        if (!e.cfg.enabled) return;
        e.backoff_ms = 0;
        e.why = "";
        self.start(e);
        self.waitHandshakes(i, e.cfg.timeout_ms);
    }

    /// Re-read the config dir and replace everything. The new config is
    /// parsed first; on a parse error the running set is kept.
    pub fn reload(self: *Host, io: std.Io, config_dir: []const u8) Error!void {
        var scratch = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch.deinit();
        var file: []const u8 = "";
        const parsed = extconfig.load(scratch.allocator(), io, config_dir, &self.diag, &file) catch |e| {
            self.log("reload: config error in {s} line {d}: {s}; keeping current extensions", .{ file, self.diag.line, self.diag.msg });
            return e;
        };
        self.unloadAll();
        _ = self.cfg_arena.reset(.retain_capacity);
        for (parsed.skipped) |m| self.log("config: {s}", .{m});
        try self.load(parsed);
    }

    /// Fds the daemon may add to its event loop (socket, stderr, pidfd and,
    /// until exec is confirmed, the exec-status pipe per extension); when
    /// any is readable, call `pump(0)`. Also call `pump(0)` periodically
    /// (restarts, timeouts). The set changes after each pump.
    pub fn pollFds(self: *Host, buf: []linux.fd_t) []linux.fd_t {
        var n: usize = 0;
        for (self.exts.items) |e| {
            const c = e.child orelse continue;
            if (n + 4 > buf.len) break;
            buf[n] = c.sock;
            buf[n + 1] = c.err;
            buf[n + 2] = c.pidfd;
            n += 3;
            if (c.status >= 0) {
                buf[n] = c.status;
                n += 1;
            }
        }
        return buf[0..n];
    }
};

/// Portable extension manifest (stub-era shape, still accepted).
pub const Manifest = struct {
    name: []const u8,
    exec: []const []const u8,
    subscribe: []const []const u8 = &.{},
    timeout_ms: u32 = 2000,
};

fn dupeStrs(a: std.mem.Allocator, xs: []const []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, xs.len);
    for (xs, 0..) |x, i| out[i] = try a.dupe(u8, x);
    return out;
}

fn dupeExt(a: std.mem.Allocator, e: extconfig.ExtConfig) !extconfig.ExtConfig {
    var c = e;
    c.name = try a.dupe(u8, e.name);
    c.command = try dupeStrs(a, e.command);
    c.emits = try dupeStrs(a, e.emits);
    c.base_dir = try a.dupe(u8, e.base_dir);
    const env = try a.alloc(extconfig.EnvVar, e.env.len);
    for (e.env, 0..) |kv, i| env[i] = .{ .key = try a.dupe(u8, kv.key), .value = try a.dupe(u8, kv.value) };
    c.env = env;
    return c;
}

fn dupePolicy(a: std.mem.Allocator, p: extconfig.PolicyConfig) !extconfig.PolicyConfig {
    var c = p;
    c.name = try a.dupe(u8, p.name);
    c.match = try a.dupe(u8, p.match);
    c.network = try dupeStrs(a, p.network);
    return c;
}
