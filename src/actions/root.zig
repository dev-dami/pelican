//! actions: user-defined `[actions.*]` rules (§5). Compiles rules into a
//! matcher table (exact topics hashed, `a.b.*` prefixes, `*`), turns each
//! match into a run plan with templated argv and event env, and offers a
//! bus subscriber (`Router`) plus interval schedules (`Scheduler`).
//!
//! Chains: the daemon emits `events.exitEvent(<instance>, code)` when an
//! instance exits, so `on = "review.failed"` fires after `review` fails.
//!
//! argv safety: argv is never passed through a shell, `command[0]` must be a
//! literal (compile error otherwise), and a rendered argument or env value
//! containing NUL skips that plan (reported). Payload text can still start
//! with `-`, so put `--` before templated operands:
//! `command = ["git", "checkout", "--", "${event.payload.branch}"]`. Option
//! forms with a fixed name like `--pr=${...}` are fine; a dynamic option name
//! (`-${...}`, `--${...}`, `-o${...}`) needs `--` too. This is enforced: with
//! `Options.strict_argv` (default true) a templated operand without a
//! preceding literal `--` is a compile error (Diag), unless the rule sets
//! `allow_unsafe_operands = true`; such rules (and every rule when
//! strict_argv is false) are listed in `Dispatcher.warnings` instead.
//!
//! Render budget: rendered argv bytes per event (len + 1 per argument,
//! summed over matching rules) are capped by `max_rendered_bytes`. Each rule
//! renders into a scratch writer bounded by the budget still left, which
//! stops writing at the limit (EventTooLarge); only rules that fit are
//! copied into the caller's arena.
//!
//! Payload delivery (the daemon chooses): `PELICAN_EVENT_PAYLOAD` is the
//! file's absolute path, stable for the child (the directory's path is
//! resolved and its ancestor chain checked at `PayloadDir.open`); or, with
//! `Dispatcher.payload_fd`, `Plan.payload_fd` is an O_RDONLY|O_CLOEXEC fd on
//! the same file that the daemon dup2s into the child (clearing CLOEXEC on
//! the child's copy only) so the child never resolves a path.
const std = @import("std");
const linux = std.os.linux;
const builtin = @import("builtin");

/// Test hook: make PayloadDir.write fail after the file is created.
var test_fail_write: bool = false;
const config = @import("../config/root.zig");
const events = @import("../events/root.zig");
pub const template = @import("template.zig");

pub const Error = error{ NotImplemented, OutOfMemory, InvalidAction };

/// Default cap on rendered argv bytes per event, summed across all rules.
pub const default_max_rendered_bytes: usize = 1024 * 1024;

pub const EnvVar = struct { name: []const u8, value: []const u8 };

/// What the daemon should do for one matched action.
pub const Plan = struct {
    action: *const config.Action,
    instance: []const u8,
    /// Templated argv, allocated in the arena passed to `match`.
    command: []const []const u8,
    /// Per-action override; null = inherit instance.memory_max.
    memory_max: ?u64,
    hibernate_after: bool,
    /// PELICAN_EVENT_TOPIC, _ID, _SOURCE, and _PAYLOAD (path of the payload
    /// file, only when `Dispatcher.payload_dir` is set).
    env: []const EnvVar = &.{},
    event_id: u64 = 0,
    /// Payload file written for this event ("" if none). Shared by every plan
    /// of the event; the daemon removes it (`PayloadDir.remove`) when done.
    payload_file: []const u8 = "",
    /// With `Dispatcher.payload_fd`: an O_RDONLY|O_CLOEXEC fd on
    /// `payload_file`, else -1. Shared by every plan of the event. The
    /// daemon dup2s it to a fixed fd in each child between fork and exec
    /// (the dup2 copy has CLOEXEC cleared; the original stays CLOEXEC), and
    /// closes it once when the event's plans are spawned. `Router` closes
    /// it itself after the sink returns, so a sink keeps it only by dup.
    payload_fd: linux.fd_t = -1,
};

/// Why an action was rejected at compile time or skipped at match time.
pub const Diag = struct {
    action: []const u8 = "",
    reason: []const u8 = "",
};

/// Why a matched rule produced no plan.
pub const FailReason = template.RenderError || error{
    /// A rendered argument or env value contained a NUL byte.
    NulByte,
    /// Rendered argv bytes for this event passed `max_rendered_bytes`.
    EventTooLarge,
    /// The payload file could not be written.
    PayloadWrite,
};

pub const Failure = struct { action: []const u8, err: FailReason };

const Compiled = struct {
    argv: []const template.Template,
    uses_payload: bool,
};

pub const Dispatcher = struct {
    rules: []const config.Action,
    arena: std.heap.ArenaAllocator,
    compiled: []const Compiled = &.{},
    exact: std.StringHashMapUnmanaged([]const u32) = .empty,
    prefixes: []const PrefixRule = &.{},
    star: []const u32 = &.{},
    /// Where payload files are written; null = no PELICAN_EVENT_PAYLOAD.
    payload_dir: ?*const PayloadDir = null,
    /// Also hand out `Plan.payload_fd` (needs `payload_dir`). The daemon
    /// chooses: path in env (stable absolute path), fd, or both.
    payload_fd: bool = false,
    /// Cap on rendered argv bytes per event across all matching rules.
    max_rendered_bytes: usize = default_max_rendered_bytes,
    /// Non-fatal lint from compile (templated operand without `--` in rules
    /// allowed to have one; see `strict_argv`).
    warnings: []const Diag = &.{},
    /// The `strict_argv` this dispatcher was compiled with.
    strict_argv: bool = true,

    const PrefixRule = struct { prefix: []const u8, idx: u32 };

    pub const Options = struct {
        /// Strict (default): a templated operand (an argument whose first
        /// byte comes from substitution) not preceded by a literal `--` is
        /// a compile error (Diag), because payload text starting with `-`
        /// would be read as an option. A rule opts out with
        /// `allow_unsafe_operands = true` (config field, once config has
        /// it) or by being named in `allow_unsafe_operands` below; opted-out
        /// rules get a warning instead. false = warnings only.
        strict_argv: bool = true,
        /// Rule names exempt from `strict_argv` (the daemon fills this from
        /// `[actions.<name>] allow_unsafe_operands = true`).
        allow_unsafe_operands: []const []const u8 = &.{},
    };

    /// Compile and index rules. `rules` must outlive the dispatcher.
    pub fn init(gpa: std.mem.Allocator, rules: []const config.Action) Error!Dispatcher {
        return compileWith(gpa, rules, .{}, null);
    }

    /// Like `init`; on error.InvalidAction fills `diag` with the culprit.
    pub fn compile(gpa: std.mem.Allocator, rules: []const config.Action, diag: ?*Diag) Error!Dispatcher {
        return compileWith(gpa, rules, .{}, diag);
    }

    fn allowsUnsafe(r: *const config.Action, opts: Options) bool {
        if (@hasField(config.Action, "allow_unsafe_operands")) {
            if (r.allow_unsafe_operands) return true;
        }
        for (opts.allow_unsafe_operands) |n| if (std.mem.eql(u8, n, r.name)) return true;
        return false;
    }

    pub fn compileWith(gpa: std.mem.Allocator, rules: []const config.Action, opts: Options, diag: ?*Diag) Error!Dispatcher {
        var d: Dispatcher = .{ .rules = rules, .arena = .init(gpa), .strict_argv = opts.strict_argv };
        errdefer d.arena.deinit();
        const ar = d.arena.allocator();
        const compiled = try ar.alloc(Compiled, rules.len);
        var exact: std.StringHashMapUnmanaged(std.ArrayList(u32)) = .empty;
        var prefixes: std.ArrayList(PrefixRule) = .empty;
        var star: std.ArrayList(u32) = .empty;
        var warnings: std.ArrayList(Diag) = .empty;
        for (rules, 0..) |*r, i| {
            const idx: u32 = @intCast(i);
            const fail = struct {
                fn f(dg: ?*Diag, name: []const u8, why: []const u8) Error {
                    if (dg) |p| p.* = .{ .action = name, .reason = why };
                    return error.InvalidAction;
                }
            }.f;
            if (!events.validPattern(r.on)) return fail(diag, r.name, "invalid 'on' topic pattern");
            if (r.instance.len == 0) return fail(diag, r.name, "empty 'instance'");
            if (r.command.len == 0) return fail(diag, r.name, "empty 'command'");
            const argv = try ar.alloc(template.Template, r.command.len);
            var uses = false;
            for (r.command, argv) |arg, *t| {
                t.* = template.compile(ar, arg) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidTemplate => return fail(diag, r.name, "invalid ${...} in 'command'"),
                };
                uses = uses or t.uses_payload;
            }
            if (argv[0].literal == null) return fail(diag, r.name, "command[0] must be a literal program name (no ${...})");
            if (unguardedOperand(argv[1..])) {
                if (opts.strict_argv and !allowsUnsafe(r, opts))
                    return fail(diag, r.name, "templated operand not preceded by \"--\" (strict_argv); add a literal \"--\" before it, use a fixed --opt=${...} form (dynamic option names need \"--\" too), or set allow_unsafe_operands = true");
                try warnings.append(ar, .{ .action = r.name, .reason = "templated operand not preceded by \"--\"; payload text starting with '-' would be read as an option" });
            }
            compiled[i] = .{ .argv = argv, .uses_payload = uses };
            if (std.mem.eql(u8, r.on, "*")) {
                try star.append(ar, idx);
            } else if (std.mem.endsWith(u8, r.on, ".*")) {
                try prefixes.append(ar, .{ .prefix = r.on[0 .. r.on.len - 1], .idx = idx });
            } else {
                const gop = try exact.getOrPut(ar, r.on);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.append(ar, idx);
            }
        }
        var it = exact.iterator();
        while (it.next()) |e| try d.exact.put(ar, e.key_ptr.*, e.value_ptr.items);
        d.compiled = compiled;
        d.prefixes = prefixes.items;
        d.star = star.items;
        d.warnings = warnings.items;
        return d;
    }

    /// True if some templated argument could be read as an option and no
    /// literal "--" comes before it:
    /// - it begins with substituted text (its first byte is payload-
    ///   controlled), or
    /// - it begins with a fixed dash prefix followed by substitution with no
    ///   `=` in that prefix (`-${x}`, `--${x}`, `-o${x}`): the option name, or
    ///   the cluster of short flags, is payload-controlled.
    /// A value after a fixed `--name=` / `-o=` prefix is allowed.
    fn unguardedOperand(tpls: []const template.Template) bool {
        for (tpls) |t| {
            if (t.literal) |l| {
                if (std.mem.eql(u8, l, "--")) return false;
                continue;
            }
            if (t.segs.len == 0) continue;
            switch (t.segs[0]) {
                .lit => |l| if (l.len > 0 and l[0] == '-' and std.mem.indexOfScalar(u8, l, '=') == null) return true,
                else => return true,
            }
        }
        return false;
    }

    pub fn deinit(self: *Dispatcher, gpa: std.mem.Allocator) void {
        _ = gpa;
        self.arena.deinit();
    }

    /// Indexes of rules matching `topic`, ascending (config order).
    pub fn matchIndexes(self: *const Dispatcher, arena: std.mem.Allocator, topic: []const u8) Error![]u32 {
        var out: std.ArrayList(u32) = .empty;
        if (self.exact.get(topic)) |l| try out.appendSlice(arena, l);
        for (self.prefixes) |p| if (topic.len > p.prefix.len and std.mem.startsWith(u8, topic, p.prefix)) try out.append(arena, p.idx);
        try out.appendSlice(arena, self.star);
        std.mem.sort(u32, out.items, {}, std.sort.asc(u32));
        return out.items;
    }

    /// Plans for every rule whose `on` matches `ev.topic`. Rules whose
    /// templates fail (missing field, bad JSON) are skipped; use `matchReport`
    /// to see them.
    pub fn match(self: *const Dispatcher, arena: std.mem.Allocator, ev: events.Event) Error![]const Plan {
        return self.matchReport(arena, ev, null);
    }

    pub fn matchReport(self: *const Dispatcher, arena: std.mem.Allocator, ev: events.Event, failures: ?*std.ArrayList(Failure)) Error![]const Plan {
        const idxs = try self.matchIndexes(arena, ev.topic);
        if (idxs.len == 0) return &.{};
        var payload: ?std.json.Value = null;
        var payload_err: ?template.RenderError = null;
        var plans: std.ArrayList(Plan) = .empty;
        var rendered: usize = 0;
        // Per-rule scratch, bounded by the budget still left for this event.
        // A rule is rendered here first and copied into `arena` only once it
        // fits, so a rejected rule costs at most the remaining budget, once,
        // and its bytes are discarded by the next `reset`.
        const gpa = self.arena.child_allocator;
        var scratch = template.Bounded.init(gpa, 0);
        defer scratch.deinit();
        var ends: std.ArrayList(usize) = .empty;
        defer ends.deinit(gpa);
        for (idxs) |i| {
            const r = &self.rules[i];
            const c = self.compiled[i];
            if (c.uses_payload and payload == null and payload_err == null) {
                payload = template.parsePayload(arena, ev.payload) catch |e| blk: {
                    payload_err = e;
                    break :blk null;
                };
            }
            const remaining = self.max_rendered_bytes -| rendered;
            const argv = renderArgv(arena, gpa, c, &ev, payload, payload_err, &scratch, &ends, remaining) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    if (failures) |f| try f.append(arena, .{ .action = r.name, .err = e });
                    continue;
                },
            };
            rendered += scratch.written().len + argv.len;
            try plans.append(arena, .{
                .action = r,
                .instance = r.instance,
                .command = argv,
                .memory_max = r.memory_max,
                .hibernate_after = r.hibernate_after,
                .event_id = ev.id,
            });
        }
        if (plans.items.len == 0) return &.{};
        // Env is shared by every plan of the event; a NUL or an unwritable
        // payload file fails them all (no plan runs with partial env).
        var payload_file: []const u8 = "";
        var payload_fd: linux.fd_t = -1;
        const env = self.eventEnv(arena, &ev, &payload_file, &payload_fd) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NulByte, error.PayloadWrite => |why| {
                if (failures) |f| for (plans.items) |p| try f.append(arena, .{ .action = p.action.name, .err = why });
                return &.{};
            },
        };
        for (plans.items) |*p| {
            p.env = env;
            p.payload_file = payload_file;
            p.payload_fd = payload_fd;
        }
        return plans.items;
    }

    /// Render one rule's argv into `scratch` (each argument costs len + 1
    /// against `budget`); the writer stops with EventTooLarge as soon as the
    /// budget is reached. On success the bytes are copied into `arena`.
    fn renderArgv(
        arena: std.mem.Allocator,
        gpa: std.mem.Allocator,
        c: Compiled,
        ev: *const events.Event,
        payload: ?std.json.Value,
        perr: ?template.RenderError,
        scratch: *template.Bounded,
        ends: *std.ArrayList(usize),
        budget: usize,
    ) FailReason![]const []const u8 {
        if (c.uses_payload) if (perr) |e| return e;
        if (budget < c.argv.len) return error.EventTooLarge;
        scratch.reset(budget - c.argv.len);
        ends.clearRetainingCapacity();
        for (c.argv) |t| {
            template.renderTo(&scratch.writer, t, ev, payload) catch |e| switch (e) {
                error.WriteFailed => return if (scratch.oom) error.OutOfMemory else error.EventTooLarge,
                else => |x| return x,
            };
            try ends.append(gpa, scratch.writer.end);
        }
        const bytes = scratch.written();
        if (std.mem.indexOfScalar(u8, bytes, 0) != null) return error.NulByte;
        const copy = try arena.dupe(u8, bytes);
        const argv = try arena.alloc([]const u8, c.argv.len);
        var start: usize = 0;
        for (argv, ends.items) |*a, end| {
            a.* = copy[start..end];
            start = end;
        }
        return argv;
    }

    fn eventEnv(self: *const Dispatcher, arena: std.mem.Allocator, ev: *const events.Event, payload_file: *[]const u8, payload_fd: *linux.fd_t) error{ OutOfMemory, NulByte, PayloadWrite }![]const EnvVar {
        var env: std.ArrayList(EnvVar) = .empty;
        try env.append(arena, .{ .name = "PELICAN_EVENT_TOPIC", .value = ev.topic });
        try env.append(arena, .{ .name = "PELICAN_EVENT_ID", .value = try std.fmt.allocPrint(arena, "{d}", .{ev.id}) });
        try env.append(arena, .{ .name = "PELICAN_EVENT_SOURCE", .value = ev.source });
        for (env.items) |e| if (std.mem.indexOfScalar(u8, e.value, 0) != null) return error.NulByte;
        if (self.payload_dir) |pd| {
            try env.ensureUnusedCapacity(arena, 1);
            const path = pd.write(arena, ev) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.PayloadWrite,
            };
            if (self.payload_fd) {
                payload_fd.* = pd.openRead(path) catch {
                    pd.remove(path);
                    return error.PayloadWrite;
                };
            }
            payload_file.* = path;
            env.appendAssumeCapacity(.{ .name = "PELICAN_EVENT_PAYLOAD", .value = path });
        }
        return env.items;
    }
};

/// Daemon-owned directory for event payload files. Opened once (O_DIRECTORY
/// | O_NOFOLLOW) and verified: a real directory, owned by our euid, mode
/// exactly 0700. Files are created relative to that fd with O_CREAT|O_EXCL|
/// O_NOFOLLOW, mode 0600, named `event-<id>-<16 hex random>.json`, so a
/// pre-planted file or symlink can never be written through.
///
/// Stable child path: `open` records the directory's absolute canonical path
/// (read back from the opened fd, so relative input and symlinked ancestors
/// resolve once) and checks the chain of ancestors from `/` down: each must
/// be a directory owned by root or our euid, and not group/other-writable
/// unless sticky and root-owned (like /tmp). So no other user can rename or
/// swap a component, and the path in PELICAN_EVENT_PAYLOAD names the file
/// written. Paths containing NUL are rejected.
pub const PayloadDir = struct {
    fd: linux.fd_t,
    path_buf: [std.fs.max_path_bytes]u8 = undefined,
    path_len: usize = 0,

    pub const OpenError = error{ NameTooLong, NotDirectory, NotOwned, BadMode, SyscallFailed, InvalidPath, UntrustedPath };
    pub const WriteError = error{ OutOfMemory, CreateFailed, WriteFailed };

    /// Absolute canonical path recorded at `open`.
    pub fn absPath(self: *const PayloadDir) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    /// Opens `path`, creating it with mode 0700 if missing (parent must exist).
    pub fn open(path: []const u8) OpenError!PayloadDir {
        var zbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
        if (path.len == 0 or path.len >= zbuf.len) return error.NameTooLong;
        @memcpy(zbuf[0..path.len], path);
        zbuf[path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&zbuf);
        const mk = linux.mkdirat(linux.AT.FDCWD, z, 0o700);
        if (linux.errno(mk) != .SUCCESS and linux.errno(mk) != .EXIST) return error.SyscallFailed;
        const r = linux.openat(linux.AT.FDCWD, z, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .NOTDIR, .LOOP => return error.NotDirectory,
            else => return error.SyscallFailed,
        }
        const fd: linux.fd_t = @intCast(r);
        errdefer _ = linux.close(fd);
        var st: linux.Statx = undefined;
        const AT_EMPTY_PATH = 0x1000;
        if (linux.errno(linux.statx(fd, "", AT_EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true }, &st)) != .SUCCESS) return error.SyscallFailed;
        if (!linux.S.ISDIR(st.mode)) return error.NotDirectory;
        if (st.uid != linux.geteuid()) return error.NotOwned;
        if (st.mode & 0o7777 != 0o700) return error.BadMode;
        var pd: PayloadDir = .{ .fd = fd };
        // Canonical absolute path of what we actually opened.
        var lbuf: [32]u8 = undefined;
        const link = std.fmt.bufPrintZ(&lbuf, "/proc/self/fd/{d}", .{fd}) catch unreachable;
        const n = linux.readlink(link.ptr, &pd.path_buf, pd.path_buf.len);
        if (linux.errno(n) != .SUCCESS) return error.SyscallFailed;
        if (n == 0 or n >= pd.path_buf.len) return error.NameTooLong;
        pd.path_len = n;
        const abs = pd.absPath();
        if (abs[0] != '/' or std.mem.endsWith(u8, abs, " (deleted)")) return error.InvalidPath;
        try trustedChain(abs);
        return pd;
    }

    /// Every proper ancestor of absolute `abs` (from "/" down) must be a real
    /// directory owned by root or euid, and not group/other-writable unless
    /// it is sticky and root-owned.
    fn trustedChain(abs: []const u8) OpenError!void {
        var zbuf: [std.fs.max_path_bytes]u8 = undefined;
        const euid = linux.geteuid();
        var end: usize = 0;
        while (true) {
            // Ancestor = abs[0..end] ("/" when end == 0).
            const anc = if (end == 0) "/" else abs[0..end];
            @memcpy(zbuf[0..anc.len], anc);
            zbuf[anc.len] = 0;
            var st: linux.Statx = undefined;
            const AT_SYMLINK_NOFOLLOW = 0x100;
            if (linux.errno(linux.statx(linux.AT.FDCWD, @ptrCast(&zbuf), AT_SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true }, &st)) != .SUCCESS) return error.SyscallFailed;
            if (!linux.S.ISDIR(st.mode)) return error.UntrustedPath;
            if (st.uid != 0 and st.uid != euid) return error.UntrustedPath;
            const shared_w = st.mode & 0o022 != 0;
            const sticky_root = st.mode & 0o1000 != 0 and st.uid == 0;
            if (shared_w and !sticky_root) return error.UntrustedPath;
            const next = std.mem.indexOfScalarPos(u8, abs, end + 1, '/') orelse return;
            end = next;
        }
    }

    /// Fresh O_RDONLY|O_CLOEXEC fd on a file returned by `write` (opened
    /// relative to the directory fd, O_NOFOLLOW). The caller owns it.
    pub fn openRead(self: *const PayloadDir, file_path: []const u8) error{OpenFailed}!linux.fd_t {
        const base = std.fs.path.basename(file_path);
        var buf: [64]u8 = undefined;
        const z = std.fmt.bufPrintZ(&buf, "{s}", .{base}) catch return error.OpenFailed;
        while (true) {
            const r = linux.openat(self.fd, z.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
            switch (linux.errno(r)) {
                .SUCCESS => return @intCast(r),
                .INTR => continue,
                else => return error.OpenFailed,
            }
        }
    }

    pub fn close(self: *PayloadDir) void {
        _ = linux.close(self.fd);
        self.fd = -1;
    }

    /// Write `ev.payload` to a fresh file; returns its full path (in `arena`).
    /// A failed or short write unlinks the file.
    pub fn write(self: *const PayloadDir, arena: std.mem.Allocator, ev: *const events.Event) WriteError![]const u8 {
        var name_buf: [64]u8 = undefined;
        var fd: linux.fd_t = -1;
        var name: [:0]const u8 = undefined;
        var tries: usize = 0;
        while (true) : (tries += 1) {
            var rnd: u64 = 0;
            if (linux.getrandom(std.mem.asBytes(&rnd).ptr, 8, 0) != 8) return error.CreateFailed;
            name = std.fmt.bufPrintZ(&name_buf, "event-{d}-{x:0>16}.json", .{ ev.id, rnd }) catch unreachable;
            const r = linux.openat(self.fd, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
            switch (linux.errno(r)) {
                .SUCCESS => {
                    fd = @intCast(r);
                    break;
                },
                .EXIST => if (tries < 4) continue else return error.CreateFailed,
                .INTR => continue,
                else => return error.CreateFailed,
            }
        }
        defer _ = linux.close(fd);
        errdefer _ = linux.unlinkat(self.fd, name.ptr, 0);
        if (builtin.is_test and test_fail_write) return error.WriteFailed;
        var off: usize = 0;
        while (off < ev.payload.len) {
            const w = linux.write(fd, ev.payload[off..].ptr, ev.payload.len - off);
            switch (linux.errno(w)) {
                .SUCCESS => off += w,
                .INTR => {},
                else => return error.WriteFailed,
            }
        }
        return std.fmt.allocPrint(arena, "{s}/{s}", .{ self.absPath(), name }) catch return error.OutOfMemory;
    }

    /// Remove a file returned by `write` (only its base name is used).
    pub fn remove(self: *const PayloadDir, path: []const u8) void {
        const base = std.fs.path.basename(path);
        var buf: [64]u8 = undefined;
        const z = std.fmt.bufPrintZ(&buf, "{s}", .{base}) catch return;
        _ = linux.unlinkat(self.fd, z.ptr, 0);
    }
};

/// Receives plans from a `Router`. Pointers are valid only during the call.
pub const PlanSink = struct {
    ctx: ?*anyopaque = null,
    on_plan: *const fn (ctx: ?*anyopaque, plan: *const Plan, ev: *const events.Event) void,
    on_failure: ?*const fn (ctx: ?*anyopaque, f: Failure, ev: *const events.Event) void = null,
};

/// Bus subscriber: matches each dispatched event and hands plans to `sink`.
/// Uses one scratch arena, reset per event, so memory stays bounded.
pub const Router = struct {
    dispatcher: *const Dispatcher,
    sink: PlanSink,
    scratch: std.heap.ArenaAllocator,
    oom: u64 = 0,
    depth: u32 = 0,

    pub fn init(gpa: std.mem.Allocator, d: *const Dispatcher, sink: PlanSink) Router {
        return .{ .dispatcher = d, .sink = sink, .scratch = .init(gpa) };
    }

    pub fn deinit(self: *Router) void {
        self.scratch.deinit();
    }

    pub fn subscriber(self: *Router) events.Subscriber {
        return .{ .ctx = self, .on_event = onEvent };
    }

    fn onEvent(ctx: ?*anyopaque, ev: *const events.Event) void {
        const self: *Router = @ptrCast(@alignCast(ctx.?));
        // Re-entered from a sink (directly; the bus refuses nested dispatch):
        // the outer call's plans live in `scratch`, so never reset it here.
        if (self.depth > 0) {
            var tmp = std.heap.ArenaAllocator.init(self.scratch.child_allocator);
            defer tmp.deinit();
            self.route(tmp.allocator(), ev);
            return;
        }
        self.depth += 1;
        defer {
            self.depth -= 1;
            _ = self.scratch.reset(.{ .retain_with_limit = 64 * 1024 });
        }
        self.route(self.scratch.allocator(), ev);
    }

    fn route(self: *Router, ar: std.mem.Allocator, ev: *const events.Event) void {
        var fails: std.ArrayList(Failure) = .empty;
        const plans = self.dispatcher.matchReport(ar, ev.*, &fails) catch {
            self.oom += 1;
            return;
        };
        for (plans) |*p| self.sink.on_plan(self.sink.ctx, p, ev);
        if (plans.len > 0 and plans[0].payload_fd >= 0) _ = linux.close(plans[0].payload_fd);
        if (self.sink.on_failure) |f| for (fails.items) |x| f(self.sink.ctx, x, ev);
    }
};

// ---- schedules ----

/// "30s", "5m", "2h", "1d", "500ms" -> milliseconds. Minimum 1s.
/// Longest schedule interval: 365 days.
pub const max_every_ms: u64 = 365 * std.time.ms_per_day;

/// "30s", "5m", "2h", "1d", "500ms" -> milliseconds, 1s..365d.
/// error.DurationTooLong above `max_every_ms`; error.InvalidDuration for
/// anything malformed or under 1s.
pub fn parseEvery(s: []const u8) error{ InvalidDuration, DurationTooLong }!u64 {
    var end: usize = 0;
    while (end < s.len and std.ascii.isDigit(s[end])) end += 1;
    if (end == 0 or end > 12) return error.InvalidDuration;
    const n = std.fmt.parseInt(u64, s[0..end], 10) catch return error.InvalidDuration;
    const unit = s[end..];
    const mult: u64 = if (std.mem.eql(u8, unit, "ms")) 1 else if (std.mem.eql(u8, unit, "s")) 1000 else if (std.mem.eql(u8, unit, "m")) 60_000 else if (std.mem.eql(u8, unit, "h")) 3_600_000 else if (std.mem.eql(u8, unit, "d")) 86_400_000 else return error.InvalidDuration;
    const ms = std.math.mul(u64, n, mult) catch return error.DurationTooLong;
    if (ms < 1000) return error.InvalidDuration;
    if (ms > max_every_ms) return error.DurationTooLong;
    return ms;
}

pub const Schedule = struct {
    /// Emits topic `schedule.<name>`; match it with `on = "schedule.<name>"`.
    name: []const u8,
    every_ms: u64,
};

/// Interval schedules on the loop's timer heap, emitting into the bus with
/// source "schedule". A full queue drops the tick (counted by the bus).
pub const Scheduler = struct {
    gpa: std.mem.Allocator,
    loop: *events.loop.Loop,
    bus: *events.Bus,
    entries: []Entry = &.{},

    const Entry = struct {
        owner: *Scheduler,
        topic: []u8,
        timer: events.loop.TimerId = 0,
    };

    pub fn init(gpa: std.mem.Allocator, loop: *events.loop.Loop, bus: *events.Bus) Scheduler {
        return .{ .gpa = gpa, .loop = loop, .bus = bus };
    }

    /// Arms every schedule. `self` must not move afterwards.
    pub fn start(self: *Scheduler, schedules: []const Schedule) !void {
        self.stop();
        const entries = try self.gpa.alloc(Entry, schedules.len);
        var n: usize = 0;
        errdefer {
            for (entries[0..n]) |e| {
                _ = self.loop.cancelTimer(e.timer);
                self.gpa.free(e.topic);
            }
            self.gpa.free(entries);
        }
        for (schedules) |s| {
            const topic = try std.fmt.allocPrint(self.gpa, "schedule.{s}", .{s.name});
            const ns = std.math.mul(u64, s.every_ms, std.time.ns_per_ms) catch 0;
            if (!events.validTopic(topic) or s.every_ms == 0 or s.every_ms > max_every_ms or ns == 0) {
                self.gpa.free(topic);
                return error.InvalidSchedule;
            }
            entries[n] = .{ .owner = self, .topic = topic };
            entries[n].timer = self.loop.addTimer(ns, ns, &entries[n], onTick) catch |e| {
                self.gpa.free(topic);
                return e;
            };
            n += 1;
        }
        self.entries = entries;
    }

    pub fn stop(self: *Scheduler) void {
        for (self.entries) |e| {
            _ = self.loop.cancelTimer(e.timer);
            self.gpa.free(e.topic);
        }
        if (self.entries.len > 0) self.gpa.free(self.entries);
        self.entries = &.{};
    }

    fn onTick(ctx: ?*anyopaque, _: *events.loop.Loop, _: events.loop.TimerId) void {
        const e: *Entry = @ptrCast(@alignCast(ctx.?));
        _ = e.owner.bus.emit(.{ .topic = e.topic, .source = "schedule" }) catch |err|
            std.log.warn("actions: schedule tick {s} dropped: {s}", .{ e.topic, @errorName(err) });
    }
};

pub const bench = @import("bench.zig");

// ---- tests ----

const testing = std.testing;

const test_rules = [_]config.Action{
    .{ .name = "review", .on = "github.pull_request.opened", .instance = "reviewer", .command = &.{ "review", "--pr=${event.payload.number}" }, .memory_max = 512 * 1024 * 1024 },
    .{ .name = "audit", .on = "github.*", .instance = "auditor", .command = &.{"audit"} },
    .{ .name = "log", .on = "*", .instance = "logger", .command = &.{ "log", "--", "${event.topic}" } },
    .{ .name = "fix", .on = "review.failed", .instance = "fixer", .command = &.{ "fix", "--code=${event.payload.exit_code}" }, .hibernate_after = true },
    .{ .name = "review2", .on = "github.pull_request.opened", .instance = "reviewer2", .command = &.{"r2"} },
};

test "matching: exact, prefix, star, config order" {
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    try testing.expectEqualSlices(u32, &.{ 0, 1, 2, 4 }, try d.matchIndexes(ar, "github.pull_request.opened"));
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, try d.matchIndexes(ar, "github.push"));
    try testing.expectEqualSlices(u32, &.{2}, try d.matchIndexes(ar, "github"));
    try testing.expectEqualSlices(u32, &.{2}, try d.matchIndexes(ar, "githubx.push"));
    try testing.expectEqualSlices(u32, &.{ 2, 3 }, try d.matchIndexes(ar, "review.failed"));
}

test "plans: templated argv, env, overrides, failures reported" {
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const ev: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 9, .payload = "{\"number\":42}" };
    const plans = try d.match(ar, ev);
    try testing.expectEqual(@as(usize, 4), plans.len);
    try testing.expectEqualStrings("reviewer", plans[0].instance);
    try testing.expectEqualStrings("--pr=42", plans[0].command[1]);
    try testing.expectEqual(@as(?u64, 512 * 1024 * 1024), plans[0].memory_max);
    try testing.expectEqualStrings("github.pull_request.opened", plans[2].command[2]);
    try testing.expectEqual(@as(?u64, null), plans[1].memory_max);
    const env = plans[0].env;
    try testing.expectEqualStrings("PELICAN_EVENT_TOPIC", env[0].name);
    try testing.expectEqualStrings("github.pull_request.opened", env[0].value);
    try testing.expectEqualStrings("9", env[1].value);
    try testing.expectEqual(@as(usize, 3), env.len);
    try testing.expectEqualStrings("", plans[0].payload_file);

    // Missing field: that rule is skipped and reported; others still plan.
    var fails: std.ArrayList(Failure) = .empty;
    const ev2: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 10, .payload = "{}" };
    const p2 = try d.matchReport(ar, ev2, &fails);
    try testing.expectEqual(@as(usize, 3), p2.len);
    try testing.expectEqual(@as(usize, 1), fails.items.len);
    try testing.expectEqualStrings("review", fails.items[0].action);
    try testing.expectEqual(template.RenderError.MissingField, fails.items[0].err);
    // Bad JSON fails only rules that read the payload.
    fails.clearRetainingCapacity();
    const ev3: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .payload = "{bad" };
    try testing.expectEqual(@as(usize, 3), (try d.matchReport(ar, ev3, &fails)).len);
    try testing.expectEqual(template.RenderError.InvalidPayload, fails.items[0].err);
}

test "compile rejects bad rules with a diagnostic" {
    var diag: Diag = .{};
    const bad_on = [_]config.Action{.{ .name = "x", .on = "a.*.b", .instance = "i", .command = &.{"c"} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &bad_on, &diag));
    try testing.expectEqualStrings("x", diag.action);
    const bad_cmd = [_]config.Action{.{ .name = "y", .on = "a", .instance = "i", .command = &.{"${event.payload"} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &bad_cmd, &diag));
    try testing.expectEqualStrings("y", diag.action);
    const no_cmd = [_]config.Action{.{ .name = "z", .on = "a", .instance = "i", .command = &.{} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &no_cmd, &diag));
}

const Collect = struct {
    names: [16][]const u8 = undefined,
    argv1: [16][64]u8 = undefined,
    n: usize = 0,
    fails: usize = 0,
    fn onPlan(ctx: ?*anyopaque, p: *const Plan, _: *const events.Event) void {
        const s: *Collect = @ptrCast(@alignCast(ctx.?));
        s.names[s.n] = p.action.name;
        const a = if (p.command.len > 1) p.command[p.command.len - 1] else "";
        @memcpy(s.argv1[s.n][0..a.len], a);
        s.argv1[s.n][a.len] = 0;
        s.n += 1;
    }
    fn onFail(ctx: ?*anyopaque, _: Failure, _: *const events.Event) void {
        const s: *Collect = @ptrCast(@alignCast(ctx.?));
        s.fails += 1;
    }
};

test "chain: instance exit event routes review.failed to fix through the bus" {
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    var bus = try events.Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var col: Collect = .{};
    var router = Router.init(testing.allocator, &d, .{ .ctx = &col, .on_plan = Collect.onPlan, .on_failure = Collect.onFail });
    defer router.deinit();
    try bus.subscribe(router.subscriber());
    var buf: [256]u8 = undefined;
    const ex = try events.exitEvent(&buf, "review", 2);
    _ = try bus.emit(.{ .topic = ex.topic, .source = ex.source, .payload = ex.payload });
    _ = bus.dispatch(16);
    try testing.expectEqual(@as(usize, 2), col.n);
    try testing.expectEqualStrings("log", col.names[0]);
    try testing.expectEqualStrings("fix", col.names[1]);
    try testing.expectEqualStrings("--code=2", std.mem.sliceTo(&col.argv1[1], 0));
    try testing.expectEqual(@as(usize, 0), col.fails);
}

fn countEntries(io: std.Io, path: []const u8) !usize {
    var d = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    return n;
}

fn zpath(buf: []u8, a: []const u8, b: []const u8) [*:0]const u8 {
    return (std.fmt.bufPrintZ(buf, "{s}/{s}", .{ a, b }) catch unreachable).ptr;
}

test "payload dir: 0700 owned dir, O_EXCL 0600 files, unique names, unlink on failed write" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = testing.io;
    const base = try tmp.dir.realPathFileAlloc(io, ".", ar);
    const dir = try std.fmt.allocPrint(ar, "{s}/pd", .{base});
    var pd = try PayloadDir.open(dir);
    defer pd.close();
    const ev: events.Event = .{ .topic = "a.b", .id = 5, .payload = "{\"k\":1}" };
    const p1 = try pd.write(ar, &ev);
    const p2 = try pd.write(ar, &ev);
    try testing.expect(!std.mem.eql(u8, p1, p2));
    try testing.expect(std.mem.startsWith(u8, std.fs.path.basename(p1), "event-5-"));
    try testing.expectEqualStrings("{\"k\":1}", try std.Io.Dir.cwd().readFileAlloc(io, p1, ar, .limited(1024)));
    const st = try std.Io.Dir.cwd().statFile(io, p1, .{});
    try testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
    pd.remove(p1);
    pd.remove(p2);
    try testing.expectEqual(@as(usize, 0), try countEntries(io, dir));
    // A failed write leaves nothing behind.
    test_fail_write = true;
    defer test_fail_write = false;
    try testing.expectError(error.WriteFailed, pd.write(ar, &ev));
    try testing.expectEqual(@as(usize, 0), try countEntries(io, dir));
}

test "payload dir: refuses wrong mode, symlinks, and dirs owned by another uid" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base = try tmp.dir.realPathFileAlloc(testing.io, ".", ar);
    var zb: [std.fs.max_path_bytes]u8 = undefined;
    _ = linux.mkdirat(linux.AT.FDCWD, zpath(&zb, base, "open"), 0o700);
    _ = linux.fchmodat(linux.AT.FDCWD, zpath(&zb, base, "open"), 0o755);
    try testing.expectError(error.BadMode, PayloadDir.open(try std.fmt.allocPrint(ar, "{s}/open", .{base})));
    _ = linux.symlinkat("pd-real", linux.AT.FDCWD, zpath(&zb, base, "link"));
    _ = linux.mkdirat(linux.AT.FDCWD, zpath(&zb, base, "pd-real"), 0o700);
    try testing.expectError(error.NotDirectory, PayloadDir.open(try std.fmt.allocPrint(ar, "{s}/link", .{base})));
    if (linux.geteuid() == 0) {
        _ = linux.mkdirat(linux.AT.FDCWD, zpath(&zb, base, "other"), 0o700);
        _ = linux.fchownat(linux.AT.FDCWD, zpath(&zb, base, "other"), 65534, 65534, 0);
        try testing.expectError(error.NotOwned, PayloadDir.open(try std.fmt.allocPrint(ar, "{s}/other", .{base})));
    }
}

test "fix2: payload dir records an absolute path, rejects NUL and untrusted ancestors" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const base = try tmp.dir.realPathFileAlloc(testing.io, ".", ar);
    // Relative input with dot segments: recorded as the canonical absolute path.
    const rel = try std.fmt.allocPrint(ar, ".zig-cache/tmp/{s}/./pd", .{&tmp.sub_path});
    var pd = try PayloadDir.open(rel);
    defer pd.close();
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "{s}/pd", .{base}), pd.absPath());
    const p = try pd.write(ar, &.{ .topic = "a", .id = 3, .payload = "{}" });
    try testing.expect(std.fs.path.isAbsolute(p));
    pd.remove(p);
    try testing.expectError(error.InvalidPath, PayloadDir.open("/tmp/x\x00y"));
    // A group/other-writable, non-sticky ancestor is untrusted.
    var zb: [std.fs.max_path_bytes]u8 = undefined;
    _ = linux.mkdirat(linux.AT.FDCWD, zpath(&zb, base, "ww"), 0o700);
    _ = linux.fchmodat(linux.AT.FDCWD, zpath(&zb, base, "ww"), 0o777);
    try testing.expectError(error.UntrustedPath, PayloadDir.open(try std.fmt.allocPrint(ar, "{s}/ww/pd", .{base})));
    // Sticky + root-owned (like /tmp) is fine when we are root.
    if (linux.geteuid() == 0) {
        _ = linux.fchmodat(linux.AT.FDCWD, zpath(&zb, base, "ww"), 0o1777);
        var pd2 = try PayloadDir.open(try std.fmt.allocPrint(ar, "{s}/ww/pd", .{base}));
        pd2.close();
    }
}

test "fix2: payload_fd option hands out an O_RDONLY|O_CLOEXEC fd; Router closes it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const dir = try std.fmt.allocPrint(ar, "{s}/pd", .{try tmp.dir.realPathFileAlloc(testing.io, ".", ar)});
    var pd = try PayloadDir.open(dir);
    defer pd.close();
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    d.payload_dir = &pd;
    d.payload_fd = true;
    const ev: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 9, .payload = "{\"number\":42}" };
    const plans = try d.match(ar, ev);
    try testing.expectEqual(@as(usize, 4), plans.len);
    const fd = plans[0].payload_fd;
    try testing.expect(fd >= 0);
    try testing.expectEqual(fd, plans[3].payload_fd);
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    try testing.expectEqual(@as(usize, 0), fl & 0o3); // O_RDONLY
    try testing.expect(linux.fcntl(fd, linux.F.GETFD, 0) & linux.FD_CLOEXEC != 0);
    var buf: [64]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    try testing.expectEqualStrings("{\"number\":42}", buf[0..n]);
    _ = linux.close(fd);
    pd.remove(plans[0].payload_file);
    // Router: fd valid during the sink call, closed after.
    const S = struct {
        fd: linux.fd_t = -1,
        fn onPlan(ctx: ?*anyopaque, p: *const Plan, _: *const events.Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.fd = p.payload_fd;
            std.debug.assert(linux.errno(linux.fcntl(p.payload_fd, linux.F.GETFD, 0)) == .SUCCESS);
        }
    };
    var s: S = .{};
    var router = Router.init(testing.allocator, &d, .{ .ctx = &s, .on_plan = S.onPlan });
    defer router.deinit();
    const sub = router.subscriber();
    sub.on_event(sub.ctx, &ev);
    try testing.expect(s.fd >= 0);
    try testing.expectEqual(linux.E.BADF, linux.errno(linux.fcntl(s.fd, linux.F.GETFD, 0)));
    // Clean the file the router's event wrote.
    var it_dir = try std.Io.Dir.cwd().openDir(testing.io, dir, .{ .iterate = true });
    defer it_dir.close(testing.io);
    var it = it_dir.iterate();
    while (try it.next(testing.io)) |e| pd.remove(e.name);
}

test "dispatcher writes one payload file per event and points env at it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = testing.io;
    const dir = try std.fmt.allocPrint(ar, "{s}/pd", .{try tmp.dir.realPathFileAlloc(io, ".", ar)});
    var pd = try PayloadDir.open(dir);
    defer pd.close();
    var d = try Dispatcher.init(testing.allocator, &test_rules);
    defer d.deinit(testing.allocator);
    d.payload_dir = &pd;
    const ev: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 9, .payload = "{\"number\":42}" };
    const plans = try d.match(ar, ev);
    try testing.expectEqual(@as(usize, 4), plans.len);
    try testing.expectEqualStrings("PELICAN_EVENT_PAYLOAD", plans[0].env[3].name);
    try testing.expectEqualStrings(plans[0].payload_file, plans[0].env[3].value);
    try testing.expectEqualStrings(plans[0].payload_file, plans[3].payload_file);
    try testing.expectEqual(@as(usize, 1), try countEntries(io, dir));
    pd.remove(plans[0].payload_file);
    // Events with no plan write nothing.
    const only = [_]config.Action{.{ .name = "o", .on = "x", .instance = "i", .command = &.{"run"} }};
    var d2 = try Dispatcher.init(testing.allocator, &only);
    defer d2.deinit(testing.allocator);
    d2.payload_dir = &pd;
    try testing.expectEqual(@as(usize, 0), (try d2.match(ar, .{ .topic = "y", .id = 10 })).len);
    try testing.expectEqual(@as(usize, 0), try countEntries(io, dir));
}

test "argv safety: literal argv[0], NUL skips the plan, -- lint" {
    var diag: Diag = .{};
    const bad0 = [_]config.Action{.{ .name = "p", .on = "a", .instance = "i", .command = &.{"${event.payload.prog}"} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &bad0, &diag));
    try testing.expectEqualStrings("p", diag.action);
    const bad1 = [_]config.Action{.{ .name = "q", .on = "a", .instance = "i", .command = &.{"/bin/${event.topic}"} }};
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &bad1, &diag));
    const rules = [_]config.Action{
        .{ .name = "unguarded", .on = "a", .instance = "i", .command = &.{ "git", "checkout", "${event.payload.b}" } },
        .{ .name = "guarded", .on = "a", .instance = "i", .command = &.{ "git", "checkout", "--", "${event.payload.b}" } },
        .{ .name = "option", .on = "a", .instance = "i", .command = &.{ "tool", "--b=${event.payload.b}" } },
    };
    // Strict by default: the unguarded operand is a compile error.
    try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &rules, &diag));
    try testing.expectEqualStrings("unguarded", diag.action);
    try testing.expect(std.mem.indexOf(u8, diag.reason, "strict_argv") != null);
    // The rule opts out by name: compiles, with a warning.
    var d = try Dispatcher.compileWith(testing.allocator, &rules, .{ .allow_unsafe_operands = &.{"unguarded"} }, &diag);
    defer d.deinit(testing.allocator);
    try testing.expect(d.strict_argv);
    try testing.expectEqual(@as(usize, 1), d.warnings.len);
    // Non-strict: warnings only.
    var d3 = try Dispatcher.compileWith(testing.allocator, &rules, .{ .strict_argv = false }, null);
    defer d3.deinit(testing.allocator);
    try testing.expect(!d3.strict_argv);
    try testing.expectEqual(@as(usize, 1), d3.warnings.len);
    try testing.expectEqualStrings("unguarded", d.warnings[0].action);
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var fails: std.ArrayList(Failure) = .empty;
    // JSON "\u0000" decodes to a NUL byte.
    const plans = try d.matchReport(ar, .{ .topic = "a", .payload = "{\"b\":\"x\\u0000y\"}" }, &fails);
    try testing.expectEqual(@as(usize, 0), plans.len);
    try testing.expectEqual(@as(usize, 3), fails.items.len);
    for (fails.items) |f| try testing.expectEqual(@as(FailReason, error.NulByte), f.err);
    // NUL in an env value (event built outside the bus) fails every plan.
    fails.clearRetainingCapacity();
    const lit = [_]config.Action{.{ .name = "l", .on = "a", .instance = "i", .command = &.{"run"} }};
    var d2 = try Dispatcher.init(testing.allocator, &lit);
    defer d2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), (try d2.matchReport(ar, .{ .topic = "a", .source = "x\x00" }, &fails)).len);
    try testing.expectEqual(@as(FailReason, error.NulByte), fails.items[0].err);
}

test "rendered bytes per event are capped across rules" {
    const rules = [_]config.Action{
        .{ .name = "one", .on = "a", .instance = "i", .command = &.{ "run", "--", "${event.payload.s}" } },
        .{ .name = "two", .on = "a", .instance = "i", .command = &.{ "run", "--", "${event.payload.s}" } },
    };
    var d = try Dispatcher.init(testing.allocator, &rules);
    defer d.deinit(testing.allocator);
    d.max_rendered_bytes = 150;
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const payload = try std.fmt.allocPrint(ar, "{{\"s\":\"{s}\"}}", .{"x" ** 100});
    var fails: std.ArrayList(Failure) = .empty;
    const plans = try d.matchReport(ar, .{ .topic = "a", .payload = payload }, &fails);
    try testing.expectEqual(@as(usize, 1), plans.len);
    try testing.expectEqualStrings("one", plans[0].action.name);
    try testing.expectEqual(@as(usize, 1), fails.items.len);
    try testing.expectEqual(@as(FailReason, error.EventTooLarge), fails.items[0].err);
    try testing.expectEqual(default_max_rendered_bytes, (Dispatcher{ .rules = &.{}, .arena = undefined }).max_rendered_bytes);
}

/// Test allocator wrapper that records live and peak bytes.
const Counting = struct {
    child: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,

    fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn add(self: *Counting, n: usize) void {
        self.live += n;
        self.peak = @max(self.peak, self.live);
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, al, ra) orelse return null;
        self.add(len);
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(m, al, n, ra)) return false;
        self.live -= m.len;
        self.add(n);
        return true;
    }
    fn remap(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const p = self.child.rawRemap(m, al, n, ra) orelse return null;
        self.live -= m.len;
        self.add(n);
        return p;
    }
    fn free(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        self.child.rawFree(m, al, ra);
        self.live -= m.len;
    }
};

test "fix2: 1000 rules each rendering 1 MiB keep peak memory under the cap" {
    const cap = default_max_rendered_bytes;
    // 16 x 64 KiB substitutions = 1 MiB per rule: every one is over the cap.
    const big_cmd = [_][]const u8{ "run", "--" } ++ [_][]const u8{"${event.payload.s}"} ** 16;
    var rules: [1001]config.Action = undefined;
    for (rules[0..1000]) |*r| r.* = .{ .name = "big", .on = "a", .instance = "i", .command = &big_cmd };
    rules[1000] = .{ .name = "small", .on = "a", .instance = "i", .command = &.{ "run", "--", "${event.id}" } };
    var gpa_count: Counting = .{ .child = testing.allocator };
    var d = try Dispatcher.init(gpa_count.allocator(), &rules);
    defer d.deinit(testing.allocator);
    const s = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(s);
    @memset(s, 'x');
    const payload = try std.fmt.allocPrint(testing.allocator, "{{\"s\":\"{s}\"}}", .{s});
    defer testing.allocator.free(payload);
    var arena_count: Counting = .{ .child = testing.allocator };
    var a = std.heap.ArenaAllocator.init(arena_count.allocator());
    defer a.deinit();
    const ar = a.allocator();
    var fails: std.ArrayList(Failure) = .empty;
    const gpa_base = gpa_count.live;
    gpa_count.peak = gpa_base;
    const plans = try d.matchReport(ar, .{ .topic = "a", .id = 7, .payload = payload }, &fails);
    // The small rule after 1000 rejected ones still fits.
    try testing.expectEqual(@as(usize, 1), plans.len);
    try testing.expectEqualStrings("7", plans[0].command[2]);
    try testing.expectEqual(@as(usize, 1000), fails.items.len);
    for (fails.items) |f| try testing.expectEqual(@as(FailReason, error.EventTooLarge), f.err);
    // Arena: payload parse + bookkeeping only, no rejected renders.
    try testing.expect(arena_count.peak < cap);
    // Scratch: one buffer, never past the remaining budget.
    try testing.expect(gpa_count.peak - gpa_base <= cap + 64 * 1024);
    try testing.expectEqual(gpa_base, gpa_count.live);
}

test "router: a sink re-entering the router does not reset the outer arena" {
    const rules = [_]config.Action{.{ .name = "r", .on = "a.*", .instance = "i", .command = &.{ "run", "--", "${event.topic}" } }};
    var d = try Dispatcher.init(testing.allocator, &rules);
    defer d.deinit(testing.allocator);
    const S = struct {
        router: *Router = undefined,
        outer_ok: bool = false,
        inner: usize = 0,
        fn onPlan(ctx: ?*anyopaque, p: *const Plan, ev: *const events.Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.eql(u8, ev.topic, "a.outer")) {
                const sub = s.router.subscriber();
                // Re-enter with enough work to reuse freed arena memory.
                for (0..50) |_| sub.on_event(sub.ctx, &.{ .topic = "a.inner-event-with-a-long-topic" });
                s.outer_ok = std.mem.eql(u8, p.command[2], "a.outer");
            } else s.inner += 1;
        }
    };
    var s: S = .{};
    var router = Router.init(testing.allocator, &d, .{ .ctx = &s, .on_plan = S.onPlan });
    defer router.deinit();
    s.router = &router;
    const sub = router.subscriber();
    sub.on_event(sub.ctx, &.{ .topic = "a.outer" });
    try testing.expect(s.outer_ok);
    try testing.expectEqual(@as(usize, 50), s.inner);
    try testing.expectEqual(@as(u32, 0), router.depth);
}

test "parseEvery" {
    try testing.expectEqual(@as(u64, 300_000), try parseEvery("5m"));
    try testing.expectEqual(@as(u64, 30_000), try parseEvery("30s"));
    try testing.expectEqual(@as(u64, 7_200_000), try parseEvery("2h"));
    try testing.expectEqual(@as(u64, 86_400_000), try parseEvery("1d"));
    try testing.expectEqual(@as(u64, 1500), try parseEvery("1500ms"));
    try testing.expectEqual(max_every_ms, try parseEvery("365d"));
    for ([_][]const u8{ "", "5", "m", "5x", "500ms", "0s", "-1m", "1000000000000d" }) |s|
        try testing.expectError(error.InvalidDuration, parseEvery(s));
    for ([_][]const u8{ "366d", "8761h", "99999999999d", "999999999999d" }) |s|
        try testing.expectError(error.DurationTooLong, parseEvery(s));
}

test "scheduler rejects intervals that cannot be represented" {
    var loop = try events.loop.Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try events.Bus.init(testing.allocator, .{});
    defer bus.deinit();
    var sched = Scheduler.init(testing.allocator, &loop, &bus);
    defer sched.stop();
    try testing.expectError(error.InvalidSchedule, sched.start(&.{.{ .name = "big", .every_ms = std.math.maxInt(u64) }}));
    try testing.expectError(error.InvalidSchedule, sched.start(&.{.{ .name = "big", .every_ms = max_every_ms + 1 }}));
    try testing.expectEqual(@as(usize, 0), loop.timerCount());
}

test "scheduler emits schedule.<name> on the loop timer and drives actions" {
    var loop = try events.loop.Loop.initAlloc(testing.allocator);
    defer loop.deinit();
    var bus = try events.Bus.init(testing.allocator, .{});
    defer bus.deinit();
    try bus.attach(&loop);
    const rules = [_]config.Action{.{ .name = "tick", .on = "schedule.fast", .instance = "cron", .command = &.{ "run", "--", "${event.source}" } }};
    var d = try Dispatcher.init(testing.allocator, &rules);
    defer d.deinit(testing.allocator);
    var col: Collect = .{};
    var router = Router.init(testing.allocator, &d, .{ .ctx = &col, .on_plan = Collect.onPlan });
    defer router.deinit();
    try bus.subscribe(router.subscriber());
    var sched = Scheduler.init(testing.allocator, &loop, &bus);
    defer sched.stop();
    // Bypass parseEvery's 1s floor for test speed.
    try sched.start(&.{.{ .name = "fast", .every_ms = 10 }});
    const t0 = events.loop.nowNs();
    while (col.n < 3 and events.loop.nowNs() - t0 < 10 * std.time.ns_per_s) _ = try loop.poll({}, 100);
    try testing.expect(col.n >= 3);
    try testing.expectEqualStrings("tick", col.names[0]);
    try testing.expectEqualStrings("schedule", std.mem.sliceTo(&col.argv1[0], 0));
    try testing.expectError(error.InvalidSchedule, sched.start(&.{.{ .name = "bad name", .every_ms = 10 }}));
}

test {
    std.testing.refAllDecls(@This());
}

test "h-c5c9: strict argv rejects dynamic option names behind a fixed dash prefix" {
    var diag: Diag = .{};
    const bad = [_][]const u8{ "-${event.payload.x}", "--${event.payload.x}", "-o${event.payload.x}", "--${event.payload.k}=${event.payload.v}" };
    for (bad) |arg| {
        const rules = [_]config.Action{.{ .name = "dyn", .on = "a", .instance = "i", .command = &.{ "tool", arg } }};
        try testing.expectError(error.InvalidAction, Dispatcher.compile(testing.allocator, &rules, &diag));
        try testing.expectEqualStrings("dyn", diag.action);
    }
    // Allowed: values after a fixed `--name=`, anything after a literal
    // "--", and a fixed prefix that cannot start an option.
    const ok = [_]config.Action{
        .{ .name = "val", .on = "a", .instance = "i", .command = &.{ "tool", "--pr=${event.payload.x}", "-o=${event.payload.x}" } },
        .{ .name = "after", .on = "a", .instance = "i", .command = &.{ "tool", "--", "-${event.payload.x}" } },
        .{ .name = "prefix", .on = "a", .instance = "i", .command = &.{ "tool", "ref/${event.payload.x}" } },
    };
    var d = try Dispatcher.compile(testing.allocator, &ok, &diag);
    defer d.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), d.warnings.len);
    // Opting out still compiles, with a warning.
    const dyn = [_]config.Action{.{ .name = "dyn", .on = "a", .instance = "i", .command = &.{ "tool", "-${event.payload.x}" } }};
    var d2 = try Dispatcher.compileWith(testing.allocator, &dyn, .{ .allow_unsafe_operands = &.{"dyn"} }, null);
    defer d2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), d2.warnings.len);
}
