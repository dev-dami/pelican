//! Card c4-top: the `metrics` snapshot (wire shape) and its Prometheus text
//! exposition. Pure: the daemon fills a Snapshot (src/daemon/metrics.zig),
//! sends it as compact JSON (`metrics` request) or renders it as text for
//! the `[metrics] listen` endpoint; the client decodes the same JSON for
//! `pelican top` and renders the same text for `pelican metrics`. One
//! renderer, so the CLI and the endpoint always agree.
const std = @import("std");

/// Per-instance state as `top` shows it. `parked` and `reclaimed` belong
/// to the park ladder (v0.4); the daemon reports them once it has them.
pub const State = enum {
    running,
    turn,
    queued,
    parked,
    reclaimed,
    hibernated,
    evicted,
    frozen_storage,
    idle,
    failed,

    pub fn name(s: State) []const u8 {
        return switch (s) {
            .frozen_storage => "frozen-storage",
            else => @tagName(s),
        };
    }
    pub fn parse(s: []const u8) ?State {
        if (std.mem.eql(u8, s, "frozen-storage") or std.mem.eql(u8, s, "frozen")) return .frozen_storage;
        return std.meta.stringToEnum(State, s);
    }
};
pub const n_states = @typeInfo(State).@"enum".fields.len;

/// Agent kinds counted separately; anything else is `other`.
pub const Kind = enum {
    claude,
    codex,
    other,
    pub fn of(s: []const u8) Kind {
        return std.meta.stringToEnum(Kind, s) orelse .other;
    }
};
pub const n_kinds = @typeInfo(Kind).@"enum".fields.len;

/// How a turn ended: ok (the agent reported success), failed (it reported
/// failure), @"error" (no result: crash, bad output, refused), timeout,
/// cancelled (client gone or daemon stopping).
pub const TurnResult = enum { ok, failed, @"error", timeout, cancelled };
pub const n_results = @typeInfo(TurnResult).@"enum".fields.len;

/// Queue-wait histogram upper bounds, in milliseconds (+Inf is implicit).
pub const wait_buckets_ms = [_]u64{ 100, 500, 1000, 2000, 5000, 10_000, 30_000, 60_000, 120_000, 300_000, 600_000 };
pub const n_buckets = wait_buckets_ms.len + 1;

pub const Host = struct {
    /// /proc/meminfo (bytes); 0 = unknown.
    mem_total: u64 = 0,
    mem_available: u64 = 0,
    swap_total: u64 = 0,
    swap_used: u64 = 0,
    /// The Pelican pool: host.memory and what its cgroup uses now.
    budget: u64 = 0,
    used: u64 = 0,
    /// Host-wide PSI some avg10 (%); NaN = unknown.
    psi_cpu: f64 = std.math.nan(f64),
    psi_mem: f64 = std.math.nan(f64),
    psi_io: f64 = std.math.nan(f64),
    live_turns: u32 = 0,
    turn_limit: u32 = 0,
    queued_turns: u32 = 0,
    /// Queue wait percentiles (ms) over recent dispatches and turns still
    /// waiting.
    wait_p50_ms: u64 = 0,
    wait_p95_ms: u64 = 0,
    storage_used: u64 = 0,
    storage_limit: u64 = 0,
    instances: u32 = 0,
    uptime_ms: u64 = 0,
    restarts: u64 = 0,
};

pub const Row = struct {
    name: []const u8,
    owner: u32 = 0,
    /// "claude", "codex" or "" (not an agent instance).
    kind: []const u8 = "",
    state: State = .idle,
    mem: u64 = 0,
    mem_max: u64 = 0,
    /// cgroup cpu.stat usage_usec (cumulative); top derives cpu% from two
    /// samples.
    cpu_usec: u64 = 0,
    storage: u64 = 0,
    storage_max: u64 = 0,
    tokens_today: u64 = 0,
    tokens_in: u64 = 0,
    tokens_out: u64 = 0,
    requests: u64 = 0,
    /// Wall ms of the last turn end (or last activity); 0 = never.
    last_turn_ms: i64 = 0,
};

/// Counters since the daemon started (restarts: across starts).
pub const Counters = struct {
    turns: [n_kinds][n_results]u64 = @splat(@splat(0)),
    wait_buckets: [n_buckets]u64 = @splat(0),
    wait_sum_ms: u64 = 0,
    wait_count: u64 = 0,
    /// Gateway usage per kind, monotonic: live instances plus destroyed
    /// ones the daemon saw (retired).
    tokens: [n_kinds]u64 = @splat(0),
    requests: [n_kinds]u64 = @splat(0),
};

pub const Snapshot = struct {
    /// Wall ms the snapshot was taken.
    now_ms: i64 = 0,
    host: Host = .{},
    counters: Counters = .{},
    /// Rows the caller may see (owners only see their own).
    rows: []const Row = &.{},
    /// Rows hidden from this caller (another owner's): the header's
    /// host-wide numbers still count them.
    hidden: u32 = 0,
    /// `[metrics] per_instance`: the text exposition adds instance/owner
    /// labelled series.
    per_instance: bool = false,
    /// Instances by state over every instance the totals cover (host-wide,
    /// or the caller's own when `scoped`), so the text exposition needs no
    /// rows. null (an older daemon): counted from `rows`.
    states: ?[n_states]u64 = null,
    /// Gateway tokens today over the same instances; null: from `rows`.
    tokens_today: ?u64 = null,
    /// `[metrics] host_totals_for_owners = false` and a non-admin caller:
    /// host-wide numbers are left out; counts cover the caller's own
    /// instances only.
    scoped: bool = false,
    /// dx-sched: active [scheduler] policy ("" = not reported) and the
    /// external proposer's exchanges.
    sched_policy: []const u8 = "",
    sched_external: []const u8 = "none",
    sched_accepted: u64 = 0,
    sched_refused: u64 = 0,
    /// c4-gc: transcripts removed and bytes freed by the agent-session GC
    /// since the daemon started; the last run's wall ms (0 = none yet).
    /// `gc_reported` = the daemon reports them.
    gc_reported: bool = false,
    gc_files_total: u64 = 0,
    gc_bytes_total: u64 = 0,
    gc_last_ms: u64 = 0,
};

/// Column order of a compact row array.
pub const row_cols = [_][]const u8{ "name", "owner", "kind", "state", "mem", "mem_max", "cpu_usec", "storage", "storage_max", "tokens_today", "tokens_in", "tokens_out", "requests", "last_turn_ms" };

fn uint(x: anytype) std.json.Value {
    return .{ .integer = @intCast(@min(@as(u64, @intCast(x)), std.math.maxInt(i64))) };
}
fn flt(x: f64) std.json.Value {
    return if (std.math.isNan(x)) .null else .{ .float = x };
}

/// Compact JSON: rows as arrays in `row_cols` order (about 120 bytes each,
/// so 1500 instances fit one line well under protocol.max_line).
pub fn toJson(a: std.mem.Allocator, s: *const Snapshot) error{OutOfMemory}!std.json.Value {
    var o: std.json.ObjectMap = .empty;
    try o.put(a, "now_ms", .{ .integer = s.now_ms });
    var h: std.json.ObjectMap = .empty;
    inline for (std.meta.fields(Host)) |f| {
        const v = @field(s.host, f.name);
        try h.put(a, f.name, if (f.type == f64) flt(v) else uint(v));
    }
    try o.put(a, "host", .{ .object = h });
    if (s.sched_policy.len > 0) {
        var sc: std.json.ObjectMap = .empty;
        try sc.put(a, "policy", .{ .string = s.sched_policy });
        try sc.put(a, "external", .{ .string = s.sched_external });
        try sc.put(a, "accepted", uint(s.sched_accepted));
        try sc.put(a, "refused", uint(s.sched_refused));
        try o.put(a, "scheduler", .{ .object = sc });
    }
    if (s.gc_reported) {
        var gc: std.json.ObjectMap = .empty;
        try gc.put(a, "files_total", uint(s.gc_files_total));
        try gc.put(a, "bytes_total", uint(s.gc_bytes_total));
        try gc.put(a, "last_ms", uint(s.gc_last_ms));
        try o.put(a, "gc", .{ .object = gc });
    }
    var c: std.json.ObjectMap = .empty;
    var turns = std.json.Array.init(a);
    for (s.counters.turns) |row| {
        var r = std.json.Array.init(a);
        for (row) |x| try r.append(uint(x));
        try turns.append(.{ .array = r });
    }
    try c.put(a, "turns", .{ .array = turns });
    try c.put(a, "wait_buckets", try uintArray(a, &s.counters.wait_buckets));
    try c.put(a, "wait_sum_ms", uint(s.counters.wait_sum_ms));
    try c.put(a, "wait_count", uint(s.counters.wait_count));
    try c.put(a, "tokens", try uintArray(a, &s.counters.tokens));
    try c.put(a, "requests", try uintArray(a, &s.counters.requests));
    try o.put(a, "counters", .{ .object = c });
    var cols = std.json.Array.init(a);
    for (row_cols) |x| try cols.append(.{ .string = x });
    try o.put(a, "cols", .{ .array = cols });
    var rows = std.json.Array.init(a);
    try rows.ensureTotalCapacity(s.rows.len);
    for (s.rows) |r| {
        var x = std.json.Array.init(a);
        try x.ensureTotalCapacity(row_cols.len);
        x.appendAssumeCapacity(.{ .string = r.name });
        x.appendAssumeCapacity(uint(r.owner));
        x.appendAssumeCapacity(.{ .string = r.kind });
        x.appendAssumeCapacity(.{ .string = r.state.name() });
        x.appendAssumeCapacity(uint(r.mem));
        x.appendAssumeCapacity(uint(r.mem_max));
        x.appendAssumeCapacity(uint(r.cpu_usec));
        x.appendAssumeCapacity(uint(r.storage));
        x.appendAssumeCapacity(uint(r.storage_max));
        x.appendAssumeCapacity(uint(r.tokens_today));
        x.appendAssumeCapacity(uint(r.tokens_in));
        x.appendAssumeCapacity(uint(r.tokens_out));
        x.appendAssumeCapacity(uint(r.requests));
        x.appendAssumeCapacity(.{ .integer = r.last_turn_ms });
        rows.appendAssumeCapacity(.{ .array = x });
    }
    try o.put(a, "rows", .{ .array = rows });
    try o.put(a, "hidden", uint(s.hidden));
    try o.put(a, "per_instance", .{ .bool = s.per_instance });
    if (s.states) |st| try o.put(a, "states", try uintArray(a, &st));
    if (s.tokens_today) |t| try o.put(a, "tokens_today", uint(t));
    try o.put(a, "scoped", .{ .bool = s.scoped });
    return .{ .object = o };
}

fn uintArray(a: std.mem.Allocator, xs: []const u64) error{OutOfMemory}!std.json.Value {
    var r = std.json.Array.init(a);
    for (xs) |x| try r.append(uint(x));
    return .{ .array = r };
}

fn getU(v: ?std.json.Value) u64 {
    const x = v orelse return 0;
    return switch (x) {
        .integer => |i| if (i < 0) 0 else @intCast(i),
        .float => |f| if (f < 0 or !std.math.isFinite(f)) 0 else @intFromFloat(@min(f, 1.8e19)),
        else => 0,
    };
}
fn getF(v: ?std.json.Value) f64 {
    const x = v orelse return std.math.nan(f64);
    return switch (x) {
        .integer => |i| @floatFromInt(i),
        .float => |f| f,
        else => std.math.nan(f64),
    };
}
fn getI(v: std.json.Value) i64 {
    return switch (v) {
        .integer => |i| i,
        else => 0,
    };
}
fn getS(v: std.json.Value) []const u8 {
    return switch (v) {
        .string => |s| s,
        else => "",
    };
}
fn fillU(dst: []u64, v: ?std.json.Value) void {
    const x = v orelse return;
    if (x != .array) return;
    for (x.array.items, 0..) |e, i| {
        if (i >= dst.len) break;
        dst[i] = getU(e);
    }
}

/// Decode a `metrics` result. Tolerant: unknown keys are ignored, missing
/// ones stay zero, a malformed row is skipped (a newer daemon may add
/// columns at the end).
pub fn fromJson(a: std.mem.Allocator, v: std.json.Value) error{ OutOfMemory, BadSnapshot }!Snapshot {
    if (v != .object) return error.BadSnapshot;
    const o = v.object;
    var s: Snapshot = .{};
    if (o.get("now_ms")) |x| s.now_ms = getI(x);
    if (o.get("host")) |hv| if (hv == .object) {
        inline for (std.meta.fields(Host)) |f| {
            const x = hv.object.get(f.name);
            @field(s.host, f.name) = if (f.type == f64) getF(x) else @intCast(@min(getU(x), std.math.maxInt(f.type)));
        }
    };
    if (o.get("scheduler")) |sv| if (sv == .object) {
        const sc = sv.object;
        if (sc.get("policy")) |x| if (x == .string) {
            s.sched_policy = try a.dupe(u8, x.string);
        };
        if (sc.get("external")) |x| if (x == .string) {
            s.sched_external = try a.dupe(u8, x.string);
        };
        s.sched_accepted = getU(sc.get("accepted"));
        s.sched_refused = getU(sc.get("refused"));
    };
    if (o.get("gc")) |gv| if (gv == .object) {
        s.gc_reported = true;
        s.gc_files_total = getU(gv.object.get("files_total"));
        s.gc_bytes_total = getU(gv.object.get("bytes_total"));
        s.gc_last_ms = getU(gv.object.get("last_ms"));
    };
    if (o.get("counters")) |cv| if (cv == .object) {
        const c = cv.object;
        if (c.get("turns")) |t| if (t == .array) for (t.array.items, 0..) |row, k| {
            if (k >= n_kinds) break;
            fillU(&s.counters.turns[k], row);
        };
        fillU(&s.counters.wait_buckets, c.get("wait_buckets"));
        s.counters.wait_sum_ms = getU(c.get("wait_sum_ms"));
        s.counters.wait_count = getU(c.get("wait_count"));
        fillU(&s.counters.tokens, c.get("tokens"));
        fillU(&s.counters.requests, c.get("requests"));
    };
    if (o.get("rows")) |rv| if (rv == .array) {
        const rows = try a.alloc(Row, rv.array.items.len);
        var n: usize = 0;
        for (rv.array.items) |e| {
            if (e != .array or e.array.items.len < row_cols.len) continue;
            const x = e.array.items;
            rows[n] = .{
                .name = getS(x[0]),
                .owner = @intCast(@min(getU(x[1]), std.math.maxInt(u32))),
                .kind = getS(x[2]),
                .state = State.parse(getS(x[3])) orelse .idle,
                .mem = getU(x[4]),
                .mem_max = getU(x[5]),
                .cpu_usec = getU(x[6]),
                .storage = getU(x[7]),
                .storage_max = getU(x[8]),
                .tokens_today = getU(x[9]),
                .tokens_in = getU(x[10]),
                .tokens_out = getU(x[11]),
                .requests = getU(x[12]),
                .last_turn_ms = getI(x[13]),
            };
            n += 1;
        }
        s.rows = rows[0..n];
    };
    s.hidden = @intCast(@min(getU(o.get("hidden")), std.math.maxInt(u32)));
    if (o.get("per_instance")) |x| s.per_instance = x == .bool and x.bool;
    if (o.get("states")) |x| if (x == .array) {
        var st: [n_states]u64 = @splat(0);
        fillU(&st, x);
        s.states = st;
    };
    if (o.get("tokens_today")) |x| s.tokens_today = getU(x);
    if (o.get("scoped")) |x| s.scoped = x == .bool and x.bool;
    return s;
}

// ---- Prometheus text exposition (format 0.0.4) ----

/// Label values: backslash, double quote and newline escaped.
fn writeLabel(w: *std.Io.Writer, s: []const u8) !void {
    for (s) |ch| switch (ch) {
        '\\' => try w.writeAll("\\\\"),
        '"' => try w.writeAll("\\\""),
        '\n' => try w.writeAll("\\n"),
        else => try w.writeByte(ch),
    };
}

fn head(w: *std.Io.Writer, name: []const u8, typ: []const u8, help: []const u8) !void {
    try w.print("# HELP {s} {s}\n# TYPE {s} {s}\n", .{ name, help, name, typ });
}

fn gaugeF(w: *std.Io.Writer, name: []const u8, help: []const u8, v: f64) !void {
    if (std.math.isNan(v)) return; // unknown: no sample rather than a fake 0
    try head(w, name, "gauge", help);
    try w.print("{s} {d}\n", .{ name, v });
}

fn single(w: *std.Io.Writer, name: []const u8, typ: []const u8, help: []const u8, v: u64) !void {
    try head(w, name, typ, help);
    try w.print("{s} {d}\n", .{ name, v });
}

/// Render the snapshot as Prometheus text. Instance/owner labelled series
/// only when `per_instance` (cardinality: one series per instance each).
/// A `scoped` snapshot leaves out the host-wide families (turn counters,
/// queue waits, memory, swap, PSI, storage).
pub fn writePrometheus(w: *std.Io.Writer, s: *const Snapshot, per_instance: bool) !void {
    const h = s.host;
    if (!s.scoped) try writeHostTurns(w, s);
    try single(w, "pelican_turns_live", "gauge", "Agent turns running now.", h.live_turns);
    try single(w, "pelican_turns_limit", "gauge", "K: agent turns allowed at once.", h.turn_limit);
    try single(w, "pelican_turn_queue_depth", "gauge", "Agent turns waiting for a slot.", h.queued_turns);

    const counts: [n_states]u64 = s.states orelse blk: {
        var c: [n_states]u64 = @splat(0);
        for (s.rows) |r| c[@intFromEnum(r.state)] += 1;
        break :blk c;
    };
    try head(w, "pelican_instances", "gauge", "Instances by state.");
    for (counts, 0..) |x, i| try w.print("pelican_instances{{state=\"{s}\"}} {d}\n", .{ @as(State, @enumFromInt(i)).name(), x });
    if (!s.scoped) try writeHostResources(w, h);
    if (!s.scoped and s.sched_policy.len > 0) {
        try head(w, "pelican_scheduler_policy", "gauge", "The active [scheduler] policy (value 1).");
        try w.print("pelican_scheduler_policy{{policy=\"{s}\"}} 1\n", .{s.sched_policy});
        try head(w, "pelican_scheduler_external_status", "gauge", "Last external proposer exchange (value 1).");
        try w.print("pelican_scheduler_external_status{{status=\"{s}\"}} 1\n", .{s.sched_external});
        try head(w, "pelican_scheduler_external_proposals_total", "counter", "External proposals, by outcome.");
        try w.print("pelican_scheduler_external_proposals_total{{result=\"accepted\"}} {d}\n", .{s.sched_accepted});
        try w.print("pelican_scheduler_external_proposals_total{{result=\"refused\"}} {d}\n", .{s.sched_refused});
    }
    if (!s.scoped and s.gc_reported) {
        try head(w, "pelican_gc_bytes_freed_total", "counter", "Bytes of agent session transcripts removed by the disk GC.");
        try w.print("pelican_gc_bytes_freed_total {d}\n", .{s.gc_bytes_total});
        try head(w, "pelican_gc_files_removed_total", "counter", "Agent session transcript files removed by the disk GC.");
        try w.print("pelican_gc_files_removed_total {d}\n", .{s.gc_files_total});
        try head(w, "pelican_gc_last_run_timestamp_seconds", "gauge", "Unix time of the last GC run (0 = none yet).");
        try w.print("pelican_gc_last_run_timestamp_seconds {d}\n", .{s.gc_last_ms / 1000});
    }
    try writeTail(w, s, per_instance);
}

fn writeHostTurns(w: *std.Io.Writer, s: *const Snapshot) !void {
    try head(w, "pelican_turns_total", "counter", "Agent turns finished, by agent kind and result.");
    for (s.counters.turns, 0..) |row, k| for (row, 0..) |x, r| {
        try w.print("pelican_turns_total{{kind=\"{s}\",result=\"{s}\"}} {d}\n", .{ @tagName(@as(Kind, @enumFromInt(k))), @tagName(@as(TurnResult, @enumFromInt(r))), x });
    };
    try head(w, "pelican_turn_queue_wait_seconds", "histogram", "Time a turn waited in the admission queue before it started.");
    var cum: u64 = 0;
    for (s.counters.wait_buckets, 0..) |x, i| {
        cum += x;
        if (i < wait_buckets_ms.len) {
            const ms = wait_buckets_ms[i];
            try w.print("pelican_turn_queue_wait_seconds_bucket{{le=\"{d}.{d:0>3}\"}} {d}\n", .{ ms / 1000, ms % 1000, cum });
        } else try w.print("pelican_turn_queue_wait_seconds_bucket{{le=\"+Inf\"}} {d}\n", .{cum});
    }
    try w.print("pelican_turn_queue_wait_seconds_sum {d}.{d:0>3}\n", .{ s.counters.wait_sum_ms / 1000, s.counters.wait_sum_ms % 1000 });
    try w.print("pelican_turn_queue_wait_seconds_count {d}\n", .{s.counters.wait_count});
}

fn writeHostResources(w: *std.Io.Writer, h: Host) !void {
    try head(w, "pelican_memory_bytes", "gauge", "Memory: Pelican pool budget (host.memory) and use, host total and available.");
    try w.print("pelican_memory_bytes{{kind=\"budget\"}} {d}\n", .{h.budget});
    try w.print("pelican_memory_bytes{{kind=\"used\"}} {d}\n", .{h.used});
    try w.print("pelican_memory_bytes{{kind=\"host_total\"}} {d}\n", .{h.mem_total});
    try w.print("pelican_memory_bytes{{kind=\"host_available\"}} {d}\n", .{h.mem_available});
    try head(w, "pelican_swap_bytes", "gauge", "Host swap total and used.");
    try w.print("pelican_swap_bytes{{kind=\"total\"}} {d}\n", .{h.swap_total});
    try w.print("pelican_swap_bytes{{kind=\"used\"}} {d}\n", .{h.swap_used});
    if (!std.math.isNan(h.psi_cpu) or !std.math.isNan(h.psi_mem) or !std.math.isNan(h.psi_io)) {
        try head(w, "pelican_pressure_some_avg10", "gauge", "Host PSI some avg10 (percent).");
        inline for (.{ .{ "cpu", h.psi_cpu }, .{ "memory", h.psi_mem }, .{ "io", h.psi_io } }) |p| {
            if (!std.math.isNan(p[1])) try w.print("pelican_pressure_some_avg10{{resource=\"{s}\"}} {d:.2}\n", .{ p[0], p[1] });
        }
    }
    try head(w, "pelican_storage_bytes", "gauge", "Instance storage measured in total, and host.storage.");
    try w.print("pelican_storage_bytes{{kind=\"used\"}} {d}\n", .{h.storage_used});
    try w.print("pelican_storage_bytes{{kind=\"limit\"}} {d}\n", .{h.storage_limit});
}

fn writeTail(w: *std.Io.Writer, s: *const Snapshot, per_instance: bool) !void {
    const h = s.host;
    try head(w, "pelican_gateway_tokens_total", "counter", "Tokens (input + output) counted at the credential gateway, by agent kind.");
    for (s.counters.tokens, 0..) |x, k| try w.print("pelican_gateway_tokens_total{{kind=\"{s}\"}} {d}\n", .{ @tagName(@as(Kind, @enumFromInt(k))), x });
    try head(w, "pelican_gateway_requests_total", "counter", "Requests forwarded by the credential gateway, by agent kind.");
    for (s.counters.requests, 0..) |x, k| try w.print("pelican_gateway_requests_total{{kind=\"{s}\"}} {d}\n", .{ @tagName(@as(Kind, @enumFromInt(k))), x });
    const today: u64 = s.tokens_today orelse blk: {
        var t: u64 = 0;
        for (s.rows) |r| t +|= r.tokens_today;
        break :blk t;
    };
    try single(w, "pelican_gateway_tokens_today", "gauge", "Tokens counted at the gateway today (UTC), over live instances.", today);
    try single(w, "pelican_daemon_restarts_total", "counter", "Daemon starts on this data dir, minus the first.", h.restarts);
    try single(w, "pelican_daemon_uptime_seconds", "gauge", "Seconds since this daemon started.", h.uptime_ms / 1000);

    if (!per_instance) return;
    const Series = struct { name: []const u8, typ: []const u8, help: []const u8 };
    const series = [_]Series{
        .{ .name = "pelican_instance_memory_bytes", .typ = "gauge", .help = "Instance cgroup memory.current." },
        .{ .name = "pelican_instance_cpu_seconds_total", .typ = "counter", .help = "Instance cgroup CPU time." },
        .{ .name = "pelican_instance_storage_bytes", .typ = "gauge", .help = "Instance storage, last measurement." },
        .{ .name = "pelican_instance_tokens_total", .typ = "counter", .help = "Instance tokens counted at the gateway." },
        .{ .name = "pelican_instance_state", .typ = "gauge", .help = "1 for the instance's current state." },
    };
    for (series, 0..) |se, si| {
        try head(w, se.name, se.typ, se.help);
        for (s.rows) |r| {
            try w.print("{s}{{instance=\"", .{se.name});
            try writeLabel(w, r.name);
            try w.print("\",owner=\"{d}\"", .{r.owner});
            if (si == 4) try w.print(",state=\"{s}\"", .{r.state.name()});
            try w.writeAll("} ");
            switch (si) {
                0 => try w.print("{d}\n", .{r.mem}),
                1 => try w.print("{d}.{d:0>6}\n", .{ r.cpu_usec / 1_000_000, r.cpu_usec % 1_000_000 }),
                2 => try w.print("{d}\n", .{r.storage}),
                3 => try w.print("{d}\n", .{r.tokens_in + r.tokens_out}),
                else => try w.writeAll("1\n"),
            }
        }
    }
}

/// Wait percentile (0..100) over `xs`, which it sorts in place; 0 if empty.
pub fn percentile(xs: []u64, p: u8) u64 {
    if (xs.len == 0) return 0;
    std.mem.sort(u64, xs, {}, std.sort.asc(u64));
    const idx = (@as(usize, p) * (xs.len - 1) + 50) / 100;
    return xs[@min(idx, xs.len - 1)];
}

// ---- tests ----

fn sample(a: std.mem.Allocator) !Snapshot {
    const rows = try a.alloc(Row, 2);
    rows[0] = .{ .name = "web", .owner = 1000, .kind = "claude", .state = .turn, .mem = 1 << 20, .cpu_usec = 1_500_000, .tokens_in = 10, .tokens_out = 5, .tokens_today = 15, .last_turn_ms = 5 };
    rows[1] = .{ .name = "we\"ird", .owner = 0, .state = .frozen_storage, .storage = 42 };
    var s: Snapshot = .{ .now_ms = 77, .rows = rows, .hidden = 3 };
    s.host.budget = 100;
    s.host.used = 40;
    s.host.psi_cpu = 1.5;
    s.host.live_turns = 1;
    s.counters.turns[0][0] = 4;
    s.counters.turns[1][3] = 1;
    s.counters.wait_buckets[0] = 2;
    s.counters.wait_buckets[n_buckets - 1] = 1;
    s.counters.wait_sum_ms = 1_000_250;
    s.counters.wait_count = 3;
    s.counters.tokens[0] = 15;
    return s;
}

test "metrics snapshot JSON round-trips" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const s = try sample(a);
    const v = try toJson(a, &s);
    // Through the wire text, as the client sees it.
    const text = try std.json.Stringify.valueAlloc(a, v, .{});
    const back_v = try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{});
    const b = try fromJson(a, back_v);
    try std.testing.expectEqual(@as(i64, 77), b.now_ms);
    try std.testing.expectEqual(@as(u64, 100), b.host.budget);
    try std.testing.expectEqual(@as(f64, 1.5), b.host.psi_cpu);
    try std.testing.expect(std.math.isNan(b.host.psi_io));
    try std.testing.expectEqual(@as(u64, 4), b.counters.turns[0][0]);
    try std.testing.expectEqual(@as(u64, 1), b.counters.turns[1][3]);
    try std.testing.expectEqual(@as(usize, 2), b.rows.len);
    try std.testing.expectEqualStrings("we\"ird", b.rows[1].name);
    try std.testing.expectEqual(State.frozen_storage, b.rows[1].state);
    try std.testing.expectEqual(@as(u64, 1_500_000), b.rows[0].cpu_usec);
    try std.testing.expectEqual(@as(u32, 3), b.hidden);
    // Garbage is refused or skipped, never a crash.
    try std.testing.expectError(error.BadSnapshot, fromJson(a, .{ .integer = 3 }));
    const junk = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"rows\":[1,[\"x\"],{}],\"host\":{\"budget\":-5,\"psi_cpu\":\"x\"}}", .{});
    const j = try fromJson(a, junk);
    try std.testing.expectEqual(@as(usize, 0), j.rows.len);
    try std.testing.expectEqual(@as(u64, 0), j.host.budget);
}

test "prometheus exposition: types, labels, histogram, per-instance gating" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const s = try sample(a);
    var buf: [32 * 1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writePrometheus(&w, &s, false);
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "# TYPE pelican_turns_total counter\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_turns_total{kind=\"claude\",result=\"ok\"} 4\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_turns_total{kind=\"codex\",result=\"timeout\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "# TYPE pelican_turn_queue_wait_seconds histogram\n") != null);
    // Buckets are cumulative and end in +Inf == count.
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_turn_queue_wait_seconds_bucket{le=\"0.100\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_turn_queue_wait_seconds_bucket{le=\"600.000\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_turn_queue_wait_seconds_bucket{le=\"+Inf\"} 3\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_turn_queue_wait_seconds_sum 1000.250\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_instances{state=\"frozen-storage\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_instances{state=\"turn\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_memory_bytes{kind=\"used\"} 40\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_gateway_tokens_total{kind=\"claude\"} 15\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_pressure_some_avg10{resource=\"cpu\"} 1.50\n") != null);
    // Unknown PSI is left out, not reported as 0.
    try std.testing.expect(std.mem.indexOf(u8, out, "resource=\"io\"") == null);
    // No instance labels unless per_instance.
    try std.testing.expect(std.mem.indexOf(u8, out, "instance=") == null);
    // Every sample line is `name{labels} value` or `name value`; every
    // family has HELP and TYPE.
    var it = std.mem.splitScalar(u8, out, '\n');
    var types: usize = 0;
    var helps: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "# TYPE ")) types += 1 else if (std.mem.startsWith(u8, line, "# HELP ")) helps += 1 else {
            try std.testing.expect(std.mem.startsWith(u8, line, "pelican_"));
            try std.testing.expect(std.mem.indexOfScalar(u8, line, ' ') != null);
        }
    }
    try std.testing.expectEqual(types, helps);

    var w2 = std.Io.Writer.fixed(&buf);
    try writePrometheus(&w2, &s, true);
    const o2 = w2.buffered();
    try std.testing.expect(std.mem.indexOf(u8, o2, "pelican_instance_memory_bytes{instance=\"web\",owner=\"1000\"} 1048576\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, o2, "pelican_instance_cpu_seconds_total{instance=\"web\",owner=\"1000\"} 1.500000\n") != null);
    // Label values are escaped.
    try std.testing.expect(std.mem.indexOf(u8, o2, "instance=\"we\\\"ird\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, o2, "pelican_instance_state{instance=\"web\",owner=\"1000\",state=\"turn\"} 1\n") != null);
}

test "percentile" {
    var xs = [_]u64{ 9, 1, 5, 3, 7 };
    try std.testing.expectEqual(@as(u64, 5), percentile(&xs, 50));
    try std.testing.expectEqual(@as(u64, 9), percentile(&xs, 95));
    try std.testing.expectEqual(@as(u64, 0), percentile(&[_]u64{}, 50));
}

test "states, tokens_today and scoped: wire round trip and exposition" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var s = try sample(a);
    // Host-wide counts with no rows at all (the unauthenticated scrape).
    s.rows = &.{};
    var st: [n_states]u64 = @splat(0);
    st[@intFromEnum(State.hibernated)] = 498;
    st[@intFromEnum(State.turn)] = 2;
    s.states = st;
    s.tokens_today = 1234;
    const text = try std.json.Stringify.valueAlloc(a, try toJson(a, &s), .{});
    const b = try fromJson(a, try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}));
    try std.testing.expectEqual(@as(u64, 498), b.states.?[@intFromEnum(State.hibernated)]);
    try std.testing.expectEqual(@as(?u64, 1234), b.tokens_today);
    try std.testing.expect(!b.scoped);
    var buf: [32 * 1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writePrometheus(&w, &b, true);
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_instances{state=\"hibernated\"} 498\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pelican_gateway_tokens_today 1234\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "instance=") == null);
    // Scoped: no host-wide families.
    var sc = b;
    sc.scoped = true;
    var w2 = std.Io.Writer.fixed(&buf);
    try writePrometheus(&w2, &sc, false);
    const o2 = w2.buffered();
    for ([_][]const u8{ "pelican_turns_total", "pelican_turn_queue_wait_seconds", "pelican_memory_bytes", "pelican_swap_bytes", "pelican_pressure_some_avg10", "pelican_storage_bytes" }) |fam|
        try std.testing.expect(std.mem.indexOf(u8, o2, fam) == null);
    try std.testing.expect(std.mem.indexOf(u8, o2, "pelican_instances{state=\"turn\"} 2\n") != null);
}
