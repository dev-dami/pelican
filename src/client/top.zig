//! Card c4-top: `pelican top` (live view, raw ANSI, no curses) and
//! `pelican metrics` (Prometheus text). Both read the daemon's `metrics`
//! request; a non-admin gets only their own instances' rows.
const std = @import("std");
const linux = std.os.linux;
const Ctx = @import("../ctx.zig").Ctx;
const protocol = @import("../protocol/root.zig");
const pm = protocol.metrics;
const root = @import("root.zig");
const Client = root.Client;

// ---- view model (pure; unit tested) ----

pub const SortKey = enum {
    instance,
    owner,
    kind,
    state,
    mem,
    cpu,
    storage,
    tokens,
    last,

    pub fn next(k: SortKey) SortKey {
        const n = @typeInfo(SortKey).@"enum".fields.len;
        return @enumFromInt((@intFromEnum(k) + 1) % n);
    }
    pub fn parse(s: []const u8) ?SortKey {
        if (std.mem.eql(u8, s, "name")) return .instance;
        if (std.mem.eql(u8, s, "age")) return .last;
        return std.meta.stringToEnum(SortKey, s);
    }
};

pub const Filter = union(enum) {
    none,
    state: pm.State,
    owner: u32,
    kind: []const u8,

    /// "", "state=turn", "turn", "owner=1000", "1000", "kind=codex",
    /// "claude", "codex". null = not understood.
    pub fn parse(s_in: []const u8) ?Filter {
        const s = std.mem.trim(u8, s_in, " \t");
        if (s.len == 0) return .none;
        if (std.mem.indexOfScalar(u8, s, '=')) |eq| {
            const k = s[0..eq];
            const v = s[eq + 1 ..];
            if (std.mem.eql(u8, k, "state")) return .{ .state = pm.State.parse(v) orelse return null };
            if (std.mem.eql(u8, k, "owner")) return .{ .owner = std.fmt.parseInt(u32, v, 10) catch return null };
            if (std.mem.eql(u8, k, "kind")) return if (v.len > 0) .{ .kind = v } else null;
            return null;
        }
        if (pm.State.parse(s)) |st| return .{ .state = st };
        if (std.fmt.parseInt(u32, s, 10)) |o| return .{ .owner = o } else |_| {}
        if (std.mem.eql(u8, s, "claude") or std.mem.eql(u8, s, "codex")) return .{ .kind = s };
        return null;
    }
    pub fn match(f: Filter, r: pm.Row) bool {
        return switch (f) {
            .none => true,
            .state => |st| r.state == st,
            .owner => |o| r.owner == o,
            .kind => |k| std.mem.eql(u8, r.kind, k),
        };
    }
    pub fn describe(f: Filter, buf: []u8) []const u8 {
        return switch (f) {
            .none => "none",
            .state => |st| std.fmt.bufPrint(buf, "state={s}", .{st.name()}) catch "state",
            .owner => |o| std.fmt.bufPrint(buf, "owner={d}", .{o}) catch "owner",
            .kind => |k| std.fmt.bufPrint(buf, "kind={s}", .{k}) catch "kind",
        };
    }
};

pub const Item = struct {
    row: pm.Row,
    /// Percent of one CPU since the previous sample; null = unknown.
    cpu: ?f64,
};

/// cpu% per row from two snapshots (same name, usage grew).
pub fn items(a: std.mem.Allocator, s: *const pm.Snapshot, prev: ?*const pm.Snapshot, f: Filter) ![]Item {
    var before: std.StringHashMapUnmanaged(u64) = .empty;
    var dt_ms: i64 = 0;
    if (prev) |p| {
        dt_ms = s.now_ms - p.now_ms;
        try before.ensureTotalCapacity(a, @intCast(p.rows.len));
        for (p.rows) |r| before.putAssumeCapacity(r.name, r.cpu_usec);
    }
    var out: std.ArrayList(Item) = .empty;
    try out.ensureTotalCapacity(a, s.rows.len);
    for (s.rows) |r| {
        if (!f.match(r)) continue;
        var cpu: ?f64 = null;
        if (dt_ms > 0) if (before.get(r.name)) |b| if (r.cpu_usec >= b) {
            cpu = @as(f64, @floatFromInt(r.cpu_usec - b)) / 10.0 / @as(f64, @floatFromInt(dt_ms));
        };
        out.appendAssumeCapacity(.{ .row = r, .cpu = cpu });
    }
    return out.items;
}

fn lessThan(key: SortKey, x: Item, y: Item) bool {
    const a = x.row;
    const b = y.row;
    const ord: std.math.Order = switch (key) {
        .instance => .eq,
        .owner => std.math.order(a.owner, b.owner),
        .kind => std.mem.order(u8, a.kind, b.kind),
        .state => std.math.order(@intFromEnum(a.state), @intFromEnum(b.state)),
        // Biggest first.
        .mem => std.math.order(b.mem, a.mem),
        .cpu => std.math.order(y.cpu orelse -1, x.cpu orelse -1),
        .storage => std.math.order(b.storage, a.storage),
        .tokens => std.math.order(b.tokens_today, a.tokens_today),
        // Most recent first; never (0) last.
        .last => std.math.order(b.last_turn_ms, a.last_turn_ms),
    };
    if (ord != .eq) return ord == .lt;
    return std.mem.order(u8, a.name, b.name) == .lt;
}

pub fn sortItems(xs: []Item, key: SortKey) void {
    std.mem.sort(Item, xs, key, lessThan);
}

// ---- formatting ----

/// "0", "512B", "40M", "1.2G".
pub fn fmtSize(buf: []u8, n: u64) []const u8 {
    const units = [_][]const u8{ "B", "K", "M", "G", "T", "P" };
    if (n < 1024) return std.fmt.bufPrint(buf, "{d}{s}", .{ n, if (n == 0) "" else "B" }) catch "?";
    var v: f64 = @floatFromInt(n);
    var u: usize = 0;
    while (v >= 1024 and u + 1 < units.len) : (u += 1) v /= 1024;
    if (v < 10) return std.fmt.bufPrint(buf, "{d:.1}{s}", .{ v, units[u] }) catch "?";
    return std.fmt.bufPrint(buf, "{d:.0}{s}", .{ v, units[u] }) catch "?";
}

/// "0", "999", "15K", "1.2M".
pub fn fmtCount(buf: []u8, n: u64) []const u8 {
    if (n < 1000) return std.fmt.bufPrint(buf, "{d}", .{n}) catch "?";
    const units = [_][]const u8{ "", "K", "M", "G", "T" };
    var v: f64 = @floatFromInt(n);
    var u: usize = 0;
    while (v >= 1000 and u + 1 < units.len) : (u += 1) v /= 1000;
    if (v < 10) return std.fmt.bufPrint(buf, "{d:.1}{s}", .{ v, units[u] }) catch "?";
    return std.fmt.bufPrint(buf, "{d:.0}{s}", .{ v, units[u] }) catch "?";
}

/// "-", "5s", "3m", "2h", "4d".
pub fn fmtAge(buf: []u8, then_ms: i64, now_ms: i64) []const u8 {
    if (then_ms <= 0) return "-";
    const s: u64 = @intCast(@max(0, now_ms - then_ms) / 1000);
    if (s < 60) return std.fmt.bufPrint(buf, "{d}s", .{s}) catch "?";
    if (s < 3600) return std.fmt.bufPrint(buf, "{d}m", .{s / 60}) catch "?";
    if (s < 86400) return std.fmt.bufPrint(buf, "{d}h", .{s / 3600}) catch "?";
    return std.fmt.bufPrint(buf, "{d}d", .{s / 86400}) catch "?";
}

fn fmtMs(buf: []u8, ms: u64) []const u8 {
    if (ms < 1000) return std.fmt.bufPrint(buf, "{d}ms", .{ms}) catch "?";
    if (ms < 60_000) return std.fmt.bufPrint(buf, "{d}.{d}s", .{ ms / 1000, ms % 1000 / 100 }) catch "?";
    return std.fmt.bufPrint(buf, "{d}m{d}s", .{ ms / 60_000, ms % 60_000 / 1000 }) catch "?";
}

fn fmtPct(buf: []u8, v: f64) []const u8 {
    if (std.math.isNan(v)) return "?";
    return std.fmt.bufPrint(buf, "{d:.1}%", .{v}) catch "?";
}

/// One fixed-width cell: padded, or cut with a trailing '~' when longer.
/// Bytes outside printable ASCII show as '?' (names are ASCII; never let a
/// control byte reach the terminal).
pub fn cell(w: *std.Io.Writer, s: []const u8, width: usize, right: bool) !void {
    if (width == 0) return;
    const n = @min(s.len, width);
    const cut = s.len > width;
    if (right and !cut) try w.splatByteAll(' ', width - n);
    for (s[0..n], 0..) |ch, i| {
        if (cut and i == n - 1) {
            try w.writeByte('~');
            break;
        }
        try w.writeByte(if (ch >= 0x20 and ch < 0x7f) ch else '?');
    }
    if (!right and !cut) try w.splatByteAll(' ', width - n);
}

/// Line builder that never exceeds the terminal width.
const Line = struct {
    buf: [1024]u8 = undefined,
    w: std.Io.Writer = undefined,
    fn init(l: *Line) void {
        l.w = .fixed(&l.buf);
    }
    fn text(l: *Line) []const u8 {
        return l.w.buffered();
    }
};

fn emit(w: *std.Io.Writer, s: []const u8, width: usize, ansi: bool) !void {
    const n = @min(s.len, width);
    try w.writeAll(s[0..n]);
    if (ansi) try w.writeAll("\x1b[K\r\n") else try w.writeByte('\n');
}

pub const Frame = struct {
    snap: *const pm.Snapshot,
    prev: ?*const pm.Snapshot = null,
    sort: SortKey = .instance,
    filter: Filter = .none,
    /// Terminal columns; rows to show at most (0 = all).
    width: usize = 120,
    height: usize = 0,
    ansi: bool = false,
    /// Replaces the key help line (the filter prompt, an error).
    status: []const u8 = "",
};

const col_owner = 6;
const col_kind = 6;
const col_state = 14;
const col_num = 7;
const col_cpu = 6;
const col_last = 5;
/// Everything but NAME, with one space between columns.
const fixed_cols = col_owner + col_kind + col_state + 4 * col_num + col_cpu + col_last + 9;

pub fn nameWidth(width: usize) usize {
    return std.math.clamp(width -| fixed_cols, 8, 40);
}

/// Header + table, cut to `width` columns and `height` lines.
pub fn render(w: *std.Io.Writer, a: std.mem.Allocator, f: Frame) !void {
    const s = f.snap;
    const h = s.host;
    var b1: [32]u8 = undefined;
    var b2: [32]u8 = undefined;
    var b3: [32]u8 = undefined;
    var b4: [32]u8 = undefined;
    var b5: [32]u8 = undefined;
    var b6: [32]u8 = undefined;
    var b7: [32]u8 = undefined;
    var lines: usize = 0;
    var l: Line = .{};

    l.init();
    try l.w.print("pelican top - up {s}, {d} instances", .{ fmtMs(&b1, h.uptime_ms), h.instances });
    if (s.hidden > 0) try l.w.print(" ({d} not yours, hidden)", .{s.hidden});
    try l.w.print(", restarts {d}", .{h.restarts});
    try emit(w, l.text(), f.width, f.ansi);
    lines += 1;

    if (s.scoped) {
        l.init();
        try l.w.writeAll("Host totals hidden (metrics.host_totals_for_owners = false): counts cover your instances only");
        try emit(w, l.text(), f.width, f.ansi);
        lines += 1;
    } else {
        l.init();
        try l.w.print("Mem: pool {s}/{s} headroom {s}; host avail {s}/{s}  Swap: {s}/{s}", .{
            fmtSize(&b1, h.used),          fmtSize(&b2, h.budget),    fmtSize(&b3, h.budget -| h.used),
            fmtSize(&b4, h.mem_available), fmtSize(&b5, h.mem_total), fmtSize(&b6, h.swap_used),
            fmtSize(&b7, h.swap_total),
        });
        try emit(w, l.text(), f.width, f.ansi);
        lines += 1;

        l.init();
        try l.w.print("PSI some avg10: cpu {s} mem {s} io {s}  Storage: {s}/{s}", .{ fmtPct(&b1, h.psi_cpu), fmtPct(&b2, h.psi_mem), fmtPct(&b3, h.psi_io), fmtSize(&b4, h.storage_used), fmtSize(&b5, h.storage_limit) });
        try emit(w, l.text(), f.width, f.ansi);
        lines += 1;
    }

    l.init();
    try l.w.print("Turns: live {d}/{d}, queued {d} (wait p50 {s} p95 {s})", .{ h.live_turns, h.turn_limit, h.queued_turns, fmtMs(&b1, h.wait_p50_ms), fmtMs(&b2, h.wait_p95_ms) });
    var finished: u64 = 0;
    for (s.counters.turns) |row| for (row) |x| {
        finished += x;
    };
    try l.w.print(", finished {d}", .{finished});
    try emit(w, l.text(), f.width, f.ansi);
    lines += 1;

    l.init();
    var req_now: u64 = 0;
    for (s.counters.requests) |x| req_now += x;
    const today: u64 = s.tokens_today orelse blk: {
        var t: u64 = 0;
        for (s.rows) |r| t +|= r.tokens_today;
        break :blk t;
    };
    try l.w.writeAll("Gateway: ");
    if (f.prev) |p| {
        var req_then: u64 = 0;
        for (p.counters.requests) |x| req_then += x;
        const dt = s.now_ms - p.now_ms;
        if (dt > 0 and req_now >= req_then)
            try l.w.print("{d:.1} req/s", .{@as(f64, @floatFromInt(req_now - req_then)) * 1000.0 / @as(f64, @floatFromInt(dt))})
        else
            try l.w.writeAll("- req/s");
    } else try l.w.writeAll("- req/s");
    try l.w.print(", {s} requests, tokens today {s}", .{ fmtCount(&b1, req_now), fmtCount(&b2, today) });
    try emit(w, l.text(), f.width, f.ansi);
    lines += 1;

    const xs = try items(a, s, f.prev, f.filter);
    sortItems(xs, f.sort);
    l.init();
    if (f.status.len > 0) try l.w.writeAll(f.status) else {
        var fb: [64]u8 = undefined;
        try l.w.print("sort {s}, filter {s}, {d} shown", .{ @tagName(f.sort), f.filter.describe(&fb), xs.len });
        if (f.ansi) try l.w.writeAll("   q quit  s sort  f filter");
    }
    try emit(w, l.text(), f.width, f.ansi);
    lines += 1;

    const nw = nameWidth(f.width);
    l.init();
    try cell(&l.w, "INSTANCE", nw, false);
    try l.w.writeByte(' ');
    try cell(&l.w, "OWNER", col_owner, true);
    try l.w.writeByte(' ');
    try cell(&l.w, "KIND", col_kind, false);
    try l.w.writeByte(' ');
    try cell(&l.w, "STATE", col_state, false);
    for ([_][]const u8{ "MEM", "CPU%", "STORAGE", "TOK/DAY", "TOKENS", "LAST" }, [_]usize{ col_num, col_cpu, col_num, col_num, col_num, col_last }) |t, cw| {
        try l.w.writeByte(' ');
        try cell(&l.w, t, cw, true);
    }
    if (f.ansi) try w.writeAll("\x1b[7m");
    const hdr = l.text();
    try w.writeAll(hdr[0..@min(hdr.len, f.width)]);
    if (f.ansi) try w.writeAll("\x1b[0m\x1b[K\r\n") else try w.writeByte('\n');
    lines += 1;

    for (xs) |it| {
        if (f.height > 0 and lines >= f.height) break;
        const r = it.row;
        l.init();
        try cell(&l.w, r.name, nw, false);
        try l.w.writeByte(' ');
        try cell(&l.w, std.fmt.bufPrint(&b1, "{d}", .{r.owner}) catch "?", col_owner, true);
        try l.w.writeByte(' ');
        try cell(&l.w, if (r.kind.len > 0) r.kind else "-", col_kind, false);
        try l.w.writeByte(' ');
        try cell(&l.w, r.state.name(), col_state, false);
        try l.w.writeByte(' ');
        try cell(&l.w, fmtSize(&b1, r.mem), col_num, true);
        try l.w.writeByte(' ');
        try cell(&l.w, if (it.cpu) |c| (std.fmt.bufPrint(&b2, "{d:.1}", .{c}) catch "?") else "-", col_cpu, true);
        try l.w.writeByte(' ');
        try cell(&l.w, fmtSize(&b3, r.storage), col_num, true);
        try l.w.writeByte(' ');
        try cell(&l.w, fmtCount(&b4, r.tokens_today), col_num, true);
        try l.w.writeByte(' ');
        try cell(&l.w, fmtCount(&b5, r.tokens_in + r.tokens_out), col_num, true);
        try l.w.writeByte(' ');
        try cell(&l.w, fmtAge(&b1, r.last_turn_ms, s.now_ms), col_last, true);
        try emit(w, l.text(), f.width, f.ansi);
        lines += 1;
    }
    if (f.ansi) try w.writeAll("\x1b[J");
}

// ---- commands ----

const Opts = struct {
    once: bool = false,
    json: bool = false,
    per_instance: bool = false,
    sort: SortKey = .instance,
    filter: Filter = .none,
    interval_ms: u64 = 1000,
};

fn parseOpts(args: []const []const u8, top: bool) ?Opts {
    var o: Opts = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const x = args[i];
        var val: ?[]const u8 = null;
        var key = x;
        if (std.mem.indexOfScalar(u8, x, '=')) |eq| if (std.mem.startsWith(u8, x, "--")) {
            key = x[0..eq];
            val = x[eq + 1 ..];
        };
        const eql = std.mem.eql;
        if (eql(u8, key, "--json")) o.json = true else if (top and eql(u8, key, "--once")) o.once = true else if (!top and eql(u8, key, "--per-instance")) o.per_instance = true else if (top and (eql(u8, key, "--sort") or eql(u8, key, "--filter") or eql(u8, key, "--interval"))) {
            const v = val orelse blk: {
                i += 1;
                if (i >= args.len) return null;
                break :blk args[i];
            };
            if (eql(u8, key, "--sort")) o.sort = SortKey.parse(v) orelse return null else if (eql(u8, key, "--filter")) o.filter = Filter.parse(v) orelse return null else {
                const ms = root.parseDuration(v) orelse return null;
                if (ms < 200 or ms > 3600_000) return null;
                o.interval_ms = ms;
            }
        } else return null;
    }
    return o;
}

const top_usage = "pelican top [--once] [--json] [--sort instance|owner|kind|state|mem|cpu|storage|tokens|last] [--filter state=S|owner=UID|kind=K] [--interval 1s]";
const metrics_usage = "pelican metrics [--per-instance] [--json]";

fn connect(ctx: *Ctx, a: std.mem.Allocator, what: []const u8) !?Client {
    const socks = try root.socketCandidates(a, ctx.env);
    var denied: ?[]const u8 = null;
    var rej: Client.Rejection = .{};
    for (socks) |s| {
        return Client.connectWith(ctx.io, s, &rej) catch |e| switch (e) {
            error.DaemonNotRunning => continue,
            error.PermissionDenied => {
                if (denied == null) denied = s;
                continue;
            },
            error.PeerRejected => {
                try ctx.err.print("pelican {s}: the daemon at {s} rejected this process: {s}\n", .{ what, s, rej.message() });
                return null;
            },
            else => {
                try ctx.err.print("pelican {s}: talking to the daemon at {s}: {s}\n", .{ what, s, @errorName(e) });
                return null;
            },
        };
    }
    try root.explainNoDaemon(ctx, a, socks[0], denied);
    return null;
}

/// One `metrics` call; the raw result too (for --json). Errors printed.
fn fetch(ctx: *Ctx, c: *Client, a: std.mem.Allocator, what: []const u8) !?struct { snap: pm.Snapshot, raw: std.json.Value } {
    const resp = c.call(a, .metrics, null) catch |e| {
        try ctx.err.print("pelican {s}: {s}\n", .{ what, @errorName(e) });
        return null;
    };
    if (resp.@"error") |e| {
        if (std.mem.eql(u8, e.code, protocol.code.unknown_method))
            try ctx.err.print("pelican {s}: this daemon has no `metrics` request; restart it with this pelican build\n", .{what})
        else
            try ctx.err.print("pelican {s}: {s} ({s})\n", .{ what, e.message, e.code });
        return null;
    }
    const raw = resp.result orelse std.json.Value.null;
    const snap = pm.fromJson(a, raw) catch {
        try ctx.err.print("pelican {s}: the daemon sent a malformed metrics answer\n", .{what});
        return null;
    };
    return .{ .snap = snap, .raw = raw };
}

fn isTty(fd: i32) bool {
    var t: linux.termios = undefined;
    return linux.errno(linux.tcgetattr(fd, &t)) == .SUCCESS;
}

fn termSize(fd: i32) ?struct { cols: usize, rows: usize } {
    var ws: std.posix.winsize = undefined;
    const r = linux.ioctl(fd, linux.T.IOCGWINSZ, @intFromPtr(&ws));
    if (linux.errno(r) != .SUCCESS or ws.col == 0 or ws.row == 0) return null;
    return .{ .cols = ws.col, .rows = ws.row };
}

fn envWidth(env: *const std.process.Environ.Map) usize {
    const v = env.get("COLUMNS") orelse return 120;
    const n = std.fmt.parseInt(usize, v, 10) catch return 120;
    return std.math.clamp(n, 40, 1000);
}

pub fn cmdTop(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    for (args) |x| if (std.mem.eql(u8, x, "--help") or std.mem.eql(u8, x, "-h")) {
        try ctx.out.print("usage: {s}\n", .{top_usage});
        return 0;
    };
    const o = parseOpts(args, true) orelse {
        try ctx.err.print("pelican top: bad arguments\nusage: {s}\n", .{top_usage});
        return 64;
    };
    const interactive = !o.once and !o.json and isTty(0) and isTty(1);
    var c = (try connect(ctx, ctx.arena, "top")) orelse return 1;
    defer c.close();
    if (!interactive) return once(ctx, &c, o);
    return live(ctx, &c, o);
}

/// Not a TTY, --once or --json: one sample (two, 500 ms apart, for cpu%
/// and req/s in the text form), printed plain.
fn once(ctx: *Ctx, c: *Client, o: Opts) !u8 {
    const a = ctx.arena;
    const first = (try fetch(ctx, c, a, "top")) orelse return 1;
    if (o.json) {
        try std.json.Stringify.value(first.raw, .{}, ctx.out);
        try ctx.out.writeByte('\n');
        return 0;
    }
    sleepMs(500);
    const second = (try fetch(ctx, c, a, "top")) orelse return 1;
    const width = if (termSize(1)) |t| t.cols else envWidth(ctx.env);
    try render(ctx.out, a, .{ .snap = &second.snap, .prev = &first.snap, .sort = o.sort, .filter = o.filter, .width = width });
    return 0;
}

fn sleepMs(ms: u64) void {
    var ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast(ms % 1000 * 1_000_000) };
    while (linux.errno(linux.nanosleep(&ts, &ts)) == .INTR) {}
}

const Term = struct {
    saved: linux.termios,
    fn enter() ?Term {
        var t: linux.termios = undefined;
        if (linux.errno(linux.tcgetattr(0, &t)) != .SUCCESS) return null;
        const saved = t;
        t.lflag.ICANON = false;
        t.lflag.ECHO = false;
        t.lflag.ISIG = false; // ^C arrives as a key: the terminal is always restored
        t.cc[@intFromEnum(linux.V.MIN)] = 0;
        t.cc[@intFromEnum(linux.V.TIME)] = 0;
        if (linux.errno(linux.tcsetattr(0, .NOW, &t)) != .SUCCESS) return null;
        return .{ .saved = saved };
    }
    fn leave(t: *const Term) void {
        _ = linux.tcsetattr(0, .NOW, &t.saved);
    }
};

fn live(ctx: *Ctx, c: *Client, o0: Opts) !u8 {
    var o = o0;
    const term = Term.enter() orelse return once(ctx, c, o);
    defer term.leave();
    // Alternate screen, cursor hidden; undone on every exit path.
    try ctx.out.writeAll("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J");
    try ctx.out.flush();
    defer {
        ctx.out.writeAll("\x1b[?25h\x1b[?1049l") catch {};
        ctx.out.flush() catch {};
    }
    var arenas = [2]std.heap.ArenaAllocator{ .init(ctx.gpa), .init(ctx.gpa) };
    defer for (&arenas) |*x| x.deinit();
    var cur: usize = 0;
    var prev: ?pm.Snapshot = null;
    var snap: ?pm.Snapshot = null;
    var prompt: ?std.ArrayList(u8) = null;
    var pbuf: [64]u8 = undefined;
    var note: []const u8 = "";
    var next_fetch: i64 = 0;
    defer if (prompt) |*p| p.deinit(ctx.gpa);
    while (true) {
        const now = monoMs();
        if (now >= next_fetch) {
            // Keep the previous sample's arena alive for cpu%/req/s.
            cur ^= 1;
            _ = arenas[cur].reset(.retain_capacity);
            const got = (try fetch(ctx, c, arenas[cur].allocator(), "top")) orelse return 1;
            prev = snap;
            snap = got.snap;
            next_fetch = now + @as(i64, @intCast(o.interval_ms));
        }
        {
            const size = termSize(1) orelse termSize(0);
            var fa = std.heap.ArenaAllocator.init(ctx.gpa);
            defer fa.deinit();
            var status: []const u8 = note;
            if (prompt) |p| status = std.fmt.bufPrint(&pbuf, "filter (state=S, owner=UID, kind=K; empty = none): {s}", .{p.items}) catch "filter: ";
            try ctx.out.writeAll("\x1b[H");
            try render(ctx.out, fa.allocator(), .{
                .snap = &snap.?,
                .prev = if (prev) |*p| p else null,
                .sort = o.sort,
                .filter = o.filter,
                .width = if (size) |s| s.cols else 80,
                .height = if (size) |s| s.rows else 24,
                .ansi = true,
                .status = status,
            });
            try ctx.out.flush();
        }
        // Wait for a key or the next refresh.
        var pfd = [1]linux.pollfd{.{ .fd = 0, .events = linux.POLL.IN, .revents = 0 }};
        const wait: i32 = @intCast(std.math.clamp(next_fetch - monoMs(), 0, 1000));
        _ = linux.poll(&pfd, 1, wait);
        if (pfd[0].revents & (linux.POLL.HUP | linux.POLL.ERR) != 0) return 0;
        if (pfd[0].revents & linux.POLL.IN == 0) continue;
        var kb: [64]u8 = undefined;
        const n = linux.read(0, &kb, kb.len);
        if (linux.errno(n) != .SUCCESS or n == 0) continue;
        for (kb[0..n]) |k| {
            if (prompt) |*p| {
                switch (k) {
                    '\r', '\n' => {
                        if (Filter.parse(p.items)) |f| {
                            o.filter = f;
                            note = "";
                        } else note = "filter not understood (try state=turn, owner=1000, kind=codex)";
                        p.deinit(ctx.gpa);
                        prompt = null;
                    },
                    0x1b, 0x03 => {
                        p.deinit(ctx.gpa);
                        prompt = null;
                    },
                    0x7f, 0x08 => _ = p.pop(),
                    else => if (k >= 0x20 and k < 0x7f and p.items.len < 40) try p.append(ctx.gpa, k),
                }
                continue;
            }
            switch (k) {
                'q', 'Q', 0x03 => return 0,
                's' => o.sort = o.sort.next(),
                'S' => o.sort = @enumFromInt((@intFromEnum(o.sort) + @typeInfo(SortKey).@"enum".fields.len - 1) % @typeInfo(SortKey).@"enum".fields.len),
                'f', '/' => {
                    prompt = .empty;
                    note = "";
                },
                'F' => o.filter = .none,
                ' ' => next_fetch = 0,
                else => {},
            }
        }
    }
}

fn monoMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

pub fn cmdMetrics(ctx: *Ctx, args: []const []const u8) anyerror!u8 {
    for (args) |x| if (std.mem.eql(u8, x, "--help") or std.mem.eql(u8, x, "-h")) {
        try ctx.out.print("usage: {s}\n", .{metrics_usage});
        return 0;
    };
    const o = parseOpts(args, false) orelse {
        try ctx.err.print("pelican metrics: bad arguments\nusage: {s}\n", .{metrics_usage});
        return 64;
    };
    var c = (try connect(ctx, ctx.arena, "metrics")) orelse return 1;
    defer c.close();
    const got = (try fetch(ctx, &c, ctx.arena, "metrics")) orelse return 1;
    if (o.json) {
        try std.json.Stringify.value(got.raw, .{}, ctx.out);
        try ctx.out.writeByte('\n');
        return 0;
    }
    try pm.writePrometheus(ctx.out, &got.snap, o.per_instance or got.snap.per_instance);
    return 0;
}

// ---- tests ----

const testing = std.testing;

fn testSnap(a: std.mem.Allocator) !pm.Snapshot {
    const rows = try a.alloc(pm.Row, 4);
    rows[0] = .{ .name = "alpha", .owner = 1000, .kind = "claude", .state = .turn, .mem = 300 << 20, .cpu_usec = 3_000_000, .tokens_today = 50, .last_turn_ms = 9_000 };
    rows[1] = .{ .name = "a-very-long-instance-name-that-will-not-fit-anywhere", .owner = 1001, .kind = "codex", .state = .hibernated, .mem = 0, .storage = 5 << 30, .tokens_today = 900, .last_turn_ms = 1_000 };
    rows[2] = .{ .name = "beta", .owner = 1000, .kind = "codex", .state = .queued, .mem = 40 << 20, .cpu_usec = 1_000_000, .tokens_today = 2 };
    rows[3] = .{ .name = "gam\x1bma", .owner = 0, .state = .frozen_storage, .mem = 1 << 20 };
    var s: pm.Snapshot = .{ .now_ms = 10_000, .rows = rows, .hidden = 2 };
    s.host = .{ .budget = 6 << 30, .used = 2 << 30, .mem_total = 8 << 30, .mem_available = 3 << 30, .live_turns = 1, .turn_limit = 8, .queued_turns = 1, .wait_p50_ms = 1200, .wait_p95_ms = 8000, .instances = 6, .psi_cpu = 2.5, .uptime_ms = 3_723_000 };
    s.counters.requests[0] = 20;
    return s;
}

test "top: fixed width, truncation, no control bytes" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const s = try testSnap(a);
    var buf: [16 * 1024]u8 = undefined;
    for ([_]usize{ 40, 80, 132 }) |width| {
        var w = std.Io.Writer.fixed(&buf);
        try render(&w, a, .{ .snap = &s, .width = width });
        var it = std.mem.splitScalar(u8, w.buffered(), '\n');
        var n: usize = 0;
        while (it.next()) |line| {
            if (line.len == 0) continue;
            n += 1;
            try testing.expect(line.len <= width);
            for (line) |ch| try testing.expect(ch >= 0x20 and ch < 0x7f);
        }
        try testing.expectEqual(@as(usize, 7 + 4), n); // header 6 + column header + 4 rows
    }
    var w = std.Io.Writer.fixed(&buf);
    try render(&w, a, .{ .snap = &s, .width = 132 });
    const out = w.buffered();
    // Long names are cut with '~'; the escape byte in a name shows as '?'.
    try testing.expect(std.mem.indexOf(u8, out, "a-very-long-instance-name-that-will-not~") != null);
    try testing.expect(std.mem.indexOf(u8, out, "gam?ma") != null);
    try testing.expect(std.mem.indexOf(u8, out, "(2 not yours, hidden)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "Turns: live 1/8, queued 1 (wait p50 1.2s p95 8.0s)") != null);
    try testing.expect(std.mem.indexOf(u8, out, "frozen-storage") != null);
    try testing.expect(std.mem.indexOf(u8, out, "pelican top - up 62m3s, 6 instances") != null);
    // Columns line up: every row's STATE column starts at the same offset.
    const nw = nameWidth(132);
    var it = std.mem.splitScalar(u8, out, '\n');
    var seen_header = false;
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "INSTANCE")) seen_header = true;
        if (!seen_header or line.len == 0) continue;
        try testing.expectEqual(@as(u8, ' '), line[nw]);
        try testing.expectEqual(@as(u8, ' '), line[nw + 1 + col_owner]);
    }
    // Height caps the rows; ANSI mode clears to end of line and screen.
    var w2 = std.Io.Writer.fixed(&buf);
    try render(&w2, a, .{ .snap = &s, .width = 80, .height = 9, .ansi = true });
    try testing.expectEqual(@as(usize, 9), std.mem.count(u8, w2.buffered(), "\r\n"));
    try testing.expect(std.mem.endsWith(u8, w2.buffered(), "\x1b[J"));
}

test "top: sort keys and cpu from two samples" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const s = try testSnap(a);
    var p = try testSnap(a);
    p.now_ms = 9_000;
    const prow = try a.dupe(pm.Row, p.rows);
    prow[0].cpu_usec = 2_500_000; // alpha: 0.5 s CPU in 1 s = 50%
    prow[2].cpu_usec = 900_000; // beta: 10%
    p.rows = prow;
    const xs = try items(a, &s, &p, .none);
    try testing.expectApproxEqAbs(@as(f64, 50), xs[0].cpu.?, 0.01);
    try testing.expect(xs[1].cpu.? == 0);
    try testing.expectApproxEqAbs(@as(f64, 10), xs[2].cpu.?, 0.01);
    sortItems(xs, .cpu);
    try testing.expectEqualStrings("alpha", xs[0].row.name);
    sortItems(xs, .mem);
    try testing.expectEqualStrings("alpha", xs[0].row.name);
    try testing.expectEqualStrings("beta", xs[1].row.name);
    sortItems(xs, .instance);
    try testing.expectEqualStrings("a-very-long-instance-name-that-will-not-fit-anywhere", xs[0].row.name);
    sortItems(xs, .tokens);
    try testing.expectEqual(@as(u64, 900), xs[0].row.tokens_today);
    sortItems(xs, .last);
    try testing.expectEqualStrings("alpha", xs[0].row.name);
    try testing.expectEqual(@as(i64, 0), xs[3].row.last_turn_ms);
    sortItems(xs, .owner);
    try testing.expectEqual(@as(u32, 0), xs[0].row.owner);
    sortItems(xs, .state);
    try testing.expectEqual(pm.State.turn, xs[0].row.state);
    try testing.expectEqual(SortKey.instance, SortKey.last.next());
    // Gateway req/s from the counters.
    p.counters.requests[0] = 10;
    var buf: [8192]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try render(&w, a, .{ .snap = &s, .prev = &p, .width = 120 });
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "Gateway: 10.0 req/s") != null);
}

test "top: filters" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const s = try testSnap(a);
    try testing.expectEqual(@as(usize, 1), (try items(a, &s, null, Filter.parse("state=turn").?)).len);
    try testing.expectEqual(@as(usize, 1), (try items(a, &s, null, Filter.parse("frozen-storage").?)).len);
    try testing.expectEqual(@as(usize, 2), (try items(a, &s, null, Filter.parse("owner=1000").?)).len);
    try testing.expectEqual(@as(usize, 2), (try items(a, &s, null, Filter.parse("1000").?)).len);
    try testing.expectEqual(@as(usize, 2), (try items(a, &s, null, Filter.parse("kind=codex").?)).len);
    try testing.expectEqual(@as(usize, 4), (try items(a, &s, null, Filter.parse("  ").?)).len);
    try testing.expect(Filter.parse("state=bogus") == null);
    try testing.expect(Filter.parse("owner=-1") == null);
    try testing.expect(Filter.parse("color=red") == null);
    try testing.expect(Filter.parse("wat") == null);
}

test "top/metrics: argument parsing" {
    try testing.expect(parseOpts(&.{ "--once", "--sort", "mem", "--filter=state=turn" }, true).?.sort == .mem);
    try testing.expect(parseOpts(&.{"--filter=owner=5"}, true).?.filter.owner == 5);
    try testing.expect(parseOpts(&.{ "--interval", "2s" }, true).?.interval_ms == 2000);
    try testing.expect(parseOpts(&.{ "--interval", "1ms" }, true) == null);
    try testing.expect(parseOpts(&.{"--sort"}, true) == null);
    try testing.expect(parseOpts(&.{"--sort=nope"}, true) == null);
    try testing.expect(parseOpts(&.{"extra"}, true) == null);
    try testing.expect(parseOpts(&.{"--per-instance"}, true) == null);
    try testing.expect(parseOpts(&.{"--per-instance"}, false).?.per_instance);
    try testing.expect(parseOpts(&.{"--once"}, false) == null);
}

test "formatters" {
    var b: [32]u8 = undefined;
    try testing.expectEqualStrings("0", fmtSize(&b, 0));
    try testing.expectEqualStrings("512B", fmtSize(&b, 512));
    try testing.expectEqualStrings("1.5K", fmtSize(&b, 1536));
    try testing.expectEqualStrings("40M", fmtSize(&b, 40 << 20));
    try testing.expectEqualStrings("15K", fmtCount(&b, 15_000));
    try testing.expectEqualStrings("1.2M", fmtCount(&b, 1_234_567));
    try testing.expectEqualStrings("-", fmtAge(&b, 0, 5));
    try testing.expectEqualStrings("3m", fmtAge(&b, 1, 1 + 200_000));
    try testing.expectEqualStrings("1.2s", fmtMs(&b, 1250));
    try testing.expectEqualStrings("61m3s", fmtMs(&b, 3_663_000));
}
