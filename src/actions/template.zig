//! argv templates: `${event.payload.<a>.<b>}`, `${event.topic}`,
//! `${event.id}`, `${event.source}`. `$$` is a literal `$`. Substituted text
//! is never re-scanned, and argv is never passed through a shell.
const std = @import("std");
const events = @import("../events/root.zig");

pub const CompileError = error{ InvalidTemplate, OutOfMemory };
pub const RenderError = error{ MissingField, InvalidPayload, OutOfMemory };

pub const max_path_depth = 16;
/// Deepest `[`/`{` nesting accepted in a payload. std.json.Stringify has a
/// fixed 256-level stack, so deeper subtrees would trap when rendered.
pub const max_json_depth = 64;

pub const Segment = union(enum) {
    lit: []const u8,
    /// Keys (or decimal array indexes) under the payload root.
    payload: []const []const u8,
    topic,
    id,
    source,
};

pub const Template = struct {
    segs: []const Segment,
    /// True if any segment needs the parsed payload.
    uses_payload: bool,
    /// Plain literal: render returns it without allocating.
    literal: ?[]const u8,
};

/// Parse `s` into segments allocated in `arena`.
pub fn compile(arena: std.mem.Allocator, s: []const u8) CompileError!Template {
    var segs: std.ArrayList(Segment) = .empty;
    var lit: std.ArrayList(u8) = .empty;
    var uses_payload = false;
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] != '$') {
            try lit.append(arena, s[i]);
            i += 1;
            continue;
        }
        if (i + 1 < s.len and s[i + 1] == '$') {
            try lit.append(arena, '$');
            i += 2;
            continue;
        }
        if (i + 1 >= s.len or s[i + 1] != '{') {
            try lit.append(arena, '$');
            i += 1;
            continue;
        }
        const close = std.mem.indexOfScalarPos(u8, s, i + 2, '}') orelse return error.InvalidTemplate;
        const expr = s[i + 2 .. close];
        if (lit.items.len > 0) {
            try segs.append(arena, .{ .lit = try lit.toOwnedSlice(arena) });
        }
        const seg = try parseExpr(arena, expr);
        if (seg == .payload) uses_payload = true;
        try segs.append(arena, seg);
        i = close + 1;
    }
    if (lit.items.len > 0) try segs.append(arena, .{ .lit = try lit.toOwnedSlice(arena) });
    const out = try segs.toOwnedSlice(arena);
    const literal: ?[]const u8 = if (out.len == 0) "" else if (out.len == 1 and out[0] == .lit) out[0].lit else null;
    return .{ .segs = out, .uses_payload = uses_payload, .literal = literal };
}

fn parseExpr(arena: std.mem.Allocator, expr: []const u8) CompileError!Segment {
    if (std.mem.eql(u8, expr, "event.topic")) return .topic;
    if (std.mem.eql(u8, expr, "event.id")) return .id;
    if (std.mem.eql(u8, expr, "event.source")) return .source;
    const pre = "event.payload.";
    if (!std.mem.startsWith(u8, expr, pre)) return error.InvalidTemplate;
    var keys: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, expr[pre.len..], '.');
    while (it.next()) |k| {
        if (k.len == 0 or keys.items.len >= max_path_depth) return error.InvalidTemplate;
        for (k) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) return error.InvalidTemplate;
        try keys.append(arena, k);
    }
    return .{ .payload = try keys.toOwnedSlice(arena) };
}

/// Render into `arena`. `payload` is the parsed event payload, required when
/// `tpl.uses_payload`; missing keys and JSON nulls are error.MissingField.
pub fn render(arena: std.mem.Allocator, tpl: Template, ev: *const events.Event, payload: ?std.json.Value) RenderError![]const u8 {
    if (tpl.literal) |l| return l;
    var out: std.Io.Writer.Allocating = .init(arena);
    renderTo(&out.writer, tpl, ev, payload) catch |e| switch (e) {
        error.WriteFailed => return error.OutOfMemory,
        else => |x| return x,
    };
    return out.written();
}

/// Render `tpl` by appending to `w`. error.WriteFailed comes from the writer
/// (out of memory, or a `Bounded` writer at its limit).
pub fn renderTo(w: *std.Io.Writer, tpl: Template, ev: *const events.Event, payload: ?std.json.Value) (RenderError || error{WriteFailed})!void {
    for (tpl.segs) |seg| switch (seg) {
        .lit => |l| try w.writeAll(l),
        .topic => try w.writeAll(ev.topic),
        .source => try w.writeAll(ev.source),
        .id => try w.print("{d}", .{ev.id}),
        .payload => |path| {
            var v = payload orelse return error.InvalidPayload;
            for (path) |k| v = try step(v, k);
            switch (v) {
                .null => return error.MissingField,
                .string => |s| try w.writeAll(s),
                .number_string => |s| try w.writeAll(s),
                .integer => |n| try w.print("{d}", .{n}),
                .float => |f| try w.print("{d}", .{f}),
                .bool => |b| try w.writeAll(if (b) "true" else "false"),
                .array, .object => try std.json.Stringify.value(v, .{}, w),
            }
        },
    };
}

/// Growable byte buffer behind a `std.Io.Writer` that refuses to hold more
/// than `limit` bytes: a write that would pass it fails (error.WriteFailed)
/// with `over` set, before anything past the limit is allocated or copied.
/// Capacity never exceeds `limit`, so memory is bounded by it. Reuse with
/// `reset`; free with `deinit`.
pub const Bounded = struct {
    gpa: std.mem.Allocator,
    mem: []u8 = &.{},
    limit: usize,
    over: bool = false,
    oom: bool = false,
    writer: std.Io.Writer,

    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    pub fn init(gpa: std.mem.Allocator, limit: usize) Bounded {
        return .{ .gpa = gpa, .limit = limit, .writer = .{ .buffer = &.{}, .vtable = &vtable } };
    }

    pub fn deinit(self: *Bounded) void {
        self.gpa.free(self.mem);
        self.* = undefined;
    }

    /// Empty the buffer (capacity kept, but never visible past `limit`).
    pub fn reset(self: *Bounded, limit: usize) void {
        self.limit = limit;
        self.over = false;
        self.oom = false;
        self.writer.end = 0;
        self.writer.buffer = self.mem[0..@min(self.mem.len, limit)];
    }

    pub fn written(self: *const Bounded) []u8 {
        return self.writer.buffer[0..self.writer.end];
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Bounded = @fieldParentPtr("writer", w);
        const pattern = data[data.len - 1];
        var total: usize = 0;
        for (data[0 .. data.len - 1]) |d| total +|= d.len;
        total +|= pattern.len *| splat;
        const need = w.end +| total;
        if (need > self.limit) {
            self.over = true;
            return error.WriteFailed;
        }
        if (need > self.mem.len) {
            const want = @min(self.limit, @max(need, self.mem.len *| 2, 256));
            self.mem = self.gpa.realloc(self.mem, want) catch {
                self.oom = true;
                return error.WriteFailed;
            };
        }
        w.buffer = self.mem[0..@min(self.mem.len, self.limit)];
        for (data[0 .. data.len - 1]) |d| {
            @memcpy(w.buffer[w.end..][0..d.len], d);
            w.end += d.len;
        }
        for (0..splat) |_| {
            @memcpy(w.buffer[w.end..][0..pattern.len], pattern);
            w.end += pattern.len;
        }
        return total;
    }
};

test "Bounded: stops at the limit without allocating past it" {
    var b = Bounded.init(testing.allocator, 10);
    defer b.deinit();
    try b.writer.writeAll("12345");
    try b.writer.writeAll("67890");
    try testing.expectEqualStrings("1234567890", b.written());
    try testing.expectError(error.WriteFailed, b.writer.writeAll("x"));
    try testing.expect(b.over);
    try testing.expect(b.mem.len <= 10);
    b.reset(4);
    try testing.expectError(error.WriteFailed, b.writer.writeAll("12345"));
    try testing.expectEqual(@as(usize, 0), b.written().len);
    b.reset(100);
    try b.writer.splatByteAll('a', 50);
    try testing.expectEqual(@as(usize, 50), b.written().len);
}

fn step(v: std.json.Value, key: []const u8) RenderError!std.json.Value {
    switch (v) {
        .object => |o| return o.get(key) orelse error.MissingField,
        .array => |a| {
            const idx = std.fmt.parseInt(usize, key, 10) catch return error.MissingField;
            if (idx >= a.items.len) return error.MissingField;
            return a.items[idx];
        },
        else => return error.MissingField,
    }
}

/// Parse payload JSON for rendering. Empty payload parses as null. Nesting
/// deeper than `max_json_depth` is error.InvalidPayload.
pub fn parsePayload(arena: std.mem.Allocator, payload: []const u8) RenderError!std.json.Value {
    if (payload.len == 0) return .null;
    if (jsonDepth(payload) > max_json_depth) return error.InvalidPayload;
    return std.json.parseFromSliceLeaky(std.json.Value, arena, payload, .{}) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidPayload,
    };
}

/// Maximum `[`/`{` nesting in `text`, ignoring brackets inside strings.
/// Stops counting once past the limit. Malformed text is left to the parser.
fn jsonDepth(text: []const u8) usize {
    var depth: usize = 0;
    var max: usize = 0;
    var in_str = false;
    var esc = false;
    for (text) |c| {
        if (in_str) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') in_str = false;
            continue;
        }
        switch (c) {
            '"' => in_str = true,
            '[', '{' => {
                depth += 1;
                if (depth > max) max = depth;
                if (max > max_json_depth) return max;
            },
            ']', '}' => depth -|= 1,
            else => {},
        }
    }
    return max;
}

// ---- tests ----

test "deep JSON is InvalidPayload, not a Stringify trap" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    // {"a": [[[ ... 300 deep ... ]]]}
    var deep: std.ArrayList(u8) = .empty;
    try deep.appendSlice(ar, "{\"a\":");
    try deep.appendNTimes(ar, '[', 300);
    try deep.appendNTimes(ar, ']', 300);
    try deep.append(ar, '}');
    try testing.expectError(error.InvalidPayload, parsePayload(ar, deep.items));
    // Brackets inside strings (with escaped quotes) do not count.
    var str: std.ArrayList(u8) = .empty;
    try str.appendSlice(ar, "{\"s\":\"\\\"");
    try str.appendNTimes(ar, '[', 100);
    try str.appendSlice(ar, "\"}");
    try testing.expect((try parsePayload(ar, str.items)) == .object);
    // 64 levels total renders fine.
    var ok: std.ArrayList(u8) = .empty;
    try ok.appendSlice(ar, "{\"a\":");
    try ok.appendNTimes(ar, '[', 63);
    try ok.appendNTimes(ar, ']', 63);
    try ok.append(ar, '}');
    const p = try parsePayload(ar, ok.items);
    const ev: events.Event = .{ .topic = "a" };
    const out = try render(ar, try compile(ar, "${event.payload.a}"), &ev, p);
    try testing.expectEqual(@as(usize, 126), out.len);
}

const testing = std.testing;

test "compile: literals, escapes, fields, errors" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const t = try compile(ar, "plain");
    try testing.expectEqualStrings("plain", t.literal.?);
    const e = try compile(ar, "cost $$5 and $x");
    try testing.expectEqualStrings("cost $5 and $x", e.literal.?);
    const f = try compile(ar, "--pr=${event.payload.pull_request.number}");
    try testing.expect(f.uses_payload);
    try testing.expectEqual(@as(usize, 2), f.segs.len);
    try testing.expectError(error.InvalidTemplate, compile(ar, "${event.payload.a"));
    try testing.expectError(error.InvalidTemplate, compile(ar, "${env.HOME}"));
    try testing.expectError(error.InvalidTemplate, compile(ar, "${event.payload.}"));
    try testing.expectError(error.InvalidTemplate, compile(ar, "${event.payload.a..b}"));
    try testing.expectError(error.InvalidTemplate, compile(ar, "${event.payload.a b}"));
}

test "render: nested fields, numbers, arrays, objects, missing" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const ev: events.Event = .{ .topic = "github.pull_request.opened", .source = "http", .id = 77, .payload =
    \\{"pull_request":{"number":42,"title":"Fix $(rm -rf /) ${event.topic}","draft":false},"labels":["a","b"],"n":null,"f":1.5}
    };
    const p = try parsePayload(ar, ev.payload);
    const R = struct {
        fn r(ar2: std.mem.Allocator, s: []const u8, e: *const events.Event, pv: std.json.Value) ![]const u8 {
            return render(ar2, try compile(ar2, s), e, pv);
        }
    };
    try testing.expectEqualStrings("--pr=42", try R.r(ar, "--pr=${event.payload.pull_request.number}", &ev, p));
    // Substituted text is not re-expanded or shell-interpreted.
    try testing.expectEqualStrings("Fix $(rm -rf /) ${event.topic}", try R.r(ar, "${event.payload.pull_request.title}", &ev, p));
    try testing.expectEqualStrings("false", try R.r(ar, "${event.payload.pull_request.draft}", &ev, p));
    try testing.expectEqualStrings("b", try R.r(ar, "${event.payload.labels.1}", &ev, p));
    try testing.expectEqualStrings("[\"a\",\"b\"]", try R.r(ar, "${event.payload.labels}", &ev, p));
    try testing.expectEqualStrings("1.5", try R.r(ar, "${event.payload.f}", &ev, p));
    try testing.expectEqualStrings("github.pull_request.opened#77@http", try R.r(ar, "${event.topic}#${event.id}@${event.source}", &ev, p));
    try testing.expectError(error.MissingField, R.r(ar, "${event.payload.nope}", &ev, p));
    try testing.expectError(error.MissingField, R.r(ar, "${event.payload.n}", &ev, p));
    try testing.expectError(error.MissingField, R.r(ar, "${event.payload.labels.9}", &ev, p));
    try testing.expectError(error.MissingField, R.r(ar, "${event.payload.f.x}", &ev, p));
    try testing.expectError(error.InvalidPayload, parsePayload(ar, "{not json"));
}
