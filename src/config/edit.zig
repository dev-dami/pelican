//! In-place text edit for `config set`: replace one value, or insert the key
//! into its table, or append the table. Everything else (comments, order,
//! blank lines, other values) is kept byte for byte.
const std = @import("std");
const toml = @import("toml.zig");

pub const Error = error{
    OutOfMemory,
    /// The key would go inside an inline table, which TOML forbids
    /// extending; the operator has to edit that line by hand.
    InlineTable,
};

/// `literal` is the TOML text for the value, e.g. "\"6GiB\"".
pub fn setValue(arena: std.mem.Allocator, text: []const u8, doc: toml.Doc, key: []const u8, literal: []const u8) Error![]u8 {
    if (doc.find(key)) |e| {
        return std.mem.concat(arena, u8, &.{ text[0..e.value_start], literal, text[e.value_end..] });
    }
    const dot = std.mem.lastIndexOfScalar(u8, key, '.') orelse {
        // A root-level key: insert at the end of the root table.
        const at = doc.tables[0].end;
        return insert(arena, text, at, try quoteKey(arena, key), literal, at == 0);
    };
    const table = key[0..dot];
    const sub = key[dot + 1 ..];
    // No table on the way may be inline: it cannot take new keys.
    var pi: usize = 0;
    while (pi <= table.len) : (pi += 1) {
        if (pi < table.len and table[pi] != '.') continue;
        if (doc.tableKind(table[0..pi]) == .@"inline") return error.InlineTable;
    }
    if (doc.findTable(table)) |tb| return insert(arena, text, tb.end, try quoteKey(arena, sub), literal, tb.end == 0 and tb.path.len == 0);
    // An implicit table ([host] made only by [host.future]) takes a [header]
    // later in the file, so it falls through to the append below.
    if (doc.tableKind(table) == .dotted) {
        // TOML forbids a [header] for a table made by dotted keys: add the
        // key as a dotted key to the deepest [header] table that holds it.
        var cut = dot;
        const tb = while (true) {
            cut = std.mem.lastIndexOfScalar(u8, key[0..cut], '.') orelse break &doc.tables[0];
            if (doc.findTable(key[0..cut])) |found| break found;
        };
        const rel = if (tb.path.len == 0) key else key[tb.path.len + 1 ..];
        return insert(arena, text, tb.end, try quoteKey(arena, rel), literal, tb.end == 0 and tb.path.len == 0);
    }
    const sep: []const u8 = if (text.len == 0) "" else if (text[text.len - 1] == '\n') "\n" else "\n\n";
    return std.fmt.allocPrint(arena, "{s}{s}[{s}]\n{s} = {s}\n", .{ text, sep, try quoteKey(arena, table), try quoteKey(arena, sub), literal });
}

/// Dotted `key` as TOML: each part bare if it is [A-Za-z0-9_-]+, else a
/// basic string with escapes. Parts never contain '.' (the parser rejects it).
pub fn quoteKey(arena: std.mem.Allocator, key: []const u8) error{OutOfMemory}![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, key, '.');
    var first = true;
    while (it.next()) |seg| {
        if (!first) try out.append(arena, '.');
        first = false;
        const bare = seg.len > 0 and for (seg) |ch| {
            if (!(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-')) break false;
        } else true;
        if (bare) {
            try out.appendSlice(arena, seg);
            continue;
        }
        try out.append(arena, '"');
        for (seg) |ch| switch (ch) {
            '"' => try out.appendSlice(arena, "\\\""),
            '\\' => try out.appendSlice(arena, "\\\\"),
            0...0x1f, 0x7f => try out.print(arena, "\\u{X:0>4}", .{ch}),
            else => try out.append(arena, ch),
        };
        try out.append(arena, '"');
    }
    return out.items;
}

fn insert(arena: std.mem.Allocator, text: []const u8, at: usize, sub: []const u8, literal: []const u8, at_start: bool) error{OutOfMemory}![]u8 {
    if (at_start) return std.fmt.allocPrint(arena, "{s} = {s}\n{s}", .{ sub, literal, text });
    return std.fmt.allocPrint(arena, "{s}\n{s} = {s}{s}", .{ text[0..at], sub, literal, text[at..] });
}

const t = std.testing;

test "replace keeps comments and other lines" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const text = "# top\n[host]\nmemory = \"6GiB\"   # budget\ncpu = 3.0\n";
    const doc = try toml.parse(a, text, &d);
    const out = try setValue(a, text, doc, "host.memory", "\"8GiB\"");
    try t.expectEqualStrings("# top\n[host]\nmemory = \"8GiB\"   # budget\ncpu = 3.0\n", out);
}

test "insert into existing table, after its last key" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const text = "[host]\ncpu = 3.0 # c\n\n# runtime next\n[runtime]\nmax_instances = 5\n";
    const doc = try toml.parse(a, text, &d);
    const out = try setValue(a, text, doc, "host.memory", "\"8GiB\"");
    try t.expectEqualStrings("[host]\ncpu = 3.0 # c\nmemory = \"8GiB\"\n\n# runtime next\n[runtime]\nmax_instances = 5\n", out);
}

test "append a missing table; empty file; no trailing newline" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const empty = try toml.parse(a, "", &d);
    try t.expectEqualStrings("[host]\nmemory = 1\n", try setValue(a, "", empty, "host.memory", "1"));
    const text = "[host]\ncpu = 3.0";
    const doc = try toml.parse(a, text, &d);
    try t.expectEqualStrings("[host]\ncpu = 3.0\n\n[runtime]\nmax_instances = 5\n", try setValue(a, text, doc, "runtime.max_instances", "5"));
    try t.expectEqualStrings("[host]\ncpu = 3.0\nswap = 1", try setValue(a, text, doc, "host.swap", "1"));
}

test "segments that are not bare keys are written quoted" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const empty = try toml.parse(a, "", &d);
    const out = try setValue(a, "", empty, "providers.fix]\"\\ x.upstream", "1");
    try t.expectEqualStrings("[providers.\"fix]\\\"\\\\ x\"]\nupstream = 1\n", out);
    const back = try toml.parse(a, out, &d);
    try t.expectEqual(@as(i64, 1), back.find("providers.fix]\"\\ x.upstream").?.value.int);
}

test "multi-line array value is replaced whole" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const text = "[providers.t]\nextra_calls = [\n  \"POST /a\",\n  \"POST /b\",\n] # run\npreset = \"local\"\n";
    const doc = try toml.parse(a, text, &d);
    const out = try setValue(a, text, doc, "providers.t.extra_calls", "[\"POST /c\"]");
    try t.expectEqualStrings("[providers.t]\nextra_calls = [\"POST /c\"] # run\npreset = \"local\"\n", out);
}

test "a table made only by a sub-table header gets its own [header]" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const text = "[host.future]\nx = 1\n";
    const doc = try toml.parse(a, text, &d);
    try t.expectEqual(toml.TableKind.implicit, doc.tableKind("host").?);
    const out = try setValue(a, text, doc, "host.cpu", "2.0");
    try t.expectEqualStrings("[host.future]\nx = 1\n\n[host]\ncpu = 2.0\n", out);
    const back = try toml.parse(a, out, &d);
    try t.expectEqual(@as(f64, 2.0), back.find("host.cpu").?.value.float);
    try t.expectEqual(@as(i64, 1), back.find("host.future.x").?.value.int);
}

test "keys are never added inside an inline table" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const text = "host = { cpu = 2.0, sub.x = 1 }\n";
    const doc = try toml.parse(a, text, &d);
    try t.expectEqualStrings("host = { cpu = 3.0, sub.x = 1 }\n", try setValue(a, text, doc, "host.cpu", "3.0"));
    try t.expectError(error.InlineTable, setValue(a, text, doc, "host.memory", "1"));
    try t.expectError(error.InlineTable, setValue(a, text, doc, "host.sub.y", "1"));
}
