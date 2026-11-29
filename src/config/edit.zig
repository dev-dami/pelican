//! In-place text edit for `config set`: replace one value, or insert the key
//! into its table, or append the table. Everything else (comments, order,
//! blank lines, other values) is kept byte for byte.
const std = @import("std");
const toml = @import("toml.zig");

/// `literal` is the TOML text for the value, e.g. "\"6GiB\"".
pub fn setValue(arena: std.mem.Allocator, text: []const u8, doc: toml.Doc, key: []const u8, literal: []const u8) error{OutOfMemory}![]u8 {
    if (doc.find(key)) |e| {
        return std.mem.concat(arena, u8, &.{ text[0..e.value_start], literal, text[e.value_end..] });
    }
    const dot = std.mem.lastIndexOfScalar(u8, key, '.') orelse {
        // A root-level key: insert at the end of the root table.
        const at = doc.tables[0].end;
        return insert(arena, text, at, key, literal, at == 0);
    };
    const table = key[0..dot];
    const sub = key[dot + 1 ..];
    if (doc.findTable(table)) |tb| return insert(arena, text, tb.end, sub, literal, false);
    const sep: []const u8 = if (text.len == 0) "" else if (text[text.len - 1] == '\n') "\n" else "\n\n";
    return std.fmt.allocPrint(arena, "{s}{s}[{s}]\n{s} = {s}\n", .{ text, sep, table, sub, literal });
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

test "multi-line array value is replaced whole" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var d: toml.Diag = .{};
    const text = "[actions.t]\ncommand = [\n  \"make\",\n  \"test\",\n] # run\non = \"x\"\n";
    const doc = try toml.parse(a, text, &d);
    const out = try setValue(a, text, doc, "actions.t.command", "[\"true\"]");
    try t.expectEqualStrings("[actions.t]\ncommand = [\"true\"] # run\non = \"x\"\n", out);
}
