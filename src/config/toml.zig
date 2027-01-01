//! Strict TOML subset, no dependencies. Supports:
//!   comments, [table] and [a.b] headers, bare/quoted/dotted keys,
//!   basic "..." (with escapes) and literal '...' strings, decimal/hex/oct/bin
//!   integers, floats (incl. inf/nan), booleans, arrays of strings (may span
//!   lines, trailing comma allowed), inline tables (TOML 1.0: one line, no
//!   trailing comma, closed to later headers and dotted keys).
//! Rejects with line:col: invalid UTF-8, arrays of tables, multi-line strings,
//! dates, mixed or non-string arrays, duplicate keys/tables, bare words,
//! empty ("") key segments.
//! Every entry keeps its byte span so `config set` can rewrite one value in
//! place and leave the rest of the file (comments, order) untouched.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Value = union(enum) {
    string: []const u8,
    int: i64,
    float: f64,
    boolean: bool,
    string_array: []const []const u8,
};

pub const Entry = struct {
    /// Full dotted path: table path + key path, e.g. "scheduler.cooldown".
    path: []const u8,
    value: Value,
    /// Position of the key.
    line: u32,
    col: u32,
    /// Byte span of the value in the source text.
    value_start: usize,
    value_end: usize,
};

pub const Table = struct {
    /// "" for the implicit root table.
    path: []const u8,
    line: u32,
    /// Offset of the end of the last line that belongs to this table (the
    /// '\n' position, or text.len). New keys are inserted here.
    end: usize,
};

/// How a table path came to exist (TOML 1.0 redefinition rules).
/// header: [x] itself. implicit: a prefix of a header ([x.y] makes x), may
/// be defined by a header later. dotted: made by a dotted key (a.b = 1
/// makes a); closed to headers. inline: `x = { ... }`; closed to everything.
pub const TableKind = enum { header, implicit, dotted, @"inline" };

pub const Doc = struct {
    entries: []const Entry,
    /// Tables opened by a [header], plus the root table at index 0.
    tables: []const Table,
    entry_index: std.StringHashMapUnmanaged(usize) = .empty,
    table_index: std.StringHashMapUnmanaged(usize) = .empty,
    kinds: std.StringHashMapUnmanaged(TableKind) = .empty,

    pub fn find(d: Doc, path: []const u8) ?*const Entry {
        return &d.entries[d.entry_index.get(path) orelse return null];
    }

    pub fn findTable(d: Doc, path: []const u8) ?*const Table {
        return &d.tables[d.table_index.get(path) orelse return null];
    }

    /// How table `path` was defined, or null if it is not a table.
    pub fn tableKind(d: Doc, path: []const u8) ?TableKind {
        return d.kinds.get(path);
    }
};

/// Where and why parsing failed. `msg` lives in the arena.
pub const Diag = struct {
    line: u32 = 0,
    col: u32 = 0,
    msg: []const u8 = "",
};

pub const Error = error{ OutOfMemory, InvalidConfig };

/// Limits that keep key handling linear: parts per full path (table path +
/// key path) and bytes per part.
pub const max_key_depth = 16;
pub const max_key_len = 256;

fn depth(path: []const u8) usize {
    return if (path.len == 0) 0 else std.mem.count(u8, path, ".") + 1;
}

pub fn parse(arena: Allocator, text: []const u8, diag: *Diag) Error!Doc {
    var p: Parser = .{ .arena = arena, .text = text, .diag = diag };
    if (!std.unicode.utf8ValidateSlice(text)) {
        const bad = firstInvalidUtf8(text);
        const ls = if (std.mem.lastIndexOfScalar(u8, text[0..bad], '\n')) |n| n + 1 else 0;
        const line: u32 = @intCast(std.mem.count(u8, text[0..bad], "\n") + 1);
        return p.failAt(line, @intCast(bad - ls + 1), "invalid UTF-8 (byte 0x{X:0>2}); the file must be UTF-8 text", .{text[bad]});
    }
    return p.run();
}

/// Offset of the first byte that does not start a valid UTF-8 sequence.
fn firstInvalidUtf8(text: []const u8) usize {
    var i: usize = 0;
    while (i < text.len) {
        const n = std.unicode.utf8ByteSequenceLength(text[i]) catch return i;
        if (i + n > text.len) return i;
        _ = std.unicode.utf8Decode(text[i .. i + n]) catch return i;
        i += n;
    }
    return text.len;
}

const Parser = struct {
    arena: Allocator,
    text: []const u8,
    diag: *Diag,
    i: usize = 0,
    line: u32 = 1,
    line_start: usize = 0,
    entries: std.ArrayList(Entry) = .empty,
    tables: std.ArrayList(Table) = .empty,
    /// Full path -> index in `entries`.
    values: std.StringHashMapUnmanaged(usize) = .empty,
    table_index: std.StringHashMapUnmanaged(usize) = .empty,
    /// How each table path was made (TOML 1.0 redefinition rules).
    kinds: std.StringHashMapUnmanaged(TableKind) = .empty,
    /// > 0 while parsing an inline table: its values (arrays too) must stay
    /// on one line, or an in-place edit of the table could eat a comment.
    inline_depth: u32 = 0,

    fn col(p: *const Parser) u32 {
        return @intCast(p.i - p.line_start + 1);
    }

    fn fail(p: *Parser, comptime fmt: []const u8, args: anytype) Error {
        return p.failAt(p.line, p.col(), fmt, args);
    }

    fn failAt(p: *Parser, line: u32, c: u32, comptime fmt: []const u8, args: anytype) Error {
        p.diag.* = .{ .line = line, .col = c, .msg = try std.fmt.allocPrint(p.arena, fmt, args) };
        return error.InvalidConfig;
    }

    fn peek(p: *const Parser) ?u8 {
        return if (p.i < p.text.len) p.text[p.i] else null;
    }

    fn at(p: *const Parser, s: []const u8) bool {
        return std.mem.startsWith(u8, p.text[p.i..], s);
    }

    fn skipWs(p: *Parser) void {
        while (p.peek()) |c| {
            if (c != ' ' and c != '\t') break;
            p.i += 1;
        }
    }

    fn skipComment(p: *Parser) Error!void {
        if (p.peek() != '#') return;
        while (p.peek()) |c| {
            if (c == '\n' or c == '\r') break;
            if (c < 0x20 and c != '\t' or c == 0x7f) return p.fail("control character in comment", .{});
            p.i += 1;
        }
    }

    /// At '\n' or "\r\n": consume and return true. At lone '\r': error.
    fn newline(p: *Parser) Error!bool {
        const c = p.peek() orelse return false;
        if (c == '\r') {
            if (p.i + 1 < p.text.len and p.text[p.i + 1] == '\n') p.i += 1 else return p.fail("bare carriage return", .{});
        } else if (c != '\n') return false;
        p.i += 1;
        p.line += 1;
        p.line_start = p.i;
        return true;
    }

    /// After a header or value: only whitespace and a comment may follow.
    fn endOfLine(p: *Parser, what: []const u8) Error!void {
        p.skipWs();
        try p.skipComment();
        if (p.peek() == null) return;
        if (!try p.newline()) return p.fail("unexpected '{c}' after {s}; expected end of line", .{ p.peek().?, what });
    }

    /// Offset of the end of the line that was just finished.
    fn prevLineEnd(p: *const Parser) usize {
        if (p.i == p.text.len and (p.text.len == 0 or p.text[p.text.len - 1] != '\n')) return p.text.len;
        var e = p.i - 1; // the '\n'
        if (e > 0 and p.text[e - 1] == '\r') e -= 1;
        return e;
    }

    fn run(p: *Parser) Error!Doc {
        if (p.at("\xEF\xBB\xBF")) {
            p.i = 3;
            p.line_start = 3;
        }
        try p.tables.append(p.arena, .{ .path = "", .line = 1, .end = 0 });
        try p.table_index.put(p.arena, "", 0);
        try p.kinds.put(p.arena, "", .header);
        var cur: []const u8 = "";
        while (true) {
            p.skipWs();
            try p.skipComment();
            const c = p.peek() orelse break;
            if (try p.newline()) continue;
            if (c == '[') {
                const hl = p.line;
                const hc = p.col();
                p.i += 1;
                if (p.peek() == '[') return p.fail("arrays of tables ([[...]]) are not supported", .{});
                p.skipWs();
                const path = try p.keyPath();
                p.skipWs();
                if (p.peek() != ']') return p.fail("expected ']' to close table header", .{});
                p.i += 1;
                try p.endOfLine("table header");
                if (p.values.contains(path)) return p.failAt(hl, hc, "table [{s}] redefines a key", .{path});
                if (p.kinds.get(path)) |k| switch (k) {
                    .header => return p.failAt(hl, hc, "duplicate table [{s}]", .{path}),
                    .dotted => return p.failAt(hl, hc, "table [{s}] is already defined by dotted keys", .{path}),
                    .@"inline" => return p.failAt(hl, hc, "table [{s}] is an inline table and cannot be extended", .{path}),
                    .implicit => {}, // a super-table defined after its sub-table: allowed
                };
                try p.definePrefixes(path, 0, .implicit, hl, hc);
                try p.kinds.put(p.arena, path, .header);
                try p.table_index.put(p.arena, path, p.tables.items.len);
                try p.tables.append(p.arena, .{ .path = path, .line = hl, .end = p.prevLineEnd() });
                cur = path;
                continue;
            }
            const kl = p.line;
            const kc = p.col();
            const key = try p.keyPath();
            p.skipWs();
            if (p.peek() != '=') return p.fail("expected '=' after key '{s}'", .{key});
            p.i += 1;
            p.skipWs();
            if (depth(cur) + depth(key) > max_key_depth) return p.failAt(kl, kc, "key has more than {d} parts including its table [{s}]", .{ max_key_depth, cur });
            const full = if (cur.len == 0) key else try std.fmt.allocPrint(p.arena, "{s}.{s}", .{ cur, key });
            try p.keyValue(full, if (cur.len == 0) 0 else cur.len + 1, kl, kc);
            try p.endOfLine("value");
            p.tables.items[p.tables.items.len - 1].end = p.prevLineEnd();
        }
        return .{
            .entries = p.entries.items,
            .tables = p.tables.items,
            .entry_index = p.values,
            .table_index = p.table_index,
            .kinds = p.kinds,
        };
    }

    /// Define `full` (key at kl:kc; its own table's prefixes end before byte
    /// `from`) and parse its value, which may be an inline table.
    fn keyValue(p: *Parser, full: []const u8, from: usize, kl: u32, kc: u32) Error!void {
        if (p.values.contains(full)) return p.failAt(kl, kc, "duplicate key '{s}'", .{full});
        if (p.kinds.contains(full)) return p.failAt(kl, kc, "key '{s}' redefines a table", .{full});
        try p.definePrefixes(full, from, .dotted, kl, kc);
        if (p.peek() == '{') {
            try p.kinds.put(p.arena, full, .@"inline");
            return p.inlineTable(full);
        }
        const vs = p.i;
        const v = try p.value();
        const ve = p.i;
        try p.values.put(p.arena, full, p.entries.items.len);
        try p.entries.append(p.arena, .{ .path = full, .value = v, .line = kl, .col = kc, .value_start = vs, .value_end = ve });
    }

    /// `{ k = v, a.b = w }` on one line, no trailing comma. Its keys become
    /// entries under `base`; `base` is already marked inline, which closes
    /// it (and everything under it) to later headers and dotted keys.
    fn inlineTable(p: *Parser, base: []const u8) Error!void {
        const ol = p.line;
        const oc = p.col();
        p.i += 1;
        p.inline_depth += 1;
        defer p.inline_depth -= 1;
        p.skipWs();
        if (p.peek() == '}') {
            p.i += 1;
            return;
        }
        while (true) {
            p.skipWs();
            const c = p.peek() orelse return p.failAt(ol, oc, "unterminated inline table", .{});
            switch (c) {
                '}' => return p.fail("trailing comma in inline table", .{}),
                '\n', '\r' => return p.fail("newline in inline table; it must stay on one line", .{}),
                '#' => return p.fail("comment in inline table; it must stay on one line", .{}),
                else => {},
            }
            const kl = p.line;
            const kc = p.col();
            const key = try p.keyPath();
            p.skipWs();
            if (p.peek() != '=') return p.fail("expected '=' after key '{s}'", .{key});
            p.i += 1;
            p.skipWs();
            if (depth(base) + depth(key) > max_key_depth) return p.failAt(kl, kc, "key has more than {d} parts including its table [{s}]", .{ max_key_depth, base });
            const full = try std.fmt.allocPrint(p.arena, "{s}.{s}", .{ base, key });
            try p.keyValue(full, base.len + 1, kl, kc);
            p.skipWs();
            const d = p.peek() orelse return p.failAt(ol, oc, "unterminated inline table", .{});
            switch (d) {
                '}' => {
                    p.i += 1;
                    return;
                },
                ',' => p.i += 1,
                '\n', '\r' => return p.fail("newline in inline table; it must stay on one line", .{}),
                else => return p.fail("expected ',' or '}}' in inline table", .{}),
            }
        }
    }

    /// Walk the proper prefixes of `path` (tables it lives in), from byte
    /// `from` on (the current header's own prefixes were checked by the
    /// header). None may be a value. Dotted keys (as=.dotted) may not pass
    /// through a table made by a header; a header (as=.implicit) may pass
    /// through a dotted table to add a sub-table ([fruit.apple.texture]
    /// after apple.color = ...). New prefixes get kind `as`.
    fn definePrefixes(p: *Parser, path: []const u8, from: usize, as: TableKind, l: u32, c: u32) Error!void {
        var idx = from;
        while (std.mem.indexOfScalarPos(u8, path, idx, '.')) |dot| : (idx = dot + 1) {
            const pre = path[0..dot];
            if (p.values.contains(pre)) return p.failAt(l, c, "'{s}' is a value, not a table", .{pre});
            const gop = try p.kinds.getOrPut(p.arena, pre);
            if (!gop.found_existing) {
                gop.value_ptr.* = as;
                continue;
            }
            if (gop.value_ptr.* == .@"inline")
                return p.failAt(l, c, "table [{s}] is an inline table and cannot be extended", .{pre});
            if (as == .dotted and gop.value_ptr.* != .dotted)
                return p.failAt(l, c, "cannot add to table [{s}] with dotted keys: it is defined by a [header]", .{pre});
        }
    }

    /// Parse `seg ( '.' seg )*` and join the segments with '.'. Segments may
    /// not be empty or contain '.', so the joined path is unambiguous.
    fn keyPath(p: *Parser) Error![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        var nseg: usize = 0;
        while (true) {
            const sc = p.col();
            if (nseg == max_key_depth) return p.fail("key has more than {d} parts", .{max_key_depth});
            const seg = try p.keySeg();
            if (seg.len == 0) return p.failAt(p.line, sc, "empty key (\"\") is not supported", .{});
            if (seg.len > max_key_len) return p.failAt(p.line, sc, "key part longer than {d} bytes", .{max_key_len});
            if (std.mem.indexOfScalar(u8, seg, '.') != null) return p.fail("keys containing '.' are not supported", .{});
            if (nseg > 0) try out.append(p.arena, '.');
            try out.appendSlice(p.arena, seg);
            nseg += 1;
            p.skipWs();
            if (p.peek() != '.') break;
            p.i += 1;
            p.skipWs();
        }
        return out.items;
    }

    fn keySeg(p: *Parser) Error![]const u8 {
        const c = p.peek() orelse return p.fail("expected a key", .{});
        if (c == '"') return p.basicString();
        if (c == '\'') return p.literalString();
        const s = p.i;
        while (p.peek()) |ch| {
            if (!(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-')) break;
            p.i += 1;
        }
        if (p.i == s) return p.fail("expected a key, found '{c}'", .{c});
        return p.text[s..p.i];
    }

    fn value(p: *Parser) Error!Value {
        const c = p.peek() orelse return p.fail("expected a value", .{});
        switch (c) {
            '"' => return .{ .string = try p.basicString() },
            '\'' => return .{ .string = try p.literalString() },
            '[' => return p.array(),
            '{' => return p.fail("inline tables are not supported", .{}),
            '\n', '\r', '#' => return p.fail("expected a value", .{}),
            else => {},
        }
        if (std.ascii.isDigit(c) or c == '+' or c == '-' or p.at("inf") or p.at("nan")) return p.number();
        if (p.at("true") and p.delimAfter(4)) {
            p.i += 4;
            return .{ .boolean = true };
        }
        if (p.at("false") and p.delimAfter(5)) {
            p.i += 5;
            return .{ .boolean = false };
        }
        const s = p.i;
        var e = s;
        while (e < p.text.len and (std.ascii.isAlphanumeric(p.text[e]) or p.text[e] == '_' or p.text[e] == '-')) e += 1;
        if (e > s) return p.fail("bare word '{s}': strings must be quoted, e.g. \"{s}\"", .{ p.text[s..e], p.text[s..e] });
        return p.fail("expected a value, found '{c}'", .{c});
    }

    fn delimAfter(p: *const Parser, n: usize) bool {
        if (p.i + n >= p.text.len) return true;
        const ch = p.text[p.i + n];
        return !(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-');
    }

    fn array(p: *Parser) Error!Value {
        const open_l = p.line;
        const open_c = p.col();
        p.i += 1;
        var items: std.ArrayList([]const u8) = .empty;
        while (true) {
            try p.arrayGap();
            const c = p.peek() orelse return p.failAt(open_l, open_c, "unterminated array", .{});
            if (c == ']') break;
            if (c == '"') {
                try items.append(p.arena, try p.basicString());
            } else if (c == '\'') {
                try items.append(p.arena, try p.literalString());
            } else if (std.ascii.isDigit(c)) {
                // Integers are kept as their decimal text (ports = [443, 80]);
                // the consumer parses them.
                const s0 = p.i;
                while (p.i < p.text.len and std.ascii.isDigit(p.text[p.i])) p.i += 1;
                if (p.i - s0 > 18) return p.fail("integer in array too long", .{});
                try items.append(p.arena, p.text[s0..p.i]);
            } else return p.fail("only arrays of strings (or non-negative integers) are supported", .{});
            try p.arrayGap();
            const d = p.peek() orelse return p.failAt(open_l, open_c, "unterminated array", .{});
            if (d == ',') {
                p.i += 1;
                continue;
            }
            if (d == ']') break;
            return p.fail("expected ',' or ']' in array", .{});
        }
        p.i += 1;
        return .{ .string_array = items.items };
    }

    fn arrayGap(p: *Parser) Error!void {
        while (true) {
            p.skipWs();
            if (p.inline_depth > 0) switch (p.peek() orelse return) {
                '\n', '\r' => return p.fail("newline in an array inside an inline table; it must stay on one line", .{}),
                '#' => return p.fail("comment in an array inside an inline table; it must stay on one line", .{}),
                else => return,
            };
            try p.skipComment();
            if (!try p.newline()) return;
        }
    }

    fn basicString(p: *Parser) Error![]const u8 {
        if (p.at("\"\"\"")) return p.fail("multi-line strings are not supported", .{});
        const sl = p.line;
        const sc = p.col();
        p.i += 1;
        var out: std.ArrayList(u8) = .empty;
        while (true) {
            const c = p.peek() orelse return p.failAt(sl, sc, "unterminated string", .{});
            if (c == '"') {
                p.i += 1;
                return out.items;
            }
            if (c == '\n' or c == '\r') return p.failAt(sl, sc, "unterminated string", .{});
            if ((c < 0x20 and c != '\t') or c == 0x7f) return p.fail("control character in string; use an escape", .{});
            if (c != '\\') {
                try out.append(p.arena, c);
                p.i += 1;
                continue;
            }
            p.i += 1;
            const e = p.peek() orelse return p.failAt(sl, sc, "unterminated string", .{});
            switch (e) {
                'b' => try out.append(p.arena, 0x08),
                't' => try out.append(p.arena, '\t'),
                'n' => try out.append(p.arena, '\n'),
                'f' => try out.append(p.arena, 0x0c),
                'r' => try out.append(p.arena, '\r'),
                'e' => try out.append(p.arena, 0x1b),
                '"' => try out.append(p.arena, '"'),
                '\\' => try out.append(p.arena, '\\'),
                'u', 'U' => {
                    const n: usize = if (e == 'u') 4 else 8;
                    if (p.i + 1 + n > p.text.len) return p.fail("short unicode escape", .{});
                    const hex = p.text[p.i + 1 .. p.i + 1 + n];
                    // Exactly n ASCII hex digits: parseInt alone would take '_' and '+'.
                    for (hex) |h| if (!std.ascii.isHex(h)) return p.fail("invalid unicode escape '\\{c}{s}': need exactly {d} hex digits", .{ e, hex, n });
                    const cp = std.fmt.parseInt(u21, hex, 16) catch return p.fail("invalid unicode escape '\\{c}{s}'", .{ e, hex });
                    var buf: [4]u8 = undefined;
                    const len = std.unicode.utf8Encode(cp, &buf) catch return p.fail("invalid unicode scalar U+{X}", .{cp});
                    try out.appendSlice(p.arena, buf[0..len]);
                    p.i += n;
                },
                else => return p.fail("invalid escape '\\{c}'", .{e}),
            }
            p.i += 1;
        }
    }

    fn literalString(p: *Parser) Error![]const u8 {
        if (p.at("'''")) return p.fail("multi-line strings are not supported", .{});
        const sl = p.line;
        const sc = p.col();
        p.i += 1;
        const s = p.i;
        while (true) {
            const c = p.peek() orelse return p.failAt(sl, sc, "unterminated string", .{});
            if (c == '\'') break;
            if (c == '\n' or c == '\r') return p.failAt(sl, sc, "unterminated string", .{});
            if ((c < 0x20 and c != '\t') or c == 0x7f) return p.fail("control character in string", .{});
            p.i += 1;
        }
        const v = p.text[s..p.i];
        p.i += 1;
        return v;
    }

    fn number(p: *Parser) Error!Value {
        const l = p.line;
        const c0 = p.col();
        const s = p.i;
        while (p.peek()) |ch| {
            if (!(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '+' or ch == '-' or ch == '.' or ch == ':')) break;
            p.i += 1;
        }
        const tok = p.text[s..p.i];
        return classifyNumber(p.arena, tok) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Invalid => p.failAt(l, c0, "invalid number '{s}'", .{tok}),
        };
    }
};

fn classifyNumber(arena: Allocator, tok: []const u8) error{ OutOfMemory, Invalid }!Value {
    var body = tok;
    var neg = false;
    var signed = false;
    if (body.len > 0 and (body[0] == '+' or body[0] == '-')) {
        neg = body[0] == '-';
        signed = true;
        body = body[1..];
    }
    if (std.mem.eql(u8, body, "inf")) return .{ .float = if (neg) -std.math.inf(f64) else std.math.inf(f64) };
    if (std.mem.eql(u8, body, "nan")) return .{ .float = std.math.nan(f64) };
    if (body.len == 0) return error.Invalid;

    // Prefixed integers: 0x / 0o / 0b, no sign allowed.
    if (body.len > 2 and body[0] == '0' and (body[1] == 'x' or body[1] == 'o' or body[1] == 'b')) {
        if (signed) return error.Invalid;
        const base: u8 = switch (body[1]) {
            'x' => 16,
            'o' => 8,
            else => 2,
        };
        const digits = try stripUnderscores(arena, body[2..], base);
        const v = std.fmt.parseInt(i64, digits, base) catch return error.Invalid;
        return .{ .int = v };
    }

    const is_float = std.mem.indexOfAny(u8, body, ".eE") != null;
    if (!is_float) {
        const digits = try stripUnderscores(arena, body, 10);
        if (digits.len > 1 and digits[0] == '0') return error.Invalid; // leading zeros
        const mag = std.fmt.parseInt(u64, digits, 10) catch return error.Invalid;
        if (neg) {
            if (mag > @as(u64, std.math.maxInt(i64)) + 1) return error.Invalid;
            return .{ .int = @intCast(-@as(i128, mag)) };
        }
        return .{ .int = std.math.cast(i64, mag) orelse return error.Invalid };
    }

    // Float: int part [ '.' frac ] [ e [sign] exp ], digits on both sides of '.'.
    var exp_at: ?usize = null;
    for (body, 0..) |ch, idx| if (ch == 'e' or ch == 'E') {
        exp_at = idx;
        break;
    };
    const mant = body[0 .. exp_at orelse body.len];
    if (std.mem.indexOfScalar(u8, mant, '.')) |dot| {
        const ip = mant[0..dot];
        const fp = mant[dot + 1 ..];
        if (ip.len == 0 or fp.len == 0) return error.Invalid;
        _ = try stripUnderscores(arena, ip, 10);
        _ = try stripUnderscores(arena, fp, 10);
        if (ip.len > 1 and ip[0] == '0') return error.Invalid;
    } else {
        _ = try stripUnderscores(arena, mant, 10);
        if (mant.len > 1 and mant[0] == '0') return error.Invalid;
    }
    if (exp_at) |ea| {
        var ex = body[ea + 1 ..];
        if (ex.len > 0 and (ex[0] == '+' or ex[0] == '-')) ex = ex[1..];
        _ = try stripUnderscores(arena, ex, 10);
    }
    const clean = try stripUnderscores(arena, body, 0);
    const v = std.fmt.parseFloat(f64, clean) catch return error.Invalid;
    return .{ .float = if (neg) -v else v };
}

/// Remove '_' that sits between two digits of `base`; any other '_' is
/// invalid. base 0 = just strip (already validated).
fn stripUnderscores(arena: Allocator, s: []const u8, base: u8) error{ OutOfMemory, Invalid }![]const u8 {
    if (base != 0 and s.len == 0) return error.Invalid;
    var out = try arena.alloc(u8, s.len);
    var n: usize = 0;
    for (s, 0..) |ch, idx| {
        if (ch == '_') {
            if (base != 0) {
                if (idx == 0 or idx + 1 == s.len) return error.Invalid;
                if (!isDigit(s[idx - 1], base) or !isDigit(s[idx + 1], base)) return error.Invalid;
            }
            continue;
        }
        if (base != 0 and !isDigit(ch, base)) return error.Invalid;
        out[n] = ch;
        n += 1;
    }
    return out[0..n];
}

fn isDigit(ch: u8, base: u8) bool {
    const v = std.fmt.charToDigit(ch, 36) catch return false;
    return v < base;
}

// ---------------------------------------------------------------- tests

const t = std.testing;

fn parseOk(arena: Allocator, text: []const u8) !Doc {
    var d: Diag = .{};
    return parse(arena, text, &d) catch |e| {
        std.debug.print("unexpected error {d}:{d}: {s}\n", .{ d.line, d.col, d.msg });
        return e;
    };
}

fn expectFail(text: []const u8, line: u32, c: u32, needle: []const u8) !void {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    var d: Diag = .{};
    try t.expectError(error.InvalidConfig, parse(a.allocator(), text, &d));
    if (d.line != line or d.col != c or std.mem.indexOf(u8, d.msg, needle) == null) {
        std.debug.print("want {d}:{d} '{s}', got {d}:{d} '{s}'\n", .{ line, c, needle, d.line, d.col, d.msg });
        return error.TestUnexpectedResult;
    }
}

test "values of every supported type" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const doc = try parseOk(a.allocator(),
        \\# top comment
        \\title = "a \"q\" \u00e9\t"   # trailing
        \\lit = 'C:\path'
        \\[host]
        \\i = -1_000
        \\h = 0xff
        \\f = 3.0
        \\e = 1e3
        \\b = true
        \\n = false
        \\[a.b]
        \\arr = [ "x", 'y', # c
        \\  "z", ]
        \\empty = []
        \\dot.ted = 1
    );
    try t.expectEqualStrings("a \"q\" \u{e9}\t", doc.find("title").?.value.string);
    try t.expectEqualStrings("C:\\path", doc.find("lit").?.value.string);
    try t.expectEqual(@as(i64, -1000), doc.find("host.i").?.value.int);
    try t.expectEqual(@as(i64, 255), doc.find("host.h").?.value.int);
    try t.expectEqual(@as(f64, 3.0), doc.find("host.f").?.value.float);
    try t.expectEqual(@as(f64, 1000), doc.find("host.e").?.value.float);
    try t.expect(doc.find("host.b").?.value.boolean);
    try t.expect(!doc.find("host.n").?.value.boolean);
    const arr = doc.find("a.b.arr").?.value.string_array;
    try t.expectEqual(@as(usize, 3), arr.len);
    try t.expectEqualStrings("z", arr[2]);
    try t.expectEqual(@as(usize, 0), doc.find("a.b.empty").?.value.string_array.len);
    try t.expectEqual(@as(i64, 1), doc.find("a.b.dot.ted").?.value.int);
    try t.expect(doc.findTable("a.b") != null);
}

test "crlf, bom, no trailing newline, empty input" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const doc = try parseOk(a.allocator(), "\xEF\xBB\xBF[x]\r\nk = 1\r\nj = 'v'");
    try t.expectEqual(@as(i64, 1), doc.find("x.k").?.value.int);
    try t.expectEqualStrings("v", doc.find("x.j").?.value.string);
    const e = try parseOk(a.allocator(), "");
    try t.expectEqual(@as(usize, 0), e.entries.len);
}

test "spans and table ends" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const text = "[host]\nmemory = \"6GiB\" # c\n\n[runtime]\n";
    const doc = try parseOk(a.allocator(), text);
    const e = doc.find("host.memory").?;
    try t.expectEqualStrings("\"6GiB\"", text[e.value_start..e.value_end]);
    try t.expectEqual(@as(usize, std.mem.indexOf(u8, text, " # c").? + 4), doc.findTable("host").?.end);
}

test "errors carry line:col" {
    try expectFail("a = 1\na = 2\n", 2, 1, "duplicate key 'a'");
    try expectFail("[x]\n[x]\n", 2, 1, "duplicate table");
    try expectFail("k = deny\n", 1, 5, "strings must be quoted");
    try expectFail("k = \"open\n", 1, 5, "unterminated string");
    try expectFail("[[x]]\n", 1, 2, "arrays of tables");
    try expectFail("k = [true]\n", 1, 6, "only arrays of strings");
    try expectFail("k = [\"a\" \"b\"]\n", 1, 10, "expected ',' or ']'");
    try expectFail("k = [\"a\"\n", 1, 5, "unterminated array");
    try expectFail("k = [\"a\",\n", 1, 5, "unterminated array");
    try expectFail("k = 1 2\n", 1, 7, "expected end of line");
    try expectFail("k = 01\n", 1, 5, "invalid number");
    try expectFail("k = 1__0\n", 1, 5, "invalid number");
    try expectFail("k = 1.\n", 1, 5, "invalid number");
    try expectFail("k = 1979-05-27\n", 1, 5, "invalid number");
    try expectFail("k = 99999999999999999999\n", 1, 5, "invalid number");
    try expectFail("k = \"\\q\"\n", 1, 7, "invalid escape");
    try expectFail("k = \"\"\"x\"\"\"\n", 1, 5, "multi-line");
    try expectFail("k =\n", 1, 4, "expected a value");
    try expectFail("k 1\n", 1, 3, "expected '='");
    try expectFail("[x\n", 1, 3, "expected ']'");
    try expectFail("a = 1\n[a]\n", 2, 1, "redefines a key");
    try expectFail("a = 1\n[a.b]\n", 2, 1, "is a value");
    try expectFail("k = 1\r", 1, 6, "carriage return");
    try expectFail("k = truex\n", 1, 5, "bare word");
    try expectFail("= 1\n", 1, 1, "expected a key");
}

test "input must be UTF-8; unicode escapes take exactly 4 or 8 hex digits" {
    try expectFail("a = 1\nk = \"x\xff\"\n", 2, 7, "invalid UTF-8");
    try expectFail("k = 'ok'\n# \xc3\n", 2, 3, "invalid UTF-8");
    try expectFail("\xed\xa0\x80 = 1\n", 1, 1, "invalid UTF-8"); // surrogate
    try expectFail("k = \"\\u00_e\"\n", 1, 7, "exactly 4 hex digits");
    try expectFail("k = \"\\u+0e9\"\n", 1, 7, "exactly 4 hex digits");
    try expectFail("k = \"\\U0000_0e9\"\n", 1, 7, "exactly 8 hex digits");
    try expectFail("k = \"\\u00e\"\n", 1, 7, "exactly 4 hex digits");
    try expectFail("k = \"\\uD800\"\n", 1, 7, "invalid unicode scalar");
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const doc = try parseOk(a.allocator(), "k = \"\\u00E9\\U0001F600\"\n\"\xc3\xa9\" = '\xe2\x82\xac'\n");
    try t.expectEqualStrings("\u{e9}\u{1F600}", doc.find("k").?.value.string);
    try t.expectEqualStrings("\u{20ac}", doc.find("\u{e9}").?.value.string);
}

test "inline tables: one line, no trailing comma, closed afterwards" {
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const text = "[ext]\nenv = { A = \"1\", b.c = 'x', n = { deep = true }, arr = [\"p\", \"q\"] } # c\nempty = {}\nafter = 2\n";
    const d = try parseOk(a, text);
    try t.expectEqualStrings("1", d.find("ext.env.A").?.value.string);
    try t.expectEqualStrings("x", d.find("ext.env.b.c").?.value.string);
    try t.expect(d.find("ext.env.n.deep").?.value.boolean);
    try t.expectEqual(@as(usize, 2), d.find("ext.env.arr").?.value.string_array.len);
    try t.expectEqual(@as(i64, 2), d.find("ext.after").?.value.int);
    try t.expectEqual(TableKind.@"inline", d.tableKind("ext.env").?);
    try t.expectEqual(TableKind.@"inline", d.tableKind("ext.empty").?);
    try t.expectEqual(TableKind.header, d.tableKind("ext").?);
    const e = d.find("ext.env.A").?;
    try t.expectEqualStrings("\"1\"", text[e.value_start..e.value_end]);
    _ = try parseOk(a, "k = {a=1,b=2}");

    try expectFail("k = { a = 1, }\n", 1, 14, "trailing comma");
    try expectFail("k = { a = 1,\n b = 2 }\n", 1, 13, "newline in inline table");
    try expectFail("k = { a = 1\n}\n", 1, 12, "newline in inline table");
    try expectFail("k = { a = 1", 1, 5, "unterminated inline table");
    try expectFail("k = { a = 1 b = 2 }\n", 1, 13, "expected ',' or '}'");
    try expectFail("k = { a = 1, a = 2 }\n", 1, 14, "duplicate key 'k.a'");
    try expectFail("k = { a = 1 }\n[k]\n", 2, 1, "inline table and cannot be extended");
    try expectFail("k = { a = 1 }\n[k.b]\n", 2, 1, "inline table and cannot be extended");
    try expectFail("k = { a = 1 }\nk.b = 2\n", 2, 1, "inline table and cannot be extended");
    try expectFail("k = { a.b = 1 }\n[k.a.c]\n", 2, 1, "inline table and cannot be extended");
    try expectFail("k = { b = { c = 1 }, b.d = 2 }\n", 1, 22, "inline table and cannot be extended");
    try expectFail("k = {}\nk = 1\n", 2, 1, "redefines a table");
    // Arrays inside an inline table stay on one line too (no newline, no comment).
    try expectFail("k = { a = [\"x\",\n \"y\"] }\n", 1, 16, "newline in an array inside an inline table");
    try expectFail("k = { a = [\"x\", # c\n \"y\"] }\n", 1, 17, "comment in an array inside an inline table");
    try expectFail("k = { a = [\n] }\n", 1, 12, "newline in an array inside an inline table");
    // Top-level arrays may still span lines with comments.
    const ml = try parseOk(a, "a = [\"x\", # c\n  \"y\",\n]\nk = { b = [\"p\", \"q\"] }\n");
    try t.expectEqual(@as(usize, 2), ml.find("a").?.value.string_array.len);
}

test "number edge cases" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const doc = try parseOk(a.allocator(), "a = +0\nb = -9223372036854775808\nc = 0b101\nd = 0o17\ne = -inf\nf = 6.02e+23\ng = 1_0.5_0\n");
    try t.expectEqual(@as(i64, 0), doc.find("a").?.value.int);
    try t.expectEqual(@as(i64, std.math.minInt(i64)), doc.find("b").?.value.int);
    try t.expectEqual(@as(i64, 5), doc.find("c").?.value.int);
    try t.expectEqual(@as(i64, 15), doc.find("d").?.value.int);
    try t.expect(std.math.isNegativeInf(doc.find("e").?.value.float));
    try t.expectEqual(@as(f64, 6.02e23), doc.find("f").?.value.float);
    try t.expectEqual(@as(f64, 10.5), doc.find("g").?.value.float);
}

test "empty key segments are rejected, never folded into another path" {
    try expectFail("\"\" . security.network = \"allow\"\n", 1, 1, "empty key");
    try expectFail("[security]\n'' . network = \"allow\"\n", 2, 1, "empty key");
    try expectFail("a.\"\" = 1\n", 1, 3, "empty key");
    try expectFail("[\"\"]\n", 1, 2, "empty key");
    try expectFail("[\"\".security]\nnetwork = \"allow\"\n", 1, 2, "empty key");
}

test "key depth and length are capped: a 100k-segment key fails fast" {
    const n = 100_000;
    const huge = try t.allocator.alloc(u8, n * 2 + 4);
    defer t.allocator.free(huge);
    for (0..n) |k| {
        huge[2 * k] = 'a';
        huge[2 * k + 1] = '.';
    }
    @memcpy(huge[2 * n - 1 ..][0..5], " = 1\n");
    const t0 = std.Io.Clock.awake.now(t.io).toNanoseconds();
    try expectFail(huge[0 .. 2 * n + 4], 1, 33, "more than 16 parts");
    try t.expect(std.Io.Clock.awake.now(t.io).toNanoseconds() - t0 < std.time.ns_per_s);
    // Header path + key path together count against the cap.
    try expectFail("[a.b.c.d.e.f.g.h]\ni.j.k.l.m.n.o.p.q = 1\n", 2, 1, "more than 16 parts");
    const long = "k" ** 300 ++ " = 1\n";
    try expectFail(long, 1, 1, "longer than 256");
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    _ = try parseOk(a.allocator(), "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p = 1\n");
}

test "TOML 1.0 table definition rules" {
    // A table made by dotted keys cannot be opened again with a header.
    try expectFail("host.cpu = 2\n[host]\n", 2, 1, "defined by dotted keys");
    try expectFail("[fruit]\napple.color = \"red\"\n[fruit.apple]\n", 3, 1, "defined by dotted keys");
    try expectFail("[fruit]\napple.taste.sweet = true\n[fruit.apple.taste]\n", 3, 1, "defined by dotted keys");
    // Dotted keys cannot add to a table that a header defined.
    try expectFail("[a.b]\nz = 1\n[a]\nb.y = 2\n", 4, 1, "defined by a [header]");
    try expectFail("[a.b.c]\nz = 9\n[a]\nb.c.t = 1\n", 4, 1, "defined by a [header]");
    // Still errors: duplicate headers, a header over a value, a value over a table.
    try expectFail("[a]\n[a]\n", 2, 1, "duplicate table");
    try expectFail("[a.b]\n[a]\n[a]\n", 3, 1, "duplicate table");
    try expectFail("a = 1\n[a]\n", 2, 1, "redefines a key");
    try expectFail("[a.b]\n[a]\nb = 1\n", 3, 1, "redefines a table");
    try expectFail("a.b = 1\na = 2\n", 2, 1, "redefines a table");
    try expectFail("a.b = 1\na.b.c = 2\n", 2, 1, "is a value");

    // Valid per TOML 1.0.
    var ar = std.heap.ArenaAllocator.init(t.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    // A super-table may be defined after its sub-table.
    _ = try parseOk(a, "[x.y.z]\nk = 1\n[x]\nm = 2\n");
    // Dotted keys may extend their own dotted table in the same section.
    const d = try parseOk(a, "[fruit]\napple.color = \"red\"\napple.taste.sweet = true\n[fruit.apple.texture]\nsmooth = true\n");
    try t.expect(d.find("fruit.apple.texture.smooth").?.value.boolean);
    _ = try parseOk(a, "a.b.c = 1\na.b.d = 2\na.e = 3\n");
    _ = try parseOk(a, "a.b = 1\n[a.c]\nd = 2\n");
}
