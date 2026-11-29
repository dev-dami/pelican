//! Glob match for topics and instance names: `*` matches any run of bytes
//! (dots included), `?` matches one byte. No classes, no escapes.
const std = @import("std");

pub fn match(pattern: []const u8, s: []const u8) bool {
    var p: usize = 0;
    var i: usize = 0;
    var star: ?usize = null;
    var star_i: usize = 0;
    while (i < s.len) {
        if (p < pattern.len and (pattern[p] == '?' or pattern[p] == s[i])) {
            p += 1;
            i += 1;
        } else if (p < pattern.len and pattern[p] == '*') {
            star = p;
            star_i = i;
            p += 1;
        } else if (star) |sp| {
            p = sp + 1;
            star_i += 1;
            i = star_i;
        } else return false;
    }
    while (p < pattern.len and pattern[p] == '*') p += 1;
    return p == pattern.len;
}

/// True if any pattern in `list` matches `s`.
pub fn any(list: []const []const u8, s: []const u8) bool {
    for (list) |pat| if (match(pat, s)) return true;
    return false;
}

test "glob" {
    const t = std.testing;
    try t.expect(match("*", "anything.at.all"));
    try t.expect(match("github.*", "github.pull_request.opened"));
    try t.expect(!match("github.*", "gitlab.push"));
    try t.expect(match("review-*", "review-agent"));
    try t.expect(match("a?c", "abc"));
    try t.expect(!match("a?c", "ac"));
    try t.expect(match("*.failed", "review.failed"));
    try t.expect(match("exact", "exact"));
    try t.expect(!match("exact", "exactly"));
    try t.expect(match("", ""));
    try t.expect(!match("", "x"));
}
