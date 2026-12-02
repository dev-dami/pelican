//! StorageBackend (card p6-store, ADR 0002 §9): where archives that leave
//! the instance's live trees go. Built-ins: `local` (a directory under the
//! data dir, the default) and `s3` (any S3-compatible endpoint).
//!
//! Five operations on whole objects: `put(key, fd, size)`, `get(key, fd)`,
//! `stat(key)`, `list(prefix, cursor)`, `delete(key)`. Keys:
//!   instances/<id>/checkpoints/<name>.tar.zst   (checkpoint export/import)
//!   instances/<id>/workspace.tar.zst             (offload_after)
//! Uses are cold paths only (export/import, offload, the resume of an
//! offloaded instance); the journal, live workspace and cgroups never go
//! through a backend.
const std = @import("std");
pub const local = @import("local.zig");
pub const s3 = @import("s3.zig");
pub const archive = @import("archive.zig");

pub const Error = error{ OutOfMemory, NotFound, Unreachable, Timeout, Refused, BadResponse, IoFailed, NoSpaceLeft, Tls, BadConfig, BadKey, AccessDenied };

pub const Stat = struct { size: u64 };
pub const Item = struct { key: []const u8, size: u64 };
/// One page of `list`; `next` = the cursor of the following page, null = done.
pub const Page = struct { items: []const Item, next: ?[]const u8 };

/// A key: '/'-separated segments of [A-Za-z0-9._-], none empty, "." or
/// "..", at most 512 bytes.
pub fn validKey(k: []const u8) bool {
    if (k.len == 0 or k.len > 512) return false;
    var it = std.mem.splitScalar(u8, k, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        for (seg) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    }
    return true;
}

pub fn checkpointKey(buf: []u8, id: []const u8, name: []const u8) ?[]const u8 {
    const k = std.fmt.bufPrint(buf, "instances/{s}/checkpoints/{s}.tar.zst", .{ id, name }) catch return null;
    return if (validKey(k)) k else null;
}

pub fn workspaceKey(buf: []u8, id: []const u8) ?[]const u8 {
    const k = std.fmt.bufPrint(buf, "instances/{s}/workspace.tar.zst", .{id}) catch return null;
    return if (validKey(k)) k else null;
}

pub const Backend = union(enum) {
    local: local.Local,
    s3: s3.S3,

    pub fn name(b: *const Backend) []const u8 {
        return @tagName(b.*);
    }

    /// Why the last operation failed, when the backend knows more than the error name.
    pub fn lastError(b: *const Backend) []const u8 {
        return switch (b.*) {
            .local => "",
            .s3 => |*x| x.lastError(),
        };
    }

    /// Store `size` bytes read from `fd` (from offset 0) under `key`,
    /// replacing any object there. All or nothing.
    pub fn put(b: *Backend, key: []const u8, fd: i32, size: u64) Error!void {
        if (!validKey(key)) return error.BadKey;
        return switch (b.*) {
            .local => |*x| x.put(key, fd, size),
            .s3 => |*x| x.put(key, fd, size),
        };
    }

    /// Write the object into `fd`; returns its size.
    pub fn get(b: *Backend, key: []const u8, fd: i32) Error!u64 {
        if (!validKey(key)) return error.BadKey;
        return switch (b.*) {
            .local => |*x| x.get(key, fd),
            .s3 => |*x| x.get(key, fd),
        };
    }

    pub fn stat(b: *Backend, key: []const u8) Error!?Stat {
        if (!validKey(key)) return error.BadKey;
        return switch (b.*) {
            .local => |*x| if (try x.stat(key)) |s| Stat{ .size = s.size } else null,
            .s3 => |*x| if (try x.stat(key)) |s| Stat{ .size = s.size } else null,
        };
    }

    /// Keys starting with `prefix`, in pages; `a` owns the result.
    pub fn list(b: *Backend, a: std.mem.Allocator, prefix: []const u8, cursor: ?[]const u8) Error!Page {
        switch (b.*) {
            inline else => |*x| {
                const p = try x.list(a, prefix, cursor);
                const items = try a.alloc(Item, p.items.len);
                for (p.items, items) |src, *dst| dst.* = .{ .key = src.key, .size = src.size };
                return .{ .items = items, .next = p.next };
            },
        }
    }

    /// Remove the object (absent: fine).
    pub fn delete(b: *Backend, key: []const u8) Error!void {
        if (!validKey(key)) return error.BadKey;
        return switch (b.*) {
            .local => |*x| x.delete(key),
            .s3 => |*x| x.delete(key),
        };
    }

    pub fn deinit(b: *Backend) void {
        switch (b.*) {
            .local => |*x| x.deinit(),
            .s3 => |*x| {
                std.crypto.secureZero(u8, @constCast(x.o.creds.secret_key));
                x.gpa.free(x.o.creds.access_key);
                x.gpa.free(x.o.creds.secret_key);
            },
        }
    }
};

test "backend: keys" {
    var b: [128]u8 = undefined;
    try std.testing.expectEqualStrings("instances/a1/checkpoints/c-1.tar.zst", checkpointKey(&b, "a1", "c-1").?);
    try std.testing.expectEqualStrings("instances/a1/workspace.tar.zst", workspaceKey(&b, "a1").?);
    try std.testing.expect(checkpointKey(&b, "..", "x") == null);
    try std.testing.expect(!validKey("a//b"));
    try std.testing.expect(!validKey("/a"));
    try std.testing.expect(!validKey("a/../b"));
}

test {
    _ = local;
    _ = s3;
    _ = archive;
}
