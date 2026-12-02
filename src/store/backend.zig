//! StorageBackend (card p6-store, ADR 0002 §9): where archives that leave
//! the instance's live trees go. Built-ins: `local` (a directory under the
//! data dir, the default) and `s3` (any S3-compatible endpoint).
//!
//! Five operations on whole objects: `put(key, fd, size)`, `get(key, fd)`,
//! `stat(key)`, `list(prefix, cursor)`, `delete(key)`. Key layout:
//!   instances/<iid>/checkpoints/<name>.tar.zst   (checkpoint export/import)
//!   instances/<iid>/checkpoints/<name>.json      (its integrity record)
//!   instances/<iid>/workspace.tar.zst            (offload_after)
//! <iid> is the instance's store identity: 16 hex chars drawn at spawn
//! and never reused (the launch record keeps it), not its name. A name
//! freed by destroy and spawned again gets a new iid, so the new owner
//! never reaches the old owner's objects (review r205). The integrity
//! record (`Record`) holds the owner uid, size and sha256 of the archive;
//! a copy stays in the instance dir (exports/<name>.json, offloaded.json)
//! and that local copy is what an import or resume verifies against.
//! Uses are cold paths only (export/import, offload, the resume of an
//! offloaded instance); the journal, live workspace and cgroups never go
//! through a backend.
const std = @import("std");
pub const local = @import("local.zig");
pub const s3 = @import("s3.zig");
pub const archive = @import("archive.zig");

pub const Error = error{ OutOfMemory, NotFound, Unreachable, Timeout, Refused, BadResponse, IoFailed, NoSpaceLeft, Tls, BadConfig, BadKey, AccessDenied, TooLarge, Canceled };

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

/// A store identity: exactly 16 lowercase hex chars.
pub fn validIid(iid: []const u8) bool {
    if (iid.len != 16) return false;
    for (iid) |c| if (!(std.ascii.isDigit(c) or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

pub fn checkpointKey(buf: []u8, iid: []const u8, name: []const u8) ?[]const u8 {
    if (!validIid(iid)) return null;
    const k = std.fmt.bufPrint(buf, "instances/{s}/checkpoints/{s}.tar.zst", .{ iid, name }) catch return null;
    return if (validKey(k)) k else null;
}

pub fn checkpointRecordKey(buf: []u8, iid: []const u8, name: []const u8) ?[]const u8 {
    if (!validIid(iid)) return null;
    const k = std.fmt.bufPrint(buf, "instances/{s}/checkpoints/{s}.json", .{ iid, name }) catch return null;
    return if (validKey(k)) k else null;
}

pub fn workspaceKey(buf: []u8, iid: []const u8) ?[]const u8 {
    if (!validIid(iid)) return null;
    const k = std.fmt.bufPrint(buf, "instances/{s}/workspace.tar.zst", .{iid}) catch return null;
    return if (validKey(k)) k else null;
}

/// What an archive on the backend must match (exports/<name>.json, and the
/// `.json` object beside the archive).
pub const Record = struct {
    pelican_export: u32 = 1,
    iid: []const u8,
    instance: []const u8,
    checkpoint: []const u8,
    /// Who exported it (uid of the caller); an import by another uid is
    /// refused unless the caller is an admin.
    owner_uid: u32,
    size: u64,
    /// sha256 of the archive bytes, lowercase hex.
    sha256: []const u8,
    at_ms: i64 = 0,
};

/// sha256 of the first `size` bytes of `fd` (pread; the offset is kept).
pub fn fileSha256(fd: i32, size: u64) error{IoFailed}![64]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    var off: u64 = 0;
    while (off < size) {
        const want: usize = @intCast(@min(size - off, buf.len));
        const r = std.os.linux.pread(fd, &buf, want, @intCast(off));
        if (std.os.linux.errno(r) == .INTR) continue;
        if (std.os.linux.errno(r) != .SUCCESS or r == 0) return error.IoFailed;
        h.update(buf[0..r]);
        off += r;
    }
    var d: [32]u8 = undefined;
    h.final(&d);
    return std.fmt.bytesToHex(d, .lower);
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

    /// Write the object into `fd`, at most `max` bytes (the size the
    /// caller admitted after `stat`; a larger object: TooLarge, and the
    /// stream stops there); returns its size.
    pub fn get(b: *Backend, key: []const u8, fd: i32, max: u64) Error!u64 {
        if (!validKey(key)) return error.BadKey;
        return switch (b.*) {
            .local => |*x| x.get(key, fd, max),
            .s3 => |*x| x.get(key, fd, max),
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
            .s3 => |*x| x.deinit(),
        }
    }

    /// An independent copy for a worker thread: its own strings, error
    /// buffer and (local) dir fd; the caller deinits it. A config reload
    /// that frees the config arena never reaches a copy (review r211).
    pub fn clone(b: *const Backend, gpa: std.mem.Allocator) Error!Backend {
        return switch (b.*) {
            .local => |*x| .{ .local = try x.clone(gpa) },
            .s3 => |*x| .{ .s3 = try x.clone(gpa) },
        };
    }

    /// Stop a running put/get between parts when `flag` is set (Canceled).
    pub fn setCancel(b: *Backend, flag: ?*const std.atomic.Value(bool)) void {
        switch (b.*) {
            inline else => |*x| x.cancel = flag,
        }
    }
};

test "backend: keys are scoped by the store identity, not the name" {
    var b: [128]u8 = undefined;
    const iid = "0123456789abcdef";
    try std.testing.expectEqualStrings("instances/0123456789abcdef/checkpoints/c-1.tar.zst", checkpointKey(&b, iid, "c-1").?);
    try std.testing.expectEqualStrings("instances/0123456789abcdef/checkpoints/c-1.json", checkpointRecordKey(&b, iid, "c-1").?);
    try std.testing.expectEqualStrings("instances/0123456789abcdef/workspace.tar.zst", workspaceKey(&b, iid).?);
    // A name is not an identity.
    try std.testing.expect(checkpointKey(&b, "a1", "x") == null);
    try std.testing.expect(workspaceKey(&b, "w1") == null);
    try std.testing.expect(checkpointKey(&b, "..", "x") == null);
    try std.testing.expect(checkpointKey(&b, iid, "../x") == null);
    try std.testing.expect(!validKey("a//b"));
    try std.testing.expect(!validKey("/a"));
    try std.testing.expect(!validKey("a/../b"));
}

test "backend: fileSha256" {
    const fd: i32 = @intCast(std.os.linux.memfd_create("h", 0));
    defer _ = std.os.linux.close(fd);
    _ = std.os.linux.write(fd, "abc", 3);
    const h = try fileSha256(fd, 3);
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &h);
    try std.testing.expectError(error.IoFailed, fileSha256(fd, 4));
}

test {
    _ = local;
    _ = s3;
    _ = archive;
}
