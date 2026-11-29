//! Store-level tests against the real host (busybox, ldd, chroot as root).
//! Temp data dirs live under /tmp/pelican-c7-unit-<pid>-<n> and are removed.
const std = @import("std");
const Dir = std.Io.Dir;
const images = @import("root.zig");
const store = images.store;
const builder = images.builder;

const io = std.testing.io;
var counter: u32 = 0;

const Tmp = struct {
    arena_state: std.heap.ArenaAllocator,
    path: []const u8,

    fn init() !Tmp {
        var s = std.heap.ArenaAllocator.init(std.testing.allocator);
        counter += 1;
        const p = try std.fmt.allocPrint(s.allocator(), "/tmp/pelican-c7-unit-{d}-{d}", .{ std.os.linux.getpid(), counter });
        Dir.cwd().deleteTree(io, p) catch {};
        try Dir.cwd().createDirPath(io, p);
        return .{ .arena_state = s, .path = p };
    }
    fn arena(self: *Tmp) std.mem.Allocator {
        return self.arena_state.allocator();
    }
    fn deinit(self: *Tmp) void {
        Dir.cwd().deleteTree(io, self.path) catch {};
        self.arena_state.deinit();
    }
};

fn haveStaticBusybox() bool {
    const info = images.elf.inspectFile(io, "/usr/bin/busybox") catch return false;
    return info.static;
}

fn isRoot() bool {
    return std.os.linux.geteuid() == 0;
}

test "create minimal: size, applets resolve, files read-only, chroot sh" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    const m = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    try std.testing.expectEqualStrings("base", m.kind);
    try std.testing.expect(m.size_bytes > 0 and m.size_bytes < 5 * 1024 * 1024);

    const layer = try store.layerDir(a, t.path, "minimal");
    try std.testing.expect(try store.treeSize(a, io, layer) < 5 * 1024 * 1024);
    // Applets resolve to the busybox binary inside the layer.
    for ([_][]const u8{ "sh", "ls", "cat", "echo" }) |ap| {
        const p = try std.fmt.allocPrint(a, "{s}/bin/{s}", .{ layer, ap });
        var buf: [256]u8 = undefined;
        const n = try Dir.cwd().readLink(io, p, &buf);
        try std.testing.expectEqualStrings("busybox", buf[0..n]);
        const s = try Dir.cwd().statFile(io, p, .{});
        try std.testing.expectEqual(std.Io.File.Kind.file, s.kind);
    }
    for ([_][]const u8{ "dev", "proc", "sys", "tmp", "workspace", "runtime", "etc" }) |dir| {
        const s = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, dir }), .{});
        try std.testing.expectEqual(std.Io.File.Kind.directory, s.kind);
    }
    const pw = try Dir.cwd().readFileAlloc(io, try std.fs.path.join(a, &.{ layer, "etc/passwd" }), a, .limited(4096));
    try std.testing.expect(std.mem.indexOf(u8, pw, "agent:x:1000:1000") != null);
    try std.testing.expect(std.mem.indexOf(u8, pw, "nobody:x:65534") != null);
    // Regular files lost their write bits.
    const bs = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, "bin/busybox" }), .{});
    try std.testing.expectEqual(@as(std.posix.mode_t, 0), bs.permissions.toMode() & 0o222);

    const l = try images.layersFor(a, io, t.path, "minimal");
    try std.testing.expectEqual(@as(usize, 1), l.lower.len);
    try std.testing.expectEqualStrings(layer, l.lower[0]);
    try std.testing.expectEqual(@as(usize, 0), l.binds.len);

    // Second create refuses.
    try std.testing.expectError(error.Exists, images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d));

    if (isRoot()) {
        const r = try std.process.run(a, io, .{ .argv = &.{ "chroot", layer, "/bin/sh", "-c", "echo ok" } });
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, r.term);
        try std.testing.expectEqualStrings("ok\n", r.stdout);
    }
}

test "create minimal refuses a dynamic or missing busybox" {
    var t = try Tmp.init();
    defer t.deinit();
    var d: builder.Diag = .{};
    try std.testing.expectError(error.BusyboxNotStatic, images.createWith(t.arena(), io, t.path, "minimal", "minimal", .{ .busybox = "/usr/bin/env" }, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "static") != null);
    try std.testing.expectError(error.BusyboxMissing, images.createWith(t.arena(), io, t.path, "minimal", "minimal", .{ .busybox = "/nonexistent/busybox" }, &d));
    try std.testing.expectError(error.BadSpec, images.createWith(t.arena(), io, t.path, "alpine", "alpine", .{}, &d));
    try std.testing.expectError(error.InvalidName, images.createWith(t.arena(), io, t.path, "minimal", "../evil", .{}, &d));
    // No stray staging dirs.
    try std.testing.expectEqual(@as(usize, 0), (try store.listNames(t.arena(), io, t.path)).len);
}

test "create host: binds dirs, mirrors merged-usr links, is the default" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    const m = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    try std.testing.expectEqualStrings("host-bind", m.kind);
    try std.testing.expect(m.size_bytes < 256 * 1024);
    var saw_usr = false;
    for (m.binds) |b| {
        if (std.mem.eql(u8, b.dst, "/usr")) saw_usr = true;
        const s = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ try store.layerDir(a, t.path, "host"), b.dst }), .{ .follow_symlinks = false });
        try std.testing.expectEqual(std.Io.File.Kind.directory, s.kind);
    }
    try std.testing.expect(saw_usr);
    // /bin on a merged-usr host is a symlink, mirrored rather than bound.
    const hb = try Dir.cwd().statFile(io, "/bin", .{ .follow_symlinks = false });
    if (hb.kind == .sym_link) {
        var buf: [256]u8 = undefined;
        const n = try Dir.cwd().readLink(io, try std.fs.path.join(a, &.{ try store.layerDir(a, t.path, "host"), "bin" }), &buf);
        try std.testing.expectEqualStrings("usr/bin", buf[0..n]);
    }
    try std.testing.expectEqualStrings("host", images.defaultImage(a, io, t.path).?);
}

test "extend: dir copy, host binary with libs, stacking order, rm guards" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);

    // A small host dir to copy in.
    const src = try std.fs.path.join(a, &.{ t.path, "src-tool" });
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ src, "sub" }));
    {
        const f = try Dir.cwd().createFile(io, try std.fs.path.join(a, &.{ src, "sub", "hello.txt" }), .{});
        defer f.close(io);
        try f.writeStreamingAll(io, "hi\n");
    }
    try Dir.cwd().symLink(io, "sub/hello.txt", try std.fs.path.join(a, &.{ src, "link" }), .{});
    const spec = try std.fmt.allocPrint(a, "dir:{s}", .{src});
    const m = try builder.extend(a, io, t.path, "minimal", "tool", &.{ spec, "host:env" }, .{}, &d);
    try std.testing.expectEqualStrings("layer", m.kind);
    try std.testing.expectEqualStrings("minimal", m.parent.?);
    try std.testing.expectEqual(@as(usize, 2), m.layers.len);

    const l = try images.layersFor(a, io, t.path, "tool");
    try std.testing.expectEqualStrings(try store.layerDir(a, t.path, "minimal"), l.lower[0]);
    try std.testing.expectEqualStrings(try store.layerDir(a, t.path, "tool"), l.lower[1]);

    const tl = l.lower[1];
    const copied = try Dir.cwd().readFileAlloc(io, try std.fs.path.join(a, &.{ tl, src, "link" }), a, .limited(64));
    try std.testing.expectEqualStrings("hi\n", copied);
    // env is dynamic on Ubuntu: libc and the loader came along.
    try std.testing.expect(Dir.cwd().access(io, try std.fs.path.join(a, &.{ tl, "usr/bin/env" }), .{}) != error.FileNotFound);
    try std.testing.expect(Dir.cwd().access(io, try std.fs.path.join(a, &.{ tl, "lib64/ld-linux-x86-64.so.2" }), .{}) != error.FileNotFound or
        Dir.cwd().access(io, "/lib64/ld-linux-x86-64.so.2", .{}) == error.FileNotFound);

    if (isRoot()) {
        // Merge the two layers by copying (no overlay needed) and run env.
        const merged = try std.fs.path.join(a, &.{ t.path, "merged" });
        try builder.copyTree(a, io, l.lower[0], merged, .{ .overwrite = true });
        try builder.copyTree(a, io, l.lower[1], merged, .{ .overwrite = true });
        const r = try std.process.run(a, io, .{ .argv = &.{ "chroot", merged, "/usr/bin/env", "-i", "A=1" } });
        try std.testing.expectEqualStrings("A=1\n", r.stdout);
    }

    // Bad specs give clear errors.
    try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "bad1", &.{"dir:relative"}, .{}, &d));
    try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "bad2", &.{"frobnicate"}, .{}, &d));
    try std.testing.expectError(error.BinaryMissing, builder.extend(a, io, t.path, "minimal", "bad3", &.{"host:no-such-binary-xyz"}, .{}, &d));
    try std.testing.expectError(error.RuntimeMissing, builder.extend(a, io, t.path, "minimal", "bad4", &.{"node"}, .{ .path_env = "/nonexistent" }, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "does not download") != null);
    try std.testing.expectError(error.NotFound, builder.extend(a, io, t.path, "ghost", "bad5", &.{"node"}, .{}, &d));

    // rm: refuses while an instance uses it, and while a child image stacks on it.
    const Fake = struct {
        fn usersOf(_: *anyopaque, ar: std.mem.Allocator, image: []const u8) anyerror![]const []const u8 {
            if (std.mem.eql(u8, image, "tool")) return ar.dupe([]const u8, &.{"inst-1"});
            return &.{};
        }
    };
    var dummy: u8 = 0;
    const users: store.Users = .{ .ptr = &dummy, .usersOf = Fake.usersOf };
    const r1 = try store.remove(a, io, t.path, "tool", users);
    try std.testing.expectEqualStrings("inst-1", r1.in_use[0]);
    const r2 = try store.remove(a, io, t.path, "minimal", users);
    try std.testing.expectEqualStrings("tool", r2.has_dependents[0]);
    try std.testing.expectEqual(store.RemoveResult.removed, try store.remove(a, io, t.path, "tool", store.Users.none));
    try std.testing.expectEqual(store.RemoveResult.removed, try store.remove(a, io, t.path, "minimal", store.Users.none));
    try std.testing.expectError(error.NotFound, store.remove(a, io, t.path, "minimal", store.Users.none));
}

test "extend with named runtimes binds host files (zero copy)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    const m = builder.extend(a, io, t.path, "host", "host-py", &.{"python"}, .{}, &d) catch |e| switch (e) {
        error.RuntimeMissing => return error.SkipZigTest,
        else => return e,
    };
    try std.testing.expect(m.size_bytes < 256 * 1024);
    // Inherited /usr bind stays first.
    try std.testing.expectEqualStrings("/usr", m.binds[0].dst);
}

test "cmd: usage errors and list on an empty store" {
    var t = try Tmp.init();
    defer t.deinit();
    var ob: [4096]u8 = undefined;
    var eb: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = t.arena();
    try std.testing.expectEqual(@as(u8, 64), try images.cmd(&ctx, &.{}));
    try std.testing.expectEqual(@as(u8, 64), try images.cmd(&ctx, &.{ "list", "--data-dir" }));
    try std.testing.expectEqual(@as(u8, 0), try images.cmd(&ctx, &.{ "list", "--data-dir", t.path }));
    try std.testing.expect(std.mem.indexOf(u8, out.buffered(), "NAME") != null);
    try std.testing.expectEqual(@as(u8, 1), try images.cmd(&ctx, &.{ "rm", "nope", "--data-dir", t.path }));
    try std.testing.expect(std.mem.indexOf(u8, err.buffered(), "no image 'nope'") != null);
    try std.testing.expectEqual(@as(u8, 64), try images.cmd(&ctx, &.{ "extend", "minimal", "--data-dir", t.path }));
}

test "defaultExtendName" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    try std.testing.expectEqualStrings("minimal-tool-git", try images.defaultExtendName(a.allocator(), "minimal", &.{ "dir:/opt/Tool", "host:git" }));
    try std.testing.expectEqualStrings("host-node", try images.defaultExtendName(a.allocator(), "host", &.{"node"}));
}

fn writeText(p: []const u8, data: []const u8) !void {
    const f = try Dir.cwd().createFile(io, p, .{});
    defer f.close(io);
    try f.writeStreamingAll(io, data);
}

test "copyTree never follows a symlink in the destination (review #1)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const outside = try std.fs.path.join(a, &.{ t.path, "outside" });
    const src = try std.fs.path.join(a, &.{ t.path, "src" });
    const dst = try std.fs.path.join(a, &.{ t.path, "dst" });
    try Dir.cwd().createDirPath(io, outside);
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ src, "d" }));
    try writeText(try std.fs.path.join(a, &.{ src, "d", "f" }), "pwned\n");
    try Dir.cwd().createDirPath(io, dst);
    // An earlier copy left a link where this copy expects a dir.
    try Dir.cwd().symLink(io, outside, try std.fs.path.join(a, &.{ dst, "d" }), .{});
    try std.testing.expectError(error.Conflict, builder.copyTree(a, io, src, dst, .{}));
    try std.testing.expectError(error.FileNotFound, Dir.cwd().access(io, try std.fs.path.join(a, &.{ outside, "f" }), .{}));
    // ...and a link where it expects a file.
    try Dir.cwd().deleteTree(io, try std.fs.path.join(a, &.{ src, "d" }));
    try writeText(try std.fs.path.join(a, &.{ src, "g" }), "x\n");
    try Dir.cwd().symLink(io, try std.fs.path.join(a, &.{ outside, "g" }), try std.fs.path.join(a, &.{ dst, "g" }), .{});
    try std.testing.expectError(error.Conflict, builder.copyTree(a, io, src, dst, .{}));
    try std.testing.expectError(error.FileNotFound, Dir.cwd().access(io, try std.fs.path.join(a, &.{ outside, "g" }), .{}));
}

test "dir: symlinks copied as inert links, setuid dropped, files read-only (review #1)" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const src = try std.fs.path.join(a, &.{ t.path, "tool" });
    try Dir.cwd().createDirPath(io, src);
    try Dir.cwd().symLink(io, "/etc", try std.fs.path.join(a, &.{ src, "etc-link" }), .{});
    const exe = try std.fs.path.join(a, &.{ src, "suid" });
    try writeText(exe, "#!/bin/sh\n");
    try Dir.cwd().setFilePermissions(io, exe, .fromMode(0o4755), .{});
    const m = try builder.extend(a, io, t.path, "minimal", "tool", &.{try std.fmt.allocPrint(a, "dir:{s}", .{src})}, .{}, &d);
    const layer = try store.layerDir(a, t.path, m.name);
    var buf: [256]u8 = undefined;
    const n = try Dir.cwd().readLink(io, try std.fs.path.join(a, &.{ layer, src, "etc-link" }), &buf);
    try std.testing.expectEqualStrings("/etc", buf[0..n]);
    const s = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, src, "suid" }), .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o555), s.permissions.toMode() & 0o7777);
}
