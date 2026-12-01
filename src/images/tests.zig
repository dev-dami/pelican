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
    // An agent instance takes `host` too when no `agent` image is built.
    try std.testing.expectEqualStrings("host", images.defaultAgentImage(a, io, t.path).?);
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
    const r1 = try store.remove(a, io, t.path, "tool", users, null);
    try std.testing.expectEqualStrings("inst-1", r1.in_use[0]);
    const r2 = try store.remove(a, io, t.path, "minimal", users, null);
    try std.testing.expectEqualStrings("tool", r2.has_dependents[0]);
    try std.testing.expectEqual(store.RemoveResult.removed, try store.remove(a, io, t.path, "tool", store.Users.none, null));
    try std.testing.expectEqual(store.RemoveResult.removed, try store.remove(a, io, t.path, "minimal", store.Users.none, null));
    try std.testing.expectError(error.NotFound, store.remove(a, io, t.path, "minimal", store.Users.none, null));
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

fn covered(path: []const u8, binds: []const store.Bind) bool {
    for (binds) |b| {
        if (std.mem.eql(u8, b.dst, path)) return true;
        if (!b.file and std.mem.startsWith(u8, path, b.dst) and path.len > b.dst.len and path[b.dst.len] == '/') return true;
    }
    return false;
}

/// Every runtime file the host interpreter loads must be reachable via a bind.
fn expectRuntimeCovered(a: std.mem.Allocator, bin: []const u8, binds: []const store.Bind, extra: []const []const u8) !void {
    const real = try Dir.cwd().realPathFileAlloc(io, bin, a);
    try std.testing.expect(covered(real, binds));
    var d: builder.Diag = .{};
    const libs = try builder.resolveLibs(a, io, real, &builder.lib_dirs, &d);
    defer builder.closeLibs(libs);
    for (libs) |lib| {
        const rdir = try Dir.cwd().realPathFileAlloc(io, std.fs.path.dirname(lib.path).?, a);
        try std.testing.expect(covered(try std.fs.path.join(a, &.{ rdir, std.fs.path.basename(lib.path) }), binds));
    }
    for (extra) |e| try std.testing.expect(covered(e, binds));
}

fn hostOut(a: std.mem.Allocator, argv: []const []const u8) ?[]const u8 {
    const r = std.process.run(a, io, .{ .argv = argv }) catch return null;
    switch (r.term) {
        .exited => |c| if (c != 0) return null,
        else => return null,
    }
    return std.mem.trim(u8, r.stdout, " \n");
}

test "binds list is complete for host, python and node images (review #3)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    const host = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    try std.testing.expect(covered("/usr/bin/env", host.binds));
    for (host.binds) |b| try Dir.cwd().access(io, b.src, .{});
    if (hostOut(a, &.{ "python3", "-I", "-c", "import os,sys;print(sys.executable);print(os.path.dirname(os.__file__))" })) |out| {
        var it = std.mem.splitScalar(u8, out, '\n');
        const exe = it.next().?;
        const stdlib = it.next().?;
        for ([_][]const u8{ "host", "minimal" }) |base| {
            if (!store.exists(io, a, t.path, base)) {
                if (!haveStaticBusybox()) continue;
                _ = try images.createWith(a, io, t.path, base, base, .{}, &d);
            }
            const name = try std.fmt.allocPrint(a, "{s}-py", .{base});
            _ = try builder.extend(a, io, t.path, base, name, &.{"python"}, .{}, &d);
            const l = try images.layersFor(a, io, t.path, name);
            try expectRuntimeCovered(a, exe, l.binds, &.{stdlib});
        }
    }
    if (hostOut(a, &.{ "node", "-p", "process.execPath" })) |exe| if (haveStaticBusybox()) {
        if (!store.exists(io, a, t.path, "minimal")) _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
        _ = try builder.extend(a, io, t.path, "minimal", "minimal-node", &.{"node"}, .{}, &d);
        const l = try images.layersFor(a, io, t.path, "minimal-node");
        try expectRuntimeCovered(a, exe, l.binds, &.{});
    };
}

test "python under a /usr/local-style prefix binds that prefix's stdlib (review #3)" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    // The interpreter PATH finds (as the builder does), not a fixed path.
    const found = hostOut(a, &.{ "python3", "-I", "-c", "import sys;print(sys.executable)" }) orelse return error.SkipZigTest;
    const host_py = Dir.cwd().realPathFileAlloc(io, found, a) catch return error.SkipZigTest;
    const pre = try std.fs.path.join(a, &.{ t.path, "local" });
    const base = std.fs.path.basename(host_py);
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ pre, "bin" }));
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ pre, "lib", base }));
    const exe = try std.fs.path.join(a, &.{ pre, "bin", base });
    try Dir.cwd().copyFile(host_py, Dir.cwd(), exe, io, .{ .permissions = .fromMode(0o755) });
    try Dir.cwd().symLink(io, base, try std.fs.path.join(a, &.{ pre, "bin", "python3" }), .{});
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const m = try builder.extend(a, io, t.path, "minimal", "mpy", &.{"python"}, .{ .path_env = try std.fs.path.join(a, &.{ pre, "bin" }) }, &d);
    try std.testing.expect(covered(exe, m.binds));
    try std.testing.expect(covered(try std.fs.path.join(a, &.{ pre, "lib", base, "os.py" }), m.binds));
}

test "store: stale staging cleaned under the lock, publish never replaces (review #4/#6)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const stale = try std.fs.path.join(a, &.{ t.path, "images", ".staging-ghost-1", "layer" });
    try Dir.cwd().createDirPath(io, stale);
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    try std.testing.expectError(error.FileNotFound, Dir.cwd().access(io, try std.fs.path.join(a, &.{ t.path, "images", ".staging-ghost-1" }), .{}));
    // A competing published image is never replaced.
    const other = try std.fs.path.join(a, &.{ t.path, "other" });
    try Dir.cwd().createDirPath(io, other);
    const host_dir = try store.imageDir(a, t.path, "host");
    try std.testing.expectError(error.Exists, images.fsx.renameNoReplace(other, host_dir));
    try std.testing.expect(store.exists(io, a, t.path, "host"));
    // A dir squatting on the final name (no manifest) is refused, not deleted.
    const squat = try store.imageDir(a, t.path, "squat");
    try Dir.cwd().createDirPath(io, squat);
    try std.testing.expectError(error.Exists, images.createWith(a, io, t.path, "host", "squat", .{}, &d));
    try Dir.cwd().access(io, squat, .{});
}

test "store: a build waits for the store lock (review #4)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var l = try store.lock(a, io, t.path);
    const Job = struct {
        path: []const u8,
        err: ?anyerror = null,
        fn run(c: *@This()) void {
            var ar = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer ar.deinit();
            var d: builder.Diag = .{};
            _ = images.createWith(ar.allocator(), io, c.path, "host", "host", .{}, &d) catch |e| {
                c.err = e;
            };
        }
    };
    var c: Job = .{ .path = t.path };
    const th = try std.Thread.spawn(.{}, Job.run, .{&c});
    var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 300 * std.time.ns_per_ms };
    _ = std.os.linux.nanosleep(&ts, null);
    try std.testing.expect(!store.exists(io, a, t.path, "host"));
    l.release();
    th.join();
    try std.testing.expect(c.err == null);
    try std.testing.expect(store.exists(io, a, t.path, "host"));
}

test "rm refuses an image referenced by an instance meta.json (review #4)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    const idir = try std.fs.path.join(a, &.{ t.path, "instances", "i1" });
    try Dir.cwd().createDirPath(io, idir);
    const meta = try std.fs.path.join(a, &.{ idir, "meta.json" });
    try writeText(meta, "{\"v\":1,\"id\":\"i1\",\"image\":\"host\",\"state\":\"dormant\"}\n");
    var ob: [4096]u8 = undefined;
    var eb: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&ob);
    var err: std.Io.Writer = .fixed(&eb);
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    var ctx = @import("../ctx.zig").testing(&out, &err, &env);
    ctx.arena = a;
    try std.testing.expectEqual(@as(u8, 1), try images.cmd(&ctx, &.{ "rm", "host", "--data-dir", t.path }));
    try std.testing.expect(std.mem.indexOf(u8, err.buffered(), "in use by 1 instance(s): i1") != null);
    try std.testing.expect(store.exists(io, a, t.path, "host"));
    try Dir.cwd().deleteFile(io, meta);
    try writeText(meta, "{\"image\":\"host\",\"state\":\"destroyed\"}\n");
    try std.testing.expectEqual(@as(u8, 0), try images.cmd(&ctx, &.{ "rm", "host", "--data-dir", t.path }));
    try std.testing.expect(!store.exists(io, a, t.path, "host"));
}

test "limits: minimal size cap enforced, budget warns, du counts blocks (review #6)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    if (haveStaticBusybox()) {
        try std.testing.expectError(error.BuildFailed, images.createWith(a, io, t.path, "minimal", "minimal", .{ .minimal_max_bytes = 1024 * 1024 }, &d));
        try std.testing.expect(std.mem.indexOf(u8, d.msg(), "limit") != null);
        try std.testing.expect(!store.exists(io, a, t.path, "minimal"));
    }
    d = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{ .store_budget_bytes = 1 }, &d);
    try std.testing.expect(d.warning() != null);
    try std.testing.expect(store.exists(io, a, t.path, "host"));
    const sub = try std.fs.path.join(a, &.{ t.path, "du" });
    try Dir.cwd().createDirPath(io, sub);
    try writeText(try std.fs.path.join(a, &.{ sub, "one" }), "x");
    try std.testing.expect(try store.treeSize(a, io, sub) >= 4096);
}

const fsx = images.fsx;

test "store lock: refuses a symlinked, hard-linked or loose-mode .lock (r30 #6)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var l = try store.lock(a, io, t.path);
    l.release();
    const lk = try std.fs.path.join(a, &.{ t.path, "images", ".lock" });
    try Dir.cwd().setFilePermissions(io, lk, .fromMode(0o644), .{});
    try std.testing.expectError(error.UntrustedLock, store.lock(a, io, t.path));
    try Dir.cwd().deleteFile(io, lk);
    const victim = try std.fs.path.join(a, &.{ t.path, "victim" });
    try writeText(victim, "");
    try Dir.cwd().setFilePermissions(io, victim, .fromMode(0o600), .{});
    try Dir.cwd().symLink(io, victim, lk, .{});
    try std.testing.expect(std.meta.isError(store.lock(a, io, t.path)));
    try Dir.cwd().deleteFile(io, lk);
    try Dir.cwd().hardLink(victim, Dir.cwd(), lk, io, .{});
    try std.testing.expectError(error.UntrustedLock, store.lock(a, io, t.path));
    try Dir.cwd().deleteFile(io, lk);
    // A group/other-writable images dir is refused too.
    try Dir.cwd().setFilePermissions(io, try std.fs.path.join(a, &.{ t.path, "images" }), .fromMode(0o777), .{});
    try std.testing.expectError(error.UntrustedStore, store.lock(a, io, t.path));
}

test "copy limits abort during the copy; setgid/sticky dirs stripped (r30 #7)" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const src = try std.fs.path.join(a, &.{ t.path, "big" });
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ src, "g" }));
    try writeText(try std.fs.path.join(a, &.{ src, "blob" }), "x" ** 4096);
    try Dir.cwd().setFilePermissions(io, try std.fs.path.join(a, &.{ src, "g" }), .fromMode(0o3755), .{});
    const spec = try std.fmt.allocPrint(a, "dir:{s}", .{src});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "b1", &.{spec}, .{ .copy_max_bytes = 1000 }, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "limit") != null);
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "b2", &.{spec}, .{ .copy_max_entries = 3 }, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "limit") != null);
    try std.testing.expect(!store.exists(io, a, t.path, "b1") and !store.exists(io, a, t.path, "b2"));
    d = .{};
    const m = try builder.extend(a, io, t.path, "minimal", "b3", &.{spec}, .{}, &d);
    const g = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ try store.layerDir(a, t.path, m.name), src, "g" }), .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o755), g.permissions.toMode() & 0o7777);
}

test "privileged dir: untrusted owner and hard-linked files are refused (r30 #5)" {
    if (!isRoot() or !haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const src = try std.fs.path.join(a, &.{ t.path, "u" });
    try Dir.cwd().createDirPath(io, src);
    try writeText(try std.fs.path.join(a, &.{ src, "f" }), "x");
    const srcz = try a.dupeZ(u8, src);
    // Owned by nobody: not a trusted chain.
    _ = std.os.linux.chown(srcz.ptr, 65534, 65534);
    const spec = try std.fmt.allocPrint(a, "dir:{s}", .{src});
    d = .{};
    try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "u1", &.{spec}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "untrusted") != null);
    _ = std.os.linux.chown(srcz.ptr, 0, 0);
    // A hard link inside the tree (outside the system dirs) is refused.
    try Dir.cwd().hardLink(try std.fs.path.join(a, &.{ src, "f" }), Dir.cwd(), try std.fs.path.join(a, &.{ t.path, "f2" }), io, .{});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "um2", &.{spec}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "hard link") != null);
}

test "deleteTreeAt restores u+rwx on read-only dirs and never follows links (r30 #7)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const outside = try std.fs.path.join(a, &.{ t.path, "outside" });
    try Dir.cwd().createDirPath(io, outside);
    try writeText(try std.fs.path.join(a, &.{ outside, "keep" }), "k");
    const victim = try std.fs.path.join(a, &.{ t.path, "tree", "ro" });
    try Dir.cwd().createDirPath(io, victim);
    try writeText(try std.fs.path.join(a, &.{ victim, "f" }), "x");
    try Dir.cwd().symLink(io, outside, try std.fs.path.join(a, &.{ victim, "out" }), .{});
    try Dir.cwd().setFilePermissions(io, victim, .fromMode(0o555), .{});
    const root = try fsx.openNoLinks(t.path, true);
    defer fsx.close(root);
    try fsx.deleteTreeAt(a, root, "tree");
    try std.testing.expectError(error.FileNotFound, Dir.cwd().access(io, try std.fs.path.join(a, &.{ t.path, "tree" }), .{}));
    try Dir.cwd().access(io, try std.fs.path.join(a, &.{ outside, "keep" }), .{});
}

test "existsInRoot resolves links inside the layer, never on the host (r30 #2)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const layer = try std.fs.path.join(a, &.{ t.path, "layer" });
    try Dir.cwd().createDirPath(io, layer);
    try Dir.cwd().symLink(io, "/etc", try std.fs.path.join(a, &.{ layer, "e" }), .{});
    try Dir.cwd().symLink(io, "../../../../../etc", try std.fs.path.join(a, &.{ layer, "up" }), .{});
    const fd = try fsx.openNoLinks(layer, true);
    defer fsx.close(fd);
    try std.testing.expect(fsx.existsInRoot(fd, "/e")); // the link itself
    try std.testing.expect(!fsx.existsInRoot(fd, "/e/passwd")); // host /etc/passwd is not reachable
    try std.testing.expect(!fsx.existsInRoot(fd, "up/passwd"));
}

test "acquireRef holds rm off until the reference is published (r30 a)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    try std.testing.expectError(error.NotFound, images.acquireRef(a, io, t.path, "ghost"));
    var ref = try images.acquireRef(a, io, t.path, "host");
    const Job = struct {
        path: []const u8,
        done: bool = false,
        in_use: bool = false,
        fn run(c: *@This()) void {
            var ar = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer ar.deinit();
            var mu: store.MetaUsers = .{ .io = io, .data_dir = c.path };
            const r = store.remove(ar.allocator(), io, c.path, "host", mu.users(), null) catch {
                c.done = true;
                return;
            };
            c.in_use = r == .in_use;
            c.done = true;
        }
    };
    var c: Job = .{ .path = t.path };
    const th = try std.Thread.spawn(.{}, Job.run, .{&c});
    var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 300 * std.time.ns_per_ms };
    _ = std.os.linux.nanosleep(&ts, null);
    try std.testing.expect(!@atomicLoad(bool, &c.done, .seq_cst)); // rm waits for the shared lock
    const idir = try std.fs.path.join(a, &.{ t.path, "instances", "i1" });
    try Dir.cwd().createDirPath(io, idir);
    try writeText(try std.fs.path.join(a, &.{ idir, "meta.json" }), "{\"image\":\"host\",\"state\":\"creating\"}\n");
    ref.release();
    th.join();
    try std.testing.expect(c.done and c.in_use);
    try std.testing.expect(store.exists(io, a, t.path, "host"));
}

test "openLayers: bind sources opened O_PATH and validated (r30 b)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    const ol = try images.openLayers(a, io, t.path, "host", null);
    defer images.closeLayers(ol);
    try std.testing.expect(ol.binds.len > 0);
    // Lower layers come back as pinned dir fds of the real layer dirs.
    try std.testing.expectEqual(@as(usize, 1), ol.lower.len);
    const want = try fsx.openNoLinks(try store.layerDir(a, t.path, "host"), true);
    defer fsx.close(want);
    try std.testing.expect((try fsx.fstat(ol.lower[0].fd)).same(try fsx.fstat(want)));
    for (ol.binds) |b| {
        try std.testing.expect(b.dst_rel.len > 0 and b.dst_rel[0] != '/');
        try std.testing.expect((try fsx.fstat(b.src_fd)).isDir());
        try std.testing.expect(b.flags.readonly and b.flags.nosuid and b.flags.nodev);
    }
    // A symlink in a source path, a type mismatch, or ".." in dst is refused.
    const link = try std.fs.path.join(a, &.{ t.path, "lnk" });
    try Dir.cwd().symLink(io, "/usr", link, .{});
    var bad: []const u8 = "";
    try std.testing.expectError(error.SymlinkInPath, store.openBinds(a, &.{.{ .src = try std.fs.path.join(a, &.{ link, "lib" }), .dst = "/usr/lib" }}, &bad));
    try std.testing.expectError(error.BindSourceMismatch, store.openBinds(a, &.{.{ .src = "/usr", .dst = "/usr", .file = true }}, &bad));
    try std.testing.expectError(error.BadBind, store.openBinds(a, &.{.{ .src = "/usr", .dst = "/usr/../etc" }}, &bad));
}

fn chmodPath(a: std.mem.Allocator, p: []const u8, mode: u32) !void {
    const z = try a.dupeZ(u8, p);
    if (std.os.linux.errno(std.os.linux.chmod(z.ptr, mode)) != .SUCCESS) return error.ChmodFailed;
}

test "store ancestry: a replaceable ancestor is refused; opens stay on the pinned store (h-c7 #1)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const anc = try std.fs.path.join(a, &.{ t.path, "anc" });
    const dd = try std.fs.path.join(a, &.{ anc, "data" });
    try Dir.cwd().createDirPath(io, dd);
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, dd, "host", "host", .{}, &d);
    // A group/other-writable (non-sticky) ancestor: anyone could swap it.
    try chmodPath(a, anc, 0o777);
    try std.testing.expectError(error.UntrustedStore, store.lock(a, io, dd));
    try std.testing.expectError(error.UntrustedStore, store.readManifest(a, io, dd, "host"));
    try std.testing.expectError(error.UntrustedStore, images.openLayers(a, io, dd, "host", null));
    try chmodPath(a, anc, 0o755);
    if (isRoot()) {
        // Owned by another user: refused too.
        const z = try a.dupeZ(u8, anc);
        _ = std.os.linux.chown(z.ptr, 65534, 65534);
        try std.testing.expectError(error.UntrustedStore, store.lock(a, io, dd));
        _ = std.os.linux.chown(z.ptr, 0, 0);
    }
    // Once locked, a swapped ancestor cannot redirect reads or layer opens.
    var l = try store.lock(a, io, dd);
    defer l.release();
    const moved = try std.fs.path.join(a, &.{ t.path, "anc-moved" });
    try Dir.rename(Dir.cwd(), anc, Dir.cwd(), moved, io);
    const evil = try std.fs.path.join(a, &.{ dd, "images", "evil" });
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ evil, "layer" }));
    try writeText(try std.fs.path.join(a, &.{ evil, "manifest.json" }), "{\"name\":\"evil\",\"kind\":\"base\",\"layers\":[\"evil\"]}");
    try std.testing.expect(store.existsAt(l.dir, "host"));
    try std.testing.expect(!store.existsAt(l.dir, "evil"));
    const m = try store.readManifestAt(a, l.dir, "host");
    try std.testing.expectEqualStrings("host", m.name);
    const lfd = try store.openLayerAt(l.dir, "host");
    fsx.close(lfd);
}

test "store: a symlinked image entry or manifest is never followed (h-c7 #1)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    const imgs = try store.imagesDir(a, t.path);
    try Dir.cwd().symLink(io, "host", try std.fs.path.join(a, &.{ imgs, "alias" }), .{});
    try std.testing.expectError(error.NotFound, store.readManifest(a, io, t.path, "alias"));
    try std.testing.expect(!store.exists(io, a, t.path, "alias"));
    // A manifest.json that is a symlink is not read either.
    const other = try std.fs.path.join(a, &.{ imgs, "other" });
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ other, "layer" }));
    try Dir.cwd().symLink(io, "../host/manifest.json", try std.fs.path.join(a, &.{ other, "manifest.json" }), .{});
    try std.testing.expectError(error.BadManifest, store.readManifest(a, io, t.path, "other"));
}

test "privileged dir: every descendant is validated; sticky chains void the hard-link exemption (h-c7 #2)" {
    if (!isRoot() or !haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    // Root-owned import root, user-owned descendant dir.
    const src = try std.fs.path.join(a, &.{ t.path, "src" });
    const usub = try std.fs.path.join(a, &.{ src, "user" });
    try Dir.cwd().createDirPath(io, usub);
    try writeText(try std.fs.path.join(a, &.{ usub, "f" }), "x");
    const uz = try a.dupeZ(u8, usub);
    _ = std.os.linux.chown(uz.ptr, 65534, 65534);
    const spec = try std.fmt.allocPrint(a, "dir:{s}", .{src});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "d1", &.{spec}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "only imports trusted trees") != null);
    // A root-owned sticky world-writable descendant is refused too.
    _ = std.os.linux.chown(uz.ptr, 0, 0);
    try chmodPath(a, usub, 0o1777);
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "d2", &.{spec}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "only imports trusted trees") != null);
    try chmodPath(a, usub, 0o755);
    // A hard link inside an exempt dir, but reached through sticky /tmp:
    // the exemption does not apply.
    const saved = builder.hardlink_dirs;
    defer builder.hardlink_dirs = saved;
    builder.hardlink_dirs = &.{t.path};
    try Dir.cwd().hardLink(try std.fs.path.join(a, &.{ usub, "f" }), Dir.cwd(), try std.fs.path.join(a, &.{ t.path, "f2" }), io, .{});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "d3", &.{spec}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "hard link") != null);
}

test "copy: a wide dir hits the scan budget; skipped entries are charged (h-c7 #4)" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const wide = try std.fs.path.join(a, &.{ t.path, "wide" });
    try Dir.cwd().createDirPath(io, wide);
    const wfd = try fsx.openNoLinks(wide, true);
    defer fsx.close(wfd);
    var i: usize = 0;
    while (i < 3000) : (i += 1) {
        var nb: [32]u8 = undefined;
        const n = try std.fmt.bufPrint(&nb, "f{d}", .{i});
        fsx.close(try fsx.createExcl(wfd, n, 0o644));
    }
    const spec = try std.fmt.allocPrint(a, "dir:{s}", .{wide});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "w1", &.{spec}, .{ .copy_max_entries = 100 }, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "limit") != null);
    // Fifos are skipped, not copied, but scanning them still costs budget.
    const fif = try std.fs.path.join(a, &.{ t.path, "fifos" });
    try Dir.cwd().createDirPath(io, fif);
    i = 0;
    while (i < 20) : (i += 1) {
        const p = try std.fmt.allocPrintSentinel(a, "{s}/p{d}", .{ fif, i }, 0);
        _ = std.os.linux.mknodat(std.os.linux.AT.FDCWD, p.ptr, std.os.linux.S.IFIFO | 0o644, 0);
    }
    const spec2 = try std.fmt.allocPrint(a, "dir:{s}", .{fif});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "w2", &.{spec2}, .{ .copy_max_entries = 10 }, &d));
    d = .{};
    _ = try builder.extend(a, io, t.path, "minimal", "w3", &.{spec2}, .{}, &d);
}

test "deleteTreeAt: an owner-unreadable dir is restored through the pinned inode (h-c7 #4)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const z = try std.fs.path.join(a, &.{ t.path, "tree", "zero" });
    try Dir.cwd().createDirPath(io, z);
    try writeText(try std.fs.path.join(a, &.{ z, "f" }), "x");
    const p = try fsx.openNoLinks(t.path, true);
    defer fsx.close(p);
    // chmodPinned changes the exact inode an O_PATH fd pins.
    try chmodPath(a, z, 0o000);
    const tree = try fsx.openDirAt(p, "tree");
    defer fsx.close(tree);
    const zp = try fsx.openPathAt(tree, "zero");
    try fsx.chmodPinned(zp, 0o300);
    try std.testing.expectEqual(@as(u32, 0o300), (try fsx.fstat(zp)).mode & 0o7777);
    fsx.close(zp);
    try chmodPath(a, z, 0o000);
    try fsx.deleteTreeAt(a, p, "tree");
    try std.testing.expectError(error.FileNotFound, Dir.cwd().access(io, try std.fs.path.join(a, &.{ t.path, "tree" }), .{}));
}

test "store entries: image dir, manifest and layer root validated on their opened fds (h2-c7 #1)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "host", "host", .{}, &d);
    const idir = try store.imageDir(a, t.path, "host");
    const man = try std.fs.path.join(a, &.{ idir, "manifest.json" });
    const lay = try store.layerDir(a, t.path, "host");
    // Group-writable image dir: anyone in the group could swap its entries.
    try chmodPath(a, idir, 0o775);
    try std.testing.expectError(error.UntrustedImage, store.readManifest(a, io, t.path, "host"));
    try std.testing.expect(!store.exists(io, a, t.path, "host"));
    try std.testing.expectError(error.UntrustedImage, images.openLayers(a, io, t.path, "host", null));
    try chmodPath(a, idir, 0o755);
    // World-writable layer root.
    try chmodPath(a, lay, 0o777);
    _ = try store.readManifest(a, io, t.path, "host");
    try std.testing.expectError(error.UntrustedImage, images.openLayers(a, io, t.path, "host", null));
    try std.testing.expectError(error.UntrustedImage, store.layersFor(a, io, t.path, "host"));
    {
        var r = store.acquireRef(a, io, t.path, "host");
        if (r) |*ref| ref.release() else |_| {}
        try std.testing.expectError(error.UntrustedImage, r);
    }
    try chmodPath(a, lay, 0o755);
    // Writable manifest, then a manifest with a second hard link.
    try chmodPath(a, man, 0o666);
    try std.testing.expectError(error.UntrustedImage, store.readManifest(a, io, t.path, "host"));
    try chmodPath(a, man, 0o444);
    const extra = try std.fs.path.join(a, &.{ t.path, "man-link" });
    try Dir.cwd().hardLink(man, Dir.cwd(), extra, io, .{});
    try std.testing.expectError(error.UntrustedImage, store.readManifest(a, io, t.path, "host"));
    try Dir.cwd().deleteFile(io, extra);
    _ = try store.readManifest(a, io, t.path, "host");
    if (isRoot()) {
        // Owned by another user than the store's owner.
        for ([_][]const u8{ idir, man, lay }) |p| {
            const z = try a.dupeZ(u8, p);
            _ = std.os.linux.chown(z.ptr, 65534, 65534);
            const r1 = store.readManifest(a, io, t.path, "host");
            const r2 = images.openLayers(a, io, t.path, "host", null);
            if (r2) |l| images.closeLayers(l) else |_| {}
            _ = std.os.linux.chown(z.ptr, 0, 0);
            if (p.ptr == lay.ptr) {
                _ = try r1;
            } else try std.testing.expectError(error.UntrustedImage, r1);
            try std.testing.expectError(error.UntrustedImage, r2);
        }
    }
    // An untrusted image can still be removed.
    try chmodPath(a, idir, 0o777);
    try std.testing.expectEqual(store.RemoveResult.removed, try store.remove(a, io, t.path, "host", .none, null));
    try std.testing.expect(Dir.cwd().access(io, idir, .{}) == error.FileNotFound);
}

test "store creation: nothing is created under an untrusted ancestor (h2-c7 #2)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const anc = try std.fs.path.join(a, &.{ t.path, "anc" });
    try Dir.cwd().createDirPath(io, anc);
    try chmodPath(a, anc, 0o777); // replaceable by anyone, not sticky
    const dd = try std.fs.path.join(a, &.{ anc, "data" });
    try std.testing.expectError(error.UntrustedStore, store.lock(a, io, dd));
    try std.testing.expect(Dir.cwd().access(io, dd, .{}) == error.FileNotFound);
    var d: builder.Diag = .{};
    try std.testing.expectError(error.BuildFailed, images.createWith(a, io, dd, "host", "host", .{}, &d));
    try std.testing.expect(Dir.cwd().access(io, dd, .{}) == error.FileNotFound);
    // Under a trusted ancestor the whole missing chain is created.
    try chmodPath(a, anc, 0o755);
    const deep = try std.fs.path.join(a, &.{ anc, "x", "y", "data" });
    var l = try store.lock(a, io, deep);
    l.release();
    try std.testing.expectEqual(@as(usize, 0), (try store.listNames(a, io, deep)).len);
    // A symlinked existing parent resolves to its target first.
    try Dir.cwd().symLink(io, "x", try std.fs.path.join(a, &.{ anc, "alias" }), .{});
    var l2 = try store.lock(a, io, try std.fs.path.join(a, &.{ anc, "alias", "z", "data" }));
    l2.release();
    try std.testing.expect(Dir.cwd().access(io, try std.fs.path.join(a, &.{ anc, "x", "z", "data", "images" }), .{}) != error.FileNotFound);
}

test "host:<link> across dirs: the binary sits at its realpath, the name is a link ($ORIGIN, h2-c7 #3)" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const opt = try std.fs.path.join(a, &.{ t.path, "opt", "bin" });
    const bin = try std.fs.path.join(a, &.{ t.path, "bin" });
    try Dir.cwd().createDirPath(io, opt);
    try Dir.cwd().createDirPath(io, bin);
    const real = try std.fs.path.join(a, &.{ opt, "env" });
    try Dir.cwd().copyFile("/usr/bin/env", Dir.cwd(), real, io, .{});
    try chmodPath(a, real, 0o755);
    const link = try std.fs.path.join(a, &.{ bin, "tool" });
    try Dir.cwd().symLink(io, "../opt/bin/env", link, .{});
    const spec = try std.fmt.allocPrint(a, "host:{s}", .{link});
    _ = try builder.extend(a, io, t.path, "minimal", "tool", &.{spec}, .{}, &d);
    const tl = try store.layerDir(a, t.path, "tool");
    const st_real = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ tl, real }), .{ .follow_symlinks = false });
    try std.testing.expectEqual(std.Io.File.Kind.file, st_real.kind);
    var buf: [4096]u8 = undefined;
    const n = try Dir.cwd().readLink(io, try std.fs.path.join(a, &.{ tl, link }), &buf);
    try std.testing.expectEqualStrings(real, buf[0..n]);
    if (isRoot()) {
        const merged = try std.fs.path.join(a, &.{ t.path, "merged" });
        try builder.copyTree(a, io, try store.layerDir(a, t.path, "minimal"), merged, .{ .overwrite = true });
        try builder.copyTree(a, io, tl, merged, .{ .overwrite = true });
        const r = try std.process.run(a, io, .{ .argv = &.{ "chroot", merged, link, "-i", "A=1" } });
        try std.testing.expectEqualStrings("A=1\n", r.stdout);
    }
}

test "privileged dir: a foreign-owned fifo is refused before the type filter (h2-c7 #4)" {
    if (!isRoot() or !haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const src = try std.fs.path.join(a, &.{ t.path, "src" });
    try Dir.cwd().createDirPath(io, src);
    const fifo = try a.dupeZ(u8, try std.fs.path.join(a, &.{ src, "pipe" }));
    try std.testing.expect(std.os.linux.errno(std.os.linux.mknodat(std.os.linux.AT.FDCWD, fifo.ptr, std.os.linux.S.IFIFO | 0o600, 0)) == .SUCCESS);
    _ = std.os.linux.chown(fifo.ptr, 65534, 65534);
    const spec = try std.fmt.allocPrint(a, "dir:{s}", .{src});
    d = .{};
    try std.testing.expectError(error.BuildFailed, builder.extend(a, io, t.path, "minimal", "f1", &.{spec}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "only imports trusted trees") != null);
    // Root-owned fifo: skipped as before, the build succeeds.
    _ = std.os.linux.chown(fifo.ptr, 0, 0);
    d = .{};
    _ = try builder.extend(a, io, t.path, "minimal", "f2", &.{spec}, .{}, &d);
}

test "MetaUsers: fd-anchored walk, symlinked instance dirs never followed (h2-c7 meta)" {
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    const running = "{\"image\":\"host\",\"state\":\"running\"}";
    const inst = try std.fs.path.join(a, &.{ t.path, "instances" });
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ inst, "i1" }));
    try writeText(try std.fs.path.join(a, &.{ inst, "i1", "meta.json" }), running);
    // An instance entry that is a symlink to a dir elsewhere is skipped.
    const away = try std.fs.path.join(a, &.{ t.path, "away" });
    try Dir.cwd().createDirPath(io, away);
    try writeText(try std.fs.path.join(a, &.{ away, "meta.json" }), running);
    try Dir.cwd().symLink(io, away, try std.fs.path.join(a, &.{ inst, "i2" }), .{});
    // So is a meta.json that is a symlink.
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ inst, "i3" }));
    try Dir.cwd().symLink(io, try std.fs.path.join(a, &.{ away, "meta.json" }), try std.fs.path.join(a, &.{ inst, "i3", "meta.json" }), .{});
    // A trash dir is being destroyed.
    try Dir.cwd().createDirPath(io, try std.fs.path.join(a, &.{ inst, ".trash-i4" }));
    try writeText(try std.fs.path.join(a, &.{ inst, ".trash-i4", "meta.json" }), running);
    var mu: store.MetaUsers = .{ .io = io, .data_dir = t.path };
    const u = mu.users();
    const ids = try u.usersOf(u.ptr, a, "host");
    try std.testing.expectEqual(@as(usize, 1), ids.len);
    try std.testing.expectEqualStrings("i1", ids[0]);
    // A replaceable instances/ dir or ancestor is an error, not "no users".
    try chmodPath(a, inst, 0o777);
    try std.testing.expectError(error.UntrustedStore, u.usersOf(u.ptr, a, "host"));
    try chmodPath(a, inst, 0o755);
    try chmodPath(a, t.path, 0o777);
    try std.testing.expectError(error.UntrustedStore, u.usersOf(u.ptr, a, "host"));
    try chmodPath(a, t.path, 0o755);
    // A symlinked instances/ is refused, not followed.
    const dd2 = try std.fs.path.join(a, &.{ t.path, "dd2" });
    try Dir.cwd().createDirPath(io, dd2);
    try Dir.cwd().symLink(io, inst, try std.fs.path.join(a, &.{ dd2, "instances" }), .{});
    var mu2: store.MetaUsers = .{ .io = io, .data_dir = dd2 };
    const um2 = mu2.users();
    try std.testing.expectError(error.NotDir, um2.usersOf(um2.ptr, a, "host"));
    // No instances/ at all: no users.
    var mu3: store.MetaUsers = .{ .io = io, .data_dir = away };
    const um3 = mu3.users();
    try std.testing.expectEqual(@as(usize, 0), (try um3.usersOf(um3.ptr, a, "host")).len);
}

test "create agent: copied userland, closure, passwd/gitconfig, mountpoints, size cap" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    var rep: builder.AgentReport = .{};
    const m = builder.createAgentReport(a, io, t.path, "agent", .{}, &d, &rep) catch |e| switch (e) {
        // A host without git or CA certs: covered by the refusal test below.
        error.BinaryMissing => return error.SkipZigTest,
        else => return e,
    };
    try std.testing.expectEqualStrings("base", m.kind);
    try std.testing.expect(m.size_bytes < builder.agent_max_bytes);
    const layer = try store.layerDir(a, t.path, "agent");
    const git_real = rep.host.git.?.real;
    for ([_][]const u8{ "bin/busybox", "etc/ssl/certs/ca-certificates.crt", "etc/gitconfig", "etc/profile", git_real[1..] }) |f| {
        const s = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, f }), .{});
        try std.testing.expectEqual(std.Io.File.Kind.file, s.kind);
    }
    // bash (claude's Bash tool needs it) at its realpath, linked from /bin
    // and /usr/bin, with its libraries (resolved below like git's).
    const bash_real = rep.host.bash.?.real;
    _ = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, bash_real }), .{});
    for ([_][]const u8{ "/bin/bash", "/usr/bin/bash" }) |l| {
        if (std.mem.eql(u8, l, bash_real)) continue;
        var lb: [256]u8 = undefined;
        const n = try Dir.cwd().readLink(io, try std.fs.path.join(a, &.{ layer, l }), &lb);
        try std.testing.expectEqualStrings(bash_real, lb[0..n]);
    }
    var bd: builder.Diag = .{};
    const blibs = try builder.resolveLibs(a, io, bash_real, &builder.lib_dirs, &bd);
    defer builder.closeLibs(blibs);
    for (blibs) |lib| _ = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, lib.dir_real, std.fs.path.basename(lib.path) }), .{});
    // An agent image without /bin/bash (built before jf2-agentpath) is named.
    try std.testing.expect(images.agentImageProblem(a, io, t.path, "agent") == null);
    {
        const bin = try std.fmt.allocPrintSentinel(a, "{s}/bin", .{layer}, 0);
        _ = std.os.linux.chmod(bin, 0o755);
        _ = std.os.linux.unlink(try std.fmt.allocPrintSentinel(a, "{s}/bin/bash", .{layer}, 0));
        defer _ = std.os.linux.chmod(bin, 0o555);
        try std.testing.expectEqualStrings(images.agent_predates_bash, images.agentImageProblem(a, io, t.path, "agent").?);
        _ = std.os.linux.symlink(try a.dupeZ(u8, bash_real), try std.fmt.allocPrintSentinel(a, "{s}/bin/bash", .{layer}, 0));
    }
    const prof = try Dir.cwd().readFileAlloc(io, try std.fs.path.join(a, &.{ layer, "etc/profile" }), a, .limited(4096));
    try std.testing.expect(std.mem.indexOf(u8, prof, "export SHELL=/bin/bash\n") != null);
    for ([_][]const u8{ "opt/pelican/agents/claude", "opt/pelican/agents/codex", "tmp", "workspace" }) |dir| {
        const s = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, dir }), .{});
        try std.testing.expectEqual(std.Io.File.Kind.directory, s.kind);
    }
    const pw = try Dir.cwd().readFileAlloc(io, try std.fs.path.join(a, &.{ layer, "etc/passwd" }), a, .limited(4096));
    try std.testing.expect(std.mem.startsWith(u8, pw, "root:x:0:0:pelican agent:/workspace:/bin/sh\n"));
    const gc = try Dir.cwd().readFileAlloc(io, try std.fs.path.join(a, &.{ layer, "etc/gitconfig" }), a, .limited(4096));
    try std.testing.expect(std.mem.indexOf(u8, gc, "email = agent@pelican.invalid") != null);
    try std.testing.expect(std.mem.indexOf(u8, gc, "directory = /workspace\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, gc, "directory = *") == null);
    const ca = try Dir.cwd().readFileAlloc(io, try std.fs.path.join(a, &.{ layer, "etc/ssl/certs/ca-certificates.crt" }), a, .limited(8 << 20));
    try std.testing.expect(std.mem.indexOf(u8, ca, "-----BEGIN CERTIFICATE-----") != null);
    if (rep.host.git_remote_http) |rh| {
        var buf: [256]u8 = undefined;
        const dir = std.fs.path.dirname(rh.real).?;
        const n = try Dir.cwd().readLink(io, try std.fmt.allocPrint(a, "{s}{s}/git-remote-https", .{ layer, dir }), &buf);
        try std.testing.expectEqualStrings("git-remote-http", buf[0..n]);
    }
    // Every DT_NEEDED of the copied git resolves inside the layer.
    var dd: builder.Diag = .{};
    const libs = try builder.resolveLibs(a, io, git_real, &builder.lib_dirs, &dd);
    defer builder.closeLibs(libs);
    for (libs) |lib| {
        const p = try std.fs.path.join(a, &.{ layer, lib.dir_real, std.fs.path.basename(lib.path) });
        _ = try Dir.cwd().statFile(io, p, .{});
    }
    // The copied git runs through the copied loader on the copied libs only
    // (no chroot: works rootless, and git wants a /dev/null a bare layer
    // lacks).
    if (libs.len > 0) {
        var lp: std.ArrayList(u8) = .empty;
        for (libs[1..]) |lib| {
            const dir = try std.fs.path.join(a, &.{ layer, lib.dir_real });
            if (std.mem.indexOf(u8, lp.items, dir) != null) continue;
            if (lp.items.len > 0) try lp.append(a, ':');
            try lp.appendSlice(a, dir);
        }
        const ld = try std.fs.path.join(a, &.{ layer, libs[0].dir_real, std.fs.path.basename(libs[0].path) });
        const r = try std.process.run(a, io, .{ .argv = &.{ ld, "--library-path", lp.items, try std.fs.path.join(a, &.{ layer, git_real }), "--version" } });
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, r.term);
        try std.testing.expect(std.mem.startsWith(u8, r.stdout, "git version"));
    }
    // A tiny cap stops the build during the copy (busybox alone is ~2 MB),
    // with a clear message, publishing nothing.
    var d2: builder.Diag = .{};
    try std.testing.expectError(error.BuildFailed, builder.createAgent(a, io, t.path, "agent2", .{ .agent_max_bytes = 1024 * 1024 }, &d2));
    try std.testing.expect(std.mem.indexOf(u8, d2.msg(), "size cap of 1048576 bytes during the copy") != null);
    try std.testing.expect(!store.exists(io, a, t.path, "agent2"));
}

test "create agent refuses without git, names the package" {
    var t = try Tmp.init();
    defer t.deinit();
    var d: builder.Diag = .{};
    try std.testing.expectError(error.BinaryMissing, images.createWith(t.arena(), io, t.path, "agent", "agent", .{ .path_env = "/nonexistent-a2image" }, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "apt install git") != null);
    try std.testing.expectEqual(@as(usize, 0), (try store.listNames(t.arena(), io, t.path)).len);
}

test "extend bind: spec: validated, recorded as a read-only bind with a mountpoint" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    const m = try builder.extend(a, io, t.path, "minimal", "m-b", &.{ "bind:/usr/bin:/opt/pelican/agents/claude", "bind:/usr/bin/env:/opt/x/env" }, .{}, &d);
    try std.testing.expectEqual(@as(usize, 2), m.binds.len);
    var saw_dir = false;
    var saw_file = false;
    for (m.binds) |b| {
        if (std.mem.eql(u8, b.dst, "/opt/pelican/agents/claude")) {
            saw_dir = !b.file;
            try std.testing.expectEqualStrings("/usr/bin", b.src);
        }
        if (std.mem.eql(u8, b.dst, "/opt/x/env")) saw_file = b.file;
    }
    try std.testing.expect(saw_dir and saw_file);
    const layer = try store.layerDir(a, t.path, "m-b");
    const s = try Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ layer, "opt/pelican/agents/claude" }), .{});
    try std.testing.expectEqual(std.Io.File.Kind.directory, s.kind);
    for ([_][]const u8{ "bind:/usr/bin", "bind:usr:/x", "bind:/usr:/", "bind:/usr:/proc/x", "bind:/usr:/workspace", "bind:/usr:/a/../b", "bind:/nonexistent-a2:/x" }) |w| {
        d = .{};
        try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "m-bad", &.{w}, .{}, &d));
        try std.testing.expect(d.msg().len > 0);
    }
}

test "bind: spec refuses policy-denied sources and dirs holding a socket" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    for ([_][]const u8{ "bind:/:/opt/x", "bind:/etc:/opt/x", "bind:/root:/opt/x", "bind:/dev:/opt/x" }) |w| {
        d = .{};
        try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "m-bad", &.{w}, .{}, &d));
        try std.testing.expect(std.mem.indexOf(u8, d.msg(), "refusing source") != null);
    }
    // The data dir itself (and anything under it).
    d = .{};
    try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "m-bad", &.{try std.fmt.allocPrint(a, "bind:{s}/images:/opt/x", .{t.path})}, .{}, &d));
    // Configured pelican dirs.
    const cfg = try std.fmt.allocPrint(a, "{s}-cfg", .{t.path});
    try Dir.cwd().createDirPath(io, cfg);
    defer Dir.cwd().deleteTree(io, cfg) catch {};
    d = .{};
    try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "m-bad", &.{try std.fmt.allocPrint(a, "bind:{s}:/opt/x", .{cfg})}, .{ .deny_bind_roots = &.{cfg} }, &d));
    // A unix socket two levels down.
    const sd = try std.fmt.allocPrint(a, "{s}-sock/sub", .{t.path});
    try Dir.cwd().createDirPath(io, sd);
    defer Dir.cwd().deleteTree(io, std.fs.path.dirname(sd).?) catch {};
    const sp = try std.fmt.allocPrintSentinel(a, "{s}/s.sock", .{sd}, 0);
    const fd: i32 = @intCast(std.os.linux.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM, 0));
    defer _ = std.os.linux.close(fd);
    var addr: std.os.linux.sockaddr.un = .{ .family = std.os.linux.AF.UNIX, .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..sp.len], sp);
    try std.testing.expectEqual(@as(usize, 0), std.os.linux.bind(fd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un)));
    d = .{};
    try std.testing.expectError(error.BadSpec, builder.extend(a, io, t.path, "minimal", "m-bad", &.{try std.fmt.allocPrint(a, "bind:{s}:/opt/x", .{std.fs.path.dirname(sd).?})}, .{}, &d));
    try std.testing.expect(std.mem.indexOf(u8, d.msg(), "socket") != null);
}

test "openLayersFor unix: a host-bind image is refused before any bind scan (dx-net-r3)" {
    if (!haveStaticBusybox()) return error.SkipZigTest;
    var t = try Tmp.init();
    defer t.deinit();
    const a = t.arena();
    var d: builder.Diag = .{};
    _ = try images.createWith(a, io, t.path, "minimal", "minimal", .{}, &d);
    _ = try builder.extend(a, io, t.path, "minimal", "m-b", &.{"bind:/usr/bin:/opt/pelican/agents/claude"}, .{}, &d);
    // Without unix_sockets the custom bind is scanned at launch.
    const before = images.bind_scans;
    const ol = try images.openLayers(a, io, t.path, "m-b", null);
    images.closeLayers(ol);
    try std.testing.expectEqual(before + 1, images.bind_scans);
    // With unix_sockets the launch is refused with no scan (and no bind opened).
    var failed: []const u8 = "";
    try std.testing.expectError(error.UnixHostBind, images.openLayersFor(a, io, t.path, "m-b", &failed, true));
    try std.testing.expectEqualStrings("/usr/bin", failed);
    try std.testing.expectEqual(before + 1, images.bind_scans);
    // A sealed image (no binds) still opens.
    const ok = try images.openLayersFor(a, io, t.path, "minimal", null, true);
    images.closeLayers(ok);
}
