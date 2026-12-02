//! archive: `.tar.zst` of a directory tree, for the StorageBackend (card
//! p6-store): checkpoint export/import and workspace offload.
//!
//! Writing: a POSIX tar (ustar headers, a PAX record for long paths, big
//! sizes or ids, and `SCHILY.xattr.*` for the attributes a snapshot copy
//! keeps: snapshot.xattrAllowed) wrapped in one zstd frame of raw blocks
//! (zstd's stored mode: std has a decoder only, so the frame is valid zstd
//! that `zstd -d` and `tar --zstd` read, just not compressed). Entries are
//! opened the way snapshot.zig opens them (O_PATH first, every decision on
//! that fd's own metadata); regular files, dirs, symlinks and overlay
//! whiteouts (char 0:0) are kept, anything else (fifos, devices, sockets)
//! is skipped.
//!
//! Reading: any zstd frames (std.compress.zstd, so archives compressed by
//! real zstd import too) holding a tar. Every path is checked (relative,
//! no `..`, no empty or `.` component, at most 4 KiB) and every parent is
//! opened with O_NOFOLLOW from the target dir, so an entry can never land
//! outside it or through a symlink the archive made. Entries and bytes are
//! capped by the caller; PAX / GNU long-name headers count against the
//! byte cap and at most `max_meta` of them per entry (freed per entry).
//! Hard links become links within the target only.
//!
//! What an archive cannot carry onto the host (review r205): owners come
//! from `UnpackOptions.owner` (the target instance's ids) unless the
//! caller verified the archive is its own; setuid/setgid bits are always
//! cleared; only `user.*` xattrs are set (`trusted.overlay.*` too for a
//! verified own overlay upper dir), never `security.*`; device nodes,
//! block devices and fifos are refused (an overlay whiteout, char 0:0, is
//! not a device and is kept).
const std = @import("std");
const linux = std.os.linux;
const snap = @import("snapshot.zig");

pub const Error = error{ OutOfMemory, TooManyEntries, TooDeep, OverBudget, NoSpaceLeft, AccessDenied, NotFound, IoFailed, Corrupt, BadPath, Refused, Canceled };

/// Limits the reader enforces, shared with the writer: the packer refuses
/// (error.Refused) an entry the unpacker would reject, so an archive that
/// was written always comes back (review r211: an offload clears the only
/// local copy once its archive is stored).
/// PAX / GNU long-name bytes one entry may carry.
pub const max_meta_entry: u64 = 64 * 1024;
/// Bytes of one entry path (and hard-link target).
pub const max_path: usize = 4096;

fn ok(r: usize) bool {
    return linux.errno(r) == .SUCCESS;
}

fn errOf(r: usize) Error {
    return snap.errOf(r);
}

fn writeAll(fd: i32, data: []const u8) Error!void {
    var off: usize = 0;
    while (off < data.len) {
        const r = linux.write(fd, data[off..].ptr, data.len - off);
        if (linux.errno(r) == .INTR) continue;
        if (!ok(r)) return errOf(r);
        off += r;
    }
}

// ---- zstd frame of raw blocks --------------------------------------------------------

pub const zstd_magic = [4]u8{ 0x28, 0xB5, 0x2F, 0xFD };
const block_max = 128 * 1024;

/// Streams bytes into `fd` as one zstd frame of raw (stored) blocks.
pub const ZstWriter = struct {
    fd: i32,
    buf: []u8,
    len: usize = 0,
    /// Bytes written to `fd` (the archive's size).
    out: u64 = 0,
    /// Uncompressed bytes fed in.
    in: u64 = 0,

    pub fn init(fd: i32, buf: []u8) Error!ZstWriter {
        std.debug.assert(buf.len >= block_max);
        var w: ZstWriter = .{ .fd = fd, .buf = buf[0..block_max] };
        // Frame header: descriptor 0 (no single segment, no content size,
        // no checksum, no dictionary), window 1 MiB (exponent 10).
        const hdr = zstd_magic ++ [2]u8{ 0x00, 10 << 3 };
        try writeAll(fd, &hdr);
        w.out = hdr.len;
        return w;
    }

    fn block(w: *ZstWriter, last: bool) Error!void {
        const h: u32 = (@as(u32, @intCast(w.len)) << 3) | @intFromBool(last);
        const hb = [3]u8{ @truncate(h), @truncate(h >> 8), @truncate(h >> 16) };
        try writeAll(w.fd, &hb);
        try writeAll(w.fd, w.buf[0..w.len]);
        w.out += 3 + w.len;
        w.len = 0;
    }

    pub fn write(w: *ZstWriter, data: []const u8) Error!void {
        var d = data;
        w.in += d.len;
        while (d.len > 0) {
            if (w.len == w.buf.len) try w.block(false);
            const n = @min(d.len, w.buf.len - w.len);
            @memcpy(w.buf[w.len..][0..n], d[0..n]);
            w.len += n;
            d = d[n..];
        }
    }

    pub fn zeros(w: *ZstWriter, n: usize) Error!void {
        const z = [_]u8{0} ** 1024;
        var left = n;
        while (left > 0) {
            const k = @min(left, z.len);
            try w.write(z[0..k]);
            left -= k;
        }
    }

    /// The last block (possibly empty). The frame is complete after it.
    pub fn finish(w: *ZstWriter) Error!void {
        try w.block(true);
    }
};

// ---- tar writer ------------------------------------------------------------------------

pub const PackOptions = struct {
    /// Top-level names to include (absent ones are skipped); null = all.
    only: ?[]const []const u8 = null,
    /// Paths relative to the root that are left out (snapshot.credential_files under agent/).
    exclude: []const []const u8 = &.{},
    max_entries: u64 = 1 << 20,
    max_depth: u32 = 128,
    /// Set by another thread: stop between entries (error.Canceled).
    cancel: ?*const std.atomic.Value(bool) = null,
};

pub const PackStats = struct {
    entries: u64 = 0,
    files: u64 = 0,
    /// File data bytes archived.
    data: u64 = 0,
    /// PAX header bytes written (extraction charges them with `data`:
    /// a restore needs `data + meta`, not the allocated blocks).
    meta: u64 = 0,
    skipped: u64 = 0,
    /// Archive bytes written.
    archive: u64 = 0,
};

const Packer = struct {
    gpa: std.mem.Allocator,
    z: *ZstWriter,
    o: PackOptions,
    st: *PackStats,
    data: []u8,

    fn octal(field: []u8, v: u64) bool {
        // field.len-1 digits + NUL.
        const digits = field.len - 1;
        if (digits < 22 and v >= (@as(u64, 1) << @intCast(3 * digits))) return false;
        var x = v;
        var i: usize = digits;
        while (i > 0) {
            i -= 1;
            field[i] = '0' + @as(u8, @intCast(x & 7));
            x >>= 3;
        }
        field[digits] = 0;
        return true;
    }

    fn paxRecord(list: *std.ArrayList(u8), a: std.mem.Allocator, key: []const u8, val: []const u8) !void {
        // "<len> <key>=<val>\n" where len counts itself.
        const body = key.len + val.len + 3; // ' ', '=', '\n'
        var len = body + 1;
        while (true) {
            var b: [24]u8 = undefined;
            const s = std.fmt.bufPrint(&b, "{d}", .{len}) catch unreachable;
            if (s.len + body == len) break;
            len = s.len + body;
        }
        try list.print(a, "{d} {s}={s}\n", .{ len, key, val });
    }

    fn header(p: *Packer, path: []const u8, typeflag: u8, stx: linux.Statx, size: u64, link: []const u8, xattrs: []const u8) Error!void {
        var pax: std.ArrayList(u8) = .empty;
        defer pax.deinit(p.gpa);
        var h = [_]u8{0} ** 512;
        const name_ok = path.len < 100;
        if (name_ok) @memcpy(h[0..path.len], path) else {
            paxRecord(&pax, p.gpa, "path", path) catch return error.OutOfMemory;
            const cut = @min(path.len, 99);
            @memcpy(h[0..cut], path[0..cut]);
        }
        _ = octal(h[100..108], stx.mode & 0o7777);
        if (!octal(h[108..116], stx.uid)) {
            var b: [16]u8 = undefined;
            paxRecord(&pax, p.gpa, "uid", std.fmt.bufPrint(&b, "{d}", .{stx.uid}) catch unreachable) catch return error.OutOfMemory;
            _ = octal(h[108..116], 0);
        }
        if (!octal(h[116..124], stx.gid)) {
            var b: [16]u8 = undefined;
            paxRecord(&pax, p.gpa, "gid", std.fmt.bufPrint(&b, "{d}", .{stx.gid}) catch unreachable) catch return error.OutOfMemory;
            _ = octal(h[116..124], 0);
        }
        if (!octal(h[124..136], size)) {
            var b: [24]u8 = undefined;
            paxRecord(&pax, p.gpa, "size", std.fmt.bufPrint(&b, "{d}", .{size}) catch unreachable) catch return error.OutOfMemory;
            _ = octal(h[124..136], 0);
        }
        _ = octal(h[136..148], @intCast(@max(stx.mtime.sec, 0)));
        h[156] = typeflag;
        if (link.len < 100) @memcpy(h[157..][0..link.len], link) else paxRecord(&pax, p.gpa, "linkpath", link) catch return error.OutOfMemory;
        @memcpy(h[257..263], "ustar\x00");
        @memcpy(h[263..265], "00");
        _ = octal(h[329..337], 0);
        _ = octal(h[337..345], 0);
        // xattrs: NUL-separated "name\x00value-len(u32 le)value" blobs from listXattrs.
        var xs = xattrs;
        while (xs.len > 0) {
            const nz = std.mem.indexOfScalar(u8, xs, 0) orelse break;
            const name = xs[0..nz];
            if (xs.len < nz + 5) break;
            const vl = std.mem.readInt(u32, xs[nz + 1 ..][0..4], .little);
            if (xs.len < nz + 5 + vl) break;
            const val = xs[nz + 5 ..][0..vl];
            var kb: [300]u8 = undefined;
            const k = std.fmt.bufPrint(&kb, "SCHILY.xattr.{s}", .{name}) catch break;
            paxRecord(&pax, p.gpa, k, val) catch return error.OutOfMemory;
            xs = xs[nz + 5 + vl ..];
        }
        // What the unpacker would refuse is never written (max_meta_entry,
        // max_path): the caller keeps its local copy.
        if (pax.items.len > max_meta_entry) return error.Refused;
        if (std.mem.trimEnd(u8, path, "/").len > max_path) return error.Refused;
        if (pax.items.len > 0) {
            p.st.meta +|= pax.items.len;
            var ph = [_]u8{0} ** 512;
            const pn = "PaxHeader";
            @memcpy(ph[0..pn.len], pn);
            _ = octal(ph[100..108], 0o644);
            _ = octal(ph[108..116], 0);
            _ = octal(ph[116..124], 0);
            _ = octal(ph[124..136], pax.items.len);
            _ = octal(ph[136..148], 0);
            ph[156] = 'x';
            @memcpy(ph[257..263], "ustar\x00");
            @memcpy(ph[263..265], "00");
            checksum(&ph);
            try p.z.write(&ph);
            try p.z.write(pax.items);
            try p.z.zeros(pad(pax.items.len));
        }
        checksum(&h);
        try p.z.write(&h);
    }

    fn listXattrs(p: *Packer, fd: i32, out: *std.ArrayList(u8)) void {
        var names: [4096]u8 = undefined;
        const r = linux.flistxattr(fd, &names, names.len);
        if (!ok(r) or r == 0) return;
        var val: [4096]u8 = undefined;
        var it = std.mem.splitScalar(u8, names[0..r], 0);
        while (it.next()) |n| {
            if (n.len == 0 or n.len >= 255 or !snap.xattrAllowed(n)) continue;
            var nb: [256]u8 = undefined;
            @memcpy(nb[0..n.len], n);
            nb[n.len] = 0;
            const g = linux.fgetxattr(fd, @ptrCast(&nb), &val, val.len);
            if (!ok(g)) continue;
            out.appendSlice(p.gpa, n) catch return;
            out.append(p.gpa, 0) catch return;
            var lb: [4]u8 = undefined;
            std.mem.writeInt(u32, &lb, @intCast(g), .little);
            out.appendSlice(p.gpa, &lb) catch return;
            out.appendSlice(p.gpa, val[0..g]) catch return;
        }
    }

    fn excluded(p: *Packer, rel: []const u8) bool {
        for (p.o.exclude) |x| if (std.mem.eql(u8, x, rel)) return true;
        return false;
    }

    fn walk(p: *Packer, dir: i32, rel: []const u8, depth: u32, top: bool) Error!void {
        if (depth >= p.o.max_depth) return error.TooDeep;
        const buf = try p.gpa.alloc(u8, 8192);
        defer p.gpa.free(buf);
        _ = linux.lseek(dir, 0, 0);
        var it: snap.DirIter = .{ .fd = dir, .buf = buf };
        // Names are sorted per directory: the same tree gives the same archive.
        var names: std.ArrayList([:0]u8) = .empty;
        defer {
            for (names.items) |n| p.gpa.free(n);
            names.deinit(p.gpa);
        }
        while (try it.next()) |name| {
            if (top) if (p.o.only) |only| {
                const keep = for (only) |o| {
                    if (std.mem.eql(u8, o, name)) break true;
                } else false;
                if (!keep) continue;
            };
            try names.append(p.gpa, try p.gpa.dupeZ(u8, name));
        }
        std.mem.sort([:0]u8, names.items, {}, struct {
            fn lt(_: void, x: [:0]u8, y: [:0]u8) bool {
                return std.mem.lessThan(u8, x, y);
            }
        }.lt);
        for (names.items) |name| {
            const child = if (rel.len == 0) try p.gpa.dupe(u8, name) else try std.fmt.allocPrint(p.gpa, "{s}/{s}", .{ rel, name });
            defer p.gpa.free(child);
            if (p.excluded(child)) continue;
            try p.entry(dir, name, child, depth);
        }
    }

    fn entry(p: *Packer, dir: i32, name: [:0]const u8, rel: []const u8, depth: u32) Error!void {
        const pe = try snap.openPath(dir, name.ptr);
        defer snap.closeFd(pe.fd);
        const stx = pe.stx;
        p.st.entries += 1;
        if (p.st.entries > p.o.max_entries) return error.TooManyEntries;
        if (p.o.cancel) |c| if (c.load(.acquire)) return error.Canceled;
        var xa: std.ArrayList(u8) = .empty;
        defer xa.deinit(p.gpa);
        switch (stx.mode & linux.S.IFMT) {
            linux.S.IFDIR => {
                const sd = try snap.reopenDir(pe.fd, stx);
                defer snap.closeFd(sd);
                p.listXattrs(sd, &xa);
                const dn = try std.fmt.allocPrint(p.gpa, "{s}/", .{rel});
                defer p.gpa.free(dn);
                try p.header(dn, '5', stx, 0, "", xa.items);
                try p.walk(sd, rel, depth + 1, false);
            },
            linux.S.IFREG => {
                const sf = try snap.reopen(pe.fd, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NONBLOCK = true }, stx);
                defer snap.closeFd(sf);
                p.listXattrs(sf, &xa);
                try p.header(rel, '0', stx, stx.size, "", xa.items);
                var left: u64 = stx.size;
                var off: u64 = 0;
                while (left > 0) {
                    // Per chunk, not per file: one huge file stops too (r215).
                    if (p.o.cancel) |c| if (c.load(.acquire)) return error.Canceled;
                    const want: usize = @intCast(@min(left, p.data.len));
                    const r = linux.pread(sf, p.data.ptr, want, @intCast(off));
                    if (linux.errno(r) == .INTR) continue;
                    if (!ok(r)) return errOf(r);
                    // Shrunk while archiving: the header's size is kept, zero-filled.
                    if (r == 0) {
                        try p.z.zeros(@intCast(left));
                        off += left;
                        break;
                    }
                    try p.z.write(p.data[0..r]);
                    left -= r;
                    off += r;
                }
                try p.z.zeros(pad(stx.size));
                p.st.files += 1;
                p.st.data +|= stx.size;
            },
            linux.S.IFLNK => {
                var tb: [4097]u8 = undefined;
                const n = linux.readlinkat(pe.fd, "", &tb, tb.len - 1);
                if (!ok(n)) return errOf(n);
                if (n >= tb.len - 1) return error.IoFailed;
                try p.header(rel, '2', stx, 0, tb[0..n], "");
            },
            linux.S.IFCHR => {
                if (stx.rdev_major != 0 or stx.rdev_minor != 0) {
                    p.st.skipped += 1;
                    return;
                }
                try p.header(rel, '3', stx, 0, "", "");
            },
            else => p.st.skipped += 1,
        }
    }
};

fn pad(n: u64) usize {
    return @intCast((512 - n % 512) % 512);
}

fn checksum(h: *[512]u8) void {
    @memset(h[148..156], ' ');
    var sum: u32 = 0;
    for (h) |b| sum += b;
    var b: [8]u8 = undefined;
    _ = std.fmt.bufPrint(&b, "{o:0>6}", .{sum}) catch unreachable;
    @memcpy(h[148..154], b[0..6]);
    h[154] = 0;
    h[155] = ' ';
}

/// Archive the tree under `root` (an open dir) into `out` (a file opened
/// for writing, at its start) as `.tar.zst`.
pub fn pack(gpa: std.mem.Allocator, root: i32, out: i32, o: PackOptions) Error!PackStats {
    const zbuf = try gpa.alloc(u8, block_max);
    defer gpa.free(zbuf);
    const data = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(data);
    var z = try ZstWriter.init(out, zbuf);
    var st: PackStats = .{};
    var p: Packer = .{ .gpa = gpa, .z = &z, .o = o, .st = &st, .data = data };
    try p.walk(root, "", 0, true);
    try z.zeros(1024);
    try z.finish();
    st.archive = z.out;
    return st;
}

// ---- reader --------------------------------------------------------------------------

/// A blocking std.Io.Reader over a file descriptor.
pub const FdReader = struct {
    fd: i32,
    reader: std.Io.Reader,

    pub fn init(fd: i32, buf: []u8) FdReader {
        return .{ .fd = fd, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buf, .seek = 0, .end = 0 } };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *FdReader = @alignCast(@fieldParentPtr("reader", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        while (true) {
            const rc = linux.read(self.fd, dest.ptr, dest.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.EndOfStream;
                    w.advance(rc);
                    return rc;
                },
                .INTR => {},
                else => return error.ReadFailed,
            }
        }
    }
};

pub const UnpackOptions = struct {
    /// Set owners (root); false: the caller owns everything.
    chown: bool = false,
    /// With `chown`: every entry gets these ids (the target instance's),
    /// whatever the archive records. null = the archive's own ids, only for
    /// an archive this host wrote and verified (an offload, sha256-checked).
    owner: ?snap.Ids = null,
    /// Also set `trusted.overlay.*` xattrs (a verified own overlay upper
    /// dir); otherwise only `user.*`.
    overlay_xattrs: bool = false,
    /// PAX / GNU long-name bytes one entry may carry.
    max_meta: u64 = max_meta_entry,
    /// Set by another thread: stop between entries (error.Canceled).
    cancel: ?*const std.atomic.Value(bool) = null,
    max_entries: u64 = 1 << 20,
    /// Data bytes the extraction may write.
    max_bytes: u64 = std.math.maxInt(u64),
    /// Top-level names that may appear; null = any.
    only: ?[]const []const u8 = null,
};

pub const UnpackStats = struct {
    entries: u64 = 0,
    files: u64 = 0,
    data: u64 = 0,
    /// PAX / long-name header bytes read (counted against max_bytes).
    meta: u64 = 0,
    skipped: u64 = 0,
};

/// A path from an archive, checked: relative, components not empty / "." /
/// "..", no NUL, at most 4 KiB. A trailing "/" is dropped.
pub fn cleanPath(p: []const u8) ?[]const u8 {
    var s = p;
    while (s.len > 0 and s[s.len - 1] == '/') s = s[0 .. s.len - 1];
    if (s.len == 0 or s.len > max_path or s[0] == '/') return null;
    if (std.mem.indexOfScalar(u8, s, 0) != null) return null;
    var it = std.mem.splitScalar(u8, s, '/');
    while (it.next()) |c| {
        if (c.len == 0 or c.len > 255 or std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return null;
    }
    return s;
}

const DirFix = struct { path: []const u8, mode: u32, mtime: i64 };

const Unpacker = struct {
    gpa: std.mem.Allocator,
    /// Per entry (reset after each one): paths, PAX values.
    arena: std.mem.Allocator,
    /// Whole extraction: the dir fixups (bounded by `dir_bytes`).
    keep: std.mem.Allocator,
    dst: i32,
    o: UnpackOptions,
    st: *UnpackStats,
    dirs: std.ArrayList(DirFix) = .empty,
    dir_bytes: u64 = 0,

    /// Open (creating as needed, 0700) the parent dirs of `path`; returns
    /// the parent fd (the caller closes it unless it is `dst`) and the leaf.
    fn parent(u: *Unpacker, path: []const u8) Error!struct { fd: i32, leaf: [:0]const u8 } {
        var fd = u.dst;
        var rest = path;
        errdefer if (fd != u.dst) snap.closeFd(fd);
        while (std.mem.indexOfScalar(u8, rest, '/')) |i| {
            const comp = try u.arena.dupeZ(u8, rest[0..i]);
            const nfd = snap.makeDir(fd, comp.ptr, 0o700) catch |e| return e;
            if (fd != u.dst) snap.closeFd(fd);
            fd = nfd;
            rest = rest[i + 1 ..];
        }
        return .{ .fd = fd, .leaf = try u.arena.dupeZ(u8, rest) };
    }

    fn allowed(u: *Unpacker, path: []const u8) bool {
        const only = u.o.only orelse return true;
        const top = path[0 .. std.mem.indexOfScalar(u8, path, '/') orelse path.len];
        for (only) |o| if (std.mem.eql(u8, o, top)) return true;
        return false;
    }

    /// The ids an entry gets: the forced owner, else the archive's.
    fn ids(u: *const Unpacker, uid: u32, gid: u32) snap.Ids {
        return u.o.owner orelse .{ .uid = uid, .gid = gid };
    }

    fn owner(u: *Unpacker, dir: i32, leaf: [*:0]const u8, uid: u32, gid: u32) Error!void {
        if (!u.o.chown) return;
        const x = u.ids(uid, gid);
        const r = linux.fchownat(dir, leaf, x.uid, x.gid, linux.AT.SYMLINK_NOFOLLOW);
        if (!ok(r)) return errOf(r);
    }

    fn setXattrs(u: *const Unpacker, fd: i32, xattrs: []const [2][]const u8) void {
        for (xattrs) |kv| {
            if (!xattrOk(kv[0], u.o.overlay_xattrs) or kv[0].len >= 255) continue;
            var nb: [256]u8 = undefined;
            @memcpy(nb[0..kv[0].len], kv[0]);
            nb[kv[0].len] = 0;
            _ = linux.fsetxattr(fd, @ptrCast(&nb), kv[1].ptr, kv[1].len, 0);
        }
    }
};

/// `user.*` always; `trusted.overlay.*` only when asked (a verified own
/// archive); never `security.*`, other `trusted.*` or `system.*`.
pub fn xattrOk(name: []const u8, overlay: bool) bool {
    if (std.mem.startsWith(u8, name, "user.")) return true;
    return overlay and std.mem.startsWith(u8, name, "trusted.overlay.");
}

const Hdr = struct {
    path: []const u8,
    link: []const u8,
    typeflag: u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
};

fn parseOctal(f: []const u8) ?u64 {
    // GNU base-256 for big values.
    if (f.len > 0 and f[0] & 0x80 != 0) {
        var v: u64 = f[0] & 0x7f;
        for (f[1..]) |b| {
            if (v > (std.math.maxInt(u64) >> 8)) return null;
            v = (v << 8) | b;
        }
        return v;
    }
    const tr = std.mem.trim(u8, f, " \x00");
    if (tr.len == 0) return 0;
    return std.fmt.parseInt(u64, tr, 8) catch null;
}

fn zero(b: []const u8) bool {
    for (b) |x| if (x != 0) return false;
    return true;
}

/// Extract a `.tar.zst` (`in`, a file at its start) into the dir `dst`.
pub fn unpack(gpa: std.mem.Allocator, in: i32, dst: i32, o: UnpackOptions) Error!UnpackStats {
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const keep = ar.allocator();
    // Per-entry memory: PAX values, paths; reset after each entry.
    var ear = std.heap.ArenaAllocator.init(gpa);
    defer ear.deinit();
    const a = ear.allocator();
    var meta_entry: u64 = 0;
    const ibuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(ibuf);
    const wbuf = try gpa.alloc(u8, std.compress.zstd.default_window_len + std.compress.zstd.block_size_max);
    defer gpa.free(wbuf);
    var fr = FdReader.init(in, ibuf);
    var magic: [4]u8 = undefined;
    fr.reader.readSliceAll(&magic) catch return error.Corrupt;
    if (!std.mem.eql(u8, &magic, &zstd_magic)) return error.Corrupt;
    // Back to the start for the decoder.
    _ = linux.lseek(in, 0, 0);
    fr = FdReader.init(in, ibuf);
    var dz = std.compress.zstd.Decompress.init(&fr.reader, wbuf, .{});
    const r = &dz.reader;
    var st: UnpackStats = .{};
    var u: Unpacker = .{ .gpa = gpa, .arena = a, .keep = keep, .dst = dst, .o = o, .st = &st };
    const data = try gpa.alloc(u8, 128 * 1024);
    defer gpa.free(data);

    var pax_path: ?[]const u8 = null;
    var pax_link: ?[]const u8 = null;
    var pax_size: ?u64 = null;
    var pax_uid: ?u32 = null;
    var pax_gid: ?u32 = null;
    var pax_x: std.ArrayList([2][]const u8) = .empty;
    var zeros_seen: u32 = 0;
    while (true) {
        var hb: [512]u8 = undefined;
        r.readSliceAll(&hb) catch |e| switch (e) {
            error.EndOfStream => if (zeros_seen > 0) break else return error.Corrupt,
            else => return error.Corrupt,
        };
        if (zero(&hb)) {
            zeros_seen += 1;
            if (zeros_seen == 2) break;
            continue;
        }
        zeros_seen = 0;
        // Checksum.
        var sum: u32 = 0;
        for (hb, 0..) |b, i| sum += if (i >= 148 and i < 156) ' ' else b;
        const want = parseOctal(hb[148..156]) orelse return error.Corrupt;
        if (want != sum) return error.Corrupt;
        const typeflag = hb[156];
        const size = pax_size orelse (parseOctal(hb[124..136]) orelse return error.Corrupt);
        if (typeflag == 'x' or typeflag == 'g' or typeflag == 'L' or typeflag == 'K') {
            // Bounded per entry and counted against the byte budget.
            meta_entry +|= size;
            if (meta_entry > o.max_meta) return error.Corrupt;
            st.meta +|= size;
            if (st.data +| st.meta > o.max_bytes) return error.OverBudget;
            pax_size = null;
            const body = try a.alloc(u8, @intCast(size));
            r.readSliceAll(body) catch return error.Corrupt;
            r.discardAll(pad(size)) catch return error.Corrupt;
            if (typeflag == 'L') {
                pax_path = std.mem.sliceTo(body, 0);
            } else if (typeflag == 'K') {
                pax_link = std.mem.sliceTo(body, 0);
            } else if (typeflag == 'x') {
                var rest: []const u8 = body;
                while (rest.len > 0) {
                    const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.Corrupt;
                    const len = std.fmt.parseInt(usize, rest[0..sp], 10) catch return error.Corrupt;
                    if (len <= sp + 1 or len > rest.len or rest[len - 1] != '\n') return error.Corrupt;
                    const rec = rest[sp + 1 .. len - 1];
                    rest = rest[len..];
                    const eq = std.mem.indexOfScalar(u8, rec, '=') orelse return error.Corrupt;
                    const k = rec[0..eq];
                    const v = rec[eq + 1 ..];
                    if (std.mem.eql(u8, k, "path")) pax_path = v else if (std.mem.eql(u8, k, "linkpath")) pax_link = v else if (std.mem.eql(u8, k, "size")) {
                        pax_size = std.fmt.parseInt(u64, v, 10) catch return error.Corrupt;
                    } else if (std.mem.eql(u8, k, "uid")) {
                        pax_uid = std.fmt.parseInt(u32, v, 10) catch return error.Corrupt;
                    } else if (std.mem.eql(u8, k, "gid")) {
                        pax_gid = std.fmt.parseInt(u32, v, 10) catch return error.Corrupt;
                    } else if (std.mem.startsWith(u8, k, "SCHILY.xattr.")) {
                        try pax_x.append(a, .{ k["SCHILY.xattr.".len..], v });
                    }
                }
            }
            continue;
        }
        var name_buf: [256]u8 = undefined;
        const raw_path = pax_path orelse blk: {
            const nm = std.mem.sliceTo(hb[0..100], 0);
            const prefix = if (std.mem.eql(u8, hb[257..262], "ustar")) std.mem.sliceTo(hb[345..500], 0) else "";
            if (prefix.len == 0) break :blk nm;
            break :blk std.fmt.bufPrint(&name_buf, "{s}/{s}", .{ prefix, nm }) catch return error.Corrupt;
        };
        const h: Hdr = .{
            .path = raw_path,
            .link = pax_link orelse std.mem.sliceTo(hb[157..257], 0),
            .typeflag = typeflag,
            // setuid/setgid never come back from an archive.
            .mode = @intCast((parseOctal(hb[100..108]) orelse 0o600) & 0o1777),
            .uid = pax_uid orelse @intCast(@min(parseOctal(hb[108..116]) orelse 0, std.math.maxInt(u32))),
            .gid = pax_gid orelse @intCast(@min(parseOctal(hb[116..124]) orelse 0, std.math.maxInt(u32))),
            .size = size,
            .mtime = @intCast(@min(parseOctal(hb[136..148]) orelse 0, std.math.maxInt(i64))),
        };
        const xattrs = pax_x.items;
        pax_path = null;
        pax_link = null;
        pax_size = null;
        pax_uid = null;
        pax_gid = null;
        pax_x = .empty;
        // The entry's PAX values and paths go with it.
        defer {
            _ = ear.reset(.retain_capacity);
            meta_entry = 0;
        }
        const has_data = switch (h.typeflag) {
            '0', 0, '7' => true,
            '1', '2', '3', '4', '5', '6' => false,
            else => true,
        };
        st.entries += 1;
        if (st.entries > o.max_entries) return error.TooManyEntries;
        if (o.cancel) |c| if (c.load(.acquire)) return error.Canceled;
        const path = cleanPath(h.path) orelse return error.BadPath;
        if (!u.allowed(path)) return error.BadPath;
        const pr = try u.parent(path);
        defer if (pr.fd != dst) snap.closeFd(pr.fd);
        switch (h.typeflag) {
            '0', 0, '7' => {
                if (st.data +| st.meta +| h.size > o.max_bytes) return error.OverBudget;
                // An existing entry of that name is replaced (archives may repeat names).
                _ = linux.unlinkat(pr.fd, pr.leaf.ptr, 0);
                const fr2 = linux.openat(pr.fd, pr.leaf.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
                if (!ok(fr2)) return errOf(fr2);
                const fd: i32 = @intCast(fr2);
                defer snap.closeFd(fd);
                var left = h.size;
                while (left > 0) {
                    if (o.cancel) |c| if (c.load(.acquire)) return error.Canceled;
                    const n: usize = @intCast(@min(left, data.len));
                    r.readSliceAll(data[0..n]) catch return error.Corrupt;
                    try writeAll(fd, data[0..n]);
                    left -= n;
                }
                r.discardAll(pad(h.size)) catch return error.Corrupt;
                st.files += 1;
                st.data +|= h.size;
                u.setXattrs(fd, xattrs);
                if (o.chown) {
                    const x = u.ids(h.uid, h.gid);
                    const c = linux.fchown(fd, x.uid, x.gid);
                    if (!ok(c)) return errOf(c);
                }
                const c2 = linux.fchmod(fd, h.mode);
                if (!ok(c2)) return errOf(c2);
                const tm = [2]linux.timespec{ .{ .sec = h.mtime, .nsec = 0 }, .{ .sec = h.mtime, .nsec = 0 } };
                _ = linux.futimens(fd, &tm);
                continue;
            },
            '5' => {
                const d = try snap.makeDir(pr.fd, pr.leaf.ptr, 0o700);
                defer snap.closeFd(d);
                u.setXattrs(d, xattrs);
                try u.owner(pr.fd, pr.leaf.ptr, h.uid, h.gid);
                // The fixup list lives to the end: bounded (64 MiB of paths).
                u.dir_bytes +|= path.len + @sizeOf(DirFix);
                if (u.dir_bytes > 64 << 20) return error.TooManyEntries;
                try u.dirs.append(keep, .{ .path = try keep.dupe(u8, path), .mode = h.mode, .mtime = h.mtime });
            },
            '2' => {
                if (h.link.len == 0 or h.link.len > 4095) return error.Corrupt;
                const lz = try a.dupeZ(u8, h.link);
                _ = linux.unlinkat(pr.fd, pr.leaf.ptr, 0);
                const sr = linux.symlinkat(lz.ptr, pr.fd, pr.leaf.ptr);
                if (!ok(sr)) return errOf(sr);
                try u.owner(pr.fd, pr.leaf.ptr, h.uid, h.gid);
                const tm = [2]linux.timespec{ .{ .sec = h.mtime, .nsec = 0 }, .{ .sec = h.mtime, .nsec = 0 } };
                _ = linux.utimensat(pr.fd, pr.leaf.ptr, &tm, linux.AT.SYMLINK_NOFOLLOW);
            },
            '1' => {
                // A hard link to an earlier entry, inside the target only.
                const target = cleanPath(h.link) orelse return error.BadPath;
                const tp = try u.parent(target);
                defer if (tp.fd != dst) snap.closeFd(tp.fd);
                _ = linux.unlinkat(pr.fd, pr.leaf.ptr, 0);
                const lr = linux.linkat(tp.fd, tp.leaf.ptr, pr.fd, pr.leaf.ptr, 0);
                if (!ok(lr)) return errOf(lr);
            },
            '4', '6' => return error.Refused,
            '3' => {
                // Only an overlay whiteout (char 0:0); a device node is refused.
                const devmaj = parseOctal(hb[329..337]) orelse 0;
                const devmin = parseOctal(hb[337..345]) orelse 0;
                if (devmaj != 0 or devmin != 0) return error.Refused;
                _ = linux.unlinkat(pr.fd, pr.leaf.ptr, 0);
                const mr = linux.mknodat(pr.fd, pr.leaf.ptr, linux.S.IFCHR | 0o600, 0);
                if (!ok(mr)) {
                    // Rootless cannot make a whiteout (and has no overlay).
                    if (linux.errno(mr) == .PERM) {
                        st.skipped += 1;
                        continue;
                    }
                    return errOf(mr);
                }
                try u.owner(pr.fd, pr.leaf.ptr, h.uid, h.gid);
                _ = linux.fchmodat(pr.fd, pr.leaf.ptr, h.mode);
            },
            else => {
                st.skipped += 1;
                if (has_data) {
                    var left = h.size + pad(h.size);
                    while (left > 0) {
                        const n: usize = @intCast(@min(left, data.len));
                        r.readSliceAll(data[0..n]) catch return error.Corrupt;
                        left -= n;
                    }
                }
            },
        }
    }
    // Dir modes and times last (deepest first: a 0500 dir got its children).
    var i = u.dirs.items.len;
    while (i > 0) {
        i -= 1;
        _ = ear.reset(.retain_capacity);
        const dfx = u.dirs.items[i];
        const pr = try u.parent(dfx.path);
        defer if (pr.fd != dst) snap.closeFd(pr.fd);
        _ = linux.fchmodat(pr.fd, pr.leaf.ptr, dfx.mode);
        const tm = [2]linux.timespec{ .{ .sec = dfx.mtime, .nsec = 0 }, .{ .sec = dfx.mtime, .nsec = 0 } };
        _ = linux.utimensat(pr.fd, pr.leaf.ptr, &tm, linux.AT.SYMLINK_NOFOLLOW);
    }
    return st;
}

// ---- tests -----------------------------------------------------------------------------

const t = std.testing;

fn tmpDir(buf: []u8, tag: []const u8) ![:0]u8 {
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    const p = try std.fmt.bufPrintZ(buf, "/tmp/pelican-archive-{s}-{x}", .{ tag, std.mem.readInt(u64, &rnd, .little) });
    if (!ok(linux.mkdirat(linux.AT.FDCWD, p, 0o700))) return error.IoFailed;
    return p;
}

fn openD(p: [*:0]const u8) !i32 {
    const r = linux.openat(linux.AT.FDCWD, p, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (!ok(r)) return error.IoFailed;
    return @intCast(r);
}

fn putFile(dir: i32, name: [*:0]const u8, data: []const u8) !void {
    const r = linux.openat(dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o640);
    if (!ok(r)) return error.IoFailed;
    defer _ = linux.close(@intCast(r));
    try writeAll(@intCast(r), data);
}

fn rmrf(p: []const u8) void {
    const d = openD(@ptrCast(p.ptr)) catch return;
    snap.clearTree(t.allocator, d) catch {};
    snap.closeFd(d);
    var b: [256]u8 = undefined;
    const z = std.fmt.bufPrintZ(&b, "{s}", .{p}) catch return;
    _ = linux.unlinkat(linux.AT.FDCWD, z, linux.AT.REMOVEDIR);
}

test "archive: pack/unpack round trip (long names, symlink, modes, big file, exclude)" {
    var b1: [128]u8 = undefined;
    var b2: [128]u8 = undefined;
    const src_p = try tmpDir(&b1, "src");
    defer rmrf(src_p);
    const dst_p = try tmpDir(&b2, "dst");
    defer rmrf(dst_p);
    const src = try openD(src_p);
    defer snap.closeFd(src);
    const ws = try snap.makeDir(src, "workspace", 0o755);
    defer snap.closeFd(ws);
    try putFile(ws, "a.txt", "hello\n");
    const big = try t.allocator.alloc(u8, 300 * 1024 + 7);
    defer t.allocator.free(big);
    for (big, 0..) |*x, i| x.* = @truncate(i *% 31);
    try putFile(ws, "big.bin", big);
    const long = "d" ** 120;
    const ld = try snap.makeDir(ws, long, 0o750);
    try putFile(ld, "f" ** 90, "deep");
    snap.closeFd(ld);
    _ = linux.symlinkat("a.txt", ws, "link");
    const ag = try snap.makeDir(src, "agent", 0o700);
    try putFile(ag, ".netrc", "secret");
    try putFile(ag, "keep", "k");
    snap.closeFd(ag);
    const other = try snap.makeDir(src, "other", 0o700);
    snap.closeFd(other);

    var ob: [160]u8 = undefined;
    const arch = try std.fmt.bufPrintZ(&ob, "{s}.tar.zst", .{src_p});
    const fr = linux.openat(linux.AT.FDCWD, arch, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    try t.expect(ok(fr));
    const af: i32 = @intCast(fr);
    defer {
        snap.closeFd(af);
        _ = linux.unlinkat(linux.AT.FDCWD, arch, 0);
    }
    const ps = try pack(t.allocator, src, af, .{ .only = &.{ "workspace", "agent" }, .exclude = &.{"agent/.netrc"} });
    try t.expect(ps.files == 4);
    _ = linux.lseek(af, 0, 0);
    const dst = try openD(dst_p);
    defer snap.closeFd(dst);
    const us = try unpack(t.allocator, af, dst, .{ .only = &.{ "workspace", "agent" } });
    try t.expectEqual(ps.files, us.files);
    const got = try snap.openDir(dst, "workspace");
    defer snap.closeFd(got);
    var tar_ = std.heap.ArenaAllocator.init(t.allocator);
    defer tar_.deinit();
    const text = snap.readSmall(tar_.allocator(), got, "a.txt", 100).?;
    try t.expectEqualStrings("hello\n", text);
    const gb = snap.readSmall(tar_.allocator(), got, "big.bin", big.len + 10).?;
    try t.expectEqualSlices(u8, big, gb);
    var lb: [64]u8 = undefined;
    const n = linux.readlinkat(got, "link", &lb, lb.len);
    try t.expectEqualStrings("a.txt", lb[0..n]);
    var stx: linux.Statx = undefined;
    try t.expect(ok(linux.statx(got, long, 0, .{ .MODE = true }, &stx)));
    try t.expectEqual(@as(u32, 0o750), stx.mode & 0o7777);
    const agd = try snap.openDir(dst, "agent");
    defer snap.closeFd(agd);
    try t.expect(!ok(linux.faccessat(agd, ".netrc", linux.F_OK, 0)));
    try t.expect(!ok(linux.faccessat(dst, "other", linux.F_OK, 0)));
}

test "archive: hostile paths are refused" {
    try t.expect(cleanPath("../x") == null);
    try t.expect(cleanPath("a/../../x") == null);
    try t.expect(cleanPath("/etc/passwd") == null);
    try t.expect(cleanPath("a//b") == null);
    try t.expect(cleanPath("./a") == null);
    try t.expectEqualStrings("a/b", cleanPath("a/b/").?);
}

test "archive: output is a zstd frame the reader takes back (empty tree)" {
    var b1: [128]u8 = undefined;
    const src_p = try tmpDir(&b1, "empty");
    defer rmrf(src_p);
    const src = try openD(src_p);
    defer snap.closeFd(src);
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    const ps = try pack(t.allocator, src, af, .{});
    try t.expect(ps.archive > 1024);
    var mb: [4]u8 = undefined;
    _ = linux.pread(af, &mb, 4, 0);
    try t.expectEqualSlices(u8, &zstd_magic, &mb);
    _ = linux.lseek(af, 0, 0);
    const us = try unpack(t.allocator, af, src, .{});
    try t.expectEqual(@as(u64, 0), us.entries);
}

// Hand-made (hostile) archives for the r205 regression tests.
const TestTar = struct {
    z: ZstWriter,
    buf: []u8,

    fn init(fd: i32) !TestTar {
        const buf = try t.allocator.alloc(u8, block_max);
        return .{ .z = try ZstWriter.init(fd, buf), .buf = buf };
    }

    fn entry(tt: *TestTar, name: []const u8, typeflag: u8, mode: u32, uid: u32, data: []const u8, dev: [2]u32) !void {
        var h = [_]u8{0} ** 512;
        @memcpy(h[0..name.len], name);
        _ = Packer.octal(h[100..108], mode);
        _ = Packer.octal(h[108..116], uid);
        _ = Packer.octal(h[116..124], uid);
        _ = Packer.octal(h[124..136], data.len);
        _ = Packer.octal(h[136..148], 0);
        h[156] = typeflag;
        @memcpy(h[257..263], "ustar\x00");
        @memcpy(h[263..265], "00");
        _ = Packer.octal(h[329..337], dev[0]);
        _ = Packer.octal(h[337..345], dev[1]);
        checksum(&h);
        try tt.z.write(&h);
        try tt.z.write(data);
        try tt.z.zeros(pad(data.len));
    }

    fn pax(tt: *TestTar, recs: []const [2][]const u8) !void {
        var l: std.ArrayList(u8) = .empty;
        defer l.deinit(t.allocator);
        for (recs) |kv| try Packer.paxRecord(&l, t.allocator, kv[0], kv[1]);
        try tt.entry("PaxHeader", 'x', 0o644, 0, l.items, .{ 0, 0 });
    }

    fn finish(tt: *TestTar) !void {
        try tt.z.zeros(1024);
        try tt.z.finish();
        t.allocator.free(tt.buf);
        _ = linux.lseek(tt.z.fd, 0, 0);
    }
};

test "archive r205: setuid/setgid cleared, owners forced, only user.* xattrs" {
    var b1: [128]u8 = undefined;
    const dst_p = try tmpDir(&b1, "own");
    defer rmrf(dst_p);
    const dst = try openD(dst_p);
    defer snap.closeFd(dst);
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    var tt = try TestTar.init(af);
    try tt.pax(&.{ .{ "SCHILY.xattr.security.capability", "cap" }, .{ "SCHILY.xattr.user.k", "v" }, .{ "SCHILY.xattr.trusted.overlay.opaque", "y" } });
    try tt.entry("suid", '0', 0o6755, 0, "#!/bin/sh\n", .{ 0, 0 });
    try tt.entry("d/", '5', 0o3777, 0, "", .{ 0, 0 });
    try tt.finish();
    const root = linux.geteuid() == 0;
    _ = try unpack(t.allocator, af, dst, .{ .chown = root, .owner = .{ .uid = 54321, .gid = 54322 } });
    var stx: linux.Statx = undefined;
    try t.expect(ok(linux.statx(dst, "suid", linux.AT.SYMLINK_NOFOLLOW, .{ .MODE = true, .UID = true, .GID = true }, &stx)));
    try t.expectEqual(@as(u32, 0o755), stx.mode & 0o7777);
    if (root) {
        try t.expectEqual(@as(u32, 54321), stx.uid);
        try t.expectEqual(@as(u32, 54322), stx.gid);
    }
    try t.expect(ok(linux.statx(dst, "d", linux.AT.SYMLINK_NOFOLLOW, .{ .MODE = true, .UID = true }, &stx)));
    try t.expectEqual(@as(u32, 0o1777), stx.mode & 0o7777);
    if (root) try t.expectEqual(@as(u32, 54321), stx.uid);
    const f: i32 = @intCast(linux.openat(dst, "suid", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0));
    defer snap.closeFd(f);
    var vb: [16]u8 = undefined;
    const ru = linux.fgetxattr(f, "user.k", &vb, vb.len);
    // /tmp may or may not take user.* xattrs; the others must be absent.
    if (ok(ru)) try t.expectEqualStrings("v", vb[0..ru]);
    try t.expect(!ok(linux.fgetxattr(f, "security.capability", &vb, vb.len)));
    try t.expect(!ok(linux.fgetxattr(f, "trusted.overlay.opaque", &vb, vb.len)));
    try t.expect(!xattrOk("security.capability", true));
    try t.expect(!xattrOk("trusted.foo", true));
    try t.expect(xattrOk("trusted.overlay.opaque", true));
    try t.expect(!xattrOk("trusted.overlay.opaque", false));
}

test "archive r205: device nodes, block devices and fifos are refused" {
    var b1: [128]u8 = undefined;
    const dst_p = try tmpDir(&b1, "dev");
    defer rmrf(dst_p);
    const dst = try openD(dst_p);
    defer snap.closeFd(dst);
    const Case = struct { tf: u8, dev: [2]u32 };
    const cases = [_]Case{ .{ .tf = '3', .dev = .{ 1, 3 } }, .{ .tf = '4', .dev = .{ 8, 0 } }, .{ .tf = '6', .dev = .{ 0, 0 } } };
    for (cases) |c| {
        const af: i32 = @intCast(linux.memfd_create("arch", 0));
        defer snap.closeFd(af);
        var tt = try TestTar.init(af);
        try tt.entry("x", c.tf, 0o666, 0, "", c.dev);
        try tt.finish();
        try t.expectError(error.Refused, unpack(t.allocator, af, dst, .{}));
        try t.expect(!ok(linux.faccessat(dst, "x", linux.F_OK, linux.AT.SYMLINK_NOFOLLOW)));
    }
    // A whiteout (char 0:0) is not a device: accepted (skipped rootless).
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    var tt = try TestTar.init(af);
    try tt.entry("wh", '3', 0o000, 0, "", .{ 0, 0 });
    try tt.finish();
    _ = try unpack(t.allocator, af, dst, .{});
}

fn paxCase(dst: i32, n: usize, len: usize, o: UnpackOptions) !UnpackStats {
    const big = try t.allocator.alloc(u8, len);
    defer t.allocator.free(big);
    @memset(big, 'a');
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    var tt = try TestTar.init(af);
    for (0..n) |_| try tt.pax(&.{.{ "comment", big }});
    try tt.entry("f", '0', 0o644, 0, "x", .{ 0, 0 });
    try tt.finish();
    return unpack(t.allocator, af, dst, o);
}

test "archive r205: PAX headers are capped per entry and count against the byte budget" {
    var b1: [128]u8 = undefined;
    const dst_p = try tmpDir(&b1, "pax");
    defer rmrf(dst_p);
    const dst = try openD(dst_p);
    defer snap.closeFd(dst);
    try t.expectError(error.Corrupt, paxCase(dst, 1, 70 * 1024, .{}));
    // Several PAX headers on one entry add up to the same cap.
    try t.expectError(error.Corrupt, paxCase(dst, 3, 30 * 1024, .{}));
    try t.expectError(error.OverBudget, paxCase(dst, 1, 10 * 1024, .{ .max_bytes = 4096 }));
    const us = try paxCase(dst, 1, 10 * 1024, .{});
    try t.expect(us.meta > 10 * 1024 and us.files == 1);
}

fn xattrBlob(a: std.mem.Allocator, n: usize, vlen: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    const val = try a.alloc(u8, vlen);
    defer a.free(val);
    @memset(val, 'v');
    for (0..n) |i| {
        try out.print(a, "user.k{d}\x00", .{i});
        var lb: [4]u8 = undefined;
        std.mem.writeInt(u32, &lb, @intCast(vlen), .little);
        try out.appendSlice(a, &lb);
        try out.appendSlice(a, val);
    }
    return out.toOwnedSlice(a);
}

test "archive r211: the packer refuses what the unpacker would (PAX size, path length)" {
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    const zbuf = try t.allocator.alloc(u8, block_max);
    defer t.allocator.free(zbuf);
    var z = try ZstWriter.init(af, zbuf);
    var st: PackStats = .{};
    var p: Packer = .{ .gpa = t.allocator, .z = &z, .o = .{}, .st = &st, .data = &.{} };
    var stx = std.mem.zeroes(linux.Statx);
    stx.mode = linux.S.IFREG | 0o644;
    // Over the per-entry PAX cap (20 x 4000 bytes of xattrs): refused,
    // nothing is written for it.
    const big = try xattrBlob(t.allocator, 20, 4000);
    defer t.allocator.free(big);
    try t.expectError(error.Refused, p.header("big", '0', stx, 0, "", big));
    // A path the reader refuses (> max_path).
    const long = try t.allocator.alloc(u8, max_path + 1);
    defer t.allocator.free(long);
    @memset(long, 'a');
    for (1..long.len / 200) |i| long[i * 200] = '/';
    try t.expectError(error.Refused, p.header(long, '0', stx, 0, "", ""));
    // Just under the cap: written, and the unpacker takes it back.
    const fits = try xattrBlob(t.allocator, 15, 4000);
    defer t.allocator.free(fits);
    try p.header("fits", '0', stx, 0, "", fits);
    try z.zeros(1024);
    try z.finish();
    var b1: [128]u8 = undefined;
    const dst_p = try tmpDir(&b1, "sym");
    defer rmrf(dst_p);
    const dst = try openD(dst_p);
    defer snap.closeFd(dst);
    _ = linux.lseek(af, 0, 0);
    const us = try unpack(t.allocator, af, dst, .{});
    try t.expectEqual(@as(u64, 1), us.files);
}

test "archive r211: pack and unpack stop when canceled" {
    var b1: [128]u8 = undefined;
    const src_p = try tmpDir(&b1, "cancel");
    defer rmrf(src_p);
    const src = try openD(src_p);
    defer snap.closeFd(src);
    try putFile(src, "a", "x");
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    var c: std.atomic.Value(bool) = .init(true);
    try t.expectError(error.Canceled, pack(t.allocator, src, af, .{ .cancel = &c }));
    c.store(false, .release);
    _ = linux.ftruncate(af, 0);
    _ = linux.lseek(af, 0, 0);
    _ = try pack(t.allocator, src, af, .{ .cancel = &c });
    _ = linux.lseek(af, 0, 0);
    c.store(true, .release);
    try t.expectError(error.Canceled, unpack(t.allocator, af, src, .{ .cancel = &c }));
}

fn flipLater(c: *std.atomic.Value(bool)) void {
    var ts: linux.timespec = .{ .sec = 0, .nsec = 30_000_000 };
    _ = linux.nanosleep(&ts, null);
    c.store(true, .release);
}

test "archive r215: a cancel stops pack and unpack inside one large file" {
    var b1: [128]u8 = undefined;
    const src_p = try tmpDir(&b1, "bigcancel");
    defer rmrf(src_p);
    const src = try openD(src_p);
    defer snap.closeFd(src);
    // A 3 GiB sparse file: packing it whole takes far longer than 30 ms.
    const fr = linux.openat(src, "big", .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    try t.expect(ok(fr));
    try t.expect(ok(linux.ftruncate(@intCast(fr), 3 << 30)));
    snap.closeFd(@intCast(fr));
    const af: i32 = @intCast(linux.memfd_create("arch", 0));
    defer snap.closeFd(af);
    var c: std.atomic.Value(bool) = .init(false);
    const th = try std.Thread.spawn(.{}, flipLater, .{&c});
    const pr = pack(t.allocator, src, af, .{ .cancel = &c });
    th.join();
    try t.expectError(error.Canceled, pr);
    // Unpack: a 1 GiB sparse file packs to a small archive but extracts to
    // a real gigabyte of writes: far longer than the 30 ms the flag waits.
    var b2: [128]u8 = undefined;
    const s2_p = try tmpDir(&b2, "bigcancel2");
    defer rmrf(s2_p);
    const s2 = try openD(s2_p);
    defer snap.closeFd(s2);
    const fr2 = linux.openat(s2, "f", .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    try t.expect(ok(fr2));
    try t.expect(ok(linux.ftruncate(@intCast(fr2), 1 << 30)));
    snap.closeFd(@intCast(fr2));
    const af2: i32 = @intCast(linux.memfd_create("arch2", 0));
    defer snap.closeFd(af2);
    _ = try pack(t.allocator, s2, af2, .{});
    _ = linux.lseek(af2, 0, 0);
    var b3: [128]u8 = undefined;
    const dst_p = try tmpDir(&b3, "bigcancel3");
    defer rmrf(dst_p);
    const dd = try openD(dst_p);
    defer snap.closeFd(dd);
    var c2: std.atomic.Value(bool) = .init(false);
    const th2 = try std.Thread.spawn(.{}, flipLater, .{&c2});
    const ur = unpack(t.allocator, af2, dd, .{ .cancel = &c2 });
    th2.join();
    try t.expectError(error.Canceled, ur);
}
