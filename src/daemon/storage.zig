//! Storage quota enforcement: `instance.storage_max` / `instance.inodes_max`
//! per instance and `host.storage` across them. Modules wires it (scan on
//! tick, refusals in exec/write/spawn/resume/launch/actions, freeze, evict,
//! events); this file holds the state, the incremental scanner and the
//! decisions, so they are testable without a daemon.
//!
//! Mechanism, picked at startup by probing the data filesystem, never
//! assumed:
//!   hard  project quota (ext4/XFS prjquota, root only): the kernel caps the
//!         blocks and inodes of every instance-writable tree (`trees`);
//!         writes past it fail (EDQUOT on ext4, ENOSPC on XFS). Usage comes
//!         from quotactl.
//!   soft  the daemon measures the same `trees` with an incremental scan
//!         (below) and, over a limit, stops the instance: cgroup.freeze, or
//!         where there is no cgroup to freeze, eviction (processes killed,
//!         files kept). exec, resume, launches, action execs and growing
//!         writes are refused until the next scan finds it under the limit.
//!         RLIMIT_FSIZE = storage_max on instance processes is a per-file
//!         backstop between scans (root: soft = hard, so the instance cannot
//!         raise it).
//!
//! The soft scan is resumable: one instance at a time, `entries_per_tick`
//! readdir entries per tick, its open dirs kept across ticks (one fd per
//! level, openat per level, so path length never limits it; depth bounded by
//! `max_depth`). It counts allocated blocks (sparse files cost what they
//! occupy), a hard-linked inode once, never follows a symlink, skips other
//! mounts, and stops early once the inode budget is passed (that is over
//! anyway). At the end it adds files the instance's processes hold open
//! after unlinking them (/proc/<pid>/fd, st_nlink == 0, on the data fs).
//! A scan that fails counts: too deep at once, any other error after
//! `fail_closed_after` consecutive failures, as over the limit with a reason.
//!
//! host.storage: admission reserves what an instance uses now (overcommit:
//! 1,000 x 5GiB against 60GiB is the design point). At runtime, when the
//! measured total passes host.storage, the instances that grew most past
//! their reservation are stopped like an instance over its own limit until
//! the total is back under (`host.storage_exceeded` / `host.storage_ok`).
const std = @import("std");
const linux = std.os.linux;
const store = @import("../store/root.zig");
const quota = store.quota;

pub const Mode = enum { soft, hard };

pub const Reason = enum {
    none,
    bytes,
    inodes,
    too_deep,
    scan_failed,
    pub fn text(r: Reason) []const u8 {
        return switch (r) {
            .none => "",
            .bytes => "storage_max",
            .inodes => "inodes_max",
            .too_deep => "tree deeper than the scan allows",
            .scan_failed => "scan failed",
        };
    }
};

pub const Inst = struct {
    used: u64 = 0,
    inodes: u64 = 0,
    /// Wall ms of the last completed scan; 0 = never.
    scanned_ms: i64 = 0,
    dirty: bool = true,
    /// Over its own limit (reason says which), or its scans fail closed.
    exceeded: bool = false,
    reason: Reason = .none,
    /// Consecutive failed scans and the last error name (static).
    fails: u8 = 0,
    last_error: []const u8 = "",
    /// Stopped because the host total passed host.storage.
    host_over: bool = false,
    /// What it used when admitted (spawn: 0, resume / first scan: usage).
    reserved: u64 = 0,
    reserved_set: bool = false,
    /// Hard mode: project id in force (0 = soft for this instance).
    projid: u32 = 0,
    hard_tried: bool = false,
    /// Hard mode: what the migration left on its old project id
    /// (quota.Untagged: multi-link files, pre-existing symlinks / fifos /
    /// devices), added to the kernel's figure. Measured at each daemon
    /// start (setupHard); a later delete of one lowers it at the next start.
    untagged_bytes: u64 = 0,
    untagged_inodes: u64 = 0,
    /// Of those, multi-link regular files (logged: never re-tagged).
    untagged_links: u64 = 0,
    /// The stop is in force (frozen, evicted, or nothing left to stop).
    applied: bool = false,
    /// This daemon froze the cgroup (and owns the thaw).
    frozen: bool = false,
    /// It was evicted for storage (no cgroup to freeze).
    evicted: bool = false,
    /// Write watch (soft, with a cgroup): the cgroup's write counter
    /// (`writeCounter`) when the last scan started, and when to look next.
    w_mark: u64 = 0,
    w_set: bool = false,
    watch_next_ms: i64 = 0,
    /// Quiet instances: memory.current at the last look (a cheap read;
    /// page-cache writes raise it) and when the full counters are due.
    mem_last: u64 = 0,
    full_next_ms: i64 = 0,
    hot: bool = false,
    /// Hard mode on XFS (`hardSlack`): usage at the previous kernel read,
    /// when it last grew, and whether the writer was seen stopped by the
    /// kernel just under the cap (sticky until usage drops out of the slack).
    hard_prev: u64 = 0,
    hard_grew_ms: i64 = 0,
    at_wall: bool = false,
    /// Hard mode: the limits the kernel quota holds for this project, as
    /// last applied (null = not known yet). A reload whose quota update
    /// failed leaves it at the old value, and the verdict keeps following
    /// what the kernel enforces (jf2-root2).
    kernel: ?Limits = null,
};

/// The limits `i` is judged by: for a project (hard), what its kernel
/// quota holds; otherwise the configured ones.
pub fn effective(i: *const Inst, l: Limits) Limits {
    return if (i.projid != 0) (i.kernel orelse l) else l;
}

/// A kernel limit was applied to `i`'s project. XFS's `at_wall` (and the
/// growth time behind it) was seen against the old cap and says nothing
/// about a new one: it starts over from the next kernel read.
pub fn rebaseLimit(i: *Inst, new: Limits) void {
    const same = if (i.kernel) |old| old.bytes == new.bytes else false;
    if (!same) {
        i.at_wall = false;
        i.hard_grew_ms = 0;
    }
    i.kernel = new;
}

/// Bytes the cgroup has written (recursive): io.stat wbytes summed over
/// devices plus memory.stat file_dirty (page-cache writes not written back
/// yet, which io.stat does not see). Deleting a dirty file lowers it, so
/// callers take deltas with saturation. Overwrites count; that only makes
/// a rescan come early.
pub fn writeCounter(io_stat: []const u8, mem_stat: []const u8) u64 {
    var w: u64 = 0;
    var lines = std.mem.tokenizeScalar(u8, io_stat, '\n');
    while (lines.next()) |line| {
        var f = std.mem.tokenizeScalar(u8, line, ' ');
        while (f.next()) |kv| if (std.mem.startsWith(u8, kv, "wbytes=")) {
            w +|= std.fmt.parseInt(u64, kv["wbytes=".len..], 10) catch 0;
        };
    }
    var ml = std.mem.tokenizeScalar(u8, mem_stat, '\n');
    while (ml.next()) |line| if (std.mem.startsWith(u8, line, "file_dirty ")) {
        w +|= std.fmt.parseInt(u64, std.mem.trim(u8, line["file_dirty ".len..], " "), 10) catch 0;
        break;
    };
    return w;
}

/// Write watch timing (ms): an instance that wrote since its last look is
/// looked at again in `hot`, a quiet one in `idle`; a quiet one whose
/// memory.current did not move gets the full counters every `full`.
pub const WatchTiming = struct {
    hot: i64 = 50,
    idle: i64 = 100,
    full: i64 = 500,
    /// Work one pass may do, in reads: a quiet look costs 1, the full
    /// counters `full_cost` (two files, memory.stat parsed). Instances left
    /// over stay due and come first in the next pass (`WatchOut.cursor`).
    budget: u32 = 256,
    full_cost: u32 = 8,
};

/// One instance cgroup the write watch reads.
pub const WatchSrc = struct { name: []const u8, inst: *Inst, cg_fd: i32 };

pub const WatchOut = struct {
    /// ms until the next pass is due.
    next_ms: i64,
    /// The instance that most needs a rescan now (marked dirty), if any.
    target: ?[]const u8 = null,
    /// Where the next pass starts (rotates past instances this pass did
    /// not reach, so none starves).
    cursor: usize = 0,
};

/// One write-watch pass: counter reads only (memory.current for quiet
/// instances, io.stat + memory.stat for hot ones), no scan and no stop, so
/// it stays cheap with hundreds of instances (bounded: a few small file
/// reads per due instance). Soft instances with a completed scan and no
/// stop in force only.
pub fn watchPass(srcs: []const WatchSrc, limit: u64, now: i64, t: WatchTiming, cursor: usize) WatchOut {
    if (limit == 0 or srcs.len == 0) return .{ .next_ms = t.idle };
    var next: i64 = t.idle;
    var best: ?[]const u8 = null;
    var best_ratio: f64 = 0;
    var spent: u32 = 0;
    var k: usize = 0;
    const start = cursor % srcs.len;
    while (k < srcs.len) : (k += 1) {
        const src = srcs[(start + k) % srcs.len];
        const i = src.inst;
        if (i.projid != 0 or i.applied or i.scanned_ms == 0) continue;
        if (now < i.watch_next_ms) {
            next = @min(next, i.watch_next_ms - now);
            continue;
        }
        if (spent + t.full_cost > t.budget) {
            // Out of budget: the rest is due now, first in the next pass.
            return .{ .next_ms = 0, .target = best, .cursor = (start + k) % srcs.len };
        }
        // Quiet: one cheap read per look; the full counters only when it
        // moved by 1 MiB or every `full` ms.
        if (!i.hot and i.w_set) {
            spent += 1;
            var mb: [32]u8 = undefined;
            const mc = std.fmt.parseInt(u64, std.mem.trim(u8, readAt(src.cg_fd, "memory.current", &mb) catch "0", " \n"), 10) catch 0;
            const moved = (if (mc > i.mem_last) mc - i.mem_last else i.mem_last - mc) >= 1 << 20;
            i.mem_last = mc;
            if (!moved and now < i.full_next_ms) {
                i.watch_next_ms = now + t.idle;
                next = @min(next, t.idle);
                continue;
            }
        }
        spent += t.full_cost;
        var ib: [4096]u8 = undefined;
        var sb: [8192]u8 = undefined;
        const ios = readAt(src.cg_fd, "io.stat", &ib) catch "";
        const ms = readAt(src.cg_fd, "memory.stat", &sb) catch continue;
        const w = writeCounter(ios, ms);
        i.full_next_ms = now + t.full;
        if (!i.w_set) {
            i.w_mark = w;
            i.w_set = true;
        }
        const d = w -| i.w_mark;
        i.hot = d > 0;
        i.watch_next_ms = now + if (d > 0) t.hot else t.idle;
        next = @min(next, i.watch_next_ms - now);
        if (!watchWantsScan(i.used, limit, d)) continue;
        i.dirty = true;
        const head: f64 = @floatFromInt(@max(limit -| i.used, 1));
        const ratio = @as(f64, @floatFromInt(d)) / head;
        if (best == null or ratio > best_ratio) {
            best = src.name;
            best_ratio = ratio;
        }
    }
    return .{ .next_ms = next, .target = best, .cursor = start };
}

/// Read a small file under `dfd` (a cgroup dir) into `buf`.
pub fn readAt(dfd: i32, name: [*:0]const u8, buf: []u8) ![]const u8 {
    const rc = linux.openat(dfd, name, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const r = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(r) != .SUCCESS) return error.ReadFailed;
        if (r == 0) break;
        n += r;
    }
    return buf[0..n];
}

/// Write watch verdict for a soft instance: has it written enough since
/// its last scan (`delta`) to need a rescan now? Past a quarter of what is
/// left under the limit (at least 1 MiB of writes, so a quiet instance near
/// its limit is not rescanned for every log line).
pub fn watchWantsScan(used: u64, limit: u64, delta: u64) bool {
    if (limit == 0 or delta == 0) return false;
    const head = limit -| used;
    return delta >= @max(head / 4, @min(@as(u64, 1 << 20), head));
}

/// Must the instance be stopped and refused? Hard mode lets an instance at
/// its own cap run (the kernel refuses growth, it can delete files).
pub fn stops(i: *const Inst) bool {
    return i.host_over or (i.exceeded and (i.projid == 0 or i.reason == .too_deep or i.reason == .scan_failed));
}

/// Does `i`'s stop differ from its verdict (storageSettle acts on it)?
/// Never released before a first measurement (a restarted daemon keeps a
/// recorded freeze until it has looked). A freeze or eviction with no
/// verdict behind it is released whether or not the stop was ever
/// confirmed (a turn that would not die leaves `applied` false), and a
/// failed thaw (still `frozen`) is retried every tick.
pub fn needsApply(i: *const Inst) bool {
    const want = stops(i);
    const need = want != i.applied or (!want and (i.frozen or i.evicted));
    return need and (i.scanned_ms != 0 or want);
}

pub const Change = enum { none, exceeded, recovered };

pub const Limits = struct {
    bytes: u64,
    inodes: u64,
};

/// The verdict for `i` after a successful measurement (0 = unlimited).
/// Soft: over when usage passes a limit. Hard: at the cap counts (the kernel
/// stops it there).
pub fn judge(i: *Inst, l: Limits) Change {
    const hard = i.projid != 0;
    // Hard: at the cap counts. XFS refuses an allocation a little under it
    // (its preallocation), so there a writer the kernel stopped within
    // `hardSlack` of the cap (`at_wall`, see noteHardRead) counts too.
    const over_b = l.bytes != 0 and (if (hard) (i.used >= l.bytes or i.at_wall) else i.used > l.bytes);
    const over_i = l.inodes != 0 and (if (hard) i.inodes >= l.inodes else i.inodes > l.inodes);
    return setVerdict(i, over_b or over_i, if (over_b) .bytes else if (over_i) .inodes else .none);
}

/// Can `judge` run again on the last measurement (a limit changed)? Only
/// a measured instance whose verdict came from its usage: a failed or too
/// deep scan keeps its verdict until a scan succeeds.
pub fn rejudgeable(i: *const Inst) bool {
    return i.scanned_ms != 0 and i.reason != .too_deep and i.reason != .scan_failed;
}

/// 1/32 of the cap, at most 4 MiB.
pub fn hardSlack(limit: u64) u64 {
    return @min(limit / 32, 4 << 20);
}

/// How recently usage must have grown for a stall in the slack to count as
/// the kernel refusing the writer (not an instance that just sits there).
pub const wall_window_ms: i64 = 10_000;

/// Hard mode, before `record`: a new kernel reading `used` for `i`. Only
/// on XFS (`xfs`): usage that was growing and now stands still within
/// `hardSlack` of the cap means the kernel refused the writer (EDQUOT /
/// ENOSPC) under the cap: `at_wall`, kept until usage leaves the slack.
/// Elsewhere (ext4 charges up to the cap exactly) never. Returns true when
/// the caller should read it again on the next tick (it grew into the
/// slack: the stall, if any, must be seen inside the window even once it
/// is idle and read rarely).
pub fn noteHardRead(i: *Inst, used: u64, limit: u64, xfs: bool, now: i64) bool {
    defer i.hard_prev = used;
    const grew = used > i.hard_prev;
    if (grew) i.hard_grew_ms = now;
    if (!xfs or limit == 0 or used +| hardSlack(limit) < limit) {
        i.at_wall = false;
        return false;
    }
    if (!grew and i.hard_grew_ms != 0 and now - i.hard_grew_ms <= wall_window_ms) i.at_wall = true;
    return grew;
}

/// statfs f_type of the filesystem holding `fd` is XFS.
pub fn isXfs(fd: i32) bool {
    var buf: [120]u8 align(8) = undefined;
    const rc = linux.syscall2(.fstatfs, @as(usize, @bitCast(@as(isize, fd))), @intFromPtr(&buf));
    if (linux.errno(rc) != .SUCCESS) return false;
    return std.mem.readInt(i64, buf[0..8], .little) == 0x58465342;
}

fn setVerdict(i: *Inst, over: bool, reason: Reason) Change {
    const was = i.exceeded;
    i.exceeded = over;
    i.reason = reason;
    if (over and !was) return .exceeded;
    if (!over and was) return .recovered;
    return .none;
}

/// A failed scan: too deep is over at once; other errors after
/// `after` consecutive failures. Until then the old verdict stands.
pub fn scanFailed(i: *Inst, err: anyerror, after: u8) Change {
    i.fails +|= 1;
    i.last_error = @errorName(err);
    i.dirty = true;
    if (err == error.TooDeep) return setVerdict(i, true, .too_deep);
    if (i.fails >= after) return setVerdict(i, true, .scan_failed);
    return .none;
}

/// Would writing `add` more bytes push it past `limit` (soft only)?
pub fn writeWouldExceed(i: ?*const Inst, add: u64, limit: u64) bool {
    const x = i orelse return false;
    if (limit == 0 or x.projid != 0) return false;
    return x.used +| add > limit;
}

// ------------------------------------------------------------- scanner

/// Every tree under instances/<name>/ the instance or its turns can write:
/// the overlay upper and its work dir (full), the workspace, the agent home
/// (turns: $HOME, bound at /opt/pelican/home on full, Landlock rw on light)
/// and the light rung's TMPDIR. Both mechanisms count all of them: the soft
/// scan walks them, the hard path tags them with the project id (+
/// PROJINHERIT). `checkpoints` (d5-fork: user checkpoints and a restore's
/// stage) is daemon-written but charged to the instance the same way: its
/// copies count against instance.storage_max / inodes_max and host.storage,
/// and in hard mode carry the instance's project id, so a restore's
/// renames between it and the live trees stay within one project.
/// Everything else in the instance dir is daemon-written.
pub const trees = [_][:0]const u8{ "upper", "work", "workspace", "agent", "tmp", "checkpoints" };

const Frame = struct {
    fd: i32,
    buf: [4096]u8 align(8) = undefined,
    pos: usize = 0,
    len: usize = 0,
};

pub const ScanOpts = struct {
    max_depth: u32 = 256,
    max_links: u32 = 65_536,
    /// Stop early past this many inodes (the verdict is over anyway); 0 = no cap.
    inodes_max: u64 = 0,
    /// Readdir entries a whole scan may consume (hard links and skipped
    /// mounts too); past it error.TooManyEntries (fails closed).
    max_entries: u64 = 8_000_000,
};

/// One instance's incremental walk over each of `trees` in turn.
pub const Scan = struct {
    gpa: std.mem.Allocator,
    name: []u8,
    inst_fd: i32,
    opts: ScanOpts,
    stack: std.ArrayList(*Frame) = .empty,
    seen: std.AutoHashMapUnmanaged([2]u64, void) = .empty,
    phase: u8 = 0,
    root_dev: u64 = 0,
    root_mnt: u64 = 0,
    bytes: u64 = 0,
    inodes: u64 = 0,
    entries: u64 = 0,
    started_ms: i64 = 0,

    const subs = trees;

    /// `inst_fd` is the instance dir (owned by the scan from now on).
    pub fn init(gpa: std.mem.Allocator, name: []const u8, inst_fd: i32, opts: ScanOpts) !*Scan {
        const s = try gpa.create(Scan);
        errdefer gpa.destroy(s);
        s.* = .{ .gpa = gpa, .name = try gpa.dupe(u8, name), .inst_fd = inst_fd, .opts = opts };
        return s;
    }

    pub fn deinit(s: *Scan) void {
        for (s.stack.items) |f| {
            _ = linux.close(f.fd);
            s.gpa.destroy(f);
        }
        s.stack.deinit(s.gpa);
        s.seen.deinit(s.gpa);
        _ = linux.close(s.inst_fd);
        s.gpa.free(s.name);
        s.gpa.destroy(s);
    }

    fn push(s: *Scan, fd: i32) !void {
        const f = s.gpa.create(Frame) catch |e| {
            _ = linux.close(fd);
            return e;
        };
        f.* = .{ .fd = fd };
        s.stack.append(s.gpa, f) catch |e| {
            _ = linux.close(fd);
            s.gpa.destroy(f);
            return e;
        };
    }

    fn pop(s: *Scan) void {
        const f = s.stack.pop().?;
        _ = linux.close(f.fd);
        s.gpa.destroy(f);
    }

    /// Walk at most `budget` entries. True when the tree walk is complete.
    pub fn step(s: *Scan, budget_in: u64) !bool {
        var budget = budget_in;
        while (budget > 0) {
            if (s.stack.items.len == 0) {
                if (s.phase >= subs.len) return true;
                const sub = subs[s.phase];
                s.phase += 1;
                const fd = openDir(s.inst_fd, sub) catch |e| switch (e) {
                    error.FileNotFound => continue,
                    else => return e,
                };
                const st = statxAt(fd, "", linux.AT.EMPTY_PATH) catch |e| {
                    _ = linux.close(fd);
                    return e;
                };
                s.root_dev = st.dev;
                s.root_mnt = st.mnt;
                try s.push(fd);
                continue;
            }
            const top = s.stack.items[s.stack.items.len - 1];
            if (top.pos >= top.len) {
                const rc = linux.getdents64(top.fd, &top.buf, top.buf.len);
                switch (linux.errno(rc)) {
                    .SUCCESS => {},
                    else => return error.ReadDirFailed,
                }
                if (rc == 0) {
                    s.pop();
                    continue;
                }
                top.len = rc;
                top.pos = 0;
            }
            // struct linux_dirent64: u64 ino, i64 off, u16 reclen, u8 type, name[]
            const p = top.pos;
            const reclen = std.mem.readInt(u16, top.buf[p + 16 ..][0..2], .little);
            top.pos += reclen;
            const name_z: [*:0]const u8 = @ptrCast(&top.buf[p + 19]);
            const name = std.mem.span(name_z);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            budget -= 1;
            s.entries += 1;
            if (s.entries > s.opts.max_entries) return error.TooManyEntries;
            const st = statxAt(top.fd, name_z, linux.AT.SYMLINK_NOFOLLOW) catch |e| switch (e) {
                error.FileNotFound => continue, // vanished meanwhile
                else => return e,
            };
            if (st.dev != s.root_dev or (st.mnt != 0 and s.root_mnt != 0 and st.mnt != s.root_mnt)) continue;
            if (!st.is_dir and st.nlink > 1) {
                const key: [2]u64 = .{ st.dev, st.ino };
                if (s.seen.contains(key)) continue;
                if (s.seen.count() < s.opts.max_links) try s.seen.put(s.gpa, key, {});
            }
            s.bytes += st.blocks * 512;
            s.inodes += 1;
            if (s.opts.inodes_max != 0 and s.inodes > s.opts.inodes_max) return true;
            if (st.is_dir) {
                if (s.stack.items.len >= s.opts.max_depth) return error.TooDeep;
                const fd = openDir(top.fd, name_z) catch |e| switch (e) {
                    error.FileNotFound => continue,
                    else => return e,
                };
                try s.push(fd);
            }
        }
        return false;
    }
};

const St = struct { dev: u64, mnt: u64, ino: u64, nlink: u32, blocks: u64, is_dir: bool, is_reg: bool };

fn statxAt(dfd: i32, name: [*:0]const u8, flags: u32) !St {
    var x: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .MODE = true, .NLINK = true, .INO = true, .BLOCKS = true, .MNT_ID = true };
    const rc = linux.statx(dfd, name, flags, mask, &x);
    return switch (linux.errno(rc)) {
        .SUCCESS => .{
            .dev = (@as(u64, x.dev_major) << 32) | x.dev_minor,
            .mnt = if (x.mask.MNT_ID) x.mnt_id else 0,
            .ino = x.ino,
            .nlink = x.nlink,
            .blocks = x.blocks,
            .is_dir = x.mode & linux.S.IFMT == linux.S.IFDIR,
            .is_reg = x.mode & linux.S.IFMT == linux.S.IFREG,
        },
        .NOENT, .NOTDIR => error.FileNotFound,
        else => error.StatFailed,
    };
}

fn openDir(dfd: i32, name: [*:0]const u8) !i32 {
    const rc = linux.openat(dfd, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        // Replaced by a non-dir or a symlink meanwhile: not entered.
        .NOENT, .NOTDIR, .LOOP => error.FileNotFound,
        else => error.OpenDirFailed,
    };
}

/// Device of the filesystem holding `fd`.
pub fn devOf(fd: i32) u64 {
    const st = statxAt(fd, "", linux.AT.EMPTY_PATH) catch return 0;
    return st.dev;
}

/// Allocated bytes of regular files the processes `pids` hold open after
/// unlinking them (st_nlink == 0) on one of `devs`, each inode once. Reads
/// at most `max_fds` fd entries in all. Unreadable processes are skipped
/// (they exited, or are not ours to inspect).
pub fn openUnlinked(gpa: std.mem.Allocator, pids: []const i32, devs: []const u64, max_fds: u32) u64 {
    var seen: std.AutoHashMapUnmanaged([2]u64, void) = .empty;
    defer seen.deinit(gpa);
    var bytes: u64 = 0;
    var left = max_fds;
    for (pids) |pid| {
        var pb: [32]u8 = undefined;
        const path = std.fmt.bufPrintZ(&pb, "/proc/{d}/fd", .{pid}) catch continue;
        const fd = openDir(linux.AT.FDCWD, path) catch continue;
        defer _ = linux.close(fd);
        var buf: [4096]u8 align(8) = undefined;
        while (left > 0) {
            const rc = linux.getdents64(fd, &buf, buf.len);
            if (linux.errno(rc) != .SUCCESS or rc == 0) break;
            var p: usize = 0;
            while (p < rc and left > 0) {
                const reclen = std.mem.readInt(u16, buf[p + 16 ..][0..2], .little);
                const name_z: [*:0]const u8 = @ptrCast(&buf[p + 19]);
                p += reclen;
                if (name_z[0] == '.') continue;
                left -= 1;
                // Follow the magic link: the stat of the open file itself.
                const st = statxAt(fd, name_z, 0) catch continue;
                if (!st.is_reg or st.nlink != 0) continue;
                if (std.mem.indexOfScalar(u64, devs, st.dev) == null) continue;
                const key: [2]u64 = .{ st.dev, st.ino };
                if (seen.contains(key)) continue;
                seen.put(gpa, key, {}) catch {};
                bytes += st.blocks * 512;
            }
        }
    }
    return bytes;
}

// ------------------------------------------------------------- state

pub const Storage = struct {
    gpa: std.mem.Allocator,
    mode: Mode,
    /// Why the mode is soft (probe result); empty in hard mode.
    why: []const u8,
    /// Device of the data filesystem.
    data_dev: u64 = 0,
    /// The data fs is XFS (hardSlack applies).
    xfs: bool = false,
    insts: std.StringHashMapUnmanaged(Inst) = .empty,
    /// The soft scan in progress (one at a time).
    cur: ?*Scan = null,
    /// host.storage is passed now.
    host_over: bool = false,
    interval_running_ms: i64 = 2000,
    interval_idle_ms: i64 = 30_000,
    max_per_tick: u32 = 8,
    entries_per_tick: u64 = 20_000,
    fail_closed_after: u8 = 3,
    scan: ScanOpts = .{},

    pub fn init(gpa: std.mem.Allocator, data_fd: i32) Storage {
        const p = quota.probe(data_fd);
        return .{ .gpa = gpa, .mode = if (p.enforced) .hard else .soft, .why = p.why, .data_dev = devOf(data_fd), .xfs = isXfs(data_fd) };
    }

    pub fn deinit(self: *Storage) void {
        if (self.cur) |s| s.deinit();
        self.cur = null;
        var it = self.insts.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        self.insts.deinit(self.gpa);
    }

    pub fn get(self: *Storage, name: []const u8) ?*Inst {
        return self.insts.getPtr(name);
    }

    pub fn entry(self: *Storage, name: []const u8) !*Inst {
        const gop = try self.insts.getOrPut(self.gpa, name);
        if (!gop.found_existing) {
            gop.key_ptr.* = self.gpa.dupe(u8, name) catch |e| {
                self.insts.removeByPtr(gop.key_ptr);
                return e;
            };
            gop.value_ptr.* = .{};
        }
        return gop.value_ptr;
    }

    pub fn forget(self: *Storage, name: []const u8) void {
        if (self.cur) |s| if (std.mem.eql(u8, s.name, name)) {
            s.deinit();
            self.cur = null;
        };
        const kv = self.insts.fetchRemove(name) orelse return;
        self.gpa.free(kv.key);
    }

    pub fn markDirty(self: *Storage, name: []const u8) void {
        if (self.insts.getPtr(name)) |i| i.dirty = true;
    }

    pub fn markAllDirty(self: *Storage) void {
        var it = self.insts.valueIterator();
        while (it.next()) |i| i.dirty = true;
    }

    /// Admitted now: its reservation is what it uses now.
    pub fn reserve(self: *Storage, name: []const u8) void {
        const i = self.entry(name) catch return;
        i.reserved = i.used;
        i.reserved_set = true;
    }

    /// Stopped and refused (see `stops`); null = allowed.
    pub fn blocks(self: *Storage, name: []const u8) ?*Inst {
        const i = self.insts.getPtr(name) orelse return null;
        // A freeze in force (also one restored from its marker at startup,
        // before the first scan) refuses too (jf2-turn).
        return if (stops(i) or i.frozen) i else null;
    }

    pub fn hostUsed(self: *Storage) u64 {
        var t: u64 = 0;
        var it = self.insts.valueIterator();
        while (it.next()) |i| t +|= i.used;
        return t;
    }

    /// Record a completed measurement.
    pub fn record(self: *Storage, name: []const u8, used: u64, inodes: u64, l: Limits, now: i64) !Change {
        const i = try self.entry(name);
        i.used = used;
        i.inodes = inodes;
        i.scanned_ms = now;
        i.dirty = false;
        i.fails = 0;
        i.last_error = "";
        if (!i.reserved_set) {
            i.reserved = used;
            i.reserved_set = true;
        }
        return judge(i, l);
    }

    pub const HostChange = enum { none, exceeded, recovered };

    /// Runtime host.storage: past `cap`, mark the instances that grew most
    /// past their reservation (largest first) until their growth covers the
    /// excess; marks stay until the total is back at or under the cap.
    pub fn hostCheck(self: *Storage, a: std.mem.Allocator, cap: u64) !HostChange {
        const total = self.hostUsed();
        if (cap == 0 or total <= cap) {
            if (!self.host_over) return .none;
            self.host_over = false;
            var it = self.insts.valueIterator();
            while (it.next()) |i| i.host_over = false;
            return .recovered;
        }
        const excess = total - cap;
        const G = struct { i: *Inst, g: u64 };
        var gs: std.ArrayList(G) = .empty;
        var covered: u64 = 0;
        var it = self.insts.valueIterator();
        while (it.next()) |i| {
            const g = i.used -| i.reserved;
            if (i.host_over) covered +|= g else if (g > 0) try gs.append(a, .{ .i = i, .g = g });
        }
        std.mem.sort(G, gs.items, {}, struct {
            fn gt(_: void, x: G, y: G) bool {
                return x.g > y.g;
            }
        }.gt);
        for (gs.items) |x| {
            if (covered >= excess) break;
            x.i.host_over = true;
            covered +|= x.g;
        }
        if (self.host_over) return .none;
        self.host_over = true;
        return .exceeded;
    }

    /// Instances to measure this tick: dirty and never-scanned first, then
    /// the most overdue. `live[k]` says whether `ids[k]` runs.
    pub fn pick(self: *Storage, a: std.mem.Allocator, ids: []const []const u8, live: []const bool, now: i64) ![]const []const u8 {
        const Cand = struct { id: []const u8, key: i64 };
        var c: std.ArrayList(Cand) = .empty;
        for (ids, live) |id, l| {
            if (self.cur) |s| if (std.mem.eql(u8, s.name, id)) continue;
            const i = self.insts.getPtr(id);
            if (i == null or i.?.dirty or i.?.scanned_ms == 0) {
                try c.append(a, .{ .id = id, .key = std.math.minInt(i64) });
                continue;
            }
            const iv = if (l) self.interval_running_ms else self.interval_idle_ms;
            if (now - i.?.scanned_ms >= iv) try c.append(a, .{ .id = id, .key = i.?.scanned_ms });
        }
        std.mem.sort(Cand, c.items, {}, struct {
            fn lt(_: void, x: Cand, y: Cand) bool {
                return x.key < y.key;
            }
        }.lt);
        const n = @min(c.items.len, self.max_per_tick);
        const out = try a.alloc([]const u8, n);
        for (out, c.items[0..n]) |*o, x| o.* = x.id;
        return out;
    }

    /// Hard mode: give `name`'s trees a project id and cap blocks + inodes.
    /// false = this instance stays soft.
    pub fn setupHard(self: *Storage, io: std.Io, st: *store.Store, data_fd: i32, name: []const u8, l: Limits, max_entries: u64) !bool {
        const i = try self.entry(name);
        i.hard_tried = true;
        if (self.mode != .hard) return false;
        var d = st.openInstance(name) catch return false;
        defer d.close(io);
        var id: u32 = 0;
        if (openDir(d.handle, "workspace")) |fd| {
            defer _ = linux.close(fd);
            const cur = quota.getProjid(fd) catch 0;
            if (quota.inRange(cur) and !self.projidTaken(cur, name)) id = cur;
        } else |_| {}
        var attempt: u32 = 0;
        while (id == 0) : (attempt += 1) {
            if (attempt > 64) return false;
            const cand = quota.projidFor(name, attempt);
            if (!self.projidTaken(cand, name)) id = cand;
        }
        // Every writable tree, made now when missing (the agent home is
        // created at the first turn, tmp at a light launch) so it carries
        // the id before anything writes there. Existing trees (an instance
        // from before, a v0.1 agent home) are re-tagged recursively: this
        // migration runs at each daemon start (hard_tried is per process).
        var left: quota.Untagged = .{};
        defer left.deinit(self.gpa);
        for (trees) |sub| {
            const mk = linux.mkdirat(d.handle, sub, 0o700);
            if (linux.errno(mk) != .SUCCESS and linux.errno(mk) != .EXIST) return false;
            quota.tagTree(io, self.gpa, d, sub, id, max_entries, &left) catch return false;
        }
        quota.setLimit(data_fd, id, l.bytes, l.inodes) catch return false;
        i.projid = id;
        rebaseLimit(i, l);
        i.untagged_bytes = left.bytes;
        i.untagged_inodes = left.inodes;
        i.untagged_links = left.links;
        return true;
    }

    /// A writable tree opened after setupHard (the agent home at a turn):
    /// make sure it carries the instance's project id + PROJINHERIT.
    /// No-op for a soft instance.
    pub fn tagNew(self: *Storage, name: []const u8, dir_fd: i32) !void {
        const i = self.insts.getPtr(name) orelse return;
        if (i.projid == 0) return;
        try quota.setProjid(dir_fd, i.projid, true);
    }

    fn projidTaken(self: *Storage, id: u32, except: []const u8) bool {
        var it = self.insts.iterator();
        while (it.next()) |e| if (e.value_ptr.projid == id and !std.mem.eql(u8, e.key_ptr.*, except)) return true;
        return false;
    }
};

/// Bytes for people: "21.3MiB", "5GiB".
pub const Human = struct {
    b: u64,
    pub fn format(self: Human, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const units = [_][]const u8{ "B", "KiB", "MiB", "GiB", "TiB" };
        var v: f64 = @floatFromInt(self.b);
        var i: usize = 0;
        while (v >= 1024 and i + 1 < units.len) : (i += 1) v /= 1024;
        if (i == 0) return w.print("{d}B", .{self.b});
        if (v == @floor(v)) return w.print("{d}{s}", .{ @as(u64, @intFromFloat(v)), units[i] });
        return w.print("{d:.1}{s}", .{ v, units[i] });
    }
};

/// Marker in the instance dir (daemon-owned, not instance-writable): this
/// daemon froze the instance for storage, so a restarted daemon that
/// re-adopts it owns the thaw.
pub const frozen_marker: [:0]const u8 = "storage-frozen";

pub fn setMarker(inst_fd: i32, on: bool) void {
    if (on) {
        const rc = linux.openat(inst_fd, frozen_marker, .{ .ACCMODE = .WRONLY, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) == .SUCCESS) _ = linux.close(@intCast(rc));
    } else _ = linux.unlinkat(inst_fd, frozen_marker, 0);
}

pub fn hasMarker(inst_fd: i32) bool {
    _ = statxAt(inst_fd, frozen_marker, linux.AT.SYMLINK_NOFOLLOW) catch return false;
    return true;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "judge: soft bytes/inodes over and recover; hard at cap; 0 = unlimited" {
    var i: Inst = .{ .used = 10, .inodes = 1 };
    try testing.expectEqual(Change.none, judge(&i, .{ .bytes = 20, .inodes = 5 }));
    i.used = 21;
    try testing.expectEqual(Change.exceeded, judge(&i, .{ .bytes = 20, .inodes = 5 }));
    try testing.expectEqual(Reason.bytes, i.reason);
    try testing.expect(stops(&i));
    try testing.expectEqual(Change.recovered, judge(&i, .{ .bytes = 40, .inodes = 5 }));
    i.inodes = 6;
    try testing.expectEqual(Change.exceeded, judge(&i, .{ .bytes = 40, .inodes = 5 }));
    try testing.expectEqual(Reason.inodes, i.reason);
    i.used = 1 << 40;
    i.inodes = 1 << 30;
    try testing.expectEqual(Change.recovered, judge(&i, .{ .bytes = 0, .inodes = 0 }));
    var h: Inst = .{ .used = 20, .projid = quota.projidFor("h", 0) };
    try testing.expectEqual(Change.exceeded, judge(&h, .{ .bytes = 20, .inodes = 0 }));
    try testing.expect(!stops(&h)); // the kernel caps it; it may run and delete
    // jf2-quota: XFS stops a writer just under the cap (preallocation).
    const M: u64 = 1 << 20;
    // jf2-quota r1: only on XFS, and only once the writer hit the wall
    // (usage grew, then stood still in the slack); idle at 62/64 is not.
    var x: Inst = .{ .used = 64 * M - 700 * 1024, .projid = 7 };
    try testing.expectEqual(Change.none, judge(&x, .{ .bytes = 64 * M, .inodes = 0 }));
    _ = noteHardRead(&x, 62 * M, 64 * M, true, 1000); // first look: grew from 0
    _ = noteHardRead(&x, 63 * M, 64 * M, false, 2000); // ext4: never
    try testing.expect(!x.at_wall);
    var y: Inst = .{ .projid = 7 };
    try testing.expect(noteHardRead(&y, 62 * M, 64 * M, true, 1000)); // re-read next tick
    try testing.expect(!y.at_wall); // still growing
    try testing.expect(!noteHardRead(&y, 62 * M, 64 * M, true, 2000));
    try testing.expect(y.at_wall); // grew 1 s ago, now stalled: refused
    y.used = 62 * M;
    try testing.expectEqual(Change.exceeded, judge(&y, .{ .bytes = 64 * M, .inodes = 0 }));
    _ = noteHardRead(&y, 62 * M, 64 * M, true, 60_000);
    try testing.expect(y.at_wall); // sticky while in the slack
    _ = noteHardRead(&y, 50 * M, 64 * M, true, 61_000);
    y.used = 50 * M;
    try testing.expectEqual(Change.recovered, judge(&y, .{ .bytes = 64 * M, .inodes = 0 }));
    var idle: Inst = .{ .projid = 7, .hard_prev = 62 * M, .hard_grew_ms = 1000 };
    _ = noteHardRead(&idle, 62 * M, 64 * M, true, 1000 + wall_window_ms + 1);
    try testing.expect(!idle.at_wall); // sat there long: not the kernel's doing
}

test "jf2-root2: a re-judge after a raise rebases XFS at_wall on the new cap; a failed quota update keeps the old kernel limit" {
    const M: u64 = 1 << 20;
    // Stopped by XFS just under 64 MiB.
    var y: Inst = .{ .projid = 7, .scanned_ms = 1 };
    rebaseLimit(&y, .{ .bytes = 64 * M, .inodes = 0 });
    _ = noteHardRead(&y, 62 * M, 64 * M, true, 1000);
    _ = noteHardRead(&y, 62 * M, 64 * M, true, 2000);
    try testing.expect(y.at_wall);
    y.used = 62 * M;
    try testing.expectEqual(Change.exceeded, judge(&y, effective(&y, .{ .bytes = 64 * M, .inodes = 0 })));
    // Reload to 512 MiB applied: the wall was the old cap's; cleared at once.
    const big: Limits = .{ .bytes = 512 * M, .inodes = 0 };
    rebaseLimit(&y, big);
    try testing.expect(!y.at_wall);
    try testing.expectEqual(Change.recovered, judge(&y, effective(&y, big)));
    // A stall right after the raise is not a wall (growth time restarted).
    _ = noteHardRead(&y, 62 * M, 512 * M, true, 3000);
    try testing.expect(!y.at_wall);
    // Same cap again (no change): an at_wall seen against it stays.
    var z: Inst = .{ .projid = 8, .kernel = .{ .bytes = 64 * M, .inodes = 0 }, .at_wall = true, .used = 62 * M };
    rebaseLimit(&z, .{ .bytes = 64 * M, .inodes = 10 });
    try testing.expect(z.at_wall);
    // The quota update failed for this project: it is judged by the old
    // kernel limit (64 MiB), not the 512 MiB the config now names.
    var f: Inst = .{ .projid = 9, .kernel = .{ .bytes = 64 * M, .inodes = 0 }, .used = 70 * M };
    try testing.expectEqual(@as(u64, 64 * M), effective(&f, big).bytes);
    try testing.expectEqual(Change.exceeded, judge(&f, effective(&f, big)));
    // Soft instances follow the config.
    const s: Inst = .{ .kernel = .{ .bytes = 1, .inodes = 1 } };
    try testing.expectEqual(@as(u64, 512 * M), effective(&s, big).bytes);
}

test "scan failures fail closed: too deep at once, others after N" {
    var i: Inst = .{};
    try testing.expectEqual(Change.none, scanFailed(&i, error.ReadDirFailed, 3));
    try testing.expectEqual(Change.none, scanFailed(&i, error.ReadDirFailed, 3));
    try testing.expectEqual(Change.exceeded, scanFailed(&i, error.ReadDirFailed, 3));
    try testing.expectEqual(Reason.scan_failed, i.reason);
    try testing.expectEqualStrings("ReadDirFailed", i.last_error);
    try testing.expect(stops(&i));
    var d: Inst = .{ .projid = 7 };
    try testing.expectEqual(Change.exceeded, scanFailed(&d, error.TooDeep, 3));
    try testing.expect(stops(&d)); // even hard: a failing scan cannot vouch for it
}

test "host check: largest growth past reservation stopped first; cleared under cap" {
    var s: Storage = .{ .gpa = testing.allocator, .mode = .soft, .why = "" };
    defer s.deinit();
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const L: Limits = .{ .bytes = 1000, .inodes = 0 };
    _ = try s.record("a", 100, 1, L, 1); // reserved 100
    _ = try s.record("b", 100, 1, L, 1);
    _ = try s.record("c", 100, 1, L, 1);
    _ = try s.record("a", 150, 1, L, 2); // +50
    _ = try s.record("b", 400, 1, L, 2); // +300
    _ = try s.record("c", 120, 1, L, 2); // +20
    // total 670, cap 500: excess 170 -> b alone covers it.
    try testing.expectEqual(Storage.HostChange.exceeded, try s.hostCheck(ar.allocator(), 500));
    try testing.expect(s.get("b").?.host_over);
    try testing.expect(!s.get("a").?.host_over and !s.get("c").?.host_over);
    try testing.expect(s.blocks("b") != null and s.blocks("a") == null);
    // Still over, a grows more: covered already by b (300 >= 220).
    _ = try s.record("a", 200, 1, L, 3);
    try testing.expectEqual(Storage.HostChange.none, try s.hostCheck(ar.allocator(), 500));
    try testing.expect(!s.get("a").?.host_over);
    // b frees space: back under the cap, everyone released.
    _ = try s.record("b", 100, 1, L, 4);
    try testing.expectEqual(Storage.HostChange.recovered, try s.hostCheck(ar.allocator(), 500));
    try testing.expect(!s.get("b").?.host_over);
    try testing.expect(s.blocks("b") == null);
}

test "pick: dirty and new first, then overdue; running more often; bounded" {
    var s: Storage = .{ .gpa = testing.allocator, .mode = .soft, .why = "" };
    defer s.deinit();
    s.max_per_tick = 2;
    const L: Limits = .{ .bytes = 100, .inodes = 0 };
    _ = try s.record("a", 1, 1, L, 1000);
    _ = try s.record("b", 1, 1, L, 1000);
    _ = try s.record("c", 1, 1, L, 500);
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const ids = [_][]const u8{ "a", "b", "c", "new" };
    var p = try s.pick(a, &ids, &.{ false, false, false, false }, 2500);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqualStrings("new", p[0]);
    p = try s.pick(a, &ids, &.{ true, true, true, false }, 3100);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqualStrings("new", p[0]);
    try testing.expectEqualStrings("c", p[1]);
    s.markDirty("b");
    p = try s.pick(a, ids[0..3], &.{ false, false, false }, 1001);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqualStrings("b", p[0]);
}

test "writeWouldExceed" {
    var i: Inst = .{ .used = 5 };
    try testing.expect(writeWouldExceed(&i, 16, 20));
    try testing.expect(!writeWouldExceed(&i, 15, 20));
    try testing.expect(!writeWouldExceed(&i, 1 << 40, 0));
    try testing.expect(!writeWouldExceed(null, 1 << 40, 20));
}

fn openTmpInst(tmp: *std.testing.TmpDir) !i32 {
    const rc = linux.openat(tmp.dir.handle, ".", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
    return @intCast(rc);
}

fn runScan(s: *Scan, per_step: u64) !u32 {
    var steps: u32 = 0;
    while (!(try s.step(per_step))) steps += 1;
    return steps;
}

test "scan: blocks not sizes, hard link once (across trees), symlink not followed, resumable" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "upper/a/b");
    try tmp.dir.createDirPath(io, "workspace");
    {
        const f = try tmp.dir.createFile(io, "workspace/sparse", .{});
        defer f.close(io);
        try f.setLength(io, 1 << 30);
    }
    const blob = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'x');
    try tmp.dir.writeFile(io, .{ .sub_path = "upper/a/b/data", .data = blob });
    try tmp.dir.hardLink("upper/a/b/data", tmp.dir, "workspace/link", io, .{});
    try tmp.dir.writeFile(io, .{ .sub_path = "outside", .data = blob });
    try tmp.dir.writeFile(io, .{ .sub_path = "outside2", .data = blob });
    try tmp.dir.symLink(io, "../outside", "workspace/sym", .{});
    for (0..50) |k| {
        var nb: [32]u8 = undefined;
        try tmp.dir.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&nb, "upper/f{d}", .{k}), .data = "" });
    }
    const s = try Scan.init(testing.allocator, "t", try openTmpInst(&tmp), .{});
    defer s.deinit();
    // 7 entries per tick: many ticks, same answer as one big step.
    const steps = try runScan(s, 7);
    try testing.expect(steps > 5);
    try testing.expect(s.bytes >= 64 * 1024 and s.bytes < 2 * 64 * 1024);
    // a, b, data, 50 empty files, sparse, sym (link counted once).
    try testing.expectEqual(@as(u64, 55), s.inodes);
}

test "jf2-quota: write watch counter and rescan trigger" {
    const io_stat = "8:0 rbytes=10 wbytes=1000 rios=1 wios=2 dbytes=0 dios=0\n253:1 rbytes=0 wbytes=24 rios=0 wios=1\n";
    const mem_stat = "anon 4096\nfile 8192\nfile_dirty 300\nfile_writeback 50\n";
    try testing.expectEqual(@as(u64, 1324), writeCounter(io_stat, mem_stat));
    try testing.expectEqual(@as(u64, 0), writeCounter("", ""));
    const M: u64 = 1 << 20;
    // 64 MiB limit, 8 MiB used: headroom 56 MiB, trigger at 14 MiB written.
    try testing.expect(!watchWantsScan(8 * M, 64 * M, 13 * M));
    try testing.expect(watchWantsScan(8 * M, 64 * M, 14 * M));
    // Near the limit: at least 1 MiB of writes, or all that is left.
    try testing.expect(!watchWantsScan(62 * M, 64 * M, M / 2));
    try testing.expect(watchWantsScan(62 * M, 64 * M, M));
    try testing.expect(watchWantsScan(64 * M - 100, 64 * M, 100));
    try testing.expect(watchWantsScan(70 * M, 64 * M, 1));
    try testing.expect(!watchWantsScan(0, 0, 1 << 40)); // unlimited
    try testing.expect(!watchWantsScan(0, 64 * M, 0));
}

test "jf2-quota: the agent home, light tmp and overlay work dir count; daemon files do not" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const blob = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'h');
    try tmp.dir.createDirPath(io, "agent/.codex/sessions");
    try tmp.dir.createDirPath(io, "tmp");
    try tmp.dir.createDirPath(io, "work/index");
    try tmp.dir.writeFile(io, .{ .sub_path = "agent/.codex/sessions/big", .data = blob });
    try tmp.dir.writeFile(io, .{ .sub_path = "tmp/t", .data = blob });
    try tmp.dir.writeFile(io, .{ .sub_path = "work/index/w", .data = blob });
    // d5-fork: checkpoints are charged to the instance too.
    try tmp.dir.createDirPath(io, "checkpoints/c1");
    try tmp.dir.writeFile(io, .{ .sub_path = "checkpoints/c1/f", .data = blob });
    // Daemon-written files beside the trees are not the instance's.
    try tmp.dir.writeFile(io, .{ .sub_path = "agent.json", .data = blob });
    const s = try Scan.init(testing.allocator, "t", try openTmpInst(&tmp), .{});
    defer s.deinit();
    _ = try runScan(s, 1000);
    try testing.expect(s.bytes >= 4 * 64 * 1024 and s.bytes < 5 * 64 * 1024);
    // .codex, sessions, big, t, index, w, c1, f
    try testing.expectEqual(@as(u64, 8), s.inodes);
}

test "scan: deep trees walk per level; too deep fails closed; inode cap stops early; entry cap" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    // Deeper than PATH_MAX allows as one path: 300 levels of 20-char names.
    try tmp.dir.createDirPath(io, "workspace");
    var d = try tmp.dir.openDir(io, "workspace", .{});
    for (0..300) |_| {
        try d.createDirPath(io, "dddddddddddddddddddd");
        const n = try d.openDir(io, "dddddddddddddddddddd", .{});
        d.close(io);
        d = n;
    }
    try d.writeFile(io, .{ .sub_path = "leaf", .data = "x" });
    d.close(io);
    {
        const s = try Scan.init(testing.allocator, "t", try openTmpInst(&tmp), .{ .max_depth = 400 });
        defer s.deinit();
        _ = try runScan(s, 1000);
        try testing.expectEqual(@as(u64, 301), s.inodes);
    }
    {
        const s = try Scan.init(testing.allocator, "t", try openTmpInst(&tmp), .{ .max_depth = 100 });
        defer s.deinit();
        try testing.expectError(error.TooDeep, runScan(s, 1000));
    }
    {
        const s = try Scan.init(testing.allocator, "t", try openTmpInst(&tmp), .{ .max_depth = 400, .inodes_max = 10 });
        defer s.deinit();
        _ = try runScan(s, 1000);
        try testing.expectEqual(@as(u64, 11), s.inodes);
    }
    {
        const s = try Scan.init(testing.allocator, "t", try openTmpInst(&tmp), .{ .max_depth = 400, .max_entries = 50 });
        defer s.deinit();
        try testing.expectError(error.TooManyEntries, runScan(s, 1000));
    }
}

test "openUnlinked: a deleted-but-open file is counted once, a linked one not" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const blob = try testing.allocator.alloc(u8, 128 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'u');
    try tmp.dir.writeFile(io, .{ .sub_path = "gone", .data = blob });
    try tmp.dir.writeFile(io, .{ .sub_path = "kept", .data = blob });
    const f1 = try tmp.dir.openFile(io, "gone", .{});
    defer f1.close(io);
    const f2 = try tmp.dir.openFile(io, "gone", .{});
    defer f2.close(io);
    const f3 = try tmp.dir.openFile(io, "kept", .{});
    defer f3.close(io);
    try tmp.dir.deleteFile(io, "gone");
    const dev = devOf(tmp.dir.handle);
    const me = linux.getpid();
    const b = openUnlinked(testing.allocator, &.{me}, &.{dev}, 100_000);
    try testing.expect(b >= 128 * 1024 and b < 2 * 128 * 1024);
    try testing.expectEqual(@as(u64, 0), openUnlinked(testing.allocator, &.{me}, &.{dev +% 1}, 100_000));
}

test "jf2-quota r1: a freeze whose stop never completed is still released when the verdict clears" {
    // Frozen, turn shutdown incomplete (applied false), verdict cleared.
    var i: Inst = .{ .scanned_ms = 5, .frozen = true, .applied = false };
    try testing.expect(needsApply(&i));
    // Thaw failed: still frozen, so retried next tick.
    try testing.expect(needsApply(&i));
    i.frozen = false;
    try testing.expect(!needsApply(&i)); // released
    // Restored from the marker, not measured yet: kept.
    var r: Inst = .{ .frozen = true, .applied = true };
    try testing.expect(!needsApply(&r));
    // Over its limit, stop pending: acted on (even unmeasured).
    var o: Inst = .{ .exceeded = true, .reason = .bytes };
    try testing.expect(needsApply(&o));
    o.applied = true;
    try testing.expect(!needsApply(&o));
    // Evicted, then recovered: released too.
    var e: Inst = .{ .scanned_ms = 1, .evicted = true };
    try testing.expect(needsApply(&e));
}

test "frozen marker round trip" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expect(!hasMarker(tmp.dir.handle));
    setMarker(tmp.dir.handle, true);
    try testing.expect(hasMarker(tmp.dir.handle));
    setMarker(tmp.dir.handle, false);
    try testing.expect(!hasMarker(tmp.dir.handle));
}

fn sub_write(d: std.Io.Dir, sub: []const u8, name: []const u8, data: []const u8) !void {
    var x = try d.openDir(testing.io, sub, .{});
    defer x.close(testing.io);
    try x.writeFile(testing.io, .{ .sub_path = name, .data = data });
}

fn monoNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn medianNs(xs: []u64) u64 {
    std.mem.sort(u64, xs, {}, std.sort.asc(u64));
    return xs[xs.len / 2];
}

test "jf2-quota r1: a write-watch pass over 200 instances and a fast scan step stay within 5 ms" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const n = 200;
    var insts: [n]Inst = undefined;
    var srcs: [n]WatchSrc = undefined;
    var names: [n][8]u8 = undefined;
    var fds: [n]i32 = undefined;
    // Cgroup-shaped dirs with the files the watch reads (sizes like a real
    // cgroup's: io.stat with a few devices, a full memory.stat).
    var mem_stat: std.ArrayList(u8) = .empty;
    defer mem_stat.deinit(gpa);
    for (0..40) |k| try mem_stat.print(gpa, "stat_{d} {d}\n", .{ k, k * 4096 });
    try mem_stat.appendSlice(gpa, "file_dirty 0\n");
    for (0..n) |k| {
        const nm = try std.fmt.bufPrintZ(&names[k], "i{d}", .{k});
        try tmp.dir.createDirPath(io, nm);
        var sub = try tmp.dir.openDir(io, nm, .{});
        defer sub.close(io);
        try sub.writeFile(io, .{ .sub_path = "memory.current", .data = "123456789\n" });
        try sub.writeFile(io, .{ .sub_path = "io.stat", .data = "8:0 rbytes=1 wbytes=4096 rios=1 wios=1 dbytes=0 dios=0\n253:0 rbytes=1 wbytes=8192 rios=1 wios=1 dbytes=0 dios=0\n" });
        try sub.writeFile(io, .{ .sub_path = "memory.stat", .data = mem_stat.items });
        const rc = linux.openat(tmp.dir.handle, nm, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        fds[k] = @intCast(rc);
        insts[k] = .{ .used = 1 << 20, .scanned_ms = 1 };
        srcs[k] = .{ .name = names[k][0..nm.len], .inst = &insts[k], .cg_fd = fds[k] };
    }
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const limit: u64 = 64 << 20;
    var quiet: [21]u64 = undefined;
    var hot: [21]u64 = undefined;
    var now: i64 = 1000;
    // Marks set (every instance reached, over several passes).
    var cur: usize = 0;
    for (0..n) |_| {
        const o = watchPass(&srcs, limit, now, .{}, cur);
        cur = o.cursor;
        if (o.next_ms > 0) break;
    }
    for (&insts) |*i| try testing.expect(i.w_set);
    for (&quiet, &hot) |*q, *h| {
        // Quiet pass: memory.current only.
        now += 200;
        for (&insts) |*i| i.full_next_ms = now + 10_000;
        var t0 = monoNs();
        _ = watchPass(&srcs, limit, now, .{}, cur);
        q.* = monoNs() - t0;
        // Hot pass: every instance due with full counters; one pass does
        // its budget and leaves the rest for the next.
        now += 200;
        for (&insts) |*i| i.hot = true;
        t0 = monoNs();
        const out = watchPass(&srcs, limit, now, .{}, cur);
        h.* = monoNs() - t0;
        try testing.expect(out.target == null); // nothing grew
        try testing.expectEqual(@as(i64, 0), out.next_ms); // more due
        cur = out.cursor;
    }
    // The cursor rotates: a growing instance anywhere is found within
    // n / (budget / full_cost) passes.
    for (&insts) |*i| {
        i.hot = true;
        i.watch_next_ms = 0;
    }
    try sub_write(tmp.dir, "i150", "io.stat", "8:0 wbytes=99999999\n");
    var found = false;
    for (0..(n / 32) + 2) |_| {
        now += 1;
        const o = watchPass(&srcs, limit, now, .{}, cur);
        cur = o.cursor;
        if (o.target) |tg| if (std.mem.eql(u8, tg, "i150")) {
            found = true;
            break;
        };
    }
    try testing.expect(found);
    const qm = medianNs(&quiet);
    const hm = medianNs(&hot);
    std.debug.print("\njf2-quota watch pass, 200 instances: quiet median {d}us, all-hot median {d}us\n", .{ qm / 1000, hm / 1000 });
    try testing.expect(qm < 5 * std.time.ns_per_ms);
    try testing.expect(hm < 5 * std.time.ns_per_ms);

    // A fast scan step (256 entries, what one fast-tick pass may walk).
    try tmp.dir.createDirPath(io, "inst/workspace");
    var ws = try tmp.dir.openDir(io, "inst/workspace", .{});
    for (0..3000) |k| {
        var nb: [16]u8 = undefined;
        try ws.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&nb, "f{d}", .{k}), .data = "x" });
    }
    ws.close(io);
    const ifd = linux.openat(tmp.dir.handle, "inst", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    const s = try Scan.init(gpa, "inst", @intCast(ifd), .{});
    defer s.deinit();
    var steps: [3]u64 = undefined;
    for (&steps) |*st| {
        const t0 = monoNs();
        _ = try s.step(256);
        st.* = monoNs() - t0;
    }
    const sm = medianNs(&steps);
    std.debug.print("jf2-quota fast scan step (256 entries): median {d}us\n", .{sm / 1000});
    try testing.expect(sm < 5 * std.time.ns_per_ms);
}
