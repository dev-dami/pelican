//! Benchmarks for c4 (instance + store). Run by `zig build test`. Test
//! stderr output fails the build runner, so the report is written to
//! `bench.txt` inside the test's own mktemp-exclusive dir (removed after the
//! run) and, when PELICAN_BENCH_REPORT is set, to that path. Numbers are
//! from this host's disk; treat as indicative.
const std = @import("std");
const Io = std.Io;
const instance = @import("../instance/root.zig");
const journal = @import("journal.zig");
const meta = @import("meta.zig");
const Store = @import("store.zig").Store;

pub const report_env = "PELICAN_BENCH_REPORT";
// Timings include the host's load; /proc/loadavg is appended to the report.

pub const Results = struct {
    registry_register_us: f64 = 0,
    index_bytes_per_entry_10k: usize = 0,
    metadata_struct_bytes: usize = 0,
    meta_json_bytes: usize = 0,
    full: bool = false,
    n_store: usize = 0,
    store_create_durable_us: f64 = 0,
    store_create_dormant_us: f64 = 0,
    fsync_us: f64 = 0,
    reopen_1k_ms: f64 = 0,
    bulk_create_10k_ms: f64 = 0,
    reopen_10k_ms: f64 = 0,
    reopen_10k_rss_delta_kib: u64 = 0,
    journal_buffered_per_s: f64 = 0,
    journal_buffered_syncs: u64 = 0,
    journal_durable_per_s: f64 = 0,
    checkpoint_us: f64 = 0,
    evict_us: f64 = 0,
    resume_us: f64 = 0,
};

fn nowNs(io: Io) i96 {
    return Io.Clock.awake.now(io).toNanoseconds();
}

fn usSince(io: Io, t0: i96) f64 {
    return @as(f64, @floatFromInt(nowNs(io) - t0)) / 1000.0;
}

fn mk(buf: []u8, i: usize) instance.Metadata {
    const id = std.fmt.bufPrint(buf, "bench-{d}", .{i}) catch unreachable;
    var m = instance.Metadata.init(id, "ubuntu-24.04", "") catch unreachable;
    m.memory_max = 256 << 20;
    m.storage_max = 2 << 30;
    return m;
}

fn rssKiB(io: Io) u64 {
    var buf: [4096]u8 = undefined;
    const s = Io.Dir.cwd().readFile(io, "/proc/self/status", &buf) catch return 0;
    const at = std.mem.indexOf(u8, s, "VmRSS:") orelse return 0;
    var it = std.mem.tokenizeAny(u8, s[at + 6 ..], " \t\n");
    return std.fmt.parseInt(u64, it.next() orelse return 0, 10) catch 0;
}

pub fn run(gpa: std.mem.Allocator, io: Io, base: []const u8, full: bool) !Results {
    var r: Results = .{ .full = full };
    const n_durable: usize = if (full) 100 else 20;
    const n_dormant: usize = if (full) 1000 else 200;
    var idb: [32]u8 = undefined;
    r.metadata_struct_bytes = @sizeOf(instance.Metadata);

    // 1. In-memory registry: 1,000 dormant registers, then 10k footprint.
    {
        var reg = instance.Registry.init(gpa, 0);
        defer reg.deinit();
        const t0 = nowNs(io);
        for (0..1000) |i| try reg.register(mk(&idb, i));
        r.registry_register_us = usSince(io, t0) / 1000.0;
        for (1000..10_000) |i| try reg.register(mk(&idb, i));
        r.index_bytes_per_entry_10k = reg.bytesPerEntry();
        const enc = try meta.encode(gpa, try reg.get("bench-1"));
        defer gpa.free(enc);
        r.meta_json_bytes = enc.len;
    }

    var pb: [128]u8 = undefined;
    // 2. Store.create: 100 durable, then 1,000 dormant (group-committed), reopen.
    {
        const dd = try std.fmt.bufPrint(&pb, "{s}/durable", .{base});
        {
            var s = try Store.open(gpa, io, dd, .{});
            defer s.close();
            var t0 = nowNs(io);
            for (0..n_durable) |i| _ = try s.create(mk(&idb, i));
            r.store_create_durable_us = usSince(io, t0) / @as(f64, @floatFromInt(n_durable));
            s.opts.durable_create = false;
            s.j.opts.sync_interval_ms = 1000;
            t0 = nowNs(io);
            for (n_durable..n_durable + n_dormant) |i| _ = try s.create(mk(&idb, i));
            try s.sync();
            r.store_create_dormant_us = usSince(io, t0) / @as(f64, @floatFromInt(n_dormant));
            r.n_store = n_durable + n_dormant;
            s.opts.durable_create = true;
            s.j.opts.sync_interval_ms = 5;

            // Raw fsync latency of this disk, for context.
            t0 = nowNs(io);
            for (0..20) |_| _ = try s.j.appendDurable(.event, "x");
            r.fsync_us = usSince(io, t0) / 20.0;

            // Checkpoint / evict / resume on one instance with a small workspace.
            var d = try s.inst.openDir(io, "bench-0/workspace", .{});
            for (0..50) |i| {
                var nb: [32]u8 = undefined;
                try d.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&nb, "f{d}.txt", .{i}), .data = "hello world\n" ** 64 });
            }
            d.close(io);
            try s.transition("bench-0", .active);
            const session = "{\"messages\":[]}" ** 512;
            var t = nowNs(io);
            _ = try s.checkpoint("bench-0", session, 1);
            r.checkpoint_us = usSince(io, t);
            t = nowNs(io);
            _ = try s.evict("bench-0", session);
            r.evict_us = usSince(io, t);
            var arena = std.heap.ArenaAllocator.init(gpa);
            defer arena.deinit();
            t = nowNs(io);
            _ = try s.resumeInstance(arena.allocator(), "bench-0");
            const sess = try s.readSession(gpa, "bench-0");
            gpa.free(sess);
            r.resume_us = usSince(io, t);
        }
        const t0 = nowNs(io);
        var s = try Store.open(gpa, io, dd, .{});
        r.reopen_1k_ms = usSince(io, t0) / 1000.0;
        std.debug.assert(s.count() == n_durable + n_dormant);
        s.close();
    }

    // 3. 10k dormant instances (bulk, non-durable create), reopen lazily.
    if (full) {
        const dd = try std.fmt.bufPrint(&pb, "{s}/bulk", .{base});
        {
            var s = try Store.open(gpa, io, dd, .{ .durable_create = false, .journal = .{ .sync_interval_ms = 1000 } });
            defer s.close();
            const t0 = nowNs(io);
            for (0..10_000) |i| _ = try s.create(mk(&idb, i));
            // Stops before close(): the final journal flush is not counted.
            r.bulk_create_10k_ms = usSince(io, t0) / 1000.0;
        }
        const rss0 = rssKiB(io);
        const t0 = nowNs(io);
        var s = try Store.open(gpa, io, dd, .{});
        r.reopen_10k_ms = usSince(io, t0) / 1000.0;
        const rss1 = rssKiB(io);
        r.reopen_10k_rss_delta_kib = rss1 -| rss0;
        std.debug.assert(s.count() == 10_000);
        s.close();
    }

    // 4. Journal throughput: group commit vs fsync per record.
    {
        const dd = try std.fmt.bufPrint(&pb, "{s}/journal-bench", .{base});
        var j = try journal.Journal.open(gpa, io, dd, .{});
        defer j.close();
        var payload: [128]u8 = @splat('e');
        const n_buf: usize = if (full) 100_000 else 20_000;
        const s0 = j.stats.syncs;
        var t0 = nowNs(io);
        for (0..n_buf) |_| _ = try j.append(&payload);
        try j.sync();
        r.journal_buffered_per_s = @as(f64, @floatFromInt(n_buf)) / (usSince(io, t0) / 1e6);
        r.journal_buffered_syncs = j.stats.syncs - s0;
        const n_dur: usize = if (full) 200 else 30;
        t0 = nowNs(io);
        for (0..n_dur) |_| _ = try j.appendDurable(.event, &payload);
        r.journal_durable_per_s = @as(f64, @floatFromInt(n_dur)) / (usSince(io, t0) / 1e6);
    }
    return r;
}

pub fn write(w: *Io.Writer, r: Results) !void {
    try w.print(
        \\pelican c4 bench (instance + store), full={}  (PELICAN_BENCH_FULL=1 for the 10k run)
        \\registry.register (in-memory, 1,000 dormant): {d:.2} us each   [target < 1000 us]
        \\index entry RAM at 10k:                      {d} B/entry       [target < 1024 B]
        \\Metadata struct:                             {d} B
        \\meta.json:                                   {d} B             [target < 16384 B]
        \\disk fsync latency (journal appendDurable):  {d:.0} us
        \\Store.create durable (meta.json + dir fsync): {d:.1} us each
        \\Store.create dormant (group commit):         {d:.1} us each   [target < 1000 us]
        \\Store.open with {d} instances:               {d:.2} ms
        \\Store.create bulk (durable_create=false: no per-create fsync; the journal still fsyncs per 64 KiB or 1 s group), 10,000: {d:.1} ms total   (0 = skipped; excludes the close-time journal flush)
        \\Store.open with 10,000 instances (lazy):     {d:.2} ms, RSS +{d} KiB (end-state sample after open, not peak)
        \\journal append buffered (group commit, 128 B): {d:.0} rec/s ({d} fsyncs)
        \\journal append durable (fsync each, 128 B):    {d:.0} rec/s
        \\checkpoint (50 files, 7.5 KiB session):    {d:.0} us
        \\evict (checkpoint + mark):                   {d:.0} us
        \\resume (relaunch info + session read):       {d:.0} us   [target < 50000 us]
        \\
    , .{
        r.full,
        r.registry_register_us,   r.index_bytes_per_entry_10k, r.metadata_struct_bytes,
        r.meta_json_bytes,        r.fsync_us,                  r.store_create_durable_us,
        r.store_create_dormant_us, r.n_store,                r.reopen_1k_ms,
        r.bulk_create_10k_ms,     r.reopen_10k_ms,             r.reopen_10k_rss_delta_kib,
        r.journal_buffered_per_s, r.journal_buffered_syncs,    r.journal_durable_per_s,
        r.checkpoint_us,          r.evict_us,                  r.resume_us,
    });
}

test "bench: 1,000 dormant instances, metadata size, journal throughput" {
    const io = std.testing.io;
    var td: journal.TestDir = .{};
    const base = try td.make("bench");
    defer td.remove();
    // smp_allocator: the testing allocator records stack traces per
    // allocation and would dominate the timings.
    const full = std.testing.environ.getPosix("PELICAN_BENCH_FULL") != null;
    const r = try run(std.heap.smp_allocator, io, base, full);

    var buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try write(&w, r);
    var lb: [128]u8 = undefined;
    const la = Io.Dir.cwd().readFile(io, "/proc/loadavg", &lb) catch "";
    try w.print("loadavg: {s}", .{la});
    var pb: [128]u8 = undefined;
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&pb, "{s}/bench.txt", .{base}), .data = w.buffered() });
    if (std.testing.environ.getPosix(report_env)) |p|
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = w.buffered() });

    // Sizes are asserted; timings are only reported, because this shared
    // host's load (loadavg in the report) makes them swing 50x.
    try std.testing.expect(r.index_bytes_per_entry_10k < 1024);
    try std.testing.expect(r.meta_json_bytes < 16 * 1024);
}
