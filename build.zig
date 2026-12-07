//! Integrator-owned. Module workers never edit this file: every module is
//! reached by relative @import from src/main.zig, so new files under
//! src/<module>/ need no build changes.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        // No libc: the binary is static on any linux target.
        .link_libc = false,
        .strip = if (optimize == .Debug) null else true,
    });

    // -Dcommit=<sha>: stamped into `pelican version --verbose` (release.sh passes it).
    const opts = b.addOptions();
    opts.addOption([]const u8, "commit", b.option([]const u8, "commit", "Git commit the binary is built from") orelse "unknown");
    // -Dtest-hooks: fault-injection hooks (PELICAN_TEST_CRASH_AT) compiled
    // in. On by default only in Debug builds; release binaries never have them.
    opts.addOption(bool, "test_hooks", b.option(bool, "test-hooks", "Compile in fault-injection test hooks (default: Debug builds only)") orelse (optimize == .Debug));
    root_module.addOptions("build_options", opts);

    const exe = b.addExecutable(.{ .name = "pelican", .root_module = root_module });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    b.step("run", "Run pelican").dependOn(&run_cmd.step);

    // Unit tests: main.zig references every module's root.zig, and each
    // root.zig references its own files, so one test binary covers all.
    const filters = b.option([]const []const u8, "test-filter", "Only run tests whose name contains this") orelse &.{};
    const unit = b.addTest(.{ .root_module = root_module, .filters = filters });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(unit).step);

    // flock: single-threaded fiber runtime (tests + demo). Independent of pelican.
    const flock_test_mod = b.createModule(.{
        .root_source_file = b.path("src/flock/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const flock_tests = b.addTest(.{ .root_module = flock_test_mod, .filters = filters });
    b.step("test-flock", "Run flock runtime tests").dependOn(&b.addRunArtifact(flock_tests).step);

    // Installed as flock-agent, not flock: a bare `flock` on PATH must stay util-linux flock
    // (scripts/release.sh calls `flock -w`).
    const flock_exe = b.addExecutable(.{ .name = "flock-agent", .root_module = b.createModule(.{
        .root_source_file = b.path("src/flock_main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .strip = if (optimize == .Debug) null else true,
    }) });
    b.installArtifact(flock_exe);

    // End-to-end tests against the installed binary.
    const e2e = b.addSystemCommand(&.{ "bash", "tests/e2e/run.sh" });
    e2e.setEnvironmentVariable("PELICAN", b.getInstallPath(.bin, "pelican"));
    e2e.step.dependOn(b.getInstallStep());
    b.step("e2e", "Run end-to-end tests (tests/e2e/t_*.sh)").dependOn(&e2e.step);
}
