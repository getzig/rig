const std = @import("std");
const manifest = @import("build.zig.zon");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Omit debug information");

    const zio_dep = b.dependency("zio", .{
        .target = target,
        .optimize = optimize,
    });
    const kite_dep = b.dependency("kite", .{
        .target = target,
        .optimize = optimize,
    });

    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", manifest.version);

    const rig_mod = b.addModule("rig", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .imports = &.{
            .{ .name = "zio", .module = zio_dep.module("zio") },
            .{ .name = "kite", .module = kite_dep.module("kite") },
            .{ .name = "build_options", .module = build_options.createModule() },
        },
    });

    const rig_exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .imports = &.{
            .{ .name = "rig", .module = rig_mod },
            .{ .name = "zio", .module = zio_dep.module("zio") },
        },
    });
    const rig_exe = b.addExecutable(.{
        .name = "rig",
        .root_module = rig_exe_mod,
    });
    b.installArtifact(rig_exe);

    const proxy_exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main_proxy.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .imports = &.{
            .{ .name = "rig", .module = rig_mod },
            .{ .name = "zio", .module = zio_dep.module("zio") },
        },
    });
    const proxy_exe = b.addExecutable(.{
        .name = "rig-proxy",
        .root_module = proxy_exe_mod,
    });
    b.installArtifact(proxy_exe);

    const run_rig = b.addRunArtifact(rig_exe);
    run_rig.step.dependOn(b.getInstallStep());
    run_rig.addPassthruArgs();
    b.step("run", "Run the rig CLI").dependOn(&run_rig.step);

    const run_proxy = b.addRunArtifact(proxy_exe);
    run_proxy.step.dependOn(b.getInstallStep());
    run_proxy.addPassthruArgs();
    b.step("run-proxy", "Run the rig-proxy zero-trust mirror server").dependOn(&run_proxy.step);

    const lib_tests = b.addTest(.{ .root_module = rig_mod });
    const run_lib_tests = b.addRunArtifact(lib_tests);

    const cli_tests = b.addTest(.{ .root_module = rig_exe_mod });
    const run_cli_tests = b.addRunArtifact(cli_tests);

    const proxy_cli_tests = b.addTest(.{ .root_module = proxy_exe_mod });
    const run_proxy_cli_tests = b.addRunArtifact(proxy_cli_tests);

    const test_step = b.step("test", "Run unit and integration tests");
    test_step.dependOn(&run_lib_tests.step);
    test_step.dependOn(&run_cli_tests.step);
    test_step.dependOn(&run_proxy_cli_tests.step);

    const check_step = b.step("check", "Check compilation of executables and tests");
    check_step.dependOn(&rig_exe.step);
    check_step.dependOn(&proxy_exe.step);
    check_step.dependOn(&lib_tests.step);
    check_step.dependOn(&cli_tests.step);
    check_step.dependOn(&proxy_cli_tests.step);
}
