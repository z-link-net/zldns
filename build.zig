const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const zlcore = b.dependency("zlcore", .{
        .target = target,
        .optimize = optimize,
        .backend = @as(enum { posix, zlstack }, .zlstack),
    });
    const toml = b.dependency("toml", .{ .target = target, .optimize = optimize });
    const app = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zlcore", .module = zlcore.module("zlcore") },
            .{ .name = "toml", .module = toml.module("toml") },
        },
    });

    const executable = b.addExecutable(.{ .name = "zldns", .root_module = app });
    b.installArtifact(executable);

    const run = b.addRunArtifact(executable);
    if (b.args) |args| run.addArgs(args);
    b.step("run", "Run zldns").dependOn(&run.step);

    const tests = b.addTest(.{ .root_module = app });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run zldns tests");

    const style_check = b.addSystemCommand(&.{ "python3", "zlstack-abi/tools/workspace/check_style.py", "--workspace-root", ".", "--project", "zldns" });
    style_check.setCwd(b.path(".."));
    test_step.dependOn(&style_check.step);
    test_step.dependOn(&run_tests.step);

    const encrypted_e2e = b.addSystemCommand(&.{ "python3", "tests/encrypted_e2e.py" });
    encrypted_e2e.addArtifactArg(executable);
    const server_e2e = b.addSystemCommand(&.{ "python3", "tests/server_e2e.py" });
    server_e2e.addArtifactArg(executable);
    const e2e_step = b.step("e2e", "Run loopback encrypted and server e2e tests");
    e2e_step.dependOn(&encrypted_e2e.step);
    e2e_step.dependOn(&server_e2e.step);
}
