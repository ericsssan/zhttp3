const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const http3_mod = b.addModule("http3", .{
        .root_source_file = b.path("src/http3/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const qpack_mod = b.addModule("qpack", .{
        .root_source_file = b.path("src/qpack/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const server_mod = b.addModule("server", .{
        .root_source_file = b.path("src/server/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const server_types_mod = b.createModule(.{
        .root_source_file = b.path("src/server/types.zig"),
        .target = target,
        .optimize = optimize,
    });
    // Share the same Request and Response types across both public modules.
    http3_mod.addImport("qpack", qpack_mod);
    http3_mod.addImport("server_types", server_types_mod);
    server_mod.addImport("server_types", server_types_mod);

    const lib = b.addLibrary(.{
        .name = "zhttp3",
        .root_module = http3_mod,
        .linkage = .static,
    });
    b.installArtifact(lib);

    // The example server needs zquic. The dependency is lazy and asked for
    // only when zhttp3 itself is being built, so packages that depend on
    // zhttp3 never fetch it.
    if (b.isRoot()) addExampleServer(b, target, optimize, http3_mod, server_mod);

    // Individual test modules — each pulls in its transitive imports.
    const varint_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/varint.zig"),
        .target = target,
        .optimize = optimize,
    });
    const frame_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/frame.zig"),
        .target = target,
        .optimize = optimize,
    });
    const settings_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/settings.zig"),
        .target = target,
        .optimize = optimize,
    });
    const stream_h3_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/stream.zig"),
        .target = target,
        .optimize = optimize,
    });
    const push_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/push.zig"),
        .target = target,
        .optimize = optimize,
    });
    const shutdown_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/shutdown.zig"),
        .target = target,
        .optimize = optimize,
    });

    const test_step = b.step("test", "Run unit tests");

    const http3_tests = b.addTest(.{ .root_module = http3_mod });
    test_step.dependOn(&b.addRunArtifact(http3_tests).step);

    const varint_tests = b.addTest(.{ .root_module = varint_mod });
    test_step.dependOn(&b.addRunArtifact(varint_tests).step);

    const frame_tests = b.addTest(.{ .root_module = frame_mod });
    test_step.dependOn(&b.addRunArtifact(frame_tests).step);

    const settings_tests = b.addTest(.{ .root_module = settings_mod });
    test_step.dependOn(&b.addRunArtifact(settings_tests).step);

    const stream_h3_tests = b.addTest(.{ .root_module = stream_h3_mod });
    test_step.dependOn(&b.addRunArtifact(stream_h3_tests).step);

    const qpack_tests = b.addTest(.{ .root_module = qpack_mod, .use_llvm = true });
    test_step.dependOn(&b.addRunArtifact(qpack_tests).step);

    const push_tests = b.addTest(.{ .root_module = push_mod });
    test_step.dependOn(&b.addRunArtifact(push_tests).step);

    const shutdown_tests = b.addTest(.{ .root_module = shutdown_mod });
    test_step.dependOn(&b.addRunArtifact(shutdown_tests).step);

    // connection.zig as standalone test module — needs named imports.
    const connection_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/connection.zig"),
        .target = target,
        .optimize = optimize,
    });
    connection_mod.addImport("qpack", qpack_mod);
    connection_mod.addImport("server_types", server_types_mod);
    const connection_tests = b.addTest(.{ .root_module = connection_mod });
    test_step.dependOn(&b.addRunArtifact(connection_tests).step);

    // Server layer modules.
    const router_mod = b.createModule(.{
        .root_source_file = b.path("src/server/router.zig"),
        .target = target,
        .optimize = optimize,
    });
    const middleware_mod = b.createModule(.{
        .root_source_file = b.path("src/server/middleware.zig"),
        .target = target,
        .optimize = optimize,
    });
    router_mod.addImport("server_types", server_types_mod);
    middleware_mod.addImport("server_types", server_types_mod);

    // server_mod (root: src/server/root.zig) pulls in all server submodules
    // transitively, including handlers/kv.zig.  Run all server tests via a
    // single step; individual module steps cover types, router, middleware.
    const server_tests = b.addTest(.{ .root_module = server_mod });
    test_step.dependOn(&b.addRunArtifact(server_tests).step);

    const types_tests = b.addTest(.{ .root_module = server_types_mod });
    test_step.dependOn(&b.addRunArtifact(types_tests).step);

    const router_tests = b.addTest(.{ .root_module = router_mod });
    test_step.dependOn(&b.addRunArtifact(router_tests).step);
    const router_check = b.step("check-router", "Compile router tests without running them");
    router_check.dependOn(&router_tests.step);

    const middleware_tests = b.addTest(.{ .root_module = middleware_mod });
    test_step.dependOn(&b.addRunArtifact(middleware_tests).step);

    // Fuzz targets, the tests named "fuzz: ...". `zig build fuzz` runs only
    // these; the QPACK ones are also part of qpack_tests above.
    // Binaries with fuzz targets use LLVM: the self-hosted x86_64 backend does
    // not instrument them for coverage.
    const fuzz_step = b.step("fuzz", "Run the fuzz targets on their seeds, or fuzz them with --fuzz=<N>");
    const fuzz_filters: []const []const u8 = &.{"fuzz: "};

    const http3_fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    http3_fuzz_mod.addImport("qpack", qpack_mod);
    http3_fuzz_mod.addImport("server_types", server_types_mod);
    const http3_fuzz = b.addTest(.{ .root_module = http3_fuzz_mod, .filters = fuzz_filters, .use_llvm = true });
    const run_http3_fuzz = b.addRunArtifact(http3_fuzz);
    test_step.dependOn(&run_http3_fuzz.step);
    fuzz_step.dependOn(&run_http3_fuzz.step);

    const qpack_fuzz = b.addTest(.{ .root_module = qpack_mod, .filters = fuzz_filters, .use_llvm = true });
    fuzz_step.dependOn(&b.addRunArtifact(qpack_fuzz).step);
}

fn addExampleServer(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    http3_mod: *std.Build.Module,
    server_mod: *std.Build.Module,
) void {
    const build_step = b.step("example-server", "Build the example HTTP/3 server");
    const run_step = b.step("run-example-server", "Run the example HTTP/3 server");
    // Null on the pass that only finds out zquic has to be fetched.
    const zquic = b.lazyDependency("zquic", .{ .target = target, .optimize = optimize }) orelse return;

    const mod = b.createModule(.{
        .root_source_file = b.path("examples/server.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addImport("zquic", zquic.module("zquic"));
    mod.addImport("http3", http3_mod);
    mod.addImport("server", server_mod);
    const exe = b.addExecutable(.{ .name = "example-server", .root_module = mod });
    // zquic's connection is large, and Debug builds it on the stack.
    exe.stack_size = 16 * 1024 * 1024;
    build_step.dependOn(&b.addInstallArtifact(exe, .{}).step);

    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    run_step.dependOn(&run.step);
}
