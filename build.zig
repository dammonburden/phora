const std = @import("std");

fn zigModule(
    b: *std.Build,
    root_source_file: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    strip: bool,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(root_source_file),
        .target = target,
        .optimize = optimize,
        .strip = strip,
    });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Main executable
    // Binary size constraint: ≤ 2,097,152 bytes (2.0 MiB).
    // Checked after install by scripts/check-binary-size.sh (size_check below).
    const exe = b.addExecutable(.{
        .name = "phora",
        .root_module = zigModule(b, "src/main.zig", target, .small, true),
    });
    exe.link_gc_sections = true;

    // Install Zig's signed image directly. A second strip pass changes
    // the symbol string table and rewrites the cached artifact in place.
    const install = b.addInstallArtifact(exe, .{});
    b.getInstallStep().dependOn(&install.step);

    // Post-build size gate: fail if binary exceeds 2 MiB (2,097,152 bytes). Checks the file at
    // the real install location (follows --prefix), not a hardcoded zig-out/bin/phora.
    const size_check = b.addSystemCommand(&.{ "sh", "scripts/check-binary-size.sh" });
    size_check.addFileArg2(b.graph.path(.install_bin, "phora"), .{});
    size_check.step.dependOn(&install.step);
    b.getInstallStep().dependOn(&size_check.step);

    // Run step
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run phora");
    run_step.dependOn(&run_cmd.step);

    // Tests
    const unit_tests = b.addTest(.{
        .root_module = zigModule(b, "src/main.zig", target, optimize, false),
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    // Types library test
    const types_tests = b.addTest(.{
        .root_module = zigModule(b, "src/types.zig", target, optimize, false),
    });
    const run_types_tests = b.addRunArtifact(types_tests);
    test_step.dependOn(&run_types_tests.step);

    // Analysis engine, loader, arch decoder, and lifter tests.
    // These modules use relative imports (../types.zig etc.) so we need to
    // create a test runner that imports them from the src/ root.
    const test_runner = b.addTest(.{
        .root_module = zigModule(b, "src/test_analysis.zig", target, optimize, false),
    });
    const run_analysis_tests = b.addRunArtifact(test_runner);
    test_step.dependOn(&run_analysis_tests.step);

    // Integration test
    const integration_tests = b.addTest(.{
        .root_module = zigModule(b, "src/test_integration.zig", target, optimize, false),
    });
    const run_integration_tests = b.addRunArtifact(integration_tests);
    const integration_step = b.step("test-integration", "Run integration tests");
    integration_step.dependOn(&run_integration_tests.step);
    test_step.dependOn(&run_integration_tests.step);

    // ReleaseSafe gate. This compiles and tests with runtime safety enabled
    // without changing the installed ReleaseSmall binary.
    const safe_exe = b.addExecutable(.{
        .name = "phora-check-safe",
        .root_module = zigModule(b, "src/main.zig", target, .safe, false),
    });

    const check_safe_step = b.step("check-safe", "Build and test Phora in ReleaseSafe");

    const safe_unit_tests = b.addTest(.{
        .root_module = zigModule(b, "src/main.zig", target, .safe, false),
    });
    const run_safe_unit_tests = b.addRunArtifact(safe_unit_tests);

    const safe_types_tests = b.addTest(.{
        .root_module = zigModule(b, "src/types.zig", target, .safe, false),
    });
    const run_safe_types_tests = b.addRunArtifact(safe_types_tests);

    const safe_analysis_tests = b.addTest(.{
        .root_module = zigModule(b, "src/test_analysis.zig", target, .safe, false),
    });
    const run_safe_analysis_tests = b.addRunArtifact(safe_analysis_tests);

    const safe_integration_tests = b.addTest(.{
        .root_module = zigModule(b, "src/test_integration.zig", target, .safe, false),
    });
    const run_safe_integration_tests = b.addRunArtifact(safe_integration_tests);
    check_safe_step.dependOn(&run_safe_integration_tests.step);

    const verify_step = b.step("verify", "Run build, tests, benchmark smoke, size gate, and safe export audit");
    verify_step.dependOn(b.getInstallStep());
    verify_step.dependOn(test_step);
    for ([_]*std.Build.Step{ &safe_exe.step, &run_safe_unit_tests.step, &run_safe_types_tests.step, &run_safe_analysis_tests.step }) |step| {
        check_safe_step.dependOn(step);
        verify_step.dependOn(step);
    }

    // Integration tests own their temporary files in both build modes.
    verify_step.dependOn(&run_safe_integration_tests.step);

    const verify_zig = b.addSystemCommand(&.{ b.graph.zig_exe, "version" });
    verify_zig.expectStdOutEqual("0.17.1\n");
    verify_step.dependOn(&verify_zig.step);

    const verify_export_script = b.addSystemCommand(&.{"scripts/test-github-safe-publish.sh"});
    verify_step.dependOn(&verify_export_script.step);

    // No compat shims, raw std.c file/time calls or std.Thread.spawn in src/ (see the script for
    // why this no longer uses rg).
    const verify_native = b.addSystemCommand(&.{ "sh", "scripts/check-native-src.sh", "src" });
    verify_step.dependOn(&verify_native.step);

    const verify_bench_tests = b.addSystemCommand(&.{ "python3", "-B", "scripts/test-bench-phora.py" });
    verify_step.dependOn(&verify_bench_tests.step);

    const verify_bench_dry = b.addSystemCommand(&.{ "python3", "scripts/bench-phora.py", "--dry-run", "--no-build", "--phora" });
    verify_bench_dry.addFileArg2(b.graph.path(.install_bin, "phora"), .{});
    verify_bench_dry.step.dependOn(b.getInstallStep());
    verify_step.dependOn(&verify_bench_dry.step);

    const verify_bench_strict = b.addSystemCommand(&.{ "python3", "scripts/bench-phora.py", "--case", "phora-self-context", "--strict", "--repeat", "1", "--no-build", "--phora" });
    verify_bench_strict.addFileArg2(b.graph.path(.install_bin, "phora"), .{});
    verify_bench_strict.step.dependOn(b.getInstallStep());
    verify_step.dependOn(&verify_bench_strict.step);

    const verify_throughput = b.addSystemCommand(&.{ "python3", "scripts/bench-throughput.py", "--repeat", "1", "--warmup", "0", "--phora" });
    verify_throughput.addFileArg2(b.graph.path(.install_bin, "phora"), .{});
    verify_throughput.addArgs(&.{ "/bin/echo", "/bin/ls" });
    verify_throughput.step.dependOn(b.getInstallStep());
    verify_step.dependOn(&verify_throughput.step);

    const verify_safe_export = b.addSystemCommand(&.{
        "sh",                  "-c",
        "set -eu; " ++
            "tmp=$(mktemp -d \"${TMPDIR:-/tmp}/phora-verify-export.XXXXXX\"); " ++
            "trap 'rm -rf \"$tmp\"' EXIT; " ++
            "ZIG=\"$1\" scripts/github-safe-publish.sh --require-tests --export-dir \"$tmp/snapshot\" " ++
            ">\"$tmp/export.log\" 2>&1 || { cat \"$tmp/export.log\" >&2; exit 1; }",
        "phora-verify-export", b.graph.zig_exe,
    });
    // Keep compiler selection explicit and cache overrides dynamic. Wait until
    // both integration runs have finished before testing another copy.
    verify_safe_export.step.dependOn(b.getInstallStep());
    verify_safe_export.step.dependOn(&run_integration_tests.step);
    verify_safe_export.step.dependOn(&run_safe_integration_tests.step);
    verify_step.dependOn(&verify_safe_export.step);
}
