const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Default a release build to ReleaseSafe, not ReleaseFast: a crypto tool keeps
    // Zig's runtime safety checks (bounds, integer overflow, alignment) in the
    // shipped binary, so a bug that could leak a secret panics instead of becoming
    // silent undefined behavior. Plain `zig build` stays Debug for development;
    // `zig build --release` (or `-Doptimize=...`) selects the mode.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });

    // The library module (the from-scratch primitives + AEAD).
    const foxtrot_mod = b.addModule("foxtrot", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // The two CLIs. They link libc only to mlock the decoded key buffer (keep it
    // out of swap); the foxtrot library module itself stays libc-free and the
    // freestanding primitives build does not link libc.
    const foxtrot_exe = b.addExecutable(.{
        .name = "foxtrot",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/cli_foxtrot.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "foxtrot", .module = foxtrot_mod }},
        }),
    });
    b.installArtifact(foxtrot_exe);

    const signet_exe = b.addExecutable(.{
        .name = "signet",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/cli_signet.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "foxtrot", .module = foxtrot_mod }},
        }),
    });
    b.installArtifact(signet_exe);

    // Tests: a separate module rooted at tests/, importing the foxtrot module.
    const test_mod = b.createModule(.{
        .root_source_file = b.path("tests/test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "foxtrot", .module = foxtrot_mod }},
    });
    // The libsodium secretstream fixtures live in the shared top-level
    // tests/secretstream/ directory (outside this package), so they are imported
    // explicitly here and embedded with @embedFile(name) in the test module.
    const ss_fixtures = [_][]const u8{
        "single.ss", "single.pt", "multi.ss", "multi.pt",
        "rekey.ss",  "rekey.pt",  "empty.ss", "empty.pt",
    };
    for (ss_fixtures) |name| {
        const rel = b.fmt("../tests/secretstream/{s}", .{name});
        test_mod.addAnonymousImport(name, .{ .root_source_file = b.path(rel) });
    }
    const tests = b.addTest(.{ .root_module = test_mod });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run the test suite");
    test_step.dependOn(&run_tests.step);

    // Prove the primitives (ChaCha + Poly1305) build for a bare-metal freestanding
    // target with no OS and no allocator, like the Rust port's no_std cipher crate.
    const freestanding_obj = b.addObject(.{
        .name = "foxtrot-primitives",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/primitives.zig"),
            .target = b.resolveTargetQuery(.{ .cpu_arch = .thumb, .os_tag = .freestanding, .abi = .eabi }),
            .optimize = .ReleaseSmall,
        }),
    });
    const freestanding_step = b.step("freestanding", "Build the primitives for a bare-metal target");
    freestanding_step.dependOn(&freestanding_obj.step);
}
