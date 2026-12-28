const std = @import("std");
const manifest = @import("build.zig.zon");

comptime {
    const deps = manifest.dependencies;
    for (@typeInfo(@TypeOf(deps)).@"struct".field_names) |dep_name| {
        const dep = @field(deps, dep_name);
        if (!@hasField(@TypeOf(dep), "lazy") or !dep.lazy) {
            @compileError("non-lazy runtime dependency '" ++ dep_name ++ "' is forbidden in root build.zig.zon");
        }
    }
}

/// Sluice module triplet required when enabling HTTPS transport in `caisson_client`.
pub const SluiceModules = struct {
    client: *std.Build.Module,
    http_wire: *std.Build.Module,
    core_io: *std.Build.Module,

    /// Extracts the required Sluice modules from a parent project's `sluice` dependency
    /// built with `.profile = .tls` (or `.h2`/`.full`).
    pub fn fromDependency(sluice_dep: *std.Build.Dependency) SluiceModules {
        return .{
            .client = sluice_dep.module("client"),
            .http_wire = sluice_dep.module("http_wire"),
            .core_io = sluice_dep.module("core_io"),
        };
    }
};

/// Options for configuring the `caisson_client` module in a parent Zig project.
pub const ClientModuleOptions = struct {
    /// Pass the parent's own Sluice modules to share a single Sluice/TLS build
    /// instead of fetching a second copy through Caisson's lazy dependency.
    /// When `null`, returns `caisson_dep.module("caisson_client")` unchanged
    /// (preserving whatever `.https` setting `caisson_dep` was configured with).
    sluice: ?SluiceModules = null,
};

fn attachSluiceImports(mod: *std.Build.Module, sluice: SluiceModules) void {
    mod.addImport("sluice_client", sluice.client);
    mod.addImport("sluice_http_wire", sluice.http_wire);
    mod.addImport("sluice_core_io", sluice.core_io);
}

/// Returns the shared `caisson_client` module from `caisson_dep`, optionally
/// injecting the parent project's own Sluice modules so the build shares a single
/// Sluice/TLS graph and never creates duplicate `caisson_client` module roots.
pub fn createClientModule(
    b: *std.Build,
    caisson_dep: *std.Build.Dependency,
    opts: ClientModuleOptions,
) *std.Build.Module {
    const mod = caisson_dep.module("caisson_client");
    if (opts.sluice) |s| {
        if (mod.import_table.get("sluice_client")) |existing_client| {
            const existing_wire = mod.import_table.get("sluice_http_wire");
            const existing_io = mod.import_table.get("sluice_core_io");
            if (existing_client != s.client or existing_wire != s.http_wire or existing_io != s.core_io) {
                @panic("caisson.createClientModule called with conflicting Sluice modules on the same caisson dependency");
            }
            return mod;
        }
        const client_options = b.addOptions();
        client_options.addOption(bool, "enable_https", true);
        mod.addImport("build_options", client_options.createModule());
        attachSluiceImports(mod, s);
    }
    return mod;
}

/// Test artifacts and steps that share one `-Dtest-filter` selection.
const TestSuite = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    filters: []const []const u8,
    filter_gate: *std.Build.Step.Compile,

    fn addTest(self: TestSuite, root_module: *std.Build.Module) *std.Build.Step.Run {
        return self.b.addRunArtifact(self.b.addTest(.{
            .root_module = root_module,
            .filters = self.filters,
        }));
    }

    fn addFileTest(self: TestSuite, path: []const u8) *std.Build.Step.Run {
        return self.addTest(self.b.createModule(.{
            .root_source_file = self.b.path(path),
            .target = self.target,
            .optimize = self.optimize,
        }));
    }

    /// Adds a step that runs `runs`. A filtered step fails when none of its test binaries
    /// contains a match, because Zig itself reports zero matching tests as success.
    fn addStep(
        self: TestSuite,
        name: []const u8,
        description: []const u8,
        runs: []const *std.Build.Step.Run,
    ) *std.Build.Step {
        const step = self.b.step(name, description);
        for (runs) |run| step.dependOn(&run.step);
        if (self.filters.len > 0) {
            const gate = self.b.addRunArtifact(self.filter_gate);
            gate.has_side_effects = true;
            for (self.filters) |filter| gate.addArgs(&.{ "--filter", filter });
            for (runs) |run| gate.addArtifactArg(run.producer.?);
            step.dependOn(&gate.step);
        }
        return step;
    }
};

/// The CLI built ReleaseSafe for `target`, without the optional HTTPS client.
fn addSafeCli(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Step.Compile {
    const options = b.addOptions();
    options.addOption(bool, "enable_https", false);
    const options_mod = options.createModule();
    const caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    const client_mod = b.createModule(.{
        .root_source_file = b.path("client/caisson_client.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
        .imports = &.{
            .{ .name = "caisson", .module = caisson_mod },
            .{ .name = "build_options", .module = options_mod },
        },
    });
    return b.addExecutable(.{
        .name = "caisson",
        .root_module = b.createModule(.{
            .root_source_file = b.path("cmd/caisson/main.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
            .imports = &.{
                .{ .name = "caisson", .module = caisson_mod },
                .{ .name = "caisson_client", .module = client_mod },
                .{ .name = "build_options", .module = options_mod },
            },
        }),
    });
}

/// Modules that decide policy and must stay free of OS access.
const policy_modules = [_][]const u8{
    "grant",
    "lease",
    "revocation",
    "capsule",
    "broker",
    "capability_handle",
    "audit_log",
    "vault_index",
    "redact",
};

/// Modules the policy modules import, directly or through each other. The purity guard rejects
/// an import of a module on neither list.
const policy_imports = [_][]const u8{
    "wipe",
    "bech32",
    "hpke",
    "stanza",
    "stream",
    "bundle",
    "otp",
    "vault",
    "oauth",
    "session",
};

const guarded_modules = policy_modules ++ policy_imports;

/// One line appended to a guarded module, and the text the purity guard must reject.
const Leak = struct { source: []const u8, rejected: []const u8 };

const os_leaks = [_]Leak{
    .{ .source = "fn leak() void { _ = std.Io.Dir.cwd(); }\n", .rejected = "std.Io.Dir" },
    .{ .source = "const leak = std.Io.net.IpAddress;\n", .rejected = "std.Io.net" },
    .{ .source = "const leak = std.process.Environ;\n", .rejected = "std.process" },
};

/// OS access that the freestanding check cannot see, because that target compiles it out. It is
/// added to `oauth`, which `broker` imports.
const imported_leaks = [_]Leak{ .{
    .source = "fn leak() ?[*:0]u8 { return if (@import(\"builtin\").os.tag == .freestanding) null else std.c.getenv(\"X\"); }\n",
    .rejected = "@import(\"builtin\")",
}, .{
    .source = "fn leak(value: anytype) void { _ = value; _ = std.c.getenv(\"X\"); }\n",
    .rejected = "std.c",
} };

/// A use of `@typeInfo` other than the exact one reviewed in `wipe`.
const wipe_leaks = [_]Leak{
    .{ .source = "fn leak(T: type) type { return @typeInfo(T).pointer.child; }\n", .rejected = "@typeInfo" },
};

/// Every other known way to spell OS access. One module is enough, because the guard is shared.
const leak_spellings = [_]Leak{
    .{ .source = "const leak = std.fs;\n", .rejected = "std.fs" },
    .{ .source = "const leak = std.posix.system;\n", .rejected = "std.posix" },
    .{ .source = "const leak = std.c.getenv;\n", .rejected = "std.c" },
    .{ .source = "const leak = std.os.linux;\n", .rejected = "std.os" },
    .{ .source = "const leak = std.testing.io;\n", .rejected = "std.testing.io" },
    .{ .source = "const testing = std.testing; const leak = testing.io;\n", .rejected = "testing.io" },
    .{ .source = "const leak = std.debug.print;\n", .rejected = "std.debug.print" },
    .{ .source = "const leak = std.crypto.Certificate;\n", .rejected = "std.crypto.Certificate" },
    .{ .source = "const leak = std.@\"fs\";\n", .rejected = "std.@\"fs\"" },
    .{ .source = "const s = std; const leak = s.fs;\n", .rejected = "std" },
    .{ .source = "const s = @\"std\"; const leak = s.fs;\n", .rejected = "@\"std\"" },
    .{ .source = "const s = @\"st\\x64\"; const leak = s.fs;\n", .rejected = "@\"st\\x64\"" },
    .{ .source = "const s = @This().std; const leak = s.fs;\n", .rejected = "std" },
    .{ .source = "const leak = @import(\"std\").fs;\n", .rejected = "@import(\"std\")" },
    .{ .source = "const leak = @field(std, \"fs\");\n", .rejected = "@field" },
    .{ .source = "fn leak() type { return@import(\"std\").process.Environ; }\n", .rejected = "@import(\"std\")" },
    .{ .source = "fn leak() type { return@field(@This(), \"st\" ++ \"d\"); }\n", .rejected = "@field" },
    .{ .source = "const I = std.Io; const leak = I.Dir;\n", .rejected = "std.Io" },
    .{ .source = "const Io = std.Io; const leak = Io.Dir;\n", .rejected = "Io.Dir" },
    .{ .source = "const Io = std.Io; const I = Io;\n", .rejected = "Io" },
    .{ .source = "const leak = @import(\"builtin\").os;\n", .rejected = "@import(\"builtin\")" },
    .{ .source = "const leak = @import(\"root\");\n", .rejected = "@import(\"root\")" },
    .{ .source = "const leak = @import(\"root.zig\").envelope;\n", .rejected = "@import(\"root.zig\")" },
    .{ .source = "const leak = @import(\"envelope.zig\");\n", .rejected = "@import(\"envelope.zig\")" },
    .{ .source = "const I = @FieldType(std.Random.IoSource, \"io\"); const leak = I.Dir;\n", .rejected = "@FieldType" },
    .{ .source = "const leak = std.Random.IoSource;\n", .rejected = "std.Random.IoSource" },
    .{ .source = "const R = std.Random; const leak = R.IoSource;\n", .rejected = "std.Random" },
    // The member is further away than the guard reads.
    .{ .source = "fn leak(_: std.Io //" ++ @as([300]u8, @splat('x')) ++ "\n.Dir) void {}\n", .rejected = "std.Io" },
    .{ .source = "fn leak(io: std.Io) type { return @TypeOf(io).Dir; }\n", .rejected = "@TypeOf" },
    .{ .source = "fn leak(io: std.Io) void { var affine = io; reveal(@TypeOf(affine), &affine); }\n", .rejected = "@TypeOf" },
    .{ .source = "const leak = @typeInfo(std.Io.Writer);\n", .rejected = "@typeInfo" },
    .{ .source = "const leak = @import(\"../cmd/caisson/main.zig\");\n", .rejected = "@import(\"../cmd/caisson/main.zig\")" },
    .{ .source = "const leak = @cImport(@cInclude(\"stdlib.h\"));\n", .rejected = "@cImport" },
    .{ .source = "const leak = @extern(*const anyopaque, .{ .name = \"getenv\" });\n", .rejected = "@extern" },
    .{ .source = "extern fn getenv(name: [*:0]const u8) ?[*:0]u8;\n", .rejected = "extern" },
    .{ .source = "fn leak() void { asm volatile (\"syscall\"); }\n", .rejected = "asm" },
};

/// Compiles the purity guard over a real guarded module. With `leaks`, the step passes only when
/// the compiler reports exactly one guard error per leak, each naming the rejected text.
fn addPurityGuard(b: *std.Build, name: []const u8, leaks: []const Leak) *std.Build.Step {
    const sources = b.allocator.alloc([]const u8, leaks.len) catch @panic("OOM");
    const errors = b.allocator.alloc([]const u8, leaks.len) catch @panic("OOM");
    for (leaks, sources, errors) |leak, *source, *message| {
        source.* = leak.source;
        message.* = b.fmt("pure policy module '{s}' may not use '{s}'", .{ name, leak.rejected });
    }
    // The compiler sorts errors from one source location by message.
    std.mem.sort([]const u8, errors, {}, struct {
        fn lessThan(_: void, a: []const u8, other: []const u8) bool {
            return std.mem.lessThan(u8, a, other);
        }
    }.lessThan);
    const options = b.addOptions();
    options.addOption([]const u8, "module", name);
    options.addOption([]const []const u8, "guarded_modules", &guarded_modules);
    options.addOption([]const []const u8, "leaks", sources);
    const mod = b.createModule(.{
        .root_source_file = b.path("tools/purity_guard.zig"),
        .target = b.graph.host,
        .optimize = .Debug,
        .imports = &.{.{ .name = "guard_options", .module = options.createModule() }},
    });
    mod.addAnonymousImport("policy_source", .{ .root_source_file = b.path(b.fmt("src/{s}.zig", .{name})) });
    const guard = b.addObject(.{
        .name = b.fmt("purity_{s}_{d}_leaks", .{ name, leaks.len }),
        .root_module = mod,
    });
    if (leaks.len > 0) guard.expect_errors = .{ .exact = errors };
    return &guard.step;
}

/// A stand-in `caisson` module that calls the OS, and the error Zig 0.17.1 reports from inside
/// `std` for it. A Zig upgrade may reword the error.
const FreestandingLeak = struct { name: []const u8, source: []const u8, message: []const u8 };

const freestanding_leaks = [_]FreestandingLeak{
    .{
        .name = "fs",
        .source =
        \\const std = @import("std");
        \\pub const policy = struct {
        \\    pub fn leak() std.Io.Dir {
        \\        return std.Io.Dir.cwd();
        \\    }
        \\};
        \\pub fn versionSlice() []const u8 {
        \\    return "";
        \\}
        \\
        ,
        .message = "has no member named 'AT'",
    },
    .{
        .name = "env",
        .source =
        \\const std = @import("std");
        \\pub const policy = struct {
        \\    pub fn leak(env: std.process.Environ, gpa: std.mem.Allocator) ![]u8 {
        \\        return env.getAlloc(gpa, "HOME");
        \\    }
        \\};
        \\pub fn versionSlice() []const u8 {
        \\    return "";
        \\}
        \\
        ,
        .message = "no field or member function named 'view' in 'process.Environ.GlobalBlock'",
    },
};

/// Runs the real freestanding check against a leaking module, so a check that stopped
/// analyzing nested declarations fails here.
fn addFreestandingLeak(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    leak: FreestandingLeak,
) *std.Build.Step {
    const leaking = b.createModule(.{
        .root_source_file = b.addWriteFiles().add("leaking_caisson.zig", leak.source),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    const obj = b.addObject(.{
        .name = b.fmt("freestanding_{s}_leak", .{leak.name}),
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/freestanding_check.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
            .imports = &.{.{ .name = "caisson", .module = leaking }},
        }),
    });
    obj.expect_errors = .{ .contains = leak.message };
    return &obj.step;
}

/// Compiles one C or C++ consumer of `caisson.h` with warnings as errors.
fn addCProbe(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    file: []const u8,
    standard: []const u8,
) *std.Build.Step {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .link_libcpp = std.mem.endsWith(u8, file, ".cpp"),
    });
    mod.addIncludePath(b.path("client/c"));
    mod.addCSourceFile(.{
        .file = b.path(file),
        .flags = &.{ standard, "-Wall", "-Wextra", "-Wpedantic", "-Werror" },
    });
    const name = std.fs.path.stem(file);
    return &b.addObject(.{ .name = b.fmt("c_probe_{s}", .{name}), .root_module = mod }).step;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const enable_https = b.option(
        bool,
        "https",
        "Enable outbound HTTPS via Sluice TLS 1.3 client (fetches lazy sluice dependency)",
    ) orelse false;

    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Run only tests whose name contains this text (repeatable; fails if nothing matches)",
    ) orelse &.{};

    const client_options = b.addOptions();
    client_options.addOption(bool, "enable_https", enable_https);
    const client_options_mod = client_options.createModule();

    const caisson_mod = b.addModule("caisson", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // The C distribution is opt-in. Embedding it needs neither the CLI nor
    // the network client, and a system C linker can use the archive directly.
    const c_lib = b.addLibrary(.{
        .name = "caisson",
        .linkage = .static,
        // Zig 0.17.1's native x86_64 debug backend omits .note.GNU-stack.
        // GNU ld otherwise gives a consumer an executable stack by default.
        .use_llvm = if (target.result.os.tag == .linux and target.result.cpu.arch == .x86_64) true else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("client/c/abi.zig"),
            .target = target,
            .optimize = optimize,
            .pic = true,
            .imports = &.{.{ .name = "caisson", .module = caisson_mod }},
        }),
    });
    c_lib.bundle_compiler_rt = true;
    c_lib.installHeader(b.path("client/c/caisson.h"), "caisson.h");
    const c_abi = b.step("c-abi", "Install the standalone C header and static library");
    c_abi.dependOn(&b.addInstallArtifact(c_lib, .{}).step);
    // The consumers include libc headers, which Zig lacks for some targets such as Android.
    const c_probes: []const *std.Build.Step = if (std.zig.target.canBuildLibC(&target.result)) &.{
        addCProbe(b, target, optimize, "examples/c_consumer/main.c", "-std=c11"),
        addCProbe(b, target, optimize, "examples/c_consumer/contract.cpp", "-std=c++17"),
    } else &.{};
    for (c_probes) |probe| c_abi.dependOn(probe);

    const caisson_client_mod = b.addModule("caisson_client", .{
        .root_source_file = b.path("client/caisson_client.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "caisson", .module = caisson_mod },
            .{ .name = "build_options", .module = client_options_mod },
        },
    });

    const cli_exe = b.addExecutable(.{
        .name = "caisson",
        .root_module = b.createModule(.{
            .root_source_file = b.path("cmd/caisson/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "caisson", .module = caisson_mod },
                .{ .name = "caisson_client", .module = caisson_client_mod },
                .{ .name = "build_options", .module = client_options_mod },
            },
        }),
    });

    if (enable_https) {
        if (b.lazyDependency("sluice", .{
            .target = target,
            .optimize = optimize,
            .profile = .tls,
        })) |sluice_dep| {
            attachSluiceImports(caisson_client_mod, SluiceModules.fromDependency(sluice_dep));
        }
    }

    b.installArtifact(cli_exe);

    const run_cmd = b.addRunArtifact(cli_exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run the caisson CLI");
    run_step.dependOn(&run_cmd.step);

    const filter_gate_mod = b.createModule(.{
        .root_source_file = b.path("tools/test_filter_gate.zig"),
        .target = b.graph.host,
        .optimize = .Debug,
    });
    const suite: TestSuite = .{
        .b = b,
        .target = target,
        .optimize = optimize,
        .filters = test_filters,
        .filter_gate = b.addExecutable(.{ .name = "test_filter_gate", .root_module = filter_gate_mod }),
    };

    // Core umbrella and per-subsystem test steps
    const run_core_tests = suite.addFileTest("src/root.zig");
    _ = suite.addStep("test-core", "Run all core library unit tests", &.{run_core_tests});
    _ = suite.addStep("test-age", "Run post-quantum age v1.3 kernel tests", &.{
        suite.addFileTest("src/wipe.zig"),
        suite.addFileTest("src/bech32.zig"),
        suite.addFileTest("src/hpke.zig"),
        suite.addFileTest("src/stanza.zig"),
        suite.addFileTest("src/stream.zig"),
        suite.addFileTest("src/bundle.zig"),
    });
    _ = suite.addStep("test-otp", "Run HOTP/TOTP and otpauth URI tests", &.{
        suite.addFileTest("src/otp.zig"),
    });
    _ = suite.addStep("test-vault", "Run blind-blob vault and encrypted index tests", &.{
        suite.addFileTest("src/vault.zig"),
        suite.addFileTest("src/vault_index.zig"),
    });
    _ = suite.addStep("test-capsule", "Run action capsule and revocation store tests", &.{
        suite.addFileTest("src/capsule.zig"),
        suite.addFileTest("src/revocation.zig"),
    });
    _ = suite.addStep("test-oauth", "Run OAuth refresh lease and audit log tests", &.{
        suite.addFileTest("src/oauth.zig"),
        suite.addFileTest("src/audit_log.zig"),
    });
    _ = suite.addStep("test-broker", "Run sans-IO capability broker tests", &.{
        suite.addFileTest("src/broker.zig"),
        suite.addFileTest("src/capability_handle.zig"),
    });

    const run_redact_leak_tests = suite.addTest(b.createModule(.{
        .root_source_file = b.path("tests/redact_leak.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "caisson", .module = caisson_mod },
        },
    }));
    _ = suite.addStep("test-redact", "Run redacting writer and leftover secret byte tests", &.{
        suite.addFileTest("src/redact.zig"),
        run_redact_leak_tests,
    });

    const run_cli_tests = suite.addTest(cli_exe.root_module);
    _ = suite.addStep("test-cli", "Run CLI unit tests", &.{run_cli_tests});

    const run_client_tests = suite.addTest(caisson_client_mod);
    _ = suite.addStep("test-client", "Run caisson_client unit tests", &.{run_client_tests});

    // Offline C2SP/CCTV official test vectors
    const run_vector_tests = suite.addTest(b.createModule(.{
        .root_source_file = b.path("tests/c2sp_vectors.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "caisson", .module = caisson_mod },
        },
    }));
    _ = suite.addStep("test-vectors", "Run official C2SP/CCTV age test vectors", &.{run_vector_tests});

    // Windows cross-compile check (offline, zero C deps)
    const windows_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .windows,
        .abi = .gnu,
    });
    const windows_cli_exe = addSafeCli(b, windows_target);

    // Drives the real CLI over a file larger than its memory budget. The CLI is optimized
    // because Debug ChaCha20 would take over a minute here. Windows shares the build above.
    const stream_cli = if (target.result.os.tag == .windows and target.result.cpu.arch == .x86_64)
        windows_cli_exe
    else
        addSafeCli(b, target);
    const stream_options = b.addOptions();
    stream_options.addOptionPath("caisson_exe", stream_cli.getEmittedBin());
    const run_stream_tests = suite.addTest(b.createModule(.{
        .root_source_file = b.path("tests/stream_cli.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "caisson", .module = caisson_mod },
            .{ .name = "build_options", .module = stream_options.createModule() },
        },
    }));
    _ = suite.addStep("test-stream", "Seal and unseal a file over 20 MiB with the real CLI", &.{run_stream_tests});

    // Opt-in Sinebar differential oracle (uses lazy sinebar dep only when requested)
    const with_oracle = b.option(bool, "oracle", "Enable Sinebar differential oracle step") orelse false;
    const oracle_description = "Run Sinebar differential oracle against stock age (pass -Doracle=true)";
    if (with_oracle) {
        if (b.lazyDependency("sinebar", .{
            .target = target,
            .optimize = optimize,
        })) |sinebar_dep| {
            const run_oracle_tests = suite.addTest(b.createModule(.{
                .root_source_file = b.path("tests/oracle_age.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "caisson", .module = caisson_mod },
                    .{ .name = "sinebar", .module = sinebar_dep.module("sinebar") },
                },
            }));
            _ = suite.addStep("oracle", oracle_description, &.{run_oracle_tests});
        }
    } else {
        const fail_oracle = b.addFail("oracle step requires -Doracle=true (fetches lazy sinebar dependency and requires stock `age` v1.3+ on PATH)");
        b.step("oracle", oracle_description).dependOn(&fail_oracle.step);
    }

    // Host tools: audit-boundaries and audit-map
    const host_target = b.graph.host;

    const audit_boundaries_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_boundaries.zig"),
        .target = host_target,
        .optimize = .Debug,
    });
    const audit_boundaries_exe = b.addExecutable(.{
        .name = "audit_boundaries",
        .root_module = audit_boundaries_mod,
    });
    const run_audit_boundaries = b.addRunArtifact(audit_boundaries_exe);
    const run_audit_boundaries_tests = suite.addTest(audit_boundaries_mod);

    const audit_boundaries_step = suite.addStep("audit-boundaries", "Enforce kernel purity and comment boundaries", &.{run_audit_boundaries_tests});
    audit_boundaries_step.dependOn(&run_audit_boundaries.step);

    const audit_map_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit_map.zig"),
        .target = host_target,
        .optimize = .Debug,
    });
    const audit_map_exe = b.addExecutable(.{
        .name = "audit_map",
        .root_module = audit_map_mod,
    });
    const run_audit_map = b.addRunArtifact(audit_map_exe);
    const run_audit_map_tests = suite.addTest(audit_map_mod);

    const audit_map_step = suite.addStep("audit-map", "Print live file-to-test-target inventory", &.{run_audit_map_tests});
    audit_map_step.dependOn(&run_audit_map.step);

    const mutant_audit_mod = b.createModule(.{
        .root_source_file = b.path("tools/mutant_audit.zig"),
        .target = host_target,
        .optimize = .Debug,
    });
    const mutant_audit_exe = b.addExecutable(.{
        .name = "mutant_audit",
        .root_module = mutant_audit_mod,
    });
    const run_mutant_audit = b.addRunArtifact(mutant_audit_exe);
    run_mutant_audit.addArg(b.graph.zig_exe);
    run_mutant_audit.addPassthruArgs();
    const run_mutant_audit_tests = suite.addTest(mutant_audit_mod);
    for ([_][]const u8{
        "src/stanza.zig",
        "src/stream.zig",
        "src/wipe.zig",
        "src/envelope.zig",
        "src/bech32.zig",
        "src/hpke.zig",
        "src/revocation.zig",
        "src/broker.zig",
        "src/session.zig",
        "cmd/caisson/main.zig",
    }) |p| {
        run_mutant_audit_tests.addFileInput(b.path(p));
    }

    const test_mutants_step = b.step("test-mutants", "Run AST-anchored security-boundary and crypto-break mutant audit");
    test_mutants_step.dependOn(&run_mutant_audit.step);

    const unit_tests = [_]*std.Build.Step.Run{
        run_core_tests,
        run_cli_tests,
        run_client_tests,
        run_vector_tests,
        run_redact_leak_tests,
        run_audit_boundaries_tests,
        run_audit_map_tests,
        run_mutant_audit_tests,
    };
    const test_step = suite.addStep("test", "Run all tests", &unit_tests);
    // A filtered run is for quick iteration, so it does not wait for the optimized CLI build.
    if (test_filters.len == 0) test_step.dependOn(&run_stream_tests.step);

    // Consumer smoke check (offline isolated cache, 1 MB stack)
    const consumer_smoke_cmd = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        "run",
        "--cache-dir",
        "../../.zig-cache/consumer-smoke-local",
    });
    consumer_smoke_cmd.setCwd(b.path("examples/consumer_smoke"));
    consumer_smoke_cmd.setEnvironmentVariable(
        "ZIG_GLOBAL_CACHE_DIR",
        "../../.zig-cache/consumer-smoke-global",
    );
    const consumer_smoke_step = b.step("consumer-smoke", "Build and run consumer smoke test under 1 MB thread stack");
    consumer_smoke_step.dependOn(&consumer_smoke_cmd.step);

    // Format check
    const fmt_check = b.addFmt(.{
        .paths = &.{
            b.path("build.zig"),
            b.path("build.zig.zon"),
            b.path("src"),
            b.path("cmd"),
            b.path("client"),
            b.path("tests"),
            b.path("tools"),
            b.path("examples"),
        },
        .check = true,
    });

    // ReleaseSafe test pass
    const core_tests_safe = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        }),
    });
    const run_core_tests_safe = b.addRunArtifact(core_tests_safe);

    // Freestanding non-WASM kernel purity compile check
    const freestanding_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .freestanding,
        .abi = .none,
    });
    const freestanding_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = freestanding_target,
        .optimize = .ReleaseSafe,
    });
    const freestanding_obj = b.addObject(.{
        .name = "caisson_freestanding_check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/freestanding_check.zig"),
            .target = freestanding_target,
            .optimize = .ReleaseSafe,
            .imports = &.{
                .{ .name = "caisson", .module = freestanding_caisson_mod },
            },
        }),
    });

    // Pure policy modules must not reach files, sockets or the environment, not even through a
    // module they import. The positive controls compile each real module, and the negative
    // controls add one leak at a time.
    const leak_control_step = b.step(
        "test-leak-control",
        "Prove OS access in a pure policy module fails to compile",
    );
    for (guarded_modules) |name| {
        leak_control_step.dependOn(addPurityGuard(b, name, &.{}));
        leak_control_step.dependOn(addPurityGuard(b, name, &os_leaks));
    }
    leak_control_step.dependOn(addPurityGuard(b, "oauth", &imported_leaks));
    leak_control_step.dependOn(addPurityGuard(b, "wipe", &wipe_leaks));
    leak_control_step.dependOn(addPurityGuard(b, "audit_log", &leak_spellings));
    for (freestanding_leaks) |leak| {
        leak_control_step.dependOn(addFreestandingLeak(b, freestanding_target, leak));
    }

    // PIC-safe mobile static-library cross-compile checks (offline, zero C deps)
    const mobile_pic_step = b.step(
        "check-mobile-pic",
        "Verify PIC-safe ReleaseSafe static-library emission and Android .so linking for aarch64-linux-android and aarch64-ios",
    );
    const android_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .linux,
        .abi = .android,
    });
    const android_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = android_target,
        .optimize = .ReleaseSafe,
        .pic = true,
    });
    const android_pic_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "caisson_android_aarch64_pic",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/mobile_pic_probe.zig"),
            .target = android_target,
            .optimize = .ReleaseSafe,
            .pic = true,
            .imports = &.{
                .{ .name = "caisson", .module = android_caisson_mod },
            },
        }),
    });
    const check_android_archive = b.addCheckFile(android_pic_lib.getEmittedBin(), .{
        .expected_matches = &.{"!<arch>\n"},
    });
    mobile_pic_step.dependOn(&check_android_archive.step);

    const android_so_wf = b.addWriteFiles();
    const android_so_shim = android_so_wf.add("android_so_shim.zig",
        \\extern fn caisson_mobile_pic_anchor() usize;
        \\extern fn caisson_mobile_pic_bundle_digest([*]const u8, usize, *[32]u8) void;
        \\extern fn caisson_mobile_pic_recipient_fp(*const [1216]u8, *[32]u8) i32;
        \\extern fn caisson_mobile_pic_max_cipher_len(usize, usize) usize;
        \\extern fn caisson_mobile_pic_seal_unseal(*const [32]u8, *const [32]u8, *const [16]u8, *const [64]u8, [*]const u8, usize, [*]u8, usize) i32;
        \\export fn caisson_android_so_probe(
        \\    seed: *const [32]u8,
        \\    fk: *const [32]u8,
        \\    nonce: *const [16]u8,
        \\    eseed: *const [64]u8,
        \\    pk: *const [1216]u8,
        \\    in_ptr: [*]const u8,
        \\    in_len: usize,
        \\    out_ptr: [*]u8,
        \\    out_cap: usize,
        \\    digest_out: *[32]u8,
        \\) i32 {
        \\    _ = caisson_mobile_pic_anchor();
        \\    caisson_mobile_pic_bundle_digest(in_ptr, in_len, digest_out);
        \\    _ = caisson_mobile_pic_recipient_fp(pk, digest_out);
        \\    _ = caisson_mobile_pic_max_cipher_len(in_len, 65536);
        \\    return caisson_mobile_pic_seal_unseal(seed, fk, nonce, eseed, in_ptr, in_len, out_ptr, out_cap);
        \\}
        \\
    );
    const android_pic_so = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "caisson_android_aarch64_pic_so",
        .root_module = b.createModule(.{
            .root_source_file = android_so_shim,
            .target = android_target,
            .optimize = .ReleaseSafe,
            .pic = true,
        }),
    });
    android_pic_so.root_module.addObjectFile(android_pic_lib.getEmittedBin());
    android_pic_so.link_z_notext = false;
    const check_android_so = b.addCheckFile(android_pic_so.getEmittedBin(), .{
        .expected_matches = &.{"\x7fELF"},
    });
    mobile_pic_step.dependOn(&check_android_so.step);

    const ios_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .ios,
        .abi = .none,
    });
    const ios_caisson_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = ios_target,
        .optimize = .ReleaseSafe,
        .pic = true,
    });
    const ios_pic_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "caisson_ios_aarch64_pic",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/mobile_pic_probe.zig"),
            .target = ios_target,
            .optimize = .ReleaseSafe,
            .pic = true,
            .imports = &.{
                .{ .name = "caisson", .module = ios_caisson_mod },
            },
        }),
    });
    const check_ios_archive = b.addCheckFile(ios_pic_lib.getEmittedBin(), .{
        .expected_matches = &.{"!<arch>\n"},
    });
    mobile_pic_step.dependOn(&check_ios_archive.step);

    // Umbrella mechanical audit gate
    const audit_step = b.step("audit", "Run full deterministic verification gate");
    if (test_filters.len > 0) {
        const fail_filtered_audit = b.addFail("audit always runs every test; remove -Dtest-filter");
        audit_step.dependOn(&fail_filtered_audit.step);
        return;
    }
    audit_step.dependOn(&fmt_check.step);
    audit_step.dependOn(&run_audit_boundaries.step);
    audit_step.dependOn(&run_audit_boundaries_tests.step);
    audit_step.dependOn(&run_audit_map.step);
    audit_step.dependOn(&run_audit_map_tests.step);
    audit_step.dependOn(&run_mutant_audit_tests.step);
    audit_step.dependOn(&run_core_tests.step);
    audit_step.dependOn(&run_cli_tests.step);
    audit_step.dependOn(&run_client_tests.step);
    audit_step.dependOn(&run_vector_tests.step);
    audit_step.dependOn(&run_redact_leak_tests.step);
    audit_step.dependOn(&run_stream_tests.step);
    audit_step.dependOn(&run_core_tests_safe.step);
    audit_step.dependOn(&freestanding_obj.step);
    audit_step.dependOn(leak_control_step);
    audit_step.dependOn(&windows_cli_exe.step);
    audit_step.dependOn(mobile_pic_step);
    for (c_probes) |probe| audit_step.dependOn(probe);
    audit_step.dependOn(&consumer_smoke_cmd.step);
}
