# Agent guide

Pointers only. The linked files are authoritative.

## Commands

Requires the Zig version in `build.zig.zon` (`minimum_zig_version`).

| Task | Command |
|---|---|
| Format check | `zig fmt --check build.zig build.zig.zon src cmd client tests tools examples companion` |
| All tests | `zig build test -j2 --summary all` |
| One test | `zig build test-cli -Dtest-filter=<part of test name>` |
| Full gate, also run by the pre-push hook | `zig build audit -j2 --summary all` |
| File to test step map | `zig build audit-map` |
| Kernel purity and comment rules | `zig build audit-boundaries` |
| OS access controls | `zig build test-leak-control` |
| Mutation audit | `zig build test-mutants -- --filter <part of mutant ID>` |
| C header, library and strict C/C++ compile | `zig build c-abi` |
| Dependency policy, on a clean checkout | `python3 tools/public_deps.py default` |

Run `zig build audit-map` first to find the test step for a file. `zig build --help` lists
every step. The companion and SDK checks run on Linux, see `.github/workflows/ci.yml`.

`zig fmt --check .` also reads third-party code in `zig-pkg/` after a build. Use the command
above, or add `--exclude zig-pkg`.

## Boundaries

- `src/` is the pure kernel: no files, sockets, processes or environment. Enforced by
  `tools/audit_boundaries.zig` and `tools/purity_guard.zig`.
- `cmd/caisson/` is the CLI and owns OS access. `client/` holds the daemon client and the C ABI.
- `client/c/caisson.h` is a versioned contract. Keep it in step with `client/c/abi.zig`.
- Configure Caisson with explicit flags. Do not add `CAISSON_*` environment variables.
- Wipe secrets with `src/wipe.zig`. Never log them.
- A `build.zig.zon` or SDK manifest change needs a reviewed digest in `tools/public_deps.py`.

## Pointers

- Usage, build and test details: `README.md`
- Security policy: `SECURITY.md`
- Companion and gateway: `companion/README.md`, `companion/GATEWAY.md`
- Python and TypeScript SDKs: `sdk/README.md`
- Hooks: `.githooks/`, enabled with `git config core.hooksPath .githooks`
