# Rig Architecture and Engineering Invariants

[English](architecture.md) | [简体中文](architecture.zh_CN.md) · [Back to README](../README.md)

This document is for maintainers, reviewers, and contributors working on `rig` and `rig-proxy`. It describes the module layering, information-hiding boundaries, core engineering invariants, subsystem internals, architectural trade-offs, known implementation bounds, and test discipline.

---

## 1. Module Layering and Dependency Direction

The codebase enforces a strict split between the **pure core domain layer** (zero networking, zero `zio`, `std`-only) and the **I/O orchestration and CLI shell**. Dependencies flow strictly downward in an acyclic DAG:

```mermaid
flowchart TD
    Main["main.zig (CLI shell)"] --> Ops["ops.zig (Workflow facade)"] & Toolchain["toolchain.zig (Toolchain resolver)"]
    ProxyMain["main_proxy.zig (Proxy CLI)"] --> Proxy["proxy.zig (Mirror server)"]
    Root["root.zig (Library facade)"] --> Ops & Sync["sync.zig (Sync pipeline)"] & Proxy & Auth["auth.zig (Origin auth)"] & Toolchain

    Ops --> Sync & GitRes["git_resolve.zig"] & LockBuild["lock_builder.zig"] & Archive["archive.zig"]
    Ops --> WS["workspace.zig"] & Index["index.zig"] & Store["store.zig"] & Patch["patch.zig"] & Inspect["inspect.zig"] & Audit["audit.zig"]

    Sync --> WS & Index & Store & Patch & Solver["solver.zig"] & Lock["lock.zig"] & Manifest["manifest.zig"] & Auth & LockBuild & GitRes
    Toolchain --> Archive & Fetch["fetch.zig (kite + zio)"] & Manifest & Zon["zon.zig"] & Semver["semver.zig"] & FsUtil["fs_util.zig"]
    Proxy --> Archive & Fetch & Hash["hash.zig"] & FsUtil

    LockBuild --> Graph["graph.zig"] & Manifest & Lock & Solver
    GitRes --> Zon & Hash & Semver & Manifest & Fetch & Auth
    WS --> Manifest & Solver & Zon & Hash & Semver
    Index --> Fetch & Solver & Zon & Hash & Semver
    Store --> Archive & Fetch & Patch & Graph & Zon & Hash & FsUtil
    Archive --> Hash & Zon & FsUtil
    Audit --> Lock & Semver
    Lock --> Zon & Hash
    Graph --> Zon & Hash
    Inspect --> Zon
    Patch --> Hash & FsUtil
    Auth --> Manifest & Zon
    Manifest --> Zon & Hash
    Solver --> Semver & Hash
    Fetch --> Auth & Semver
    Zon --> Hash & Semver & FsUtil
```

### Module Ownership (Information Hiding)

| Module | Encapsulated Responsibility | When Changes Belong Here |
| --- | --- | --- |
| `src/fs_util.zig` | Process-safe temp tokens, atomic file writes (`atomicWriteFile`), recursive directory copy, and cross-platform symlink path-component guards | Low-level filesystem safety and atomic persistence primitives |
| `src/hash.zig` | Zig 0.17 `Fingerprint`, `ProjectId`, `PackageHash` layout, normalized `.paths` filtering, and directory content hashing | Staying bit-for-bit aligned with upstream Zig content-addressable hashes |
| `src/semver.zig` | SemVer range grammar (disjunctions, hyphens, wildcards, `^`/`~`), prerelease isolation (including `!=`), and tag-to-version parsing | Version constraint parsing, comparison, or prerelease rules |
| `src/zon.zig` | `build.zig.zon` parsing (rejecting typed struct literals), `std.zig.Ast` span-level minimal-diff editor, and shared ZON AST primitives | `build.zig.zon` contract or comment-preserving edits |
| `src/graph.zig` | Pure in-memory dependency DAG construction (I/O decoupled via `Loader` callback), cycle detection, eager propagation, `fingerprint` conflict detection, `tree`/`why` rendering | Graph traversal, conflict diagnostics, and tree/JSON formatting |
| `src/manifest.zig` | Strict `rig.zon` schema parsing (identity `.name`/`.fingerprint` CRC32 check, build fields `.version`/`.zig_version`/`.paths`, discovery metadata, `.dev_dependencies`, `.git`+`.version`, duplicate-key & path-safety checks), canonical serialization, and `.workspace = true` inheritance | `rig.zon` schema evolution, validation, or `rig init` templates |
| `src/auth.zig` | User-level `~/.config/rig/auth.zon` parsing, HTTPS-only `(host, port)` origin binding, and per-host / per-registry Bearer token lookup | Private repository / registry authentication and cross-origin leak prevention |
| `src/lock.zig` | Pure schema module: `rig.lock.zon` parsing (with duplicate-key rejection) and deterministic serialization (including `.dev` flags; depends only on `zon` and `hash`) | `rig.lock.zon` schema or canonical formatting |
| `src/lock_builder.zig` | Pure in-memory lockfile projection: combines root/workspace graphs, solver metadata, patch digests, and dev-only reachability into `lock.Lockfile` | Lockfile projection rules and workspace dev-dependency attribution |
| `src/solver.zig` | PubGrub-style CDCL solver (MRV, unit propagation, full-union non-chronological backjumping, nogood learning, lock-pinned newest-compatible / optional MVS, `.zig_version` & `fingerprint` constraints) | Resolution strategy, pruning, and causal conflict explanations |
| `src/workspace.zig` | Member `/*` glob and single-level `exclude` expansion, `.workspace = true` inheritance, identity checks, joint demand collection, drift detection, and atomic member sync | Monorepo discovery, inheritance, and sync behavior |
| `src/patch.zig` | Pure-Zig Myers multi-hunk unified diff (preserving line endings, `-U0`, refusing to clobber existing files), symlink-traversal rejection, patch SHA-256, and staged `.zig-cache/rig/forks/` lifecycle | Diff/patch algorithms or isolated fork management |
| `src/archive.zig` | Archive format sniffing, safe streaming extraction (`std.tar.Iterator` / `std.zip.Iterator` with live byte & entry-count circuit breakers), post-unwrap tree symlink-boundary audit, and archive verification | Archive extraction security, path stripping, and integrity checks |
| `src/fetch.zig` | `kite` transport stack (`Cache -> Retry -> Pool`), streaming downloads to disk, proxy & cross-origin fallback auth stripping, redirect hooks, Git argument-injection guards, and tag probing | HTTP/proxy/retry policy or upstream tag probing |
| `src/store.zig` | `zig-pkg/` and Zig global cache discovery/writeback, bounded concurrent vendoring, non-destructive `--standalone` bundling, `verify`, and safe `prune` | Local package storage, concurrent materialization, and cleanup |
| `src/index.zig` | Sparse Index shard path layout and registry-name validation, parse-and-verify-before-write ETag/304 cache (isolated by `base_url` hash), deterministic shard generation, and `catalog.zon` search | Federated sparse index protocol and local index cache |
| `src/inspect.zig` | Read-only `build.zig` AST inspection (builder-scoped export extraction and host-command risk detection, including `findProgramLazy`) | Wiring snippets or static `build.zig` safety heuristics |
| `src/audit.zig` | OSV 1.x JSON parsing (SemVer-sorted multi-range intervals), strict recursive-descent SPDX evaluator (exact `WITH` matching), lockfile auditing, and full-DAG SBOM serialization | Compliance checks and SPDX/CycloneDX output |
| `src/proxy.zig` | `rig-proxy` HTTP/1.1 server (read/write timeouts), HTTPS-443 enforcement, full reserved IPv4/IPv6 + per-hop redirect SSRF validation, out-of-lock streaming singleflight deduplication, and `archive.verifyArchiveFile` verification | Mirror proxy protocol, caching, and SSRF boundaries |
| `src/git_resolve.zig` | Git source resolution: translates `.git` (`tag`/`rev`/`branch` or SemVer `.version`) to fetchable URLs, reuses lock/manifest pins, and converges with local `.path` peers (up to 4 hops) | Git VCS version resolution and local-path peer convergence |
| `src/toolchain.zig` | Project-aware Zig toolchain resolution (`+<spec>` > `RIG_ZIG` > `rig.zon` `.zig_version` with ancestor workspace inheritance > `build.zig.zon` `.minimum_zig_version` > `PATH`), local cache/`PATH` discovery with self-recursion guard, SHA-256 verified `index.json` downloads, `listLocal` inventory, and `execve`/`spawn` passthrough | Zig version selection rules, toolchain cache layout, download verification, or transparent `zig` execution |
| `src/sync.zig` | Declarative `sync` state machine: validates local `.zig_version`, loads pins, discovers workspaces, solves, projects manifests (including `.zig_version` lower bound → `.minimum_zig_version`), materializes packages, verifies lockfile, and builds forks | Sync orchestration and `--locked`/`--frozen` contracts |
| `src/ops.zig` | High-level workflow facade (`init`, `add`, `remove`, `update`, `outdated`, `vendor`, `audit`, `patchCommit`, `index-gen`) with rollback on failure and conflict passthrough | Cross-module command orchestration and error recovery |
| `src/main.zig` / `src/main_proxy.zig` | Thin CLI shells: argument parsing and flag-conflict validation, on-demand `auth.zon` loading, root discovery, exit-code mapping, and terminal output | CLI flags, help text, or exit codes |

---

## 2. Core Engineering Invariants

Before modifying any core module, verify that all six invariants still hold:

1. **I1 — One-Way `rig.zon` Projection and Zero Lock-in**: `rig.zon` is the authoritative manifest for daily development and package discovery, while `build.zig.zon` remains a standard Zig manifest committed to Git. `rig sync` projects build fields (`.version`, `.minimum_zig_version` derived from `.zig_version`'s closed lower bound, `.paths`) and solved `.dependencies` into `build.zig.zon` via `zon.zig` span-level minimal diffs and atomic replacement—leaving unrecognized upstream Zig fields untouched. Identity fields (`.name`, `.fingerprint`) are checked for CRC32 validity and exact equality with `build.zig.zon`, and are never overwritten silently.
2. **I2 — Content Addressing and `zig-pkg/` Immutability**:
   - Upstream packages are extracted, `.paths`-filtered, and verified against Zig 0.17 content hashes inside `.zig-cache/rig/stage/` before being atomically renamed into `zig-pkg/<zig_hash>/`.
   - **Never mutate `zig-pkg/<hash>/` in place.** Patches and overrides live exclusively in `.zig-cache/rig/forks/<name>/`, and no Rig-private state is stored under `zig-pkg/`.
   - `Store.pruneWithRoots` aborts with `error.IncompleteDependencyGraph` if any reachable edge is missing (`status == .missing`), preventing accidental deletion when the local graph is incomplete.
3. **I3 — Strict Acyclic Layering and Pure Core / I/O Separation**: The module graph is a strict DAG. Pure domain modules (`fs_util`, `hash`, `semver`, `zon`, `graph`, `manifest`, `auth`, `lock`, `lock_builder`, `solver`, `workspace`, `patch`, `inspect`, `audit`, `archive`) never import `zio` or `kite`, keeping them deterministically testable in memory. I/O modules such as `toolchain.zig` isolate pure decision helpers (spec parsing, `index.json` parsing, candidate selection) from network/process execution. `sync.zig` and `ops.zig` operate solely through `ProjectContext.project_dir` rather than process-global CWD or stdio.
4. **I4 — Zero Third-Party Code Execution and Security Boundaries**:
   - Fetching, resolving, inspecting, and auditing are strictly data and read-only AST operations; third-party `build.zig` files are never executed (zero `postinstall` hooks).
   - `auth.zig` restricts credentials to `https://` / `git+https://` with exact `(host, port)` binding. `fetch.zig` forces `.auth = .none` for `.proxies` requests and strips primary credentials on cross-origin `fallback_urls` via `auth.sameOrigin`, re-resolving per target origin from `auth_store`. `git` subprocesses enforce `validateGitRepoUrl` / `validateGitRef`, `"--"` argument separators, and `-c credential.interactive=never`.
   - `archive.zig` and `patch.zig` reject absolute paths, `..`, and symlink escapes (including post-unwrap full-tree symlink checks: `UnsafeArchiveSymlink` / `SymlinkNotAllowed`) and enforce the `1 GiB` size and `100,000`-entry limits live during streaming extraction.
   - `toolchain.zig` validates version directory names (`isSafeVersionDirName`), verifies the 64-hex SHA-256 digest of every downloaded compiler archive against `index.json` before extraction (`ToolchainHashMismatch`), extracts safely through `archive.zig` with post-unwrap tree symlink auditing (`verifyTreeSymlinksWithinRoot`), commits atomically into `<toolchain_dir>/<version>/`, and skips any `zig` on `PATH` whose real path matches `rig` itself to prevent recursive `exec` loops.
   - `proxy.zig` defaults to `.disabled` (cache-only). When upstream fetching is enabled, it requires `https://` on default port `443` with no userinfo, blocks all reserved IPv4/IPv6 ranges and non-canonical numeric IP encodings, re-validates every HTTP redirect hop, and verifies the downloaded archive via `archive.verifyArchiveFile` before committing to cache. Singleflight locks cover fetch-and-commit only; response streaming runs outside the lock so slow clients cannot stall concurrent requests.
5. **I5 — Deterministic Output and Bounded Concurrency**:
   - `rig.lock.zon`, formatted `rig.zon` (`formatZon`), SBOMs, and conflict reports are emitted in stable lexicographic key order (except `.proxies` in `rig.zon`, which preserves explicit fallback order).
   - `store.vendorRoots` bounds download concurrency with `zio.Group` + `zio.Semaphore` (`max_concurrency`, default `8`). `rig-proxy` caps client connections with `conn_sem` (default `64`) and uses per-hash reference-counted mutexes for singleflight deduplication.
6. **I6 — Scoped Resolution and Global Fingerprint Convergence**:
   - Dependency resolution scopes packages by `(registry, name)` (unqualified transitive dependencies inside a non-default registry inherit the parent's registry unless they explicitly specify `.registry = .default`), while `fingerprint` enforces global lineage convergence across names and registries (two packages sharing a `fingerprint` cannot resolve to different `zig_hash` values).
   - The solver enforces `max_steps` (default `50,000`) and a `512`-nogood cap to guarantee bounded termination.

---

## 3. Subsystem Internals

### Zig 0.17 `PackageHash` and Archive Verification (`src/hash.zig` + `src/archive.zig` + `src/store.zig`)

- **`PackageHash` format**: `$name-$semver-$hashplus` (`48..110` bytes), where `hashplus` is 44 bytes of `base64.url_safe_no_pad` encoding 33 binary bytes: `le32(fingerprint.id) || le32(sat_size) || sha256[0..25]`, with `sat_size = @min(total_size, maxInt(u32))`.
- **Directory hashing**: Walks all `PathFilter`-accepted entries in normalized POSIX lexicographic order. Regular files hash `sha256(norm_path || [0, 0] || file_bytes)` (matching Zig 0.17 `zig#17463` fixed two zero bytes rather than executable bits); symlinks hash `sha256(norm_path || normalized_target)` with `size = 0`; any other file type fails with `error.IllegalPackageFileType`. The final digest hashes the concatenation of all 32-byte entry digests.
- **Extraction and global cache writeback**: `archive.zig` sniffs archive format by magic bytes (gzip / xz / zstd / zip) before falling back to URL extension, validates paths and symlinks while enforcing the `1 GiB` / `100,000`-entry limits via `std.tar.Iterator` (or `std.zip.Iterator` preflight), unwraps up to `4` single-directory wrapper layers to locate `build.zig.zon`, and re-audits symlinks across the unwrapped tree. `store.zig` then prunes excluded `.paths`, verifies the expected `PackageHash`, atomically renames the staged directory into `zig-pkg/<hash>/`, and writes `.tar.gz` archives back to `$ZIG_GLOBAL_CACHE_DIR/p/<hash>.tar.gz` when `write_global_cache = true`.

### PubGrub CDCL Solver (`src/solver.zig`)

The solver runs as a single-threaded, pure in-memory state machine:

1. **Candidate filtering (`candidateRejection`)**: (1) `yanked` filter (unless `allow_yanked` or matched by an `OverrideRule`) → (2) `.zig_version` SemVer check against `target_zig` (accepting toolchain prereleases while ensuring strict upper bounds `< X.Y.0` reject `X.Y.0-dev.*`) → (3) `OverrideRule` exact version/fingerprint match, or all active SemVer ranges plus optional `fingerprint` constraint → (4) global `fingerprint` lineage check → (5) learned nogood pruning.
2. **Variable selection and ordering**: Picks the undecided package with the Minimum Remaining Values (MRV; ties broken lexicographically by `pkg_key`). Zero candidates triggers conflict analysis immediately; one candidate acts as unit propagation. Candidates default to `.newest` (favoring `PinnedPackage`, then descending SemVer), or `.mvs` via `--mvs` (favoring `PinnedPackage`, then ascending SemVer). `rig sync --upgrade` triggers upgrades by omitting affected packages from `pinned`.
3. **Conflict learning and backjumping**: On conflict, merges the decision levels of all contributing constraints, learns a deduplicated nogood (capped at `512`), backjumps directly to the highest involved decision level (non-chronological backjumping), and records up to `16` deduplicated causal trace entries for human-readable error reporting.
4. **Lazy promotion and backtracking**: When a previously decided `lazy = true` node is later referenced by an eager edge, `promoteEagerTransitive` recursively promotes its non-lazy decided subgraph and records promotions on `promoted_eager` so backtracking restores exact lazy states.

### AST Minimal-Diff Editor and Atomic Writes (`src/zon.zig` + `src/fs_util.zig`)

- `zon.zig` parses `.zon` files with `std.zig.Ast`, computes byte-range `SpanEdit` operations for changed fields only, sorts edits stably by `start`, and splices untouched source slices around them—preserving user comments, blank lines, key ordering, and indentation.
- `upsertDependency` edits fields in place when possible, replacing the value expression with detected indentation when switching source kinds (e.g. `.path` ↔ remote) or adding missing fields. Deleting a standalone entry removes the whole line and trailing comma cleanly.
- `fs_util.atomicWriteFile` writes to `.{base}.rig-tmp-{nonce}-{seq}` in the destination directory (combining a 32-bit `io.random` nonce with an atomic in-process sequence counter), cleans up on error, and commits via `Io.Dir.rename`.

### Myers Diff and Isolated Forks (`src/patch.zig` + `src/sync.zig`)

- **Myers diff engine**: `computeMyersDiff` strips common prefixes/suffixes and runs `O((N+M)D)` diffing up to `D = 2048` (falling back to a full-file replace hunk beyond that). It emits `git diff`-compatible unified patches with `3` context lines, `/dev/null` markers for file creation/deletion, `\r\n` fidelity, and `\ No newline at end of file` handling. Patch application parses hunks strictly by line counts (unaffected by literal `--- a/` inside file content) and searches within a `±30`-line fuzz window with exact context matching.
- **Fork isolation and cleanup**: `sync.zig` materializes `.overrides` (`version`, `path`, `url`, `git`—optionally layered with a matching patch) and remaining `.patches` into `.zig-cache/rig/forks/<name>/`, then runs `pruneStaleForks` to remove obsolete forks. `rig build` collects sorted fork paths and passes `--fork=<path>` directly to `zig build`.

### `kite` Download Stack, Index Cache, and `rig-proxy` Singleflight (`src/fetch.zig` + `src/index.zig` + `src/proxy.zig`)

- **Download stack**: `Fetcher.init` layers `kite.CacheTransport` → `kite.RetryTransport(max_retries=3, 150ms)` → `kite.Pool(max_conns_per_origin=8)` and calls `client.initDefaultProxies(env)` for environment proxy support. Streaming downloads use `client.open(..., .auto_decompress = false)` with a 32 KiB buffer directly to a temp file, enforcing the `256 MiB` limit and deleting partial files on failure. Tests inject `kite.testing.MockTransport` via `Fetcher.initWithTransport`.
- **Sparse Index disk cache**: `fetchPackageShardCached` stores verified shards and `.etag` files under `.zig-cache/rig/index/<registry>/<shard>`, revalidates with `If-None-Match` / `304 Not Modified` online, and reads purely from disk in `--offline` mode (returning `error.OfflineIndexMiss` on cache miss). `file://` registries read directly from disk and work offline.
- **Reference-counted singleflight (`rig-proxy`)**: On cache miss, `inflight_mu` hands out a reference-counted `*InflightEntry` keyed by `zig_hash`. Concurrent misses coalesce into a single upstream download, `archive.verifyArchiveFile` check, and atomic rename; the entry is evicted and freed once the last waiter exits (`refs == 0`), preventing unbounded memory growth in long-running proxy processes.

### Project-Aware Toolchain Resolution and Execution (`src/toolchain.zig`)

- **Requirement priority (`resolveRequirementInfo`)**: Resolves the active Zig version requirement in strict order: CLI `+<spec>` override (on `rig zig`) → `RIG_ZIG` → `rig.zon` `.zig_version` (walking ancestor workspace `rig.zon` when `.{ .workspace = true }`) → `build.zig.zon` `.minimum_zig_version` (interpreted as `>=<ver>`) → `.any`.
- **Zero-network local discovery (`resolveLocal` / `listLocal` / `detectTargetZigVersion`)**:
  - `.any` fast-paths to the first non-self `zig` on `PATH` without spawning `zig version`, falling back to the highest cached version under `RIG_TOOLCHAIN_DIR` → `$XDG_CACHE_HOME/rig/toolchains` → `$HOME/.cache/rig/toolchains` (Windows: `%LOCALAPPDATA%/rig/toolchains`).
  - Exact single-version specs (`=X.Y.Z`) check cache directory names first to avoid spawning `zig version` on `PATH`.
  - Range specs pick the highest strict SemVer match (stable unless a prerelease is requested), falling back to `matchesIncludingPrerelease` so local dev builds still work offline while strict upper bounds (`< X.Y.0`) still reject `X.Y.0-dev.*`.
  - `detectTargetZigVersion` (used by `sync`, `add`, `remove`, `update`, `outdated`) never touches the network; if no local Zig satisfies the project requirement, it falls back to any local Zig so incompatibilities surface honestly as `IncompatibleZigVersion` rather than being masked by `builtin.zig_version`.
- **Verified on-demand install and transparent `exec` (`downloadAndInstall` / `execZig`)**: Fetches `RIG_ZIG_INDEX_URL` (default `https://ziglang.org/download/index.json`, `16 MiB` cap), maps host `(arch, os)` to the official target key, selects the highest matching release (never pulling `master` implicitly), streams the archive (`256 MiB` cap) into `.stage-<nonce>-<seq>/`, checks its SHA-256 against the index, extracts and audits symlinks via `archive.zig`, unwraps up to `4` single-directory layers to locate `zig[.exe]`, and atomically renames into `<toolchain_dir>/<version>/` (tolerating concurrent install races). `execZig` tears down any `zio` HTTP session beforehand and uses `std.process.replace` (`execve`) on POSIX or inherited-stdio `spawn` on Windows; `rig zig` preserves the caller's CWD and forwards all arguments verbatim, whereas `rig build` runs at project root with automatic `--fork=` flags.

---

## 4. Architecture Decisions (ADR Summary)

- **Companion front-end over a parallel ecosystem**: Learning from `gyro` and `zigmod`, Rig never introduces an incompatible build format; downstream consumers always build directly with `zig build`.
- **Reuse Zig's `zig-pkg/`, `--fork`, and `--system` primitives**: Aligning directly with Zig 0.17 `Maker.zig` / `Maker/Fetch.zig` eliminates duplicate disk storage. If upstream Zig adds native workspace or persistent override primitives in the future, Rig can thin its projection layer while keeping `rig.zon` intent and higher-level workflows (solving, sparse indexes, auditing, upgrades) intact.
- **PubGrub + lock-pinned newest-compatible (with optional `--mvs`)**: PubGrub produces actionable conflict explanations across Zig version matrices. Initial resolution picks the newest compatible version (matching Cargo, uv, and Git SemVer tag resolution), everyday `rig sync` pins to `rig.lock.zon` to avoid surprise bumps, upgrades are explicit via `rig update` / `rig sync --upgrade`, and `--mvs` remains available for teams preferring Minimal Version Selection.
- **Static AST inspection instead of a build sandbox**: `rig inspect` and `rig audit --check-build-zig` surface host-command risks and wiring snippets at zero execution cost without taking over `zig build` execution.
- **Project-aware on-demand toolchain resolution over global `PATH` shims**: `rig zig` and `rig build` reuse the version constraints already declared in `rig.zon` / `build.zig.zon` and cache verified official archives per version without installing global `zig` shims or mutating user shell profiles.

---

## 5. Known Implementation Boundaries

Keep these deliberate boundaries in mind during reviews and feature work:

1. **`rig-proxy` DNS rebinding (`src/proxy.zig`)**: SSRF validation enforces `https://`, checks full IPv4/IPv6 literals and non-canonical numeric encodings, and re-validates every redirect hop, but does not filter post-DNS resolved IPs against DNS rebinding. Multi-tenant deployments should pair `--allow-upstream-host` with egress firewall rules.
2. **Workspace glob depth (`src/workspace.zig`)**: `.members` and `.exclude` support exact paths and trailing single-level `/*` globs only (no recursive `**` or mid-path globs).
3. **`vendor --standalone` manifest scope (`src/store.zig`)**: Writes the remapped manifest non-destructively to `<out_dir>/build.zig.zon.standalone` covering direct dependency hashes only; deep transitive `build.zig.zon` files inside `<out_dir>` are not rewritten.
4. **Static inspection and text-only patching (`src/inspect.zig` / `src/patch.zig`)**: `inspect` is a heuristic AST scan that does not track cross-function aliases or indirect dynamic calls; `patch` supports text files only and rejects files containing NUL bytes with `error.BinaryFileNotSupported`.

---

## 6. Testing Strategy and Release Checks

### Test Layers

1. **Pure-core and CLI unit tests** (`fs_util`, `hash`, `semver`, `zon`, `graph`, `manifest`, `auth`, `lock`, `lock_builder`, `solver`, `workspace`, `patch`, `archive`, `inspect`, `audit`, `main`, `main_proxy`): zero network, zero `zio`; fast deterministic coverage of security guards, CDCL backjumping, comment-preserving AST edits, Myers diff roundtrips, archive limits, and CLI flag parsing.
2. **In-memory transport tests** (`fetch`, `index`, `proxy`, `git_resolve`, `toolchain`): inject `kite.testing.MockTransport` via `Fetcher.initWithTransport` to verify proxy fallback, token stripping, ETag/304 caching, Git resolution, SSRF/singleflight rules, and SHA-256 verified toolchain installation.
3. **Local end-to-end integration and upstream parity tests** (`hash`, `store`, `sync`, `ops`): verify byte-for-byte directory hash parity with local `zig fetch`, and confirm `rig vendor` / `rig sync` outputs build offline via `zig build --system`. All tests run with `std.testing.allocator` to enforce zero memory leaks.

### Pre-Commit / Pre-Release Verification

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/
zig build
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
```
