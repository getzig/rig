<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="Rig" src="assets/logo-light.svg" width="280">
  </picture>

  <p>
    <a href="README.md">English</a> | <a href="README.zh_CN.md">简体中文</a>
  </p>

  <p>
    <a href="https://github.com/getzig/rig/releases"><img src="https://img.shields.io/github/v/release/getzig/rig?color=0f766e" alt="GitHub Release"></a>
    <a href="https://ziglang.org/"><img src="https://img.shields.io/badge/Zig-0.17.0%2B-f7a41d?logo=zig&logoColor=white" alt="Zig 0.17.0+"></a>
    <a href="https://github.com/lalinsky/zio"><img src="https://img.shields.io/badge/zio-v0.20.1-2563eb" alt="zio v0.20.1"></a>
    <a href="https://github.com/dacheng-zig/kite"><img src="https://img.shields.io/badge/kite-v0.3.0-0ea5e9" alt="kite v0.3.0"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg" alt="License: MIT"></a>
  </p>
</div>

A package manager companion for **Zig 0.17+**, written in pure Zig with zero C runtime dependencies on top of [`lalinsky/zio`](https://github.com/lalinsky/zio) and [`dacheng-zig/kite`](https://github.com/dacheng-zig/kite). The repository ships two executables: the `rig` CLI and `rig-proxy`, a self-hostable zero-trust tarball mirror.

Rig **does not replace** Zig's native build system or package layout (`build.zig`, `build.zig.zon`, and `zig-pkg/`). It adds declarative SemVer constraints, CDCL dependency resolution, monorepo workspaces, federated sparse indexes, isolated patching, and supply-chain auditing—and writes solved dependencies back into **100% standard `build.zig.zon`**.

> **Zero Lock-in**: Contributors, CI runners, and distro packagers do not need `rig` installed to run `zig build` or `zig build --system zig-pkg`.

---

## Why Rig?

Managing dependencies by hand with `zig fetch` and `build.zig.zon` works well for small projects, but gets painful as dependency trees, workspaces, or compliance requirements grow. Rig bridges that gap without splitting the ecosystem:

- **Declarative intent, standard output**: Declare package metadata, SemVer version ranges, dev dependencies, registries, workspaces, overrides, and patches in `rig.zon`. `rig sync` updates `build.zig.zon` with comment-preserving minimal diffs, derives `.minimum_zig_version` from `.zig_version`, guards package identity (`.name` and `.fingerprint`), and freezes the full dependency graph in `rig.lock.zon`.
- **Zig-aware PubGrub dependency solver**: Isolates packages by `(registry, name)`, enforces global `fingerprint` consistency, filters candidates by `.zig_version`, keeps lockfile pins stable while selecting the newest compatible versions (with optional `--mvs`), and prints readable conflict explanations when constraints cannot be satisfied.
- **Immutable `zig-pkg/`, isolated patches, offline builds**: Stores untouched upstream packages directly in Zig's `zig-pkg/<zig_hash>/` with zero disk duplication. Overrides and unified `patches/` are materialized into `.zig-cache/rig/forks/` for `rig build` (`--fork=` passthrough), or baked into a standalone offline directory via `rig vendor --standalone`.
- **Federated registries & supply-chain governance**: Supports static Cargo-style sparse indexes with ETag/304 caching, origin-scoped private credentials (`~/.config/rig/auth.zon`), `rig-proxy` cache-through mirroring with SSRF and redirect guards, static `build.zig` AST inspection, OSV 1.x / SPDX license auditing, and SPDX 2.3 / CycloneDX 1.5 SBOM export.

---

## Quick Start

### Prerequisites

- **Zig `0.17.0+`** (`minimum_zig_version = "0.17.0"`, verified on `0.17.1`)
- **Zero C runtime dependencies** (`git` CLI is only needed when fetching `git+` dependencies or probing raw Git tags)

### 1. Install Rig

#### Prebuilt Binaries (Recommended)

Prebuilt `rig` and `rig-proxy` binaries are published on [GitHub Releases](https://github.com/getzig/rig/releases) for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `arm64`, static musl), and Windows (`x86_64`, `arm64`), accompanied by `SHA256SUMS.txt`.

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/getzig/rig/main/install.sh | sh
```

Installs `rig` and `rig-proxy` into `~/.local/bin` with automatic SHA-256 verification. Customize with `RIG_VERSION=v0.1.0` or `RIG_INSTALL_DIR=/usr/local/bin`.

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/getzig/rig/main/install.ps1 | iex
```

Installs `rig.exe` and `rig-proxy.exe` into `%LOCALAPPDATA%\rig\bin` with automatic SHA-256 verification and adds it to your user `PATH` (set `$env:RIG_NO_MODIFY_PATH = "1"` to skip).

**Manual Download & Checksum Verification:**

Download the archive for your platform and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/getzig/rig/releases), verify the checksum, and extract `rig` and `rig-proxy` into a directory on your `PATH`:

```bash
# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
# macOS
grep rig-0.1.0-aarch64-macos.tar.gz SHA256SUMS.txt | shasum -a 256 -c
```

#### Build from Source

```bash
zig build
```

This installs `./zig-out/bin/rig` and `./zig-out/bin/rig-proxy`. You can also invoke them directly via `zig build run -- <args>` and `zig build run-proxy -- <args>`.

### 2. Inspect & Vendor Any Zig 0.17 Project (Zero Config)

Every inspection, vendoring, verification, and patching command works on an existing `build.zig.zon` project without creating `rig.zon`:

```bash
rig tree                        # Print dependency DAG, sizes, and fingerprint conflicts (--json)
rig why tls                     # Trace every dependency chain that pulls in a package (--json)
rig vendor                      # Concurrently populate zig-pkg/<zig_hash>/
rig verify                      # Re-hash zig-pkg/<zig_hash>/ against Zig 0.17 package hash rules
zig build --system zig-pkg      # Fully offline native Zig build
```

### 3. Adopt Declarative Solving & CI Drift Checks

```bash
rig init                        # Generate rig.zon from build.zig.zon
rig sync                        # Solve constraints, materialize zig-pkg/ & forks, write rig.lock.zon
rig sync --frozen --offline     # Strict CI guard: fail on any manifest/lockfile/patch drift without network
```

---

## Features

| Area | Highlights |
| --- | --- |
| **Manifests & Lockfile** | `rig.zon` single source of truth (metadata, discovery fields, `.dependencies`, `.dev_dependencies`) projected to `build.zig.zon` + `rig.lock.zon`, comment-preserving AST diffs, atomic writes, upward project-root discovery (`-C` / `--cwd`) |
| **Solver & Workspaces** | PubGrub CDCL solver (unit propagation, MRV, backjumping, nogood learning), lockfile-pinned newest-compatible resolution (optional `--mvs`), `.zig_version` & `fingerprint` constraints, Git SemVer tag resolution, monorepo workspaces (`/*` globs, `exclude`, `.workspace = true`) |
| **Fetch & Storage** | `kite` HTTP stack (`Cache -> Retry -> Pool`), origin-scoped credentials (`~/.config/rig/auth.zon`), streaming downloads, safe streaming `.tar.gz`/`.tar.xz`/`.tar.zst`/`.zip`/`.tar` and `git+` extraction with symlink-escape & bomb guards, Zig global cache reuse/writeback, bounded concurrency, `verify` & `prune` |
| **Patching & Delivery** | Pure-Zig Myers multi-hunk unified diffs (`git diff` compatible), isolated `.zig-cache/rig/forks/`, `rig build` TTY `--fork=` passthrough, `rig vendor` & non-destructive `rig vendor --standalone` |
| **Zig Toolchains** | Project-aware compiler resolution (`+<spec>` → `RIG_ZIG` → `rig.zon` `.zig_version` → `build.zig.zon` `.minimum_zig_version` → `PATH`), `rig zig` verbatim `execve`/`spawn` passthrough, `rig toolchain list`, and SHA-256 verified on-demand downloads |
| **Indexes & Mirror Proxy** | Static Sparse Index (`.zon` shards + `catalog.zon`, disk ETag/304 cache, `rig search`, `rig index-gen`), per-registry & host auth, `rig-proxy` (cache-only by default, HTTPS allowlist / public SSRF & redirect-hop guards, singleflight deduplication, socket timeouts) |
| **Audit & Compliance** | Static `build.zig` AST `inspect` (wiring snippets & host-command risk warnings), `rig audit` (OSV 1.x JSON, yanked packages, SPDX `OR`/`AND`/`WITH` expressions, patch SHA-256, `--check-build-zig`), `rig sbom` (SPDX 2.3 / CycloneDX 1.5) |

---

## Common Workflows

### Declarative `rig.zon`

```zig
.{
    .schema = 1,
    .name = .my_app,
    .version = "0.2.0",
    .fingerprint = 0x1234567890abcdef,
    .zig_version = ">=0.17.0 <0.18.0",
    .paths = .{ "build.zig", "build.zig.zon", "src" },
    .description = "Example Zig service",
    .license = "MIT",
    .registries = .{
        .default = "https://index.example/v1/",
        .corp = .{ .url = "https://zig-index.internal/v1/", .auth = .env_token },
    },
    .proxies = .{ "https://proxy.example/p/" },
    .dependencies = .{
        .httpz = "^0.17.0",
        .sqlite = .{ .version = "^3.45.0", .lazy = true },
        .internal_proto = .{ .registry = .corp, .version = "^1.2.0" },
        .zio = .{ .git = "https://github.com/lalinsky/zio", .version = "^0.20.0" },
    },
    .dev_dependencies = .{
        .bench_kit = "^0.3.0",
    },
    .overrides = .{
        .zlib = .{ .version = "1.3.1", .fingerprint = 0x1234567890abcdef },
    },
    .patches = .{
        .httpz = "patches/httpz-timeout.patch",
    },
}
```

### Patch an Upstream Dependency Without Maintaining a Fork Repo

```bash
rig patch httpz                 # Check out zig-pkg/<hash>/ into .zig-cache/rig/forks/httpz
# ... edit files inside .zig-cache/rig/forks/httpz ...
rig patch-commit httpz          # Emit patches/httpz.patch and register it in rig.zon
rig build                       # Runs `zig build --fork=.zig-cache/rig/forks/httpz ...`
rig vendor --standalone         # Optional: bake forks into a standalone tree for plain `zig build --system`
```

### Run the Matching Zig Toolchain Automatically

```bash
rig toolchain list              # Show local cache & PATH Zig installs and active selection
rig zig version                 # Run the Zig compiler matching rig.zon / build.zig.zon
rig zig +0.17.1 test src/app.zig # One-off version override (downloads & SHA-256 verifies on demand)
```

### CI Verification & Supply-Chain Audit

```bash
rig sync --frozen --offline
rig verify
rig audit --osv advisories.json --allow-license MIT,Apache-2.0 --check-build-zig
rig sbom --format cyclonedx > sbom.cdx.json
```

### Self-Hosted Zero-Trust Mirror (`rig-proxy`)

```bash
# Cache-only by default (refuses arbitrary upstream fetches).
# Explicitly allowlist upstream hosts to enable cache-through mirroring:
rig-proxy --listen 127.0.0.1:8080 \
          --cache-dir .rig-proxy-cache \
          --allow-upstream-host github.com,codeload.github.com
```

---

## Scope, Defaults & Limitations

- **Safe defaults**: `8` concurrent package fetches / HTTP connections per origin, `3` HTTP retries (`150ms` initial backoff), `256 MiB` max download size, `1 GiB` / `100,000`-entry unpacked package cap, `50,000` solver step budget (`512` learned nogoods), and cache-only mode (`64` max connections) for `rig-proxy`. See [Defaults and Hard Limits](docs/guide.md#defaults-and-hard-limits).
- **Platforms & caches**: Targets Zig `0.17.0+`; discovers Zig's global cache via `ZIG_GLOBAL_CACHE_DIR` → `$XDG_CACHE_HOME/zig` → `$HOME/.cache/zig` (POSIX) or `%LOCALAPPDATA%/zig` (Windows), and caches on-demand Zig toolchains under `RIG_TOOLCHAIN_DIR` → `$XDG_CACHE_HOME/rig/toolchains` → `$HOME/.cache/rig/toolchains` (POSIX) or `%LOCALAPPDATA%/rig/toolchains` (Windows).
- **Non-Goals**:
  - **Not a replacement for `zig build`**: No custom build DSL and zero `postinstall` hooks; fetching, solving, and auditing never execute third-party `build.zig` code.
  - **Not a global `PATH`-shim version manager**: `rig zig` and `rig build` resolve and cache matching Zig compilers on demand per project (and `rig toolchain list` inspects local installs), without installing global `zig` shims or modifying shell profiles—use `zvm`, `zigup`, or `anyzig` if you want a global `zig` switcher.
  - **No mandatory central registry**: Direct archive URLs, `git+` repositories, and local `.path` dependencies remain first-class.
- **Current Limitations**:
  - **Workspace globs**: `.workspace.members` and `.workspace.exclude` support exact paths and trailing single-level `/*` globs (no recursive `**`).
  - **`rig vendor --standalone`**: Writes the remapped manifest non-destructively to `<out_dir>/build.zig.zon.standalone` (direct dependency hashes only; deep transitive manifests inside `<out_dir>` are not rewritten).
  - **`rig-proxy` SSRF protection**: Enforces `https://`, validates hostnames and full IPv4/IPv6 literals (including NAT64, IPv4-mapped, and alternative numeric forms), and re-validates every redirect hop, without post-DNS IP filtering (DNS rebinding); prefer `--allow-upstream-host` over `--allow-any-public-upstream` in multi-tenant networks.
  - **Patching**: Text files only (files containing NUL bytes return `error.BinaryFileNotSupported`).

---

## Documentation

| Document | Audience |
| --- | --- |
| [User Guide](docs/guide.md) ([简体中文](docs/guide.zh_CN.md)) | Zig developers & CI maintainers: CLI workflows, `rig.zon` / `rig.lock.zon` / Sparse Index schemas, workspaces, patching, Zig toolchains, `rig-proxy`, auditing, defaults & caveats |
| [Architecture & Internals](docs/architecture.md) ([简体中文](docs/architecture.zh_CN.md)) | Maintainers & contributors: module layering, engineering invariants, Zig 0.17 hashing, CDCL solver, AST minimal-diff editor, security boundaries & test discipline |

---

## Development & Testing

The test suite covers pure-core unit tests, in-memory HTTP/index/proxy tests via `kite.testing.MockTransport`, and local end-to-end integration tests (including hash parity checks against `zig fetch` and offline `zig build --system` verification):

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/ # Check Zig & ZON formatting
zig build                                           # Build rig and rig-proxy
zig build test --summary all                        # Run unit & integration tests (Debug)
zig build test -Doptimize=ReleaseSafe --summary all # Run full test suite (ReleaseSafe)
```

---

## Acknowledgements

Built on [`lalinsky/zio`](https://github.com/lalinsky/zio) and [`dacheng-zig/kite`](https://github.com/dacheng-zig/kite).

---

## License

MIT — Copyright (c) 2026 Dacheng Gao. See [LICENSE](LICENSE).
