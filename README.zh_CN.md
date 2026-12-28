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

面向 **Zig 0.17+** 的纯 Zig 包管理伴侣工具，基于 [`lalinsky/zio`](https://github.com/lalinsky/zio) 与 [`dacheng-zig/kite`](https://github.com/dacheng-zig/kite) 构建，零 C 运行时依赖。本仓库同时提供 `rig` 命令行工具与可自托管的零信任镜像代理 `rig-proxy`。

Rig **不取代** Zig 原生构建系统与包格式（`build.zig`、`build.zig.zon`、`zig-pkg/`），而是把声明式 SemVer 约束、CDCL 依赖求解、Monorepo 工作区、联邦稀疏索引、隔离补丁与供应链审计叠加在上层，并将求解结果确定性地写回 **100% 标准的 `build.zig.zon`**。

> **零锁定（Zero Lock-in）**：下游协作者、CI 环境与发行版打包者无需安装 `rig`，即可直接执行标准 `zig build` 或 `zig build --system zig-pkg`。

---

## 为什么选择 Rig？

在小型项目中手工运行 `zig fetch`、维护 `build.zig.zon` 很轻松，但随着依赖树变深、多包协作或合规审计介入，纯手工维护会迅速变重。Rig 在不割裂 Zig 原生生态的前提下补齐这些能力：

- **一份声明式清单，零锁定标准产出**：在 `rig.zon` 中统一维护包信息、SemVer 版本约束、开发依赖、多源索引、工作区、覆盖与补丁。`rig sync` 以保留注释的最小 diff 将结果同步回 `build.zig.zon`（自动从 `.zig_version` 推导 `.minimum_zig_version`，并严格校验 `.name` 与 `.fingerprint` 一致性），同时将完整依赖图锁定在 `rig.lock.zon`。
- **贴合 Zig 语义的 PubGrub 求解器**：按 `(registry, name)` 隔离作用域，全局校验 `fingerprint` 血统一致，将 `.zig_version` 作为一等过滤条件；默认在优先沿用锁文件版本的前提下选择最新兼容版本（可选 `--mvs`），无解时给出清晰的冲突因果链。
- **不可变 `zig-pkg/`、隔离补丁与离线交付**：原版依赖直接存放在 Zig 官方 `zig-pkg/<zig_hash>/` 目录，无重复拷贝；覆盖与统一补丁隔离物化至 `.zig-cache/rig/forks/`，供 `rig build` 自动透传 `--fork=`，也可通过 `rig vendor --standalone` 产出完全独立的离线包目录。
- **联邦索引与供应链治理**：支持 Cargo 风格静态 Sparse Index（带磁盘 ETag/304 缓存）、源隔离用户级凭据（`~/.config/rig/auth.zon`）、带 SSRF 与重定向防护的 `rig-proxy` 镜像代理、静态 `build.zig` AST 检查、OSV 1.x / SPDX 许可证审计及 SPDX 2.3 / CycloneDX 1.5 SBOM 导出。

---

## 快速开始

### 环境要求

- **Zig `0.17.0+`**（`minimum_zig_version = "0.17.0"`，已在 `0.17.1` 验证）
- **零系统 C 依赖**（仅在使用 `git+` 依赖或探测原始 Git 标签时调用本机 `git` 命令）

### 1. 安装 Rig

#### 预编译二进制（推荐）

[GitHub Releases](https://github.com/getzig/rig/releases) 提供 macOS（`arm64`、`x86_64`）、Linux（`x86_64`、`arm64`，静态 musl 链接）与 Windows（`x86_64`、`arm64`）平台的 `rig` 与 `rig-proxy` 预编译包及 `SHA256SUMS.txt` 校验文件。

**macOS / Linux 一键安装：**

```bash
curl -fsSL https://raw.githubusercontent.com/getzig/rig/main/install.sh | sh
```

默认校验 SHA-256 后将 `rig` 与 `rig-proxy` 安装到 `~/.local/bin`。可通过 `RIG_VERSION=v0.1.0` 指定版本，或通过 `RIG_INSTALL_DIR=/usr/local/bin` 自定义安装目录。

**Windows（PowerShell）一键安装：**

```powershell
irm https://raw.githubusercontent.com/getzig/rig/main/install.ps1 | iex
```

默认校验 SHA-256 后将 `rig.exe` 与 `rig-proxy.exe` 安装到 `%LOCALAPPDATA%\rig\bin` 并写入当前用户 `PATH`（如需跳过修改 `PATH`，可先设置 `$env:RIG_NO_MODIFY_PATH = "1"`）。

**手动下载与校验：**

从 [GitHub Releases](https://github.com/getzig/rig/releases) 下载对应平台压缩包和 `SHA256SUMS.txt`，核对 SHA-256 后解压并将 `rig` 与 `rig-proxy` 放入 `PATH` 目录：

```bash
# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
# macOS
grep rig-0.1.0-aarch64-macos.tar.gz SHA256SUMS.txt | shasum -a 256 -c
```

#### 从源码构建

```bash
zig build
```

编译产物会安装到 `./zig-out/bin/rig` 与 `./zig-out/bin/rig-proxy`。也可以直接通过 `zig build run -- <args>` 和 `zig build run-proxy -- <args>` 运行。

### 2. 在现有 Zig 0.17 项目中零配置上手

无需创建 `rig.zon`，即可直接对任意标准 `build.zig.zon` 项目执行依赖查看、离线打包、完整性校验与补丁流程：

```bash
rig tree                        # 查看依赖图、源码体积与 fingerprint 冲突（支持 --json）
rig why tls                     # 反查引入指定依赖的全部链路（支持 --json）
rig vendor                      # 并发物化完整依赖树到 zig-pkg/<zig_hash>/
rig verify                      # 按 Zig 0.17 规则重新校验 zig-pkg/<zig_hash>/ 哈希
zig build --system zig-pkg      # 完全离线的原生 Zig 构建
```

### 3. 启用声明式求解与 CI 防漂移校验

```bash
rig init                        # 从现有 build.zig.zon 生成 rig.zon
rig sync                        # 求解约束、物化 zig-pkg/ 与 forks、更新 rig.lock.zon
rig sync --frozen --offline     # CI 严格离线防漂移校验：清单、锁文件或补丁漂移即失败
```

---

## 核心能力

| 能力域 | 核心支持 |
| --- | --- |
| **清单与锁文件** | 以 `rig.zon` 为单一真源（包信息、发现字段、`.dependencies`、`.dev_dependencies`），同步投影至 `build.zig.zon` 与 `rig.lock.zon`，支持保留注释的 AST 最小 diff、原子落盘与向上自动发现项目根（`-C` / `--cwd`） |
| **求解与工作区** | PubGrub CDCL 求解（单元传播、MRV、回跳、nogood 学习）、锁文件优先 + 最新兼容策略（可选 `--mvs`）、`.zig_version` 与 `fingerprint` 约束、Git SemVer 标签求解、Monorepo 工作区（`/*` 通配、`exclude`、`.workspace = true`） |
| **下载与存储** | `kite` 传输栈（`Cache -> Retry -> Pool`）、源隔离私有凭据（`~/.config/rig/auth.zon`）、流式落盘、安全流式解压 `.tar.gz`/`.tar.xz`/`.tar.zst`/`.zip`/`.tar` 与 `git+`（防符号链接逃逸与解压炸弹）、Zig 全局缓存复用与回写、有界并发拉包、`verify` 与 `prune` |
| **补丁与离线交付** | 纯 Zig Myers 多 hunk 统一补丁（兼容 `git diff`）、`.zig-cache/rig/forks/` 隔离目录、`rig build` 继承 TTY 自动透传 `--fork=`、`rig vendor` 与无损 `rig vendor --standalone` |
| **Zig 工具链** | 项目感知编译器解析（`+<spec>` → `RIG_ZIG` → `rig.zon` `.zig_version` → `build.zig.zon` `.minimum_zig_version` → `PATH`）、`rig zig` 原样 `execve`/`spawn` 透传、`rig toolchain list` 与 SHA-256 校验按需下载 |
| **索引与镜像代理** | 静态 Sparse Index（`.zon` 分片 + `catalog.zon`、磁盘 ETag/304 缓存、`rig search`、`rig index-gen`）、按源与主机鉴权、`rig-proxy`（默认纯缓存只读、HTTPS 白名单/公网 SSRF 与重定向复检、单飞去重、连接与读写超时） |
| **审计与合规** | 静态 `build.zig` AST 检查（`rig inspect` 接线片段与宿主命令风险提示）、`rig audit`（OSV 1.x JSON、yanked、SPDX `OR`/`AND`/`WITH` 表达式、补丁 SHA-256、`--check-build-zig`）、`rig sbom`（SPDX 2.3 / CycloneDX 1.5） |

---

## 常见工作流

### 声明式 `rig.zon`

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

### 轻量修补上游依赖（无需维护整仓 Fork）

```bash
rig patch httpz                 # 将 zig-pkg/<hash>/ 检出到 .zig-cache/rig/forks/httpz
# ... 在 .zig-cache/rig/forks/httpz 中修改源码 ...
rig patch-commit httpz          # 生成 patches/httpz.patch 并登记到 rig.zon
rig build                       # 自动透传执行 `zig build --fork=.zig-cache/rig/forks/httpz ...`
rig vendor --standalone         # 可选：打包为独立离线目录，供纯 `zig build --system` 使用
```

### 按项目约束自动运行匹配的 Zig 工具链

```bash
rig toolchain list              # 列出本地缓存与 PATH 中的 Zig 工具链及当前选中项
rig zig version                 # 运行匹配 rig.zon / build.zig.zon 的 Zig 编译器
rig zig +0.17.1 test src/app.zig # 临时覆盖版本（本地缺失时按需下载并校验 SHA-256）
```

### CI 防漂移校验与供应链审计

```bash
rig sync --frozen --offline
rig verify
rig audit --osv advisories.json --allow-license MIT,Apache-2.0 --check-build-zig
rig sbom --format cyclonedx > sbom.cdx.json
```

### 自托管零信任镜像代理（`rig-proxy`）

```bash
# 默认以纯缓存只读模式启动（拒绝任意回源）；
# 通过 --allow-upstream-host 显式配置白名单后开启缓存穿透：
rig-proxy --listen 127.0.0.1:8080 \
          --cache-dir .rig-proxy-cache \
          --allow-upstream-host github.com,codeload.github.com
```

---

## 边界、默认值与已知限制

- **安全默认值**：并发拉包与单 Origin HTTP 连接上限 `8`，HTTP 重试 `3` 次（初始退避 `150ms`），单包下载上限 `256 MiB`，解压上限 `1 GiB` / `100,000` 条目，求解器步数预算 `50,000`（学习子句上限 `512`），`rig-proxy` 默认纯缓存只读且最大并发连接 `64`。详见[默认配置与硬上限](docs/guide.zh_CN.md#91-默认配置与硬上限)。
- **平台与缓存发现**：面向 Zig `0.17.0+`；按 `ZIG_GLOBAL_CACHE_DIR` → `$XDG_CACHE_HOME/zig` → `$HOME/.cache/zig`（POSIX）或 `%LOCALAPPDATA%/zig`（Windows）定位 Zig 全局缓存，并按 `RIG_TOOLCHAIN_DIR` → `$XDG_CACHE_HOME/rig/toolchains` → `$HOME/.cache/rig/toolchains`（POSIX）或 `%LOCALAPPDATA%/rig/toolchains`（Windows）缓存按需下载的 Zig 工具链。
- **非目标**：
  - **不替代 `zig build`**：不发明自定义构建 DSL，也不引入 `postinstall` 钩子；拉包、求解与审计全程不执行第三方 `build.zig`。
  - **不接管全局 `PATH` 工具链 Shim**：`rig zig` 与 `rig build` 按项目约束按需解析并缓存匹配的 Zig 编译器（`rig toolchain list` 盘点本地工具链），不安装全局 `zig` shim 也不修改 Shell 配置；如需全局切换默认 `zig`，请搭配 `zvm`、`zigup` 或 `anyzig`。
  - **不绑定中心注册表**：直连归档 URL、`git+` 仓库与本地 `.path` 依赖始终为一等支持。
- **当前限制**：
  - **工作区通配符**：`.workspace.members` 与 `.workspace.exclude` 仅支持精确路径和末尾单层 `/*`（不支持递归 `**`）。
  - **`rig vendor --standalone`**：无损写入 `<out_dir>/build.zig.zon.standalone`，仅重写直接依赖哈希，不改写输出目录内深层传递依赖的清单。
  - **`rig-proxy` SSRF 防护**：强制 `https://`，校验主机名、完整 IPv4/IPv6 字面量（含 NAT64、IPv4 映射及非规范数字形式）并逐跳复检 HTTP 重定向，但不做 DNS 解析后 IP 过滤（DNS rebinding）；多租户内网建议优先使用 `--allow-upstream-host`。
  - **补丁范围**：仅支持文本文件（修改含 NUL 字节的文件会返回 `error.BinaryFileNotSupported`）。

---

## 文档导航

| 文档 | 适用读者 |
| --- | --- |
| [使用指南](docs/guide.zh_CN.md)（[English](docs/guide.md)） | Zig 开发者与 CI 维护者：CLI 工作流、`rig.zon` / `rig.lock.zon` / Sparse Index 契约、工作区、补丁与离线交付、Zig 工具链、`rig-proxy`、审计、默认值与边界速查 |
| [内部架构与工程不变量](docs/architecture.zh_CN.md)（[English](docs/architecture.md)） | 维护者与贡献者：模块分层、工程不变量、Zig 0.17 内容哈希、CDCL 求解器、AST 最小 diff 编辑器、安全边界与测试纪律 |

---

## 开发与测试

测试套件涵盖纯核心单元测试、基于 `kite.testing.MockTransport` 的内存网络测试，以及本地端到端集成测试（包含与 `zig fetch` 哈希对拍及无网络 `zig build --system` 构建验证）：

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/ # 检查 Zig 与 ZON 格式
zig build                                           # 构建 rig 与 rig-proxy
zig build test --summary all                        # 运行单元与集成测试（Debug）
zig build test -Doptimize=ReleaseSafe --summary all # 运行完整测试套件（ReleaseSafe）
```

---

## 致谢

基于 [`lalinsky/zio`](https://github.com/lalinsky/zio) 与 [`dacheng-zig/kite`](https://github.com/dacheng-zig/kite) 构建。

---

## 许可证

MIT — Copyright (c) 2026 Dacheng Gao. 详见 [LICENSE](LICENSE)。
