# Rig 使用指南

[English](guide.md) | [简体中文](guide.zh_CN.md) · [返回 README](../README.zh_CN.md)

本指南面向使用 `rig` 与 `rig-proxy` 的 Zig 应用/库开发者及 CI 维护者，涵盖构建运行、零配置与声明式工作流、`rig.zon` / `rig.lock.zon` / Sparse Index 契约、Monorepo 工作区、补丁与离线交付、项目感知的 Zig 工具链解析、安全审计，以及默认配置与易错边界速查。

> 适用版本：Zig `0.17.0+` · `zio v0.20.1` · `dacheng-zig/kite v0.3.0`

---

## 1. 快速上手

### 1.1 安装预编译版本或从源码构建

[GitHub Releases](https://github.com/getzig/rig/releases) 提供 macOS（`aarch64`、`x86_64`）、Linux（`x86_64-linux-musl`、`aarch64-linux-musl`）与 Windows（`x86_64-windows-gnu`、`aarch64-windows-gnu`）预编译包：

```bash
# macOS / Linux（默认安装到 ~/.local/bin，可用 RIG_VERSION / RIG_INSTALL_DIR 覆盖）
curl -fsSL https://raw.githubusercontent.com/getzig/rig/main/install.sh | sh
```

```powershell
# Windows PowerShell（默认安装到 %LOCALAPPDATA%\rig\bin，可用 RIG_VERSION / RIG_INSTALL_DIR 覆盖）
irm https://raw.githubusercontent.com/getzig/rig/main/install.ps1 | iex
```

也可以直接从源码构建并运行：

```bash
zig build                        # 安装 ./zig-out/bin/rig 与 ./zig-out/bin/rig-proxy
zig build run -- --help          # 直接运行 rig CLI
zig build run-proxy -- --help    # 直接运行 rig-proxy 镜像代理
```

### 1.2 项目根目录发现与全局参数

除 `--help` / `--version` 外，`rig` 会从当前目录向上查找最近的包含 `rig.zon` 或 `build.zig.zon` 的目录作为项目根。如需显式指定目录，可在子命令之前传入 `-C` 或 `--cwd`：

```bash
rig -C path/to/project tree
rig --cwd path/to/project sync --frozen --offline
```

未传 `-C` / `--cwd` 时，命令行中用户传入的相对文件路径（例如 `rig audit --osv`、`rig inspect <path>` 或 `rig index-gen --dir`）仍按调用者的当前 Shell 目录解析。

### 1.3 三文件协作模型（`rig.zon` + `build.zig.zon` + `rig.lock.zon`）

`rig` 采用**严格单向投影**模型：开发者在 `rig.zon` 中维护声明式意图与包元数据，`rig sync` 以最小 diff 同步标准 Zig 字段到 `build.zig.zon`，并将完整求解结果冻结到 `rig.lock.zon`。三个文件均应提交至 Git，确保下游无需安装 `rig`。

| 文件 | 是否入 Git | 维护者 | 职责边界 |
| --- | --- | --- | --- |
| `rig.zon` | 是 | 开发者 / `rig init` / `rig add` / `rig patch-commit` | **主清单与包元数据真源**：声明包身份（`.name`、`.fingerprint`）、构建字段（`.version`、`.zig_version`、`.paths`）、发现元数据（`.description`、`.license`、`.keywords`、`.repository`、`.homepage`）以及依赖意图（SemVer 范围、`.dev_dependencies`、多源、工作区、`.overrides`、`.patches`）。 |
| `build.zig.zon` | 是 | 由 `rig sync` 最小 diff 投影更新 | **100% 标准 Zig 清单**，供 `zig build` 与 `zig fetch` 直接消费。构建字段与求解后的 `.dependencies` 由 `rig.zon` 单向同步；身份字段（`.name`、`.fingerprint`）仅做严格一致性校验，绝不静默覆盖。 |
| `rig.lock.zon` | 是 | 由 `rig sync` 自动生成 | **确定性完整 DAG 锁文件**：按字典序稳定记录根包、工作区成员与全部传递依赖的精确 `zig_hash`、版本、`fingerprint`、`minimum_zig_version`、来源、`license`、`dev`、`yanked` 与补丁 SHA-256。 |

> **零配置渐进采用**：无需先创建 `rig.zon`，`tree`、`why`、`outdated`、`update`、`vendor`、`prune`、`verify`、`patch`、`patch-commit`、`build`、`zig`、`toolchain list`、`inspect`、`index-gen` 以及直连 URL / Git / Path 的 `add` / `remove` 均可直接用于标准 `build.zig.zon` 项目。

---

## 2. 依赖观测、更新与存储维护

| 命令 | 用途与行为说明 |
| --- | --- |
| `rig tree [--json]` | 解析 `build.zig.zon` 与 `zig-pkg/` 依赖图，输出树形结构、源码体积、lazy 状态，并标记共享同一 `fingerprint` 的多版本冲突；`--json` 输出 `{ "nodes", "edges", "conflicts" }`。 |
| `rig why <pkg> [--json]` | 反查引入 `<pkg>`（匹配依赖键名或包名）的全部依赖链；单次上限 `64` 条路径，防止稠密菱形图路径爆炸。 |
| `rig outdated` | 优先按 `rig.zon` 配置的 Sparse Index 探测满足本机 `zig version` 的最新版本；未配置索引时探测 GitHub / Codeberg / GitLab 标签或执行 `git ls-remote --tags --refs`。 |
| `rig update [pkg]` | 存在 `rig.zon` 时委托 `rig sync --upgrade [pkg]`；无 `rig.zon` 时探测 GitHub / Codeberg / GitLab 非 prerelease 标签，下载校验 `minimum_zig_version` 与内容哈希后以最小 diff 回写 `build.zig.zon`。 |
| `rig verify` | 按 Zig 0.17 `Package.Hash` 规则重新哈希 `zig-pkg/` 下所有合法 `<zig_hash>` 目录；发现篡改或损坏时返回非零退出码。 |
| `rig prune [--prune-lazy] [--dry-run]` | 删除 `zig-pkg/` 中不再被项目（含全部工作区成员）引用的孤儿 `<hash>` 目录；默认保留 lazy 可达包，加 `--prune-lazy` 仅保留 eager 可达包。**只要依赖图存在未物化的缺失边，即拒绝清理以防误删。** |

---

## 3. 声明式工作流与 `rig.zon` 参考

### 3.1 依赖增删与同步

```bash
# 1. 从现有 build.zig.zon 生成 rig.zon（已存在时需加 --force）
rig init

# 2. 添加依赖（支持注册表、--dev、URL、Git 含 SemVer --version 与本地路径；保留注释并打印接线片段）
rig add httpz@^0.17.0
rig add bench_kit@^0.3.0 --dev
rig add sqlite=^3.45.0 --lazy
rig add internal_proto@^1.2.0 --registry corp --fingerprint 0x1234567890abcdef
rig add zio=https://github.com/lalinsky/zio/archive/refs/tags/v0.20.1.tar.gz
rig add zio --git https://github.com/lalinsky/zio --version ^0.20.0
rig add my_fork --git https://github.com/org/repo.git --tag v0.2.0
rig add local_lib --path ../local_lib

# 3. 删除依赖（同步清理 build.zig.zon、rig.zon 依赖与补丁项、对应 fork 目录并尝试刷新锁文件）
rig remove httpz

# 4. 求解并同步 build.zig.zon、rig.lock.zon、zig-pkg/ 与 forks/
rig sync                        # 默认优先保留 rig.lock.zon 已锁版本，未锁包选最新兼容版本
rig sync --mvs                  # 改用最小版本选择（MVS）策略求解
rig sync --upgrade              # 解除全部锁固定，按约束允许的最新兼容版本重新求解
rig sync --upgrade httpz        # 仅解除 httpz 的锁固定并重解（其余包保持原锁）
rig sync --locked               # 严格只读校验：rig.lock.zon 须与清单、工作区及补丁摘要完全一致
rig sync --frozen --offline     # CI 零网络校验：仅读取本地 zig-pkg/、全局缓存与磁盘索引缓存
```

> **CI 严格只读语义（`--locked` / `--frozen`）**：在只读锁模式下，`rig sync` 绝不修改 `build.zig.zon`、`rig.lock.zon` 或 `.zig-cache/rig/index/`。一旦检测到清单、工作区成员、锁文件或补丁 SHA-256 漂移，会在物化或清理任何 fork 之前立即报错退出；仅当所有校验通过后，才会将已锁定的 `overrides` / `patches` 物化到 `.zig-cache/rig/forks/` 供后续 `rig build` 使用。

### 3.2 `rig.zon` 字段参考

`rig.zon` 严格校验字段名，**任何未知顶层或子字段都会直接报错**，避免拼写错误静默失效：

```zig
.{
    .schema = 1,                        // 可选（默认 1；当前仅支持版本 1）

    // 包身份字段（可选；声明时校验 CRC32 且须与 build.zig.zon 一致，不一致则报错）
    .name = .my_app,
    .fingerprint = 0x1234567890abcdef,

    // 构建字段（可选；以 rig.zon 为准，rig sync 单向最小 diff 同步至 build.zig.zon）
    .version = "0.2.0",                 // 字符串或 .{ .workspace = true }
    .zig_version = ">=0.17.0 <0.18.0",  // SemVer 范围（或 .{ .workspace = true }）：校验本机 zig、
                                        // 写入 index-gen，并将闭下界投影为 build.zig.zon 的 .minimum_zig_version
    .paths = .{ "build.zig", "build.zig.zon", "src" },

    // 包发现与合规元数据（可选，rig.zon 独占；rig index-gen 会自动读取 description 与 license）
    .description = "Zero-dependency Zig service",
    .license = "MIT",
    .keywords = .{ "http", "async", "zig" },
    .repository = "https://github.com/org/my_app",
    .homepage = "https://my_app.example.dev",

    .registries = .{
        .default = "https://index.example/v1/",
        .corp = .{
            .url = "https://zig-index.internal/v1/",
            .auth = .env_token,         // .none（默认）| .env_token | .{ .env = "CUSTOM_TOKEN_VAR" }
        },
    },

    // 按顺序尝试的零信任镜像代理（保持声明顺序，不重排）
    .proxies = .{ "https://proxy.example/p/" },

    .dependencies = .{
        // 简写字符串 -> 默认 registry 的版本范围
        .httpz = "^0.17.0",
        // 完整结构体：version / git / url / path / workspace = true 五选一
        .sqlite = .{ .registry = .default, .version = "^3.45.0", .lazy = true },
        // Git VCS 模式：tag / rev / branch / version（SemVer 标签求解）至多选一
        .zio = .{ .git = "https://github.com/lalinsky/zio", .version = "^0.20.0" },
        .my_git = .{ .git = "https://github.com/org/repo.git", .tag = "v0.2.0" },
        .my_url = .{ .url = "https://example.com/pkg-1.0.0.tar.gz", .fingerprint = 0x1234567890abcdef },
        .my_path = .{ .path = "../local_pkg" },
        .shared = .{ .workspace = true }, // 继承根 .workspace.dependencies
    },

    // 仅开发、测试或基准使用的依赖：锁文件标记 .dev = true，rig index-gen 发布索引分片时自动排除
    .dev_dependencies = .{
        .bench_kit = "^0.3.0",
    },

    // 持久化覆盖：version / path / url / git 四选一
    .overrides = .{
        .zlib = .{ .version = "1.3.1", .fingerprint = 0x1234567890abcdef },
        .local_tls = .{ .path = "../tls" },
    },

    // 持久化源码补丁（须为安全相对路径，禁止绝对路径与 `..`）
    .patches = .{
        .httpz = "patches/httpz-timeout.patch",
    },

    .workspace = .{
        .version = "0.2.0",                // 可选：供成员 .version = .{ .workspace = true } 继承
        .zig_version = ">=0.17.0 <0.18.0", // 可选：供成员 .zig_version = .{ .workspace = true } 继承
        .members = .{ "libs/*", "apps/server" },
        .exclude = .{ "libs/experimental" },
        .dependencies = .{
            .shared = "^0.4.0",
        },
    },

    .vendor = .{
        .dir = "zig-pkg",               // 默认 "zig-pkg"
        .include_lazy = false,          // 默认 false
    },
}
```

### 3.3 SemVer 约束语法

- **析取（`||`）与合取（空格或逗号）**：例如 `>=0.16.0 <0.18.0 || ^0.19.0`。
- **比较器**：`^`（兼容升级）、`~`（补丁级升级）、`>=`、`<=`、`>`、`<`、`=`、`!=`、裸版本（等价 `=`）、通配符（`*`、`x`、`X`、`1.x`、`1.2.*`，仅限裸版本或 `=` / `!=`）以及连字符范围（`1.2.0 - 2.3.4`）。
- **Prerelease 隔离**：默认不匹配 prerelease 版本；仅当同一 `||` 分支内存在显式携带 prerelease 且 `(major, minor, patch)` 与候选版本一致的比较器时，才允许匹配对应 prerelease。

---

## 4. Monorepo 工作区编排

在仓库根 `rig.zon` 配置 `.workspace` 后，`rig sync`、`rig vendor` 与 `rig prune` 会联合编排所有成员：

```zig
.{
    .schema = 1,
    .zig_version = ">=0.17.0",
    .workspace = .{
        .members = .{ "libs/*", "apps/api" },
        .exclude = .{ "libs/sandbox" },
        .dependencies = .{
            .zio = .{ .url = "https://github.com/lalinsky/zio/archive/refs/tags/v0.20.1.tar.gz" },
        },
    },
}
```

- **虚拟根支持**：工作区根目录可以只放 `rig.zon` 而不含根 `build.zig.zon`（无需填写 `.name`、`.fingerprint` 或 `.paths`）；`rig.lock.zon` 会为每个成员单独记录 `.workspace_roots` 入口。
- **元数据与依赖继承**：根 `.workspace` 可集中声明 `.version`、`.zig_version` 与 `.dependencies`。成员通过 `.version = .{ .workspace = true }`、`.zig_version = .{ .workspace = true }` 或 `.foo = .{ .workspace = true }`（可叠加 `.lazy` 与 `.fingerprint`）继承；一次 `rig sync` 即可同步所有成员的 `build.zig.zon`，并将 `.zig_version` 的闭下界投影至 `.minimum_zig_version`。
- **路径匹配边界**：`.members` 与 `.exclude` 仅支持精确路径及末尾单层 `/*`（`.members` 只收录包含 `build.zig.zon` 的直接子目录），不支持递归 `**` 或中段通配。

---

## 5. 补丁、覆盖与三种交付模式

原版依赖与本地修改严格隔离，绝不原地修改 `zig-pkg/<zig_hash>/`：

```text
my-project/
├── build.zig / build.zig.zon     # [Git] 标准 Zig 清单（.dependencies 由 rig 同步）
├── rig.zon / rig.lock.zon        # [Git] 声明式清单与确定性 DAG 锁文件
├── patches/                      # [Git, 可选] Myers 多 hunk 统一补丁（兼容 git diff）
├── zig-pkg/                      # [官方共用目录] 不可变原版源码树（按 <zig_hash> 命名）
└── .zig-cache/rig/
    ├── forks/<pkg>/              # 应用 overrides 与 patches 后的隔离源码树
    ├── index/                    # Sparse Index 磁盘与 ETag 缓存
    └── stage/                    # 下载与解压原子暂存目录
```

### 三种交付模式

1. **常规团队开发**：在 `.gitignore` 中忽略 `zig-pkg/`。执行 `rig sync` 将依赖物化到 Zig 全局缓存与 `zig-pkg/`，随后标准 `zig build` 即可直接命中缓存。
2. **纯原版离线 / 发行版打包**：执行 `rig vendor [--out zig-pkg] [--include-lazy] [--offline]`，离线环境直接运行 `zig build --system zig-pkg`，无需安装 `rig`。
3. **含补丁或覆盖的项目交付**：
   - **开发与 CI**：用 `rig patch <pkg>` 检出到 `.zig-cache/rig/forks/<pkg>` 修改源码，再运行 `rig patch-commit <pkg>` 生成 `patches/<pkg>.patch` 并写入 `rig.zon`。构建时使用 `rig build [zig-build-args...]`，自动解析项目匹配的 Zig 工具链，并以继承 TTY 自动透传 `--fork=.zig-cache/rig/forks/<pkg>`。
   - **彻底脱离 `rig` 的独立离线目录**：运行 `rig vendor --standalone [--out zig-pkg-standalone]`，将原版依赖与重算哈希后的 fork 一并复制到输出目录，并无损生成 `<out_dir>/build.zig.zon.standalone`（不修改工作区活体 `build.zig.zon`），供纯 `zig build --system <out_dir>` 使用。

---

## 6. 稀疏索引、私有凭据与 `rig-proxy`

### 6.1 静态 Sparse Index 协议

任何静态文件服务（GitHub Pages、S3/R2、Nginx 或本地 `file://` 目录）都可以托管 Sparse Index。包名须为 `1..64` 位 ASCII 字符 `[A-Za-z0-9_-]`，按小写名分片：

| 包名长度 | 分片相对路径 | 示例 |
| --- | --- | --- |
| 1 | `1/<name>.zon` | `1/a.zon` |
| 2 | `2/<name>.zon` | `2/io.zon` |
| 3 | `3/<c0>/<name>.zon` | `3/z/zio.zon` |
| 4+ | `<c0c1>/<c2c3>/<name>.zon` | `ht/tp/httpz.zon` |

可使用 `rig index-gen --url <archive-url> [--dir .] [--desc ...] [--license ...]` 为本地包生成分片文件。分片格式如下：

```zig
.{
    .name = "httpz",
    .description = "HTTP server for Zig",
    .versions = .{
        .{
            .version = "0.17.2",
            .zig_hash = "httpz-0.17.2-...",
            .url = "https://github.com/example/httpz/archive/refs/tags/v0.17.2.tar.gz",
            .fingerprint = 0xabcdef0123456789,
            .zig_version = ">=0.17.0 <0.18.0", // 可选 SemVer 范围
            .license = "MIT",                  // 可选 SPDX 表达式
            .yanked = false,                   // 可选（默认 false）
            .deps = .{
                .metrics = "^0.4.0",           // 简写（继承当前 registry）或完整 struct
            },
        },
    },
}
```

`rig search [query]` 读取 `<registry_url>/catalog.zon`（结构为 `.{ .packages = .{ .{ .name, .latest, .description } } }`），对包名与描述做大小写不敏感子串匹配。HTTP(S) 分片请求支持 `If-None-Match` / `304 Not Modified`，并缓存于 `.zig-cache/rig/index/<registry>/<shard>` 及对应 `.etag` 文件。

### 6.2 零信任镜像代理（`rig-proxy`）

`rig-proxy` 按 `<zig_hash>` 缓存不可变压缩包；服务端与客户端都会按 Zig 0.17 规则校验内容哈希，镜像本身无法篡改源码。

```bash
rig-proxy \
  --listen 127.0.0.1:8080 \
  --cache-dir .rig-proxy-cache \
  --allow-upstream-host github.com,codeload.github.com \
  --max-conns 64
```

- **HTTP 端点**：
  - `GET /healthz`（`Cache-Control: no-store`）
  - `GET|HEAD /p/<zig_hash>.tar.gz[?upstream=<encoded-url>]`（缓存命中返回 `Cache-Control: public, max-age=31536000, immutable`）
- **回源安全策略**：
  - **默认（`.disabled`）**：纯缓存只读模式，未命中返回 `404`。
  - **`--allow-upstream-host <h1,h2>`（推荐）**：仅允许通过 `https://` 向白名单主机及其子域名回源，同时拦截回环、私网、链路本地、云元数据及非规范数字 IP 地址，并逐跳复检 HTTP 重定向。
  - **`--allow-any-public-upstream`**：允许向任意公网 `https://` 主机回源，拒绝 `http://` 与保留 IPv4/IPv6 网段，并逐跳复检重定向（不做 DNS 解析后 IP 过滤，无法拦截 DNS rebinding；多租户内网建议优先使用 `--allow-upstream-host`）。
- **客户端下载回退顺序**：`zig-pkg/<hash>/` → `$ZIG_GLOBAL_CACHE_DIR/p/<hash>.tar.gz` → `rig.zon .proxies`（逐个尝试且**强制剥离上游 Bearer Token**）→ 原始上游 URL → `fallback_urls`（跨源回退自动剥离主源 Token，按 `auth.zon` 独立解析目标源凭据）。

### 6.3 用户级私有源凭据（`~/.config/rig/auth.zon`）

访问私有 GitHub / GitLab / Codeberg 或内部包源时，可在用户目录配置 `auth.zon`（**切勿提交至 Git**）。查找顺序：`$RIG_AUTH_FILE` → `$XDG_CONFIG_HOME/rig/auth.zon` → `$HOME/.config/rig/auth.zon`（POSIX）或 `%APPDATA%/rig/auth.zon`（Windows）。

```zig
.{
    .hosts = .{
        .@"github.com" = .{ .env = "GITHUB_TOKEN" },
        .@"gitlab.corp.internal" = .{ .token = "glpat-..." },
    },
}
```

凭据仅对 `https://`（及 `git+https://`）生效，并严格绑定 `(host, port)`（支持 `host:port`，默认端口 `443`），绝不会泄露给明文 `http://`、其他源或 `.proxies`。

---

## 7. 静态检查、合规审计与 SBOM

- **`rig inspect [path/to/build.zig]`**：以只读 AST 静态分析目标 `build.zig`，提取 `addModule`、`addExecutable` / `addLibrary` / `addStaticLibrary` / `addSharedLibrary` 与 `option` 名称，输出可直接粘贴的 `b.dependency` + `addImport` 片段；同时标记 `addSystemCommand`、`runCommand`、`runAllowFail`、`findProgram`、`findProgramLazy`、`b.run`、`process.run`、`Child.spawn` 等宿主命令调用风险。
- **`rig audit [--osv file.json] [--allow-license MIT,Apache-2.0] [--check-build-zig]`**：
  - 读取 `rig.lock.zon`，检查 `yanked` 标记、OSV 1.x JSON 漏洞库（兼容单对象、数组、`{"vulns":[...]}` 与简化 flat 格式）、SPDX 复合许可证表达式（支持 `OR`、`AND`、括号与 `WITH` 例外，不区分大小写；带 `WITH` 例外须在白名单中精确声明）以及磁盘补丁文件的 SHA-256 完整性。
  - 传入 `--check-build-zig` 时，会对全部已物化远端包的 `build.zig`（优先检查 `.zig-cache/rig/forks/<name>/build.zig`）执行语法与宿主命令静态检查。
  - 发现任意风险项时输出明细并以退出码 `1` 结束。
- **`rig sbom [--format spdx|cyclonedx]`**：基于 `build.zig.zon` 与 `rig.lock.zon` 导出完整 DAG（含传递 `DEPENDS_ON` / `dependencies` 关系）的确定性 SPDX 2.3（默认）或 CycloneDX 1.5 JSON。

---

## 8. 项目感知的 Zig 工具链解析

`rig` 能够根据项目声明自动解析并执行匹配的 Zig 编译器，无需接管全局 `zig` shim 或改动 Shell 环境配置：

```bash
rig toolchain list              # 列出本地缓存与 PATH 中的 Zig 工具链，并用 * 标出当前选中项
rig zig version                 # 使用匹配项目的 Zig 编译器原样执行子命令
rig zig test src/main.zig       # 保留调用者当前工作目录，原样转发全部参数（含 --help）
rig zig +0.17.1 build           # 临时覆盖指定精确版本（本地缺失时按需下载并校验）
rig zig +master version         # 按官方 index.json 解析并运行当前 master 构建
rig build                       # 在项目根运行解析出的 Zig `build`，并自动注入 `--fork=`
```

### 8.1 版本需求解析优先级

`rig zig`、`rig build`、`rig toolchain list` 以及 `sync` / `add` / `remove` / `update` / `outdated` 的本地 Zig 检测按以下严格顺序确定版本约束：

1. **命令行覆盖**：`rig zig` 首个以 `+` 开头的参数（如 `+0.17.1`、`+~0.17.0`、`+master`）
2. **`RIG_ZIG` 环境变量**：例如 `RIG_ZIG=0.17.1` 或 `RIG_ZIG=">=0.17.0 <0.18.0"`
3. **`rig.zon` 的 `.zig_version`**：SemVer 范围或 `.{ .workspace = true }`（向上遍历祖先工作区 `rig.zon` 继承 `.workspace.zig_version`）
4. **`build.zig.zon` 的 `.minimum_zig_version`**：解释为 `>=<version>`
5. **默认（`.any`）**：优先选用 `PATH` 中首个非 `rig` 自身的 `zig`，否则回退到 `rig` 工具链缓存中的最高版本

### 8.2 本地发现与按需校验下载

- **零网络本地匹配**：`rig toolchain list` 及 `sync` / `add` / `remove` / `update` / `outdated` 全程不发起网络请求。本地发现同时扫描 `rig` 工具链缓存（`RIG_TOOLCHAIN_DIR` → `$XDG_CACHE_HOME/rig/toolchains` → `$HOME/.cache/rig/toolchains`，Windows 为 `%LOCALAPPDATA%/rig/toolchains`）与系统 `PATH`（自动跳过指向 `rig` 自身的符号链接或二进制，防止递归调用死循环）。
- **稳定版优先**：范围约束优先选择最高的严格 SemVer 稳定版本，仅当本地无稳定版匹配时才回退到兼容的本地 dev/prerelease 版本（严格上界如 `<0.18.0` 仍会拒绝 `0.18.0-dev.*`）。远端下载绝不隐式拉取 `master`，除非显式指定 `master` 或 prerelease 约束。
- **验签落盘与零开销执行**：当 `rig zig` 或 `rig build` 在本地未找到匹配版本（或请求 `master`）时，拉取 `RIG_ZIG_INDEX_URL`（默认 `https://ziglang.org/download/index.json`），下载对应平台压缩包（上限 `256 MiB`），核对索引中的 SHA-256 摘要，经安全解压与符号链接边界复检后原子落盘至 `<toolchain_dir>/<version>/`。执行阶段在 POSIX 上通过 `execve`（`std.process.replace`）直接替换进程，在 Windows 上以继承 stdio/TTY 的方式派生子进程。

---

## 9. 速查：默认值、环境变量、退出码与注意事项

### 9.1 默认配置与硬上限

| 配置项 / 边界 | 默认值 | 说明 |
| --- | --- | --- |
| `vendor.dir` / `vendor.include_lazy` | `"zig-pkg"` / `false` | 项目本地包目录与是否默认拉取 lazy 依赖 |
| `Store.VendorOptions.max_concurrency` | `8` | 并发拉包协程上限（`zio.Semaphore`） |
| `Fetcher` `Pool.max_conns_per_origin` | `8` | 单 Origin 最大并发 HTTP 连接数 |
| `Fetcher` `RetryTransport` | `3` 次 / `150ms` | 瞬态错误重试次数与初始退避 |
| 单包/工具链下载体积上限（`FetchOptions.max_bytes`） | `256 MiB` | 流式下载超限即中止并清理临时文件（`error.DownloadTooLarge`） |
| 解压体积与条目上限（`max_unpacked_package_bytes`） | `1 GiB` / `100,000` | 流式解压阶段实时熔断并拦截符号链接逃逸（`PackageTooLarge` / `UnsafeArchiveSymlink`） |
| 单文件读取上限（`build.zig.zon` / `rig.lock.zon` / `rig.zon` / 补丁 / 索引分片 / 工具链 `index.json`） | `10 MiB` / `10 MiB` / `4 MiB` / `4 MiB` / `4 MiB` / `16 MiB` | 防止恶意超大文件耗尽内存 |
| 求解器步数上限 / 学习子句上限 / 冲突轨迹条数 | `50,000` / `512` / `16` | 保证病态依赖图下有界终止 |
| `rig why` 返回路径上限 | `64` | 防止稠密菱形图路径组合爆炸 |
| Myers diff 搜索上限 / 上下文行数 / 偏移容错 | `D <= 2048` / `3` 行 / `±30` 行 | 超出 `D = 2048` 退化为整文件替换块 |
| `rig-proxy` 监听地址 / 缓存目录 / 最大并发连接 | `127.0.0.1:8080` / `.rig-proxy-cache` / `64` | 默认 `upstream_policy = .disabled`（纯缓存只读） |
| `rig-proxy` 连接读 / 写超时 | `15s` / `30s` | 单连接套接字读写超时 |
| `rig-proxy` 请求行 / 请求头上限 | `4096` 字节 / `128` 个 | 超出上限拒绝请求（头数超限返回 `431`） |

### 9.2 环境变量与本地缓存路径

| 环境变量 / 路径 | 作用与优先级 |
| --- | --- |
| `ZIG_GLOBAL_CACHE_DIR` → `$XDG_CACHE_HOME/zig` → `$HOME/.cache/zig`（Windows `%LOCALAPPDATA%/zig`） | Zig 全局缓存发现顺序；命中与回写路径为 `<cache>/p/<zig_hash>.tar.gz`（仅 `.tar.gz` 回写）。 |
| `RIG_ZIG` | 覆盖当前项目的 Zig 版本约束（精确版本、SemVer 范围或 `master`），作用于 `rig zig`、`rig build`、`rig toolchain list` 与本地版本检测；优先级低于 `rig zig +<spec>`。 |
| `RIG_TOOLCHAIN_DIR` → `$XDG_CACHE_HOME/rig/toolchains` → `$HOME/.cache/rig/toolchains`（Windows `%LOCALAPPDATA%/rig/toolchains`） | 按需下载并经 SHA-256 校验的 Zig 工具链缓存目录（布局为 `<dir>/<version>/zig[.exe]`）。 |
| `RIG_ZIG_INDEX_URL` | 覆盖按需下载工具链时读取的官方版本索引地址（默认 `https://ziglang.org/download/index.json`）。 |
| `RIG_AUTH_FILE` → `$XDG_CONFIG_HOME/rig/auth.zon` → `$HOME/.config/rig/auth.zon`（Windows `%APPDATA%/rig/auth.zon`） | 用户级源隔离凭据文件，按精确 `(host, port)` 解析 `token` 或 `env` 指向的 Bearer Token。 |
| `RIG_REGISTRY_<UPPER_NAME>_TOKEN` → `RIG_REGISTRY_TOKEN` | `rig.zon` 配置 `.auth = .env_token` 时的 Token 查找顺序（registry 名非字母数字字符转为 `_` 并大写）；也可用 `.auth = .{ .env = "MY_VAR" }` 自定义变量；未命中时回退至 `auth.zon`。 |
| `GITHUB_TOKEN` / `CODEBERG_TOKEN` / `GITLAB_TOKEN` | 访问对应托管平台 API 或私有归档时的内置兜底 Bearer Token（优先级低于 `auth.zon` 显式主机规则）。 |
| `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy` | 由 `kite.Client.initDefaultProxies` 自动读取，支持 HTTP / HTTPS / SOCKS5(h) 代理与 `NO_PROXY` 绕过。 |
| `.zig-cache/rig/{forks,index,stage}/` | `rig` 私有派生状态目录（位于 `.zig-cache/` 内，不污染 `zig-pkg/`）。 |

### 9.3 退出码与常见注意事项

| 项目 | 契约与注意点 |
| --- | --- |
| **CLI 退出码** | `0` 成功；`1` 运行时、校验、求解或审计失败；`2` 命令或参数语法错误（`UnknownCommand`、`MissingArgument`、`InvalidArgument`、`InvalidSpec`、`InvalidFormat`、`InvalidZigVersionSpec`）。`rig build` 与 `rig zig` 透传 `zig` 的实际退出码。 |
| **`rig zig` 与 `rig build` 的区别** | `rig zig` 保留调用者的当前工作目录（除非传入 `-C` / `--cwd`）并原样转发全部参数（含 `--help`），支持首个 `+<spec>` 版本覆盖；`rig build` 始终在自动发现的项目根目录执行，并自动为活跃补丁/覆盖注入 `--fork=`。 |
| **`--locked` 与 `--frozen`** | 当前二者等价，均执行严格只读锁校验（要求 `rig.lock.zon` 存在且无清单、工作区成员、锁文件或补丁摘要漂移）；零网络构建请组合 `--frozen --offline`。 |
| **`rig sync --upgrade [pkg]`** | 传入包名时仅解除该包的锁固定并按当前策略（默认最新兼容，或显式 `--mvs`）重解；不传包名则解除全部锁固定重解；与 `--locked` / `--frozen` 互斥。 |
| **`rig remove <name>`** | 清理 `build.zig.zon`、`rig.zon` 的 `.dependencies` / `.dev_dependencies` / `.patches` 及对应 fork 目录并刷新锁文件，但**不会删除 `.overrides` 中的同名条目**，如需移除请手动编辑 `rig.zon`。 |
| **`rig vendor --standalone`** | 默认输出至 `zig-pkg-standalone/`（可用 `--out` 覆盖），**无损写入** `<out_dir>/build.zig.zon.standalone`，不改动工作区活体 `build.zig.zon`。 |
| **无 `rig.zon` 的 `rig update`** | 仅支持 GitHub / Codeberg / GitLab 托管 URL 探测并自动跳过 prerelease（支持 `auth.zon` 与环境变量鉴权，自动清理不兼容的试探目录）；通用 `git+` 仓库建议迁入 `rig.zon` 使用 `.git` + `.version` 语义化标签求解。 |
| **二进制文件补丁** | `rig patch-commit` 仅支持文本文件；修改含 NUL 字节的文件会返回 `error.BinaryFileNotSupported`，请改用 `.overrides` 指向完整包源或本地路径。 |
| **`rig audit` 与 OSV 匹配** | 仅匹配未指定 `ecosystem` 或 `ecosystem` 为 Zig 的受影响项（自动跳过其他生态与 `GIT` 提交哈希范围，支持 `limit` 事件）；锁文件中包版本非合法 SemVer 时跳过漏洞匹配，但仍校验 `yanked`、许可证与补丁 SHA-256。 |
| **`rig inspect` 静态边界** | 启发式 AST 扫描仅识别直接调用或直接接收者字段调用（如 `b.run`、`std.process.Child.spawn`），不追踪变量别名或封装函数；结果用于辅助代码审查，不替代构建沙箱。 |
