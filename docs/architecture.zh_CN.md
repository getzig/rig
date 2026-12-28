# Rig 内部架构与工程不变量

[English](architecture.md) | [简体中文](architecture.zh_CN.md) · [返回 README](../README.zh_CN.md)

本文档面向维护、审查和扩展 `rig` 与 `rig-proxy` 的开发者，说明模块分层、信息隐藏边界、核心工程不变量、关键子系统实现机制、架构取舍、已知实现边界以及测试纪律。

---

## 1. 模块分层与依赖方向

全仓严格区分**纯核心领域层**（零网络、零 `zio`、仅依赖 `std`）与 **I/O 编排 / CLI 壳层**，依赖关系构成严格无环 DAG，单向向下收敛：

```mermaid
flowchart TD
    Main["main.zig (CLI 壳层)"] --> Ops["ops.zig (流程门面)"] & Toolchain["toolchain.zig (工具链解析)"]
    ProxyMain["main_proxy.zig (代理入口)"] --> Proxy["proxy.zig (零信任镜像服务)"]
    Root["root.zig (库门面)"] --> Ops & Sync["sync.zig (同步管线)"] & Proxy & Auth["auth.zig (源隔离凭据)"] & Toolchain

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

### 模块职责与信息隐藏

| 模块 | 封装的核心职责 | 改动何时落在这里 |
| --- | --- | --- |
| `src/fs_util.zig` | 进程安全临时令牌、原子写文件（`atomicWriteFile`）、目录递归复制与跨平台符号链接路径组件拦截 | 底层文件系统安全与原子落盘原语 |
| `src/hash.zig` | Zig 0.17 `Fingerprint`、`ProjectId`、`PackageHash` 格式、规范化 `.paths` 过滤与目录内容哈希算法 | 与 Zig 上游内容寻址哈希规则保持字节级对齐 |
| `src/semver.zig` | SemVer 范围语法（析取、连字符、通配符、`^`/`~`）、prerelease 隔离（含 `!=` 排除）与 tag 版本解析 | 版本约束解析、比较或 prerelease 语义 |
| `src/zon.zig` | `build.zig.zon` 解析（拒绝带类型前缀的 struct）、基于 `std.zig.Ast` 的 Span 级最小 diff 编辑器与共享 ZON AST 原语 | `build.zig.zon` 契约或保留注释编辑 |
| `src/graph.zig` | 纯内存依赖 DAG 构建（通过 `Loader` 回调解耦 I/O）、环检测、eager 传染、`fingerprint` 血统冲突检测、`tree`/`why` 渲染 | 依赖图遍历、冲突诊断与树/JSON 输出 |
| `src/manifest.zig` | `rig.zon` 严格 Schema 解析（`.name`/`.fingerprint` CRC32 校验、`.version`/`.zig_version`/`.paths`、发现字段、`.dev_dependencies`、`.git`+`.version`、重复键与路径安全校验）、规范序列化与 `.workspace = true` 继承 | `rig.zon` 字段演进、校验或 `rig init` 模板 |
| `src/auth.zig` | 用户级 `~/.config/rig/auth.zon` 凭据解析、强制 HTTPS `(host, port)` 源绑定与按主机/注册表解析 Bearer Token | 私有仓库/私有源鉴权与跨源防泄露策略 |
| `src/lock.zig` | 纯 Schema 模块：`rig.lock.zon` 解析（拦截重复键）与确定性序列化（含 `.dev` 标记，仅依赖 `zon` 与 `hash`） | `rig.lock.zon` Schema 与序列化格式 |
| `src/lock_builder.zig` | 纯内存锁文件投影：将根与工作区成员图、求解元数据、补丁哈希与 dev-only 可达性投影为 `lock.Lockfile` | 锁文件生成规则与工作区 dev 依赖归属 |
| `src/solver.zig` | PubGrub 风格 CDCL 求解引擎（MRV、单元传播、涉事层级全并集完备回跳、nogood 学习、锁固定 + 最新兼容 / 可选 MVS、`.zig_version` 与 `fingerprint` 约束） | 依赖求解策略、剪枝与冲突因果解释 |
| `src/workspace.zig` | 成员 `/*` glob 与单层 `exclude` 展开、`.workspace = true` 继承、身份一致性校验、联合需求收集、全源类型漂移检测与原子同步 | Monorepo 成员发现、继承与同步规则 |
| `src/patch.zig` | 纯 Zig Myers 多 hunk 统一 diff（行尾换行保真、`-U0`、防覆写已有文件）、符号链接穿越拦截、补丁 SHA-256 与暂存式 `.zig-cache/rig/forks/` 生命周期 | 补丁生成/应用算法或隔离 fork 目录管理 |
| `src/archive.zig` | 归档格式嗅探、安全流式解压（`std.tar.Iterator` / `std.zip.Iterator` 实时字节与条目上限熔断）、剥离包裹层后的整树符号链接边界复检与归档哈希校验 | 归档解压安全、路径裁剪与内容完整性校验 |
| `src/fetch.zig` | `kite` 下载栈（`Cache -> Retry -> Pool`）、流式落盘、代理与跨源 fallback 鉴权剥离、重定向回调钩子、Git 参数注入校验与标签探测 | HTTP / 代理 / 重试策略或上游标签探测 |
| `src/store.zig` | `zig-pkg/` 与 Zig 全局缓存发现/回写、有界并发 vendor、无损 `--standalone` 打包、`verify` 与安全 `prune` | 本地包存储、并发物化与安全清理 |
| `src/index.zig` | 静态 Sparse Index 分片路径计算与 registry 名校验、先解析校验（含 `.name` 一致性）后落盘的 ETag/304 缓存（按 `base_url` 哈希隔离）、确定性分片生成与 `catalog.zon` 搜索 | 联邦稀疏索引协议与本地索引缓存 |
| `src/inspect.zig` | 只读 `build.zig` AST 静态分析（限定构建接收者的导出提取与宿主命令风险扫描，含 `findProgramLazy`） | 接线片段生成或构建脚本静态安全规则 |
| `src/audit.zig` | OSV 1.x JSON 解析（多分支事件按 SemVer 排序区间化）、严格递归下降 SPDX 求值（`WITH` 精确匹配）、锁文件审计与全图 SBOM 序列化 | 合规审计规则与 SPDX / CycloneDX 导出 |
| `src/proxy.zig` | `rig-proxy` HTTP/1.1 服务端（读写超时）、强制 HTTPS 443 + 全保留段 IPv4/IPv6 + 重定向逐跳 SSRF 校验、锁外流式回包的引用计数单飞去重与 `archive.verifyArchiveFile` 回源校验 | 镜像代理协议、缓存策略与安全边界 |
| `src/git_resolve.zig` | Git 源解析：将 `.git`（`tag`/`rev`/`branch` 或 SemVer `.version`）解析为拉取 URL，复用锁/清单 pin 并与本地 `.path` 同伴（最多 4 跳）收敛 | Git VCS 版本求解与本地同伴收敛 |
| `src/toolchain.zig` | 项目感知的 Zig 工具链解析（`+<spec>` > `RIG_ZIG` > `rig.zon` `.zig_version` 含工作区继承 > `build.zig.zon` `.minimum_zig_version` > `PATH`）、本地缓存/`PATH` 发现（含防自调用死循环保护）、SHA-256 校验的 `index.json` 按需下载、`listLocal` 盘点与 `execve`/`spawn` 透传执行 | Zig 版本选择规则、工具链缓存布局、下载校验或透明执行 `zig` |
| `src/sync.zig` | 声明式 `sync` 状态机：校验本机 `.zig_version`、加载 pin、发现工作区、求解、投影清单（含 `.zig_version` 闭下界 → `.minimum_zig_version`）、物化依赖、校验锁文件与构建 fork | 声明式同步流程与 `--locked` / `--frozen` 契约 |
| `src/ops.zig` | 高层业务工作流门面（`init`、`add`、`remove`、`update`、`outdated`、`vendor`、`audit`、`patchCommit`、`index-gen` 及失败回滚与冲突透传） | 跨模块命令编排与错误恢复 |
| `src/main.zig` / `src/main_proxy.zig` | 薄 CLI 入口：参数解析与冲突标志校验、按需加载 `auth.zon`、项目根发现、退出码映射与终端输出 | 命令行参数、帮助文案或退出码 |

---

## 2. 六条核心工程不变量

修改任何核心模块前，必须确认以下不变量依然成立：

1. **I1 — `rig.zon` 单向投影与零锁定**：`rig.zon` 是面向日常维护与包发现的权威清单，`build.zig.zon` 作为标准 Zig 清单随仓库提交 Git。`rig sync` 通过 `zon.zig` 的 AST Span 级最小 diff 将构建字段（`.version`、由 `.zig_version` 闭下界推导的 `.minimum_zig_version`、`.paths`）与求解后的 `.dependencies` 单向投影至 `build.zig.zon` 并原子替换，不破坏未来 Zig 上游新增字段；包身份字段（`.name`、`.fingerprint`）严格校验 CRC32 及与 `build.zig.zon` 一致，不一致时拒绝静默覆盖。
2. **I2 — 内容寻址与 `zig-pkg/` 不可变性**：
   - 原版依赖必须先在 `.zig-cache/rig/stage/` 完成解压、`.paths` 裁剪与 Zig 0.17 内容哈希校验，校验通过后再原子重命名落入 `zig-pkg/<zig_hash>/`。
   - **严禁原地修改 `zig-pkg/<hash>/`**。补丁与覆盖只能隔离物化至 `.zig-cache/rig/forks/<name>/`，也不在 `zig-pkg/` 内写入任何 `rig` 私有状态。
   - `Store.pruneWithRoots` 只要发现任意可达边缺失（`status == .missing`），即返回 `error.IncompleteDependencyGraph`，防止依赖图不完整时误删有效包。
3. **I3 — 严格无环分层与纯核心 / I/O 解耦**：全仓模块依赖构成严格 DAG。纯核心模块（`fs_util`、`hash`、`semver`、`zon`、`graph`、`manifest`、`auth`、`lock`、`lock_builder`、`solver`、`workspace`、`patch`、`inspect`、`audit`、`archive`）绝不导入 `zio` 或 `kite`，可在纯内存中确定性测试；`toolchain.zig` 等 I/O 模块将纯决策逻辑（约束解析、`index.json` 解析、候选筛选）与网络/进程执行分离；`sync.zig` 与 `ops.zig` 仅通过 `ProjectContext.project_dir` 运作，不依赖进程全局 CWD 或直接读写 stdio。
4. **I4 — 零第三方代码执行与安全边界**：
   - 拉包、解析、求解、检查与审计均为纯数据或只读 AST 操作，绝不执行第三方 `build.zig`（零 `postinstall` 钩子）。
   - `auth.zig` 仅对 `https://` / `git+https://` 生效并按 `(host, port)` 精确绑定；`fetch.zig` 向 `.proxies` 发起请求时**强制 `.auth = .none`**，向跨源 `fallback_urls` 回退时按 `auth.sameOrigin` 剥离主源 Token 并按 `auth_store` 重新匹配目标源凭据；调用 `git` 子进程前通过 `validateGitRepoUrl` / `validateGitRef`、`" -- "` 分隔符与 `-c credential.interactive=never` 防参数注入与交互阻塞。
   - `archive.zig` 与 `patch.zig` 强制拦截绝对路径、`..` 与符号链接逃逸（含剥离包裹层后的整树符号链接复检：`UnsafeArchiveSymlink` / `SymlinkNotAllowed`），并在流式解压阶段实时执行 `1 GiB` 体积与 `100,000` 条目熔断。
   - `toolchain.zig` 严格校验版本目录名（`isSafeVersionDirName`），下载工具链归档后先按 `index.json` 的 64 位十六进制 SHA-256 验签再解压（不匹配返 `ToolchainHashMismatch`），经 `archive.zig` 安全解压并做整树符号链接边界复检（`verifyTreeSymlinksWithinRoot`）后原子落盘至 `<toolchain_dir>/<version>/`，并在扫描 `PATH` 时跳过指向 `rig` 自身的二进制以防止递归 `exec` 死循环。
   - `proxy.zig` 默认 `.disabled`（纯缓存只读）；开启回源后强制 `https://`（默认 `443` 端口、禁止 userinfo）、拦截全部保留 IPv4/IPv6 与非规范数字地址、逐跳复检 HTTP 重定向，且落盘前经 `archive.verifyArchiveFile` 校验内容哈希；单飞锁仅覆盖回源拉取与落盘，流式回包在锁外执行，避免慢客户端阻塞并发请求。
5. **I5 — 确定性输出与有界并发**：
   - `rig.lock.zon`、格式化后的 `rig.zon`（`formatZon`）、SBOM 与冲突列表均按键字典序稳定输出（仅 `rig.zon` 的 `.proxies` 保留显式回退顺序）。
   - `store.vendorRoots` 通过 `zio.Group` + `zio.Semaphore` 限制并发拉包数（默认 `8`）；`rig-proxy` 通过 `conn_sem`（默认 `64`）限流连接并按 `zig_hash` 持细粒度引用计数锁实现单飞去重。
6. **I6 — 作用域隔离与全局 `fingerprint` 收敛**：
   - 依赖求解按 `(registry, name)` 隔离作用域（非 default registry 中未显式声明 registry 的子依赖在索引解析阶段绑定至父包 registry，显式声明 `.registry = .default` 时可跨回 default）；同时 `fingerprint` 在全局跨包名、跨 registry 唯一锚定血统（同 `fingerprint` 不允许解析出不同 `zig_hash`）。
   - 求解器强制限制 `max_steps`（默认 `50,000`）与 `512` 条 nogood 上限，保证最坏情况下有界终止。

---

## 3. 关键子系统内部机制

### 3.1 Zig 0.17 `PackageHash` 与归档解压校验（`src/hash.zig` + `src/archive.zig` + `src/store.zig`）

- **`PackageHash` 结构**：`$name-$semver-$hashplus`（总长 `48..110` 字节），其中 `hashplus` 为 33 字节二进制的 `base64.url_safe_no_pad`（44 字节）：`le32(fingerprint.id) || le32(sat_size) || sha256[0..25]`，`sat_size = @min(total_size, maxInt(u32))`。
- **目录哈希规则**：按规范化 POSIX 相对路径字典序遍历通过 `PathFilter` 的条目——普通文件计算 `sha256(norm_path || [0, 0] || file_bytes)`（对应 Zig 0.17 `zig#17463` 固定两零字节而非可执行位），符号链接计算 `sha256(norm_path || normalized_target)`（`size = 0`），其余文件类型返回 `error.IllegalPackageFileType`；最终对全部 32 字节条目摘要串联再做一次 SHA-256。
- **流式解压与全局缓存回写**：`archive.zig` 先按魔数（gzip / xz / zstd / zip）再按 URL 后缀识别归档格式，通过 `std.tar.Iterator` 流式校验路径/符号链接安全并实时熔断 `1 GiB` 体积与 `100,000` 条目上限（zip 通过 `std.zip.Iterator` 预检），随后最多剥离 `4` 层单目录包裹找到 `build.zig.zon` 并对剥离后的整树做符号链接边界复检。`store.zig` 接着按 `.paths` 删除排除文件/目录、校验期望哈希并原子重命名入 `zig-pkg/<hash>/`；仅对 `.tar.gz` 格式且 `write_global_cache = true` 时原子写回 `$ZIG_GLOBAL_CACHE_DIR/p/<hash>.tar.gz`。

### 3.2 PubGrub CDCL 求解引擎（`src/solver.zig`）

求解器以单线程纯内存状态机运行：

1. **候选过滤顺序（`candidateRejection`）**：① `yanked` 过滤（除非 `allow_yanked` 或命中 `OverrideRule`）→ ② `.zig_version` SemVer 范围匹配 `target_zig`（允许工具链 prerelease，同时确保严格上界 `< X.Y.0` 排除 `X.Y.0-dev.*`）→ ③ `OverrideRule` 精确版本/指纹匹配，或全部活动 SemVer 范围 + 可选 `fingerprint` 约束 → ④ 全局 `fingerprint` 血统一致性检查 → ⑤ 已学习 nogood 冲突子句剪枝。
2. **变量选择与候选排序**：按 MRV（最小剩余值）选择兼容候选最少的未决策包（平局按 `pkg_key` 字典序）；候选为 `0` 立即触发冲突分析，为 `1` 自动执行单元传播。候选默认按 `.newest` 排序（优先 `PinnedPackage`，其余按 SemVer 降序），也可通过 `--mvs` 切换为 `.mvs`（优先 `PinnedPackage`，其余按 SemVer 升序）。`rig sync --upgrade` 通过移除受影响包的 `pinned` 约束来触发升级。
3. **冲突学习与回跳**：无解时合并所有涉事约束来源的决策层级，学习去重后的 nogood（上限 `512` 条）并直接回跳到最大涉事决策层（non-chronological backjumping）；同时记录最多 `16` 条去重因果轨迹，用于输出人类可读的冲突说明。
4. **Lazy 传染与回溯**：当已决策为 `lazy = true` 的节点后续被非 lazy 边引用时，`promoteEagerTransitive` 递归提升其非 lazy 已决策子图，并将变更压入 `promoted_eager` 栈以便回溯时精确恢复。

### 3.3 AST 最小 Diff 编辑器与原子写盘（`src/zon.zig` + `src/fs_util.zig`）

- `zon.zig` 使用 `std.zig.Ast`（`.zon` 模式）解析源文件，仅为变更字段生成字节区间 `SpanEdit`，按 `start` 稳定排序后拼接原始源码未修改字节，从而完整保留用户的注释、空行、键顺序与缩进。
- `upsertDependency` 优先原地修改字段，遇源类型切换（如 `.path` ↔ 远端）或缺失目标字段时按探测到的缩进替换值节点；删除独立成行的条目时连带清理整行与尾逗号。
- `fs_util.atomicWriteFile` 在目标同目录写入 `.{base}.rig-tmp-{nonce}-{seq}`（结合 `io.random` 32 位随机数与进程内原子自增序号防碰撞），失败自动清理临时文件，写完后经 `Io.Dir.rename` 原子替换。

### 3.4 Myers Diff 与隔离 Fork 生命周期（`src/patch.zig` + `src/sync.zig`）

- **Myers Diff 引擎**：`computeMyersDiff` 裁剪公共前后缀后执行 `O((N+M)D)` 差分（上限 `D = 2048`，超限时回退为整文件替换块），生成 `3` 行上下文、兼容 `git diff`（支持 `/dev/null` 新增/删除、`\r\n` 与 `\ No newline at end of file` 保真）的统一补丁；应用时严格按 hunk 行数解析（不受正文中 `--- a/` 干扰）并在 `±30` 行偏移窗口内精确匹配上下文。
- **Fork 隔离与清理**：`sync.zig` 将 `.overrides`（支持 `version`/`path`/`url`/`git` 并可叠加同名补丁）与其余 `.patches` 全部物化至 `.zig-cache/rig/forks/<name>/`，随后调用 `pruneStaleForks` 删除不再活跃的旧 fork；`rig build` 收集排序后的 fork 路径自动注入 `--fork=<path>` 透传给 `zig build`。

### 3.5 `kite` 下载栈、索引缓存与 `rig-proxy` 单飞模型（`src/fetch.zig` + `src/index.zig` + `src/proxy.zig`）

- **下载传输栈**：`Fetcher.init` 组装 `kite.CacheTransport` → `kite.RetryTransport(max_retries=3, 150ms)` → `kite.Pool(max_conns_per_origin=8)`，并调用 `client.initDefaultProxies(env)` 读取环境代理；流式下载采用 `client.open(..., .auto_decompress = false)` 与 32 KiB 缓冲直落临时文件，强制执行 `256 MiB` 上限并在失败时删除半成品。测试可通过 `Fetcher.initWithTransport` 注入 `kite.testing.MockTransport`。
- **Sparse Index 磁盘缓存**：`fetchPackageShardCached` 将已校验分片与 `.etag` 缓存在 `.zig-cache/rig/index/<registry>/<shard>`，在线模式通过 `If-None-Match` 复用 `304 Not Modified`，离线模式仅读磁盘缓存（缺失返 `error.OfflineIndexMiss`）；`file://` 源直接读盘并天然支持离线。
- **`rig-proxy` 引用计数单飞**：缓存未命中时通过 `inflight_mu` 获取按 `zig_hash` 索引的引用计数 `*InflightEntry`，同一哈希的并发回源合并为单次下载、`archive.verifyArchiveFile` 校验与原子 rename 提交，待最后一个等待协程退出（`refs == 0`）后自动驱逐并释放内存，避免长驻服务内存无界增长。

### 3.6 项目感知工具链解析与透明执行（`src/toolchain.zig`）

- **版本需求解析优先级（`resolveRequirementInfo`）**：按严格顺序确定当前 Zig 版本约束：CLI `+<spec>` 覆盖（仅 `rig zig`）→ `RIG_ZIG` → `rig.zon` `.zig_version`（设为 `.{ .workspace = true }` 时沿祖先目录查找工作区 `rig.zon`）→ `build.zig.zon` `.minimum_zig_version`（解释为 `>=<ver>`）→ `.any`。
- **零网络本地发现（`resolveLocal` / `listLocal` / `detectTargetZigVersion`）**：
  - `.any` 快速路径直接选用 `PATH` 中首个非 `rig` 自身的 `zig`（无需派生 `zig version`），若 `PATH` 不存在则回退到缓存目录（`RIG_TOOLCHAIN_DIR` → `$XDG_CACHE_HOME/rig/toolchains` → `$HOME/.cache/rig/toolchains`，Windows 为 `%LOCALAPPDATA%/rig/toolchains`）中的最高版本。
  - 精确单版本约束（`=X.Y.Z`）优先比对缓存目录名，命中即跳过 `PATH` 探测。
  - 范围约束优先选择最高的严格 SemVer 稳定匹配（除非约束显式请求 prerelease），未命中时再以 `matchesIncludingPrerelease` 兜底，保证本机 dev 构建可离线工作，同时严格上界（`< X.Y.0`）仍拒绝 `X.Y.0-dev.*`。
  - `detectTargetZigVersion`（供 `sync`、`add`、`remove`、`update`、`outdated` 使用）全程零网络；若本机没有满足约束的 Zig，则回退到任意已安装的本地 Zig，让不兼容错误如实报出 `IncompatibleZigVersion`，不被 `builtin.zig_version` 掩盖。
- **按需校验下载与透明执行（`downloadAndInstall` / `execZig`）**：拉取 `RIG_ZIG_INDEX_URL`（默认 `https://ziglang.org/download/index.json`，上限 `16 MiB`），按宿主机 `(arch, os)` 映射官方目标键并选择最高匹配版本（绝不隐式拉取 `master`）；流式下载归档（上限 `256 MiB`）至 `.stage-<nonce>-<seq>/`，比对索引 SHA-256 摘要，经 `archive.zig` 解压并复检符号链接，最多剥离 `4` 层单目录包裹找到 `zig[.exe]` 后原子重命名至 `<toolchain_dir>/<version>/`（并发安装竞争自动复用已落盘目录）。`execZig` 在释放 HTTP 运行时后执行：POSIX 通过 `std.process.replace`（`execve`）零开销替换进程，Windows 经继承 stdio 的 `spawn` 执行；`rig zig` 保留调用者 CWD 并原样转发全部参数，`rig build` 则在项目根执行并自动注入 `--fork=`。

---

## 4. 关键架构取舍（ADR 摘要）

- **伴侣前端而非并行生态**：吸取 `gyro` / `zigmod` 的历史教训，绝不发明割裂的构建格式；任何下游无需安装 `rig` 即可直接执行 `zig build`。
- **复用官方 `zig-pkg/`、`--fork` 与 `--system` 原语**：对齐 Zig 0.17 `Maker.zig` / `Maker/Fetch.zig` 的目录结构与覆盖原语，零磁盘重复。未来 Zig 上游若新增官方 workspace 或持久化覆盖原语，`rig` 只需收薄投影层，用户侧 `rig.zon` 声明式意图与高层工作流（求解、索引、审计、升级）保持兼容。
- **PubGrub + 锁固定最新兼容（保留 `--mvs`）**：用 PubGrub 解决 Zig 版本矩阵冲突的因果诊断难题；首次求解选最新兼容版本（与 Cargo / uv 及 Git SemVer 标签求解一致），日常 `rig sync` 依赖 `rig.lock.zon` pin 避免意外跳升，将升级收敛到显式 `rig update` / `rig sync --upgrade`，并保留 `--mvs` 供偏好最小版本选择的团队选用。
- **静态 AST 检查而非构建沙箱**：`rig inspect` 与 `rig audit --check-build-zig` 以零执行成本提示宿主命令风险与接线信息，在不接管 `zig build` 执行权的前提下补足可见性。
- **项目感知按需工具链解析而非全局 `PATH` Shim**：`rig zig` 与 `rig build` 直接复用 `rig.zon` / `build.zig.zon` 中已声明的版本约束，按需校验缓存官方编译器压缩包，不接管系统全局 `zig` shim 也不修改用户 Shell 环境配置。

---

## 5. 已知实现边界

以下为当前实现明确保留的边界，维护与评审时应保持同步认知：

1. **`rig-proxy` DNS Rebinding 边界（`src/proxy.zig`）**：SSRF 校验已覆盖 `https://` 强制、完整 IPv4/IPv6 字面量、非规范数字编码与重定向逐跳复检，但未拦截经合法公网域名动态解析回私网 IP 的 DNS rebinding 攻击；多租户内网部署应结合 `--allow-upstream-host` 与网络出口策略。
2. **工作区通配深度（`src/workspace.zig`）**：`.members` 与 `.exclude` 仅支持精确路径与末尾单层 `/*`（不支持递归 `**` 或中段通配）。
3. **`vendor --standalone` 重写范围（`src/store.zig`）**：无损输出 `<out_dir>/build.zig.zon.standalone` 时仅重写直接依赖哈希，不改写输出目录内深层传递依赖的 `build.zig.zon`。
4. **静态检查与文本补丁边界（`src/inspect.zig` / `src/patch.zig`）**：`inspect` 为启发式 AST 扫描，不追踪跨函数别名或间接动态调用；`patch` 仅处理文本文件，含 NUL 字节的二进制文件返回 `error.BinaryFileNotSupported`。

---

## 6. 测试分层与发布检查

### 测试分层纪律

1. **纯核心与 CLI 单元测试**（`fs_util`、`hash`、`semver`、`zon`、`graph`、`manifest`、`auth`、`lock`、`lock_builder`、`solver`、`workspace`、`patch`、`archive`、`inspect`、`audit`、`main`、`main_proxy`）：零网络、零 `zio`，毫秒级覆盖安全边界、CDCL 完备回跳、AST 注释保留、Myers diff 往返、归档限制与 CLI 参数校验。
2. **内存传输测试**（`fetch`、`index`、`proxy`、`git_resolve`、`toolchain`）：通过 `Fetcher.initWithTransport` 注入 `kite.testing.MockTransport`，验证代理回退、Token 剥离、ETag/304 缓存、Git 解析、SSRF/单飞策略以及 SHA-256 校验工具链安装。
3. **本地端到端集成与官方对拍**（`hash`、`store`、`sync`、`ops`）：验证自实现目录哈希与本机 `zig fetch` 字节级一致，并实测 `rig vendor` / `rig sync` 产物可通过无网络 `zig build --system` 构建；全部测试运行于 `std.testing.allocator` 保证零内存泄漏。

### 提交 / 发版前必跑检查

```bash
zig fmt --check build.zig build.zig.zon rig.zon src/
zig build
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
```
