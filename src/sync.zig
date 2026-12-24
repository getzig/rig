//! Declarative `sync` pipeline: validates Zig version bounds, loads lockfile pins,
//! discovers workspaces, solves registry constraints, syncs manifests, vendors packages,
//! projects `rig.lock.zon`, and materializes overrides/patches as forks.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");
const semver = @import("semver.zig");
const graph_mod = @import("graph.zig");
const manifest_mod = @import("manifest.zig");
const lock_mod = @import("lock.zig");
const solver_mod = @import("solver.zig");
const workspace_mod = @import("workspace.zig");
const store_mod = @import("store.zig");
const fetch_mod = @import("fetch.zig");
const index_mod = @import("index.zig");
const patch_mod = @import("patch.zig");
const auth_mod = @import("auth.zig");
const lock_builder = @import("lock_builder.zig");
const git_resolve = @import("git_resolve.zig");

pub const ProjectContext = struct {
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    global_cache_dir: ?[]const u8 = null,
    env: ?*const std.process.Environ.Map = null,
    auth_store: ?*const auth_mod.AuthStore = null,
    target_zig: semver.Version,
    fetcher: ?*fetch_mod.Fetcher = null,

    pub fn makeStore(self: *const ProjectContext, pkg_dir_name: []const u8) store_mod.Store {
        return .{
            .gpa = self.gpa,
            .io = self.io,
            .project_dir = self.project_dir,
            .pkg_dir_name = pkg_dir_name,
            .global_cache_dir = self.global_cache_dir,
        };
    }

    pub fn fetchOpts(
        self: *const ProjectContext,
        proxies: []const []const u8,
        fallback_urls: []const []const u8,
        auth: auth_mod.AuthConfig,
    ) fetch_mod.FetchOptions {
        return .{
            .auth = auth,
            .auth_store = self.auth_store,
            .env = self.env,
            .proxies = proxies,
            .fallback_urls = fallback_urls,
        };
    }

    pub fn gitResolveContext(self: *const ProjectContext) git_resolve.ResolveContext {
        return .{
            .gpa = self.gpa,
            .io = self.io,
            .fetcher = self.fetcher,
            .auth_store = self.auth_store,
            .env = self.env,
        };
    }

    pub fn resolveUrlAuth(self: *const ProjectContext, url: []const u8) auth_mod.AuthConfig {
        if (self.auth_store) |store| {
            return store.resolveForUrl(url, self.env);
        }
        const empty_store: auth_mod.AuthStore = .{};
        return empty_store.resolveForUrl(url, self.env);
    }

    pub fn loadRigManifestOptional(self: *const ProjectContext) !?manifest_mod.RigManifest {
        const bytes = self.project_dir.readFileAlloc(self.io, "rig.zon", self.gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        defer self.gpa.free(bytes);
        return try manifest_mod.RigManifest.parse(self.gpa, bytes);
    }

    pub fn loadRigManifestRequired(self: *const ProjectContext) !manifest_mod.RigManifest {
        return (try self.loadRigManifestOptional()) orelse error.MissingRigManifest;
    }
};

pub const SyncOptions = struct {
    upgrade: bool = false,
    /// When set with `upgrade = true`, only unpins this specific package.
    upgrade_pkg: ?[]const u8 = null,
    /// Requires an existing `rig.lock.zon` and fails without modifying manifests, lockfile,
    /// index cache, or forks if anything would drift.
    locked: bool = false,
    /// Strict CI alias for `locked` (pair with `offline = true` to forbid all network I/O).
    frozen: bool = false,
    /// Disables all network requests; relies strictly on `zig-pkg/`, global cache, and disk index cache.
    offline: bool = false,
    /// Opts into Minimal Version Selection instead of default newest-compatible + lockfile-pinned solving.
    mvs: bool = false,
};

pub const SyncResult = struct {
    package_count: usize,
    conflict_count: usize,
    fork_count: usize,
    stale_forks_removed: usize,
    conflict_explanation: ?[]u8 = null,

    pub fn deinit(self: *SyncResult, gpa: Allocator) void {
        if (self.conflict_explanation) |e| gpa.free(e);
        self.* = undefined;
    }
};

const LoadedMemberGraph = struct {
    member: []const u8,
    graph: graph_mod.Graph,
    rig_deps: []const manifest_mod.DepSpec,
    rig_dev_deps: []const manifest_mod.DepSpec,
};

/// Executes the full declarative pipeline:
/// validate zig bounds -> load pins -> discover workspace -> solve -> sync manifests ->
/// vendor -> build & verify `rig.lock.zon` -> materialize overrides & patches as forks -> write lockfile.
pub fn sync(ctx: *const ProjectContext, opts: SyncOptions) !SyncResult {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const read_only = opts.locked or opts.frozen;

    var rm = try ctx.loadRigManifestRequired();
    defer rm.deinit(gpa);

    try checkRootZigCompatibility(gpa, &rm, ctx.target_zig);

    const existing_lock_bytes: ?[]u8 = ctx.project_dir.readFileAlloc(io, "rig.lock.zon", gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (existing_lock_bytes) |b| gpa.free(b);
    if (read_only and existing_lock_bytes == null) return error.LockfileMissing;

    var existing_lock_opt: ?lock_mod.Lockfile = if (existing_lock_bytes) |b|
        lock_mod.Lockfile.parse(gpa, b) catch return error.InvalidLockfile
    else
        null;
    defer if (existing_lock_opt) |*lf| lf.deinit(gpa);

    var pinned = try loadSyncPins(gpa, existing_lock_opt, opts);
    defer pinned.deinit(gpa);

    var ws_opt: ?workspace_mod.Workspace = if (rm.workspace.members.len > 0)
        try workspace_mod.Workspace.discover(gpa, io, ctx.project_dir, &rm)
    else
        null;
    defer if (ws_opt) |*ws| ws.deinit(gpa);

    if (ws_opt) |ws| {
        for (ws.members) |m| {
            if (m.rig_zig_version) |zv_expr| {
                try checkZigRange(gpa, zv_expr, ctx.target_zig);
            }
        }
    }

    // 1. Collect all registry requirements (root dependencies + dev_dependencies + workspace members).
    var root_reqs = try collectRootRegistryReqs(gpa, &rm, if (ws_opt) |*ws| ws else null);
    defer root_reqs.deinit(gpa);

    // 2. Fetch needed sparse-index shards and run CDCL solver when registry deps or version overrides exist.
    var loaded_shards: std.ArrayList(index_mod.IndexPackage) = .empty;
    defer {
        for (loaded_shards.items) |*s| s.deinit(gpa);
        loaded_shards.deinit(gpa);
    }

    var outcome_opt = try fetchCatalogAndSolve(ctx, &rm, root_reqs.items, pinned.items, opts, read_only, &loaded_shards);
    defer if (outcome_opt) |*o| o.deinit(gpa);

    if (outcome_opt) |o| {
        if (o == .conflict) {
            return .{
                .package_count = 0,
                .conflict_count = 1,
                .fork_count = 0,
                .stale_forks_removed = 0,
                .conflict_explanation = try gpa.dupe(u8, o.conflict.explanation),
            };
        }
    }

    const sol_ptr: ?*const solver_mod.Solution = if (outcome_opt) |*o| &o.ok else null;
    var store = ctx.makeStore(rm.vendor.dir);

    // 3. Sync root `build.zig.zon` (if present; virtual workspaces may omit it).
    const has_root_manifest = try syncRootBuildManifest(ctx, &rm, &store, sol_ptr, existing_lock_opt, opts, read_only);

    // 4. Sync or drift-check workspace members (metadata + dependencies).
    if (ws_opt) |*ws| {
        if (read_only) {
            var drift = try ws.checkDrift(gpa, io, ctx.project_dir, sol_ptr);
            defer drift.deinit(gpa);
            if (drift.items.len > 0) return error.LockfileOutOfDate;
        } else {
            _ = try ws.syncMembers(gpa, io, ctx.project_dir, sol_ptr);
        }
    }

    // 5. Materialize transitive remote packages across root + all workspace members.
    var vendor_roots: std.ArrayList([]const u8) = .empty;
    defer vendor_roots.deinit(gpa);
    if (has_root_manifest) try vendor_roots.append(gpa, ".");
    if (ws_opt) |ws| {
        for (ws.members) |m| try vendor_roots.append(gpa, m.rel_path);
    }
    _ = try store.vendorRoots(vendor_roots.items, ctx.fetcher, .{
        .include_lazy = rm.vendor.include_lazy,
        .offline = opts.offline,
        .fetch_opts = ctx.fetchOpts(rm.proxies, &.{}, .none),
    });

    // Load full graphs for root and workspace members.
    var root_graph_opt: ?graph_mod.Graph = if (has_root_manifest) try store.loadGraph("build.zig.zon") else null;
    defer if (root_graph_opt) |*rg| rg.deinit(gpa);

    var member_graphs: std.ArrayList(LoadedMemberGraph) = .empty;
    defer {
        for (member_graphs.items) |*mg| mg.graph.deinit(gpa);
        member_graphs.deinit(gpa);
    }
    if (ws_opt) |ws| {
        for (ws.members) |m| {
            const mpath = try std.fs.path.join(gpa, &.{ m.rel_path, "build.zig.zon" });
            defer gpa.free(mpath);
            try member_graphs.append(gpa, .{
                .member = m.rel_path,
                .graph = try store.loadGraph(mpath),
                .rig_deps = m.rig_deps,
                .rig_dev_deps = m.rig_dev_deps,
            });
        }
    }

    var mrefs = try gpa.alloc(lock_builder.MemberGraphRef, member_graphs.items.len);
    defer gpa.free(mrefs);
    for (member_graphs.items, 0..) |*mg, idx| {
        mrefs[idx] = .{
            .member = mg.member,
            .graph = &mg.graph,
            .rig_deps = mg.rig_deps,
            .rig_dev_deps = mg.rig_dev_deps,
        };
    }
    const root_graph_ptr: ?*const graph_mod.Graph = if (root_graph_opt) |*rg| rg else null;

    // 6. Read declared patches (read-only) and attribute each patch to its exact package hash.
    var patch_arena: std.heap.ArenaAllocator = .init(gpa);
    defer patch_arena.deinit();
    var patches_by_hash: std.StringHashMapUnmanaged(lock_mod.LockedPatch) = .empty;
    defer patches_by_hash.deinit(gpa);
    var patch_bytes_map: std.StringHashMapUnmanaged([]u8) = .empty;
    defer {
        var pit = patch_bytes_map.valueIterator();
        while (pit.next()) |v| gpa.free(v.*);
        patch_bytes_map.deinit(gpa);
    }

    for (rm.patches) |ps| {
        const pb = try ctx.project_dir.readFileAlloc(io, ps.path, gpa, .limited(4 * 1024 * 1024));
        const gop = try patch_bytes_map.getOrPut(gpa, ps.name);
        if (gop.found_existing) gpa.free(gop.value_ptr.*);
        gop.value_ptr.* = pb;

        if (findHashInLoadedGraphs(root_graph_ptr, mrefs, ps.name)) |pkg_hash| {
            const hex = patch_mod.patchSha256Hex(pb);
            try patches_by_hash.put(gpa, pkg_hash, .{
                .path = ps.path,
                .sha256 = try patch_arena.allocator().dupe(u8, &hex),
            });
        }
    }

    // Compute dev-only package keys via reachability from non-dev roots (root + workspace members).
    var dev_only_keys = try lock_builder.computeDevOnlyKeys(gpa, patch_arena.allocator(), &rm, root_graph_ptr, mrefs);
    defer dev_only_keys.deinit(gpa);

    // 7. Build deterministic `rig.lock.zon` and verify BEFORE any fork mutations in `--locked`/`--frozen`.
    const zig_ver_str = try gpa.print("{f}", .{ctx.target_zig});
    defer gpa.free(zig_ver_str);

    var lf = try lock_builder.buildLockfileFromGraphs(
        gpa,
        zig_ver_str,
        root_graph_ptr,
        mrefs,
        sol_ptr,
        &patches_by_hash,
        &dev_only_keys,
    );
    defer lf.deinit(gpa);

    const lock_text = try lf.formatZon(gpa);
    defer gpa.free(lock_text);

    if (read_only) {
        if (!std.mem.eql(u8, existing_lock_bytes.?, lock_text)) {
            return error.LockfileOutOfDate;
        }
    }

    // 8. Materialize overrides and patches into `.zig-cache/rig/forks/` and prune stale forks.
    // In `read_only` mode this runs only AFTER lockfile verification succeeded (zero mutation on drift).
    const fork_stats = try materializeOverridesAndPatches(
        ctx,
        &rm,
        &store,
        sol_ptr,
        loaded_shards.items,
        root_graph_ptr,
        mrefs,
        &patch_bytes_map,
        opts,
    );

    if (!read_only) {
        try zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.lock.zon", lock_text);
    }

    var total_conflicts: usize = if (root_graph_opt) |rg| rg.conflicts.len else 0;
    for (member_graphs.items) |mg| total_conflicts += mg.graph.conflicts.len;

    return .{
        .package_count = lf.packages.len,
        .conflict_count = total_conflicts,
        .fork_count = fork_stats.fork_count,
        .stale_forks_removed = fork_stats.stale_removed,
    };
}

fn checkRootZigCompatibility(gpa: Allocator, rm: *const manifest_mod.RigManifest, target_zig: semver.Version) !void {
    if (try manifest_mod.resolveZigVersion(rm, rm)) |zv_expr| {
        try checkZigRange(gpa, zv_expr, target_zig);
    }
}

fn checkZigRange(gpa: Allocator, zv_expr: []const u8, target_zig: semver.Version) !void {
    const zv_range = try semver.Range.parse(gpa, zv_expr);
    defer zv_range.deinit(gpa);
    if (!zv_range.matchesIncludingPrerelease(target_zig)) {
        return error.IncompatibleZigVersion;
    }
}

fn loadSyncPins(
    gpa: Allocator,
    existing_lock_opt: ?lock_mod.Lockfile,
    opts: SyncOptions,
) Allocator.Error!std.ArrayList(solver_mod.PinnedPackage) {
    var pinned: std.ArrayList(solver_mod.PinnedPackage) = .empty;
    errdefer pinned.deinit(gpa);

    if (existing_lock_opt) |lf| {
        for (lf.packages) |lp| {
            if (lp.source != .remote) continue;
            if (opts.upgrade) {
                if (opts.upgrade_pkg) |up| {
                    if (std.mem.eql(u8, lp.name, up)) continue;
                } else continue;
            }
            try pinned.append(gpa, .{
                .name = lp.name,
                .registry = lp.source.remote.registry orelse "default",
                .zig_hash = lp.zig_hash,
            });
        }
    }
    return pinned;
}

fn collectRootRegistryReqs(
    gpa: Allocator,
    rm: *const manifest_mod.RigManifest,
    ws_opt: ?*const workspace_mod.Workspace,
) !std.ArrayList(solver_mod.DepRequirement) {
    var root_reqs: std.ArrayList(solver_mod.DepRequirement) = .empty;
    errdefer root_reqs.deinit(gpa);

    if (ws_opt) |ws| {
        const joint = try ws.collectJointRegistryRequirements(gpa, rm);
        defer gpa.free(joint);
        try root_reqs.appendSlice(gpa, joint);
        return root_reqs;
    }

    for ([_][]const manifest_mod.DepSpec{ rm.dependencies, rm.dev_dependencies }) |list| {
        for (list) |d| {
            const eff = try manifest_mod.resolveWorkspaceInheritance(rm, d);
            if (eff.source == .registry) {
                try root_reqs.append(gpa, .{
                    .name = eff.name,
                    .range = eff.source.registry.version,
                    .registry = eff.source.registry.registry,
                    .lazy = eff.lazy,
                    .fingerprint = eff.fingerprint,
                });
            }
        }
    }
    return root_reqs;
}

fn fetchCatalogAndSolve(
    ctx: *const ProjectContext,
    rm: *const manifest_mod.RigManifest,
    root_reqs: []const solver_mod.DepRequirement,
    pinned: []const solver_mod.PinnedPackage,
    opts: SyncOptions,
    read_only: bool,
    loaded_shards: *std.ArrayList(index_mod.IndexPackage),
) !?solver_mod.SolveOutcome {
    const gpa = ctx.gpa;
    const io = ctx.io;

    var queue: std.ArrayList(struct { name: []const u8, reg: []const u8 }) = .empty;
    defer queue.deinit(gpa);
    for (root_reqs) |req| try queue.append(gpa, .{ .name = req.name, .reg = req.registry });
    for (rm.overrides) |ov| {
        if (ov.target == .version) {
            try queue.append(gpa, .{ .name = ov.name, .reg = ov.target.version.registry orelse "default" });
        }
    }

    if (queue.items.len == 0) return null;

    // In `read_only` + online mode, skip cache dir so `--locked`/`--frozen` never mutates `.zig-cache/rig/index`.
    var index_cache_dir_opt: ?Io.Dir = null;
    if (!read_only) {
        ctx.project_dir.createDirPath(io, ".zig-cache/rig/index") catch {};
        index_cache_dir_opt = ctx.project_dir.openDir(io, ".zig-cache/rig/index", .{ .iterate = true }) catch null;
    } else if (opts.offline) {
        index_cache_dir_opt = ctx.project_dir.openDir(io, ".zig-cache/rig/index", .{ .iterate = true }) catch null;
    }
    defer if (index_cache_dir_opt) |*d| d.close(io);

    var seen_keys: std.StringHashMapUnmanaged(void) = .empty;
    defer {
        var kit = seen_keys.keyIterator();
        while (kit.next()) |k| gpa.free(k.*);
        seen_keys.deinit(gpa);
    }

    var qi: usize = 0;
    while (qi < queue.items.len) : (qi += 1) {
        const item = queue.items[qi];
        const scope_key = try gpa.print("{s}/{s}", .{ item.reg, item.name });
        if (seen_keys.contains(scope_key)) {
            gpa.free(scope_key);
            continue;
        }
        try seen_keys.put(gpa, scope_key, {});

        const reg = rm.findRegistry(item.reg) orelse rm.findRegistry("default") orelse return error.MissingRegistry;
        const auth = auth_mod.resolveRegistryAuth(reg, ctx.env, ctx.auth_store);
        var shard = try index_mod.fetchPackageShardCached(
            gpa,
            io,
            ctx.fetcher,
            index_cache_dir_opt,
            reg.name,
            reg.url,
            item.name,
            auth,
            opts.offline,
        );
        errdefer shard.deinit(gpa);

        for (shard.candidates) |c| {
            for (c.deps) |sub| {
                const sub_reg = if (rm.findRegistry(sub.registry) != null) sub.registry else reg.name;
                try queue.append(gpa, .{ .name = sub.name, .reg = sub_reg });
            }
        }
        try loaded_shards.append(gpa, shard);
    }

    if (root_reqs.len == 0) return null;

    var all_cands: std.ArrayList(solver_mod.Candidate) = .empty;
    defer all_cands.deinit(gpa);
    for (loaded_shards.items) |s| try all_cands.appendSlice(gpa, s.candidates);

    var override_rules: std.ArrayList(solver_mod.OverrideRule) = .empty;
    defer override_rules.deinit(gpa);
    for (rm.overrides) |o| {
        if (o.target == .version) {
            try override_rules.append(gpa, .{
                .name = o.name,
                .version = try semver.Version.parse(o.target.version.version),
                .registry = o.target.version.registry,
                .fingerprint = o.fingerprint,
            });
        }
    }

    const pref: solver_mod.Preference = if (opts.mvs) .mvs else .newest;
    return try solver_mod.solve(gpa, .{ .candidates = all_cands.items }, .{
        .target_zig_version = ctx.target_zig,
        .root_deps = root_reqs,
        .overrides = override_rules.items,
        .pinned = pinned,
        .preference = pref,
    });
}

fn syncRootBuildManifest(
    ctx: *const ProjectContext,
    rm: *const manifest_mod.RigManifest,
    store: *store_mod.Store,
    sol_ptr: ?*const solver_mod.Solution,
    existing_lock_opt: ?lock_mod.Lockfile,
    opts: SyncOptions,
    read_only: bool,
) !bool {
    const gpa = ctx.gpa;
    const io = ctx.io;

    const root_ver = try manifest_mod.resolveVersion(rm, rm);
    const root_mzv_owned: ?[]u8 = if (try manifest_mod.resolveZigVersion(rm, rm)) |zv_expr| blk: {
        const zv_range = try semver.Range.parse(gpa, zv_expr);
        defer zv_range.deinit(gpa);
        const min_v = zv_range.minimumVersion() orelse break :blk null;
        break :blk try gpa.print("{f}", .{min_v});
    } else null;
    defer if (root_mzv_owned) |s| gpa.free(s);
    const root_mzv: ?[]const u8 = root_mzv_owned;

    var changed = false;
    var current: []u8 = blk: {
        if (ctx.project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024))) |bytes| {
            break :blk bytes;
        } else |err| switch (err) {
            error.FileNotFound => {
                // Virtual workspaces omit root `build.zig.zon`; concrete packages can bootstrap it from `rig.zon`.
                const pkg_name = rm.name orelse return false;
                const pkg_ver = root_ver orelse return false;
                const pkg_paths = rm.paths orelse return false;
                if (read_only) return error.LockfileOutOfDate;
                changed = true;
                break :blk try zon.renderMinimalBuildZon(gpa, pkg_name, pkg_ver, rm.fingerprint, root_mzv, pkg_paths);
            },
            else => return err,
        }
    };
    defer gpa.free(current);

    var existing_man = try zon.Manifest.parse(gpa, current);
    defer existing_man.deinit(gpa);

    try workspace_mod.verifyColdIdentity(rm.name, rm.fingerprint, &existing_man);

    // Hot build fields (`rig.zon` high-priority): project `.version`, `.minimum_zig_version`, `.paths` to `build.zig.zon`.
    if (root_ver) |rv| {
        if (!std.mem.eql(u8, rv, existing_man.version_raw)) {
            const lit = try zon.formatZonString(gpa, rv);
            defer gpa.free(lit);
            try applyTopLevelUpsert(gpa, &current, &changed, "version", lit);
        }
    }
    if (root_mzv) |rmz| {
        if (existing_man.minimum_zig_version_raw == null or !std.mem.eql(u8, rmz, existing_man.minimum_zig_version_raw.?)) {
            const lit = try zon.formatZonString(gpa, rmz);
            defer gpa.free(lit);
            try applyTopLevelUpsert(gpa, &current, &changed, "minimum_zig_version", lit);
        }
    }
    if (rm.paths) |rp| {
        if (!stringSlicesEql(rp, existing_man.paths)) {
            const lit = try zon.formatZonStringArray(gpa, rp, "    ");
            defer gpa.free(lit);
            try applyTopLevelUpsert(gpa, &current, &changed, "paths", lit);
        }
    }

    // Remove deps that were previously lock-managed (`root_deps`) and deleted from `rig.zon`.
    if (existing_lock_opt) |lf| {
        for (lf.root_deps) |old_rd| {
            if (rm.findAnyDependency(old_rd.name) == null and existing_man.findDependency(old_rd.name) != null) {
                const next = zon.removeDependency(gpa, current, old_rd.name) catch continue;
                if (!std.mem.eql(u8, next, current)) {
                    gpa.free(current);
                    current = next;
                    changed = true;
                } else gpa.free(next);
            }
        }
    }

    var peer_remotes = try git_resolve.collectLocalPathPeerRemotes(gpa, io, ctx.project_dir, rm);
    defer peer_remotes.deinit(gpa);
    const git_ctx = ctx.gitResolveContext();

    for ([_][]const manifest_mod.DepSpec{ rm.dependencies, rm.dev_dependencies }) |dep_list| {
        for (dep_list) |d| {
            const eff = try manifest_mod.resolveWorkspaceInheritance(rm, d);
            const cur_dep_opt = existing_man.findDependency(d.name);

            switch (eff.source) {
                .registry => |r| {
                    const sol = sol_ptr orelse continue;
                    const rp = sol.findScoped(r.registry, d.name) orelse sol.findUnique(d.name) orelse continue;
                    const ph = try hash_mod.PackageHash.parse(rp.candidate.zig_hash);
                    try applyDepUpsert(gpa, &current, &changed, .{
                        .name = d.name,
                        .lazy = eff.lazy,
                        .source = .{ .remote = .{
                            .url = rp.candidate.url,
                            .hash = ph,
                        } },
                    });
                },
                .url => |u| {
                    if (cur_dep_opt) |cur_dep| {
                        if (cur_dep.source == .remote and std.mem.eql(u8, cur_dep.source.remote.url, u) and
                            cur_dep.source.remote.hash != null and cur_dep.lazy == eff.lazy)
                        {
                            continue;
                        }
                    }
                    if (read_only) return error.LockfileOutOfDate;
                    const auth = ctx.resolveUrlAuth(u);
                    var mat = try store.ensurePackageOpts(ctx.fetcher, u, null, ctx.fetchOpts(rm.proxies, &.{}, auth), opts.offline);
                    defer mat.deinit(gpa);
                    try applyDepUpsert(gpa, &current, &changed, .{
                        .name = d.name,
                        .lazy = eff.lazy,
                        .source = .{ .remote = .{
                            .url = u,
                            .hash = mat.computed_hash,
                        } },
                    });
                },
                .git => |g| {
                    const upgrade_this = opts.upgrade and (opts.upgrade_pkg == null or std.mem.eql(u8, opts.upgrade_pkg.?, d.name));
                    const resolved = try git_resolve.resolveGitSourceWithPeers(&git_ctx, g, cur_dep_opt, peer_remotes.items, upgrade_this, opts.offline);
                    defer gpa.free(resolved.url);
                    if (cur_dep_opt) |cur_dep| {
                        if (cur_dep.source == .remote and std.mem.eql(u8, cur_dep.source.remote.url, resolved.url) and
                            cur_dep.source.remote.hash != null and cur_dep.lazy == eff.lazy)
                        {
                            continue;
                        }
                    }
                    if (read_only) return error.LockfileOutOfDate;
                    const auth = ctx.resolveUrlAuth(resolved.url);
                    var mat = try store.ensurePackageOpts(ctx.fetcher, resolved.url, resolved.expected_hash, ctx.fetchOpts(rm.proxies, &.{}, auth), opts.offline);
                    defer mat.deinit(gpa);
                    try applyDepUpsert(gpa, &current, &changed, .{
                        .name = d.name,
                        .lazy = eff.lazy,
                        .source = .{ .remote = .{
                            .url = resolved.url,
                            .hash = mat.computed_hash,
                        } },
                    });
                },
                .path => |p| {
                    if (cur_dep_opt) |cur_dep| {
                        if (cur_dep.source == .path and std.mem.eql(u8, cur_dep.source.path, p) and cur_dep.lazy == eff.lazy) {
                            continue;
                        }
                    }
                    try applyDepUpsert(gpa, &current, &changed, .{
                        .name = d.name,
                        .lazy = eff.lazy,
                        .source = .{ .path = p },
                    });
                },
                .workspace => {},
            }
        }
    }

    if (changed) {
        if (read_only) return error.LockfileOutOfDate;
        try zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", current);
    }
    return true;
}

fn applyTopLevelUpsert(gpa: Allocator, current: *[]u8, changed: *bool, field: []const u8, value_lit: []const u8) !void {
    const next = try zon.upsertTopLevelField(gpa, current.*, field, value_lit);
    if (!std.mem.eql(u8, next, current.*)) {
        gpa.free(current.*);
        current.* = next;
        changed.* = true;
    } else {
        gpa.free(next);
    }
}

fn stringSlicesEql(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (!std.mem.eql(u8, x, y)) return false;
    }
    return true;
}

fn applyDepUpsert(gpa: Allocator, current: *[]u8, changed: *bool, dep: zon.Dependency) !void {
    const next = try zon.upsertDependency(gpa, current.*, dep);
    if (!std.mem.eql(u8, next, current.*)) {
        gpa.free(current.*);
        current.* = next;
        changed.* = true;
    } else {
        gpa.free(next);
    }
}

const ForkStats = struct {
    fork_count: usize,
    stale_removed: usize,
};

fn materializeOverridesAndPatches(
    ctx: *const ProjectContext,
    rm: *const manifest_mod.RigManifest,
    store: *store_mod.Store,
    sol_ptr: ?*const solver_mod.Solution,
    loaded_shards: []const index_mod.IndexPackage,
    root_graph_opt: ?*const graph_mod.Graph,
    member_graphs: []const lock_builder.MemberGraphRef,
    patch_bytes_map: *const std.StringHashMapUnmanaged([]u8),
    opts: SyncOptions,
) !ForkStats {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const git_ctx = ctx.gitResolveContext();

    var active_forks: std.StringHashMapUnmanaged(void) = .empty;
    defer active_forks.deinit(gpa);

    for (rm.overrides) |ov| {
        const pb_opt = patch_bytes_map.get(ov.name);
        switch (ov.target) {
            .version => |v| {
                const cand_opt = findOverrideCandidate(sol_ptr, loaded_shards, ov.name, v.version, v.registry, ov.fingerprint);
                const cand = cand_opt orelse continue;
                const ph = hash_mod.PackageHash.parse(cand.zig_hash) catch null;
                const auth = ctx.resolveUrlAuth(cand.url);
                var mat = try store.ensurePackageOpts(ctx.fetcher, cand.url, ph, ctx.fetchOpts(rm.proxies, cand.urls, auth), opts.offline);
                defer mat.deinit(gpa);
                const fork_rel = try patch_mod.checkoutFork(gpa, io, ctx.project_dir, rm.vendor.dir, mat.computed_hash.slice(), ov.name, pb_opt);
                gpa.free(fork_rel);
                try active_forks.put(gpa, ov.name, {});
            },
            .path => |p| {
                const fork_rel = try patch_mod.materializePathFork(gpa, io, ctx.project_dir, p, ov.name, pb_opt);
                gpa.free(fork_rel);
                try active_forks.put(gpa, ov.name, {});
            },
            .url => |u| {
                const auth = ctx.resolveUrlAuth(u);
                var mat = try store.ensurePackageOpts(ctx.fetcher, u, null, ctx.fetchOpts(rm.proxies, &.{}, auth), opts.offline);
                defer mat.deinit(gpa);
                const fork_rel = try patch_mod.checkoutFork(gpa, io, ctx.project_dir, rm.vendor.dir, mat.computed_hash.slice(), ov.name, pb_opt);
                gpa.free(fork_rel);
                try active_forks.put(gpa, ov.name, {});
            },
            .git => |g| {
                const resolved = try git_resolve.resolveGitSourceWithPeers(&git_ctx, g, null, &.{}, opts.upgrade, opts.offline);
                defer gpa.free(resolved.url);
                const auth = ctx.resolveUrlAuth(resolved.url);
                var mat = try store.ensurePackageOpts(ctx.fetcher, resolved.url, resolved.expected_hash, ctx.fetchOpts(rm.proxies, &.{}, auth), opts.offline);
                defer mat.deinit(gpa);
                const fork_rel = try patch_mod.checkoutFork(gpa, io, ctx.project_dir, rm.vendor.dir, mat.computed_hash.slice(), ov.name, pb_opt);
                gpa.free(fork_rel);
                try active_forks.put(gpa, ov.name, {});
            },
        }
    }

    for (rm.patches) |ps| {
        if (active_forks.contains(ps.name)) continue;
        const pb = patch_bytes_map.get(ps.name).?;
        if (findHashInLoadedGraphs(root_graph_opt, member_graphs, ps.name)) |pkg_hash| {
            const fork_rel = try patch_mod.checkoutFork(gpa, io, ctx.project_dir, rm.vendor.dir, pkg_hash, ps.name, pb);
            gpa.free(fork_rel);
            try active_forks.put(gpa, ps.name, {});
        }
    }

    const stale_removed = try patch_mod.pruneStaleForks(io, ctx.project_dir, &active_forks);
    return .{ .fork_count = active_forks.count(), .stale_removed = stale_removed };
}

fn findOverrideCandidate(
    sol_ptr: ?*const solver_mod.Solution,
    loaded_shards: []const index_mod.IndexPackage,
    name: []const u8,
    version_raw: []const u8,
    registry: ?[]const u8,
    fingerprint: ?hash_mod.Fingerprint,
) ?solver_mod.Candidate {
    if (sol_ptr) |sol| {
        if (registry) |r| {
            if (sol.findScoped(r, name)) |rp| return rp.candidate;
        }
        if (sol.findUnique(name)) |rp| return rp.candidate;
    }
    const target_ver = semver.Version.parse(version_raw) catch return null;
    for (loaded_shards) |s| {
        for (s.candidates) |c| {
            if (!std.mem.eql(u8, c.name, name)) continue;
            if (registry) |r| if (!std.mem.eql(u8, c.registry, r)) continue;
            if (fingerprint) |fp| if (c.fingerprint == null or c.fingerprint.?.id != fp.id) continue;
            if (semver.compare(c.version, target_ver) == .eq) return c;
        }
    }
    return null;
}

fn findHashInLoadedGraphs(
    root_graph_opt: ?*const graph_mod.Graph,
    member_graphs: []const lock_builder.MemberGraphRef,
    pkg_name: []const u8,
) ?[]const u8 {
    if (root_graph_opt) |rg| {
        if (findHashInGraph(rg, pkg_name)) |h| return h;
    }
    for (member_graphs) |mg| {
        if (findHashInGraph(mg.graph, pkg_name)) |h| return h;
    }
    return null;
}

fn findHashInGraph(g: *const graph_mod.Graph, pkg_name: []const u8) ?[]const u8 {
    for (g.nodes[1..]) |*n| {
        if (std.mem.eql(u8, n.name, pkg_name)) {
            if (n.packageHash()) |ph| return ph.slice();
        }
    }
    for (g.nodes) |n| {
        for (n.edges) |e| {
            if (std.mem.eql(u8, e.dep_name, pkg_name)) {
                if (e.source == .remote) {
                    if (e.source.remote.hashSlice()) |rh| return rh;
                }
            }
        }
    }
    return null;
}

test "sync enforces zig_version range (including dev upper bound) and frozen error cases" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(io, .{
        .sub_path = "build.zig.zon",
        .data = ".{ .name = .bounded, .version = \"0.1.0\", .paths = .{ \"src\" } }\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "rig.zon",
        .data =
        \\.{
        \\    .schema = 1,
        \\    .zig_version = ">=0.17.0 <0.18.0",
        \\}
        \\
        ,
    });

    const too_old: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = tmp.dir,
        .target_zig = try semver.Version.parse("0.16.1"),
    };
    try std.testing.expectError(error.IncompatibleZigVersion, sync(&too_old, .{ .offline = true }));

    const next_dev: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = tmp.dir,
        .target_zig = try semver.Version.parse("0.18.0-dev.1"),
    };
    try std.testing.expectError(error.IncompatibleZigVersion, sync(&next_dev, .{ .offline = true }));

    const too_new: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = tmp.dir,
        .target_zig = try semver.Version.parse("0.18.0"),
    };
    try std.testing.expectError(error.IncompatibleZigVersion, sync(&too_new, .{ .offline = true }));

    const ok_ctx: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = tmp.dir,
        .target_zig = try semver.Version.parse("0.17.1"),
    };
    // Missing lockfile fails `--frozen`.
    try std.testing.expectError(error.LockfileMissing, sync(&ok_ctx, .{ .frozen = true, .offline = true }));

    // Corrupt lockfile fails with `InvalidLockfile` instead of being silently overwritten.
    try tmp.dir.writeFile(io, .{ .sub_path = "rig.lock.zon", .data = "not valid zon {" });
    try std.testing.expectError(error.InvalidLockfile, sync(&ok_ctx, .{ .frozen = true, .offline = true }));
    try std.testing.expectError(error.InvalidLockfile, sync(&ok_ctx, .{ .offline = true }));

    // Removing the corrupt lockfile lets normal sync regenerate it, after which `--frozen` passes.
    try tmp.dir.deleteFile(io, "rig.lock.zon");
    var res = try sync(&ok_ctx, .{ .offline = true });
    defer res.deinit(gpa);
    var frozen_ok = try sync(&ok_ctx, .{ .frozen = true, .offline = true });
    defer frozen_ok.deinit(gpa);
}
