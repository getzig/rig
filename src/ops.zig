//! High-level package management workflows decoupled from process CWD and CLI stdio.
//!
//! `main.zig` parses flags and renders output; stateful orchestration (`init`, `sync`,
//! `add`, `remove`, `update`, `outdated`, `vendor`, `audit`, `patch-commit`, `index-gen`)
//! lives here so every workflow is directly testable against isolated `tmpDir` fixtures.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");
const semver = @import("semver.zig");
const manifest_mod = @import("manifest.zig");
const lock_mod = @import("lock.zig");
const solver_mod = @import("solver.zig");
const workspace_mod = @import("workspace.zig");
const store_mod = @import("store.zig");
const archive_mod = @import("archive.zig");
const fetch_mod = @import("fetch.zig");
const index_mod = @import("index.zig");
const patch_mod = @import("patch.zig");
const inspect_mod = @import("inspect.zig");
const audit_mod = @import("audit.zig");
const auth_mod = @import("auth.zig");
const lock_builder = @import("lock_builder.zig");
const git_resolve = @import("git_resolve.zig");
const sync_mod = @import("sync.zig");

pub const ProjectContext = sync_mod.ProjectContext;
pub const SyncOptions = sync_mod.SyncOptions;
pub const SyncResult = sync_mod.SyncResult;
pub const sync = sync_mod.sync;
pub const MemberGraphRef = lock_builder.MemberGraphRef;
pub const buildLockfileFromGraphs = lock_builder.buildLockfileFromGraphs;
pub const formatGitFetchUrl = git_resolve.formatGitFetchUrl;

pub fn resolveGitSourceUrl(
    ctx: *const ProjectContext,
    g: manifest_mod.GitSource,
    existing_dep: ?zon.Dependency,
    upgrade: bool,
    offline: bool,
) ![]u8 {
    const git_ctx = ctx.gitResolveContext();
    const resolved = try git_resolve.resolveGitSourceWithPeers(&git_ctx, g, existing_dep, &.{}, upgrade, offline);
    return resolved.url;
}

/// Walks upward from `start_dir` until finding `rig.zon` or `build.zig.zon`.
/// Returns an owned absolute path, or `null` if neither manifest exists in any ancestor.
pub fn findProjectRootPath(gpa: Allocator, io: Io, start_dir: Io.Dir) !?[]u8 {
    // `realPathFileAlloc` allocates `[:0]u8`; dupe to plain `[]u8` so callers free with matching slice type.
    var cur: []u8 = blk: {
        const raw = try start_dir.realPathFileAlloc(io, ".", gpa);
        defer gpa.free(raw);
        break :blk try gpa.dupe(u8, raw);
    };
    errdefer gpa.free(cur);

    while (true) {
        if (dirHasManifest(gpa, io, cur, "rig.zon") or dirHasManifest(gpa, io, cur, "build.zig.zon")) {
            return cur;
        }
        const parent = std.fs.path.dirname(cur) orelse {
            gpa.free(cur);
            return null;
        };
        if (std.mem.eql(u8, parent, cur)) {
            gpa.free(cur);
            return null;
        }
        const next = try gpa.dupe(u8, parent);
        gpa.free(cur);
        cur = next;
    }
}

fn dirHasManifest(gpa: Allocator, io: Io, dir_abs: []const u8, file_name: []const u8) bool {
    const p = std.fs.path.join(gpa, &.{ dir_abs, file_name }) catch return false;
    defer gpa.free(p);
    var f = Io.Dir.cwd().openFile(io, p, .{}) catch return false;
    f.close(io);
    return true;
}

pub fn initManifest(ctx: *const ProjectContext, force: bool) !void {
    if (!force) {
        if (ctx.project_dir.openFile(ctx.io, "rig.zon", .{})) |f| {
            f.close(ctx.io);
            return error.ManifestAlreadyExists;
        } else |_| {}
    }

    const build_bytes = try ctx.project_dir.readFileAlloc(ctx.io, "build.zig.zon", ctx.gpa, .limited(10 * 1024 * 1024));
    defer ctx.gpa.free(build_bytes);
    var bm = try zon.Manifest.parse(ctx.gpa, build_bytes);
    defer bm.deinit(ctx.gpa);

    const zig_constraint: ?[]const u8 = if (bm.minimum_zig_version_raw != null) null else ">=0.17.0";
    const rig_zon = try manifest_mod.RigManifest.initFromBuildManifest(ctx.gpa, &bm, zig_constraint);
    defer ctx.gpa.free(rig_zon);

    try zon.atomicWriteFile(ctx.gpa, ctx.io, ctx.project_dir, "rig.zon", rig_zon);
}

pub const AddRequest = struct {
    name: []const u8,
    lazy: bool = false,
    dev: bool = false,
    fingerprint: ?hash_mod.Fingerprint = null,
    source: manifest_mod.DepSpec.Source,
};

pub const AddResult = struct {
    wiring_snippet: ?[]u8 = null,
    conflict_explanation: ?[]u8 = null,

    pub fn deinit(self: *AddResult, gpa: Allocator) void {
        if (self.wiring_snippet) |s| gpa.free(s);
        if (self.conflict_explanation) |e| gpa.free(e);
        self.* = undefined;
    }
};

pub fn addDependency(ctx: *const ProjectContext, req: AddRequest) !AddResult {
    const gpa = ctx.gpa;
    const io = ctx.io;

    if (!patch_mod.isSafeForkName(req.name)) return error.InvalidPackageName;

    const spec: manifest_mod.DepSpec = .{
        .name = req.name,
        .lazy = req.lazy,
        .fingerprint = req.fingerprint,
        .source = req.source,
    };

    const maybe_rig = ctx.project_dir.readFileAlloc(io, "rig.zon", gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (maybe_rig) |b| gpa.free(b);

    if (req.source == .registry and maybe_rig == null) return error.MissingRigManifest;

    if (maybe_rig) |rig_src| {
        const orig_build: ?[]u8 = ctx.project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        defer if (orig_build) |b| gpa.free(b);

        const updated_rig = if (req.dev)
            try manifest_mod.upsertDevDepInSource(gpa, rig_src, spec)
        else
            try manifest_mod.upsertDepInSource(gpa, rig_src, spec);
        defer gpa.free(updated_rig);
        try zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", updated_rig);

        // Roll back both `rig.zon` and `build.zig.zon` if sync fails or hits solver conflicts.
        var sync_res = sync(ctx, .{}) catch |err| {
            zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", rig_src) catch {};
            if (orig_build) |b| zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", b) catch {};
            return err;
        };
        defer sync_res.deinit(gpa);
        if (sync_res.conflict_explanation) |expl| {
            zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", rig_src) catch {};
            if (orig_build) |b| zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", b) catch {};
            return .{ .conflict_explanation = try gpa.dupe(u8, expl) };
        }

        var rm = try ctx.loadRigManifestRequired();
        defer rm.deinit(gpa);
        return .{ .wiring_snippet = try buildWiringSnippetForDep(ctx, req.name, rm.vendor.dir) };
    }

    // No `rig.zon`: update `build.zig.zon` directly (zero-friction mode).
    var store = ctx.makeStore("zig-pkg");
    const zon_bytes = try ctx.project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024));
    defer gpa.free(zon_bytes);

    switch (req.source) {
        .url => |u| {
            const auth = ctx.resolveUrlAuth(u);
            var mat = try store.ensurePackage(ctx.fetcher, u, null, ctx.fetchOpts(&.{}, &.{}, auth));
            defer mat.deinit(gpa);
            const updated = try zon.upsertDependency(gpa, zon_bytes, .{
                .name = req.name,
                .lazy = req.lazy,
                .source = .{ .remote = .{ .url = u, .hash = mat.computed_hash } },
            });
            defer gpa.free(updated);
            try zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", updated);
            return .{ .wiring_snippet = try buildWiringSnippetAtDir(ctx, mat.pkg_subpath, req.name) };
        },
        .git => |g| {
            const git_url = try resolveGitSourceUrl(ctx, g, null, false, false);
            defer gpa.free(git_url);
            const auth = ctx.resolveUrlAuth(git_url);
            var mat = try store.ensurePackage(ctx.fetcher, git_url, null, ctx.fetchOpts(&.{}, &.{}, auth));
            defer mat.deinit(gpa);
            const updated = try zon.upsertDependency(gpa, zon_bytes, .{
                .name = req.name,
                .lazy = req.lazy,
                .source = .{ .remote = .{ .url = git_url, .hash = mat.computed_hash } },
            });
            defer gpa.free(updated);
            try zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", updated);
            return .{ .wiring_snippet = try buildWiringSnippetAtDir(ctx, mat.pkg_subpath, req.name) };
        },
        .path => |p| {
            const updated = try zon.upsertDependency(gpa, zon_bytes, .{
                .name = req.name,
                .lazy = req.lazy,
                .source = .{ .path = p },
            });
            defer gpa.free(updated);
            try zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", updated);
            return .{ .wiring_snippet = try buildWiringSnippetAtDir(ctx, p, req.name) };
        },
        else => return error.MissingRigManifest,
    }
}

pub const RemoveResult = struct {
    conflict_explanation: ?[]u8 = null,

    pub fn deinit(self: *RemoveResult, gpa: Allocator) void {
        if (self.conflict_explanation) |e| gpa.free(e);
        self.* = undefined;
    }
};

/// Removes a dependency from `build.zig.zon`, `rig.zon` (`.dependencies`, `.dev_dependencies`,
/// `.patches`), `.zig-cache/rig/forks/<name>`, and refreshes `rig.lock.zon`.
/// Rolls back manifest edits if post-remove `sync` fails; returns `error.DependencyNotFound`
/// when `dep_name` does not exist in manifests or active forks.
pub fn removeDependency(ctx: *const ProjectContext, dep_name: []const u8) !RemoveResult {
    const gpa = ctx.gpa;
    const io = ctx.io;

    if (!patch_mod.isSafeForkName(dep_name)) return error.InvalidPackageName;

    const orig_build: ?[]u8 = ctx.project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (orig_build) |b| gpa.free(b);

    const orig_rig: ?[]u8 = ctx.project_dir.readFileAlloc(io, "rig.zon", gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (orig_rig) |r| gpa.free(r);

    var edited_build: ?[]u8 = null;
    defer if (edited_build) |b| gpa.free(b);
    if (orig_build) |zon_bytes| {
        if (zon.removeDependency(gpa, zon_bytes, dep_name)) |edited| {
            edited_build = edited;
        } else |err| switch (err) {
            error.DependencyNotFound => {},
            else => return err,
        }
    }

    var edited_rig: ?[]u8 = null;
    defer if (edited_rig) |r| gpa.free(r);
    if (orig_rig) |rig_bytes| {
        var cur = try gpa.dupe(u8, rig_bytes);
        errdefer gpa.free(cur);
        var rig_changed = false;

        if (manifest_mod.removeDepInSource(gpa, cur, dep_name)) |next| {
            gpa.free(cur);
            cur = next;
            rig_changed = true;
        } else |err| switch (err) {
            error.DependencyNotFound => {},
            else => return err,
        }
        if (manifest_mod.removeDevDepInSource(gpa, cur, dep_name)) |next| {
            gpa.free(cur);
            cur = next;
            rig_changed = true;
        } else |err| switch (err) {
            error.DependencyNotFound => {},
            else => return err,
        }
        if (zon.removeSectionEntry(gpa, cur, "patches", dep_name)) |next| {
            gpa.free(cur);
            cur = next;
            rig_changed = true;
        } else |err| switch (err) {
            error.DependencyNotFound => {},
            else => return err,
        }

        if (rig_changed) {
            edited_rig = cur;
        } else {
            gpa.free(cur);
        }
    }

    const fork_rel = try gpa.print(".zig-cache/rig/forks/{s}", .{dep_name});
    defer gpa.free(fork_rel);
    const has_fork = if (ctx.project_dir.openDir(io, fork_rel, .{})) |d| blk: {
        var dir = d;
        dir.close(io);
        break :blk true;
    } else |_| false;

    if (edited_build == null and edited_rig == null and !has_fork) {
        return error.DependencyNotFound;
    }

    if (edited_build) |b| try zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", b);
    if (edited_rig) |r| {
        try zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", r);
        if (ctx.project_dir.openFile(io, "rig.lock.zon", .{})) |f| {
            f.close(io);
            var sr = sync(ctx, .{ .offline = ctx.fetcher == null }) catch |err| {
                if (orig_build) |ob| zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", ob) catch {};
                if (orig_rig) |or_| zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", or_) catch {};
                return err;
            };
            defer sr.deinit(gpa);
            if (sr.conflict_explanation) |expl| {
                if (orig_build) |ob| zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", ob) catch {};
                if (orig_rig) |or_| zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", or_) catch {};
                return .{ .conflict_explanation = try gpa.dupe(u8, expl) };
            }
        } else |_| {}
    }

    if (has_fork) ctx.project_dir.deleteTree(io, fork_rel) catch {};
    return .{};
}

pub const UpdateEntry = struct {
    name: []u8,
    tag: []u8,
    hash: []u8,
};

pub const UpdateResult = struct {
    entries: []UpdateEntry = &.{},
    conflict_explanation: ?[]u8 = null,

    pub fn deinit(self: *UpdateResult, gpa: Allocator) void {
        freeUpdateEntries(gpa, self.entries);
        if (self.conflict_explanation) |e| gpa.free(e);
        self.* = undefined;
    }
};

pub fn freeUpdateEntries(gpa: Allocator, entries: []UpdateEntry) void {
    for (entries) |u| {
        gpa.free(u.name);
        gpa.free(u.tag);
        gpa.free(u.hash);
    }
    gpa.free(entries);
}

/// Unified `update` workflow:
/// - If `rig.zon` exists: snapshots lockfile hashes, delegates to `sync(.{ .upgrade = true })`,
///   and returns every package whose resolved hash was added or changed.
/// - Otherwise: probes hosted forges (GitHub/Codeberg/GitLab) with origin-scoped auth, checks
///   `minimum_zig_version` (cleaning up rejected candidate dirs), and edits `build.zig.zon`.
pub fn update(ctx: *const ProjectContext, target_pkg: ?[]const u8) !UpdateResult {
    const gpa = ctx.gpa;
    const io = ctx.io;

    if (try ctx.loadRigManifestOptional()) |rm_val| {
        var rm = rm_val;
        defer rm.deinit(gpa);

        var before_hashes: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var it = before_hashes.keyIterator();
            while (it.next()) |k| gpa.free(k.*);
            before_hashes.deinit(gpa);
        }
        var target_seen = if (target_pkg) |t| rm.findAnyDependency(t) != null else true;

        if (ctx.project_dir.readFileAlloc(io, "rig.lock.zon", gpa, .limited(10 * 1024 * 1024))) |old_bytes| {
            defer gpa.free(old_bytes);
            if (lock_mod.Lockfile.parse(gpa, old_bytes)) |old_lf_val| {
                var old_lf = old_lf_val;
                defer old_lf.deinit(gpa);
                for (old_lf.packages) |lp| {
                    if (target_pkg) |t| {
                        if (std.mem.eql(u8, lp.name, t)) target_seen = true;
                    }
                    const k = try gpa.dupe(u8, lp.zig_hash);
                    const gop = try before_hashes.getOrPut(gpa, k);
                    if (gop.found_existing) gpa.free(k);
                }
            } else |_| {}
        } else |_| {}

        if (!target_seen and rm.workspace.members.len == 0) {
            return error.DependencyNotFound;
        }

        var res = try sync(ctx, .{ .upgrade = true, .upgrade_pkg = target_pkg });
        defer res.deinit(gpa);
        if (res.conflict_explanation) |expl| {
            return .{ .conflict_explanation = try gpa.dupe(u8, expl) };
        }

        var updates: std.ArrayList(UpdateEntry) = .empty;
        errdefer {
            for (updates.items) |u| {
                gpa.free(u.name);
                gpa.free(u.tag);
                gpa.free(u.hash);
            }
            updates.deinit(gpa);
        }

        if (ctx.project_dir.readFileAlloc(io, "rig.lock.zon", gpa, .limited(10 * 1024 * 1024))) |new_bytes| {
            defer gpa.free(new_bytes);
            var new_lf = try lock_mod.Lockfile.parse(gpa, new_bytes);
            defer new_lf.deinit(gpa);
            for (new_lf.packages) |lp| {
                if (before_hashes.contains(lp.zig_hash)) continue;
                try updates.append(gpa, .{
                    .name = try gpa.dupe(u8, lp.name),
                    .tag = try gpa.dupe(u8, lp.version),
                    .hash = try gpa.dupe(u8, lp.zig_hash),
                });
            }
        } else |_| {}

        return .{ .entries = try updates.toOwnedSlice(gpa) };
    }

    var source = try ctx.project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024));
    defer gpa.free(source);
    var man = try zon.Manifest.parse(gpa, source);
    defer man.deinit(gpa);

    if (target_pkg) |t| {
        if (man.findDependency(t) == null) return error.DependencyNotFound;
    }

    var store = ctx.makeStore("zig-pkg");
    var updates: std.ArrayList(UpdateEntry) = .empty;
    errdefer {
        for (updates.items) |u| {
            gpa.free(u.name);
            gpa.free(u.tag);
            gpa.free(u.hash);
        }
        updates.deinit(gpa);
    }

    for (man.dependencies) |dep| {
        if (target_pkg) |t| if (!std.mem.eql(u8, dep.name, t)) continue;
        const url = switch (dep.source) {
            .remote => |r| r.url,
            .path => continue,
        };
        const repo = fetch_mod.parseHostedRepo(url) orelse continue;
        const f = ctx.fetcher orelse return error.FetcherRequired;
        const auth = ctx.resolveUrlAuth(url);
        const tags = try f.probeTags(repo, auth);
        defer {
            for (tags) |*t| t.deinit(gpa);
            gpa.free(tags);
        }
        if (tags.len == 0) continue;

        var idx: usize = tags.len;
        while (idx > 0) {
            idx -= 1;
            const cand = tags[idx];
            if (cand.version.pre != null) continue;
            if (repo.current_tag) |cur| if (isSameSemverTag(cur, cand.tag)) break;

            const new_url = try repo.archiveUrl(gpa, cand.tag);
            defer gpa.free(new_url);
            const dl_auth = ctx.resolveUrlAuth(new_url);
            var mat = store.ensurePackage(f, new_url, null, ctx.fetchOpts(&.{}, &.{}, dl_auth)) catch continue;
            defer mat.deinit(gpa);

            if (!isMaterializedZigCompatible(gpa, io, ctx.project_dir, mat.pkg_subpath, ctx.target_zig)) {
                if (!mat.from_cache) ctx.project_dir.deleteTree(io, mat.pkg_subpath) catch {};
                continue;
            }

            const edited = try zon.editDependency(gpa, source, dep.name, .{
                .url = new_url,
                .hash = mat.computed_hash.slice(),
            });
            gpa.free(source);
            source = edited;

            try updates.append(gpa, .{
                .name = try gpa.dupe(u8, dep.name),
                .tag = try gpa.dupe(u8, cand.tag),
                .hash = try gpa.dupe(u8, mat.computed_hash.slice()),
            });
            break;
        }
    }

    if (updates.items.len > 0) {
        try zon.atomicWriteFile(gpa, io, ctx.project_dir, "build.zig.zon", source);
    }
    return .{ .entries = try updates.toOwnedSlice(gpa) };
}

pub const OutdatedEntry = struct {
    name: []u8,
    current: []u8,
    latest: ?[]u8 = null,
    status: Status,
    detail: ?[]u8 = null,

    pub const Status = enum {
        up_to_date,
        update_available,
        no_tags,
        unsupported,
        probe_failed,
    };
};

pub fn freeOutdatedEntries(gpa: Allocator, entries: []OutdatedEntry) void {
    for (entries) |e| {
        gpa.free(e.name);
        gpa.free(e.current);
        if (e.latest) |l| gpa.free(l);
        if (e.detail) |d| gpa.free(d);
    }
    gpa.free(entries);
}

/// Checks each remote dependency in `build.zig.zon` against Sparse Index shards (ETag-cached)
/// or hosted forge / Git tags, normalizing `v`-prefixed tags and excluding prereleases by default.
pub fn checkOutdated(ctx: *const ProjectContext) ![]OutdatedEntry {
    const gpa = ctx.gpa;
    const io = ctx.io;

    const bytes = try ctx.project_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(10 * 1024 * 1024));
    defer gpa.free(bytes);
    var man = try zon.Manifest.parse(gpa, bytes);
    defer man.deinit(gpa);

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(gpa);

    ctx.project_dir.createDirPath(io, ".zig-cache/rig/index") catch {};
    var index_cache_dir_opt: ?Io.Dir = ctx.project_dir.openDir(io, ".zig-cache/rig/index", .{ .iterate = true }) catch null;
    defer if (index_cache_dir_opt) |*d| d.close(io);

    var out: std.ArrayList(OutdatedEntry) = .empty;
    errdefer {
        for (out.items) |e| {
            gpa.free(e.name);
            gpa.free(e.current);
            if (e.latest) |l| gpa.free(l);
            if (e.detail) |d| gpa.free(d);
        }
        out.deinit(gpa);
    }

    for (man.dependencies) |dep| {
        const url = switch (dep.source) {
            .remote => |r| r.url,
            .path => continue,
        };
        const current_ver: []const u8 = if (dep.source.remote.hash) |*h| h.version() else "unknown";
        const current_is_pre = if (semver.parseTagVersion(current_ver)) |cv| cv.pre != null else false;

        if (rm_opt) |rm| {
            if (rm.findAnyDependency(dep.name)) |spec| {
                const eff = manifest_mod.resolveWorkspaceInheritance(&rm, spec) catch spec;
                if (eff.source == .registry) {
                    if (rm.findRegistry(eff.source.registry.registry) orelse rm.findRegistry("default")) |reg| {
                        const auth = auth_mod.resolveRegistryAuth(reg, ctx.env, ctx.auth_store);
                        if (index_mod.fetchPackageShardCached(gpa, io, ctx.fetcher, index_cache_dir_opt, reg.name, reg.url, dep.name, auth, ctx.fetcher == null)) |shard_val| {
                            var shard = shard_val;
                            defer shard.deinit(gpa);
                            var latest_compat: ?solver_mod.Candidate = null;
                            for (shard.candidates) |c| {
                                if (c.yanked) continue;
                                if (!current_is_pre and c.version.pre != null) continue;
                                if (c.zig_version) |zv| {
                                    const r = semver.Range.parse(gpa, zv) catch continue;
                                    defer r.deinit(gpa);
                                    if (!r.matchesIncludingPrerelease(ctx.target_zig)) continue;
                                }
                                if (latest_compat == null or semver.compare(c.version, latest_compat.?.version) == .gt) {
                                    latest_compat = c;
                                }
                            }
                            if (latest_compat) |lc| {
                                const status: OutdatedEntry.Status = if (isSameSemverTag(current_ver, lc.version_raw)) .up_to_date else .update_available;
                                try out.append(gpa, .{
                                    .name = try gpa.dupe(u8, dep.name),
                                    .current = try gpa.dupe(u8, current_ver),
                                    .latest = try gpa.dupe(u8, lc.version_raw),
                                    .status = status,
                                });
                                continue;
                            }
                        } else |_| {}
                    }
                }
            }
        }

        if (fetch_mod.parseHostedRepo(url)) |repo| {
            const current_tag = repo.current_tag orelse current_ver;
            const f = ctx.fetcher orelse return error.FetcherRequired;
            const auth = ctx.resolveUrlAuth(url);
            const tags = f.probeTags(repo, auth) catch |err| {
                try out.append(gpa, .{
                    .name = try gpa.dupe(u8, dep.name),
                    .current = try gpa.dupe(u8, current_tag),
                    .status = .probe_failed,
                    .detail = try gpa.dupe(u8, @errorName(err)),
                });
                continue;
            };
            defer {
                for (tags) |*t| t.deinit(gpa);
                gpa.free(tags);
            }
            if (selectLatestTag(tags, current_is_pre)) |latest| {
                const status: OutdatedEntry.Status = if (isSameSemverTag(current_tag, latest.tag)) .up_to_date else .update_available;
                try out.append(gpa, .{
                    .name = try gpa.dupe(u8, dep.name),
                    .current = try gpa.dupe(u8, current_tag),
                    .latest = try gpa.dupe(u8, latest.tag),
                    .status = status,
                });
            } else {
                try out.append(gpa, .{
                    .name = try gpa.dupe(u8, dep.name),
                    .current = try gpa.dupe(u8, current_tag),
                    .status = .no_tags,
                });
            }
        } else if (std.mem.startsWith(u8, url, "git+")) {
            const tags = fetch_mod.probeGitTags(gpa, io, url) catch |err| {
                try out.append(gpa, .{
                    .name = try gpa.dupe(u8, dep.name),
                    .current = try gpa.dupe(u8, current_ver),
                    .status = .probe_failed,
                    .detail = try gpa.dupe(u8, @errorName(err)),
                });
                continue;
            };
            defer {
                for (tags) |*t| t.deinit(gpa);
                gpa.free(tags);
            }
            if (selectLatestTag(tags, current_is_pre)) |latest| {
                const status: OutdatedEntry.Status = if (isSameSemverTag(current_ver, latest.tag)) .up_to_date else .update_available;
                try out.append(gpa, .{
                    .name = try gpa.dupe(u8, dep.name),
                    .current = try gpa.dupe(u8, current_ver),
                    .latest = try gpa.dupe(u8, latest.tag),
                    .status = status,
                });
            } else {
                try out.append(gpa, .{
                    .name = try gpa.dupe(u8, dep.name),
                    .current = try gpa.dupe(u8, current_ver),
                    .status = .no_tags,
                });
            }
        } else {
            try out.append(gpa, .{
                .name = try gpa.dupe(u8, dep.name),
                .current = try gpa.dupe(u8, current_ver),
                .status = .unsupported,
                .detail = try gpa.dupe(u8, url),
            });
        }
    }

    return out.toOwnedSlice(gpa);
}

fn selectLatestTag(tags: []const fetch_mod.TagCandidate, allow_pre: bool) ?fetch_mod.TagCandidate {
    var idx = tags.len;
    while (idx > 0) {
        idx -= 1;
        if (!allow_pre and tags[idx].version.pre != null) continue;
        return tags[idx];
    }
    return null;
}

fn isSameSemverTag(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    const va = semver.parseTagVersion(a) orelse return false;
    const vb = semver.parseTagVersion(b) orelse return false;
    return semver.compare(va, vb) == .eq;
}

pub const ProjectVendorOptions = struct {
    out_dir_override: ?[]const u8 = null,
    include_lazy: bool = false,
    offline: bool = false,
    standalone: bool = false,
};

pub const VendorSummary = struct {
    count: usize,
    out_dir: []u8,
    standalone: bool,

    pub fn deinit(self: *VendorSummary, gpa: Allocator) void {
        gpa.free(self.out_dir);
        self.* = undefined;
    }
};

/// Materializes all transitive dependencies across project root and workspace members.
pub fn vendorProject(ctx: *const ProjectContext, opts: ProjectVendorOptions) !VendorSummary {
    const gpa = ctx.gpa;
    const io = ctx.io;

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(gpa);

    const vendor_dir = if (rm_opt) |rm| rm.vendor.dir else "zig-pkg";
    const out_dir = opts.out_dir_override orelse if (opts.standalone) "zig-pkg-standalone" else vendor_dir;
    const proxies: []const []const u8 = if (rm_opt) |rm| rm.proxies else &.{};
    const include_lazy = opts.include_lazy or (if (rm_opt) |rm| rm.vendor.include_lazy else false);

    var store = ctx.makeStore(if (opts.standalone) vendor_dir else out_dir);
    var roots: std.ArrayList([]const u8) = .empty;
    defer roots.deinit(gpa);
    if (ctx.project_dir.openFile(io, "build.zig.zon", .{})) |f| {
        f.close(io);
        try roots.append(gpa, ".");
    } else |_| {}

    var ws_opt: ?workspace_mod.Workspace = if (rm_opt) |*rm|
        if (rm.workspace.members.len > 0) try workspace_mod.Workspace.discover(gpa, io, ctx.project_dir, rm) else null
    else
        null;
    defer if (ws_opt) |*ws| ws.deinit(gpa);
    if (ws_opt) |ws| {
        for (ws.members) |m| try roots.append(gpa, m.rel_path);
    }

    const fetched = try store.vendorRoots(roots.items, ctx.fetcher, .{
        .include_lazy = include_lazy,
        .offline = opts.offline,
        .fetch_opts = ctx.fetchOpts(proxies, &.{}, .none),
    });

    const out_dir_copy = try gpa.dupe(u8, out_dir);
    errdefer gpa.free(out_dir_copy);

    if (opts.standalone) {
        const count = try store.vendorStandalone(out_dir, "build.zig.zon");
        return .{ .count = count, .out_dir = out_dir_copy, .standalone = true };
    }
    return .{ .count = fetched, .out_dir = out_dir_copy, .standalone = false };
}

pub const ProjectAuditOptions = struct {
    osv_bytes: ?[]const u8 = null,
    allowed_licenses: []const []const u8 = &.{},
    check_build_zig: bool = false,
};

pub const ProjectAuditFinding = struct {
    kind: []const u8,
    package_name: []const u8,
    version: []const u8,
    detail: []const u8,
};

pub const ProjectAuditReport = struct {
    findings: []const ProjectAuditFinding,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *ProjectAuditReport, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

/// Combines lockfile audit (OSV 1.x, yanked, SPDX licenses), on-disk patch SHA-256 verification,
/// and optional static `build.zig` host-command inspection (checking active forks first).
pub fn auditProject(ctx: *const ProjectContext, opts: ProjectAuditOptions) !ProjectAuditReport {
    const gpa = ctx.gpa;
    const io = ctx.io;

    const lock_bytes = try ctx.project_dir.readFileAlloc(io, "rig.lock.zon", gpa, .limited(10 * 1024 * 1024));
    defer gpa.free(lock_bytes);
    var lf = try lock_mod.Lockfile.parse(gpa, lock_bytes);
    defer lf.deinit(gpa);

    var parsed_adv: ?audit_mod.ParsedAdvisories = null;
    defer if (parsed_adv) |*pa| pa.deinit(gpa);
    if (opts.osv_bytes) |adv_bytes| {
        parsed_adv = try audit_mod.parseAdvisoriesJson(gpa, adv_bytes);
    }

    var lock_rep = try audit_mod.auditLockfile(gpa, &lf, .{
        .advisories = if (parsed_adv) |pa| pa.items else &.{},
        .allowed_licenses = opts.allowed_licenses,
    });
    defer lock_rep.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var findings: std.ArrayList(ProjectAuditFinding) = .empty;
    for (lock_rep.findings) |f| {
        try findings.append(arena, .{
            .kind = @tagName(f.kind),
            .package_name = try arena.dupe(u8, f.package_name),
            .version = try arena.dupe(u8, f.version),
            .detail = try arena.dupe(u8, f.detail),
        });
    }

    for (lf.packages) |pkg| {
        if (pkg.patch) |pt| {
            const pb = ctx.project_dir.readFileAlloc(io, pt.path, gpa, .limited(4 * 1024 * 1024)) catch {
                try findings.append(arena, .{
                    .kind = "patch_missing",
                    .package_name = try arena.dupe(u8, pkg.name),
                    .version = try arena.dupe(u8, pkg.version),
                    .detail = try arena.print("patch file '{s}' missing", .{pt.path}),
                });
                continue;
            };
            defer gpa.free(pb);
            const actual = patch_mod.patchSha256Hex(pb);
            if (!std.mem.eql(u8, &actual, pt.sha256)) {
                try findings.append(arena, .{
                    .kind = "patch_tampered",
                    .package_name = try arena.dupe(u8, pkg.name),
                    .version = try arena.dupe(u8, pkg.version),
                    .detail = try arena.print("'{s}' sha256 mismatch", .{pt.path}),
                });
            }
        }
    }

    if (opts.check_build_zig) {
        var rm_opt = try ctx.loadRigManifestOptional();
        defer if (rm_opt) |*rm| rm.deinit(gpa);
        const vendor_dir = if (rm_opt) |rm| rm.vendor.dir else "zig-pkg";
        for (lf.packages) |pkg| {
            if (pkg.source != .remote) continue;
            const bsrc_opt = readPackageBuildZig(gpa, io, ctx.project_dir, vendor_dir, pkg.name, pkg.zig_hash) catch |err| {
                try findings.append(arena, .{
                    .kind = "build_zig_unreadable",
                    .package_name = try arena.dupe(u8, pkg.name),
                    .version = try arena.dupe(u8, pkg.version),
                    .detail = try arena.print("failed to read build.zig ({s})", .{@errorName(err)}),
                });
                continue;
            };
            const bsrc = bsrc_opt orelse continue;
            defer gpa.free(bsrc);
            var brep = inspect_mod.analyzeBuildZig(gpa, bsrc) catch |err| switch (err) {
                error.InvalidSyntax => {
                    try findings.append(arena, .{
                        .kind = "build_zig_invalid_syntax",
                        .package_name = try arena.dupe(u8, pkg.name),
                        .version = try arena.dupe(u8, pkg.version),
                        .detail = "build.zig failed Zig syntax parse",
                    });
                    continue;
                },
                else => return err,
            };
            defer brep.deinit(gpa);
            for (brep.risks) |r| {
                try findings.append(arena, .{
                    .kind = "build_zig_risk",
                    .package_name = try arena.dupe(u8, pkg.name),
                    .version = try arena.dupe(u8, pkg.version),
                    .detail = try arena.print("{s} at line {d}", .{ r.kind, r.line }),
                });
            }
        }
    }

    return .{
        .findings = try findings.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

/// Reads the active `build.zig` for a remote package, preferring a materialized fork if present.
/// Returns `null` if the package has no `build.zig`.
fn readPackageBuildZig(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    vendor_dir: []const u8,
    pkg_name: []const u8,
    zig_hash: []const u8,
) !?[]u8 {
    if (patch_mod.isSafeForkName(pkg_name)) {
        const fork_path = try gpa.print(".zig-cache/rig/forks/{s}/build.zig", .{pkg_name});
        defer gpa.free(fork_path);
        if (project_dir.readFileAlloc(io, fork_path, gpa, .limited(4 * 1024 * 1024))) |bytes| {
            return bytes;
        } else |err| switch (err) {
            error.FileNotFound, error.NotDir => {},
            else => return err,
        }
    }
    const vendor_path = try gpa.print("{s}/{s}/build.zig", .{ vendor_dir, zig_hash });
    defer gpa.free(vendor_path);
    return project_dir.readFileAlloc(io, vendor_path, gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => null,
        else => return err,
    };
}

/// Generates `patches/<pkg>.patch` from `.zig-cache/rig/forks/<pkg>` and auto-registers it in `rig.zon`.
pub fn patchCommit(ctx: *const ProjectContext, pkg_name: []const u8) !?struct { path: []u8, sha256: [64]u8 } {
    const gpa = ctx.gpa;
    const io = ctx.io;

    if (!patch_mod.isSafeForkName(pkg_name)) return error.InvalidPackageName;

    var rig_man_opt = try ctx.loadRigManifestOptional();
    defer if (rig_man_opt) |*rm| rm.deinit(gpa);
    const vendor_dir = if (rig_man_opt) |rm| rm.vendor.dir else "zig-pkg";

    const pkg_hash = (try findPackageHashInProject(ctx, pkg_name, vendor_dir)) orelse return error.DependencyNotFound;
    defer gpa.free(pkg_hash);

    const orig_rel = try gpa.print("{s}/{s}", .{ vendor_dir, pkg_hash });
    defer gpa.free(orig_rel);
    const fork_rel = try gpa.print(".zig-cache/rig/forks/{s}", .{pkg_name});
    defer gpa.free(fork_rel);

    var orig_dir = try ctx.project_dir.openDir(io, orig_rel, .{ .iterate = true });
    defer orig_dir.close(io);
    var fork_dir = try ctx.project_dir.openDir(io, fork_rel, .{ .iterate = true });
    defer fork_dir.close(io);

    const diff = try patch_mod.diffDirectories(gpa, io, orig_dir, fork_dir);
    defer gpa.free(diff);
    if (diff.len == 0) return null;

    const patch_path = try gpa.print("patches/{s}.patch", .{pkg_name});
    errdefer gpa.free(patch_path);
    try zon.atomicWriteFile(gpa, io, ctx.project_dir, patch_path, diff);

    if (ctx.project_dir.readFileAlloc(io, "rig.zon", gpa, .limited(4 * 1024 * 1024))) |rig_src| {
        defer gpa.free(rig_src);
        const edited = try manifest_mod.upsertPatchInSource(gpa, rig_src, pkg_name, patch_path);
        defer gpa.free(edited);
        try zon.atomicWriteFile(gpa, io, ctx.project_dir, "rig.zon", edited);
    } else |_| {}

    return .{ .path = patch_path, .sha256 = patch_mod.patchSha256Hex(diff) };
}

/// Generates a Sparse Index shard ZON document from a local package directory + archive URL.
/// If `rig.zon` exists in `pkg_dir`, emits registry `.deps` from `.dependencies` only
/// (excluding `.dev_dependencies`) and propagates `.zig_version` (falling back to `>=<minimum_zig_version>`).
pub fn generateIndexShardForDir(
    gpa: Allocator,
    io: Io,
    pkg_dir: Io.Dir,
    archive_url: []const u8,
    description: []const u8,
    license: ?[]const u8,
) ![]u8 {
    const man_bytes = try pkg_dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(4 * 1024 * 1024));
    defer gpa.free(man_bytes);
    var man = try zon.Manifest.parse(gpa, man_bytes);
    defer man.deinit(gpa);

    var rm_opt: ?manifest_mod.RigManifest = blk: {
        const rb = pkg_dir.readFileAlloc(io, "rig.zon", gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => break :blk null,
            else => return err,
        };
        defer gpa.free(rb);
        break :blk try manifest_mod.RigManifest.parse(gpa, rb);
    };
    defer if (rm_opt) |*rm| rm.deinit(gpa);

    var dep_reqs: std.ArrayList(solver_mod.DepRequirement) = .empty;
    defer dep_reqs.deinit(gpa);
    var effective_desc: []const u8 = description;
    var effective_license: ?[]const u8 = license;
    var effective_zig_version: ?[]const u8 = null;
    var derived_zig_owned: ?[]u8 = null;
    defer if (derived_zig_owned) |s| gpa.free(s);

    if (rm_opt) |rm| {
        try workspace_mod.verifyColdIdentity(rm.name, rm.fingerprint, &man);
        if (effective_desc.len == 0) {
            if (rm.description) |d| effective_desc = d;
        }
        if (effective_license == null) effective_license = rm.license;
        if (try manifest_mod.resolveZigVersion(&rm, &rm)) |zv| {
            const parsed = semver.Range.parse(gpa, zv) catch return error.InvalidField;
            parsed.deinit(gpa);
            effective_zig_version = zv;
        }
        for (rm.dependencies) |d| {
            const eff = manifest_mod.resolveWorkspaceInheritance(&rm, d) catch d;
            if (eff.source == .registry) {
                try dep_reqs.append(gpa, .{
                    .name = eff.name,
                    .range = eff.source.registry.version,
                    .registry = eff.source.registry.registry,
                    .lazy = eff.lazy,
                    .fingerprint = eff.fingerprint,
                });
            }
        }
    }

    if (effective_zig_version == null) {
        if (man.minimum_zig_version_raw) |mzv| {
            derived_zig_owned = try gpa.print(">={s}", .{mzv});
            effective_zig_version = derived_zig_owned.?;
        }
    }

    const computed = try archive_mod.computePackageDirHash(gpa, io, pkg_dir);
    const cand: solver_mod.Candidate = .{
        .name = man.name,
        .version = man.version,
        .version_raw = man.version_raw,
        .fingerprint = man.fingerprint,
        .zig_hash = computed.slice(),
        .zig_version = effective_zig_version,
        .license = effective_license,
        .url = archive_url,
        .deps = dep_reqs.items,
    };
    return index_mod.generateShardZon(gpa, man.name, effective_desc, &.{cand});
}

/// Finds the content hash of `pkg_name` across root `build.zig.zon` and all workspace member graphs.
pub fn findPackageHashInProject(ctx: *const ProjectContext, pkg_name: []const u8, vendor_dir: []const u8) !?[]u8 {
    if (!patch_mod.isSafeForkName(pkg_name)) return error.InvalidPackageName;

    var store = ctx.makeStore(vendor_dir);
    var manifests: std.ArrayList([]u8) = .empty;
    defer {
        for (manifests.items) |m| ctx.gpa.free(m);
        manifests.deinit(ctx.gpa);
    }

    var rm_opt = try ctx.loadRigManifestOptional();
    defer if (rm_opt) |*rm| rm.deinit(ctx.gpa);

    if (rm_opt) |*rm| {
        if (rm.workspace.members.len > 0) {
            var ws = try workspace_mod.Workspace.discover(ctx.gpa, ctx.io, ctx.project_dir, rm);
            defer ws.deinit(ctx.gpa);
            const all = try ws.allManifestPaths(ctx.gpa, ctx.io, ctx.project_dir);
            defer ctx.gpa.free(all);
            try manifests.appendSlice(ctx.gpa, all);
        }
    }
    if (manifests.items.len == 0) {
        try manifests.append(ctx.gpa, try ctx.gpa.dupe(u8, "build.zig.zon"));
    }

    for (manifests.items) |mpath| {
        var g = store.loadGraph(mpath) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer g.deinit(ctx.gpa);

        for (g.nodes[1..]) |*node| {
            if (std.mem.eql(u8, node.name, pkg_name)) {
                if (node.packageHash()) |ph| return try ctx.gpa.dupe(u8, ph.slice());
            }
        }
        for (g.nodes) |node| {
            for (node.edges) |e| {
                if (std.mem.eql(u8, e.dep_name, pkg_name)) {
                    switch (e.source) {
                        .remote => |*r| if (r.hashSlice()) |rh| return try ctx.gpa.dupe(u8, rh),
                        .path => return error.CannotPatchLocalPath,
                    }
                }
            }
        }
    }
    return null;
}

fn isMaterializedZigCompatible(
    gpa: Allocator,
    io: Io,
    project_dir: Io.Dir,
    pkg_subpath: []const u8,
    target_zig: semver.Version,
) bool {
    const rig_path = std.fs.path.join(gpa, &.{ pkg_subpath, "rig.zon" }) catch null;
    defer if (rig_path) |p| gpa.free(p);
    if (rig_path) |rp| {
        if (project_dir.readFileAlloc(io, rp, gpa, .limited(1024 * 1024))) |rig_bytes| {
            defer gpa.free(rig_bytes);
            if (manifest_mod.RigManifest.parse(gpa, rig_bytes)) |rm_val| {
                var rm = rm_val;
                defer rm.deinit(gpa);
                if (manifest_mod.resolveZigVersion(&rm, &rm) catch null) |zv| {
                    if (semver.Range.parse(gpa, zv)) |r| {
                        defer r.deinit(gpa);
                        return r.matchesIncludingPrerelease(target_zig);
                    } else |_| {}
                }
            } else |_| {}
        } else |_| {}
    }

    const man_path = std.fs.path.join(gpa, &.{ pkg_subpath, "build.zig.zon" }) catch return true;
    defer gpa.free(man_path);
    const bytes = project_dir.readFileAlloc(io, man_path, gpa, .limited(4 * 1024 * 1024)) catch return true;
    defer gpa.free(bytes);
    var man = zon.Manifest.parse(gpa, bytes) catch return true;
    defer man.deinit(gpa);
    if (man.minimum_zig_version) |min_v| {
        return semver.compare(target_zig, min_v) != .lt;
    }
    return true;
}

fn buildWiringSnippetForDep(ctx: *const ProjectContext, dep_name: []const u8, vendor_dir: []const u8) !?[]u8 {
    const pkg_hash = (findPackageHashInProject(ctx, dep_name, vendor_dir) catch null) orelse return null;
    defer ctx.gpa.free(pkg_hash);
    const pkg_dir = try ctx.gpa.print("{s}/{s}", .{ vendor_dir, pkg_hash });
    defer ctx.gpa.free(pkg_dir);
    return buildWiringSnippetAtDir(ctx, pkg_dir, dep_name);
}

fn buildWiringSnippetAtDir(ctx: *const ProjectContext, pkg_dir: []const u8, dep_name: []const u8) !?[]u8 {
    const pkg_build_path = try std.fs.path.join(ctx.gpa, &.{ pkg_dir, "build.zig" });
    defer ctx.gpa.free(pkg_build_path);
    const bsrc = ctx.project_dir.readFileAlloc(ctx.io, pkg_build_path, ctx.gpa, .limited(4 * 1024 * 1024)) catch return null;
    defer ctx.gpa.free(bsrc);
    var rep = inspect_mod.analyzeBuildZig(ctx.gpa, bsrc) catch return null;
    defer rep.deinit(ctx.gpa);
    return try rep.formatWiringSnippet(ctx.gpa, dep_name);
}

test "ops end-to-end: sync dev_dependencies, frozen zero-mutation, patch-commit, audit, and remove" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const zio = @import("zio");
    const kite = @import("kite");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const fp_a: hash_mod.Fingerprint = .{ .id = 0x55667788, .checksum = std.hash.Crc32.hash("dep_a") };
    const dep_zon = try gpa.print(
        \\.{{ .name = .dep_a, .version = "1.0.0", .fingerprint = 0x{x}, .paths = .{{ "build.zig", "build.zig.zon", "src" }} }}
        \\
    , .{fp_a.int()});
    defer gpa.free(dep_zon);

    try tmp.dir.createDirPath(io, "pkg_src/dep_a/src");
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg_src/dep_a/build.zig.zon", .data = dep_zon });
    try tmp.dir.writeFile(io, .{
        .sub_path = "pkg_src/dep_a/rig.zon",
        .data = ".{ .schema = 1, .zig_version = \"~0.17.0\", .dev_dependencies = .{ .test_only = \"^1.0.0\" } }\n",
    });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg_src/dep_a/build.zig", .data = "pub fn build(b: *@import(\"std\").Build) void { _ = b.addModule(\"dep_a\", .{ .root_source_file = b.path(\"src/lib.zig\") }); }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg_src/dep_a/src/lib.zig", .data = "pub const val = 1;\n" });

    var dep_src_dir = try tmp.dir.openDir(io, "pkg_src/dep_a", .{ .iterate = true });
    defer dep_src_dir.close(io);
    const dep_hash = try archive_mod.computePackageDirHash(gpa, io, dep_src_dir);

    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);
    const tgz_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "dep_a.tar.gz" });
    defer gpa.free(tgz_abs);
    const pkg_src_abs = try std.fs.path.join(gpa, &.{ tmp_abs, "pkg_src" });
    defer gpa.free(pkg_src_abs);

    const tar_res = std.process.run(gpa, io, .{
        .argv = &.{ "env", "COPYFILE_DISABLE=1", "tar", "-czf", tgz_abs, "-C", pkg_src_abs, "dep_a" },
    }) catch return error.SkipZigTest;
    defer gpa.free(tar_res.stdout);
    defer gpa.free(tar_res.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, tar_res.term);
    const tgz_bytes = try tmp.dir.readFileAlloc(io, "dep_a.tar.gz", gpa, .limited(1024 * 1024));
    defer gpa.free(tgz_bytes);

    // `generateIndexShardForDir` excludes `dev_dependencies` and emits `.zig_version`.
    const shard_zon = try generateIndexShardForDir(gpa, io, dep_src_dir, "https://mock.example/dep_a-1.0.0.tar.gz", "Demo A", "MIT");
    defer gpa.free(shard_zon);
    try std.testing.expect(std.mem.find(u8, shard_zon, "test_only") == null);
    try std.testing.expect(std.mem.find(u8, shard_zon, ".zig_version = \"~0.17.0\"") != null);

    const shard_rel = try index_mod.shardPath(gpa, "dep_a");
    defer gpa.free(shard_rel);
    const index_shard_path = try std.fs.path.join(gpa, &.{ "index", shard_rel });
    defer gpa.free(index_shard_path);
    try zon.atomicWriteFile(gpa, io, tmp.dir, index_shard_path, shard_zon);

    try tmp.dir.createDirPath(io, "proj");
    try tmp.dir.writeFile(io, .{
        .sub_path = "proj/build.zig.zon",
        .data = ".{\n    .name = .proj,\n    .version = \"0.1.0\",\n    .paths = .{ \"src\" },\n}\n",
    });

    const index_url = try gpa.print("file://{s}/index", .{tmp_abs});
    defer gpa.free(index_url);
    const rig_src = try gpa.print(
        \\.{{
        \\    // keep user comment
        \\    .schema = 1,
        \\    .zig_version = ">=0.17.0",
        \\    .registries = .{{ .default = "{s}" }},
        \\    .dev_dependencies = .{{
        \\        .dep_a = "^1.0.0",
        \\    }},
        \\}}
        \\
    , .{index_url});
    defer gpa.free(rig_src);
    try tmp.dir.writeFile(io, .{ .sub_path = "proj/rig.zon", .data = rig_src });

    var proj_dir = try tmp.dir.openDir(io, "proj", .{ .iterate = true });
    defer proj_dir.close(io);

    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();
    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{ .status = .ok, .body = tgz_bytes });
    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    const ctx: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = proj_dir,
        .target_zig = try semver.Version.parse("0.17.1"),
        .fetcher = &fetcher,
    };

    try std.testing.expectError(error.ManifestAlreadyExists, initManifest(&ctx, false));
    try std.testing.expectError(error.InvalidPackageName, removeDependency(&ctx, "../escape"));
    try std.testing.expectError(error.DependencyNotFound, removeDependency(&ctx, "nonexistent"));

    var sr = try sync(&ctx, .{});
    defer sr.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), sr.package_count);

    const lock_bytes = try proj_dir.readFileAlloc(io, "rig.lock.zon", gpa, .limited(64 * 1024));
    defer gpa.free(lock_bytes);
    try std.testing.expect(std.mem.find(u8, lock_bytes, ".dev = true,") != null);

    var sr_frozen = try sync(&ctx, .{ .frozen = true, .offline = true });
    defer sr_frozen.deinit(gpa);

    // Patch workflow + frozen zero-mutation on drift.
    const fork_rel = try patch_mod.checkoutFork(gpa, io, proj_dir, "zig-pkg", dep_hash.slice(), "dep_a", null);
    defer gpa.free(fork_rel);
    const edited_lib = try gpa.print("{s}/src/lib.zig", .{fork_rel});
    defer gpa.free(edited_lib);
    try proj_dir.writeFile(io, .{ .sub_path = edited_lib, .data = "pub const val = 42;\n" });

    const commit_res = (try patchCommit(&ctx, "dep_a")).?;
    defer gpa.free(commit_res.path);

    try proj_dir.deleteTree(io, fork_rel);
    try std.testing.expectError(error.LockfileOutOfDate, sync(&ctx, .{ .frozen = true, .offline = true }));
    try std.testing.expectError(error.FileNotFound, proj_dir.openDir(io, fork_rel, .{}));

    var sr2 = try sync(&ctx, .{ .offline = true });
    defer sr2.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), sr2.fork_count);

    // Audit checks patch integrity and inspects materialized fork `build.zig`.
    var audit_ok = try auditProject(&ctx, .{ .check_build_zig = true });
    defer audit_ok.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 0), audit_ok.findings.len);

    // Syntax error in fork `build.zig` is surfaced instead of silently skipped.
    const fork_build = try gpa.print("{s}/build.zig", .{fork_rel});
    defer gpa.free(fork_build);
    try proj_dir.writeFile(io, .{ .sub_path = fork_build, .data = "pub fn build( {{{ broken" });
    var audit_syn = try auditProject(&ctx, .{ .check_build_zig = true });
    defer audit_syn.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), audit_syn.findings.len);
    try std.testing.expectEqualStrings("build_zig_invalid_syntax", audit_syn.findings[0].kind);

    try proj_dir.writeFile(io, .{ .sub_path = commit_res.path, .data = "tampered\n" });
    var audit_bad = try auditProject(&ctx, .{});
    defer audit_bad.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), audit_bad.findings.len);
    try std.testing.expectEqualStrings("patch_tampered", audit_bad.findings[0].kind);

    var rm_res = try removeDependency(&ctx, "dep_a");
    defer rm_res.deinit(gpa);
    const rig_after_rm = try proj_dir.readFileAlloc(io, "rig.zon", gpa, .limited(4096));
    defer gpa.free(rig_after_rm);
    try std.testing.expect(std.mem.find(u8, rig_after_rm, "// keep user comment") != null);
    try std.testing.expect(std.mem.find(u8, rig_after_rm, ".dep_a") == null);
    try std.testing.expectError(error.FileNotFound, proj_dir.openDir(io, ".zig-cache/rig/forks/dep_a", .{}));

    try mock.expectDrained();
}

test "addDependency rolls back rig.zon on failure and checkOutdated reports available updates" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const orig_rig = ".{\n    .schema = 1,\n    .dependencies = .{},\n}\n";
    try tmp.dir.writeFile(io, .{ .sub_path = "rig.zon", .data = orig_rig });
    const ctx_basic: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = tmp.dir,
        .target_zig = try semver.Version.parse("0.17.1"),
    };
    try std.testing.expectError(error.MissingRegistry, addDependency(&ctx_basic, .{
        .name = "ghost",
        .source = .{ .registry = .{ .version = "^1.0.0" } },
    }));
    const after_rig = try tmp.dir.readFileAlloc(io, "rig.zon", gpa, .limited(1024));
    defer gpa.free(after_rig);
    try std.testing.expectEqualStrings(orig_rig, after_rig);

    // `checkOutdated` against a local `file://` sparse index shard.
    const tmp_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_abs);
    const shard_rel = try index_mod.shardPath(gpa, "foo");
    defer gpa.free(shard_rel);
    const shard_path = try std.fs.path.join(gpa, &.{ "idx", shard_rel });
    defer gpa.free(shard_path);
    try zon.atomicWriteFile(gpa, io, tmp.dir, shard_path,
        \\.{
        \\    .name = .foo,
        \\    .versions = .{
        \\        .{ .version = "1.0.0", .zig_hash = "foo-1.0.0-00000000000000000000000000000000000000000000", .url = "https://ex/1.0.0.tar.gz" },
        \\        .{ .version = "1.2.0", .zig_hash = "foo-1.2.0-11111111111111111111111111111111111111111111", .url = "https://ex/1.2.0.tar.gz" },
        \\        .{ .version = "2.0.0", .zig_hash = "foo-2.0.0-22222222222222222222222222222222222222222222", .url = "https://ex/2.0.0.tar.gz", .zig_version = ">=0.18.0" },
        \\    },
        \\}
    );

    const rig_outdated = try gpa.print(
        \\.{{
        \\    .schema = 1,
        \\    .registries = .{{ .default = "file://{s}/idx" }},
        \\    .dependencies = .{{ .foo = "^1.0.0" }},
        \\}}
    , .{tmp_abs});
    defer gpa.free(rig_outdated);
    try tmp.dir.writeFile(io, .{ .sub_path = "rig.zon", .data = rig_outdated });
    try tmp.dir.writeFile(io, .{
        .sub_path = "build.zig.zon",
        .data =
        \\.{
        \\    .name = .app,
        \\    .version = "0.1.0",
        \\    .paths = .{ "" },
        \\    .dependencies = .{
        \\        .foo = .{ .url = "https://ex/1.0.0.tar.gz", .hash = "foo-1.0.0-00000000000000000000000000000000000000000000" },
        \\    },
        \\}
        ,
    });

    const entries = try checkOutdated(&ctx_basic);
    defer freeOutdatedEntries(gpa, entries);
    try std.testing.expectEqual(@as(usize, 1), entries.len);
    try std.testing.expectEqualStrings("foo", entries[0].name);
    try std.testing.expectEqual(OutdatedEntry.Status.update_available, entries[0].status);
    // 2.0.0 requires Zig 0.18.0, so 1.2.0 is the latest compatible version for Zig 0.17.1.
    try std.testing.expectEqualStrings("1.2.0", entries[0].latest.?);

    try std.testing.expect(isSameSemverTag("0.20.1", "v0.20.1"));
    try std.testing.expect(!isSameSemverTag("0.20.0", "v0.20.1"));
}

test "rig.zon metadata syncs hot fields, enforces cold identity, bootstraps build.zig.zon, and feeds index-gen" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const fp: hash_mod.Fingerprint = .{ .id = 0x11223344, .checksum = std.hash.Crc32.hash("superset") };
    const rig_v1 = try gpa.print(
        \\.{{
        \\    .schema = 1,
        \\    .name = .superset,
        \\    .version = "0.1.0",
        \\    .fingerprint = 0x{x},
        \\    .zig_version = ">=0.17.0 <0.18.0",
        \\    .paths = .{{ "build.zig", "build.zig.zon", "src" }},
        \\    .description = "Self-contained discovery package",
        \\    .license = "MIT",
        \\    .keywords = .{{ "zig", "pkg" }},
        \\}}
        \\
    , .{fp.int()});
    defer gpa.free(rig_v1);

    try tmp.dir.createDirPath(io, "src");
    try tmp.dir.writeFile(io, .{ .sub_path = "build.zig", .data = "pub fn build(_: *@import(\"std\").Build) void {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src/lib.zig", .data = "pub const x = 1;\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "rig.zon", .data = rig_v1 });

    const ctx: ProjectContext = .{
        .gpa = gpa,
        .io = io,
        .project_dir = tmp.dir,
        .target_zig = try semver.Version.parse("0.17.1"),
    };

    var s1 = try sync(&ctx, .{ .offline = true });
    defer s1.deinit(gpa);
    const b1 = try tmp.dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(4096));
    defer gpa.free(b1);
    var bm1 = try zon.Manifest.parse(gpa, b1);
    defer bm1.deinit(gpa);
    try std.testing.expectEqualStrings("superset", bm1.name);
    try std.testing.expectEqualStrings("0.1.0", bm1.version_raw);
    try std.testing.expectEqualStrings("0.17.0", bm1.minimum_zig_version_raw.?);
    try std.testing.expectEqual(fp.int(), bm1.fingerprint.?.int());

    const shard = try generateIndexShardForDir(gpa, io, tmp.dir, "https://example.com/s.tar.gz", "", null);
    defer gpa.free(shard);
    try std.testing.expect(std.mem.find(u8, shard, "Self-contained discovery package") != null);
    try std.testing.expect(std.mem.find(u8, shard, ".license = \"MIT\"") != null);
    try std.testing.expect(std.mem.find(u8, shard, ".zig_version = \">=0.17.0 <0.18.0\"") != null);

    // Hot field update fails `--frozen` without modifying `build.zig.zon`, then syncs cleanly.
    const rig_v2 = try gpa.print(
        \\.{{
        \\    .schema = 1,
        \\    .name = .superset,
        \\    .version = "0.2.0",
        \\    .fingerprint = 0x{x},
        \\    .zig_version = "~0.17.1",
        \\    .paths = .{{ "build.zig", "build.zig.zon", "src", "LICENSE" }},
        \\}}
        \\
    , .{fp.int()});
    defer gpa.free(rig_v2);
    try tmp.dir.writeFile(io, .{ .sub_path = "rig.zon", .data = rig_v2 });

    try std.testing.expectError(error.LockfileOutOfDate, sync(&ctx, .{ .frozen = true, .offline = true }));
    var s2 = try sync(&ctx, .{ .offline = true });
    defer s2.deinit(gpa);

    const b2 = try tmp.dir.readFileAlloc(io, "build.zig.zon", gpa, .limited(4096));
    defer gpa.free(b2);
    var bm2 = try zon.Manifest.parse(gpa, b2);
    defer bm2.deinit(gpa);
    try std.testing.expectEqualStrings("0.2.0", bm2.version_raw);
    try std.testing.expectEqualStrings("0.17.1", bm2.minimum_zig_version_raw.?);
    try std.testing.expectEqual(@as(usize, 4), bm2.paths.len);

    // Cold identity mismatch (`.name`) refuses to silently overwrite `build.zig.zon`.
    try tmp.dir.writeFile(io, .{ .sub_path = "rig.zon", .data = ".{ .schema = 1, .name = .renamed }\n" });
    try std.testing.expectError(error.PackageIdentityMismatch, sync(&ctx, .{ .offline = true }));
}
