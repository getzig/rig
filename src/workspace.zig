//! Monorepo workspace orchestration: trailing `/*` glob discovery, member `rig.zon` &
//! `.workspace.dependencies` inheritance, unified constraint aggregation, drift detection,
//! and atomic `build.zig.zon` sync.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const manifest_mod = @import("manifest.zig");
const zon = @import("zon.zig");
const semver = @import("semver.zig");
const solver = @import("solver.zig");
const hash_mod = @import("hash.zig");

pub const MemberDep = struct {
    dep_name: []const u8,
    expected_pkg_name: ?[]const u8 = null,
    /// Explicit registry declared by member `rig.zon` (prevents multi-registry clobbering).
    registry_hint: ?[]const u8 = null,
    is_path: bool = false,
};

pub const Member = struct {
    rel_path: []const u8,
    pkg_name: []const u8,
    version: []const u8,
    /// Optional member `rig.zon` package metadata (with `.workspace = true` expanded).
    rig_name: ?[]const u8 = null,
    rig_fingerprint: ?hash_mod.Fingerprint = null,
    rig_version: ?[]const u8 = null,
    rig_zig_version: ?[]const u8 = null,
    rig_paths: ?[]const []const u8 = null,
    /// Dependency entries declared in this member's `build.zig.zon`.
    build_deps: []const MemberDep,
    /// Resolved non-dev `rig.zon` dependencies for this member (with `.workspace = true` expanded).
    rig_deps: []const manifest_mod.DepSpec,
    /// Resolved `rig.zon` dev_dependencies for this member (kept separate so lockfiles preserve `.dev = true`).
    rig_dev_deps: []const manifest_mod.DepSpec = &.{},
};

pub const DriftItem = struct {
    member_path: []const u8,
    dep_name: []const u8,
    actual_hash: ?[]const u8,
    expected_hash: []const u8,
};

pub const DriftReport = struct {
    items: []const DriftItem,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *DriftReport, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

pub const Workspace = struct {
    members: []const Member,
    arena_state: std.heap.ArenaAllocator.State,

    /// Discovers workspace members (expanding trailing `/*` globs and applying `workspace.exclude`),
    /// reads each member's `build.zig.zon` and optional `rig.zon`, and resolves `.workspace = true` inheritance.
    pub fn discover(gpa: Allocator, io: Io, root_dir: Io.Dir, root_manifest: *const manifest_mod.RigManifest) !Workspace {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();

        const expanded_paths = try expandMemberPatterns(gpa, arena, io, root_dir, root_manifest.workspace.members, root_manifest.workspace.exclude);
        var members: std.ArrayList(Member) = .empty;

        for (expanded_paths) |rel| {
            const zon_path = try std.fs.path.join(arena, &.{ rel, "build.zig.zon" });
            const bytes = try root_dir.readFileAlloc(io, zon_path, gpa, .limited(10 * 1024 * 1024));
            defer gpa.free(bytes);

            var bm = try zon.Manifest.parse(gpa, bytes);
            defer bm.deinit(gpa);

            var rig_deps: std.ArrayList(manifest_mod.DepSpec) = .empty;
            var rig_dev_deps: std.ArrayList(manifest_mod.DepSpec) = .empty;
            var rig_name: ?[]const u8 = null;
            var rig_fingerprint: ?hash_mod.Fingerprint = null;
            var rig_version: ?[]const u8 = null;
            var rig_zig_version: ?[]const u8 = null;
            var rig_paths: ?[]const []const u8 = null;

            const member_rig_path = try std.fs.path.join(arena, &.{ rel, "rig.zon" });
            if (root_dir.readFileAlloc(io, member_rig_path, gpa, .limited(4 * 1024 * 1024))) |mr_bytes| {
                defer gpa.free(mr_bytes);
                var mrm = try manifest_mod.RigManifest.parse(gpa, mr_bytes);
                defer mrm.deinit(gpa);
                if (mrm.name) |n| rig_name = try arena.dupe(u8, n);
                rig_fingerprint = mrm.fingerprint;
                if (try manifest_mod.resolveVersion(root_manifest, &mrm)) |rv| {
                    rig_version = try arena.dupe(u8, rv);
                }
                if (try manifest_mod.resolveZigVersion(root_manifest, &mrm)) |rzv| {
                    rig_zig_version = try arena.dupe(u8, rzv);
                }
                if (mrm.paths) |rp| {
                    const cloned = try arena.alloc([]const u8, rp.len);
                    for (rp, 0..) |p, idx| cloned[idx] = try arena.dupe(u8, p);
                    rig_paths = cloned;
                }
                for (mrm.dependencies) |dep| {
                    const resolved = try manifest_mod.resolveWorkspaceInheritance(root_manifest, dep);
                    try rig_deps.append(arena, try resolved.clone(arena));
                }
                for (mrm.dev_dependencies) |dep| {
                    const resolved = try manifest_mod.resolveWorkspaceInheritance(root_manifest, dep);
                    try rig_dev_deps.append(arena, try resolved.clone(arena));
                }
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            }

            var build_deps: std.ArrayList(MemberDep) = .empty;
            for (bm.dependencies) |d| {
                const exp_pkg_name: ?[]const u8 = switch (d.source) {
                    .remote => |*r| if (r.hash) |*h| try arena.dupe(u8, h.name()) else null,
                    .path => null,
                };
                var reg_hint: ?[]const u8 = null;
                for ([_][]const manifest_mod.DepSpec{ rig_deps.items, rig_dev_deps.items }) |list| {
                    for (list) |rd| {
                        if (rd.source == .registry and
                            (std.mem.eql(u8, rd.name, d.name) or (exp_pkg_name != null and std.mem.eql(u8, rd.name, exp_pkg_name.?))))
                        {
                            reg_hint = rd.source.registry.registry;
                            break;
                        }
                    }
                    if (reg_hint != null) break;
                }
                try build_deps.append(arena, .{
                    .dep_name = try arena.dupe(u8, d.name),
                    .expected_pkg_name = exp_pkg_name,
                    .registry_hint = reg_hint,
                    .is_path = d.source == .path,
                });
            }

            try members.append(arena, .{
                .rel_path = rel,
                .pkg_name = try arena.dupe(u8, bm.name),
                .version = try arena.dupe(u8, bm.version_raw),
                .rig_name = rig_name,
                .rig_fingerprint = rig_fingerprint,
                .rig_version = rig_version,
                .rig_zig_version = rig_zig_version,
                .rig_paths = rig_paths,
                .build_deps = try build_deps.toOwnedSlice(arena),
                .rig_deps = try rig_deps.toOwnedSlice(arena),
                .rig_dev_deps = try rig_dev_deps.toOwnedSlice(arena),
            });
        }

        return .{
            .members = try members.toOwnedSlice(arena),
            .arena_state = arena_inst.state,
        };
    }

    pub fn deinit(self: *Workspace, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }

    /// Collects all registry dependency requirements from `root_manifest` (`dependencies` + `dev_dependencies`,
    /// expanding `.workspace = true`) plus every member's `rig.zon`, for joint solving.
    /// Returned slices borrow strings from `root_manifest` and `self` (keep both alive while using result).
    pub fn collectJointRegistryRequirements(
        self: *const Workspace,
        gpa: Allocator,
        root_manifest: *const manifest_mod.RigManifest,
    ) ![]solver.DepRequirement {
        var reqs: std.ArrayList(solver.DepRequirement) = .empty;
        errdefer reqs.deinit(gpa);

        for ([_][]const manifest_mod.DepSpec{ root_manifest.dependencies, root_manifest.dev_dependencies }) |list| {
            for (list) |d| {
                const eff = try manifest_mod.resolveWorkspaceInheritance(root_manifest, d);
                if (eff.source == .registry) {
                    try reqs.append(gpa, .{
                        .name = eff.name,
                        .range = eff.source.registry.version,
                        .registry = eff.source.registry.registry,
                        .lazy = eff.lazy,
                        .fingerprint = eff.fingerprint,
                    });
                }
            }
        }

        for (self.members) |member| {
            for ([_][]const manifest_mod.DepSpec{ member.rig_deps, member.rig_dev_deps }) |list| {
                for (list) |d| {
                    if (d.source == .registry) {
                        try reqs.append(gpa, .{
                            .name = d.name,
                            .range = d.source.registry.version,
                            .registry = d.source.registry.registry,
                            .lazy = d.lazy,
                            .fingerprint = d.fingerprint,
                        });
                    }
                }
            }
        }
        return reqs.toOwnedSlice(gpa);
    }

    /// Returns all member `build.zig.zon` paths (plus root `build.zig.zon` if present, deduplicated).
    pub fn allManifestPaths(self: *const Workspace, gpa: Allocator, io: Io, root_dir: Io.Dir) ![][]u8 {
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |p| gpa.free(p);
            out.deinit(gpa);
        }
        var has_root = false;
        if (root_dir.openFile(io, "build.zig.zon", .{})) |f| {
            f.close(io);
            try out.append(gpa, try gpa.dupe(u8, "build.zig.zon"));
            has_root = true;
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }

        for (self.members) |m| {
            if (has_root and (std.mem.eql(u8, m.rel_path, ".") or m.rel_path.len == 0)) continue;
            try out.append(gpa, try std.fs.path.join(gpa, &.{ m.rel_path, "build.zig.zon" }));
        }
        return out.toOwnedSlice(gpa);
    }

    /// Checks whether any workspace member `build.zig.zon` has drifted from member `rig.zon`
    /// metadata (`.version`, `.minimum_zig_version`, `.paths`) or solved dependencies.
    /// Rejects cold identity (`.name`/`.fingerprint`) mismatches with `error.PackageIdentityMismatch`.
    pub fn checkDrift(
        self: *const Workspace,
        gpa: Allocator,
        io: Io,
        root_dir: Io.Dir,
        solution_opt: ?*const solver.Solution,
    ) !DriftReport {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();

        var drifts: std.ArrayList(DriftItem) = .empty;

        for (self.members) |member| {
            const zon_path = try std.fs.path.join(gpa, &.{ member.rel_path, "build.zig.zon" });
            defer gpa.free(zon_path);

            const bytes = try root_dir.readFileAlloc(io, zon_path, gpa, .limited(10 * 1024 * 1024));
            defer gpa.free(bytes);
            var bm = try zon.Manifest.parse(gpa, bytes);
            defer bm.deinit(gpa);

            try verifyColdIdentity(member.rig_name, member.rig_fingerprint, &bm);

            if (member.rig_version) |rv| {
                if (!std.mem.eql(u8, bm.version_raw, rv)) {
                    try drifts.append(arena, .{
                        .member_path = try arena.dupe(u8, member.rel_path),
                        .dep_name = ".version",
                        .actual_hash = try arena.dupe(u8, bm.version_raw),
                        .expected_hash = try arena.dupe(u8, rv),
                    });
                }
            }
            if (member.rig_zig_version) |rzv| {
                if (try deriveMinZigAlloc(gpa, rzv)) |expected_mzv| {
                    defer gpa.free(expected_mzv);
                    const actual_mzv = bm.minimum_zig_version_raw;
                    if (actual_mzv == null or !std.mem.eql(u8, actual_mzv.?, expected_mzv)) {
                        try drifts.append(arena, .{
                            .member_path = try arena.dupe(u8, member.rel_path),
                            .dep_name = ".minimum_zig_version",
                            .actual_hash = if (actual_mzv) |a| try arena.dupe(u8, a) else null,
                            .expected_hash = try arena.dupe(u8, expected_mzv),
                        });
                    }
                }
            }
            if (member.rig_paths) |rp| {
                if (!stringSlicesEql(bm.paths, rp)) {
                    try drifts.append(arena, .{
                        .member_path = try arena.dupe(u8, member.rel_path),
                        .dep_name = ".paths",
                        .actual_hash = null,
                        .expected_hash = "rig.zon .paths",
                    });
                }
            }

            // Check existing remote entries against solved registry candidates when a solution is present.
            if (solution_opt) |solution| {
                for (bm.dependencies) |dep| {
                    if (dep.source != .remote) continue;
                    const bdep = findMemberBuildDep(member.build_deps, dep.name);
                    const resolved = resolveMemberSolution(solution, dep.name, if (dep.source.remote.hash) |*h| h.name() else null, if (bdep) |b| b.registry_hint else null) orelse continue;
                    const actual = dep.source.remote.hashSlice();
                    if (actual == null or !std.mem.eql(u8, actual.?, resolved.candidate.zig_hash) or !std.mem.eql(u8, dep.source.remote.url, resolved.candidate.url)) {
                        try drifts.append(arena, .{
                            .member_path = try arena.dupe(u8, member.rel_path),
                            .dep_name = try arena.dupe(u8, dep.name),
                            .actual_hash = if (actual) |a| try arena.dupe(u8, a) else null,
                            .expected_hash = try arena.dupe(u8, resolved.candidate.zig_hash),
                        });
                    }
                }
            }

            // Flag member `rig.zon` dependencies (`registry`, `url`, `path`) missing or drifted in `build.zig.zon`.
            for ([_][]const manifest_mod.DepSpec{ member.rig_deps, member.rig_dev_deps }) |list| {
                for (list) |rdep| {
                    const existing = bm.findDependency(rdep.name);
                    switch (rdep.source) {
                        .registry => |reg| {
                            const solution = solution_opt orelse continue;
                            if (existing != null) continue;
                            const resolved = solution.findScoped(reg.registry, rdep.name) orelse continue;
                            try drifts.append(arena, .{
                                .member_path = try arena.dupe(u8, member.rel_path),
                                .dep_name = try arena.dupe(u8, rdep.name),
                                .actual_hash = null,
                                .expected_hash = try arena.dupe(u8, resolved.candidate.zig_hash),
                            });
                        },
                        .url => |expected_url| {
                            if (existing) |ex| {
                                if (ex.source == .path) continue;
                                if (ex.source == .remote and std.mem.eql(u8, ex.source.remote.url, expected_url) and ex.lazy == rdep.lazy) continue;
                            }
                            try drifts.append(arena, .{
                                .member_path = try arena.dupe(u8, member.rel_path),
                                .dep_name = try arena.dupe(u8, rdep.name),
                                .actual_hash = if (existing) |ex| (if (ex.source == .remote) try arena.dupe(u8, ex.source.remote.url) else null) else null,
                                .expected_hash = try arena.dupe(u8, expected_url),
                            });
                        },
                        .path => |expected_path| {
                            if (existing) |ex| {
                                if (ex.source == .path and std.mem.eql(u8, ex.source.path, expected_path) and ex.lazy == rdep.lazy) continue;
                            }
                            try drifts.append(arena, .{
                                .member_path = try arena.dupe(u8, member.rel_path),
                                .dep_name = try arena.dupe(u8, rdep.name),
                                .actual_hash = if (existing) |ex| (if (ex.source == .path) try arena.dupe(u8, ex.source.path) else null) else null,
                                .expected_hash = try arena.dupe(u8, expected_path),
                            });
                        },
                        .git, .workspace => {},
                    }
                }
            }
        }
        return .{
            .items = try drifts.toOwnedSlice(arena),
            .arena_state = arena_inst.state,
        };
    }

    /// Atomically syncs member `rig.zon` hot metadata (`.version`, `.minimum_zig_version`, `.paths`)
    /// and matching remote dependencies across all workspace member `build.zig.zon` files.
    /// Rejects cold identity (`.name`/`.fingerprint`) mismatches; never overwrites `.path` deps.
    pub fn syncMembers(
        self: *const Workspace,
        gpa: Allocator,
        io: Io,
        root_dir: Io.Dir,
        solution_opt: ?*const solver.Solution,
    ) !usize {
        var updated_files: usize = 0;

        for (self.members) |member| {
            const zon_path = try std.fs.path.join(gpa, &.{ member.rel_path, "build.zig.zon" });
            defer gpa.free(zon_path);

            var current = try root_dir.readFileAlloc(io, zon_path, gpa, .limited(10 * 1024 * 1024));
            defer gpa.free(current);
            var changed = false;

            var bm = try zon.Manifest.parse(gpa, current);
            defer bm.deinit(gpa);
            try verifyColdIdentity(member.rig_name, member.rig_fingerprint, &bm);

            if (member.rig_version) |rv| {
                if (!std.mem.eql(u8, bm.version_raw, rv)) {
                    const lit = try zon.formatZonString(gpa, rv);
                    defer gpa.free(lit);
                    try applyTopFieldEdit(gpa, &current, &changed, "version", lit);
                }
            }
            if (member.rig_zig_version) |rzv| {
                if (try deriveMinZigAlloc(gpa, rzv)) |expected_mzv| {
                    defer gpa.free(expected_mzv);
                    if (bm.minimum_zig_version_raw == null or !std.mem.eql(u8, bm.minimum_zig_version_raw.?, expected_mzv)) {
                        const lit = try zon.formatZonString(gpa, expected_mzv);
                        defer gpa.free(lit);
                        try applyTopFieldEdit(gpa, &current, &changed, "minimum_zig_version", lit);
                    }
                }
            }
            if (member.rig_paths) |rp| {
                if (!stringSlicesEql(bm.paths, rp)) {
                    const lit = try zon.formatZonStringArray(gpa, rp, "    ");
                    defer gpa.free(lit);
                    try applyTopFieldEdit(gpa, &current, &changed, "paths", lit);
                }
            }

            if (solution_opt) |solution| {
                for (member.build_deps) |bdep| {
                    if (bdep.is_path) continue;
                    const resolved = resolveMemberSolution(solution, bdep.dep_name, bdep.expected_pkg_name, bdep.registry_hint) orelse continue;
                    const edited = zon.editDependency(gpa, current, bdep.dep_name, .{
                        .url = resolved.candidate.url,
                        .hash = resolved.candidate.zig_hash,
                    }) catch |err| switch (err) {
                        error.CannotPatchPathAsRemote, error.DependencyNotFound => continue,
                        else => return err,
                    };
                    replaceIfChanged(gpa, &current, edited, &changed);
                }
            }

            // Upsert member `rig.zon` dependencies (`registry`, `url`, `path`) while protecting existing `.path` deps.
            for ([_][]const manifest_mod.DepSpec{ member.rig_deps, member.rig_dev_deps }) |list| {
                for (list) |rdep| {
                    const existing = bm.findDependency(rdep.name);
                    switch (rdep.source) {
                        .registry => |reg| {
                            const solution = solution_opt orelse continue;
                            if (existing != null and existing.?.source == .path) continue;
                            const resolved = solution.findScoped(reg.registry, rdep.name) orelse continue;
                            const ph = try hash_mod.PackageHash.parse(resolved.candidate.zig_hash);
                            const edited = try zon.upsertDependency(gpa, current, .{
                                .name = rdep.name,
                                .lazy = rdep.lazy,
                                .source = .{ .remote = .{
                                    .url = resolved.candidate.url,
                                    .hash = ph,
                                } },
                            });
                            replaceIfChanged(gpa, &current, edited, &changed);
                        },
                        .url => |expected_url| {
                            if (existing != null and existing.?.source == .path) continue;
                            const existing_hash: ?hash_mod.PackageHash = if (existing) |ex|
                                (if (ex.source == .remote and std.mem.eql(u8, ex.source.remote.url, expected_url)) ex.source.remote.hash else null)
                            else
                                null;
                            const edited = try zon.upsertDependency(gpa, current, .{
                                .name = rdep.name,
                                .lazy = rdep.lazy,
                                .source = .{ .remote = .{ .url = expected_url, .hash = existing_hash } },
                            });
                            replaceIfChanged(gpa, &current, edited, &changed);
                        },
                        .path => |expected_path| {
                            const edited = try zon.upsertDependency(gpa, current, .{
                                .name = rdep.name,
                                .lazy = rdep.lazy,
                                .source = .{ .path = expected_path },
                            });
                            replaceIfChanged(gpa, &current, edited, &changed);
                        },
                        .git, .workspace => {},
                    }
                }
            }

            if (changed) {
                try zon.atomicWriteFile(gpa, io, root_dir, zon_path, current);
                updated_files += 1;
            }
        }
        return updated_files;
    }
};

fn replaceIfChanged(gpa: Allocator, current: *[]u8, edited: []u8, changed: *bool) void {
    if (!std.mem.eql(u8, edited, current.*)) {
        gpa.free(current.*);
        current.* = edited;
        changed.* = true;
    } else {
        gpa.free(edited);
    }
}

pub fn verifyColdIdentity(rig_name: ?[]const u8, rig_fp: ?hash_mod.Fingerprint, bm: *const zon.Manifest) error{PackageIdentityMismatch}!void {
    if (rig_name) |rn| {
        if (!std.mem.eql(u8, rn, bm.name)) return error.PackageIdentityMismatch;
    }
    if (rig_fp) |rfp| {
        if (bm.fingerprint == null or rfp.int() != bm.fingerprint.?.int()) return error.PackageIdentityMismatch;
    }
}

fn deriveMinZigAlloc(gpa: Allocator, zig_version_expr: []const u8) !?[]u8 {
    const r = try semver.Range.parse(gpa, zig_version_expr);
    defer r.deinit(gpa);
    const min_v = r.minimumVersion() orelse return null;
    return try gpa.print("{f}", .{min_v});
}

fn applyTopFieldEdit(gpa: Allocator, current: *[]u8, changed: *bool, field: []const u8, lit: []const u8) !void {
    const edited = try zon.upsertTopLevelField(gpa, current.*, field, lit);
    if (!std.mem.eql(u8, edited, current.*)) {
        gpa.free(current.*);
        current.* = edited;
        changed.* = true;
    } else {
        gpa.free(edited);
    }
}

fn stringSlicesEql(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (!std.mem.eql(u8, x, y)) return false;
    }
    return true;
}

fn findMemberBuildDep(build_deps: []const MemberDep, dep_name: []const u8) ?MemberDep {
    for (build_deps) |b| if (std.mem.eql(u8, b.dep_name, dep_name)) return b;
    return null;
}

fn resolveMemberSolution(
    solution: *const solver.Solution,
    dep_name: []const u8,
    expected_pkg_name: ?[]const u8,
    registry_hint: ?[]const u8,
) ?solver.ResolvedPackage {
    if (registry_hint) |reg| {
        if (expected_pkg_name) |pn| if (solution.findScoped(reg, pn)) |r| return r;
        if (solution.findScoped(reg, dep_name)) |r| return r;
    }
    // Without a registry hint, only match when the package name is unambiguous across registries.
    if (expected_pkg_name) |pn| if (solution.findUnique(pn)) |r| return r;
    return solution.findUnique(dep_name);
}

fn normalizeRelPath(raw: []const u8) []const u8 {
    var s = raw;
    while (std.mem.startsWith(u8, s, "./")) s = s[2..];
    while (s.len > 1 and s[s.len - 1] == '/') s = s[0 .. s.len - 1];
    return if (s.len == 0) "." else s;
}

fn expandMemberPatterns(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    root_dir: Io.Dir,
    patterns: []const []const u8,
    excludes: []const []const u8,
) ![]const []const u8 {
    var set: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer set.deinit(gpa);

    for (patterns) |pat| {
        const clean = normalizeRelPath(pat);
        if (std.mem.endsWith(u8, clean, "/*") or std.mem.eql(u8, clean, "*")) {
            const parent = if (std.mem.eql(u8, clean, "*")) "" else clean[0 .. clean.len - 2];
            var dir = root_dir.openDir(io, if (parent.len == 0) "." else parent, .{ .iterate = true }) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            defer dir.close(io);
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (entry.kind != .directory) continue;
                const rel = if (parent.len == 0)
                    try arena.dupe(u8, entry.name)
                else
                    try std.fs.path.join(arena, &.{ parent, entry.name });
                if (isExcluded(rel, excludes)) continue;
                const probe = try std.fs.path.join(arena, &.{ rel, "build.zig.zon" });
                if (root_dir.openFile(io, probe, .{})) |f| {
                    f.close(io);
                    try set.put(gpa, rel, {});
                } else |err| switch (err) {
                    error.FileNotFound, error.NotDir => {},
                    else => return err,
                }
            }
        } else {
            if (!isExcluded(clean, excludes)) {
                try set.put(gpa, try arena.dupe(u8, clean), {});
            }
        }
    }

    const out = try arena.dupe([]const u8, set.keys());
    std.mem.sortUnstable([]const u8, out, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);
    return out;
}

fn isExcluded(rel: []const u8, excludes: []const []const u8) bool {
    const norm_rel = normalizeRelPath(rel);
    for (excludes) |ex| {
        const norm_ex = normalizeRelPath(ex);
        if (std.mem.eql(u8, norm_ex, "*")) {
            // Single-level root wildcard matches direct children without `/`.
            if (std.mem.findScalar(u8, norm_rel, '/') == null) return true;
        } else if (std.mem.endsWith(u8, norm_ex, "/*")) {
            // Single-level trailing `/*` matches only direct children under `prefix/`.
            const prefix = norm_ex[0 .. norm_ex.len - 1];
            if (std.mem.startsWith(u8, norm_rel, prefix) and
                std.mem.findScalar(u8, norm_rel[prefix.len..], '/') == null)
            {
                return true;
            }
        } else if (std.mem.eql(u8, norm_rel, norm_ex)) {
            return true;
        }
    }
    return false;
}

test "workspace supports virtual root, glob expansion, exclude, inheritance with fingerprint, drift, and atomic sync" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "libs/core");
    try tmp.dir.createDirPath(io, "libs/ignored");
    try tmp.dir.createDirPath(io, "apps/server");

    try tmp.dir.writeFile(io, .{
        .sub_path = "libs/core/build.zig.zon",
        .data =
        \\.{
        \\    .name = .core,
        \\    .version = "0.1.0",
        \\    .dependencies = .{
        \\        .http_alias = .{
        \\            .url = "https://ex/httpz-0.16.0.tar.gz",
        \\            .hash = "httpz-0.16.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        \\        },
        \\    },
        \\    .paths = .{ "src" },
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "libs/ignored/build.zig.zon",
        .data = ".{ .name = .ignored, .version = \"0.1.0\" }\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "apps/server/build.zig.zon",
        .data =
        \\.{
        \\    .name = .server,
        \\    .version = "0.1.0",
        \\    .dependencies = .{
        \\        .core = .{ .path = "../../libs/core" },
        \\    },
        \\    .paths = .{ "src" },
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "apps/server/rig.zon",
        .data =
        \\.{
        \\    .schema = 1,
        \\    .name = .server,
        \\    .version = .{ .workspace = true },
        \\    .zig_version = .{ .workspace = true },
        \\    .paths = .{ "build.zig", "build.zig.zon", "src" },
        \\    .dependencies = .{
        \\        .httpz = .{ .workspace = true, .fingerprint = 0x1111222233334444 },
        \\    },
        \\}
        \\
        ,
    });

    var rig_man = try manifest_mod.RigManifest.parse(gpa,
        \\.{
        \\    .schema = 1,
        \\    .workspace = .{
        \\        .version = "0.2.0",
        \\        .zig_version = ">=0.17.1 <0.18.0",
        \\        .members = .{ "libs/*", "./apps/server" },
        \\        .exclude = .{ "./libs/ignored/" },
        \\        .dependencies = .{
        \\            .httpz = "^0.17.0",
        \\        },
        \\    },
        \\}
    );
    defer rig_man.deinit(gpa);

    var ws = try Workspace.discover(gpa, io, tmp.dir, &rig_man);
    defer ws.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 2), ws.members.len);

    const joint_reqs = try ws.collectJointRegistryRequirements(gpa, &rig_man);
    defer gpa.free(joint_reqs);
    try std.testing.expectEqual(@as(usize, 1), joint_reqs.len);
    try std.testing.expectEqualStrings("^0.17.0", joint_reqs[0].range);
    try std.testing.expectEqual(@as(u64, 0x1111222233334444), joint_reqs[0].fingerprint.?.int());

    const catalog: solver.Catalog = .{
        .candidates = &.{.{
            .name = "httpz",
            .version = try @import("semver.zig").Version.parse("0.17.2"),
            .version_raw = "0.17.2",
            .fingerprint = hash_mod.Fingerprint.fromInt(0x1111222233334444),
            .zig_hash = "httpz-0.17.2-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
            .url = "https://ex/httpz-0.17.2.tar.gz",
        }},
    };
    var outcome = try solver.solve(gpa, catalog, .{
        .target_zig_version = try @import("semver.zig").Version.parse("0.17.1"),
        .root_deps = joint_reqs,
    });
    defer outcome.deinit(gpa);

    // Drift detected on `libs/core` (old hash) + `apps/server` (version, minimum_zig_version, paths, missing dep).
    var drifts = try ws.checkDrift(gpa, io, tmp.dir, &outcome.ok);
    defer drifts.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 5), drifts.items.len);

    const changed = try ws.syncMembers(gpa, io, tmp.dir, &outcome.ok);
    try std.testing.expectEqual(@as(usize, 2), changed);

    // Verify workspace-inherited metadata was projected to `apps/server/build.zig.zon`.
    const srv_after = try tmp.dir.readFileAlloc(io, "apps/server/build.zig.zon", gpa, .limited(4096));
    defer gpa.free(srv_after);
    var srv_man = try zon.Manifest.parse(gpa, srv_after);
    defer srv_man.deinit(gpa);
    try std.testing.expectEqualStrings("0.2.0", srv_man.version_raw);
    try std.testing.expectEqualStrings("0.17.1", srv_man.minimum_zig_version_raw.?);
    try std.testing.expectEqual(@as(usize, 3), srv_man.paths.len);

    // Second sync is idempotent (0 drift, 0 files changed).
    var drifts_after = try ws.checkDrift(gpa, io, tmp.dir, &outcome.ok);
    defer drifts_after.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 0), drifts_after.items.len);
    try std.testing.expectEqual(@as(usize, 0), try ws.syncMembers(gpa, io, tmp.dir, &outcome.ok));

    // Cold identity mismatch on member `.name` must fail instead of silently overwriting.
    try tmp.dir.writeFile(io, .{ .sub_path = "apps/server/rig.zon", .data = ".{ .schema = 1, .name = .wrong_name }\n" });
    var ws_bad = try Workspace.discover(gpa, io, tmp.dir, &rig_man);
    defer ws_bad.deinit(gpa);
    try std.testing.expectError(error.PackageIdentityMismatch, ws_bad.syncMembers(gpa, io, tmp.dir, null));
}

test "workspace respects registry scoping when two registries share a package name" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "apps/a");
    try tmp.dir.createDirPath(io, "apps/b");
    try tmp.dir.writeFile(io, .{ .sub_path = "apps/a/build.zig.zon", .data = ".{ .name = .a, .version = \"0.1.0\", .dependencies = .{} }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "apps/a/rig.zon", .data = ".{ .schema = 1, .dependencies = .{ .leaf = .{ .registry = .default, .version = \"^1.0.0\" } } }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "apps/b/build.zig.zon", .data = ".{ .name = .b, .version = \"0.1.0\", .dependencies = .{} }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "apps/b/rig.zon", .data = ".{ .schema = 1, .dependencies = .{ .leaf = .{ .registry = .corp, .version = \"^1.0.0\" } } }\n" });

    var rm = try manifest_mod.RigManifest.parse(gpa, ".{ .schema = 1, .workspace = .{ .members = .{ \"apps/*\" } } }");
    defer rm.deinit(gpa);
    var ws = try Workspace.discover(gpa, io, tmp.dir, &rm);
    defer ws.deinit(gpa);

    const reqs = try ws.collectJointRegistryRequirements(gpa, &rm);
    defer gpa.free(reqs);

    const catalog: solver.Catalog = .{
        .candidates = &.{
            .{
                .name = "leaf",
                .registry = "default",
                .version = try @import("semver.zig").Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "leaf-1.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .url = "https://pub/leaf.tar.gz",
            },
            .{
                .name = "leaf",
                .registry = "corp",
                .version = try @import("semver.zig").Version.parse("1.0.0"),
                .version_raw = "1.0.0",
                .zig_hash = "leaf-1.0.0-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                .url = "https://corp/leaf.tar.gz",
            },
        },
    };
    var outcome = try solver.solve(gpa, catalog, .{
        .target_zig_version = try @import("semver.zig").Version.parse("0.17.1"),
        .root_deps = reqs,
    });
    defer outcome.deinit(gpa);

    _ = try ws.syncMembers(gpa, io, tmp.dir, &outcome.ok);
    const a_zon = try tmp.dir.readFileAlloc(io, "apps/a/build.zig.zon", gpa, .limited(8192));
    defer gpa.free(a_zon);
    const b_zon = try tmp.dir.readFileAlloc(io, "apps/b/build.zig.zon", gpa, .limited(8192));
    defer gpa.free(b_zon);
    try std.testing.expect(std.mem.find(u8, a_zon, "https://pub/leaf.tar.gz") != null);
    try std.testing.expect(std.mem.find(u8, b_zon, "https://corp/leaf.tar.gz") != null);
}

test "workspace syncs inherited url/path deps, protects existing .path deps, and preserves dev_deps" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "apps/api");
    try tmp.dir.writeFile(io, .{
        .sub_path = "apps/api/build.zig.zon",
        .data =
        \\.{
        \\    .name = .api,
        \\    .version = "0.1.0",
        \\    .dependencies = .{
        \\        .protected = .{ .path = "../local_protected" },
        \\    },
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "apps/api/rig.zon",
        .data =
        \\.{
        \\    .schema = 1,
        \\    .dependencies = .{
        \\        .zio = .{ .workspace = true },
        \\        .protected = .{ .url = "https://example.com/should-not-overwrite-path.tar.gz" },
        \\    },
        \\    .dev_dependencies = .{
        \\        .bench = .{ .path = "../bench" },
        \\    },
        \\}
        \\
        ,
    });

    var rm = try manifest_mod.RigManifest.parse(gpa,
        \\.{
        \\    .schema = 1,
        \\    .workspace = .{
        \\        .members = .{ "apps/*" },
        \\        .dependencies = .{
        \\            .zio = .{ .url = "https://example.com/zio-0.20.1.tar.gz" },
        \\        },
        \\    },
        \\}
    );
    defer rm.deinit(gpa);

    var ws = try Workspace.discover(gpa, io, tmp.dir, &rm);
    defer ws.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), ws.members[0].rig_dev_deps.len);

    var drifts = try ws.checkDrift(gpa, io, tmp.dir, null);
    defer drifts.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 2), drifts.items.len);

    try std.testing.expectEqual(@as(usize, 1), try ws.syncMembers(gpa, io, tmp.dir, null));

    const api_after = try tmp.dir.readFileAlloc(io, "apps/api/build.zig.zon", gpa, .limited(4096));
    defer gpa.free(api_after);
    var parsed = try zon.Manifest.parse(gpa, api_after);
    defer parsed.deinit(gpa);
    try std.testing.expectEqualStrings("https://example.com/zio-0.20.1.tar.gz", parsed.findDependency("zio").?.source.remote.url);
    try std.testing.expectEqualStrings("../local_protected", parsed.findDependency("protected").?.source.path);
    try std.testing.expectEqualStrings("../bench", parsed.findDependency("bench").?.source.path);

    var drifts_after = try ws.checkDrift(gpa, io, tmp.dir, null);
    defer drifts_after.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 0), drifts_after.items.len);
}
