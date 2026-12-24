//! Pure lockfile projection: maps loaded dependency graphs, solver metadata,
//! exact-hash patch bindings, and dev-only reachability into a deterministic `lock.Lockfile`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const graph_mod = @import("graph.zig");
const manifest_mod = @import("manifest.zig");
const lock_mod = @import("lock.zig");
const solver_mod = @import("solver.zig");

pub const MemberGraphRef = struct {
    member: []const u8,
    graph: *const graph_mod.Graph,
    /// Optional member `rig.zon` non-dev and dev dependencies for dev-only reachability analysis.
    rig_deps: []const manifest_mod.DepSpec = &.{},
    rig_dev_deps: []const manifest_mod.DepSpec = &.{},
};

/// Projects loaded root + workspace dependency graphs, optional solver metadata,
/// exact-hash patch bindings, and dev-only package sets into a deterministic `lock.Lockfile`.
pub fn buildLockfileFromGraphs(
    gpa: Allocator,
    resolved_for_zig: []const u8,
    root_graph: ?*const graph_mod.Graph,
    member_graphs: []const MemberGraphRef,
    solution: ?*const solver_mod.Solution,
    patches_by_hash: ?*const std.StringHashMapUnmanaged(lock_mod.LockedPatch),
    dev_only_hashes: ?*const std.StringHashMapUnmanaged(void),
) Allocator.Error!lock_mod.Lockfile {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var pkgs_by_key: std.StringHashMapUnmanaged(lock_mod.LockedPackage) = .empty;
    var root_deps: std.ArrayList(lock_mod.NamedRef) = .empty;
    var ws_roots: std.ArrayList(lock_mod.WorkspaceRoot) = .empty;

    if (root_graph) |rg| {
        try addGraphToLock(arena, rg, solution, patches_by_hash, dev_only_hashes, &pkgs_by_key, &root_deps);
    }

    for (member_graphs) |mg| {
        var m_deps: std.ArrayList(lock_mod.NamedRef) = .empty;
        try addGraphToLock(arena, mg.graph, solution, patches_by_hash, dev_only_hashes, &pkgs_by_key, &m_deps);
        try ws_roots.append(arena, .{
            .member = try arena.dupe(u8, mg.member),
            .deps = try m_deps.toOwnedSlice(arena),
        });
    }

    var pkgs: std.ArrayList(lock_mod.LockedPackage) = .empty;
    var it = pkgs_by_key.valueIterator();
    while (it.next()) |v| {
        try pkgs.append(arena, v.*);
    }

    return .{
        .lock_version = 1,
        .resolved_for_zig = try arena.dupe(u8, resolved_for_zig),
        .root_deps = try root_deps.toOwnedSlice(arena),
        .workspace_roots = try ws_roots.toOwnedSlice(arena),
        .packages = try pkgs.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

/// Computes lock keys reachable only through `dev_dependencies` across the root
/// and all workspace members. Keys are allocated in `arena`.
pub fn computeDevOnlyKeys(
    gpa: Allocator,
    arena: Allocator,
    rm: *const manifest_mod.RigManifest,
    root_graph_opt: ?*const graph_mod.Graph,
    member_graphs: []const MemberGraphRef,
) Allocator.Error!std.StringHashMapUnmanaged(void) {
    var dev_only: std.StringHashMapUnmanaged(void) = .empty;
    errdefer dev_only.deinit(gpa);

    var any_dev = rm.dev_dependencies.len > 0;
    if (!any_dev) {
        for (member_graphs) |mg| {
            if (mg.rig_dev_deps.len > 0) {
                any_dev = true;
                break;
            }
        }
    }
    if (!any_dev) return dev_only;

    var non_dev_keys: std.StringHashMapUnmanaged(void) = .empty;
    defer non_dev_keys.deinit(gpa);

    if (root_graph_opt) |rg| {
        if (rg.nodes.len > 0) {
            for (rg.nodes[0].edges) |e| {
                const is_dev_only_edge = rm.findDevDependency(e.dep_name) != null and rm.findDependency(e.dep_name) == null;
                if (!is_dev_only_edge) {
                    if (e.targetIdx()) |tidx| try markReachableKeys(gpa, arena, rg, tidx, &non_dev_keys);
                }
            }
        }
    }
    for (member_graphs) |mg| {
        if (mg.graph.nodes.len > 0) {
            for (mg.graph.nodes[0].edges) |e| {
                const is_dev_only_edge = hasDepSpec(mg.rig_dev_deps, e.dep_name) and !hasDepSpec(mg.rig_deps, e.dep_name);
                if (!is_dev_only_edge) {
                    if (e.targetIdx()) |tidx| try markReachableKeys(gpa, arena, mg.graph, tidx, &non_dev_keys);
                }
            }
        }
    }

    if (root_graph_opt) |rg| {
        for (rg.nodes[1..]) |*n| {
            const key = try nodeLockKey(arena, n);
            if (!non_dev_keys.contains(key)) try dev_only.put(gpa, key, {});
        }
    }
    for (member_graphs) |mg| {
        for (mg.graph.nodes[1..]) |*n| {
            const key = try nodeLockKey(arena, n);
            if (!non_dev_keys.contains(key)) try dev_only.put(gpa, key, {});
        }
    }
    return dev_only;
}

pub fn nodeLockKey(arena: Allocator, node: *const graph_mod.Node) Allocator.Error![]const u8 {
    if (node.packageHash()) |ph| return arena.dupe(u8, ph.slice());
    const rel = normalizeLockRelPath(node.relPath() orelse node.localPath() orelse node.name);
    return arena.print("path:{s}", .{rel});
}

fn hasDepSpec(list: []const manifest_mod.DepSpec, name: []const u8) bool {
    for (list) |d| {
        if (std.mem.eql(u8, d.name, name)) return true;
    }
    return false;
}

fn addGraphToLock(
    arena: Allocator,
    g: *const graph_mod.Graph,
    solution: ?*const solver_mod.Solution,
    patches_by_hash: ?*const std.StringHashMapUnmanaged(lock_mod.LockedPatch),
    dev_only_hashes: ?*const std.StringHashMapUnmanaged(void),
    pkgs_by_key: *std.StringHashMapUnmanaged(lock_mod.LockedPackage),
    top_deps_out: *std.ArrayList(lock_mod.NamedRef),
) Allocator.Error!void {
    if (g.nodes.len == 0) return;

    for (g.nodes[0].edges) |e| {
        if (e.targetIdx()) |tidx| {
            const key = try nodeLockKey(arena, &g.nodes[tidx]);
            try top_deps_out.append(arena, .{
                .name = try arena.dupe(u8, e.dep_name),
                .zig_hash = key,
            });
        }
    }

    for (g.nodes[1..]) |*node| {
        const key = try nodeLockKey(arena, node);
        if (pkgs_by_key.getPtr(key)) |existing| {
            existing.lazy = existing.lazy and !node.eager_reachable;
            if (existing.source == .remote and existing.source.remote.url.len == 0) {
                if (node.remoteUrl()) |u| {
                    if (u.len > 0) existing.source.remote.url = try arena.dupe(u8, u);
                }
            }
            continue;
        }

        var child_deps: std.ArrayList(lock_mod.NamedRef) = .empty;
        for (node.edges) |e| {
            if (e.targetIdx()) |tidx| {
                const ckey = try nodeLockKey(arena, &g.nodes[tidx]);
                try child_deps.append(arena, .{
                    .name = try arena.dupe(u8, e.dep_name),
                    .zig_hash = ckey,
                });
            }
        }

        var reg_opt: ?[]const u8 = null;
        var license_opt: ?[]const u8 = null;
        var yanked = false;
        if (solution) |sol| {
            for (sol.packages) |rp| {
                if (std.mem.eql(u8, rp.candidate.zig_hash, key)) {
                    reg_opt = try arena.dupe(u8, rp.candidate.registry);
                    if (rp.candidate.license) |l| license_opt = try arena.dupe(u8, l);
                    yanked = rp.candidate.yanked;
                    break;
                }
            }
        }

        const patch_opt: ?lock_mod.LockedPatch = if (patches_by_hash) |pm|
            if (pm.get(key)) |p| .{
                .path = try arena.dupe(u8, p.path),
                .sha256 = try arena.dupe(u8, p.sha256),
            } else null
        else
            null;

        const is_dev = if (dev_only_hashes) |dm| dm.contains(key) else false;

        const source: lock_mod.LockedSource = if (node.packageHash() != null) .{
            .remote = .{
                .registry = reg_opt,
                .url = try arena.dupe(u8, node.remoteUrl() orelse ""),
            },
        } else .{
            .path = try arena.dupe(u8, normalizeLockRelPath(node.relPath() orelse node.localPath() orelse "")),
        };

        try pkgs_by_key.put(arena, key, .{
            .zig_hash = key,
            .name = try arena.dupe(u8, node.name),
            .version = try arena.dupe(u8, node.version),
            .fingerprint = node.fingerprint,
            .minimum_zig_version = if (node.minimum_zig_version) |m| try arena.dupe(u8, m) else null,
            .license = license_opt,
            .lazy = !node.eager_reachable,
            .dev = is_dev,
            .yanked = yanked,
            .source = source,
            .patch = patch_opt,
            .deps = try child_deps.toOwnedSlice(arena),
        });
    }
}

fn markReachableKeys(
    gpa: Allocator,
    arena: Allocator,
    g: *const graph_mod.Graph,
    start_idx: usize,
    visited: *std.StringHashMapUnmanaged(void),
) Allocator.Error!void {
    var stack: std.ArrayList(usize) = .empty;
    defer stack.deinit(gpa);
    try stack.append(gpa, start_idx);

    while (stack.pop()) |idx| {
        const key = try nodeLockKey(arena, &g.nodes[idx]);
        const gop = try visited.getOrPut(gpa, key);
        if (gop.found_existing) continue;
        for (g.nodes[idx].edges) |e| {
            if (e.targetIdx()) |tidx| try stack.append(gpa, tidx);
        }
    }
}

fn normalizeLockRelPath(raw: []const u8) []const u8 {
    var s = raw;
    while (std.mem.startsWith(u8, s, "./")) s = s[2..];
    return s;
}

test "computeDevOnlyKeys marks virtual workspace member dev-only deps while keeping shared runtime deps non-dev" {
    const gpa = std.testing.allocator;
    const hash_mod = @import("hash.zig");

    var rm = try manifest_mod.RigManifest.parse(gpa, ".{ .schema = 1 }");
    defer rm.deinit(gpa);

    const h_runtime = try hash_mod.PackageHash.parse("rt-1.0.0-00000000000000000000000000000000000000000000");
    const h_dev = try hash_mod.PackageHash.parse("devlib-1.0.0-11111111111111111111111111111111111111111111");

    const edges_m1 = [_]graph_mod.Edge{
        .{ .dep_name = "rt", .status = .{ .resolved = 1 }, .lazy = false, .source = .{ .remote = .{ .url = "https://ex/rt.tar.gz", .hash = h_runtime } } },
        .{ .dep_name = "devlib", .status = .{ .resolved = 2 }, .lazy = false, .source = .{ .remote = .{ .url = "https://ex/dev.tar.gz", .hash = h_dev } } },
    };
    const nodes_m1 = [_]graph_mod.Node{
        .{ .name = "a", .version = "0.1.0", .fingerprint = null, .source = .{ .root = "pkgs/a/build.zig.zon" }, .edges = &edges_m1 },
        .{ .name = "rt", .version = "1.0.0", .fingerprint = null, .source = .{ .remote = .{ .package_hash = h_runtime, .url = "https://ex/rt.tar.gz" } }, .edges = &.{} },
        .{ .name = "devlib", .version = "1.0.0", .fingerprint = null, .source = .{ .remote = .{ .package_hash = h_dev, .url = "https://ex/dev.tar.gz" } }, .edges = &.{} },
    };
    const g_m1: graph_mod.Graph = .{
        .nodes = &nodes_m1,
        .conflicts = &.{},
        .arena_state = std.heap.ArenaAllocator.init(gpa).state,
    };

    const dev_specs = [_]manifest_mod.DepSpec{.{
        .name = "devlib",
        .source = .{ .registry = .{ .version = "^1.0.0" } },
    }};
    const mrefs = [_]MemberGraphRef{.{
        .member = "pkgs/a",
        .graph = &g_m1,
        .rig_dev_deps = &dev_specs,
    }};

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var dev_keys = try computeDevOnlyKeys(gpa, arena.allocator(), &rm, null, &mrefs);
    defer dev_keys.deinit(gpa);

    try std.testing.expect(!dev_keys.contains(h_runtime.slice()));
    try std.testing.expect(dev_keys.contains(h_dev.slice()));

    var lf = try buildLockfileFromGraphs(gpa, "0.17.1", null, &mrefs, null, null, &dev_keys);
    defer lf.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 2), lf.packages.len);
    for (lf.packages) |pkg| {
        if (std.mem.eql(u8, pkg.name, "devlib")) {
            try std.testing.expect(pkg.dev);
        } else {
            try std.testing.expect(!pkg.dev);
        }
    }
}
