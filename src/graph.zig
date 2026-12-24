//! Pure in-memory dependency graph (DAG), lineage conflict detection, JSON export, and `tree`/`why` queries.
//!
//! Zero filesystem or network I/O: callers inject manifest loading via `Loader`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");

pub const Edge = struct {
    dep_name: []const u8,
    status: Status,
    lazy: bool,
    source: zon.Dependency.Source,

    /// Makes illegal combinations of resolved index and missing/unpinned flags unrepresentable.
    pub const Status = union(enum) {
        resolved: usize,
        missing,
        unpinned,
    };

    pub fn targetIdx(self: Edge) ?usize {
        return switch (self.status) {
            .resolved => |idx| idx,
            .missing, .unpinned => null,
        };
    }
};

pub const Node = struct {
    name: []const u8,
    version: []const u8,
    fingerprint: ?hash_mod.Fingerprint,
    minimum_zig_version: ?[]const u8 = null,
    source: Source,
    size_bytes: u64 = 0,
    /// Reachable via at least one non-lazy path from root.
    eager_reachable: bool = false,
    edges: []const Edge,

    /// Makes illegal combinations of remote hash/url vs local path unrepresentable.
    pub const Source = union(enum) {
        root: []const u8,
        remote: struct {
            package_hash: hash_mod.PackageHash,
            url: []const u8,
            pkg_dir: ?[]const u8 = null,
        },
        local_path: struct {
            canonical_path: []const u8,
            rel_path: []const u8,
        },
    };

    pub fn packageHash(self: *const Node) ?*const hash_mod.PackageHash {
        return switch (self.source) {
            .remote => |*r| &r.package_hash,
            .root, .local_path => null,
        };
    }

    pub fn remoteUrl(self: *const Node) ?[]const u8 {
        return switch (self.source) {
            .remote => |r| r.url,
            .root, .local_path => null,
        };
    }

    pub fn localPath(self: *const Node) ?[]const u8 {
        return switch (self.source) {
            .root => |p| p,
            .remote => |r| r.pkg_dir,
            .local_path => |lp| lp.canonical_path,
        };
    }

    pub fn relPath(self: *const Node) ?[]const u8 {
        return switch (self.source) {
            .local_path => |lp| lp.rel_path,
            .root, .remote => null,
        };
    }
};

/// Same package lineage (`fingerprint` / `ProjectId`) resolved to multiple distinct instances.
pub const LineageConflict = struct {
    project_name: []const u8,
    fingerprint_id: u32,
    hashes: []const []const u8,
};

/// Ownership contract: `nodes` is allocated with caller's `gpa` (must be freed);
/// `unresolved_edge` borrows memory owned by `Graph` (do NOT free).
pub const WhyPath = struct {
    /// Chain of node indices from root (index 0) to the target (or parent of a missing target).
    nodes: []const usize,
    /// Set when the matched dependency edge is not materialized locally yet.
    unresolved_edge: ?[]const u8 = null,
    any_lazy: bool,
};

pub const LoadedPackage = struct {
    name: []const u8,
    version: []const u8,
    fingerprint: ?hash_mod.Fingerprint = null,
    minimum_zig_version: ?[]const u8 = null,
    /// Canonical unpacked directory of this package (used to resolve nested relative `.path` deps).
    pkg_dir: ?[]const u8 = null,
    size_bytes: u64 = 0,
    dependencies: []const zon.Dependency,
};

/// Callback interface decoupling graph construction from filesystem layout.
/// `scratch` is a temporary arena freed when `Graph.build` returns; `Graph.build` copies all retained strings.
pub const Loader = struct {
    ctx: *anyopaque,
    loadByHashFn: *const fn (ctx: *anyopaque, scratch: Allocator, pkg_hash: hash_mod.PackageHash) anyerror!?LoadedPackage,
    loadByPathFn: *const fn (ctx: *anyopaque, scratch: Allocator, parent_path: []const u8, rel_path: []const u8) anyerror!?PathResolution,

    pub const PathResolution = struct {
        canonical_path: []const u8,
        package: LoadedPackage,
    };
};

pub const Graph = struct {
    nodes: []const Node,
    conflicts: []const LineageConflict,
    arena_state: std.heap.ArenaAllocator.State,

    /// Builds a self-contained dependency DAG starting from `root`. Caller must call `deinit(gpa)`.
    pub fn build(gpa: Allocator, root: LoadedPackage, root_path: []const u8, loader: Loader) anyerror!Graph {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();

        var scratch_inst: std.heap.ArenaAllocator = .init(gpa);
        defer scratch_inst.deinit();

        var builder: Builder = .{
            .gpa = gpa,
            .arena = arena,
            .scratch = scratch_inst.allocator(),
            .loader = loader,
            .nodes = .empty,
            .by_hash = .empty,
            .by_path = .empty,
            .active_stack = .empty,
        };
        defer builder.deinit();

        const owned_root_path = try arena.dupe(u8, root_path);
        const root_copy = try builder.addNode(.{
            .name = try arena.dupe(u8, root.name),
            .version = try arena.dupe(u8, root.version),
            .fingerprint = root.fingerprint,
            .minimum_zig_version = if (root.minimum_zig_version) |v| try arena.dupe(u8, v) else null,
            .source = .{ .root = owned_root_path },
            .size_bytes = root.size_bytes,
            .eager_reachable = true,
            .edges = &.{},
        });
        try builder.by_path.put(gpa, owned_root_path, root_copy);
        try builder.active_stack.append(gpa, root_copy);
        defer _ = builder.active_stack.pop();

        try builder.populateEdges(root_copy, owned_root_path, root.dependencies, true);

        const conflicts = try detectConflicts(gpa, arena, builder.nodes.items);
        const nodes_owned = try arena.dupe(Node, builder.nodes.items);

        return .{
            .nodes = nodes_owned,
            .conflicts = conflicts,
            .arena_state = arena_inst.state,
        };
    }

    pub fn deinit(self: *Graph, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }

    /// Collects all referenced remote `PackageHash` strings (sorted lexicographically).
    /// Returned slices borrow memory owned by `self`.
    pub fn reachableHashes(self: *const Graph, gpa: Allocator, include_lazy: bool) Allocator.Error![][]const u8 {
        var set: std.StringArrayHashMapUnmanaged(void) = .empty;
        defer set.deinit(gpa);

        for (self.nodes) |*node| {
            if (!include_lazy and !node.eager_reachable) continue;
            if (node.packageHash()) |ph| {
                try set.put(gpa, ph.slice(), {});
            }
            for (node.edges) |*e| {
                if (!include_lazy and e.lazy) continue;
                switch (e.source) {
                    .remote => |*r| if (r.hash) |*ph| try set.put(gpa, ph.slice(), {}),
                    .path => {},
                }
            }
        }

        const out = try gpa.alloc([]const u8, set.count());
        for (set.keys(), 0..) |k, i| out[i] = k;
        std.mem.sortUnstable([]const u8, out, {}, struct {
            fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.lessThan);
        return out;
    }

    /// Finds dependency chains from root to any node or unresolved edge matching `target`.
    /// Capped at `max_paths` to prevent exponential blowup in dense diamond graphs.
    pub fn why(self: *const Graph, gpa: Allocator, target: []const u8) Allocator.Error![]WhyPath {
        return self.whyLimited(gpa, target, 64);
    }

    pub fn whyLimited(self: *const Graph, gpa: Allocator, target: []const u8, max_paths: usize) Allocator.Error![]WhyPath {
        var results: std.ArrayList(WhyPath) = .empty;
        errdefer {
            for (results.items) |r| gpa.free(r.nodes);
            results.deinit(gpa);
        }
        if (self.nodes.len == 0 or max_paths == 0) return results.toOwnedSlice(gpa);

        var path: std.ArrayList(usize) = .empty;
        defer path.deinit(gpa);
        try path.append(gpa, 0);

        try self.dfsWhy(gpa, 0, target, false, max_paths, &path, &results);
        return results.toOwnedSlice(gpa);
    }

    fn dfsWhy(
        self: *const Graph,
        gpa: Allocator,
        node_idx: usize,
        target: []const u8,
        any_lazy: bool,
        max_paths: usize,
        path: *std.ArrayList(usize),
        results: *std.ArrayList(WhyPath),
    ) Allocator.Error!void {
        if (results.items.len >= max_paths) return;
        const node = self.nodes[node_idx];
        for (node.edges) |edge| {
            if (results.items.len >= max_paths) return;
            const next_lazy = any_lazy or edge.lazy;
            switch (edge.status) {
                .resolved => |next_idx| {
                    if (std.mem.findScalar(usize, path.items, next_idx) != null) continue;

                    try path.append(gpa, next_idx);
                    defer _ = path.pop();

                    const child = self.nodes[next_idx];
                    const name_match = std.mem.eql(u8, child.name, target);
                    const alias_match = std.mem.eql(u8, edge.dep_name, target);
                    if (name_match or alias_match) {
                        try results.append(gpa, .{
                            .nodes = try gpa.dupe(usize, path.items),
                            .any_lazy = next_lazy,
                        });
                    }
                    // Continue recursing even after `name_match` so nested lineage conflicts on the same name remain visible.
                    try self.dfsWhy(gpa, next_idx, target, next_lazy, max_paths, path, results);
                },
                .missing, .unpinned => {
                    if (std.mem.eql(u8, edge.dep_name, target)) {
                        try results.append(gpa, .{
                            .nodes = try gpa.dupe(usize, path.items),
                            .unresolved_edge = edge.dep_name,
                            .any_lazy = next_lazy,
                        });
                    }
                },
            }
        }
    }

    /// Renders a dependency tree with eager/lazy markers, sizes, and lineage conflicts.
    pub fn formatTree(self: *const Graph, gpa: Allocator) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);

        if (self.nodes.len == 0) return out.toOwnedSlice(gpa);
        const root = self.nodes[0];
        try out.print(gpa, "{s} v{s}\n", .{ root.name, root.version });

        var visited: std.AutoHashMapUnmanaged(usize, void) = .empty;
        defer visited.deinit(gpa);
        try visited.put(gpa, 0, {});

        try self.renderChildren(gpa, &out, 0, "", &visited);

        if (self.conflicts.len > 0) {
            try out.appendSlice(gpa, "\nLineage conflicts (same fingerprint, multiple versions/sources):\n");
            for (self.conflicts) |c| {
                try out.print(gpa, "  ! {s} (id=0x{x}):\n", .{ c.project_name, c.fingerprint_id });
                for (c.hashes) |h| {
                    try out.print(gpa, "      - {s}\n", .{h});
                }
            }
        }
        return out.toOwnedSlice(gpa);
    }

    /// Serializes the full dependency graph (nodes, edges, and conflicts) as JSON.
    pub fn formatJson(self: *const Graph, gpa: Allocator) Allocator.Error![]u8 {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        errdefer aw.deinit();
        var jw: std.json.Stringify = .{ .writer = &aw.writer, .options = .{ .whitespace = .indent_2 } };

        jw.beginObject() catch return error.OutOfMemory;

        jw.objectField("nodes") catch return error.OutOfMemory;
        jw.beginArray() catch return error.OutOfMemory;
        for (self.nodes, 0..) |*n, idx| {
            jw.beginObject() catch return error.OutOfMemory;
            jw.objectField("id") catch return error.OutOfMemory;
            jw.write(idx) catch return error.OutOfMemory;
            jw.objectField("name") catch return error.OutOfMemory;
            jw.write(n.name) catch return error.OutOfMemory;
            jw.objectField("version") catch return error.OutOfMemory;
            jw.write(n.version) catch return error.OutOfMemory;
            jw.objectField("eager") catch return error.OutOfMemory;
            jw.write(n.eager_reachable) catch return error.OutOfMemory;
            jw.objectField("size_bytes") catch return error.OutOfMemory;
            jw.write(n.size_bytes) catch return error.OutOfMemory;
            if (n.packageHash()) |ph| {
                jw.objectField("hash") catch return error.OutOfMemory;
                jw.write(ph.slice()) catch return error.OutOfMemory;
            }
            if (n.fingerprint) |fp| {
                var hex_buf: [24]u8 = undefined;
                const hex = std.fmt.bufPrint(&hex_buf, "0x{x}", .{fp.int()}) catch unreachable;
                jw.objectField("fingerprint") catch return error.OutOfMemory;
                jw.write(hex) catch return error.OutOfMemory;
            }
            jw.endObject() catch return error.OutOfMemory;
        }
        jw.endArray() catch return error.OutOfMemory;

        jw.objectField("edges") catch return error.OutOfMemory;
        jw.beginArray() catch return error.OutOfMemory;
        for (self.nodes, 0..) |n, from_idx| {
            for (n.edges) |e| {
                jw.beginObject() catch return error.OutOfMemory;
                jw.objectField("from") catch return error.OutOfMemory;
                jw.write(from_idx) catch return error.OutOfMemory;
                jw.objectField("dep_name") catch return error.OutOfMemory;
                jw.write(e.dep_name) catch return error.OutOfMemory;
                jw.objectField("lazy") catch return error.OutOfMemory;
                jw.write(e.lazy) catch return error.OutOfMemory;
                jw.objectField("status") catch return error.OutOfMemory;
                jw.write(@tagName(e.status)) catch return error.OutOfMemory;
                if (e.targetIdx()) |to_idx| {
                    jw.objectField("to") catch return error.OutOfMemory;
                    jw.write(to_idx) catch return error.OutOfMemory;
                }
                jw.endObject() catch return error.OutOfMemory;
            }
        }
        jw.endArray() catch return error.OutOfMemory;

        jw.objectField("conflicts") catch return error.OutOfMemory;
        jw.beginArray() catch return error.OutOfMemory;
        for (self.conflicts) |c| {
            jw.beginObject() catch return error.OutOfMemory;
            jw.objectField("project_name") catch return error.OutOfMemory;
            jw.write(c.project_name) catch return error.OutOfMemory;
            jw.objectField("fingerprint_id") catch return error.OutOfMemory;
            jw.write(c.fingerprint_id) catch return error.OutOfMemory;
            jw.objectField("instances") catch return error.OutOfMemory;
            jw.write(c.hashes) catch return error.OutOfMemory;
            jw.endObject() catch return error.OutOfMemory;
        }
        jw.endArray() catch return error.OutOfMemory;

        jw.endObject() catch return error.OutOfMemory;
        aw.writer.writeByte('\n') catch return error.OutOfMemory;
        return aw.toOwnedSlice();
    }

    fn renderChildren(
        self: *const Graph,
        gpa: Allocator,
        out: *std.ArrayList(u8),
        node_idx: usize,
        prefix: []const u8,
        visited: *std.AutoHashMapUnmanaged(usize, void),
    ) Allocator.Error!void {
        const edges = self.nodes[node_idx].edges;
        for (edges, 0..) |edge, i| {
            const is_last = (i + 1 == edges.len);
            const branch = if (is_last) "└── " else "├── ";
            const lazy_tag = if (edge.lazy) " [lazy]" else "";

            switch (edge.status) {
                .resolved => |child_idx| {
                    const child = &self.nodes[child_idx];
                    const dedup = visited.contains(child_idx);
                    const dedup_tag = if (dedup) " (*)" else "";
                    if (child.packageHash()) |ph| {
                        try out.print(gpa, "{s}{s}{s} ({s} v{s}, {d}B){s}{s} [{s}]\n", .{
                            prefix, branch, edge.dep_name, child.name, child.version, child.size_bytes, lazy_tag, dedup_tag, ph.slice(),
                        });
                    } else {
                        try out.print(gpa, "{s}{s}{s} ({s} v{s}, path){s}{s}\n", .{
                            prefix, branch, edge.dep_name, child.name, child.version, lazy_tag, dedup_tag,
                        });
                    }
                    if (!dedup and child.edges.len > 0) {
                        try visited.put(gpa, child_idx, {});
                        const next_prefix = try gpa.print("{s}{s}", .{ prefix, if (is_last) "    " else "│   " });
                        defer gpa.free(next_prefix);
                        try self.renderChildren(gpa, out, child_idx, next_prefix, visited);
                    } else if (!dedup) {
                        try visited.put(gpa, child_idx, {});
                    }
                },
                .missing => try out.print(gpa, "{s}{s}{s} (missing){s}\n", .{ prefix, branch, edge.dep_name, lazy_tag }),
                .unpinned => try out.print(gpa, "{s}{s}{s} (unpinned){s}\n", .{ prefix, branch, edge.dep_name, lazy_tag }),
            }
        }
    }
};

const Builder = struct {
    gpa: Allocator,
    arena: Allocator,
    scratch: Allocator,
    loader: Loader,
    nodes: std.ArrayList(Node),
    by_hash: std.StringHashMapUnmanaged(usize),
    by_path: std.StringHashMapUnmanaged(usize),
    active_stack: std.ArrayList(usize),

    fn deinit(self: *Builder) void {
        self.nodes.deinit(self.gpa);
        self.by_hash.deinit(self.gpa);
        self.by_path.deinit(self.gpa);
        self.active_stack.deinit(self.gpa);
    }

    fn addNode(self: *Builder, node: Node) Allocator.Error!usize {
        const idx = self.nodes.items.len;
        try self.nodes.append(self.gpa, node);
        return idx;
    }

    fn dupeSource(self: *Builder, source: zon.Dependency.Source) Allocator.Error!zon.Dependency.Source {
        return switch (source) {
            .remote => |r| .{ .remote = .{
                .url = try self.arena.dupe(u8, r.url),
                .hash = r.hash,
            } },
            .path => |p| .{ .path = try self.arena.dupe(u8, p) },
        };
    }

    fn populateEdges(
        self: *Builder,
        parent_idx: usize,
        parent_path: ?[]const u8,
        deps: []const zon.Dependency,
        parent_eager: bool,
    ) anyerror!void {
        var edges: std.ArrayList(Edge) = .empty;
        defer edges.deinit(self.gpa);

        for (deps) |dep| {
            const edge_eager = parent_eager and !dep.lazy;
            const owned_name = try self.arena.dupe(u8, dep.name);
            const owned_source = try self.dupeSource(dep.source);

            switch (dep.source) {
                .remote => |r| {
                    if (r.hash) |ph| {
                        if (self.by_hash.get(ph.slice())) |existing_idx| {
                            if (std.mem.findScalar(usize, self.active_stack.items, existing_idx) != null) {
                                return error.DependencyCycle;
                            }
                            if (edge_eager) self.markEagerRecursive(existing_idx);
                            try edges.append(self.gpa, .{
                                .dep_name = owned_name,
                                .status = .{ .resolved = existing_idx },
                                .lazy = dep.lazy,
                                .source = owned_source,
                            });
                            continue;
                        }

                        if (try self.loader.loadByHashFn(self.loader.ctx, self.scratch, ph)) |loaded| {
                            const owned_pkg_dir: ?[]const u8 = if (loaded.pkg_dir) |d| try self.arena.dupe(u8, d) else null;
                            const idx = try self.addNode(.{
                                .name = try self.arena.dupe(u8, loaded.name),
                                .version = try self.arena.dupe(u8, loaded.version),
                                .fingerprint = loaded.fingerprint,
                                .minimum_zig_version = if (loaded.minimum_zig_version) |v| try self.arena.dupe(u8, v) else null,
                                .source = .{ .remote = .{
                                    .package_hash = ph,
                                    .url = try self.arena.dupe(u8, r.url),
                                    .pkg_dir = owned_pkg_dir,
                                } },
                                .size_bytes = loaded.size_bytes,
                                .eager_reachable = edge_eager,
                                .edges = &.{},
                            });
                            try self.by_hash.put(self.gpa, try self.arena.dupe(u8, ph.slice()), idx);
                            if (owned_pkg_dir) |d| try self.by_path.put(self.gpa, d, idx);
                            try self.active_stack.append(self.gpa, idx);
                            defer _ = self.active_stack.pop();

                            try self.populateEdges(idx, owned_pkg_dir, loaded.dependencies, edge_eager);
                            try edges.append(self.gpa, .{
                                .dep_name = owned_name,
                                .status = .{ .resolved = idx },
                                .lazy = dep.lazy,
                                .source = owned_source,
                            });
                        } else {
                            try edges.append(self.gpa, .{
                                .dep_name = owned_name,
                                .status = .missing,
                                .lazy = dep.lazy,
                                .source = owned_source,
                            });
                        }
                    } else {
                        try edges.append(self.gpa, .{
                            .dep_name = owned_name,
                            .status = .unpinned,
                            .lazy = dep.lazy,
                            .source = owned_source,
                        });
                    }
                },
                .path => |rel| {
                    const base = parent_path orelse {
                        try edges.append(self.gpa, .{
                            .dep_name = owned_name,
                            .status = .missing,
                            .lazy = dep.lazy,
                            .source = owned_source,
                        });
                        continue;
                    };
                    if (try self.loader.loadByPathFn(self.loader.ctx, self.scratch, base, rel)) |resolved| {
                        const canon = try self.arena.dupe(u8, resolved.canonical_path);
                        if (self.by_path.get(canon)) |existing_idx| {
                            if (std.mem.findScalar(usize, self.active_stack.items, existing_idx) != null) {
                                return error.DependencyCycle;
                            }
                            if (edge_eager) self.markEagerRecursive(existing_idx);
                            try edges.append(self.gpa, .{
                                .dep_name = owned_name,
                                .status = .{ .resolved = existing_idx },
                                .lazy = dep.lazy,
                                .source = owned_source,
                            });
                            continue;
                        }

                        const idx = try self.addNode(.{
                            .name = try self.arena.dupe(u8, resolved.package.name),
                            .version = try self.arena.dupe(u8, resolved.package.version),
                            .fingerprint = resolved.package.fingerprint,
                            .minimum_zig_version = if (resolved.package.minimum_zig_version) |v| try self.arena.dupe(u8, v) else null,
                            .source = .{ .local_path = .{
                                .canonical_path = canon,
                                .rel_path = try self.arena.dupe(u8, rel),
                            } },
                            .size_bytes = resolved.package.size_bytes,
                            .eager_reachable = edge_eager,
                            .edges = &.{},
                        });
                        try self.by_path.put(self.gpa, canon, idx);
                        try self.active_stack.append(self.gpa, idx);
                        defer _ = self.active_stack.pop();

                        try self.populateEdges(idx, canon, resolved.package.dependencies, edge_eager);
                        try edges.append(self.gpa, .{
                            .dep_name = owned_name,
                            .status = .{ .resolved = idx },
                            .lazy = dep.lazy,
                            .source = owned_source,
                        });
                    } else {
                        try edges.append(self.gpa, .{
                            .dep_name = owned_name,
                            .status = .missing,
                            .lazy = dep.lazy,
                            .source = owned_source,
                        });
                    }
                },
            }
        }

        self.nodes.items[parent_idx].edges = try self.arena.dupe(Edge, edges.items);
    }

    fn markEagerRecursive(self: *Builder, idx: usize) void {
        if (self.nodes.items[idx].eager_reachable) return;
        self.nodes.items[idx].eager_reachable = true;
        for (self.nodes.items[idx].edges) |e| {
            if (!e.lazy) {
                if (e.targetIdx()) |child| self.markEagerRecursive(child);
            }
        }
    }
};

fn detectConflicts(gpa: Allocator, arena: Allocator, nodes: []const Node) Allocator.Error![]const LineageConflict {
    const Bucket = struct {
        project_name: []const u8,
        fingerprint_id: u32,
        instances: std.StringArrayHashMapUnmanaged(void) = .empty,
    };
    var buckets: std.AutoArrayHashMapUnmanaged(u64, Bucket) = .empty;
    defer {
        for (buckets.values()) |*b| b.instances.deinit(gpa);
        buckets.deinit(gpa);
    }

    if (nodes.len <= 1) return &.{};
    for (nodes[1..]) |*node| {
        const lineage_fp: hash_mod.Fingerprint = if (node.fingerprint) |fp|
            fp
        else if (node.packageHash()) |ph|
            ph.fingerprint()
        else
            continue;

        // Use canonical path for local nodes so two distinct directories sharing a relative string still conflict.
        const instance_id: []const u8 = switch (node.source) {
            .remote => |*r| try arena.dupe(u8, r.package_hash.slice()),
            .local_path => |lp| try arena.print("path:{s}", .{lp.canonical_path}),
            .root => continue,
        };

        const gop = try buckets.getOrPut(gpa, lineage_fp.int());
        if (!gop.found_existing) {
            gop.value_ptr.* = .{
                .project_name = try arena.dupe(u8, node.name),
                .fingerprint_id = lineage_fp.id,
            };
        }
        try gop.value_ptr.instances.put(gpa, instance_id, {});
    }

    var conflicts: std.ArrayList(LineageConflict) = .empty;
    for (buckets.values()) |b| {
        if (b.instances.count() > 1) {
            const list = try arena.dupe([]const u8, b.instances.keys());
            std.mem.sortUnstable([]const u8, list, {}, struct {
                fn lessThan(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.lessThan(u8, x, y);
                }
            }.lessThan);
            try conflicts.append(arena, .{
                .project_name = b.project_name,
                .fingerprint_id = b.fingerprint_id,
                .hashes = list,
            });
        }
    }
    std.mem.sortUnstable(LineageConflict, conflicts.items, {}, struct {
        fn lessThan(_: void, a: LineageConflict, b: LineageConflict) bool {
            const ord = std.mem.order(u8, a.project_name, b.project_name);
            if (ord != .eq) return ord == .lt;
            return a.fingerprint_id < b.fingerprint_id;
        }
    }.lessThan);
    return conflicts.toOwnedSlice(arena);
}

test "graph detects remote+path and same-rel-path lineage conflicts, renders tree/JSON, and reports reachableHashes" {
    const gpa = std.testing.allocator;

    const fp_core: hash_mod.Fingerprint = .{ .id = 0x9999, .checksum = std.hash.Crc32.hash("core") };
    const h_a = try hash_mod.PackageHash.init(@splat(0x11), "alpha", "1.0.0", 0x1001, 100);
    const h_c1 = try hash_mod.PackageHash.init(@splat(0x33), "core", "1.0.0", fp_core.id, 50);

    const Fixture = struct {
        h_a: hash_mod.PackageHash,
        h_c1: hash_mod.PackageHash,
        fp_core: hash_mod.Fingerprint,
        seen_parent_for_sub: ?[]const u8 = null,

        fn loadByHash(ctx: *anyopaque, arena: Allocator, ph: hash_mod.PackageHash) anyerror!?LoadedPackage {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (ph.eql(&self.h_a)) {
                const deps = try arena.dupe(zon.Dependency, &.{
                    .{ .name = "core", .source = .{ .remote = .{ .url = "https://ex/c1.tar.gz", .hash = self.h_c1 } } },
                    .{ .name = "sub", .source = .{ .path = "../shared" } },
                    .{ .name = "ghost", .lazy = true, .source = .{ .remote = .{ .url = "https://ex/g.tar.gz", .hash = try hash_mod.PackageHash.init(@splat(0x77), "ghost", "0.1.0", 0x7777, 10) } } },
                });
                return .{ .name = "alpha", .version = "1.0.0", .pkg_dir = "/app/zig-pkg/alpha", .size_bytes = 100, .dependencies = deps };
            }
            if (ph.eql(&self.h_c1)) {
                return .{ .name = "core", .version = "1.0.0", .fingerprint = self.fp_core, .size_bytes = 50, .dependencies = &.{} };
            }
            return null;
        }

        fn loadByPath(ctx: *anyopaque, arena: Allocator, parent_path: []const u8, rel: []const u8) anyerror!?Loader.PathResolution {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (std.mem.eql(u8, rel, "../shared")) {
                if (std.mem.eql(u8, parent_path, "/app/zig-pkg/alpha")) {
                    self.seen_parent_for_sub = "/app/zig-pkg/alpha";
                    return .{ .canonical_path = "/app/zig-pkg/shared", .package = .{ .name = "core", .version = "1.2.0", .fingerprint = self.fp_core, .dependencies = &.{} } };
                }
                _ = arena;
                return .{
                    .canonical_path = "/local_shared",
                    .package = .{ .name = "core", .version = "1.1.0", .fingerprint = self.fp_core, .dependencies = &.{} },
                };
            }
            return null;
        }
    };

    var fixture: Fixture = .{ .h_a = h_a, .h_c1 = h_c1, .fp_core = fp_core };
    const root_deps = [_]zon.Dependency{
        .{ .name = "alpha", .source = .{ .remote = .{ .url = "https://ex/a.tar.gz", .hash = h_a } } },
        .{ .name = "local_core", .source = .{ .path = "../shared" } },
    };

    var g = try Graph.build(gpa, .{ .name = "app", .version = "0.1.0", .dependencies = &root_deps }, "/app", .{
        .ctx = &fixture,
        .loadByHashFn = Fixture.loadByHash,
        .loadByPathFn = Fixture.loadByPath,
    });
    defer g.deinit(gpa);

    try std.testing.expectEqualStrings("/app/zig-pkg/alpha", fixture.seen_parent_for_sub.?);
    // All 3 distinct instances of `core` (1 remote + 2 local paths sharing `"../shared"` rel_path) must be reported.
    try std.testing.expectEqual(@as(usize, 1), g.conflicts.len);
    try std.testing.expectEqual(@as(usize, 3), g.conflicts[0].hashes.len);

    const eager_hashes = try g.reachableHashes(gpa, false);
    defer gpa.free(eager_hashes);
    try std.testing.expectEqual(@as(usize, 2), eager_hashes.len);

    const all_hashes = try g.reachableHashes(gpa, true);
    defer gpa.free(all_hashes);
    try std.testing.expectEqual(@as(usize, 3), all_hashes.len);

    const tree = try g.formatTree(gpa);
    defer gpa.free(tree);
    try std.testing.expect(std.mem.find(u8, tree, "ghost (missing) [lazy]") != null);
    try std.testing.expect(std.mem.find(u8, tree, "Lineage conflicts") != null);

    const ghost_paths = try g.why(gpa, "ghost");
    defer {
        for (ghost_paths) |p| gpa.free(p.nodes);
        gpa.free(ghost_paths);
    }
    try std.testing.expectEqual(@as(usize, 1), ghost_paths.len);
    try std.testing.expectEqualStrings("ghost", ghost_paths[0].unresolved_edge.?);
    try std.testing.expect(ghost_paths[0].any_lazy);

    const json = try g.formatJson(gpa);
    defer gpa.free(json);
    var parsed = try std.json.parseFromSlice(std.json.Value, gpa, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 5), parsed.value.object.get("edges").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 1), parsed.value.object.get("conflicts").?.array.items.len);
}

test "graph detects both local .path cycles and mixed remote -> path -> remote cycles" {
    const gpa = std.testing.allocator;
    const h_a = try hash_mod.PackageHash.init(@splat(0xaa), "rem_a", "1.0.0", 0x1111, 10);

    const MixedCycleFixture = struct {
        h_a: hash_mod.PackageHash,
        fn loadByHash(ctx: *anyopaque, arena: Allocator, ph: hash_mod.PackageHash) anyerror!?LoadedPackage {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (ph.eql(&self.h_a)) {
                const deps = try arena.dupe(zon.Dependency, &.{.{ .name = "b", .source = .{ .path = "../b" } }});
                return .{ .name = "rem_a", .version = "1.0.0", .pkg_dir = "/zig-pkg/rem_a", .dependencies = deps };
            }
            return null;
        }
        fn loadByPath(ctx: *anyopaque, arena: Allocator, _: []const u8, _: []const u8) anyerror!?Loader.PathResolution {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const deps = try arena.dupe(zon.Dependency, &.{.{ .name = "rem_a", .source = .{ .remote = .{ .url = "https://ex/a.tar.gz", .hash = self.h_a } } }});
            return .{ .canonical_path = "/b", .package = .{ .name = "b", .version = "0.1.0", .dependencies = deps } };
        }
    };

    var fix: MixedCycleFixture = .{ .h_a = h_a };
    const root_deps = [_]zon.Dependency{.{ .name = "rem_a", .source = .{ .remote = .{ .url = "https://ex/a.tar.gz", .hash = h_a } } }};
    try std.testing.expectError(
        error.DependencyCycle,
        Graph.build(gpa, .{ .name = "root", .version = "0.1.0", .dependencies = &root_deps }, "/root", .{
            .ctx = &fix,
            .loadByHashFn = MixedCycleFixture.loadByHash,
            .loadByPathFn = MixedCycleFixture.loadByPath,
        }),
    );

    // Pure local `.path` cycle (`root -> /a -> /root`).
    const LocalCycleFixture = struct {
        fn loadByHash(_: *anyopaque, _: Allocator, _: hash_mod.PackageHash) anyerror!?LoadedPackage {
            return null;
        }
        fn loadByPath(_: *anyopaque, scratch: Allocator, _: []const u8, rel: []const u8) anyerror!?Loader.PathResolution {
            if (std.mem.eql(u8, rel, "../a")) {
                const deps = try scratch.dupe(zon.Dependency, &.{.{ .name = "back", .source = .{ .path = "../root" } }});
                return .{ .canonical_path = "/a", .package = .{ .name = "a", .version = "0.1.0", .dependencies = deps } };
            }
            return .{ .canonical_path = "/root", .package = .{ .name = "root", .version = "0.1.0", .dependencies = &.{} } };
        }
    };
    var local_ctx: u8 = 0;
    const local_deps = [_]zon.Dependency{.{ .name = "a", .source = .{ .path = "../a" } }};
    try std.testing.expectError(
        error.DependencyCycle,
        Graph.build(gpa, .{ .name = "root", .version = "0.1.0", .dependencies = &local_deps }, "/root", .{
            .ctx = &local_ctx,
            .loadByHashFn = LocalCycleFixture.loadByHash,
            .loadByPathFn = LocalCycleFixture.loadByPath,
        }),
    );
}
