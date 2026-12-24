//! Declarative high-priority package manifest (`rig.zon`) parser, deterministic serializer,
//! comment-preserving editor, and `rig init` generator.
//!
//! `rig.zon` is a flat logical superset of `build.zig.zon` serving as both the authoring
//! single source of truth and a self-contained package discovery manifest; `build.zig.zon`
//! acts as the lower-level Zig carrier synced by `rig sync`.

const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");

pub const RegistryAuth = union(enum) {
    none,
    /// Uses `RIG_REGISTRY_<UPPER_NAME>_TOKEN`, falling back to `RIG_REGISTRY_TOKEN`.
    env_token,
    /// Explicit environment variable name holding a Bearer token.
    env: []const u8,
};

pub const Registry = struct {
    name: []const u8,
    url: []const u8,
    auth: RegistryAuth = .none,
};

/// Mutually exclusive Git reference selector; `.version` enables SemVer tag resolution (VCS mode).
pub const GitRef = union(enum) {
    default,
    tag: []const u8,
    rev: []const u8,
    branch: []const u8,
    version: []const u8,
};

pub const GitSource = struct {
    url: []const u8,
    ref: GitRef = .default,

    pub fn clone(self: GitSource, arena: Allocator) Allocator.Error!GitSource {
        return .{
            .url = try arena.dupe(u8, self.url),
            .ref = switch (self.ref) {
                .default => .default,
                .tag => |t| .{ .tag = try arena.dupe(u8, t) },
                .rev => |rv| .{ .rev = try arena.dupe(u8, rv) },
                .branch => |br| .{ .branch = try arena.dupe(u8, br) },
                .version => |v| .{ .version = try arena.dupe(u8, v) },
            },
        };
    }
};

pub const DepSpec = struct {
    name: []const u8,
    lazy: bool = false,
    /// Optional lineage pin to disambiguate identically named packages across registries.
    fingerprint: ?hash_mod.Fingerprint = null,
    source: Source,

    pub const Source = union(enum) {
        registry: struct {
            registry: []const u8 = "default",
            version: []const u8,
        },
        git: GitSource,
        url: []const u8,
        path: []const u8,
        /// Inherits the dependency declaration from root `.workspace.dependencies`.
        workspace,
    };

    pub fn clone(self: DepSpec, arena: Allocator) Allocator.Error!DepSpec {
        return .{
            .name = try arena.dupe(u8, self.name),
            .lazy = self.lazy,
            .fingerprint = self.fingerprint,
            .source = switch (self.source) {
                .registry => |r| .{ .registry = .{
                    .registry = try arena.dupe(u8, r.registry),
                    .version = try arena.dupe(u8, r.version),
                } },
                .git => |g| .{ .git = try g.clone(arena) },
                .url => |u| .{ .url = try arena.dupe(u8, u) },
                .path => |p| .{ .path = try arena.dupe(u8, p) },
                .workspace => .workspace,
            },
        };
    }
};

pub const OverrideSpec = struct {
    name: []const u8,
    fingerprint: ?hash_mod.Fingerprint = null,
    target: Target,

    pub const Target = union(enum) {
        version: struct {
            version: []const u8,
            registry: ?[]const u8 = null,
        },
        path: []const u8,
        url: []const u8,
        git: GitSource,
    };
};

pub const PatchSpec = struct {
    name: []const u8,
    path: []const u8,
};

pub const VendorConfig = struct {
    dir: []const u8 = "zig-pkg",
    include_lazy: bool = false,
};

/// Top-level string field that may either specify a literal value or inherit from root `.workspace`.
pub const InheritableString = union(enum) {
    value: []const u8,
    workspace,
};

pub const WorkspaceConfig = struct {
    members: []const []const u8 = &.{},
    exclude: []const []const u8 = &.{},
    version: ?[]const u8 = null,
    zig_version: ?[]const u8 = null,
    dependencies: []const DepSpec = &.{},
};

pub const RigManifest = struct {
    schema: u32 = 1,
    /// Cold package identity (verified against `build.zig.zon`, never silently overwritten on mismatch).
    name: ?[]const u8 = null,
    fingerprint: ?hash_mod.Fingerprint = null,
    /// Hot build fields (`rig.zon` high-priority; projected to `build.zig.zon` by `rig sync`).
    version: ?InheritableString = null,
    /// Single source of truth for Zig compiler compatibility (SemVer range or `.{ .workspace = true }`).
    /// Enforced locally and in index shards; its closed lower bound projects to `build.zig.zon` `.minimum_zig_version`.
    zig_version: ?InheritableString = null,
    paths: ?[]const []const u8 = null,
    /// Package discovery and compliance metadata (`rig.zon`-only).
    description: ?[]const u8 = null,
    license: ?[]const u8 = null,
    keywords: []const []const u8 = &.{},
    repository: ?[]const u8 = null,
    homepage: ?[]const u8 = null,
    registries: []const Registry = &.{},
    proxies: []const []const u8 = &.{},
    dependencies: []const DepSpec = &.{},
    /// Development/test/benchmark dependencies resolved locally but excluded from published index shards.
    dev_dependencies: []const DepSpec = &.{},
    overrides: []const OverrideSpec = &.{},
    patches: []const PatchSpec = &.{},
    workspace: WorkspaceConfig = .{},
    vendor: VendorConfig = .{},
    arena_state: ?std.heap.ArenaAllocator.State = null,

    pub const ParseError = error{
        InvalidSyntax,
        InvalidRoot,
        InvalidField,
        UnknownField,
        DuplicateField,
        InvalidDependency,
        UnsupportedSchema,
        FingerprintChecksumMismatch,
        OutOfMemory,
    };

    pub fn parse(gpa: Allocator, source: []const u8) ParseError!RigManifest {
        var pz = try zon.ParsedZon.parse(gpa, source);
        defer pz.deinit(gpa);

        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();
        const reader = pz.reader();

        var root_buf: [2]Ast.Node.Index = undefined;
        const root_struct = pz.rootStruct(&root_buf);

        var schema: u32 = 1;
        var name: ?[]const u8 = null;
        var fingerprint: ?hash_mod.Fingerprint = null;
        var version: ?InheritableString = null;
        var zig_version: ?InheritableString = null;
        var has_paths = false;
        var paths_list: std.ArrayList([]const u8) = .empty;
        var description: ?[]const u8 = null;
        var license: ?[]const u8 = null;
        var keywords: std.ArrayList([]const u8) = .empty;
        var repository: ?[]const u8 = null;
        var homepage: ?[]const u8 = null;
        var registries: std.ArrayList(Registry) = .empty;
        var proxies: std.ArrayList([]const u8) = .empty;
        var deps: std.ArrayList(DepSpec) = .empty;
        var dev_deps: std.ArrayList(DepSpec) = .empty;
        var overrides: std.ArrayList(OverrideSpec) = .empty;
        var patches: std.ArrayList(PatchSpec) = .empty;
        var workspace_cfg: WorkspaceConfig = .{};
        var vendor: VendorConfig = .{};
        var seen_top: std.StringHashMapUnmanaged(void) = .empty;

        for (root_struct.ast.fields) |field_node| {
            const field_name = try reader.fieldName(arena, field_node);
            const gop = try seen_top.getOrPut(arena, field_name);
            if (gop.found_existing) return error.DuplicateField;

            if (std.mem.eql(u8, field_name, "schema")) {
                const raw_schema = try reader.uint64(field_node);
                if (raw_schema != 1) return error.UnsupportedSchema;
                schema = 1;
            } else if (std.mem.eql(u8, field_name, "name")) {
                name = try reader.enumOrString(arena, field_node);
            } else if (std.mem.eql(u8, field_name, "fingerprint")) {
                fingerprint = hash_mod.Fingerprint.fromInt(try reader.uint64(field_node));
            } else if (std.mem.eql(u8, field_name, "version")) {
                version = try parseInheritableString(arena, reader, field_node);
            } else if (std.mem.eql(u8, field_name, "zig_version")) {
                zig_version = try parseInheritableString(arena, reader, field_node);
            } else if (std.mem.eql(u8, field_name, "paths")) {
                has_paths = true;
                try reader.stringArray(arena, field_node, &paths_list);
            } else if (std.mem.eql(u8, field_name, "description")) {
                description = try reader.string(arena, field_node);
            } else if (std.mem.eql(u8, field_name, "license")) {
                license = try reader.string(arena, field_node);
            } else if (std.mem.eql(u8, field_name, "keywords")) {
                try reader.stringArray(arena, field_node, &keywords);
            } else if (std.mem.eql(u8, field_name, "repository")) {
                repository = try reader.string(arena, field_node);
            } else if (std.mem.eql(u8, field_name, "homepage")) {
                homepage = try reader.string(arena, field_node);
            } else if (std.mem.eql(u8, field_name, "registries")) {
                try parseRegistries(arena, reader, field_node, &registries);
            } else if (std.mem.eql(u8, field_name, "proxies")) {
                try reader.stringArray(arena, field_node, &proxies);
            } else if (std.mem.eql(u8, field_name, "dependencies")) {
                try parseDependencies(arena, reader, field_node, &deps);
            } else if (std.mem.eql(u8, field_name, "dev_dependencies")) {
                try parseDependencies(arena, reader, field_node, &dev_deps);
            } else if (std.mem.eql(u8, field_name, "overrides")) {
                try parseOverrides(arena, reader, field_node, &overrides);
            } else if (std.mem.eql(u8, field_name, "patches")) {
                try parsePatches(arena, reader, field_node, &patches);
            } else if (std.mem.eql(u8, field_name, "workspace")) {
                workspace_cfg = try parseWorkspace(arena, reader, field_node);
            } else if (std.mem.eql(u8, field_name, "vendor")) {
                vendor = try parseVendor(arena, reader, field_node);
            } else {
                return error.UnknownField;
            }
        }

        if (name) |n| {
            if (fingerprint) |fp| {
                if (!fp.validate(n)) return error.FingerprintChecksumMismatch;
            }
        }
        // Reject duplicate dependency names across `dependencies` and `dev_dependencies`.
        for (dev_deps.items) |dd| {
            if (hasName(DepSpec, deps.items, dd.name)) return error.DuplicateField;
        }

        return .{
            .schema = schema,
            .name = name,
            .fingerprint = fingerprint,
            .version = version,
            .zig_version = zig_version,
            .paths = if (has_paths) try paths_list.toOwnedSlice(arena) else null,
            .description = description,
            .license = license,
            .keywords = try keywords.toOwnedSlice(arena),
            .repository = repository,
            .homepage = homepage,
            .registries = try registries.toOwnedSlice(arena),
            .proxies = try proxies.toOwnedSlice(arena),
            .dependencies = try deps.toOwnedSlice(arena),
            .dev_dependencies = try dev_deps.toOwnedSlice(arena),
            .overrides = try overrides.toOwnedSlice(arena),
            .patches = try patches.toOwnedSlice(arena),
            .workspace = workspace_cfg,
            .vendor = vendor,
            .arena_state = arena_inst.state,
        };
    }

    pub fn deinit(self: *RigManifest, gpa: Allocator) void {
        if (self.arena_state) |s| s.promote(gpa).deinit();
        self.* = undefined;
    }

    /// Generates an initial `rig.zon` by importing package metadata and dependencies from `build.zig.zon`.
    pub fn initFromBuildManifest(
        gpa: Allocator,
        build_man: *const zon.Manifest,
        zig_version_constraint: ?[]const u8,
    ) Allocator.Error![]u8 {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        defer arena_inst.deinit();
        const arena = arena_inst.allocator();

        var deps: std.ArrayList(DepSpec) = .empty;
        for (build_man.dependencies) |d| {
            const spec: DepSpec = switch (d.source) {
                .remote => |r| .{
                    .name = d.name,
                    .lazy = d.lazy,
                    .source = .{ .url = r.url },
                },
                .path => |p| .{
                    .name = d.name,
                    .lazy = d.lazy,
                    .source = .{ .path = p },
                },
            };
            try deps.append(arena, spec);
        }

        const derived_zig: ?[]const u8 = if (zig_version_constraint) |z|
            z
        else if (build_man.minimum_zig_version_raw) |m|
            try arena.print(">={s}", .{m})
        else
            null;

        const man: RigManifest = .{
            .schema = 1,
            .name = build_man.name,
            .version = .{ .value = build_man.version_raw },
            .fingerprint = build_man.fingerprint,
            .zig_version = if (derived_zig) |z| .{ .value = z } else null,
            .paths = if (build_man.paths.len > 0) build_man.paths else null,
            .dependencies = deps.items,
        };
        return man.formatZon(gpa);
    }

    /// Deterministically formats `rig.zon` with all keyed sections sorted lexicographically.
    pub fn formatZon(self: *const RigManifest, gpa: Allocator) Allocator.Error![]u8 {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        defer arena_inst.deinit();
        const arena = arena_inst.allocator();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);

        try out.appendSlice(gpa, ".{\n");
        try out.print(gpa, "    .schema = {d},\n", .{self.schema});
        if (self.name) |n| {
            try out.print(gpa, "    .name = .{s},\n", .{try zon.formatZonKey(arena, n)});
        }
        if (self.version) |v| {
            try writeInheritableStringLine(gpa, arena, &out, "    ", "version", v);
        }
        if (self.fingerprint) |fp| {
            try out.print(gpa, "    .fingerprint = 0x{x},\n", .{fp.int()});
        }
        if (self.zig_version) |zv| {
            try writeInheritableStringLine(gpa, arena, &out, "    ", "zig_version", zv);
        }
        if (self.paths) |paths| {
            const lit = try zon.formatZonStringArray(arena, paths, "    ");
            try out.print(gpa, "    .paths = {s},\n", .{lit});
        }
        if (self.description) |desc| {
            try out.print(gpa, "    .description = {s},\n", .{try zon.formatZonString(arena, desc)});
        }
        if (self.license) |lic| {
            try out.print(gpa, "    .license = {s},\n", .{try zon.formatZonString(arena, lic)});
        }
        if (self.keywords.len > 0) {
            try writeStringArrayLine(gpa, arena, &out, "    ", "keywords", self.keywords);
        }
        if (self.repository) |repo| {
            try out.print(gpa, "    .repository = {s},\n", .{try zon.formatZonString(arena, repo)});
        }
        if (self.homepage) |hp| {
            try out.print(gpa, "    .homepage = {s},\n", .{try zon.formatZonString(arena, hp)});
        }

        if (self.registries.len > 0) {
            const sorted = try dupeSortedByName(Registry, arena, self.registries);
            try out.appendSlice(gpa, "    .registries = .{\n");
            for (sorted) |r| {
                const key = try zon.formatZonKey(arena, r.name);
                const url_s = try zon.formatZonString(arena, r.url);
                switch (r.auth) {
                    .none => try out.print(gpa, "        .{s} = {s},\n", .{ key, url_s }),
                    .env_token => try out.print(gpa, "        .{s} = .{{ .url = {s}, .auth = .env_token }},\n", .{ key, url_s }),
                    .env => |ev| try out.print(gpa, "        .{s} = .{{ .url = {s}, .auth = .{{ .env = {s} }} }},\n", .{
                        key, url_s, try zon.formatZonString(arena, ev),
                    }),
                }
            }
            try out.appendSlice(gpa, "    },\n");
        }

        if (self.proxies.len > 0) {
            try out.appendSlice(gpa, "    .proxies = .{");
            for (self.proxies, 0..) |p, i| {
                if (i > 0) try out.appendSlice(gpa, ",");
                try out.print(gpa, " {s}", .{try zon.formatZonString(arena, p)});
            }
            try out.appendSlice(gpa, " },\n");
        }

        if (self.dependencies.len > 0) {
            try writeDepSection(gpa, arena, &out, "    ", "dependencies", self.dependencies);
        }
        if (self.dev_dependencies.len > 0) {
            try writeDepSection(gpa, arena, &out, "    ", "dev_dependencies", self.dev_dependencies);
        }

        if (self.overrides.len > 0) {
            const sorted = try dupeSortedByName(OverrideSpec, arena, self.overrides);
            try out.appendSlice(gpa, "    .overrides = .{\n");
            for (sorted) |o| {
                const key = try zon.formatZonKey(arena, o.name);
                try out.print(gpa, "        .{s} = .{{", .{key});
                switch (o.target) {
                    .version => |v| {
                        if (v.registry) |reg| {
                            try out.print(gpa, " .registry = .{s},", .{try zon.formatZonKey(arena, reg)});
                        }
                        try out.print(gpa, " .version = {s}", .{try zon.formatZonString(arena, v.version)});
                    },
                    .path => |p| try out.print(gpa, " .path = {s}", .{try zon.formatZonString(arena, p)}),
                    .url => |u| try out.print(gpa, " .url = {s}", .{try zon.formatZonString(arena, u)}),
                    .git => |g| try writeGitFields(gpa, arena, &out, g),
                }
                if (o.fingerprint) |fp| {
                    try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
                }
                try out.appendSlice(gpa, " },\n");
            }
            try out.appendSlice(gpa, "    },\n");
        }

        if (self.patches.len > 0) {
            const sorted = try dupeSortedByName(PatchSpec, arena, self.patches);
            try out.appendSlice(gpa, "    .patches = .{\n");
            for (sorted) |p| {
                try out.print(gpa, "        .{s} = {s},\n", .{
                    try zon.formatZonKey(arena, p.name),
                    try zon.formatZonString(arena, p.path),
                });
            }
            try out.appendSlice(gpa, "    },\n");
        }

        if (self.workspace.members.len > 0 or
            self.workspace.exclude.len > 0 or
            self.workspace.version != null or
            self.workspace.zig_version != null or
            self.workspace.dependencies.len > 0)
        {
            try out.appendSlice(gpa, "    .workspace = .{\n");
            if (self.workspace.version) |wv| {
                try out.print(gpa, "        .version = {s},\n", .{try zon.formatZonString(arena, wv)});
            }
            if (self.workspace.zig_version) |wzv| {
                try out.print(gpa, "        .zig_version = {s},\n", .{try zon.formatZonString(arena, wzv)});
            }
            if (self.workspace.members.len > 0) {
                try writeStringArrayLine(gpa, arena, &out, "        ", "members", self.workspace.members);
            }
            if (self.workspace.exclude.len > 0) {
                try writeStringArrayLine(gpa, arena, &out, "        ", "exclude", self.workspace.exclude);
            }
            if (self.workspace.dependencies.len > 0) {
                try writeDepSection(gpa, arena, &out, "        ", "dependencies", self.workspace.dependencies);
            }
            try out.appendSlice(gpa, "    },\n");
        }

        if (!std.mem.eql(u8, self.vendor.dir, "zig-pkg") or self.vendor.include_lazy) {
            try out.print(gpa, "    .vendor = .{{ .dir = {s}, .include_lazy = {} }},\n", .{
                try zon.formatZonString(arena, self.vendor.dir),
                self.vendor.include_lazy,
            });
        }

        try out.appendSlice(gpa, "}\n");
        return out.toOwnedSlice(gpa);
    }

    pub fn findRegistry(self: *const RigManifest, reg_name: []const u8) ?Registry {
        for (self.registries) |r| {
            if (std.mem.eql(u8, r.name, reg_name)) return r;
        }
        return null;
    }

    pub fn findDependency(self: *const RigManifest, dep_name: []const u8) ?DepSpec {
        for (self.dependencies) |d| {
            if (std.mem.eql(u8, d.name, dep_name)) return d;
        }
        return null;
    }

    pub fn findDevDependency(self: *const RigManifest, dep_name: []const u8) ?DepSpec {
        for (self.dev_dependencies) |d| {
            if (std.mem.eql(u8, d.name, dep_name)) return d;
        }
        return null;
    }

    pub fn findAnyDependency(self: *const RigManifest, dep_name: []const u8) ?DepSpec {
        return self.findDependency(dep_name) orelse self.findDevDependency(dep_name);
    }

    pub fn findWorkspaceDependency(self: *const RigManifest, dep_name: []const u8) ?DepSpec {
        for (self.workspace.dependencies) |d| {
            if (std.mem.eql(u8, d.name, dep_name)) return d;
        }
        return null;
    }

    pub fn findOverride(self: *const RigManifest, pkg_name: []const u8) ?OverrideSpec {
        for (self.overrides) |o| {
            if (std.mem.eql(u8, o.name, pkg_name)) return o;
        }
        return null;
    }
};

/// Resolves a `.workspace = true` dependency against `root_manifest.workspace.dependencies`.
/// Member `.lazy = true` elevates inherited `.lazy` (OR semantics); member `.fingerprint` overrides inherited.
pub fn resolveWorkspaceInheritance(root_manifest: *const RigManifest, dep: DepSpec) error{MissingWorkspaceDependency}!DepSpec {
    if (dep.source != .workspace) return dep;
    const inherited = root_manifest.findWorkspaceDependency(dep.name) orelse return error.MissingWorkspaceDependency;
    if (inherited.source == .workspace) return error.MissingWorkspaceDependency;
    return .{
        .name = dep.name,
        .lazy = dep.lazy or inherited.lazy,
        .fingerprint = dep.fingerprint orelse inherited.fingerprint,
        .source = inherited.source,
    };
}

/// Resolves an optional `.version` (expanding `.{ .workspace = true }` against `root_manifest.workspace.version`).
pub fn resolveVersion(root_manifest: *const RigManifest, target: *const RigManifest) error{MissingWorkspaceMetadata}!?[]const u8 {
    const v = target.version orelse return null;
    return switch (v) {
        .value => |s| s,
        .workspace => root_manifest.workspace.version orelse error.MissingWorkspaceMetadata,
    };
}

/// Resolves an optional `.zig_version` (expanding `.{ .workspace = true }` against `root_manifest.workspace.zig_version`).
pub fn resolveZigVersion(root_manifest: *const RigManifest, target: *const RigManifest) error{MissingWorkspaceMetadata}!?[]const u8 {
    const v = target.zig_version orelse return null;
    return switch (v) {
        .value => |s| s,
        .workspace => root_manifest.workspace.zig_version orelse error.MissingWorkspaceMetadata,
    };
}

fn writeInheritableStringLine(
    gpa: Allocator,
    arena: Allocator,
    out: *std.ArrayList(u8),
    indent: []const u8,
    field_name: []const u8,
    val: InheritableString,
) Allocator.Error!void {
    switch (val) {
        .value => |s| try out.print(gpa, "{s}.{s} = {s},\n", .{ indent, field_name, try zon.formatZonString(arena, s) }),
        .workspace => try out.print(gpa, "{s}.{s} = .{{ .workspace = true }},\n", .{ indent, field_name }),
    }
}

fn parseInheritableString(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index) RigManifest.ParseError!InheritableString {
    if (reader.isString(node)) return .{ .value = try reader.string(arena, node) };
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    var is_ws: ?bool = null;
    for (s.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        if (std.mem.eql(u8, k, "workspace")) {
            if (is_ws != null) return error.DuplicateField;
            is_ws = try reader.boolean(f);
        } else {
            return error.UnknownField;
        }
    }
    if (is_ws != true) return error.InvalidField;
    return .workspace;
}

// Comment-preserving in-place editors for `rig.zon` sections.

pub fn upsertDepInSource(gpa: Allocator, source: []const u8, spec: DepSpec) zon.EditError![]u8 {
    return upsertDepInSection(gpa, source, "dependencies", spec);
}

pub fn upsertDevDepInSource(gpa: Allocator, source: []const u8, spec: DepSpec) zon.EditError![]u8 {
    return upsertDepInSection(gpa, source, "dev_dependencies", spec);
}

fn upsertDepInSection(gpa: Allocator, source: []const u8, section: []const u8, spec: DepSpec) zon.EditError![]u8 {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try writeDepValue(gpa, arena, &out, spec);
    return zon.upsertSectionEntry(gpa, source, section, spec.name, out.items);
}

pub fn upsertPatchInSource(gpa: Allocator, source: []const u8, pkg_name: []const u8, patch_path: []const u8) zon.EditError![]u8 {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const val = try zon.formatZonString(arena_inst.allocator(), patch_path);
    return zon.upsertSectionEntry(gpa, source, "patches", pkg_name, val);
}

pub fn removeDepInSource(gpa: Allocator, source: []const u8, dep_name: []const u8) zon.EditError![]u8 {
    return zon.removeSectionEntry(gpa, source, "dependencies", dep_name);
}

pub fn removeDevDepInSource(gpa: Allocator, source: []const u8, dep_name: []const u8) zon.EditError![]u8 {
    return zon.removeSectionEntry(gpa, source, "dev_dependencies", dep_name);
}

fn dupeSortedByName(comptime T: type, arena: Allocator, items: []const T) Allocator.Error![]T {
    const sorted = try arena.dupe(T, items);
    std.mem.sortUnstable(T, sorted, {}, struct {
        fn lessThan(_: void, a: T, b: T) bool {
            return std.mem.lessThan(u8, a.name, b.name);
        }
    }.lessThan);
    return sorted;
}

fn writeStringArrayLine(
    gpa: Allocator,
    arena: Allocator,
    out: *std.ArrayList(u8),
    indent: []const u8,
    name: []const u8,
    items: []const []const u8,
) Allocator.Error!void {
    const sorted = try arena.dupe([]const u8, items);
    std.mem.sortUnstable([]const u8, sorted, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);
    try out.print(gpa, "{s}.{s} = .{{", .{ indent, name });
    for (sorted, 0..) |m, i| {
        if (i > 0) try out.appendSlice(gpa, ",");
        try out.print(gpa, " {s}", .{try zon.formatZonString(arena, m)});
    }
    try out.appendSlice(gpa, " },\n");
}

fn writeDepSection(
    gpa: Allocator,
    arena: Allocator,
    out: *std.ArrayList(u8),
    indent: []const u8,
    section_name: []const u8,
    deps: []const DepSpec,
) Allocator.Error!void {
    const sorted = try dupeSortedByName(DepSpec, arena, deps);
    try out.print(gpa, "{s}.{s} = .{{\n", .{ indent, section_name });
    for (sorted) |d| {
        const key = try zon.formatZonKey(arena, d.name);
        try out.print(gpa, "{s}    .{s} = ", .{ indent, key });
        try writeDepValue(gpa, arena, out, d);
        try out.appendSlice(gpa, ",\n");
    }
    try out.print(gpa, "{s}}},\n", .{indent});
}

fn writeDepValue(gpa: Allocator, arena: Allocator, out: *std.ArrayList(u8), d: DepSpec) Allocator.Error!void {
    switch (d.source) {
        .registry => |r| {
            const ver_s = try zon.formatZonString(arena, r.version);
            if (!d.lazy and d.fingerprint == null and std.mem.eql(u8, r.registry, "default")) {
                try out.appendSlice(gpa, ver_s);
            } else {
                try out.appendSlice(gpa, ".{");
                if (!std.mem.eql(u8, r.registry, "default")) {
                    try out.print(gpa, " .registry = .{s},", .{try zon.formatZonKey(arena, r.registry)});
                }
                try out.print(gpa, " .version = {s}", .{ver_s});
                if (d.fingerprint) |fp| try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
                if (d.lazy) try out.appendSlice(gpa, ", .lazy = true");
                try out.appendSlice(gpa, " }");
            }
        },
        .git => |g| {
            try out.appendSlice(gpa, ".{");
            try writeGitFields(gpa, arena, out, g);
            if (d.fingerprint) |fp| try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
            if (d.lazy) try out.appendSlice(gpa, ", .lazy = true");
            try out.appendSlice(gpa, " }");
        },
        .url => |u| {
            try out.print(gpa, ".{{ .url = {s}", .{try zon.formatZonString(arena, u)});
            if (d.fingerprint) |fp| try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
            if (d.lazy) try out.appendSlice(gpa, ", .lazy = true");
            try out.appendSlice(gpa, " }");
        },
        .path => |p| {
            try out.print(gpa, ".{{ .path = {s}", .{try zon.formatZonString(arena, p)});
            if (d.fingerprint) |fp| try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
            if (d.lazy) try out.appendSlice(gpa, ", .lazy = true");
            try out.appendSlice(gpa, " }");
        },
        .workspace => {
            try out.appendSlice(gpa, ".{ .workspace = true");
            if (d.fingerprint) |fp| try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
            if (d.lazy) try out.appendSlice(gpa, ", .lazy = true");
            try out.appendSlice(gpa, " }");
        },
    }
}

fn writeGitFields(gpa: Allocator, arena: Allocator, out: *std.ArrayList(u8), g: GitSource) Allocator.Error!void {
    try out.print(gpa, " .git = {s}", .{try zon.formatZonString(arena, g.url)});
    switch (g.ref) {
        .default => {},
        .tag => |t| try out.print(gpa, ", .tag = {s}", .{try zon.formatZonString(arena, t)}),
        .rev => |rv| try out.print(gpa, ", .rev = {s}", .{try zon.formatZonString(arena, rv)}),
        .branch => |br| try out.print(gpa, ", .branch = {s}", .{try zon.formatZonString(arena, br)}),
        .version => |v| try out.print(gpa, ", .version = {s}", .{try zon.formatZonString(arena, v)}),
    }
}

fn buildGitRef(tag: ?[]const u8, rev: ?[]const u8, branch: ?[]const u8, ver: ?[]const u8) ?GitRef {
    const count: u8 = @as(u8, @intFromBool(tag != null)) +
        @as(u8, @intFromBool(rev != null)) +
        @as(u8, @intFromBool(branch != null)) +
        @as(u8, @intFromBool(ver != null));
    if (count > 1) return null;
    if (tag) |t| return .{ .tag = t };
    if (rev) |rv| return .{ .rev = rv };
    if (branch) |br| return .{ .branch = br };
    if (ver) |v| return .{ .version = v };
    return .default;
}

fn hasName(comptime T: type, items: []const T, name: []const u8) bool {
    for (items) |it| if (std.mem.eql(u8, it.name, name)) return true;
    return false;
}

fn parseRegistries(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(Registry)) RigManifest.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    for (s.ast.fields) |f| {
        const reg_name = try reader.fieldName(arena, f);
        if (hasName(Registry, out.items, reg_name)) return error.DuplicateField;
        if (reader.isString(f)) {
            try out.append(arena, .{ .name = reg_name, .url = try reader.string(arena, f) });
            continue;
        }
        var rb: [2]Ast.Node.Index = undefined;
        const rs = reader.structFields(&rb, f) orelse return error.InvalidField;
        var url: ?[]const u8 = null;
        var auth: ?RegistryAuth = null;
        for (rs.ast.fields) |rf| {
            const k = try reader.fieldName(arena, rf);
            if (std.mem.eql(u8, k, "url")) {
                if (url != null) return error.DuplicateField;
                url = try reader.string(arena, rf);
            } else if (std.mem.eql(u8, k, "auth")) {
                if (auth != null) return error.DuplicateField;
                var ab: [2]Ast.Node.Index = undefined;
                if (reader.structFields(&ab, rf)) |as| {
                    var env_name: ?[]const u8 = null;
                    for (as.ast.fields) |af| {
                        const ak = try reader.fieldName(arena, af);
                        if (std.mem.eql(u8, ak, "env")) {
                            if (env_name != null) return error.DuplicateField;
                            env_name = try reader.string(arena, af);
                        } else {
                            return error.UnknownField;
                        }
                    }
                    auth = .{ .env = env_name orelse return error.InvalidField };
                } else {
                    const v = try reader.enumOrString(arena, rf);
                    if (std.mem.eql(u8, v, "env_token")) auth = .env_token else if (std.mem.eql(u8, v, "none")) auth = .none else return error.InvalidField;
                }
            } else {
                return error.UnknownField;
            }
        }
        try out.append(arena, .{ .name = reg_name, .url = url orelse return error.InvalidField, .auth = auth orelse .none });
    }
}

fn parseDependencies(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(DepSpec)) RigManifest.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidDependency;
    for (s.ast.fields) |f| {
        const dep_name = try reader.fieldName(arena, f);
        if (hasName(DepSpec, out.items, dep_name)) return error.DuplicateField;
        if (reader.isString(f)) {
            try out.append(arena, .{
                .name = dep_name,
                .source = .{ .registry = .{ .version = try reader.string(arena, f) } },
            });
            continue;
        }
        var db: [2]Ast.Node.Index = undefined;
        const ds = reader.structFields(&db, f) orelse return error.InvalidDependency;
        var reg: ?[]const u8 = null;
        var ver: ?[]const u8 = null;
        var git_url: ?[]const u8 = null;
        var git_tag: ?[]const u8 = null;
        var git_rev: ?[]const u8 = null;
        var git_branch: ?[]const u8 = null;
        var direct_url: ?[]const u8 = null;
        var local_path: ?[]const u8 = null;
        var ws_inherit: ?bool = null;
        var fp: ?hash_mod.Fingerprint = null;
        var lazy: ?bool = null;

        for (ds.ast.fields) |df| {
            const k = try reader.fieldName(arena, df);
            if (std.mem.eql(u8, k, "registry")) {
                if (reg != null) return error.DuplicateField;
                reg = try reader.enumOrString(arena, df);
            } else if (std.mem.eql(u8, k, "version")) {
                if (ver != null) return error.DuplicateField;
                ver = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "git")) {
                if (git_url != null) return error.DuplicateField;
                git_url = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "tag")) {
                if (git_tag != null) return error.DuplicateField;
                git_tag = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "rev")) {
                if (git_rev != null) return error.DuplicateField;
                git_rev = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "branch")) {
                if (git_branch != null) return error.DuplicateField;
                git_branch = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "url")) {
                if (direct_url != null) return error.DuplicateField;
                direct_url = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "path")) {
                if (local_path != null) return error.DuplicateField;
                local_path = try reader.string(arena, df);
            } else if (std.mem.eql(u8, k, "workspace")) {
                if (ws_inherit != null) return error.DuplicateField;
                ws_inherit = try reader.boolean(df);
            } else if (std.mem.eql(u8, k, "fingerprint")) {
                if (fp != null) return error.DuplicateField;
                fp = hash_mod.Fingerprint.fromInt(try reader.uint64(df));
            } else if (std.mem.eql(u8, k, "lazy")) {
                if (lazy != null) return error.DuplicateField;
                lazy = try reader.boolean(df);
            } else {
                return error.UnknownField;
            }
        }
        if (ws_inherit == false) return error.InvalidDependency;

        // `.git` may pair with `.version` (SemVer tag VCS resolution); otherwise `.version` selects a registry source.
        const is_registry = ver != null and git_url == null;
        const source_kinds: u8 =
            @as(u8, @intFromBool(is_registry)) +
            @as(u8, @intFromBool(git_url != null)) +
            @as(u8, @intFromBool(direct_url != null)) +
            @as(u8, @intFromBool(local_path != null)) +
            @as(u8, @intFromBool(ws_inherit == true));
        if (source_kinds != 1) return error.InvalidDependency;
        if (!is_registry and reg != null) return error.InvalidDependency;

        const has_git_only_selector = git_tag != null or git_rev != null or git_branch != null;
        if (git_url == null and has_git_only_selector) return error.InvalidDependency;

        const source: DepSpec.Source = if (git_url) |g| blk: {
            const ref = buildGitRef(git_tag, git_rev, git_branch, ver) orelse return error.InvalidDependency;
            break :blk .{ .git = .{ .url = g, .ref = ref } };
        } else if (ver) |v|
            .{ .registry = .{ .registry = reg orelse "default", .version = v } }
        else if (direct_url) |u|
            .{ .url = u }
        else if (local_path) |p|
            .{ .path = p }
        else
            .workspace;

        try out.append(arena, .{ .name = dep_name, .lazy = lazy orelse false, .fingerprint = fp, .source = source });
    }
}

fn parseOverrides(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(OverrideSpec)) RigManifest.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    for (s.ast.fields) |f| {
        const name = try reader.fieldName(arena, f);
        if (hasName(OverrideSpec, out.items, name)) return error.DuplicateField;
        var ob: [2]Ast.Node.Index = undefined;
        const os = reader.structFields(&ob, f) orelse return error.InvalidField;
        var ver: ?[]const u8 = null;
        var reg: ?[]const u8 = null;
        var path: ?[]const u8 = null;
        var url: ?[]const u8 = null;
        var git_url: ?[]const u8 = null;
        var git_tag: ?[]const u8 = null;
        var git_rev: ?[]const u8 = null;
        var git_branch: ?[]const u8 = null;
        var fp: ?hash_mod.Fingerprint = null;
        for (os.ast.fields) |of| {
            const k = try reader.fieldName(arena, of);
            if (std.mem.eql(u8, k, "version")) {
                if (ver != null) return error.DuplicateField;
                ver = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "registry")) {
                if (reg != null) return error.DuplicateField;
                reg = try reader.enumOrString(arena, of);
            } else if (std.mem.eql(u8, k, "path")) {
                if (path != null) return error.DuplicateField;
                path = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "url")) {
                if (url != null) return error.DuplicateField;
                url = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "git")) {
                if (git_url != null) return error.DuplicateField;
                git_url = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "tag")) {
                if (git_tag != null) return error.DuplicateField;
                git_tag = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "rev")) {
                if (git_rev != null) return error.DuplicateField;
                git_rev = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "branch")) {
                if (git_branch != null) return error.DuplicateField;
                git_branch = try reader.string(arena, of);
            } else if (std.mem.eql(u8, k, "fingerprint")) {
                if (fp != null) return error.DuplicateField;
                fp = hash_mod.Fingerprint.fromInt(try reader.uint64(of));
            } else {
                return error.UnknownField;
            }
        }
        const is_version = ver != null and git_url == null;
        const kinds: u8 = @as(u8, @intFromBool(is_version)) +
            @as(u8, @intFromBool(path != null)) +
            @as(u8, @intFromBool(url != null)) +
            @as(u8, @intFromBool(git_url != null));
        if (kinds != 1) return error.InvalidField;
        if (!is_version and reg != null) return error.InvalidField;

        const has_git_only_selector = git_tag != null or git_rev != null or git_branch != null;
        if (git_url == null and has_git_only_selector) return error.InvalidField;

        const target: OverrideSpec.Target = if (git_url) |g| blk: {
            const ref = buildGitRef(git_tag, git_rev, git_branch, ver) orelse return error.InvalidField;
            break :blk .{ .git = .{ .url = g, .ref = ref } };
        } else if (ver) |v|
            .{ .version = .{ .version = v, .registry = reg } }
        else if (path) |p|
            .{ .path = p }
        else
            .{ .url = url.? };

        try out.append(arena, .{ .name = name, .fingerprint = fp, .target = target });
    }
}

fn isSafeRelativePatchPath(path: []const u8) bool {
    if (path.len == 0 or path[0] == '/' or path[0] == '\\') return false;
    if (path.len >= 2 and path[1] == ':') return false;
    var it = std.mem.tokenizeAny(u8, path, "/\\");
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

fn parsePatches(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(PatchSpec)) RigManifest.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    for (s.ast.fields) |f| {
        const name = try reader.fieldName(arena, f);
        if (hasName(PatchSpec, out.items, name)) return error.DuplicateField;
        const path = try reader.string(arena, f);
        if (!isSafeRelativePatchPath(path)) return error.InvalidField;
        try out.append(arena, .{ .name = name, .path = path });
    }
}

fn parseWorkspace(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index) RigManifest.ParseError!WorkspaceConfig {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    var members: std.ArrayList([]const u8) = .empty;
    var exclude: std.ArrayList([]const u8) = .empty;
    var ws_version: ?[]const u8 = null;
    var ws_zig: ?[]const u8 = null;
    var deps: std.ArrayList(DepSpec) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    for (s.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        const gop = try seen.getOrPut(arena, k);
        if (gop.found_existing) return error.DuplicateField;
        if (std.mem.eql(u8, k, "members")) {
            try reader.stringArray(arena, f, &members);
        } else if (std.mem.eql(u8, k, "exclude")) {
            try reader.stringArray(arena, f, &exclude);
        } else if (std.mem.eql(u8, k, "version")) {
            ws_version = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "zig_version")) {
            ws_zig = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "dependencies")) {
            try parseDependencies(arena, reader, f, &deps);
        } else {
            return error.UnknownField;
        }
    }
    return .{
        .members = try members.toOwnedSlice(arena),
        .exclude = try exclude.toOwnedSlice(arena),
        .version = ws_version,
        .zig_version = ws_zig,
        .dependencies = try deps.toOwnedSlice(arena),
    };
}

fn parseVendor(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index) RigManifest.ParseError!VendorConfig {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    var cfg: VendorConfig = .{};
    var seen_dir = false;
    var seen_lazy = false;
    for (s.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        if (std.mem.eql(u8, k, "dir")) {
            if (seen_dir) return error.DuplicateField;
            seen_dir = true;
            cfg.dir = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "include_lazy")) {
            if (seen_lazy) return error.DuplicateField;
            seen_lazy = true;
            cfg.include_lazy = try reader.boolean(f);
        } else {
            return error.UnknownField;
        }
    }
    return cfg;
}

test "RigManifest parses extended schema including dev_dependencies and git version ranges" {
    const gpa = std.testing.allocator;
    const src =
        \\.{
        \\    // Header comment preserved across edits
        \\    .schema = 1,
        \\    .zig_version = ">=0.16.0 <0.18.0",
        \\    .registries = .{
        \\        .default = "https://index.example/v1/",
        \\        .corp = .{ .url = "https://zig-index.internal/v1/", .auth = .{ .env = "CORP_TOKEN" } },
        \\    },
        \\    .proxies = .{ "https://p1.example/p/", "https://p2.example/p/" },
        \\    .dependencies = .{
        \\        .sqlite = .{ .version = "^3.45.0", .lazy = true },
        \\        .httpz = .{ .version = "^0.17.0", .fingerprint = 0xabcdef0123456789 },
        \\        .internal_proto = .{ .registry = .corp, .version = "^1.2.0" },
        \\        .my_fork = .{ .git = "https://github.com/org/repo.git", .branch = "main" },
        \\        .vcs_lib = .{ .git = "https://github.com/org/vcs.git", .version = "^0.2.0" },
        \\        .shared = .{ .workspace = true, .fingerprint = 0x1111222233334444 },
        \\    },
        \\    .dev_dependencies = .{
        \\        .zbench = "^0.10.0",
        \\    },
        \\    .overrides = .{
        \\        .zlib = .{ .version = "1.3.1", .fingerprint = 0x1234567890abcdef },
        \\        .local_fix = .{ .path = "../local_fix" },
        \\    },
        \\    .patches = .{
        \\        .httpz = "patches/httpz-timeout.patch",
        \\    },
        \\    .workspace = .{
        \\        .members = .{ "libs/*", "apps/server" },
        \\        .exclude = .{ "libs/experimental" },
        \\        .dependencies = .{
        \\            .shared = "^1.0.0",
        \\        },
        \\    },
        \\    .vendor = .{ .dir = "zig-pkg", .include_lazy = true },
        \\}
    ;

    var m = try RigManifest.parse(gpa, src);
    defer m.deinit(gpa);

    try std.testing.expectEqualStrings("CORP_TOKEN", m.findRegistry("corp").?.auth.env);
    try std.testing.expectEqual(@as(u64, 0xabcdef0123456789), m.findDependency("httpz").?.fingerprint.?.int());
    try std.testing.expectEqualStrings("^0.2.0", m.findDependency("vcs_lib").?.source.git.ref.version);
    try std.testing.expectEqualStrings("^0.10.0", m.findDevDependency("zbench").?.source.registry.version);
    try std.testing.expectEqual(@as(u64, 0x1111222233334444), m.findDependency("shared").?.fingerprint.?.int());
    try std.testing.expectEqualStrings("../local_fix", m.findOverride("local_fix").?.target.path);

    // Deterministic round-trip preserves all fields including workspace fingerprint and dev_dependencies.
    const formatted = try m.formatZon(gpa);
    defer gpa.free(formatted);
    var m2 = try RigManifest.parse(gpa, formatted);
    defer m2.deinit(gpa);
    const formatted2 = try m2.formatZon(gpa);
    defer gpa.free(formatted2);
    try std.testing.expectEqualStrings(formatted, formatted2);
    try std.testing.expectEqual(@as(u64, 0x1111222233334444), m2.findDependency("shared").?.fingerprint.?.int());

    // Comment-preserving in-place edit on rig.zon.
    const patched_src = try upsertDevDepInSource(gpa, src, .{
        .name = "fuzz",
        .source = .{ .registry = .{ .version = "^0.4.0" } },
    });
    defer gpa.free(patched_src);
    try std.testing.expect(std.mem.find(u8, patched_src, "// Header comment preserved across edits") != null);
    var m3 = try RigManifest.parse(gpa, patched_src);
    defer m3.deinit(gpa);
    try std.testing.expectEqualStrings("^0.4.0", m3.findDevDependency("fuzz").?.source.registry.version);
}

test "RigManifest rejects unknown fields, duplicates, conflicting git selectors, and stray registry" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.UnknownField, RigManifest.parse(gpa, ".{ .schema = 1, .typo = 1 }"));
    try std.testing.expectError(error.UnsupportedSchema, RigManifest.parse(gpa, ".{ .schema = 2 }"));
    try std.testing.expectError(
        error.InvalidDependency,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .g = .{ .git = \"https://ex/r.git\", .tag = \"v1\", .rev = \"abc\" } } }"),
    );
    try std.testing.expectError(
        error.InvalidDependency,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .g = .{ .git = \"https://ex/r.git\", .tag = \"v1\", .version = \"^1.0.0\" } } }"),
    );
    try std.testing.expectError(
        error.InvalidDependency,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .p = .{ .path = \"../p\", .registry = .corp } } }"),
    );
    try std.testing.expectError(
        error.InvalidField,
        RigManifest.parse(gpa, ".{ .schema = 1, .overrides = .{ .g = .{ .git = \"https://ex/r.git\", .tag = \"v1\", .rev = \"abc\" } } }"),
    );
    try std.testing.expectError(
        error.InvalidField,
        RigManifest.parse(gpa, ".{ .schema = 1, .overrides = .{ .p = .{ .path = \"../p\", .tag = \"v1\" } } }"),
    );
    try std.testing.expectError(
        error.DuplicateField,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .a = \"^1.0.0\", .a = \"^2.0.0\" } }"),
    );
    try std.testing.expectError(
        error.DuplicateField,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .a = .{ .version = \"^1.0.0\", .version = \"^2.0.0\" } } }"),
    );
    try std.testing.expectError(
        error.DuplicateField,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .a = \"^1.0.0\" }, .dev_dependencies = .{ .a = \"^2.0.0\" } }"),
    );
    try std.testing.expectError(
        error.InvalidDependency,
        RigManifest.parse(gpa, ".{ .schema = 1, .dependencies = .{ .a = .{ .version = \"^1.0.0\", .workspace = false } } }"),
    );
    try std.testing.expectError(
        error.InvalidField,
        RigManifest.parse(gpa, ".{ .schema = 1, .patches = .{ .a = \"../escape.patch\" } }"),
    );
}

test "initFromBuildManifest imports package metadata, discovery fields, and validates fingerprint checksum" {
    const gpa = std.testing.allocator;
    const fp: hash_mod.Fingerprint = .{ .id = 0x12345678, .checksum = std.hash.Crc32.hash("demo") };
    const bsrc = try gpa.print(
        \\.{{
        \\    .name = .demo,
        \\    .version = "0.1.0",
        \\    .fingerprint = 0x{x},
        \\    .minimum_zig_version = "0.17.0",
        \\    .paths = .{{ "build.zig", "build.zig.zon", "src" }},
        \\    .dependencies = .{{
        \\        .local = .{{ .path = "../local", .lazy = true }},
        \\        .net = .{{ .url = "https://example.com/net.tar.gz" }},
        \\    }},
        \\}}
        \\
    , .{fp.int()});
    defer gpa.free(bsrc);

    var bm = try zon.Manifest.parse(gpa, bsrc);
    defer bm.deinit(gpa);

    const out = try RigManifest.initFromBuildManifest(gpa, &bm, null);
    defer gpa.free(out);

    var rm = try RigManifest.parse(gpa, out);
    defer rm.deinit(gpa);
    try std.testing.expectEqualStrings("demo", rm.name.?);
    try std.testing.expectEqualStrings("0.1.0", rm.version.?.value);
    try std.testing.expectEqual(fp.int(), rm.fingerprint.?.int());
    try std.testing.expectEqualStrings(">=0.17.0", rm.zig_version.?.value);
    try std.testing.expectEqual(@as(usize, 3), rm.paths.?.len);
    try std.testing.expect(rm.findDependency("local").?.lazy);
    try std.testing.expectEqualStrings("https://example.com/net.tar.gz", rm.findDependency("net").?.source.url);

    // Reject fingerprint whose CRC32 checksum does not match `.name`.
    try std.testing.expectError(
        error.FingerprintChecksumMismatch,
        RigManifest.parse(gpa, ".{ .schema = 1, .name = .other, .fingerprint = 0x1234567800000000 }"),
    );

    // Discovery metadata & workspace-inherited hot fields round-trip cleanly.
    const rich =
        \\.{
        \\    .schema = 1,
        \\    .name = .svc,
        \\    .version = .{ .workspace = true },
        \\    .zig_version = .{ .workspace = true },
        \\    .description = "HTTP service",
        \\    .license = "MIT",
        \\    .keywords = .{ "http", "zig" },
        \\    .repository = "https://github.com/org/svc",
        \\    .homepage = "https://svc.example.dev",
        \\    .workspace = .{
        \\        .zig_version = ">=0.17.0 <0.18.0",
        \\    },
        \\}
    ;
    var r = try RigManifest.parse(gpa, rich);
    defer r.deinit(gpa);
    try std.testing.expect(r.version.? == .workspace);
    try std.testing.expectEqualStrings(">=0.17.0 <0.18.0", (try resolveZigVersion(&r, &r)).?);
    try std.testing.expectEqualStrings("HTTP service", r.description.?);
    try std.testing.expectEqualStrings("MIT", r.license.?);
    try std.testing.expectEqual(@as(usize, 2), r.keywords.len);
    const fmt = try r.formatZon(gpa);
    defer gpa.free(fmt);
    var r2 = try RigManifest.parse(gpa, fmt);
    defer r2.deinit(gpa);
    try std.testing.expectEqualStrings("https://github.com/org/svc", r2.repository.?);
    try std.testing.expectEqualStrings(">=0.17.0 <0.18.0", (try resolveZigVersion(&r2, &r2)).?);
}
