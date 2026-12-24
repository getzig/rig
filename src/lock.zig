//! Deterministic dependency graph lockfile (`rig.lock.zon`) parser and serializer.
//!
//! Pure schema module (depends only on `zon` and `hash`).
//! Keys in `.packages` are either a Zig 0.17 `PackageHash` or a synthetic `"path:<rel>"`
//! identifier for local `.path` dependencies. All sections serialize in lexicographical order.

const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");

pub const NamedRef = struct {
    name: []const u8,
    zig_hash: []const u8,
};

pub const WorkspaceRoot = struct {
    member: []const u8,
    deps: []const NamedRef = &.{},
};

pub const LockedPatch = struct {
    path: []const u8,
    sha256: []const u8,
};

pub const LockedSource = union(enum) {
    remote: struct {
        registry: ?[]const u8 = null,
        url: []const u8,
    },
    path: []const u8,
};

pub const LockedPackage = struct {
    zig_hash: []const u8,
    name: []const u8,
    version: []const u8,
    fingerprint: ?hash_mod.Fingerprint = null,
    minimum_zig_version: ?[]const u8 = null,
    license: ?[]const u8 = null,
    lazy: bool = false,
    dev: bool = false,
    yanked: bool = false,
    source: LockedSource,
    patch: ?LockedPatch = null,
    deps: []const NamedRef = &.{},
};

pub const Lockfile = struct {
    lock_version: u32 = 1,
    resolved_for_zig: []const u8,
    root_deps: []const NamedRef = &.{},
    workspace_roots: []const WorkspaceRoot = &.{},
    packages: []const LockedPackage = &.{},
    arena_state: ?std.heap.ArenaAllocator.State = null,

    pub const ParseError = error{
        InvalidSyntax,
        InvalidRoot,
        InvalidField,
        DuplicateField,
        UnsupportedLockVersion,
        OutOfMemory,
    };

    /// Parses `rig.lock.zon`; unknown top-level/package fields are tolerated for forward compatibility.
    pub fn parse(gpa: Allocator, source: []const u8) ParseError!Lockfile {
        var pz = try zon.ParsedZon.parse(gpa, source);
        defer pz.deinit(gpa);

        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena_inst.deinit();
        const arena = arena_inst.allocator();
        const reader = pz.reader();

        var root_buf: [2]Ast.Node.Index = undefined;
        const root_struct = pz.rootStruct(&root_buf);

        var lock_version: u32 = 1;
        var resolved_for_zig: ?[]const u8 = null;
        var root_deps: std.ArrayList(NamedRef) = .empty;
        var ws_roots: std.ArrayList(WorkspaceRoot) = .empty;
        var packages: std.ArrayList(LockedPackage) = .empty;

        var seen_top: std.StringHashMapUnmanaged(void) = .empty;
        for (root_struct.ast.fields) |f| {
            const key = try reader.fieldName(arena, f);
            const gop = try seen_top.getOrPut(arena, key);
            if (gop.found_existing) return error.DuplicateField;
            if (std.mem.eql(u8, key, "lock_version")) {
                const raw_ver = try reader.uint64(f);
                if (raw_ver != 1) return error.UnsupportedLockVersion;
                lock_version = 1;
            } else if (std.mem.eql(u8, key, "resolved_for_zig")) {
                resolved_for_zig = try reader.string(arena, f);
            } else if (std.mem.eql(u8, key, "root_deps")) {
                try parseNamedRefs(arena, reader, f, &root_deps);
            } else if (std.mem.eql(u8, key, "workspace_roots")) {
                try parseWorkspaceRoots(arena, reader, f, &ws_roots);
            } else if (std.mem.eql(u8, key, "packages")) {
                try parsePackages(arena, reader, f, &packages);
            }
        }

        return .{
            .lock_version = lock_version,
            .resolved_for_zig = resolved_for_zig orelse return error.InvalidField,
            .root_deps = try root_deps.toOwnedSlice(arena),
            .workspace_roots = try ws_roots.toOwnedSlice(arena),
            .packages = try packages.toOwnedSlice(arena),
            .arena_state = arena_inst.state,
        };
    }

    pub fn deinit(self: *Lockfile, gpa: Allocator) void {
        if (self.arena_state) |s| s.promote(gpa).deinit();
        self.* = undefined;
    }

    pub fn findPackage(self: *const Lockfile, zig_hash: []const u8) ?LockedPackage {
        for (self.packages) |p| {
            if (std.mem.eql(u8, p.zig_hash, zig_hash)) return p;
        }
        return null;
    }

    pub fn formatZon(self: *const Lockfile, gpa: Allocator) Allocator.Error![]u8 {
        var arena_inst: std.heap.ArenaAllocator = .init(gpa);
        defer arena_inst.deinit();
        const arena = arena_inst.allocator();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);

        try out.appendSlice(gpa, ".{\n");
        try out.print(gpa, "    .lock_version = {d},\n", .{self.lock_version});
        try out.print(gpa, "    .resolved_for_zig = {s},\n", .{try zon.formatZonString(arena, self.resolved_for_zig)});

        try writeNamedRefSection(gpa, arena, &out, "    ", "root_deps", self.root_deps);

        if (self.workspace_roots.len > 0) {
            const sorted_ws = try arena.dupe(WorkspaceRoot, self.workspace_roots);
            std.mem.sortUnstable(WorkspaceRoot, sorted_ws, {}, struct {
                fn lessThan(_: void, a: WorkspaceRoot, b: WorkspaceRoot) bool {
                    return std.mem.lessThan(u8, a.member, b.member);
                }
            }.lessThan);
            try out.appendSlice(gpa, "    .workspace_roots = .{\n");
            for (sorted_ws) |ws| {
                try writeNamedRefSection(gpa, arena, &out, "        ", ws.member, ws.deps);
            }
            try out.appendSlice(gpa, "    },\n");
        }

        const sorted_pkgs = try arena.dupe(LockedPackage, self.packages);
        std.mem.sortUnstable(LockedPackage, sorted_pkgs, {}, struct {
            fn lessThan(_: void, a: LockedPackage, b: LockedPackage) bool {
                return std.mem.lessThan(u8, a.zig_hash, b.zig_hash);
            }
        }.lessThan);

        try out.appendSlice(gpa, "    .packages = .{\n");
        for (sorted_pkgs) |p| {
            try out.print(gpa, "        .{s} = .{{\n", .{try zon.formatZonKey(arena, p.zig_hash)});
            try out.print(gpa, "            .name = .{s},\n", .{try zon.formatZonKey(arena, p.name)});
            try out.print(gpa, "            .version = {s},\n", .{try zon.formatZonString(arena, p.version)});
            if (p.fingerprint) |fp| {
                try out.print(gpa, "            .fingerprint = 0x{x},\n", .{fp.int()});
            }
            if (p.minimum_zig_version) |mzv| {
                try out.print(gpa, "            .minimum_zig_version = {s},\n", .{try zon.formatZonString(arena, mzv)});
            }
            if (p.license) |lic| {
                try out.print(gpa, "            .license = {s},\n", .{try zon.formatZonString(arena, lic)});
            }
            try out.print(gpa, "            .lazy = {},\n", .{p.lazy});
            if (p.dev) {
                try out.appendSlice(gpa, "            .dev = true,\n");
            }
            if (p.yanked) {
                try out.appendSlice(gpa, "            .yanked = true,\n");
            }
            try out.appendSlice(gpa, "            .source = .{\n");
            switch (p.source) {
                .remote => |r| {
                    if (r.registry) |reg| {
                        try out.print(gpa, "                .registry = .{s},\n", .{try zon.formatZonKey(arena, reg)});
                    }
                    try out.print(gpa, "                .url = {s},\n", .{try zon.formatZonString(arena, r.url)});
                },
                .path => |local_p| {
                    try out.print(gpa, "                .path = {s},\n", .{try zon.formatZonString(arena, local_p)});
                },
            }
            try out.appendSlice(gpa, "            },\n");

            if (p.patch) |pt| {
                try out.appendSlice(gpa, "            .patch = .{\n");
                try out.print(gpa, "                .path = {s},\n", .{try zon.formatZonString(arena, pt.path)});
                try out.print(gpa, "                .sha256 = {s},\n", .{try zon.formatZonString(arena, pt.sha256)});
                try out.appendSlice(gpa, "            },\n");
            }

            if (p.deps.len > 0) {
                try writeNamedRefSection(gpa, arena, &out, "            ", "deps", p.deps);
            }
            try out.appendSlice(gpa, "        },\n");
        }
        try out.appendSlice(gpa, "    },\n");
        try out.appendSlice(gpa, "}\n");
        return out.toOwnedSlice(gpa);
    }
};

fn namedRefLessThan(_: void, a: NamedRef, b: NamedRef) bool {
    return std.mem.lessThan(u8, a.name, b.name);
}

fn writeNamedRefSection(
    gpa: Allocator,
    arena: Allocator,
    out: *std.ArrayList(u8),
    indent: []const u8,
    raw_key: []const u8,
    refs: []const NamedRef,
) Allocator.Error!void {
    const sorted = try arena.dupe(NamedRef, refs);
    std.mem.sortUnstable(NamedRef, sorted, {}, namedRefLessThan);
    try out.print(gpa, "{s}.{s} = .{{\n", .{ indent, try zon.formatZonKey(arena, raw_key) });
    for (sorted) |r| {
        try out.print(gpa, "{s}    .{s} = {s},\n", .{
            indent,
            try zon.formatZonKey(arena, r.name),
            try zon.formatZonString(arena, r.zig_hash),
        });
    }
    try out.print(gpa, "{s}}},\n", .{indent});
}

fn parseNamedRefs(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(NamedRef)) Lockfile.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    for (s.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        for (out.items) |prev| if (std.mem.eql(u8, prev.name, k)) return error.DuplicateField;
        const v = try reader.string(arena, f);
        try out.append(arena, .{ .name = k, .zig_hash = v });
    }
}

fn parseWorkspaceRoots(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(WorkspaceRoot)) Lockfile.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    for (s.ast.fields) |f| {
        const member = try reader.fieldName(arena, f);
        for (out.items) |prev| if (std.mem.eql(u8, prev.member, member)) return error.DuplicateField;
        var deps: std.ArrayList(NamedRef) = .empty;
        try parseNamedRefs(arena, reader, f, &deps);
        try out.append(arena, .{ .member = member, .deps = try deps.toOwnedSlice(arena) });
    }
}

fn parsePackages(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index, out: *std.ArrayList(LockedPackage)) Lockfile.ParseError!void {
    var buf: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&buf, node) orelse return error.InvalidField;
    for (s.ast.fields) |f| {
        const zig_hash = try reader.fieldName(arena, f);
        if (zig_hash.len == 0) return error.InvalidField;
        for (out.items) |prev| if (std.mem.eql(u8, prev.zig_hash, zig_hash)) return error.DuplicateField;

        var pb: [2]Ast.Node.Index = undefined;
        const ps = reader.structFields(&pb, f) orelse return error.InvalidField;

        var pkg_name: ?[]const u8 = null;
        var pkg_ver: ?[]const u8 = null;
        var fp: ?hash_mod.Fingerprint = null;
        var min_zig: ?[]const u8 = null;
        var license: ?[]const u8 = null;
        var lazy = false;
        var dev = false;
        var yanked = false;
        var source: ?LockedSource = null;
        var patch: ?LockedPatch = null;
        var deps: std.ArrayList(NamedRef) = .empty;

        var seen_pkg: std.StringHashMapUnmanaged(void) = .empty;
        for (ps.ast.fields) |pf| {
            const k = try reader.fieldName(arena, pf);
            const gop = try seen_pkg.getOrPut(arena, k);
            if (gop.found_existing) return error.DuplicateField;
            if (std.mem.eql(u8, k, "name")) {
                pkg_name = try reader.enumOrString(arena, pf);
            } else if (std.mem.eql(u8, k, "version")) {
                pkg_ver = try reader.string(arena, pf);
            } else if (std.mem.eql(u8, k, "fingerprint")) {
                fp = hash_mod.Fingerprint.fromInt(try reader.uint64(pf));
            } else if (std.mem.eql(u8, k, "minimum_zig_version")) {
                min_zig = try reader.string(arena, pf);
            } else if (std.mem.eql(u8, k, "license")) {
                license = try reader.string(arena, pf);
            } else if (std.mem.eql(u8, k, "lazy")) {
                lazy = try reader.boolean(pf);
            } else if (std.mem.eql(u8, k, "dev")) {
                dev = try reader.boolean(pf);
            } else if (std.mem.eql(u8, k, "yanked")) {
                yanked = try reader.boolean(pf);
            } else if (std.mem.eql(u8, k, "source")) {
                source = try parseSource(arena, reader, pf);
            } else if (std.mem.eql(u8, k, "patch")) {
                patch = try parsePatch(arena, reader, pf);
            } else if (std.mem.eql(u8, k, "deps")) {
                try parseNamedRefs(arena, reader, pf, &deps);
            }
        }

        try out.append(arena, .{
            .zig_hash = zig_hash,
            .name = pkg_name orelse return error.InvalidField,
            .version = pkg_ver orelse return error.InvalidField,
            .fingerprint = fp,
            .minimum_zig_version = min_zig,
            .license = license,
            .lazy = lazy,
            .dev = dev,
            .yanked = yanked,
            .source = source orelse return error.InvalidField,
            .patch = patch,
            .deps = try deps.toOwnedSlice(arena),
        });
    }
}

fn parseSource(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index) Lockfile.ParseError!LockedSource {
    var sb: [2]Ast.Node.Index = undefined;
    const ss = reader.structFields(&sb, node) orelse return error.InvalidField;
    var reg: ?[]const u8 = null;
    var url: ?[]const u8 = null;
    var local_path: ?[]const u8 = null;
    var seen_src: std.StringHashMapUnmanaged(void) = .empty;
    for (ss.ast.fields) |sf| {
        const sk = try reader.fieldName(arena, sf);
        const gop = try seen_src.getOrPut(arena, sk);
        if (gop.found_existing) return error.DuplicateField;
        if (std.mem.eql(u8, sk, "registry")) {
            reg = try reader.enumOrString(arena, sf);
        } else if (std.mem.eql(u8, sk, "url")) {
            url = try reader.string(arena, sf);
        } else if (std.mem.eql(u8, sk, "path")) {
            local_path = try reader.string(arena, sf);
        }
    }
    if (local_path != null and (url != null or reg != null)) return error.InvalidField;
    if (local_path) |lp| return .{ .path = lp };
    if (url) |u| return .{ .remote = .{ .registry = reg, .url = u } };
    return error.InvalidField;
}

fn parsePatch(arena: Allocator, reader: zon.AstReader, node: Ast.Node.Index) Lockfile.ParseError!LockedPatch {
    var ptb: [2]Ast.Node.Index = undefined;
    const pts = reader.structFields(&ptb, node) orelse return error.InvalidField;
    var p_path: ?[]const u8 = null;
    var p_sha: ?[]const u8 = null;
    var seen_pt: std.StringHashMapUnmanaged(void) = .empty;
    for (pts.ast.fields) |ptf| {
        const ptk = try reader.fieldName(arena, ptf);
        const gop = try seen_pt.getOrPut(arena, ptk);
        if (gop.found_existing) return error.DuplicateField;
        if (std.mem.eql(u8, ptk, "path")) {
            p_path = try reader.string(arena, ptf);
        } else if (std.mem.eql(u8, ptk, "sha256")) {
            p_sha = try reader.string(arena, ptf);
        }
    }
    return .{
        .path = p_path orelse return error.InvalidField,
        .sha256 = p_sha orelse return error.InvalidField,
    };
}

test "Lockfile deterministically sorts unsorted inputs and round-trips all fields" {
    const gpa = std.testing.allocator;
    // Intentionally unsorted root_deps, workspace_roots, and packages to verify deterministic sorting.
    const lf: Lockfile = .{
        .resolved_for_zig = "0.17.1",
        .root_deps = &.{
            .{ .name = "local", .zig_hash = "path:../local" },
            .{ .name = "core", .zig_hash = "core-2.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
        },
        .workspace_roots = &.{
            .{ .member = "libs/z", .deps = &.{} },
            .{ .member = "apps/web", .deps = &.{.{ .name = "core", .zig_hash = "core-2.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }} },
        },
        .packages = &.{
            .{
                .zig_hash = "path:../local",
                .name = "local",
                .version = "0.1.0",
                .source = .{ .path = "../local" },
            },
            .{
                .zig_hash = "core-2.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                .name = "core",
                .version = "2.0.0",
                .fingerprint = hash_mod.Fingerprint.fromInt(0x123456789abcdef0),
                .minimum_zig_version = "0.17.0",
                .license = "MIT",
                .lazy = true,
                .dev = true,
                .yanked = true,
                .source = .{ .remote = .{ .registry = "corp", .url = "https://ex/c2.tar.gz" } },
                .patch = .{ .path = "patches/core.patch", .sha256 = &@as([64]u8, @splat('0')) },
                .deps = &.{.{ .name = "local", .zig_hash = "path:../local" }},
            },
        },
    };

    const text1 = try lf.formatZon(gpa);
    defer gpa.free(text1);
    try std.testing.expect(std.mem.find(u8, text1, ".core =").? < std.mem.find(u8, text1, ".local =").?);
    try std.testing.expect(std.mem.find(u8, text1, "@\"apps/web\"").? < std.mem.find(u8, text1, "@\"libs/z\"").?);

    var parsed = try Lockfile.parse(gpa, text1);
    defer parsed.deinit(gpa);
    try std.testing.expectEqualStrings("0.17.1", parsed.resolved_for_zig);
    try std.testing.expectEqual(@as(usize, 2), parsed.workspace_roots.len);
    const core = parsed.findPackage("core-2.0.0-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").?;
    try std.testing.expect(core.lazy and core.dev and core.yanked);
    try std.testing.expectEqualStrings("0.17.0", core.minimum_zig_version.?);
    try std.testing.expectEqualStrings("MIT", core.license.?);
    try std.testing.expectEqual(@as(u64, 0x123456789abcdef0), core.fingerprint.?.int());
    try std.testing.expectEqualStrings("corp", core.source.remote.registry.?);
    try std.testing.expectEqualStrings("patches/core.patch", core.patch.?.path);
    try std.testing.expectEqualStrings("../local", parsed.findPackage("path:../local").?.source.path);

    const text2 = try parsed.formatZon(gpa);
    defer gpa.free(text2);
    try std.testing.expectEqualStrings(text1, text2);
}

test "Lockfile.parse rejects unsupported version, missing fields, conflicting source, and duplicates" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.UnsupportedLockVersion, Lockfile.parse(gpa, ".{ .lock_version = 99, .resolved_for_zig = \"0.17.1\" }"));
    try std.testing.expectError(error.InvalidField, Lockfile.parse(gpa, ".{ .lock_version = 1 }"));
    try std.testing.expectError(
        error.InvalidField,
        Lockfile.parse(gpa, ".{ .lock_version = 1, .resolved_for_zig = \"0.17.1\", .packages = .{ .@\"path:../a\" = .{ .name = .a, .version = \"1.0.0\", .source = .{ .path = \"../a\", .registry = .corp } } } }"),
    );
    try std.testing.expectError(
        error.DuplicateField,
        Lockfile.parse(gpa, ".{ .lock_version = 1, .resolved_for_zig = \"0.17.1\", .root_deps = .{ .a = \"h1\", .a = \"h2\" } }"),
    );
    try std.testing.expectError(
        error.DuplicateField,
        Lockfile.parse(gpa, ".{ .lock_version = 1, .resolved_for_zig = \"0.17.1\", .root_deps = .{}, .root_deps = .{} }"),
    );
    // Forward compatibility: unknown top-level fields are tolerated.
    var fwd = try Lockfile.parse(gpa, ".{ .lock_version = 1, .resolved_for_zig = \"0.17.1\", .future_meta = 42 }");
    defer fwd.deinit(gpa);
}
