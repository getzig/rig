//! Federated static Sparse Index client, ETag disk cache, ZON index parser, and shard generator.
//!
//! Cargo-style sharding:
//! - 1 char:  `1/<name>.zon`
//! - 2 chars: `2/<name>.zon`
//! - 3 chars: `3/<c0>/<name>.zon`
//! - 4+ chars: `<c0c1>/<c2c3>/<name>.zon`

const std = @import("std");
const Io = std.Io;
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;
const zon = @import("zon.zig");
const hash_mod = @import("hash.zig");
const semver = @import("semver.zig");
const solver = @import("solver.zig");
const fetch_mod = @import("fetch.zig");

pub const SearchEntry = struct {
    name: []const u8,
    latest: []const u8,
    description: []const u8,
    registry: []const u8,
};

pub const IndexPackage = struct {
    name: []const u8,
    description: []const u8 = "",
    candidates: []const solver.Candidate,
    arena_state: std.heap.ArenaAllocator.State,

    pub fn deinit(self: *IndexPackage, gpa: Allocator) void {
        self.arena_state.promote(gpa).deinit();
        self.* = undefined;
    }
};

pub const IndexError = error{
    InvalidPackageName,
    InvalidRegistryName,
    PackageNameMismatch,
    InvalidSyntax,
    InvalidRoot,
    InvalidField,
    OutOfMemory,
};

fn isSafeRegistryName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) return false;
    }
    return true;
}

/// Computes the Cargo-style sparse shard path for `pkg_name` (lowercase, traversal-safe).
pub fn shardPath(gpa: Allocator, pkg_name: []const u8) IndexError![]u8 {
    if (pkg_name.len == 0 or pkg_name.len > 64) return error.InvalidPackageName;
    var lower_buf: [64]u8 = undefined;
    for (pkg_name, 0..) |c, i| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-')) {
            return error.InvalidPackageName;
        }
        lower_buf[i] = std.ascii.toLower(c);
    }
    const lower = lower_buf[0..pkg_name.len];

    return switch (lower.len) {
        1 => gpa.print("1/{s}.zon", .{lower}),
        2 => gpa.print("2/{s}.zon", .{lower}),
        3 => gpa.print("3/{c}/{s}.zon", .{ lower[0], lower }),
        else => gpa.print("{s}/{s}/{s}.zon", .{ lower[0..2], lower[2..4], lower }),
    };
}

/// Parses a single package's Sparse Index ZON shard into solver candidates.
pub fn parsePackageShard(gpa: Allocator, source: []const u8, registry_name: []const u8) IndexError!IndexPackage {
    var pz = try zon.ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);

    var pkg_name: []const u8 = "";
    var desc: []const u8 = "";
    var versions_node: ?Ast.Node.Index = null;

    for (root_struct.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        if (std.mem.eql(u8, k, "name")) {
            pkg_name = try reader.enumOrString(arena, f);
        } else if (std.mem.eql(u8, k, "description")) {
            desc = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "versions")) {
            versions_node = f;
        }
    }
    if (pkg_name.len == 0) return error.InvalidField;

    const reg_owned = try arena.dupe(u8, registry_name);
    var cands: std.ArrayList(solver.Candidate) = .empty;

    if (versions_node) |vn| {
        var ab: [2]Ast.Node.Index = undefined;
        if (pz.ast.fullArrayInit(&ab, vn)) |arr| {
            for (arr.ast.elements) |elem| {
                try cands.append(arena, try parseCandidate(arena, reader, elem, pkg_name, reg_owned));
            }
        } else if (reader.structFields(&ab, vn)) |empty_s| {
            if (empty_s.ast.fields.len != 0) return error.InvalidField;
        } else {
            return error.InvalidField;
        }
    }

    return .{
        .name = pkg_name,
        .description = desc,
        .candidates = try cands.toOwnedSlice(arena),
        .arena_state = arena_inst.state,
    };
}

/// Fetches a package shard from a `file://` or HTTP(S) registry without disk caching.
pub fn fetchPackageShard(
    gpa: Allocator,
    io: Io,
    fetcher: ?*fetch_mod.Fetcher,
    registry_name: []const u8,
    base_url: []const u8,
    pkg_name: []const u8,
    auth: fetch_mod.AuthConfig,
) !IndexPackage {
    return fetchPackageShardCached(gpa, io, fetcher, null, registry_name, base_url, pkg_name, auth, false);
}

/// Fetches a package shard with optional disk ETag/304 caching and `--offline` support.
pub fn fetchPackageShardCached(
    gpa: Allocator,
    io: Io,
    fetcher: ?*fetch_mod.Fetcher,
    cache_dir_opt: ?Io.Dir,
    registry_name: []const u8,
    base_url: []const u8,
    pkg_name: []const u8,
    auth: fetch_mod.AuthConfig,
    offline: bool,
) !IndexPackage {
    if (!isSafeRegistryName(registry_name)) return error.InvalidRegistryName;
    const rel = try shardPath(gpa, pkg_name);
    defer gpa.free(rel);

    const trimmed = std.mem.trimEnd(u8, base_url, "/");
    if (try readLocalRegistryFile(gpa, io, trimmed, rel)) |bytes| {
        defer gpa.free(bytes);
        return parseVerifiedShard(gpa, bytes, registry_name, pkg_name);
    }

    var cached_bytes: ?[]u8 = null;
    defer if (cached_bytes) |b| gpa.free(b);
    var cached_etag: ?[]u8 = null;
    defer if (cached_etag) |e| gpa.free(e);

    // Include a short hash of `base_url` so changing a registry mirror URL invalidates stale cache/ETags.
    const url_hash = std.hash.Wyhash.hash(0, trimmed);
    const cache_rel = if (cache_dir_opt != null) try gpa.print("{s}-{x:0>8}/{s}", .{ registry_name, @as(u32, @truncate(url_hash)), rel }) else null;
    defer if (cache_rel) |cr| gpa.free(cr);
    const etag_rel = if (cache_rel) |cr| try gpa.print("{s}.etag", .{cr}) else null;
    defer if (etag_rel) |er| gpa.free(er);

    if (cache_dir_opt) |cdir| {
        cached_bytes = cdir.readFileAlloc(io, cache_rel.?, gpa, .limited(4 * 1024 * 1024)) catch null;
        if (cached_bytes != null) {
            cached_etag = cdir.readFileAlloc(io, etag_rel.?, gpa, .limited(512)) catch null;
        }
    }

    if (offline) {
        if (cached_bytes) |b| return parseVerifiedShard(gpa, b, registry_name, pkg_name);
        return error.OfflineIndexMiss;
    }

    const f = fetcher orelse return error.FetcherRequired;
    const url = try gpa.print("{s}/{s}", .{ trimmed, rel });
    defer gpa.free(url);

    // Only send non-empty If-None-Match when we hold cached shard bytes to fall back to on 304.
    const raw_inm = if (cached_bytes != null and cached_etag != null)
        std.mem.trim(u8, cached_etag.?, " \t\r\n")
    else
        "";
    const inm: ?[]const u8 = if (raw_inm.len > 0) raw_inm else null;

    var cond = try f.getBytesConditional(url, auth, inm);
    defer cond.deinit(gpa);

    switch (cond) {
        .not_modified => {
            if (cached_bytes) |b| {
                if (parseVerifiedShard(gpa, b, registry_name, pkg_name)) |ok_pkg| {
                    return ok_pkg;
                } else |_| {
                    // Self-heal corrupted local cache on 304 by evicting and refetching unconditionally.
                    if (cache_dir_opt) |cdir| {
                        cdir.deleteFile(io, cache_rel.?) catch {};
                        cdir.deleteFile(io, etag_rel.?) catch {};
                    }
                    var fresh = try f.getBytesConditional(url, auth, null);
                    defer fresh.deinit(gpa);
                    return switch (fresh) {
                        .fetched => |res| try parseAndCommitShard(gpa, io, cache_dir_opt, cache_rel, etag_rel, registry_name, pkg_name, res.bytes, res.etag),
                        .not_modified => error.InvalidField,
                    };
                }
            }
            return error.InvalidField;
        },
        .fetched => |res| {
            return parseAndCommitShard(gpa, io, cache_dir_opt, cache_rel, etag_rel, registry_name, pkg_name, res.bytes, res.etag);
        },
    }
}

fn parseVerifiedShard(
    gpa: Allocator,
    bytes: []const u8,
    registry_name: []const u8,
    expected_pkg_name: []const u8,
) IndexError!IndexPackage {
    var parsed = try parsePackageShard(gpa, bytes, registry_name);
    errdefer parsed.deinit(gpa);
    if (!std.ascii.eqlIgnoreCase(parsed.name, expected_pkg_name)) {
        return error.PackageNameMismatch;
    }
    return parsed;
}

/// Validates shard bytes BEFORE writing disk cache so corrupt responses never poison cache/ETags;
/// never writes `.etag` unless shard write succeeds (preventing torn cache state).
fn parseAndCommitShard(
    gpa: Allocator,
    io: Io,
    cache_dir_opt: ?Io.Dir,
    cache_rel: ?[]const u8,
    etag_rel: ?[]const u8,
    registry_name: []const u8,
    expected_pkg_name: []const u8,
    bytes: []const u8,
    etag: ?[]const u8,
) IndexError!IndexPackage {
    var parsed = try parseVerifiedShard(gpa, bytes, registry_name, expected_pkg_name);
    errdefer parsed.deinit(gpa);

    if (cache_dir_opt) |cdir| {
        if (zon.atomicWriteFile(gpa, io, cdir, cache_rel.?, bytes)) {
            if (etag) |e| {
                zon.atomicWriteFile(gpa, io, cdir, etag_rel.?, e) catch {
                    cdir.deleteFile(io, etag_rel.?) catch {};
                };
            } else {
                cdir.deleteFile(io, etag_rel.?) catch {};
            }
        } else |_| {}
    }
    return parsed;
}

/// Generates a deterministic Sparse Index ZON shard for self-hosted or community registries.
pub fn generateShardZon(
    gpa: Allocator,
    pkg_name: []const u8,
    description: []const u8,
    candidates: []const solver.Candidate,
) Allocator.Error![]u8 {
    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    try out.appendSlice(gpa, ".{\n");
    try out.print(gpa, "    .name = .{s},\n", .{try zon.formatZonKey(arena, pkg_name)});
    if (description.len > 0) {
        try out.print(gpa, "    .description = {s},\n", .{try zon.formatZonString(arena, description)});
    }
    const sorted_cands = try arena.dupe(solver.Candidate, candidates);
    std.mem.sortUnstable(solver.Candidate, sorted_cands, {}, struct {
        fn lessThan(_: void, a: solver.Candidate, b: solver.Candidate) bool {
            const ord = semver.compare(a.version, b.version);
            if (ord != .eq) return ord == .lt;
            return std.mem.lessThan(u8, a.zig_hash, b.zig_hash);
        }
    }.lessThan);

    try out.appendSlice(gpa, "    .versions = .{\n");
    for (sorted_cands) |c| {
        try out.appendSlice(gpa, "        .{\n");
        try out.print(gpa, "            .version = {s},\n", .{try zon.formatZonString(arena, c.version_raw)});
        if (c.fingerprint) |fp| {
            try out.print(gpa, "            .fingerprint = 0x{x},\n", .{fp.int()});
        }
        try out.print(gpa, "            .zig_hash = {s},\n", .{try zon.formatZonString(arena, c.zig_hash)});
        if (c.zig_version) |zv| {
            try out.print(gpa, "            .zig_version = {s},\n", .{try zon.formatZonString(arena, zv)});
        }
        if (c.license) |lic| {
            try out.print(gpa, "            .license = {s},\n", .{try zon.formatZonString(arena, lic)});
        }
        if (c.yanked) {
            try out.appendSlice(gpa, "            .yanked = true,\n");
        }
        try out.print(gpa, "            .url = {s},\n", .{try zon.formatZonString(arena, c.url)});
        if (c.urls.len > 0) {
            try out.appendSlice(gpa, "            .urls = .{");
            for (c.urls, 0..) |u, ui| {
                if (ui > 0) try out.appendSlice(gpa, ",");
                try out.print(gpa, " {s}", .{try zon.formatZonString(arena, u)});
            }
            try out.appendSlice(gpa, " },\n");
        }
        if (c.deps.len > 0) {
            const sorted_deps = try arena.dupe(solver.DepRequirement, c.deps);
            std.mem.sortUnstable(solver.DepRequirement, sorted_deps, {}, struct {
                fn lessThan(_: void, a: solver.DepRequirement, b: solver.DepRequirement) bool {
                    return std.mem.lessThan(u8, a.name, b.name);
                }
            }.lessThan);
            try out.appendSlice(gpa, "            .deps = .{\n");
            for (sorted_deps) |d| {
                const dk = try zon.formatZonKey(arena, d.name);
                const dr = try zon.formatZonString(arena, d.range);
                // Omit `.registry` only when it matches the shard's own registry (parser inherits parent registry).
                const inherits_parent = std.mem.eql(u8, d.registry, c.registry);
                if (!d.lazy and d.fingerprint == null and inherits_parent) {
                    try out.print(gpa, "                .{s} = {s},\n", .{ dk, dr });
                } else {
                    try out.print(gpa, "                .{s} = .{{ .version = {s}", .{ dk, dr });
                    if (!inherits_parent) {
                        try out.print(gpa, ", .registry = .{s}", .{try zon.formatZonKey(arena, d.registry)});
                    }
                    if (d.fingerprint) |fp| try out.print(gpa, ", .fingerprint = 0x{x}", .{fp.int()});
                    if (d.lazy) try out.appendSlice(gpa, ", .lazy = true");
                    try out.appendSlice(gpa, " },\n");
                }
            }
            try out.appendSlice(gpa, "            },\n");
        }
        try out.appendSlice(gpa, "        },\n");
    }
    try out.appendSlice(gpa, "    },\n}\n");
    return out.toOwnedSlice(gpa);
}

/// Fetches and searches `catalog.zon` from a `file://` or HTTP(S) registry.
pub fn fetchAndSearchCatalog(
    gpa: Allocator,
    io: Io,
    fetcher: ?*fetch_mod.Fetcher,
    registry_name: []const u8,
    base_url: []const u8,
    query: []const u8,
    auth: fetch_mod.AuthConfig,
) ![]SearchEntry {
    const bytes = try fetchRegistryFile(gpa, io, fetcher, base_url, "catalog.zon", auth);
    defer gpa.free(bytes);
    return searchCatalog(gpa, bytes, registry_name, query);
}

/// Searches a static `catalog.zon` buffer for packages matching `query`.
/// Caller owns returned entries and must release via `freeSearchResults`.
pub fn searchCatalog(
    gpa: Allocator,
    source: []const u8,
    registry_name: []const u8,
    query: []const u8,
) ![]SearchEntry {
    var pz = try zon.ParsedZon.parse(gpa, source);
    defer pz.deinit(gpa);

    var arena_inst: std.heap.ArenaAllocator = .init(gpa);
    defer arena_inst.deinit();
    const arena = arena_inst.allocator();
    const reader = pz.reader();

    var root_buf: [2]Ast.Node.Index = undefined;
    const root_struct = pz.rootStruct(&root_buf);

    var results: std.ArrayList(SearchEntry) = .empty;
    errdefer {
        for (results.items) |e| freeSearchEntry(gpa, e);
        results.deinit(gpa);
    }

    for (root_struct.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        if (!std.mem.eql(u8, k, "packages")) continue;

        var ab: [2]Ast.Node.Index = undefined;
        const arr = pz.ast.fullArrayInit(&ab, f) orelse return error.InvalidField;
        for (arr.ast.elements) |elem| {
            var eb: [2]Ast.Node.Index = undefined;
            const es = reader.structFields(&eb, elem) orelse continue;
            var name: []const u8 = "";
            var latest: []const u8 = "";
            var desc: []const u8 = "";
            for (es.ast.fields) |ef| {
                const ek = try reader.fieldName(arena, ef);
                if (std.mem.eql(u8, ek, "name")) {
                    name = try reader.enumOrString(arena, ef);
                } else if (std.mem.eql(u8, ek, "latest")) {
                    latest = try reader.string(arena, ef);
                } else if (std.mem.eql(u8, ek, "description")) {
                    desc = try reader.string(arena, ef);
                }
            }
            if (query.len == 0 or
                std.ascii.findIgnoreCase(name, query) != null or
                std.ascii.findIgnoreCase(desc, query) != null)
            {
                const owned_name = try gpa.dupe(u8, name);
                errdefer gpa.free(owned_name);
                const owned_latest = try gpa.dupe(u8, latest);
                errdefer gpa.free(owned_latest);
                const owned_desc = try gpa.dupe(u8, desc);
                errdefer gpa.free(owned_desc);
                const owned_reg = try gpa.dupe(u8, registry_name);
                errdefer gpa.free(owned_reg);

                try results.append(gpa, .{
                    .name = owned_name,
                    .latest = owned_latest,
                    .description = owned_desc,
                    .registry = owned_reg,
                });
            }
        }
    }
    return results.toOwnedSlice(gpa);
}

pub fn freeSearchResults(gpa: Allocator, entries: []const SearchEntry) void {
    for (entries) |e| freeSearchEntry(gpa, e);
    gpa.free(entries);
}

fn freeSearchEntry(gpa: Allocator, e: SearchEntry) void {
    gpa.free(e.name);
    gpa.free(e.latest);
    gpa.free(e.description);
    gpa.free(e.registry);
}

fn readLocalRegistryFile(gpa: Allocator, io: Io, trimmed_base: []const u8, rel_path: []const u8) !?[]u8 {
    if (!std.mem.startsWith(u8, trimmed_base, "file://")) return null;
    const fs_base = trimmed_base["file://".len..];
    const full_path = try std.fs.path.join(gpa, &.{ fs_base, rel_path });
    defer gpa.free(full_path);
    return try Io.Dir.cwd().readFileAlloc(io, full_path, gpa, .limited(4 * 1024 * 1024));
}

fn fetchRegistryFile(
    gpa: Allocator,
    io: Io,
    fetcher: ?*fetch_mod.Fetcher,
    base_url: []const u8,
    rel_path: []const u8,
    auth: fetch_mod.AuthConfig,
) ![]u8 {
    const trimmed = std.mem.trimEnd(u8, base_url, "/");
    if (try readLocalRegistryFile(gpa, io, trimmed, rel_path)) |bytes| return bytes;

    const f = fetcher orelse return error.FetcherRequired;
    const url = try gpa.print("{s}/{s}", .{ trimmed, rel_path });
    defer gpa.free(url);

    const dl = try f.getBytes(url, .{ .auth = auth });
    gpa.free(dl.served_from);
    return dl.bytes;
}

fn parseCandidate(
    arena: Allocator,
    reader: zon.AstReader,
    node: Ast.Node.Index,
    pkg_name: []const u8,
    registry_name: []const u8,
) IndexError!solver.Candidate {
    var sb: [2]Ast.Node.Index = undefined;
    const s = reader.structFields(&sb, node) orelse return error.InvalidField;

    var ver_raw: ?[]const u8 = null;
    var fp: ?hash_mod.Fingerprint = null;
    var zig_hash: ?[]const u8 = null;
    var zig_version: ?[]const u8 = null;
    var yanked = false;
    var license: ?[]const u8 = null;
    var url: ?[]const u8 = null;
    var urls: std.ArrayList([]const u8) = .empty;
    var deps: std.ArrayList(solver.DepRequirement) = .empty;

    for (s.ast.fields) |f| {
        const k = try reader.fieldName(arena, f);
        if (std.mem.eql(u8, k, "version")) {
            ver_raw = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "fingerprint")) {
            fp = hash_mod.Fingerprint.fromInt(try reader.uint64(f));
        } else if (std.mem.eql(u8, k, "zig_hash")) {
            zig_hash = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "zig_version")) {
            const zv_s = try reader.string(arena, f);
            const parsed_r = semver.Range.parse(arena, zv_s) catch return error.InvalidField;
            _ = parsed_r;
            zig_version = zv_s;
        } else if (std.mem.eql(u8, k, "yanked")) {
            yanked = try reader.boolean(f);
        } else if (std.mem.eql(u8, k, "license")) {
            license = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "url")) {
            url = try reader.string(arena, f);
        } else if (std.mem.eql(u8, k, "urls")) {
            try reader.stringArray(arena, f, &urls);
        } else if (std.mem.eql(u8, k, "deps")) {
            try parseCandidateDeps(arena, reader, f, registry_name, &deps);
        }
    }

    const v_str = ver_raw orelse return error.InvalidField;
    const v_parsed = semver.Version.parse(v_str) catch return error.InvalidField;
    const final_hash = zig_hash orelse return error.InvalidField;
    if (final_hash.len == 0) return error.InvalidField;
    const primary_url = url orelse if (urls.items.len > 0) urls.items[0] else return error.InvalidField;
    // Avoid duplicating `primary_url` in fallback `.urls` when shard only specified `.urls`.
    const fallback_urls = if (url == null and urls.items.len > 0)
        try arena.dupe([]const u8, urls.items[1..])
    else
        try urls.toOwnedSlice(arena);

    return .{
        .name = pkg_name,
        .version = v_parsed,
        .version_raw = v_str,
        .fingerprint = fp,
        .zig_hash = final_hash,
        .zig_version = zig_version,
        .yanked = yanked,
        .license = license,
        .registry = registry_name,
        .url = primary_url,
        .urls = fallback_urls,
        .deps = try deps.toOwnedSlice(arena),
    };
}

fn parseCandidateDeps(
    arena: Allocator,
    reader: zon.AstReader,
    node: Ast.Node.Index,
    registry_name: []const u8,
    deps: *std.ArrayList(solver.DepRequirement),
) IndexError!void {
    var db: [2]Ast.Node.Index = undefined;
    const ds = reader.structFields(&db, node) orelse return error.InvalidField;
    for (ds.ast.fields) |df| {
        const dn = try reader.fieldName(arena, df);
        if (reader.isString(df)) {
            try deps.append(arena, .{ .name = dn, .range = try reader.string(arena, df), .registry = registry_name });
            continue;
        }
        var sub_buf: [2]Ast.Node.Index = undefined;
        const sub_s = reader.structFields(&sub_buf, df) orelse return error.InvalidField;
        var sub_ver: ?[]const u8 = null;
        var sub_reg: []const u8 = registry_name;
        var sub_lazy = false;
        var sub_fp: ?hash_mod.Fingerprint = null;
        for (sub_s.ast.fields) |sf| {
            const sk = try reader.fieldName(arena, sf);
            if (std.mem.eql(u8, sk, "version")) {
                sub_ver = try reader.string(arena, sf);
            } else if (std.mem.eql(u8, sk, "registry")) {
                sub_reg = try reader.enumOrString(arena, sf);
                if (!isSafeRegistryName(sub_reg)) return error.InvalidRegistryName;
            } else if (std.mem.eql(u8, sk, "lazy")) {
                sub_lazy = try reader.boolean(sf);
            } else if (std.mem.eql(u8, sk, "fingerprint")) {
                sub_fp = hash_mod.Fingerprint.fromInt(try reader.uint64(sf));
            }
        }
        try deps.append(arena, .{
            .name = dn,
            .range = sub_ver orelse return error.InvalidField,
            .registry = sub_reg,
            .lazy = sub_lazy,
            .fingerprint = sub_fp,
        });
    }
}

test "shardPath follows Cargo sparse sharding and blocks traversal" {
    const gpa = std.testing.allocator;

    const p1 = try shardPath(gpa, "a");
    defer gpa.free(p1);
    try std.testing.expectEqualStrings("1/a.zon", p1);

    const p2 = try shardPath(gpa, "io");
    defer gpa.free(p2);
    try std.testing.expectEqualStrings("2/io.zon", p2);

    const p3 = try shardPath(gpa, "zio");
    defer gpa.free(p3);
    try std.testing.expectEqualStrings("3/z/zio.zon", p3);

    const p5 = try shardPath(gpa, "HttpZ");
    defer gpa.free(p5);
    try std.testing.expectEqualStrings("ht/tp/httpz.zon", p5);

    try std.testing.expectError(error.InvalidPackageName, shardPath(gpa, "../etc/passwd"));
}

test "sparse index supports ETag/304 cache, offline miss, traversal rejection, lossless round-trip, and catalog search" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const zio = @import("zio");
    const kite = @import("kite");

    const shard_zon =
        \\.{
        \\    .name = .httpz,
        \\    .description = "HTTP server for Zig",
        \\    .versions = .{
        \\        .{
        \\            .version = "0.17.2",
        \\            .fingerprint = 0xabcdef0123456789,
        \\            .zig_hash = "httpz-0.17.2-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        \\            .zig_version = ">=0.17.0 <0.18.0",
        \\            .license = "MIT",
        \\            .url = "https://github.com/example/httpz/archive/refs/tags/v0.17.2.tar.gz",
        \\            .urls = .{ "https://mirror.example/httpz-0.17.2.tar.gz" },
        \\            .deps = .{
        \\                .metrics = .{ .version = "^0.4.0", .lazy = true, .registry = .default },
        \\            },
        \\        },
        \\    },
        \\}
    ;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();
    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{.{ .name = "ETag", .value = "\"etag-1\"" }},
        .body = shard_zon,
    });
    try mock.pushResponse(.{ .status = .not_modified, .reason = "Not Modified", .body = "" });

    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    // Reject path traversal in registry name.
    try std.testing.expectError(
        error.InvalidRegistryName,
        fetchPackageShardCached(gpa, io, &fetcher, tmp.dir, "../../evil", "https://index.example/v1", "httpz", .none, false),
    );
    // Offline miss returns OfflineIndexMiss.
    try std.testing.expectError(
        error.OfflineIndexMiss,
        fetchPackageShardCached(gpa, io, null, tmp.dir, "corp", "https://index.example/v1", "httpz", .none, true),
    );

    // 1. Initial fetch populates disk cache and ETag.
    var pkg = try fetchPackageShardCached(gpa, io, &fetcher, tmp.dir, "corp", "https://index.example/v1", "httpz", .none, false);
    defer pkg.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), pkg.candidates.len);
    try std.testing.expect(pkg.candidates[0].deps[0].lazy);
    try std.testing.expectEqualStrings("default", pkg.candidates[0].deps[0].registry);

    // 2. Second fetch sends If-None-Match and reuses cached shard on 304.
    var pkg2 = try fetchPackageShardCached(gpa, io, &fetcher, tmp.dir, "corp", "https://index.example/v1", "httpz", .none, false);
    defer pkg2.deinit(gpa);
    try std.testing.expectEqualStrings("\"etag-1\"", mock.requests()[1].headers.get("If-None-Match").?);

    // 3. Offline mode reads directly from disk cache without touching network.
    var pkg3 = try fetchPackageShardCached(gpa, io, null, tmp.dir, "corp", "https://index.example/v1", "httpz", .none, true);
    defer pkg3.deinit(gpa);
    try std.testing.expectEqualStrings("0.17.2", pkg3.candidates[0].version_raw);

    // 4. Lossless round-trip preserves zig_version, urls, and non-default -> default registry ref.
    const generated = try generateShardZon(gpa, pkg.name, pkg.description, pkg.candidates);
    defer gpa.free(generated);
    var reparsed = try parsePackageShard(gpa, generated, "corp");
    defer reparsed.deinit(gpa);
    try std.testing.expectEqualStrings(">=0.17.0 <0.18.0", reparsed.candidates[0].zig_version.?);
    try std.testing.expectEqual(@as(usize, 1), reparsed.candidates[0].urls.len);
    try std.testing.expectEqualStrings("default", reparsed.candidates[0].deps[0].registry);

    // 5. Catalog search matches name and description case-insensitively.
    const catalog =
        \\.{
        \\    .packages = .{
        \\        .{ .name = .httpz, .latest = "0.17.2", .description = "Fast HTTP server" },
        \\        .{ .name = .sqlite, .latest = "3.45.0", .description = "Embedded SQL DB" },
        \\    },
        \\}
    ;
    const found = try searchCatalog(gpa, catalog, "default", "http");
    defer freeSearchResults(gpa, found);
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings("httpz", found[0].name);

    try mock.expectDrained();
}

test "sparse index refuses corrupt responses and mismatched shard names without poisoning cache" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const zio = @import("zio");
    const kite = @import("kite");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const rt = try zio.Runtime.init(gpa, .{});
    defer rt.deinit();
    var mock = kite.testing.MockTransport.init(gpa);
    defer mock.deinit();

    // 1. Corrupt ZON with ETag must fail and leave offline cache unpopulated.
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{.{ .name = "ETag", .value = "\"bad-etag\"" }},
        .body = "not valid zon {{{",
    });
    // 2. Shard declaring a different `.name` must be rejected with PackageNameMismatch.
    try mock.pushResponse(.{
        .status = .ok,
        .headers = &.{.{ .name = "ETag", .value = "\"wrong-name\"" }},
        .body = ".{ .name = .other_pkg, .versions = .{} }",
    });

    var fetcher = fetch_mod.Fetcher.initWithTransport(gpa, rt, mock.transport());
    defer fetcher.deinit();

    try std.testing.expectError(
        error.InvalidSyntax,
        fetchPackageShardCached(gpa, io, &fetcher, tmp.dir, "default", "https://idx.ex/v1", "httpz", .none, false),
    );
    try std.testing.expectError(
        error.OfflineIndexMiss,
        fetchPackageShardCached(gpa, io, null, tmp.dir, "default", "https://idx.ex/v1", "httpz", .none, true),
    );
    try std.testing.expectError(
        error.PackageNameMismatch,
        fetchPackageShardCached(gpa, io, &fetcher, tmp.dir, "default", "https://idx.ex/v1", "httpz", .none, false),
    );
    try mock.expectDrained();
}
